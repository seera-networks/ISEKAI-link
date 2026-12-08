//! Where a *current* Auth0 token comes from.
//!
//! An Endpoint Token lasts minutes — the spec recommends 5–15 (§5.3) — so a
//! session that runs for hours has to keep issuing new ones. Issuing requires an
//! Auth0 token every time: §5.3 requires "Auth0 authentication state plus
//! possession of the Endpoint private key" and forbids renewing from the old
//! Endpoint Token alone.
//!
//! So a token captured once at startup is not enough to keep a session alive
//! past the Auth0 token's own lifetime, and the caller is the only one that
//! knows how to get a fresh one — an iOS app refreshes it against Auth0, a
//! desktop app may have to ask a human. [`Auth0TokenSource`] is that seam.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use isekai_p2p_core::outcome::Outcome;
use tokio::sync::OnceCell;

use crate::auth0::{Auth0Config, RefreshError, RefreshingAuth0Token};

/// A source of Auth0 access tokens that are valid *now*.
///
/// Called each time an Endpoint Token is issued, which is every few minutes for
/// the life of a session — so an implementation should return a cached token
/// while it is still good and refresh only when it is not.
pub trait Auth0TokenSource: Send + Sync {
    /// A token valid now, refreshed if the previous one has expired.
    ///
    /// An error ends that renewal attempt, not the session: the current Endpoint
    /// Token keeps working until it expires, and the next attempt tries again.
    /// Returning an error is therefore the right answer to "the user has to log
    /// in again" — the caller reports it and the video keeps flowing meanwhile.
    fn auth0_token(&self) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + '_>>;
}

/// A source of workload identity assertions, one per audience.
///
/// The unattended counterpart of [`Auth0TokenSource`], and it takes the
/// audience as an argument for a reason that is worth stating: **Identity and
/// the proxy deliberately want different ones** (`isekai-identity` and
/// `isekai-proxy`), so that a token minted for one is refused by the other.
/// Passing the audience in is what makes reusing a single token for both
/// inexpressible rather than merely discouraged.
///
/// # Called for every request that needs one
///
/// Not once per job. §8.8.7 verifies `binding` on **every** renewal — that is
/// the brake that stops an `oidc` key outliving the job it was issued for — and
/// a GitHub ID token lives 5–15 minutes against a renewal interval that is
/// longer than that. So an implementation mints or re-reads; there is nothing
/// worth caching, and a cache that never hits is only one more way to hold an
/// expired token.
pub trait AssertionSource: Send + Sync {
    /// A workload identity token for `audience`, valid now.
    fn assertion<'a>(
        &'a self,
        audience: &'a str,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + 'a>>;
}

/// How a session proves who it is to the Identity API.
///
/// **An enum rather than a set of optional fields.** The alternative — leaving
/// the Auth0 fields in place and adding an enrolment one beside them — makes "a
/// config whose Auth0 token is silently ignored" representable, and that turns
/// up as a `401` several steps later with nothing pointing back at the config
/// that caused it.
#[derive(Clone)]
pub enum Credential {
    /// Route A: a person signed in to Auth0.
    Auth0 {
        /// The token to start with. An Endpoint Token lasts minutes and is
        /// reissued for the life of the session, so once this one expires
        /// renewal needs a fresh one from `source`.
        token: String,
        /// Where a *current* token comes from. `None` keeps using `token`,
        /// which works until it expires and then stops.
        source: Option<Arc<dyn Auth0TokenSource>>,
        /// Register the Endpoint before issuing a token (§8.1), needed on
        /// first use of a freshly generated key.
        ///
        /// **Inside this arm and not beside it.** §8.1 registration requires
        /// Auth0 authentication state, so it is not a choice the unattended
        /// route has; leaving it at the top level would make a field that is
        /// silently ignored there — the same defect this enum removes.
        ///
        /// **What the caller asked for, not what is still outstanding.** This
        /// field is read on every issue, including the renewals, so on its own
        /// it would ask for registration again every few minutes;
        /// [`registered`](Self::Auth0::registered) is what makes it happen
        /// once.
        register: bool,
        /// Which Endpoint this credential has already registered, if any.
        ///
        /// **Shared across clones, and it has to be** — the same reason
        /// [`Enrollment::cell`](crate::Enrollment) gives. `P2pConfig` is
        /// `Clone`, the renewal task holds one, and `register` is a static
        /// argument that `issue` re-reads on every renewal. Without this, the
        /// second issue would present an already-registered keypair and take
        /// `409 endpoint-already-registered` — and since the Auth0 arm has no
        /// arm for that, the renewals would fail from then on and the session
        /// would lose its token mid-task.
        ///
        /// This matters to agent mode above all, because a task-scoped key is
        /// freshly generated and so *must* register — meaning agent mode takes
        /// this path on every run, where an attended client with a stored key
        /// passes `--register` once and never again.
        registered: Arc<OnceCell<String>>,
        /// Whether this credential has ever tried to register.
        ///
        /// **What tells "never registered" from "registered, answer lost".**
        /// `registered` only settles when the response came back; a
        /// registration the server accepted whose reply was dropped — or whose
        /// body would not parse — leaves it empty and the Endpoint in
        /// existence. That is the same Endpoint nothing revokes and no sweep
        /// reaches, arrived at by a different road.
        ///
        /// The enrolment route keeps this for the same reason, and has to work
        /// harder with it: one Enrollment Key grows many Endpoints, so a `409`
        /// there may be somebody else's. Agent mode's keypair is seconds old,
        /// so any registration that landed is provably its own.
        attempted: Arc<std::sync::atomic::AtomicBool>,
    },
    /// §8.8: an Enrollment Key, for a job with nobody at the keyboard.
    Enrollment(Enrollment),
}

impl Credential {
    /// The ordinary attended credential.
    pub fn auth0(
        token: impl Into<String>,
        source: Option<Arc<dyn Auth0TokenSource>>,
        register: bool,
    ) -> Self {
        Credential::Auth0 {
            token: token.into(),
            source,
            register,
            registered: Arc::new(OnceCell::new()),
            attempted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// An Enrollment Key with no additional evidence — the `binding: none`
    /// case.
    ///
    /// For an `oidc` binding, add an assertion source; for `sub` or `tenant`,
    /// an Auth0 one (§8.8.3):
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use isekai_p2p::{AssertionSource, Credential, Enrollment};
    /// # fn example(source: Arc<dyn AssertionSource>) -> Credential {
    /// Enrollment::new("enr1_…").with_assertions(source).into()
    /// # }
    /// ```
    pub fn enrollment(key: impl Into<String>) -> Self {
        Enrollment::new(key).into()
    }

    /// The attended credential, out of the token store `portal-client` wrote.
    ///
    /// Four steps collapsed into one, because they are one decision -- "use the
    /// sign-in kept at this path" -- and writing them out invites getting the
    /// third wrong. Loading the file, building a source that can refresh it,
    /// fetching the first token, and naming where refreshes are written back:
    /// that last one is `store` again, and `None` there silently loses every
    /// refresh the process makes, which a session outliving one Auth0 token
    /// discovers the hard way.
    ///
    /// What it does *not* decide is anything else: the URLs, the protocol, the
    /// key and `register` stay the caller's, which is why there is no
    /// constructor here for a whole [`crate::P2pConfig`].
    ///
    /// **`register` is read once**, when the Endpoint is created, so passing it
    /// on every run is harmless -- a second registration of the same key
    /// answers `409`.
    ///
    /// ```no_run
    /// # use std::path::Path;
    /// # use isekai_p2p::Credential;
    /// # async fn example() -> Result<Credential, isekai_p2p::TokenStoreError> {
    /// Credential::from_token_store(Path::new("portal-client-auth0.json"), true).await
    /// # }
    /// ```
    pub async fn from_token_store(
        store: &Path,
        register: bool,
    ) -> Result<Credential, TokenStoreError> {
        let tokens = RefreshingAuth0Token::load(store)
            .map_err(|failed| TokenStoreError::unreadable(store, failed))?;
        // **The same path back.** A refresh this process performs is written
        // here, so the next one starts from it rather than from a refresh token
        // that has already been spent.
        let source =
            RefreshingAuth0Token::new(Auth0Config::default(), tokens, Some(store.to_owned()));
        let token = Auth0TokenSource::auth0_token(source.as_ref())
            .await
            .map_err(|failed| TokenStoreError::refused(store, failed))?;
        Ok(Credential::auth0(token, Some(source), register))
    }
}

/// Why a token store did not yield a credential.
///
/// **Two arms, because there are two things to do.** A store that cannot be
/// read, and a refresh token Auth0 will not exchange, both need a person; Auth0
/// being unreachable or answering `503` does not, and
/// [`crate::auth0::RefreshError`] already draws that line -- its `Transient` is
/// documented as "worth trying again". Reporting both as a sign-in would send
/// somebody through a browser because a server was busy.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenStoreError {
    /// Nothing here will produce a credential until somebody signs in.
    ///
    /// The store is absent or unparseable, or its refresh token is spent,
    /// revoked or expired.
    #[error("{explain}")]
    SignInRequired {
        /// The store it read, as the caller named it.
        path: PathBuf,
        /// What failed, with `anyhow`'s causes flattened in.
        explain: String,
    },

    /// Auth0 could not be reached, or answered in a way worth repeating.
    #[error("{explain}")]
    Transient {
        /// The store it read, as the caller named it.
        path: PathBuf,
        /// What failed, with `anyhow`'s causes flattened in.
        explain: String,
    },
}

impl TokenStoreError {
    /// The store this was reading.
    ///
    /// Carried because the message is almost always "sign in first", and that
    /// sentence is no use without the file it looked in.
    pub fn path(&self) -> &Path {
        match self {
            TokenStoreError::SignInRequired { path, .. }
            | TokenStoreError::Transient { path, .. } => path,
        }
    }

    /// What the caller can do about it.
    pub fn outcome(&self) -> Outcome {
        match self {
            TokenStoreError::SignInRequired { explain, .. } => Outcome::Reauthenticate {
                explain: explain.clone(),
            },
            // **`Busy`, which is "come back", with no `after`**: nothing in an
            // Auth0 failure carries a retry-after, and `Outcome`'s own note says
            // a wait the caller computes instead is the worse answer.
            TokenStoreError::Transient { explain, .. } => Outcome::Busy {
                after: None,
                explain: explain.clone(),
            },
        }
    }

    /// The store could not be read.
    ///
    /// **No path prefix here.** `RefreshingAuth0Token::load` already contexts
    /// its own failure with "no stored Auth0 tokens at {path}", and adding it
    /// again printed the name twice -- which is the mistake
    /// `examples/src/lib.rs` has a comment warning against.
    fn unreadable(path: &Path, failed: anyhow::Error) -> Self {
        TokenStoreError::SignInRequired {
            path: path.to_owned(),
            explain: format!("{failed:#}"),
        }
    }

    /// Auth0 would not answer with a token, read through [`RefreshError`].
    ///
    /// The path *is* prefixed on this leg: "the Auth0 session has ended; sign in
    /// again" names no file, and which store it came from is the first thing a
    /// person with two of them needs.
    fn refused(path: &Path, failed: anyhow::Error) -> Self {
        let transient = matches!(
            failed.downcast_ref::<RefreshError>(),
            Some(RefreshError::Transient(_))
        );
        let explain = format!("{}: {failed:#}", path.display());
        let path = path.to_owned();
        if transient {
            TokenStoreError::Transient { path, explain }
        } else {
            TokenStoreError::SignInRequired { path, explain }
        }
    }
}

impl Credential {
    /// Whether this credential may have brought an Endpoint into existence.
    ///
    /// **The question is "could there be something to revoke", and the
    /// pessimistic answer is the safe one.** A run that never reached its
    /// registration created nothing, and revoking would buy a round trip to be
    /// told so; a run whose registration was accepted and whose *answer* was
    /// lost created an Endpoint that nothing else will ever clean up. Those two
    /// are not distinguishable from here, so an attempt counts — and the
    /// revocation reads `404` as the first case.
    ///
    /// A `409` settles the cell too, and for agent mode that is still "ours":
    /// the key was generated moments earlier, so the only way it can already be
    /// registered is that an attempt of our own reached the server. (The
    /// enrolment route cannot assume that, which is why it tracks `by_us`
    /// separately — one Enrollment Key grows many Endpoints, and a `409` there
    /// is usually somebody else's.)
    /// **A `bool`, because the identity is not this type's to give.** An
    /// Endpoint ID is derived from the keypair, which lives in the config
    /// beside this credential; returning one from here would mean inventing a
    /// value for the attempted case, and an empty string reaching a URL is a
    /// worse failure than the one being fixed.
    pub fn may_have_registered(&self) -> bool {
        match self {
            Credential::Auth0 {
                registered,
                attempted,
                ..
            } => registered.get().is_some() || attempted.load(std::sync::atomic::Ordering::Relaxed),
            // Its own route out is `release_enrollment`, which gives the slot
            // back rather than revoking, and which tracks whose slot it is.
            Credential::Enrollment(_) => false,
        }
    }

    /// Record that a registration is about to be attempted.
    ///
    /// **Taken before the request, not after**, which is the whole point: what
    /// is being guarded against is never learning the outcome.
    pub(crate) fn mark_registration_attempt(&self) {
        if let Credential::Auth0 { attempted, .. } = self {
            attempted.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A current Auth0 access token, from the source when there is one.
    ///
    /// **The end of a task is the worst moment to be holding the token the
    /// task started with.** Revocation happens last, and on a run of any length
    /// the token captured at the beginning has expired by then.
    pub async fn current_auth0_token(&self) -> anyhow::Result<Option<String>> {
        let Credential::Auth0 { token, source, .. } = self else {
            return Ok(None);
        };
        match source {
            Some(source) => source.auth0_token().await.map(Some),
            None => Ok(Some(token.clone())),
        }
    }

    /// The workload identity source this credential carries, if any.
    ///
    /// **Only an unattended credential has one.** The binding on an Enrollment
    /// Key or a Provisioning Key is checked at every use, which is what stops a
    /// leaked secret working once the job that owned the identity has ended —
    /// so whatever presents one needs a source to mint from, per call and per
    /// audience. A person signing in has no workload to prove.
    ///
    /// Sibling of [`Credential::current_auth0_token`]: both answer "what can
    /// this configuration present", so that a caller does not have to match the
    /// arms to find out.
    pub fn assertion_source(&self) -> Option<&Arc<dyn AssertionSource>> {
        match self {
            Credential::Enrollment(enrollment) => enrollment.assertion.as_ref(),
            Credential::Auth0 { .. } => None,
        }
    }
}

impl From<Enrollment> for Credential {
    fn from(enrollment: Enrollment) -> Self {
        Credential::Enrollment(enrollment)
    }
}

/// An Enrollment Key and whatever its `binding` additionally requires.
#[derive(Clone)]
pub struct Enrollment {
    /// The `enr1_` secret.
    pub key: String,
    /// Where to mint the workload identity token an `oidc` binding wants.
    pub assertion: Option<Arc<dyn AssertionSource>>,
    /// An Auth0 token, for the `sub` and `tenant` bindings that compare
    /// against a principal (§8.8.3). Those two are the attended case and
    /// cannot be used by a job on its own.
    pub auth0: Option<Arc<dyn Auth0TokenSource>>,
    /// Where the key was read from — an environment variable or a file.
    ///
    /// **Carried so that a refusal can name it.** A CI run holds two
    /// Enrollment Keys with different permissions (client and server), and
    /// `403 enrollment-key-invalid` is the same string for both; without this
    /// the message sends the operator to reissue whichever they think of
    /// first, and the wrong one is the one that fails again next run.
    pub source: Option<String>,
    /// Which Endpoint this credential has already grown, if any.
    ///
    /// **Shared across clones, and it has to be.** [`crate::P2pConfig`] is
    /// `Clone` and the renewal task holds one while other callers hold others.
    /// A second enrolment would present the same keypair and take
    /// `409 endpoint-already-registered`, which does not even free the slot it
    /// spent.
    ///
    /// **One Enrollment Key can grow several Endpoints** — that is what
    /// `max_live_endpoints` counts — so this records *which*, and the caller
    /// checks it against the keypair in hand. A credential shared between two
    /// configs with different keys would otherwise let the second skip
    /// enrolment and renew an Endpoint that was never registered.
    ///
    /// **`tokio`'s `OnceCell` and not `std`'s.** The initializer is async, and
    /// `std::sync::OnceLock` has no way to hold one: "check, then enrol" across
    /// an `.await` is a race two concurrent callers both win.
    enrolled: Arc<OnceCell<Registered>>,
    /// Whether this process has already tried to register.
    ///
    /// **What tells a `409` we caused from one we merely met.** The first is a
    /// lost response to our own enrolment — we spent the slot — and the second
    /// is somebody else's Endpoint, which we must not revoke.
    attempted: Arc<std::sync::atomic::AtomicBool>,
}

/// What an enrolment attempt settled, once.
///
/// **`by_us` is the part that matters on the way out.** A slot is spent by the
/// process that *registered*, and a run that found the Endpoint already there —
/// `409`, which this treats as success — spent nothing. Revoking on its way out
/// would destroy an Endpoint somebody else is still using, which is exactly
/// what a key-issuing invocation beside a running server does.
#[derive(Debug, Clone)]
pub(crate) struct Registered {
    pub(crate) endpoint_id: String,
    pub(crate) by_us: bool,
}

impl Enrollment {
    /// An Enrollment Key on its own.
    ///
    /// **Public, so the builders below can be reached without destructuring.**
    /// They live here rather than on [`Credential`] because they are only
    /// meaningful on this arm; without a constructor a caller had to `match` an
    /// enum on an arm that cannot occur, which is worse than either.
    pub fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            assertion: None,
            auth0: None,
            source: None,
            enrolled: Arc::new(OnceCell::new()),
            attempted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Name where the key came from, for [`Enrollment::source`].
    pub fn from_source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// Mint assertions for the `oidc` binding from `source`.
    pub fn with_assertions(mut self, source: Arc<dyn AssertionSource>) -> Self {
        self.assertion = Some(source);
        self
    }

    /// Present an Auth0 token as well, for a `sub` or `tenant` binding.
    pub fn with_auth0(mut self, source: Arc<dyn Auth0TokenSource>) -> Self {
        self.auth0 = Some(source);
        self
    }

    /// The Endpoint this credential is on, once that is settled — whether this
    /// run registered it or found it already there.
    pub fn endpoint_id(&self) -> Option<&str> {
        self.enrolled.get().map(|r| r.endpoint_id.as_str())
    }

    /// Whether *this process* registered it, and so owes the slot back.
    pub fn registered_here(&self) -> bool {
        self.enrolled.get().is_some_and(|r| r.by_us)
    }

    /// Record that an enrolment is being attempted, and say whether one had
    /// been before. See [`Enrollment::attempted`].
    pub(crate) fn mark_attempt(&self) -> bool {
        self.attempted
            .swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    /// The cell the enrolment writes to. See its documentation.
    pub(crate) fn cell(&self) -> &OnceCell<Registered> {
        &self.enrolled
    }
}

/// The one token the caller had, and no way to get another.
///
/// What every caller did before this trait existed, kept as the default so
/// behaviour does not change by accident. It works until the Auth0 token
/// expires, and then renewal starts failing — which is a real limit, not a
/// placeholder to be ignored: see [`Auth0TokenSource`] for the way out.
pub struct StaticAuth0Token(pub String);

impl Auth0TokenSource for StaticAuth0Token {
    fn auth0_token(&self) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + '_>> {
        let token = self.0.clone();
        Box::pin(async move { Ok(token) })
    }
}

/// Wrap a closure that already has a token to hand.
pub fn from_fn<F, Fut>(f: F) -> Arc<dyn Auth0TokenSource>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = anyhow::Result<String>> + Send + 'static,
{
    struct FromFn<F>(F);
    impl<F, Fut> Auth0TokenSource for FromFn<F>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = anyhow::Result<String>> + Send + 'static,
    {
        fn auth0_token(&self) -> Pin<Box<dyn Future<Output = anyhow::Result<String>> + Send + '_>> {
            Box::pin((self.0)())
        }
    }
    Arc::new(FromFn(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_static_token_is_returned_as_is() {
        let source = StaticAuth0Token("header.payload.signature".to_owned());
        assert_eq!(
            source.auth0_token().await.unwrap(),
            "header.payload.signature"
        );
    }

    /// The point of the seam: the second call can answer differently from the
    /// first, which is what a refresh looks like from here.
    #[tokio::test]
    async fn a_source_can_answer_differently_each_time() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let source = from_fn(move || {
            let n = seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async move { Ok(format!("token-{n}")) }
        });
        assert_eq!(source.auth0_token().await.unwrap(), "token-0");
        assert_eq!(source.auth0_token().await.unwrap(), "token-1");
    }
}
