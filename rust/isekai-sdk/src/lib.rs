//! The ISEKAI link SDK — one entry point for the seven groups of surface
//! `docs/p2p_sdk_surface_from_portal.md` §7 arrived at.
//!
//! **This crate is a facade and nothing else.** Every type it offers comes from
//! `isekai-p2p`, which is where the orchestration lives; what this adds is a
//! handle to hang the groups off, a place to promise semver, and the two or
//! three things the layers below do not have (`docs/p2p_sdk_design.md` §3).
//! Deleting a function here must never delete behaviour — if it would, the
//! function belongs below.
//!
//! # What is settled, and where it is written down
//!
//! The design document records fifteen decisions. The six that shape this
//! file:
//!
//! - **The handle is the entry point, and the stack under it is shared**
//!   (D1 = C). msquic's registration is one per process, so two [`Sdk`] values
//!   are two configurations over one stack rather than two independent stacks.
//!   That is why [`Sdk::close`] cannot shut msquic down, and why [`shutdown`]
//!   and [`drain`] are free functions: the process's lifetime is the process's.
//! - **The facade is where semver is promised** (D2 = B). The crates behind it
//!   carry the workspace version and promise nothing; this one carries its own.
//! - **Async, for what touches the network** (D3 = A). A read of local state
//!   stays synchronous — a deadline on it would be a deadline on a memory load.
//! - **The low-level surface is not here** (D9 = A). `DatapathHook`,
//!   `BindSession` and the rest stay in `isekai_p2p::agent`; a caller that
//!   needs them depends on that crate directly, which keeps the promise this
//!   crate makes the same size as the surface it offers.
//! - **The token is this handle's to keep** (D13 = B). One Endpoint Token and
//!   one control-plane client are cached and shared by every clone, because an
//!   accessor that minted a token and built a MASQUE tunnel per call would pay
//!   two round trips for a list.
//! - **A failure says which layer it came from** (D15 = B). [`SdkError`] has an
//!   arm for the token and an arm for the proxy, and both are read through
//!   [`SdkError::outcome`]; the `Reading` each route is read under lives beside
//!   the route, in [`reading`], so grouping the routes here adds no semantics.
//!
//! # What is not here yet
//!
//! **No port surface**: forwarding a local port over a session is `portal-core`'s own
//! wire protocol (`frame::{Open, Status}`), and the camera FFI has no port
//! concept at all, so a facade that carried it would be promising one
//! application's protocol. The sessions this crate hands back are where each
//! application puts its own.
//!
//! `inspect().paths()` is not here either: the summary a session can give of
//! its paths needs a reader that does not exist below yet. What does exist is
//! on the session — `observed_address`, `connection`, `ended`, `local_addr`.
//!
//! # Two kinds of call, and they authenticate differently
//!
//! The issuer groups ([`Sdk::grants`], [`Sdk::tickets`],
//! [`Sdk::provisioning_keys`]) speak to the proxy as **this Endpoint**, with an
//! Endpoint Token this handle mints and keeps. The inventory groups
//! ([`Sdk::endpoints`], [`Sdk::enrollment_keys`], [`Sdk::me`]) speak to
//! Identity as **the person who owns the account**, with an Auth0 access token
//! taken from the credential for each call. That is why a handle configured
//! with an Enrollment Key can do the first and not the second, and why
//! [`SdkError`] has an arm for each side's error.
//!
//! [`Sdk::inspect`] and [`Sdk::redeem`] are of the first kind — they go through
//! the same Endpoint Token — so a handle holding an Enrollment Key can use
//! them.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// **Re-exported rather than wrapped.** A second name for `P2pConfig` would be
// a second thing to keep in step with it, and `docs/p2p_sdk_design.md` §3.2
// says the facade adds grouping and not semantics.
pub use isekai_p2p::{
    AssertionSource, Auth0TokenSource, Credential, Enrollment, Narrowing, P2pConfig,
    StaticAuth0Token,
};
// **The Endpoint has to be loadable, not just generatable.** Without this a
// caller that depends on the facade alone reaches only
// `EndpointIdentity::generate()` — a fresh Endpoint identity, and therefore a
// fresh registration, on every start — or `from_pkcs8_pem`, whose error type is
// re-exported nowhere. A facade that forces a second dependency for one
// function is not the facade D2 = B chose. **Loaded with its stored ID**, which
// a key alone cannot give once it has been replaced (#470).
pub use isekai_p2p::{endpoint_id_path, load_endpoint, load_or_generate_endpoint};
// **The refreshing token source, and what it takes to build one.** D4 = A put
// both credential seams out as traits; an app that signs a person in needs the
// *implementation* too — `StaticAuth0Token` above is only useful for a token
// somebody else keeps current. Without these three, "I want refreshing tokens"
// means a second dependency, which is the thing D2 = B set out to remove.
pub use isekai_p2p::auth0::{Auth0Config, Auth0Tokens, RefreshingAuth0Token};
// `Debug` that leaves secrets out, for an app whose own config holds one.
pub use isekai_p2p::redacted_debug;
// **Both credential seams go out, and both are traits** (D4 = A). `Auth0` is
// the path a person signs in on and `AssertionSource` the one an unattended
// workload proves itself on; exporting only one of them would leave a caller
// with the other kind of credential unable to bring its own token source,
// which is the case A was chosen for.
pub use isekai_p2p::agent::{
    EndpointIdentity, EndpointKey, Missing, Outcome, Problem, ProxyError, Reading, Unreachable,
};
// Named in the signatures of the control-plane plumbing, not re-exported for
// their own sake: a caller reaches the accessors and never holds the client.
use isekai_p2p::agent::{MasqueH3Transport, ProxyClient};
// **The failure of the call every accessor is built on** (D14). Each group in
// §3.3 needs an Endpoint Token before it can ask anything, so this is the error
// a caller of the facade meets first — and reading it takes
// [`TokenError::outcome`], which is the same `Outcome` vocabulary as the rest.
// `RelayError` with them: it is what `SessionError::Relay` carries, and a
// caller that reads the arm without it would be back to matching on words.
pub use isekai_p2p::{
    CertificateError, LegRefusal, RelayError, SessionError, TokenError, TokenStoreError,
};
// **The session is `isekai-p2p`'s type, not a wrapper** (D9 = A, §3.5 stage 2).
// Wrapping it would mean keeping a second name in step with it for no gain —
// what this crate adds is one way in, and the readers a session already has
// (`ended`, `connection`, `observed_address`, `local_addr`) are the ones a
// caller wants.
pub use isekai_p2p::agent::{Candidate, CandidateType, RelayOptions};
// **What [`redeems_as`] answers with.** `secret_prefix` itself is deliberately
// *not* re-exported: it reads a string as written, and the normalisation that
// makes its answer right is this crate's -- so a caller handed it would get the
// bug `redeeming` documents rather than the decision it wanted.
pub use isekai_p2p::agent::{
    ENROLLMENT_KEY_PREFIX, PROVISIONING_KEY_PREFIX, TICKET_PREFIX, TICKET_TRANSFER_PREFIX,
};
pub use isekai_p2p::{InitiatorSession, ListenerSession};
// **A session has to be drivable from here.** `poll_signaling` is how a
// listener notices a waiting peer, and without these a caller depending on the
// facade alone could hold a `ListenerSession` and not name an `AcceptPolicy`
// to call it with, or match what it answers — the same rule the records above
// go out under.
pub use isekai_p2p::agent::{ListenerEvent, PairingCode};
pub use isekai_p2p::{AcceptPolicy, LegDirectory, SignalingEvent, SignalingState};
// **What the accessors answer with has to be nameable.** A caller that depends
// on the facade alone would otherwise be unable to write the type of a `Grant`
// it just made, or to match on `Made`. `reading` goes out for the same reason
// one layer along: a caller holding a [`SdkError`] can ask how the route it
// came from reads its answers, and compare it with its own.
pub use isekai_p2p::agent::{
    Grant, Made, ProvisioningBinding, ProvisioningBounds, ProvisioningKey, ProvisioningKeyRecord,
    ProvisioningRedemption, RedeemedProvisioningKey, RedeemedTicket, Ticket, TicketBounds,
    TicketRecord,
};
// **What a listing of listeners answers with, and what a redemption carries.**
// `RedeemedTicket::listeners` is a `Vec<TicketListener>`, so a caller could
// already hold these and not name them -- the same hole as the three §3.23
// found, one layer in. The rule §3.2 states is that a type appearing in an
// answer has to be nameable.
pub use isekai_p2p::agent::{ReachableListener, TicketListener};
// **The token `ended()` answers with** (§3.23). Awaiting it never needed an
// import; holding it did, and a reconnect loop that watches a session holds it.
pub use isekai_p2p::CancellationToken;
// **The probe's own numbers stay adjustable** (§3.6): three probes, three
// seconds a relay, ten for the lot. A caller measuring from a phone on a train
// has a different idea of "too long" than one on a server, and the defaults are
// the listener's.
pub use isekai_p2p::relay_rtt::ProbeOptions;

/// Driving a listener, for an application that serves peers.
///
/// **The loop, not just its parts** (§3.23). `ListenerSession` has
/// `poll_signaling`, `bind` and `renew_connections` on it, and for one
/// revision that was all the facade offered -- so an application had to
/// assemble them, and the first thing written against it assembled them
/// *wrong*: it polled and never renewed, which `run`'s own documentation calls
/// "the only thing keeping a served peer's lease from lapsing". The pieces
/// being public is not the same as the way to use them being public.
///
/// [`run`](listener::run) is the assembly `camera-core` has run in production:
/// two poll rates, the reconcile that closes the gap a fresh event stream
/// leaves, the backoff, and the renewal. It takes the session by value,
/// because `bind` needs it mutably and nothing else may hold it —
/// [`ListenerCommand`](listener::ListenerCommand) is how anything else acts on
/// it afterwards.
///
/// **A module rather than two flat names**, because `run` says nothing on its
/// own: `isekai_sdk::listener::run` reads the way
/// `isekai_p2p::listener::run` does, and renaming it would hide which function
/// a reader is looking at.
pub mod listener {
    /// **The replies are [`crate::SessionError`] now** (§3.28). They were
    /// `anyhow::Result` for every revision until then, which is why the
    /// paragraph here used to say a caller "does not have to name it back" --
    /// `oneshot::channel()` infers its type and the error reads through
    /// `Display`.
    ///
    /// One type for all five commands, because each is a control-plane call on
    /// a session: `SessionError::Proxy` carries the proxy's answer with the
    /// reading of the route it came from, and
    /// [`outcome()`](crate::SessionError::outcome) says what to do about it. A
    /// `DELETE` of a grant that is already gone reads as `AlreadyGone` rather
    /// than as a failure, which the words alone never said.
    ///
    /// **This is not the whole surface typed, and a first draft of it claimed
    /// otherwise.** Five public items still answer `anyhow::Result`:
    /// [`crate::quic::registration`], [`crate::quic::bind`],
    /// [`crate::quic::connect`], [`crate::ListenerSession::poll_signaling`] and
    /// [`crate::ListenerSession::subscribe`] -- the first three being §3.26's
    /// lift and
    /// the last two the pieces `run` is assembled from. An application using
    /// them holds an error it cannot name, so `anyhow` is still in its
    /// manifest. The claim was made from the rendered docs, where **rustdoc
    /// prints `anyhow::Result<T>` as `Result<T>`** and keeps the crate only in
    /// the link, so searching the declarations for the word found nothing.
    ///
    /// Driving a listener needs none of this: `run` takes a receiver, and
    /// `tokio::sync::mpsc::channel(1)` infers its type from the call.
    pub use isekai_p2p::listener::{run, ListenerCommand};
}

/// An application's own QUIC, and keeping it on the best path.
///
/// **The five things a direct path needs, in one place** (§3.25). Writing the
/// QUIC echo pair in `rust/examples` found that a direct path takes five
/// pieces, that the facade offered one and a half of them, and that the rest
/// was only reachable through `portal-core` -- which an application outside
/// this repository has no business depending on:
///
/// | what it takes | here |
/// | --- | --- |
/// | one registration shared by the relay leg and the application's QUIC | [`quic::registration`] |
/// | the leg's observed addresses, in hand **before** the dial | [`crate::InitiatorSession::wait_for_observed`] |
/// | the application's QUIC, configured so a path can be added later | [`quic::bind`] and [`quic::connect`] |
/// | the listener half, advertising where its leg is bound | [`quic::advertise`] |
/// | something that moves the traffic once a path validates | [`quic::keep_on_the_best_path`] |
///
/// **Both ends or neither.** The initiator offers a candidate and the listener
/// advertises its leg; one half alone leaves the session relayed with nothing
/// in either log saying why. [`quic::advertise`] is the half that gets forgotten,
/// because the end that notices is the other one.
///
/// **A module rather than flat names**, for the reason [`crate::listener`]
/// gives: `isekai_sdk::quic::keep_on_the_best_path` reads the way
/// `isekai_p2p::path::keep_on_the_best_path` does, and a reader looking at one
/// of these functions should not have to work out which layer it came from.
pub mod quic {
    /// What this device keeps about its peers between connections, and the
    /// key history it keeps for each.
    pub use isekai_p2p::agent::{Head, KeyHistory, KeyLogError, Statement};
    /// What the leg reports, and whether a direct path can be built from it.
    ///
    /// `SocketBinding::Unconnected` is the only mode one can: asking for an
    /// unconnected binding is not getting one, and a report from a connected
    /// socket is a true NAT mapping with no shared binding behind it.
    pub use isekai_p2p::agent::{ObservedAddress, ObservedAddresses, SocketBinding};
    /// The listener half of a direct path, and re-offering after a renumber.
    ///
    /// `advertise` tells one accepted connection where **its own** leg is
    /// bound -- `RelayLegs::PerConnection` is how a listener serving several
    /// peers says which leg each arrived on -- and `reoffer` puts a new
    /// candidate on a running connection when this end's leg moves.
    pub use isekai_p2p::direct_path::{advertise, reoffer, RelayLegs};
    /// The certificate a listener presents, for [`bind`].
    ///
    /// [`crate::Sdk::certificate`] is where one comes from.
    pub use isekai_p2p::endpoint_cert::EndpointCert;
    /// Moving the traffic onto the best path, and reporting what it did.
    ///
    /// `LargestDatagram` is `None` for an application that sends no datagrams;
    /// `portal_core::path` passes portal's own size.
    pub use isekai_p2p::path::{keep_on_the_best_path, LargestDatagram, PathReports, PathSnapshot};
    /// What a peer connection is, what pins it, and how to put it down.
    ///
    /// `drain_registration` is not optional: see [`registration`].
    ///
    /// [`check_peer`] is [`AttestedPeer::from_connection`] held against a
    /// [`PeerStore`] — the peer's key history kept between connections, and
    /// whether it has been pinned before — and against the peer the caller
    /// named. A refusal is a [`PinRefused`], which says whether pairing again
    /// is what helps.
    pub use isekai_p2p::peer::{
        check_peer, drain_registration, name_the_peer, require_something_to_check, AttestedPeer,
        PeerSession, PinRefused,
    };
    pub use isekai_p2p::peer_store::{PeerRecord, PeerStore};
    /// The connection itself, and the types an application frames on top of it.
    pub use isekai_p2p::transport::{
        bind, connect, registration, ConnectOptions, Connection, Listener, Registration, Stream,
        StreamType,
    };
    /// Where the relay leg is, as it moves -- [`keep_on_the_best_path`] takes it.
    pub use isekai_p2p::RelayLegWatch;
}

/// How each route's answers are read.
///
/// **Every reading a [`SdkError`] can carry is nameable from here.** The error
/// hands back a `&'static Reading`, and a caller that depends on this crate
/// alone — the point of the crate — would otherwise hold one it could not
/// compare with anything. The readings themselves stay beside their routes
/// (`p2p_sdk_design.md` D15); this module is the one place that gathers the
/// names.
pub mod reading {
    /// The proxy routes — the issuer groups.
    pub use isekai_p2p::agent::reading::*;
    /// `endpoints()`.
    pub use isekai_p2p::endpoints::reading as endpoints;
    /// `enrollment_keys()`.
    pub use isekai_p2p::enrollment::reading as enrollment_keys;
    /// `me()`.
    pub use isekai_p2p::membership::reading as membership;
}
// The inventory side's own vocabulary (§3.2), for the same reason: a caller
// that depends on the facade alone has to be able to name what `list` answered
// with, and to build the request `issue` takes.
pub use isekai_p2p::agent::{
    EndpointDetail, EndpointList, EndpointSummary, EnrollmentKeyRecord, EnrollmentRecord,
    IdentityError, IssuedEnrollmentKey, Membership, NewEnrollmentKey, RevokeEffects, RevokeReason,
    Revoked, RevokedEnrollmentKey,
};

/// How long a call waits before giving up, when the caller does not say.
///
/// **These two numbers are the only measured ones there are.** Nothing below
/// this crate has a request timeout: `p2p_sdk_api_review.md` §5.3 found none,
/// and the two FFIs each put their own on top — 30 seconds for a pairing
/// redemption and 60 for a connect (`portal-client-ffi`'s `APP_PAIR_DEADLINE`
/// and `APP_CONNECT_DEADLINE` — named, not cited by line, because this crate's
/// own changes move those lines), chosen from how long a person will hold a
/// phone and wait. They are carried here rather than re-derived (D7 = C).
///
/// **A deadline covers a request and its answer, not the life of a session.**
/// A session ends through [`Sdk::close`] or cancellation; a deadline on one
/// would read as "this SDK drops a connection after sixty seconds".
/// **Not exhaustively constructible, deliberately.** §7's later stages add
/// surface — listening — and may add a third deadline with it. (Inspection
/// arrived without one: `inspect().relays()` is bounded by the probe's own
/// budget, a number that was already measured, so there was nothing to invent
/// here.) With a
/// struct literal reachable from outside, that addition would break every
/// caller that wrote `Deadlines { redeem, connect }` and force a major bump on
/// the crate that exists to avoid exactly that. Build from
/// [`Deadlines::default`] and the setters below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Deadlines {
    /// Redeeming a pairing code, a ticket or a provisioning key.
    pub redeem: Duration,
    /// Reaching a peer, from the first request to a path that carries traffic.
    pub connect: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            redeem: Duration::from_secs(30),
            connect: Duration::from_secs(60),
        }
    }
}

impl Deadlines {
    /// How long to wait for a redemption.
    pub fn with_redeem(mut self, redeem: Duration) -> Self {
        self.redeem = redeem;
        self
    }

    /// How long to wait for a peer.
    pub fn with_connect(mut self, connect: Duration) -> Self {
        self.connect = connect;
        self
    }
}

/// An open SDK: the configuration, the defaults, and the entry point for every
/// group of surface.
///
/// **Opening one reaches nothing.** No network, no registration, no key read:
/// the first call that needs the stack opens it, which is what the layers below
/// have always done. So this cannot fail, and a configuration that names an
/// unreachable control plane is reported by the first call rather than here —
/// where a caller has nothing to retry yet.
#[derive(Clone)]
pub struct Sdk {
    config: P2pConfig,
    deadlines: Deadlines,
    /// What proves a workload, when a caller has one to prove.
    ///
    /// Separate from the credential because the two answer different questions
    /// — see [`Sdk::workload_assertion`].
    assertions: Option<Arc<dyn isekai_p2p::AssertionSource>>,
    /// The control-plane client, once something has needed one.
    ///
    /// **Shared between clones, deliberately.** [`Sdk::close`] already says
    /// what a handle owns is owned by all of its clones; the same has to be
    /// true of the token, or two clones would mint one each and the second
    /// would spend a round trip replacing a token that was fine.
    ///
    /// `std::sync::Mutex` and not `tokio`'s: the facade has one dependency and
    /// no runtime of its own, and nothing is awaited while this is held — see
    /// [`Sdk::control`].
    control: Arc<Mutex<Option<Control>>>,
}

/// The control-plane client a handle lends to its accessors, and how long the
/// token it carries is good for.
struct Control {
    client: ProxyClient<MasqueH3Transport>,
    /// When the token stops being good for a whole call, not when it expires:
    /// [`good_for`] keeps the margin `isekai-p2p` renews on, under a ceiling of
    /// the token's own lifetime.
    stale_at: Instant,
}

// **`P2pConfig` has no `Debug` on purpose** — it holds the credential, and the
// crates below use `redacted_debug!` wherever a secret would otherwise be
// printed. The handle cannot derive one either, so it names what is safe and
// says the rest is there rather than leaving the type unprintable: a handle
// that cannot appear in a log line is a handle whose misconfiguration is
// hard to report.
impl std::fmt::Debug for Sdk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sdk")
            .field("identity_url", &self.config.identity_url)
            // Printed because it is the misconfiguration a `{:?}` is for:
            // `true` against an Identity API serving only h1/h2 fails in a way
            // the URL alone cannot explain.
            .field("identity_http3", &self.config.identity_http3)
            .field("proxy_url", &self.config.proxy_url)
            .field("protocol", &self.config.protocol)
            .field("device_name", &self.config.device_name)
            .field("token_ttl", &self.config.token_ttl)
            .field("narrowing", &self.config.narrowing)
            .field("credential", &format_args!("<redacted>"))
            .field("key", &format_args!("<redacted>"))
            .field("deadlines", &self.deadlines)
            // Whether there is one, not what it is: a source is a trait object
            // and what it mints is a credential.
            .field(
                "assertions",
                &match self.assertions {
                    Some(_) => "<set>",
                    None => "<none>",
                },
            )
            .finish()
    }
}

impl Sdk {
    /// Open the SDK over a configuration.
    ///
    /// The configuration carries the credential, the key, the device name and
    /// the narrowing (`isekai_p2p::P2pConfig`), so there is nothing to pass
    /// beside it. **That is also where the two values the phone app used to
    /// nail shut belong** (D6 = A): both are read before any connect — at
    /// registration, at enrolment and when a token is issued — so a per-call
    /// argument would have meant re-issuing a token per call.
    pub fn open(config: P2pConfig) -> Self {
        Self {
            config,
            deadlines: Deadlines::default(),
            assertions: None,
            control: Arc::new(Mutex::new(None)),
        }
    }

    /// Replace the deadlines this handle applies when a call does not name one.
    pub fn with_deadlines(mut self, deadlines: Deadlines) -> Self {
        self.deadlines = deadlines;
        self
    }

    /// Give this handle something to prove a workload with.
    ///
    /// **For a Provisioning Key bound to an identity** (§8.13.3's `oidc`
    /// binding): the proxy checks the binding on every redemption, and what it
    /// checks is the *job*, not the Endpoint — so this is a separate seam from
    /// the credential, exactly as `portal-client` keeps `--oidc` separate from
    /// how it signed in. A handle without one sends no assertion, and a bound
    /// key is then refused with `provisioning-binding-invalid`.
    ///
    /// Minted per call, never captured: a token taken when the handle was
    /// opened has expired by the time a long job redeems again to keep its
    /// Grant.
    pub fn with_assertions(mut self, source: Arc<dyn isekai_p2p::AssertionSource>) -> Self {
        self.assertions = Some(source);
        self
    }

    /// What this handle applies when a call does not name a deadline.
    ///
    /// **The issuer accessors apply neither of them** (D16 = A), and neither
    /// does anything below this crate (`p2p_sdk_api_review.md` §5.3 found no
    /// request timeout at all). The two numbers here are a redemption and a
    /// connect,
    /// measured for those two waits by the FFIs; a control-plane request is a
    /// third quantity nobody has measured, and inventing a default for it here
    /// would be the one thing D7 = C set out to avoid. So a caller that needs
    /// one wraps the call — `tokio::time::timeout(d, sdk.tickets().list())` —
    /// and a `Deadlines` with a third field stays an addition this crate can
    /// make without breaking anyone, which is what `#[non_exhaustive]` is for —
    /// so choosing not to apply one here does not close the door on a measured
    /// number later. What it does leave standing: a proxy that accepts a stream
    /// and never answers holds an unwrapped call open, and that is the caller's
    /// to bound rather than this crate's to guess.
    pub fn deadlines(&self) -> Deadlines {
        self.deadlines
    }

    /// The configuration this handle was opened over.
    pub fn config(&self) -> &P2pConfig {
        &self.config
    }

    /// Close what this handle owns, and nothing else.
    ///
    /// **It does not close msquic** (D8 = C1). The registration is one per
    /// process and this handle is not necessarily the only one over it, so
    /// closing it here would pull the ground out from under another handle.
    /// Ending the process's use of the stack is [`shutdown`] or [`drain`], and
    /// that judgement belongs to whoever owns the process.
    ///
    /// `true` if everything this handle owned finished within `timeout`.
    /// **The answer is the point**: its siblings [`shutdown`] and [`drain`]
    /// return one because "did it finish?" is the caller's decision, and a
    /// relay lease left reserved because a drain did not complete is a failure
    /// nobody would otherwise hear about. Returning `()` here and adding the
    /// answer later would break the callers who wrote `sdk.close(t).await;`.
    ///
    /// **Idempotent, and shared between clones.** [`Sdk`] is `Clone`, and what
    /// a handle owns is owned by all of its clones — so closing one closes it
    /// for every clone, and closing twice is not an error.
    ///
    /// **What it owns today is the control-plane client** — a MASQUE tunnel on
    /// msquic, kept by the handle so that every accessor does not build one.
    /// Dropping it is the whole of the work and does not wait, so the timeout
    /// is not consulted and the answer is always `true`.
    ///
    /// **It has to be dropped for [`shutdown`] to close anything.**
    /// `shutdown_msquic` waits for the registration to go idle and, when
    /// something still holds a handle, logs "still has live handles", skips
    /// `RegistrationClose` and answers `false`. A handle left in scope with a
    /// cached tunnel under it is such a holder — so the documented order,
    /// close the handles and then shut the stack down, is what lets
    /// [`shutdown`] answer `true` at all.
    pub async fn close(&self, _timeout: Duration) -> bool {
        self.forget();
        true
    }

    /// The Endpoints this account owns (§3.2).
    pub fn endpoints(&self) -> Endpoints<'_> {
        Endpoints(self)
    }

    /// The Enrollment Keys this account has issued (§3.2).
    pub fn enrollment_keys(&self) -> EnrollmentKeys<'_> {
        EnrollmentKeys(self)
    }

    /// What this account's membership is.
    ///
    /// **A guest's is dated and can be revoked**, and this is where the holder
    /// reads their own — which is why Identity states the moment rather than
    /// hiding it: concealing whether something exists is a rule about third
    /// parties, and this is the person it is about.
    pub async fn me(&self) -> Result<Membership, SdkError> {
        let token = self.person().await?;
        isekai_p2p::membership::me(&self.identity(), &token)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::membership::reading::ME))
    }

    /// The Identity deployment this handle was opened over.
    fn identity(&self) -> isekai_p2p::enrollment::Identity {
        isekai_p2p::enrollment::Identity::new(&self.config.identity_url, self.config.identity_http3)
    }

    /// A current Auth0 access token, for the routes authenticated as a person.
    ///
    /// **Asked for every call rather than captured.** A token taken when the
    /// handle was opened has expired by the time a long-running job revokes
    /// what it made, which is the moment the answer matters most
    /// (`Credential::current_auth0_token`).
    async fn person(&self) -> Result<String, SdkError> {
        match self.config.credential.current_auth0_token().await {
            Ok(Some(token)) => Ok(token),
            // **An Endpoint can hold a credential that cannot speak for a
            // person.** An Enrollment Key authenticates a workload, and §8's
            // inventory routes are the account's own — so this is a
            // configuration that cannot make the call, not a call that failed.
            Ok(None) => Err(SdkError::Credential {
                explain: "these routes are authenticated as a person, and this configuration \
                          carries an Enrollment Key",
                said: None,
            }),
            Err(error) => Err(SdkError::Credential {
                explain: "could not obtain a current Auth0 token",
                said: Some(format!("{error:#}")),
            }),
        }
    }

    /// Redeem whatever a person was handed.
    ///
    /// **One entry for the three kinds** (D11 = A): a pairing code, a Ticket —
    /// bare or as the `iskt1_` transfer link a QR carries — or a Provisioning
    /// Key. The material for telling them apart is public
    /// (`secret_prefix` and the four prefixes), which is the point: without
    /// this, every caller writes the same three-way branch, and every caller
    /// has to remember the fourth prefix is not redeemable.
    ///
    /// **An Enrollment Key is refused by name**, with nothing sent
    /// ([`SdkError::NotRedeemable`]). So is a transfer link naming another
    /// proxy ([`SdkError::AnotherProxy`]) — redeeming sends this Endpoint's
    /// token to whichever proxy is used, so the address is not taken from the
    /// ticket on its own.
    ///
    /// `label` is what the record will be called in the owner's own listing.
    ///
    /// **A pairing QR that names its owner's Endpoint is held to it** (Proxy
    /// spec §8.6.6): a pairing the proxy makes with anybody else is refused as
    /// [`SdkError::PairedWithAnother`], and one whose ID is cut short is not
    /// sent ([`SdkError::NotRedeemable`]). So pass the scan as it is.
    ///
    /// A Provisioning Key with an `oidc` binding needs a workload identity
    /// token, minted here for this call — the proxy checks the binding on every
    /// redemption, which is what stops a leaked key working once the job that
    /// owned the identity has ended. It comes from
    /// [`Sdk::with_assertions`] when that was given one, and from the
    /// configuration's own credential otherwise; **a handle with neither sends
    /// no assertion**, and a key bound to an identity then answers
    /// `provisioning-binding-invalid`.
    ///
    /// **A Provisioning Key's Grant is capped at an hour, and redeeming again
    /// is how a long job keeps it** — the answer moves `expires_at` to
    /// `max(existing, now + grant_ttl)` and never backwards. A caller that
    /// redeems once and settles down inherits the ceiling without the thing
    /// that makes it workable (`portal_core::grant::keep_the_grant` exists for
    /// exactly this).
    ///
    /// The whole call is bounded by [`Deadlines::redeem`], which is the one
    /// deadline this crate has a measured number for.
    pub async fn redeem(&self, input: &str, label: Option<&str>) -> Result<Redeemed, SdkError> {
        let result = isekai_p2p::with_deadline(self.deadlines.redeem, self.redeeming(input, label))
            .await
            .unwrap_or_else(|isekai_p2p::Waited(waited)| Err(SdkError::Deadline { waited }));
        // **Counted here, every way out included**: the same counters
        // `PeerDirectory::pair` and its siblings count into, since this is a
        // second door to the same redemptions rather than a wrapper of them.
        {
            use isekai_p2p::counting::{self, Redemption};
            match &result {
                Ok(Redeemed::Paired(_)) => counting::redeemed(Redemption::PairingCode),
                Ok(Redeemed::Ticket(_)) => counting::redeemed(Redemption::Ticket),
                Ok(Redeemed::ProvisioningKey(_)) => counting::redeemed(Redemption::ProvisioningKey),
                Err(error) => counting::redeem_failed(&error.outcome()),
            }
        }
        result
    }

    /// [`Sdk::redeem`] without its deadline, so that the deadline is applied in
    /// one place rather than in each of the four branches.
    async fn redeeming(&self, input: &str, label: Option<&str>) -> Result<Redeemed, SdkError> {
        use isekai_p2p::agent as p2p;
        // **Normalised before anything is decided.** `secret_prefix` asks
        // whether the string *starts* with a prefix, and takes it as written:
        // a pasted ` enr1_…` answers "no prefix", and so does the transfer link
        // this method's own documentation advertises, because the secret in a
        // link sits after the `#`. Either one would then fall through to the
        // pairing branch and be POSTed in a `code` field — the leak
        // `portal-client` refuses by name, since a secret that travels on the
        // wrong route has already travelled. Both normalisations are the ones
        // the helpers below apply to themselves; doing them *first* is what
        // makes the branch they pick correct.
        let secret = secret_in(input);
        match p2p::secret_prefix(secret) {
            // **Both ticket forms go through the same door.** A bare `tkt1_`
            // comes back from `ticket_from_transfer` as a transfer naming no
            // proxy, which is how one helper covers the pasted secret and the
            // scanned link.
            Some(p2p::TICKET_PREFIX | p2p::TICKET_TRANSFER_PREFIX) => {
                let ticket =
                    ticket_to_redeem(secret, p2p::proxy_authority(&self.config.proxy_url))?;
                self.call(&reading::TICKET_REDEEM, |proxy| {
                    let ticket = ticket.clone();
                    async move { proxy.redeem_ticket(&ticket, label).await }
                })
                .await
                .map(Redeemed::Ticket)
            }
            Some(p2p::PROVISIONING_KEY_PREFIX) => {
                let assertion = self.workload_assertion().await?;
                self.call(&reading::KEY_REDEEM, |proxy| {
                    let assertion = assertion.clone();
                    async move {
                        proxy
                            .redeem_provisioning_key(secret, assertion.as_deref(), label)
                            .await
                    }
                })
                .await
                .map(Redeemed::ProvisioningKey)
            }
            Some(p2p::ENROLLMENT_KEY_PREFIX) => Err(SdkError::NotRedeemable {
                what: "an Enrollment Key, which enrols an Endpoint rather than being redeemed \
                       -- it belongs in the configuration an Endpoint starts with",
            }),
            // **Unreachable today, and deliberately not a `panic!`.**
            // `secret_prefix` answers from a fixed list and all four are named
            // above — but it is a list, not an enum, so a fifth prefix added to
            // it would arrive here rather than failing to compile. Refusing is
            // the safe end of that: a secret this version does not know goes
            // nowhere, instead of falling through to `pair_with_code`.
            Some(_) => Err(SdkError::NotRedeemable {
                what: "a secret of a kind this version does not redeem",
            }),
            // **No prefix: a pairing code.** Normalised the way the FFIs do,
            // so a scanned URI and the eight characters with or without their
            // dash all arrive the same. Whether it *is* one is the proxy's to
            // say — inventing a shape check here would reject codes a later
            // spec allows.
            None => {
                let read = p2p::PairingInput::parse(input).map_err(|e| match e {
                    p2p::PairingInputError::NotAnEndpointId(_) => SdkError::NotRedeemable {
                        what: "a pairing QR whose Endpoint ID is cut short",
                    },
                    p2p::PairingInputError::SeveralEndpoints => SdkError::NotRedeemable {
                        what: "a pairing QR naming more than one Endpoint",
                    },
                })?;
                let grant = self
                    .call(&reading::PAIRING_REDEEM, |proxy| {
                        let code = read.code.clone();
                        async move { proxy.pair_with_code(&code, label).await }
                    })
                    .await?;
                read.check(&grant.owner_endpoint)
                    .map_err(|other| SdkError::PairedWithAnother {
                        scanned: other.scanned,
                        answered: other.answered,
                    })?;
                Ok(Redeemed::Paired(grant))
            }
        }
    }

    /// A workload identity token for the proxy, when there is a source to mint
    /// one from.
    ///
    /// **The handle's own source wins.** What proves a *workload* is
    /// independent of how the Endpoint authenticates: a job redeeming a
    /// Provisioning Key may well be signed in as a person, and
    /// `portal-client` takes the identity from `--oidc` beside the credential
    /// rather than out of it. So [`Sdk::with_assertions`] is the seam, and the
    /// credential's own source is the fallback for an unattended handle that
    /// already carries one.
    async fn workload_assertion(&self) -> Result<Option<String>, SdkError> {
        let source = self
            .assertions
            .as_ref()
            .or_else(|| self.config.credential.assertion_source());
        let Some(source) = source else {
            return Ok(None);
        };
        match source.assertion(isekai_p2p::agent::PROXY_AUDIENCE).await {
            Ok(assertion) => Ok(Some(assertion)),
            Err(error) => Err(SdkError::Credential {
                explain: "could not mint a workload identity token for the proxy",
                said: Some(format!("{error:#}")),
            }),
        }
    }

    /// Connect to a peer's listener (§3.5).
    ///
    /// **Six ways in, one name.** `isekai-p2p` has `connect`,
    /// `connect_with_options`, `connect_with_token`,
    /// `connect_with_token_and_options`, `connect_with_grant` and
    /// `connect_with_grant_and_token`; the differences are an authorization, a
    /// token and a set of relay options, which is what [`Connecting`]'s
    /// setters are. The token is this handle's own — already minted, already
    /// cached — so nothing here spends a round trip re-issuing one.
    ///
    /// `listener_id` is the peer's listener, as [`Grant`] or a listing names
    /// it.
    pub fn connect(&self, listener_id: &str) -> Connecting<'_> {
        Connecting {
            sdk: self,
            listener_id: listener_id.to_owned(),
            candidates: Vec::new(),
            // **Loopback, because the leg goes to the relay through the MASQUE
            // tunnel** — the same bind `portal-core`'s tested path uses. A
            // caller putting the leg on a real interface says so with
            // [`Connecting::bind`].
            local_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            options: RelayOptions {
                // **Required for migration**, which is the point of this stack:
                // the direct path is opened *from* this leg's binding, and
                // without it the leg gets a connected socket no other path can
                // share (`RelayOptions::unconnected`'s own documentation).
                unconnected: true,
                // The crate's shared registration. An app whose own QUIC
                // connection has to share a binding with the leg passes its
                // registration through `relay_options`, because binding lookup
                // is per-registration.
                registration: None,
                // Never from configuration; see the field's documentation.
                datapath_hook: None,
            },
        }
    }

    /// The relay certificate this Endpoint's listener presents, if the proxy
    /// issues one.
    ///
    /// **A listener that presents nothing cannot be validated**, and then the
    /// initiator has to dial with checking off -- which means any listener
    /// reaching the relay bridge would be taken for this one. With a
    /// certificate the initiator validates the name it dialled, which is what
    /// `Connecting::verify` is for. `None` is a proxy with no
    /// `--p2p-cert-domain`: there is nothing to ask for, [`quic::bind`] falls
    /// back to a development certificate, and the pair has to arrange its own
    /// pinning.
    ///
    /// `key_path` is where the certificate's **own** key lives -- not this
    /// Endpoint's signing key -- generated on first use and read after that. It
    /// is a separate key because it is a separate lifetime: the certificate is
    /// reissued without the Endpoint's identity changing.
    ///
    /// **This spends no token of its own**, which is not the same as the
    /// Endpoint spending fewer. The sequence it replaces -- mint a token, build
    /// a proxy client, issue -- is what the QUIC example had to write, and that
    /// token was used once and dropped. This uses the handle's, which every
    /// other call on the handle reuses.
    ///
    /// A listener still mints one of its own, on purpose:
    /// `ListenerSession::create_with_options` does, because a listener's
    /// renewal starts by sleeping and a cached token with a minute left would
    /// have it answering `401` for minutes. So a server that does exactly these
    /// two things still makes two; what went away is a third credential and a
    /// second client beside this handle's.
    ///
    /// **Failures are an [`SdkError`] like everywhere else**, as of §3.27.
    /// This returned `Box<dyn Error + Send + Sync>` for one revision, because
    /// `isekai_p2p::endpoint_cert::issue` reported 108 lines of retries, a CSR
    /// and an attestation through `anyhow` — and an `SdkError` arm carrying
    /// those words would have promised a [`Reading`] it could not supply.
    /// `issue` answers with [`CertificateError`] now, so
    /// [`SdkError::Certificate`] carries the arm and
    /// [`SdkError::outcome`] reads it like the rest.
    /// [`listener::ListenerCommand`]'s reply channels are the last of that hole.
    pub async fn certificate(
        &self,
        key_path: &std::path::Path,
    ) -> Result<Option<quic::EndpointCert>, SdkError> {
        let key = isekai_p2p::endpoint_cert::load_or_generate_cert_key(key_path)?;
        let (client, minted) = self.control(&reading::CERTIFICATE_PARAMETERS).await?;
        let failed =
            match isekai_p2p::endpoint_cert::issue(&client, &self.config.endpoint, &key).await {
                Ok(got) => return Ok(got),
                Err(failed) => failed,
            };
        // **[`Sdk::call`]'s two guards, applied by hand.** `call` takes a
        // closure answering with a [`ProxyError`], and this one answers with a
        // [`CertificateError`] over two routes -- but what the guards protect
        // does not care. Without `forget_if_spent` a handle whose *first* call
        // was this one, made while the proxy was away, would keep a client
        // tower's `Buffer` has already closed the queue on, and every clone
        // with it, answering `Unreachable` for the life of the process. Without
        // the retry a `401` on a cached token would fail a renewal outright, on
        // a credential the caller cannot re-mint.
        //
        // **This used to downcast through an `anyhow` chain to find the
        // answer.** The arm is the answer now, which is what typing `issue`
        // bought (§3.27).
        let CertificateError::Proxy { answer, .. } = &failed else {
            return Err(failed.into());
        };
        self.forget_if_spent(answer);
        if !(minted == Minted::No && token_refused(answer)) {
            return Err(failed.into());
        }
        let (client, _) = self.control(&reading::CERTIFICATE_PARAMETERS).await?;
        isekai_p2p::endpoint_cert::issue(&client, &self.config.endpoint, &key)
            .await
            .map_err(|again| {
                if let CertificateError::Proxy { answer, .. } = &again {
                    self.forget_if_spent(answer);
                }
                again.into()
            })
    }

    /// Stand a listener up, so peers can reach this Endpoint (§3.5).
    ///
    /// **Four ways in, one name**, as with [`Sdk::connect`]: `create`,
    /// `create_with_options`, `create_with_token` and
    /// `create_with_token_and_options` differ by a token and a set of relay
    /// options, which is what [`Listening`]'s setters are. The token is this
    /// handle's own, so standing a listener up does not re-issue one.
    ///
    /// `forward_to` is where the relay will deliver inbound traffic once
    /// [`ListenerSession::bind`] runs — bind whatever serves it there first.
    pub fn listen(&self, forward_to: SocketAddr) -> Listening<'_> {
        Listening {
            sdk: self,
            forward_to,
            ttl: None,
            options: RelayOptions {
                // The same reasoning as `connect`: migration is opened *from*
                // this leg's binding, and `RelayOptions`' derived `Default`
                // leaves this false.
                unconnected: true,
                registration: None,
                datapath_hook: None,
            },
        }
    }

    /// Look at the network this handle would use (§3.6).
    pub fn inspect(&self) -> Inspect<'_> {
        Inspect(self)
    }

    /// What this Endpoint may reach, and what it may enrol on (§8.10).
    ///
    /// **The question a paired client has to ask**, and for one revision the
    /// facade could not (§3.23). [`Sdk::connect`] wants a listener id; a
    /// [`Grant`] names an *Endpoint*. Nothing in between answered "so which
    /// listener", because the surface was derived from `portal-client`, which
    /// takes one on its command line.
    pub fn listeners(&self) -> Listeners<'_> {
        Listeners(self)
    }

    /// Everyone this Endpoint has let in (§3.3).
    pub fn grants(&self) -> Grants<'_> {
        Grants(self)
    }

    /// The Tickets this Endpoint has handed out (§3.3).
    pub fn tickets(&self) -> Tickets<'_> {
        Tickets(self)
    }

    /// The Provisioning Keys this Endpoint has issued (§3.3).
    pub fn provisioning_keys(&self) -> ProvisioningKeys<'_> {
        ProvisioningKeys(self)
    }

    /// A control-plane client whose token is good for a whole call.
    ///
    /// **The token is cached, and the client with it** (D13 = B). An Endpoint
    /// Token lasts minutes and the MASQUE tunnel under the client outlives it
    /// by hours, so the token is replaced *in place*
    /// (`ProxyClient::set_endpoint_token`) rather than by rebuilding the
    /// client — rebuilding it would tear down the tunnel every relay leg is
    /// running over. Without the cache every accessor call would be a token
    /// issue, a QUIC handshake, and a round trip.
    ///
    /// **Nothing is awaited while the lock is held.** The lock is taken to
    /// read, dropped, and taken again to store; so two callers arriving
    /// together on a cold handle can both issue a token, and the second simply
    /// replaces the first's under a client they share. That costs one round
    /// trip and cannot leave the two disagreeing — which is the trade a
    /// `std::sync::Mutex` asks for, and the reason the alternative (holding a
    /// `tokio::sync::Mutex` across the issue) would put a runtime in the
    /// facade's dependencies for a saving of one request.
    ///
    /// `reading` is the route the client is being fetched *for*: a control
    /// plane that cannot be opened at all is a `ProxyError::Transport`, which
    /// every reading reports the same way (`Outcome::of_proxy` answers
    /// `Unreachable` before it consults one), and carrying the caller's route
    /// keeps the error saying which call never happened.
    ///
    /// The flag says whether *this* call minted the token, which is what tells
    /// a refusal of a cached token from a refusal of a fresh one — see
    /// [`Sdk::call`].
    async fn control(
        &self,
        reading: &'static Reading,
    ) -> Result<(ProxyClient<MasqueH3Transport>, Minted), SdkError> {
        if let Some(client) = self.unexpired() {
            return Ok((client, Minted::No));
        }
        let token = isekai_p2p::issue_endpoint_token(&self.config).await?;
        let stale_at = Instant::now() + good_for(token.expires_in);
        let mut held = self
            .control
            .lock()
            .expect("the control-plane lock is poisoned");
        let client = match held.as_mut() {
            Some(control) => {
                control.client.set_endpoint_token(&token.endpoint_token);
                control.stale_at = stale_at;
                control.client.clone()
            }
            None => {
                let client = isekai_p2p::proxy_client(&self.config, &token.endpoint_token)
                    // **Flattened, because a caller that shows this needs the
                    // cause.** `ProxyError::Transport` does not mark its
                    // `anyhow::Error` a source and prints one line of it, so a
                    // phone would get `invalid proxy target URI` with the parse
                    // detail gone. `isekai_p2p::transport_error` keeps the
                    // chain in the words, which is what `of_proxy` and
                    // `SessionError` both do.
                    .map_err(|e| SdkError::proxy(isekai_p2p::transport_error(e), reading))?;
                *held = Some(Control {
                    client: client.clone(),
                    stale_at,
                });
                client
            }
        };
        Ok((client, Minted::Yes))
    }

    /// Make one control-plane call with the client this handle keeps.
    ///
    /// **The cache is dropped when the answer says it is spent**, which two
    /// answers do.
    ///
    /// A `ProxyError::Transport` means the request did not get out, and the
    /// client may be unusable for good: the MASQUE channel is a tower
    /// `Buffer`, whose worker stores the first `poll_ready` error "so that
    /// subsequent requests will also fail with the same error" and then closes
    /// the queue (tower 0.5.3, `buffer/worker.rs`). Building the client reaches
    /// nothing, so a handle that made its first call while the proxy was away
    /// would otherwise keep that dead client — and every clone with it, since
    /// the cache is shared — answering `Unreachable` with the same stale
    /// message for the life of the process, long after the proxy came back.
    ///
    /// A `401` means the token is no longer accepted, which the margin did not
    /// predict: a clock out by more than a minute, a host suspended between two
    /// calls, a lifetime shorter than anything [`good_for`] can stay ahead of.
    ///
    /// **A `401` on a cached token is retried once.** The caller cannot mint
    /// this handle's token for it, so answering `Reauthenticate` — "get another
    /// credential" — for a credential that is fine would be this cache's
    /// bookkeeping leaking out as advice. One fresh token, one retry; if that
    /// is refused too, the refusal is the Endpoint's own and is reported as it
    /// came.
    async fn call<T, F, Fut>(&self, reading: &'static Reading, call: F) -> Result<T, SdkError>
    where
        F: Fn(ProxyClient<MasqueH3Transport>) -> Fut,
        Fut: Future<Output = Result<T, ProxyError>>,
    {
        let (client, minted) = self.control(reading).await?;
        let error = match call(client).await {
            Ok(answer) => return Ok(answer),
            Err(error) => error,
        };
        let worth_retrying = minted == Minted::No && token_refused(&error);
        self.forget_if_spent(&error);
        if !worth_retrying {
            return Err(SdkError::proxy(error, reading));
        }
        let (client, _) = self.control(reading).await?;
        call(client).await.map_err(|again| {
            self.forget_if_spent(&again);
            SdkError::proxy(again, reading)
        })
    }

    /// The cached client, while its token is still good for a whole call.
    fn unexpired(&self) -> Option<ProxyClient<MasqueH3Transport>> {
        let held = self
            .control
            .lock()
            .expect("the control-plane lock is poisoned");
        let control = held.as_ref()?;
        (Instant::now() < control.stale_at).then(|| control.client.clone())
    }

    /// The same, for a connect's failure.
    ///
    /// **The proxy arm is the only one that says anything about the client.**
    /// A relay leg that did not stand up says nothing about the control-plane
    /// connection, and an answer with no relay edge came back over a client
    /// that worked.
    fn forget_if_spent_by_session(&self, error: &SessionError) {
        if let SessionError::Proxy { answer, .. } = error {
            self.forget_if_spent(answer);
        }
    }

    /// Drop the cached client if this answer says it is spent.
    fn forget_if_spent(&self, error: &ProxyError) {
        if spent(error) {
            self.forget();
        }
    }

    /// Drop the cached client, so that the next call builds one.
    fn forget(&self) {
        *self
            .control
            .lock()
            .expect("the control-plane lock is poisoned") = None;
    }
}

/// Whether this handle minted the token the call is about to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Minted {
    Yes,
    No,
}

/// The secret in whatever was scanned, pasted or typed.
///
/// Trimmed, and taken from after the `#` of a link, which is where a transfer
/// carries it. `Sdk::redeeming` says why doing this *before* the dispatch is
/// what makes the branch correct; this is that step, named so [`redeems_as`]
/// cannot drift from it.
fn secret_in(input: &str) -> &str {
    let trimmed = input.trim();
    trimmed.rsplit('#').next().unwrap_or(trimmed).trim()
}

/// Which kind of secret [`Sdk::redeem`] would take `input` for -- without
/// redeeming it.
///
/// `None` means a pairing code: no prefix it knows, which is the branch
/// `redeem` sends to the pairing route. Otherwise the answer is one of
/// [`TICKET_PREFIX`], [`TICKET_TRANSFER_PREFIX`], [`PROVISIONING_KEY_PREFIX`]
/// and [`ENROLLMENT_KEY_PREFIX`].
///
/// **For an app whose field means one kind.** `redeem` is one door for three
/// (D11), and a caller whose text box is labelled "pairing code" has to be
/// able to refuse a ticket *before* it is spent: redemption is what spends a
/// single-use secret, so a wrong guess costs a Ticket and leaves a Grant
/// nobody asked for. Asking first costs nothing and sends nothing.
///
/// It reads the string the way `redeem` does, including the `#` of a transfer
/// link -- the two share `secret_in`, so a bare `tkt1_` and a link carrying
/// one both answer `TICKET_PREFIX`. What it cannot tell you is whether the
/// secret is *valid*; only the proxy says that.
pub fn redeems_as(input: &str) -> Option<&'static str> {
    isekai_p2p::agent::secret_prefix(secret_in(input))
}

/// Which ticket a string asks to redeem, and whether this handle may.
///
/// **Both forms arrive here.** A bare `tkt1_` comes back from
/// `ticket_from_transfer` as a transfer naming no proxy, which is how one
/// helper covers the pasted secret and the scanned link.
///
/// **The proxy is compared, not followed** — the rule itself is
/// [`ticket_is_for`](isekai_p2p::agent::ticket_is_for), beside the type it is
/// about, because `portal-client`'s `--redeem` has to answer it the same way.
/// What this adds is the sentence a caller of *this* crate gets.
fn ticket_to_redeem(input: &str, configured: &str) -> Result<String, SdkError> {
    let Some(transfer) = isekai_p2p::agent::ticket_from_transfer(input) else {
        return Err(SdkError::NotRedeemable {
            what: "not a ticket -- expected the `iskt1_` string an operator sent, or a bare \
                   `tkt1_` secret",
        });
    };
    if !isekai_p2p::agent::ticket_is_for(&transfer, configured) {
        return Err(SdkError::AnotherProxy {
            named: transfer.proxy,
            configured: configured.to_owned(),
        });
    }
    Ok(transfer.ticket)
}

/// Whether this answer says the cached client is of no further use.
///
/// The two that do, for the reasons [`Sdk::call`] gives: a request that did not
/// get out may have poisoned the channel under it, and a refused token is one
/// this handle can replace. Everything else — a `403`, a `404`, a malformed
/// body — is an answer about the *request*, and throwing the client away over
/// it would turn one refusal into a new tunnel per call.
fn spent(error: &ProxyError) -> bool {
    matches!(error, ProxyError::Transport(_)) || token_refused(error)
}

/// Whether a connect failed because the proxy refused the Endpoint Token.
///
/// Only the proxy arm can: a relay leg that did not come up was never shown a
/// token, and an unusable answer came back over one that was accepted.
fn session_token_refused(error: &SessionError) -> bool {
    matches!(error, SessionError::Proxy { answer, .. } if token_refused(answer))
}

/// Whether the proxy refused the Endpoint Token itself.
///
/// By status: the control plane answers `401` when the token is missing,
/// expired or not accepted, and a cached one being past its use is the only
/// case of the three this handle can do something about on its own.
fn token_refused(error: &ProxyError) -> bool {
    matches!(error, ProxyError::Problem { status: 401, .. })
}

/// How long a token this handle just issued can be relied on.
///
/// [`renew_delay`](isekai_p2p::config::renew_delay) answers the renewal loop's
/// question and keeps a floor under its answer — `RENEW_MIN`, so that a loop
/// cannot busy-spin — and that floor is not an answer to *this* question. A
/// `token_ttl` the caller set low, or one a server clamped, can expire inside
/// it; so the token's own lifetime is the ceiling here, and the margin only
/// ever makes the window shorter.
fn good_for(expires_in: i64) -> Duration {
    let lifetime = Duration::from_secs(expires_in.max(0) as u64);
    isekai_p2p::config::renew_delay(Some(expires_in)).min(lifetime)
}

/// Why a control-plane call did not answer (D15 = B).
///
/// **Two layers, neither folded into the other.** A call needs an Endpoint
/// Token before it can be made, and that is a different failure with a
/// different remedy: `Token` carries [`TokenError`], whose credential arm says
/// "get another credential", and `Proxy` carries what the proxy itself said.
/// Folding the first into [`ProxyError::Transport`] would put it back where
/// D14 found it — read as a network failure to wait out.
///
/// **Read it with [`SdkError::outcome`]**, which answers in the same [`Outcome`]
/// vocabulary for both: the arms say which layer failed, and the outcome says
/// what to do about it.
///
/// **It adds no words of its own**, and so adds no line to the cause chain
/// either — see its `Error::source`.
#[derive(Debug)]
#[non_exhaustive]
pub enum SdkError {
    /// No Endpoint Token, so the call was never made.
    Token(TokenError),
    /// The proxy refused the call, or could not be reached.
    #[non_exhaustive]
    Proxy {
        /// What the proxy said.
        source: ProxyError,
        /// How the route this came from reads its answers — stated beside the
        /// route itself, in [`reading`].
        reading: &'static Reading,
    },
    /// The Identity API refused the call, or could not be reached.
    ///
    /// The inventory routes (§3.2) are authenticated as the person rather than
    /// as the Endpoint, so they answer with [`IdentityError`] and not with the
    /// proxy's error.
    #[non_exhaustive]
    Identity {
        /// What Identity said.
        source: IdentityError,
        /// How the route this came from reads its answers — stated beside the
        /// route, in `isekai_p2p::endpoints::reading` and its siblings.
        reading: &'static Reading,
    },
    /// The string handed to [`Sdk::redeem`] is not something that is redeemed.
    ///
    /// **Nothing was sent.** An Enrollment Key is the case worth having a name
    /// for: it is a real secret with its own prefix that enrols an Endpoint
    /// rather than being redeemed, so "invalid string" would leave a caller
    /// unable to tell "you pasted the wrong kind of secret" from "you pasted
    /// rubbish" — and the first has somewhere to go (enrolment), the second
    /// does not.
    ///
    /// The input is deliberately not echoed. A failed paste is exactly the
    /// moment somebody copies a line into a bug report, and the thing that
    /// failed may still be live;
    /// [`redact_secrets`](isekai_p2p::agent::redact_secrets) is there for a
    /// caller that has to show it.
    #[non_exhaustive]
    NotRedeemable {
        /// What it is instead, in the words a person would use.
        what: &'static str,
    },
    /// The ticket names a proxy this handle is not configured for.
    ///
    /// **Nothing was sent, and the address is not taken from the ticket.**
    /// Redeeming sends this Endpoint's token to whichever proxy is used, so a
    /// transfer link naming another deployment is refused rather than
    /// followed: a caller that trusts it opens a handle on that proxy itself,
    /// which is also where the Grant it makes will live.
    #[non_exhaustive]
    AnotherProxy {
        /// The authority the ticket was issued against.
        named: String,
        /// The authority this handle is configured for.
        configured: String,
    },
    /// A pairing QR named its owner's Endpoint, and the proxy paired this
    /// Endpoint with another (Proxy spec §8.6.6).
    ///
    /// **The proxy answered for somebody else.** Nothing should be recorded
    /// or connected to. The Grant it made stays — only its owner may revoke
    /// one (§8.8.3) — and reaches the Endpoint that is not the one meant.
    #[non_exhaustive]
    PairedWithAnother {
        /// The Endpoint the QR named.
        scanned: String,
        /// The Endpoint the proxy paired with.
        answered: String,
    },
    /// The session did not come up — either side.
    ///
    /// Read through [`SessionError::outcome`]: its arms say whether the control
    /// plane refused, whether the answer was unusable, or whether the relay leg
    /// did not stand up — three things a caller does different things about.
    /// `Malformed` is the initiating side's alone, and so is `Relay` **as it
    /// reaches this arm**: a listener's leg is bound by
    /// [`listener::run`], which answers the command that asked
    /// rather than this handle, so a bind-leg failure arrives as a
    /// [`SessionError`] on that reply channel and never through here. The
    /// reason used to be that `ListenerSession::bind` answered
    /// `anyhow::Result`; it has not since the relay-leg typing, and the reply
    /// channels carry the same type now (§3.28).
    Session(SessionError),
    /// A relay certificate could not be issued.
    ///
    /// Read through [`CertificateError::outcome`]: its arms say whether the
    /// proxy refused, whether what came back disagreed with what was asked
    /// for, or whether this host could not do its half -- and the last of
    /// those never reached the proxy at all.
    Certificate(CertificateError),
    /// The call did not answer inside the deadline this handle applies.
    ///
    /// **Only [`Sdk::redeem`] produces this today**, because its deadline is the
    /// one [`Deadlines`] has a measured number for. Nothing below this crate has
    /// a request timeout, so an issuer or inventory call that hangs hangs until
    /// the caller's own `timeout` ends it (D16 = A).
    #[non_exhaustive]
    Deadline {
        /// How long it was given.
        waited: Duration,
    },
    /// The configuration holds no credential this call could present.
    ///
    /// **Not every credential can speak for a person.** The inventory routes
    /// are authenticated with an Auth0 access token; an Endpoint enrolled with
    /// an Enrollment Key has none, and a token source that cannot refresh has
    /// stopped having one. Nothing was sent either way.
    #[non_exhaustive]
    Credential {
        /// What could not be produced.
        explain: &'static str,
        /// Why, when there was a source to ask and it answered with a reason.
        ///
        /// **Words and not a type.** The two credential seams are traits that
        /// answer with `anyhow::Error` (D4 = A), and this crate does not name
        /// `anyhow` in its surface — that is the dependency D10 and D12 spent
        /// their time removing. So the chain is formatted in when the failure
        /// is built, the way `Outcome::of_proxy` formats a transport cause into
        /// its `explain` and for the same reason.
        said: Option<String>,
    },
}

impl SdkError {
    /// What the caller can do about it.
    pub fn outcome(&self) -> Outcome {
        match self {
            SdkError::Token(error) => error.outcome(),
            SdkError::Session(error) => error.outcome(),
            SdkError::Certificate(error) => error.outcome(),
            SdkError::Proxy { source, reading } => Outcome::of_proxy(source, reading),
            // **With the membership sentence, when there is one.** Identity
            // tells an expired guest membership from a revoked one and from a
            // permission a guest will never have, and the words for all three
            // are `isekai-p2p`'s; `of_identity` builds `explain` from the
            // server's answer alone. This is the same gap the review of D14
            // found one layer down, closed the same way.
            SdkError::Identity { source, reading } => {
                let outcome = Outcome::of_identity(source, reading);
                match isekai_p2p::config::membership_advice(source) {
                    Some(advice) => outcome.with_context(advice),
                    None => outcome,
                }
            }
            // **`Rejected` and not `Refused`** for both of these: no rule was
            // consulted and no state moved — the fix is a different string, or
            // a handle on the proxy the ticket names. That is `Reading`'s
            // `fixable` side, which is where D11 asked for them.
            SdkError::NotRedeemable { what } => Outcome::Rejected {
                explain: format!("that is {what}, and nothing was sent"),
            },
            SdkError::Deadline { waited } => {
                Outcome::Unreachable(Unreachable::Deadline { waited: *waited })
            }
            SdkError::AnotherProxy { named, configured } => Outcome::Rejected {
                explain: format!(
                    "this ticket is for {named}, but this handle is configured for \
                     {configured}; nothing was sent"
                ),
            },
            // **Refused, not rejected**: the request stood up and the proxy
            // answered it, wrongly. Sending the code again asks the same
            // proxy the same question.
            SdkError::PairedWithAnother { .. } => Outcome::Refused {
                explain: self.to_string(),
            },
            // **A new credential is what this needs**, which is what the arm
            // means whether the source refused, failed, or was never the kind
            // that could answer: all three are answered by signing in, or by
            // handing this handle a configuration that can.
            SdkError::Credential { explain, said } => Outcome::Reauthenticate {
                explain: match said {
                    Some(said) => format!("{explain}: {said}"),
                    None => (*explain).to_owned(),
                },
            },
        }
    }

    fn proxy(source: ProxyError, reading: &'static Reading) -> Self {
        SdkError::Proxy { source, reading }
    }

    fn identity(source: IdentityError, reading: &'static Reading) -> Self {
        SdkError::Identity { source, reading }
    }
}

impl From<TokenError> for SdkError {
    fn from(error: TokenError) -> Self {
        SdkError::Token(error)
    }
}

impl From<CertificateError> for SdkError {
    fn from(error: CertificateError) -> Self {
        SdkError::Certificate(error)
    }
}

impl From<SessionError> for SdkError {
    fn from(error: SessionError) -> Self {
        SdkError::Session(error)
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SdkError::Token(error) => write!(f, "{error}"),
            SdkError::Session(error) => write!(f, "{error}"),
            SdkError::Certificate(error) => write!(f, "{error}"),
            SdkError::Proxy { source, .. } => write!(f, "{source}"),
            SdkError::Identity { source, .. } => write!(f, "{source}"),
            // **The reason is printed here or nowhere.** This arm has no
            // typed source — `said` is words, because the credential seams
            // answer with `anyhow::Error` and this surface does not name it —
            // so leaving it out of `Display` would drop the cause for every
            // caller that logs `{e}` or wraps this in `anyhow` and prints
            // `{e:#}`. `TokenError::Credential` keeps its cause as a `source`;
            // this is how the same failure keeps the same fidelity one layer
            // up.
            SdkError::Credential { explain, said } => match said {
                Some(said) => write!(f, "{explain}: {said}"),
                None => write!(f, "{explain}"),
            },
            SdkError::NotRedeemable { what } => {
                write!(f, "that is {what}, and nothing was sent")
            }
            SdkError::Deadline { waited } => write!(f, "no answer within {waited:?}"),
            SdkError::AnotherProxy { named, configured } => write!(
                f,
                "this ticket is for {named}, but this handle is configured for {configured}; \
                 nothing was sent"
            ),
            SdkError::PairedWithAnother { scanned, answered } => write!(
                f,
                "{}",
                isekai_p2p::agent::PairedWithAnother {
                    scanned: scanned.clone(),
                    answered: answered.clone()
                }
            ),
        }
    }
}

impl std::error::Error for SdkError {
    /// **Transparent, by hand.** This type says which layer failed, which its
    /// arms already say, and adds no sentence of its own — so it must not add a
    /// line to the chain either, or `{:#}` through `anyhow` would print the
    /// same words twice (`IdentityError::Transport` does exactly that, as
    /// #386 measured). `#[error(transparent)]` cannot express it: that needs a
    /// variant with exactly one field, and the proxy arm also carries its
    /// route's reading.
    ///
    /// **How far the chain reaches is the arm's own business.** `TokenError`
    /// links its cause, so a report walks into the Identity answer and the
    /// transport failure under it. `ProxyError::Transport` does not — it holds
    /// an `anyhow::Error` that is not marked a source — so for that arm the
    /// chain stops at the proxy's own sentence, and the cause is in
    /// [`SdkError::outcome`], which `Outcome::of_proxy` fills in with the whole
    /// chain on purpose.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SdkError::Token(error) => error.source(),
            SdkError::Session(error) => error.source(),
            SdkError::Certificate(error) => error.source(),
            SdkError::Proxy { source, .. } => source.source(),
            SdkError::Identity { source, .. } => source.source(),
            // **Nothing typed underneath.** The credential arm's reason is
            // already words (see its `said`), because the source traits answer
            // with `anyhow::Error` and this surface does not name it; the two
            // refusals below never reached a server at all.
            SdkError::Credential { .. }
            | SdkError::NotRedeemable { .. }
            | SdkError::AnotherProxy { .. }
            | SdkError::PairedWithAnother { .. }
            | SdkError::Deadline { .. } => None,
        }
    }
}

/// What a redemption turned out to be.
///
/// One call takes the string a person was given — scanned, pasted or typed —
/// and the arm says which of the three kinds it was. A caller that already
/// knows can still reach `grants()`, `tickets()` and `provisioning_keys()`
/// directly; this is for the one that does not (D11 = A).
#[derive(Debug)]
#[non_exhaustive]
pub enum Redeemed {
    /// A pairing code: the Grant it made.
    Paired(Grant),
    /// A Ticket, bare or as a transfer link.
    Ticket(RedeemedTicket),
    /// A Provisioning Key.
    ProvisioningKey(RedeemedProvisioningKey),
}

/// Everyone this Endpoint has let in (spec §8.8).
///
/// **The facade is the only name for these** (D10 = A): the two on
/// `ListenerSession` are plumbing for a running listener and answer with
/// `anyhow::Result`, and a second public name with a different reading is what
/// `p2p_sdk_surface_from_portal.md` §4.3 warned about.
///
/// **By value, and `Copy`.** The group is one reference, and a method taking
/// `&self` would make every future borrow the temporary the group is — so
/// `let pending = sdk.grants().list();` would not compile, and neither would a
/// fan-out like `ids.iter().map(|id| sdk.provisioning_keys().redemptions(id))`.
#[derive(Debug, Clone, Copy)]
pub struct Grants<'a>(&'a Sdk);

impl Grants<'_> {
    /// Let one Endpoint reach this one over one protocol.
    ///
    /// **An upsert**: a pair that already has a grant for this protocol gets
    /// the existing id back, and [`Made`] says which happened — which matters
    /// to a caller keeping a ledger, since adopting somebody else's grant means
    /// revoking it later.
    ///
    /// `expires_in` omitted means it stands until revoked, which is the usual
    /// case.
    pub async fn create(
        self,
        allowed_endpoint: &str,
        protocol: &str,
        expires_in: Option<u64>,
        label: Option<&str>,
    ) -> Result<(Grant, Made), SdkError> {
        self.0
            .call(&reading::GRANT_CREATE, |proxy| async move {
                proxy
                    .create_grant(allowed_endpoint, protocol, expires_in, label)
                    .await
            })
            .await
    }

    /// Everyone this Endpoint has let in, including grants it did not make.
    pub async fn list(self) -> Result<Vec<Grant>, SdkError> {
        self.0
            .call(&reading::GRANT_LIST, |proxy| async move {
                proxy.list_grants().await
            })
            .await
    }

    /// Stop letting one Endpoint in.
    ///
    /// **It takes effect on the peer's next connect**; a connection already
    /// established stays up, so a caller that has to cut something off now has
    /// to end the session as well.
    ///
    /// **A grant that was already gone arrives as an `Err` whose
    /// [`SdkError::outcome`] is [`Outcome::AlreadyGone`]** — one that lapsed on
    /// its own TTL is not there to delete, and that is the ending the caller
    /// asked for. **So `?` propagates it**: this is the first method on the
    /// facade where that arm is reachable, and a caller who wants "gone counts
    /// as done" has to `match` rather than `?`, as `Outcome::AlreadyGone`'s own
    /// documentation warns.
    ///
    /// It is read from the problem document's slug — the specific one — and not
    /// from the status, because a `404` with no problem+json body is also what a
    /// wrong base path answers (D5); see [`reading::GRANT_REVOKE`].
    pub async fn revoke(self, grant_id: &str) -> Result<(), SdkError> {
        self.0
            .call(&reading::GRANT_REVOKE, |proxy| async move {
                proxy.revoke_grant(grant_id).await
            })
            .await
    }
}

/// The Tickets this Endpoint has handed out (spec §8.12).
///
/// `Copy` and taken by value, for the reason [`Grants`] gives.
#[derive(Debug, Clone, Copy)]
pub struct Tickets<'a>(&'a Sdk);

impl Tickets<'_> {
    /// Issue a Ticket for one protocol.
    ///
    /// **Several may be live for the same protocol**, unlike a pairing code —
    /// so three CI jobs can each have their own. [`TicketBounds`] is where the
    /// two lifetimes are written down: they are different quantities, and the
    /// Grant's is not capped by the Ticket's.
    pub async fn create(
        self,
        protocol: &str,
        bounds: TicketBounds,
        label: Option<&str>,
    ) -> Result<Ticket, SdkError> {
        self.0
            .call(&reading::TICKET_CREATE, |proxy| async move {
                proxy.create_ticket(protocol, bounds, label).await
            })
            .await
    }

    /// The Tickets this Endpoint has issued, spent ones included.
    pub async fn list(self) -> Result<Vec<TicketRecord>, SdkError> {
        self.0
            .call(&reading::TICKET_LIST, |proxy| async move {
                proxy.list_tickets().await
            })
            .await
    }

    /// Stop a Ticket being redeemed.
    ///
    /// **A Grant already made from it is not withdrawn** — tearing up the paper
    /// does not remove whoever already walked in; [`Grants::revoke`] is for
    /// that.
    ///
    /// **An id that was never there is a success, not an
    /// [`Outcome::AlreadyGone`]**: this route answers `204` either way, "since
    /// the state the caller wanted is the state there is" (§8.12.6). So there
    /// is no absence for a caller to handle here, which is not true of the
    /// other two revokes.
    pub async fn revoke(self, ticket_id: &str) -> Result<(), SdkError> {
        self.0
            .call(&reading::TICKET_REVOKE, |proxy| async move {
                proxy.revoke_ticket(ticket_id).await
            })
            .await
    }
}

/// The Provisioning Keys this Endpoint has issued (spec §8.13).
///
/// `Copy` and taken by value, for the reason [`Grants`] gives.
#[derive(Debug, Clone, Copy)]
pub struct ProvisioningKeys<'a>(&'a Sdk);

impl ProvisioningKeys<'_> {
    /// Issue a Provisioning Key.
    ///
    /// [`ProvisioningBounds`] carries the ceilings a key is issued under and
    /// [`ProvisioningBinding`] the workload identity it is tied to, when it is
    /// tied to one — which is what makes a key usable in a public repository's
    /// CI.
    pub async fn create(
        self,
        protocol: &str,
        bounds: ProvisioningBounds,
        binding: Option<&ProvisioningBinding>,
        label: Option<&str>,
    ) -> Result<ProvisioningKey, SdkError> {
        self.0
            .call(&reading::KEY_CREATE, |proxy| async move {
                proxy
                    .create_provisioning_key(protocol, bounds, binding, label)
                    .await
            })
            .await
    }

    /// The keys this Endpoint has issued, with how many Grants each is holding
    /// against its ceiling.
    pub async fn list(self) -> Result<Vec<ProvisioningKeyRecord>, SdkError> {
        self.0
            .call(&reading::KEY_LIST, |proxy| async move {
                proxy.list_provisioning_keys().await
            })
            .await
    }

    /// Who came in on one key.
    ///
    /// **Outlives the key**: revoking or expiring one does not erase this, and
    /// a key is stopped because of a leak or somebody leaving — the moment the
    /// answer matters most.
    pub async fn redemptions(self, key_id: &str) -> Result<Vec<ProvisioningRedemption>, SdkError> {
        self.0
            .call(&reading::KEY_REDEMPTIONS, |proxy| async move {
                proxy.provisioning_redemptions(key_id).await
            })
            .await
    }

    /// Stop a key, **and close the door it opened**.
    ///
    /// This deletes the Grants the key made, which is the opposite of what
    /// revoking a Ticket does: the owner does not know who came in without
    /// asking, so stopping the key has to mean stopping them — otherwise there
    /// is a door nobody can shut for up to `grant_ttl`. Established
    /// connections are not torn down, but nothing new is authorized, and
    /// [`ProvisioningKeys::redemptions`] still answers afterwards.
    ///
    /// **An id that was never there is reported as a failure.** Nothing has
    /// been observed about what this route answers for one, and reading absence
    /// into an answer that did not state it would report a revocation that may
    /// not have happened — on the one revoke where believing it costs the most
    /// (D5, [`reading::KEY_REVOKE`]).
    pub async fn revoke(self, key_id: &str) -> Result<(), SdkError> {
        self.0
            .call(&reading::KEY_REVOKE, |proxy| async move {
                proxy.revoke_provisioning_key(key_id).await
            })
            .await
    }
}

/// Drain the process's msquic registration and close it.
///
/// `true` if it drained within `timeout`, **and closing only happens then**:
/// on timeout it logs that live handles remain, skips `RegistrationClose` and
/// leaks the registration on purpose, so nothing below can block an exit
/// (`isekai-p2p-core/src/transport.rs:500`). So `false` does not mean "closed
/// anyway" — it means the stack is still live, and a caller that has to be
/// certain nothing is running should not return from `main` normally on it.
///
/// The caller that owns the process calls this on the way out, after the last
/// [`Sdk`] is done with (`p2p_sdk_api_review.md` §5.2).
pub async fn shutdown(timeout: Duration) -> bool {
    isekai_p2p::agent::shutdown_msquic(timeout).await
}

/// Drain the process's msquic registration **without** closing it.
///
/// For the path that leaves the process without running destructors: the
/// registration is deliberately leaked whether the drain succeeded or not, so
/// nothing below can block an exit. `true` if it drained within `timeout`.
/// Prefer [`shutdown`] where the process carries on — the difference between
/// the two is only whether a *successful* drain is followed by
/// `RegistrationClose`.
pub async fn drain(timeout: Duration) -> bool {
    isekai_p2p::agent::drain_msquic(timeout).await
}

/// The Endpoints this account owns (spec §8.6, §8.7).
///
/// **Authenticated as the person, not as the Endpoint** — these are the
/// account's own records, so they take an Auth0 access token and answer with
/// [`IdentityError`]. A handle whose credential is an Enrollment Key cannot
/// reach them; [`SdkError::Credential`] says so without sending anything.
///
/// `Copy` and taken by value, for the reason [`Grants`] gives.
#[derive(Debug, Clone, Copy)]
pub struct Endpoints<'a>(&'a Sdk);

impl Endpoints<'_> {
    /// The Endpoints this account owns, a page at a time.
    ///
    /// `status` filters (§8.6) and `cursor` continues a previous answer; both
    /// omitted is the first page of everything.
    pub async fn list(
        self,
        status: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<EndpointList, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::endpoints::list(&self.0.identity(), &token, status, cursor)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::endpoints::reading::LIST))
    }

    /// One Endpoint's record.
    pub async fn get(self, endpoint_id: &str) -> Result<EndpointDetail, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::endpoints::get(&self.0.identity(), &token, endpoint_id)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::endpoints::reading::GET))
    }

    /// Retire an Endpoint.
    ///
    /// **This cannot be undone**, and the keypair cannot register again: one
    /// key is one Endpoint, so a device that comes back needs a new key. The
    /// reason is typed because it lands in an audit log somebody reads during
    /// an incident.
    pub async fn revoke(
        self,
        endpoint_id: &str,
        reason: RevokeReason,
        note: Option<&str>,
    ) -> Result<Revoked, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::endpoints::revoke(&self.0.identity(), &token, endpoint_id, reason, note)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::endpoints::reading::REVOKE))
    }
}

/// The Enrollment Keys this account has issued (spec §8.8).
///
/// Authenticated as the person, like [`Endpoints`]. `Copy` and taken by value,
/// for the reason [`Grants`] gives.
#[derive(Debug, Clone, Copy)]
pub struct EnrollmentKeys<'a>(&'a Sdk);

impl EnrollmentKeys<'_> {
    /// Issue a key.
    ///
    /// **The secret comes back once and never again** (§8.8.2), so whatever is
    /// going to hold it has to take it from this answer.
    ///
    /// A guest is refused this route by name rather than by permission
    /// (`guest_membership.md` §3 D7); the refusal arrives as an ordinary
    /// `insufficient-permission`, and [`SdkError::outcome`] attaches the
    /// sentence that says what it was about.
    pub async fn issue(self, request: &NewEnrollmentKey) -> Result<IssuedEnrollmentKey, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::enrollment::issue(&self.0.identity(), &token, request)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::enrollment::reading::ISSUE))
    }

    /// This caller's keys, newest first.
    pub async fn list(self) -> Result<Vec<EnrollmentKeyRecord>, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::enrollment::list(&self.0.identity(), &token)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::enrollment::reading::LIST))
    }

    /// What one key has enrolled.
    pub async fn enrollments(self, key_id: &str) -> Result<Vec<EnrollmentRecord>, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::enrollment::enrollments(&self.0.identity(), &token, key_id)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::enrollment::reading::ENROLLMENTS))
    }

    /// Stop a key, and say what became of what it grew.
    ///
    /// The answer carries [`RevokeEffects`]: which Endpoints it had enrolled,
    /// and which of those are still up for the owner to deal with.
    pub async fn revoke(self, key_id: &str) -> Result<RevokedEnrollmentKey, SdkError> {
        let token = self.0.person().await?;
        isekai_p2p::enrollment::revoke(&self.0.identity(), &token, key_id)
            .await
            .map_err(|e| SdkError::identity(e, &isekai_p2p::enrollment::reading::REVOKE))
    }
}

/// A listener being stood up (§3.5).
pub struct Listening<'a> {
    sdk: &'a Sdk,
    forward_to: SocketAddr,
    ttl: Option<u64>,
    options: RelayOptions,
}

impl Listening<'_> {
    /// How long the listener's registration lasts, in seconds.
    ///
    /// Omitted takes the proxy's default.
    ///
    /// **Registered once and never refreshed.** This said the session renews
    /// it while it runs, which is not so: `create_peer_listener` is called at
    /// [`Listening::session`] and nowhere else, and the proxy offers no
    /// renewal route for a peer listener (`POST`, `GET`, `DELETE`, §8.3). So
    /// this is a deadline, not an interval -- a session that outlives it has a
    /// registration that has lapsed, and one that *ends* without
    /// [`ListenerSession::close`] leaves a live-looking registration behind
    /// until it does.
    ///
    /// Which is why a paired peer can find several listeners on one Endpoint:
    /// one per run that did not close. They are told apart by `expires_at` and
    /// nothing else, since with one `ttl` for all of them the latest is the
    /// most recently registered.
    pub fn ttl(mut self, seconds: u64) -> Self {
        self.ttl = Some(seconds);
        self
    }

    /// Open the bind leg on this msquic registration.
    ///
    /// The field an application usually needs, and the reason it has its own
    /// setter — see [`Connecting::registration`], which says what reaching for
    /// the whole bundle costs.
    pub fn registration(mut self, registration: Arc<isekai_p2p::agent::Registration>) -> Self {
        self.options.registration = Some(registration);
        self
    }

    /// How the relay bind leg is opened.
    ///
    /// **Replaces the whole set**, `unconnected: true` included — the same
    /// footgun [`Connecting::relay_options`] documents.
    pub fn relay_options(mut self, options: RelayOptions) -> Self {
        self.options = options;
        self
    }

    /// Stand the listener up.
    ///
    /// **No deadline is applied** (D16 = A). The two numbers [`Deadlines`]
    /// carries are a redemption and a connect, both measured by the FFIs from
    /// how long a person will wait; standing a listener up is a third quantity
    /// nobody has measured, and inventing one here is what that decision set
    /// out to avoid. A caller that needs one wraps this call.
    ///
    /// **The listener mints its own token, and keeps its own control-plane
    /// connection.** Both are the shape rather than an oversight, and the first
    /// one is a correction: lending this handle's cached token looked like a
    /// saved round trip, but the cache hands one out with as little as a
    /// minute of life left, while a listener's renewal starts by *sleeping* —
    /// for the interval that is safe when a lifetime is unknown. A listener
    /// stood up on the tail of a cached token would have carried an expired one
    /// for minutes, and `bind` — the call that admits a viewer — would have
    /// answered `401` through all of it.
    ///
    /// A freshly minted token comes with its lifetime, which the session's
    /// renewal then uses. That is one Identity round trip per *listener*, not
    /// per call, and it is the one the correctness depends on. The connection
    /// is the listener's own because it holds it for the session's life —
    /// `bind`, `issue_capability`, `poll_signaling` and the renewal all run on
    /// it — where a connect borrows one for a moment.
    pub async fn session(self) -> Result<ListenerSession, SdkError> {
        Ok(ListenerSession::create_with_options(
            self.sdk.config(),
            self.forward_to,
            self.ttl,
            self.options,
        )
        .await?)
    }
}

/// A connect being set up (§3.5).
///
/// **The setters are the six variants' differences**, and nothing more: a
/// caller that needs none of them writes `sdk.connect(peer).session().await?`.
pub struct Connecting<'a> {
    sdk: &'a Sdk,
    listener_id: String,
    candidates: Vec<Candidate>,
    local_bind: SocketAddr,
    options: RelayOptions,
}

impl Connecting<'_> {
    /// Addresses the peer may reach this Endpoint on directly.
    ///
    /// Empty — the default — is relay-only: the session comes up over the relay
    /// leg and a direct path is formed later if one validates.
    pub fn candidates(mut self, candidates: Vec<Candidate>) -> Self {
        self.candidates = candidates;
        self
    }

    /// Where to open the relay connect leg from.
    pub fn bind(mut self, local: SocketAddr) -> Self {
        self.local_bind = local;
        self
    }

    /// Open the leg on this msquic registration.
    ///
    /// **The one field an application usually needs**, and the reason it has a
    /// setter of its own: binding lookup is per-registration, so a video
    /// connection that has to share a binding with the leg must be on the same
    /// one. Everything else about the leg is left as it was — in particular
    /// `unconnected: true`, which migration depends on and which
    /// `RelayOptions`' derived `Default` does *not* set. A caller that reached
    /// for [`Connecting::relay_options`] with `..Default::default()` would
    /// quietly lose migration; this is the path that cannot.
    pub fn registration(mut self, registration: Arc<isekai_p2p::agent::Registration>) -> Self {
        self.options.registration = Some(registration);
        self
    }

    /// How the relay connect leg is opened.
    ///
    /// **Replaces the whole set**, including the `unconnected: true` this would
    /// otherwise pass — and `RelayOptions`' derived `Default` leaves that
    /// `false`, which makes migration impossible with nothing to see. Use
    /// [`Connecting::registration`] for the usual case; reach for this only to
    /// say something about the leg that has no setter of its own, and say
    /// `unconnected` too.
    pub fn relay_options(mut self, options: RelayOptions) -> Self {
        self.options = options;
        self
    }

    /// Stand the session up.
    ///
    /// **On a Grant**, which is the standing authorization a pairing or a
    /// redemption left behind; a hand-carried capability is
    /// `InitiatorSession::connect_with_options`, which stays on
    /// `isekai-p2p` because a capability is spent on one connect and is not
    /// something this handle holds.
    ///
    /// **Bounded by [`Deadlines::connect`]**, the FFIs' measured sixty seconds
    /// — nothing below has a request timeout, and the relay leg's readiness is
    /// awaited without one (`bind.rs`), so a relay that accepts the stream and
    /// never answers would otherwise hold this call open for as long as the
    /// process lives.
    ///
    /// **Over the client this handle already holds**, so a connect opens
    /// neither a second control-plane connection nor a second token. A `401` on
    /// a cached token is retried once with a fresh one, for the reason every
    /// other call on this handle does it: the caller cannot mint this handle's
    /// token, so
    /// reporting "get another credential" for one that is fine would be this
    /// cache's bookkeeping leaking out as advice.
    pub async fn session(self) -> Result<InitiatorSession, SdkError> {
        let within = self.sdk.deadlines.connect;
        isekai_p2p::with_deadline(within, self.standing_up())
            .await
            .unwrap_or_else(|isekai_p2p::Waited(waited)| Err(SdkError::Deadline { waited }))
    }

    /// [`Connecting::session`] without its deadline.
    async fn standing_up(self) -> Result<InitiatorSession, SdkError> {
        let (proxy, minted) = self.sdk.control(&reading::PEER_CONNECT).await?;
        let error = match self.stand_up(&proxy).await {
            Ok(session) => return Ok(session),
            Err(error) => error,
        };
        // The same two rules `Sdk::call` applies, against the same cache: a
        // refused token is one this handle can replace, and a client whose
        // request did not get out may be finished for good.
        let worth_retrying = minted == Minted::No && session_token_refused(&error);
        self.sdk.forget_if_spent_by_session(&error);
        if !worth_retrying {
            return Err(SdkError::Session(error));
        }
        let (proxy, _) = self.sdk.control(&reading::PEER_CONNECT).await?;
        self.stand_up(&proxy).await.map_err(|again| {
            self.sdk.forget_if_spent_by_session(&again);
            SdkError::Session(again)
        })
    }

    /// One attempt, over a client the handle holds.
    async fn stand_up(
        &self,
        proxy: &isekai_p2p::agent::ProxyClient<isekai_p2p::agent::MasqueH3Transport>,
    ) -> Result<InitiatorSession, SessionError> {
        InitiatorSession::connect_with_grant_over(
            self.sdk.config(),
            proxy,
            &self.listener_id,
            &self.candidates,
            self.local_bind,
            self.options.clone(),
        )
        .await
    }
}

/// What a relay's round trip came to.
///
/// **Three outcomes, because the layer below treats them differently.**
/// `RelayRttSample`'s own documentation is explicit: `rtt_ms: None` means
/// measured and unreachable, leaving the entry out means not measured, and
/// "getting this wrong is how a relay that has gone dark keeps being chosen" —
/// an unreachable relay is dropped from a session's candidates, an unmeasured
/// one simply does not rank. `portal-client` prints the same three verdicts for
/// the same reason. Folding them into one `Option` would have handed a caller
/// trying to explain a slow connection a dead relay and a far one that looked
/// alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayRtt {
    /// It answered, in this many milliseconds.
    Measured(u32),
    /// It was measured and did not answer.
    Unreachable,
    /// It was not measured: the collection's budget ran out before its turn,
    /// which says nothing about the relay.
    NotMeasured,
}

impl RelayRtt {
    /// The round trip, for a caller that only ranks by it.
    ///
    /// `None` for both of the other two — which is the flattening this type
    /// exists to make deliberate rather than accidental.
    pub fn millis(self) -> Option<u32> {
        match self {
            RelayRtt::Measured(ms) => Some(ms),
            RelayRtt::Unreachable | RelayRtt::NotMeasured => None,
        }
    }
}

/// One relay, and what it cost to reach.
///
/// **A summary, not the measuring vocabulary.** `RelayCandidate` and
/// `RelayRttSample` arrive separately and are joined by `dp_id`, which is the
/// join every caller was writing; a caller that wants the parts — or the
/// families each relay answers on, which costs two more dials per relay — goes
/// to `isekai_p2p::relay_rtt` for them (§3.6 leaves those below).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayView {
    /// The data-plane id the proxy names it by.
    pub dp_id: String,
    /// Where it is, as the proxy gave it.
    pub base_url: String,
    /// What reaching it came to.
    pub rtt: RelayRtt,
}

/// Which listeners this Endpoint can do something with.
///
/// **Two listings, one route.** `GET /v1/peer/listeners` answers what may be
/// connected to; the same route with `scope=owned` answers what may be
/// enrolled on. They are apart here because being in the second is **not**
/// permission to connect — pairing or enrolling is what produces the grant
/// that is (spec §8.10) — and a caller that read one for the other would offer
/// a connection that cannot be made.
///
/// `Copy` and taken by value, for the reason [`Grants`] gives.
#[derive(Debug, Clone, Copy)]
pub struct Listeners<'a>(&'a Sdk);

impl Listeners<'_> {
    /// The listeners this Endpoint may connect to now.
    ///
    /// **Empty is an answer, not a failure**: the authorizations this Endpoint
    /// holds point at Endpoints that have nothing listening at the moment. A
    /// paired client that finds nothing here waits and asks again rather than
    /// re-pairing.
    ///
    /// The `listener_id` of an entry is what [`Sdk::connect`] takes;
    /// `owner_endpoint` is the device it belongs to, which survives a restart
    /// where the listener id does not.
    pub async fn reachable(self) -> Result<Vec<ReachableListener>, SdkError> {
        self.0
            .call(&reading::LISTENER_LIST, |proxy| async move {
                proxy.list_reachable_listeners().await
            })
            .await
    }

    /// The listeners of this account's **own** Endpoints that accept
    /// self-enrolment.
    ///
    /// **Not permission to connect.** Appearing here says an Endpoint of this
    /// account is listening and will take an enrolment; the grant that lets
    /// traffic through is what enrolling produces (spec §8.10).
    pub async fn enrollable(self) -> Result<Vec<ReachableListener>, SdkError> {
        self.0
            .call(&reading::LISTENER_LIST, |proxy| async move {
                proxy.list_enrollable_listeners().await
            })
            .await
    }
}

/// Questions about the network, asked before trusting it with a session.
///
/// `Copy` and taken by value, for the reason [`Grants`] gives.
#[derive(Debug, Clone, Copy)]
pub struct Inspect<'a>(&'a Sdk);

impl Inspect<'_> {
    /// Which relays this proxy would choose between, and what each costs.
    ///
    /// **Three answers, not two** — the distinction `portal-client` prints two
    /// different sentences for, and a `Vec` alone would lose:
    ///
    /// - `None` — this proxy does not choose relays by proximity. An operator
    ///   explaining a slow connection needs to know this cannot be the cause.
    /// - `Some([])` — no registered relays. Not a failure: the control plane's
    ///   own data path is the only one there is, and nothing is being chosen
    ///   between.
    /// - `Some(views)` — one entry per relay the proxy named, each saying what
    ///   reaching it came to. An entry whose [`RelayRtt`] is `NotMeasured` is
    ///   one the collection's budget did not reach, which is not the same as a
    ///   relay that did not answer.
    ///
    /// **It reports nothing back.** A diagnostic that quietly replaced the
    /// stored measurements would make looking at the system change it.
    ///
    /// Bounded by the probe's budget — both halves of the call, see
    /// [`Inspect::relays_with`], which is also where that budget is chosen.
    pub async fn relays(self) -> Result<Option<Vec<RelayView>>, SdkError> {
        self.relays_with(ProbeOptions::default()).await
    }

    /// [`Inspect::relays`] with the probe's own numbers chosen.
    ///
    /// **`budget` bounds the whole call, not just the measuring.** The read
    /// that asks which relays there are has no timeout of its own — the
    /// control-plane transport has none, so an unanswered read is bounded only
    /// by QUIC's 30-second idle timeout — and a budget that did not cover it
    /// would not be the promise it looks like. Half of it goes to the read and
    /// half to the probes, which is what `relay_rtt::measure_for_connect` does
    /// with the same pair of calls; an elapse on the read is
    /// [`SdkError::Deadline`].
    ///
    /// **`probes` is raised to at least one.** With zero, the measuring times
    /// nothing and reports every relay as unreachable — a verdict about the
    /// relays that came from the options rather than from the network, which is
    /// the one answer this call must not invent. The other two numbers are
    /// taken as given: a `per_relay` too short to finish a handshake is a
    /// *measurement* that found nothing, which is what `Unreachable` means.
    pub async fn relays_with(
        self,
        options: ProbeOptions,
    ) -> Result<Option<Vec<RelayView>>, SdkError> {
        let options = at_least_one_probe(options);
        let listing = isekai_p2p::with_deadline(
            options.budget / 2,
            self.0.call(&reading::RELAY_LIST, |proxy| async move {
                proxy.list_relays().await
            }),
        )
        .await;
        let Some(candidates) = listing
            .unwrap_or_else(|isekai_p2p::Waited(waited)| Err(SdkError::Deadline { waited }))?
        else {
            return Ok(None);
        };
        // Nothing to choose between, and nothing to say about it. `measure`
        // would answer the same way — it returns early on an empty list — so
        // this is for the reader, not for the clock.
        if candidates.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let samples = isekai_p2p::relay_rtt::measure(&candidates, &options).await;
        Ok(Some(joined(&candidates, &samples)))
    }
}

/// The same options, with `probes` raised to at least one.
///
/// **Zero probes does not mean "do not measure", it means "invent".**
/// `relay_rtt` runs its warm-up, times nothing, finds no best, and reports the
/// relay as unreachable — a verdict about the network that came out of the
/// options. The other two numbers are left as given: a `per_relay` too short
/// to finish a handshake produces a measurement that found nothing, which is
/// what `Unreachable` says.
fn at_least_one_probe(options: ProbeOptions) -> ProbeOptions {
    ProbeOptions {
        probes: options.probes.max(1),
        ..options
    }
}

/// The proxy's relays, each with the round trip that was measured for it.
///
/// **Joined by `dp_id`, not by position.** `measure` answers about the relays
/// it reached: one that did not answer has no sample at all, which is a `None`
/// against that relay rather than a gap in the list — and a sample for an id
/// the proxy did not name belongs to nothing this call is reporting on. The
/// order is the proxy's, because that is the order an operator reads.
fn joined(
    candidates: &[isekai_p2p::agent::RelayCandidate],
    samples: &[isekai_p2p::agent::RelayRttSample],
) -> Vec<RelayView> {
    let measured: std::collections::HashMap<&str, Option<u32>> = samples
        .iter()
        .map(|sample| (sample.dp_id.as_str(), sample.rtt_ms))
        .collect();
    candidates
        .iter()
        .map(|candidate| RelayView {
            dp_id: candidate.dp_id.clone(),
            base_url: candidate.base_url.clone(),
            // **The sample's two states and its absence are three answers**,
            // not two: a relay with no sample was never measured, which says
            // nothing about it, while one measured and silent is unreachable.
            rtt: match measured.get(candidate.dp_id.as_str()) {
                Some(Some(ms)) => RelayRtt::Measured(*ms),
                Some(None) => RelayRtt::Unreachable,
                None => RelayRtt::NotMeasured,
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal with no problem document.
    ///
    /// Which is all most of these readings need — but not
    /// [`reading::GRANT_REVOKE`], which sanctions two slugs, and where a
    /// bodiless answer is exactly the case worth checking.
    fn problem(status: u16) -> ProxyError {
        ProxyError::Problem {
            status,
            problem: None,
            retry_after: None,
        }
    }

    /// **The failure carries the route it came from**, and with the revokes
    /// written (D5) that now changes the answer: the same "no such thing" slug
    /// is "already gone" on the grant delete, which names its absence, and
    /// nothing in particular on the Ticket revoke, which never reports absence
    /// at all. A caller branching on the outcome gets the right answer for each
    /// without having to know which route it called.
    #[test]
    fn the_failure_carries_the_route_it_came_from() {
        let slug = Problem {
            type_uri: "https://link.example/problems/grant-not-found".to_owned(),
            title: String::new(),
            status: 404,
            detail: None,
        };
        let answer = |reading| {
            SdkError::proxy(
                ProxyError::Problem {
                    status: 404,
                    problem: Some(slug.clone()),
                    retry_after: None,
                },
                reading,
            )
            .outcome()
        };
        assert!(matches!(
            answer(&reading::GRANT_REVOKE),
            Outcome::AlreadyGone { .. }
        ));
        assert!(!matches!(
            answer(&reading::TICKET_REVOKE),
            Outcome::AlreadyGone { .. }
        ));

        // **And a bodiless `404` stays a failure on the route that does read a
        // slug.** `Reading::gone_kinds` argues why: an intermediary's page, a
        // wrong base path or a proxy built without the route all arrive as a
        // `404` with no problem document, and reading that as absence would
        // report a revocation that never happened.
        let bodiless = SdkError::proxy(problem(404), &reading::GRANT_REVOKE);
        assert!(
            !matches!(bodiless.outcome(), Outcome::AlreadyGone { .. }),
            "{:?}",
            bodiless.outcome()
        );
        // **And the route that names a key still does not read its `404` as
        // absence.** `KEY_REDEMPTIONS`'s documentation spends a paragraph on
        // why — it would tell a caller "that key is not here" for a deployment
        // that cannot answer at all — so the assertion stays here: without it,
        // flipping that one field to `Missing::Vanished` passes the suite.
        let named = SdkError::proxy(problem(404), &reading::KEY_REDEMPTIONS);
        assert!(
            !matches!(named.outcome(), Outcome::Vanished { .. }),
            "{:?}",
            named.outcome()
        );

        // **Not compared by address.** Equal `const` values may share one
        // static, so a pointer tells a caller nothing about which route an
        // answer came from — what the carried reading is for is reading the
        // answer, which is what the assertions above check.
    }

    /// **A listing's `404` is the route missing, not the listener.**
    /// `listeners()` answers "what may this Endpoint reach", and the answer to
    /// "nothing" is an empty list — so there is no absence for a `404` to
    /// stand for, and reading one as `AlreadyGone`/`Vanished` would tell a
    /// caller a device had gone away when the truth is that the proxy could
    /// not answer at all.
    #[test]
    fn a_listing_of_listeners_reads_a_404_as_a_failure() {
        let refused = SdkError::proxy(problem(404), &reading::LISTENER_LIST);
        let outcome = refused.outcome();
        assert!(
            !matches!(
                outcome,
                Outcome::AlreadyGone { .. } | Outcome::Vanished { .. }
            ),
            "{outcome:?}",
        );
    }

    /// **The types an answer carries have to be nameable** (§3.2's rule, and
    /// the hole §3.23 found in four places). This compiles only while they
    /// are: `ReachableListener` is what the listings answer with,
    /// `TicketListener` is what a redemption carries, and `CancellationToken`
    /// is what a session's `ended()` hands over.
    #[test]
    fn what_the_answers_carry_can_be_named_from_here() {
        let reachable = ReachableListener {
            listener_id: "lsn_1".to_owned(),
            owner_endpoint: "ep:1".to_owned(),
            protocol: "isekai-portal-v1".to_owned(),
            metadata: None,
            expires_at: "2026-01-01T00:00:00Z".to_owned(),
        };
        assert_eq!(reachable.listener_id, "lsn_1");

        let carried: Vec<TicketListener> = Vec::new();
        assert!(carried.is_empty());

        // Held, not just awaited -- which is the thing that needed the name.
        let ended: CancellationToken = CancellationToken::new();
        assert!(!ended.is_cancelled());
        ended.cancel();
        assert!(ended.is_cancelled());
    }

    /// **Two answers end the cached client's usefulness, and only two.** A
    /// request that never got out may have left the channel under it poisoned
    /// for good — tower's `Buffer` hands every later request a clone of the
    /// first `poll_ready` error — and a refused token is one this handle can
    /// replace. A `403` is an answer about the request, and dropping the
    /// tunnel over it would build a new one for every refusal.
    #[test]
    fn only_a_dead_channel_or_a_refused_token_spends_the_client() {
        assert!(spent(&ProxyError::Transport(anyhow::anyhow!(
            "connection refused"
        ))));
        assert!(spent(&problem(401)));
        assert!(!spent(&problem(403)));
        assert!(!spent(&problem(404)));
        assert!(!spent(&problem(429)));
    }

    /// **The renewal margin's floor is not an answer to "is this token still
    /// good".** `renew_delay` keeps `RENEW_MIN` under its answer so a renewal
    /// loop cannot busy-spin; a `token_ttl` the caller set low — or one a
    /// server clamped — would otherwise be treated as fresh for thirty seconds
    /// after it had expired, and every call in that window would take a `401`.
    #[test]
    fn a_short_lived_token_is_never_called_fresh_past_its_end() {
        assert_eq!(good_for(300), Duration::from_secs(240));
        assert_eq!(good_for(10), Duration::from_secs(10));
        assert_eq!(good_for(0), Duration::ZERO);
        assert_eq!(good_for(-5), Duration::ZERO);
    }

    /// **An Enrollment Key is refused by name, and nothing is sent.** It is a
    /// real secret with its own prefix that enrols an Endpoint rather than
    /// being redeemed, so "invalid string" would leave a caller unable to tell
    /// a wrong-kind paste from rubbish — and only one of those has somewhere to
    /// go. The test reaches no network: if the check were dropped, this would
    /// try to pair with the key as if it were a code.
    #[tokio::test]
    async fn an_enrollment_key_is_refused_by_name() {
        let sdk = Sdk::open(config());
        let error = sdk
            .redeem("enr1_SECRET", None)
            .await
            .expect_err("an Enrollment Key is not redeemed");
        let SdkError::NotRedeemable { what } = &error else {
            panic!("the not-redeemable arm, not {error:?}");
        };
        assert!(what.contains("Enrollment Key"), "{what}");
        assert!(what.contains("enrols"), "{what}");
        assert!(matches!(error.outcome(), Outcome::Rejected { .. }));
        // **And the secret is not in the message.** A failed paste is when a
        // line gets copied into a bug report, and the thing that failed may
        // still be live.
        assert!(!error.to_string().contains("SECRET"), "{error}");
    }

    /// **A redemption refused before anything is sent is still counted**, the
    /// way `PeerDirectory::pair` counts one: the usage counters cannot tell the
    /// two doors apart, and should not have to.
    #[tokio::test]
    async fn a_refused_redemption_is_counted() {
        use isekai_stats::labels::Outcome as Label;
        let before = isekai_stats::pairing().redeem_failed.get(Label::Rejected);
        let sdk = Sdk::open(config());
        sdk.redeem("enr1_SECRET", None).await.expect_err("refused");
        let after = isekai_stats::pairing().redeem_failed.get(Label::Rejected);
        if isekai_stats::ENABLED {
            assert!(after > before, "{before} -> {after}");
        } else {
            assert_eq!(after, 0);
        }
    }

    /// **A relay that did not answer is a `None` against that relay**, not a
    /// gap in the list and not a failure of the call — which is the whole
    /// reason the summary joins by id instead of by position. A sample for an
    /// id the proxy did not name belongs to nothing being reported on, and the
    /// order stays the proxy's, because that is the order an operator reads.
    #[test]
    fn the_summary_joins_relays_to_their_round_trips_by_id() {
        let candidates = ["near", "silent", "far"].map(|dp_id| isekai_p2p::agent::RelayCandidate {
            dp_id: dp_id.to_owned(),
            base_url: format!("https://{dp_id}.example:6443"),
            spki_sha256: Vec::new(),
        });
        let samples =
            [("far", Some(90)), ("near", Some(4)), ("gone", Some(1))].map(|(dp_id, rtt_ms)| {
                isekai_p2p::agent::RelayRttSample {
                    dp_id: dp_id.to_owned(),
                    rtt_ms,
                }
            });

        let views = joined(&candidates, &samples);
        assert_eq!(
            views.iter().map(|v| v.dp_id.as_str()).collect::<Vec<_>>(),
            ["near", "silent", "far"],
            "the proxy's order"
        );
        assert_eq!(views[0].rtt, RelayRtt::Measured(4));
        // **Not measured, which is not "did not answer".** No sample at all
        // means the collection's budget never reached it.
        assert_eq!(views[1].rtt, RelayRtt::NotMeasured);
        assert_eq!(views[2].rtt, RelayRtt::Measured(90));
        assert_eq!(views[0].base_url, "https://near.example:6443");
        // And the flattening a caller that only ranks by latency wants is one
        // call away, deliberately rather than by accident.
        assert_eq!(views[0].rtt.millis(), Some(4));
        assert_eq!(views[1].rtt.millis(), None);
    }

    /// **Measured-and-silent is not the same answer as never-measured**, and
    /// the layer below says why: an unreachable relay is dropped from a
    /// session's candidates while an unmeasured one simply does not rank, and
    /// "getting this wrong is how a relay that has gone dark keeps being
    /// chosen". A sample carrying no number is the first of those.
    #[test]
    fn a_sample_without_a_round_trip_is_unreachable_not_unmeasured() {
        let candidates = [isekai_p2p::agent::RelayCandidate {
            dp_id: "one".to_owned(),
            base_url: "https://one.example:6443".to_owned(),
            spki_sha256: Vec::new(),
        }];
        let samples = [isekai_p2p::agent::RelayRttSample {
            dp_id: "one".to_owned(),
            rtt_ms: None,
        }];
        assert_eq!(joined(&candidates, &samples)[0].rtt, RelayRtt::Unreachable);
        // Both still flatten to "no number" for a caller that ranks.
        assert_eq!(joined(&candidates, &samples)[0].rtt.millis(), None);
        assert_eq!(joined(&candidates, &[])[0].rtt, RelayRtt::NotMeasured);
    }

    /// **The defaults are the tested path's**, not invented here: loopback for
    /// the leg (it goes to the relay through the MASQUE tunnel, which is the
    /// bind `portal-core` uses), relay-only candidates, and
    /// `unconnected: true` — the one `RelayOptions` field that migration
    /// depends on, because the direct path is opened from this leg's binding.
    #[test]
    fn a_connect_starts_from_the_tested_defaults() {
        let sdk = Sdk::open(config());
        let connecting = sdk.connect("peer-listener-1");
        assert_eq!(connecting.listener_id, "peer-listener-1");
        assert!(connecting.candidates.is_empty(), "relay-only by default");
        assert_eq!(connecting.local_bind, SocketAddr::from(([127, 0, 0, 1], 0)));
        assert!(connecting.options.unconnected, "migration needs it");
        assert!(connecting.options.registration.is_none());
        assert!(connecting.options.datapath_hook.is_none());
    }

    /// And each setter replaces exactly its own value.
    #[test]
    fn each_connect_setter_changes_one_thing() {
        let sdk = Sdk::open(config());
        let bound: SocketAddr = "192.0.2.7:4000".parse().expect("an address");
        let connecting = sdk
            .connect("peer-listener-1")
            .bind(bound)
            .candidates(vec![Candidate {
                r#type: CandidateType::Host,
                address: "192.0.2.7".to_owned(),
                port: 4000,
            }]);
        assert_eq!(connecting.local_bind, bound);
        assert_eq!(connecting.candidates.len(), 1);
        // Untouched by the two setters above.
        assert!(connecting.options.unconnected);
    }

    /// **A listener starts from the same defaults as a connect**, including the
    /// one `RelayOptions` field migration depends on — which
    /// `RelayOptions`' derived `Default` leaves false.
    #[test]
    fn a_listener_starts_from_the_tested_defaults() {
        let sdk = Sdk::open(config());
        let forward_to: SocketAddr = "127.0.0.1:8554".parse().expect("an address");
        let listening = sdk.listen(forward_to).ttl(600);
        assert_eq!(listening.forward_to, forward_to);
        assert_eq!(listening.ttl, Some(600));
        assert!(listening.options.unconnected, "migration needs it");
        assert!(listening.options.registration.is_none());
    }

    /// **The connect deadline is applied.** `Deadlines::connect` documents
    /// itself as "reaching a peer, from the first request to a path that
    /// carries traffic" and carries the FFIs' measured sixty seconds; nothing
    /// below has a request timeout and the relay leg's readiness is awaited
    /// without one, so a field that was read by nothing would have been a
    /// promise this crate did not keep.
    #[tokio::test]
    async fn a_connect_is_bounded_by_the_handles_deadline() {
        let sdk =
            Sdk::open(config()).with_deadlines(Deadlines::default().with_connect(Duration::ZERO));
        // `InitiatorSession` is not `Debug`, so the success side is matched
        // rather than unwrapped.
        let error = match sdk.connect("peer-listener-1").session().await {
            Err(error) => error,
            Ok(_) => panic!("no answer can have arrived in no time"),
        };
        assert!(
            matches!(error, SdkError::Deadline { .. }),
            "the deadline arm, not {error:?}"
        );
    }

    /// **Only the proxy's answer says anything about the cached client.** A
    /// relay leg that did not come up was never shown the token, and an answer
    /// with no relay edge came back over a client that worked — throwing the
    /// tunnel away over either would rebuild it for nothing.
    #[test]
    fn only_a_proxy_refusal_counts_against_the_cached_client() {
        let refused = |status| SessionError::Proxy {
            answer: ProxyError::Problem {
                status,
                problem: None,
                retry_after: None,
            },
            reading: &reading::PEER_CONNECT,
        };
        assert!(session_token_refused(&refused(401)));
        assert!(!session_token_refused(&refused(403)));
        assert!(!session_token_refused(&SessionError::Malformed {
            explain: "no relay info".to_owned(),
        }));
        assert!(!session_token_refused(&SessionError::Relay {
            attempt: "open the connect leg",
            answer: RelayError::Unreachable {
                explain: "the leg did not come up".to_owned(),
            },
        }));
    }

    /// **A connect failure keeps its own reading.** The three things that can
    /// go wrong — a refusal, an unusable answer, a relay leg that did not come
    /// up — are three different things for a caller to do, and the facade
    /// passes `SessionError`'s verdict through rather than re-deciding it.
    #[test]
    fn a_connect_failure_reads_through_to_the_caller() {
        let refused: SdkError = SessionError::Proxy {
            answer: ProxyError::Problem {
                status: 403,
                problem: None,
                retry_after: None,
            },
            reading: &reading::PEER_CONNECT,
        }
        .into();
        assert!(matches!(refused.outcome(), Outcome::Refused { .. }));

        let token: SdkError = SessionError::Token(TokenError::Credential {
            explain: "could not obtain a current Auth0 token",
            source: anyhow::anyhow!("expired"),
        })
        .into();
        assert!(matches!(token.outcome(), Outcome::Reauthenticate { .. }));
    }

    /// **The budget covers the read, not only the measuring.** The call that
    /// asks which relays there are has no timeout of its own — the
    /// control-plane transport has none — so a budget that did not cover it
    /// would not be the promise it looks like. Zero is the deterministic
    /// version: the read cannot have answered yet.
    #[tokio::test]
    async fn the_probe_budget_bounds_the_listing_too() {
        let sdk = Sdk::open(config());
        let error = sdk
            .inspect()
            .relays_with(ProbeOptions {
                budget: Duration::ZERO,
                ..ProbeOptions::default()
            })
            .await
            .expect_err("no answer in no time");
        assert!(
            matches!(error, SdkError::Deadline { .. }),
            "the deadline arm, not {error:?}"
        );
    }

    /// **Zero probes would have invented a verdict.** The measuring times
    /// nothing, finds no best, and calls every relay unreachable — an answer
    /// about the network that came from the options. Raised to one.
    #[test]
    fn a_zero_probe_count_is_raised_rather_than_obeyed() {
        let asked = ProbeOptions {
            probes: 0,
            ..ProbeOptions::default()
        };
        let (per_relay, budget) = (asked.per_relay, asked.budget);
        let used = at_least_one_probe(asked);
        assert_eq!(used.probes, 1);
        // The other two are the caller's to choose, including badly.
        assert_eq!(used.per_relay, per_relay);
        assert_eq!(used.budget, budget);
        assert_eq!(at_least_one_probe(ProbeOptions::default()).probes, 3);
    }

    /// The group is reachable from a cold handle, like the others.
    #[test]
    fn a_cold_handle_hands_out_the_inspection_group() {
        let sdk = Sdk::open(config());
        let pending = sdk.inspect().relays();
        drop(pending);
    }

    /// **The redeem deadline is applied, which is the one measured number this
    /// crate has.** `Deadlines::redeem` documents itself as covering exactly
    /// this call, so a `with_redeem` that changed nothing would have made both
    /// that doc and D7 = C wrong. Zero is the deterministic version of the
    /// test: the first poll cannot have an answer yet.
    #[tokio::test]
    async fn redeem_is_bounded_by_the_deadline_the_handle_carries() {
        let sdk =
            Sdk::open(config()).with_deadlines(Deadlines::default().with_redeem(Duration::ZERO));
        let error = sdk
            .redeem("abcd-efgh", None)
            .await
            .expect_err("no answer in no time");
        let SdkError::Deadline { waited } = &error else {
            panic!("the deadline arm, not {error:?}");
        };
        assert_eq!(*waited, Duration::ZERO);
        // **The first producer of this arm.** `Unreachable::Deadline`'s own
        // doc said nothing made one yet.
        assert!(matches!(
            error.outcome(),
            Outcome::Unreachable(Unreachable::Deadline { .. })
        ));
    }

    /// **A secret that does not start at byte 0 is still a secret.**
    /// `secret_prefix` asks whether the string *starts* with a prefix and takes
    /// it as written, so a pasted leading space, a trailing newline, and the
    /// transfer link this method advertises all answered "no prefix" — and the
    /// pairing branch would then have POSTed the secret in a `code` field. A
    /// secret that travels on the wrong route has already travelled, which is
    /// why `portal-client` refuses the same shapes by name.
    #[tokio::test]
    async fn a_secret_is_recognised_however_it_was_pasted() {
        let sdk = Sdk::open(config());
        for pasted in [
            " enr1_SECRET",
            "enr1_SECRET\n",
            "\thttps://link.example/x#enr1_SECRET",
        ] {
            let error = sdk
                .redeem(pasted, None)
                .await
                .expect_err("an Enrollment Key, however it arrived");
            let SdkError::NotRedeemable { what } = &error else {
                panic!("{pasted:?} reached {error:?}");
            };
            assert!(what.contains("Enrollment Key"), "{pasted:?}: {what}");
        }
    }

    /// **A pairing QR whose Endpoint ID is cut short is refused, not sent
    /// without it** (Proxy spec §8.6.6). Dropping the ID would turn a QR that
    /// was tampered with into a pairing that trusts the proxy.
    #[tokio::test]
    async fn a_pairing_qr_with_a_cut_short_id_is_not_sent() {
        let sdk = Sdk::open(config());
        for scanned in [
            "isekai://pair?code=ABCD-EFGH&ep=ep:0123",
            "isekai://pair?code=ABCD-EFGH&ep=",
        ] {
            let error = sdk.redeem(scanned, None).await.expect_err("refused");
            let SdkError::NotRedeemable { what } = &error else {
                panic!("{scanned:?} reached {error:?}");
            };
            assert!(what.contains("cut short"), "{scanned:?}: {what}");
        }
    }

    /// **A pairing with somebody else is refused**: retrying asks the same
    /// proxy, so it reads as `Refused`, and the words name both Endpoints.
    #[test]
    fn a_pairing_with_another_endpoint_reads_as_refused() {
        let error = SdkError::PairedWithAnother {
            scanned: "ep:scanned".into(),
            answered: "ep:answered".into(),
        };
        let said = error.to_string();
        assert!(
            said.contains("ep:scanned") && said.contains("ep:answered"),
            "{said}"
        );
        assert!(matches!(error.outcome(), Outcome::Refused { .. }));
    }

    /// **And the link form reaches the ticket route**, which is what the
    /// advertised QR shape is: the secret sits after the `#`, where
    /// `ticket_from_transfer` knows to look and `secret_prefix` does not. The
    /// proof is that the other-proxy check — the one that only the ticket
    /// branch makes — is what answers.
    #[tokio::test]
    async fn a_transfer_link_reaches_the_ticket_route() {
        let link = format!(
            "https://link.example/t#{}",
            isekai_p2p::agent::ticket_transfer("other.example:6443", "tkt1_SECRET")
        );
        let error = Sdk::open(config())
            .redeem(&link, None)
            .await
            .expect_err("that ticket is for another proxy");
        assert!(
            matches!(error, SdkError::AnotherProxy { .. }),
            "a link has to reach the ticket branch, not {error:?}"
        );
    }

    /// **A ticket for another proxy is refused, naming both.** Redeeming sends
    /// this Endpoint's token to whichever proxy is used, so the address is not
    /// taken from the ticket — and the two authorities are what a caller needs
    /// to decide whether to open a handle there instead.
    #[tokio::test]
    async fn a_ticket_for_another_proxy_is_refused_before_the_wire() {
        let elsewhere = isekai_p2p::agent::ticket_transfer("other.example:6443", "tkt1_SECRET");
        let sdk = Sdk::open(config());
        let error = sdk
            .redeem(&elsewhere, None)
            .await
            .expect_err("not this handle's proxy");
        let SdkError::AnotherProxy { named, configured } = &error else {
            panic!("the another-proxy arm, not {error:?}");
        };
        assert_eq!(named, "other.example:6443");
        assert_eq!(configured, "link.example:6443");
        assert!(matches!(error.outcome(), Outcome::Rejected { .. }));
        assert!(!error.to_string().contains("SECRET"), "{error}");
    }

    /// A string wearing the transfer prefix that does not decode is not a
    /// ticket, and says which two shapes are expected.
    #[tokio::test]
    async fn a_transfer_that_does_not_decode_says_what_was_expected() {
        let sdk = Sdk::open(config());
        let error = sdk
            .redeem("iskt1_not-base64!!", None)
            .await
            .expect_err("that is not a ticket");
        let SdkError::NotRedeemable { what } = &error else {
            panic!("the not-redeemable arm, not {error:?}");
        };
        assert!(what.contains("iskt1_"), "{what}");
        assert!(what.contains("tkt1_"), "{what}");
    }

    /// **The host comparison is case-insensitive, and a bare ticket names no
    /// proxy.** Checked on the decision rather than through `redeem`, because
    /// the accepting cases go on to ask the proxy — which is the one thing
    /// these tests cannot do.
    #[test]
    fn a_tickets_proxy_is_compared_the_way_host_names_are() {
        let bare = ticket_to_redeem("tkt1_SECRET", "link.example:6443").expect("a bare ticket");
        assert_eq!(bare, "tkt1_SECRET");

        let shouting = isekai_p2p::agent::ticket_transfer("LINK.EXAMPLE:6443", "tkt1_SECRET");
        let same =
            ticket_to_redeem(&shouting, "link.example:6443").expect("the same host, said louder");
        assert_eq!(same, "tkt1_SECRET");

        let other = isekai_p2p::agent::ticket_transfer("other.example:6443", "tkt1_SECRET");
        assert!(matches!(
            ticket_to_redeem(&other, "link.example:6443"),
            Err(SdkError::AnotherProxy { .. })
        ));
    }

    /// **The question an app with one labelled field asks.** It has to answer
    /// for the shapes `redeem` itself accepts -- a link's secret sits after
    /// the `#`, and padding is a paste -- because a caller that got `None` for
    /// one of those would send a ticket to the pairing route and spend it.
    #[test]
    fn redeems_as_reads_a_secret_the_way_redeem_will() {
        assert_eq!(redeems_as("tkt1_SECRET"), Some(TICKET_PREFIX));
        assert_eq!(redeems_as("  tkt1_SECRET\n"), Some(TICKET_PREFIX));
        assert_eq!(
            redeems_as(&isekai_p2p::agent::ticket_transfer(
                "link.example:6443",
                "tkt1_SECRET"
            )),
            Some(TICKET_TRANSFER_PREFIX),
        );
        assert_eq!(redeems_as("pvk1_SECRET"), Some(PROVISIONING_KEY_PREFIX));
        assert_eq!(redeems_as("enr1_SECRET"), Some(ENROLLMENT_KEY_PREFIX));

        // A pairing code, in the three shapes the FFIs see it: typed, dashed,
        // and scanned. `None` is the pairing branch.
        assert_eq!(redeems_as("abcd1234"), None);
        assert_eq!(redeems_as("abcd-1234"), None);
        assert_eq!(redeems_as("https://link.example/pair#abcd-1234"), None);
        assert_eq!(redeems_as(""), None);
    }

    /// A secret in a link's fragment is what a prefix check of its own gets
    /// wrong: `secret_prefix` reads the string as written, answers `None` for
    /// the whole URL, and the ticket goes to the pairing route and is spent.
    /// Pinned separately from the table above because it is the reason
    /// [`redeems_as`] exists rather than the prefix constants alone.
    #[test]
    fn a_link_carrying_a_ticket_is_not_read_as_a_pairing_code() {
        let transfer = isekai_p2p::agent::ticket_transfer("link.example:6443", "tkt1_SECRET");
        let link = format!("https://link.example/transfer#{transfer}");
        assert_eq!(isekai_p2p::agent::secret_prefix(&link), None);
        assert_eq!(redeems_as(&link), Some(TICKET_TRANSFER_PREFIX));

        assert_eq!(
            redeems_as("https://link.example/claim#pvk1_SECRET"),
            Some(PROVISIONING_KEY_PREFIX),
        );
    }

    /// **A credential that cannot speak for a person stops before the wire.**
    /// The inventory routes are the account's own, and an Endpoint enrolled
    /// with an Enrollment Key has no Auth0 token to present — so this is a
    /// configuration that cannot make the call, reported without sending
    /// anything. The test would reach the network if the check were missing,
    /// which is the other half of what it pins.
    #[tokio::test]
    async fn an_enrolled_credential_cannot_ask_the_account_routes() {
        let sdk = Sdk::open(P2pConfig {
            credential: isekai_p2p::Credential::enrollment("enr1_SECRET"),
            ..config()
        });
        for error in [
            sdk.me().await.expect_err("no person to speak for"),
            sdk.endpoints()
                .list(None, None)
                .await
                .expect_err("no person to speak for"),
            sdk.enrollment_keys()
                .list()
                .await
                .expect_err("no person to speak for"),
        ] {
            let SdkError::Credential { said, .. } = &error else {
                panic!("the credential arm, not {error:?}");
            };
            // Nothing was asked, so there is nothing a source said.
            assert!(said.is_none(), "{said:?}");
            match error.outcome() {
                Outcome::Reauthenticate { explain } => {
                    assert!(explain.contains("Enrollment Key"), "{explain}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// **The membership sentence reaches the verdict**, which `of_identity`
    /// alone would not carry: it builds `explain` from the server's answer, and
    /// "this guest membership has ended -- ask whoever invited you" is
    /// `isekai-p2p`'s. The server's own date has to survive with it, because
    /// that is the whole of what the holder can act on.
    #[test]
    fn a_membership_refusal_arrives_with_its_advice_and_its_date() {
        let error = SdkError::identity(
            IdentityError::Api {
                status: 403,
                body: r#"{"type":"https://identity.example/problems/membership-expired",
                          "detail":"membership expired at 2026-09-01T00:00:00Z"}"#
                    .to_owned(),
                retry_after: None,
            },
            &isekai_p2p::enrollment::reading::ISSUE,
        );
        match error.outcome() {
            Outcome::Refused { explain } => {
                assert!(explain.contains("has ended"), "{explain}");
                assert!(explain.contains("2026-09-01T00:00:00Z"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// **A call can be held before it is awaited**, which is what taking the
    /// group by value buys: with `&self` the future borrowed the temporary the
    /// group is, so this line was `E0716` and so was every `map` over ids.
    #[test]
    fn a_group_call_can_be_held_before_it_is_awaited() {
        let sdk = Sdk::open(config());
        let pending = sdk.grants().list();
        let fanned: Vec<_> = ["k1", "k2"]
            .iter()
            .map(|id| sdk.provisioning_keys().redemptions(id))
            .collect();
        // The inventory groups are the same shape, so they are held the same
        // way.
        let inventory = sdk.endpoints().get("ep:none");
        drop((pending, fanned, inventory));
    }

    /// **The two layers keep their own remedies** (D15 = B). A credential that
    /// cannot be minted asks for another credential; a proxy that refused is a
    /// refusal. Folding the first into `ProxyError::Transport` — the shape A
    /// would have taken — would have made it a network failure to wait out,
    /// which is what D14 had just finished removing one layer down.
    #[test]
    fn the_token_layer_and_the_proxy_layer_read_differently() {
        let refused = SdkError::proxy(problem(403), &reading::GRANT_LIST);
        assert!(matches!(refused.outcome(), Outcome::Refused { .. }));

        // Built the way a caller outside `isekai-p2p` has to: the arm's fields
        // are public, its constructor is not.
        let credential: SdkError = TokenError::Credential {
            explain: "could not obtain a current Auth0 token",
            source: anyhow::anyhow!("the refresh token has expired"),
        }
        .into();
        match credential.outcome() {
            Outcome::Reauthenticate { explain } => {
                assert!(explain.contains("Auth0 token"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// **No layer, no line**: this type adds no words, so a report must not
    /// show the same sentence twice.
    ///
    /// **And for a transport failure the words are in the outcome, not in the
    /// chain.** `ProxyError::Transport` holds an `anyhow::Error` without
    /// marking it a source — unlike `IdentityError::Transport`, which takes one
    /// by `#[from]` — so nothing downstream can walk into it. That is why
    /// `Outcome::of_proxy` formats the whole chain into `explain` itself, and
    /// why a caller that wants to know *which* transport failure this was reads
    /// the outcome rather than the report. Both halves are checked here,
    /// because a reader of `SdkError::source` would otherwise reasonably assume
    /// the chain goes all the way down.
    #[test]
    fn the_report_names_the_cause_once_and_the_outcome_carries_it() {
        let error = SdkError::proxy(
            ProxyError::Transport(anyhow::anyhow!("HTTPS request failed").context("dialling")),
            &reading::GRANT_LIST,
        );
        // The outcome first: the report below takes the error by value.
        let outcome = error.outcome();
        let reported = format!("{:#}", anyhow::Error::from(error));
        assert_eq!(reported.matches("dialling").count(), 1, "{reported}");

        match outcome {
            Outcome::Unreachable(Unreachable::Transport { explain }) => {
                assert!(explain.contains("dialling"), "{explain}");
                assert!(explain.contains("HTTPS request failed"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The groups are reachable from a handle that has opened nothing, because
    /// opening reaches nothing: the first call that needs a token takes one.
    #[test]
    fn a_cold_handle_hands_out_groups_and_holds_no_client() {
        let sdk = Sdk::open(config());
        let _ = (
            sdk.grants(),
            sdk.tickets(),
            sdk.provisioning_keys(),
            // Added with the group, so "handing one out opens nothing" keeps
            // covering every group rather than the three it started with.
            sdk.listeners(),
        );
        assert!(sdk.unexpired().is_none());
    }

    /// **Clones share the control plane.** Two handles of the same session
    /// minting a token each would spend a round trip replacing a token that was
    /// fine, and `close`'s documented contract — what one owns, all own —
    /// would not hold.
    #[test]
    fn a_clone_shares_the_cached_client() {
        let sdk = Sdk::open(config());
        let twin = sdk.clone();
        assert!(Arc::ptr_eq(&sdk.control, &twin.control));
    }

    /// **One margin for the project** (D13 = B). The cache asks
    /// `isekai-p2p` how long a token is good for rather than keeping a second
    /// number beside it; this says so, so that tuning the renewal margin is
    /// visibly tuning this too.
    #[test]
    fn the_cache_leans_on_the_renewal_margin() {
        assert_eq!(
            isekai_p2p::config::renew_delay(Some(300)),
            Duration::from_secs(240),
        );
    }

    /// **The two numbers are the measured ones**, and a test says so because
    /// the only thing that makes them right is where they came from: the FFIs
    /// chose them from how long a person will wait, and nothing below this
    /// crate has an opinion at all.
    #[test]
    fn the_defaults_are_the_two_the_ffis_measured() {
        let deadlines = Deadlines::default();
        assert_eq!(deadlines.redeem, Duration::from_secs(30));
        assert_eq!(deadlines.connect, Duration::from_secs(60));
    }

    /// A handle applies its own deadlines, and `with_deadlines` is how a caller
    /// that knows better says so without passing one to every call.
    #[test]
    fn a_handle_carries_the_deadlines_it_was_given() {
        let config = config();
        let sdk = Sdk::open(config.clone());
        assert_eq!(sdk.deadlines(), Deadlines::default());

        // Built the way a caller outside this crate has to: `Deadlines` is
        // `#[non_exhaustive]`, so there is no struct literal to write.
        let patient = Deadlines::default()
            .with_redeem(Duration::from_secs(5))
            .with_connect(Duration::from_secs(600));
        let sdk = sdk.with_deadlines(patient);
        assert_eq!(sdk.deadlines(), patient);
        assert_eq!(sdk.config().proxy_url, config.proxy_url);
    }

    /// **The setters are the only way in from outside**, so they have to leave
    /// the other field alone — a `with_redeem` that reset `connect` to the
    /// default would be silently wrong for every caller that set both.
    #[test]
    fn a_setter_changes_one_deadline_and_leaves_the_other() {
        let short = Deadlines::default().with_redeem(Duration::from_secs(1));
        assert_eq!(short.redeem, Duration::from_secs(1));
        assert_eq!(short.connect, Deadlines::default().connect);

        let both = short.with_connect(Duration::from_secs(2));
        assert_eq!(both.redeem, Duration::from_secs(1));
        assert_eq!(both.connect, Duration::from_secs(2));
    }

    /// Closing a handle that owns nothing answers `true`, and twice is not an
    /// error — the contract the doc comment states. **And it leaves the cache
    /// empty**, which is what `shutdown` needs: a tunnel still held is a live
    /// msquic handle, and `shutdown_msquic` answers `false` and skips
    /// `RegistrationClose` while one exists.
    #[tokio::test]
    async fn closing_an_idle_handle_answers_true_and_is_idempotent() {
        let sdk = Sdk::open(config());
        assert!(sdk.close(Duration::from_secs(1)).await);
        assert!(sdk.close(Duration::from_secs(1)).await);
        assert!(sdk.unexpired().is_none());
    }

    /// **The handle prints without printing the token.** `P2pConfig` has no
    /// `Debug` precisely because it holds one, so the hand-written impl is the
    /// place that could leak it — and a `{:?}` on a handle is exactly what ends
    /// up in a log line when a configuration is wrong.
    #[test]
    fn the_handle_prints_what_is_safe_and_redacts_the_rest() {
        let printed = format!("{:?}", Sdk::open(config()));

        assert!(printed.contains("link.example:6443"), "{printed}");
        assert!(printed.contains("identity.example:9443"), "{printed}");
        assert!(printed.contains("identity_http3"), "{printed}");
        assert!(printed.contains("narrowing"), "{printed}");
        assert!(printed.contains("deadlines"), "{printed}");
        assert!(
            !printed.contains(THE_TOKEN),
            "the token must not be printable: {printed}",
        );
        assert_eq!(printed.matches("<redacted>").count(), 2, "{printed}");
    }

    const THE_TOKEN: &str = "a-token-that-must-not-be-printed";

    /// **Built through `Credential::auth0`, not by naming the variant.** Two of
    /// its five fields are the registration's own state (`registered`,
    /// `attempted`), which a caller has no business setting — and the fact that
    /// the constructor exists is why §3.1's sketch takes a credential at all.
    fn config() -> P2pConfig {
        P2pConfig {
            identity_url: "https://identity.example:9443".to_owned(),
            identity_http3: false,
            proxy_url: "https://link.example:6443".to_owned(),
            credential: Credential::auth0(THE_TOKEN, None, false),
            protocol: "mjpeg".to_owned(),
            device_name: None,
            token_ttl: None,
            endpoint: EndpointIdentity::generate(),
            narrowing: Narrowing::default(),
        }
    }
}
