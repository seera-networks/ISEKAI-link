//! UniFFI-exported wrapper around the upstream `portal-core`'s pairing +
//! `session::connect` + forward, for the Android app.
//!
//! Rewritten onto phases 6+ of `docs/portal_plan.md` (#150-176, merged
//! upstream while this crate was still on the phase-1 spike): pairing now
//! yields a standing Grant keyed by `(server, client, protocol)` with no
//! listener id in it, so `PortalConfig` no longer carries one and a
//! `portal-server` restart does not invalidate an existing pairing. Moving
//! onto a direct path is automatic via [`portal_core::path::keep_on_the_best_path`],
//! run for the life of the session — there is no more `enable_migration` flag.
//!
//! Deliberately does not depend on `isekai-client-ffi`/`camera-core`, same as
//! before: this mirrors `portal-client/src/main.rs`'s own direct use of
//! `isekai_p2p` and `portal_core`. The `connect()`/session-holds-its-own-runtime
//! shape is unchanged from the phase-1 version, which is the proven way to
//! expose an async Rust session as a synchronous UniFFI call that returns fast
//! and keeps working in the background.

mod usage;
pub use usage::*;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use isekai_sdk::{
    redeems_as, Auth0Config, Auth0TokenSource, Auth0Tokens, Credential, Deadlines,
    EndpointIdentity, Narrowing, P2pConfig, Redeemed, RefreshingAuth0Token, Sdk,
    ENROLLMENT_KEY_PREFIX, PROVISIONING_KEY_PREFIX, TICKET_PREFIX, TICKET_TRANSFER_PREFIX,
};
use portal_core::session::{connect as session_connect, Reach};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

uniffi::setup_scaffolding!();

mod logging;
pub use logging::init_logging;

/// Errors surfaced across the FFI boundary.
///
/// **Flat** (`flat_error`): each variant reaches Kotlin and Swift as its
/// message, the `Display` below. With a field instead, uniffi builds the
/// Kotlin exception's `message` from the field's name, and the apps showed
/// `v1=connect failed: ...` (#518).
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum PortalError {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("pairing failed: {0}")]
    Pair(String),
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    /// `listen_port` is already taken on this phone, by another app or by a
    /// session of ours that has not finished closing. Its own variant, not a
    /// `Connect`, because the fix is on the phone (pick another port, close
    /// the other thing), not anything about the peer.
    #[error("local port {0} is already in use")]
    PortInUse(u16),
    /// The server cannot be held to the key this phone has kept for it: its
    /// key history forked or does not verify, or a server pinned before came
    /// without a statement about its key (`PinRefused`, key continuity P8).
    ///
    /// Its own variant because **trying again does not help**, and the app
    /// must stop rather than redial with backoff forever: it will say so every
    /// time until the server is paired again, which starts its record over.
    #[error("{0}")]
    PairAgain(String),
    /// This app's own key history refused what was asked (two passwords
    /// that differ, one too short, a file already there). Said as it is: the
    /// message is written for the person.
    #[error("{0}")]
    KeyHistory(String),
    /// The usage statistics' files could not be read or written, or they
    /// have not started (`usage_start`).
    #[error("usage statistics: {0}")]
    UsageStats(String),
}

/// Mirrors isekai-client-ffi's `ClientConfig`, with `service` in place of
/// video-specific fields.
///
/// No more `listener_id`: a Grant finds its listener fresh on every connect
/// (that is the whole point of the upstream rewrite this was migrated onto —
/// it is what makes a `portal-server` restart not require re-pairing). No
/// more `enable_migration`/`insecure_skip_verify`: multipath is unconditional
/// now, and `portal_core::session::connect` picks TLS verification itself
/// from what the peer's relay certificate says (`session.rs`'s
/// `open_the_peer_connection`).
#[derive(Clone, uniffi::Record)]
pub struct PortalConfig {
    pub identity_url: String,
    pub proxy_url: String,
    pub protocol: String,
    pub auth0_token: String,
    pub service: String,
    pub expected_endpoint: String,
    pub register: bool,
    /// What this Endpoint is called in the owner's own listing.
    ///
    /// **The app's decision, not the SDK's default** (D6 = A). It was fixed
    /// here as `portal-client-android`, which is a reasonable thing for *this*
    /// app to say and not something a library should decide for every caller:
    /// a person with two phones cannot tell their registrations apart. Empty
    /// keeps the old string, so a caller that does not care need not choose.
    ///
    /// **Read when the Endpoint is created, and never again.** It reaches the
    /// wire only through `register`/`enroll` (`isekai-p2p`'s `config.rs`), and
    /// a second registration of the same keypair answers `409`, which that
    /// module logs as "already registered; issuing instead" and carries on
    /// from. So this names *new* Endpoints: an install that has already paired
    /// keeps the name it registered under until its keypair is replaced.
    /// Changing it is not a rename.
    pub device_name: String,
    /// The protocols to narrow the Endpoint Token to, if any.
    ///
    /// **Empty is the ceiling**, which is what this app had: a token carrying
    /// every protocol its user is entitled to. Naming one — the service this
    /// app actually forwards — keeps a stolen token from reaching the rest
    /// (§3.1 of the identity spec, and `portal-client --agent` does the same
    /// for the same reason).
    ///
    /// The other two axes of a narrowing, `permissions` and `gateways`, are not
    /// here: nothing in this app has a use for them yet, and a record field
    /// cannot be added later without a change that reaches Kotlin and Swift —
    /// which is the trade this chose deliberately (`p2p_sdk_design.md` D6).
    pub protocols: Vec<String>,
}
isekai_sdk::redacted_debug!(
    PortalConfig {
        identity_url,
        proxy_url,
        protocol,
        service,
        expected_endpoint,
        register,
        device_name,
        protocols,
    } redacting { auth0_token }
);

/// Where this app keeps its Endpoint key: a file in its own directory (key
/// continuity P8c), beside its record of the servers, with the key's ID,
/// history, sealed next key and rotation next to it -- the files
/// `portal-client` keeps beside its key.
fn endpoint_key_path() -> Result<std::path::PathBuf, PortalError> {
    isekai_privacy::config_dir()
        .map(|dir| dir.join("portal-endpoint.pem"))
        .map_err(|e| PortalError::InvalidKey(format!("{e:#}")))
}

/// The Endpoint this app is, from its key file -- **never made here**.
///
/// [`open_endpoint`] is the one place a key is made or moved in. Made
/// anywhere else, a moment when the app could not read the key it kept
/// before would make a new Endpoint -- one that pairing would not even
/// register -- and the next start would find the file there and drop the
/// old key.
fn this_endpoint() -> Result<EndpointIdentity, PortalError> {
    let path = endpoint_key_path()?;
    portal_core::endpoint_key::load_endpoint(&path)
        .map_err(|e| PortalError::InvalidKey(format!("this app's Endpoint is not open: {e:#}")))
}

/// Tell the core where this app keeps its settings and which CA bundle to
/// trust. **Call it first, before anything else here** -- on Android, in
/// `Application.onCreate`.
///
/// - `config_home` becomes `XDG_CONFIG_HOME`: Android sets neither it nor
///   `HOME`, so without it `config_dir()` has nowhere to keep the Endpoint
///   key, its history or the record of paired peers.
/// - `ca_bundle` becomes `SSL_CERT_FILE`: quictls was built with a CA path
///   that does not exist on a phone, and this is the bundle the transport
///   hands msquic instead. Empty leaves it as it is.
///
/// **Set here, by the core, rather than with `Os.setenv` in Kotlin** (#513).
/// An arm64 library running under ARM translation on an x86_64 device
/// (`libndk_translation`: the x86_64 emulator images, some Chromebooks) has
/// its own libc and its own environment, and a variable the x86_64 process
/// set does not reach it. Setting it from here puts it in the environment
/// this code reads, whatever ABI it runs as. Idempotent.
#[uniffi::export]
pub fn use_app_paths(config_home: String, ca_bundle: String) {
    if !config_home.is_empty() {
        std::env::set_var("XDG_CONFIG_HOME", &config_home);
    }
    if !ca_bundle.is_empty() {
        std::env::set_var("SSL_CERT_FILE", &ca_bundle);
    }
}

/// What [`open_endpoint`] found.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OpenedEndpoint {
    /// This app's Endpoint ID (`ep:...`), as stored beside its key.
    pub endpoint_id: String,
    /// **The key was made by this call**: a new Endpoint, which has to be
    /// registered with Identity before it can be issued a token.
    pub made: bool,
}

/// Open this app's Endpoint, and answer with its ID (`ep:...`). **Call it at
/// start, before anything else here.**
///
/// The key is a file in the app's own directory (key continuity P8c). Where
/// there is none yet:
///
/// - `legacy_pem` -- the key the app kept before (`endpoint_key.pem`) -- is
///   moved into it, so the app stays the Endpoint it was. **Remove the old
///   copy once this has answered**: after a rotation it is a retired key, and
///   adopting it again would bring back an Endpoint that cannot sign.
/// - with none, a new key is made (ES256): a new Endpoint.
///
/// A key already in the file is the Endpoint, whatever `legacy_pem` says.
#[uniffi::export]
pub fn open_endpoint(legacy_pem: Option<String>) -> Result<OpenedEndpoint, PortalError> {
    // Neither moved in nor there before: this call made the key, and with it
    // a new Endpoint that has yet to be registered.
    let was_there = endpoint_key_path()?.exists();
    let adopting = legacy_pem
        .as_deref()
        .is_some_and(|pem| !pem.trim().is_empty());
    let made = !was_there && !adopting;
    let endpoint = match legacy_pem.filter(|pem| !pem.trim().is_empty()) {
        Some(pem) => portal_core::endpoint_key::adopt_endpoint_key(&endpoint_key_path()?, &pem)
            .map_err(|e| PortalError::InvalidKey(format!("{e:#}")))?,
        None => {
            let path = endpoint_key_path()?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| PortalError::InvalidKey(format!("{}: {e}", dir.display())))?;
            }
            portal_core::endpoint_key::load_or_generate(&path, None)
                .map_err(|e| PortalError::InvalidKey(format!("{e:#}")))?
        }
    };
    Ok(OpenedEndpoint {
        endpoint_id: endpoint.endpoint_id().to_owned(),
        made,
    })
}

/// Forget this app's Endpoint -- its key, ID, key history and sealed next
/// key -- so the next [`open_endpoint`] makes a new one. **Not undoable**:
/// the server has to be paired with again.
#[uniffi::export]
pub fn forget_endpoint() -> Result<(), PortalError> {
    portal_core::endpoint_key::forget_endpoint(&endpoint_key_path()?)
        .map_err(|e| PortalError::InvalidKey(format!("{e:#}")))
}

/// Where this app's own key history stands ([`key_history`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyHistoryView {
    /// There is a key. Without one, nothing else here applies.
    pub keyed: bool,
    /// Where the history stands, in words.
    pub status: String,
    /// **Not issued**: whoever holds the original key can still write this
    /// Endpoint's history. Offer to issue it, with a password.
    pub unissued: bool,
    /// **This Endpoint's history is here**, readable. Offer checking the
    /// password and saving the sealed next key only then: not for a key
    /// rotated to whose history is elsewhere, nor for a history that is not
    /// this Endpoint's (#533).
    pub held: bool,
    /// A carrier refused the history for good. Offer to send it again.
    pub refused: bool,
    /// A rotation under way, in words.
    pub rotation: Option<String>,
    /// What handing the history over just now said, a line per carrier.
    pub said: Vec<String>,
}

impl KeyHistoryView {
    fn unreadable(why: String) -> Self {
        Self {
            keyed: false,
            status: why,
            unissued: false,
            held: false,
            refused: false,
            rotation: None,
            said: Vec::new(),
        }
    }
}

impl From<portal_core::endpoint_key::key_history::View> for KeyHistoryView {
    fn from(view: portal_core::endpoint_key::key_history::View) -> Self {
        Self {
            keyed: view.keyed,
            status: view.status,
            unissued: view.unissued,
            held: view.held,
            refused: view.refused,
            rotation: view.rotation,
            said: view.said,
        }
    }
}

/// Where this app's own key history stands (key continuity P8c) -- **handing
/// it over first** to the Proxy when `config.auth0_token` is filled in and a
/// carrier has not taken it yet. Call it when the screen for it is shown,
/// after issuing, and after a connect: it is how a history issued offline
/// gets sent.
///
/// Blocking; call it off the main thread.
#[uniffi::export]
pub fn key_history(config: PortalConfig) -> KeyHistoryView {
    let path = match endpoint_key_path() {
        Ok(path) => path,
        Err(e) => return KeyHistoryView::unreadable(e.to_string()),
    };
    let cfg = match config.auth0_token.is_empty() {
        true => None,
        false => this_endpoint()
            .ok()
            .map(|endpoint| build_p2p_config(&config, endpoint, false, None)),
    };
    match Runtime::new() {
        Ok(runtime) => runtime
            .block_on(portal_core::endpoint_key::key_history::view(
                &path,
                cfg.as_ref(),
            ))
            .into(),
        Err(e) => KeyHistoryView::unreadable(e.to_string()),
    }
}

/// Issue this app's key history (seq 1), sealing its next key with
/// `password`, typed twice as `again`. **About a second of work on purpose**:
/// call it off the main thread. Nothing is sent; [`key_history`] with a token
/// hands it over.
#[uniffi::export]
pub fn issue_key_history(password: String, again: String) -> Result<(), PortalError> {
    let password = zeroize::Zeroizing::new(password);
    let again = zeroize::Zeroizing::new(again);
    portal_core::endpoint_key::key_history::issue(
        &endpoint_key_path()?,
        password.as_bytes(),
        again.as_bytes(),
    )
    .map_err(PortalError::KeyHistory)
}

/// Whether `password` opens this app's sealed next key, in words -- worth
/// checking before the day it is needed. About a second; off the main thread.
#[uniffi::export]
pub fn check_key_history_password(password: String) -> String {
    let password = zeroize::Zeroizing::new(password);
    match endpoint_key_path() {
        Ok(path) => portal_core::endpoint_key::key_history::check(&path, password.as_bytes()),
        Err(e) => e.to_string(),
    }
}

/// Copy this app's sealed next key to `dest` -- a file the app then hands to
/// the person to keep **off this device** (a share sheet, Files). It opens
/// only with the password, and is what lets the history go on if this device
/// is lost.
#[uniffi::export]
pub fn export_sealed_next_key(dest: String) -> Result<(), PortalError> {
    portal_core::endpoint_key::key_history::export(
        &endpoint_key_path()?,
        std::path::Path::new(&dest),
    )
    .map_err(PortalError::KeyHistory)
}

/// Hand this app's key history to its carriers again, those that refused it
/// included -- for after fixing what a refusal was about. A line per carrier.
/// Blocking; off the main thread.
#[uniffi::export]
pub fn send_key_history_again(config: PortalConfig) -> Vec<String> {
    let found = endpoint_key_path().and_then(|path| Ok((path, this_endpoint()?)));
    let (path, endpoint) = match found {
        Ok(found) => found,
        Err(e) => return vec![e.to_string()],
    };
    let cfg = build_p2p_config(&config, endpoint, false, None);
    match Runtime::new() {
        Ok(runtime) => runtime.block_on(portal_core::endpoint_key::key_history::send_again(
            &path, &cfg,
        )),
        Err(e) => vec![e.to_string()],
    }
}

/// The privacy policy this build carries, for the screen shown before anything
/// else.
///
/// Comes from the core rather than a copy in the app bundle so this app, the
/// camera apps and the CLIs cannot end up asking agreement to slightly
/// different documents. Same shape as `isekai-client-ffi`'s, read straight
/// from `isekai-privacy` rather than through `camera-core`, which this crate
/// does not depend on.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PrivacyPolicy {
    /// What was agreed to. Store it with the answer: agreement to one text is
    /// not agreement to the next, and comparing this is how a revised policy
    /// gets asked again.
    pub version: String,
    /// The canonical, always-current copy of each rendering. The text below is
    /// what is shown and what works with no network; these stay current, and
    /// are per language so the link matches what is on screen.
    pub url_ja: String,
    pub url_en: String,
    pub text_ja: String,
    pub text_en: String,
}

/// The policy to show, and the version to record alongside the answer.
#[uniffi::export]
pub fn privacy_policy() -> PrivacyPolicy {
    PrivacyPolicy {
        version: isekai_privacy::VERSION.to_owned(),
        url_ja: isekai_privacy::URL_JA.to_owned(),
        url_en: isekai_privacy::URL_EN.to_owned(),
        text_ja: isekai_privacy::TEXT_JA.to_owned(),
        text_en: isekai_privacy::TEXT_EN.to_owned(),
    }
}

fn build_p2p_config(
    config: &PortalConfig,
    endpoint: EndpointIdentity,
    register: bool,
    auth0: Option<Arc<dyn Auth0TokenSource>>,
) -> P2pConfig {
    P2pConfig {
        identity_url: config.identity_url.clone(),
        identity_http3: false,
        proxy_url: config.proxy_url.clone(),
        credential: Credential::auth0(config.auth0_token.clone(), auth0, register),
        protocol: config.protocol.clone(),
        device_name: Some(match config.device_name.trim() {
            "" => DEFAULT_DEVICE_NAME.to_owned(),
            named => named.to_owned(),
        }),
        token_ttl: None,
        // From the app's key file, with its stored ID (key continuity P8c).
        endpoint,
        narrowing: Narrowing {
            // **Empty means the ceiling, not "no protocols".** `None` is what
            // asks for everything the user is entitled to, which is what this
            // app had before it could say otherwise.
            protocols: {
                let protocols = protocols_of(config);
                (!protocols.is_empty()).then_some(protocols)
            },
            ..Default::default()
        },
    }
}

/// The protocols this config asks for, as the wire and the check should both
/// read them.
///
/// **Trimmed, and blanks dropped**, the same as `device_name` beside it.
/// Kotlin trims every string it puts in this record, so padding here is a
/// paste rather than a request -- and an untrimmed entry makes
/// [`check_narrowing`] refuse with a message whose two halves look identical
/// on screen. A list of nothing but blanks asks for the ceiling: the other
/// reading is a token carrying a protocol named `""`, which is the "issued
/// `200` and can never connect" case `Narrowing` documents.
fn protocols_of(config: &PortalConfig) -> Vec<String> {
    config
        .protocols
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Where a session is in its life.
///
/// **Four states, not the camera's five.** `isekai-client-ffi`'s
/// `ConnectionState` has `Streaming` between `Connected` and the end, because
/// its connection being up and *video arriving* are different moments. A
/// forward has no such gap: the port is bound or it is not. What it has
/// instead is a distinction the camera's `Closed`/`Failed` pair does not
/// draw — **who ended it** — because that is the question the app's reconnect
/// logic asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SessionState {
    /// Opening the proxy connection and reaching the peer. Reported before
    /// [`connect`] returns, so a caller that wants to show a wait which can
    /// last `APP_CONNECT_DEADLINE` has something to show it from -- the
    /// Android app does not, because the call site it blocks in already
    /// knows.
    Connecting,
    /// The local port is bound and traffic can flow. The detail is the port,
    /// which is also [`PortalSession::local_port`].
    Forwarding,
    /// The app asked for it to end — [`PortalSession::disconnect`], or the
    /// handle going away.
    Closed,
    /// It ended on its own, and the detail says which way: a Grant that was
    /// revoked, or the peer connection going (an idle timeout, a relay leg
    /// the proxy moved elsewhere, a direct path that stalled with no relay
    /// left behind it).
    ///
    /// **This is the one worth having a callback for.** Everything else the
    /// app already knows, because it asked for it.
    Ended,
}

/// One end of one path, as text because an address is for showing.
///
/// The same record `isekai-client-ffi` has, and for the same reason: a phone
/// has no other way to see which route it is on.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PathInfo {
    pub local: String,
    pub remote: String,
}

impl PathInfo {
    fn new((local, remote): (SocketAddr, SocketAddr)) -> Self {
        Self {
            local: local.to_string(),
            remote: remote.to_string(),
        }
    }
}

/// Which route the forward is on, and which ones it could move to.
///
/// **`on_relay` says where the traffic is, not what exists.** A direct path
/// that has validated is held open and kept warm whether or not it is
/// carrying anything, which is what makes moving onto it instant.
///
/// `relay` is `None` for a connection whose relay leg has gone with nothing in
/// its place -- **not the same as being on a direct path**, and the difference
/// is the one `portal_core::path` exists to keep: there is nothing left to
/// fall back to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PathStatus {
    /// The relay path, while it can still be fallen back to.
    pub relay: Option<PathInfo>,
    /// The direct paths this connection has, **including the one carrying
    /// traffic**. More than one is possible, which is why this is a list
    /// where the camera's equivalent is an `Option`.
    ///
    /// Against a peer with no multipath there are no path ids to table, so
    /// the only entry is the one in use -- see `Paths::snapshot`, which is
    /// what keeps this from saying "on a direct path" beside an empty list.
    pub direct: Vec<PathInfo>,
    /// Whether the relay is carrying traffic right now.
    pub on_relay: bool,
}

impl From<portal_core::path::PathSnapshot> for PathStatus {
    fn from(snapshot: portal_core::path::PathSnapshot) -> Self {
        Self {
            relay: snapshot.relay.map(PathInfo::new),
            direct: snapshot.direct.into_iter().map(PathInfo::new).collect(),
            on_relay: snapshot.carrying.is_none(),
        }
    }
}

/// What a session tells the app without being asked.
///
/// **The precedent is `isekai-client-ffi`'s `FrameSink`**, which has passed
/// state, paths, round trips and log lines across this boundary since before
/// this crate had any callback at all (`docs/p2p_sdk_design.md` §4.2). This is
/// the half of it a forward has: `on_frame` is the camera's own, and the rest
/// is here.
///
/// **A terminal state follows `Forwarding`, not `Connecting`.** A [`connect`]
/// that fails before the port is bound — the dial timing out, the proxy
/// refusing, the forward not binding — answers the *caller* with `Err` and
/// reports nothing further: the task that would report an end does not exist
/// until there is something to end. So an observer left in `Connecting` means
/// the call it belongs to returned an error, which its caller has in hand.
///
/// **Called from whichever thread the event happened on.** `Connecting` and
/// `Forwarding` arrive on the thread that called [`connect`], before it
/// returns; the terminal state, the routes and the round trips arrive on
/// workers of the session's own runtime. Do not block in here, and do not
/// assume a main thread.
///
/// **A route can arrive before `connect` returns, too.** The loop that
/// publishes it starts as soon as the forward is bound, which is inside that
/// call -- so a caller that files these against a session it has not been
/// handed yet has to hold the route rather than drop it. There may never be
/// a second one: `on_path` is only called on a change.
#[uniffi::export(callback_interface)]
pub trait SessionObserver: Send + Sync {
    /// A state transition, with the detail that state documents.
    fn on_state(&self, state: SessionState, detail: String);
    /// The route changed: a direct path validated, the traffic moved, or the
    /// relay leg did.
    ///
    /// **Only on a change.** The loop that knows this republishes nothing, so
    /// a session that sits on one path reports once.
    fn on_path(&self, status: PathStatus);
    /// A round trip of the path **carrying traffic**, in milliseconds, about
    /// once every few seconds.
    ///
    /// Not the best path's: a direct path held as backup has a round trip
    /// too, and reporting that would say the forward is faster than it is.
    /// A sample the loop cannot attribute to a path is not reported at all,
    /// so the last number can outlive the certainty behind it — the same
    /// property `isekai-client-ffi`'s `on_rtt` has.
    fn on_rtt(&self, rtt_ms: f64);
}

/// Report to an observer that may not be there.
///
/// `None` is the shape this crate had before the callback existed, and the
/// polling it was built on (`PortalSession::is_closed`) still works — so a
/// caller that has not been updated loses nothing by passing it.
fn tell(observer: &Option<Arc<dyn SessionObserver>>, state: SessionState, detail: String) {
    tracing::info!(?state, %detail, "session state");
    if let Some(observer) = observer {
        observer.on_state(state, detail);
    }
}

/// Whether the narrowing this config asks for can include the protocol it
/// connects on.
///
/// **A list that intersects to nothing is answered `200`.** `Narrowing`'s own
/// documentation says so, and that it "surfaces much later as 'the grant never
/// arrived'" — so a config naming protocols without the one this session uses
/// pairs happily and then fails to connect with nothing pointing back here.
/// Empty is not that case: it asks for the ceiling, which is what this app had.
fn check_narrowing(config: &PortalConfig) -> Result<(), String> {
    let protocols = protocols_of(config);
    let protocol = config.protocol.trim();
    if protocols.is_empty() || protocols.iter().any(|p| p == protocol) {
        return Ok(());
    }
    Err(format!(
        "this config narrows the token to {protocols:?}, which does not include \
         {protocol} -- the protocol this app connects on. Nothing was sent: a narrowing \
         that cannot include the session's own protocol is accepted by the server and \
         then fails later with nothing pointing back at the narrowing.",
    ))
}

/// What the owner's own listing calls the Grant this app redeems.
///
/// **Not `device_name`, which names the *Endpoint*.** The two were the same
/// string before and answer different questions: one is what the person who
/// let this app in sees beside the Grant, the other is how this Endpoint is
/// registered. Only the second is D6's, so this one stays fixed — an app label
/// is this app's to choose, and it has chosen.
const PAIRING_LABEL: &str = "portal-client-android";

/// What this Endpoint is called when the app does not say.
///
/// Kept so that an app that passes an empty `device_name` registers under the
/// name it always did, rather than under none.
const DEFAULT_DEVICE_NAME: &str = "portal-client-android";

/// How long [`pair_with_code`] waits for the whole redemption (an optional
/// Endpoint registration, opening the proxy connection, then the pairing
/// call itself) before giving up.
///
/// **This is the only timeout on the path.** The facade's `Deadlines::redeem`
/// is where it now lives — the number came from here (D7 = C) — and nothing
/// below that races its network I/O against anything: confirmed by reading
/// `issue_endpoint_token`, `PeerDirectory::open`/`pair`, and
/// `isekai-p2p-core`'s `ProxyClient::request_json`/`send` all the way down.
/// So removing it removes the bound, not a redundant one. A code that is
/// merely expired fails fast with a clear rejection over a healthy proxy
/// connection — the actual trigger is the *phone's* own connection to the
/// proxy having gone stale (screen off, backgrounded, a network handoff)
/// while nothing here notices a dead socket rather than a slow one. Same
/// reasoning as `APP_CONNECT_DEADLINE`: this is one synchronous FFI call
/// with no cancel path reachable during the wait, so an unbounded hang means
/// `busy = true` forever with no way out but force-closing the app
/// (isekai-link#184). Sized generously since this can include a full
/// What cross-checking one server's key history with Identity found
/// ([`check_key_histories`]).
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyHistoryCheck {
    /// The server's Endpoint.
    pub endpoint: String,
    /// **Connections to it are refused until it is paired again**: Identity
    /// holds another signed statement for a step of its key history this
    /// phone kept, and that was recorded. What the app has to say, since
    /// nothing else will fix it -- a connect then fails with
    /// [`PortalError::PairAgain`].
    pub pair_again: bool,
    /// What was found, or why Identity could not be asked, in words.
    pub detail: String,
}

/// Cross-check the key history of every server due for it with Identity's
/// copy, and say what was found (key continuity P8b).
///
/// **The daily round, for an app**: `portal-client` keeps it in a process
/// that runs all day, which a phone app has no place for. So the app calls
/// this when it comes to the foreground, and it asks Identity only about
/// servers last checked a day or more ago -- **mostly nothing at all**, and
/// cheap to call often -- and gives up on the rest after a minute. What it
/// settles is kept: a history that moved on, and a fork, which the next
/// connect to that server then refuses. **Every server whose fork is on
/// record is reported on every call**, not only when it is found: a fork is
/// found once, and an app that lost that answer would otherwise never hear of
/// it again.
///
/// Blocking; call it off the main thread. Asks nothing, and answers empty,
/// when this phone keeps no record of its servers. **Only after the privacy
/// policy has been agreed to**, like everything else that reaches the
/// service.
#[uniffi::export]
pub fn check_key_histories(identity_url: String) -> Vec<KeyHistoryCheck> {
    let checked = Runtime::new()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| {
            runtime.block_on(portal_core::session::check_due_key_histories(
                &identity_url,
                false,
            ))
        });
    match checked {
        Ok(outcomes) => outcomes
            .into_iter()
            .map(|found| {
                tracing::info!(endpoint = %found.peer, "key history: {}", found.detail);
                KeyHistoryCheck {
                    endpoint: found.peer,
                    pair_again: found.pair_again,
                    detail: found.detail,
                }
            })
            .collect(),
        Err(e) => {
            tracing::warn!("{e:#}; the servers' key histories are cross-checked next time");
            Vec::new()
        }
    }
}

/// Count a pairing made before this phone kept a record of its servers.
///
/// Until key continuity P8 the app's pairing lived only in its own
/// `paired_endpoint` file, which it hands over as `expected_endpoint`. A
/// server with no record yet is recorded as paired here, once: a record that
/// says "paired" is what keeps a fork on the record, and what lets the server
/// be cross-checked. **Only with no record at all**: `remember_pairing` starts
/// a record over, and one already there -- a pin, a fork -- is not this
/// function's to drop.
fn adopt_earlier_pairing(store: &isekai_sdk::quic::PeerStore, server: &str) {
    if server.is_empty() {
        return;
    }
    let adopted = store.record(server).and_then(|record| match record {
        Some(_) => Ok(false),
        None => store.remember_pairing(server).map(|()| true),
    });
    match adopted {
        Ok(true) => tracing::info!(server, "recorded the app's earlier pairing on this device"),
        Ok(false) => {}
        Err(e) => tracing::warn!(server, "{e:#}; the app's earlier pairing is not recorded"),
    }
}

/// Endpoint registration round trip, not just the pairing call.
const APP_PAIR_DEADLINE: Duration = Duration::from_secs(30);

/// Redeem a pairing code and return `config` updated with the resulting
/// `expected_endpoint` (the server's Endpoint ID). Registers the Endpoint if
/// `config.register` is set — no longer as a step of its own: the credential
/// carries `register`, and the token this redemption needs is issued once
/// with it, so the facade's own cell is what keeps a second attempt (a 409)
/// from happening. The returned config always has `register: false`, since
/// after this call the key is registered either way.
///
/// No `auth0` source here, unlike `connect()` — this is a single call, not a
/// long-lived session with token renewals to keep current, so the fresh
/// token Kotlin already passed in `config.auth0_token` is all it needs.
#[uniffi::export]
pub fn pair_with_code(config: PortalConfig, code: String) -> Result<PortalConfig, PortalError> {
    let runtime = Runtime::new().map_err(|e| PortalError::Runtime(e.to_string()))?;
    let register = config.register;
    check_narrowing(&config).map_err(PortalError::Pair)?;
    // **Refused here, before anything is sent.** `Sdk::redeem` is one door for
    // three kinds of secret, and this field is a pairing code: a `tkt1_` or
    // `pvk1_` pasted into it would be *redeemed* — a single-use Ticket spent
    // and a Grant created, which `Grant`'s own documentation calls out as the
    // cost of getting this wrong — and then thrown away here, because this
    // call can only answer with a pairing. Before the SDK took over the
    // dispatch, such a string was sent as a code and refused with nothing
    // spent; this keeps that.
    //
    // `redeems_as` and not a prefix check of its own: it reads the string the
    // way `redeem` will, `#` and all, so a scanned link carrying a ticket is
    // refused here too rather than slipping past a check that only trimmed.
    if let Some(prefix) = redeems_as(&code) {
        return Err(PortalError::Pair(format!(
            "that is {}, not a pairing code. Nothing was sent.",
            match prefix {
                TICKET_PREFIX | TICKET_TRANSFER_PREFIX => "a ticket",
                PROVISIONING_KEY_PREFIX => "a Provisioning Key",
                ENROLLMENT_KEY_PREFIX => "an Enrollment Key",
                _ => "a secret of another kind",
            }
        )));
    }

    runtime.block_on(async {
        // **One call, and the deadline is the handle's.** `Deadlines::redeem`
        // is this constant -- the facade took the number from here (D7 = C) --
        // so the wait, the elapse and the message for it are the SDK's now
        // instead of a `timeout` wrapped around three calls.
        //
        // The registration is not a separate step either: the credential says
        // `register`, and the token the redemption needs is issued once with
        // it. What the two calls here used to arrange -- register, then build a
        // second config so the pairing would not register again -- is what the
        // credential's own cell does.
        // **The key file is read after every refusal above**, which is what
        // lets them be tested without one.
        let p2p = build_p2p_config(&config, this_endpoint()?, register, None);
        let sdk = Sdk::open(p2p.clone())
            .with_deadlines(Deadlines::default().with_redeem(APP_PAIR_DEADLINE));
        // Whatever the user scanned, pasted or typed: a pairing URI, or the
        // eight characters with or without their dash. `redeem` normalises it.
        let grant = match sdk.redeem(&code, Some(PAIRING_LABEL)).await {
            Ok(Redeemed::Paired(grant)) => grant,
            // Nothing else can come back from a pairing code, and saying so
            // beats a silent `_`: if the facade ever answers something new
            // here, this is where it should stop.
            Ok(other) => {
                return Err(PortalError::Pair(format!(
                    "that redeemed as something other than a pairing: {other:?}"
                )))
            }
            Err(e) => {
                // **Through `anyhow`, because `SdkError` is typed.** `{:#}` is
                // `anyhow::Error`'s flag; on the typed error it prints only the
                // sentence that layer adds, so the status, the problem document
                // and the reason behind a refusal -- the whole of what the phone
                // can show a person -- arrive only this way.
                return Err(PortalError::Pair(format!("{:#}", anyhow::Error::from(e))));
            }
        };

        // **Recorded on this device, and the server's key history fetched
        // from Identity** (key continuity P8), as `portal-client --pair` does:
        // pairing again starts the server's record over, which is the way out
        // of a forked history, and the first connect is held to what is
        // fetched here. Neither stops the pairing, which has happened.
        match portal_core::session::remember_pairing(&p2p, &grant.owner_endpoint).await {
            Ok(Ok(found)) => tracing::info!(server = %grant.owner_endpoint, "key history: {found}"),
            Ok(Err(e)) => tracing::warn!(
                server = %grant.owner_endpoint,
                "{e:#}; the server's key history was not cross-checked with Identity, and \
                 is at the next check"
            ),
            Err(e) => tracing::warn!("{e:#}; the pairing is not recorded on this device"),
        }
        Ok(PortalConfig {
            expected_endpoint: grant.owner_endpoint,
            register: false,
            ..config
        })
    })
}

/// How long [`PortalSession::disconnect`]/`Drop` wait for the session to
/// actually report itself closed before giving up and shutting the runtime
/// down anyway.
///
/// **The sum of what [`Connected::close`] may do in turn**, each of which is
/// bounded: 1s to close the peer connection, 3s to report to the proxy, 5s for
/// the leg to stop, 5s to drain. On a network that works it is milliseconds; on
/// one that has just gone, about three seconds. A bound that runs out inside the
/// report silently reproduces the failure this wait exists to prevent, the relay
/// leg not reported closed. Confirmed live with this at 5s: the server's
/// connection listing never showed the leg go `Unbound` after a disconnect, even
/// minutes later. Running out later than that costs a leaked registration, not
/// a blocked thread.
///
/// `NETWORK_CHANGE_BLAME_MS` in the Android app has to stay longer than this.
///
/// [`Connected::close`]: portal_core::session::Connected::close
const CLOSE_TIMEOUT: Duration = Duration::from_secs(14);

/// How long [`connect`] waits for the peer handshake to complete before
/// giving up.
///
/// **Deliberately much shorter than `isekai_p2p::peer::CONNECT_DEADLINE`
/// (900s).** That duration is sized for a different caller: an operator
/// manually carrying a connection id across to bind the peer's leg by hand,
/// where waiting costs nothing and — per `dial`'s own doc comment — "the
/// caller can stop it at any time by cancelling `shutdown`, which is what
/// the disconnect button does." Neither half of that applies here. This app
/// connects to an already-paired, already-running `portal-server`, with
/// nobody manually bridging anything on the far end; and unlike that other
/// caller, there is no cancel button reachable during the wait at all —
/// `connect` is one synchronous FFI call, and nothing gets back to Kotlin,
/// including the `CancellationToken` this session will eventually hold,
/// until it returns. The full 900s would mean up to fifteen minutes of
/// `busy = true` with no way out but force-closing the app.
///
/// Raced against the dial with `tokio::time::timeout` instead: ordinary
/// reconnects complete in a few seconds, and a minute past that on an
/// already-paired peer means something is actually wrong — the resulting
/// error at least lets the user retry rather than just keep waiting.
const APP_CONNECT_DEADLINE: Duration = Duration::from_secs(60);

/// A live portal tunnel: a local TCP port forwarding to `config.service` on
/// the paired peer, over the real P2P relay + direct-path multipath
/// connection.
///
/// Call [`PortalSession::disconnect`] to tear it down and *wait* for that to
/// actually finish, rather than just dropping the last reference — see
/// `close_and_wait` for why the difference matters here. `Drop` runs the same
/// bounded wait as a safety net for a reference that goes away without an
/// explicit `disconnect()`, but UniFFI frees this object from a cleaner
/// thread, at a time the app does not choose, so `disconnect()` is the one to
/// call from code that knows it is done with the session.
#[derive(uniffi::Object)]
pub struct PortalSession {
    // `None` once closed — `close_and_wait` takes it, so a second call (or
    // `Drop`, after an explicit `disconnect()`) finds nothing left to do
    // rather than waiting twice or shutting the same runtime down twice.
    runtime: Mutex<Option<Runtime>>,
    shutdown: CancellationToken,
    // Flips to `true` once the background task's `connected.close().await`
    // has actually returned — not merely that `shutdown` was cancelled. A
    // `watch` rather than a one-shot `Notify`/oneshot pair because it does
    // not matter whether `close_and_wait` starts watching before or after
    // the flip: `wait_for` returns immediately if it already happened.
    closed: watch::Receiver<bool>,
    local_port: u16,
    forwards: Vec<ServiceForward>,
}

impl PortalSession {
    /// Cancels the forward, waits (bounded) for the background task to
    /// report the underlying session actually closed, and then shuts this
    /// session's runtime down explicitly instead of leaving that to an
    /// implicit drop.
    ///
    /// **Why this cannot just be "cancel and let it drop"**: `Runtime::drop`
    /// does not let a spawned task finish — it aborts whatever is still
    /// running. For a task with nothing left to do that is harmless; for one
    /// still mid-`close()` it is a real bug. `connected.close()` reports the
    /// connection closed to the proxy before returning — abort it early and
    /// the relay leg stays reserved until the proxy's own lease expires it,
    /// unreported. Worse, `Connected` holds the last `Arc<Registration>`
    /// (msquic's own handle), and dropping that without `wait_idle()` ever
    /// having run triggers `RegistrationClose`, a **synchronous,
    /// uninterruptible wait** deep in msquic — exactly what #176 hit on
    /// `portal-server`'s own shutdown path (fixed there by leaking the
    /// registration on an unbounded-wait teardown, since closing it properly
    /// needed a wait that path could not afford). On a phone, that wait would
    /// land on whichever cleaner thread UniFFI happens to free this object
    /// from, at a time nobody chose, and it would recur on every
    /// connect/disconnect cycle.
    ///
    /// Waiting here, bounded, is the fix: give the real close a real chance
    /// to finish and be reported, then reclaim the runtime's threads either
    /// way — `shutdown_timeout` still forcefully cancels stragglers past the
    /// bound, so this cannot hang the caller, only fail to wait the full
    /// story if something is genuinely stuck.
    fn close_and_wait(&self) {
        let Some(runtime) = self.runtime.lock().unwrap().take() else {
            return; // already closed by an earlier call (disconnect(), or Drop)
        };
        self.shutdown.cancel();
        let mut closed = self.closed.clone();
        let finished = runtime.block_on(async {
            tokio::time::timeout(CLOSE_TIMEOUT, closed.wait_for(|done| *done)).await
        });
        if finished.is_err() {
            tracing::warn!(
                "the session did not report closed within {CLOSE_TIMEOUT:?}; \
                 shutting the runtime down anyway",
            );
        }
        runtime.shutdown_timeout(CLOSE_TIMEOUT);
    }
}

#[uniffi::export]
impl PortalSession {
    /// The first forward's port: the only one, for a session from [`connect`].
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Every service this session forwards, with the port it was bound to
    /// (so a `0` asked for reads back as the port picked), in the order asked.
    pub fn forwards(&self) -> Vec<ServiceForward> {
        self.forwards.clone()
    }

    /// Whether the session has already ended on its own — a revoked Grant, or
    /// the peer connection dying (idle timeout, a relay leg the proxy moved
    /// elsewhere, a stalled direct path with no relay to fall back to; see
    /// `connect`'s background task for the two ways this happens). `false`
    /// right up until then, including for a session an explicit
    /// [`Self::disconnect`] is in the middle of tearing down.
    ///
    /// **Nothing in this repository calls this any more**, and it stays
    /// anyway: `observer` is optional, and for a caller that passes `None`
    /// this is the only way to notice an end. The Android app has stopped —
    /// its 4-second tick is a callback now — so the honest status of this
    /// method is "the answer for a caller that is not listening", not
    /// "deprecated".
    pub fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    /// Tears the tunnel down and waits for that to actually finish — see
    /// `close_and_wait` for why. Safe to call more than once, and safe not to
    /// call at all (`Drop` runs the same wait as a safety net), but calling
    /// it explicitly is what lets the app control *when* this potentially
    /// blocking-for-up-to-`CLOSE_TIMEOUT` work happens rather than leaving it
    /// to whenever the last Kotlin reference happens to be collected — call
    /// it from a background dispatcher, the same as `pairWithCode`/`connect`.
    pub fn disconnect(&self) {
        self.close_and_wait();
    }
}

impl Drop for PortalSession {
    fn drop(&mut self) {
        self.close_and_wait();
    }
}

/// Connect on the standing Grant from a prior [`pair_with_code`] (or `None`
/// peer if `config.expected_endpoint` is empty — fine as long as this key is
/// paired with only one server), and forward a local TCP port to
/// `config.service`. Returns once the port is bound, or after
/// [`APP_CONNECT_DEADLINE`] if the peer never answers — not the fifteen
/// minutes `isekai_p2p::peer::dial` itself would otherwise wait, see that
/// constant for why. The forward and the automatic best-path switch keep
/// running in the background for the life of the returned `PortalSession`.
///
/// Never attempts to register the Endpoint — `register` is always `false`
/// here, unconditionally, unlike [`pair_with_code`] which does it once,
/// explicitly, before anything else. So a key that was generated but never
/// registered (the app killed between key generation and a `pair_with_code`
/// call that would have registered it) cannot become registered by calling
/// this instead — same failure mode PR #151's review point 3 named for
/// `camera-server`. Recovering from that stuck state, if it is ever worth
/// building, belongs in `pair_with_code`/the Kotlin layer's own
/// register-intent tracking, not here: this function has no way to tell "a
/// fresh key nobody registered yet" apart from "a key already registered
/// last time," and guessing wrong risks the 409 `pair_with_code` already
/// avoids by registering at most once.
///
/// `listen_port`: the local port to forward from, on 127.0.0.1 only. `0` picks
/// any free port, which is all the app's own chat screen needs since it reads
/// [`PortalSession::local_port`] back. A fixed port is for *other* apps on the
/// phone (Lemonade Mobile, a browser) that are configured once with an address
/// like `http://127.0.0.1:13305` and cannot be told a new one per session. A
/// taken port fails with [`PortalError::PortInUse`] before anything goes on the
/// network, rather than after a whole session has been set up for nothing.
///
/// `observer`: told `Connecting` before this call blocks, `Forwarding` once
/// the port is bound, and then exactly one terminal state — **but only if it
/// got as far as `Forwarding`**, since a failure before that is this call's
/// own `Err`. See [`SessionObserver`] for that and for which thread each
/// arrives on. `None` keeps the behaviour this function had, where
/// [`PortalSession::is_closed`] is the only way to notice an end.
///
/// `refresh_token`/`access_token_expires_at_unix`: when present, wired into a
/// `RefreshingAuth0Token` so the session's periodic Endpoint Token renewals
/// (every few minutes, for as long as the session runs) keep working past
/// `config.auth0_token`'s own expiry. Without this, `P2pConfig.auth0` stays
/// `None` and renewal starts failing a few minutes after that token expires —
/// fine for the one-shot `pair_with_code` call, wrong for a session meant to
/// keep running. `None`/`0` (the manual-paste-token fallback, which has no
/// refresh token at all) keeps the old "works until it expires" behaviour,
/// same as before this parameter existed.
#[uniffi::export]
pub fn connect(
    config: PortalConfig,
    refresh_token: Option<String>,
    access_token_expires_at_unix: u64,
    observer: Option<Box<dyn SessionObserver>>,
    listen_port: u16,
) -> Result<Arc<PortalSession>, PortalError> {
    let forwards = vec![ServiceForward {
        service: config.service.clone(),
        port: listen_port,
    }];
    connect_forwards(
        config,
        refresh_token,
        access_token_expires_at_unix,
        observer,
        forwards,
    )
}

/// [`connect`], forwarding **several services over the one connection**, each
/// on a local port of its own.
///
/// Possible without anything new on the wire: every forwarded TCP connection
/// names its service in its own open request (`portal_core::client`'s
/// `forward_one`), so one peer connection already carries as many services as
/// the server offers. What this adds is only more than one listener on this
/// side. `config.service` is not read: `forwards` says which services.
///
/// **One session, not one per service**, so there is one relay leg, one
/// direct path and one token renewal however many services are shared, and
/// they all come and go together: a network change ends them all and one
/// reconnect brings them all back.
///
/// Refused before anything goes on the network: an empty list, a blank
/// service, the same fixed port twice, and a fixed port already taken
/// ([`PortalError::PortInUse`] names the first such port). If a port is taken
/// in the moment between that check and the real bind, the listeners already
/// bound are closed with the session and the error is the same.
///
/// The observer's `Forwarding` detail is the **first** forward's port, as it
/// is for [`connect`]; [`PortalSession::forwards`] has them all.
#[uniffi::export]
pub fn connect_services(
    config: PortalConfig,
    refresh_token: Option<String>,
    access_token_expires_at_unix: u64,
    observer: Option<Box<dyn SessionObserver>>,
    forwards: Vec<ServiceForward>,
) -> Result<Arc<PortalSession>, PortalError> {
    connect_forwards(
        config,
        refresh_token,
        access_token_expires_at_unix,
        observer,
        forwards,
    )
}

fn connect_forwards(
    config: PortalConfig,
    refresh_token: Option<String>,
    access_token_expires_at_unix: u64,
    observer: Option<Box<dyn SessionObserver>>,
    forwards: Vec<ServiceForward>,
) -> Result<Arc<PortalSession>, PortalError> {
    check_narrowing(&config).map_err(PortalError::Connect)?;
    let forwards = check_forwards(forwards)?;
    for f in &forwards {
        check_port_free(SocketAddr::from(([127, 0, 0, 1], f.port)))?;
    }
    // After the refusals above, which is what lets them be tested without a
    // key file.
    let endpoint = this_endpoint()?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| PortalError::Runtime(e.to_string()))?;

    let auth0: Option<Arc<dyn Auth0TokenSource>> = refresh_token.map(|refresh_token| {
        let tokens = Auth0Tokens {
            access_token: config.auth0_token.clone(),
            recorded_organization: None,
            refresh_token: Some(refresh_token),
            expires_at_unix: access_token_expires_at_unix,
        };
        // `None` store path: Kotlin's own `SecureStore`/`AuthStore` already
        // persists the session (and refreshes it independently for the
        // Pair/Connect calls themselves) — a second on-disk copy here would
        // be a store this crate then has to keep in sync with that one for
        // no benefit, since nothing else reads it.
        RefreshingAuth0Token::new(Auth0Config::default(), tokens, None) as Arc<dyn Auth0TokenSource>
    });

    let shutdown = CancellationToken::new();
    // `register: false`, always -- see this function's own doc comment for
    // the stuck-key gap that leaves open.
    let cfg = build_p2p_config(&config, endpoint, false, auth0);
    let peer = (!config.expected_endpoint.is_empty()).then_some(config.expected_endpoint.clone());

    let peers = match portal_core::session::peer_store() {
        Ok(store) => {
            adopt_earlier_pairing(&store, &config.expected_endpoint);
            Some(store)
        }
        Err(e) => {
            tracing::warn!("{e:#}; no record of pinned servers is kept");
            None
        }
    };

    let (closed_tx, closed_rx) = watch::channel(false);
    let observer: Option<Arc<dyn SessionObserver>> = observer.map(Arc::from);
    // **Built only when somebody is listening.** `PathReports::default()` is
    // what the CLIs pass, and it makes the loop publish nothing at all rather
    // than into a channel nobody reads.
    let (reports, routes) = match &observer {
        None => (portal_core::path::PathReports::default(), None),
        Some(_) => {
            let (paths_tx, paths_rx) = watch::channel(Default::default());
            let (rtt_tx, rtt_rx) = watch::channel(None);
            (
                portal_core::path::PathReports {
                    paths: Some(paths_tx),
                    rtt: Some(rtt_tx),
                },
                Some((paths_rx, rtt_rx)),
            )
        }
    };

    let bound_forwards = runtime.block_on({
        let shutdown = shutdown.clone();
        let observer = observer.clone();
        async move {
            tell(&observer, SessionState::Connecting, String::new());
            let connected = tokio::time::timeout(
                APP_CONNECT_DEADLINE,
                session_connect(
                    &cfg,
                    Reach::Grant {
                        peer: peer.as_deref(),
                        wait: None,
                    },
                    portal_core::session::Routing::PreferDirect,
                    // Which servers have been pinned, and how far their keys
                    // have moved (key continuity P8): in the app's own
                    // directory, which `PortalApplication` points
                    // `XDG_CONFIG_HOME` at. Without it the session connects as
                    // before, held only to `expected_endpoint`.
                    peers.as_ref(),
                    &shutdown,
                ),
            )
            .await
            .map_err(|_| {
                PortalError::Connect(format!(
                    "no response from the peer within {APP_CONNECT_DEADLINE:?}"
                ))
            })?
            .map_err(|e| match isekai_sdk::quic::PinRefused::find(&e) {
                // A record that cannot be read is nothing about the server,
                // and pairing again does not mend it.
                Some(isekai_sdk::quic::PinRefused::Store(_)) | None => {
                    PortalError::Connect(format!("{e:#}"))
                }
                Some(_) => PortalError::PairAgain(format!("{e:#}")),
            })?;

            let conn = connected.peer.connection().clone();
            let mut bound = Vec::with_capacity(forwards.len());
            for f in &forwards {
                let local = SocketAddr::from(([127, 0, 0, 1], f.port));
                // Checked free above, but another app can still take it while
                // the session was being set up: report that the same way.
                let result = portal_core::client::forward(
                    conn.clone(),
                    local,
                    f.service.clone(),
                    shutdown.clone(),
                )
                .await
                .map_err(|e| match e.downcast_ref::<std::io::Error>() {
                    Some(io) if io.kind() == std::io::ErrorKind::AddrInUse => {
                        PortalError::PortInUse(f.port)
                    }
                    _ => PortalError::Connect(format!("{e:#}")),
                });
                match result {
                    Ok(addr) => bound.push(ServiceForward {
                        service: f.service.clone(),
                        port: addr.port(),
                    }),
                    Err(e) => {
                        // The listeners bound so far go with the session,
                        // and the session is reported closed to the proxy
                        // rather than left to its lease. `close` waits for
                        // every clone of the connection to go, so ours goes
                        // first: held here, the wait would run out and leak
                        // the registration.
                        shutdown.cancel();
                        drop(conn);
                        connected.close().await;
                        return Err(e);
                    }
                }
            }
            // The forwards hold their own clones; this one has no further use.
            drop(conn);

            tell(
                &observer,
                SessionState::Forwarding,
                bound[0].port.to_string(),
            );

            // Both ways this can end without us: the proxy withdrawing the
            // session (a revoked Grant), or the peer connection going away —
            // watching only one is the mistake `portal-client/src/main.rs`
            // documents (the forwarded port would stay bound over nothing).
            // `keep_on_the_best_path` is also what moves the forward onto a
            // direct path once one validates; it returns when the connection
            // is no longer usable, which doubles as the "peer gone" signal.
            let ended = connected.session.ended();
            // Where the relay leg is as it moves, so the path watcher neither
            // falls back to a relay that has gone nor misses its replacement.
            let relay_leg = connected.session.relay_leg();
            let peer_conn = connected.peer.connection().clone();
            // **Forwarded from tasks of their own**, because the loop that
            // publishes them is the same one that notices the session ending
            // -- calling across the FFI boundary from inside it would put the
            // app's code on the path that is deciding which path to use.
            if let (Some((mut paths_rx, mut rtt_rx)), Some(observer)) = (routes, observer.clone()) {
                let telling = observer.clone();
                tokio::spawn(async move {
                    // `changed` errors once the loop's sender is dropped,
                    // which is the session ending -- no shutdown arm needed.
                    while paths_rx.changed().await.is_ok() {
                        let status = paths_rx.borrow_and_update().clone();
                        telling.on_path(status.into());
                    }
                });
                tokio::spawn(async move {
                    while rtt_rx.changed().await.is_ok() {
                        let sample = *rtt_rx.borrow_and_update();
                        // Unattributable samples are not reported; see
                        // `on_rtt`.
                        if let Some(rtt) = sample {
                            observer.on_rtt(rtt.as_secs_f64() * 1_000.0);
                        }
                    }
                });
            }

            let watch_shutdown = shutdown.clone();
            tokio::spawn(async move {
                // **Told here, not after `close()`.** The whole point of the
                // callback is that the app stops waiting out a poll interval
                // to learn this, and the teardown below takes its own time
                // (the proxy report, msquic's drain). `closed` still flips
                // after the real close, because `close_and_wait` is waiting
                // for the teardown rather than for the news.
                //
                // **So the handle is still mid-teardown when the app hears
                // this**, and a caller that drops it on the news leaves
                // `Drop` to run `close_and_wait` -- a wait that is now real,
                // on whichever thread the bindings free the object from.
                // `disconnect()` on a thread of the caller's choosing is the
                // answer, which is what `close_and_wait`'s own documentation
                // says it is for.
                let ending = tokio::select! {
                    _ = watch_shutdown.cancelled() => (SessionState::Closed, String::new()),
                    _ = ended.cancelled() => {
                        tracing::warn!("the session ended; the forward is going with it");
                        (
                            SessionState::Ended,
                            "the session was withdrawn -- the Grant behind it is gone".to_owned(),
                        )
                    }
                    _ = portal_core::path::keep_on_the_best_path(
                        peer_conn,
                        watch_shutdown.clone(),
                        relay_leg,
                        reports,
                    ) => {
                        tracing::warn!("the peer connection closed; the forward is going with it");
                        (
                            SessionState::Ended,
                            "the connection to the peer closed".to_owned(),
                        )
                    }
                };
                tell(&observer, ending.0, ending.1);
                watch_shutdown.cancel();
                connected.close().await;
                // Told *after* close() returns, not before -- close_and_wait
                // on the FFI side is waiting for the real teardown (the
                // proxy report, msquic's drain) to have actually happened,
                // not just for this task to have started winding down.
                let _ = closed_tx.send(true);
            });

            Ok::<Vec<ServiceForward>, PortalError>(bound)
        }
    })?;

    Ok(Arc::new(PortalSession {
        runtime: Mutex::new(Some(runtime)),
        shutdown,
        closed: closed_rx,
        local_port: bound_forwards[0].port,
        forwards: bound_forwards,
    }))
}

/// One service to forward, and the local port (127.0.0.1 only) to forward it
/// from. `0` picks a free port; [`PortalSession::forwards`] says which.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ServiceForward {
    pub service: String,
    pub port: u16,
}

/// Trims each service and refuses what cannot be forwarded: nothing at all, a
/// blank service, or one fixed port asked for twice (the second bind would
/// fail after the session was set up). The same service on two ports is
/// allowed: it is only two doors to one thing.
fn check_forwards(forwards: Vec<ServiceForward>) -> Result<Vec<ServiceForward>, PortalError> {
    if forwards.is_empty() {
        return Err(PortalError::Connect("no service to forward".to_owned()));
    }
    let mut seen = std::collections::HashSet::new();
    forwards
        .into_iter()
        .map(|f| {
            let service = f.service.trim().to_owned();
            if service.is_empty() {
                return Err(PortalError::Connect(
                    "a service to forward has no name".to_owned(),
                ));
            }
            if f.port != 0 && !seen.insert(f.port) {
                return Err(PortalError::Connect(format!(
                    "local port {} is asked for twice",
                    f.port
                )));
            }
            Ok(ServiceForward {
                service,
                port: f.port,
            })
        })
        .collect()
}

/// Fails fast on a fixed port that is already taken. Binds and drops a
/// listener, so it is only a check: `forward` binds for real later. Port `0`
/// always passes.
fn check_port_free(local: SocketAddr) -> Result<(), PortalError> {
    if local.port() == 0 {
        return Ok(());
    }
    match std::net::TcpListener::bind(local) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            Err(PortalError::PortInUse(local.port()))
        }
        Err(e) => Err(PortalError::Connect(format!(
            "cannot listen on {local}: {e}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pairing the app made before this phone kept a record is recorded
    /// once, and a record already there -- here a pin -- is left alone.
    #[test]
    fn an_earlier_pairing_is_adopted_only_where_there_is_no_record() {
        let dir = std::env::temp_dir().join(format!("portal-ffi-adopt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = isekai_sdk::quic::PeerStore::in_dir(&dir, "portal");
        let (new, pinned) = (
            format!("ep:{}", "ab".repeat(32)),
            format!("ep:{}", "cd".repeat(32)),
        );

        adopt_earlier_pairing(&store, "");
        assert!(store.records().unwrap().is_empty());

        adopt_earlier_pairing(&store, &new);
        assert!(store.record(&new).unwrap().unwrap().paired);

        store.mark_sticky(&pinned).unwrap();
        adopt_earlier_pairing(&store, &pinned);
        let kept = store.record(&pinned).unwrap().unwrap();
        assert!(kept.sticky, "the pin is not dropped");
        assert!(!kept.paired);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The app records `version` with the answer and asks again when it
    /// changes, so it has to be the one the CLIs and camera apps compare
    /// against, and the text has to be the real documents.
    #[test]
    fn privacy_policy_is_the_shared_one() {
        let policy = privacy_policy();
        assert_eq!(policy.version, isekai_privacy::VERSION);
        assert_eq!(policy.text_ja, isekai_privacy::TEXT_JA);
        assert_eq!(policy.text_en, isekai_privacy::TEXT_EN);
        assert!(policy.url_ja.ends_with("privacy-policy.ja.md"));
        assert!(policy.url_en.ends_with("privacy-policy.en.md"));
        assert!(!policy.text_en.is_empty() && !policy.text_ja.is_empty());
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn a_config() -> PortalConfig {
        PortalConfig {
            identity_url: "https://identity.invalid".into(),
            proxy_url: "https://proxy.invalid".into(),
            protocol: "portal".into(),
            auth0_token: "not-a-token".into(),
            service: "portal".into(),
            expected_endpoint: String::new(),
            register: false,
            device_name: String::new(),
            protocols: Vec::new(),
        }
    }

    fn fwd(service: &str, port: u16) -> ServiceForward {
        ServiceForward {
            service: service.into(),
            port,
        }
    }

    /// Several services, a picked port among them, and the same service on
    /// two ports all pass, trimmed and in the order asked.
    #[test]
    fn several_forwards_pass_in_order() {
        let asked = vec![
            fwd(" ssh ", 8022),
            fwd("lemonade", 0),
            fwd("ssh", 2222),
            fwd("x", 0),
        ];
        let checked = check_forwards(asked).unwrap();
        assert_eq!(
            checked,
            vec![
                fwd("ssh", 8022),
                fwd("lemonade", 0),
                fwd("ssh", 2222),
                fwd("x", 0)
            ]
        );
    }

    /// Each refused before anything is dialed: these would otherwise fail
    /// only after a whole session had been set up.
    #[test]
    fn forwards_that_cannot_all_bind_are_refused() {
        assert!(check_forwards(Vec::new()).is_err());
        assert!(check_forwards(vec![fwd("  ", 8022)]).is_err());
        let twice = check_forwards(vec![fwd("ssh", 8022), fwd("lemonade", 8022)])
            .expect_err("one port, two services");
        assert!(twice.to_string().contains("8022"), "{twice}");
    }

    /// `connect_services` refuses a taken port the way `connect` does, before
    /// it needs a key file -- naming the port that is taken.
    #[test]
    fn a_taken_port_among_several_is_named() {
        let taken = std::net::TcpListener::bind(addr(0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let refused = connect_services(
            a_config(),
            None,
            0,
            None,
            vec![fwd("ssh", 0), fwd("lemonade", port)],
        )
        .err()
        .expect("the port is taken");
        assert!(
            matches!(refused, PortalError::PortInUse(p) if p == port),
            "{refused}"
        );
    }

    /// Empty asks for the ceiling, and the protocol this app uses is in a
    /// list that names it -- the two shapes the app itself sends.
    #[test]
    fn a_narrowing_that_can_include_the_session_protocol_passes() {
        assert!(check_narrowing(&a_config()).is_ok());
        let named = PortalConfig {
            protocols: vec!["ssh".into(), "portal".into()],
            ..a_config()
        };
        assert!(check_narrowing(&named).is_ok());
    }

    /// **Padding is a paste, not a request.** Kotlin trims every other string
    /// in this record, and an untrimmed entry would make the refusal read
    /// "`[\"portal \"]` does not include portal" -- two halves that look the
    /// same. A list of nothing but blanks asks for the ceiling.
    #[test]
    fn padding_does_not_make_a_protocol_a_different_one() {
        let padded = PortalConfig {
            protocols: vec!["  portal  ".into(), "   ".into()],
            protocol: " portal ".into(),
            ..a_config()
        };
        assert_eq!(protocols_of(&padded), vec!["portal".to_owned()]);
        assert!(check_narrowing(&padded).is_ok());

        let blanks = PortalConfig {
            protocols: vec![String::new(), "  ".into()],
            ..a_config()
        };
        assert!(check_narrowing(&blanks).is_ok());
    }

    /// The server answers `200` to a narrowing that intersects to nothing, so
    /// nothing downstream can report this; refusing here is the only place it
    /// is visible as itself.
    #[test]
    fn a_narrowing_that_excludes_the_session_protocol_is_refused() {
        let config = PortalConfig {
            protocols: vec!["ssh".into()],
            ..a_config()
        };
        let said = check_narrowing(&config).expect_err("cannot include \"portal\"");
        assert!(said.contains("ssh"), "{said}");
        assert!(said.contains("portal"), "{said}");
        assert!(said.contains("Nothing was sent"), "{said}");
    }

    /// **`carrying: None` is the relay**, which is the one thing a reader of
    /// `PathSnapshot` can get backwards -- and getting it backwards would put
    /// "direct" on screen for a session on the relay.
    #[test]
    fn nothing_preferred_is_the_relay_carrying() {
        let relay = (addr(1), addr(2));
        let direct = (addr(3), addr(4));
        let on_relay: PathStatus = portal_core::path::PathSnapshot {
            relay: Some(relay),
            direct: vec![direct],
            carrying: None,
        }
        .into();
        assert!(on_relay.on_relay);
        assert_eq!(on_relay.relay, Some(PathInfo::new(relay)));
        assert_eq!(on_relay.direct, vec![PathInfo::new(direct)]);

        let moved: PathStatus = portal_core::path::PathSnapshot {
            relay: Some(relay),
            direct: vec![direct],
            carrying: Some(direct),
        }
        .into();
        assert!(!moved.on_relay);
    }

    /// **A relay that has gone is absent, and still "carrying".** There is
    /// nothing left to fall back to, and the pair of answers is what says so
    /// -- a reader that only looked at `on_relay` would report a healthy
    /// relay for a connection that has no route at all.
    #[test]
    fn a_relay_that_has_gone_is_absent_rather_than_present() {
        let status: PathStatus = portal_core::path::PathSnapshot {
            relay: None,
            direct: vec![],
            carrying: None,
        }
        .into();
        assert_eq!(status.relay, None);
        assert!(status.direct.is_empty());
        assert!(status.on_relay);
    }

    /// An observer is optional, and the two cases have to behave the same
    /// apart from the telling: a caller that passes `None` keeps the old
    /// `is_closed`-only shape, and one that passes an observer gets the state
    /// *and* its detail -- which is the half a poll cannot carry.
    #[test]
    fn an_observer_is_told_what_happened_and_none_is_not_an_error() {
        #[derive(Default)]
        struct Recording(Mutex<Vec<(SessionState, String)>>);
        impl SessionObserver for Recording {
            fn on_state(&self, state: SessionState, detail: String) {
                self.0.lock().expect("not poisoned").push((state, detail));
            }
            // The route and the numbers are not what this test is about; the
            // mapping they go through has tests of its own above.
            fn on_path(&self, _status: PathStatus) {}
            fn on_rtt(&self, _rtt_ms: f64) {}
        }

        tell(&None, SessionState::Ended, "nobody hears this".to_owned());

        let recording = Arc::new(Recording::default());
        let observer: Option<Arc<dyn SessionObserver>> = Some(recording.clone());
        tell(&observer, SessionState::Connecting, String::new());
        tell(&observer, SessionState::Forwarding, "8080".to_owned());
        tell(&observer, SessionState::Ended, "the peer went".to_owned());
        assert_eq!(
            *recording.0.lock().expect("not poisoned"),
            vec![
                (SessionState::Connecting, String::new()),
                (SessionState::Forwarding, "8080".to_owned()),
                (SessionState::Ended, "the peer went".to_owned()),
            ],
        );
    }

    /// A Ticket pasted into the code field used to be refused with nothing
    /// spent; `Sdk::redeem` would *redeem* it. The urls here are unroutable,
    /// so reaching the network at all would be a hang or a transport error
    /// instead of this message -- which is the other half of what this pins.
    #[test]
    fn a_ticket_in_the_code_field_is_refused_before_anything_is_sent() {
        for code in [
            format!("  {TICKET_PREFIX}abcdefghijklmnop  "),
            // The link form, which is what `redeems_as` is for: a check that
            // only trimmed would read this as a pairing code.
            format!("https://link.example/t#{TICKET_TRANSFER_PREFIX}abcdefghijklmnop"),
        ] {
            let said = pair_with_code(a_config(), code.clone())
                .expect_err("a ticket is not a pairing code")
                .to_string();
            assert!(said.contains("ticket"), "{code}: {said}");
            assert!(said.contains("Nothing was sent"), "{code}: {said}");
        }
    }

    #[test]
    fn a_taken_fixed_port_fails_before_the_network() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = taken.local_addr().unwrap().port();
        let started = std::time::Instant::now();
        let err = connect(a_config(), None, 0, None, port)
            .err()
            .expect("port is taken");
        assert!(
            matches!(err, PortalError::PortInUse(p) if p == port),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "it waited on the network"
        );
    }

    #[test]
    fn a_free_or_any_port_passes_the_check() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        check_port_free(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        check_port_free(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    }
}
