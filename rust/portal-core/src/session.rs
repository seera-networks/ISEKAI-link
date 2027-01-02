//! Opening the P2P session, both ways.
//!
//! **Phase 1c-iii-c-ii of `docs/portal_plan.md` §4.4**, and the last thing
//! phase 0 said it did not do. Everything under here is `isekai_p2p`: the
//! session types, the loop that drives the listener's, the certificate it
//! presents, and the dial. What is left in this file is the wiring — which is
//! all that should be left, since the camera does the same thing and the two
//! now differ only in what the connection carries.
//!
//! ```text
//!   portal-client                proxy                 portal-server
//!   InitiatorSession  ── peer connect ──▶  ListenerSession
//!        │                                       │
//!        └── QUIC over the relay leg ────────────┘
//!            (transport::connect)          (transport::bind + server::serve)
//! ```
//!
//! # Being allowed to connect
//!
//! The proxy will not let two Endpoints talk until this listener has authorised
//! them, and there are two ways it can have — see [`Reach`]. Pairing is the one
//! an installation runs on: a code is carried once, and the Grant it makes is
//! reusable and outlives the listener it was made against.
//!
//! Under [`AcceptPolicy::AutoNotify`] that is the end of it — the listener binds
//! whatever the proxy says is waiting, so nobody carries a connection id across.
//! That is the difference from the camera server, which is `Manual` because an
//! operator is watching a GUI.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use isekai_p2p::agent::ReachableListener;
use isekai_p2p::agent::RelayOptions;
use isekai_p2p::direct_path::{self, RelayLegs};
use isekai_p2p::endpoint_cert;
use isekai_p2p::listener::{run, ListenerCommand};
use isekai_p2p::peer::PeerSession;
use isekai_p2p::peer_store::PeerStore;
use isekai_p2p::{
    issue_endpoint_token, proxy_client, AcceptPolicy, InitiatorSession, ListenerSession, P2pConfig,
    PeerDirectory, SignalingEvent,
};
use msquic_async::{msquic, Registration};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::server::Catalogue;
use crate::transport;

/// What the operator conveys to the client once the server is up.
#[derive(Clone, Debug)]
pub struct ServerInfo {
    /// The private Peer Listener's id. Goes to the client.
    pub listener_id: String,
    /// This Endpoint's id, for the client's own records.
    pub endpoint_id: String,
    /// The loopback address the relay forwards to. Diagnostics only.
    pub portal_addr: SocketAddr,
}

/// A running portal server.
///
/// Holds what leaving needs: the task driving the session, so [`close`] can
/// wait for it to withdraw the Peer Listener, and the registration, so nothing
/// else drops the last reference to it while a `Listener` is still open.
///
/// [`close`]: Self::close
pub struct ServerHandle {
    /// What to tell the client.
    pub info: ServerInfo,
    commands: mpsc::Sender<ListenerCommand>,
    /// Bindings and departures, for anything that wants to report them.
    pub signaling: broadcast::Sender<SignalingEvent>,
    /// Cancelled when the task below has ended, however it ended.
    ///
    /// **`signaling` cannot carry this.** This struct holds the sender, so a
    /// caller's `recv()` never reports the channel closed while the server is
    /// alive: a session that stopped without getting a last event out — a
    /// panic, a closed command channel, a `Lagged` gap swallowing the one
    /// `Unreachable` the loop sends — left that caller waiting on a channel
    /// nobody would ever send on, with the process up and still listed as a
    /// listener it was no longer running. A token cannot be missed or
    /// overtaken, and it is cancelled by a drop guard, so unwinding counts too.
    pub stopped: CancellationToken,
    running: tokio::task::JoinHandle<()>,
    shutdown: CancellationToken,
    reg: Arc<Registration>,
}

impl ServerHandle {
    /// Mint a capability the named Endpoint can connect with.
    ///
    /// The one thing the client cannot get for itself: a Grant is what the
    /// proxy checks, and only this Endpoint can ask for one on its listener.
    ///
    /// **The only authorisation call that belongs on a running server.**
    /// Pairing codes, tickets and grants all name a protocol and no listener
    /// (spec §8.8, §8.9.1, §8.12.2), so they are Endpoint-token calls on
    /// [`isekai_p2p::proxy_client`] — and routing them through here would mean
    /// standing a listener up to ask, which adds a row under this Endpoint for
    /// every client that then looks one up. `portal-server` takes that path for
    /// all of them. A capability is scoped to the listener it is for, which is
    /// why this one stays.
    pub async fn issue_capability(
        &self,
        allowed_endpoint: &str,
        ttl: Option<u64>,
    ) -> anyhow::Result<String> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(ListenerCommand::IssueCapability {
                allowed_endpoint: allowed_endpoint.to_owned(),
                ttl,
                reply,
            })
            .await
            .map_err(|_| anyhow::anyhow!("the listener session has stopped"))?;
        Ok(answer
            .await
            .map_err(|_| anyhow::anyhow!("the listener session dropped the request"))??)
    }

    /// Stop, withdraw the Peer Listener, and wait for msquic.
    ///
    /// **Cancelling is not leaving.** `listener::run` withdraws the listener on
    /// its way out, and a process that cancels and returns immediately drops
    /// the runtime first — so the listener is never withdrawn and lingers for
    /// its whole lease, with anyone who tries to reach it connecting to
    /// nothing. Waiting for the task is what makes the difference.
    ///
    /// Then the drain, for the reason [`Connected::close`] gives: a registration
    /// dropped while a `Listener` or an accepted connection is still open blocks
    /// in `RegistrationClose` and nothing says why.
    pub async fn close(self) {
        let Self {
            running,
            shutdown,
            reg,
            ..
        } = self;
        // Traced step by step for the reason `Connected::close` gives: this is
        // the path Ctrl+C takes, and the last line printed names the step that
        // did not finish.
        tracing::debug!("closing: cancelling the session and the accept loop");
        shutdown.cancel();
        tracing::debug!("closing: waiting for the Peer Listener to be withdrawn");
        if tokio::time::timeout(CLOSE_TIMEOUT, running).await.is_err() {
            tracing::warn!("the listener session did not finish within {CLOSE_TIMEOUT:?}");
        }
        tracing::debug!("closing: waiting for msquic to release its handles");
        if !isekai_p2p::peer::drain_registration(&reg, DRAIN_TIMEOUT).await {
            tracing::warn!("msquic still had live handles after {DRAIN_TIMEOUT:?}");
        }
        // **This is where Ctrl+C hung, and the fix is not to close it.**
        //
        // `reg` would drop at the end of this scope, and dropping the last
        // `Arc<Registration>` runs `RegistrationClose` — a synchronous,
        // uninterruptible wait that no timeout is over. The drain above does
        // not prevent it: `wait_idle` deliberately does **not** track
        // `Configuration`s (`Registration::open_configuration` says so), so it
        // reports idle, `active` is zero, the drop prints no warning, and the
        // close then blocks on the listener configuration's rundown reference
        // anyway. Hardware showed `closing: closed` and then nothing.
        //
        // The configuration belongs to the `Listener` and the connections
        // accepted from it, so this side cannot "drop it first" as that
        // documentation asks. What it can do is not close a registration in a
        // process that is stopping — which is what `drain_msquic` and
        // `PeerSession::drain` already do, for this reason.
        std::mem::forget(reg);
        tracing::debug!("closed");
    }
}

/// How long [`ServerHandle::close`] waits for the session to withdraw itself.
///
/// It is one proxy request; longer than this means the proxy is not answering,
/// and the listener expires on its own either way.
const CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Stand a portal server up: a listener the relay forwards to, and a session
/// that tells the proxy about it.
///
/// `cert_key_path` is where this device's certificate key lives. It is
/// generated on first use and reused after that — a new one spends an issuance
/// slot and invalidates any pinning built on the old one.
///
/// Runs until `shutdown`.
pub async fn serve(
    cfg: P2pConfig,
    cert_key_path: &Path,
    catalogue: Catalogue,
    policy: AcceptPolicy,
    routing: Routing,
    shutdown: CancellationToken,
) -> anyhow::Result<ServerHandle> {
    // Issued once and reused for both the certificate and the session, so
    // standing up costs one Identity round trip rather than two.
    let endpoint_token = issue_endpoint_token(&cfg).await?.endpoint_token;

    // The key stays here and the request goes out; `None` means the proxy
    // issues nothing, and then the listener presents a development certificate
    // and the client dials without validating it.
    let cert_key = endpoint_cert::load_or_generate_cert_key(cert_key_path)?;
    let proxy = proxy_client(&cfg, &endpoint_token)?;
    let cert = endpoint_cert::issue(&proxy, &cfg.endpoint, &cert_key).await?;
    if cert.is_none() {
        tracing::warn!("proxy issues no relay certificate; using a development one");
    }

    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
    let (reg, listener, portal_addr) = transport::bind(None, bind_addr, cert.as_ref())?;

    // On the *same* registration as the listener, and on a shared unconnected
    // socket: msquic looks bindings up per registration, so a leg on another
    // one could never be shared with the accepted connections, and a direct
    // path is opened from this leg's binding
    // (`docs/p2p_mode_migration_plan.md` §2.2.3, §2.4).
    let session = ListenerSession::create_with_token_and_options(
        &cfg,
        &endpoint_token,
        portal_addr,
        None,
        RelayOptions {
            datapath_hook: None,
            unconnected: true,
            registration: Some(reg.clone()),
        },
    )
    .await?;
    let info = ServerInfo {
        listener_id: session.listener_id.clone(),
        endpoint_id: session.endpoint_id.clone(),
        portal_addr,
    };

    // **The half that was missing**, and without which nothing gets off the
    // relay. `transport::connect` has offered a direct-path candidate since
    // 1c-iii-c-ii, but a candidate only says where *we* may be reached; the peer
    // has no address to send to until this end advertises its leg's binding.
    // One half alone is a connection that stays relayed with nothing in either
    // log to say why — see [`isekai_p2p::direct_path`].
    //
    // Taken before the accept loop starts, because `run` below consumes the
    // session. `PerConnection` and not `Single`: a portal server can be serving
    // several peers, each on a leg of its own, and handing a connection another
    // peer's binding advertises a path it cannot reach.
    let legs = RelayLegs::PerConnection(session.legs());
    let accepting = shutdown.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accepting.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok(conn) => {
                        let catalogue = catalogue.clone();
                        // **A child token, not a clone of the accept loop's.**
                        // `advertise` watches this connection's leg for as
                        // long as its token is live, and holds a `Connection`
                        // clone while it does. Given the loop's own token it
                        // would outlive the peer it was advertising to, so a
                        // server that had served a long succession of clients
                        // would hold a task and a live msquic handle for every
                        // one of them until the process stopped. The guard
                        // below ends it with the connection.
                        let serving = accepting.child_token();
                        // **Both ends have to stay quiet for a session to
                        // really be relay-only.** A client that offers no
                        // candidate still gets a direct path if this side
                        // advertises one, because the advertisement is what
                        // makes the *peer* probe — measured: withholding the
                        // client's candidate alone left a path validated
                        // anyway, by the pre-multipath switch.
                        if let Routing::PreferDirect = routing {
                            direct_path::advertise(
                                conn.clone(),
                                legs.clone(),
                                serving.clone(),
                            );
                            // The initiator chooses the path; this end only
                            // says which one the peer is using (ISK-282).
                            tokio::spawn(isekai_p2p::path::say_which_path_the_peer_uses(
                                conn.clone(),
                                serving.clone(),
                            ));
                        }
                        // One task per peer: a forward that stalls must not
                        // stop the next peer being accepted.
                        tokio::spawn(async move {
                            let _ended = serving.clone().drop_guard();
                            if let Err(e) = crate::server::serve(conn, catalogue, serving).await {
                                tracing::warn!("portal connection ended: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::error!("portal accept failed: {e}");
                        break;
                    }
                },
            }
        }
    });

    let (commands, cmd_rx) = mpsc::channel(8);
    let (signaling, _) = broadcast::channel(32);
    let stopped = CancellationToken::new();
    let running = tokio::spawn({
        // A guard rather than a `cancel()` after the await: that line would be
        // skipped by a panic in `run`, which is one of the endings this exists
        // to report. Dropping is the one thing that happens either way.
        let ended = stopped.clone().drop_guard();
        let signaling = signaling.clone();
        let shutdown = shutdown.clone();
        async move {
            run(session, cmd_rx, policy, signaling, shutdown).await;
            drop(ended);
        }
    });

    Ok(ServerHandle {
        info,
        commands,
        signaling,
        stopped,
        running,
        shutdown,
        reg,
    })
}

/// What a connected client holds.
///
/// The session outlives the connection deliberately: it is what holds the relay
/// leg open, and dropping it takes the QUIC down with it.
pub struct Connected {
    /// The relay session. Keep it; [`close`](Self::close) is how it ends.
    pub session: InitiatorSession,
    /// The peer connection the forwards run over.
    pub peer: PeerSession,
    /// Every UDP forward over this connection, and the one task allowed to
    /// receive its datagrams.
    ///
    /// **Owned here rather than by each forward**, because there is one datagram
    /// queue per connection and a second reader would take datagrams belonging
    /// to the first ([`crate::udp`]). Pass `Arc::clone` to each
    /// [`crate::udp::forward`]; do not keep one of your own past
    /// [`close`](Self::close), which drops this before it waits for msquic.
    pub sessions: Arc<crate::udp::Sessions>,
    /// Cancelled by [`close`](Self::close) before it waits, so the forwards let
    /// their handles go. Without it the drain has nothing to wait for but a
    /// stream nobody is going to drop.
    shutdown: CancellationToken,
}

impl Connected {
    /// Cancelled once [`close`](Self::close) starts: what a forward watches to
    /// let go of the connection.
    pub(crate) fn closing(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Stop the forwards, tell the peer, take the relay leg down, and wait for
    /// msquic.
    ///
    /// **The order is the whole of it**, and each step is where it is because
    /// of the next one:
    ///
    /// 1. **Cancel the forwards.** `client::forward` spawns tasks holding
    ///    `Connection` and `Stream` clones, and a registration dropped with any
    ///    of those still live blocks in `RegistrationClose` uninterruptibly —
    ///    so cancelling and then *waiting* is what makes Ctrl-C during a
    ///    transfer end the process instead of wedging it.
    /// 2. **Tell the peer, while the leg can still carry it.** Without this
    ///    the server learns from its idle timeout, 26 seconds later.
    /// 3. **Close the session**, which reports the connection closed and takes
    ///    the leg down. The report is worth making because the listener finds
    ///    who is waiting by listing connections in state `relay`, so one nobody
    ///    reports occupies its leg until the proxy expires it.
    /// 4. **Drain, last.** The leg's own QUIC connection is on this
    ///    registration (this file hands it over in `RelayOptions`), so a drain
    ///    waiting for "no live handles" before step 3 waits for something only
    ///    step 3 can do. That was the order until this was measured: every
    ///    disconnect took five seconds and leaked its registration, a thread
    ///    and 0.8 MB (`docs/companion_tunnel_plan.md` §4.4).
    pub async fn close(self) {
        let Self {
            session,
            peer,
            sessions,
            shutdown,
        } = self;
        // **Each step says it is starting**, because this is the path a Ctrl+C
        // takes and the last line printed is what names a step that does not
        // finish. Every wait below is bounded, and each of those bounds was put
        // there after something was not — so the next one that is not should
        // cost a bug report rather than a bisect.
        //
        // Held from the first await to the last, for a caller that stops
        // waiting: the drain is what would leak the registration rather than
        // block on it, and it comes last.
        let held = NeverTheLast::new(peer.registration());
        tracing::debug!("closing: cancelling the forwards");
        shutdown.cancel();
        // **Before anything closes the peer connection.** A supervisor that has
        // not been told why the leg went quiet or died reads it as the relay
        // failing: it asks the control plane for a new connection to stand a
        // replacement on, backs off, and asks again. The far listener binds a
        // leg for each of those rows and unbinds it moments later, so a plain
        // disconnect arrives at the other end as a burst of connections --
        // measured at two per disconnect, five and eight seconds after the tap,
        // with the session already gone.
        session.stop_replacing_the_leg();
        // `Sessions` holds a `Connection` clone of its own, and one still in
        // scope at the drain is one that will never be released.
        drop(sessions);
        tracing::debug!("closing: telling the peer");
        if !peer.hang_up(HANG_UP_TIMEOUT).await {
            tracing::debug!("the peer connection did not close within {HANG_UP_TIMEOUT:?}");
        }
        tracing::debug!("closing: reporting the connection closed and taking the leg down");
        session.close().await;
        tracing::debug!("closing: waiting for msquic to release its handles");
        if peer.drain(DRAIN_TIMEOUT).await {
            held.release();
        } else {
            tracing::warn!("msquic still had live handles after {DRAIN_TIMEOUT:?}");
        }
        tracing::debug!("closed");
    }
}

/// A reference to a registration that is leaked rather than dropped, unless
/// [`release`](Self::release) says msquic is finished with it.
///
/// **For the future that is dropped halfway.** Dropping the last
/// `Arc<Registration>` runs `RegistrationClose`, which blocks its thread until
/// every handle is gone. `PeerSession::drain` avoids that by leaking when it
/// times out, and a [`Connected::close`] abandoned before it gets there --
/// `portal-client-ffi` gives up after a while and shuts its runtime down --
/// never reaches the line that does. With one of these alive, no other drop is
/// the last.
struct NeverTheLast(Option<Arc<Registration>>);

impl NeverTheLast {
    fn new(reg: &Arc<Registration>) -> Self {
        Self(Some(Arc::clone(reg)))
    }

    /// Nothing is open on it any more: let it close.
    fn release(mut self) {
        self.0 = None;
    }
}

impl Drop for NeverTheLast {
    fn drop(&mut self) {
        if let Some(reg) = self.0.take() {
            std::mem::forget(reg);
        }
    }
}

/// How long [`Connected::close`] waits for the peer connection to close.
///
/// A round trip on a connection that works. On one that does not -- the network
/// has just gone, which is a common reason to be closing -- it is time spent
/// for nothing, so it is short.
const HANG_UP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// How long [`Connected::close`] waits for msquic to let its handles go.
///
/// Generous next to what it is waiting for — cancelled tasks dropping a
/// connection — and short enough that a client leaving does not look hung.
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// What says this client may reach the server.
///
/// **Two mechanisms, deliberately not one** — the server spec's §13.3 keeps
/// both and says why: a Grant is a standing permission and a Capability is the
/// delegation of a single connect. Portal spent phases 1 to 5 using the second
/// for the first's job, which is what #166 turned out to be.
pub enum Reach<'a> {
    /// A standing grant, from pairing. **Reusable, and it survives the server
    /// restarting**: a Grant's key is `(owner_endpoint, allowed_endpoint,
    /// protocol)` with no listener in it (spec §8.8), so the listener id is
    /// discovered here rather than carried by hand.
    ///
    /// `peer` narrows the search to one server's Endpoint ID, which is what a
    /// client paired with more than one needs. `None` is right when there is
    /// only one, and says so if there is not.
    Grant {
        peer: Option<&'a str>,
        /// How long to wait for a Grant to appear before giving up.
        ///
        /// **`None` asks once**, which is right when the Grant has stood since
        /// pairing. A task-scoped Endpoint's Grant is made moments after its
        /// token is issued and over an event stream, so for that one an empty
        /// answer means *not yet* rather than *no*.
        wait: Option<Duration>,
    },
    /// A capability the operator issued and handed over. **One-shot, and 30
    /// seconds by default** — right for letting a guest in once, wrong for
    /// anything that reconnects. It names its listener, so nothing is
    /// discovered.
    Capability {
        capability: &'a str,
        listener_id: &'a str,
    },
}

/// Whether this session may leave the relay.
///
/// **A diagnostic as much as a setting.** A session on a direct path and one
/// still on the relay fail in different ways, and when only one of them
/// misbehaves there is no way to tell them apart from the outside — a direct
/// path happens or does not according to what two NATs do. This makes the
/// relay-only case reproducible on a machine where punching always succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routing {
    /// Offer a direct-path candidate and move onto one if it validates. What
    /// every session does unless told otherwise.
    PreferDirect,
    /// Stay on the relay.
    ///
    /// **Offers no candidate at all**, rather than offering one and declining
    /// to prefer it. A candidate is what makes the peer probe this end, so
    /// withholding it means no direct path is ever validated — which is the
    /// state a session behind two unpunchable NATs is in, and the one being
    /// reproduced. Declining to *prefer* a path that exists would be a
    /// different thing, and would leave a validated path the connection could
    /// still be moved onto.
    RelayOnly,
}

/// What this device keeps about the servers it connects to, in the per-user
/// configuration directory beside the privacy consent: `portal-peers.json`.
///
/// Per user rather than per working directory, unlike the Endpoint key: which
/// servers have been pinned is about whom this person trusts, and a pin that
/// disappears depending on where the client was started from is no pin.
pub fn peer_store() -> anyhow::Result<PeerStore> {
    Ok(PeerStore::in_dir(&isekai_privacy::config_dir()?, "portal"))
}

/// Record on this device that it paired with `server`, then ask Identity for
/// the server's key history straight away -- what both `portal-client --pair`
/// and the phone app do after a pairing.
///
/// Pairing again starts the server's record over
/// ([`PeerStore::remember_pairing`]), which is the way out of a forked key
/// history; the history fetched here is what the first connect is then held
/// to.
///
/// **The outer error is the record not being written** (no configuration
/// directory, or it cannot be written); the inner one, Identity not being
/// asked. Neither should stop a pairing, which has happened either way: a
/// connect learns the history from the proxy, and the next check asks again.
pub async fn remember_pairing(
    cfg: &P2pConfig,
    server: &str,
) -> anyhow::Result<anyhow::Result<isekai_p2p::cross_check::CrossCheck>> {
    remember_pairing_in(&peer_store()?, cfg, server).await
}

/// [`isekai_p2p::cross_check::round_for_an_app`] on this device's record of
/// its servers: the daily round, for an app that has no process running all
/// day to keep it, and every server whose fork is on record. Cheap to call
/// often: a server checked within the day is not asked about again.
pub async fn check_due_key_histories(
    identity_url: &str,
    identity_http3: bool,
) -> anyhow::Result<Vec<isekai_p2p::cross_check::AppRoundOutcome>> {
    let store = peer_store()?;
    let identity = isekai_p2p::enrollment::Identity::new(identity_url.to_owned(), identity_http3);
    isekai_p2p::cross_check::round_for_an_app(&identity, &store).await
}

/// [`remember_pairing`] in `store`.
async fn remember_pairing_in(
    store: &PeerStore,
    cfg: &P2pConfig,
    server: &str,
) -> anyhow::Result<anyhow::Result<isekai_p2p::cross_check::CrossCheck>> {
    store.remember_pairing(server)?;
    let identity =
        isekai_p2p::enrollment::Identity::new(cfg.identity_url.clone(), cfg.identity_http3);
    Ok(isekai_p2p::cross_check::check_now(&identity, store, server).await)
}

/// Connect to a portal server and open the peer QUIC to it.
///
/// See [`Reach`] for the two ways of being allowed to.
///
/// `peers` is what this device keeps about the servers it connects to
/// (`isekai_p2p::peer_store`): their key histories and which have been pinned.
/// With it, a grant that names no peer names the one pinned before
/// ([`isekai_p2p::peer::name_the_peer`]), and a server pinned before is
/// refused without its statement. `None` keeps nothing, as before key
/// continuity P2b. Either way **the server named is the one that has to
/// answer**: a refusal comes back as an [`isekai_p2p::peer::PinRefused`] in
/// the error's chain.
pub async fn connect(
    cfg: &P2pConfig,
    reach: Reach<'_>,
    routing: Routing,
    peers: Option<&PeerStore>,
    shutdown: &CancellationToken,
) -> anyhow::Result<Connected> {
    connect_with(cfg, reach, routing, peers, None, shutdown).await
}

/// [`connect`], on a token `tokens` still has when it has one.
///
/// Only a grant connect reuses it: a capability is for one connection, and so
/// is the token issued beside it.
pub(crate) async fn connect_with(
    cfg: &P2pConfig,
    reach: Reach<'_>,
    routing: Routing,
    peers: Option<&PeerStore>,
    tokens: Option<&mut TokenCache>,
    shutdown: &CancellationToken,
) -> anyhow::Result<Connected> {
    // **One registration for both, and it has to be made here.** msquic looks
    // bindings up per registration, so a relay leg on one and the peer QUIC on
    // another can never share a binding: `set_share_binding` finds nothing, the
    // candidate offered below never validates, and the direct path silently
    // does not happen (`docs/p2p_mode_migration_plan.md` §2.2.3, §2.4).
    // `serve` does the same thing from the other end.
    let reg = Arc::new(Registration::new(&msquic::RegistrationConfig::default())?);
    // **The peer this connect is for, when one is known**, which the answer
    // is then held to. A capability handed over names a listener and no
    // Endpoint, so it has none.
    let (session, expected) = match reach {
        Reach::Grant { peer, wait } => {
            let named = isekai_p2p::peer::name_the_peer(peers, peer)?;
            // Held to the server whose listener was chosen even when none was
            // named: the listing said whose it was, and the answer has to
            // agree, or an unnamed connect could be pinned to anybody.
            let (session, chosen) =
                connect_on_a_grant(cfg, named.as_deref(), wait, tokens, reg.clone()).await?;
            (session, Some(chosen))
        }
        Reach::Capability {
            capability,
            listener_id,
        } => (
            connect_on_a_capability(cfg, capability, listener_id, reg.clone()).await?,
            None,
        ),
    };
    open_the_peer_connection(session, reg, routing, peers, expected.as_deref(), shutdown).await
}

/// The last Endpoint Token issued, for a connect that follows soon after.
///
/// A connection made on demand is made often, and Identity limits how many
/// tokens it issues to one address (`docs/companion_tunnel_plan.md` §4.4).
#[derive(Default)]
pub(crate) struct TokenCache(Option<(String, Instant)>);

/// A token with less left than this is not worth starting on: it would be
/// renewed at once, and could run out during a slow connect.
const TOKEN_WORTH_REUSING: Duration = Duration::from_secs(120);

impl TokenCache {
    /// What is left of the token kept, if it is worth using again.
    fn kept(&self) -> Option<(&str, Duration)> {
        let (token, until) = self.0.as_ref()?;
        let left = until.saturating_duration_since(Instant::now());
        (left >= TOKEN_WORTH_REUSING).then_some((token.as_str(), left))
    }

    /// Whether the next connect would use a token issued for an earlier one.
    pub(crate) fn has_one(&self) -> bool {
        self.kept().is_some()
    }

    /// Issue a new one next time.
    pub(crate) fn forget(&mut self) {
        self.0 = None;
    }

    async fn open(&mut self, cfg: &P2pConfig) -> anyhow::Result<PeerDirectory> {
        if let Some((token, left)) = self.kept() {
            tracing::debug!(?left, "using the Endpoint Token issued before");
            return PeerDirectory::open_with_expiring_token(cfg, token, left.as_secs() as i64);
        }
        let issued = issue_endpoint_token(cfg).await?;
        let until = Instant::now() + Duration::from_secs(issued.expires_in.max(0) as u64);
        let directory =
            PeerDirectory::open_with_expiring_token(cfg, &issued.endpoint_token, issued.expires_in);
        self.0 = Some((issued.endpoint_token, until));
        directory
    }
}

/// Find the listener this client is paired with, and connect to it.
///
/// **The lookup is the point.** A Grant outlives the listener it was made
/// against — spec §8.8 keeps Listener out of its key precisely so that
/// restarting the server does not mean pairing again — but a `connect` still
/// names a listener, and that id is new after every restart. So the id is
/// asked for rather than remembered, and what the client holds onto is the
/// server's Endpoint ID, which does not change.
///
/// Returns that Endpoint ID with the session: the server the listener was
/// chosen as, which the answer is then held to.
async fn connect_on_a_grant(
    cfg: &P2pConfig,
    peer: Option<&str>,
    wait: Option<Duration>,
    tokens: Option<&mut TokenCache>,
    reg: Arc<Registration>,
) -> anyhow::Result<(InitiatorSession, String)> {
    let directory = match tokens {
        None => PeerDirectory::open(cfg).await,
        Some(tokens) => tokens.open(cfg).await,
    }
    .context("open the proxy control plane")?;
    let reachable = wait_for_a_grant(&directory, cfg, peer, wait).await?;
    let listener = choose_listener(&reachable, &cfg.protocol, peer)?;
    tracing::info!(
        listener = %listener.listener_id,
        peer = %listener.owner_endpoint,
        "connecting on a standing grant",
    );
    directory
        .connect(
            cfg,
            &listener.listener_id,
            &[],
            "127.0.0.1:0".parse().expect("valid loopback addr"),
            RelayOptions {
                datapath_hook: None,
                unconnected: true,
                registration: Some(reg),
            },
        )
        .await
        .context("peer connect")
        .map(|session| (session, listener.owner_endpoint.clone()))
}

/// List the listeners this Endpoint can reach, waiting for one to appear.
///
/// **A token and a Grant do not arrive together.** Issuing the token is what
/// starts a lease at the Gateway (draft §6.2.1), and from there the path is
/// asynchronous — Identity streams `policy.granted`, the Gateway validates the
/// attributes, writes its table and creates the Grant — so a `connect` made
/// immediately after the issue finds nothing reachable. That is not a refusal;
/// it is **early**, and a run that treats it as a refusal fails at the one
/// moment it was always going to.
///
/// `wait` of `None` is what every caller before agent mode did: ask once, and
/// let an empty answer be an answer. A task-scoped Endpoint registered seconds
/// ago is the case that needs the other behaviour.
async fn wait_for_a_grant(
    directory: &PeerDirectory,
    cfg: &P2pConfig,
    peer: Option<&str>,
    wait: Option<Duration>,
) -> anyhow::Result<Vec<ReachableListener>> {
    let reachable = directory.reachable().await?;
    let Some(wait) = wait else {
        return Ok(reachable);
    };
    if matches(&reachable, &cfg.protocol, peer) {
        return Ok(reachable);
    }
    let started = Instant::now();
    // **The last polling failure, held rather than raised.** A wait of thirty
    // seconds makes about eighteen calls, and one `429`, one `503` or one
    // control-plane hiccup among them is not an answer about the Grant. Raising
    // it would end the wait the moment it was granted — the failure this
    // function exists to prevent, arriving by a different door.
    let mut last_error: Option<anyhow::Error> = None;
    // Short at first, because the usual answer arrives in seconds and a run
    // that sat out a fixed interval would spend most of its wait after the
    // Grant already existed. Then longer, because if it did not arrive quickly
    // it is not arriving quickly.
    let mut interval = Duration::from_millis(250);
    tracing::info!(
        protocol = %cfg.protocol,
        peer = peer.unwrap_or("-"),
        ?wait,
        "no Grant yet; waiting for the Gateway to make one",
    );
    loop {
        if started.elapsed() >= wait {
            // **A failed poll is reported as itself.** If the list never came
            // back, saying "no Grant appeared" would blame the Gateway for the
            // proxy being unreachable.
            if let Some(e) = last_error {
                return Err(e.context(format!(
                    "could not tell whether a Grant exists: the reachable-listener list \
                     kept failing for {wait:?}",
                )));
            }
            // **What to look at, because several causes are one answer from
            // here.** An empty list is what the Gateway not having made a Grant
            // looks like — it never received the event, it refused the
            // attributes, nothing entitles this Endpoint — and equally what a
            // server that is not running looks like. Only the Gateway's log
            // separates the first three, and only the peer separates them from
            // the fourth.
            anyhow::bail!(
                "nothing reachable after {wait:?}. Issuing the token starts a lease at the \
                 Gateway and the Grant follows over its event stream, so either the \
                 Gateway has not made one -- it never received the event, it refused the \
                 attributes, or nothing entitles this Endpoint, which its log will say and \
                 this cannot -- or there is nothing to reach: check that the peer is \
                 running, that it serves `{}`, and that {} is the Endpoint you meant",
                cfg.protocol,
                peer.unwrap_or("the peer"),
            );
        }
        tokio::time::sleep(interval).await;
        interval = (interval * 2).min(Duration::from_secs(2));
        let reachable = match directory.reachable().await {
            Ok(reachable) => {
                last_error = None;
                reachable
            }
            Err(e) => {
                tracing::debug!("could not list reachable listeners while waiting: {e:#}");
                last_error = Some(e);
                continue;
            }
        };
        if matches(&reachable, &cfg.protocol, peer) {
            // **The number §6.3 asked for.** How long a Grant takes to arrive
            // was a guess from the design and had never been measured.
            tracing::info!(
                waited = ?started.elapsed(),
                "the Grant arrived",
            );
            return Ok(reachable);
        }
    }
}

/// Whether anything in `reachable` is what this run is looking for.
///
/// **Only emptiness is worth waiting on.** `choose_listener`'s other refusals —
/// two servers and no `--peer`, a peer with several live listeners — are
/// decisions the operator has to make, and no amount of waiting makes them.
fn matches(reachable: &[ReachableListener], protocol: &str, peer: Option<&str>) -> bool {
    reachable
        .iter()
        .any(|l| l.protocol == protocol && peer.is_none_or(|want| l.owner_endpoint == want))
}

/// The one listener `peer` names, or the only one there is.
///
/// Separate and taking a slice so the awkward cases can be tested without a
/// proxy, because they are the ones a caller meets and the message is the whole
/// of what they get.
///
/// **An Endpoint can be listed more than once, and it is not an ambiguity.**
/// A server killed without withdrawing — `kill -9`, a panic, an error on the
/// way up — leaves its listener listed until the lease expires, so a restart
/// puts two rows there under one Endpoint ID. Treating that as "which did you
/// mean?" would break the reconnect this whole mechanism exists for, and
/// `--peer` could not answer it: both rows have the same owner. The newest
/// lease wins, which is `camera_core::one_per_camera`'s answer to the same
/// thing.
fn choose_listener<'a>(
    reachable: &'a [ReachableListener],
    protocol: &str,
    peer: Option<&str>,
) -> anyhow::Result<&'a ReachableListener> {
    let mut matching: Vec<&ReachableListener> = reachable
        .iter()
        .filter(|l| l.protocol == protocol)
        .filter(|l| peer.is_none_or(|want| l.owner_endpoint == want))
        .collect();
    // Latest deadline first, so the first row for an owner is the live one.
    matching.sort_by(|a, b| {
        b.expires_at
            .cmp(&a.expires_at)
            .then_with(|| a.listener_id.cmp(&b.listener_id))
    });
    let mut seen = std::collections::HashSet::new();
    matching.retain(|l| seen.insert(l.owner_endpoint.as_str()));

    match matching.as_slice() {
        [one] => Ok(one),
        [] if peer.is_some() => anyhow::bail!(
            "nothing reachable at `{}`. If the server is running, check the Endpoint ID; \
             if you have never paired with it, ask its operator for a code",
            peer.unwrap_or_default(),
        ),
        // **The likely cause first.** A grant outlives the listener it was made
        // against, so "not reachable" almost always means the server is not
        // running — and telling someone to pair again sends them to an operator
        // for something they already have.
        [] => anyhow::bail!(
            "no portal server is reachable. The usual reason is that it is not running; \
             if you have never paired with one, its operator shows a code with \
             `portal-server --pair` and you redeem it with `--pair <code>`",
        ),
        several if peer.is_some() => anyhow::bail!(
            "`{}` has {} listeners on this protocol and none of them is stale, which \
             should not happen",
            peer.unwrap_or_default(),
            several.len(),
        ),
        several => Err(NameTheServer(
            several.iter().map(|l| l.owner_endpoint.clone()).collect(),
        )
        .into()),
    }
}

/// More than one server could be meant, and none was named.
///
/// A type of its own because trying again does not settle it, which
/// [`crate::demand`] has to know.
#[derive(Debug)]
pub(crate) struct NameTheServer(pub(crate) Vec<String>);

impl std::fmt::Display for NameTheServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "paired with {} portal servers; name one with --peer: {}",
            self.0.len(),
            self.0.join(", "),
        )
    }
}

impl std::error::Error for NameTheServer {}

/// Connect with a hand-carried capability, which names its own listener.
async fn connect_on_a_capability(
    cfg: &P2pConfig,
    capability: &str,
    listener_id: &str,
    reg: Arc<Registration>,
) -> anyhow::Result<InitiatorSession> {
    InitiatorSession::connect_with_options(
        cfg,
        capability,
        listener_id,
        &[],
        "127.0.0.1:0".parse().expect("valid loopback addr"),
        RelayOptions {
            datapath_hook: None,
            unconnected: true,
            registration: Some(reg),
        },
    )
    .await
    .context("peer connect")
}

/// Everything after "we have a relay session": the peer QUIC, its direct-path
/// candidate, and the datagram pump. The same whichever way the session was
/// authorized, which is why it is here and not duplicated in both.
async fn open_the_peer_connection(
    session: InitiatorSession,
    reg: Arc<Registration>,
    routing: Routing,
    peers: Option<&PeerStore>,
    expected: Option<&str>,
    shutdown: &CancellationToken,
) -> anyhow::Result<Connected> {
    // A *name*, never an address: it is the per-endpoint FQDN the peer's relay
    // certificate is issued for, and its only DNS record points back at
    // loopback. `None` means the proxy has relay certificates disabled, and
    // then there is nothing to validate against.
    let (host, verify) = match session.peer_hostname() {
        Some(host) => (host.to_owned(), true),
        None => ("127.0.0.1".to_owned(), false),
    };

    // Who answered, against who was named; and what the peer signed about its
    // own key, held against what is kept about it (spec §8.6.5, §8.6.6).
    // Absent is ordinary for a peer never pinned; present means the handshake
    // has to produce that key.
    //
    // **The session is closed on a refusal**, rather than dropped: otherwise
    // the server goes on holding a relay leg for a client that has refused it,
    // and none of these refusals goes away on a retry.
    let pin = match isekai_p2p::peer::check_peer(&session.connection(), peers, expected) {
        Ok(pin) => pin,
        Err(refused) => {
            session.close().await;
            return Err(refused.into());
        }
    };
    if let Err(e) = isekai_p2p::peer::require_something_to_check(verify, pin.is_some()) {
        session.close().await;
        return Err(e);
    }

    // Resolved before the dial: the connection has to be *configured* for a
    // direct path before `start`, and the handshake can take a long time by
    // design. A later candidate is another matter — see the `reoffer` below,
    // which is what carries a direct path across a change of address.
    //
    // **And it is probed, as of phase 4.** `serve` above advertises the other
    // end's leg binding, which is the half this offer was waiting for — until
    // it landed, this candidate said where we could be reached to a peer with
    // no address to send to. `crate::path` is what happens once a path
    // validates.
    let candidates = match routing {
        Routing::PreferDirect => wait_for_observed(&session, shutdown).await,
        // **Not even waited for.** The wait is what the leg's observed-address
        // report is for, and asking for it here would cost up to
        // `OBSERVED_ADDRESS_WAIT` to arrive at the `None` this already knows.
        Routing::RelayOnly => {
            tracing::warn!(
                "staying on the relay: no direct-path candidate is offered, so no direct \
                 path will be probed. Every byte crosses the relay for the life of this \
                 session",
            );
            isekai_p2p::agent::ObservedAddresses::default()
        }
    };

    let peer = match transport::connect(
        Some(reg),
        &host,
        session.local_addr().port(),
        transport::ConnectOptions {
            verify,
            pin,
            candidates: candidates.clone(),
        },
        shutdown,
    )
    .await
    {
        Ok(peer) => peer,
        // Closed for the reason the refusals above are: dropping the session
        // only asks for the report, and a caller that ends on this error takes
        // the runtime away before it is made.
        Err(e) => {
            session.close().await;
            return Err(e);
        }
    };

    // The address offered above is the one the leg had a moment ago, and this
    // end's address moves: a renewed DHCP lease, SLAAC, a different network.
    // Without this the session drops to the relay at the first such change and
    // stays there (#358).
    //
    // On this session's own token, which is what `Connected::close` cancels
    // before it drains — the same arrangement `Sessions::start` below has, and
    // for the same reason: the task holds a `Connection` clone, and the drain
    // is a wait for msquic to have no live handles left.
    if !candidates.is_empty() {
        direct_path::reoffer(
            peer.connection().clone(),
            session.observed_address(),
            &candidates,
            shutdown.clone(),
        );
    }

    let sessions = crate::udp::Sessions::start(peer.connection().clone(), shutdown.clone());
    Ok(Connected {
        session,
        peer,
        sessions,
        shutdown: shutdown.clone(),
    })
}

/// Wait briefly for the relay leg's observed address.
///
/// **[`InitiatorSession::wait_for_observed`] now**, which is where this was: the
/// §3.25 lift took it down so an application outside this repository could reach
/// it, and what is left here is portal's answer to "how briefly"
/// ([`OBSERVED_ADDRESS_WAIT`]). An empty set means carry on relay-only -- a
/// missing report costs a direct path, not the forwarding.
async fn wait_for_observed(
    session: &InitiatorSession,
    shutdown: &CancellationToken,
) -> isekai_p2p::agent::ObservedAddresses {
    session
        .wait_for_observed(OBSERVED_ADDRESS_WAIT, shutdown)
        .await
}

/// How long to wait for the relay leg's observed address before dialing without
/// it. The report normally lands within a round trip of the leg coming up; if it
/// does not, forwarding over the relay matters more than a direct path.
const OBSERVED_ADDRESS_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(test)]
mod tests {
    use super::*;

    /// **A close abandoned halfway must not block whoever abandons it.** The
    /// connection stands for the relay leg: a handle still open when the
    /// future holding the registration goes away. Without the leak, the last
    /// reference drops here and `RegistrationClose` waits for that handle on
    /// this thread, which is the one that would have to release it.
    #[test]
    fn a_registration_with_live_handles_is_never_closed_by_a_drop() {
        let (done, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reg = Arc::new(Registration::new(&msquic::RegistrationConfig::default()).unwrap());
            let leg = msquic_async::Connection::new(&reg).unwrap();
            let held = NeverTheLast::new(&reg);
            let watching = Arc::downgrade(&reg);
            drop(reg);
            drop(held);
            let _ = done.send((watching, leg));
        });
        let (watching, leg) = waited
            .recv_timeout(Duration::from_secs(10))
            .expect("dropping it blocked in RegistrationClose");
        let reg = watching.upgrade().expect("leaked, so still there");
        // Taken back and closed properly: msquic aborts a process that ends
        // with a registration open.
        drop(leg);
        // SAFETY: the count is the one `NeverTheLast` forgot, and `reg` holds
        // another.
        unsafe { Arc::decrement_strong_count(Arc::as_ptr(&reg)) };
        assert_eq!(Arc::strong_count(&reg), 1);
    }

    /// And one msquic is finished with is let go, not leaked.
    #[test]
    fn a_released_registration_is_dropped() {
        let reg = Arc::new(Registration::new(&msquic::RegistrationConfig::default()).unwrap());
        let held = NeverTheLast::new(&reg);
        assert_eq!(Arc::strong_count(&reg), 2);
        held.release();
        assert_eq!(Arc::strong_count(&reg), 1);
    }

    /// A pairing is recorded, and starts the server's record over -- its pin
    /// dropped -- even when Identity cannot be asked, which is the inner
    /// error and not a failure of the pairing.
    #[tokio::test]
    async fn a_pairing_is_recorded_and_starts_the_record_over() {
        let dir = std::env::temp_dir().join(format!(
            "portal-core-remember-pairing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = PeerStore::in_dir(&dir, "portal");
        let server = format!("ep:{}", "ab".repeat(32));
        store.mark_sticky(&server).unwrap();
        let cfg = P2pConfig {
            identity_url: "http://127.0.0.1:1".to_owned(),
            identity_http3: false,
            proxy_url: String::new(),
            credential: isekai_p2p::Credential::auth0("AUTH0_AT", None, false),
            protocol: "isekai-portal-v1".to_owned(),
            device_name: None,
            token_ttl: None,
            endpoint: isekai_p2p::agent::EndpointIdentity::generate(),
            narrowing: Default::default(),
        };
        let asked = remember_pairing_in(&store, &cfg, &server).await.unwrap();
        assert!(asked.is_err(), "nothing answers at 127.0.0.1:1");
        let record = store.record(&server).unwrap().unwrap();
        assert!(record.paired);
        assert!(!record.sticky, "pairing again starts the record over");
        assert!(remember_pairing_in(&store, &cfg, "").await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A token is used again while it has time to spare, and not after it was
    /// refused.
    #[test]
    fn a_token_is_kept_while_it_is_worth_starting_on() {
        let with = |left| TokenCache(Some(("t".to_owned(), Instant::now() + left)));
        assert!(!TokenCache::default().has_one());
        assert!(with(TOKEN_WORTH_REUSING + Duration::from_secs(5)).has_one());
        assert!(!with(TOKEN_WORTH_REUSING - Duration::from_secs(5)).has_one());
        let mut refused = with(Duration::from_secs(900));
        refused.forget();
        assert!(!refused.has_one());
    }

    fn listener(owner: &str, protocol: &str, id: &str) -> ReachableListener {
        ReachableListener {
            listener_id: id.to_owned(),
            owner_endpoint: owner.to_owned(),
            protocol: protocol.to_owned(),
            metadata: None,
            expires_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    /// **The listener id is looked up, not remembered**, which is the whole of
    /// why a grant survives the server restarting: a restart gives it a new id
    /// and the same Endpoint ID, and this is what turns the second into the
    /// first.
    #[test]
    fn the_current_listener_is_found_by_the_endpoint_that_owns_it() {
        let reachable = [listener("ep:aaa", "isekai-portal-v1", "pl_after_restart")];
        let found = choose_listener(&reachable, "isekai-portal-v1", Some("ep:aaa"))
            .expect("the paired server");
        assert_eq!(found.listener_id, "pl_after_restart");
    }

    /// A camera and a portal on the same Endpoint are two listeners, and only
    /// one of them speaks this protocol. Connecting to the wrong one would fail
    /// at the ALPN, which is a much worse way to find out.
    #[test]
    fn a_listener_of_another_protocol_is_not_a_candidate() {
        let reachable = [
            listener("ep:aaa", "isekai-camera-v1", "pl_camera"),
            listener("ep:aaa", "isekai-portal-v1", "pl_portal"),
        ];
        let found = choose_listener(&reachable, "isekai-portal-v1", None).expect("the portal");
        assert_eq!(found.listener_id, "pl_portal");
    }

    /// **A server that was killed leaves its listener listed**, so a restart
    /// puts the same Endpoint there twice. That is the reconnect this whole
    /// mechanism exists for, and reading it as an ambiguity would break it —
    /// `--peer` cannot choose between two rows with one owner.
    #[test]
    fn a_stale_listener_does_not_make_its_own_endpoint_ambiguous() {
        let mut reachable = [
            listener("ep:aaa", "isekai-portal-v1", "pl_killed"),
            listener("ep:aaa", "isekai-portal-v1", "pl_running"),
        ];
        reachable[0].expires_at = "2026-01-01T00:00:00Z".to_owned();
        reachable[1].expires_at = "2026-01-01T00:05:00Z".to_owned();
        let found = choose_listener(&reachable, "isekai-portal-v1", None).expect("the live one");
        assert_eq!(
            found.listener_id, "pl_running",
            "the newest lease is the one still being renewed",
        );
    }

    /// **Only an empty answer is worth waiting on.** The Grant travels over
    /// the Gateway's event stream and arrives after the token that started its
    /// lease, so "nothing here yet" is a moment in a sequence.
    #[test]
    fn nothing_reachable_is_what_waiting_is_for() {
        let none: [ReachableListener; 0] = [];
        assert!(!matches(&none, "isekai-portal-v1", None));
        assert!(!matches(&none, "isekai-portal-v1", Some("ep:R1")));
    }

    /// The other refusals are decisions, and waiting makes none of them: a
    /// listener on another protocol will not become this one, and a peer this
    /// run did not name will not stop being there.
    #[test]
    fn a_listener_that_does_not_answer_the_question_is_not_one() {
        let reachable = [listener("ep:aaa", "isekai-camera-v1", "pl_camera")];
        assert!(
            !matches(&reachable, "isekai-portal-v1", None),
            "a camera is not a portal, however long we wait",
        );
        assert!(
            !matches(&reachable, "isekai-camera-v1", Some("ep:bbb")),
            "the protocol is right and the peer is not",
        );
        assert!(matches(&reachable, "isekai-camera-v1", Some("ep:aaa")));
        assert!(matches(&reachable, "isekai-camera-v1", None));
    }

    /// **The awkward cases are the whole reason this is a function.** Each one
    /// is something a person meets, and the message is all they get — so each
    /// says what to do rather than what went wrong.
    #[test]
    fn what_is_wrong_is_said_out_loud() {
        let none: [ReachableListener; 0] = [];
        let err = format!(
            "{:#}",
            choose_listener(&none, "isekai-portal-v1", None).expect_err("nothing to reach")
        );
        assert!(
            err.contains("not running"),
            "names the likely cause before the unlikely one: {err}",
        );

        let err = format!(
            "{:#}",
            choose_listener(&none, "isekai-portal-v1", Some("ep:zzz")).expect_err("no such peer")
        );
        assert!(
            err.contains("ep:zzz"),
            "names the peer that was asked for: {err}",
        );
        assert!(
            !err.contains("--peer"),
            "and does not suggest the flag that was already given: {err}",
        );

        let two = [
            listener("ep:aaa", "isekai-portal-v1", "pl_1"),
            listener("ep:bbb", "isekai-portal-v1", "pl_2"),
        ];
        let err = format!(
            "{:#}",
            choose_listener(&two, "isekai-portal-v1", None).expect_err("ambiguous")
        );
        assert!(
            err.contains("--peer") && err.contains("ep:aaa") && err.contains("ep:bbb"),
            "lists what to choose between: {err}",
        );
    }

    /// **Why `stopped` is a drop guard and not a `cancel()` after the await.**
    ///
    /// A panic in the session loop is one of the endings the token exists to
    /// report -- `portal-server` waits on it to decide whether to keep running
    /// -- and a line placed after the await is exactly the line a panic skips.
    /// Unwinding drops, so a guard covers it; this is the assertion that says
    /// the distinction is real and not a guess about tokio.
    #[tokio::test]
    async fn a_session_that_panics_still_reports_that_it_stopped() {
        let stopped = tokio_util::sync::CancellationToken::new();
        let ended = stopped.clone().drop_guard();
        let panicked = tokio::spawn(async move {
            let _ended = ended;
            panic!("the session loop came apart");
        });

        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), stopped.cancelled())
                .await
                .is_ok(),
            "a caller waiting on `stopped` would have waited forever"
        );
        assert!(panicked.await.is_err(), "and it really did panic");
    }
}
