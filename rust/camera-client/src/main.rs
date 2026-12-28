use bytes::Bytes;
use camera_core::{P2pConfig, PathEvent, RelayOptions, VideoRecvOptions};
use eframe::egui;
use egui_plot::{Line, Plot, PlotPoints};
use opencv::{core::AlgorithmHint, imgcodecs, prelude::*};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> eframe::Result<()> {
    isekai_link_utils::version_if_asked!();
    // `SSLKEYLOGFILE` is acted on here, by the app, and not by the libraries.
    isekai_link_utils::allow_sslkeylogfile();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
        .with_writer(std::io::stderr)
        .init();

    let reg = camera_core::new_registration().expect("open the msquic registration");

    // The usage statistics' run, started by the window past the privacy
    // policy and ended here once the window has closed.
    let usage = camera_ui::usage::Ending::default();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1400.0, 1000.0]),
        ..Default::default()
    };
    let res = eframe::run_native(
        "Camera Client App",
        options,
        // Before the first frame: egui ships no CJK faces, so without this
        // every Japanese character in the interface — the privacy policy above
        // all — draws as a blank box.
        Box::new(|cc| {
            let japanese = camera_ui::install_japanese(&cc.egui_ctx);
            Ok(Box::new(MyApp::new(
                Arc::clone(&reg),
                japanese,
                usage.clone(),
            )))
        }),
    );
    // Before the drain below: a report on its way uses the same msquic.
    usage.finish().await;

    // `run_native` has returned, so the app — and with it every connection it
    // was running — is dropped. Give msquic a moment to close what those tasks
    // held, then leave without running destructors: returning would drop the
    // registration, and `RegistrationClose` blocks on anything still open.
    if let Err(e) = &res {
        tracing::error!("camera client exited with an error: {e}");
    }
    camera_core::shutdown_and_exit(&reg, MSQUIC_DRAIN_TIMEOUT, i32::from(res.is_err())).await
}

/// How long to wait for msquic handles to close before leaving anyway.
const MSQUIC_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Draw the rolling RTT history as a line plot (values in milliseconds).
fn show_rtt_plot(ui: &mut egui::Ui, rtt_history: &VecDeque<f64>) {
    let points: PlotPoints<'_> = rtt_history
        .iter()
        .enumerate()
        .map(|(i, rtt)| [i as f64, *rtt])
        .collect();

    let line = Line::new("RTT", points);

    Plot::new("rtt_plot").height(200.0).show(ui, |plot_ui| {
        plot_ui.line(line);
    });
}

/// The proxy control plane, kept open between the actions that use it.
///
/// [`PeerDirectory::open`](camera_core::PeerDirectory::open) issues an Endpoint
/// Token from the Identity API and opens a QUIC connection to the proxy. Doing
/// that per button press means a token and a connection per press, and the
/// connect that follows a listing would make a second one — which is what the
/// directory exists to avoid. One is kept here and handed to whichever of
/// listing, pairing and connecting runs next.
struct ControlPlane {
    directory: camera_core::PeerDirectory,
    /// The thumbprint of the key it was opened with. A key rotation changes
    /// the key in use, and a plane opened with the old one is opened again
    /// -- whichever task finds it first, so one that began before the
    /// rotation cannot leave it on the retired key.
    jkt: String,
    /// The Proxy URL it was opened at. The field may have changed since, and
    /// a plane held from before would answer for the old Proxy -- while the
    /// caller takes the answer as the new one's, which is what the usage
    /// statistics are sent to (#559).
    proxy_url: String,
    /// When to stop using it. Short of the token's real expiry, so a call does
    /// not start on a token that runs out partway through.
    good_until: Instant,
}

/// How far ahead of a token's expiry to replace it.
const TOKEN_MARGIN: Duration = Duration::from_secs(30);

/// The open control plane, opening one first if there is none or the token it
/// holds is nearly out.
async fn control_plane<'a>(
    slot: &'a mut Option<ControlPlane>,
    cfg: &P2pConfig,
) -> anyhow::Result<&'a camera_core::PeerDirectory> {
    let jkt = cfg.endpoint.jkt();
    if slot.as_ref().is_none_or(|held| {
        held.good_until <= Instant::now() || held.jkt != jkt || held.proxy_url != cfg.proxy_url
    }) {
        let token = camera_core::issue_endpoint_token(cfg).await?;
        let life = Duration::from_secs(token.expires_in.max(0) as u64);
        *slot = Some(ControlPlane {
            directory: camera_core::PeerDirectory::open_with_token(cfg, &token.endpoint_token)?,
            good_until: Instant::now() + life.saturating_sub(TOKEN_MARGIN),
            jkt,
            proxy_url: cfg.proxy_url.clone(),
        });
    }
    Ok(&slot.as_ref().expect("just filled").directory)
}

/// What the key history's panel says about this app.
const KEY_LOG_PROGRAM: camera_ui::key_log::Program = camera_ui::key_log::Program {
    after_rotate: "The next connect hands it to the proxy and then Identity, and a connect \
                   after the old key's tokens have run out puts the new key in place.",
    issue_where: "Issue it under \"Key history\" in the window",
};

/// How long a disconnect waits for the connection task to report itself closed
/// before killing it.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(4);

/// Shared runtime state of a P2P connection, updated by the async task and read
/// by the UI.
#[derive(Default)]
struct P2pShared {
    status: String,
    connection_id: Option<String>,
}

struct MyApp {
    /// One registration for every connection this app makes. msquic looks
    /// bindings up per registration, so the video connection and the relay leg
    /// have to share one for a direct path to be openable at all.
    reg: Arc<msquic_async::Registration>,
    identity_url: String,
    proxy_url: String,
    auth0_token: String,
    /// Where a device sign-in's tokens are kept, so a restart does not need
    /// another one.
    auth0_store_path: String,
    /// The device sign-in, and what to show while it runs.
    auth0_login: camera_core::auth0::BrowserSignIn,
    /// Set once tokens exist, from a sign-in or from `auth0_store_path`. What
    /// keeps a long viewing session's Endpoint Token renewable past the access
    /// token's few hours.
    auth0_source: Option<Arc<camera_core::auth0::RefreshingAuth0Token>>,
    key_path: String,
    protocol: String,
    register: bool,
    capability: String,
    listener_id: String,
    /// The Endpoint the selected camera was listed as, kept from the moment it
    /// was picked. Re-reading it from the listing at connect time would let the
    /// proxy switch the check off by dropping the listener from the next
    /// listing. Empty for a listener id typed in by hand.
    expected_endpoint: String,
    /// Cameras this Endpoint may connect to, or `None` before the proxy has
    /// been asked. "no cameras" and "not asked yet" have to look different on
    /// screen: someone who paired a camera yesterday should not be shown a bare
    /// "none" and conclude it has been lost.
    cameras: Arc<Mutex<Option<Vec<camera_core::ReachableListener>>>>,
    /// Whether the automatic first listing has been asked for, so it happens
    /// once rather than every frame.
    cameras_requested: bool,
    /// A pairing code being typed or pasted in, and what the last attempt said.
    pairing_code: String,
    pairing_status: Arc<Mutex<Option<String>>>,
    /// The control plane, held open across button presses. See [`ControlPlane`].
    control_plane: Arc<tokio::sync::Mutex<Option<ControlPlane>>>,
    my_endpoint_id: Option<String>,
    p2p_shared: Arc<Mutex<P2pShared>>,

    connected: bool,
    rx: Option<mpsc::Receiver<(u64, Bytes)>>,
    /// The connection task, kept as a join handle rather than an abort handle
    /// so disconnecting can let it report the connection closed first.
    p2p_task: Option<tokio::task::JoinHandle<()>>,
    shutdown: Option<CancellationToken>,
    texture: Option<egui::TextureHandle>,
    rtt_rx: Option<mpsc::Receiver<f64>>,
    rtt_history: VecDeque<f64>,

    // Path migration.
    /// true while on the initial (relay) path, false once migrated to the
    /// direct path. Follows what the connection *reports*, not what was asked
    /// for, so a failed switch does not leave the label lying.
    is_isekai_link: bool,
    /// The path the connection started on — over Isekai Link.
    isekai_link_path: Option<(SocketAddr, SocketAddr)>,
    /// A validated direct path, once one is available.
    p2p_path: Option<(SocketAddr, SocketAddr)>,
    /// Path changes reported by the connection task.
    path_rx: Option<mpsc::Receiver<PathEvent>>,
    /// Requests the connection task migrate to the given (local, remote) path.
    migrate_tx: Option<mpsc::Sender<(SocketAddr, SocketAddr)>>,

    /// The privacy policy, until it has been agreed to. Nothing else in the
    /// window is reachable while it has not been.
    consent: camera_ui::ConsentGate,
    /// The usage statistics: asked once, then in their own section.
    usage: camera_ui::usage::UsagePanel,
    /// This Endpoint's own key history: where it stands, and what can be done
    /// with it. Read once the policy has been agreed to.
    key_log: camera_ui::key_log::KeyLogPanel,
    /// The daily cross-check of the cameras' key histories with Identity
    /// (`isekai_p2p::cross_check::keep_checking`). Started once the policy
    /// has been agreed to, and aborted when the app is dropped.
    cross_checking: Option<tokio::task::AbortHandle>,
}

impl MyApp {
    fn new(
        reg: Arc<msquic_async::Registration>,
        japanese: bool,
        usage: camera_ui::usage::Ending,
    ) -> Self {
        Self {
            reg,
            identity_url: "https://identity.isekai.tools:9443".to_string(),
            proxy_url: "https://link.isekai.tools:6443".to_string(),
            auth0_token: String::new(),
            auth0_store_path: "camera-client-auth0.json".to_string(),
            auth0_login: camera_core::auth0::BrowserSignIn::default(),
            // Filled in below from whatever a previous sign-in left behind.
            auth0_source: None,
            key_path: "camera-client-endpoint.pem".to_string(),
            protocol: camera_core::CAMERA_PROTOCOL.to_string(),
            register: true,
            capability: String::new(),
            listener_id: String::new(),
            expected_endpoint: String::new(),
            cameras: Arc::new(Mutex::new(None)),
            cameras_requested: false,
            pairing_code: String::new(),
            pairing_status: Arc::new(Mutex::new(None)),
            control_plane: Arc::new(tokio::sync::Mutex::new(None)),
            my_endpoint_id: None,
            p2p_shared: Arc::new(Mutex::new(P2pShared::default())),
            connected: false,
            rx: None,
            p2p_task: None,
            shutdown: None,
            texture: None,
            rtt_rx: None,
            rtt_history: VecDeque::new(),
            is_isekai_link: true,
            isekai_link_path: None,
            p2p_path: None,
            path_rx: None,
            migrate_tx: None,
            consent: camera_ui::ConsentGate::new("camera-client", japanese),
            usage: camera_ui::usage::UsagePanel::new(
                "camera-client",
                env!("CARGO_PKG_VERSION"),
                japanese,
                usage,
            ),
            key_log: camera_ui::key_log::KeyLogPanel::new(
                KEY_LOG_PROGRAM,
                "camera-client-next-key.json",
            ),
            cross_checking: None,
        }
        .with_stored_auth0()
    }

    /// Pick up the tokens a previous sign-in left, so a viewer that has been
    /// signed in once comes back up signed in.
    ///
    /// A missing or unreadable file is the normal first-run state, not an error
    /// to report.
    fn with_stored_auth0(mut self) -> Self {
        let path = std::path::Path::new(&self.auth0_store_path);
        if let Ok(tokens) = camera_core::auth0::RefreshingAuth0Token::load(path) {
            self.auth0_login = camera_core::auth0::BrowserSignIn::restored();
            self.auth0_source = Some(camera_core::auth0::RefreshingAuth0Token::with_sign_in(
                camera_core::auth0::Auth0Config::default(),
                tokens,
                Some(path.to_path_buf()),
                // So a refresh token that has been revoked since shows up as
                // "sign in again" rather than only as a warning every renewal.
                Some(self.auth0_login.clone()),
            ));
        }
        self
    }

    /// Move a finished sign-in onto `self`, which the UI thread owns.
    fn take_finished_sign_in(&mut self) {
        if let Some(tokens) = self.auth0_login.take_tokens() {
            self.auth0_source = Some(camera_core::auth0::RefreshingAuth0Token::with_sign_in(
                camera_core::auth0::Auth0Config::default(),
                tokens,
                Some(std::path::PathBuf::from(&self.auth0_store_path)),
                Some(self.auth0_login.clone()),
            ));
        }
    }

    /// Load (or generate) the Endpoint key and show its id, so the operator can
    /// give it to the server before it issues a capability.
    fn load_endpoint_id(&mut self) {
        match camera_core::load_or_generate_endpoint(std::path::Path::new(&self.key_path)) {
            Ok(endpoint) => self.my_endpoint_id = Some(endpoint.endpoint_id().to_owned()),
            Err(e) => self.p2p_shared.lock().unwrap().status = format!("key error: {e:#}"),
        }
    }

    fn connect_p2p(&mut self) {
        // Before anything is wired up, so a bad key path leaves the app in the
        // state it was already in rather than half-connected.
        let cfg = match self.p2p_config() {
            Ok(cfg) => cfg,
            Err(e) => {
                self.p2p_shared.lock().unwrap().status = format!("key error: {e:#}");
                return;
            }
        };
        let (tx, rx) = mpsc::channel::<(u64, Bytes)>(100);
        let (rtt_tx, rtt_rx) = mpsc::channel::<f64>(100);
        let (path_tx, path_rx) = mpsc::channel::<PathEvent>(16);
        let (migrate_tx, migrate_rx) = mpsc::channel::<(SocketAddr, SocketAddr)>(10);
        self.rtt_rx = Some(rtt_rx);
        self.path_rx = Some(path_rx);
        self.migrate_tx = Some(migrate_tx);
        let reg = Arc::clone(&self.reg);
        let shutdown = CancellationToken::new();
        self.shutdown = Some(shutdown.clone());
        *self.p2p_shared.lock().unwrap() = P2pShared {
            status: "P2P: connecting...".to_string(),
            connection_id: None,
        };

        let shared = Arc::clone(&self.p2p_shared);
        let plane = Arc::clone(&self.control_plane);
        let capability = self.capability.trim().to_string();
        let listener_id = self.listener_id.trim().to_string();
        // Which camera the operator means, as an Endpoint rather than a
        // listener: a listener is whichever one the camera started most
        // recently, but the Endpoint is what pairing recorded.
        let expected_endpoint = self.expected_endpoint.clone();
        let key_path = self.key_path.clone();
        let key_log = self.key_log.refresher();
        // Where the usage statistics go, once this Proxy has answered (#559).
        let usage_to = self.usage.destination();

        let handle = tokio::spawn(async move {
            // **A key rotation goes on here**, before the connect uses the
            // key: a connect is this viewer's "next start" ("Rotate key"
            // starts one). Never fatal. No certificate key: a viewer holds
            // no certificate, so its history goes to the proxy without an
            // attestation.
            // A control plane held open with the key this replaces is opened
            // again with the one now in use ([`ControlPlane::jkt`]).
            let cfg = camera_core::key_continuity::carry_rotation_on(
                cfg,
                std::path::Path::new(&key_path),
                None,
            )
            .await;
            // The panel, read now that the rotation is carried on: whether
            // the connect goes on to work or not (#520).
            key_log.clone().anew(key_path.clone()).await;
            // The relay leg goes on a shared, unconnected socket so a direct
            // path can be opened from its binding, and on the app's
            // registration so the video connection can share it.
            let local_bind = "127.0.0.1:0".parse().expect("valid loopback addr");
            let relay_options = RelayOptions {
                datapath_hook: None,
                unconnected: true,
                registration: Some(Arc::clone(&reg)),
            };
            // An empty capability means there is nothing to present, which is
            // the point of a grant: the proxy already holds the authorization,
            // so only the listener's id is needed. Leaving the field filled
            // still uses the capability, so the old flow is unchanged.
            let connect = if camera_core::connects_on_grant(&capability) {
                // Over the control plane that listed this camera, so acting on
                // the answer does not cost a second Endpoint Token and a second
                // QUIC connection to the proxy. The lock is held only for as
                // long as the connect takes to set up.
                let mut slot = plane.lock().await;
                // **Both arms answer in `anyhow`**, because the two halves
                // fail differently now: opening the control plane is still
                // `anyhow`, and the connect itself answers `SessionError`
                // (§7 stage 4). The status line below prints the chain either
                // way, which is all this caller does with it.
                match control_plane(&mut slot, &cfg).await {
                    Ok(dir) => dir
                        .connect(&cfg, &listener_id, &[], local_bind, relay_options)
                        .await
                        .map_err(anyhow::Error::from),
                    Err(e) => Err(e),
                }
            } else {
                camera_core::InitiatorSession::connect_with_options(
                    &cfg,
                    &capability,
                    &listener_id,
                    &[],
                    local_bind,
                    relay_options,
                )
                .await
                .map_err(anyhow::Error::from)
            };
            let session = match connect {
                Ok(session) => {
                    // The Proxy answered at this URL: the usage statistics,
                    // if shared, go there and nowhere else (#559).
                    usage_to.used(&cfg.proxy_url);
                    session
                }
                Err(e) => {
                    shared.lock().unwrap().status = format!("connect error: {e:#}");
                    return;
                }
            };
            // Who answered, against who was meant. The pin below proves the
            // peer holds the key its Endpoint signed for; this is what says
            // that Endpoint is the camera the operator paired with, and the
            // proxy names both.
            match camera_core::paired::check(
                &expected_endpoint,
                session.connection().peer_endpoint.as_deref(),
            ) {
                // Said either way. A connection that was held against a pairing
                // and one that had nothing to be held against both go on to
                // stream, and only one of them is protected.
                Ok(outcome @ camera_core::paired::Checked::AgainstPairing) => {
                    tracing::info!(peer = %expected_endpoint, "{outcome}")
                }
                Ok(outcome) => tracing::info!("{outcome}"),
                Err(e) => {
                    shared.lock().unwrap().status = format!("refused: {e}");
                    tracing::error!("{e}");
                    // Tell the proxy the connection is over. Every other way
                    // out of this task closes the session, and without it the
                    // camera goes on holding a relay leg for a viewer that has
                    // already refused it — and this is the one failure that
                    // repeats on every retry.
                    session.close().await;
                    return;
                }
            }
            let local_port = session.local_addr().port();
            // Dial the peer's loopback FQDN (which resolves to 127.0.0.1) so the
            // per-endpoint relay certificate can be validated. When the proxy has
            // relay certificates disabled, fall back to 127.0.0.1 unvalidated.
            let (hostname, verify) = match session.peer_hostname() {
                Some(host) => (host.to_string(), true),
                None => ("127.0.0.1".to_string(), false),
            };
            // What the peer signed about its own key, if it has said anything,
            // held against what this device keeps about it: its key history
            // and whether it has been pinned before (§8.6.5, §8.6.6). Absent
            // is ordinary for a peer never pinned; for one that has been, it
            // is refused.
            let store = match camera_core::paired::store() {
                Ok(store) => Some(store),
                Err(e) => {
                    // No configuration directory: nothing is kept, as before
                    // P2b, and said so.
                    tracing::warn!("{e:#}; no record of pinned peers is kept");
                    None
                }
            };
            let pin = match camera_core::check_peer(&session.connection(), store.as_ref(), None) {
                Ok(pin) => pin,
                Err(e) => {
                    shared.lock().unwrap().status = format!("refused: {e}");
                    tracing::error!("{e}");
                    // Closed for the same reason as a wrong peer above.
                    session.close().await;
                    return;
                }
            };
            if let Err(e) = camera_core::require_something_to_check(verify, pin.is_some()) {
                shared.lock().unwrap().status = format!("refused: {e}");
                tracing::error!("{e}");
                // Closed for the same reason as a wrong peer above: otherwise
                // the camera goes on holding a relay leg for a viewer that
                // has refused it.
                session.close().await;
                return;
            }
            {
                let mut s = shared.lock().unwrap();
                s.connection_id = Some(session.connection_id().to_string());
                s.status = format!(
                    "connected; give connection id to the server, then it streams: {}",
                    session.connection_id()
                );
            }
            // Where this viewer's key history stands, and handing it over:
            // beside the connection, never in its way.
            tokio::spawn(key_log.run(key_path, Some(cfg.clone())));

            // Receiving establishes once the server binds the relay for this
            // connection id. `receive_frames` retries the video handshake across
            // that gap (the server may bind seconds later, when a human pastes
            // the connection id), so dialing now is safe. The `session` stays
            // alive to hold the relay leg.
            // Watched alongside the receive rather than left to the leg being
            // torn down: a session on a direct path is not carried by the leg,
            // and one that is would go quiet and time out half a minute later
            // without ever saying why.
            let ended = session.ended();
            let pinned = pin.is_some();
            tokio::select! {
                received = camera_core::receive_frames_with(
                    &hostname,
                    local_port,
                    tx,
                    shutdown,
                    VideoRecvOptions {
                        registration: Some(reg),
                        verify,
                        pin,
                        observed: Some(session.observed_address()),
                        path_events: Some(path_tx),
                        migrate: Some(migrate_rx),
                        rtt: Some(rtt_tx),
                    },
                ) => {
                    if let Err(e) = received {
                        // A refused certificate says what to do about it:
                        // connecting again is refused the same way (#517).
                        shared.lock().unwrap().status = match camera_core::refused_for_good(&e, pinned) {
                            Some(said) => format!("refused: {said}"),
                            None => format!("receive error: {e:#}"),
                        };
                    }
                }
                () = ended.cancelled() => {
                    shared.lock().unwrap().status =
                        "the proxy no longer allows this endpoint on the connection; \
                         the session has ended"
                            .to_string();
                }
            }
            session.close().await;
        });

        self.p2p_task = Some(handle);
        self.rx = Some(rx);
        self.connected = true;
    }

    fn disconnect(&mut self) {
        if let Some(token) = self.shutdown.take() {
            token.cancel();
        }
        if let Some(mut handle) = self.p2p_task.take() {
            // Let this one wind down rather than killing it. The last thing it
            // does is close the session, and the first thing closing does is
            // tell the proxy the connection is over — without which the camera
            // goes on holding its relay leg for us, and does not pick up
            // whoever else is waiting, until the proxy expires the connection.
            // Aborted only if winding down does not finish.
            tokio::spawn(async move {
                if tokio::time::timeout(DISCONNECT_TIMEOUT, &mut handle)
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        "P2P connection task did not stop within {DISCONNECT_TIMEOUT:?}; aborting"
                    );
                    handle.abort();
                }
            });
        }
        self.rx = None;
        self.rtt_rx = None;
        self.path_rx = None;
        self.migrate_tx = None;
        self.is_isekai_link = true;
        self.isekai_link_path = None;
        self.p2p_path = None;
        self.connected = false;
        self.texture = None;
        *self.p2p_shared.lock().unwrap() = P2pShared::default();
    }

    /// Ask the connection to switch between the Isekai Link path and a
    /// validated direct path.
    ///
    /// The label is *not* flipped here: `is_isekai_link` follows the
    /// `Activated` event, so a switch that fails leaves the UI telling the
    /// truth about where the traffic actually is.
    fn migrate(&mut self) {
        let Some(migrate_tx) = self.migrate_tx.as_ref() else {
            return;
        };
        let target = if self.is_isekai_link {
            self.p2p_path
        } else {
            self.isekai_link_path
        };
        match target {
            Some((local_addr, remote_addr)) => {
                tracing::info!("Requesting migration to local {local_addr}, remote {remote_addr}");
                let _ = migrate_tx.try_send((local_addr, remote_addr));
            }
            None => tracing::warn!("No path available to migrate to"),
        }
    }

    /// Apply the path changes the connection task reported.
    fn drain_path_events(&mut self) {
        let Some(path_rx) = &mut self.path_rx else {
            return;
        };
        while let Ok(event) = path_rx.try_recv() {
            match event {
                PathEvent::Relay { local, remote } => self.isekai_link_path = Some((local, remote)),
                PathEvent::DirectValidated { local, remote } => {
                    self.p2p_path = Some((local, remote))
                }
                PathEvent::Activated { local, remote } => {
                    self.is_isekai_link = Some((local, remote)) == self.isekai_link_path;
                }
            }
        }
    }

    /// The config the control-plane calls need. Same values the connect uses;
    /// built here so listing and pairing do not have to wait for a connection.
    fn p2p_config(&self) -> anyhow::Result<P2pConfig> {
        let endpoint =
            camera_core::load_or_generate_endpoint(std::path::Path::new(&self.key_path))?;
        Ok(self.config_for(endpoint))
    }

    /// [`Self::p2p_config`], for an Endpoint already loaded.
    fn config_for(&self, endpoint: camera_core::EndpointIdentity) -> P2pConfig {
        P2pConfig {
            narrowing: Default::default(),
            identity_url: self.identity_url.clone(),
            identity_http3: false,
            proxy_url: self.proxy_url.clone(),
            // The refreshing source when the operator has signed in. Without it
            // the pasted token is all there is, and the Endpoint Token stops
            // renewing when it expires — which on a viewer means the session
            // cannot report itself closed or open anything new.
            credential: camera_core::Credential::auth0(
                self.auth0_token.clone(),
                self.auth0_source
                    .clone()
                    .map(|s| s as Arc<dyn camera_core::Auth0TokenSource>),
                self.register,
            ),
            protocol: self.protocol.clone(),
            device_name: Some("camera-client".to_string()),
            token_ttl: None,
            endpoint,
        }
    }

    /// Ask the proxy which cameras this device may connect to.
    fn refresh_cameras(&self) {
        let cfg = match self.p2p_config() {
            Ok(cfg) => cfg,
            Err(e) => {
                *self.pairing_status.lock().unwrap() = Some(format!("key error: {e:#}"));
                return;
            }
        };
        let plane = Arc::clone(&self.control_plane);
        let cameras = Arc::clone(&self.cameras);
        let status = Arc::clone(&self.pairing_status);
        let usage_to = self.usage.destination();
        tokio::spawn(async move {
            let mut slot = plane.lock().await;
            let dir = match control_plane(&mut slot, &cfg).await {
                Ok(dir) => dir,
                Err(e) => {
                    *status.lock().unwrap() = Some(format!("control plane: {e:#}"));
                    return;
                }
            };
            match dir.reachable().await {
                Ok(found) => {
                    // The Proxy answered the list (#559).
                    usage_to.used(&cfg.proxy_url);
                    *cameras.lock().unwrap() = Some(camera_core::one_per_camera(found));
                    *status.lock().unwrap() = None;
                }
                Err(e) => *status.lock().unwrap() = Some(format!("list failed: {e:#}")),
            }
        });
    }

    /// Start the daily cross-check of the paired and pinned cameras' key
    /// histories with Identity, once (`isekai_p2p::cross_check`).
    ///
    /// **Only after the privacy policy has been agreed to**, like everything
    /// else that reaches the service. The Identity URL is the one set when it
    /// starts.
    fn start_cross_checking(&mut self) {
        if self.cross_checking.is_some() {
            return;
        }
        let store = match camera_core::paired::store() {
            Ok(store) => store,
            Err(e) => {
                tracing::warn!("{e:#}; the cameras' key histories are not cross-checked");
                // Not tried again every frame.
                self.cross_checking = Some(tokio::spawn(async {}).abort_handle());
                return;
            }
        };
        let identity = camera_core::Identity::new(self.identity_url.clone(), false);
        self.cross_checking = Some(
            tokio::spawn(camera_core::cross_check::keep_checking(identity, store)).abort_handle(),
        );
    }

    /// Redeem a code the camera displayed. Nothing goes back the other way.
    fn pair(&self, code: String) {
        let cfg = match self.p2p_config() {
            Ok(cfg) => cfg,
            Err(e) => {
                *self.pairing_status.lock().unwrap() = Some(format!("key error: {e:#}"));
                return;
            }
        };
        let plane = Arc::clone(&self.control_plane);
        let cameras = Arc::clone(&self.cameras);
        let status = Arc::clone(&self.pairing_status);
        tokio::spawn(async move {
            let mut slot = plane.lock().await;
            let dir = match control_plane(&mut slot, &cfg).await {
                Ok(dir) => dir,
                Err(e) => {
                    *status.lock().unwrap() = Some(format!("control plane: {e:#}"));
                    return;
                }
            };
            match dir.pair(&code, Some("camera-client")).await {
                Ok(grant) => {
                    // Pairing is the one moment an Endpoint ID arrives from
                    // outside the proxy — it was read off the camera and typed
                    // in here. Remembered now because there is no later chance
                    // to learn it the same way.
                    //
                    // A device that cannot write the list still pairs: refusing
                    // would turn a check that was not there yesterday into a
                    // reason pairing fails.
                    if let Err(e) = camera_core::paired::remember(&grant.owner_endpoint) {
                        tracing::warn!(
                            "paired, but could not remember which Endpoint: {e:#}; later \
                             connections to this camera cannot be checked against it",
                        );
                    } else {
                        // The camera's key history from Identity, straight
                        // away: pairing has just started its record over. Not
                        // fatal; the connect learns it from the proxy, and
                        // the daily check asks again. **A task of its own**,
                        // so that the pairing's status and the control plane
                        // (held here) do not wait on Identity.
                        let cfg = cfg.clone();
                        let endpoint = grant.owner_endpoint.clone();
                        tokio::spawn(async move {
                            camera_core::paired::cross_check(&cfg, &endpoint).await;
                        });
                    }
                    // Read the list back straight away rather than making the
                    // operator work out that a refresh is now needed — and it
                    // is also where the camera's own name comes from, which is
                    // what they will recognise it by.
                    let mut named = None;
                    if let Ok(found) = dir.reachable().await {
                        // Matched on the owner Endpoint, not the listener id:
                        // the grant is against the device, and the listener it
                        // is running is whichever one it started most recently.
                        let found = camera_core::one_per_camera(found);
                        named = found
                            .iter()
                            .find(|c| c.owner_endpoint == grant.owner_endpoint)
                            .and_then(camera_core::display_name)
                            .map(str::to_owned);
                        *cameras.lock().unwrap() = Some(found);
                    }
                    let name = named.unwrap_or(grant.owner_endpoint);
                    *status.lock().unwrap() = Some(format!("paired with {name}"));
                }
                // The proxy answers every pairing failure the same way, so
                // there is nothing more specific to report than this.
                Err(e) => *status.lock().unwrap() = Some(format!("pairing failed: {e:#}")),
            }
        });
    }

    /// Cameras to pick from, and how to add one.
    fn cameras_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Cameras");
        let cameras = self.cameras.lock().unwrap().clone();
        let cameras = match &cameras {
            None => {
                ui.label("not read yet");
                &[][..]
            }
            Some(cameras) if cameras.is_empty() => {
                ui.label("none — pair with a camera below");
                &[][..]
            }
            Some(cameras) => cameras.as_slice(),
        };
        for camera in cameras {
            ui.horizontal(|ui| {
                let name = camera_core::display_name(camera).unwrap_or(&camera.listener_id);
                let selected = self.listener_id == camera.listener_id;
                if ui.selectable_label(selected, name).clicked() {
                    // Selecting a camera is all the connect needs: a grant is
                    // already in place, so there is no capability to go with it.
                    self.listener_id = camera.listener_id.clone();
                    // Which Endpoint that listener is said to belong to, kept
                    // so connecting can hold the proxy's answer against it.
                    self.expected_endpoint = camera.owner_endpoint.clone();
                    self.capability.clear();
                }
            });
        }
        ui.horizontal(|ui| {
            if ui.button("Refresh").clicked() {
                self.refresh_cameras();
            }
            ui.label("Pairing code:");
            ui.text_edit_singleline(&mut self.pairing_code);
            if ui.button("Pair").clicked() {
                // Whatever a scanner put in the field, or what someone read off
                // the camera's screen — both arrive here, and go on **as they
                // are**: a scanned URI names the camera's Endpoint, which the
                // pairing is held to.
                let input = self.pairing_code.trim().to_owned();
                if !input.is_empty() {
                    self.pair(input);
                    self.pairing_code.clear();
                }
            }
        });
        if let Some(status) = self.pairing_status.lock().unwrap().as_ref() {
            ui.label(egui::RichText::new(status).small().weak());
        }
    }

    /// Signing in, and the pasted token that used to be the only way.
    ///
    /// Returns whether the session is signed in — which is also the answer to
    /// "is there a credential to list cameras with", and to whether the pasted
    /// field is worth showing at all.
    ///
    /// The paste stays because it is the only thing that works with no browser
    /// in reach, but it is the short-lived option: it expires, and when it does
    /// the Endpoint Token behind every proxy call stops being renewable.
    fn auth0_ui(&mut self, ui: &mut egui::Ui, enabled: bool) -> bool {
        self.take_finished_sign_in();
        let state = self.auth0_login.state();
        ui.horizontal(|ui| {
            ui.label("Auth0:       ");
            match &state {
                camera_core::auth0::SignInState::SignedIn => {
                    ui.label("signed in — the token renews itself");
                    if ui
                        .add_enabled(enabled, egui::Button::new("Sign out"))
                        .clicked()
                    {
                        let _ = std::fs::remove_file(&self.auth0_store_path);
                        self.auth0_source = None;
                        self.auth0_login.sign_out();
                    }
                }
                camera_core::auth0::SignInState::Waiting { url } => {
                    // No code to transcribe: the browser redirects back to a
                    // loopback port this process is already listening on.
                    ui.label("finish signing in:");
                    ui.hyperlink_to("open the page", url);
                }
                camera_core::auth0::SignInState::SignedOut
                | camera_core::auth0::SignInState::Failed(_) => {
                    if ui
                        .add_enabled(enabled, egui::Button::new("Sign in"))
                        .clicked()
                    {
                        self.auth0_login.start(
                            camera_core::auth0::Auth0Config::default(),
                            Some(std::path::PathBuf::from(&self.auth0_store_path)),
                        );
                    }
                }
            }
        });
        if let camera_core::auth0::SignInState::Failed(e) = &state {
            ui.colored_label(egui::Color32::LIGHT_RED, format!("sign-in failed: {e}"));
        }
        matches!(state, camera_core::auth0::SignInState::SignedIn)
    }

    fn p2p_settings_ui(&mut self, ui: &mut egui::Ui) {
        let enabled = !self.connected;
        let field = |ui: &mut egui::Ui, label: &str, value: &mut String, password: bool| {
            ui.horizontal(|ui| {
                ui.label(label);
                ui.add_enabled(
                    enabled,
                    egui::TextEdit::singleline(value)
                        .desired_width(320.0)
                        .password(password),
                )
            })
            .inner
        };
        field(ui, "Identity URL:", &mut self.identity_url, false);
        field(ui, "Proxy URL:   ", &mut self.proxy_url, false);
        let signed_in = self.auth0_ui(ui, enabled);
        let token_field =
            (!signed_in).then(|| field(ui, "Auth0 token: ", &mut self.auth0_token, true));
        field(ui, "Key path:    ", &mut self.key_path, false);
        field(ui, "Protocol:    ", &mut self.protocol, false);
        ui.add_enabled(
            enabled,
            egui::Checkbox::new(&mut self.register, "Register endpoint on connect"),
        );
        // As soon as there is a credential to ask with — and not while it is
        // still being typed — find out what this device can reach. Waiting for
        // someone to press Refresh means the list below reads "none" to a
        // person who paired a camera yesterday. Signing in is a credential too,
        // and one nobody is mid-way through typing.
        let credential_ready = signed_in
            || (!self.auth0_token.trim().is_empty()
                && !token_field.map(|f| f.has_focus()).unwrap_or(false));
        if !self.cameras_requested && credential_ready {
            self.cameras_requested = true;
            self.refresh_cameras();
        }
        ui.add_enabled_ui(enabled, |ui| self.cameras_ui(ui));
        ui.separator();
        // The values a camera used to have to read out. Still here for a proxy
        // without grants, and for working around anything the automatic path
        // gets wrong.
        egui::CollapsingHeader::new("Enter a listener by hand")
            .default_open(false)
            .show(ui, |ui| {
                field(ui, "Capability:  ", &mut self.capability, false);
                // A listener typed in here is not the one that was picked
                // from the list, so the Endpoint that came with that pick no
                // longer describes it — left standing it would refuse a
                // perfectly good hand-carried connection, naming a camera the
                // operator is not asking for.
                if field(ui, "Listener ID: ", &mut self.listener_id, false).changed() {
                    self.expected_endpoint.clear();
                }
                ui.label(
                    egui::RichText::new(
                        "An empty Capability connects on a standing grant, which is what \
                         pairing creates.",
                    )
                    .small()
                    .weak(),
                );
                // Step 1 of that exchange: reveal this Endpoint's id, which the
                // camera needs before it can issue a capability. Pairing does
                // not need it — the code carries the introduction instead.
                if ui
                    .add_enabled(enabled, egui::Button::new("Show my Endpoint ID"))
                    .clicked()
                {
                    self.load_endpoint_id();
                }
                if let Some(endpoint_id) = &self.my_endpoint_id {
                    ui.horizontal(|ui| {
                        ui.label("My Endpoint ID:");
                        ui.monospace(endpoint_id.as_str());
                    });
                }
            });
    }

    /// This Endpoint's own key history. Read from the files beside the key
    /// the first time it is drawn; a connect hands it over and reads it
    /// again.
    fn key_log_ui(&mut self, ui: &mut egui::Ui) {
        // Again when the key path names another key (#520).
        self.key_log.read_for(&self.key_path);
        if let Some(action) = self.key_log.ui(ui) {
            // Issuing hands the history over with it, and sending again
            // needs it. **Loaded, never generated**: the key path can have
            // been changed since the panel was read, and a key made here
            // would get a history nobody has paired with.
            let cfg = camera_core::load_endpoint(std::path::Path::new(&self.key_path))
                .ok()
                .map(|endpoint| self.config_for(endpoint));
            self.key_log.act(action, &self.key_path, cfg);
        }
    }

    /// Which path the traffic is on, and what it could move to.
    fn path_status_ui(&self, ui: &mut egui::Ui) {
        let show = |ui: &mut egui::Ui,
                    label: &str,
                    path: Option<(SocketAddr, SocketAddr)>,
                    active: bool| {
            let text = match path {
                Some((local, remote)) => format!("{local} -> {remote}"),
                None => "not available".to_owned(),
            };
            ui.horizontal(|ui| {
                ui.label(if active {
                    format!("▶ {label}:")
                } else {
                    format!("   {label}:")
                });
                ui.monospace(text);
            });
        };
        show(
            ui,
            "Isekai Link path",
            self.isekai_link_path,
            self.is_isekai_link,
        );
        show(ui, "Direct path     ", self.p2p_path, !self.is_isekai_link);
    }

    fn p2p_status_ui(&self, ui: &mut egui::Ui) {
        let (status, connection_id) = {
            let shared = self.p2p_shared.lock().unwrap();
            (shared.status.clone(), shared.connection_id.clone())
        };
        if !status.is_empty() {
            ui.label(format!("P2P: {status}"));
        }
        // Step 3: reveal the connection id for the server to bind.
        if let Some(connection_id) = connection_id {
            ui.horizontal(|ui| {
                ui.label("Connection ID:");
                ui.monospace(connection_id.as_str());
            });
        }
    }
}

impl Drop for MyApp {
    fn drop(&mut self) {
        // Closing the window drops the app, which is the only chance to stop
        // the connection task. Without this its msquic handles stay open and
        // the drain in `main` times out.
        self.disconnect();
        if let Some(task) = self.cross_checking.take() {
            task.abort();
        }
    }
}

impl eframe::App for MyApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Before anything else, including the frame plumbing below: using the
        // service means an account and personal information, so this is the
        // first thing a new installation sees and the only thing it can act on.
        if !self.consent.show(ui) {
            return;
        }
        self.start_cross_checking();
        self.usage.start();
        self.usage.windows(ui.ctx());
        // **The connection ended on its own** -- refused, timed out, the proxy
        // let go: let go of it here too, keeping what it said, so the window
        // offers Connect again rather than waiting for a feed that is not
        // coming (#517).
        if self.connected
            && self
                .p2p_task
                .as_ref()
                .is_some_and(|task| task.is_finished())
        {
            let said = self.p2p_shared.lock().unwrap().status.clone();
            self.disconnect();
            self.p2p_shared.lock().unwrap().status = said;
        }
        let ctx = ui.ctx().clone();
        // 新しいフレーム受信（最新のみ使う）
        // Drain first, decode once: decoding inside the drain loop livelocks
        // when one decode takes longer than the frame period — a new frame is
        // always ready by the time the previous one is decoded, so the loop
        // (and update()) never returns and the window stops responding.
        if let Some(rx) = &mut self.rx {
            let mut largest_seq = 0u64;
            let mut latest: Option<Bytes> = None;
            while let Ok((seq, data)) = rx.try_recv() {
                if seq > largest_seq || largest_seq == 0 {
                    largest_seq = seq;
                    latest = Some(data);
                } else {
                    tracing::debug!("Discarding old frame with seq {seq}");
                }
            }
            let new_image = latest.map(|data| {
                let mat = imgcodecs::imdecode(
                    &opencv::core::Vector::from_slice(&data),
                    imgcodecs::IMREAD_COLOR,
                )
                .unwrap();

                let mut rgb = opencv::core::Mat::default();
                opencv::imgproc::cvt_color(
                    &mat,
                    &mut rgb,
                    opencv::imgproc::COLOR_BGR2RGB,
                    0,
                    AlgorithmHint::ALGO_HINT_DEFAULT,
                )
                .unwrap();

                egui::ColorImage::from_rgb(
                    [rgb.cols() as usize, rgb.rows() as usize],
                    rgb.data_bytes().unwrap(),
                )
            });
            if let Some(image) = new_image {
                if let Some(tex) = &mut self.texture {
                    tex.set(image, egui::TextureOptions::default());
                } else {
                    self.texture =
                        Some(ctx.load_texture("camera", image, egui::TextureOptions::default()));
                }
            }
        }

        if let Some(rtt_rx) = &mut self.rtt_rx {
            while let Ok(rtt) = rtt_rx.try_recv() {
                self.rtt_history.push_back(rtt);
                if self.rtt_history.len() > 300 {
                    self.rtt_history.pop_front();
                }
            }
        }

        self.drain_path_events();

        let mut connect_clicked = false;
        let mut disconnect_clicked = false;
        let mut migrate_clicked = false;

        egui::CentralPanel::default().show_inside(ui, |ui| {
            // The window runs out of room long before the content does — a QR,
            // a device list, an activity log and a video preview do not fit on a
            // laptop screen at once — and what fell off the bottom simply could
            // not be reached. `auto_shrink` off so the area still claims the
            // whole panel when the content is short.
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.heading("📷 Camera Stream");

                    self.p2p_settings_ui(ui);

                    ui.horizontal(|ui| {
                        if self.connected {
                            if ui.button("Disconnect").clicked() {
                                disconnect_clicked = true;
                            }
                        } else if ui.button("Connect").clicked() {
                            connect_clicked = true;
                        }

                        // Path migration: enabled once both the relay path and
                        // a validated direct path are known.
                        if ui
                            .add_enabled(
                                self.connected
                                    && self.isekai_link_path.is_some()
                                    && self.p2p_path.is_some(),
                                egui::Button::new(if self.is_isekai_link {
                                    "Migrate to P2P"
                                } else {
                                    "Migrate to Isekai Link"
                                }),
                            )
                            .clicked()
                        {
                            migrate_clicked = true;
                        }
                    });

                    self.p2p_status_ui(ui);

                    if self.connected {
                        self.path_status_ui(ui);
                    }

                    egui::CollapsingHeader::new("Key history")
                        .default_open(false)
                        .show(ui, |ui| self.key_log_ui(ui));

                    egui::CollapsingHeader::new("Usage statistics")
                        .default_open(false)
                        .show(ui, |ui| self.usage.section(ui));

                    ui.separator();

                    show_rtt_plot(ui, &self.rtt_history);

                    ui.separator();

                    // Drawn straight into the page, not in a scroll area of its
                    // own. A nested one takes whatever height is left and
                    // scrolls inside it, so the outer area believes the content
                    // ends where the video starts — the page stops scrolling and
                    // the picture is cut off at the window's edge with no way to
                    // reach the rest of it.
                    //
                    // Fitting to the available width keeps the whole frame on
                    // screen without a second axis to scroll.
                    if let Some(texture) = &self.texture {
                        ui.add(egui::Image::new(texture).max_width(ui.available_width()));
                    } else if self.connected {
                        ui.label("Waiting for camera feed...");
                    } else {
                        ui.label("Not connected.");
                    }
                });
        });

        if connect_clicked {
            self.connect_p2p();
        }
        if disconnect_clicked {
            self.disconnect();
        }
        if migrate_clicked {
            self.migrate();
        }

        ctx.request_repaint();
    }
}
