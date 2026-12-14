use bytes::Bytes;
use camera_core::{
    Grant, ObservedAddressWatch, P2pConfig, PairingCode, ServerCommand, ServerInfo, SignalingEvent,
};
use eframe::egui;
use opencv::{
    core::{self, AlgorithmHint},
    imgcodecs, imgproc,
    prelude::*,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::{broadcast, oneshot};
use tokio_util::sync::CancellationToken;

mod capture;

/// Hand one captured frame to the preview and to whoever is streaming.
///
/// The two go to different places and neither is required: the preview is
/// dropped when the window is not repainting, and there is nothing to stream to
/// until a viewer connects. What is reported is only a frame that could not be
/// converted or encoded at all.
fn deliver_frame(
    frame: &Mat,
    preview: &mpsc::SyncSender<([usize; 2], Bytes)>,
    mjpeg: &Mutex<Option<tokio::sync::mpsc::Sender<Bytes>>>,
) -> anyhow::Result<std::ops::ControlFlow<()>> {
    // BGR → RGB
    let mut rgb = Mat::default();
    imgproc::cvt_color(
        frame,
        &mut rgb,
        imgproc::COLOR_BGR2RGB,
        0,
        AlgorithmHint::ALGO_HINT_DEFAULT,
    )?;

    let size = [rgb.cols() as usize, rgb.rows() as usize];
    let data = Bytes::copy_from_slice(rgb.data_bytes()?);

    // ✅ UIへ送信（満杯なら最新性を優先してドロップ）
    match preview.try_send((size, data)) {
        Ok(()) => {}
        Err(mpsc::TrySendError::Full(_)) => {
            // UI isn't repainting (e.g. window occluded); drop the frame.
        }
        Err(mpsc::TrySendError::Disconnected(_)) => {
            // The window is gone, so there is nothing left to capture for.
            tracing::error!("failed to send frame to UI");
            return Ok(std::ops::ControlFlow::Break(()));
        }
    }

    // ✅ MASQUEチャンネルへ送信（接続中のみ）
    //
    // Taken out of the lock before encoding, so the encode neither happens
    // under it nor happens at all while nobody is connected — which is most of
    // the time a camera is started, and was thirty discarded JPEGs a second.
    let Some(sender) = mjpeg.lock().unwrap().clone() else {
        return Ok(std::ops::ControlFlow::Continue(()));
    };

    let mut buf = core::Vector::<u8>::new();
    let params = core::Vector::from(vec![
        imgcodecs::IMWRITE_JPEG_QUALITY,
        80, // 品質 (0-100)
    ]);
    imgcodecs::imencode(".jpg", frame, &mut buf, &params)?;
    let jpeg_data = Bytes::copy_from_slice(buf.as_slice());

    match sender.try_send(jpeg_data) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            // Drop this frame under backpressure.
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            tracing::error!("mjpeg sender closed");
        }
    }
    Ok(std::ops::ControlFlow::Continue(()))
}

/// The name the privacy-policy agreement is recorded under — the window's
/// `ConsentGate` and `--accept-privacy-policy` read and write the same record.
const APP: &str = "camera-server";

/// The one flag: `--accept-privacy-policy`, for a camera started by a
/// supervisor rather than by a person (see [`ACCEPT_FLAG`]).
const ACCEPT_FLAG: &str = "--accept-privacy-policy";

/// Read the command line: whether `--accept-privacy-policy` was passed.
///
/// **Anything else is refused**, not ignored. There is one flag, and a typo in
/// it that started the window as if nothing had been agreed — under a
/// supervisor, with nobody to see the consent screen — would look exactly like
/// a camera that came up and never opened.
fn accepts_privacy_policy() -> bool {
    let mut accept = false;
    for arg in std::env::args().skip(1) {
        if arg == ACCEPT_FLAG {
            accept = true;
        } else {
            // `--version` is not in the list because it is not parsed here:
            // `version_if_asked!` answers it above, and only as the *first*
            // argument -- a restriction `print_version_if_asked` writes down
            // its reasons for. Listing it beside a flag that can go anywhere
            // would promise `{ACCEPT_FLAG} --version`, which lands in this
            // branch.
            eprintln!("usage: camera-server [{ACCEPT_FLAG}]");
            eprintln!("       camera-server --version");
            eprintln!("unknown argument: {arg}");
            std::process::exit(2);
        }
    }
    accept
}

#[tokio::main]
async fn main() -> eframe::Result<()> {
    isekai_link_utils::version_if_asked!();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
        .with_writer(std::io::stderr)
        .init();

    // **`--accept-privacy-policy` is the consent screen answered in advance**,
    // by whoever wrote the command line — the person installing a systemd unit,
    // who is the one the screen would have asked. It is recorded exactly as the
    // Agree button records it, so the screen does not appear. And because it
    // was answered before the window existed, the window then opens the
    // listener and starts the camera by itself (`MyApp::open_on_start`): a
    // camera started by a supervisor has nobody to press Open.
    //
    // This is what `P2P_AUTOSTART` (#151) got wrong: it opened before the
    // consent gate had been answered at all. Here nothing opens unless the
    // agreement to this version of the policy is on record.
    let accepted = accepts_privacy_policy();
    if accepted {
        // **Fatal, and that is not what this first said.** It read "not fatal:
        // the open below goes ahead on the flag either way", which the code
        // does not do: `ConsentGate::new` reads the record a moment after
        // this, and an unwritten one leaves `satisfied` false, so `ui` returns
        // at the gate every frame and `open_on_start` is never reached.
        //
        // What that looks like is the failure `exit_when_stopped` exists to
        // avoid, arriving through the line meant to prevent it: a consent
        // screen on a display nobody is looking at, nothing opened, and a
        // process systemd sees as healthy. Exiting instead puts it in the
        // journal and lets `Restart=on-failure` try again once whatever
        // stopped the write is fixed.
        //
        // Before the msquic registration below, so there is nothing to drain.
        if let Err(e) = camera_core::privacy::save(APP, camera_core::privacy::Language::preferred())
        {
            eprintln!(
                "camera-server: {ACCEPT_FLAG} could not record the agreement to the privacy \
                 policy: {e:#}\nNot starting: the window would ask again, with nobody to \
                 answer. Check that XDG_CONFIG_HOME names a writable directory -- the unit \
                 points it at the service's StateDirectory."
            );
            std::process::exit(1);
        }
    }

    let reg = camera_core::new_registration().expect("open the msquic registration");

    // Bounded: the UI drains this only while the window repaints (egui stops
    // updating when occluded/minimized), so an unbounded channel accumulates
    // ~27MB/s of raw frames and freezes the app. Keep at most 2 frames and
    // drop the rest — the preview only ever needs the latest.
    let (tx, rx) = mpsc::sync_channel::<([usize; 2], Bytes)>(2);
    // CAMERA_AUTOSTART=1 starts capture immediately (debug/automation aid).
    let is_streaming = Arc::new(AtomicBool::new(
        std::env::var_os("CAMERA_AUTOSTART").is_some(),
    ));
    let is_streaming_camera = Arc::clone(&is_streaming);
    let is_terminated = Arc::new(AtomicBool::new(false));
    let is_terminated_camera = Arc::clone(&is_terminated);

    let mjpeg_tx_holder: Arc<Mutex<Option<tokio::sync::mpsc::Sender<Bytes>>>> =
        Arc::new(Mutex::new(None));
    let mjpeg_tx_holder_camera = Arc::clone(&mjpeg_tx_holder);

    // Which camera to capture from, and what the thread is making of that.
    // Shared with the UI, which offers the choice (`camera_ui_controls`).
    let camera = capture::Handle::new(capture::DEFAULT_INDEX);

    // ✅ カメラスレッド起動
    let camera_task_handle = tokio::task::spawn_blocking({
        let camera = camera.clone();
        move || {
            // A frame that will not convert or encode is that frame's problem
            // and not the camera's, so it is dropped rather than ending
            // capture. Counted, because one that fails every time is a defect
            // and 30 warnings a second is not how to report it.
            //
            // The count is cumulative and never reset. Resetting it on a good
            // frame would make the every-hundredth rule cover only unbroken
            // runs of failures — and an intermittent fault, which is the one
            // that actually produces a flood, would report every single time.
            let mut dropped: u64 = 0;
            capture::run(camera, is_streaming_camera, is_terminated_camera, |frame| {
                match deliver_frame(frame, &tx, &mjpeg_tx_holder_camera) {
                    Ok(flow) => flow,
                    Err(e) => {
                        if dropped.is_multiple_of(100) {
                            tracing::warn!(dropped, "could not deliver a frame: {e:#}");
                        }
                        dropped += 1;
                        std::ops::ControlFlow::Continue(())
                    }
                }
            })
        }
    });

    // Filled in when a session starts, taken after the window closes. See
    // `ServerHandle::finished`.
    let p2p_finished: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    // Set when the window closed itself because the session stopped. See
    // `MyApp::exit_when_stopped`.
    let gave_up: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1400.0, 1000.0]),
        ..Default::default()
    };
    let res = eframe::run_native(
        "Camera Stream App",
        options,
        // Before the first frame: egui ships no CJK faces, so without this
        // every Japanese character in the interface — the privacy policy above
        // all — draws as a blank box.
        Box::new(|cc| {
            let japanese = camera_ui::install_japanese(&cc.egui_ctx);
            let mut app = MyApp::new(
                japanese,
                Arc::clone(&reg),
                rx,
                is_streaming,
                camera,
                mjpeg_tx_holder,
                Arc::clone(&p2p_finished),
            );
            app.open_on_start = accepted;
            app.exit_when_stopped = accepted;
            app.gave_up = Arc::clone(&gave_up);
            Ok(Box::new(app))
        }),
    );
    tracing::debug!("eframe exited, stopping camera task");
    is_terminated.store(true, Ordering::Relaxed);
    camera_task_handle.await.unwrap();
    tracing::debug!("camera task finished");

    // Closing the window dropped the app, which cancelled the P2P session; what
    // that starts is a request to withdraw the listener, over the same msquic
    // registration drained below. Leaving without waiting means the drain ends
    // the process first and the listener stays up for the rest of its lease —
    // in every paired peer's list, as something that looks connectable and is
    // not. The handle is taken out of the lock before the await rather than
    // held across it.
    let finished = p2p_finished.lock().unwrap().take();
    if let Some(finished) = finished {
        match tokio::time::timeout(P2P_SHUTDOWN_TIMEOUT, finished).await {
            Ok(Ok(())) => tracing::debug!("P2P session shut down"),
            Ok(Err(e)) => tracing::warn!("P2P session shutdown task failed: {e}"),
            Err(_) => tracing::warn!(
                "P2P session did not shut down within {P2P_SHUTDOWN_TIMEOUT:?}; \
                 its listener will lapse with its lease"
            ),
        }
    }

    // `run_native` has returned, so the app — and with it the listener and any
    // relay session it was running — is dropped. Give msquic a moment to close
    // what those tasks held, then leave without running destructors: returning
    // would drop the registration, and `RegistrationClose` blocks on anything
    // still open.
    if let Err(e) = &res {
        tracing::error!("camera server exited with an error: {e}");
    }
    let gave_up = gave_up.lock().unwrap().take();
    if let Some(reason) = &gave_up {
        tracing::error!("camera server stopped: {reason}");
    }
    let failed = res.is_err() || gave_up.is_some();
    camera_core::shutdown_and_exit(&reg, MSQUIC_DRAIN_TIMEOUT, i32::from(failed)).await
}

/// How long to wait for msquic handles to close before leaving anyway.
const MSQUIC_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for the P2P session to shut down and withdraw its listener.
///
/// Longer than the withdrawal's own timeout inside `ListenerSession::close`, so
/// that a slow proxy is decided by that bound rather than by this one racing it.
const P2P_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

/// Where the video TLS key lives, given where the Endpoint key does.
///
/// Derived rather than configured: two paths to type is one to get wrong, and
/// nothing good comes of the two keys living apart. Same directory, a name that
/// says which is which.
fn video_key_path_beside(endpoint_key_path: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(endpoint_key_path);
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("camera-server");
    path.with_file_name(format!("{stem}-video-tls.pem"))
}

/// Shared runtime state of a running P2P server, updated by the async task and
/// read by the UI.
#[derive(Default)]
struct P2pShared {
    info: Option<ServerInfo>,
    capability: Option<String>,
    status: String,
    /// How the proxy sees our relay bind leg. This is the address advertised to
    /// each video client as a direct path, so showing it makes a migration that
    /// never happens diagnosable: empty means the leg has not reported yet.
    observed: Option<ObservedAddressWatch>,
    /// The code currently on screen. Shown until it expires so the operator can
    /// see it running out rather than find out by having someone fail to pair.
    pairing_code: Option<PairingCode>,
    /// Who is allowed to connect, or `None` before the first answer came back.
    /// Only what the last refresh said — the proxy decides, and this is a view
    /// of it. The distinction matters on screen: "nobody may connect" and "not
    /// asked yet" look the same to an operator who has just paired a device.
    grants: Option<Vec<Grant>>,
    /// What the session's automatic binding did, newest last. Bounded, because
    /// it is a log on a screen and nobody scrolls back an hour.
    activity: VecDeque<String>,
    /// Last error from a control-plane action, shown until the next one.
    error: Option<String>,
    /// Why the session stopped on its own, once it has: it never started, or
    /// it gave up on the control plane. Not set by Close, which is asked for.
    /// Under `--accept-privacy-policy` this ends the process (see
    /// [`MyApp::exit_when_stopped`]).
    stopped: Option<String>,
    /// The running session's configuration, kept for handing the key history
    /// over: the same credential, and the same Endpoint.
    cfg: Option<P2pConfig>,
    /// This Endpoint's key history, as far as the window knows.
    key_log: KeyLogView,
}

/// The key history's password fields, by id.
const KEY_LOG_PASSWORD: &str = "key-log-password";
const KEY_LOG_AGAIN: &str = "key-log-again";

/// What the window shows of the key history (key continuity, P4).
#[derive(Default)]
struct KeyLogView {
    /// Where it stands, in words; `None` until read.
    status: Option<String>,
    /// Whether it is unissued, which is what decides the controls offered.
    unissued: bool,
    /// Whether a carrier refused it for good, which offers sending again.
    refused: bool,
    /// The key rotation kept beside the key, in words, if there is one. One
    /// at a time: while there is, no other is offered.
    rotation: Option<String>,
    /// What the last action said, one line per carrier or result.
    said: Vec<String>,
    /// Whether one of the history's actions is running.
    busy: bool,
}

/// Read where the key history stands into the window, and hand it to
/// whatever carrier does not hold it yet.
async fn refresh_key_log(shared: Arc<Mutex<P2pShared>>, cfg: P2pConfig, key_path: String) {
    use camera_core::key_continuity::{KeyContinuity, Status};

    let kept = KeyContinuity::beside(std::path::Path::new(&key_path));
    let id = cfg.endpoint.endpoint_id().to_owned();
    let status = kept.status(&id);
    let waiting =
        matches!(&status, Ok(Status::Issued { waiting_for, .. }) if !waiting_for.is_empty());
    let mut said = Vec::new();
    if waiting {
        match kept.hand_to_carriers(&cfg).await {
            Ok(handed) => {
                for (carrier, handed) in handed {
                    if handed.needs_attention() {
                        tracing::error!("key history, {carrier}: {handed}");
                    }
                    said.push(format!("{carrier}: {handed}"));
                }
            }
            Err(e) => said.push(e.to_string()),
        }
    }
    let status = kept.status(&id);
    if let Ok(Status::Unissued) = status {
        tracing::warn!(
            "this Endpoint's key history is not issued: whoever holds its original key can \
             still write it. Issue it under \"Key history\" in the window"
        );
    }
    let rotation = kept.rotation(&id);
    let mut s = shared.lock().unwrap();
    s.key_log.rotation = match rotation {
        Ok(rotation) => rotation.map(|rotation| format!("Key {rotation}")),
        Err(e) => Some(format!("Key rotation unreadable: {e}")),
    };
    s.key_log.unissued = matches!(status, Ok(Status::Unissued));
    s.key_log.refused =
        matches!(&status, Ok(Status::Issued { refused_by, .. }) if !refused_by.is_empty());
    s.key_log.status = Some(match status {
        Ok(status) => status.to_string(),
        Err(e) => format!("unreadable: {e}"),
    });
    if !said.is_empty() {
        s.key_log.said = said;
    }
}

/// How many lines of binding activity the UI keeps.
const ACTIVITY_LINES: usize = 20;

/// One line of binding activity, in the terms an operator thinks in.
fn describe(event: &SignalingEvent) -> String {
    match event {
        SignalingEvent::Bound { peer_endpoint, .. } => format!("{peer_endpoint} connected"),
        SignalingEvent::Unbound { connection_id } => format!("{connection_id} disconnected"),
        SignalingEvent::AtCapacity { peer_endpoint, .. } => format!(
            "{peer_endpoint} is waiting — already serving {} peers",
            camera_core::MAX_CONCURRENT_PEERS
        ),
        SignalingEvent::Waiting { peer_endpoint, .. } => format!("{peer_endpoint} is waiting"),
        SignalingEvent::BindFailed { error, .. } => format!("could not connect a peer: {error}"),
        SignalingEvent::RenewFailed { error, .. } => {
            format!("could not keep a peer's connection alive: {error}")
        }
        SignalingEvent::Truncated => "more peers are waiting than the proxy will list".to_string(),
        // Said on screen rather than acted on, which is the opposite of what
        // `portal-server` does with it -- and deliberately. There is an
        // operator in front of this one: exiting out from under them would
        // take the window, and the explanation with it, off the screen. So the
        // line stays, plainly enough to act on.
        SignalingEvent::Unreachable {
            unreachable_for,
            error,
        } => format!(
            "lost the control plane {}s ago and gave up — restart to reconnect: {error}",
            unreachable_for.as_secs()
        ),
    }
}

/// What a pairing code has left to live.
#[derive(Debug, PartialEq, Eq)]
enum CodeLife {
    Left(Duration),
    Expired,
    /// The proxy said something this cannot read. The code is still shown —
    /// dropping a working code because its timestamp was unfamiliar would be
    /// the worse failure — but without a countdown that would be made up.
    Unknown,
}

/// Read who may connect and put the answer on screen.
///
/// A free function because the UI is not the only thing that asks: the session
/// asks once when it starts, and again whenever a peer binds, so a device that
/// has just paired appears without anyone pressing Refresh.
async fn load_grants(
    cmd_tx: tokio::sync::mpsc::Sender<ServerCommand>,
    shared: Arc<Mutex<P2pShared>>,
) {
    let (reply, rx) = tokio::sync::oneshot::channel();
    if cmd_tx
        .send(ServerCommand::ListGrants { reply })
        .await
        .is_err()
    {
        return;
    }
    match rx.await {
        Ok(Ok(grants)) => {
            let mut s = shared.lock().unwrap();
            s.grants = Some(grants);
            s.error = None;
        }
        Ok(Err(e)) => shared.lock().unwrap().error = Some(format!("grants: {e:#}")),
        Err(_) => {}
    }
}

/// How long a pairing code has left, from the deadline the proxy set.
///
/// Not from when the response arrived: that clock starts a round trip late and
/// would keep counting to whatever this end assumed the lifetime was, which is
/// a number the proxy is free to change. Reading `expires_at` means the screen
/// is wrong only by the difference between the two machines' clocks.
fn code_remaining(expires_at: &str, now: OffsetDateTime) -> CodeLife {
    let Ok(deadline) = OffsetDateTime::parse(expires_at, &Rfc3339) else {
        return CodeLife::Unknown;
    };
    match (deadline - now).try_into() {
        Ok(left) if !Duration::is_zero(&left) => CodeLife::Left(left),
        // A negative span does not convert; a zero one does, and a code that
        // has exactly reached its deadline is no more usable than one past it.
        _ => CodeLife::Expired,
    }
}

/// Render a pairing URI as a QR image.
///
/// Scanning beats typing eight characters into a phone. The quiet zone matters:
/// without a border, scanners frequently will not see the code at all.
fn qr_image(text: &str) -> Option<egui::ColorImage> {
    const SCALE: usize = 6;
    const QUIET: usize = 4;
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    let width = code.width();
    let modules = code.to_colors();
    let side = (width + QUIET * 2) * SCALE;
    let mut pixels = vec![egui::Color32::WHITE; side * side];
    for (i, module) in modules.iter().enumerate() {
        if *module != qrcode::Color::Dark {
            continue;
        }
        let (mx, my) = (i % width + QUIET, i / width + QUIET);
        for dy in 0..SCALE {
            for dx in 0..SCALE {
                let (x, y) = (mx * SCALE + dx, my * SCALE + dy);
                pixels[y * side + x] = egui::Color32::BLACK;
            }
        }
    }
    Some(egui::ColorImage {
        size: [side, side],
        pixels,
        source_size: egui::vec2(side as f32, side as f32),
    })
}

struct MyApp {
    is_open: bool,

    // 接続設定
    identity_url: String,
    proxy_url: String,
    auth0_token: String,
    /// Where a device sign-in's tokens are kept, so a restart does not need
    /// another one. Beside the Endpoint key and guarded the same way.
    auth0_store_path: String,
    /// The device sign-in, and what to show the operator while it runs.
    auth0_login: camera_core::auth0::BrowserSignIn,
    /// Set once tokens exist, from a sign-in or from `auth0_store_path`. This is
    /// what keeps the session alive past the access token's few hours: the
    /// Endpoint Token is reissued every few minutes and each issue needs a
    /// current Auth0 token.
    auth0_source: Option<Arc<camera_core::auth0::RefreshingAuth0Token>>,
    key_path: String,
    protocol: String,
    register: bool,
    /// The key history's password fields and export path. The passwords are
    /// emptied, and the fields' undo history dropped, as soon as an action has
    /// taken them. Best effort: what the text box copied while it was being
    /// typed into is freed, not wiped.
    key_log_password: String,
    key_log_again: String,
    key_log_export: String,
    client_endpoint_id: String,
    client_connection_id: String,

    reg: Arc<msquic_async::Registration>,
    // 非同期タスクとの共有状態
    open_task: Option<tokio::task::AbortHandle>,
    shutdown_token: Option<CancellationToken>,
    mjpeg_tx_holder: Arc<Mutex<Option<tokio::sync::mpsc::Sender<Bytes>>>>,
    log_shared: Arc<Mutex<String>>,

    // P2P 実行時の共有状態
    p2p_shared: Arc<Mutex<P2pShared>>,
    /// The current pairing code's QR, uploaded once and dropped when the code
    /// changes or lapses — a stale image would invite someone to scan a code
    /// that no longer works.
    qr_texture: Option<egui::TextureHandle>,
    p2p_commands: Arc<Mutex<Option<tokio::sync::mpsc::Sender<ServerCommand>>>>,
    /// The running session's shutdown, for `main` to wait on after the window
    /// closes. Shared rather than owned because this app is dropped inside
    /// `run_native`, and what has to be awaited outlives it.
    p2p_finished: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,

    // カメラ表示
    rx: mpsc::Receiver<([usize; 2], Bytes)>,
    texture: Option<egui::TextureHandle>,
    is_streaming: Arc<AtomicBool>,
    /// Which camera the capture thread should use, and what it is making of
    /// that. The thread owns the device; this window only asks.
    camera: capture::Handle,
    /// What the index field holds, which is not the selection until it is
    /// committed — see [`MyApp::camera_picker_ui`].
    camera_index_field: i32,
    /// The cameras found, and whether a scan for them is running.
    ///
    /// Scanning opens devices, which is slow enough to stutter the window, so it
    /// happens on a worker and lands here. `None` is "not scanned yet", which is
    /// how the first paint knows to start one.
    cameras: Arc<Mutex<Option<Vec<capture::Device>>>>,
    scanning: Arc<AtomicBool>,

    // ログ表示用ローカルコピー
    log: String,

    /// The privacy policy, until it has been agreed to. Nothing else in the
    /// window is reachable while it has not been.
    consent: camera_ui::ConsentGate,

    /// Press Open and Start on the first frame, as `--accept-privacy-policy`
    /// asks. Cleared once acted on, so closing by hand stays closed.
    open_on_start: bool,

    /// Close the window when the session stops on its own, as
    /// `--accept-privacy-policy` asks (#179).
    ///
    /// **A camera under a supervisor has nobody to press Open again.** Left
    /// running with its listener stopped, it is a process systemd sees as
    /// healthy and a camera no one can reach. Exiting with an error is what
    /// lets the supervisor start it again, as portal-server does (#301). A
    /// window someone is looking at stays open and says what happened.
    exit_when_stopped: bool,
    /// The reason it closed, for `main` to exit with.
    gave_up: Arc<Mutex<Option<String>>>,

    /// How often to repaint when nothing else asks: see [`repaint_interval`].
    repaint_interval: Duration,
}

use camera_core::auth0::SignInState as Auth0State;

impl MyApp {
    fn new(
        japanese: bool,
        reg: Arc<msquic_async::Registration>,
        rx: mpsc::Receiver<([usize; 2], Bytes)>,
        is_streaming: Arc<AtomicBool>,
        camera: capture::Handle,
        mjpeg_tx_holder: Arc<Mutex<Option<tokio::sync::mpsc::Sender<Bytes>>>>,
        p2p_finished: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    ) -> Self {
        Self {
            reg,
            is_open: false,
            identity_url: "https://identity.isekai.tools:9443".to_string(),
            proxy_url: "https://link.isekai.tools:6443".to_string(),
            auth0_token: String::new(),
            auth0_store_path: "camera-server-auth0.json".to_string(),
            auth0_login: camera_core::auth0::BrowserSignIn::default(),
            // Filled in below from whatever a previous sign-in left behind.
            auth0_source: None,
            key_path: "camera-server-endpoint.pem".to_string(),
            protocol: camera_core::CAMERA_PROTOCOL.to_string(),
            register: true,
            key_log_password: String::new(),
            key_log_again: String::new(),
            key_log_export: "camera-server-next-key.json".to_string(),
            client_endpoint_id: String::new(),
            client_connection_id: String::new(),
            open_task: None,
            shutdown_token: None,
            mjpeg_tx_holder,
            log_shared: Arc::new(Mutex::new("Ready.".to_string())),
            p2p_shared: Arc::new(Mutex::new(P2pShared::default())),
            qr_texture: None,
            p2p_commands: Arc::new(Mutex::new(None)),
            p2p_finished,
            rx,
            texture: None,
            is_streaming,
            camera,
            camera_index_field: capture::DEFAULT_INDEX,
            cameras: Arc::new(Mutex::new(None)),
            scanning: Arc::new(AtomicBool::new(false)),
            log: "Ready.".to_string(),
            consent: camera_ui::ConsentGate::new(APP, japanese),
            open_on_start: false,
            exit_when_stopped: false,
            gave_up: Arc::new(Mutex::new(None)),
            repaint_interval: repaint_interval(),
        }
        .with_stored_auth0()
    }

    /// Pick up the tokens a previous sign-in left, so a camera that has been
    /// signed in once comes back up signed in.
    ///
    /// A missing or unreadable file is the normal first-run state, not an error
    /// to report: the operator signs in and it appears.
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

    /// Start the device authorization grant, and keep the UI told about it.
    ///
    /// The operator types a short code into a browser on any device; this polls
    /// until that lands. What comes back includes a refresh token, which is what
    /// makes the sign-in last beyond the access token's few hours.
    fn sign_in_to_auth0(&mut self) {
        self.auth0_login.start(
            camera_core::auth0::Auth0Config::default(),
            Some(std::path::PathBuf::from(&self.auth0_store_path)),
        );
    }

    /// Move a finished sign-in onto `self`, which the UI thread owns.
    ///
    /// The polling task cannot build the source itself — it has no `&mut self` —
    /// so it leaves the tokens behind and this picks them up on the next frame.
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

    fn open_p2p(&mut self) {
        let (mjpeg_tx, mjpeg_rx) = tokio::sync::mpsc::channel::<Bytes>(100);
        *self.mjpeg_tx_holder.lock().unwrap() = Some(mjpeg_tx);

        let shutdown = CancellationToken::new();
        self.shutdown_token = Some(shutdown.clone());
        *self.p2p_shared.lock().unwrap() = P2pShared {
            status: "P2P: connecting...".to_string(),
            ..Default::default()
        };
        *self.p2p_commands.lock().unwrap() = None;

        let reg = Arc::clone(&self.reg);
        let shared = Arc::clone(&self.p2p_shared);
        let cmd_holder = Arc::clone(&self.p2p_commands);
        let finished_holder = Arc::clone(&self.p2p_finished);
        let identity_url = self.identity_url.clone();
        let proxy_url = self.proxy_url.clone();
        let auth0_token = self.auth0_token.clone();
        // The refreshing source when the operator has signed in, which is what
        // lets the session outlive one access token. Without it the pasted token
        // is all there is, and renewal stops when it expires.
        let auth0 = self
            .auth0_source
            .clone()
            .map(|s| s as Arc<dyn camera_core::Auth0TokenSource>);
        let protocol = self.protocol.clone();
        let register = self.register;
        let key_path = self.key_path.clone();
        // Beside the Endpoint key, and just as much a long-term secret: the
        // video TLS key is generated on this device and never sent anywhere.
        let video_key_path = video_key_path_beside(&key_path);
        // To tell a session that ended on its own from one Close ended.
        let activity_shutdown = shutdown.clone();

        let handle = tokio::spawn(async move {
            let endpoint =
                match camera_core::load_or_generate_endpoint(std::path::Path::new(&key_path)) {
                    Ok(endpoint) => endpoint,
                    Err(e) => {
                        let mut s = shared.lock().unwrap();
                        s.status = format!("key error: {e:#}");
                        s.stopped = Some(s.status.clone());
                        return;
                    }
                };
            let cfg = P2pConfig {
                narrowing: Default::default(),
                identity_url,
                identity_http3: false,
                proxy_url,
                credential: camera_core::Credential::auth0(auth0_token, auth0, register),
                protocol,
                device_name: Some("camera-server".to_string()),
                token_ttl: None,
                endpoint,
            };
            // A key rotation goes on here, before the session stands up with
            // the keys it leaves in use ("Rotate key" starts one). Never fatal.
            let cfg = camera_core::key_continuity::carry_rotation_on(
                cfg,
                std::path::Path::new(&key_path),
                Some(std::path::Path::new(&video_key_path)),
            )
            .await;
            // Automatic, since the proxy has already checked that a grant
            // authorizes the peer and this is what removes the operator from
            // the connection path. The UI shows who is connected.
            // Kept for the key history, which hands itself over with the same
            // credential.
            let kept_cfg = cfg.clone();
            match camera_core::spawn_p2p_server(
                Some(reg),
                cfg,
                std::path::Path::new(&video_key_path),
                mjpeg_rx,
                camera_core::AcceptPolicy::AutoNotify,
                shutdown,
            )
            .await
            {
                Ok(server) => {
                    {
                        let mut s = shared.lock().unwrap();
                        s.status = format!(
                            "listener {} ready (endpoint {})",
                            server.info.listener_id, server.info.endpoint_id
                        );
                        s.info = Some(server.info);
                        s.cfg = Some(kept_cfg.clone());
                        s.observed = Some(server.observed);
                    }
                    // Where the key history stands, and handing it over: beside
                    // the session, never in its way.
                    tokio::spawn(refresh_key_log(
                        Arc::clone(&shared),
                        kept_cfg,
                        key_path.clone(),
                    ));
                    // Follow what the automatic binding does, so the operator
                    // can see who connected without having done anything.
                    let activity_shared = Arc::clone(&shared);
                    let activity_cmd = server.commands.clone();
                    let mut events = server.signaling.subscribe();
                    tokio::spawn(async move {
                        loop {
                            match events.recv().await {
                                Ok(event) => {
                                    {
                                        let mut s = activity_shared.lock().unwrap();
                                        s.activity.push_back(describe(&event));
                                        while s.activity.len() > ACTIVITY_LINES {
                                            s.activity.pop_front();
                                        }
                                        // **The status line has to move too.**
                                        // It is the authoritative one on
                                        // screen, and left at "listener ...
                                        // ready" it tells an operator the
                                        // opposite of the line just added: the
                                        // session has ended, the Peer Listener
                                        // is withdrawn, and pairing, grants and
                                        // bind all fail from here. The activity
                                        // line says what happened; this says
                                        // what is true now.
                                        if let SignalingEvent::Unreachable {
                                            unreachable_for,
                                            error,
                                        } = &event
                                        {
                                            s.status = "P2P: control plane unreachable; the listener has stopped — restart to reconnect"
                                                .to_string();
                                            s.stopped = Some(format!(
                                                "the control plane was unreachable for {}s: {error}",
                                                unreachable_for.as_secs()
                                            ));
                                        }
                                    }
                                    // A peer that just bound may have paired a
                                    // moment ago, so this is when the list of
                                    // who may connect is most likely stale.
                                    if matches!(event, SignalingEvent::Bound { .. }) {
                                        load_grants(
                                            activity_cmd.clone(),
                                            Arc::clone(&activity_shared),
                                        )
                                        .await;
                                    }
                                }
                                // Falling behind loses the oldest lines, which
                                // is the right trade for a log on a screen.
                                Err(broadcast::error::RecvError::Lagged(n)) => {
                                    let mut s = activity_shared.lock().unwrap();
                                    s.activity.push_back(format!("({n} events missed)"));
                                }
                                // The session has ended. Without `Unreachable`
                                // first, and not because Close asked, nothing
                                // says why; it is stopped all the same.
                                Err(broadcast::error::RecvError::Closed) => {
                                    if !activity_shutdown.is_cancelled() {
                                        activity_shared.lock().unwrap().stopped.get_or_insert_with(
                                            || "the signaling session ended".to_string(),
                                        );
                                    }
                                    break;
                                }
                            }
                        }
                    });
                    let commands = server.commands.clone();
                    *cmd_holder.lock().unwrap() = Some(server.commands);
                    // What `main` waits on so the listener is withdrawn before
                    // the process drains msquic out from under the request.
                    *finished_holder.lock().unwrap() = Some(server.finished);
                    // Before the operator can look at an empty list and read it
                    // as "the devices I paired are gone". After the commands are
                    // published, so the buttons work while this is in flight.
                    load_grants(commands, shared).await;
                }
                Err(e) => {
                    let mut s = shared.lock().unwrap();
                    s.status = format!("P2P error: {e:#}");
                    s.stopped = Some(s.status.clone());
                }
            }
        });
        self.open_task = Some(handle.abort_handle());
        self.is_open = true;
    }

    /// Ask the session for a pairing code and put it on screen.
    fn show_pairing_code(&self) {
        let Some(cmd_tx) = self.p2p_commands.lock().unwrap().clone() else {
            self.p2p_shared.lock().unwrap().status = "P2P server not ready".to_string();
            return;
        };
        let shared = Arc::clone(&self.p2p_shared);
        tokio::spawn(async move {
            let (reply, rx) = tokio::sync::oneshot::channel();
            if cmd_tx
                .send(ServerCommand::ShowPairingCode { ttl: None, reply })
                .await
                .is_err()
            {
                return;
            }
            match rx.await {
                Ok(Ok(code)) => {
                    let mut s = shared.lock().unwrap();
                    s.pairing_code = Some(code);
                    s.error = None;
                }
                Ok(Err(e)) => shared.lock().unwrap().error = Some(format!("pairing code: {e:#}")),
                Err(_) => {}
            }
        });
    }

    /// Refresh the list of who may connect.
    fn refresh_grants(&self) {
        let Some(cmd_tx) = self.p2p_commands.lock().unwrap().clone() else {
            return;
        };
        let shared = Arc::clone(&self.p2p_shared);
        tokio::spawn(load_grants(cmd_tx, shared));
    }

    /// Withdraw one. Takes effect on that peer's next connect; what is
    /// streaming now keeps streaming.
    fn revoke_grant(&self, grant_id: String) {
        let Some(cmd_tx) = self.p2p_commands.lock().unwrap().clone() else {
            return;
        };
        let shared = Arc::clone(&self.p2p_shared);
        tokio::spawn(async move {
            let (reply, rx) = tokio::sync::oneshot::channel();
            if cmd_tx
                .send(ServerCommand::RevokeGrant { grant_id, reply })
                .await
                .is_err()
            {
                return;
            }
            match rx.await {
                Ok(Ok(())) => {
                    // Ask again rather than editing the local copy: the proxy
                    // is what decides, and this keeps the screen its view.
                    load_grants(cmd_tx, shared).await;
                }
                Ok(Err(e)) => shared.lock().unwrap().error = Some(format!("revoke: {e:#}")),
                Err(_) => {}
            }
        });
    }

    /// Ask the running P2P server for a capability for `allowed_endpoint`, then
    /// store it for display. No-op if the server isn't up yet.
    fn issue_capability(&self, allowed_endpoint: String) {
        let Some(cmd_tx) = self.p2p_commands.lock().unwrap().clone() else {
            self.p2p_shared.lock().unwrap().status = "P2P server not ready".to_string();
            return;
        };
        let shared = Arc::clone(&self.p2p_shared);
        tokio::spawn(async move {
            let (reply, rx) = oneshot::channel();
            let cmd = ServerCommand::IssueCapability {
                allowed_endpoint,
                ttl: None,
                reply,
            };
            if cmd_tx.send(cmd).await.is_err() {
                shared.lock().unwrap().status = "P2P server stopped".to_string();
                return;
            }
            match rx.await {
                Ok(Ok(capability)) => shared.lock().unwrap().capability = Some(capability),
                Ok(Err(e)) => shared.lock().unwrap().status = format!("capability failed: {e:#}"),
                Err(_) => {}
            }
        });
    }

    /// Attach the relay bind leg for `connection_id`. No-op if the server isn't
    /// up yet.
    fn bind_connection(&self, connection_id: String) {
        let Some(cmd_tx) = self.p2p_commands.lock().unwrap().clone() else {
            self.p2p_shared.lock().unwrap().status = "P2P server not ready".to_string();
            return;
        };
        let shared = Arc::clone(&self.p2p_shared);
        tokio::spawn(async move {
            let (reply, rx) = oneshot::channel();
            let cmd = ServerCommand::Bind {
                connection_id,
                reply,
            };
            if cmd_tx.send(cmd).await.is_err() {
                shared.lock().unwrap().status = "P2P server stopped".to_string();
                return;
            }
            match rx.await {
                Ok(Ok(())) => shared.lock().unwrap().status = "relay bound; streaming".to_string(),
                Ok(Err(e)) => shared.lock().unwrap().status = format!("bind failed: {e:#}"),
                Err(_) => {}
            }
        });
    }

    fn close(&mut self) {
        if let Some(token) = self.shutdown_token.take() {
            token.cancel();
        }
        // if let Some(handle) = self.open_task.take() {
        //     handle.abort();
        // }
        *self.mjpeg_tx_holder.lock().unwrap() = None;
        *self.p2p_commands.lock().unwrap() = None;
        *self.p2p_shared.lock().unwrap() = P2pShared {
            status: "Closed.".to_string(),
            ..Default::default()
        };
        *self.log_shared.lock().unwrap() = "Closed.".to_string();
        self.is_open = false;
    }

    fn p2p_settings_ui(&mut self, ui: &mut egui::Ui) {
        let enabled = !self.is_open;
        let field = |ui: &mut egui::Ui, label: &str, value: &mut String, password: bool| {
            ui.horizontal(|ui| {
                ui.label(label);
                ui.add_enabled(
                    enabled,
                    egui::TextEdit::singleline(value)
                        .desired_width(320.0)
                        .password(password),
                );
            });
        };
        field(ui, "Identity URL:", &mut self.identity_url, false);
        field(ui, "Proxy URL:   ", &mut self.proxy_url, false);
        self.auth0_ui(ui, enabled);
        field(ui, "Key path:    ", &mut self.key_path, false);
        field(ui, "Protocol:    ", &mut self.protocol, false);
        ui.add_enabled(
            enabled,
            egui::Checkbox::new(&mut self.register, "Register endpoint on open"),
        );
    }

    /// Signing in, and the pasted token that used to be the only way.
    ///
    /// The paste is kept because it is the only thing that works without a
    /// browser anywhere in reach — but it is the short-lived option now: an
    /// access token lasts hours and the Endpoint Token it issues lasts minutes,
    /// so a pasted token stops the camera admitting new viewers when it expires.
    /// Signing in is what makes that stop happening.
    fn auth0_ui(&mut self, ui: &mut egui::Ui, enabled: bool) {
        self.take_finished_sign_in();
        let state = self.auth0_login.state();
        ui.horizontal(|ui| {
            ui.label("Auth0:       ");
            match &state {
                Auth0State::SignedIn => {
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
                Auth0State::Waiting { url } => {
                    // No code to transcribe: the browser redirects back to a
                    // loopback port this process is already listening on.
                    ui.label("finish signing in:");
                    ui.hyperlink_to("open the page", url);
                }
                Auth0State::SignedOut | Auth0State::Failed(_) => {
                    if ui
                        .add_enabled(enabled, egui::Button::new("Sign in"))
                        .clicked()
                    {
                        self.sign_in_to_auth0();
                    }
                }
            }
        });
        if let Auth0State::Failed(e) = &state {
            ui.colored_label(egui::Color32::LIGHT_RED, format!("sign-in failed: {e}"));
        }
        if !matches!(state, Auth0State::SignedIn) {
            ui.horizontal(|ui| {
                ui.label("Auth0 token: ");
                ui.add_enabled(
                    enabled,
                    egui::TextEdit::singleline(&mut self.auth0_token)
                        .desired_width(320.0)
                        .password(true),
                );
                ui.label("(expires; sign in instead)");
            });
        }
    }

    /// Choose which camera to capture from.
    ///
    /// The list is a convenience and not the choice: an index can be typed for
    /// a camera the scan did not find, because there is no portable way to ask
    /// what is attached and being wrong about that must not make a working
    /// device unreachable.
    fn camera_picker_ui(&mut self, ui: &mut egui::Ui) {
        let scanning = self.scanning.load(Ordering::Relaxed);
        if scanning {
            // Nothing else would bring the result on screen: it arrives on
            // another thread, and egui repaints on input.
            ui.ctx().request_repaint();
        }
        let found = self.cameras.lock().unwrap().clone().unwrap_or_default();
        let selected = self.camera.selection.get();

        ui.horizontal(|ui| {
            ui.label("Camera:");
            let label = found
                .iter()
                .find(|d| d.index == selected)
                .map(|d| d.name.clone())
                .unwrap_or_else(|| format!("Camera {selected}"));
            egui::ComboBox::from_id_salt("camera_device")
                .selected_text(label)
                .show_ui(ui, |ui| {
                    // Scanned when the list is opened, and not before.
                    //
                    // **Opening a camera is something the operator has to have
                    // asked for.** A scan opens devices — that is what makes it
                    // an answer rather than a guess — and where the platform
                    // gates cameras behind a permission, doing it on the first
                    // paint means a prompt and a lit indicator before anyone has
                    // touched anything. This closure runs only while the list is
                    // showing, which is exactly the moment somebody asked what
                    // the cameras are.
                    if self.cameras.lock().unwrap().is_none() {
                        self.scan_cameras();
                        // This frame read `scanning` before the scan set it, so
                        // nothing else here asks for the repaint that shows the
                        // result. Without it, a pointer held still leaves "None
                        // found" on screen until the next input.
                        ui.ctx().request_repaint();
                    }
                    for device in &found {
                        let mut index = selected;
                        if ui
                            .selectable_value(&mut index, device.index, &device.name)
                            .clicked()
                        {
                            self.camera.selection.set(device.index);
                            self.camera_index_field = device.index;
                        }
                    }
                    if found.is_empty() {
                        // Read again rather than reusing `scanning` from above,
                        // which predates the scan this frame may have started.
                        ui.label(if self.scanning.load(Ordering::Relaxed) {
                            "Scanning…"
                        } else {
                            "None found"
                        });
                    }
                });

            // For a camera the scan missed. Committed when the drag ends or the
            // field is left — **not** on every value it passes through. A
            // DragValue reports each one, and each one here is a camera to open:
            // dragging 0 → 4 would let go of the working camera and then spend
            // half a second failing on every index in between.
            let entry = ui
                .add(
                    egui::DragValue::new(&mut self.camera_index_field)
                        .range(0..=63)
                        .prefix("#"),
                )
                .on_hover_text("A camera the scan did not find");
            if entry.drag_stopped() || entry.lost_focus() {
                self.camera.selection.set(self.camera_index_field);
            }

            if ui
                .add_enabled(!scanning, egui::Button::new("Scan"))
                .on_hover_text("Open each candidate device to see which answer")
                .clicked()
            {
                self.scan_cameras();
            }
        });

        let status = self.camera.status.lock().unwrap().clone();
        match (status.open, &status.error) {
            (_, Some(error)) => {
                ui.colored_label(egui::Color32::from_rgb(0xC0, 0x39, 0x2B), error);
            }
            (Some(open), None) => {
                ui.label(format!("Capturing from camera {open}."));
            }
            (None, None) => {
                ui.label("No camera opened yet — capture opens one when it starts.");
            }
        }
    }

    /// Look for attached cameras, off the UI thread.
    ///
    /// Scanning opens devices one at a time, which takes long enough per device
    /// to be visible as a stutter — and the capture thread is meanwhile holding
    /// one of them, which is why the one in use is passed in rather than probed.
    fn scan_cameras(&self) {
        if self.scanning.swap(true, Ordering::Relaxed) {
            return;
        }
        let cameras = Arc::clone(&self.cameras);
        let scanning = Arc::clone(&self.scanning);
        let in_use = self.camera.open();
        tokio::task::spawn_blocking(move || {
            let found = capture::enumerate(in_use);
            tracing::debug!(count = found.len(), "camera scan finished");
            *cameras.lock().unwrap() = Some(found);
            scanning.store(false, Ordering::Relaxed);
        });
    }

    /// This Endpoint's key history: where it stands, issuing it, checking the
    /// password, and exporting the sealed next key.
    fn key_log_ui(&mut self, ui: &mut egui::Ui) {
        let (cfg, status, unissued, refused, rotation, said, busy) = {
            let s = self.p2p_shared.lock().unwrap();
            (
                s.cfg.clone(),
                s.key_log.status.clone(),
                s.key_log.unissued,
                s.key_log.refused,
                s.key_log.rotation.clone(),
                s.key_log.said.clone(),
                s.key_log.busy,
            )
        };
        let Some(cfg) = cfg else {
            return;
        };
        ui.label("Key history:");
        ui.label(status.as_deref().unwrap_or("reading…"));
        if let Some(rotation) = &rotation {
            ui.label(rotation);
        }
        for line in &said {
            ui.label(line);
        }
        let password = |ui: &mut egui::Ui, label: &str, id: &str, value: &mut String| {
            ui.horizontal(|ui| {
                ui.label(label);
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(value)
                        .password(true)
                        // Named, so that its stored state can be dropped.
                        .id(egui::Id::new(id)),
                );
            });
        };
        let ctx = ui.ctx().clone();
        if unissued {
            ui.label(
                "Issuing seals a new next key under a password that is stored nowhere. Write it \
                 down: without it the history cannot be continued, and continuing means pairing \
                 again. At least 12 characters.",
            );
            password(
                ui,
                "Password:",
                KEY_LOG_PASSWORD,
                &mut self.key_log_password,
            );
            password(ui, "Again:", KEY_LOG_AGAIN, &mut self.key_log_again);
            if ui
                .add_enabled(!busy, egui::Button::new("Issue key history"))
                .clicked()
            {
                self.issue_key_log(cfg.clone(), &ctx);
            }
        } else if status.is_some() {
            if refused
                && ui
                    .add_enabled(!busy, egui::Button::new("Send again"))
                    .on_hover_text("Hand the history to the carrier that refused it, once more")
                    .clicked()
            {
                self.send_key_log_again(cfg.clone());
            }
            password(
                ui,
                "Password:",
                KEY_LOG_PASSWORD,
                &mut self.key_log_password,
            );
            if ui
                .add_enabled(!busy, egui::Button::new("Check password"))
                .clicked()
            {
                self.check_key_log(cfg.clone(), &ctx);
            }
            if rotation.is_none()
                && ui
                    .add_enabled(!busy, egui::Button::new("Rotate key"))
                    .on_hover_text(
                        "Move this Endpoint to the sealed next key, which the password opens. \
                         Nothing is sent: the next start of the server hands it to the proxy \
                         and then Identity",
                    )
                    .clicked()
            {
                self.rotate_key(cfg.clone(), &ctx);
            }
            ui.horizontal(|ui| {
                ui.label("Export sealed next key to:");
                ui.add_enabled(!busy, egui::TextEdit::singleline(&mut self.key_log_export));
                if ui.add_enabled(!busy, egui::Button::new("Export")).clicked() {
                    self.export_key_log(&cfg);
                }
            });
        }
    }

    /// Take the password fields: empty them, and drop what the text boxes
    /// keep of their own -- their undo history holds the text too.
    fn take_passwords(
        &mut self,
        ctx: &egui::Context,
    ) -> (zeroize::Zeroizing<String>, zeroize::Zeroizing<String>) {
        for id in [KEY_LOG_PASSWORD, KEY_LOG_AGAIN] {
            egui::text_edit::TextEditState::default().store(ctx, egui::Id::new(id));
        }
        (
            zeroize::Zeroizing::new(std::mem::take(&mut self.key_log_password)),
            zeroize::Zeroizing::new(std::mem::take(&mut self.key_log_again)),
        )
    }

    fn key_log_said(&self, said: Vec<String>) {
        let mut s = self.p2p_shared.lock().unwrap();
        s.key_log.said = said;
        s.key_log.busy = false;
    }

    fn issue_key_log(&mut self, cfg: P2pConfig, ctx: &egui::Context) {
        use camera_core::key_continuity::{KdfParams, KeyContinuity, SEAL_TARGET};

        let (password, again) = self.take_passwords(ctx);
        if *password != *again {
            self.key_log_said(vec!["The two passwords differ; nothing was issued.".into()]);
            return;
        }
        // Before the second of sealing, not after it.
        if let Err(e) = camera_core::key_continuity::check_password(password.as_bytes()) {
            self.key_log_said(vec![e.to_string()]);
            return;
        }
        self.p2p_shared.lock().unwrap().key_log.busy = true;
        let shared = Arc::clone(&self.p2p_shared);
        let key_path = self.key_path.clone();
        tokio::spawn(async move {
            let kept = KeyContinuity::beside(std::path::Path::new(&key_path));
            let endpoint = cfg.endpoint.clone();
            // About a second of work on purpose: off the runtime's threads.
            let issued = tokio::task::spawn_blocking({
                let kept = kept.clone();
                move || {
                    kept.issue_first(
                        &endpoint,
                        password.as_bytes(),
                        KdfParams::calibrate(SEAL_TARGET),
                    )
                }
            })
            .await;
            let said = match issued {
                Ok(Ok(_)) => Vec::new(),
                Ok(Err(e)) => vec![e.to_string()],
                Err(e) => vec![format!("issuing stopped: {e}")],
            };
            let failed = !said.is_empty();
            {
                let mut s = shared.lock().unwrap();
                s.key_log.said = said;
                s.key_log.busy = false;
            }
            if !failed {
                refresh_key_log(shared, cfg, key_path).await;
            }
        });
    }

    fn check_key_log(&mut self, cfg: P2pConfig, ctx: &egui::Context) {
        use camera_core::key_continuity::KeyContinuity;

        let (password, _) = self.take_passwords(ctx);
        self.p2p_shared.lock().unwrap().key_log.busy = true;
        let shared = Arc::clone(&self.p2p_shared);
        let kept = KeyContinuity::beside(std::path::Path::new(&self.key_path));
        tokio::spawn(async move {
            let id = cfg.endpoint.endpoint_id().to_owned();
            let checked =
                tokio::task::spawn_blocking(move || kept.check_next_key(&id, password.as_bytes()))
                    .await;
            let line = match checked {
                Ok(Ok(checked)) => format!("The password opens the sealed next key: {checked}."),
                Ok(Err(e)) => e.to_string(),
                Err(e) => format!("checking stopped: {e}"),
            };
            let mut s = shared.lock().unwrap();
            s.key_log.said = vec![line];
            s.key_log.busy = false;
        });
    }

    /// Steps 1-3 of a key rotation, off the runtime's threads. The carriers
    /// are the next start's ([`camera_core::key_continuity::carry_rotation_on`]):
    /// this session holds the keys it started with.
    fn rotate_key(&mut self, cfg: P2pConfig, ctx: &egui::Context) {
        use camera_core::key_continuity::{KdfParams, KeyContinuity, SEAL_TARGET};

        let (password, _) = self.take_passwords(ctx);
        self.p2p_shared.lock().unwrap().key_log.busy = true;
        let shared = Arc::clone(&self.p2p_shared);
        let key_path = self.key_path.clone();
        tokio::spawn(async move {
            let kept = KeyContinuity::beside(std::path::Path::new(&key_path));
            let id = cfg.endpoint.endpoint_id().to_owned();
            let started = tokio::task::spawn_blocking({
                let kept = kept.clone();
                move || {
                    kept.start_rotation(
                        &id,
                        password.as_bytes(),
                        KdfParams::calibrate(SEAL_TARGET),
                    )
                }
            })
            .await;
            let said = match started {
                Ok(Ok(_)) => vec![
                    "Signed and kept; nothing has been sent. Stop and start the server to hand \
                     it to the proxy and then Identity."
                        .to_owned(),
                ],
                Ok(Err(e)) => vec![e.to_string()],
                Err(e) => vec![format!("rotating stopped: {e}")],
            };
            {
                let mut s = shared.lock().unwrap();
                s.key_log.said = said;
                s.key_log.busy = false;
            }
            refresh_key_log(shared, cfg, key_path).await;
        });
    }

    fn send_key_log_again(&self, cfg: P2pConfig) {
        use camera_core::key_continuity::KeyContinuity;

        self.p2p_shared.lock().unwrap().key_log.busy = true;
        let shared = Arc::clone(&self.p2p_shared);
        let key_path = self.key_path.clone();
        tokio::spawn(async move {
            let kept = KeyContinuity::beside(std::path::Path::new(&key_path));
            let said = match kept.hand_again(&cfg).await {
                Ok(handed) => handed
                    .into_iter()
                    .map(|(carrier, handed)| format!("{carrier}: {handed}"))
                    .collect(),
                Err(e) => vec![e.to_string()],
            };
            {
                let mut s = shared.lock().unwrap();
                s.key_log.said = said;
                s.key_log.busy = false;
            }
            refresh_key_log(shared, cfg, key_path).await;
        });
    }

    fn export_key_log(&self, cfg: &P2pConfig) {
        use camera_core::key_continuity::KeyContinuity;

        let kept = KeyContinuity::beside(std::path::Path::new(&self.key_path));
        let out = std::path::PathBuf::from(&self.key_log_export);
        let line = match kept.export_next_key(cfg.endpoint.endpoint_id(), &out) {
            Ok(()) => format!(
                "Wrote the sealed next key to {}. It opens only with the password; keep it off \
                 this device.",
                out.display()
            ),
            Err(e) => e.to_string(),
        };
        self.key_log_said(vec![line]);
    }

    fn p2p_status_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let (status, info, capability, observed) = {
            let shared = self.p2p_shared.lock().unwrap();
            (
                shared.status.clone(),
                shared.info.clone(),
                shared.capability.clone(),
                // Read through the watch while the lock is held; a pair of
                // addresses is cheap to copy out.
                //
                // **One of possibly several** (#371): a leg with a path per
                // family has an address in each, and this shows the one
                // reported most recently. It is the mapping the proxy sees,
                // which is true of it; what the direct path is built from is
                // every one of them, not this.
                shared.observed.as_ref().and_then(|w| w.borrow().newest()),
            )
        };
        if !status.is_empty() {
            ui.label(format!("P2P: {status}"));
        }
        ui.horizontal(|ui| {
            ui.label("Direct path offered:");
            match observed {
                Some(address) => {
                    ui.monospace(format!("{} (as {})", address.local, address.observed))
                }
                // Until a leg is bound and the proxy reports, clients are told
                // nothing and stay on the relay.
                None => ui.label("not yet — bind a relay first"),
            };
        });
        let Some(info) = info else {
            return;
        };
        ui.horizontal(|ui| {
            ui.label("Endpoint ID:");
            ui.monospace(info.endpoint_id.as_str());
        });
        ui.horizontal(|ui| {
            ui.label("Listener ID:");
            ui.monospace(info.listener_id.as_str());
        });

        ui.separator();
        self.pairing_ui(ui, &ctx);
        ui.separator();
        self.grants_ui(ui);
        ui.separator();
        self.activity_ui(ui);
        ui.separator();
        self.key_log_ui(ui);

        // The exchange this replaces. Kept for a proxy without grants, and for
        // when something in the automatic path needs to be worked around.
        ui.separator();
        egui::CollapsingHeader::new("Manual exchange (capability + connection id)")
            .default_open(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Client Endpoint ID:");
                    ui.text_edit_singleline(&mut self.client_endpoint_id);
                });
                if ui.button("Issue capability").clicked() {
                    let endpoint = self.client_endpoint_id.trim().to_string();
                    if !endpoint.is_empty() {
                        self.issue_capability(endpoint);
                    }
                }
                if let Some(cap) = capability {
                    ui.horizontal(|ui| {
                        ui.label("Capability:");
                        ui.monospace(cap.as_str());
                    });
                }
                ui.horizontal(|ui| {
                    ui.label("Client Connection ID:");
                    ui.text_edit_singleline(&mut self.client_connection_id);
                });
                if ui.button("Bind relay").clicked() {
                    let connection = self.client_connection_id.trim().to_string();
                    if !connection.is_empty() {
                        self.bind_connection(connection);
                    }
                }
            });
    }

    /// Show a code for someone to scan or type. Nothing comes back the other
    /// way, which is what makes this one-directional exchange work.
    fn pairing_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Add a device");
        // The QR names this camera's Endpoint beside the code, which a viewer
        // holds the pairing to (Proxy spec §8.6.6). Empty before the server
        // has said who it is, and the QR is then the code alone.
        let (shown, me) = {
            let shared = self.p2p_shared.lock().unwrap();
            let me = shared
                .info
                .as_ref()
                .map(|info| info.endpoint_id.to_string())
                .unwrap_or_default();
            (shared.pairing_code.clone(), me)
        };
        match shown {
            Some(code) => match code_remaining(&code.expires_at, OffsetDateTime::now_utc()) {
                CodeLife::Expired => {
                    self.p2p_shared.lock().unwrap().pairing_code = None;
                    self.qr_texture = None;
                    ui.label("that code has expired");
                }
                life => {
                    ui.label("Scan this, or type the code into the viewer:");
                    // The QR carries a URI, not the eight characters: a scan of
                    // the bare code shows a phone user some text and leaves them
                    // to find the app themselves.
                    if self.qr_texture.is_none()
                        && let Some(image) = qr_image(&camera_core::pairing_uri(&code.code, &me))
                    {
                        self.qr_texture = Some(ctx.load_texture(
                            "pairing-qr",
                            image,
                            egui::TextureOptions::NEAREST,
                        ));
                    }
                    if let Some(texture) = &self.qr_texture {
                        ui.image((texture.id(), texture.size_vec2()));
                    }
                    ui.label(egui::RichText::new(&code.code).monospace().size(24.0));
                    match life {
                        CodeLife::Left(left) => {
                            ui.label(format!("expires in {}s", left.as_secs()));
                            // The code stops working on its own, so the
                            // countdown has to keep moving without anything
                            // else happening.
                            ctx.request_repaint_after(Duration::from_secs(1));
                        }
                        _ => {
                            ui.label(format!("expires at {}", code.expires_at));
                        }
                    }
                }
            },
            None => {
                ui.label("A device that pairs once can connect whenever it likes afterwards.");
            }
        }
        if ui.button("Show a pairing code").clicked() {
            // Any previous code stops working the moment a new one is issued,
            // so the old image must not stay on screen.
            self.qr_texture = None;
            self.show_pairing_code();
        }
    }

    /// Who may connect, and how to stop them.
    fn grants_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Allowed devices");
        let grants = self.p2p_shared.lock().unwrap().grants.clone();
        let grants = match &grants {
            None => {
                ui.label("not read yet");
                &[][..]
            }
            Some(grants) if grants.is_empty() => {
                ui.label("none yet — pair a device to add one");
                &[][..]
            }
            Some(grants) => grants.as_slice(),
        };
        let mut revoke = None;
        for grant in grants {
            ui.horizontal(|ui| {
                let name = grant
                    .label
                    .as_deref()
                    .or(grant.allowed_endpoint.as_deref())
                    .unwrap_or(&grant.grant_id);
                ui.label(name);
                ui.label(
                    egui::RichText::new(match grant.origin.as_deref() {
                        Some("pairing") => "paired",
                        Some("owner_match") => "same account",
                        Some("ticket") => "by ticket",
                        _ => "added by hand",
                    })
                    .small()
                    .weak(),
                );
                if ui.button("Remove").clicked() {
                    revoke = Some(grant.grant_id.clone());
                }
            });
        }
        if let Some(grant_id) = revoke {
            self.revoke_grant(grant_id);
        }
        if ui.button("Refresh").clicked() {
            self.refresh_grants();
        }
    }

    /// What the session did without being asked, so it is not invisible.
    fn activity_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("Connections");
        let (activity, error) = {
            let s = self.p2p_shared.lock().unwrap();
            (s.activity.clone(), s.error.clone())
        };
        if let Some(error) = error {
            ui.colored_label(egui::Color32::RED, error);
        }
        if activity.is_empty() {
            ui.label("nothing yet");
        }
        for line in &activity {
            ui.label(line);
        }
    }
}

impl Drop for MyApp {
    fn drop(&mut self) {
        // Closing the window drops the app, which is the only chance to stop
        // whatever it was running. Without this the listener and relay sessions
        // keep their msquic handles open and the drain in `main` times out.
        self.close();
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
        let ctx = ui.ctx().clone();
        // ✅ 新しいフレーム受信（最新のみ使う）
        // Drain first, convert once: converting inside the drain loop livelocks
        // when one conversion takes longer than the camera period — a new frame
        // is always ready by the time the previous one is converted, so the
        // loop (and update()) never returns and the window stops responding.
        let mut latest = None;
        while let Ok(frame) = self.rx.try_recv() {
            latest = Some(frame);
        }
        if let Some((size, data)) = latest {
            let image = egui::ColorImage::from_rgb(size, &data);

            if let Some(tex) = &mut self.texture {
                tex.set(image, egui::TextureOptions::default());
            } else {
                self.texture =
                    Some(ctx.load_texture("camera", image, egui::TextureOptions::default()));
            }
        }

        // ✅ 共有ログを同期（変更があった場合のみ更新）
        {
            let shared = self.log_shared.lock().unwrap();
            if *shared != self.log {
                self.log = shared.clone();
            }
        }

        let mut open_clicked = false;
        let mut close_clicked = false;

        // After the consent gate above, so it can only happen once the
        // agreement is on record. What it does is press the two buttons a
        // person would; with no sign-in there is nothing to open with, and
        // that is said where the person who comes to look will see it.
        if std::mem::take(&mut self.open_on_start) {
            if self.auth0_source.is_some() {
                open_clicked = true;
                self.is_streaming.store(true, Ordering::Relaxed);
                *self.log_shared.lock().unwrap() =
                    "Opened and started by --accept-privacy-policy.".to_string();
            } else {
                tracing::error!(
                    "{ACCEPT_FLAG}: not signed in, so nothing was opened. Sign in from the \
                     window once; the camera opens by itself from the next start"
                );
                *self.log_shared.lock().unwrap() = format!(
                    "{ACCEPT_FLAG}: not signed in, so nothing was opened. Sign in, then press Open."
                );
            }
        }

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

                    ui.separator();

                    // ✅ 接続設定
                    self.p2p_settings_ui(ui);

                    // ✅ Open / Closeボタン
                    ui.horizontal(|ui| {
                        if !self.is_open {
                            if ui.button("🔌 Open").clicked() {
                                open_clicked = true;
                            }
                        } else if ui.button("⏏ Close").clicked() {
                            close_clicked = true;
                        }
                    });

                    // ✅ 接続後の状態表示
                    self.p2p_status_ui(ui);

                    ui.separator();

                    // ✅ 状態表示
                    ui.label(format!(
                        "Status: {}",
                        if self.is_streaming.load(Ordering::Relaxed) {
                            "Streaming"
                        } else {
                            "Stopped"
                        }
                    ));

                    ui.separator();

                    self.camera_picker_ui(ui);

                    ui.separator();

                    // ✅ Start / Stopボタン
                    if !self.is_streaming.load(Ordering::Relaxed) {
                        if ui.button("▶ Start").clicked() {
                            self.is_streaming.store(true, Ordering::Relaxed);
                            *self.log_shared.lock().unwrap() = "Streaming started.".to_string();
                        }
                    } else if ui.button("■ Stop").clicked() {
                        self.is_streaming.store(false, Ordering::Relaxed);
                        *self.log_shared.lock().unwrap() = "Streaming stopped.".to_string();
                    }

                    ui.separator();

                    // ✅ ログ表示
                    ui.label("Log:");
                    ui.text_edit_multiline(&mut self.log);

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
                    } else {
                        ui.label("Loading camera feed...");
                    }
                });
        });

        if open_clicked {
            self.open_p2p();
        }
        if close_clicked {
            self.close();
        }

        if self.exit_when_stopped {
            let stopped = self.p2p_shared.lock().unwrap().stopped.take();
            if let Some(reason) = stopped {
                tracing::error!(
                    "P2P session stopped: {reason}; exiting so the supervisor restarts it"
                );
                *self.gave_up.lock().unwrap() = Some(reason);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        // **Paced to the camera, not as fast as the machine will draw.** New
        // frames arrive on a channel egui cannot see, so something has to ask
        // for the next paint -- but an unconditional `request_repaint` asks
        // for one the moment this one ends. With vsync that is the display's
        // rate; with none, on a virtual display under systemd, it is every
        // core the renderer can get (measured: 1.5 cores with the GPU, 4.4
        // without, on a Jetson Orin). The camera delivers about 30 frames a
        // second, so painting faster shows nothing new. Input still repaints
        // at once.
        ctx.request_repaint_after(self.repaint_interval);
    }
}

/// How often the window repaints on its own, from `CAMERA_PREVIEW_FPS`.
///
/// **30 by default, the camera's own rate**, so the preview on a desktop is
/// as smooth as what is being sent. A window nobody looks at -- on a virtual
/// display under systemd -- sets it low: each frame painted there costs about
/// 2.5% of a core on a Jetson Orin, for a picture that is never seen. What is
/// streamed to viewers does not depend on it.
///
/// An unreadable or out-of-range value is said once and the default used: a
/// typo should cost smoothness, not the camera.
fn repaint_interval() -> Duration {
    const DEFAULT_FPS: u32 = 30;
    let fps = match std::env::var("CAMERA_PREVIEW_FPS") {
        Err(_) => DEFAULT_FPS,
        Ok(value) => match value.trim().parse::<u32>() {
            Ok(fps @ 1..=60) => fps,
            _ => {
                tracing::warn!(
                    value,
                    "CAMERA_PREVIEW_FPS wants a whole number from 1 to 60; using {DEFAULT_FPS}"
                );
                DEFAULT_FPS
            }
        },
    };
    Duration::from_secs(1) / fps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rfc3339: &str) -> OffsetDateTime {
        OffsetDateTime::parse(rfc3339, &Rfc3339).expect("test timestamp")
    }

    /// The countdown comes from the proxy's deadline, so it does not drift with
    /// whatever this end assumed the lifetime was.
    #[test]
    fn a_pairing_code_counts_down_to_the_deadline_the_proxy_set() {
        let now = at("2026-08-02T12:00:00Z");
        assert_eq!(
            code_remaining("2026-08-02T12:04:00Z", now),
            CodeLife::Left(Duration::from_secs(240))
        );
        // The instant it passes, and after.
        assert_eq!(
            code_remaining("2026-08-02T12:00:00Z", now),
            CodeLife::Expired
        );
        assert_eq!(
            code_remaining("2026-08-02T11:59:59Z", now),
            CodeLife::Expired
        );
    }

    /// An unreadable deadline must not take a working code off the screen.
    #[test]
    fn an_unparsable_deadline_leaves_the_code_up_without_a_countdown() {
        let now = at("2026-08-02T12:00:00Z");
        assert_eq!(code_remaining("soon", now), CodeLife::Unknown);
        assert_eq!(code_remaining("", now), CodeLife::Unknown);
    }

    /// The QR has to carry the URI a scan can act on, and come out square with
    /// its quiet zone intact — without one, scanners often will not see it.
    #[test]
    fn the_pairing_qr_is_square_and_bordered() {
        let image = qr_image(&camera_core::pairing_uri(
            "K7M2-QX4P",
            &format!("ep:{}", "0123456789abcdef".repeat(4)),
        ))
        .expect("encodes");
        assert_eq!(image.size[0], image.size[1]);
        assert_eq!(image.pixels.len(), image.size[0] * image.size[1]);
        // Every corner is inside the quiet zone.
        let side = image.size[0];
        for corner in [0, side - 1, side * (side - 1), side * side - 1] {
            assert_eq!(image.pixels[corner], egui::Color32::WHITE);
        }
        assert!(image.pixels.contains(&egui::Color32::BLACK));
    }
}
