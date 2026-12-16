//! Video transport and P2P wiring for the camera apps, free of OpenCV / egui.
//!
//! The GUIs (`camera-server`, `camera-client`) handle camera capture and
//! rendering; everything about moving frames over QUIC — directly or over the
//! P2P relay — lives here so it builds and is tested on its own.
//!
//! * [`video`] — the `mjpeg`-ALPN MJPEG-over-QUIC transport (server + client
//!   halves), usable over any address.
//! * [`server`] — server-side P2P orchestration ([`spawn_p2p_server`]): bind the
//!   video listener, create a P2P `ListenerSession` relaying to it, and drive
//!   capability issuance / the relay bind leg from the GUI.
//! * [`tls`] — the dev self-signed certificate for the video listener.
//! * [`paired`] — the Endpoints this device paired with, so a later connection
//!   can be held against the one the code was read off.

pub mod cameras;
pub mod paired;
// **Re-exported, not re-implemented.** The policy moved to its own crate when
// the portal binaries came to need it (`isekai-privacy`); everything that says
// `camera_core::privacy` still reaches the one copy.
pub use isekai_privacy as privacy;
pub mod server;
pub mod shutdown;
pub mod tls;
pub mod video;

/// The P2P protocol string the camera apps register and connect under.
///
/// **One copy, because the last name outlived its meaning.** This was
/// `isekai-validator-v1` and said nothing about cameras; it was spelled out in
/// both GUIs and in four of this crate's examples, which is six places for a
/// rename to miss. The identity server keeps its own list of the protocols a
/// tenant may use, so changing this needs that list to carry the new name too.
///
/// Distinct from [`VIDEO_ALPN`], which names the wire protocol the frames
/// themselves travel over. This one names what the apps are, to the proxy.
pub const CAMERA_PROTOCOL: &str = "isekai-camera-v1";

pub use cameras::{connects_on_grant, display_name, one_per_camera};
pub use isekai_p2p::agent::{
    pairing_code_from_input, pairing_code_in_uri, pairing_uri, Grant, PairedWithAnother,
    PairingCode, PairingInput, PairingInputError, ReachableListener,
};
pub use isekai_p2p::{AcceptPolicy, PeerDirectory, SignalingEvent, MAX_CONCURRENT_PEERS};
pub use server::{spawn_p2p_server, ServerCommand, ServerHandle, ServerInfo};
pub use shutdown::{drain_registration, shutdown_and_exit};
pub use video::{
    bind_video_listener, check_peer, receive_frames, receive_frames_with, refused_for_good,
    require_something_to_check, serve_frames, serve_frames_with, AttestedPeer, PathEvent,
    PinRefused, RelayLegs, ServeOptions, VideoRecvOptions, VIDEO_ALPN, VIDEO_IDLE_TIMEOUT,
};

/// Re-exports of the P2P types the camera apps build on.
pub use isekai_p2p::agent::{EndpointIdentity, EndpointToken, ObservedAddressWatch, RelayOptions};
pub use isekai_p2p::{
    adopt_endpoint_key, forget_endpoint, issue_endpoint_token, load_endpoint,
    load_or_generate_endpoint, InitiatorSession, P2pConfig,
};
/// Signing in to Auth0 and staying signed in — what keeps a camera's Endpoint
/// Token renewable for longer than one access token's lifetime.
pub use isekai_p2p::{auth0, AssertionSource, Auth0TokenSource, Credential, StaticAuth0Token};
// Named by `P2pConfig`'s own field, so an app that fills it in needs the type.
/// This Endpoint's own key history (key continuity, P4).
pub use isekai_p2p::key_continuity;
pub use isekai_p2p::Narrowing;

/// Cross-checking a peer's key history with Identity's copy (key continuity,
/// P5), and how Identity is reached for it.
pub use isekai_p2p::cross_check;
pub use isekai_p2p::enrollment::Identity;

/// Open the msquic registration an application should run everything on.
///
/// One per process, shared by the relay leg and the video listener or
/// connection. msquic looks bindings up per registration, so a direct path
/// opened from the leg's binding is not reachable from a connection on a
/// different one — that mismatch produces a path that validates and then
/// carries nothing, which is a hard failure to read from the outside.
///
/// Pair it with [`shutdown::shutdown_and_exit`] on the way out.
pub fn new_registration() -> anyhow::Result<std::sync::Arc<msquic_async::Registration>> {
    use anyhow::Context as _;
    Ok(std::sync::Arc::new(
        msquic_async::Registration::new(&msquic_async::msquic::RegistrationConfig::default())
            .context("could not open the msquic registration")?,
    ))
}
