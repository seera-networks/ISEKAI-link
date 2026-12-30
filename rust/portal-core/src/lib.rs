//! ISEKAI portal — forwarding a TCP or UDP service over the P2P session.
//!
//! No UI. The catalogue is a file as of phase 2 ([`config`]), and UDP is served
//! as of phase 3b ([`udp`]).
//!
//! [`session`] opens the P2P session both ways as of phase 1c-iii-c-ii, so
//! `portal-server` and `portal-client` reach each other over a proxy — on a
//! Grant from pairing since phase 6 ([`session::Reach`]), which is what lets a
//! client reconnect, and outlive the server restarting, without the operator.
//!
//! ```text
//!   client                                   server
//!   TCP accept ─▶ QUIC bidi stream ─▶ open ─▶ catalogue lookup
//!                                    ◀ status ─
//!                 ◀────── raw bytes, both ways ──────▶ TCP to the target
//!
//!   UDP datagram ▶ QUIC bidi stream ─▶ open ─▶ catalogue lookup
//!    from :51314                      ◀ status ─   one socket per session
//!                 ◀── [ session ][ payload ] ──────▶ UDP to the target
//! ```
//!
//! **The two are not the same shape and the difference is the point.** A TCP
//! forward is a stream that *is* the connection; a UDP forward is a stream that
//! only says a session exists, while the payloads ride as datagrams beside it —
//! because UDP's semantics are datagram semantics, and carrying them on a
//! stream would add reliability and ordering the application did not ask for
//! and head-of-line blocking it does not expect.

/// What agent mode refuses before it starts (`docs/portal_agent_plan.md` P1).
pub mod agent;
/// Credentials for a run with nobody at the keyboard.
pub mod ci;
pub mod client;
pub mod config;
/// The privacy policy, and refusing to run until it is agreed to.
pub mod consent;
pub mod datagram;
/// A connection made when something asks for it, and closed when unused.
pub mod demand;
/// The Endpoint key: `--key`, and `--key-alg` for what a new one is.
pub mod endpoint_key;
pub mod frame;
/// What a Gateway is willing to be told (`docs/portal_gateway_plan.md` P0).
pub mod gateway;
/// Keeping a Provisioning Key's Grant alive while the work runs.
pub mod grant;
/// This Endpoint's own key history: `--key-log`, and handing it over at start.
#[cfg(feature = "key-log")]
pub mod key_log;
pub mod login;
/// The `[network]` section both binaries' configuration files carry.
pub mod network;
pub mod path;
pub mod server;
pub mod session;
pub mod shutdown;
/// A QUIC stream that says when it is full.
pub mod stream;
pub mod transport;
pub mod udp;

/// The ALPN this speaks. Distinct from the video's `mjpeg`: a connection is
/// one or the other, and a peer that offers neither should fail at the
/// handshake rather than at the first frame.
pub const PORTAL_ALPN: &str = "isekai-portal-v1";
