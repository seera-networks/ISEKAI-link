//! `isekai_p2p::transport`, with portal's ALPN.
//!
//! **The wrappers moved down** in the §3.25 lift: binding a listener and
//! dialling a peer with a direct path still possible is generic, and the note
//! that used to sit on `bind` said it would stay here "until something above
//! them wants it too". The facade wanted it, and cannot reach into this crate.
//!
//! What is left is [`PORTAL_ALPN`](crate::PORTAL_ALPN), so every call site in
//! portal is unchanged.

pub use isekai_p2p::transport::ConnectOptions;

use std::net::SocketAddr;
use std::sync::Arc;

use isekai_p2p::endpoint_cert::EndpointCert;
use isekai_p2p::peer::PeerSession;
use msquic_async::{Listener, Registration};
use tokio_util::sync::CancellationToken;

use crate::PORTAL_ALPN;

/// [`isekai_p2p::transport::bind`] on portal's ALPN.
pub fn bind(
    reg: Option<Arc<Registration>>,
    addr: SocketAddr,
    cert: Option<&EndpointCert>,
) -> anyhow::Result<(Arc<Registration>, Listener, SocketAddr)> {
    isekai_p2p::transport::bind(PORTAL_ALPN, reg, addr, cert)
}

/// [`isekai_p2p::transport::connect`] on portal's ALPN.
pub async fn connect(
    reg: Option<Arc<Registration>>,
    host: &str,
    port: u16,
    opts: ConnectOptions,
    shutdown: &CancellationToken,
) -> anyhow::Result<PeerSession> {
    isekai_p2p::transport::connect(PORTAL_ALPN, reg, host, port, opts, shutdown).await
}
