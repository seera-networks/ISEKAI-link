//! The packets of ISEKAI Companion's tunnel, turned into the services of a
//! portal server (`docs/companion_tunnel_plan.md` §3).
//!
//! ```text
//!   PacketIo ──▶ run ─┬─ TCP  : held until the service answers, then smoltcp
//!   (a TUN)           ├─ UDP  : one session per pair of ends
//!            ◀──      ├─ DNS  : the names configured
//!                     └─ ICMP : pings, and refusals
//!                          │
//!                          ▼ Connect (a portal server, or a test)
//! ```
//!
//! Nothing here opens a tunnel or a socket; `fd` and [`framed`] read and write
//! one that somebody else has opened. [`PacketIo`] is where packets come
//! from, [`Connect`] is what is behind an address, and [`Hosts`] says which
//! address is what.
//!
//! **An application's `connect()` succeeds when the service has answered**, and
//! not before: the SYN is held meanwhile. A local port cannot do that; it has
//! accepted before anybody knows.

mod dns;
mod engine;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod fd;
mod fragments;
pub mod framed;
mod hosts;
mod packet;
pub mod portal;
mod tcp;

use std::future::Future;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use portal_core::datagram::Queue;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

pub use engine::{run, Settings};
pub use hosts::{Assigned, Hosts, Target, DOMAIN};
pub use packet::Packets;

/// Where packets come from and go to: a TUN device, or whatever stands for one.
pub trait PacketIo: Send {
    /// Wait for packets, and add them to `into`: as many as are there.
    ///
    /// **Has to be cancel safe.** An error means the tunnel is gone.
    fn recv(&mut self, into: &mut Packets) -> impl Future<Output = io::Result<()>> + Send;

    /// Write `packets`, in order.
    fn send(&mut self, packets: &Packets) -> impl Future<Output = io::Result<()>> + Send;
}

/// A connection to a service.
///
/// **Writing has to wait when it gets ahead of the service**: what `stream`
/// takes is what lets the application send more.
pub struct Opened<S> {
    /// The application's bytes, both ways. Shutting it down is the
    /// application's FIN, and dropping it before that is its RST.
    pub stream: S,
    /// Cancelled when what `stream` runs over is going away, which then waits
    /// for the stream to be dropped.
    pub lost: CancellationToken,
}

/// What is behind the addresses.
///
/// An error from either is a refusal, as the application hears it. One from
/// `carry_udp` is also logged by whoever makes it, as only that knows which of
/// them is worth saying: there may be one for every datagram.
pub trait Connect: Clone + Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Reach a TCP service. Returns once the service itself has answered.
    fn open_tcp(
        &self,
        target: Target,
    ) -> impl Future<Output = anyhow::Result<Opened<Self::Stream>>> + Send;

    /// Carry one UDP conversation, until it is over: what the application
    /// sends comes out of `from_app`, and what the service answers goes to
    /// `to_app`.
    fn carry_udp(
        &self,
        target: Target,
        from_app: Arc<Queue>,
        to_app: ToApp,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Whether there is a connection to `server` now. Asking must not make one.
    fn is_connected(&self, server: &str) -> bool;
}

/// Where a UDP conversation's answers go.
#[derive(Clone)]
pub struct ToApp {
    flow: engine::FlowKey,
    replies: tokio::sync::mpsc::Sender<(engine::FlowKey, Bytes)>,
}

impl ToApp {
    /// Hand over a datagram. It is dropped if the tunnel is that far behind,
    /// as it would be anywhere else on its way.
    pub fn send(&self, datagram: Bytes) {
        if self.replies.try_send((self.flow, datagram)).is_err() {
            tracing::debug!(flow = ?self.flow, "a UDP answer was dropped: the tunnel is behind");
        }
    }
}
