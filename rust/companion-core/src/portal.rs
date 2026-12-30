//! Portal servers, as what is behind the tunnel's addresses.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Context as _;
use portal_core::datagram::Queue;
use portal_core::demand::server::Server;
use portal_core::demand::{Lease, OnDemand, State};
use portal_core::stream::Bounded;
use portal_core::{client, udp};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{Connect, Opened, Target, ToApp};

/// The servers, by Endpoint ID, each connected to when something is for it.
#[derive(Clone)]
pub struct Portals {
    servers: Arc<HashMap<Arc<str>, OnDemand<Server>>>,
    unsent: usize,
}

impl Portals {
    /// One for each of [`Hosts::servers`](crate::Hosts::servers).
    ///
    /// `unsent` is how much of what an application sends each TCP connection
    /// may have on its way into QUIC. It adds to
    /// [`Settings::tcp_buffer`](crate::Settings::tcp_buffer), and that is a
    /// good number for it.
    pub fn new(
        servers: impl IntoIterator<Item = (Arc<str>, OnDemand<Server>)>,
        unsent: usize,
    ) -> Self {
        Self {
            servers: Arc::new(servers.into_iter().collect()),
            unsent,
        }
    }

    async fn lease(&self, target: &Target) -> anyhow::Result<Lease<Server>> {
        let server = self
            .servers
            .get(&target.server)
            .with_context(|| format!("nothing was set up to reach {}", target.server))?;
        Ok(server.lease().await?)
    }
}

impl Connect for Portals {
    type Stream = Stream;

    async fn open_tcp(&self, target: Target) -> anyhow::Result<Opened<Stream>> {
        let server = self.lease(&target).await?;
        let lost = server.closing.clone();
        let stream = tokio::select! {
            _ = lost.cancelled() => anyhow::bail!("the connection to the server ended"),
            stream = client::open(&server.connection, &target.service, self.unsent) => stream?,
        };
        Ok(Opened {
            stream: Stream {
                stream,
                _server: server,
            },
            lost,
        })
    }

    async fn carry_udp(
        &self,
        target: Target,
        from_app: Arc<Queue>,
        to_app: ToApp,
    ) -> anyhow::Result<()> {
        let server = self.lease(&target).await?;
        udp::carry(&server, &target.service, &from_app, |datagram| {
            to_app.send(datagram);
            std::future::ready(Ok(()))
        })
        .await
    }

    fn is_connected(&self, server: &str) -> bool {
        let server = self.servers.get(server);
        server.is_some_and(|server| *server.state().borrow() == State::Connected)
    }
}

/// A stream to a service, which is what keeps the server connected.
pub struct Stream {
    // Before the lease: it is closed first.
    stream: Bounded,
    _server: Lease<Server>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.stream), cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.stream), cx)
    }
}
