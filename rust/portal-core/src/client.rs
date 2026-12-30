//! The side with the local ports: a TCP accept in, a QUIC stream out.
//!
//! The UDP half of the same job is [`crate::udp`], which is a different shape —
//! sessions rather than connections, and both of its ends in one module for the
//! reason its header gives.

use std::future::Future;
use std::net::SocketAddr;

use msquic_async::{Connection, StreamType};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

use crate::demand::server::Server;
use crate::demand::OnDemand;
use crate::frame::{read_status, write_open, Open, Status};
use crate::stream::Bounded;

/// How long to wait for the peer's answer to an open request.
///
/// Longer than the server's own connect deadline, so a target that is merely
/// slow is reported as unreachable by the side that knows why, rather than as a
/// timeout by the side that does not.
///
/// Shared with [`crate::udp`]: it is a property of how long the far side may
/// take to answer, which does not depend on what is being opened.
pub(crate) const STATUS_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// Listen on `local` and forward every connection to `service` over `conn`.
///
/// Returns the address actually bound, and accepts until `shutdown` fires.
///
/// **It does not watch the connection.** When the peer goes away the port stays
/// bound and every accept becomes a forward that fails immediately, so an
/// application gets a successful connect and a silent close rather than
/// connection-refused. Phase 1 is where that is fixed, because that is where
/// the session has a lifecycle to hang it on -- here there is nothing that
/// knows the difference between "the peer is gone" and "the peer has not bound
/// its leg yet".
///
/// **The mapping is this side's business.** Which local port stands for which
/// service is a fact about this machine, and nothing about it is sent: the far
/// side is only ever told the name.
pub async fn forward(
    conn: Connection,
    local: SocketAddr,
    service: String,
    shutdown: CancellationToken,
) -> anyhow::Result<SocketAddr> {
    listen(local, service, shutdown, move |tcp, service| {
        let conn = conn.clone();
        async move { forward_one(conn, tcp, &service).await }
    })
    .await
}

/// [`forward`] over a connection that is made when an application connects to
/// `local`, and closed when nothing has used it for a while.
///
/// The application is accepted at once and then waits for the connection: that
/// is all a local port can do. It is closed if there is none to be had.
pub async fn forward_on_demand(
    server: OnDemand<Server>,
    local: SocketAddr,
    service: String,
    shutdown: CancellationToken,
) -> anyhow::Result<SocketAddr> {
    listen(local, service, shutdown, move |tcp, service| {
        let server = server.clone();
        async move {
            let server = match server.lease().await {
                Ok(server) => server,
                // Said once by whoever tried to connect. An application that
                // keeps retrying would have it said each time.
                Err(refused) => {
                    tracing::debug!(service, "no connection for a forward: {refused}");
                    return Ok(());
                }
            };
            tokio::select! {
                _ = server.closing.cancelled() => {
                    anyhow::bail!("the connection to the server ended")
                }
                forwarded = forward_one(server.connection.clone(), tcp, &service) => forwarded,
            }
        }
    })
    .await
}

/// Bind `local`, and `carry` every connection accepted on it to `service`,
/// each on a task of its own, until `shutdown`.
async fn listen<F, Carrying>(
    local: SocketAddr,
    service: String,
    shutdown: CancellationToken,
    carry: F,
) -> anyhow::Result<SocketAddr>
where
    F: Fn(TcpStream, String) -> Carrying + Send + 'static,
    Carrying: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let listener = TcpListener::bind(local).await?;
    let bound = listener.local_addr()?;
    tracing::info!(%bound, service = %service, "forwarding a local port");
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = shutdown.cancelled() => return,
                accepted = listener.accept() => accepted,
            };
            let (tcp, peer) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    carry_on_after(e, bound).await;
                    continue;
                }
            };
            let carrying = carry(tcp, service.clone());
            let service = service.clone();
            let forwarding = shutdown.clone();
            tokio::spawn(async move {
                // Cancelling reaches the forwards, not only the accept: they
                // each hold a connection and a stream, and a caller that has
                // cancelled expects those to go rather than to linger until the
                // far side closes.
                let forwarded = tokio::select! {
                    _ = forwarding.cancelled() => return,
                    forwarded = carrying => forwarded,
                };
                if let Err(e) = forwarded {
                    tracing::warn!(%peer, service = %service, "the forward failed: {e:#}");
                }
            });
        }
    });
    Ok(bound)
}

/// Deal with an error from a forwarded port's `accept` or `recv_from`, which
/// are not the port failing, so that the caller can go on.
///
/// Some are news about one application: it hung up before it was accepted, or,
/// on Windows, had closed its UDP socket by the time a reply reached it. The
/// rest are this process being short of something, file descriptors above all,
/// and are given a moment to pass. **Ending the forward instead would leave the
/// port dead for as long as the client runs**, which with `--on-demand` is
/// until somebody stops it.
pub(crate) async fn carry_on_after(error: std::io::Error, port: SocketAddr) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset, Interrupted};
    if matches!(
        error.kind(),
        ConnectionAborted | ConnectionRefused | ConnectionReset | Interrupted
    ) {
        tracing::debug!(%port, "an application went away: {error}");
        return;
    }
    tracing::warn!(%port, "the forwarded port failed, trying again in a second: {error}");
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
}

async fn forward_one(conn: Connection, mut tcp: TcpStream, service: &str) -> anyhow::Result<()> {
    // Dropping `tcp` on a failure is the point: the local application sees the
    // connection close rather than an empty one that stays open, which is what
    // it would get if this were reported only in a log.
    let mut stream = open(&conn, service, crate::stream::LIMIT).await?;

    let (from_local, to_local) = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await?;
    tracing::debug!(
        service,
        from_local,
        to_local,
        "a forwarded connection finished"
    );
    Ok(())
}

/// The peer has said that it does not serve what was asked for.
///
/// **Told apart from every other failure to open one**, which is about the
/// connection or about this attempt, and may be over by the next.
#[derive(Debug)]
pub struct NotServed(String);

impl NotServed {
    /// `over` says how it was asked for, as " over UDP".
    pub(crate) fn refused(service: &str, over: &str) -> Self {
        Self(format!("the peer does not offer `{service}`{over}"))
    }

    pub(crate) fn unreachable(service: &str) -> Self {
        Self(format!("the peer could not reach `{service}`"))
    }
}

impl std::fmt::Display for NotServed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotServed {}

/// Open a stream to `service`, and wait for the peer to say it is there.
///
/// What comes back carries the application's bytes and nothing else: finishing
/// it is the application's FIN, and dropping it unfinished its RST. A write
/// waits while `unsent` bytes have not been sent ([`Bounded`]).
///
/// The error is a [`NotServed`] when it is the peer that said no.
pub async fn open(conn: &Connection, service: &str, unsent: usize) -> anyhow::Result<Bounded> {
    let mut stream = conn
        .open_outbound_stream(StreamType::Bidirectional, false)
        .await?;
    write_open(
        &mut stream,
        &Open::Tcp {
            service: service.to_owned(),
        },
    )
    .await?;
    // Waited for before any application bytes move. A refusal that arrived
    // after the local application had already written would leave it believing
    // it had spoken to the service.
    //
    // On a deadline, because the far side's own is longer than nothing: it may
    // be waiting on a target that never answers, and the local application is
    // waiting on this.
    let status = tokio::time::timeout(STATUS_DEADLINE, read_status(&mut stream))
        .await
        .map_err(|_| anyhow::anyhow!("`{service}` did not answer the open request in time"))??;
    match status {
        Status::Ready => {}
        Status::Refused => return Err(NotServed::refused(service, "").into()),
        Status::Unreachable => return Err(NotServed::unreachable(service).into()),
        // Nothing on a TCP open carries an option, so reaching this means the
        // peer is answering something this build did not ask. Said plainly
        // rather than folded into `Refused`, which would send somebody to look
        // at their catalogue.
        Status::Unsupported => {
            anyhow::bail!("the peer could not serve the request for `{service}` as asked")
        }
    }
    Ok(Bounded::with_limit(stream, unsent))
}
