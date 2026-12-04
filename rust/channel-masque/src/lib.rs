use std::{
    convert::Infallible,
    fmt,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
};

use bytes::{Buf, BytesMut};

use futures::{
    future::{BoxFuture, Either, FutureExt},
    stream::StreamExt,
};
use hyper::{
    Request, Response, Uri,
    body::{Body, Bytes},
    rt::Executor,
};
use tower::{
    Service,
    buffer::{Buffer, future::ResponseFuture as BufferResponseFuture},
    util::BoxService,
};

use h3::ext::Protocol;
use h3::quic::StreamId;
use h3_datagram::{
    datagram_handler::HandleDatagramsExt,
    quic_traits::{DatagramConnectionExt, RecvDatagram},
};
use h3_util::client_body;
use h3_util::{client::H3Connector, client_body::H3IncomingClient, executor::SharedExec};
use http::Method;

use http_body::Frame;
use http_body_util::{BodyDataStream, StreamBody};
use tokio::sync::Mutex;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
pub mod masque;

const DEFAULT_BUFFER_SIZE: usize = 1024;

/// The `:path` of a CONNECT-UDP **bind** request (`{target}`/`{port}` both the
/// wildcard `*`, percent-encoded).
///
/// Exported because a caller that signs the request — P2P Connect requires a
/// PoP signature over the exact request path (spec §8.0) — must sign the same
/// string [`MasqueClient::start`] puts on the wire.
pub const CONNECT_UDP_BIND_PATH: &str = "/.well-known/masque/udp/%2A/%2A/";

pub fn decode_var_int(data: &[u8]) -> Option<(u64, &[u8])> {
    if data.is_empty() {
        return None;
    }
    // The length of variable-length integers is encoded in the
    // first two bits of the first byte.
    let mut v: u64 = data[0].into();
    let prefix = v >> 6;
    let length = 1 << prefix;

    if data.len() < length {
        return None;
    }
    // Once the length is known, remove these bits and read any
    // remaining bytes.
    v &= 0x3f;
    for v1 in data.iter().take(length).skip(1) {
        v = (v << 8) + Into::<u64>::into(*v1);
    }

    Some((v, &data[length..]))
}

pub fn encode_var_int(mut v: u64) -> Vec<u8> {
    let length = if v < 0x40 {
        1
    } else if v < 0x4000 {
        2
    } else if v < 0x400000 {
        4
    } else {
        8
    };
    let prefix = match length {
        1 => 0b00,
        2 => 0b01,
        4 => 0b10,
        8 => 0b11,
        _ => unreachable!(),
    };
    let mut buf = Vec::with_capacity(length);
    for _ in 1..length {
        buf.push((v & 0xff) as u8);
        v >>= 8;
    }
    buf.push(((prefix << 6) as u8) | (v & 0x3f) as u8);
    buf.reverse();
    buf
}

/// Reports a readiness failure as the next request's error, not the service's.
///
/// **This is what keeps a [`Buffer`] from latching.** In tower, an error out of
/// `poll_ready` means the service is finished -- and `tower::Buffer` takes it
/// at its word: `Worker::failed` stores the error behind a shared handle,
/// closes the request channel and returns, after which every clone of the
/// buffer answers every later `poll_ready` with that same stored error,
/// forever. A service underneath that can reconnect never gets polled again,
/// so one failed attempt costs the whole channel. That is exactly what a
/// control plane restarting for thirty seconds used to cost: every call after
/// it failed with `buffered service failed: connection lost`, and only
/// restarting the process brought it back.
///
/// So nothing under a `Buffer` may report a *recoverable* failure through
/// `poll_ready`. A failed connection attempt is recoverable -- the next attempt
/// is a fresh one -- and belongs to a request rather than to the service. This
/// moves it there: readiness always succeeds, and the stored error is handed to
/// the next `call` instead.
///
/// The inner service is still asked on every pass, so retrying is its own
/// business and its own schedule; this only changes who is told about a
/// failure. Nothing is hidden: the caller still sees the error, once per
/// attempt.
///
/// **"The next `call`" is usually the request that provoked the attempt, and
/// not always.** A caller that drops its response future mid-attempt leaves
/// the attempt behind -- `tower`'s worker discards a cancelled message without
/// asking readiness again (`Worker::poll_next_msg`) -- and the next request
/// along is handed that result instead of making its own. The service cannot
/// see that its caller went away, so no exact fix lives at this layer; see
/// `MasqueRequestSender::connect_failure` for what the consequence is and is
/// not.
pub struct FailRequestNotService<S, Req>
where
    S: Service<Req>,
{
    inner: S,
    /// The readiness failure the next `call` will report, if there is one.
    ///
    /// Cleared the moment readiness succeeds, so a stale failure cannot be
    /// handed to a request that would have worked.
    failed: Option<S::Error>,
    _req: std::marker::PhantomData<fn(Req)>,
}
impl<S, Req> FailRequestNotService<S, Req>
where
    S: Service<Req>,
{
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            failed: None,
            _req: std::marker::PhantomData,
        }
    }
}
impl<S, Req> Service<Req> for FailRequestNotService<S, Req>
where
    S: Service<Req>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<S::Future, std::future::Ready<Result<S::Response, S::Error>>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.inner.poll_ready(cx) {
            // Still working on it. Reporting ready here would hand `call` a
            // service that has nothing to send with.
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.failed = None;
                Poll::Ready(Ok(()))
            }
            // The whole point: ready, with the failure kept for the request.
            Poll::Ready(Err(e)) => {
                self.failed = Some(e);
                Poll::Ready(Ok(()))
            }
        }
    }

    fn call(&mut self, req: Req) -> Self::Future {
        match self.failed.take() {
            Some(e) => Either::Right(std::future::ready(Err(e))),
            None => Either::Left(self.inner.call(req)),
        }
    }
}
/// What [`H3Channel`] buffers: a response from the connection, or the readiness
/// failure [`FailRequestNotService`] reports in its place.
#[allow(clippy::type_complexity)]
type H3ChannelFuture<C> = Either<
    BoxFuture<
        'static,
        Result<Response<H3IncomingClient<<C as H3Connector>::RS, Bytes>>, h3_util::Error>,
    >,
    std::future::Ready<
        Result<Response<H3IncomingClient<<C as H3Connector>::RS, Bytes>>, h3_util::Error>,
    >,
>;
/// Cloneable http3 client channel, which can be used to enable multiplexing requests.
pub struct H3Channel<C, B>
where
    C: H3Connector,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    svc: Buffer<Request<B>, H3ChannelFuture<C>>,
}

impl<C, B> Clone for H3Channel<C, B>
where
    C: H3Connector,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    fn clone(&self) -> Self {
        Self {
            svc: self.svc.clone(),
        }
    }
}

pub struct ResponseFuture<C>
where
    C: H3Connector,
{
    inner: BufferResponseFuture<H3ChannelFuture<C>>,
}

impl<C, B> H3Channel<C, B>
where
    C: H3Connector,
    <C as H3Connector>::CONN: DatagramConnectionExt<hyper::body::Bytes>,
    <<C as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::SendDatagramHandler: Send,
    <<C as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::RecvDatagramHandler: Send,
    <<<C as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::RecvDatagramHandler as RecvDatagram>::Buffer: Send,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    pub fn new(connector: C, uri: Uri, executor: Option<SharedExec>) -> Self {
        let executor = executor.unwrap_or_else(SharedExec::tokio);
        let svc = H3Connection::new(connector, uri, Some(executor.clone()));
        // **Between the connection and the buffer, deliberately.** See
        // `FailRequestNotService`: without it one failed connection attempt
        // latches the buffer and no later request can ever reach the proxy
        // again, however healthy it becomes.
        let svc = FailRequestNotService::new(svc);
        let (svc, worker) = Buffer::pair(svc, DEFAULT_BUFFER_SIZE);
        executor.execute(worker);
        Self { svc }
    }
}

impl<C, B> Service<Request<B>> for H3Channel<C, B>
where
    C: H3Connector,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    type Response = Response<H3IncomingClient<C::RS, Bytes>>;
    type Error = h3_util::Error;
    type Future = ResponseFuture<C>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Service::poll_ready(&mut self.svc, cx).map_err(h3_util::Error::from)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let inner = Service::call(&mut self.svc, req);
        ResponseFuture { inner }
    }
}

impl<C> Future for ResponseFuture<C>
where
    C: H3Connector,
{
    type Output = Result<Response<H3IncomingClient<C::RS, Bytes>>, h3_util::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner)
            .poll(cx)
            .map_err(h3_util::Error::from)
    }
}

impl<C, B> fmt::Debug for H3Channel<C, B>
where
    C: H3Connector,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H3Channel").finish()
    }
}

impl<C> fmt::Debug for ResponseFuture<C>
where
    C: H3Connector,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseFuture").finish()
    }
}

/// h3 client connection, wrapping inner types for ease of use.
/// All request will be sent to the connection established using the connector.
/// Currently connector can only connect to a fixed server (to support grpc use case).
/// Expand connector to do resolve different server based on uri can be added in future.
pub struct H3Connection<C, B>
where
    C: H3Connector,
    <C as H3Connector>::CONN: DatagramConnectionExt<hyper::body::Bytes>,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error>,
{
    #[allow(clippy::type_complexity)]
    inner: BoxService<Request<B>, Response<H3IncomingClient<C::RS, Bytes>>, h3_util::Error>,
}

impl<C, B> H3Connection<C, B>
where
    C: H3Connector,
    <C as H3Connector>::CONN: DatagramConnectionExt<hyper::body::Bytes>,
    <<C as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::SendDatagramHandler: Send,
    <<C as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::RecvDatagramHandler: Send,
    <<<C as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::RecvDatagramHandler as RecvDatagram>::Buffer: Send,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    pub fn new(connector: C, uri: Uri, executor: Option<SharedExec>) -> Self {
        let executor = executor.unwrap_or_else(SharedExec::tokio);
        let sender = MasqueRequestSender::new(connector, uri, executor);
        Self {
            inner: BoxService::new(sender),
        }
    }
}

impl<C, B> Service<Request<B>> for H3Connection<C, B>
where
    C: H3Connector,
    <C as H3Connector>::CONN: DatagramConnectionExt<hyper::body::Bytes>,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error>,
{
    type Response = Response<H3IncomingClient<C::RS, Bytes>>;
    type Error = h3_util::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Service::poll_ready(&mut self.inner, cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        self.inner.call(req)
    }
}

pub async fn send_request_inner<CONN, B>(
    req: hyper::Request<B>,
    mut send_request: h3::client::SendRequest<CONN::OS, Bytes>,
    from_quic_to_udp_tx: tokio::sync::mpsc::Sender<crate::masque::from_quic_to_udp::Message>,
    stream_id_tx: tokio::sync::mpsc::Sender<StreamId>,
    datagram_sender_rx: Arc<
        Mutex<tokio::sync::mpsc::Receiver<Box<dyn crate::masque::from_udp_to_quic::ErasedSender>>>,
    >,
    executor: &SharedExec,
) -> Result<Response<H3IncomingClient<CONN::RS, Bytes>>, h3_util::Error>
where
    CONN: H3Connector,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    let (parts, body) = req.into_parts();
    let head_req = hyper::Request::from_parts(parts, ());
    // send header
    tracing::trace!("sending h3 req header: {:?}", head_req);

    // send header.
    let stream = send_request.send_request(head_req).await?;

    let stream_id = stream.id();
    stream_id_tx.send(stream_id).await?;

    let Some(datagram_sender) = datagram_sender_rx.lock().await.recv().await else {
        return Err(anyhow::anyhow!("Failed to get datagram sender").into());
    };

    let (w, mut r) = stream.split();

    // Cancellation: cancel_tx is stored in H3IncomingClient.
    // When the response body is dropped, cancel_tx drops, triggering cancellation.
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();

    // Build the body send future with owned w and cancel support.
    let mut body_fut = Box::pin(client_body::send_h3_client_body::<CONN::BS, _>(
        w, body, cancel_rx,
    ));

    // Eager poll: try to complete body send without spawning a task.
    match futures::future::poll_fn(|cx| match body_fut.as_mut().poll(cx) {
        std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
    })
    .await
    {
        Some(res) => {
            // Body completed synchronously — no spawn needed.
            res?;
        }
        None => {
            // Body still pending — move to background task.
            executor.execute(async move {
                if let Err(e) = body_fut.await {
                    tracing::warn!("h3 client body send failed: {e}");
                }
            });
        }
    };

    // return resp.
    tracing::trace!("recv header");
    let (resp, _) = r
        .recv_response()
        .await
        .inspect_err(|e| {
            tracing::error!("recv header error: {e}");
        })?
        .into_parts();

    let resp_body = H3IncomingClient::new(r, Some(cancel_tx));
    let mut resp = hyper::Response::from_parts(resp, resp_body);
    let (from_udp_to_quic_tx, from_udp_to_quic_rx) = tokio::sync::mpsc::channel(1024);
    let state = std::sync::Arc::new(crate::masque::ProxyState {
        from_udp_to_quic: crate::masque::from_udp_to_quic::Controller::new(from_udp_to_quic_tx),
        from_quic_to_udp: crate::masque::from_quic_to_udp::Controller::new(
            stream_id,
            from_quic_to_udp_tx,
        ),
        datagram_sender: std::sync::Mutex::new(Some(datagram_sender)),
        from_udp_to_quic_rx: std::sync::Mutex::new(Some(from_udp_to_quic_rx)),
    });
    resp.extensions_mut().insert(state);

    tracing::trace!("return resp");
    Ok(resp)
}

/// Sender that can do reconnection.
#[allow(clippy::type_complexity)]
pub struct MasqueRequestSender<CONN: H3Connector> {
    conn: CONN,
    send_request: Option<h3::client::SendRequest<CONN::OS, Bytes>>,
    stream_id_tx: Option<tokio::sync::mpsc::Sender<StreamId>>,
    datagram_sender_rx: Option<
        Arc<
            Mutex<
                tokio::sync::mpsc::Receiver<Box<dyn crate::masque::from_udp_to_quic::ErasedSender>>,
            >,
        >,
    >,
    from_quic_to_udp_tx:
        Option<tokio::sync::mpsc::Sender<crate::masque::from_quic_to_udp::Message>>,
    driver_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    make_send_request_fut: Option<
        BoxFuture<
            'static,
            Result<
                (
                    h3::client::SendRequest<CONN::OS, Bytes>,
                    tokio::sync::mpsc::Sender<crate::masque::from_quic_to_udp::Message>,
                    tokio::sync::mpsc::Sender<StreamId>,
                    Arc<
                        Mutex<
                            tokio::sync::mpsc::Receiver<
                                Box<dyn crate::masque::from_udp_to_quic::ErasedSender>,
                            >,
                        >,
                    >,
                    tokio::sync::oneshot::Receiver<()>,
                ),
                h3_util::Error,
            >,
        >,
    >,
    /// A connection attempt that failed, waiting for the request it belongs to.
    ///
    /// **Not reported through `poll_ready`, on purpose.** This service
    /// reconnects: `poll_ready` drops the attempt's future on failure so the
    /// next pass starts a fresh one, which makes the failure recoverable, and
    /// in tower a recoverable failure must not come out of `poll_ready` --
    /// that channel means the service is finished, and callers believe it.
    /// `tower::Buffer` is the one that believes it hardest, latching the error
    /// and never polling this service again. See
    /// [`FailRequestNotService`], which guards the same invariant one layer up
    /// for anything else that ends up under the buffer.
    ///
    /// **An attempt can outlive the request that started it**, and then this
    /// is handed to whichever request comes next. A caller that drops its
    /// response future mid-handshake -- a sibling arm of a `select!` winning,
    /// which the listener loop does -- leaves the attempt suspended here, and
    /// the next request resumes it and is failed by it without an attempt of
    /// its own. That is one spurious failure: the attempt is cleared with it,
    /// so the request after that gets a fresh one. It does not accumulate, and
    /// it cannot push a watchdog measuring from the last *success* toward
    /// giving up, because the next success resets that clock. Bounding it
    /// would take a staleness timer, and a guessed timer here would be a
    /// second retry policy fighting the one the callers already have. Note
    /// which way this changed: the same stale error used to reach
    /// `poll_ready` and end the channel for good.
    connect_failure: Option<h3_util::Error>,
    uri: Uri,
    executor: SharedExec,
}

impl<CONN> MasqueRequestSender<CONN>
where
    CONN: H3Connector,
{
    pub fn new(conn: CONN, uri: Uri, executor: SharedExec) -> Self {
        Self {
            conn,
            send_request: None,
            from_quic_to_udp_tx: None,
            stream_id_tx: None,
            datagram_sender_rx: None,
            driver_rx: None,
            make_send_request_fut: None,
            connect_failure: None,
            uri,
            executor,
        }
    }
}

impl<CONN, B> tower::Service<Request<B>> for MasqueRequestSender<CONN>
where
    CONN: H3Connector,
    <CONN as H3Connector>::CONN: DatagramConnectionExt<hyper::body::Bytes>,
    <<CONN as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::SendDatagramHandler: Send,
    <<CONN as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::RecvDatagramHandler: Send,
    <<<CONN as H3Connector>::CONN as DatagramConnectionExt<bytes::Bytes>>::RecvDatagramHandler as RecvDatagram>::Buffer: Send,
    B: Body + Send + 'static + Unpin,
    B::Data: Send,
    B::Error: Into<h3_util::Error> + Send,
{
    type Response = Response<H3IncomingClient<CONN::RS, Bytes>>;
    type Error = h3_util::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    /// This handles connection creation and reconnection.
    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        if let Some(rx) = &mut self.driver_rx {
            // check if the driver is still running
            match rx.try_recv() {
                Ok(()) => {
                    tracing::trace!("driver is closed, reconnecting.");
                    self.send_request = None;
                    self.driver_rx = None;
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                    // driver is still running
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    tracing::trace!("driver is closed, reconnecting.");
                    self.send_request = None;
                    self.driver_rx = None;
                }
            }
        }

        // ready for send.
        if self.send_request.is_some() {
            tracing::trace!("exp poll_ready cache hit.");
            debug_assert!(self.make_send_request_fut.is_none());
            debug_assert!(self.driver_rx.is_some());
            return std::task::Poll::Ready(Ok(()));
        }

        if self.make_send_request_fut.is_none() {
            // start the driver in the background
            let conn = self.conn.clone();
            let executor = self.executor.clone();
            self.make_send_request_fut = Some(Box::pin(async move {
                let conn = conn.connect().await?;
                let (mut driver, send_request) = h3::client::new(conn).await?;
                let (tx, rx) = tokio::sync::oneshot::channel();
                let (from_quic_to_udp_tx, from_quic_to_udp_rx) = tokio::sync::mpsc::channel(1024);
                let datagram_reader = driver.get_datagram_reader();
                executor.execute(async move {
                    if let Err(e) =
                        crate::masque::from_quic_to_udp::thread(from_quic_to_udp_rx, datagram_reader)
                            .await
                    {
                        tracing::error!("from_quic_to_udp::thread exited with error: {e}");
                    }
                });
                let (stream_id_tx, mut stream_id_rx) = tokio::sync::mpsc::channel(1024);
                let (datagram_sender_tx, datagram_sender_rx) = tokio::sync::mpsc::channel(1);
                executor.execute(async move {
                    loop {
                        tokio::select! {
                            res = std::future::poll_fn(|cx| driver.poll_close(cx)) => {
                                tracing::debug!("h3 driver ended: {res:?}");
                                let _ = tx.send(());
                                break;
                            }
                            res = stream_id_rx.recv(), if !stream_id_rx.is_closed() => {
                                let Some(stream_id) = res else { continue };
                                tracing::debug!("datagram_sender requested for {stream_id}");
                                let datagram_sender = driver.get_datagram_sender(stream_id);
                                if let Err(_) = datagram_sender_tx.send(
                                    Box::new(datagram_sender) as
                                        Box<dyn crate::masque::from_udp_to_quic::ErasedSender>
                                    ).await {
                                    tracing::debug!("datagram_sender channel closed");
                                }
                            }
                        }
                    }
                });
                let datagram_sender_rx = Arc::new(Mutex::new(datagram_sender_rx));
                Ok((send_request, from_quic_to_udp_tx, stream_id_tx, datagram_sender_rx, rx))
            }));
        }
        self.make_send_request_fut
            .as_mut()
            .unwrap()
            .poll_unpin(cx)
            .map(|res| match res {
                Ok((send_request, from_quic_to_udp_tx, stream_id_tx, datagram_sender_rx, rx)) => {
                    self.send_request = Some(send_request);
                    self.from_quic_to_udp_tx = Some(from_quic_to_udp_tx);
                    self.stream_id_tx = Some(stream_id_tx);
                    self.datagram_sender_rx = Some(datagram_sender_rx);
                    self.driver_rx = Some(rx);
                    self.make_send_request_fut = None;
                    // Nothing stale may outlive the attempt that worked.
                    self.connect_failure = None;
                    Ok(())
                }
                // **`Ok`, holding the error.** Dropping the future above is
                // what makes the next pass a fresh attempt, so this failure is
                // one attempt's and not this service's; `connect_failure` says
                // why that must not be said through `poll_ready`, and which
                // request ends up hearing it.
                Err(e) => {
                    self.make_send_request_fut = None;
                    self.connect_failure = Some(e);
                    Ok(())
                }
            })
    }

    /// Gets the send_request from the cache and send the request.
    fn call(&mut self, mut req: Request<B>) -> Self::Future {
        // The most recent failed attempt, if there is one -- usually this
        // request's own; see `connect_failure` for when it is not. Taken, so a
        // later request that connects is not told about an outage that is over.
        if let Some(e) = self.connect_failure.take() {
            return Box::pin(async move { Err(e) });
        }
        let (
            Some(send_request),
            Some(from_quic_to_udp_tx),
            Some(stream_id_tx),
            Some(datagram_sender_rx),
        ) = (
            self.send_request.clone(),
            self.from_quic_to_udp_tx.clone(),
            self.stream_id_tx.clone(),
            self.datagram_sender_rx.clone(),
        )
        else {
            return Box::pin(async {
                Err(anyhow::anyhow!(
                    "masque request sender called with uninitialized state; poll_ready must complete before call"
                )
                .into())
            });
        };

        // replace the uri
        let uri = &self.uri;
        let Some(scheme) = uri.scheme().cloned() else {
            return Box::pin(async {
                Err(anyhow::anyhow!("masque request sender base URI is missing a scheme").into())
            });
        };
        let Some(authority) = uri.authority().cloned() else {
            return Box::pin(async {
                Err(anyhow::anyhow!("masque request sender base URI is missing an authority").into())
            });
        };
        let Some(path_and_query) = req.uri().path_and_query().cloned() else {
            return Box::pin(async {
                Err(anyhow::anyhow!("request URI is missing a path and query").into())
            });
        };
        // fix up uri with full uri.
        let uri2 = match Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(path_and_query)
            .build()
        {
            Ok(uri) => uri,
            Err(e) => {
                return Box::pin(async move {
                    Err(anyhow::anyhow!("failed to build request URI: {e}").into())
                });
            }
        };
        *req.uri_mut() = uri2;
        let executor = self.executor.clone();
        Box::pin(async move { send_request_inner::<CONN, B>(req, send_request, from_quic_to_udp_tx, stream_id_tx, datagram_sender_rx, &executor).await })
    }
}

/// The proxy answered a CONNECT, and the answer was not a session.
///
/// **A type rather than a sentence, because the status is the only part a
/// caller can act on.** Both `start` and `start_connect_udp` used to format it
/// into an `anyhow!` string, which meant everything above them read "the relay
/// refused this leg" and "the relay never answered" as the same thing -- and a
/// caller driving retries cannot tell a `403 relay-ticket-required` from a
/// network that is down. `h3_util::Error` is a boxed `dyn Error`, so this
/// travels inside it and a caller asks with `downcast_ref`.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("the proxy refused the {leg} with status {status}")]
pub struct Refused {
    /// What it answered with.
    pub status: http::StatusCode,
    /// Which leg was refused.
    ///
    /// **Not the method.** Both requests are a `CONNECT` carrying
    /// `Protocol::CONNECT_UDP`, so naming the method said nothing and named
    /// one of the two wrongly; what a reader needs is which leg this was,
    /// since the two fail for different reasons.
    pub leg: &'static str,
}

pub struct MasqueClient<S, RespBody, ReqBodyErr = Infallible>
where
    S: Service<
            Request<StreamBody<ReceiverStream<Result<Frame<Bytes>, ReqBodyErr>>>>,
            Response = Response<RespBody>,
            Error = h3_util::Error,
        >,
    ReqBodyErr: Into<h3_util::Error> + Send + Sync + 'static,
    RespBody: Body<Data = Bytes> + Send + 'static + Unpin,
    RespBody::Error: Send + 'static + fmt::Debug,
{
    channel: S,
    executor: SharedExec,
    inbound: InboundActivity,
    forward_limits: Option<ForwardLimits>,
    /// Interposes on the relay leg's inner-QUIC packets. See
    /// [`masque::connect_udp::DatapathHook`] — a test instrument, settable from
    /// code and from nothing else.
    datapath_hook: Option<std::sync::Arc<dyn masque::connect_udp::DatapathHook>>,
    phantom: std::marker::PhantomData<(RespBody, ReqBodyErr)>,
}

#[derive(Debug, Clone)]
pub enum MasqueClientMode {
    /// Forward mode: the client will forward traffic to the specified address.
    Forward(SocketAddr),
    /// WebRTC mode
    WebRTC,
    /// Concrete-target CONNECT-UDP forward proxy: received (context id 0)
    /// payloads are delivered to this channel instead of being routed to a
    /// managed per-peer socket. The client bridges them to a local UDP socket
    /// via [`masque::connect_udp`].
    ConnectUdp(tokio::sync::mpsc::Sender<Bytes>),
}

/// How many senders a forwarding session will keep sockets for, and for how
/// long one may stay quiet.
///
/// **Forward mode binds a local UDP socket per remote source address**, which
/// is how a reply from the local service is attributed back to the sender that
/// caused it. With one peer — a relay leg — that is one socket. With an address
/// the public can reach, it is a socket per stranger: a single datagram from an
/// unseen source port costs one, nothing authenticates the sender, and without
/// this nothing ever takes it back.
///
/// **Both bounds are needed, and neither alone is enough.** `idle_after`
/// reclaims the ordinary case, where senders stop and never return; it does
/// nothing about a thousand sources in one second. `max_sources` bounds that,
/// at the price of evicting the least recently used — which can be a live
/// sender, so it is a limit rather than a policy, and wants to be set well
/// above the real audience.
#[derive(Debug, Clone, Copy)]
pub struct ForwardLimits {
    /// Most sources with a socket at once. The least recently used is retired
    /// to make room.
    pub max_sources: usize,
    /// How long a source may send nothing before its socket is retired.
    pub idle_after: std::time::Duration,
}

#[derive(Debug, Clone)]
pub enum MasqueClientEvent {
    PublicAddresses(Vec<SocketAddr>),
    NewRemoteHost(SocketAddr, SocketAddr), // (remote_addr, mapped_remote_addr)
    ResponseBodyEnded,
    ResponseBodyReceiveError(String),
    NotificationChannelClosed,
    SocketRegistrationFailed {
        remote_addr: SocketAddr,
        error: String,
    },
    ContextIdRegistrationFailed {
        context_id: u64,
        remote_addr: SocketAddr,
        stage: ContextIdRegistrationStage,
        error: String,
    },
    CompressionAssignSendFailed {
        context_id: u64,
        remote_addr: SocketAddr,
        error: String,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum ContextIdRegistrationStage {
    FromQuicToUdp,
    FromUdpToQuic,
}

/// How many datagrams a MASQUE session has received from the proxy.
///
/// The one thing a session knows first-hand about whoever is on the far side:
/// datagrams arrive on it or they do not. Everything else a caller might use as
/// evidence of a live peer — a control-plane listing, a connection that was
/// never reported closed — is a claim somebody else made, and stays true after
/// the peer is gone.
///
/// Cheap enough to keep always on: one relaxed increment per datagram. Cloning
/// shares the count, so a caller takes a handle before the session moves into
/// its own task and reads it from wherever it ends up.
///
/// Datagrams rather than bytes: what a reader wants is "did anything arrive
/// since last time", and a counter that only ever goes up answers it by
/// comparison, with no clock and no window to agree on.
#[derive(Debug, Clone, Default)]
pub struct InboundActivity(Arc<AtomicU64>);

impl InboundActivity {
    /// Datagrams received so far. Compare two reads: unchanged means nothing
    /// arrived between them.
    pub fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// Count one datagram. Called by the session that owns this; public so a
    /// caller can exercise its own reaction to a leg going quiet.
    pub fn record(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl<S, RespBody, ReqBodyErr> MasqueClient<S, RespBody, ReqBodyErr>
where
    S: Service<
            Request<StreamBody<ReceiverStream<Result<Frame<Bytes>, ReqBodyErr>>>>,
            Response = Response<RespBody>,
            Error = h3_util::Error,
        >,
    ReqBodyErr: Into<h3_util::Error> + Send + Sync + 'static,
    RespBody: Body<Data = Bytes> + Send + 'static + Unpin,
    RespBody::Error: Send + 'static + fmt::Debug,
{
    pub fn new(inner: S, executor: Option<SharedExec>) -> Self {
        Self {
            channel: inner,
            executor: executor.unwrap_or_else(SharedExec::tokio),
            inbound: InboundActivity::default(),
            // **Unbounded by default**, which is what every caller before a
            // public address had: a relay leg has one peer, so a limit on how
            // many it may have is a limit on nothing. Bounding by default would
            // change those sessions to fix a problem they do not have.
            forward_limits: None,
            datapath_hook: None,
            phantom: std::marker::PhantomData,
        }
    }

    /// Interpose on this leg's inner-QUIC packets.
    ///
    /// **For tests and for measuring a live relay**, and reachable only from
    /// code — see [`masque::connect_udp::DatapathHook`] for what it can see and
    /// what it cannot.
    pub fn with_datapath_hook(
        mut self,
        hook: std::sync::Arc<dyn masque::connect_udp::DatapathHook>,
    ) -> Self {
        self.datapath_hook = Some(hook);
        self
    }

    /// Bound the sockets a forwarding session will keep (see
    /// [`ForwardLimits`]).
    ///
    /// **For a session anyone can send to.** Its senders are not a known set,
    /// so the sockets they cost have to have an end.
    pub fn with_forward_limits(mut self, limits: ForwardLimits) -> Self {
        self.forward_limits = Some(limits);
        self
    }

    /// A handle on what this session has received (see [`InboundActivity`]).
    ///
    /// Available before `start`, which is when a caller that hands the client
    /// off to its own task has to take it.
    pub fn inbound_activity(&self) -> InboundActivity {
        self.inbound.clone()
    }

    /// Establish a **concrete-target** CONNECT-UDP session (RFC 9298 classic) to
    /// `target_path` (the path of a relay `masque_uri`) and bridge it to
    /// `socket` as a forward proxy: datagrams from the socket are tunneled with
    /// context id 0, and tunnel datagrams are returned to the socket's most
    /// recently seen source (see [`masque::connect_udp`]). Runs on the executor
    /// until `shutdown_token` fires.
    ///
    /// Unlike [`Self::start`], this uses the concrete target path — not the
    /// wildcard bind path — and needs no `proxy-public-address` header or
    /// COMPRESSION_ASSIGN capsules. `headers` carries the data-path
    /// `Authorization` (Auth0) and `seera-signaling-session-id`.
    /// Returns a token cancelled when the bridge stops, whatever stopped it —
    /// `shutdown_token` on the way out, or the tunnel ending underneath it.
    ///
    /// **The second is the one worth having.** A leg that stops forwarding
    /// takes the relay with it, and nothing above could tell: the connection
    /// riding it simply goes quiet. Knowing *that* it has gone is what lets the
    /// holder say so, and it is not observable any other way — the bridge runs
    /// on the executor and is not handed back.
    ///
    /// **What "the tunnel ending" reaches is the whole connection, not one
    /// stream.** The bridge learns of it through its inbound channel closing,
    /// and that sender is dropped when `from_quic_to_udp`'s task exits — which
    /// happens when the QUIC connection is lost, since nothing removes a
    /// stream's entry on its own. A relay restarting is the connection going,
    /// so it is reported; a relay that ends *just this CONNECT-UDP stream* and
    /// keeps the H3 connection up is not, and the bridge waits for datagrams
    /// that will not come.
    pub async fn start_connect_udp(
        &mut self,
        target_path: &str,
        headers: Vec<(String, String)>,
        socket: std::sync::Arc<tokio::net::UdpSocket>,
        shutdown_token: CancellationToken,
    ) -> Result<CancellationToken, h3_util::Error> {
        let (req_body_tx, req_body_rx) =
            tokio::sync::mpsc::channel::<Result<Frame<Bytes>, ReqBodyErr>>(1);
        let mut req_build = Request::builder()
            .method(Method::CONNECT)
            .uri(target_path)
            .header("capsule-protocol", "?1")
            .extension(Protocol::CONNECT_UDP);
        for (name, value) in &headers {
            req_build = req_build.header(name, value);
        }
        let req = req_build.body(StreamBody::new(ReceiverStream::new(req_body_rx)))?;

        futures::future::poll_fn(|cx| self.channel.poll_ready(cx)).await?;
        let mut resp = self.channel.call(req).await?;
        resp.status()
            .is_success()
            .then_some(())
            .ok_or_else(|| Refused {
                status: resp.status(),
                leg: "connect leg",
            })?;

        let Some(proxy_state) = resp
            .extensions_mut()
            .remove::<std::sync::Arc<crate::masque::ProxyState>>()
        else {
            return Err(anyhow::anyhow!("missing ProxyState in response extensions").into());
        };
        let datagram_sender = {
            let mut guard = proxy_state
                .datagram_sender
                .lock()
                .map_err(|_| anyhow::anyhow!("datagram_sender mutex poisoned"))?;
            guard.take()
        };
        let Some(datagram_sender) = datagram_sender else {
            return Err(anyhow::anyhow!("datagram_sender already consumed").into());
        };

        // Deliver received context-0 payloads to the bridge.
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel::<Bytes>(1024);
        proxy_state
            .from_quic_to_udp
            .register_stream_id(
                MasqueClientMode::ConnectUdp(inbound_tx),
                self.inbound.clone(),
                // Not a forwarding session: payloads go to a channel, and no
                // per-source socket exists to bound.
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("failed to register connect-udp stream: {e}"))?;

        let tx = crate::masque::connect_udp::QuicDatagramTx(datagram_sender);
        // Cloned out before the spawn: `self` is borrowed mutably here and the
        // task outlives the call.
        let hook = self.datapath_hook.clone();
        let ended = CancellationToken::new();
        let ending = ended.clone();
        self.executor.execute(async move {
            // Keep the request-body sender and response alive so the H3 request
            // stream — and the datagram flow — stays open for the session.
            let _req_body_tx = req_body_tx;
            let _resp = resp;
            if let Err(e) =
                crate::masque::connect_udp::run_bridge(socket, tx, inbound_rx, hook, shutdown_token)
                    .await
            {
                tracing::error!("connect-udp bridge exited with error: {e}");
            }
            // **Cancelled however it ended**, including the error above: from
            // out here the leg has stopped carrying traffic either way, and a
            // signal that fired only on the tidy path would be silent in
            // exactly the case worth reporting.
            ending.cancel();
        });
        Ok(ended)
    }

    pub async fn start(
        &mut self,
        mode: MasqueClientMode,
        shutdown_token: CancellationToken,
    ) -> Result<tokio::sync::mpsc::Receiver<MasqueClientEvent>, h3_util::Error> {
        self.start_impl(mode, shutdown_token).await
    }

    async fn start_impl(
        &mut self,
        mode: MasqueClientMode,
        shutdown_token: CancellationToken,
    ) -> Result<tokio::sync::mpsc::Receiver<MasqueClientEvent>, h3_util::Error> {
        let (req_body_tx, req_body_rx): (
            tokio::sync::mpsc::Sender<Result<Frame<Bytes>, ReqBodyErr>>,
            tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, ReqBodyErr>>,
        ) = tokio::sync::mpsc::channel(1);
        let req_build = Request::builder()
            .method(Method::CONNECT)
            .uri(CONNECT_UDP_BIND_PATH)
            .header("connect-udp-bind", "?1")
            .header("capsule-protocol", "?1")
            .extension(Protocol::CONNECT_UDP);
        let req_build = if let MasqueClientMode::WebRTC = &mode {
            req_build.header("seera-session-create", "?1")
        } else {
            req_build
        };
        let req = req_build.body(StreamBody::new(ReceiverStream::new(req_body_rx)))?;
        // wait for ready
        futures::future::poll_fn(|cx| self.channel.poll_ready(cx)).await?;
        let mut resp = self.channel.call(req).await?;

        resp.status()
            .is_success()
            .then_some(())
            .ok_or_else(|| Refused {
                status: resp.status(),
                leg: "bound-UDP leg",
            })?;

        let Some(proxy_state) = resp
            .extensions_mut()
            .remove::<std::sync::Arc<crate::masque::ProxyState>>()
        else {
            tracing::warn!("missing ProxyState in request extensions");
            return Err(anyhow::anyhow!("missing ProxyState in request extensions").into());
        };
        // Extract the datagram sender and channel receiver that were placed in ProxyState
        // by the H3 transport layer. Both are consumed exactly once, here, after
        // authentication has succeeded. The guards are scoped to ensure they are
        // dropped before `proxy_state` is used further below.
        let datagram_sender = {
            let mut guard = proxy_state
                .datagram_sender
                .lock()
                .map_err(|_| anyhow::anyhow!("datagram_sender mutex poisoned"))?;
            guard.take()
        };
        let from_udp_to_quic_rx = {
            let mut guard = proxy_state
                .from_udp_to_quic_rx
                .lock()
                .map_err(|_| anyhow::anyhow!("from_udp_to_quic_rx mutex poisoned"))?;
            guard.take()
        };
        let (datagram_sender, from_udp_to_quic_rx) = match (datagram_sender, from_udp_to_quic_rx) {
            (Some(s), Some(r)) => (s, r),
            _ => {
                tracing::warn!("datagram_sender or from_udp_to_quic_rx already consumed");
                return Err(anyhow::anyhow!(
                    "datagram_sender or from_udp_to_quic_rx already consumed"
                )
                .into());
            }
        };

        // Spawn the UDP-to-QUIC forwarding thread now that authentication has passed.
        let shutdown_token_clone = shutdown_token.clone();
        self.executor.execute(async move {
            if let Err(e) = crate::masque::from_udp_to_quic::thread(
                from_udp_to_quic_rx,
                datagram_sender,
                shutdown_token_clone,
            )
            .await
            {
                tracing::error!("from_udp_to_quic::thread exited with error: {e}");
            }
        });

        let mut notification_rx_from_quic = match proxy_state
            .from_quic_to_udp
            .register_stream_id(mode.clone(), self.inbound.clone(), self.forward_limits)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                tracing::error!("Failed to register socket to from_quic_to_udp: {e}");
                return Err(
                    anyhow::anyhow!("Failed to register socket to from_quic_to_udp: {e}").into(),
                );
            }
        };

        let mut context_id = 1u64;

        match proxy_state
            .from_quic_to_udp
            .register_context_id(context_id, None)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                tracing::error!("Failed to register context_id={}: {e}", context_id);
                return Err(
                    anyhow::anyhow!("Failed to register context_id={}: {e}", context_id).into(),
                );
            }
        }

        let mut notification_rx_from_udp = match proxy_state.from_udp_to_quic.start().await {
            Ok(res) => res,
            Err(e) => {
                tracing::error!("Failed to start from_udp_to_quic: {e}");
                return Err(anyhow::anyhow!("Failed to start from_udp_to_quic: {e}").into());
            }
        };

        match proxy_state
            .from_udp_to_quic
            .register_context_id(context_id, None)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                tracing::error!("Failed to register context_id={}: {e}", context_id);
                return Err(
                    anyhow::anyhow!("Failed to register context_id={}: {e}", context_id).into(),
                );
            }
        }

        let capsule = build_compression_assign_capsule(context_id, None);
        req_body_tx.send(Ok(Frame::data(capsule))).await?;

        let public_addrs = resp
            .headers()
            .get("proxy-public-address")
            .and_then(|value| value.to_str().ok())
            .and_then(|s| {
                Some(
                    s.split(',')
                        .filter_map(|v| v.parse::<SocketAddr>().ok())
                        .collect::<Vec<_>>(),
                )
            })
            .ok_or_else(|| anyhow::anyhow!("invalid proxy-public-address header value"))?;
        if public_addrs.is_empty() {
            return Err(anyhow::anyhow!("no public address provided by server").into());
        }

        let (event_tx, event_rx) = tokio::sync::mpsc::channel(1024);

        if event_tx
            .send(MasqueClientEvent::PublicAddresses(public_addrs))
            .await
            .is_err()
        {
            tracing::debug!("event receiver dropped");
        }

        let (_, resp_body) = resp.into_parts();
        let mut resp_body = BodyDataStream::new(resp_body);

        self.executor.execute(async move {
            let mut buf = BytesMut::new();
            loop {
                tokio::select! {
                    _ = shutdown_token.cancelled() => {
                        tracing::info!("Shutdown signal received, stopping MasqueClient event loop");
                        break;
                    }
                    msg = notification_rx_from_quic.recv() => {
                        match msg {
                            Some(crate::masque::from_quic_to_udp::Notification::RetireSocket(remote_addr)) => {
                                // **One way, and it has to be.** The
                                // forwarding side has already forgotten this
                                // socket — freeing the slot is the point of
                                // evicting — so the reader drops its handle and
                                // answers nothing. Answering with
                                // `SocketDisconnected` put it into a channel
                                // only this loop drains, while this loop waited
                                // here for the reply: a cycle one busy sweep
                                // was enough to close.
                                if let Err(e) = proxy_state.from_udp_to_quic.retire_socket(remote_addr).await {
                                    tracing::error!("Failed to retire the socket for remote_addr={remote_addr}: {e}");
                                }
                            }
                            Some(crate::masque::from_quic_to_udp::Notification::NewSocket(socket, remote_addr, connected)) => {
                                let mapped_remote_addr = socket.local_addr().unwrap_or_else(|_| {
                                    tracing::warn!("Failed to get local address of socket, using remote address as fallback");
                                    remote_addr
                                });
                                tracing::debug!("Received notification for new client connection from {remote_addr}");
                                if let MasqueClientMode::WebRTC = &mode {
                                    let capsule = build_seera_mapped_addr_capsule(mapped_remote_addr);
                                    if let Err(e) = req_body_tx.send(Ok(Frame::data(capsule))).await {
                                        tracing::error!("Failed to send SEERA_MAPPED_ADDR capsule: {e}");
                                        if event_tx
                                            .send(MasqueClientEvent::CompressionAssignSendFailed {
                                                context_id,
                                                remote_addr,
                                                error: e.to_string(),
                                            })
                                            .await
                                            .is_err()
                                        {
                                            tracing::debug!("event receiver dropped");
                                        }
                                        continue;
                                    }
                                    tracing::info!("Sent SEERA_MAPPED_ADDR capsule for remote_addr: {remote_addr}, mapped_remote_addr: {mapped_remote_addr}");
                                }
                                if event_tx
                                    .send(MasqueClientEvent::NewRemoteHost(remote_addr, mapped_remote_addr))
                                    .await
                                    .is_err()
                                {
                                    tracing::debug!("event receiver dropped");
                                }
                                if let Err(e) = proxy_state.from_udp_to_quic.register_socket(socket.clone(), remote_addr, connected).await {
                                    tracing::error!("Failed to register socket: {e}");
                                    if event_tx
                                        .send(MasqueClientEvent::SocketRegistrationFailed {
                                            remote_addr,
                                            error: e.to_string(),
                                        })
                                        .await
                                        .is_err()
                                    {
                                        tracing::debug!("event receiver dropped");
                                    }
                                    continue;
                                }
                                context_id = context_id.saturating_add(1);

                                match proxy_state.from_quic_to_udp.register_context_id(context_id, Some(remote_addr)).await {
                                    Ok(res) => res,
                                    Err(e) => {
                                        tracing::error!("Failed to register context_id={}: {e}", context_id);
                                        if event_tx
                                            .send(MasqueClientEvent::ContextIdRegistrationFailed {
                                                context_id,
                                                remote_addr,
                                                stage: ContextIdRegistrationStage::FromQuicToUdp,
                                                error: e.to_string(),
                                            })
                                            .await
                                            .is_err()
                                        {
                                            tracing::debug!("event receiver dropped");
                                        }
                                        break;
                                    }
                                }

                                match proxy_state.from_udp_to_quic.register_context_id(context_id, Some(remote_addr)).await {
                                    Ok(res) => res,
                                    Err(e) => {
                                        tracing::error!("Failed to register context_id={}: {e}", context_id);
                                        if event_tx
                                            .send(MasqueClientEvent::ContextIdRegistrationFailed {
                                                context_id,
                                                remote_addr,
                                                stage: ContextIdRegistrationStage::FromUdpToQuic,
                                                error: e.to_string(),
                                            })
                                            .await
                                            .is_err()
                                        {
                                            tracing::debug!("event receiver dropped");
                                        }
                                        break;
                                    }
                                }

                                let capsule = build_compression_assign_capsule(context_id, Some(remote_addr));
                                if let Err(e) = req_body_tx.send(Ok(Frame::data(capsule))).await {
                                    tracing::error!("Failed to send COMPRESSION_ASSIGN capsule: {e}");
                                    if event_tx
                                        .send(MasqueClientEvent::CompressionAssignSendFailed {
                                            context_id,
                                            remote_addr,
                                            error: e.to_string(),
                                        })
                                        .await
                                        .is_err()
                                    {
                                        tracing::debug!("event receiver dropped");
                                    }
                                    continue;
                                }
                                tracing::info!("Sent COMPRESSION_ASSIGN capsule for new client connection from {remote_addr}");
                            }
                            None => {
                                tracing::info!("Notification channel closed");
                                if event_tx
                                    .send(MasqueClientEvent::NotificationChannelClosed)
                                    .await
                                    .is_err()
                                {
                                    tracing::debug!("event receiver dropped");
                                }
                                break;
                            }
                        }
                    }
                    msg = notification_rx_from_udp.recv() => {
                        match msg {
                            Some(crate::masque::from_udp_to_quic::Notification::SocketConnected(remote_addr)) => {
                                tracing::debug!("Received SocketConnected notification for new client connection from {remote_addr}");
                                match proxy_state.from_quic_to_udp.notify_socket_connected(remote_addr).await {
                                    Ok(res) => res,
                                    Err(e) => {
                                        tracing::error!("Failed to notify socket connected for remote_addr={} from quic_to_udp: {e}", remote_addr);
                                    }
                                }
                            }
                            Some(crate::masque::from_udp_to_quic::Notification::SocketDisconnected(remote_addr)) => {
                                tracing::debug!("Received SocketDisconnected notification for client connection from {remote_addr}");
                                match proxy_state.from_quic_to_udp.notify_socket_disconnected(remote_addr).await {
                                    Ok(res) => res,
                                    Err(e) => {
                                        tracing::error!("Failed to notify socket disconnected for remote_addr={} from quic_to_udp: {e}", remote_addr);
                                    }
                                }
                            }
                            Some(crate::masque::from_udp_to_quic::Notification::InvalidatedContextId(context_id)) => {
                                match proxy_state.from_quic_to_udp.unregister_context_id(context_id).await {
                                    Ok(res) => res,
                                    Err(e) => {
                                        tracing::error!("Failed to unregister context_id={} from quic_to_udp: {e}", context_id);
                                    }
                                }

                                let capsule = build_compression_assign_close_capsule(context_id);
                                if let Err(e) = req_body_tx.send(Ok(Frame::data(capsule))).await {
                                    tracing::error!("Failed to send COMPRESSION_ASSIGN_CLOSE capsule: {e}");
                                }
                                continue;
                            }
                            None => {
                                tracing::info!("Notification channel closed");
                                if event_tx
                                    .send(MasqueClientEvent::NotificationChannelClosed)
                                    .await
                                    .is_err()
                                {
                                    tracing::debug!("event receiver dropped");
                                }
                                break;
                            }
                        }
                    }
                    res = resp_body.next() => {
                        match res {
                            Some(Ok(bytes)) => {
                                buf.extend_from_slice(&bytes);
                                loop {
                                    let chunk = buf.chunk();
                                    let Some((capsule_type, after_type)) = decode_var_int(chunk) else {
                                        // incomplete capsule type
                                        break;
                                    };
                                    let capsule_type_len = chunk.len() - after_type.len();
                                    let Some((length, after_length)) = decode_var_int(after_type) else {
                                        // incomplete capsule length
                                        break;
                                    };
                                    let capsule_len_len = after_type.len() - after_length.len();
                                    let Ok(payload_len) = usize::try_from(length) else {
                                        tracing::error!("capsule payload length over usize: {}", length);
                                        return;
                                    };
                                    let Some(header_len) = capsule_type_len.checked_add(capsule_len_len)
                                    else {
                                        tracing::error!("capsule header length overflow");
                                        return;
                                    };
                                    let Some(total_len) = header_len.checked_add(payload_len) else {
                                        tracing::error!("capsule total length overflow");
                                        return;
                                    };
                                    if chunk.len() < total_len {
                                        // incomplete capsule payload
                                        break;
                                    }

                                    let payload = &chunk[header_len..total_len];
                                    match capsule_type {
                                        0x12 => {
                                            // COMPRESSION_ASSIGN_ACK capsule
                                            let Some((context_id, _)) =
                                                decode_var_int(payload)
                                            else {
                                                buf.advance(total_len);
                                                continue;
                                            };
                                            tracing::info!("Received COMPRESSION_ASSIGN_ACK for context_id={context_id}");
                                            buf.advance(total_len);
                                            continue;
                                        }
                                        0x13 => {
                                            // COMPRESSION_ASSIGN_CLOSE capsule
                                            let Some((context_id, _)) =
                                                decode_var_int(payload)
                                            else {
                                                buf.advance(total_len);
                                                continue;
                                            };
                                            tracing::info!("Received COMPRESSION_ASSIGN_CLOSE for context_id={context_id}");
                                            match proxy_state.from_udp_to_quic.unregister_context_id(context_id).await {
                                                Ok(res) => res,
                                                Err(e) => {
                                                    tracing::error!("Failed to unregister context_id={} from udp_to_quic: {e}", context_id);
                                                }
                                            }
                                            match proxy_state.from_quic_to_udp.unregister_context_id(context_id).await {
                                                Ok(res) => res,
                                                Err(e) => {
                                                    tracing::error!("Failed to unregister context_id={} from quic_to_udp: {e}", context_id);
                                                }
                                            }
                                            buf.advance(total_len);
                                            continue;
                                        }
                                        _ => {
                                            tracing::debug!("Received unknown capsule type {capsule_type}, ignoring");
                                            buf.advance(total_len);
                                            continue;
                                        }
                                    }
                                }
                            }
                            Some(Err(e)) => {
                                tracing::error!("Error receiving response body: {:?}", e);
                                if event_tx
                                    .send(MasqueClientEvent::ResponseBodyReceiveError(format!("{e:?}")))
                                    .await
                                    .is_err()
                                {
                                    tracing::debug!("event receiver dropped");
                                }
                                break;
                            }
                            None => {
                                tracing::info!("Response body stream ended");
                                if event_tx
                                    .send(MasqueClientEvent::ResponseBodyEnded)
                                    .await
                                    .is_err()
                                {
                                    tracing::debug!("event receiver dropped");
                                }
                                break;
                            }
                        }
                    }
                }
            }
            tracing::debug!("MasqueClient event loop exited");
        });
        Ok(event_rx)
    }
}

/// Encode a capsule as `type || length || payload` using QUIC variable-length
/// integer encoding for the type and length fields.
fn build_raw_capsule(capsule_type: u64, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&encode_var_int(capsule_type));
    buf.extend_from_slice(&encode_var_int(payload.len() as u64));
    buf.extend_from_slice(payload);
    buf.freeze()
}

/// Build a well-formed COMPRESSION_ASSIGN capsule (type `0x11`).
///
/// `addr = None`  → `ip_version = 0` (uncompressed context)  
/// `addr = Some(V4(…))` → `ip_version = 4` + 4-byte IP + 2-byte port  
/// `addr = Some(V6(…))` → `ip_version = 6` + 16-byte IP + 2-byte port
fn build_compression_assign_capsule(context_id: u64, addr: Option<SocketAddr>) -> Bytes {
    let mut payload = BytesMut::new();
    payload.extend_from_slice(&encode_var_int(context_id));
    match addr {
        None => payload.extend_from_slice(&[0u8]),
        Some(SocketAddr::V4(v4)) => {
            payload.extend_from_slice(&[4u8]);
            payload.extend_from_slice(&v4.ip().octets());
            payload.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            payload.extend_from_slice(&[6u8]);
            payload.extend_from_slice(&v6.ip().octets());
            payload.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    build_raw_capsule(0x11, &payload)
}

fn build_compression_assign_close_capsule(context_id: u64) -> Bytes {
    let mut payload = BytesMut::new();
    payload.extend_from_slice(&encode_var_int(context_id));
    build_raw_capsule(0x13, &payload)
}

/// Build a well-formed SEERA_CLIENT_ADDR capsule (type `0x40`).
///
/// `addr = None`  → `ip_version = 0` (uncompressed context)  
/// `addr = Some(V4(…))` → `ip_version = 4` + 4-byte IP + 2-byte port  
/// `addr = Some(V6(…))` → `ip_version = 6` + 16-byte IP + 2-byte port
fn build_seera_mapped_addr_capsule(mapped_addr: SocketAddr) -> Bytes {
    let mut payload = BytesMut::new();
    match mapped_addr {
        SocketAddr::V4(v4) => {
            payload.extend_from_slice(&[4u8]);
            payload.extend_from_slice(&v4.ip().octets());
            payload.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            payload.extend_from_slice(&[6u8]);
            payload.extend_from_slice(&v6.ip().octets());
            payload.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    build_raw_capsule(0x40, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tower::ServiceExt;

    /// A service that refuses to become ready a fixed number of times, then
    /// works — which is what a connection attempt against a control plane that
    /// is restarting looks like from above.
    struct FlakyReadiness {
        remaining_failures: usize,
        calls: Arc<AtomicUsize>,
    }

    impl Service<&'static str> for FlakyReadiness {
        type Response = &'static str;
        type Error = tower::BoxError;
        type Future = std::future::Ready<Result<&'static str, tower::BoxError>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            if self.remaining_failures > 0 {
                self.remaining_failures -= 1;
                return Poll::Ready(Err("connection lost".into()));
            }
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: &'static str) -> Self::Future {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(req))
        }
    }

    /// **The bug this guards against, stated as behaviour.**
    ///
    /// Not a test of our code: a test of `tower::Buffer`, kept because the
    /// whole design of [`FailRequestNotService`] rests on it and because it is
    /// the thing nobody believes until they read `Worker::failed`. One
    /// readiness failure ends the buffer permanently, even though the service
    /// underneath is willing from the very next pass.
    #[tokio::test]
    async fn a_buffer_latches_one_readiness_failure_forever() {
        let calls = Arc::new(AtomicUsize::new(0));
        let flaky = FlakyReadiness {
            remaining_failures: 1,
            calls: Arc::clone(&calls),
        };
        let (mut svc, worker) = Buffer::pair(flaky, 8);
        tokio::spawn(worker);

        let first = svc.ready().await.expect("a slot").call("one").await;
        assert!(first.is_err(), "the attempt that failed");

        // The service would work now. The buffer will not ask it.
        let again = svc.ready().await;
        assert!(
            again.is_err(),
            "tower::Buffer is finished with it, for good"
        );
        assert!(
            format!("{}", again.unwrap_err()).contains("buffered service failed"),
            "and this is the message an operator was left with"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "nothing ever reached the service"
        );
    }

    /// The same service, the same buffer, with the adapter in between: the
    /// failed attempt is still reported — to the request that provoked it —
    /// and the next request connects.
    #[tokio::test]
    async fn the_adapter_lets_a_reconnecting_service_recover() {
        let calls = Arc::new(AtomicUsize::new(0));
        let flaky = FlakyReadiness {
            remaining_failures: 1,
            calls: Arc::clone(&calls),
        };
        let (mut svc, worker) = Buffer::pair(FailRequestNotService::new(flaky), 8);
        tokio::spawn(worker);

        let first = svc.ready().await.expect("a slot").call("one").await;
        let message = format!(
            "{}",
            first.expect_err("the failed attempt is still reported")
        );
        assert!(
            message.contains("connection lost"),
            "and it is the failure itself, not a buffer's epitaph: {message}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "that request never reached the service"
        );

        let second = svc.ready().await.expect("still usable").call("two").await;
        assert_eq!(second.expect("recovered"), "two");
        // A third, because the failure must not be kept and handed to a
        // request that would have worked.
        let third = svc.ready().await.expect("still usable").call("three").await;
        assert_eq!(third.expect("still working"), "three");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Readiness asked twice with no request in between, which is the only way
    /// to reach the line that clears a kept failure.
    ///
    /// A `Buffer` never does this -- it calls as soon as readiness returns, and
    /// `take` does the clearing -- so without this the clear is untested and a
    /// direct caller would be handed an outage that was already over.
    #[tokio::test]
    async fn a_kept_failure_does_not_outlive_the_attempt_that_worked() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut svc = FailRequestNotService::new(FlakyReadiness {
            remaining_failures: 1,
            calls: Arc::clone(&calls),
        });

        futures::future::poll_fn(|cx| svc.poll_ready(cx))
            .await
            .expect("a failed attempt is not the service's failure");
        futures::future::poll_fn(|cx| svc.poll_ready(cx))
            .await
            .expect("and the next attempt works");

        assert_eq!(svc.call("one").await.expect("not the stale failure"), "one");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
