//! TCP, ended here by smoltcp.
//!
//! smoltcp has no notion of a port many can connect to: a socket listens, and
//! becomes one connection. So a socket is made for each SYN, once the service
//! behind it has answered, and given that SYN. A SYN nobody listens for is
//! answered with a RST, which is how one is refused.

use std::collections::{HashMap, VecDeque};
use std::future::Future as _;
use std::hash::{BuildHasher as _, Hasher as _, RandomState};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr, TcpPacket};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::engine::FlowKey;
use crate::packet::{checksums, Ip, Packets};
use crate::{Hosts, Opened};

/// How long a refusal stands for the same SYN.
///
/// Windows does not take a RST for an answer: it sends the SYN again half a
/// second later, three times. Each would be another attempt to connect, and the
/// application would wait for all of them.
const REFUSED_FOR: Duration = Duration::from_secs(3);

/// The most a connection has for what the application sends.
///
/// **What can be said without scaling it.** A scaled window is rounded down, so
/// that with every segment of an odd length smoltcp takes back a few bytes it had
/// allowed. The application has sent those by then. smoltcp cuts them off, and
/// takes the FIN behind them all the same: the service has not got all of it, and
/// is told that it has (smoltcp's #1253, and #1262 for what else comes of it).
const WINDOW: usize = u16::MAX as usize;

/// How much is written before it is sent off.
const BATCH: usize = 256 * 1024;

struct Dev {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    out: Packets,
}
struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut Packets);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.0.push_with(len, f)
    }
}

impl Device for Dev {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(RxToken, TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.out)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<TxToken<'_>> {
        (self.out.bytes() < BATCH).then_some(TxToken(&mut self.out))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.checksum = checksums();
        capabilities
    }
}

/// What a TCP packet is to the caller.
pub(crate) enum Tcp {
    /// The start of a connection nobody has decided about. It is held.
    Asked,
    /// The application has given up on one that is held.
    GaveUp,
    /// Dealt with.
    Taken,
}

/// One connection, from the SYN it was made for.
struct Flow<S> {
    handle: SocketHandle,
    /// `None` once it is over for the service, whatever is left to say to the
    /// application.
    service: Option<Service<S>>,
}

struct Service<S> {
    stream: S,
    lost: Pin<Box<WaitForCancellationFutureOwned>>,
    /// The application has sent its FIN. **Remembered**, because a connection
    /// that finished and one that was reset both end in `Closed`.
    fin_seen: bool,
    /// What it sent last, taken out of the socket when its FIN came: smoltcp
    /// clears a socket ten seconds after the end, and the service may take
    /// longer than that. No more than the socket's buffer holds.
    rest: VecDeque<u8>,
    /// All it sent has been passed on, the FIN too.
    sent: bool,
    /// The service has nothing more to say.
    received: bool,
}

pub(crate) struct TcpStack<S> {
    dev: Dev,
    iface: Interface,
    sockets: SocketSet<'static>,
    start: Instant,
    buffer: usize,
    limit: usize,
    flows: HashMap<FlowKey, Flow<S>>,
    /// The SYNs waiting for an answer from the service.
    held: HashMap<FlowKey, Vec<u8>>,
    /// When each of these was refused.
    refused: HashMap<FlowKey, Instant>,
    full: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TcpStack<S> {
    /// `buffer` is what each connection has for each direction, up to
    /// [`WINDOW`] for the application's, and `limit` how many connections there
    /// may be.
    pub fn new(hosts: &Hosts, mtu: usize, buffer: usize, limit: usize) -> Self {
        let mut dev = Dev {
            mtu,
            rx: VecDeque::new(),
            out: Packets::default(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        // Where its sequence numbers come from. The same ones at every start
        // are known beforehand, and a port used again would meet its own past.
        config.random_seed = RandomState::new().build_hasher().finish();
        let mut iface = Interface::new(config, &mut dev, SmolInstant::ZERO);
        let own = hosts.inner();
        iface.update_ip_addrs(|addresses| {
            let own = IpCidr::new(own.into(), 24);
            addresses.push(own).expect("room for the first address");
        });
        // Every address of the /24 is ours: that takes both of these.
        iface.set_any_ip(true);
        iface
            .routes_mut()
            .add_default_ipv4_route(own)
            .expect("room for the first route");
        Self {
            dev,
            iface,
            sockets: SocketSet::new(Vec::new()),
            start: Instant::now(),
            buffer,
            limit,
            flows: HashMap::new(),
            held: HashMap::new(),
            refused: HashMap::new(),
            full: false,
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.start.elapsed().as_micros() as i64)
    }

    /// The packets to be sent. Whoever takes them clears them.
    pub fn out(&mut self) -> &mut Packets {
        &mut self.dev.out
    }

    /// Take a packet from the application. `served` is whether its port leads
    /// anywhere.
    pub fn packet(&mut self, ip: &Ip<'_>, key: FlowKey, served: bool) -> Tcp {
        let Ok(tcp) = TcpPacket::new_checked(ip.payload) else {
            return Tcp::Taken;
        };
        if tcp.rst() && self.held.remove(&key).is_some() {
            return Tcp::GaveUp;
        }
        let first = tcp.syn() && !tcp.ack() && !self.flows.contains_key(&key);
        // Anything else is smoltcp's, and so is a SYN to be refused.
        if !first || !served || self.is_refused(&key) || self.is_full(&key) {
            self.dev.rx.push_back(ip.packet.to_vec());
            return Tcp::Taken;
        }
        if !tcp.verify_checksum(&ip.src.into(), &ip.dst.into()) {
            return Tcp::Taken;
        }
        // Again for one that is held is the application waiting. **The last one
        // is what is kept**: a port used again soon starts from a new number.
        match self.held.insert(key, ip.packet.to_vec()) {
            None => Tcp::Asked,
            Some(_) => Tcp::Taken,
        }
    }

    fn is_refused(&mut self, key: &FlowKey) -> bool {
        self.refused.retain(|_, at| at.elapsed() < REFUSED_FOR);
        self.refused.contains_key(key)
    }

    fn is_full(&mut self, key: &FlowKey) -> bool {
        if self.held.contains_key(key) {
            return false;
        }
        let mut full = self.flows.len() + self.held.len() >= self.limit;
        if full {
            // One may have ended in what came just before this.
            self.poll();
            full = self.flows.len() + self.held.len() >= self.limit;
        }
        if full && !self.full {
            tracing::warn!(
                limit = self.limit,
                "too many connections through the tunnel; refusing new ones"
            );
        }
        self.full = full;
        full
    }

    /// Answer the SYN held for `key` with a RST.
    pub fn refuse(&mut self, key: FlowKey) {
        let Some(syn) = self.held.remove(&key) else {
            return;
        };
        self.refused.insert(key, Instant::now());
        // What is queued already goes first, and so do the sockets that are
        // over: neither is to meet this SYN.
        self.poll();
        self.dev.rx.push_back(syn);
    }

    /// Let in the SYN held for `key`, for `opened`.
    pub fn accept(&mut self, key: FlowKey, opened: Opened<S>) {
        let Some(syn) = self.held.remove(&key) else {
            return;
        };
        self.poll();
        let buffer = |len| tcp::SocketBuffer::new(vec![0; len]);
        let mut socket = tcp::Socket::new(buffer(self.buffer.min(WINDOW)), buffer(self.buffer));
        // The other end is this machine: nothing is lost, nothing is far.
        socket.set_congestion_control(tcp::CongestionControl::None);
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket
            .listen((*key.to.ip(), key.to.port()))
            .expect("a new socket, and a port that is not zero");
        let flow = Flow {
            handle: self.sockets.add(socket),
            service: Some(Service {
                stream: opened.stream,
                lost: Box::pin(opened.lost.cancelled_owned()),
                fin_seen: false,
                rest: VecDeque::new(),
                sent: false,
                received: false,
            }),
        };
        self.flows.insert(key, flow);
        self.dev.rx.push_back(syn);
        self.poll();
    }

    /// Let smoltcp do what there is to do, and forget the connections that are
    /// over.
    pub fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        self.flows.retain(|key, flow| {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            let over = is_over(socket, &mut flow.service);
            if over {
                tracing::debug!(?key, "a connection through the tunnel is over");
                self.sockets.remove(flow.handle);
            }
            !over
        });
    }

    /// How long until [`poll`](Self::poll) has something to do by itself.
    pub fn wait(&mut self) -> Option<Duration> {
        let now = self.now();
        self.iface
            .poll_delay(now, &self.sockets)
            .map(Duration::from)
    }

    /// Move what can be moved between the applications and the services.
    ///
    /// Ready when something was, which gives [`poll`](Self::poll) work.
    pub fn pump(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut moved = false;
        for flow in self.flows.values_mut() {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            let Some(service) = &mut flow.service else {
                continue;
            };
            match service.pump(socket, cx) {
                Ok(some) => moved |= some,
                Err(e) => {
                    tracing::debug!("a service ended a connection: {e}");
                    // Dropped at once, not with the socket: what it runs over
                    // may be waiting for that.
                    flow.service = None;
                    socket.abort();
                    moved = true;
                }
            }
        }
        match moved {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    }

    /// Reset everything, for a tunnel that is about to go.
    pub fn abort(&mut self) {
        for flow in self.flows.values_mut() {
            flow.service = None;
            self.sockets.get_mut::<tcp::Socket>(flow.handle).abort();
        }
        for key in self.held.keys().copied().collect::<Vec<_>>() {
            self.refuse(key);
        }
        self.poll();
    }
}

/// Whether nothing is left to do for a connection.
fn is_over<S>(socket: &mut tcp::Socket<'_>, service: &mut Option<Service<S>>) -> bool {
    let state = socket.state();
    if let Some(service) = service {
        service.fin_seen |= matches!(
            state,
            State::CloseWait | State::LastAck | State::Closing | State::TimeWait
        );
        while service.fin_seen && socket.can_recv() {
            let rest = &mut service.rest;
            let _ = socket.recv(|data| {
                rest.extend(&*data);
                (data.len(), ())
            });
        }
    }
    match (state, service) {
        // It was handed its SYN as it was made, so one that listens was reset
        // before it opened: the application had stopped waiting. **Left there
        // it would take the next SYN for its port, whoever sent it.**
        (State::Listen, _) => true,
        // Its RST may still be waiting to go out.
        (State::Closed, None) => socket.remote_endpoint().is_none(),
        // Reset by the application.
        (State::Closed, Some(service)) if !service.fin_seen => true,
        // Finished, as far as the application can tell. What it sent last may
        // still be on its way to the service.
        (State::Closed | State::TimeWait, service) => {
            service.as_ref().is_none_or(|service| service.sent)
        }
        _ => false,
    }
}

/// Write what the stream takes of `data`, which is not empty.
fn write_some<S: AsyncWrite + Unpin>(
    stream: &mut S,
    cx: &mut Context<'_>,
    data: &[u8],
) -> Poll<io::Result<usize>> {
    match Pin::new(stream).poll_write(cx, data) {
        Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        other => other,
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Service<S> {
    /// Whether anything moved. An error is the end of the connection.
    fn pump(&mut self, socket: &mut tcp::Socket<'_>, cx: &mut Context<'_>) -> io::Result<bool> {
        // **Asked every time**, and not left to the stream to say: with the
        // application not reading, nobody is reading the stream either.
        if self.lost.as_mut().poll(cx).is_ready() {
            return Err(io::Error::other("the connection to the server ended"));
        }
        // Not until the application has answered: it may no longer be there.
        if matches!(socket.state(), State::Listen | State::SynReceived) {
            return Ok(false);
        }
        let mut moved = false;

        // From the application. What is not taken here fills its window.
        while socket.can_recv() {
            let wrote = socket
                .recv(|data| {
                    let wrote = write_some(&mut self.stream, cx, data);
                    let n = match &wrote {
                        Poll::Ready(Ok(n)) => *n,
                        _ => 0,
                    };
                    (n, wrote)
                })
                .map_err(io::Error::other)?;
            match wrote {
                Poll::Ready(wrote) => wrote?,
                Poll::Pending => break,
            };
            moved = true;
        }
        while !self.rest.is_empty() {
            match write_some(&mut self.stream, cx, self.rest.as_slices().0) {
                Poll::Ready(wrote) => drop(self.rest.drain(..wrote?)),
                Poll::Pending => break,
            }
            moved = true;
        }
        if self.fin_seen && !self.sent && self.rest.is_empty() {
            if let Poll::Ready(shut) = Pin::new(&mut self.stream).poll_shutdown(cx) {
                shut?;
                self.sent = true;
                moved = true;
            }
        }

        // And to it.
        while !self.received && socket.can_send() {
            let read = socket
                .send(|room| {
                    let mut room = ReadBuf::new(room);
                    let read = Pin::new(&mut self.stream).poll_read(cx, &mut room);
                    let n = room.filled().len();
                    (n, read.map_ok(|()| n))
                })
                .map_err(io::Error::other)?;
            match read {
                Poll::Ready(Ok(0)) => {
                    self.received = true;
                    // After what is still to be sent.
                    socket.close();
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
            moved = true;
        }
        Ok(moved)
    }
}
