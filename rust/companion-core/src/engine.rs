//! The one task that has the tunnel.

use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use portal_core::datagram::{Push, Queue};
use portal_core::server::Protocol;
use smoltcp::wire::IpProtocol;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, Id, JoinSet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use crate::fragments::Fragments;
use crate::packet::{read_udp, Ip, Packets, Writer};
use crate::tcp::{Tcp, TcpStack};
use crate::{dns, Connect, Hosts, Opened, PacketIo, Target, ToApp};

/// How long a SYN is held for its service.
///
/// Under the 21 seconds Windows gives a `connect()`, so that the application
/// hears an answer rather than none (`docs/companion_tunnel_plan.md` §3.1).
const HELD_FOR: Duration = Duration::from_secs(20);

/// How long the tunnel has to take what is said as it stops.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// How many UDP answers may wait for the tunnel.
const REPLIES: usize = 1024;

/// How much of everything there may be.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The tunnel's MTU, which has nothing to do with the network's: TCP ends
    /// inside this machine. From 1280 to 65535.
    pub mtu: usize,
    /// What each TCP connection has for each direction, in bytes. No more than
    /// 65535 of it are used for what the application sends.
    pub tcp_buffer: usize,
    pub tcp_connections: usize,
    /// How many UDP conversations. **One more ends the one that has been quiet
    /// longest**: a resolver has one for each question, and each would be kept
    /// for a minute after its answer.
    pub udp_sessions: usize,
}

impl Settings {
    pub const DESKTOP: Self = Self {
        mtu: 1500,
        tcp_buffer: 256 * 1024,
        tcp_connections: 1024,
        udp_sessions: 1024,
    };
    /// For a platform that counts: at most 8 MB of buffers here, and 4 MB on
    /// the way into QUIC.
    pub const MOBILE: Self = Self {
        mtu: 1500,
        tcp_buffer: 32 * 1024,
        tcp_connections: 128,
        udp_sessions: 128,
    };
}

/// The two ends of a conversation: the application's, and the one it is with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct FlowKey {
    pub from: SocketAddrV4,
    pub to: SocketAddrV4,
}

/// Serve the tunnel until `shutdown`, or until it is gone.
///
/// Stopping resets the connections through it, so that applications hear of it.
pub async fn run<I: PacketIo, C: Connect>(
    mut io: I,
    hosts: Hosts,
    connect: C,
    settings: Settings,
    shutdown: CancellationToken,
) -> io::Result<()> {
    if !(1280..=usize::from(u16::MAX)).contains(&settings.mtu) {
        let why = format!("a tunnel's MTU is from 1280 to 65535, not {}", settings.mtu);
        return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    }
    let (mut engine, mut replies) = Engine::new(hosts, connect, &settings);
    let mut arrived = Packets::default();
    'running: loop {
        // Sent off before anything is waited for, and as often as sending made
        // room for more.
        loop {
            engine.tcp.poll();
            let out = engine.tcp.out();
            if out.is_empty() {
                break;
            }
            // A tunnel nobody reads may never have room again.
            tokio::select! {
                sent = io.send(out) => sent?,
                _ = shutdown.cancelled() => break 'running,
            }
            out.clear();
        }
        let timer = engine.tcp.wait().map(|wait| Instant::now() + wait);
        let Engine {
            tcp, opening, udp, ..
        } = &mut engine;
        tokio::select! {
            _ = shutdown.cancelled() => break,
            received = io.recv(&mut arrived) => {
                received?;
                for packet in arrived.iter() {
                    engine.packet(packet);
                }
                arrived.clear();
            }
            Some(opened) = opening.tasks.join_next_with_id(), if !opening.tasks.is_empty() => {
                engine.opened(opened);
            }
            Some(over) = udp.tasks.join_next(), if !udp.tasks.is_empty() => {
                // One that panicked has said so itself, and its queue is
                // replaced when the next datagram finds it closed.
                if let Ok(over) = over {
                    engine.udp_over(over);
                }
            }
            Some((flow, datagram)) = replies.recv() => engine.reply(flow, &datagram),
            () = poll_fn(|cx| tcp.pump(cx)) => {}
            () = async { tokio::time::sleep_until(timer.unwrap()).await }, if timer.is_some() => {}
        }
    }
    engine.tcp.abort();
    let out = engine.tcp.out();
    if !out.is_empty() {
        if let Ok(sent) = tokio::time::timeout(LAST_WORDS, io.send(out)).await {
            sent?;
        }
    }
    Ok(())
}

/// The services being reached for the SYNs that are held.
struct Opening<S> {
    tasks: JoinSet<(FlowKey, anyhow::Result<Opened<S>>)>,
    by_flow: HashMap<FlowKey, AbortHandle>,
}

/// A UDP conversation that has ended: which, its queue, and what of it to
/// answer with a refusal.
struct Over {
    flow: FlowKey,
    queue: Arc<Queue>,
    refused: Option<Vec<u8>>,
}

/// A UDP conversation going on.
struct Conversation {
    queue: Arc<Queue>,
    task: AbortHandle,
    /// When something was last said, by either side.
    last: Instant,
}

struct Udp {
    tasks: JoinSet<Over>,
    by_flow: HashMap<FlowKey, Conversation>,
    replies: mpsc::Sender<(FlowKey, Bytes)>,
    limit: usize,
}

struct Engine<C: Connect> {
    hosts: Hosts,
    connect: C,
    fragments: Fragments,
    writer: Writer,
    tcp: TcpStack<C::Stream>,
    opening: Opening<C::Stream>,
    udp: Udp,
}

impl<C: Connect> Engine<C> {
    fn new(
        hosts: Hosts,
        connect: C,
        settings: &Settings,
    ) -> (Self, mpsc::Receiver<(FlowKey, Bytes)>) {
        let (replies, receiver) = mpsc::channel(REPLIES);
        let engine = Self {
            tcp: TcpStack::new(
                &hosts,
                settings.mtu,
                settings.tcp_buffer,
                settings.tcp_connections,
            ),
            hosts,
            connect,
            fragments: Fragments::default(),
            writer: Writer::new(settings.mtu),
            opening: Opening {
                tasks: JoinSet::new(),
                by_flow: HashMap::new(),
            },
            udp: Udp {
                tasks: JoinSet::new(),
                by_flow: HashMap::new(),
                replies,
                limit: settings.udp_sessions,
            },
        };
        (engine, receiver)
    }

    /// One packet from the tunnel.
    fn packet(&mut self, packet: &[u8]) {
        let Some(ip) = Ip::read(packet) else { return };
        // **Only this machine's own**, sent from the tunnel's address: were it
        // to route for others, they would get no further than here. And only
        // for the /24; a system sends its own chatter into every interface.
        if ip.src != self.hosts.tunnel() || !self.hosts.contains(ip.dst) {
            return;
        }
        if !ip.is_fragment() {
            return self.whole(&ip);
        }
        if let Some(whole) = self.fragments.take(&ip, Instant::now()) {
            if let Some(ip) = Ip::read(&whole) {
                self.whole(&ip);
            }
        }
    }

    fn whole(&mut self, ip: &Ip<'_>) {
        match ip.protocol {
            IpProtocol::Tcp => self.tcp_packet(ip),
            IpProtocol::Udp => self.udp_packet(ip),
            IpProtocol::Icmp => {
                // **A ping is answered for a server that is connected**, and
                // for the name server, which is here. Answered always, it would
                // say a server is there that is not; and it is no reason to
                // connect to one.
                let there = ip.dst == self.hosts.name_server()
                    || self
                        .hosts
                        .server(ip.dst)
                        .is_some_and(|server| self.connect.is_connected(server));
                if there {
                    self.writer.echo_reply(self.tcp.out(), ip);
                }
            }
            _ => {}
        }
    }

    fn tcp_packet(&mut self, ip: &Ip<'_>) {
        let Some(&[a, b, c, d]) = ip.payload.first_chunk() else {
            return;
        };
        let flow = FlowKey {
            from: SocketAddrV4::new(ip.src, u16::from_be_bytes([a, b])),
            to: SocketAddrV4::new(ip.dst, u16::from_be_bytes([c, d])),
        };
        let target = self
            .hosts
            .target(Protocol::Tcp, *flow.to.ip(), flow.to.port());
        match (self.tcp.packet(ip, flow, target.is_some()), target) {
            (Tcp::Asked, Some(target)) => {
                let (connect, target) = (self.connect.clone(), target.clone());
                let task =
                    self.opening.tasks.spawn(async move {
                        let opened =
                            match tokio::time::timeout(HELD_FOR, connect.open_tcp(target.clone()))
                                .await
                            {
                                Ok(opened) => opened,
                                Err(_) => Err(anyhow::anyhow!("no answer within {HELD_FOR:?}")),
                            };
                        let opened = opened.inspect_err(|e| {
                        tracing::info!(service = %target.service, "refused a connection: {e:#}");
                    });
                        (flow, opened)
                    });
                self.opening.by_flow.insert(flow, task);
            }
            (Tcp::GaveUp, _) => {
                if let Some(task) = self.opening.by_flow.remove(&flow) {
                    task.abort();
                }
            }
            _ => {}
        }
    }

    /// A service has answered, or has not.
    #[allow(clippy::type_complexity)]
    fn opened(
        &mut self,
        task: Result<(Id, (FlowKey, anyhow::Result<Opened<C::Stream>>)), tokio::task::JoinError>,
    ) {
        let (id, flow, opened) = match task {
            Ok((id, (flow, opened))) => (id, Some(flow), opened),
            // One given up on, whose flow has been forgotten; or one that
            // panicked, and there is a SYN waiting for it.
            Err(e) => (e.id(), None, Err(e.into())),
        };
        let flow = flow.or_else(|| {
            let mut waiting = self.opening.by_flow.iter();
            waiting.find(|(_, task)| task.id() == id).map(|(&f, _)| f)
        });
        // **Only the task the flow is waiting for.** An application that gave
        // up and asked again from the same port is waiting for the next one.
        let Some(flow) = flow.filter(|flow| {
            let waiting = self.opening.by_flow.get(flow);
            waiting.is_some_and(|task| task.id() == id)
        }) else {
            return;
        };
        self.opening.by_flow.remove(&flow);
        match opened {
            Ok(opened) => self.tcp.accept(flow, opened),
            Err(_) => self.tcp.refuse(flow),
        }
    }

    fn udp_packet(&mut self, ip: &Ip<'_>) {
        let Some((from, to, payload)) = read_udp(ip) else {
            return;
        };
        let flow = FlowKey {
            from: SocketAddrV4::new(ip.src, from),
            to: SocketAddrV4::new(ip.dst, to),
        };
        if ip.dst == self.hosts.name_server() && to == 53 {
            if let Some(answer) = dns::answer(payload, |name| self.hosts.look_up(name)) {
                self.reply(flow, &answer);
            }
            return;
        }
        let Some(target) = self.hosts.target(Protocol::Udp, ip.dst, to) else {
            return self.writer.port_unreachable(self.tcp.out(), ip.packet);
        };
        let target = target.clone();
        let payload = Bytes::copy_from_slice(payload);
        if let Some(conversation) = self.udp.by_flow.get_mut(&flow) {
            conversation.last = Instant::now();
            match conversation.queue.push(payload.clone()) {
                Push::Queued | Push::Evicted(_) => return,
                // Over since, which this has not heard of yet.
                Push::Closed => {}
            }
        } else if self.udp.by_flow.len() >= self.udp.limit {
            let all = self.udp.by_flow.iter();
            let quietest = all.min_by_key(|(_, conversation)| conversation.last);
            if let Some(quietest) = quietest.map(|(&flow, _)| flow) {
                tracing::debug!(flow = ?quietest, "ending a UDP conversation to make room");
                if let Some(ended) = self.udp.by_flow.remove(&quietest) {
                    ended.task.abort();
                }
            }
        }
        self.start_udp(flow, target, payload, ip.packet);
    }

    fn start_udp(&mut self, flow: FlowKey, target: Target, payload: Bytes, first: &[u8]) {
        let queue = Queue::new();
        queue.push(payload);
        let conversation = Arc::clone(&queue);
        let to_app = ToApp {
            flow,
            replies: self.udp.replies.clone(),
        };
        let connect = self.connect.clone();
        let first = first.to_vec();
        // Which application, for whatever is logged on the way.
        let span = tracing::debug_span!("udp", from = %flow.from, to = %flow.to);
        let carrying = async move {
            // Closed however this ends, so that the next datagram starts
            // another conversation.
            let _closed = Abandon(Arc::clone(&queue));
            let carried = connect
                .carry_udp(target.clone(), Arc::clone(&queue), to_app)
                .await;
            let refused = carried.err().map(|e| {
                tracing::debug!(service = %target.service, "refused a UDP conversation: {e:#}");
                first
            });
            Over {
                flow,
                queue,
                refused,
            }
        };
        let conversation = Conversation {
            queue: conversation,
            task: self.udp.tasks.spawn(carrying.instrument(span)),
            last: Instant::now(),
        };
        self.udp.by_flow.insert(flow, conversation);
    }

    fn udp_over(&mut self, over: Over) {
        // Not if another has begun in its place.
        let current = self.udp.by_flow.get(&over.flow);
        if current.is_some_and(|current| Arc::ptr_eq(&current.queue, &over.queue)) {
            self.udp.by_flow.remove(&over.flow);
        }
        // The application hears at once that there is nobody there, rather than
        // by waiting.
        if let Some(first) = over.refused {
            self.writer.port_unreachable(self.tcp.out(), &first);
        }
    }

    /// A datagram from the other end of `flow`.
    fn reply(&mut self, flow: FlowKey, datagram: &[u8]) {
        if let Some(conversation) = self.udp.by_flow.get_mut(&flow) {
            conversation.last = Instant::now();
        }
        self.writer.udp(
            self.tcp.out(),
            (*flow.to.ip(), flow.to.port()),
            (*flow.from.ip(), flow.from.port()),
            datagram,
        );
    }
}

struct Abandon(Arc<Queue>);

impl Drop for Abandon {
    fn drop(&mut self) {
        self.0.abandon();
    }
}
