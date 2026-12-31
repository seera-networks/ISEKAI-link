//! An application's side of the tunnel, and a service's side of what is behind
//! it, with nothing in between but memory.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use companion_core::{
    Assigned, Connect, Hosts, Opened, PacketIo, Packets, Settings, Target, ToApp,
};
use portal_core::datagram::Queue;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, Icmpv4Packet, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, TcpOption, TcpPacket,
    UdpPacket, UdpRepr,
};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf,
};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

pub const NET: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 0);
/// The application's address: the tunnel's.
pub const ME: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 1);
pub const NAMES: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 53);
/// The one host there is, whose ports are named for what they do.
pub const HOST: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 10);

pub const ECHO: u16 = 7;
pub const REFUSE: u16 = 81;
pub const HANG: u16 = 82;
pub const SLOW: u16 = 83;
pub const POUR: u16 = 19;
pub const STUCK: u16 = 84;
pub const EARLY: u16 = 85;
pub const BROKEN: u16 = 86;
/// In no table.
pub const NOTHING: u16 = 4444;

pub fn hosts() -> Hosts {
    let text = r#"
        [host.home]
        server = "ep:home"
        [host.home.ports]
        "tcp/7" = "echo"
        "tcp/81" = "refuse"
        "tcp/82" = "hang"
        "tcp/83" = "slow"
        "tcp/19" = "pour"
        "tcp/84" = "stuck"
        "tcp/85" = "early"
        "tcp/86" = "broken"
        "udp/7" = "echo"
        "udp/81" = "refuse"
        "udp/83" = "slow"
        "udp/86" = "broken"
    "#;
    Hosts::parse(text, NET, &Assigned::new()).unwrap()
}

/// How long `slow` takes to answer.
pub const SLOWLY: Duration = Duration::from_secs(5);

/// The services, and what became of the connections to them.
#[derive(Clone, Default)]
pub struct Services(Arc<Seen>);

#[derive(Default)]
pub struct Seen {
    /// How many times a service was asked for, by TCP and by UDP.
    pub opens: AtomicUsize,
    pub conversations: AtomicUsize,
    /// Asked for and given up on before there was an answer.
    pub abandoned: AtomicUsize,
    /// Streams the tunnel shut down, and streams it let go of.
    pub finished: AtomicUsize,
    pub dropped: AtomicUsize,
    /// How much `pour` has got rid of.
    pub poured: AtomicUsize,
    /// How much `early` has taken.
    pub swallowed: AtomicUsize,
    pub connected: AtomicBool,
    /// Cancelled to lose the connection every stream runs over.
    pub lost: Mutex<CancellationToken>,
}

impl std::ops::Deref for Services {
    type Target = Seen;
    fn deref(&self) -> &Seen {
        &self.0
    }
}

/// Counts what is dropped before it is disarmed.
struct Abandoned(Services, bool);
impl Drop for Abandoned {
    fn drop(&mut self) {
        if self.1 {
            self.0.abandoned.fetch_add(1, SeqCst);
        }
    }
}

impl Connect for Services {
    type Stream = Side;

    async fn open_tcp(&self, target: Target) -> anyhow::Result<Opened<Side>> {
        assert_eq!(&*target.server, "ep:home");
        self.opens.fetch_add(1, SeqCst);
        let mut abandoned = Abandoned(self.clone(), true);
        match &*target.service {
            "refuse" => {
                abandoned.1 = false;
                anyhow::bail!("refused");
            }
            "hang" => std::future::pending().await,
            "broken" => panic!("as asked"),
            "slow" => tokio::time::sleep(SLOWLY).await,
            _ => {}
        }
        abandoned.1 = false;
        let (ours, mut theirs) = tokio::io::duplex(16 * 1024);
        let services = self.clone();
        tokio::spawn(async move {
            match &*target.service {
                "pour" => {
                    while theirs.write_all(&[7; 1000]).await.is_ok() {
                        services.poured.fetch_add(1000, SeqCst);
                    }
                }
                "stuck" => std::future::pending().await,
                // Has its say, and then takes its time to listen.
                "early" => {
                    let _ = theirs.write_all(b"hi").await;
                    let _ = theirs.shutdown().await;
                    let mut some = [0; 1000];
                    while let Ok(n @ 1..) = theirs.read(&mut some).await {
                        services.swallowed.fetch_add(n, SeqCst);
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
                _ => {
                    let (mut read, mut write) = tokio::io::split(theirs);
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                    // Something to say after the application has finished.
                    let _ = write.write_all(b"bye").await;
                    let _ = write.shutdown().await;
                }
            }
        });
        Ok(Opened {
            stream: Side(ours, self.clone()),
            lost: self.lost.lock().unwrap().clone(),
        })
    }

    async fn carry_udp(
        &self,
        target: Target,
        from_app: Arc<Queue>,
        to_app: ToApp,
    ) -> anyhow::Result<()> {
        self.conversations.fetch_add(1, SeqCst);
        match &*target.service {
            "refuse" => anyhow::bail!("refused"),
            "broken" => panic!("as asked"),
            "slow" => tokio::time::sleep(SLOWLY).await,
            _ => {}
        }
        loop {
            match tokio::time::timeout(Duration::from_secs(60), from_app.pop()).await {
                Ok(Some(datagram)) => to_app.send(Bytes::from(datagram.to_ascii_uppercase())),
                _ => return Ok(()),
            }
        }
    }

    fn is_connected(&self, server: &str) -> bool {
        assert_eq!(server, "ep:home");
        self.connected.load(SeqCst)
    }
}

/// The tunnel's end of a stream to a service.
pub struct Side(DuplexStream, Services);

impl Drop for Side {
    fn drop(&mut self) {
        self.1.dropped.fetch_add(1, SeqCst);
    }
}
impl AsyncRead for Side {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Side {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let shut = Pin::new(&mut self.0).poll_shutdown(cx);
        if shut.is_ready() {
            self.1.finished.fetch_add(1, SeqCst);
        }
        shut
    }
}

/// The tunnel, as memory.
pub struct Pipe {
    from_app: mpsc::UnboundedReceiver<Vec<u8>>,
    to_app: mpsc::UnboundedSender<Vec<u8>>,
    /// Set for a tunnel nobody reads, which takes nothing any more.
    pub stuck: Arc<AtomicBool>,
}

impl PacketIo for Pipe {
    async fn recv(&mut self, into: &mut Packets) -> io::Result<()> {
        let gone = || io::Error::from(io::ErrorKind::BrokenPipe);
        into.push(&self.from_app.recv().await.ok_or_else(gone)?);
        while let Ok(packet) = self.from_app.try_recv() {
            into.push(&packet);
        }
        Ok(())
    }

    async fn send(&mut self, packets: &Packets) -> io::Result<()> {
        if self.stuck.load(SeqCst) {
            std::future::pending().await
        }
        for packet in packets.iter() {
            let _ = self.to_app.send(packet.to_vec());
        }
        Ok(())
    }
}

/// The application's machine: its end of the tunnel, raw and as TCP sockets.
pub struct App {
    pub stuck: Arc<AtomicBool>,
    pub to_tunnel: mpsc::UnboundedSender<Vec<u8>>,
    from_tunnel: mpsc::UnboundedReceiver<Vec<u8>>,
    dev: Dev,
    iface: Interface,
    sockets: SocketSet<'static>,
    start: Instant,
    next_port: u16,
}

struct Dev(VecDeque<Vec<u8>>, mpsc::UnboundedSender<Vec<u8>>);
pub struct Rx(Vec<u8>);
pub struct Tx(mpsc::UnboundedSender<Vec<u8>>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let r = f(&mut packet);
        let _ = self.0.send(packet);
        r
    }
}
impl Device for Dev {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx;
    fn receive(&mut self, _: SmolInstant) -> Option<(Rx, Tx)> {
        Some((Rx(self.0.pop_front()?), Tx(self.1.clone())))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Tx> {
        Some(Tx(self.1.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
}

/// Start a tunnel to `connect`. Cancelling the token stops it.
pub fn tunnel<C: Connect>(
    connect: C,
    hosts: Hosts,
    settings: Settings,
) -> (
    App,
    CancellationToken,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let (to_tunnel, from_app) = mpsc::unbounded_channel();
    let (to_app, from_tunnel) = mpsc::unbounded_channel();
    let shutdown = CancellationToken::new();
    let stuck = Arc::new(AtomicBool::new(false));
    let running = tokio::spawn(companion_core::run(
        Pipe {
            from_app,
            to_app,
            stuck: stuck.clone(),
        },
        hosts,
        connect,
        settings,
        shutdown.clone(),
    ));
    let mut dev = Dev(VecDeque::new(), to_tunnel.clone());
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut dev,
        SmolInstant::ZERO,
    );
    iface.update_ip_addrs(|a| a.push(IpCidr::new(ME.into(), 24)).unwrap());
    let app = App {
        stuck,
        to_tunnel,
        from_tunnel,
        dev,
        iface,
        sockets: SocketSet::new(Vec::new()),
        start: Instant::now(),
        next_port: 50_000,
    };
    (app, shutdown, running)
}

pub fn small() -> Settings {
    Settings::MOBILE
}

impl App {
    fn poll(&mut self) {
        while let Ok(packet) = self.from_tunnel.try_recv() {
            self.dev.0.push_back(packet);
        }
        let now = SmolInstant::from_micros(self.start.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    pub fn socket(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut(handle)
    }

    /// Keep going until `done` says so, for at most a minute.
    pub async fn until<T>(
        &mut self,
        what: &str,
        mut done: impl FnMut(&mut Self) -> Option<T>,
    ) -> T {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            self.poll();
            if let Some(done) = done(self) {
                self.poll();
                return done;
            }
            // What `done` read or wrote has something to send.
            self.poll();
            assert!(Instant::now() < deadline, "never happened: {what}");
            let now = SmolInstant::from_micros(self.start.elapsed().as_micros() as i64);
            let wait = self.iface.poll_delay(now, &self.sockets);
            let wait = wait.map_or(Duration::from_secs(1), Duration::from);
            tokio::select! {
                packet = self.from_tunnel.recv() => {
                    self.dev.0.push_back(packet.expect("the tunnel is running"));
                }
                _ = tokio::time::sleep(wait.max(Duration::from_millis(1))) => {}
            }
        }
    }

    /// Send a SYN from a port of its own.
    pub fn connect(&mut self, port: u16) -> SocketHandle {
        let buffer = || tcp::SocketBuffer::new(vec![0; 32 * 1024]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_ack_delay(None);
        self.next_port += 1;
        let (from, to) = (self.next_port, (HOST, port));
        socket.connect(self.iface.context(), to, from).unwrap();
        self.sockets.add(socket)
    }

    pub async fn connected(&mut self, port: u16) -> SocketHandle {
        let handle = self.connect(port);
        self.until("connected", |app| {
            (app.socket(handle).state() == tcp::State::Established).then_some(())
        })
        .await;
        handle
    }

    /// Wait to be told of a RST.
    pub async fn reset(&mut self, handle: SocketHandle) {
        self.until("a reset", |app| {
            (app.socket(handle).state() == tcp::State::Closed).then_some(())
        })
        .await;
    }

    pub async fn write(&mut self, handle: SocketHandle, mut data: &[u8]) {
        self.until("written", |app| {
            let n = app.socket(handle).send_slice(data).unwrap();
            data = &data[n..];
            data.is_empty().then_some(())
        })
        .await;
    }

    /// Everything up to the other end's FIN.
    pub async fn read_to_end(&mut self, handle: SocketHandle) -> Vec<u8> {
        let mut all = Vec::new();
        self.until("the end", |app| {
            let socket = app.socket(handle);
            while socket.can_recv() {
                socket
                    .recv(|data| {
                        all.extend_from_slice(data);
                        (data.len(), ())
                    })
                    .unwrap();
            }
            (!socket.may_recv()).then_some(())
        })
        .await;
        all
    }

    /// The next packet, untouched by the sockets.
    pub async fn packet(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(60), self.from_tunnel.recv())
            .await
            .expect("a packet within a minute")
            .expect("the tunnel is running")
    }

    pub fn packet_now(&mut self) -> Option<Vec<u8>> {
        self.from_tunnel.try_recv().ok()
    }

    /// Nothing comes for this long.
    pub async fn quiet(&mut self, during: Duration) {
        let got = tokio::time::timeout(during, self.from_tunnel.recv()).await;
        assert!(got.is_err(), "a packet nobody asked for: {got:?}");
    }

    pub fn send(&self, packet: &[u8]) {
        self.to_tunnel.send(packet.to_vec()).unwrap();
    }

    pub fn udp(&self, from: u16, to: (Ipv4Addr, u16), payload: &[u8]) {
        self.send(&udp(ME, from, to, payload));
    }
}

pub fn ip(src: Ipv4Addr, dst: Ipv4Addr, protocol: IpProtocol, payload: &[u8]) -> Vec<u8> {
    let repr = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: protocol,
        payload_len: payload.len(),
        hop_limit: 64,
    };
    let mut packet = vec![0; repr.buffer_len()];
    repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut packet[..]),
        &ChecksumCapabilities::default(),
    );
    packet.extend_from_slice(payload);
    packet
}

pub fn udp(src: Ipv4Addr, from: u16, to: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let repr = UdpRepr {
        src_port: from,
        dst_port: to.1,
    };
    let mut datagram = vec![0; 8 + payload.len()];
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut datagram[..]),
        &src.into(),
        &to.0.into(),
        payload.len(),
        |room| room.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    ip(src, to.0, IpProtocol::Udp, &datagram)
}

/// An echo request, id 1, sequence 1.
pub fn ping() -> Vec<u8> {
    let mut ping = vec![8, 0, 0, 0, 0, 1, 0, 1, b'h', b'i'];
    Icmpv4Packet::new_unchecked(&mut ping[..]).fill_checksum();
    ip(ME, HOST, IpProtocol::Icmp, &ping)
}

/// `packet` is the answer to a [`ping`].
pub fn assert_pong(packet: &[u8]) {
    let reply = Ipv4Packet::new_checked(packet).unwrap();
    assert_eq!((reply.src_addr(), reply.dst_addr()), (HOST, ME));
    assert_eq!(reply.next_header(), IpProtocol::Icmp);
    let icmp = Icmpv4Packet::new_checked(reply.payload()).unwrap();
    assert!(icmp.verify_checksum());
    assert_eq!(reply.payload()[..2], [0, 0]);
    assert_eq!(reply.payload()[4..], ping()[24..]);
}

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

/// A TCP packet with nothing in it.
pub fn tcp(from: u16, to: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    tcp_with(from, to, seq, ack, flags, &[], &[])
}

/// A TCP packet. `options` are as many bytes as a header can have more of: a
/// multiple of four.
pub fn tcp_with(
    from: u16,
    to: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&from.to_be_bytes());
    segment.extend_from_slice(&to.to_be_bytes());
    segment.extend_from_slice(&seq.to_be_bytes());
    segment.extend_from_slice(&ack.to_be_bytes());
    let words = 5 + options.len() as u8 / 4;
    segment.extend_from_slice(&[words << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
    segment.extend_from_slice(options);
    segment.extend_from_slice(data);
    TcpPacket::new_unchecked(&mut segment[..]).fill_checksum(&ME.into(), &HOST.into());
    ip(ME, HOST, IpProtocol::Tcp, &segment)
}

/// How far the other end says it scales its windows, in its SYN.
pub fn window_scale(packet: &[u8]) -> u8 {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let mut options = tcp.options();
    while let Ok((rest, option)) = TcpOption::parse(options) {
        match option {
            TcpOption::WindowScale(scale) => return scale,
            TcpOption::EndOfList => break,
            _ => options = rest,
        }
    }
    0
}

/// The window in a packet that is no SYN, and `scale` is of.
pub fn window(packet: &[u8], scale: u8) -> u32 {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    u32::from(tcp.window_len()) << scale
}

/// The flags, sequence and acknowledgement of a TCP packet to the application.
pub fn read_tcp(packet: &[u8]) -> (u8, u32, u32) {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    let segment = ip.payload();
    let word = |at: usize| u32::from_be_bytes(segment[at..at + 4].try_into().unwrap());
    (segment[13] & 0x3f, word(4), word(8))
}

/// The ports and payload of a UDP packet to the application.
pub fn read_udp(packet: &[u8]) -> (u16, u16, Vec<u8>) {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Udp);
    let udp = UdpPacket::new_checked(ip.payload()).unwrap();
    assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
    (udp.src_port(), udp.dst_port(), udp.payload().to_vec())
}
