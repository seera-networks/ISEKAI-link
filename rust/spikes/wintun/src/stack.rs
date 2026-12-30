//! The unprivileged end: packets in, packets out, and TCP ended by smoltcp.
//!
//! There is no portal-server behind it. A port stands for a service, and what
//! the real thing would spend connecting is a delay written into the port:
//!
//! | port | service |
//! | --- | --- |
//! | 7 | echo, over TCP and UDP |
//! | 9 / 19 | swallow / pour, for throughput |
//! | 80 | an HTTP answer that names the `Host` it was asked for |
//! | 7000 + n | the SYN is held for n seconds, then accepted (echo) |
//! | 7100 + n | the SYN is held for n seconds, then refused |
//! | 7200 + c | refused with ICMP unreachable, code c, rather than a RST |
//! | anything else | refused at once |

use crate::{frames, log, push_frame};
use anyhow::{bail, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub const NET: [u8; 3] = [198, 19, 83];
/// The adapter's own address, and so the source of every packet worth reading.
pub const TUN: Ipv4Addr = Ipv4Addr::new(NET[0], NET[1], NET[2], 1);
/// Not the adapter's own address: what is sent there never leaves the OS.
pub const DNS: Ipv4Addr = Ipv4Addr::new(NET[0], NET[1], NET[2], 53);

const BUFFER: usize = 256 * 1024;
/// Windows does not take a RST for an answer: it sends the same SYN again half
/// a second later, three times. Held anew, each of those would be another
/// attempt to connect, and the application would wait for all of them.
const REFUSED_FOR: Duration = Duration::from_secs(3);

struct Dev {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    /// Framed as `push_frame` does, ready for the pipe.
    out: Vec<u8>,
}
struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut Vec<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.0.extend_from_slice(&(len as u16).to_le_bytes());
        let at = self.0.len();
        self.0.resize(at + len, 0);
        f(&mut self.0[at..])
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
        // A full batch goes to the pipe before more is made.
        (self.out.len() < BUFFER).then_some(TxToken(&mut self.out))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Echo,
    Sink,
    Source,
    Http,
}
#[derive(Clone, Copy)]
enum Verdict {
    Ready(Kind),
    Refuse,
    Icmp(u8),
}

/// What a port stands for, and how long "connecting" to it takes.
fn service(port: u16) -> (Duration, Verdict) {
    let secs = |n: u16| Duration::from_secs(n as u64);
    match port {
        7 => (secs(0), Verdict::Ready(Kind::Echo)),
        9 => (secs(0), Verdict::Ready(Kind::Sink)),
        19 => (secs(0), Verdict::Ready(Kind::Source)),
        80 => (secs(0), Verdict::Ready(Kind::Http)),
        7000..=7099 => (secs(port - 7000), Verdict::Ready(Kind::Echo)),
        7200..=7215 => (secs(0), Verdict::Icmp((port - 7200) as u8)),
        7100..=7199 => (secs(port - 7100), Verdict::Refuse),
        _ => (secs(0), Verdict::Refuse),
    }
}

/// (source port, destination, destination port): the source address is `TUN`.
type Key = (u16, Ipv4Addr, u16);

struct Held {
    since: Instant,
    due: Instant,
    verdict: Verdict,
    syn: Vec<u8>,
    repeats: u32,
}
struct Flow {
    handle: SocketHandle,
    kind: Kind,
    request: Vec<u8>,
}

pub struct Stack {
    dev: Dev,
    iface: Interface,
    sockets: SocketSet<'static>,
    start: Instant,
    names: HashMap<String, Ipv4Addr>,
    held: HashMap<Key, Held>,
    flows: HashMap<Key, Flow>,
    /// When each of these was last refused.
    refused: HashMap<Key, Instant>,
    seen: HashSet<(u8, Ipv4Addr, u16)>,
}

impl Stack {
    pub fn new(mtu: usize, names: HashMap<String, Ipv4Addr>) -> Self {
        let mut dev = Dev {
            mtu,
            rx: VecDeque::new(),
            out: Vec::new(),
        };
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::ZERO,
        );
        let own = Ipv4Addr::new(NET[0], NET[1], NET[2], 254);
        iface.update_ip_addrs(|a| a.push(IpCidr::new(own.into(), 24)).unwrap());
        // Every address of the /24 is ours: that takes both of these.
        iface.set_any_ip(true);
        iface.routes_mut().add_default_ipv4_route(own).unwrap();
        Self {
            dev,
            iface,
            sockets: SocketSet::new(Vec::new()),
            start: Instant::now(),
            names,
            held: HashMap::new(),
            flows: HashMap::new(),
            refused: HashMap::new(),
            seen: HashSet::new(),
        }
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(self.start.elapsed().as_micros() as i64)
    }

    fn poll(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
    }

    /// One packet from the adapter.
    fn packet(&mut self, p: &[u8]) {
        let Some(h) = Header::read(p) else {
            if self.seen.insert((
                0,
                Ipv4Addr::UNSPECIFIED,
                p.first().copied().unwrap_or(0) as u16,
            )) {
                log(&format!(
                    "dropped: not whole IPv4 (first byte {:#x}, {} bytes)",
                    p.first().unwrap_or(&0),
                    p.len()
                ));
            }
            return;
        };
        // **Only this machine's own traffic**, and only for the range. Windows
        // sends its own multicast chatter into every adapter it has.
        if h.src != TUN || h.dst.octets()[..3] != NET || h.dst.octets()[3] == 255 {
            if self.seen.insert((h.proto, h.dst, h.dst_port)) {
                log(&format!(
                    "dropped: proto {} {} -> {}:{}",
                    h.proto, h.src, h.dst, h.dst_port
                ));
            }
            return;
        }
        // **Not put together again**, which the real thing has to do: answering
        // the first piece alone would be answering something nobody sent.
        if h.fragment {
            if self.seen.insert((h.proto, h.dst, 0)) {
                log(&format!(
                    "dropped: fragments, proto {} to {}",
                    h.proto, h.dst
                ));
            }
            return;
        }
        match h.proto {
            6 if h.syn => self.syn(&h, p),
            17 if h.dst == DNS && h.dst_port == 53 => {
                if let Some(answer) = dns(&p[h.payload..], &self.names) {
                    self.udp_reply(&h, &answer);
                }
            }
            17 if h.dst_port == 7 => self.udp_reply(&h, &p[h.payload..].to_vec()),
            // smoltcp would say "no such protocol", having been built without
            // UDP; Windows only tells the application about "no such port".
            17 => self.unreachable(&h, p, 3),
            // Everything else, refusals of TCP and pings included, is smoltcp's.
            _ => {
                self.dev.rx.push_back(p.to_vec());
            }
        }
    }

    fn syn(&mut self, h: &Header, p: &[u8]) {
        let key = (h.src_port, h.dst, h.dst_port);
        if let Some(held) = self.held.get_mut(&key) {
            held.repeats += 1;
            let at = held.since.elapsed().as_secs_f64();
            log(&format!("SYN {key:?} again after {at:.2}s, still held"));
            return;
        }
        if self.flows.contains_key(&key) {
            self.dev.rx.push_back(p.to_vec());
            return;
        }
        let (mut delay, verdict) = service(h.dst_port);
        self.refused.retain(|_, at| at.elapsed() < REFUSED_FOR);
        if self.refused.contains_key(&key) {
            delay = Duration::ZERO;
        }
        let since = Instant::now();
        let held = Held {
            since,
            due: since + delay,
            verdict,
            syn: p.to_vec(),
            repeats: 0,
        };
        if delay.is_zero() {
            self.decide(key, held);
        } else {
            log(&format!("SYN {key:?} held for {delay:?}"));
            self.held.insert(key, held);
        }
    }

    fn decide(&mut self, key: Key, held: Held) {
        let slow = !held.due.duration_since(held.since).is_zero();
        // What is queued already goes first: it must not meet the new listener.
        self.poll();
        self.reap();
        if let Verdict::Icmp(code) = held.verdict {
            let h = Header::read(&held.syn).unwrap();
            return self.unreachable(&h, &held.syn, code);
        }
        if let Verdict::Ready(kind) = held.verdict {
            let buffer = || tcp::SocketBuffer::new(vec![0; BUFFER]);
            let mut socket = tcp::Socket::new(buffer(), buffer());
            // The peer is this machine: nothing is lost, nothing is far.
            socket.set_congestion_control(tcp::CongestionControl::None);
            socket.set_nagle_enabled(false);
            socket.set_ack_delay(None);
            socket.listen((key.1, key.2)).unwrap();
            let handle = self.sockets.add(socket);
            self.flows.insert(
                key,
                Flow {
                    handle,
                    kind,
                    request: Vec::new(),
                },
            );
        } else {
            self.refused.insert(key, Instant::now());
        }
        if slow {
            let v = if matches!(held.verdict, Verdict::Refuse) {
                "refused"
            } else {
                "accepted"
            };
            log(&format!(
                "SYN {key:?} {v} after {:.2}s, {} repeats",
                held.since.elapsed().as_secs_f64(),
                held.repeats
            ));
        }
        // With no listener for it, smoltcp answers this with a RST.
        self.dev.rx.push_back(held.syn);
        self.poll();
    }

    /// Forgets the connections that are over.
    ///
    /// **`Listen` is one of them.** `decide` hands a socket its SYN at once, so
    /// one that listens again was reset before it opened: the application had
    /// stopped waiting. Left there, it would also take the next SYN for its
    /// address and port, whoever sent it.
    fn reap(&mut self) {
        self.flows.retain(|_, flow| {
            use tcp::State::*;
            let state = self.sockets.get::<tcp::Socket>(flow.handle).state();
            let over = matches!(state, Listen | Closed | TimeWait);
            if over {
                self.sockets.remove(flow.handle);
            }
            !over
        });
    }

    /// Moves data between the sockets and the services they stand for.
    fn serve(&mut self) {
        for (key, flow) in &mut self.flows {
            let s = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            match flow.kind {
                Kind::Sink => {
                    while s.can_recv() {
                        let _ = s.recv(|b| (b.len(), ()));
                    }
                }
                Kind::Source => {
                    while s.can_send() {
                        let _ = s.send(|b| (b.len(), ()));
                    }
                }
                Kind::Echo => {
                    while s.can_recv() && s.can_send() {
                        let room = s.send_capacity() - s.send_queue();
                        let data = s
                            .recv(|b| {
                                let n = b.len().min(room);
                                (n, b[..n].to_vec())
                            })
                            .unwrap();
                        s.send_slice(&data).unwrap();
                    }
                }
                Kind::Http => {
                    while s.can_recv() {
                        let request = &mut flow.request;
                        let _ = s.recv(|b| {
                            request.extend_from_slice(b);
                            (b.len(), ())
                        });
                    }
                    if flow.request.windows(4).any(|w| w == b"\r\n\r\n") && s.can_send() {
                        let text = String::from_utf8_lossy(&flow.request).into_owned();
                        let host = text
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                            .unwrap_or("host: ?");
                        let body = format!(
                            "through the tunnel to {}, asked for as [{}]\n",
                            key.1,
                            host[5..].trim()
                        );
                        let _ = s.send_slice(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
                        flow.request.clear();
                        s.close();
                    }
                }
            }
            if !s.may_recv()
                && s.may_send()
                && !s.can_recv()
                && s.state() != tcp::State::SynReceived
            {
                s.close();
            }
        }
        self.reap();
    }

    fn udp_reply(&mut self, h: &Header, payload: &[u8]) {
        let udp = UdpRepr {
            src_port: h.dst_port,
            dst_port: h.src_port,
        };
        let ip = Ipv4Repr {
            src_addr: h.dst,
            dst_addr: h.src,
            next_header: IpProtocol::Udp,
            payload_len: 8 + payload.len(),
            hop_limit: 64,
        };
        let caps = ChecksumCapabilities::default();
        let mut p = vec![0; ip.buffer_len() + ip.payload_len];
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut p[..]), &caps);
        udp.emit(
            &mut UdpPacket::new_unchecked(&mut p[ip.buffer_len()..]),
            &h.dst.into(),
            &h.src.into(),
            payload.len(),
            |b| b.copy_from_slice(payload),
            &caps,
        );
        push_frame(&mut self.dev.out, &p);
    }

    fn unreachable(&mut self, h: &Header, p: &[u8], code: u8) {
        let quoted = &p[..p.len().min(h.payload)];
        let mut icmp = vec![3, code, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(quoted);
        let mut sum: u32 = icmp
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        icmp[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let ip = Ipv4Repr {
            src_addr: h.dst,
            dst_addr: h.src,
            next_header: IpProtocol::Icmp,
            payload_len: icmp.len(),
            hop_limit: 64,
        };
        let mut out = vec![0; ip.buffer_len()];
        ip.emit(
            &mut Ipv4Packet::new_unchecked(&mut out[..]),
            &ChecksumCapabilities::default(),
        );
        out.extend_from_slice(&icmp);
        push_frame(&mut self.dev.out, &out);
    }

    /// One line a second while there is traffic: what a turn of the loop moved.
    fn tell(&mut self, t: &mut Instant, turns: &mut [u64; 6]) {
        if t.elapsed() < Duration::from_secs(1) {
            return;
        }
        let [n, empty, pin, pout, us_smol, us_tx] = *turns;
        if pin + pout > 1000 {
            let queued: Vec<_> = self
                .flows
                .values()
                .map(|f| self.sockets.get::<tcp::Socket>(f.handle).send_queue())
                .collect();
            log(&format!("turns {n} (woken by time {empty}), in {pin}, out {pout} packets, {:.0}% in smoltcp, {:.0}% writing, queued {queued:?}",
                us_smol as f64 / t.elapsed().as_micros() as f64 * 100.0, us_tx as f64 / t.elapsed().as_micros() as f64 * 100.0));
        }
        (*t, *turns) = (Instant::now(), [0; 6]);
    }

    /// Runs until it fails, as it does when no more packets can come. `tx` takes
    /// framed batches.
    pub fn run(
        mut self,
        rx: Receiver<Vec<u8>>,
        mut tx: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let (mut told, mut turns) = (Instant::now(), [0; 6]);
        loop {
            self.tell(&mut told, &mut turns);
            let now = self.now();
            let mut wait = self
                .iface
                .poll_delay(now, &self.sockets)
                .map_or(Duration::from_secs(1), Duration::from);
            if let Some(due) = self.held.values().map(|h| h.due).min() {
                wait = wait.min(due.saturating_duration_since(Instant::now()));
            }
            let mut next = match rx.recv_timeout(wait) {
                Ok(batch) => Some(batch),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => bail!("the tunnel is gone"),
            };
            turns[0] += 1;
            turns[1] += next.is_none() as u64;
            let t = Instant::now();
            let mut taken = 0;
            while let Some(batch) = next {
                for range in frames(&batch).0 {
                    turns[2] += 1;
                    self.packet(&batch[range]);
                }
                taken += 1;
                next = if taken < 4 { rx.try_recv().ok() } else { None };
            }
            let due: Vec<Key> = self
                .held
                .iter()
                .filter(|(_, h)| h.due <= Instant::now())
                .map(|(k, _)| *k)
                .collect();
            for key in due {
                let held = self.held.remove(&key).unwrap();
                self.decide(key, held);
            }
            self.poll();
            self.serve();
            self.poll();
            turns[4] += t.elapsed().as_micros() as u64;
            if !self.dev.out.is_empty() {
                turns[3] += frames(&self.dev.out).0.len() as u64;
                let t = Instant::now();
                tx(&self.dev.out)?;
                turns[5] += t.elapsed().as_micros() as u64;
                self.dev.out.clear();
            }
        }
    }
}

struct Header {
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    syn: bool,
    /// Part of a packet: the ports of any but the first are not to be believed.
    fragment: bool,
    /// Where the UDP payload starts.
    payload: usize,
}
impl Header {
    fn read(p: &[u8]) -> Option<Self> {
        let ip = Ipv4Packet::new_checked(p).ok()?;
        let (at, proto) = (ip.header_len() as usize, u8::from(ip.next_header()));
        let fragment = ip.more_frags() || ip.frag_offset() != 0;
        let word = |i: usize| {
            p.get(at + i..at + i + 2)
                .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]))
        };
        let ports = !fragment && matches!(proto, 6 | 17);
        // SYN without ACK: the start of a connection and nothing else.
        let syn = !fragment && proto == 6 && p.get(at + 13).is_some_and(|f| f & 0x12 == 0x02);
        if proto == 17 && !fragment && p.len() < at + 8 {
            return None;
        }
        Some(Self {
            proto,
            src: ip.src_addr(),
            dst: ip.dst_addr(),
            src_port: if ports { word(0) } else { 0 },
            dst_port: if ports { word(2) } else { 0 },
            syn,
            fragment,
            payload: at + 8,
        })
    }
}

/// One question, one answer. A name that is ours gets its address, and an empty
/// answer for any type but A; a name that is not gets NXDOMAIN.
fn dns(q: &[u8], names: &HashMap<String, Ipv4Addr>) -> Option<Vec<u8>> {
    if q.len() < 12 || q[2] & 0x80 != 0 || q[4..6] != [0, 1] {
        return None;
    }
    let (mut at, mut labels) = (12, Vec::new());
    loop {
        let len = *q.get(at)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(q.get(at..at + len)?).to_ascii_lowercase());
        at += len;
    }
    let kind = u16::from_be_bytes([*q.get(at)?, *q.get(at + 1)?]);
    let end = at + 4;
    let name = labels.join(".");
    let ip = names.get(&name);
    log(&format!("DNS {name} type {kind} -> {ip:?}"));
    let mut a = q.get(..end)?.to_vec();
    a[2] = 0x84 | (q[2] & 1);
    a[3] = if ip.is_some() { 0x80 } else { 0x83 };
    a[6..12].fill(0);
    if let (Some(ip), 1) = (ip, kind) {
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4]);
        a.extend_from_slice(&ip.octets());
    }
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::TcpPacket;

    fn question(name: &str, kind: u8) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, kind, 0, 1]);
        q
    }

    fn stack() -> Stack {
        Stack::new(1500, HashMap::new())
    }
    /// An IPv4 packet to .10, with the flags and offset word given.
    fn ip(proto: u8, frag: u16, payload: &[u8]) -> Vec<u8> {
        let len = (20 + payload.len()) as u16;
        let mut p = vec![0x45, 0, 0, 0, 0, 1, 0, 0, 64, proto, 0, 0];
        p[2..4].copy_from_slice(&len.to_be_bytes());
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&TUN.octets());
        p.extend_from_slice(&[NET[0], NET[1], NET[2], 10]);
        Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
        p.extend_from_slice(payload);
        p
    }
    fn tcp_to(port: u16, from: u16, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&from.to_be_bytes());
        t.extend_from_slice(&port.to_be_bytes());
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&ack.to_be_bytes());
        t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        let dst = Ipv4Addr::new(NET[0], NET[1], NET[2], 10);
        TcpPacket::new_unchecked(&mut t[..]).fill_checksum(&TUN.into(), &dst.into());
        ip(6, 0, &t)
    }

    #[test]
    fn a_connection_reset_before_it_opened_is_forgotten() {
        let mut s = stack();
        s.packet(&tcp_to(7, 50000, 1, 0, 2));
        assert_eq!((s.flows.len(), s.sockets.iter().count()), (1, 1));
        let range = frames(&s.dev.out).0[0].clone();
        let syn_ack = &s.dev.out[range][20..];
        assert_eq!(syn_ack[13], 0x12);
        let ack = u32::from_be_bytes(syn_ack[4..8].try_into().unwrap()) + 1;
        s.packet(&tcp_to(7, 50000, 2, ack, 4));
        // Before anything is served: this SYN must not meet the old socket.
        s.packet(&tcp_to(7, 50001, 1, 0, 2));
        assert_eq!((s.flows.len(), s.sockets.iter().count()), (1, 1));
        assert!(s.flows.keys().all(|k| k.0 == 50001));
        s.serve();
        assert_eq!(s.flows.len(), 1);
    }

    #[test]
    fn fragments_are_not_answered() {
        let udp = [0xc3, 0x50, 0, 7, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut s = stack();
        s.packet(&ip(17, 0, &udp));
        assert!(!s.dev.out.is_empty());
        let mut s = stack();
        s.packet(&ip(17, 0x2000, &udp));
        s.packet(&ip(17, 0x2001, &udp));
        s.packet(&ip(17, 2, &[1, 2, 3]));
        assert!(s.dev.out.is_empty());
    }

    #[test]
    fn dns_answers_only_its_own_names() {
        let names = HashMap::from([(
            "home.isekai.internal".to_string(),
            Ipv4Addr::new(198, 19, 83, 10),
        )]);
        let a = dns(&question("Home.isekai.internal", 1), &names).unwrap();
        assert_eq!(
            (&a[..2], a[3] & 15, a[7], &a[a.len() - 4..]),
            (&[0xab, 0xcd][..], 0, 1, &[198, 19, 83, 10][..])
        );
        let aaaa = dns(&question("home.isekai.internal", 28), &names).unwrap();
        assert_eq!((aaaa[3] & 15, aaaa[7]), (0, 0));
        assert_eq!(dns(&question("example.com", 1), &names).unwrap()[3] & 15, 3);
        for cut in 0..30 {
            let _ = dns(&question("home.isekai.internal", 1)[..cut], &names);
        }
    }
}
