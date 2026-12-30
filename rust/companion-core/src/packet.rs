//! IPv4 packets: reading them, and making the ones TCP does not.

use std::net::Ipv4Addr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{Icmpv4Packet, IpProtocol, Ipv4Packet, UdpPacket};

pub(crate) const HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// Packets one after another, as they are read from and written to the tunnel.
#[derive(Default, Debug)]
pub struct Packets {
    bytes: Vec<u8>,
    /// Where each one ends.
    ends: Vec<usize>,
}

impl Packets {
    pub fn push(&mut self, packet: &[u8]) {
        self.push_with(packet.len(), |room| room.copy_from_slice(packet));
    }

    /// Add one of `len` bytes, written in place.
    pub(crate) fn push_with<R>(&mut self, len: usize, write: impl FnOnce(&mut [u8]) -> R) -> R {
        let at = self.bytes.len();
        self.bytes.resize(at + len, 0);
        self.ends.push(at + len);
        write(&mut self.bytes[at..])
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        starts
            .zip(&self.ends)
            .map(|(at, &end)| &self.bytes[at..end])
    }

    /// How many bytes they are together.
    pub fn bytes(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }
}

/// What the header of a whole IPv4 packet says.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ip<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: IpProtocol,
    pub ident: u16,
    /// Where in the original this piece goes, in bytes, and whether another
    /// follows. `(0, false)` is a packet that was never cut.
    pub offset: usize,
    pub more: bool,
    /// The packet itself, without what a buffer may hold after it.
    pub packet: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> Ip<'a> {
    /// `None` for anything that is not one IPv4 packet with a good header.
    pub fn read(packet: &'a [u8]) -> Option<Self> {
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        if ip.version() != 4 || ip.header_len() < HEADER as u8 || !ip.verify_checksum() {
            return None;
        }
        let packet = &packet[..usize::from(ip.total_len())];
        Some(Self {
            src: ip.src_addr(),
            dst: ip.dst_addr(),
            protocol: ip.next_header(),
            ident: ip.ident(),
            offset: usize::from(ip.frag_offset()),
            more: ip.more_frags(),
            packet,
            payload: &packet[usize::from(ip.header_len())..],
        })
    }

    pub fn is_fragment(&self) -> bool {
        self.more || self.offset != 0
    }
}

/// A UDP datagram, if `ip` carries a whole and undamaged one: its source port,
/// its destination port and its payload.
pub(crate) fn read_udp<'a>(ip: &Ip<'a>) -> Option<(u16, u16, &'a [u8])> {
    let udp = UdpPacket::new_checked(ip.payload).ok()?;
    if !udp.verify_checksum(&ip.src.into(), &ip.dst.into()) || udp.src_port() == 0 {
        return None;
    }
    let len = usize::from(udp.len());
    Some((udp.src_port(), udp.dst_port(), &ip.payload[UDP_HEADER..len]))
}

/// Makes the packets that are not TCP's.
pub(crate) struct Writer {
    mtu: usize,
    ident: u16,
}

impl Writer {
    pub fn new(mtu: usize) -> Self {
        Self { mtu, ident: 0 }
    }

    /// A datagram from `src` to `dst`. One that no packet can hold is dropped.
    pub fn udp(
        &mut self,
        out: &mut Packets,
        src: (Ipv4Addr, u16),
        dst: (Ipv4Addr, u16),
        payload: &[u8],
    ) {
        let len = UDP_HEADER + payload.len();
        if len > usize::from(u16::MAX) - HEADER {
            return;
        }
        let mut datagram = vec![0; len];
        datagram[UDP_HEADER..].copy_from_slice(payload);
        let mut udp = UdpPacket::new_unchecked(&mut datagram);
        udp.set_src_port(src.1);
        udp.set_dst_port(dst.1);
        udp.set_len(len as u16);
        udp.fill_checksum(&src.0.into(), &dst.0.into());
        self.ip(out, src.0, dst.0, IpProtocol::Udp, &datagram);
    }

    /// Say that nothing takes what `refused` carried: the answer to a port
    /// nobody listens on, which an application hears as a refusal.
    ///
    /// Answered as the address asked, which is the one the sender knows.
    pub fn port_unreachable(&mut self, out: &mut Packets, refused: &[u8]) {
        let Some(ip) = Ip::read(refused) else { return };
        // Its header and the start of what it carried, the ports, are what the
        // sender finds the socket by.
        let header = ip.packet.len() - ip.payload.len();
        let quoted = &ip.packet[..ip.packet.len().min(header + 8)];
        let mut message = vec![0; 8 + quoted.len()];
        message[8..].copy_from_slice(quoted);
        // Destination unreachable, port.
        message[..2].copy_from_slice(&[3, 3]);
        Icmpv4Packet::new_unchecked(&mut message).fill_checksum();
        self.ip(out, ip.dst, ip.src, IpProtocol::Icmp, &message);
    }

    /// Answer a ping, if that is what `ip` is.
    pub fn echo_reply(&mut self, out: &mut Packets, ip: &Ip<'_>) {
        let whole = Icmpv4Packet::new_checked(ip.payload)
            .is_ok_and(|icmp| icmp.verify_checksum() && ip.payload[..2] == [8, 0]);
        if !whole {
            return;
        }
        let mut message = ip.payload.to_vec();
        message[0] = 0;
        Icmpv4Packet::new_unchecked(&mut message).fill_checksum();
        self.ip(out, ip.dst, ip.src, IpProtocol::Icmp, &message);
    }

    /// `payload` in as many packets as the MTU makes of it.
    fn ip(
        &mut self,
        out: &mut Packets,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: IpProtocol,
        payload: &[u8],
    ) {
        self.ident = self.ident.wrapping_add(1);
        // A piece's place is counted in eights.
        let room = if HEADER + payload.len() <= self.mtu {
            payload.len().max(1)
        } else {
            (self.mtu - HEADER) & !7
        };
        for (nth, piece) in payload.chunks(room).enumerate() {
            let offset = nth * room;
            let header = Header {
                src,
                dst,
                protocol,
                ident: self.ident,
                offset,
                more: offset + piece.len() < payload.len(),
            };
            out.push_with(HEADER + piece.len(), |packet| header.write(packet, piece));
        }
    }
}

/// An IPv4 header without options, to be written.
pub(crate) struct Header {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: IpProtocol,
    pub ident: u16,
    pub offset: usize,
    pub more: bool,
}

impl Header {
    /// `packet` is exactly as long as this and `payload` are.
    pub fn write(&self, packet: &mut [u8], payload: &[u8]) {
        let len = packet.len();
        packet[HEADER..].copy_from_slice(payload);
        let mut ip = Ipv4Packet::new_unchecked(packet);
        ip.set_version(4);
        ip.set_header_len(HEADER as u8);
        ip.set_total_len(len as u16);
        ip.set_ident(self.ident);
        ip.clear_flags();
        ip.set_more_frags(self.more);
        ip.set_frag_offset(self.offset as u16);
        ip.set_hop_limit(64);
        ip.set_next_header(self.protocol);
        ip.set_src_addr(self.src);
        ip.set_dst_addr(self.dst);
        ip.fill_checksum();
    }
}

/// Everything is checked and filled in: the application's side is an ordinary
/// IP stack, and nothing between vouches for a packet.
pub(crate) fn checksums() -> ChecksumCapabilities {
    ChecksumCapabilities::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 1);
    const B: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 10);

    #[test]
    fn a_datagram_is_read_as_it_was_written() {
        let mut out = Packets::default();
        Writer::new(1500).udp(&mut out, (A, 5000), (B, 53), b"query");
        let packets: Vec<_> = out.iter().collect();
        let ip = Ip::read(packets[0]).unwrap();
        assert_eq!((ip.src, ip.dst, ip.is_fragment()), (A, B, false));
        assert_eq!(read_udp(&ip), Some((5000, 53, &b"query"[..])));
    }

    #[test]
    fn an_empty_datagram_is_still_one() {
        let mut out = Packets::default();
        Writer::new(1500).udp(&mut out, (A, 5000), (B, 53), b"");
        let ip = Ip::read(out.iter().next().unwrap()).unwrap();
        assert_eq!(read_udp(&ip), Some((5000, 53, &b""[..])));
    }

    #[test]
    fn a_packet_cut_short_or_damaged_is_not_read() {
        let mut out = Packets::default();
        Writer::new(1500).udp(&mut out, (A, 5000), (B, 53), b"query");
        let good = out.iter().next().unwrap().to_vec();
        for len in 0..good.len() {
            assert!(Ip::read(&good[..len]).is_none(), "{len} bytes");
        }
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 0x10;
            let read = Ip::read(&bad).and_then(|ip| read_udp(&ip).map(|_| ()));
            assert_eq!(read, None, "byte {at}");
        }
    }

    /// A good checksum does not make it one.
    #[test]
    fn a_header_is_of_version_4_and_as_long_as_one_is() {
        let mut out = Packets::default();
        Writer::new(1500).udp(&mut out, (A, 5000), (B, 53), b"query");
        let good = out.iter().next().unwrap().to_vec();
        let with = |version: u8, words: u8| {
            let mut packet = good.clone();
            let mut ip = Ipv4Packet::new_unchecked(&mut packet[..]);
            ip.set_version(version);
            ip.set_header_len(words * 4);
            ip.fill_checksum();
            Ip::read(&packet).map(|ip| ip.payload.len())
        };
        assert_eq!(with(4, 5), Some(13));
        // With options.
        assert_eq!(with(4, 6), Some(9));
        assert_eq!(with(4, 4), None);
        assert_eq!(with(6, 5), None);
    }

    #[test]
    fn the_largest_datagram_is_written_and_one_larger_is_not() {
        for (len, bytes) in [(65_507, 65_535), (65_508, 0)] {
            let mut out = Packets::default();
            Writer::new(65_535).udp(&mut out, (A, 1), (B, 2), &vec![7; len]);
            assert_eq!(out.bytes(), bytes, "{len}");
        }
    }

    /// Which need not be a multiple of eight.
    #[test]
    fn what_just_fits_is_not_cut() {
        for (len, packets) in [(1285 - 28, 1), (1286 - 28, 2)] {
            let mut out = Packets::default();
            Writer::new(1285).udp(&mut out, (A, 1), (B, 2), &vec![7; len]);
            assert_eq!(out.iter().count(), packets, "{len}");
        }
    }

    #[test]
    fn what_exceeds_the_mtu_is_cut_on_eights() {
        let mut out = Packets::default();
        Writer::new(1500).udp(&mut out, (A, 1), (B, 2), &[7; 4000]);
        let pieces: Vec<_> = out.iter().map(|p| Ip::read(p).unwrap()).collect();
        assert_eq!(pieces.len(), 3);
        assert!(pieces.iter().all(|p| p.packet.len() <= 1500));
        assert!(pieces.iter().all(|p| p.ident == pieces[0].ident));
        assert_eq!(pieces.iter().map(|p| p.payload.len()).sum::<usize>(), 4008);
        assert_eq!(
            pieces
                .iter()
                .map(|p| (p.offset, p.more))
                .collect::<Vec<_>>(),
            [(0, true), (1480, true), (2960, false)]
        );
    }
}
