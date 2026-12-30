//! Putting packets that were cut back together.
//!
//! **Bounded three ways**, because pieces are kept on the word of whoever sent
//! them that the rest is coming: by how many packets are being put together, by
//! what they hold, and by how long they may take.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::Duration;

use smoltcp::wire::IpProtocol;
use tokio::time::Instant;

use crate::packet::{Header, Ip, HEADER};

const MAX_PACKETS: usize = 32;
const MAX_BYTES: usize = 1 << 20;
const MAX_AGE: Duration = Duration::from_secs(15);
/// The most pieces one packet comes in. The largest there is takes 53 at the
/// smallest MTU a tunnel has, 1280.
const MAX_PIECES: usize = 64;
/// The most a packet can carry.
const MAX_PAYLOAD: usize = u16::MAX as usize - HEADER;

type Key = (Ipv4Addr, Ipv4Addr, IpProtocol, u16);

struct Partial {
    key: Key,
    since: Instant,
    /// In order of where they go, and none over another.
    pieces: Vec<(usize, Vec<u8>)>,
    /// Known once the last one has come.
    len: Option<usize>,
}

impl Partial {
    fn bytes(&self) -> usize {
        self.pieces.iter().map(|(_, piece)| piece.len()).sum()
    }
}

#[derive(Default)]
pub(crate) struct Fragments {
    /// Oldest first.
    partial: VecDeque<Partial>,
    bytes: usize,
}

impl Fragments {
    /// Take a piece, and hand back the whole packet if that was the last one
    /// missing.
    pub fn take(&mut self, ip: &Ip<'_>, now: Instant) -> Option<Vec<u8>> {
        while self
            .partial
            .front()
            .is_some_and(|oldest| now.duration_since(oldest.since) >= MAX_AGE)
        {
            self.drop_at(0);
        }

        let (start, end) = (ip.offset, ip.offset + ip.payload.len());
        // Every piece but the last is a multiple of eight: the next one's
        // place could not be written down otherwise.
        let sound =
            start < end && end <= MAX_PAYLOAD && (!ip.more || ip.payload.len().is_multiple_of(8));
        if !sound {
            return None;
        }
        let key = (ip.src, ip.dst, ip.protocol, ip.ident);
        let at = match self.partial.iter().position(|partial| partial.key == key) {
            Some(at) => at,
            None => {
                self.partial.push_back(Partial {
                    key,
                    since: now,
                    pieces: Vec::new(),
                    len: None,
                });
                self.partial.len() - 1
            }
        };

        let partial = &mut self.partial[at];
        let next = partial.pieces.partition_point(|&(place, _)| place < start);
        // The same piece again, which a network may do.
        if partial.pieces.get(next).is_some_and(|(place, piece)| {
            *place == start && piece == ip.payload && ip.more == (partial.len != Some(end))
        }) {
            return None;
        }
        // **Pieces over each other are nobody's honest work**, and which of
        // the two counts is how a filter is told one thing and an application
        // another. So the packet goes, all of it.
        let last = partial
            .pieces
            .last()
            .map_or(0, |(at, piece)| at + piece.len());
        let clash = next.checked_sub(1).is_some_and(|before| {
            partial.pieces[before].0 + partial.pieces[before].1.len() > start
        }) || partial
            .pieces
            .get(next)
            .is_some_and(|(after, _)| *after < end)
            || partial.len.is_some_and(|len| end > len || !ip.more)
            || (!ip.more && last > end);
        if clash || partial.pieces.len() == MAX_PIECES {
            self.drop_at(at);
            return None;
        }
        partial.pieces.insert(next, (start, ip.payload.to_vec()));
        self.bytes += ip.payload.len();
        if !ip.more {
            partial.len = Some(end);
        }

        if partial.len == Some(partial.bytes()) {
            let done = self.drop_at(at);
            return Some(whole(&done));
        }
        while self.partial.len() > MAX_PACKETS || self.bytes > MAX_BYTES {
            self.drop_at(0);
        }
        None
    }

    fn drop_at(&mut self, at: usize) -> Partial {
        let partial = self
            .partial
            .remove(at)
            .expect("a packet being put together");
        self.bytes -= partial.bytes();
        partial
    }
}

fn whole(done: &Partial) -> Vec<u8> {
    let payload = done.pieces.iter().map(|(_, piece)| &piece[..]);
    let payload = payload.collect::<Vec<_>>().concat();
    let (src, dst, protocol, ident) = done.key;
    let header = Header {
        src,
        dst,
        protocol,
        ident,
        offset: 0,
        more: false,
    };
    let mut packet = vec![0; HEADER + payload.len()];
    header.write(&mut packet, &payload);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{read_udp, Packets, Writer};

    const A: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 1);
    const B: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 10);

    /// One datagram in pieces, each a packet.
    fn cut(writer: &mut Writer, payload: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Packets::default();
        writer.udp(&mut out, (A, 1), (B, 2), payload);
        out.iter().map(<[u8]>::to_vec).collect()
    }

    fn piece(offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let header = Header {
            src: A,
            dst: B,
            protocol: IpProtocol::Udp,
            ident: 9,
            offset,
            more,
        };
        let mut packet = vec![0; HEADER + payload.len()];
        header.write(&mut packet, payload);
        packet
    }

    fn take(fragments: &mut Fragments, packet: &[u8]) -> Option<Vec<u8>> {
        fragments.take(&Ip::read(packet).unwrap(), Instant::now())
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[tokio::test]
    async fn pieces_come_together_in_any_order_and_more_than_once() {
        let sent = payload(6000);
        let pieces = cut(&mut Writer::new(1500), &sent);
        assert_eq!(pieces.len(), 5);
        for order in [
            vec![0, 1, 2, 3, 4],
            vec![4, 3, 2, 1, 0],
            vec![2, 2, 0, 4, 4, 0, 3, 1],
        ] {
            let mut fragments = Fragments::default();
            let (last, first) = order.split_last().unwrap();
            for &i in first {
                assert_eq!(take(&mut fragments, &pieces[i]), None);
            }
            let whole = take(&mut fragments, &pieces[*last]).expect("the whole datagram");
            let ip = Ip::read(&whole).unwrap();
            assert_eq!(read_udp(&ip), Some((1, 2, &sent[..])));
            assert_eq!((fragments.partial.len(), fragments.bytes), (0, 0));
        }
    }

    /// The largest datagram there is, at the smallest MTU.
    #[tokio::test]
    async fn the_largest_datagram_comes_together() {
        let sent = payload(65_507);
        let mut fragments = Fragments::default();
        let whole = cut(&mut Writer::new(1280), &sent)
            .iter()
            .find_map(|piece| take(&mut fragments, piece));
        let whole = whole.expect("the whole datagram");
        assert_eq!(read_udp(&Ip::read(&whole).unwrap()).unwrap().2, sent);
    }

    #[tokio::test]
    async fn pieces_over_each_other_take_the_packet_with_them() {
        for bad in [
            piece(8, true, &[1; 16]),
            piece(16, false, &[1; 4]),
            piece(0, true, &[1; 24]),
            piece(0, true, &[1; 40]),
        ] {
            let mut fragments = Fragments::default();
            assert_eq!(take(&mut fragments, &piece(0, true, &[0; 24])), None);
            assert_eq!(take(&mut fragments, &bad), None);
            assert_eq!(
                (fragments.partial.len(), fragments.bytes),
                (0, 0),
                "{bad:?}"
            );
        }
        // Two ends, and something past the end.
        for bad in [piece(48, false, &[1; 8]), piece(40, true, &[1; 8])] {
            let mut fragments = Fragments::default();
            assert_eq!(take(&mut fragments, &piece(24, false, &[0; 16])), None);
            assert_eq!(take(&mut fragments, &bad), None);
            assert_eq!(fragments.partial.len(), 0);
        }
        // An end before what is there already, and nowhere over it.
        let mut fragments = Fragments::default();
        assert_eq!(take(&mut fragments, &piece(24, true, &[0; 16])), None);
        assert_eq!(take(&mut fragments, &piece(8, false, &[0; 8])), None);
        assert_eq!(fragments.partial.len(), 0);
    }

    #[tokio::test]
    async fn a_piece_that_could_not_be_one_is_not_kept() {
        let mut fragments = Fragments::default();
        assert_eq!(take(&mut fragments, &piece(0, true, &[0; 7])), None);
        assert_eq!(take(&mut fragments, &piece(0, true, &[])), None);
        // Past what a packet can carry, by one.
        assert_eq!(take(&mut fragments, &piece(65_512, false, &[0; 4])), None);
        assert_eq!((fragments.partial.len(), fragments.bytes), (0, 0));
        assert_eq!(take(&mut fragments, &piece(65_512, false, &[0; 3])), None);
        assert_eq!((fragments.partial.len(), fragments.bytes), (1, 3));
    }

    /// First pieces only, for as long as anybody cares to send them.
    #[tokio::test]
    async fn what_is_kept_is_bounded() {
        let mut fragments = Fragments::default();
        let mut writer = Writer::new(1500);
        for _ in 0..1000 {
            take(&mut fragments, &cut(&mut writer, &payload(6000))[0]);
        }
        assert_eq!(fragments.partial.len(), MAX_PACKETS);

        let mut fragments = Fragments::default();
        for _ in 0..100 {
            let mut pieces = cut(&mut writer, &payload(65_000));
            pieces.pop();
            for piece in &pieces {
                take(&mut fragments, piece);
            }
            assert!(fragments.bytes <= MAX_BYTES);
        }
        let held: usize = fragments.partial.iter().map(Partial::bytes).sum();
        assert_eq!(held, fragments.bytes);
    }

    #[tokio::test(start_paused = true)]
    async fn the_rest_has_fifteen_seconds_to_come() {
        let pieces = cut(&mut Writer::new(1500), &payload(2000));
        let mut fragments = Fragments::default();
        take(&mut fragments, &pieces[0]);
        tokio::time::advance(MAX_AGE - Duration::from_secs(1)).await;
        assert!(take(&mut fragments, &pieces[1]).is_some());
        take(&mut fragments, &pieces[0]);
        tokio::time::advance(MAX_AGE).await;
        assert!(take(&mut fragments, &pieces[1]).is_none());
    }
}
