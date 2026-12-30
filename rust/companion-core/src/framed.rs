//! A tunnel that is a stream of bytes: a pipe to whoever holds the device,
//! where a program cannot be given that itself, as on Windows.
//!
//! Each packet has its length before it, in two bytes, the low one first.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{PacketIo, Packets};

/// What one read may bring.
const BATCH: usize = 256 * 1024;

pub struct Framed<S> {
    stream: S,
    /// Read, and not a whole packet yet.
    arrived: Vec<u8>,
    /// Packets for the other end, from `sent` on.
    leaving: Vec<u8>,
    sent: usize,
}

impl<S> Framed<S> {
    /// Nothing but packets may be left in `stream`.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            arrived: Vec::new(),
            leaving: Vec::new(),
            sent: 0,
        }
    }
}

/// Move the whole packets at the start of `bytes` to `into`. Whether there was
/// one.
fn take(bytes: &mut Vec<u8>, into: &mut Packets) -> bool {
    let mut at = 0;
    while let Some((len, rest)) = bytes[at..].split_first_chunk() {
        let len = usize::from(u16::from_le_bytes(*len));
        let Some(packet) = rest.get(..len) else {
            break;
        };
        into.push(packet);
        at += 2 + len;
    }
    bytes.drain(..at);
    at > 0
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> PacketIo for Framed<S> {
    async fn recv(&mut self, into: &mut Packets) -> io::Result<()> {
        loop {
            self.arrived.reserve(BATCH);
            // What it reads is in `arrived` by the time it says so, so that
            // giving up on this loses nothing.
            if self.stream.read_buf(&mut self.arrived).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if take(&mut self.arrived, into) {
                return Ok(());
            }
        }
    }

    /// **May be given up on too**, which leaves the rest of a packet to be sent
    /// before the next: without it the other end would take that for a length.
    async fn send(&mut self, packets: &Packets) -> io::Result<()> {
        self.leaving.drain(..std::mem::take(&mut self.sent));
        for packet in packets.iter() {
            // No packet of IPv4 is longer.
            let Ok(len) = u16::try_from(packet.len()) else {
                continue;
            };
            self.leaving.extend(len.to_le_bytes());
            self.leaving.extend(packet);
        }
        while self.sent < self.leaving.len() {
            match self.stream.write(&self.leaving[self.sent..]).await? {
                0 => return Err(io::ErrorKind::WriteZero.into()),
                len => self.sent += len,
            }
        }
        self.stream.flush().await
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn packets(lengths: &[usize]) -> Packets {
        let mut packets = Packets::default();
        for (n, &len) in lengths.iter().enumerate() {
            packets.push(&vec![n as u8; len]);
        }
        packets
    }

    async fn all(io: &mut (impl PacketIo + ?Sized), many: usize) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        while all.len() < many {
            let mut got = Packets::default();
            io.recv(&mut got).await.unwrap();
            all.extend(got.iter().map(<[u8]>::to_vec));
        }
        all
    }

    fn as_sent(packets: &Packets) -> Vec<Vec<u8>> {
        packets.iter().map(<[u8]>::to_vec).collect()
    }

    /// Through a pipe that takes a few bytes at a time, so that every packet is
    /// cut somewhere.
    #[tokio::test]
    async fn packets_arrive_apart_however_they_are_cut() {
        for room in [1, 3, 1000, 1 << 20] {
            let (ours, theirs) = tokio::io::duplex(room);
            let (mut ours, mut theirs) = (Framed::new(ours), Framed::new(theirs));
            let sent = packets(&[20, 1500, 0, 7, 65_535, 300]);
            let (got, done) = tokio::join!(all(&mut theirs, 6), ours.send(&sent));
            done.unwrap();
            assert!(got == as_sent(&sent), "{room}");
        }
    }

    /// `run` gives up on both when it is told to stop, and has more to send.
    #[tokio::test]
    async fn one_given_up_on_does_not_shift_the_next() {
        let (ours, theirs) = tokio::io::duplex(100);
        let (mut ours, mut theirs) = (Framed::new(ours), Framed::new(theirs));
        let (first, last) = (packets(&[1500, 40]), packets(&[60]));
        let soon = Duration::from_millis(20);
        let given_up = tokio::time::timeout(soon, ours.send(&first)).await;
        assert!(given_up.is_err(), "nobody reads");
        let mut got = Packets::default();
        let given_up = tokio::time::timeout(soon, theirs.recv(&mut got)).await;
        assert!(given_up.is_err() && got.is_empty(), "not a whole one");
        let (got, done) = tokio::join!(all(&mut theirs, 3), ours.send(&last));
        done.unwrap();
        assert!(got == [as_sent(&first), as_sent(&last)].concat());
    }

    #[tokio::test]
    async fn the_other_end_gone_is_an_error() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        drop(theirs);
        let mut ours = Framed::new(ours);
        assert!(ours.recv(&mut Packets::default()).await.is_err());
        assert!(ours.send(&packets(&[20])).await.is_err());
    }
}
