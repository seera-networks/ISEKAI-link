//! A tunnel that is a file descriptor: a TUN device on Linux, and what
//! `VpnService` gives on Android.
//!
//! Each read is one packet and each write is one, with nothing before them.
//! macOS's is not like that, nor does it say in the same way that it is full.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use crate::{PacketIo, Packets};

/// The largest packet there is.
const LARGEST: usize = u16::MAX as usize;

/// How much is read before any of it is looked at. **Not all there is**: with
/// an application that never stops sending, that would never end.
const BATCH: usize = 256 * 1024;

/// **A device that has been removed is an error and nothing else**: it is not
/// readable, and whoever waits for that waits for ever.
const TO_READ: Interest = Interest::READABLE.add(Interest::ERROR);
const ALL: Interest = TO_READ.add(Interest::WRITABLE);

pub struct Device {
    fd: AsyncFd<File>,
    packet: Box<[u8]>,
}

impl Device {
    /// `fd` must not block (`O_NONBLOCK`), or nothing else here runs while it
    /// is read. Has to be called in a tokio runtime.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: a `File` owns its descriptor, which is the same one until it is
        // dropped, and nothing here takes it out.
        let fd = unsafe { AsyncFd::register_with_interest(File::from(fd), ALL) }?;
        Ok(Self {
            fd,
            packet: vec![0; LARGEST].into(),
        })
    }
}

impl PacketIo for Device {
    async fn recv(&mut self, into: &mut Packets) -> io::Result<()> {
        loop {
            // The only place this waits, and nothing has been read by then.
            let mut ready = self.fd.ready(TO_READ).await?;
            let before = into.bytes();
            while into.bytes() < before + BATCH {
                match ready.try_io(|fd| fd.get_ref().read(&mut self.packet)) {
                    Ok(Ok(0)) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(Ok(len)) => into.push(&self.packet[..len]),
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                    // What was read first is still to be handled. This will be
                    // here the next time too.
                    Ok(Err(_)) if into.bytes() > before => return Ok(()),
                    Ok(Err(e)) => return Err(e),
                    Err(_nothing_more) => break,
                }
            }
            if into.bytes() > before {
                return Ok(());
            }
        }
    }

    async fn send(&mut self, packets: &Packets) -> io::Result<()> {
        for packet in packets.iter() {
            loop {
                let mut ready = self.fd.writable().await?;
                match ready.try_io(|fd| fd.get_ref().write(packet)) {
                    Ok(Ok(_)) => break,
                    Ok(Err(e)) => match e.kind() {
                        io::ErrorKind::Interrupted => {}
                        // One packet lost, as on any network. TCP sends it
                        // again.
                        io::ErrorKind::OutOfMemory | io::ErrorKind::InvalidInput => {
                            tracing::debug!("the tunnel did not take a packet: {e}");
                            break;
                        }
                        _ => return Err(e),
                    },
                    Err(_full) => {}
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    use super::*;

    /// A socket that keeps its datagrams apart, for a tunnel.
    fn device() -> (Device, UnixDatagram) {
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        theirs.set_nonblocking(true).unwrap();
        (Device::new(ours.into()).unwrap(), theirs)
    }

    fn lengths(packets: &Packets) -> Vec<usize> {
        packets.iter().map(<[u8]>::len).collect()
    }

    #[tokio::test]
    async fn what_is_there_is_read_at_once_and_apart() {
        let (mut device, app) = device();
        let mut got = Packets::default();
        for len in [20, 1500, 7] {
            app.send(&vec![1; len]).unwrap();
        }
        device.recv(&mut got).await.unwrap();
        assert_eq!(lengths(&got), [20, 1500, 7]);

        // And then waited for, by one that may be given up on.
        got.clear();
        let nothing = tokio::time::timeout(Duration::from_millis(50), device.recv(&mut got)).await;
        assert!(nothing.is_err());
        app.send(b"later").unwrap();
        device.recv(&mut got).await.unwrap();
        assert_eq!(got.iter().collect::<Vec<_>>(), [b"later"]);
    }

    #[tokio::test]
    async fn an_application_that_does_not_stop_is_not_read_for_ever() {
        let (mut device, app) = device();
        // Never empty: whatever is read is made up for from another thread.
        let sending = std::thread::spawn(move || {
            app.set_nonblocking(false).unwrap();
            while app.send(&[1; 1000]).is_ok() {}
        });
        for _ in 0..20 {
            let mut got = Packets::default();
            device.recv(&mut got).await.unwrap();
            assert!((1000..BATCH + 1000).contains(&got.bytes()));
        }
        drop(device);
        sending.join().unwrap();
    }

    #[tokio::test]
    async fn a_full_tunnel_is_waited_for() {
        let (mut device, app) = device();
        let mut packets = Packets::default();
        for n in 0..2000_u32 {
            packets.push(&n.to_be_bytes());
        }
        let sending = tokio::spawn(async move { device.send(&packets).await });
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while got.len() < 2000 {
            let mut packet = [0; 10];
            match app.recv(&mut packet) {
                Ok(len) => got.push(u32::from_be_bytes(packet[..len].try_into().unwrap())),
                Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
            }
            assert!(tokio::time::Instant::now() < deadline, "{} came", got.len());
        }
        assert!(got.into_iter().eq(0..2000), "in order, and none missing");
        sending.await.unwrap().unwrap();
    }

    /// What a TUN device says once it has been removed, as another kind of file
    /// says it: there is an error, and nothing to read.
    #[tokio::test]
    async fn a_tunnel_that_is_removed_ends_the_wait() {
        let (reader, writer) = std::io::pipe().unwrap();
        let mut device = Device::new(writer.into()).unwrap();
        let waiting = tokio::spawn(async move { device.recv(&mut Packets::default()).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        drop(reader);
        let ended = tokio::time::timeout(Duration::from_secs(5), waiting).await;
        assert!(ended.expect("noticed").unwrap().is_err());
    }

    #[tokio::test]
    async fn a_tunnel_that_is_gone_is_an_error() {
        let (mut device, app) = device();
        drop(app);
        let mut packets = Packets::default();
        packets.push(b"hello");
        assert!(device.send(&packets).await.is_err());
    }
}
