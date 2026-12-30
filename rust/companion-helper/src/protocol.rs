//! One request, one reply, and the tunnel with it.
//!
//! Each is a line of JSON. The descriptor comes with the reply's first byte.

use std::io::{BufRead as _, BufReader, ErrorKind, IoSlice, IoSliceMut, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context as _};
use rustix::net::{
    recvmsg, sendmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde::{Deserialize, Serialize};

/// The most either side reads. A few hundred names fit.
const MAX_LINE: u64 = 64 * 1024;

/// How long the other side may take. For the helper to answer it is
/// systemd-resolved that takes the time, when it has yet to start.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long whoever asks has to have asked.
const TO_ASK: Duration = Duration::from_secs(5);

/// The tunnel wanted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The tunnel's own address. All of its /24 goes into the tunnel.
    pub address: Ipv4Addr,
    pub mtu: u16,
    /// Where names are asked for: another address of the /24.
    pub name_server: Ipv4Addr,
    /// The names to be asked for there, each with all that is under it.
    pub names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// It is there, and with this message.
    Opened {
        interface: String,
        /// Why this machine does not ask the tunnel for its names, if it does
        /// not. The addresses work without.
        without_names: Option<String>,
    },
    Refused(String),
}

/// A tunnel, for as long as `device` is open.
#[derive(Debug)]
pub struct Tunnel {
    /// Does not block.
    pub device: OwnedFd,
    pub interface: String,
    /// See [`Reply::Opened`].
    pub without_names: Option<String>,
}

/// Ask the helper at `socket` for a tunnel. Blocks until there is one.
pub fn open(socket: &Path, request: &Request) -> anyhow::Result<Tunnel> {
    let mut stream = UnixStream::connect(socket).with_context(|| {
        format!(
            "reach the helper that opens the tunnel, at {}. Is \
             isekai-companion-helper.socket installed and running?",
            socket.display()
        )
    })?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    // One who may not ask is refused before asking, and finds nobody to ask by
    // then: what counts is whether there is an answer.
    let asked = write_line(&mut stream, request).context("ask the helper");
    let (reply, device) = match receive(&stream) {
        Ok(answer) => answer,
        Err(e) => return asked.and(Err(e.context("read the helper's answer"))),
    };
    match reply {
        Reply::Refused(why) => anyhow::bail!("the helper refused: {why}"),
        Reply::Opened {
            interface,
            without_names,
        } => Ok(Tunnel {
            device: device.context("the helper sent no tunnel with its answer")?,
            interface,
            without_names,
        }),
    }
}

fn write_line<T: Serialize>(stream: &mut UnixStream, message: &T) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    stream.write_all(&line)?;
    Ok(())
}

/// The request at the other end of `stream`.
pub(crate) fn read_request(stream: &UnixStream) -> anyhow::Result<Request> {
    // One allowed to ask is still not allowed to keep this waiting, and so has
    // this long for all of it: not for each byte.
    let deadline = Instant::now() + TO_ASK;
    let (mut line, mut some) = (Vec::new(), [0; 4096]);
    while !line.ends_with(b"\n") && line.len() < MAX_LINE as usize {
        let left = deadline.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), "no whole request within {TO_ASK:?}");
        stream.set_read_timeout(Some(left))?;
        match (&mut &*stream).read(&mut some) {
            Ok(0) => break,
            Ok(len) => line.extend_from_slice(&some[..len]),
            // The time is up, or it was a signal: the next look says which.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.into()),
        }
    }
    ensure!(line.ends_with(b"\n"), "no whole request came");
    serde_json::from_slice(&line).context("not a request this helper knows")
}

/// Answer with `device` as the tunnel. For what stands in for the helper.
pub fn give(stream: &UnixStream, interface: &str, device: impl AsFd) -> anyhow::Result<()> {
    let reply = Reply::Opened {
        interface: interface.to_owned(),
        without_names: None,
    };
    send(stream, &reply, Some(device.as_fd()))
}

/// Send `reply`, and `device` with it.
pub(crate) fn send(
    stream: &UnixStream,
    reply: &Reply,
    device: Option<BorrowedFd<'_>>,
) -> anyhow::Result<()> {
    let mut line = serde_json::to_vec(reply)?;
    line.push(b'\n');
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut with = SendAncillaryBuffer::new(&mut space);
    let device = device.map(|device| [device]);
    if let Some(device) = &device {
        ensure!(
            with.push(SendAncillaryMessage::ScmRights(device)),
            "no room for the descriptor"
        );
    }
    let sent = sendmsg(
        stream.as_fd(),
        &[IoSlice::new(&line)],
        &mut with,
        SendFlags::NOSIGNAL,
    )?;
    (&mut &*stream).write_all(&line[sent..])?;
    Ok(())
}

fn receive(stream: &UnixStream) -> anyhow::Result<(Reply, Option<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut with = RecvAncillaryBuffer::new(&mut space);
    let mut first = [0; 4096];
    let got = recvmsg(
        stream.as_fd(),
        &mut [IoSliceMut::new(&mut first)],
        &mut with,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let mut device = None;
    for message in with.drain() {
        if let RecvAncillaryMessage::ScmRights(sent) = message {
            device = device.or(sent.into_iter().next());
        }
    }
    let mut line = first[..got.bytes].to_vec();
    if !line.ends_with(b"\n") {
        BufReader::new(stream.take(MAX_LINE)).read_until(b'\n', &mut line)?;
    }
    ensure!(!line.is_empty(), "it hung up without one");
    Ok((serde_json::from_slice(&line)?, device))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            address: Ipv4Addr::new(198, 19, 83, 1),
            mtu: 1500,
            name_server: Ipv4Addr::new(198, 19, 83, 53),
            names: vec!["isekai.internal".to_owned()],
        }
    }

    #[test]
    fn a_request_arrives_as_it_was_made() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        write_line(&mut ours, &request()).unwrap();
        assert_eq!(read_request(&theirs).unwrap(), request());
    }

    #[test]
    fn half_a_request_and_one_too_long_are_refused() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(b"{\"address\":").unwrap();
        drop(ours);
        assert!(read_request(&theirs).is_err());

        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let writing = std::thread::spawn(move || {
            let _ = ours.write_all(&vec![b' '; MAX_LINE as usize + 10]);
            let _ = write_line(&mut ours, &request());
        });
        assert!(read_request(&theirs).is_err());
        drop(theirs);
        writing.join().unwrap();
    }

    #[test]
    fn a_request_that_dribbles_in_is_not_waited_for() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        // Until the other end is gone.
        let writing = std::thread::spawn(move || {
            while ours.write_all(b" ").is_ok() {
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let since = Instant::now();
        let refused = read_request(&theirs).unwrap_err().to_string();
        assert!(refused.contains("no whole request within"), "{refused}");
        assert!(since.elapsed() < TO_ASK + Duration::from_secs(2));
        drop(theirs);
        writing.join().unwrap();
    }

    /// What is written into the descriptor sent comes out of the one it is a
    /// copy of, however long the answer it came with.
    #[test]
    fn a_descriptor_comes_with_the_answer() {
        for why in [None, Some("x".repeat(20_000))] {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let (device, mut other_end) = UnixStream::pair().unwrap();
            let reply = Reply::Opened {
                interface: "isekai0".to_owned(),
                without_names: why,
            };
            send(&ours, &reply, Some(device.as_fd())).unwrap();
            drop(device);
            let (got, device) = receive(&theirs).unwrap();
            assert_eq!(got, reply);
            UnixStream::from(device.unwrap()).write_all(b"hi").unwrap();
            let mut said = [0; 2];
            other_end.read_exact(&mut said).unwrap();
            assert_eq!(&said, b"hi");
        }
    }

    #[test]
    fn a_refusal_before_the_question_is_heard() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // Hung up on before `open` gets to write, whichever of them is faster.
        let refusing = std::thread::spawn(move || {
            for _ in 0..200 {
                let (stream, _) = listener.accept().unwrap();
                send(&stream, &Reply::Refused("not you".to_owned()), None).unwrap();
            }
        });
        for _ in 0..200 {
            let refused = open(&path, &request()).unwrap_err();
            assert_eq!(refused.to_string(), "the helper refused: not you");
        }
        refusing.join().unwrap();
        assert!(open(&path, &request()).is_err(), "nobody there");
    }

    #[test]
    fn a_refusal_brings_none() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let reply = Reply::Refused("no".to_owned());
        send(&ours, &reply, None).unwrap();
        let (got, device) = receive(&theirs).unwrap();
        assert_eq!(got, reply);
        assert!(device.is_none());
        drop(ours);
        assert!(receive(&theirs).is_err(), "hung up");
    }
}
