//! A QUIC stream that says when it is full.
//!
//! **msquic takes whatever it is given, and so does `msquic-async`**: a write
//! succeeds at once and the bytes are held until they have been sent. A copy
//! into a stream therefore never waits, and with a fast source and a slow path
//! all that is between the two is memory: a file on its way through a forward
//! was held whole.
//!
//! What msquic does say is when it is done with a buffer, by letting go of it.
//! So each write is handed over in a buffer that counts itself while it is
//! held, and at [`LIMIT`] the next one waits for one to come back.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use msquic_async::Stream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How much of one stream's data msquic may hold unsent.
///
/// **Not what limits the speed.** msquic keeps a buffer of its own for each
/// connection, sized to the path, and lets go of ours as soon as they fit into
/// it. This is only what waits for that.
pub const LIMIT: usize = 256 * 1024;

/// The most in one buffer, so that room comes back before all of it has.
const CHUNK: usize = 64 * 1024;

/// A stream whose writes wait while `limit` bytes of it are unsent.
pub struct Bounded {
    stream: Stream,
    unsent: Arc<Mutex<Unsent>>,
    limit: usize,
}

#[derive(Default)]
struct Unsent {
    bytes: usize,
    /// Whoever found no room.
    waiting: Option<Waker>,
}

/// One write, counted for as long as msquic has it.
struct Held {
    data: Vec<u8>,
    unsent: Arc<Mutex<Unsent>>,
}

impl Held {
    fn new(data: &[u8], unsent: &Arc<Mutex<Unsent>>) -> Self {
        unsent.lock().expect("unsent count poisoned").bytes += data.len();
        Self {
            data: data.to_vec(),
            unsent: Arc::clone(unsent),
        }
    }
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let waiting = {
            let mut unsent = self.unsent.lock().expect("unsent count poisoned");
            unsent.bytes -= self.data.len();
            unsent.waiting.take()
        };
        // Out of the lock: this is msquic's thread, and what it wakes looks at
        // the count.
        if let Some(waiting) = waiting {
            waiting.wake();
        }
    }
}

impl Bounded {
    pub fn new(stream: Stream) -> Self {
        Self::with_limit(stream, LIMIT)
    }

    pub fn with_limit(stream: Stream, limit: usize) -> Self {
        Self {
            stream,
            unsent: Arc::default(),
            limit,
        }
    }

    /// How many bytes may be written now, or a place in line.
    fn poll_room(&self, cx: &mut Context<'_>) -> Poll<usize> {
        let mut unsent = self.unsent.lock().expect("unsent count poisoned");
        match self.limit.saturating_sub(unsent.bytes) {
            0 => {
                unsent.waiting = Some(cx.waker().clone());
                Poll::Pending
            }
            room => Poll::Ready(room),
        }
    }
}

impl AsyncRead for Bounded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.stream), cx, buf)
    }
}

impl AsyncWrite for Bounded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let room = std::task::ready!(self.poll_room(cx));
        let now = &buf[..buf.len().min(room).min(CHUNK)];
        let chunk = Bytes::from_owner(Held::new(now, &self.unsent));
        // Refused, it is dropped here and counted no longer.
        self.stream
            .poll_write_chunk(cx, &chunk, false)
            .map_err(Into::into)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.stream), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.stream), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_is_counted_for_as_long_as_it_is_held() {
        let unsent = Arc::<Mutex<Unsent>>::default();
        let count = || unsent.lock().unwrap().bytes;
        let first = Held::new(&[1; 30], &unsent);
        let second = Held::new(&[2; 50], &unsent);
        assert_eq!(count(), 80);
        drop(first);
        assert_eq!(count(), 50);
        drop(second);
        assert_eq!(count(), 0);
    }
}
