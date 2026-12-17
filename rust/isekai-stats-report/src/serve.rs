//! `--metrics-addr`: the counters as OpenMetrics text, over plain HTTP.
//!
//! **Hand-written HTTP, one request per connection.** A scraper asks for one
//! path and reads one answer; a server framework for that would be most of
//! this crate's dependencies. What it answers:
//!
//! - `GET /metrics`: `200`, [`isekai_stats::openmetrics`] of everything
//!   counted so far.
//! - any other path: `404`; any other method: `405`.
//! - a request that does not arrive whole within [`READ_WITHIN`], or is longer
//!   than [`MAX_REQUEST`]: the connection is closed without an answer.
//!
//! **Connections that send nothing cannot crowd a scraper out cheaply.** Up to
//! [`AT_ONCE`] are open at once, each for at most [`READ_WITHIN`], so keeping a
//! scrape from being answered takes that many connections renewed every
//! second -- not eight every five seconds, which is what a limit of 8 and a
//! 5 s read allowed. A port reachable by anyone is still theirs to fill; the
//! counters are on `127.0.0.1` unless an address says otherwise.
//!
//! **Nothing in it is personal** -- the counters hold no address, ID or name
//! (plan §4.1) -- but it does say how this process has been used, which is
//! why it is off unless asked for, and on `127.0.0.1` unless an address says
//! otherwise ([`metrics_addr`]).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// How long a request has to arrive in. A scraper sends its request at once.
const READ_WITHIN: Duration = Duration::from_secs(1);

/// The longest request read. A scraper's is a few hundred bytes.
const MAX_REQUEST: usize = 8 * 1024;

/// Connections served at once; one more is closed straight away.
const AT_ONCE: usize = 64;

/// Read `--metrics-addr`'s value: an address with its port, or a port alone,
/// which is on `127.0.0.1`.
///
/// **A port alone stays on this machine.** Opening the counters to the
/// network is written out as an address (`0.0.0.0:9464`), never implied.
pub fn metrics_addr(value: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    match value.parse::<u16>() {
        Ok(port) => Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
        Err(_) => Err(format!(
            "{value:?} is not an address with a port (127.0.0.1:9464, [::1]:9464) or a port"
        )),
    }
}

/// The server, running until this is dropped.
#[derive(Debug)]
pub struct Serving {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Serving {
    /// Where it listens: the address asked for, with the port filled in when
    /// that was `0`.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Listen on `addr` and answer scrapers until the [`Serving`] is dropped.
///
/// **Fails here, not later**, when the address cannot be bound: an operator
/// who asked for the counters should hear at once that they are not there.
pub async fn serve(addr: SocketAddr) -> std::io::Result<Serving> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;
    let room = Arc::new(Semaphore::new(AT_ONCE));
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Out of descriptors, mostly; the next accept may work.
                    tracing::debug!("--metrics-addr could not accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&room).try_acquire_owned() else {
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = answer(stream).await {
                    tracing::debug!("--metrics-addr: {e}");
                }
            });
        }
    });
    Ok(Serving { addr, task })
}

/// Read one request and answer it.
async fn answer(mut stream: TcpStream) -> std::io::Result<()> {
    let Ok(request) = tokio::time::timeout(READ_WITHIN, read_head(&mut stream)).await else {
        return Ok(());
    };
    let Some(head) = request? else {
        return Ok(());
    };
    let reply = respond(&head);
    stream.write_all(&reply).await?;
    stream.shutdown().await
}

/// The request line and headers, or `None` when the peer closed first or sent
/// more than [`MAX_REQUEST`] without ending them.
async fn read_head(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        if buf.len() > MAX_REQUEST {
            return Ok(None);
        }
    }
}

/// The whole answer to `head`.
fn respond(head: &str) -> Vec<u8> {
    let mut words = head.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    // A query string is ignored, as Prometheus' own exporters do.
    let path = target.split('?').next().unwrap_or("");
    let (status, content_type, body) = match (method, path) {
        ("GET", "/metrics") => (
            "200 OK",
            isekai_stats::OPENMETRICS_CONTENT_TYPE,
            isekai_stats::openmetrics(&isekai_stats::snapshot()),
        ),
        (_, "/metrics") => (
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "GET only\n".to_owned(),
        ),
        _ => (
            "404 Not Found",
            "text/plain; charset=utf-8",
            "the counters are at /metrics\n".to_owned(),
        ),
    };
    let mut reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    if status.starts_with("405") {
        reply.push_str("Allow: GET\r\n");
    }
    reply.push_str("\r\n");
    reply.push_str(&body);
    reply.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_alone_stays_on_this_machine() {
        assert_eq!(metrics_addr("9464"), Ok("127.0.0.1:9464".parse().unwrap()));
        assert_eq!(
            metrics_addr("0.0.0.0:9464"),
            Ok("0.0.0.0:9464".parse().unwrap())
        );
        assert_eq!(
            metrics_addr("[::1]:9464"),
            Ok("[::1]:9464".parse().unwrap())
        );
        assert!(metrics_addr("localhost:9464").is_err());
        assert!(metrics_addr("").is_err());
    }

    async fn get(addr: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        reply
    }

    #[tokio::test]
    async fn a_scraper_gets_every_value() {
        let serving = serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = serving.local_addr();
        let reply = get(addr, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let (head, body) = reply.split_once("\r\n\r\n").expect("a head and a body");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(head.contains("application/openmetrics-text"), "{head}");
        assert!(
            head.contains(&format!("Content-Length: {}\r\n", body.len())),
            "{head}"
        );
        assert!(body.ends_with("# EOF\n"), "{body}");
        for info in isekai_stats::describe() {
            assert!(body.contains(&info.full_name()), "{}", info.full_name());
        }
    }

    #[tokio::test]
    async fn anything_else_is_turned_away() {
        let serving = serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = serving.local_addr();
        let reply = get(addr, "GET / HTTP/1.1\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 404 "), "{reply}");
        let reply = get(addr, "POST /metrics HTTP/1.1\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 405 "), "{reply}");
        assert!(reply.contains("Allow: GET\r\n"), "{reply}");
        // Dropped, it stops listening.
        drop(serving);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(addr).await.is_err());
    }
}
