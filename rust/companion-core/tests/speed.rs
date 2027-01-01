//! How fast a portal server in this process is over QUIC, with no tunnel: what
//! the tunnel's own speed (`companion/tests/tunnel.rs`) is to be compared with.
//!
//! ```sh
//! cargo test --release -p companion-core --test speed -- --ignored --nocapture
//! ```
//!
//! `TIMES` for how many connections. **With `--release`**: msquic's debug build
//! checks every packet in flight for each one that it sends.

use std::time::{Duration, Instant};

use msquic_async::Connection;
use portal_core::server::{self, Catalogue, Protocol};
use portal_core::{client, transport};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const DURING: Duration = Duration::from_secs(2);

/// What msquic knows about why it is as fast as it is.
fn stats(which: &str, conn: &Connection) -> String {
    let all = conn.get_stats().unwrap();
    let path = conn.get_path_statistics().unwrap()[0].NetworkStatistics;
    format!(
        "{which}: RTT {} us, {} bytes in flight of {}, {} of {} packets lost",
        all.Rtt,
        path.BytesInFlight,
        path.CongestionWindow,
        all.Send.SuspectedLostPackets,
        all.Send.TotalPackets,
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn speed() {
    let times: usize = std::env::var("TIMES").map_or(5, |n| n.parse().unwrap());
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pour = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let catalogue = Catalogue::new()
        .with("sink", Protocol::Tcp, sink.local_addr().unwrap())
        .with("pour", Protocol::Tcp, pour.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = sink.accept().await {
            tokio::spawn(async move {
                let (mut buf, mut all) = (vec![0; 256 * 1024], 0_u64);
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) => return s.write_u64(all).await,
                        Ok(n) => all += n as u64,
                        Err(e) => return Err(e),
                    }
                }
            });
        }
    });
    tokio::spawn(async move {
        while let Ok((mut s, _)) = pour.accept().await {
            tokio::spawn(async move {
                let buf = vec![7; 256 * 1024];
                while s.write_all(&buf).await.is_ok() {}
            });
        }
    });
    for run in 0..times {
        let (reg, listener, bound) =
            transport::bind(None, "127.0.0.1:0".parse().unwrap(), None).unwrap();
        let closing = CancellationToken::new();
        let (told, server) = tokio::sync::oneshot::channel();
        let (services, serving) = (catalogue.clone(), closing.clone());
        tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let _ = told.send(conn.clone());
            let _ = server::serve(conn, services, serving).await;
        });
        let session = transport::connect(
            Some(reg.clone()),
            "127.0.0.1",
            bound.port(),
            transport::ConnectOptions::default(),
            &closing,
        )
        .await
        .unwrap();
        let conn = session.connection().clone();
        let server = server.await.unwrap();
        let mut buf = vec![7; 256 * 1024];
        let mbits = |n: u64, t: Instant| n as f64 * 8e-6 / t.elapsed().as_secs_f64();

        let mut s = client::open(&conn, "sink", 256 * 1024).await.unwrap();
        let (t, mut n) = (Instant::now(), 0);
        while t.elapsed() < DURING {
            s.write_all(&buf).await.unwrap();
            n += buf.len() as u64;
        }
        let during = stats("client", &conn);
        s.shutdown().await.unwrap();
        assert_eq!(s.read_u64().await.unwrap(), n);
        println!("{run} up   {:5.0} {during}", mbits(n, t));

        let mut s = client::open(&conn, "pour", 256 * 1024).await.unwrap();
        let (t, mut n) = (Instant::now(), 0);
        while t.elapsed() < DURING {
            n += s.read(&mut buf).await.unwrap() as u64;
        }
        println!(
            "{run} down {:5.0} {}",
            mbits(n, t),
            stats("server", &server)
        );
        drop((s, conn, server));
        closing.cancel();
        drop(reg);
        session.drain(Duration::from_secs(5)).await;
    }
}
