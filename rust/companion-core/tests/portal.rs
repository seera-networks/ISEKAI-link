//! The tunnel over what it is for: a portal server, on a real QUIC connection
//! that is made when a packet asks for it.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{assert_pong, ping, small, tunnel, udp, HOST, ME, NET};
use companion_core::portal::Portals;
use companion_core::{Assigned, Hosts};
use isekai_p2p::peer::PeerSession;
use msquic_async::{msquic, Registration};
use portal_core::demand::server::Server;
use portal_core::demand::{self, OnDemand, State};
use portal_core::server::{Catalogue, Protocol};
use portal_core::udp::Sessions;
use portal_core::{server, transport};
use smoltcp::wire::Ipv4Packet;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};
use tokio_util::sync::CancellationToken;

/// Makes a portal server, and a connection to it, every time.
struct Dialer {
    catalogue: Catalogue,
    /// The server leaves the first stream of a connection without an answer,
    /// as one from before oversize datagrams does with an open that asks
    /// whether it takes them.
    old: bool,
    clean_closes: Arc<AtomicUsize>,
    lose: CancellationToken,
}

struct Link {
    reg: Arc<Registration>,
    session: PeerSession,
    server: Server,
    clean_closes: Arc<AtomicUsize>,
    lose: CancellationToken,
}

impl demand::Dial for Dialer {
    type Link = Link;

    async fn dial(&mut self) -> Result<Link, demand::Failure> {
        let reg = Arc::new(Registration::new(&msquic::RegistrationConfig::default()).unwrap());
        let (_, listener, bound) =
            transport::bind(Some(reg.clone()), "127.0.0.1:0".parse().unwrap(), None).unwrap();
        let closing = CancellationToken::new();
        let (catalogue, serving, old) = (self.catalogue.clone(), closing.clone(), self.old);
        tokio::spawn(async move {
            let conn = tokio::select! {
                _ = serving.cancelled() => return,
                conn = listener.accept() => conn.unwrap(),
            };
            if old {
                drop(conn.accept_inbound_stream().await.unwrap());
            }
            let _ = server::serve(conn, catalogue, serving).await;
        });
        let session = transport::connect(
            Some(reg.clone()),
            "127.0.0.1",
            bound.port(),
            transport::ConnectOptions::default(),
            &closing,
        )
        .await
        .map_err(|e| demand::Failure::Transient(e.to_string()))?;
        let connection = session.connection().clone();
        let sessions = Sessions::start(connection.clone(), closing.clone());
        Ok(Link {
            reg,
            session,
            server: Server {
                connection,
                sessions,
                closing,
            },
            clean_closes: self.clean_closes.clone(),
            lose: self.lose.clone(),
        })
    }
}

impl demand::Link for Link {
    type Handle = Server;

    fn handle(&self) -> Server {
        self.server.clone()
    }

    async fn ended(&mut self) -> String {
        self.lose.cancelled().await;
        "lost".to_owned()
    }

    /// Counted only if nothing was left holding it.
    async fn close(self) {
        self.server.closing.cancel();
        drop(self.server);
        drop(self.reg);
        if self.session.drain(Duration::from_secs(5)).await {
            self.clean_closes.fetch_add(1, SeqCst);
        }
    }
}

async fn echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut all = Vec::new();
                // Answers only once the application has finished, so that its
                // FIN has to have come all the way.
                if stream.read_to_end(&mut all).await.is_ok() {
                    let _ = stream.write_all(&all).await;
                }
            });
        }
    });
    address
}

async fn shout() -> std::net::SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 70_000];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n].to_ascii_uppercase(), from).await;
        }
    });
    address
}

/// A port nobody listens on.
async fn nobody() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn a_packet_connects_and_reaches_the_services_of_a_portal_server() {
    let hosts = r#"
        [host.home]
        server = "ep:home"
        [host.home.ports]
        "tcp/80" = "web"
        "tcp/81" = "down"
        "tcp/82" = "not offered"
        "tcp/83" = "deaf"
        "udp/53" = "dns"
        "udp/54" = "not offered"
    "#;
    let hosts = Hosts::parse(hosts, NET, &Assigned::new()).unwrap();
    let (clean_closes, lose) = (Arc::new(AtomicUsize::new(0)), CancellationToken::new());
    let stop = CancellationToken::new();
    // Its system lets connections in, and nobody ever reads one.
    let deaf_service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = OnDemand::start(
        Dialer {
            catalogue: Catalogue::new()
                .with("web", Protocol::Tcp, echo().await)
                .with("down", Protocol::Tcp, nobody().await)
                .with("deaf", Protocol::Tcp, deaf_service.local_addr().unwrap())
                .with("dns", Protocol::Udp, shout().await),
            old: false,
            clean_closes: clean_closes.clone(),
            lose: lose.clone(),
        },
        demand::IDLE,
        stop.clone(),
    );
    let portals = Portals::new(
        hosts
            .servers()
            .map(|id| (id.clone(), server.clone()))
            .collect::<Vec<_>>(),
        small().tcp_buffer,
    );
    let (mut app, _shutdown, running) = tunnel(portals, hosts, small());
    // Not there yet, and a ping is no reason to go.
    app.send(&ping());
    app.quiet(Duration::from_millis(300)).await;
    assert_eq!(*server.state().borrow(), State::Idle);

    let sent: Vec<u8> = (0..300_000_u32).map(|i| i as u8).collect();
    let web = app.connected(80).await;
    app.write(web, &sent).await;
    app.socket(web).close();
    assert!(app.read_to_end(web).await == sent);
    assert_eq!(*server.state().borrow(), State::Connected);

    // The server's own answer is what `connect()` hears.
    for port in [81, 82] {
        let refused = app.connect(port);
        app.reset(refused).await;
    }

    app.send(&ping());
    assert_pong(&app.packet().await);

    // One that fits a QUIC datagram, and one that takes a stream and pieces.
    app.udp(5000, (HOST, 53), b"query");
    assert_eq!(common::read_udp(&app.packet().await).2, b"QUERY");
    app.udp(5000, (HOST, 53), &[b'x'; 1400]);
    assert_eq!(common::read_udp(&app.packet().await).2, [b'X'; 1400]);
    app.udp(5000, (HOST, 54), b"query");
    let refused = app.packet().await;
    let refused = Ipv4Packet::new_checked(&refused[..]).unwrap();
    assert_eq!(refused.payload()[..2], [3, 3], "port unreachable");
    assert_eq!(
        refused.payload()[8..],
        udp(ME, 5000, (HOST, 54), b"query")[..28]
    );

    // A service that does not read stops the application, though QUIC would
    // take all it is given.
    let deaf = app.connected(83).await;
    let (mut wrote, mut since) = (0, Instant::now());
    app.until("no more is taken", |app| {
        let n = app.socket(deaf).send_slice(&[1; 16 * 1024]).unwrap();
        if n > 0 {
            (wrote, since) = (wrote + n, Instant::now());
        }
        assert!(wrote < 64 << 20, "{wrote} bytes, and nobody has read one");
        (since.elapsed() > Duration::from_secs(2)).then_some(())
    })
    .await;
    app.socket(deaf).abort();

    // Lost with a connection and a conversation open: the application hears of
    // it, and nothing is left holding what was lost.
    let open = app.connected(80).await;
    app.write(open, b"unfinished").await;
    lose.cancel();
    app.reset(open).await;
    app.until("closed cleanly", |_| {
        (clean_closes.load(SeqCst) == 1).then_some(())
    })
    .await;
    assert!(!running.is_finished());
    stop.cancel();
    server.stopped().await;
}

/// The application is not told that nobody is there by a server that only does
/// not know the question.
#[tokio::test]
async fn an_older_server_answers_the_first_datagram_too() {
    let hosts = "[host.home]\nserver = \"ep:home\"\nports = { \"udp/53\" = \"dns\" }";
    let hosts = Hosts::parse(hosts, NET, &Assigned::new()).unwrap();
    let stop = CancellationToken::new();
    let server = OnDemand::start(
        Dialer {
            catalogue: Catalogue::new().with("dns", Protocol::Udp, shout().await),
            old: true,
            clean_closes: Arc::default(),
            lose: CancellationToken::new(),
        },
        demand::IDLE,
        stop.clone(),
    );
    let portals = Portals::new([(Arc::from("ep:home"), server.clone())], small().tcp_buffer);
    let (mut app, _shutdown, _) = tunnel(portals, hosts, small());
    app.udp(5000, (HOST, 53), b"query");
    assert_eq!(common::read_udp(&app.packet().await).2, b"QUERY");
    stop.cancel();
    server.stopped().await;
}
