//! The tunnel as a program on this machine meets it: a real one from the real
//! helper, names as the system finds them, and its own TCP and UDP. The portal
//! server is one in this process.
//!
//! Needs a helper that allows this user, and `wiki.corp.example`:
//!
//! ```sh
//! cargo test -p companion --test tunnel -- --ignored --nocapture
//! ```
//!
//! `COMPANION_HELPER` where it is asked somewhere else, `COMPANION_NAMES=no`
//! where names cannot be had (Linux without systemd-resolved), and
//! `COMPANION_MTU` for another MTU than Companion's.
#![cfg(any(target_os = "linux", windows))]

#[path = "../../companion-core/tests/loopback/mod.rs"]
mod loopback;

use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use companion::addresses::Addresses;
use companion::names;
use companion_core::portal::Portals;
use companion_core::{Hosts, Settings};
use companion_helper::{routes, ASKED_AT};
use loopback::Dialer;
use portal_core::demand::{self, OnDemand, State};
use portal_core::server::{Catalogue, Protocol};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

const HOSTS: &str = r#"
    [host.home]
    server = "ep:home"
    [host.home.ports]
    "tcp/80" = "web"
    "tcp/81" = "down"
    "tcp/9" = "sink"
    "tcp/19" = "pour"
    "udp/7" = "shout"

    [host."wiki.corp.example"]
    server = "ep:home"
    ports = { "tcp/8080" = "web" }
"#;

/// A TCP service in this process: `serve` is what it does with a connection.
async fn service<F: Future<Output = std::io::Result<()>> + Send + 'static>(
    serve: impl Fn(TcpStream) -> F + Send + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    address
}

/// Answers an HTTP request with the host it was asked for.
async fn web(mut stream: TcpStream) -> std::io::Result<()> {
    let mut asked = Vec::new();
    while !asked.ends_with(b"\r\n\r\n") {
        asked.push(stream.read_u8().await?);
    }
    let asked = String::from_utf8(asked).unwrap();
    let host = asked.lines().find_map(|line| line.strip_prefix("Host: "));
    let body = format!("this is {}", host.unwrap());
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    stream.write_all((head + &body).as_bytes()).await
}

/// Takes all it is sent, and says how much that was.
async fn sink(mut stream: TcpStream) -> std::io::Result<()> {
    let (mut buf, mut all) = (vec![0; 256 * 1024], 0);
    loop {
        match stream.read(&mut buf).await? {
            0 => return stream.write_u64(all).await,
            n => all += n as u64,
        }
    }
}

/// Sends without end.
async fn pour(mut stream: TcpStream) -> std::io::Result<()> {
    let buf = vec![7; 256 * 1024];
    loop {
        stream.write_all(&buf).await?;
    }
}

async fn shout() -> SocketAddr {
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
async fn nobody() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

async fn get(host: &str, port: u16) -> String {
    let mut stream = TcpStream::connect((host, port)).await.unwrap();
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

/// Megabits a second: from an application to a service, and back.
async fn speed(host: IpAddr) -> (u64, u64) {
    const DURING: Duration = Duration::from_secs(2);
    let mbits =
        |bytes: u64, since: Instant| (bytes as f64 * 8e-6 / since.elapsed().as_secs_f64()) as u64;
    let mut buf = vec![7; 256 * 1024];

    let mut stream = TcpStream::connect((host, 9)).await.unwrap();
    let (since, mut sent) = (Instant::now(), 0);
    while since.elapsed() < DURING {
        stream.write_all(&buf).await.unwrap();
        sent += buf.len() as u64;
    }
    stream.shutdown().await.unwrap();
    let arrived = stream.read_u64().await.unwrap();
    assert_eq!(arrived, sent, "all of it arrived");
    let up = mbits(sent, since);

    let mut stream = TcpStream::connect((host, 19)).await.unwrap();
    let (since, mut got) = (Instant::now(), 0);
    while since.elapsed() < DURING {
        got += stream.read(&mut buf).await.unwrap() as u64;
    }
    (up, mbits(got, since))
}

/// Whether there is a tunnel on this machine.
#[cfg(target_os = "linux")]
fn is_open() -> bool {
    let interfaces = std::path::Path::new("/sys/class/net");
    interfaces.join(companion_helper::INTERFACE).exists()
}

#[cfg(windows)]
fn is_open() -> bool {
    let routes = routes::table().unwrap();
    routes
        .iter()
        .any(|route| route.interface == companion_helper::INTERFACE)
}

/// How an application hears that nobody is at a UDP port.
const UNREACHABLE: ErrorKind = match cfg!(windows) {
    true => ErrorKind::ConnectionReset,
    false => ErrorKind::ConnectionRefused,
};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs companion-helper installed; see the top of this file"]
async fn programs_on_this_machine_reach_the_services() {
    let helper = std::env::var_os("COMPANION_HELPER").map_or(ASKED_AT.into(), PathBuf::from);
    let with_names = std::env::var("COMPANION_NAMES").as_deref() != Ok("no");
    let mut addresses = Addresses::default();
    addresses.make_way(&routes::table().unwrap()).unwrap();
    let hosts = || Hosts::parse(HOSTS, addresses.net, &addresses.hosts).unwrap();
    let settings = Settings {
        mtu: std::env::var("COMPANION_MTU")
            .map_or(Settings::DESKTOP.mtu, |mtu| mtu.parse().unwrap()),
        ..Settings::DESKTOP
    };

    // Names that are not the administrator's to have given.
    let other = "[host.\"bank.example\"]\nserver = \"ep:home\"\nports = {}";
    let other = Hosts::parse(other, addresses.net, &addresses.hosts).unwrap();
    let refused = companion::open(&helper, &other, &settings).await;
    let refused = refused.err().expect("not a name to have").to_string();
    assert!(refused.contains("bank.example"), "{refused}");
    assert!(!is_open());

    let (device, without_names) = companion::open(&helper, &hosts(), &settings).await.unwrap();
    assert_eq!(without_names.is_none(), with_names, "{without_names:?}");
    assert!(is_open());
    let second = companion::open(&helper, &hosts(), &settings).await;
    let second = second.err().expect("one is enough").to_string();
    assert!(second.contains("a tunnel already"), "{second}");

    let clean_closes = Arc::new(AtomicUsize::new(0));
    let shutdown = CancellationToken::new();
    let server = OnDemand::start(
        Dialer {
            catalogue: Catalogue::new()
                .with("web", Protocol::Tcp, service(web).await)
                .with("down", Protocol::Tcp, nobody().await)
                .with("sink", Protocol::Tcp, service(sink).await)
                .with("pour", Protocol::Tcp, service(pour).await)
                .with("shout", Protocol::Udp, shout().await),
            old: false,
            clean_closes: clean_closes.clone(),
            lose: CancellationToken::new(),
        },
        demand::IDLE,
        shutdown.clone(),
    );
    let portals = Portals::new(
        [(Arc::from("ep:home"), server.clone())],
        settings.tcp_buffer,
    );
    let running = tokio::spawn(companion_core::run(
        device,
        hosts(),
        portals,
        settings,
        shutdown.clone(),
    ));

    let names = names::of(&hosts());
    let [(home, at), (wiki, wiki_at)] = &names[..] else {
        panic!("{names:?}");
    };
    let missing = names::not_found(names.clone()).await;
    if with_names {
        assert_eq!(missing, []);
        let unknown = tokio::net::lookup_host(("other.isekai.internal", 80)).await;
        assert!(unknown.is_err());
        // Nothing has been asked of the server: names are answered here.
        assert_eq!(*server.state().borrow(), State::Idle);
        for (name, port) in [(home, 80), (wiki, 8080)] {
            assert!(get(name, port).await.ends_with(&format!("this is {name}")));
        }
    } else {
        assert_eq!(missing, names);
        for (address, port) in [(at, 80), (wiki_at, 8080)] {
            assert!(get(&address.to_string(), port).await.contains("200 OK"));
        }
    }

    // Refused at once: a service that is down, a port that is in no table, and
    // an address that is no host's.
    let nobodys = address_in(&hosts(), 200);
    for to in [(*at, 81), (*at, 443), (nobodys, 80)] {
        let since = Instant::now();
        let refused = TcpStream::connect(to).await.unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ConnectionRefused, "{to:?}");
        assert!(since.elapsed() < Duration::from_secs(5), "{to:?}");
    }

    let mut buf = vec![0; 70_000];
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    // The second takes more than one packet, and is too large for a datagram of
    // QUIC's.
    for len in [10, 20_000] {
        socket.send_to(&vec![b'x'; len], (*at, 7)).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut buf));
        let (n, from) = answer.await.expect("an answer").unwrap();
        assert_eq!(from, SocketAddr::from((*at, 7)));
        assert!(buf[..n] == vec![b'X'; len], "{len}");
    }
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket.connect((*at, 9999)).await.unwrap();
    socket.send(b"anybody?").await.unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf)).await;
    let refused = refused.expect("told at once").unwrap_err();
    assert_eq!(refused.kind(), UNREACHABLE);

    let (up, down) = speed(*at).await;
    println!("{up} Mbit/s up, {down} Mbit/s down");

    // An application in the middle of something is told, and nothing is left.
    let mut open = TcpStream::connect((*at, 19)).await.unwrap();
    open.read_exact(&mut buf[..1000]).await.unwrap();
    shutdown.cancel();
    running.await.unwrap().unwrap();
    let ended = loop {
        match open.read(&mut buf).await {
            Ok(0) => panic!("as if that had been all"),
            Ok(_) => {}
            Err(e) => break e.kind(),
        }
    };
    assert_eq!(ended, ErrorKind::ConnectionReset);
    server.stopped().await;
    assert_eq!(clean_closes.load(SeqCst), 1);
    // The system does this in its own time.
    let since = Instant::now();
    while is_open() {
        assert!(since.elapsed() < Duration::from_secs(5), "it is left");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(names::not_found(names.clone()).await, names);
}

/// The address of `hosts`' network that ends in `last`.
fn address_in(hosts: &Hosts, last: u8) -> IpAddr {
    let [a, b, c, _] = hosts.network().octets();
    IpAddr::from([a, b, c, last])
}
