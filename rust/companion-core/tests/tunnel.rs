//! Whole packets in and whole packets out, with memory for a tunnel and a clock
//! that jumps to the next thing to happen.

mod common;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use common::*;
use companion_core::Settings;
use smoltcp::socket::tcp::State;
use smoltcp::wire::{Icmpv4Packet, IpProtocol, Ipv4Packet};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

fn start(services: &Services) -> (App, CancellationToken) {
    let (app, shutdown, _) = tunnel(services.clone(), hosts(), small());
    (app, shutdown)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// For what has no packet to wait for.
async fn soon(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test(start_paused = true)]
async fn bytes_go_to_the_service_and_back_and_each_side_finishes_by_itself() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let tcp = app.connected(ECHO).await;
    // Many times what any buffer on the way holds, so all of them fill.
    let sent = pattern(1_000_000);
    let (mut to_send, mut got) = (&sent[..], Vec::new());
    app.until("all of it back", |app| {
        let socket = app.socket(tcp);
        if !to_send.is_empty() {
            to_send = &to_send[socket.send_slice(to_send).unwrap()..];
        }
        while socket.can_recv() {
            let _ = socket.recv(|data| {
                got.extend_from_slice(data);
                (data.len(), ())
            });
        }
        (got.len() == sent.len()).then_some(())
    })
    .await;
    assert!(got == sent, "what came back is not what was sent");

    // The application is done sending, and the service still has its say.
    app.socket(tcp).close();
    assert_eq!(app.read_to_end(tcp).await, b"bye");
    soon("the stream is let go of", || {
        services.dropped.load(SeqCst) == 1
    })
    .await;
    assert_eq!(services.finished.load(SeqCst), 1);
}

/// **What was once allowed is never taken back.** smoltcp does that where it has
/// to round its windows, and then cuts off the end of what was sent in the
/// meantime. Where that ended in a FIN it took the FIN, and the service was told
/// that it had it all.
#[tokio::test(start_paused = true)]
async fn all_that_was_let_in_arrives_and_then_the_end() {
    for settings in [Settings::DESKTOP, Settings::MOBILE] {
        let services = Services::default();
        let (mut app, _shutdown, _) = tunnel(services, hosts(), settings);
        let (from, mut seq) = (50_000, 1000_u32);
        // An MSS of 1460, and windows scaled by 8.
        let options = [2, 4, 5, 0xb4, 1, 3, 3, 8];
        app.send(&tcp_with(from, STUCK, seq, 0, SYN, &options, &[]));
        let answer = app.packet().await;
        let (flags, theirs, _) = read_tcp(&answer);
        assert_eq!(flags, SYN | ACK);
        let scale = window_scale(&answer);
        let ack = theirs.wrapping_add(1);
        seq += 1;

        // The first shows what there is room for.
        app.send(&tcp_with(from, STUCK, seq, ack, ACK, &[], &[1; 1460]));
        seq += 1460;
        let answer = app.packet().await;
        let mut edge = read_tcp(&answer).2 + window(&answer, scale);
        loop {
            // All there is room for, and then the end.
            let room = edge - seq;
            let last = room <= 1460;
            let data = vec![1; room.min(1460) as usize];
            let flags = if last { ACK | FIN } else { ACK };
            app.send(&tcp_with(from, STUCK, seq, ack, flags, &[], &data));
            seq += data.len() as u32 + u32::from(last);
            let answer = app.packet().await;
            let (_, _, acked) = read_tcp(&answer);
            assert_eq!(acked, seq, "all of it was taken");
            if last {
                break;
            }
            let now = acked + window(&answer, scale);
            assert!(now >= edge, "{} bytes were taken back", edge - now);
            edge = now;
        }
    }
}

/// The application's side is over long before the service has taken it all:
/// longer than smoltcp remembers a connection that has ended.
#[tokio::test(start_paused = true)]
async fn what_was_sent_last_still_arrives() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let tcp = app.connected(EARLY).await;
    assert_eq!(app.read_to_end(tcp).await, b"hi");
    app.write(tcp, &pattern(60_000)).await;
    app.socket(tcp).close();
    app.until("over", |app| {
        matches!(app.socket(tcp).state(), State::Closed | State::TimeWait).then_some(())
    })
    .await;
    assert!(services.swallowed.load(SeqCst) < 60_000);
    let over = Instant::now();
    app.until("let go of", |_| {
        (services.dropped.load(SeqCst) == 1).then_some(())
    })
    .await;
    assert!(over.elapsed() > Duration::from_secs(10));
    assert_eq!(services.finished.load(SeqCst), 1);
    soon("all of it", || services.swallowed.load(SeqCst) == 60_000).await;
}

#[tokio::test(start_paused = true)]
async fn a_syn_is_held_until_the_service_has_answered() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let asked = Instant::now();
    let tcp = app.connected(SLOW).await;
    // The application's own system sent it again meanwhile, and that is no
    // other connection.
    assert!(asked.elapsed() >= SLOWLY);
    assert_eq!(services.opens.load(SeqCst), 1);
    app.write(tcp, b"hello").await;
    app.socket(tcp).close();
    assert_eq!(app.read_to_end(tcp).await, b"hellobye");
}

#[tokio::test(start_paused = true)]
async fn a_port_in_no_table_is_refused_and_nobody_is_asked() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let tcp = app.connect(NOTHING);
    app.reset(tcp).await;
    assert_eq!(services.opens.load(SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn a_refusal_stands_for_the_same_syn_for_a_while() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    // As Windows does it: again half a second later, three times.
    for _ in 0..4 {
        app.send(&tcp(50_000, REFUSE, 1, 0, SYN));
        assert_eq!(read_tcp(&app.packet().await), (RST | ACK, 0, 2));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(services.opens.load(SeqCst), 1);
    // Another connection is another question.
    app.send(&tcp(50_001, REFUSE, 1, 0, SYN));
    app.packet().await;
    assert_eq!(services.opens.load(SeqCst), 2);
    // And so is this one, by now.
    tokio::time::sleep(Duration::from_secs(3)).await;
    app.send(&tcp(50_000, REFUSE, 1, 0, SYN));
    app.packet().await;
    assert_eq!(services.opens.load(SeqCst), 3);
}

/// Before Windows gives up by itself, at 21 seconds.
#[tokio::test(start_paused = true)]
async fn a_service_that_does_not_answer_is_a_refusal_in_the_end() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let asked = Instant::now();
    app.send(&tcp(50_000, HANG, 1, 0, SYN));
    assert_eq!(read_tcp(&app.packet().await), (RST | ACK, 0, 2));
    assert_eq!(asked.elapsed().as_secs(), 20);
    assert_eq!(services.abandoned.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn an_application_that_gives_up_takes_the_attempt_with_it() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    app.send(&tcp(50_000, SLOW, 1, 0, SYN));
    soon("asked", || services.opens.load(SeqCst) == 1).await;
    app.send(&tcp(50_000, SLOW, 2, 0, RST));
    soon("given up on", || services.abandoned.load(SeqCst) == 1).await;

    // The same port again is another attempt, with its own number.
    app.send(&tcp(50_000, SLOW, 1000, 0, SYN));
    let (flags, seq, ack) = read_tcp(&app.packet().await);
    assert_eq!((flags, ack), (SYN | ACK, 1001));
    assert_eq!(services.opens.load(SeqCst), 2);

    // It has gone by the time it is let in, too: its system says so.
    app.send(&tcp(50_000, SLOW, 1001, seq + 1, RST));
    soon("let go of", || services.dropped.load(SeqCst) == 1).await;
    app.quiet(Duration::from_secs(30)).await;
    // And the next one is let in, not given to what was left of it.
    let tcp = app.connected(ECHO).await;
    app.write(tcp, b"x").await;
}

#[tokio::test(start_paused = true)]
async fn a_reset_is_not_an_end() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let tcp = app.connected(ECHO).await;
    app.write(tcp, b"hello").await;
    app.socket(tcp).abort();
    app.until("the stream is let go of", |_| {
        (services.dropped.load(SeqCst) == 1).then_some(())
    })
    .await;
    assert_eq!(services.finished.load(SeqCst), 0);
}

/// With the application not reading, nobody reads the stream, and nobody would
/// hear from it that the connection has gone.
#[tokio::test(start_paused = true)]
async fn losing_the_server_resets_a_connection_even_one_that_is_stuck() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let stuck = app.connected(POUR).await;
    let idle = app.connected(ECHO).await;
    app.until("full", |app| {
        let socket = app.socket(stuck);
        (socket.recv_queue() == socket.recv_capacity()).then_some(())
    })
    .await;
    services.lost.lock().unwrap().cancel();
    soon("both let go of", || services.dropped.load(SeqCst) == 2).await;
    app.reset(stuck).await;
    app.reset(idle).await;
}

/// The application has finished and waits for the rest, which will not come.
/// Neither will the chance to pass on what it sent last.
#[tokio::test(start_paused = true)]
async fn losing_the_server_ends_a_connection_that_is_half_over() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let tcp = app.connected(STUCK).await;
    app.write(tcp, &pattern(40_000)).await;
    app.socket(tcp).close();
    app.until("finished", |app| {
        (app.socket(tcp).state() == State::FinWait2).then_some(())
    })
    .await;
    services.lost.lock().unwrap().cancel();
    app.reset(tcp).await;
    assert_eq!(services.dropped.load(SeqCst), 1);
    assert_eq!(services.finished.load(SeqCst), 0);
    // And the tunnel is not kept busy by what is left of it.
    app.quiet(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn whoever_does_not_read_stops_whoever_writes() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let deaf = app.connected(POUR).await;
    let mut last = 0;
    app.until("no more", |_| {
        let poured = services.poured.load(SeqCst);
        (std::mem::replace(&mut last, poured) == poured && poured != 0).then_some(())
    })
    .await;
    // The application's buffer, the tunnel's and the stream's.
    assert!(last <= 32 * 1024 + 32 * 1024 + 17 * 1024, "{last}");
    assert_eq!(app.socket(deaf).state(), State::Established);

    // The other way.
    let stuck = app.connected(STUCK).await;
    let (mut wrote, mut before) = (0, usize::MAX);
    app.until("no more", |app| {
        wrote += app.socket(stuck).send_slice(&[1; 4096]).unwrap();
        (std::mem::replace(&mut before, wrote) == wrote).then_some(())
    })
    .await;
    assert!(wrote <= 32 * 1024 + 32 * 1024 + 17 * 1024, "{wrote}");

    // It carries on when there is room again.
    let mut read = 0;
    app.until("a million bytes", |app| {
        let socket = app.socket(deaf);
        while socket.can_recv() {
            read += socket.recv(|data| (data.len(), data.len())).unwrap();
        }
        (read > 1_000_000).then_some(())
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn there_are_only_so_many_connections() {
    let services = Services::default();
    let settings = Settings {
        tcp_connections: 3,
        ..small()
    };
    let (mut app, _shutdown, _) = tunnel(services.clone(), hosts(), settings);
    let open = app.connected(ECHO).await;
    app.connected(ECHO).await;
    // One held counts, too.
    app.send(&tcp(60_000, HANG, 1, 0, SYN));
    soon("asked", || services.opens.load(SeqCst) == 3).await;
    let over = app.connect(ECHO);
    app.reset(over).await;
    assert_eq!(services.opens.load(SeqCst), 3);
    // One that ends makes room.
    app.socket(open).close();
    app.read_to_end(open).await;
    app.connected(ECHO).await;
}

#[tokio::test(start_paused = true)]
async fn stopping_tells_the_applications() {
    let services = Services::default();
    let (mut app, shutdown, running) = tunnel(services.clone(), hosts(), small());
    let open = app.connected(ECHO).await;
    let held = app.connect(HANG);
    app.until("asked", |_| {
        (services.opens.load(SeqCst) == 2).then_some(())
    })
    .await;
    shutdown.cancel();
    running.await.unwrap().unwrap();
    app.reset(open).await;
    app.reset(held).await;
    assert_eq!(services.dropped.load(SeqCst), 1);
}

/// Whoever has the tunnel has stopped reading it, for good.
#[tokio::test(start_paused = true)]
async fn stopping_does_not_wait_for_a_tunnel_that_is_stuck() {
    let services = Services::default();
    let (mut app, shutdown, running) = tunnel(services.clone(), hosts(), small());
    app.connected(POUR).await;
    app.stuck.store(true, SeqCst);
    app.udp(5000, (HOST, ECHO), b"hello");
    tokio::time::sleep(Duration::from_secs(5)).await;
    shutdown.cancel();
    let stopped = tokio::time::timeout(Duration::from_secs(5), running).await;
    stopped.expect("it stopped").unwrap().unwrap();
    assert_eq!(services.dropped.load(SeqCst), 1);
}

/// What is known beforehand is no protection, and a port used again after a
/// restart would meet its own past.
#[tokio::test(start_paused = true)]
async fn sequence_numbers_are_not_the_same_every_time() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..5 {
        let (mut app, _shutdown) = start(&Services::default());
        app.send(&tcp(50_000, ECHO, 1, 0, SYN));
        seen.insert(read_tcp(&app.packet().await).1);
    }
    assert!(seen.len() > 1);
}

#[tokio::test(start_paused = true)]
async fn datagrams_go_to_the_service_and_back() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    // Two applications, and one of them twice.
    for (from, says) in [(5000, "one"), (5001, "two"), (5000, "three")] {
        app.udp(from, (HOST, ECHO), says.as_bytes());
        let (port, to, said) = read_udp(&app.packet().await);
        assert_eq!((port, to), (ECHO, from));
        assert_eq!(said, says.to_uppercase().as_bytes());
    }
    assert_eq!(services.conversations.load(SeqCst), 2);
    // One that went quiet is over, and the next datagram starts another.
    tokio::time::sleep(Duration::from_secs(61)).await;
    app.udp(5000, (HOST, ECHO), b"again");
    assert_eq!(read_udp(&app.packet().await).2, b"AGAIN");
    assert_eq!(services.conversations.load(SeqCst), 3);
}

/// A defect in what reaches a service costs one connection, or one datagram,
/// and not all that follow it from the same port.
#[tokio::test(start_paused = true)]
async fn a_panic_is_a_refusal_and_not_the_end() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let broken = app.connect(BROKEN);
    app.reset(broken).await;
    assert_eq!(services.opens.load(SeqCst), 1);
    for nth in 1..=3 {
        app.udp(5000, (HOST, BROKEN), b"hello");
        soon("another conversation", || {
            services.conversations.load(SeqCst) == nth
        })
        .await;
        app.quiet(Duration::from_millis(100)).await;
    }
    app.connected(ECHO).await;
}

/// A tunnel may drop a packet as any network may, and nothing else comes to
/// remind this end of it.
#[tokio::test(start_paused = true)]
async fn what_the_application_does_not_acknowledge_is_sent_again() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    app.send(&tcp(50_000, ECHO, 1, 0, SYN));
    let first = read_tcp(&app.packet().await);
    assert_eq!(first.0, SYN | ACK);
    let since = Instant::now();
    assert_eq!(read_tcp(&app.packet().await), first);
    assert!(since.elapsed() < Duration::from_secs(5));
    assert_eq!(services.opens.load(SeqCst), 1);
}

/// Only a SYN by itself asks for a connection.
#[tokio::test(start_paused = true)]
async fn what_belongs_to_no_connection_reaches_no_service() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    for flags in [ACK, SYN | ACK, FIN | ACK, FIN, 0] {
        app.send(&tcp(50_000, ECHO, 9, 7, flags));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    // The ones with something to acknowledge are told so.
    while let Some(packet) = app.packet_now() {
        assert_eq!(read_tcp(&packet).0 & RST, RST);
    }
    assert_eq!(services.opens.load(SeqCst), 0);
}

/// A resolver asks each question from a port of its own.
#[tokio::test(start_paused = true)]
async fn one_conversation_too_many_ends_the_quietest() {
    let services = Services::default();
    let settings = Settings {
        udp_sessions: 3,
        ..small()
    };
    let (mut app, _shutdown, _) = tunnel(services.clone(), hosts(), settings);
    let mut ask = async |from: u16| {
        app.udp(from, (HOST, ECHO), b"q");
        assert_eq!(read_udp(&app.packet().await), (ECHO, from, b"Q".to_vec()));
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    for from in 5000..5003 {
        ask(from).await;
    }
    // The first is not the quietest any more.
    ask(5000).await;
    for from in 6000..6100 {
        ask(from).await;
        ask(5000).await;
    }
    assert_eq!(services.conversations.load(SeqCst), 103);
}

#[tokio::test(start_paused = true)]
async fn what_is_sent_while_connecting_is_not_lost() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    for n in 0..10_u8 {
        app.udp(5000, (HOST, SLOW), &[b'a' + n]);
    }
    for n in 0..10_u8 {
        assert_eq!(read_udp(&app.packet().await).2, [b'A' + n]);
    }
    assert_eq!(services.conversations.load(SeqCst), 1);
}

/// Larger than a packet both ways: cut by the application's system, put
/// together here, and cut again for the way back.
#[tokio::test(start_paused = true)]
async fn a_large_datagram_crosses_in_pieces() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let sent = vec![b'x'; 5000];
    let whole = udp(ME, 5000, (HOST, ECHO), &sent);
    let datagram = &whole[20..];
    for (nth, piece) in datagram.chunks(1480).enumerate() {
        let mut packet = ip(ME, HOST, IpProtocol::Udp, piece);
        let mut header = Ipv4Packet::new_unchecked(&mut packet[..]);
        header.set_ident(77);
        header.clear_flags();
        header.set_frag_offset((nth * 1480) as u16);
        header.set_more_frags((nth + 1) * 1480 < datagram.len());
        header.fill_checksum();
        app.send(&packet);
    }
    let mut back = Vec::new();
    loop {
        let packet = app.packet().await;
        assert!(packet.len() <= 1500);
        let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
        assert_eq!(usize::from(ip.frag_offset()), back.len());
        back.extend_from_slice(ip.payload());
        if !ip.more_frags() {
            break;
        }
    }
    assert_eq!(back[8..], vec![b'X'; 5000]);
}

/// What an application hears as "connection refused", at once.
#[tokio::test(start_paused = true)]
async fn a_datagram_nobody_takes_is_answered_with_a_refusal() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    for (port, asked) in [(NOTHING, 0), (REFUSE, 1)] {
        let sent = udp(ME, 5000, (HOST, port), b"hello");
        app.send(&sent);
        let packet = app.packet().await;
        let ip = Ipv4Packet::new_checked(&packet[..]).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (HOST, ME));
        assert_eq!(ip.next_header(), IpProtocol::Icmp);
        assert_eq!(ip.payload()[..2], [3, 3], "port unreachable");
        assert_eq!(ip.payload()[8..], sent[..28], "which datagram it is about");
        assert_eq!(services.conversations.load(SeqCst), asked);
    }
}

#[tokio::test(start_paused = true)]
async fn names_are_answered_and_a_damaged_question_is_not() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let mut question = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    question.extend_from_slice(b"\x04home\x06isekai\x08internal\x00\x00\x01\x00\x01");
    app.udp(5000, (NAMES, 53), &question);
    let (from, to, answer) = read_udp(&app.packet().await);
    assert_eq!((from, to), (53, 5000));
    assert_eq!(answer[answer.len() - 4..], HOST.octets());

    app.udp(5000, (NAMES, 53), &question[..20]);
    app.quiet(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn a_ping_says_whether_the_server_is_connected() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    app.send(&ping());
    app.quiet(Duration::from_secs(5)).await;

    services.connected.store(true, SeqCst);
    app.send(&ping());
    assert_pong(&app.packet().await);
    // Damaged, and an answer rather than a question.
    let mut damaged = ping();
    *damaged.last_mut().unwrap() ^= 1;
    app.send(&damaged);
    let mut answer = ping()[20..].to_vec();
    answer[0] = 0;
    Icmpv4Packet::new_unchecked(&mut answer[..]).fill_checksum();
    app.send(&ip(ME, HOST, IpProtocol::Icmp, &answer));
    app.quiet(Duration::from_secs(5)).await;
    assert_eq!(services.opens.load(SeqCst), 0);
}

/// Were this machine to pass on what others send it, it would end here.
#[tokio::test(start_paused = true)]
async fn only_the_tunnels_own_packets_are_taken() {
    let services = Services::default();
    let (mut app, _shutdown) = start(&services);
    let other = "192.168.1.5".parse().unwrap();
    let elsewhere = "198.19.84.10".parse().unwrap();
    app.send(&udp(other, 5000, (HOST, ECHO), b"hello"));
    app.send(&udp(ME, 5000, (elsewhere, ECHO), b"hello"));
    app.send(&udp(
        ME,
        5000,
        ("198.19.83.255".parse().unwrap(), ECHO),
        b"hello",
    ));
    let mut syn = tcp(50_000, ECHO, 1, 0, SYN);
    syn[12..16].copy_from_slice(&[192, 168, 1, 5]);
    Ipv4Packet::new_unchecked(&mut syn[..]).fill_checksum();
    app.send(&syn);
    app.quiet(Duration::from_secs(5)).await;
    assert_eq!(services.opens.load(SeqCst), 0);
    assert_eq!(services.conversations.load(SeqCst), 0);
}

/// Packets that were sound and then were not, in every order: nothing they say
/// stops the tunnel.
#[tokio::test(start_paused = true)]
async fn no_packet_stops_the_tunnel() {
    let services = Services::default();
    let (mut app, _shutdown, running) = tunnel(services.clone(), hosts(), small());
    let large = udp(ME, 5000, (HOST, ECHO), &[b'x'; 1400]);
    let seeds = [
        tcp(50_000, ECHO, 1, 0, SYN),
        tcp(50_000, ECHO, 2, 1, ACK),
        tcp(50_000, ECHO, 2, 1, ACK | 1),
        tcp(50_000, SLOW, 9, 0, RST),
        udp(ME, 5000, (HOST, ECHO), b"hello"),
        udp(
            ME,
            5000,
            (NAMES, 53),
            b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04home\0\0\x01\0\x01",
        ),
        large,
        ip(ME, HOST, IpProtocol::Icmp, &[8, 0, 0, 0, 0, 1, 0, 1]),
    ];
    // Any generator will do, as long as it is the same one next time.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    for round in 0..200_000 {
        let mut packet = seeds[random(seeds.len())].clone();
        for _ in 0..random(4) {
            let at = random(packet.len());
            packet[at] = random(256) as u8;
        }
        if random(4) == 0 {
            packet.truncate(random(packet.len() + 1));
        }
        // Most of what is behind a checksum is never seen without a good one.
        if random(4) != 0 && packet.len() >= 20 {
            let len = packet.len() as u16;
            let mut header = Ipv4Packet::new_unchecked(&mut packet[..]);
            if random(4) != 0 {
                header.set_version(4);
                header.set_header_len(20);
                header.set_total_len(len);
                header.set_src_addr(ME);
                header.set_dst_addr([HOST, NAMES][random(2)]);
            }
            if usize::from(header.header_len()) <= usize::from(len) {
                header.fill_checksum();
            }
        }
        app.send(&packet);
        if round % 64 == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(!running.is_finished(), "round {round}");
        }
    }
    tokio::time::sleep(Duration::from_secs(120)).await;
    while app.packet_now().is_some() {}
    let tcp = app.connected(ECHO).await;
    app.write(tcp, b"still here").await;
    app.socket(tcp).close();
    assert_eq!(app.read_to_end(tcp).await, b"still herebye");
}
