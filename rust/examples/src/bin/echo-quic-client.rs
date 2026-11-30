//! The echo client again, over **QUIC**, and it says when the traffic stops
//! going through the relay.
//!
//! ```text
//!   stdin → QUIC stream ──┐
//!                         │   the relay leg          (first)
//!                         └── a direct path          (once one validates)
//!                                   ↓
//!                         echo-quic-server's listener
//! ```
//!
//! ```text
//! $ echo hello | cargo run -p isekai-examples --bin echo-quic-client -- …
//! reaching pl_… on ep:…
//! connected over QUIC through 127.0.0.1:41022
//! route: relay
//! hello
//! route: direct -- 11 ms          ← the point of the example
//! ```
//!
//! ## Three things have to happen for that last line
//!
//! 1. **A candidate** — where this end can be reached, which is the relay
//!    leg's own observed address. Configured *before* the dial, because a
//!    connection has to be set up for a direct path before it starts.
//! 2. **One registration** for the leg and this QUIC connection. msquic looks
//!    bindings up per registration, so two registrations mean the candidate
//!    never validates and the direct path silently does not happen.
//! 3. **Something that moves the traffic** once a path validates:
//!    `portal_core::path::keep_on_the_best_path`, which also reports what it
//!    did — the `route:` lines above.
//!
//! The server has a fourth: it advertises where *its* leg is bound. One half
//! alone leaves the session relayed with nothing in either log to say why.
//!
//! ## Run the two ends on different hosts
//!
//! **Two ends behind one NAT stay on the relay, and the same machine is the
//! worst case of it.** Confirmed on hardware: one host, relay only; a separate
//! server, `route: direct` on the first try. The candidate each end offers is
//! the address the *relay* observes it at, which is only reachable from
//! outside the NAT -- and a NAT that does not hairpin, which is most of them,
//! drops a packet sent from inside to its own public address.
//!
//! Nothing here can fix that. `direct_path::add_candidates` already offers the
//! host address as a second candidate for exactly this case, and msquic does
//! not use it yet: both entries carry the same local address, and
//! `QuicConnProcessAddAddress` reads only the first under a `TODO` of its own.
//! The note there says the LAN case is not covered from this side today, which
//! is what a same-host run of this example demonstrates.
//!
//! ## What this needed from below the facade
//!
//! Of those four, the facade offers one and a half: `Connecting::registration`
//! takes the registration, and the session reports the observed address. The
//! rest — making a registration, the QUIC itself, `direct_path`'s two halves
//! and the mover — is reached below it. `docs/p2p_sdk_design.md` §3.25 lists
//! what a facade-only version would need.

use std::sync::Arc;
use std::time::Duration;

use isekai_examples::{
    leave, newest_per_endpoint, say_why, sign_in, Common, Failed, DRAIN_WITHIN, MAX_LINE, PROTOCOL,
};
use isekai_p2p::agent::ObservedAddresses;
use isekai_p2p::direct_path;
use isekai_p2p::peer::{require_something_to_check, AttestedPeer};
use isekai_sdk::{CancellationToken, InitiatorSession, Redeemed, Sdk};
use portal_core::path::{PathReports, PathSnapshot};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

/// How long to wait for the relay leg to report where it is reachable.
///
/// **A missing report costs a direct path, not the session.** Blocking on it
/// would be the wrong trade: the echo works over the relay either way, so this
/// gives up and carries on.
const OBSERVED_WITHIN: Duration = Duration::from_secs(3);

/// How long a session may stay on the relay before this says so.
///
/// Long enough for a probe to validate on a working network -- the spike's own
/// cases settle in a second or two -- and short enough that somebody watching
/// for `route: direct` is told rather than left waiting.
const PATIENCE: Duration = Duration::from_secs(20);

/// How long to wait for an echo before saying so and reading the next line.
///
/// Longer than the datagram version's needs to be -- a QUIC stream retransmits,
/// so a late answer is late rather than lost -- and still bounded, because a
/// peer that has gone away should not hold the prompt for ever.
const REPLY_WITHIN: Duration = Duration::from_secs(10);

/// Echo lines off a peer over QUIC, and report the route.
#[derive(argh::FromArgs)]
struct Args {
    #[argh(option, default = "String::from(\"https://link.isekai.tools:6443\")")]
    /// the control plane
    proxy_url: String,
    #[argh(
        option,
        default = "String::from(\"https://identity.isekai.tools:9443\")"
    )]
    /// where Endpoint Tokens come from
    identity_url: String,
    /// the Auth0 token store written by `portal-client --login`
    #[argh(option)]
    auth0_tokens: std::path::PathBuf,
    /// this Endpoint's signing key, generated on first use
    #[argh(option, default = "std::path::PathBuf::from(\"echo-quic-client.pem\")")]
    key: std::path::PathBuf,
    /// register the Endpoint before issuing a token (first run with a new key)
    #[argh(switch)]
    register: bool,
    /// the listener to reach (`pl_…`). Omitted, the newest per Endpoint
    #[argh(option)]
    listener: Option<String>,
    /// a pairing code from the server, to be let in (needed once)
    #[argh(option)]
    pair: Option<String>,
    /// stay on the relay: offer no candidate, so no direct path is probed
    #[argh(switch)]
    relay_only: bool,
}

/// **Leaves through `leave`** -- see the UDP client for why returning from
/// `main` aborts a process that has carried traffic.
#[tokio::main]
async fn main() -> ! {
    let code = match run().await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };
    leave(code).await
}

async fn run() -> Result<(), Failed> {
    // **First, so everything below can be asked why.** See `say_why`.
    say_why();
    let args: Args = argh::from_env();
    let common = Common {
        proxy_url: args.proxy_url,
        identity_url: args.identity_url,
        auth0_tokens: args.auth0_tokens,
        key: args.key,
        register: args.register,
    };
    let sdk = Sdk::open(sign_in(&common, "echo-quic-client").await?);

    if let Some(code) = &args.pair {
        match sdk.redeem(code, Some("echo-quic-client")).await? {
            Redeemed::Paired(grant) => {
                println!("paired: {} lets this Endpoint in", grant.owner_endpoint)
            }
            other => return Err(format!("that is not a pairing code: {other:?}").into()),
        }
    }

    let listener = match args.listener {
        Some(id) => id,
        None => {
            let reachable = sdk.listeners().reachable().await?;
            let chosen = newest_per_endpoint(&reachable, PROTOCOL)?;
            println!(
                "reaching {} on {}",
                chosen.listener_id, chosen.owner_endpoint
            );
            chosen.listener_id
        }
    };

    // **One registration, made here and given to both.** The relay leg goes on
    // it through the facade's `registration` setter, and the QUIC connection
    // below is dialled on the same one -- msquic looks bindings up per
    // registration, so this is what lets the direct path be opened from the
    // leg's own binding.
    let reg = Arc::new(msquic_async::Registration::new(
        &msquic_async::msquic::RegistrationConfig::default(),
    )?);

    let shutdown = CancellationToken::new();
    let session = sdk
        .connect(&listener)
        .registration(reg.clone())
        .session()
        .await?;

    // **Resolved before the dial.** A connection has to be configured for a
    // direct path before it starts, so the candidate cannot wait until after
    // the handshake -- which is also why `--relay-only` is a flag rather than
    // something that can be turned off later.
    let candidates = if args.relay_only {
        println!("staying on the relay: no candidate is offered, so no direct path is probed");
        ObservedAddresses::default()
    } else {
        let seen = observed(&session, &shutdown).await;
        // **Said when it works, not only when it does not.** The first version
        // printed a line for the empty answer and nothing for a good one, so a
        // session that stayed relayed gave no clue whether this half had done
        // its part.
        if seen.is_empty() {
            println!("no candidate to offer; this end cannot be punched to");
        } else {
            // **What the leg reports, which is not always what is offered.**
            // `direct_path::prepare` takes `one_per_ip` and then drops every
            // report not on an unconnected binding, so on a CLAT host this
            // prints an address nothing was offered for -- which is why the
            // mode is printed beside it rather than the word "offering" in
            // front of it.
            println!("the leg reports {}", describe(&seen));
        }
        seen
    };

    // A *name*, never an address: the per-Endpoint FQDN the peer's relay
    // certificate is issued for. `None` is a proxy with relay certificates
    // off, and then there is nothing to validate against.
    let (host, verify) = match session.video_host() {
        Some(host) => (host, true),
        None => ("127.0.0.1".to_owned(), false),
    };
    // What the peer signed about its own key, if anything. Absent is ordinary;
    // present means the handshake has to produce that key.
    let pin = AttestedPeer::from_connection(&session.connection()).ok();
    // **Refuses to dial with nothing to check**, unless the one dev opt-in
    // (`ISEKAI_INSECURE_SKIP_VERIFY`) says otherwise: neither a certificate
    // nor a pin means any listener reaching the relay bridge would be taken
    // for this peer.
    require_something_to_check(verify, pin.is_some())?;

    let peer = portal_core::transport::connect(
        Some(reg),
        &host,
        session.local_addr().port(),
        portal_core::transport::ConnectOptions {
            verify,
            pin,
            candidates: candidates.clone(),
        },
        &shutdown,
    )
    .await?;
    let conn = peer.connection().clone();
    println!(
        "connected over QUIC through 127.0.0.1:{}",
        session.local_addr().port(),
    );

    // **The address offered above is the one the leg had a moment ago**, and
    // this end's moves: a renewed lease, a different network. Without this the
    // session drops to the relay at the first such change and stays there.
    if !candidates.is_empty() {
        direct_path::reoffer(
            conn.clone(),
            session.observed_address(),
            &candidates,
            shutdown.clone(),
        );
    }

    // **The thing that actually moves the traffic**, and the thing that says
    // so: `PathReports` is how this loop reports the route and the round trip
    // of whatever is carrying them.
    let (routes, routes_rx) = tokio::sync::watch::channel(PathSnapshot::default());
    let (rtt, rtt_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(portal_core::path::keep_on_the_best_path(
        conn.clone(),
        shutdown.clone(),
        session.relay_leg(),
        PathReports {
            paths: Some(routes),
            rtt: Some(rtt),
        },
    ));
    tokio::spawn(say_the_route(routes_rx, rtt_rx, args.relay_only));

    println!("type a line; blank input ends it");
    let outcome = echo_lines(&conn).await;

    // **The order is `portal_core::session::Connected::close`'s, and every step
    // of it is load-bearing** -- this is the one place an example should copy
    // rather than reason out:
    //
    // 1. cancel, so the path loop and the route printer let their `Connection`
    //    clones go;
    // 2. `stop_replacing_the_leg` and *not* `close`, because closing retires
    //    the attachment at once and the drain below needs the leg where it is;
    // 3. drop this scope's own clone -- a handle held by a value still in scope
    //    is one the drain will wait for and never get;
    // 4. drain, which leaks the registration rather than blocking if a handle
    //    is still live;
    // 5. close the session **last**, which reports the connection closed and
    //    takes the leg down.
    //
    // `Connected::close` also records that step 4 cannot fully succeed today --
    // the leg's own QUIC is on this registration and does not release until
    // `retire`, which step 5 only reaches afterwards -- so a `false` here is
    // expected rather than alarming. That is portal's note to fix, not this
    // example's to work around.
    shutdown.cancel();
    session.stop_replacing_the_leg();
    drop(conn);
    if !peer.drain(DRAIN_WITHIN).await {
        eprintln!("msquic still had live handles after {DRAIN_WITHIN:?}");
    }
    session.close().await;
    outcome
}

/// Name what the leg reported, in the terms a direct path needs.
///
/// **The mode is the part worth printing.** `RelayOptions { unconnected: true }`
/// is a request, and the connector answers it with an ordinary connected socket
/// on a CLAT/464XLAT host, when nothing resolved could be bound, or when the
/// QMUX fallback took over. Such a report is a true NAT mapping and still
/// useless here -- `Binding::Unconnected` is the only mode a direct path can be
/// opened from -- so a run that shows `relay-only (Connected(ClatStub))` has its
/// answer, where the address alone would have looked perfectly healthy.
fn describe(seen: &ObservedAddresses) -> String {
    seen.iter()
        .map(|address| {
            let mode = if address.binding.is_unconnected() {
                String::new()
            } else {
                format!(" -- relay-only, no shared binding ({:?})", address.binding)
            };
            format!("{} (from {}){mode}", address.observed, address.local)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Wait briefly for the relay leg's observed address.
async fn observed(session: &InitiatorSession, shutdown: &CancellationToken) -> ObservedAddresses {
    let mut watch = session.observed_address();
    let held = watch.borrow_and_update().clone();
    if !held.is_empty() {
        return held;
    }
    let waited = tokio::time::timeout(OBSERVED_WITHIN, async {
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return ObservedAddresses::default(),
                changed = watch.changed() => {
                    if changed.is_err() {
                        return ObservedAddresses::default();
                    }
                    let seen = watch.borrow_and_update().clone();
                    if !seen.is_empty() {
                        return seen;
                    }
                }
            }
        }
    })
    .await;
    match waited {
        Ok(seen) if !seen.is_empty() => seen,
        _ => {
            println!("the leg reported no address in {OBSERVED_WITHIN:?}; staying on the relay");
            ObservedAddresses::default()
        }
    }
}

/// Print the route whenever it changes, and the round trip with it.
///
/// **Two watches, because they move at different rates.** The route changes
/// when a path does; the round trip is sampled every few seconds, and printing
/// a line for each would bury the one that matters.
///
/// **And it says so when nothing changes.** A session that stays on the relay
/// is the interesting failure of this example, and the first version printed
/// `route: relay` once and then nothing at all -- which reads the same as a
/// program that has stopped. The reasons are in the log; this points at it,
/// once, after [`PATIENCE`] -- and not at all when `--relay-only` asked for
/// this outcome.
async fn say_the_route(
    mut routes: tokio::sync::watch::Receiver<PathSnapshot>,
    rtt: tokio::sync::watch::Receiver<Option<Duration>>,
    relay_only: bool,
) {
    // **One deadline, armed before the loop.** A `sleep` written in the
    // `select!` arm is a fresh timer on every iteration, so it measured the
    // time since the last route *change* rather than since the session began:
    // a path that validated at 18s and was not moved onto -- the exact state
    // this says something about -- rearmed it and pushed the line to 38s, where
    // it would still have claimed 20s. A connection whose paths churn faster
    // than that never reached it at all.
    let patience = tokio::time::sleep(PATIENCE);
    tokio::pin!(patience);
    // **Already said, under `--relay-only`.** That run offered no candidate on
    // purpose and printed so; telling it 20s later to suspect its NAT and move
    // the server to another host would be advice about a choice it made.
    let mut said = relay_only;
    loop {
        tokio::select! {
            changed = routes.changed() => {
                if changed.is_err() {
                    return;
                }
                let snapshot = routes.borrow_and_update().clone();
                let where_to = match snapshot.carrying {
                    // `None` is the relay carrying -- not "no route". A relay
                    // that has gone is `relay: None` as well, which is the one
                    // worth saying.
                    None if snapshot.relay.is_none() => "no route".to_owned(),
                    None => "relay".to_owned(),
                    Some((_, remote)) => {
                        said = true;
                        format!("direct ({remote})")
                    }
                };
                // **The validated paths, not only the carrying one.** A direct
                // path that formed and was not moved onto is the one state
                // `carrying` cannot show, and it is a different fault from no
                // direct path at all: one is the mover's, the other is a
                // candidate that was never offered or never answered.
                let waiting = match snapshot.direct.len() {
                    0 => String::new(),
                    n if snapshot.carrying.is_none() => {
                        format!(" ({n} direct validated, none carrying)")
                    }
                    n if n > 1 => format!(" ({} more direct validated)", n - 1),
                    _ => String::new(),
                };
                match *rtt.borrow() {
                    Some(round) => {
                        println!("route: {where_to}{waiting} -- {} ms", round.as_millis())
                    }
                    None => println!("route: {where_to}{waiting}"),
                }
            }
            _ = &mut patience, if !said => {
                println!(
                    "still on the relay after {PATIENCE:?}. If both ends are behind one NAT -- the same machine above all -- that is the reason, and it cannot be fixed from here; run the server on another host. Otherwise both halves have to take part, and the log says which one is missing: on this end above, on the server in its own output.",
                );
                // Said once: a line a second would be the noise this is for.
                said = true;
            }
        }
    }
}

/// Send each line on one bidirectional stream and print what comes back.
async fn echo_lines(conn: &msquic_async::Connection) -> Result<(), Failed> {
    // **One stream for the session, not one per line.** A stream is ordered and
    // retransmitted, so the answers come back in the order the lines went.
    let mut stream = conn
        .open_outbound_stream(msquic_async::StreamType::Bidirectional, false)
        .await?;

    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut buf = vec![0u8; MAX_LINE];
    // **What a stream does not have is frames.** Ordering means the bytes
    // arrive in order, not that one `read` is one line: a line longer than the
    // peer's MTU comes back in pieces, and taking the first piece as the answer
    // would print part of this line and hand the rest to the next one --
    // shifting every answer after it. So the bytes are held until a newline
    // turns up, which is the framing a line protocol has to bring itself.
    let mut pending: Vec<u8> = Vec::new();
    while let Some(line) = lines.next_line().await? {
        if line.is_empty() {
            break;
        }
        // The newline goes with it, so the far side can echo whatever it reads
        // without knowing where a line ends.
        stream.write_all(format!("{line}\n").as_bytes()).await?;
        match answer(&mut stream, &mut buf, &mut pending).await {
            Ok(Some(said)) => print!("{said}"),
            Ok(None) => {
                eprintln!("the peer closed the stream");
                break;
            }
            Err(e) => {
                eprintln!("could not read the echo: {e}");
                break;
            }
        }
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
    }
    Ok(())
}

/// Read until a whole line is in hand. `None` is the peer finishing the stream.
///
/// **On a deadline, and the deadline is per read.** A peer that has gone away
/// should not hold the prompt for ever; a peer that is slow should not be given
/// up on because an earlier line was.
async fn answer(
    stream: &mut msquic_async::Stream,
    buf: &mut [u8],
    pending: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    loop {
        if let Some(at) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=at).collect();
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
        let read = tokio::time::timeout(REPLY_WITHIN, stream.read(buf)).await;
        match read {
            // Zero is the peer finishing the stream, which is the session being
            // over rather than a quiet moment.
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(len)) => pending.extend_from_slice(&buf[..len]),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("no echo within {REPLY_WITHIN:?}"),
                ))
            }
        }
    }
}
