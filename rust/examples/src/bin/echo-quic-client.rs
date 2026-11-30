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
//! ## What this needed from below the facade
//!
//! Of those four, the facade offers one and a half: `Connecting::registration`
//! takes the registration, and the session reports the observed address. The
//! rest — making a registration, the QUIC itself, `direct_path`'s two halves
//! and the mover — is reached below it. `docs/p2p_sdk_design.md` §3.25 lists
//! what a facade-only version would need.

use std::sync::Arc;
use std::time::Duration;

use isekai_examples::{leave, newest_per_endpoint, sign_in, Common, Failed, MAX_LINE, PROTOCOL};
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
        observed(&session, &shutdown).await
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
    tokio::spawn(say_the_route(routes_rx, rtt_rx));

    println!("type a line; blank input ends it");
    let outcome = echo_lines(&conn).await;

    // Said before the session goes, because closing is what stops the relay
    // edge being held -- see the UDP client.
    shutdown.cancel();
    session.close().await;
    outcome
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
async fn say_the_route(
    mut routes: tokio::sync::watch::Receiver<PathSnapshot>,
    rtt: tokio::sync::watch::Receiver<Option<Duration>>,
) {
    while routes.changed().await.is_ok() {
        let snapshot = routes.borrow_and_update().clone();
        let where_to = match snapshot.carrying {
            // `None` is the relay carrying -- not "no route". A relay that has
            // gone is `relay: None` as well, which is the one worth saying.
            None if snapshot.relay.is_none() => "no route".to_owned(),
            None => "relay".to_owned(),
            Some((_, remote)) => format!("direct ({remote})"),
        };
        match *rtt.borrow() {
            Some(round) => println!("route: {where_to} -- {} ms", round.as_millis()),
            None => println!("route: {where_to}"),
        }
    }
}

/// Send each line on one bidirectional stream and print what comes back.
async fn echo_lines(conn: &msquic_async::Connection) -> Result<(), Failed> {
    // **One stream for the session, not one per line.** A stream is ordered and
    // retransmitted, so the answers come back in the order the lines went --
    // which is what makes this version simpler than the datagram one, where a
    // late reply had to be drained lest it answer the next line.
    let mut stream = conn
        .open_outbound_stream(msquic_async::StreamType::Bidirectional, false)
        .await?;

    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut buf = vec![0u8; MAX_LINE];
    while let Some(line) = lines.next_line().await? {
        if line.is_empty() {
            break;
        }
        if line.len() >= MAX_LINE {
            eprintln!(
                "that line is {} bytes; {MAX_LINE} is what the buffer here holds",
                line.len(),
            );
            continue;
        }
        // The newline goes with it, so the far side can echo whatever it reads
        // without knowing where a line ends.
        stream.write_all(format!("{line}\n").as_bytes()).await?;
        match tokio::time::timeout(REPLY_WITHIN, stream.read(&mut buf)).await {
            // **Zero means the peer finished the stream**, which is the
            // session being over rather than a quiet moment.
            Ok(Ok(0)) => {
                eprintln!("the peer closed the stream");
                break;
            }
            Ok(Ok(len)) => print!("{}", String::from_utf8_lossy(&buf[..len])),
            Ok(Err(e)) => {
                eprintln!("could not read the echo: {e}");
                break;
            }
            Err(_) => eprintln!("no echo within {REPLY_WITHIN:?}"),
        }
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
    }
    Ok(())
}
