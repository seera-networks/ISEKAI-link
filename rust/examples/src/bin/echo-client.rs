//! The other end: read lines from standard input, send each to the echo server
//! through Isekai Link, print what comes back. On `isekai-sdk` alone.
//!
//! ```text
//!   stdin ──→ this process ──→ UDP to session.local_addr()
//!                                      │
//!                              the relay carries it
//!                                      ↓
//!                              echo-server's --forward-to
//! ```
//!
//! **`local_addr()` is the whole seam.** The facade stops at a session (D17 =
//! A): what it hands back is a local UDP address, and traffic sent there
//! reaches the peer. There is no framing, no stream and no reliability in it --
//! which is why this example is an echo and not a file transfer. A datagram
//! can be dropped, and the only thing below that notices is the deadline on
//! the read.
//!
//! ## Running it
//!
//! ```sh
//! portal-client --login --organization org_…   # once
//!
//! cargo run -p isekai-examples --bin echo-client -- \
//!     --auth0-tokens portal-client-auth0.json --key echo-client.pem --register \
//!     --pair ABCD-1234
//! ```
//!
//! `--pair` is needed once: it redeems the code the server printed and leaves a
//! standing Grant. After that nothing else is needed -- **not even
//! `--listener`**: `sdk.listeners().reachable()` answers what this Endpoint may
//! connect to, and the newest answer is taken, which is the one the last run of
//! the server registered. Pass `--listener` to insist on another.
//!
//! ```sh
//! $ echo hello | cargo run -p isekai-examples --bin echo-client -- …
//! hello
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use isekai_examples::{leave, sign_in, Common, Failed, MAX_LINE};
use isekai_sdk::{InitiatorSession, Redeemed, Sdk};
use tokio::io::AsyncBufReadExt as _;
use tokio::net::UdpSocket;

/// How long to wait for an echo before saying so and reading the next line.
///
/// **A deadline, because UDP has no retransmit.** Nothing between here and the
/// server will send a lost datagram again, so a reply that never arrives has
/// to end the wait rather than the session: the next line may well get
/// through. A real protocol over this seam brings its own reliability -- QUIC,
/// in the apps this stack was built for.
const REPLY_WITHIN: Duration = Duration::from_secs(5);

/// Echo lines off a peer over Isekai Link.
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
    #[argh(option, default = "std::path::PathBuf::from(\"echo-client.pem\")")]
    key: std::path::PathBuf,
    /// register the Endpoint before issuing a token (first run with a new key)
    #[argh(switch)]
    register: bool,
    /// the listener to reach (`pl_…`). Omitted, the newest reachable one
    #[argh(option)]
    listener: Option<String>,
    /// a pairing code from the server, to be let in (needed once)
    #[argh(option)]
    pair: Option<String>,
}

/// **Leaves through `leave`, and never returns normally.** Returning from
/// `main` drops the runtime and with it msquic's registration, whose close
/// blocks on any outstanding handle and aborts the process -- which is what
/// Ctrl-C on this program did until it was given this shape. `isekai_examples::leave`
/// has the whole of it.
#[tokio::main]
async fn main() -> ! {
    let code = match run().await {
        Ok(()) => 0,
        Err(e) => {
            // Printed here, because `_exit` skips the report `main` would have
            // made by returning the error.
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
    let sdk = Sdk::open(sign_in(&common, "echo-client").await?);

    // **Once, because what it leaves is standing.** Redeeming a code produces a
    // Grant, and the Grant is what every later run connects on -- which is why
    // this is a flag rather than something the program does every time. (The
    // code itself is minted per Endpoint and protocol, and issuing a new one
    // invalidates the last; whether a redemption also consumes it is the
    // proxy's business and not something this example relies on.)
    if let Some(code) = &args.pair {
        match sdk.redeem(code, Some("echo-client")).await? {
            Redeemed::Paired(grant) => {
                println!("paired: {} lets this Endpoint in", grant.owner_endpoint)
            }
            // `redeem` is one door for three kinds of secret, and the other two
            // answer something this program cannot use.
            other => return Err(format!("that is not a pairing code: {other:?}").into()),
        }
    }

    let listener = match args.listener {
        Some(id) => id,
        None => the_newest_reachable(&sdk).await?,
    };
    let session = sdk.connect(&listener).session().await?;
    println!(
        "connected: {} (connection {})",
        session.local_addr(),
        session.connection_id(),
    );
    println!("type a line; blank input ends it");

    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let outcome = echo_lines(&session, &socket).await;

    // **Closed on the way out of every path**, which is why the loop above is
    // a function and its failure is held here. `Drop` cancels the session, but
    // only `close` waits for the proxy to be told -- and a connection nobody
    // reported closed holds a relay edge until its lease lapses. The likeliest
    // way this loop ends badly is the leg going away, which is exactly when
    // leaving the edge behind costs something.
    session.close().await;
    outcome
}

/// Ask what this Endpoint may reach, and take the newest of the answers.
///
/// **A `Grant` does not name a listener.** It names the *Endpoint* it lets
/// this one reach (`owner_endpoint`), and `connect` wants a listener id -- so
/// pairing alone does not say where to connect. This is the route that does
/// (spec §8.10), and for one revision the facade did not offer it: the
/// surface was derived from `portal-client`, which takes `--listener` on its
/// command line, so the question never came up.
///
/// **Several on one Endpoint is the ordinary case, not an error.** A listener
/// is registered once and never refreshed (`create_peer_listener` is called
/// at `ListenerSession::create` and nowhere else), and a session that goes
/// away without closing leaves its registration behind until it expires -- so
/// every server that was killed, crashed or slept leaves one, and they are
/// indistinguishable by name. This refused to choose for one revision, which
/// meant a person who had ever interrupted the server could not run the client
/// at all.
///
/// So the newest is taken: with no `--ttl` anywhere in these examples every
/// registration gets the proxy's default, which makes the **latest
/// `expires_at` the most recently created** -- the one the last run of the
/// server made. `--listener` is how to say otherwise, and the list is printed
/// either way so that a wrong guess is visible rather than mysterious.
async fn the_newest_reachable(sdk: &Sdk) -> Result<String, Failed> {
    let reachable = sdk.listeners().reachable().await?;
    // **Not a failure of authorization.** The grants this Endpoint holds point
    // at Endpoints that have nothing listening at the moment -- start the
    // server and ask again, rather than pairing again.
    if reachable.is_empty() {
        return Err("nothing is reachable yet. Is echo-server running?".into());
    }
    // Lexicographic, which is ordering by time for this field: one source,
    // one format, RFC 3339 in UTC. A tie is two registrations of the same
    // second, where either answer is as good as the other.
    let newest = reachable
        .iter()
        .max_by_key(|listener| listener.expires_at.as_str())
        .expect("not empty");
    if reachable.len() > 1 {
        println!("{} listeners are reachable:", reachable.len());
        for listener in &reachable {
            println!(
                "  {} {}  on {}  (until {})",
                if listener.listener_id == newest.listener_id {
                    "→"
                } else {
                    " "
                },
                listener.listener_id,
                listener.owner_endpoint,
                listener.expires_at,
            );
        }
        println!("taking the newest; --listener overrides, and the rest lapse on their own");
    } else {
        println!(
            "reaching {} on {} (the only one reachable)",
            newest.listener_id, newest.owner_endpoint,
        );
    }
    Ok(newest.listener_id.clone())
}

/// Send each line and print the answer, until stdin ends.
async fn echo_lines(session: &InitiatorSession, socket: &UdpSocket) -> Result<(), Failed> {
    // The session can end under this loop -- a revoked Grant, a relay leg that
    // could not be replaced -- and then no echo will ever arrive again. The
    // token says so; waiting on it beside the read is the difference between
    // "this line was lost" and "stop asking".
    //
    // **Awaited here, and nameable now.** `ended()` answers a
    // `CancellationToken`, which the facade re-exports -- so a caller that
    // holds one (a reconnect loop watching a session, say) can give it a type.
    // This only awaits it, which never needed the name; `echo-server` is the
    // half that holds one.
    let ended = session.ended();

    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    let mut buf = vec![0u8; MAX_LINE];
    while let Some(line) = lines.next_line().await? {
        if line.is_empty() {
            break;
        }
        if line.len() > MAX_LINE {
            eprintln!(
                "that line is {} bytes; {MAX_LINE} is the most one datagram carries here",
                line.len()
            );
            continue;
        }

        // **Asked again for every line, because the leg moves.** A relay that
        // restarts is replaced by a leg at a *new* loopback address
        // (`InitiatorSession::relay_leg`'s own documentation says a holder of
        // the old one is "pointing a path at a closed socket"), and nothing
        // under a raw datagram migrates for us. Connecting the socket once, as
        // this first did, is the mistake that reads as "every line is lost"
        // for the rest of the run.
        let through = session.local_addr();
        // Anything already queued answers a line that has already given up,
        // and reading it now would answer *this* line with it -- one lost
        // datagram would put the echo permanently off by one.
        drain(socket, &mut buf);

        if let Err(e) = socket.send_to(line.as_bytes(), through).await {
            eprintln!("could not send to {through}: {e}");
            continue;
        }
        tokio::select! {
            _ = ended.cancelled() => {
                eprintln!("the session ended; nothing will answer");
                break;
            }
            reply = tokio::time::timeout(REPLY_WITHIN, answer(socket, &mut buf, through)) => {
                match reply {
                    Ok(Ok(said)) => println!("{said}"),
                    Ok(Err(e)) => eprintln!("could not read the echo: {e}"),
                    Err(_) => eprintln!("no echo within {REPLY_WITHIN:?}; a datagram was lost"),
                }
            }
        }
    }
    Ok(())
}

/// Read until something arrives from the leg this line went out on.
///
/// **A datagram from anywhere else is not this answer.** The socket is
/// deliberately not `connect`ed -- the address it sends to changes when the leg
/// moves -- so the filtering the kernel would have done is here, and a
/// straggler from a leg that has been replaced is dropped rather than printed.
async fn answer(socket: &UdpSocket, buf: &mut [u8], from: SocketAddr) -> std::io::Result<String> {
    loop {
        let (len, via) = socket.recv_from(buf).await?;
        if via != from {
            eprintln!("ignoring a datagram from {via}, which is not the leg this went out on");
            continue;
        }
        if len == buf.len() {
            eprintln!("the answer filled the buffer; it may have been truncated");
        }
        return Ok(String::from_utf8_lossy(&buf[..len]).into_owned());
    }
}

/// Throw away whatever is already waiting.
fn drain(socket: &UdpSocket, buf: &mut [u8]) {
    // `try_recv_from` is the non-blocking read: it answers `WouldBlock` when
    // there is nothing left, which is the only way to ask "is the queue empty"
    // without waiting for it not to be.
    while let Ok((len, via)) = socket.try_recv_from(buf) {
        eprintln!("dropping {len} late bytes from {via}");
    }
}
