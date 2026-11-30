//! An echo server reachable through Isekai Link, on `isekai-sdk` alone.
//!
//! ```text
//!   echo-client                              echo-server (this process)
//!     stdin ──→ UDP to local_addr()                UDP from the relay leg
//!                      │                                     ↑
//!                      └────── the relay carries it ─────────┘
//!                                                    delivered to --forward-to,
//!                                                    which is the socket below
//! ```
//!
//! **The echo is a plain UDP socket**, and that is the shape of the seam: what
//! `Sdk::listen` takes is an address to *deliver to*, so whatever already
//! speaks UDP there is the service. A real deployment points it at something
//! that was already running; this process brings its own so there is something
//! to answer.
//!
//! ## Running it
//!
//! ```sh
//! # once, to sign in (portal-client writes the token store this reads)
//! portal-client --login --organization org_…
//!
//! cargo run -p isekai-examples --bin echo-server -- \
//!     --auth0-tokens portal-client-auth0.json --key echo-server.pem --register --pair
//! ```
//!
//! It prints its listener id and a pairing code. Give both to `echo-client`.
//!
//! **Why the client needs the id by hand.** A paired client knows the
//! *Endpoint* it was let in to -- that is what a `Grant` names -- but
//! `Sdk::connect` wants a *listener*, and the facade has no route that lists
//! the listeners an Endpoint may reach (`GET /v1/peer/listeners` exists on
//! `ProxyClient` and is not re-exported). So the id travels the way a camera
//! app's list travels: out of band, in front of a person.

use std::time::Duration;

use isekai_examples::{sign_in, Common, Failed, MAX_LINE};
use isekai_sdk::{AcceptPolicy, Sdk, SignalingEvent, SignalingState};

/// How often to ask the control plane whether anybody is waiting.
///
/// **A poll, because that is what the surface is.**
/// `ListenerSession::poll_signaling` is one pass by design -- binding needs
/// `&mut self`, and a loop inside it would take the session away from a caller
/// that has other things to do with it. Two seconds is a person's patience
/// when they have just run the client, not a tuned number.
const POLL_EVERY: Duration = Duration::from_secs(2);

/// How often to renew the leases of the peers this listener is serving.
///
/// **Not optional, and not something the facade does.** A served peer's leg is
/// leased, and `isekai_p2p::listener::run` -- the driver `camera-core` uses --
/// calls `renew_connections` on this interval because it is "the only thing
/// keeping a served peer's lease from lapsing". That driver is *not*
/// re-exported by `isekai-sdk`, so an application on the facade has to run
/// this itself; the first draft of this example did not, which is exactly the
/// mistake the missing driver invites (§3.23).
const RENEW_EVERY: Duration = Duration::from_secs(60);

/// Serve an echo over Isekai Link.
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
    #[argh(option, default = "std::path::PathBuf::from(\"echo-server.pem\")")]
    key: std::path::PathBuf,
    /// register the Endpoint before issuing a token (first run with a new key)
    #[argh(switch)]
    register: bool,
    /// show a pairing code, for a client that has not been let in yet
    #[argh(switch)]
    pair: bool,
    /// how long the pairing code lasts, in seconds
    #[argh(option)]
    code_ttl: Option<u64>,
}

#[tokio::main]
async fn main() -> Result<(), Failed> {
    let args: Args = argh::from_env();
    let common = Common {
        proxy_url: args.proxy_url,
        identity_url: args.identity_url,
        auth0_tokens: args.auth0_tokens,
        key: args.key,
        register: args.register,
    };

    // **Bound before the listener is stood up.** `listen` is told where the
    // relay will deliver, and the first peer can bind its leg immediately
    // after -- so a socket that does not exist yet is datagrams dropped on
    // the floor with nothing to say why.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let forward_to = echo.local_addr()?;
    tokio::spawn(echo_forever(echo));

    let sdk = Sdk::open(sign_in(&common, "echo-server").await?);
    let mut session = sdk.listen(forward_to).session().await?;
    println!("endpoint:  {}", session.endpoint_id);
    println!("listener:  {}", session.listener_id);
    println!("echoing on {forward_to} (local, behind the relay)");

    if args.pair {
        // **Shown once, and it replaces the last one.** There is only ever one
        // code per Endpoint and protocol -- the owner is showing it on one
        // screen -- so a second run of this invalidates the code the first run
        // printed, and the value is not re-fetchable afterwards.
        let code = session.show_pairing_code(args.code_ttl).await?;
        println!("pairing code: {} (until {})", code.code, code.expires_at);
    }
    println!();
    println!("now run:");
    println!(
        "  cargo run -p isekai-examples --bin echo-client -- \\\n    \
         --auth0-tokens … --key echo-client.pem --register \\\n    \
         --listener {}{}",
        session.listener_id,
        if args.pair {
            " --pair <the code above>"
        } else {
            ""
        },
    );

    // **The state is the caller's**, because the control plane cannot answer
    // "did I already bind this one": binding is a data-plane act and leaves
    // the connection in `relay` either way. Without it every pass would
    // rebind the same peer and tear down the leg it had just built.
    let mut state = SignalingState::default();
    let mut polling = tokio::time::interval(POLL_EVERY);
    let mut renewing = tokio::time::interval(RENEW_EVERY);
    loop {
        tokio::select! {
            _ = polling.tick() => match session
                .poll_signaling(&mut state, AcceptPolicy::AutoNotify)
                .await
            {
                Ok(events) => events.iter().for_each(report),
                // `{e:#}` because this one *is* an `anyhow::Error`, whose
                // alternate form is the cause chain. (On the facade's own typed
                // errors it would be a no-op.)
                Err(e) => eprintln!("could not ask who is waiting: {e:#}"),
            },
            _ = renewing.tick() => session
                .renew_connections(&state)
                .await
                .iter()
                .for_each(report),
            // **Withdrawn rather than left to lapse.** A listener nobody
            // closed "keeps appearing in every paired peer's list of what it
            // can reach -- as something that looks connectable and is not",
            // for as long as its TTL. Two or three Ctrl-C runs of this
            // example would otherwise leave that many dead ids behind.
            _ = tokio::signal::ctrl_c() => {
                println!();
                println!("withdrawing {}", session.listener_id);
                session.close().await;
                return Ok(());
            }
        }
    }
}

/// Answer every datagram with itself.
///
/// **One peer going away must not end this.** Linux delivers asynchronous
/// ICMP errors on unconnected UDP sockets too (`udp(7)`): when a peer's leg
/// closes, the answer to its last datagram draws a port-unreachable, and the
/// *next* `recv_from` returns `ECONNREFUSED` for it. Returning on that -- as
/// the first draft did -- stopped the echo for every peer, permanently, while
/// the loop above went on reporting new ones as connected.
async fn echo_forever(socket: tokio::net::UdpSocket) {
    let mut buf = vec![0u8; MAX_LINE];
    // A bound, because "ignore every error" is how a broken socket becomes a
    // hot loop. Reset by anything that works.
    let mut failures = 0u32;
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((len, via)) => {
                failures = 0;
                if len == buf.len() {
                    eprintln!("a datagram filled the buffer; it may have been truncated");
                }
                let said = String::from_utf8_lossy(&buf[..len]);
                println!("echo ← {said}");
                // **`via`, not the client's address.** What arrives here comes
                // out of the tunnel on a loopback socket the forward bound;
                // the sender's own address never reaches this far. Answering
                // `via` is what sends it back through the same leg.
                if let Err(e) = socket.send_to(&buf[..len], via).await {
                    eprintln!("could not answer {via}: {e}");
                }
            }
            Err(e) => {
                failures += 1;
                eprintln!("the echo socket reported {e} ({failures} in a row)");
                if failures >= GIVE_UP_AFTER {
                    eprintln!("the echo socket is not recovering; stopping");
                    return;
                }
            }
        }
    }
}

/// How many consecutive socket failures mean the socket itself is gone.
const GIVE_UP_AFTER: u32 = 16;

fn report(event: &SignalingEvent) {
    match event {
        SignalingEvent::Bound { peer_endpoint, .. } => println!("{peer_endpoint} connected"),
        SignalingEvent::Unbound { connection_id } => println!("{connection_id} disconnected"),
        SignalingEvent::Waiting { peer_endpoint, .. } => println!("{peer_endpoint} is waiting"),
        SignalingEvent::AtCapacity { peer_endpoint, .. } => {
            println!("{peer_endpoint} has to wait: this listener is full")
        }
        SignalingEvent::BindFailed { error, .. } => println!("could not connect a peer: {error}"),
        SignalingEvent::RenewFailed { error, .. } => println!("a leg's lease is lapsing: {error}"),
        SignalingEvent::Truncated => println!("more peers are waiting than the proxy will list"),
        other => println!("{other:?}"),
    }
}
