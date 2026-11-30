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
//! It prints its listener id and a pairing code. The client needs the code
//! once; it finds the listener for itself with `sdk.listeners().reachable()`.
//!
//! **The loop is `isekai_sdk::listener::run`, not one written here.** The
//! first version of this example polled for waiting peers and bound them, and
//! never renewed their leases -- which `run`'s own documentation calls "the
//! only thing keeping a served peer's lease from lapsing". The facade offered
//! the parts and not the assembly, so the assembly got written wrong; it
//! offers `run` now, and this is what using it looks like.

use isekai_examples::{leave, say_why, sign_in, Common, Failed, MAX_LINE};
use isekai_sdk::{AcceptPolicy, CancellationToken, Sdk, SignalingEvent};

/// How many events to hold while this program is printing the last one.
///
/// The driver broadcasts; a receiver that falls behind is told how many it
/// missed rather than silently losing them, which is the `Lagged` arm below.
const EVENT_BACKLOG: usize = 64;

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

    // **Bound before the listener is stood up.** `listen` is told where the
    // relay will deliver, and the first peer can bind its leg immediately
    // after -- so a socket that does not exist yet is datagrams dropped on
    // the floor with nothing to say why.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let forward_to = echo.local_addr()?;
    tokio::spawn(echo_forever(echo));

    let sdk = Sdk::open(sign_in(&common, "echo-server").await?);
    let session = sdk.listen(forward_to).session().await?;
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
    // **No `--listener`**, which is the point of `listeners().reachable()`:
    // the client asks what it may connect to and takes the only answer. The
    // id is printed above for a person who wants to check it, not because
    // the client has to be told.
    println!(
        "  cargo run -p isekai-examples --bin echo-client -- \\\n    \
         --auth0-tokens … --key echo-client.pem --register{}",
        if args.pair {
            " \\\n    --pair <the code above>"
        } else {
            ""
        },
    );

    // **The driver, taking the session by value.** `bind` needs it mutably and
    // nothing else may hold it, which is why everything that would act on a
    // running listener goes through a command instead. Nothing here sends one
    // -- but the sender is **held, not dropped**: `run`'s command arm is
    // `None => break`, so letting it go ends the driver on its next pass,
    // which withdraws the listener and exits the program seconds after it
    // printed the pairing code. The underscore is to silence the warning, not
    // an invitation to delete the binding. (Its type is inferred from the
    // `run` call below, which is why `ListenerCommand` is not named here.)
    let (_commands, cmd_rx) = tokio::sync::mpsc::channel(1);
    let (events, mut reports) = tokio::sync::broadcast::channel(EVENT_BACKLOG);
    // Nameable because the facade re-exports it (§3.23): a token that only
    // `await`s needs no import, but one that is *held* -- as this is, by two
    // tasks -- has to have a name.
    let shutdown = CancellationToken::new();
    let driving = tokio::spawn(isekai_sdk::listener::run(
        session,
        cmd_rx,
        AcceptPolicy::AutoNotify,
        events,
        shutdown.clone(),
    ));

    // **One future for the signal, polled across every pass.** Building
    // `ctrl_c()` inside the loop registers a fresh receiver each time, and
    // tokio's own documentation is clear that a signal sent before a receiver
    // exists is not delivered to it -- so a Ctrl-C landing between two passes
    // would be swallowed, and swallowed silently, because the first call has
    // already replaced the default terminate action.
    let interrupted = tokio::signal::ctrl_c();
    tokio::pin!(interrupted);

    let stopped = loop {
        tokio::select! {
            report_in = reports.recv() => match report_in {
                Ok(event) => report(&event),
                // Said rather than dropped: a gap in the log is worse than a
                // line saying how big it was.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                    println!("({missed} events went by while this was printing)")
                }
                // **The driver stopped without being asked** -- an unreachable
                // control plane outliving `UNREACHABLE_AFTER`, say. It has
                // already said why through an event; what is left is not to
                // exit as though this were a clean shutdown.
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break Stopped::Itself,
            },
            // **Withdrawn rather than left to lapse.** `run` closes the
            // session on its way out, and a listener nobody closed "keeps
            // appearing in every paired peer's list of what it can reach -- as
            // something that looks connectable and is not" until its TTL.
            _ = &mut interrupted => {
                println!();
                println!("withdrawing the listener");
                shutdown.cancel();
                break Stopped::AsAsked;
            }
        }
    };

    // Awaited, because the withdrawal happens in there -- and the result is
    // read, because a panic inside the driver would otherwise be an exit of 0.
    driving
        .await
        .map_err(|e| format!("the listener's driver did not finish: {e}"))?;
    match stopped {
        Stopped::AsAsked => Ok(()),
        Stopped::Itself => {
            Err("the listener's driver stopped on its own; see the events above".into())
        }
    }
}

/// Why the loop above ended, which is the difference between an exit of 0 and
/// one a supervisor should restart.
enum Stopped {
    /// Ctrl-C.
    AsAsked,
    /// The driver gave up.
    Itself,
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
