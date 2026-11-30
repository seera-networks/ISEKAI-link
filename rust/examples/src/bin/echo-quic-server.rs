//! The echo server again, over **QUIC**, and arranged so the traffic can leave
//! the relay.
//!
//! ```text
//!   echo-quic-client                       echo-quic-server (this process)
//!     QUIC stream ──┐                         ┌── QUIC listener on --forward-to
//!                   │                         │
//!             the relay leg ─────────────────── (first)
//!                   └──── a direct path ──────┘ (once one validates)
//! ```
//!
//! **What makes a direct path possible is on this side too.** The client offers
//! a candidate; this end advertises where its own relay leg is bound. One half
//! alone is a session that stays relayed with nothing in either log to say why
//! (`isekai_p2p::direct_path`). So both are here, and this is the half that is
//! easy to leave out.
//!
//! **One registration for the listener and the leg.** msquic looks bindings up
//! per registration, so a leg on one and the accepted connections on another
//! can never share a binding -- `set_share_binding` finds nothing, the
//! candidate never validates, and the direct path silently does not happen.
//! `portal_core::transport::bind` makes the registration; the facade's
//! `Listening::registration` is where the leg is told to use it.
//!
//! ## Running it
//!
//! ```sh
//! portal-client --login --organization org_…   # once
//!
//! cargo run -p isekai-examples --bin echo-quic-server -- \
//!     --auth0-tokens portal-client-auth0.json --key echo-quic-server.pem --register --pair
//! ```
//!
//! ## What this needed from below the facade
//!
//! The UDP pair next door is `isekai-sdk` and nothing else. This one is not,
//! and the four extra dependencies are the finding rather than an accident --
//! `docs/p2p_sdk_design.md` §3.25 lists what a facade-only version would need.

use std::net::SocketAddr;

use isekai_examples::{leave, say_why, sign_in, Common, Failed, DRAIN_WITHIN, MAX_LINE};
use isekai_p2p::direct_path::{self, RelayLegs};
use isekai_sdk::{AcceptPolicy, CancellationToken, Sdk, SignalingEvent};
use msquic_async::Connection;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// How many events to hold while this program is printing the last one.
const EVENT_BACKLOG: usize = 64;

/// Serve a QUIC echo over Isekai Link, direct path and all.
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
    #[argh(option, default = "std::path::PathBuf::from(\"echo-quic-server.pem\")")]
    key: std::path::PathBuf,
    /// where this device's relay-certificate key lives, generated on first use
    #[argh(
        option,
        default = "std::path::PathBuf::from(\"echo-quic-server-cert.pem\")"
    )]
    cert_key: std::path::PathBuf,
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

/// **Leaves through `leave`** -- see the UDP server for why returning from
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
    let cfg = sign_in(&common, "echo-quic-server").await?;

    // **The certificate the client validates, when the proxy issues them.**
    // The key stays here and a request goes out; `None` back means this proxy
    // has relay certificates off, and then the listener presents a development
    // certificate and the client dials without validating -- which the client
    // refuses to do unless `ISEKAI_INSECURE_SKIP_VERIFY` says so, because
    // neither side checking anything means any listener reaching the bridge
    // would be taken for this one.
    //
    // **This costs an Identity round trip the facade would rather not spend.**
    // `Listening::session` mints its own token on purpose (a listener's
    // renewal starts by sleeping, so a cached token with a minute left would
    // have it answering `401` for minutes), and the token needed here is a
    // second one. `portal-core`'s `serve` issues one and uses it for both,
    // which the facade deliberately does not offer.
    let token = isekai_p2p::issue_endpoint_token(&cfg).await?.endpoint_token;
    let proxy = isekai_p2p::proxy_client(&cfg, &token)?;
    let cert_key = isekai_p2p::endpoint_cert::load_or_generate_cert_key(&args.cert_key)?;
    let cert = isekai_p2p::endpoint_cert::issue(&proxy, &cfg.key, &cert_key).await?;
    if cert.is_none() {
        eprintln!("this proxy issues no relay certificate; a development one is presented");
    }

    // The QUIC listener the relay delivers to, and the registration its
    // accepted connections and the relay leg both have to be on.
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
    let (reg, listener, quic_addr) = portal_core::transport::bind(None, bind, cert.as_ref())?;

    let sdk = Sdk::open(cfg);
    let session = sdk
        .listen(quic_addr)
        .registration(reg.clone())
        .session()
        .await?;
    println!("endpoint:  {}", session.endpoint_id);
    println!("listener:  {}", session.listener_id);
    println!("echoing QUIC on {quic_addr} (local, behind the relay)");

    if args.pair {
        let code = session.show_pairing_code(args.code_ttl).await?;
        println!("pairing code: {} (until {})", code.code, code.expires_at);
    }
    println!();
    println!("now run:");
    println!(
        "  cargo run -p isekai-examples --bin echo-quic-client -- \\\n    \
         --auth0-tokens … --key echo-quic-client.pem --register{}",
        if args.pair {
            " \\\n    --pair <the code above>"
        } else {
            ""
        },
    );

    // **Taken before the driver consumes the session**, and `PerConnection`
    // rather than `Single`: a server can be serving several peers, each on a
    // leg of its own, and handing a connection another peer's binding
    // advertises a path it cannot reach.
    let legs = RelayLegs::PerConnection(session.legs());

    let shutdown = CancellationToken::new();
    let accepting = tokio::spawn(accept_echoes(listener, legs, shutdown.clone()));

    let (_commands, cmd_rx) = tokio::sync::mpsc::channel(1);
    let (events, mut reports) = tokio::sync::broadcast::channel(EVENT_BACKLOG);
    let driving = tokio::spawn(isekai_sdk::listener::run(
        session,
        cmd_rx,
        AcceptPolicy::AutoNotify,
        events,
        shutdown.clone(),
    ));

    let interrupted = tokio::signal::ctrl_c();
    tokio::pin!(interrupted);
    let mut asked = false;
    loop {
        tokio::select! {
            report_in = reports.recv() => match report_in {
                Ok(event) => report(&event),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                    println!("({missed} events went by while this was printing)")
                }
                // **Cancelled on the way out, not just broken out of.** The
                // accept loop holds the `Listener`, and a registration drained
                // with that still open does not go idle -- which is the hang
                // the drain below exists to avoid.
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    shutdown.cancel();
                    break;
                }
            },
            _ = &mut interrupted => {
                println!();
                println!("withdrawing the listener");
                asked = true;
                shutdown.cancel();
                break;
            }
        }
    }
    driving
        .await
        .map_err(|e| format!("the listener's driver did not finish: {e}"))?;

    // **Drained and then forgotten, which is the documented answer and not a
    // leak by accident.** `portal_core::transport::bind` made a registration of
    // its own -- not the process-wide one `isekai_sdk::drain` handles -- and the
    // accept loop's `Listener` and every accepted connection are tracked
    // handles on it. Dropping the last `Arc` while one is live runs
    // `RegistrationClose`, which blocks uninterruptibly with no message, so
    // `leave` below would never be reached. `ServerHandle::close` is where this
    // is written up: "this is where Ctrl+C hung, and the fix is not to close
    // it".
    //
    // Cancelled first, then the accept task awaited so the `Listener` is really
    // gone, then the drain, then `forget` -- one leaked registration in a
    // process that is about to stop existing, rather than a process that stops
    // here and says nothing.
    shutdown.cancel();
    let _ = tokio::time::timeout(DRAIN_WITHIN, accepting).await;
    if !isekai_p2p::peer::drain_registration(&reg, DRAIN_WITHIN).await {
        eprintln!("msquic still had live handles after {DRAIN_WITHIN:?}");
    }
    std::mem::forget(reg);

    if asked {
        Ok(())
    } else {
        Err("the listener's driver stopped on its own; see the events above".into())
    }
}

/// Take QUIC connections off the listener and echo on each of their streams.
async fn accept_echoes(
    listener: msquic_async::Listener,
    legs: RelayLegs,
    shutdown: CancellationToken,
) {
    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => return,
            accepted = listener.accept() => accepted,
        };
        let conn = match accepted {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!("no longer accepting QUIC connections: {e}");
                return;
            }
        };
        println!("a peer connected over QUIC");
        // **A child token, so the advertisement ends with the connection.**
        // `advertise` holds a `Connection` clone for as long as its token is
        // live; given the accept loop's own it would outlive every peer it
        // ever served.
        let serving = shutdown.child_token();
        // **This is the half a server forgets.** The client's candidate says
        // where *it* can be reached; until this end says where its leg is
        // bound, the peer has no address to probe towards.
        direct_path::advertise(conn.clone(), legs.clone(), serving.clone());
        tokio::spawn(async move {
            let _ended = serving.clone().drop_guard();
            if let Err(e) = echo_streams(conn, serving).await {
                eprintln!("a peer's connection ended: {e}");
            }
        });
    }
}

/// Echo every line on every stream this peer opens.
async fn echo_streams(conn: Connection, shutdown: CancellationToken) -> Result<(), Failed> {
    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = conn.accept_inbound_stream() => accepted,
        };
        let mut stream = match accepted {
            Ok(stream) => stream,
            // The connection ending is how this loop is meant to finish.
            Err(e) => {
                println!("the peer's connection closed: {e}");
                return Ok(());
            }
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_LINE];
            loop {
                match stream.read(&mut buf).await {
                    // **Zero is the peer finishing the stream**, not an idle
                    // moment: a QUIC stream says when it is done, which is the
                    // difference from the datagram pair next door.
                    Ok(0) => return,
                    Ok(len) => {
                        print!("echo ← {}", String::from_utf8_lossy(&buf[..len]));
                        use std::io::Write as _;
                        let _ = std::io::stdout().flush();
                        if let Err(e) = stream.write_all(&buf[..len]).await {
                            eprintln!("could not answer: {e}");
                            return;
                        }
                    }
                    Err(e) => {
                        eprintln!("the stream failed: {e}");
                        return;
                    }
                }
            }
        });
    }
}

fn report(event: &SignalingEvent) {
    match event {
        SignalingEvent::Bound { peer_endpoint, .. } => println!("{peer_endpoint} has a relay leg"),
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
