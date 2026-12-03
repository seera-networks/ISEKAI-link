//! Every `rust` block in `README.md`, pasted **verbatim** into a function that
//! compiles it.
//!
//! **Nothing here runs.** The wrappers are never called and reach no network;
//! what is under test is that the page's code still builds, which is the one
//! thing a README cannot do for itself. The first draft had five errors its
//! author had read over -- `&str` for a `&Path` twice, a
//! `..Default::default()` on a struct with no `Default`, an `AcceptPolicy`
//! variant that does not exist, and a `match` missing the arm a
//! `#[non_exhaustive]` enum requires.
//!
//! **And the blocks are checked to be the page's own**, by
//! [`every_block_on_the_page_is_compiled_here`]. A first version of this file
//! merely held code *like* the page's, and review found two places where they
//! had already drifted -- which is the failure this guard exists for, because
//! the page claims the opposite.
//!
//! Changing a block means changing it in both places; the test says so when it
//! is one.
#![allow(dead_code, unused_variables, unused_imports)]

use std::path::Path;
use std::time::Duration;

use isekai_sdk::{
    quic, CancellationToken, InitiatorSession, ListenerSession, P2pConfig, Sdk, SdkError,
};

type Failed = Box<dyn std::error::Error + Send + Sync>;

/// README: `signing_in`
async fn signing_in() -> Result<Sdk, Failed> {
    use std::path::Path;

    use isekai_sdk::{
        Auth0Config, Auth0TokenSource, Credential, P2pConfig, RefreshingAuth0Token, Sdk,
    };

    // `portal-client --login --organization org_…` writes this file once.
    let tokens = RefreshingAuth0Token::load(Path::new("auth0-tokens.json"))?;
    let source = RefreshingAuth0Token::new(
        Auth0Config::default(),
        tokens,
        Some("auth0-tokens.json".into()), // write refreshes back
    );

    let sdk = Sdk::open(P2pConfig {
        identity_url: "https://identity.isekai.tools:9443".to_owned(),
        proxy_url: "https://link.isekai.tools:6443".to_owned(),
        identity_http3: false,
        credential: Credential::auth0(
            Auth0TokenSource::auth0_token(source.as_ref()).await?,
            Some(source.clone()),
            true, // register this Endpoint if it is new
        ),
        protocol: "isekai-portal-v1".to_owned(),
        device_name: Some("my-app".to_owned()),
        key: isekai_sdk::load_or_generate_key(Path::new("endpoint-key.pem"))?,
        token_ttl: None,
        // Everything this account is entitled to. A narrowing is for when a stolen
        // token should not open the rest of a person's access.
        narrowing: Default::default(),
    });
    Ok(sdk)
}

/// README: `serving`
async fn serving(sdk: &Sdk) -> Result<(), Failed> {
    use tokio::sync::broadcast;

    use isekai_sdk::{listener, AcceptPolicy, CancellationToken, SignalingEvent};

    // Whatever serves your traffic, bound locally. The relay delivers here.
    let serving = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let session = sdk.listen(serving.local_addr()?).session().await?;
    println!(
        "endpoint {} listener {}",
        session.endpoint_id, session.listener_id
    );

    // `run` is the driver: it polls for waiting peers, binds their relay legs,
    // backs off, and renews the leases. Do not assemble those by hand -- the
    // renewal is the only thing keeping a served peer's lease from lapsing.
    let (_commands, command_rx) = tokio::sync::mpsc::channel(1);
    let (events, mut watching) = broadcast::channel(64);
    let shutdown = CancellationToken::new();
    let driving = tokio::spawn(listener::run(
        session,
        command_rx,
        AcceptPolicy::Auto,
        events,
        shutdown.clone(),
    ));

    loop {
        match watching.recv().await {
            Ok(SignalingEvent::Bound { connection_id, .. }) => {
                println!("a peer is through: {connection_id}")
            }
            Ok(_) => {}
            // The receiver stays usable after this: say how big the gap was and
            // carry on. `while let Ok(..)` would leave the loop here and stop
            // noticing peers while `run` kept serving them.
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                println!("({missed} events went by)")
            }
            // `run` stopped without being asked -- an unreachable control plane
            // outliving its own limit, say. It has already said why through an
            // event; what is left is not to exit as though this were clean.
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
    Ok(())
}

/// README: `connecting`
async fn connecting(sdk: &Sdk) -> Result<(), Failed> {
    // One row per listener *registration*, across every protocol -- and a server
    // killed without withdrawing leaves its old row listed until the lease
    // expires. So filter by protocol and take the newest row per Endpoint.
    let reachable = sdk.listeners().reachable().await?;
    let mut candidates: Vec<_> = reachable
        .iter()
        .filter(|l| l.protocol == "isekai-portal-v1")
        .collect();
    candidates.sort_by(|a, b| b.expires_at.cmp(&a.expires_at));
    let listener = candidates.first().expect("something to connect to");

    let session = sdk.connect(&listener.listener_id).session().await?;
    println!("local address {}", session.local_addr()); // send your traffic here
    Ok(())
}

/// README: `pairing`
async fn pairing(sdk: &Sdk, session: ListenerSession, pasted: String) -> Result<(), Failed> {
    // On the listener, before `run` takes the session:
    let code = session.show_pairing_code(None).await?;
    println!("pairing code: {} (until {})", code.code, code.expires_at);

    // On the initiator — one door for every kind of secret a person can paste:
    match sdk.redeem(&pasted, Some("my-app")).await? {
        isekai_sdk::Redeemed::Paired(grant) => {
            println!("paired with {}", grant.owner_endpoint)
        }
        isekai_sdk::Redeemed::Ticket(ticket) => { /* listeners are named in it */ }
        isekai_sdk::Redeemed::ProvisioningKey(_) => { /* this one enrols a device */ }
        _ => {} // the enum is `#[non_exhaustive]`
    }
    Ok(())
}

/// README: `reading_failures`
async fn reading_failures(sdk: &Sdk) {
    use isekai_sdk::Outcome;

    match sdk.listeners().reachable().await {
        Ok(listeners) => { /* … */ }
        Err(e) => match e.outcome() {
            Outcome::Busy { after, .. } => { /* come back, after `after` if given */ }
            Outcome::Reauthenticate { .. } => { /* get another credential */ }
            Outcome::Refused { explain } => eprintln!("not allowed: {explain}"),
            other => eprintln!("{other}"),
        },
    }
}

/// README: `leaving`
async fn leaving(sdk: &Sdk, session: InitiatorSession) -> Result<(), Failed> {
    let patience = Duration::from_secs(2);

    // 1. the session -- or cancel the listener's token and await its driver.
    session.close().await;
    // 2. the handle's control-plane tunnel. It is a MASQUE connection on the same
    //    registration, so nothing below can close while it is alive.
    sdk.close(patience).await;
    // 3. the registration. `false` means handles are still live, it did *not*
    //    close, and the process must not then return from `main` normally.
    if !isekai_sdk::shutdown(patience).await {
        std::process::exit(0);
    }
    Ok(())
}

/// README: `beyond_the_relay`
async fn beyond_the_relay(
    sdk: &Sdk,
    listener_id: &str,
    shutdown: CancellationToken,
) -> Result<(), Failed> {
    use isekai_sdk::quic::{self, require_something_to_check, AttestedPeer};

    const MY_ALPN: &str = "my-app-v1";

    let reg = quic::registration()?;
    let session = sdk
        .connect(listener_id)
        .registration(reg.clone())
        .session()
        .await?;

    // **Resolved before the dial.** A connection has to be configured for a direct
    // path before it starts, so the candidate cannot wait until after the
    // handshake.
    let candidates = session
        .wait_for_observed(Duration::from_secs(3), &shutdown)
        .await;

    // `peer_hostname()` is a **name**, used only to validate the certificate, and
    // it resolves to loopback; the port is the **local** relay bridge's, not the
    // peer's. `None` is a proxy with relay certificates off, and then there is
    // nothing to validate against.
    let (host, verify) = match session.peer_hostname() {
        Some(host) => (host, true),
        None => ("127.0.0.1".to_owned(), false),
    };
    let pin = AttestedPeer::from_connection(&session.connection()).ok();
    // **Refuse to dial with nothing to check.** `quic::connect` installs a
    // certificate check only when there is a name to validate or a key to pin --
    // with neither it dials happily, and any listener that reaches the relay bridge
    // is taken for the peer. This is the guard that says no.
    require_something_to_check(verify, pin.is_some())?;

    let peer = quic::connect(
        MY_ALPN,
        Some(reg),
        &host,
        session.local_addr().port(),
        quic::ConnectOptions {
            verify,
            pin,
            candidates: candidates.clone(),
        },
        &shutdown,
    )
    .await?;
    let conn = peer.connection().clone();

    // **This end's address moves** -- a renewed lease, a different network. Without
    // re-offering, the session drops to the relay at the first such change and
    // stays there.
    if !candidates.is_empty() {
        quic::reoffer(
            conn.clone(),
            session.observed_address(),
            &candidates,
            shutdown.clone(),
        );
    }

    tokio::spawn(quic::keep_on_the_best_path(
        conn,
        shutdown.clone(),
        session.relay_leg(),
        quic::PathReports::default(),
        None, // no datagrams of our own to size against
    ));
    Ok(())
}

/// **The blocks above are the page's, character for character.**
///
/// Compared line by line with each line trimmed, because the page puts them at
/// the left margin and a function body indents them -- and because a Windows
/// checkout has CRLF, which is how the first version of this test failed: it
/// looked for the literal `` ```rust\n ``, found no fences at all, and counted
/// zero blocks. The count below is what turned that into a failure instead of a
/// test that passes by checking nothing.
///
/// Everything else -- a renamed variable, a dropped `?`, a comment edited in
/// one place -- fails here, which is what lets the page say its code is under
/// test.
#[test]
fn every_block_on_the_page_is_compiled_here() {
    let here = flatten(include_str!("readme_snippets.rs"));

    let mut blocks = 0;
    let mut collecting: Option<Vec<&str>> = None;
    for line in include_str!("../README.md").lines() {
        let fence = line.trim();
        match (&mut collecting, fence) {
            (None, "```rust") => collecting = Some(Vec::new()),
            (Some(block), "```") => {
                let block = flatten(&block.join("\n"));
                assert!(
                    here.contains(&block),
                    "this block is on the page and not in this file:\n{block}",
                );
                blocks += 1;
                collecting = None;
            }
            (Some(block), _) => block.push(line),
            (None, _) => {}
        }
    }
    assert!(collecting.is_none(), "an unterminated rust block");
    assert_eq!(blocks, 7, "a block was added or removed on the page");
}

/// Every line trimmed, so a block reads the same at the left margin as it does
/// inside a function, on a checkout with either line ending.
fn flatten(text: &str) -> String {
    text.lines().map(str::trim).collect::<Vec<_>>().join("\n")
}
