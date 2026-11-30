//! Every code block in `README.md`, so the page cannot rot in silence.
//!
//! **Nothing here runs.** The functions are never called and reach no network;
//! what is being tested is that they still *compile*, which is the one thing a
//! README cannot do for itself. The first draft of that page had five errors in
//! its snippets -- `&str` where a `&Path` was wanted, twice; a
//! `..Default::default()` on a struct that deliberately has no `Default`; an
//! `AcceptPolicy` variant that does not exist; and a `match` missing the arm a
//! `#[non_exhaustive]` enum requires -- and all five were found by compiling
//! them rather than by reading them.
//!
//! Keep this in step with the page: if a block changes there, change it here.
#![allow(dead_code)]

use std::path::Path;
use std::time::Duration;

use isekai_sdk::{
    listener, quic, AcceptPolicy, Auth0Config, Auth0TokenSource, CancellationToken, Credential,
    Outcome, P2pConfig, Redeemed, RefreshingAuth0Token, Sdk, SignalingEvent,
};

type Failed = Box<dyn std::error::Error + Send + Sync>;

/// "Signing in"
async fn signing_in() -> Result<Sdk, Failed> {
    let tokens = RefreshingAuth0Token::load(Path::new("auth0-tokens.json"))?;
    let source = RefreshingAuth0Token::new(
        Auth0Config::default(),
        tokens,
        Some("auth0-tokens.json".into()),
    );

    Ok(Sdk::open(P2pConfig {
        identity_url: "https://identity.example".to_owned(),
        proxy_url: "https://proxy.example".to_owned(),
        identity_http3: false,
        credential: Credential::auth0(
            Auth0TokenSource::auth0_token(source.as_ref()).await?,
            Some(source.clone()),
            true,
        ),
        protocol: "isekai-portal-v1".to_owned(),
        device_name: Some("my-app".to_owned()),
        key: isekai_sdk::load_or_generate_key(Path::new("endpoint-key.pem"))?,
        token_ttl: None,
        narrowing: Default::default(),
    }))
}

/// "Serving: stand a listener up and drive it", and the pairing code beside it
async fn serving(sdk: &Sdk) -> Result<(), Failed> {
    let serving = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let session = sdk.listen(serving.local_addr()?).session().await?;
    println!(
        "endpoint {} listener {}",
        session.endpoint_id, session.listener_id
    );

    let code = session.show_pairing_code(None).await?;
    println!("pairing code: {} (until {})", code.code, code.expires_at);

    let (_commands, command_rx) = tokio::sync::mpsc::channel(1);
    let (events, mut watching) = tokio::sync::broadcast::channel(64);
    let shutdown = CancellationToken::new();
    let _driving = tokio::spawn(listener::run(
        session,
        command_rx,
        AcceptPolicy::Auto,
        events,
        shutdown.clone(),
    ));

    while let Ok(event) = watching.recv().await {
        if let SignalingEvent::Bound { connection_id, .. } = event {
            println!("a peer is through: {connection_id}");
        }
    }
    Ok(())
}

/// "Connecting", and "Leaving"
async fn connecting(sdk: &Sdk, pasted: &str) -> Result<(), Failed> {
    match sdk.redeem(pasted, Some("my-app")).await? {
        Redeemed::Paired(grant) => println!("paired with {}", grant.owner_endpoint),
        Redeemed::Ticket(_ticket) => {}
        Redeemed::ProvisioningKey(_) => {}
        _ => {}
    }

    let reachable = sdk.listeners().reachable().await?;
    let listener = reachable.first().expect("something to connect to");
    let session = sdk.connect(&listener.listener_id).session().await?;
    println!("local address {}", session.local_addr());

    session.close().await;
    isekai_sdk::drain(Duration::from_secs(2)).await;
    Ok(())
}

/// "Reading failures"
async fn reading_failures(sdk: &Sdk) {
    match sdk.listeners().reachable().await {
        Ok(_listeners) => {}
        Err(e) => match e.outcome() {
            Outcome::Busy { after: _, .. } => {}
            Outcome::Reauthenticate { .. } => {}
            Outcome::Refused { explain } => eprintln!("not allowed: {explain}"),
            other => eprintln!("{other}"),
        },
    }
}

/// "Beyond the relay"
async fn beyond_the_relay(
    sdk: &Sdk,
    listener_id: &str,
    host: &str,
    port: u16,
    verify: bool,
) -> Result<(), Failed> {
    const MY_ALPN: &str = "my-app-v1";
    let shutdown = CancellationToken::new();

    let reg = quic::registration()?;
    let session = sdk
        .connect(listener_id)
        .registration(reg.clone())
        .session()
        .await?;
    let candidates = session
        .wait_for_observed(Duration::from_secs(3), &shutdown)
        .await;
    let peer = quic::connect(
        MY_ALPN,
        Some(reg),
        host,
        port,
        quic::ConnectOptions {
            verify,
            pin: None,
            candidates,
        },
        &shutdown,
    )
    .await?;
    tokio::spawn(quic::keep_on_the_best_path(
        peer.connection().clone(),
        shutdown.clone(),
        session.relay_leg(),
        quic::PathReports::default(),
        None,
    ));
    Ok(())
}

/// Compiling this file is the test; this is here so `cargo test` reports it.
#[test]
fn the_readme_still_compiles() {}
