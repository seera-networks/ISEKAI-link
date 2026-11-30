# isekai-sdk

One dependency for an application that wants two of its own devices to talk to
each other, wherever they are.

```toml
[dependencies]
isekai-sdk = { path = "../isekai-sdk" }   # or a git/registry reference
tokio = { version = "1", features = ["full"] }
```

`tokio` is yours either way — this crate brings no runtime of its own, and it is
the only Isekai Link crate you depend on. Everything below it (`isekai-p2p`,
`isekai-p2p-core`, the MASQUE transport, msquic) is reached through here.

## What it does, and where it stops

It gets you a **session**: a relayed path between two Endpoints that the control
plane has agreed may talk, with a local UDP address at each end.

```
  initiator                                      listener
  your app ──▶ 127.0.0.1:p ══ relay ══ 127.0.0.1:q ──▶ your app
               │                       │
               │                       └── you bind this and pass it to
               │                           `listen(..)`; the relay delivers here
               └── `session.local_addr()` tells you this one
```

What goes over it is yours. The SDK promises no protocol, no framing and no
request/response shape — if you want QUIC on top, open it yourself on the
address you were given. That is a deliberate line (`docs/p2p_sdk_design.md`
D17): the moment this crate picked a framing it would be wrong for the next
application.

## Signing in

An `Sdk` handle is a configuration plus a cached control-plane client. The
configuration names the two services, the credential, the protocol the two ends
agree on, and this device's signing key.

```rust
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
    identity_url: "https://identity.example".to_owned(),
    proxy_url: "https://proxy.example".to_owned(),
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
```

`P2pConfig` has no `Default`, on purpose: every field here is a decision, and
the shortest way to write it should not be the one that picks for you.

**Both ends must agree on `protocol`.** A token narrowed to one protocol reaches
no listener on another, so it has to be one the deployment is configured for.

## Serving: stand a listener up and drive it

```rust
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
```

**`commands` is held, not dropped.** It is unused above and rustc says so; the
tempting `let (_, command_rx)` drops the sender, `run`'s command arm is
`None => break`, and the listener withdraws itself seconds later. Bind it to
`_commands` if you have nothing to send yet.

`AcceptPolicy` is `Auto`, `AutoNotify` or `Manual` — whether a waiting peer is
bound for you, bound and announced, or left for you to decide about.

`run` takes the session **by value**, because binding needs it mutably and
nothing else may hold it. So anything you want from the session, ask for before
handing it over — or afterwards through `commands`, which is what it is for:
`ListenerCommand::{IssueCapability, ShowPairingCode, ListGrants, RevokeGrant,
Bind}`, each carrying a reply channel.

## Connecting

Two ways to find the other end. If the two Endpoints are already paired, list
what this one may reach:

```rust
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
```

More than one *Endpoint* left after that is a real ambiguity rather than a
detail to resolve: they are different devices, and only a person knows which
was meant. `newest_per_endpoint` in `rust/examples/src/lib.rs` has the whole
rule, including that message.

If they are not paired yet, the serving end shows a code and this end redeems
it:

```rust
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
```

An `Endpoint` ID is a public identifier; a pairing code and a ticket are
secrets. Nothing here logs them.

## Reading failures

Every call answers `Result<_, SdkError>`, and the arms say *where* it failed.
What to do about it is one call away:

```rust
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
```

`outcome()` is the one to branch on. The arms are cut by **what the caller can
do**, not by failure kind — several of the protocol's answers deliberately
collapse unknown, expired and revoked into one reply so that holding a
credential tells an attacker nothing, and a caller that branches on those has
rebuilt the oracle that uniformity exists to deny.

## Leaving

A process that has carried traffic cannot simply return from `main`: dropping
the msquic registration calls `RegistrationClose`, which blocks
uninterruptibly. Drain first.

```rust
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
```

`shutdown` drains and closes; `isekai_sdk::drain` drains and leaves the
registration open, which is what a process that carries on wants. `exit` is safe
here where returning is not: it runs no destructors, so nothing reaches
`RegistrationClose`. The examples use `_exit` to skip the `atexit` handlers as
well.

## Beyond the relay

A session is relayed. To let the traffic leave the relay for a direct path
between the two devices, the `quic` module holds the five pieces that takes —
one shared registration, the leg's observed addresses offered as candidates
*before* the dial, your QUIC, the offer kept current at both ends
(`quic::reoffer` here, `quic::advertise` on the listener), and the loop that
moves the traffic once a path validates.

```rust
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
```

**Both ends or neither**: the initiator offers a candidate and the listener
advertises where its leg is bound (`quic::advertise`). One half alone leaves the
session relayed with nothing in either log to say why.

Two devices behind the same NAT — the same machine above all — stay on the relay
whatever you do, because the only address either end advertises is the one the
relay observes, and most NATs do not hairpin. See
[#407](https://github.com/seera-networks/ISEKAI-link/issues/407).

## The snippets on this page compile

`tests/readme_snippets.rs` pastes every block above into a function that
compiles it, and **checks that what it compiled is this page's text** -- block
by block, character for character, indentation aside. So a signature that
changes breaks the test, and so does editing a block in only one of the two
places.

The code is `rustfmt`-clean, too, which falls out of the same arrangement: the
blocks are formatted as part of that file, and the page takes them back.

Both halves were learned the hard way. The first draft of this page had five
errors in its code that reading had not found: a `&str` where a `&Path` was
wanted, twice; a `..Default::default()` on a struct with no `Default`; an
`AcceptPolicy` variant that does not exist; and a `match` missing the arm a
`#[non_exhaustive]` enum requires. The first version of the test then held code
*like* the page's rather than the page's own, and had already drifted in two
places -- which is worse than no test, because the page claims otherwise.

## Working examples

`rust/examples` has four runnable programs, and they are the honest version of
this page:

| | |
| --- | --- |
| `echo-server` / `echo-client` | a UDP echo over a session — this crate and nothing else |
| `echo-quic-server` / `echo-quic-client` | the same over QUIC, moving onto a direct path and printing which route it is on |

```sh
cargo run -p isekai-examples --bin echo-server -- \
    --auth0-tokens auth0-tokens.json --key server.pem --register --pair
```

`--register` is needed the first time: `--key` generates an Endpoint key on the
spot, and without registering it the token issue fails.

Both pairs install a `tracing` subscriber, and that matters: this stack explains
itself through the log. A session that stays on the relay says why there.

## Rough edges

- Five items still answer `anyhow::Result` rather than this crate's own error
  type: `quic::{registration, bind, connect}` and
  `ListenerSession::{poll_signaling, subscribe}`. An application using them
  needs `anyhow` in its manifest. Everything else on the surface is typed
  (`docs/p2p_sdk_design.md` §3.28).
- No `1.0` is promised. The crate carries its own version precisely because the
  crates behind it do not promise semver, and the surface is not settled.
