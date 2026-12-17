# isekai-sdk

Two of your own devices, talking to each other wherever they are.

**Your application gets a local UDP address at each end and sends whatever it
likes over it.** Who may talk to whom is decided before the traffic starts —
pairing codes, tickets and grants you can revoke — by this crate and the
control plane behind it, not by code you have to write. The path starts out
relayed and moves onto a direct one between the two devices when one can be
made, over standard QUIC.

Rust, MIT, and one dependency: everything below this crate (`isekai-p2p`,
`isekai-p2p-core`, the MASQUE transport, msquic) is reached through it.

### Where it sits

| | what it gives you | what you still write |
| --- | --- | --- |
| **isekai-sdk** | authorization *and* the path: who may connect, then a local address at each end | your own protocol over UDP |
| `iroh`, `libp2p` | the path, addressed by key | who is allowed to connect, and the service that decides |
| Tailscale `tsnet` | an address on a private network your process joins | the network is the unit, not the pair of devices |
| `ngrok` and friends | a public ingress to one of your services | inbound only, and a third party terminates it |

Reach for something else if you want a public URL for a web service, or a mesh
for a fleet. Reach for this when two devices you own — a phone and a Jetson, a
laptop and a node behind a NAT — have to reach each other, and you want to be
able to say later that one of them no longer may.

## Install

```toml
[dependencies]
isekai-sdk = "0.2"
tokio = { version = "1", features = ["full"] }
```

`tokio` is yours either way: this crate brings no runtime of its own.

**Usage counters, in memory only.** The layers below count connections and
whether they went direct (the `stats` feature, on by default). Nothing in this
crate writes those counts anywhere or sends them. To leave the counting out of
your build altogether, turn the default off -- from `0.2.1`, the first version
with the switch:

```toml
isekai-sdk = { version = "0.2.1", default-features = false }
```

**The first build is slow, and that is msquic.** A dependency
(`seera-msquic`) builds MsQuic and its TLS library from vendored sources with
`cmake`, so you need, besides a Rust toolchain of **1.88 or newer**:

| | |
| --- | --- |
| Linux, macOS | a C/C++ toolchain, `cmake`, and `perl` — the last one because quictls is built from source |
| Windows | the "Desktop development with C++" workload of Visual Studio 2022 (TLS is schannel there, so no `perl`) |

Nothing else: the native build runs from the crate's own sources, and no
submodule or script of this repository is involved. Building *this repository*
is a longer list — [`docs/Build.md`](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/Build.md)
has it.

## Five minutes to an echo

The deployment is public and free while the trial runs, and signing in needs one
download rather than a checkout.

### 1. Sign in

`portal-client` ships as a binary on the
[Releases page](https://github.com/seera-networks/ISEKAI-link/releases) —
`portal-windows-latest.zip`, `portal-ubuntu-24.04.zip` (x86-64), `portal-ubuntu-22.04-arm.zip`
(arm64), `portal-macos-15.zip`.
Extract one and put its directory on your `PATH`. (Building it from this
repository works too; `docs/Build.md` has that path.)

```sh
mkdir -p ~/.config/ISEKAI-portal
portal-client --key ~/.config/ISEKAI-portal/portal-client.pem \
    --login --accept-privacy-policy
```

It prints a URL. Open it in a browser:

- **Enter Your Organization** → *Continue with personal account*. An
  organization id is for a tenant; without one your Endpoints are filed to you
  personally, which is what you want here.
- **Welcome** → sign in, or **Sign up** if this is your first time. Accounts are
  Auth0: an email address and password, a Google account or a GitHub account.

On a machine with no browser of its own — a Jetson or a server you reach over
SSH — add `--device-code`: it prints a short code and a URL instead, which you
open on any other device, your phone included, to confirm the code.

`--accept-privacy-policy` is recorded, so it is asked once rather than on every
run (and again if the policy changes); `--show-privacy-policy` prints it.

That leaves `portal-client-auth0.json` in that directory — **the token store
this crate reads**. `--login` writes only the token store. The `--key` file is
made the first time `portal-client` runs with it for anything else, which is
usually the next command: `portal-client --key … --whoami` makes the key if it
is not there yet, and prints the Endpoint ID that key belongs to.

### 2. Echo something

The example pair lives in this repository, so this step is the one that wants a
clone:

```sh
git clone --recurse-submodules https://github.com/seera-networks/ISEKAI-link.git
cd ISEKAI-link/rust

# One terminal: serve an echo, and print a pairing code.
cargo run -p isekai-examples --bin echo-server -- \
    --auth0-tokens ~/.config/ISEKAI-portal/portal-client-auth0.json \
    --key server.pem --register --pair

# Another: redeem the code and type at it.
cargo run -p isekai-examples --bin echo-client -- \
    --auth0-tokens ~/.config/ISEKAI-portal/portal-client-auth0.json \
    --key client.pem --register --pair <the code the server printed>
```

The Cargo workspace is `rust/`, not the top of the repository, hence the `cd`.
**The submodules are needed**: the workspace builds some forks (`msquic-async-rs`,
`tonic-h3`) from `submodules/`, and Cargo reads their manifests
before it builds anything. A clone made without
`--recurse-submodules` catches up with `git submodule update --init --recursive`.

**These examples follow `main`, which can be ahead of the `isekai-sdk` on
crates.io.** To copy them into a project of your own that depends on the
published crate, take them from the commit the release was made from.

Both ends default to the public deployment —
`https://identity.isekai.tools:9443` and `https://link.isekai.tools:6443` — so
there is nothing to configure. `--register` is needed the first time each key is
used, because `--key` generates a new Endpoint on the spot, and the two
Endpoints here are deliberately not the one `portal-client` made.

### 3. Or skip to your own program

Nothing above is a prerequisite for using the crate: with the token store from
step 1 in hand, `isekai-sdk = "0.2"` and the sections below are the whole of it.
Who may connect is managed at <https://dashboard.isekai.tools/>.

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
agree on, and this device's signing key. The two URLs below are the public
deployment, which is what every binary in this repository defaults to.

```rust
use std::path::Path;

use isekai_sdk::{Credential, P2pConfig, Sdk};

let sdk = Sdk::open(P2pConfig {
    identity_url: "https://identity.isekai.tools:9443".to_owned(),
    proxy_url: "https://link.isekai.tools:6443".to_owned(),
    identity_http3: false,
    // The file `portal-client --login` wrote. Loaded, kept refreshed, and
    // refreshes written back to it.
    credential: Credential::from_token_store(
        Path::new("portal-client-auth0.json"),
        true, // register this Endpoint if it is new
    )
    .await?,
    protocol: "isekai-portal-v1".to_owned(),
    device_name: Some("my-app".to_owned()),
    endpoint: isekai_sdk::load_or_generate_endpoint(Path::new("endpoint-key.pem"))?,
    token_ttl: None,
    // Everything this account is entitled to. A narrowing is for when a stolen
    // token should not open the rest of a person's access.
    narrowing: Default::default(),
});
```

`P2pConfig` has no `Default`, on purpose: every field here is a decision, and
the shortest way to write it should not be the one that picks for you.

**The Endpoint is its key and its stored ID.** `load_or_generate_endpoint`
keeps the ID beside the key, in `endpoint-key.pem.id`, writing it the first
time. A key replaced later no longer derives to the ID it is known by, so move
or back up the two files together.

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
    --auth0-tokens portal-client-auth0.json --key server.pem --register --pair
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
- **Signing in goes through a separate tool.** `portal-client` writes the token
  store this crate reads, and it is a binary from the
  [Releases page](https://github.com/seera-networks/ISEKAI-link/releases) rather
  than a crate — so getting a credential is a download and a browser once, not
  `cargo add`. An unattended route exists in the shape of provisioning keys and
  Enrollment Keys (`Sdk::redeem` answers `Redeemed::ProvisioningKey`); it is not
  documented here yet.
- **A binary you copy somewhere else will not start.** msquic is built as a
  shared library into cargo's build-script output, under a path with a build
  hash in it, and nothing installs it -- so `cargo run` and `cargo test` work
  (cargo puts that directory on the loader's path for what it launches) while
  the same binary run on its own fails:

  ```
  error while loading shared libraries: libmsquic.so.2: cannot open shared object file
  ```

  Two ways out. Ship the library beside the binary, which is what
  `scripts/bundle-apps.sh` and `bundle-apps.ps1` do for the
  [released](https://github.com/seera-networks/ISEKAI-link/releases) zips. Or
  link msquic statically by naming it yourself, which this crate has no feature
  for:

  ```toml
  [dependencies]
  isekai-sdk = "0.2"
  msquic-async = { version = "0.6", default-features = false, features = ["tokio", "msquic-seera-static"] }
  ```

  Cargo unifies that with the feature the layers below ask for. Checked on
  Linux: it builds, the binary runs on its own, and `ldd` shows nothing of
  msquic left in it. (This bit the repository's own binaries first --
  [#167](https://github.com/seera-networks/ISEKAI-link/issues/167) -- and the
  bundling scripts are what closed it there.)
- **Sign-in is still nine fields.** `Credential::from_token_store` took the
  four-step credential dance down to one call, which is most of what made the
  shortest program forty lines; what is left is `P2pConfig` itself, and every
  field of it is explicit on purpose. A constructor that filled in the two URLs
  and the protocol would reach twenty lines, and it would do it by picking the
  deployment for you -- which is the one thing an app should know it is
  choosing. So this is a floor rather than a rough edge, until somebody argues
  otherwise.
