# isekai-p2p

The two flows an application actually runs, built from
[`isekai-p2p-core`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p-core/README.md)'s primitives: a session on
each side of a relayed path, and the loops that keep one alive.

## You probably want `isekai-sdk`

An application should depend on [`isekai-sdk`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md) and
nothing else from this stack — it is the surface that promises semver, and it
re-exports what is here. This crate is the layer behind it, depended on
directly by `portal-core`, `camera-core` and the facade itself.

**No semver promise.** It moves with the workspace version; the facade carries
a version of its own precisely because this one does not.

## The two sides

| | |
| --- | --- |
| `listener` | `ListenerSession` — stand a Peer Listener up, mint capabilities and pairing codes, bind each peer's relay leg to a local address. **`listener::run` is the driver**: two poll rates, the reconcile a fresh event stream needs, the backoff, and the renewal that is the only thing keeping a served peer's lease from lapsing |
| `initiator` | `InitiatorSession` — `peer_connect`, then open the relay connect leg, and hand back a local address the application dials |

Both are configured by a `P2pConfig` (`config`) and start from the same
`issue_endpoint_token`.

## Around them

| | |
| --- | --- |
| `peer` | the peer QUIC connection: the dial, the certificate check, the pin, the teardown rules — and `drain_registration`, which a process that has carried traffic has to call before it exits |
| `transport` | an application's own QUIC, configured so the traffic can leave the relay later: `bind`, `connect`, and the one shared `registration` both halves need |
| `direct_path` | the two halves of leaving the relay — the initiator offers a candidate, the listener advertises where its leg is bound. One half alone leaves the session relayed with nothing in either log to say why |
| `path` | `keep_on_the_best_path` — watch a connection's paths and move the traffic onto the best one, reporting what it did |
| `endpoint_cert` | the per-Endpoint certificate a listener presents, and the key that stays on the device |
| `relay_lease`, `relay_family`, `relay_rtt` | keeping a leg's lease, choosing a family, and measuring the relays so a near one is picked |
| `endpoints`, `enrollment`, `grants`, `membership`, `public` | the inventory and access routes, authenticated as the person rather than as the Endpoint |
| `auth`, `auth0`, `oidc`, `token`, `secret` | credentials in, Endpoint Tokens out, and the secrets that are written `0600` and never logged |

`transport` and `path` were lifted out of `portal-core` so an application
outside this repository could reach them (`docs/p2p_sdk_design.md` §3.26);
`portal_core::{transport, path}` are shims over them now.

## Failures

`SessionError`, `TokenError`, `RelayError`, `CertificateError` — all read
through `Outcome`, whose arms are cut by **what the caller can do** rather than
by failure kind. Several of the protocol's answers deliberately collapse
unknown, expired and revoked into one reply so that holding a credential tells
an attacker nothing; a caller that branches on those has rebuilt the oracle
that uniformity exists to deny.

## Also here

- **`isekai-agent`**, a CLI with one subcommand per step of the flow, so they
  can be chained by hand. The multi-step flows go through the sessions above;
  the single control-plane calls use `isekai-p2p-core` directly.
- **[`examples/public-udp-service.rs`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p/examples/public-udp-service.rs)** — a UDP service published at an address
  the world can reach. The peers there are strangers rather than this account's
  own devices, which is the point of it.

## Where the code to copy is

Not here: [`isekai-sdk`'s README](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md) has worked snippets
that are compiled by a test, and [`rust/examples`](https://github.com/seera-networks/ISEKAI-link/tree/main/rust/examples) has four runnable programs —
a UDP echo over a session, and the same over QUIC moving onto a direct path.
This page stays a map, so that it cannot drift out of date in the way a
code sample can.
