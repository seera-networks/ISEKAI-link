# isekai-p2p

The two flows an application actually runs, built from
[`isekai-p2p-core`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p-core/README.md)'s primitives: a session on
each side of a relayed path, and the loops that keep one alive.

## You probably want `isekai-sdk`

An application should depend on [`isekai-sdk`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md) and
nothing else from this stack — it is the surface that promises semver, and it
re-exports what appears in its own API. This crate is the layer behind it,
depended on directly by five others in this repository: `portal-core`,
`portal-client`, `portal-server`, `camera-core` and the facade itself.

**No semver promise.** It moves with the workspace version; the facade carries
a version of its own precisely because this one does not.

## The two sides

| | |
| --- | --- |
| `listener` | `ListenerSession` — stand a Peer Listener up, mint capabilities and pairing codes, bind each peer's relay leg to a local address. **`listener::run` is the driver**: two poll rates, the reconcile a fresh event stream needs, the backoff, and the renewal that is the only thing keeping a served peer's lease from lapsing |
| `initiator` | `InitiatorSession` — `peer_connect`, then open the relay connect leg, and hand back a local address the application dials |
| `key_continuity` | `KeyContinuity` — an Endpoint's own key history, kept beside its key: issue seq 1 with the next key sealed, hand the statements as their bytes to the Proxy and to Identity until each says yes, export the sealed key; rotate to the sealed key (`start_rotation`), carried on by a start before its session stands up (`carry_rotation_on`, the Proxy and Identity as `LiveCarriers`), and the new key put in place once the old one may go |

Both are configured by a `P2pConfig` and start from the same
`issue_endpoint_token`, which `config` holds.

## Around them

| | |
| --- | --- |
| `peer` | the peer QUIC connection: the dial, the certificate check, the pin (`check_peer`, held against what is kept about the peer, and `PinRefused` when it is refused), the teardown rules — and `drain_registration`, which a process that has carried traffic has to call before it exits |
| `peer_store` | `PeerStore` — what this device keeps about its peers between runs: pairings, each peer's key history, whether it has been pinned, a fork seen, and when it was last cross-checked |
| `cross_check` | cross-checking a peer's key history with Identity's copy (`GET /v1/endpoints/{id}/key-log`, no credentials), off the connect path: keeps what the proxy withheld, records a signed fork of a paired peer until it is paired again. Once a day per paired or pinned peer (`check_due`); `check_now` after pairing, `keep_checking` as a long-running process's timer |
| `transport` | an application's own QUIC, configured so the traffic can leave the relay later: `bind`, `connect`, and the one shared `registration` both halves need |
| `direct_path` | the two halves of leaving the relay — the initiator offers a candidate, the listener advertises where its leg is bound. One half alone leaves the session relayed with nothing in either log to say why |
| `path` | `keep_on_the_best_path` — watch a connection's paths and move the traffic onto the best one, reporting what it did |
| `endpoint_cert` | the per-Endpoint certificate a listener presents, and the key that stays on the device |
| `relay_lease`, `relay_family`, `relay_rtt` | keeping a leg's lease, choosing a family, and measuring the relays so a near one is picked |
| `endpoints`, `enrollment`, `membership` | the owner's side: the Endpoints an account has (§8.1.3 / §8.1.4 / §8.7), its Enrollment Keys (§8.8.2 / §8.8.9), and who the signed-in person is (`GET /v1/me`). These are the routes authenticated as the **person** rather than as the Endpoint |
| `public` | publishing a UDP service at an address the world can reach — strangers rather than this account's own devices. An Endpoint Token and PoP like the rest of the control plane, not person auth |
| `grants` | **no routes at all**: a local ledger of which grants this process made, and which it must not touch. Creating one is an upsert whose answer cannot be taken at face value, so anything creating them on a schedule needs this bookkeeping |
| `auth`, `auth0`, `oidc` | where a current Auth0 token or a workload assertion comes from, and staying signed in |
| `config`, `secret` | the configuration both sessions take, the Endpoint Token acquisition they share, and the long-lived secrets written `0600` and never logged |
| `session`, `token` | the typed failures: why a session did not come up, and why no Endpoint Token came back |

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
