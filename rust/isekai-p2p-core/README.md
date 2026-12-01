# isekai-p2p-core

The client side of the MASQUE proxy's P2P Connect protocol, as **pieces**. An
Endpoint keypair and the proofs made with it, the two API clients, the relay
legs, and one vocabulary for reading what a server answered.

## You probably want `isekai-sdk`

An application should depend on [`isekai-sdk`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md) and
nothing else from this stack: it is the surface that promises semver, and it
reaches everything here. This crate and [`isekai-p2p`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p/README.md)
are the layers behind it. This one is depended on directly by `isekai-p2p`,
`isekai-link-utils` and `isekai-client-ffi`, and it is what a tool reaches for
when it needs exactly one control-plane call — `isekai-agent`'s single-step
subcommands do.

**No semver promise.** Both layers move with the workspace version; the facade
carries a version of its own precisely because these do not.

## What is in it

Always built:

| | |
| --- | --- |
| `endpoint` | the Endpoint keypair, its JWK (`cnf`) and its Endpoint ID — derived the same way the proxy derives it (spec §4.2) |
| `pop` | Proof-of-Possession headers, on every request (spec §8.0) |
| `identity` | the Identity API client: Endpoint Tokens, registration, enrolment |
| `proxy` | the P2P control plane — Peer Listeners, capabilities, Peer Connect, connection state, grants, tickets |
| `outcome` | **how an answer is read.** `Outcome` says what the caller can do; a `Reading` beside each route says how that route's statuses and problem kinds map onto it |
| `certificate`, `attestation`, `hostname` | the per-Endpoint certificate: the CSR, the signed statement about the key it is for (spec §8.6.5), and the name it is held against |
| `mtu` | what fits through the relay tunnel |

Behind the `msquic` feature, which is **off by default** so the crate builds and
tests without the native stack:

| | |
| --- | --- |
| `transport` | the msquic/HTTP-3 transport the control plane runs over (`ProxyClient` is generic in its transport, which is why the client above is not gated) |
| `bind` | the MASQUE relay legs, tagged with the connection id so the proxy relays through the edge address |
| `observed` | what the proxy observes a leg's binding at, and whether that binding can carry a direct path |
| `datapath`, `local_address`, `path_preference` | which socket a leg ends up on, and which path is preferred |

## Notes for working on it

- **Edition 2024.** Its *style* edition differs from 2021's, so a hand-run
  `rustfmt` has to be told: `rustfmt --edition 2024 <file>`. Formatting a
  crate's `lib.rs` also reformats every module it declares.
- `cargo test -p isekai-p2p-core` runs without the feature;
  `--features msquic` builds MsQuic natively and takes considerably longer.
  [`docs/Build.md`](https://github.com/seera-networks/ISEKAI-link/blob/main/docs/Build.md) has the prerequisites.

## Where the explanations are

In the code. The modules above carry the reasoning for their own decisions —
why a `404` on one route means "already gone" and on another does not, why a
`401` from a relay leg is a wait rather than a refusal — and those notes are
the documentation that is kept current. `docs/` holds the plans and the
protocol-level records.
