# isekai-p2p-core

The client side of the MASQUE proxy's P2P Connect protocol, as **pieces**. An
Endpoint keypair and the proofs made with it, the two API clients, the relay
legs, and one vocabulary for reading what a server answered.

## You probably want `isekai-sdk`

An application should depend on [`isekai-sdk`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md)
and nothing else from this stack if it can: that is the surface which promises
semver.

**It does not reach everything here, though.** The facade re-exports what
appears in its own API, and `isekai-p2p::agent` re-exports what appears in
*its* — so `mtu`, `pop`, `https` and `certificate`'s own functions are not on
it. An application that sizes its datagrams against the tunnel's MTU, say,
comes here for it. This crate and [`isekai-p2p`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p/README.md)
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
| `endpoint` | the Endpoint's key -- EC P-256 first, ML-DSA-65 once rotated to (`EndpointSigningKey`, and the key file of either) -- with its JWK (`cnf`) and the Endpoint ID, derived from the first key the way the proxy derives it (spec §4.2) and stored after. During a rotation an attestation can be by a key apart from the one PoP is by (`EndpointIdentity::with_attesting_key`) |
| `pop` | Proof-of-Possession headers, on every request (spec §8.0), by the Endpoint's current key, EC or ML-DSA |
| `identity` | the Identity API client (spec §8.1 / §8.2 / §8.7 / §8.8): registration, enrolment, Endpoint Tokens |
| `proxy` | the P2P control plane (spec §8.3–§8.5) — Peer Listeners, capabilities, Peer Connect, connection state, grants, tickets |
| `https` | the transport those two clients run over by default: TCP, HTTP/1.1 or HTTP/2 by ALPN. **This is the one a default build has**, which is why the clients above are not gated |
| `outcome` | **how an answer is read.** `Outcome` says what the caller can do; a `Reading` beside each route says how that route's statuses and problem kinds map onto it |
| `certificate`, `attestation`, `hostname` | the per-Endpoint certificate: asking for one and reading it back, the signed statement about the key it is for (spec §8.6.5), and whether what came back belongs to the host that was dialled |
| `key_log` | key continuity (spec §8.6.6): the byte strings — what a rotation statement signs, `next_digest`, the associated data a sealed next key is bound to, pinned by `tests/vectors/key_continuity_v1.json` — and an initiator's side of a peer's key history: `Statement`, `KeyHistory::apply` (verify from the root, detect a fork), `merge` |
| `ml_dsa` | ML-DSA-65 keys as a next key (aws-lc-rs): made from a 32-byte seed, the public key as an AKP JWK. Identity never rotates to ES256, so a key history commits to ML-DSA from seq 1. Signs (pure, empty context) and verifies for the rotation: the statement, the declaration to Identity, an attestation by the new head. Verifies ML-DSA-87 as well, so a peer that rotates on to 87 stays reachable; nothing makes an 87 key yet. An Endpoint whose key was rotated to ML-DSA-65 signs PoP with it, and keeps it as a `{"alg":"ML-DSA-65","seed":…}` key file |
| `seal` | an Endpoint's next key sealed under a password (spec §8.6.6 "次の鍵の保管"): Argon2id, XChaCha20-Poly1305, the associated data `key_log` fixes; the file shows nothing of the key |
| `mtu` | what a peer connection's MTU leaves for a datagram |
| `sslkeylog` | whether the program has opted in to writing its TLS secrets to `SSLKEYLOGFILE`. Off unless a `main` calls `allow`; the connectors of `transport` and `bind` read it |

Behind the `msquic` feature, which is **off by default** so the crate builds and
tests without the native stack:

| | |
| --- | --- |
| `transport` | the msquic/HTTP-3 transport for the control plane. `ProxyClient` is generic in its transport, which is how `https` serves a default build |
| `bind` | the MASQUE relay legs, tagged with the connection id so the proxy relays through the edge address |
| `observed` | observed-address reports from a leg, and whether its binding can carry a direct path |
| `handshake` | what TLS negotiated, for each connection that reports it -- the relay leg, the control plane, the inner QUIC |
| `local_address` | which of this host's own addresses the stack may use |
| `path_preference` | keeping one path of a control-plane or relay connection carrying the traffic |
| `datapath` | **interposing on the packets** of an inner QUIC connection — the hook a relay leg and a test both consult, for dropping or delaying what crosses |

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
