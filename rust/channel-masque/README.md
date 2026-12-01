# channel-masque

The MASQUE channel this stack's relay legs ride on: CONNECT-UDP over HTTP/3,
and the UDP↔QUIC bridge at each end of one.

## You probably want `isekai-sdk`

An application should depend on
[`isekai-sdk`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md)
and nothing else from this stack. This crate is published because
[`isekai-p2p-core`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p-core/README.md)
depends on it, not because an application is expected to reach for it — and it
moves with the workspace version, promising no semver of its own.

Inside this repository it is used by `isekai-p2p-core` (behind its `msquic`
feature), `isekai-link-utils`, `camera-server` and the agent CLI.

## What a leg is

A relay leg is one HTTP/3 `CONNECT` carrying `Protocol::CONNECT_UDP`, after
which datagrams flow in both directions on that stream. Two shapes of it:

| | |
| --- | --- |
| `MasqueClient::start` | the **bind** leg — a listener's side, where the proxy forwards what arrives for this Endpoint |
| `MasqueClient::start_connect_udp` | the **connect** leg — an initiator's side, aimed at a concrete target |

Both answer `Refused { status, leg }` when the relay refuses. **A type rather
than a sentence**, because the status is the only part a caller can act on:
these used to be formatted into strings, and everything above read "the relay
refused this leg" and "the relay never answered" as the same thing — where a
caller driving retries has to tell a `403 relay-ticket-required` from a
timeout.

`MasqueClientEvent` is what a leg reports while it runs — including the
forwarding socket's address, which is what lets a direct path be punched to it.

## The pieces

| | |
| --- | --- |
| `masque::connect_udp` | the concrete-target CONNECT-UDP forward proxy: the initiator leg's own server side |
| `masque::from_quic_to_udp` | datagrams off the stream and out of a UDP socket. **The socket is connected before its address is read**, which is what makes `local_addr` name the leg rather than a wildcard — a direct path is identified by it |
| `masque::from_udp_to_quic` | the other direction, with the context id prepended |
| `masque::ProxyState` | what a proxy side holds across the two |
| `H3Channel`, `H3Connection`, `MasqueRequestSender` | the tower `Service` plumbing an h3 connection is driven through |
| `MasqueClientMode`, `ForwardLimits`, `InboundActivity` | how a leg behaves, what it will carry, and whether anything has arrived on it |
| `FailRequestNotService` | failing one request instead of poisoning the service: nothing under a tower `Buffer` may report a *recoverable* failure as the service's own |
| `encode_var_int`, `decode_var_int` | QUIC's variable-length integers, which the context id is one of |

## Examples

- `examples/masque-echo.rs` — a leg carrying an echo.
- `examples/masque-h3-server.rs` — the server side on its own.

## Where the explanations are

In the code. The notes that matter are the ones about what breaks quietly — a
forwarding socket read before it is connected, a refusal flattened into a
string, a context id registered at the wrong stage — and they sit next to what
they are about.
