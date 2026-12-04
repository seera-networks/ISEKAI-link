# isekai-link-utils

The pieces more than one crate in this workspace needs and none of them owns:
msquic listeners and client configurations, and the managed-domain certificate
route.

## You probably want `isekai-sdk`

An application should depend on
[`isekai-sdk`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-sdk/README.md) and nothing else from this stack. This
crate is published because
[`isekai-p2p`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/isekai-p2p/README.md) and
[`channel-masque`](https://github.com/seera-networks/ISEKAI-link/blob/main/rust/channel-masque/README.md) depend on it, not because an
application is expected to reach for it, and it moves with the workspace
version rather than promising semver of its own.

Inside this repository it is also used by `portal-client`, `portal-server`,
`camera-client`, `camera-server` and `camera-core` — which is the whole reason
it exists: each of them had its own copy of the same msquic setup.

## Standing msquic up

| | |
| --- | --- |
| `make_msquic_async_listener` | a listener on an ALPN, with this workspace's settings |
| `make_msquic_async_listener_with` | the same, taking a registration to share and `ListenerOptions`. **This is where the settings, the credential loading and the Windows PKCS#12 branch live** — `isekai_p2p::transport::bind` says so where it calls it, and `camera-core`'s video listener uses the same one |
| `ListenerOptions` | "listener settings that only some callers want" — `multipath` is the one, and it is what makes a direct path possible at all |
| `make_msquic_async_client_config` | a registration and a configuration for dialling on an ALPN, credential loaded |

Sharing one registration matters beyond tidiness: msquic looks a binding up per
registration, so a relay leg on one and an application's QUIC on another can
never share a binding, and the direct path silently does not happen. That is
why the `_with` form exists.

## The managed-domain certificate route

`cert` is spec §7.4 — the route where the proxy owns a domain and issues a
certificate for a name under it — **and the CSR pieces §7.4 shares with §8.6**,
which is the per-Endpoint route `isekai-p2p`'s `endpoint_cert` drives. The two
ask for the same shape of thing, so there is one place that knows what that
shape is.

`CertificateParameters`, `IssueQuota`, `HeldCertificate`, `IssuedCertificate`,
`ManagedCertificate`, `certificate_parameters`, `issue_certificate`, and
`load_or_generate_key` for the key that stays on the device.

## Odds and ends

- `CertificateResponse`, `UdpModeSettingRequest`, `UdpModeSettingResponse` —
  bodies for the older `GET /certificate` and `PUT /udp_mode` routes.
- `print_version_if_asked` — print `name version` and exit, if this invocation
  asked for it. Every binary here calls it first.

## Where the explanations are

In the code. What is worth reading before changing anything is `cert`'s module
header on why the CSR route exists at all, and the comments in
`make_msquic_async_listener_with` about the credential paths — the Windows
branch is not optional there, and the reason is written down.
