//! An application's own QUIC connection, set up to be able to leave the relay.
//!
//! **Two wrappers, and the reason they exist is the candidate.** Binding a
//! listener and dialling a peer are [`crate::peer`]'s work; what these add is
//! everything a direct path needs to be *possible* later -- `multipath` on the
//! listener, the relay leg's observed addresses offered as candidates before
//! the dial, datagrams advertised in both directions -- none of which can be
//! turned on afterwards. An application that builds its own connection without
//! them gets one that works and can never migrate, with nothing to say why.
//!
//! **Lifted out of `portal-core` by §3.25 of `docs/p2p_sdk_design.md`.** It was
//! written there (phase 1c-iii-b, replacing `spike.rs`'s hand-rolled
//! configuration), and `camera-core` grew its twin, differing by the ALPN. The
//! note beside it said it would stay with each caller "until something above
//! them wants it too": the facade is that third caller, and it cannot reach
//! into `portal-core`. So the ALPN became an argument and the pair came down
//! here, with `portal_core::transport` left as the shim that passes
//! `PORTAL_ALPN`.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::agent::ObservedAddresses;
use crate::endpoint_cert::{dev_cert, EndpointCert};
use crate::peer::{dial, AttestedPeer, DialOptions, PeerSession};
use anyhow::Context as _;
use tokio_util::sync::CancellationToken;

/// **The QUIC types an application holds**, re-exported because they are in
/// these two functions' signatures and in what an application does next.
///
/// [`bind`] hands back a [`Listener`], [`connect`] a [`PeerSession`] whose
/// [`Connection`] carries the traffic, and the
/// framing on top is the application's own (`p2p_sdk_design.md` D17 = A) -- so
/// opening a stream and reading it needs [`StreamType`] and [`Stream`] as much
/// as the handshake needed the rest. A caller that cannot name them has a
/// connection it cannot use.
pub use msquic_async::{Connection, Listener, Registration, Stream, StreamType};

/// One registration for everything this application puts on msquic.
///
/// **One, and the direct path is why.** msquic looks a binding up per
/// registration, so a relay leg on one registration and the application's QUIC
/// on another leaves a candidate that never validates -- a connection that
/// works, cannot migrate, and says nothing about either. Both have to be given
/// this same handle: the leg through `RelayOptions::registration`, the
/// connection through [`bind`] or [`connect`].
///
/// **Closing one blocks**, which is the other reason it is shared rather than
/// made twice. `RegistrationClose` waits uninterruptibly for every connection
/// on it, so a process that drops this while anything is live hangs or aborts;
/// [`crate::peer::drain_registration`] is what to call first, and what to do
/// with the handle afterwards is written there.
pub fn registration() -> anyhow::Result<Arc<Registration>> {
    Ok(Arc::new(
        Registration::new(&msquic_async::msquic::RegistrationConfig::default())
            .context("could not open the msquic registration")?,
    ))
}

/// Bind a listener for `alpn` on `addr`.
///
/// With `cert` — this Endpoint's relay certificate — the listener presents it
/// and the initiator can validate the name it dialled. Without one it falls
/// back to a self-signed development certificate, and the initiator has to dial
/// with validation off.
///
/// `alpn` is the application's own protocol name, and both ends have to agree on
/// it: a listener on one and a dial on another is a handshake that fails rather
/// than a connection that misbehaves. `portal_core::PORTAL_ALPN` and
/// `camera_core::video`'s are the two in this repository.
///
/// **`multipath` is on unconditionally**, which is what makes a direct path
/// possible at all; a peer that does not offer it back gets the connection it
/// would have got anyway. The settings, the credential loading and the Windows
/// PKCS#12 branch are [`isekai_link_utils::make_msquic_async_listener_with`],
/// and the certificate is [`crate::endpoint_cert`].
pub fn bind(
    alpn: &str,
    reg: Option<Arc<Registration>>,
    addr: SocketAddr,
    cert: Option<&EndpointCert>,
) -> anyhow::Result<(Arc<Registration>, Listener, SocketAddr)> {
    let (cert_pem, key_pem, pkcs12) = match cert {
        Some(bundle) => (
            bundle.cert_pem.clone(),
            bundle.key_pem.clone(),
            bundle.pkcs12.clone(),
        ),
        None => {
            // On Windows the PKCS#12 bundle is what makes the development
            // certificate usable at all; elsewhere it is `None` and the PEM
            // path is taken. See `isekai_p2p::endpoint_cert`.
            //
            // **`spike.rs` had no bundle**, which is why portal's tests were
            // asked to run on Linux only.
            let dev = dev_cert(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
            (dev.cert_pem, dev.key_pem, dev.pkcs12)
        }
    };
    let (reg, listener) = isekai_link_utils::make_msquic_async_listener_with(
        reg,
        alpn,
        Some(addr),
        &cert_pem,
        &key_pem,
        pkcs12.as_deref(),
        isekai_link_utils::ListenerOptions {
            // Offered unconditionally, as the camera's listener does: a peer
            // that does not offer it back gets the connection it would have got
            // anyway.
            multipath: true,
        },
    )?;
    let local = listener
        .local_addr()
        .context("read the portal listener's local address")?;
    Ok((reg, listener, local))
}

/// What [`connect`] needs beyond the address.
///
/// The three things a session knows and a loopback test does not.
#[derive(Default)]
pub struct ConnectOptions {
    /// Validate the peer's certificate chain, and hold it against the host.
    ///
    /// Off is dev-only, and then there is nothing to check the certificate
    /// against. The loopback test uses it because the listener there presents
    /// the self-signed fallback; over a proxy it is on whenever the proxy names
    /// a host to dial.
    pub verify: bool,
    /// What the peer signed for about its own key, from the connect response.
    ///
    /// `None` is ordinary while this is being adopted and leaves the connection
    /// on name validation alone.
    pub pin: Option<AttestedPeer>,
    /// How the proxy sees this session's relay leg — every address it has a
    /// path in. A non-empty set offers each as a direct-path candidate and
    /// turns migration on; see [`DialOptions::candidates`] for why all of them.
    pub candidates: ObservedAddresses,
}

/// Dial a listener speaking `alpn`.
///
/// `host` is a **name**, never an address to resolve — [`dial`] says why at
/// length, and the whole of it applies here: over a proxy this dials the local
/// relay bridge on loopback and the name is only ever what the certificate is
/// held against.
///
/// **[`ConnectOptions::candidates`] is why this is a wrapper and not a call to
/// [`dial`].** A connection has to be configured for a direct path before it
/// starts, so the candidates have to be in hand here; passing an empty set
/// leaves a working connection that will never migrate.
pub async fn connect(
    alpn: &str,
    reg: Option<Arc<Registration>>,
    host: &str,
    port: u16,
    opts: ConnectOptions,
    shutdown: &CancellationToken,
) -> anyhow::Result<PeerSession> {
    let ConnectOptions {
        verify,
        pin,
        candidates,
    } = opts;
    dial(
        reg,
        DialOptions {
            alpn,
            host,
            port,
            verify,
            pin,
            candidates,
            // **Both directions or neither.** This advertises that we will
            // receive datagrams, which is what lets the *server* answer a UDP
            // forward at all -- without it every reply is denied at zero bytes.
            datagrams: true,
        },
        shutdown,
    )
    .await
}
