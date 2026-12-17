//! High-level P2P Connect orchestration over the `isekai-p2p-core` primitives.
//!
//! `isekai-p2p-core` provides the protocol pieces (Endpoint keys and PoP, the
//! Identity API client, the proxy control-plane client, the MASQUE relay legs).
//! This crate ties them into the two end-to-end flows an application actually
//! runs, so a co-located service can stream over the relay without driving each
//! step by hand:
//!
//! * [`ListenerSession`] — the target: create a Peer Listener, issue
//!   capabilities, and bind the relay leg to a local address.
//! * [`InitiatorSession`] — the initiator: `peer_connect` and open the relay
//!   connect leg, exposing a local address the application dials.
//!
//! Both are configured by a [`P2pConfig`] and built on the same
//! [`issue_endpoint_token`] step.
//!
//! For convenience the `isekai-p2p-core` types these APIs hand back or take are
//! re-exported under [`agent`].

pub mod auth;
pub mod auth0;
pub mod config;
/// Cross-checking a peer's key history with Identity's copy (P5).
pub mod cross_check;
/// Reading and retiring the Endpoints an account owns (§8.1.3 / §8.1.4 / §8.7).
pub mod endpoints;
/// Managing Enrollment Keys from the owner's side (§8.8.2 / §8.8.9).
pub mod enrollment;
/// The bookkeeping that creating grants on a schedule needs.
pub mod grants;
pub mod initiator;
/// An Endpoint's own key history: issuing seq 1 and handing it to the carriers.
pub mod key_continuity;
pub mod listener;
/// What the signed-in person is in this tenant (`GET /v1/me`).
pub mod membership;
/// Where an unattended job's workload identity assertion comes from.
pub mod oidc;
pub mod peer_store;
/// Publishing a UDP service at a public address
/// (`docs/public_listener_client_plan.md`).
pub mod public;
/// Holding a relay leg's lease open (proxy spec §8.14).
pub mod relay_lease;
pub mod secret;
/// Why a session did not come up (§7 stage 4).
pub mod session;
// Translating this crate's answers into `isekai-stats`' labels.
mod stats;
#[doc(hidden)]
pub use stats::counting;
/// Why no Endpoint Token came back (`docs/p2p_sdk_design.md` D14).
pub mod token;

pub use auth::{
    AssertionSource, Auth0TokenSource, Credential, Enrollment, StaticAuth0Token, TokenStoreError,
};
pub use config::{
    adopt_endpoint_key, endpoint_id_path, forget_endpoint, issue_endpoint_token, list_policies,
    load_endpoint, load_or_generate_endpoint, load_or_generate_endpoint_with, policy_stream,
    proxy_client, P2pConfig, PolicyStream,
};
/// What [`load_or_generate_endpoint_with`] makes a new key as.
pub use isekai_p2p_core::endpoint::KeyAlg;
// **Named by `SessionError::Relay`**, so a caller that matches on it needs
// this type too -- and a caller of `isekai-sdk` needs it without naming
// `isekai-p2p-core` (D2 = B).
pub use isekai_p2p_core::bind::RelayError;
// **In this crate's signatures both ways round**: `InitiatorSession::ended`
// answers one, and `listener::run` *takes* one. A caller could always await
// what it was handed -- a method needs no import -- but could not name it, so
// it could not be held in a struct, and the driver could not be called at all
// without building one. Out here for the same reason as the line above: a type
// this crate's surface names, and `isekai-sdk` promises an app one dependency.
pub use tokio_util::sync::CancellationToken;
// **The failure of the first call every session makes**, so it is nameable
// beside the call itself rather than two modules down.
pub use session::{LegRefusal, SessionError};
pub use token::TokenError;
// **Not that**, which is why it is below the line above rather than inside it:
// the certificate routes are a listener's step, their ordinary answer can be
// `Ok(None)`, and a session that never asks for one never touches them. Out
// here because `Sdk::certificate` answers with it.
pub use endpoint_cert::CertificateError;

/// Give one call a deadline.
///
/// **Here rather than in the caller** when the caller is `isekai-sdk`: the
/// facade declares no runtime of its own (`tokio` is one of its
/// dev-dependencies and nothing more), and a deadline is the one thing it
/// cannot express without one. This crate already depends on `tokio`, so
/// lending the timeout costs nothing and keeps that property true.
///
/// The error carries how long was waited, which is what
/// [`Unreachable::Deadline`](isekai_p2p_core::outcome::Unreachable::Deadline)
/// is for — this is its first producer.
pub async fn with_deadline<F>(within: std::time::Duration, call: F) -> Result<F::Output, Waited>
where
    F: std::future::Future,
{
    tokio::time::timeout(within, call)
        .await
        .map_err(|_| Waited(within))
}

/// A transport failure whose words carry the whole chain.
///
/// **Here because the facade cannot name `anyhow`.** `isekai-sdk` keeps
/// `anyhow` as a dev-dependency only, and `ProxyError::Transport` holds an
/// `anyhow::Error` it does not mark as a source — so a caller that builds one
/// from a chain and then prints it gets the outermost sentence alone. Flattened
/// at construction, the way `Outcome::of_proxy` and `SessionError` both do it,
/// the words survive wherever the error is shown. Lent for the same reason
/// [`with_deadline`] is.
pub fn transport_error(error: anyhow::Error) -> isekai_p2p_core::proxy::ProxyError {
    isekai_p2p_core::proxy::ProxyError::Transport(anyhow::anyhow!("{error:#}"))
}

/// How long a call was given before it was given up on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waited(pub std::time::Duration);
// **A field of `P2pConfig` has to be nameable.** `portal-client` depends on
// this crate alone, so without the re-export agent mode could only ever write
// `Default::default()` -- the ceiling, which is the thing it exists to avoid.
pub use initiator::{InitiatorSession, PeerDirectory, RelayLegWatch};
pub use isekai_p2p_core::identity::Narrowing;
pub use listener::{
    AcceptPolicy, LegDirectory, ListenerSession, SignalingEvent, SignalingState,
    MAX_CONCURRENT_PEERS,
};
// Documented by their own module headers, which is where the rules are written
// down. An outer doc comment here would be concatenated in front of those and
// resolved in *this* scope, so every `[`dial`]` in it would break.
pub mod direct_path;
pub mod endpoint_cert;
pub mod path;
pub mod peer;
pub mod relay_family;
/// Measuring the relays so a near one is chosen (`relay_proximity_plan.md`).
pub mod relay_rtt;
pub mod transport;

/// `Debug` that leaves secrets out; for the FFI crates, which reach
/// `isekai-p2p-core` only through this one.
pub use isekai_p2p_core::redacted_debug;

/// Re-exports of the `isekai-p2p-core` items that appear in this crate's API.
pub mod agent {
    pub use isekai_p2p_core::attestation::{attest, verify, Attestation, AttestationError};
    pub use isekai_p2p_core::bind::RelayOptions;
    // The third step of the re-export, because `portal-core` and `camera-core`
    // depend on this crate and not on `isekai-p2p-core`.
    pub use isekai_p2p_core::datapath::{DatapathHook, Hop, Verdict};
    // Both binaries settle this from their own arguments and configuration
    // file, and neither depends on `isekai-p2p-core` — the same third step the
    // line above is here for.
    pub use isekai_p2p_core::local_address::{
        set as set_excluded_local_prefixes, ExcludedPrefixes, MAX_EXCLUDED_PREFIXES,
    };
    // **The public address's own bind** (`docs/public_listener_client_plan.md`
    // P1). Reached from outside this crate, by the example P4 asks for.
    pub use isekai_p2p_core::bind::{open_public_bind_session, BindSession, MasqueClientEvent};
    pub use isekai_p2p_core::endpoint::{is_full_endpoint_id, ENDPOINT_ID_PREFIX};
    pub use isekai_p2p_core::endpoint::{EndpointIdentity, EndpointKey};
    /// Whether a peer certificate names the host that was dialled (#134).
    pub use isekai_p2p_core::hostname::certificate_matches;
    pub use isekai_p2p_core::identity::{
        Binding, EndpointDetail, EndpointList, EndpointSummary, EndpointToken, Enrolled,
        EnrollmentKeyRecord, EnrollmentRecord, IdentityAuth, IdentityError, IssuedEnrollmentKey,
        NewEnrollmentKey, RevokeAuth, RevokeEffects, RevokeReason, Revoked, RevokedEnrollmentKey,
    };
    pub use isekai_p2p_core::identity::{
        Membership, PolicyConstraints, PolicyEvent, PolicySnapshot,
    };
    /// A peer's key history (Proxy spec §8.6.6), which `peer_store` keeps
    /// and `peer::check_peer` applies.
    pub use isekai_p2p_core::key_log::{Head, KeyHistory, KeyLogError, Statement};
    pub use isekai_p2p_core::observed::{ObservedAddress, ObservedAddressWatch, ObservedAddresses};
    // **The reading, not a replacement for `ProxyError`.** Both go out: an
    // `Outcome` says what a caller can do, and the error it was read from is
    // what `explain` came from and what the in-crate classifiers still need
    // (`docs/p2p_sdk_error_type.md` §4.2).
    pub use isekai_p2p_core::outcome::{Missing, Outcome, Reading, Unreachable};
    pub use isekai_p2p_core::proxy::{
        bound_to, pairing_code_from_input, pairing_code_in_uri, pairing_uri, proxy_authority,
        redact_secrets, secret_prefix, ticket_from_transfer, ticket_is_for, ticket_transfer,
        BindingView, Bound, Candidate, CandidateType, Capability, ConnectionStateFilter, Grant,
        ListenerConnections, ListenerEvent, Made, PairedWithAnother, PairingCode, PairingInput,
        PairingInputError, PeerConnection, ProvisioningBinding, ProvisioningBounds,
        ProvisioningKey, ProvisioningKeyRecord, ProvisioningRedemption, ReachableListener,
        RedeemedProvisioningKey, RedeemedTicket, Ticket, TicketBounds, TicketListener,
        TicketRecord, TicketRedemption, TicketTransfer, ENROLLMENT_KEY_PREFIX,
        PROVISIONING_KEY_PREFIX, TICKET_PREFIX, TICKET_TRANSFER_PREFIX,
    };
    // `Problem` among them: it is the type of a field of `ProxyError::Problem`,
    // a public variant, and without it no caller outside this crate can name
    // what that variant holds -- or build one, which a test of a classifier has
    // to.
    // `ControlPlaneTransport` among them: `ProxyClient<T>` is generic over it,
    // so without the re-export nothing outside this crate can name the bound --
    // which means no caller can write a function over the transport, and the
    // seam `p2p_sdk_api_review.md` §6-10 says exists but goes unused cannot be
    // reached from here either.
    pub use isekai_p2p_core::proxy::{
        CachedCertificate, CertificateParameters, ControlPlaneTransport, IssuedCertificate,
        Problem, ProxyClient, ProxyError,
    };
    pub use isekai_p2p_core::proxy::{RelayCandidate, RelayRttSample};
    // The audience a `binding` assertion is minted for when the proxy is what
    // checks it. Out here because `portal-core` and `portal-client` both mint
    // one and neither depends on `isekai-p2p-core`.
    pub use isekai_p2p_core::proxy::PROXY_AUDIENCE;
    // **The readings live beside their routes** (`p2p_sdk_design.md` D15), so
    // the facade that groups those routes adds no semantics of its own -- and
    // every other caller reads a `409` the same way, which is what
    // `p2p_sdk_surface_from_portal.md` §4.3 found was not happening.
    pub use isekai_p2p_core::proxy::reading;
    // **A public address is reached from outside this crate.** The example
    // `docs/public_listener_client_plan.md` P4 asks for lives in
    // `isekai-p2p/examples/`, which sees only what is re-exported here.
    pub use isekai_p2p_core::proxy::{
        PublicAddress, PublicListener, PublicTarget, RelayInfo, RelayRole, RelayTicket,
    };
    // `Binding` is renamed on the way out: `proxy::Binding`, re-exported above,
    // is an entirely different thing — an Endpoint's control-plane binding, not
    // a socket mode.
    pub use isekai_p2p_core::transport::{
        drain_msquic, shutdown_msquic, Binding as SocketBinding, MasqueH3Transport,
    };
    // **`RelayOptions::registration` holds one**, so a caller outside this
    // crate cannot say which registration to use without being able to name
    // the type — the same third-step reasoning the re-exports above give.
    pub use msquic_async::Registration;
}
