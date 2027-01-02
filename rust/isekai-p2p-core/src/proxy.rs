//! MASQUE proxy P2P control-plane client (spec §8.3–§8.5).
//!
//! Drives the proxy's Private Peer endpoints (Peer Listeners, Capabilities,
//! Peer Connect, connection state) with the Endpoint Token (`Bearer`) plus a
//! Proof-of-Possession over each request.
//!
//! The client logic is **transport-agnostic**: it builds requests, signs PoP
//! and parses responses/errors, delegating the actual HTTP/3 exchange to a
//! [`ControlPlaneTransport`]. The proxy's P2P routes are HTTP/3-only, so the
//! production transport is msquic-based (`channel-masque`, wired by the binary);
//! keeping it behind a trait lets the logic be unit-tested without the msquic
//! stack.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;

use crate::attestation::Attestation;
use crate::endpoint::{EndpointIdentity, is_full_endpoint_id};
use crate::key_log::{KeyLogError, Statement};
use crate::pop;

/// A raw HTTP response from the control plane.
#[derive(Debug, Clone, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    /// Response headers, lowercased names.
    ///
    /// **Carried because `Retry-After` lives here and nowhere else.** Both
    /// servers put the wait for `429 …-slots-exhausted` and `503
    /// …-unavailable` in the header and not in the problem body, and both
    /// specs ask the client to back off by what it says — §8.8.6 goes as far
    /// as adding the sweep interval to it, precisely so a client that obeys
    /// does not come back to a second `429`. Dropping the headers here meant
    /// no caller could obey.
    pub headers: Vec<(String, String)>,
}

impl HttpResponse {
    /// The first value of `name`, which is matched case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// `Retry-After` as a duration, when it is the delta-seconds form.
    ///
    /// The HTTP-date form is not parsed: neither server sends it, and a
    /// half-understood date is worse than no answer — the caller's own backoff
    /// is a sound fallback, a date read as zero is not.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.header("retry-after")?
            .trim()
            .parse::<u64>()
            .ok()
            .map(std::time::Duration::from_secs)
    }
}

/// Opens a long-lived response and hands its body back in pieces.
///
/// Separate from [`ControlPlaneTransport`] because it is a different shape, not
/// a different endpoint: everything else here is one request and one buffered
/// answer, and an event stream is one request whose answer never ends. A
/// transport that cannot do this simply does not implement it.
pub trait EventStreamTransport {
    /// Send the request and return its status with a channel of body chunks.
    ///
    /// Chunks arrive as the peer sends them and stop when the response ends.
    /// Dropping the receiver is what tells the transport to give up on the
    /// request, which is how a caller cancels one.
    fn open_stream(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
    ) -> impl std::future::Future<
        Output = anyhow::Result<(u16, tokio::sync::mpsc::Receiver<anyhow::Result<Vec<u8>>>)>,
    > + Send;
}

/// The longest a single event line may be before the stream is abandoned.
///
/// Generous next to anything §8.11 defines — the largest event carries a few
/// identifiers and a label — so reaching it means the other end is not sending
/// what this expects, which is not a thing to keep buffering for.
const MAX_EVENT_LINE: usize = 64 * 1024;

/// Something that happened to a listener (spec §8.11).
///
/// Deserialized from the stream's lines. An unrecognised `type` is
/// [`Unknown`](Self::Unknown) rather than an error: the proxy may learn to say
/// more than this client knows about, and a listener that fell over on the
/// first unfamiliar line would be worse off than one that ignored it.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum ListenerEvent {
    #[serde(rename = "peer.connect.created")]
    ConnectCreated {
        connection_id: String,
        #[serde(default)]
        initiator_endpoint: Option<String>,
    },
    #[serde(rename = "peer.connect.closed")]
    ConnectClosed { connection_id: String },
    #[serde(rename = "grant.created")]
    GrantCreated { grant_id: String },
    #[serde(rename = "grant.revoked")]
    GrantRevoked { grant_id: String },
    #[serde(rename = "keepalive")]
    Keepalive,
    #[serde(other)]
    Unknown,
}

/// Performs a single HTTP request/response against the proxy control plane.
pub trait ControlPlaneTransport {
    /// Send `method path` with `headers` and `body`, returning the response.
    fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> impl std::future::Future<Output = anyhow::Result<HttpResponse>> + Send;
}

/// An RFC 9457 problem-details error body (spec §8.0).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Problem {
    #[serde(rename = "type")]
    pub type_uri: String,
    #[serde(default)]
    pub title: String,
    pub status: u16,
    #[serde(default)]
    pub detail: Option<String>,
}

impl Problem {
    /// The error `type` slug (last path segment), e.g. `capability-invalid`.
    pub fn kind(&self) -> &str {
        self.type_uri.rsplit('/').next().unwrap_or(&self.type_uri)
    }
}

/// Errors from control-plane calls.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("transport error: {0}")]
    Transport(anyhow::Error),
    #[error("failed to decode response: {0}")]
    Decode(serde_json::Error),
    // The `detail` is included, not just the kind. The kind says which rule was
    // broken and the detail says how — `certificate-unavailable` alone cannot
    // tell "an order is already in flight" from "the CA refused", and a caller
    // reading only the kind has to go and ask the proxy's operator for the half
    // of the answer it was already sent.
    #[error("proxy returned status {status}{}", .problem.as_ref().map(|p| match p.detail.as_deref() {
        Some(detail) => format!(" ({}: {detail})", p.kind()),
        None => format!(" ({})", p.kind()),
    }).unwrap_or_default())]
    Problem {
        status: u16,
        problem: Option<Problem>,
        /// What `Retry-After` said, when it said anything.
        ///
        /// **The server's number beats one the caller computes.** A
        /// `429 provisioning-slots-exhausted` carries the wait until the
        /// earliest slot frees, and `503 provisioning-unavailable` the wait for
        /// an issuer's JWKS to come back — neither is derivable from anything
        /// the caller holds.
        retry_after: Option<std::time::Duration>,
    },
}

impl ProxyError {
    /// How long the proxy asked the caller to wait, if it did.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            ProxyError::Problem { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// The problem's kind, for the few decisions that turn on it.
    ///
    /// Most do not: §8.13.6 collapses unknown, expired, revoked and malformed
    /// keys into one `provisioning-key-invalid` on purpose, and a caller that
    /// tries to tell those apart has rebuilt the oracle that uniformity denies.
    /// The ones that do are the exceptions §8.13.6 lists, which say the request
    /// did not stand up rather than that it was refused.
    pub fn kind(&self) -> Option<&str> {
        match self {
            ProxyError::Problem { problem, .. } => problem.as_ref().map(Problem::kind),
            _ => None,
        }
    }
}

// ---- Candidates & DTOs (mirror the proxy handlers) ----------------------

/// Candidate type (spec §8.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateType {
    Host,
    Srflx,
    Relay,
}

/// A connection candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub r#type: CandidateType,
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerListener {
    pub listener_id: String,
    pub owner_endpoint: String,
    pub protocol: String,
    pub visibility: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
    #[serde(default)]
    pub active_capabilities: Option<i64>,
    #[serde(default)]
    pub active_connections: Option<i64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Capability {
    pub capability_id: String,
    /// The opaque token — hand this to the initiator out of band.
    pub capability: String,
    pub listener_id: String,
    pub owner_endpoint: String,
    pub allowed_endpoint: String,
    pub protocol: String,
    pub expires_at: String,
}
crate::redacted_debug!(
    Capability {
        capability_id,
        listener_id,
        owner_endpoint,
        allowed_endpoint,
        protocol,
        expires_at,
    } redacting { capability }
);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    pub masque_uri: String,
    /// The relay session a leg meets its peer on.
    ///
    /// **Absent for a public address** (phase-5 plan §4.2), and that absence
    /// is the shape of the thing rather than a field the server forgot: a leg
    /// is one of two halves that have to find each other, and a public address
    /// is one socket with nobody to meet. The header carrying this is also
    /// what makes the data plane treat a request as a leg, so a public bind
    /// has nothing to put in it and must not invent one.
    #[serde(default)]
    pub session_id: Option<String>,
    /// The relay this connection was routed to, when the control plane chose a
    /// registered one.
    ///
    /// **This, not the shape of `masque_uri`, is what says to dial elsewhere.**
    /// The URI always carries an authority — with no registered relay it is
    /// built from `--p2p-relay-base-url`, whose default is a hardcoded
    /// production host — so treating "has an authority" as "go there" sends a
    /// local development client, and its Endpoint Token, to that host.
    #[serde(default)]
    pub dp_id: Option<String>,
    /// SHA-256 of the relay's TLS SubjectPublicKeyInfo, base64url. Several
    /// during a certificate rotation; empty when nothing is pinned.
    #[serde(default)]
    pub spki_sha256: Vec<String>,
    /// The address family **both ends** should dial this relay in, `"v4"` or
    /// `"v6"` — the intersection of the two parties' [`RelayReach`] sets.
    ///
    /// **Absent is the answer whenever there is no common family**, and that
    /// absence is not a degraded case: with nothing in common the two ends
    /// cannot reach each other directly whatever they dial, so relaying on is
    /// correct and each end picks for itself exactly as it does today (plan
    /// Q5). It is equally absent against a control plane that does not know
    /// about this at all.
    ///
    /// **The initiator reads it here; the listener cannot.** A listener never
    /// looks at `relay`, so the same value is repeated as
    /// [`PeerConnection::relay_family`] — see that field (plan Q4).
    #[serde(default)]
    pub family: Option<String>,
}

/// Which leg of a relay a ticket is for (spec §8.14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayRole {
    /// The side that ran `peer_connect`. Binds an ephemeral loopback source and
    /// forwards to the edge.
    Initiator,
    /// The listener's side. Binds the edge itself.
    Target,
    /// Not a leg at all: **a public address** (phase-5 plan §4.1). Binds the
    /// `ip:port` a user holds on that data plane, for traffic from anyone.
    ///
    /// **The data plane refuses this role on the leg path and the other two on
    /// the public path**, deciding which it is from the request rather than
    /// from the ticket — otherwise a ticket would choose the check applied to
    /// it, and a public address would end up in the pool that authorizes
    /// CONNECT-UDP destinations.
    Public,
}

/// **The proxy's signed statement that a relay leg may exist** (spec §8.14.1).
///
/// Presented in `Seera-Relay-Ticket` on the leg's CONNECT-UDP request. Until
/// the proxy shipped §8.14, a leg was authorized by the proxy's own record of
/// having allocated the edge — which works only while its control plane and
/// data path share a process. This is that authorization in a form that can
/// travel, and holding one is what brings the leg into existence.
///
/// # The two times are not the same quantity
///
/// [`expires_at`](Self::expires_at) is how long the *paper* may be presented —
/// tens of seconds, because it goes straight from the proxy to the leg.
/// [`lease_expires_at`](Self::lease_expires_at) is how long the *leg* it buys
/// will live — tens of minutes. **Renewal is timed off the second**; a client
/// that watched the first would re-ticket every half minute for nothing.
#[derive(Clone, Serialize, Deserialize)]
pub struct RelayTicket {
    /// The ES256 JWT itself.
    pub ticket: String,
    pub role: RelayRole,
    /// When this ticket stops being presentable.
    pub expires_at: String,
    /// When the leg it materializes lapses, unless renewed before then.
    pub lease_expires_at: String,
}
crate::redacted_debug!(RelayTicket { role, expires_at, lease_expires_at } redacting { ticket });

/// Where a Public UDP Listener is reachable from the outside (spec §7.7.1).
///
/// **Comparable, because the comparison is the only alarm there is.** What was
/// published last time against what a fresh ticket names is how a client learns
/// its data plane retired and its address moved (plan §3.3); nothing else
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAddress {
    /// The name the proxy advertises, when it has one to advertise.
    ///
    /// **Only the control plane can say this.** The data plane reports its
    /// advertised address as a `SocketAddr`, which has no room for a name, so
    /// a client that learned its address from the bind alone would lose it.
    #[serde(default)]
    pub hostname: Option<String>,
    pub ip: String,
    pub port: u16,
}

impl std::fmt::Display for PublicAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // **Bracketed when it has to be.** An IPv6 address written bare beside
        // a port — `2001:db8::1:10042` — is ambiguous about where the address
        // ends, and cannot be pasted anywhere that takes a `SocketAddr`. This
        // string is what the warnings about a moved address print, and those
        // are the only alarm this route has; one nobody can copy is half an
        // alarm.
        let host = if self.ip.contains(':') {
            format!("[{}]", self.ip)
        } else {
            self.ip.clone()
        };
        // **The name as well as the pair**, because what somebody handed out
        // may have been either, and a message about an address that changed has
        // to be recognisable as the one they gave.
        match &self.hostname {
            Some(hostname) => write!(f, "{hostname} ({host}:{})", self.port),
            None => write!(f, "{host}:{}", self.port),
        }
    }
}

/// The answer to [`ProxyClient::publish_key_log`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct KeyLogPublished {
    /// The seq of the head the Proxy holds now.
    pub seq: u64,
    /// How many statements this request added: 0 for a resend.
    #[serde(default)]
    pub appended: u64,
    /// Whether an attestation by the head key is kept with the history.
    #[serde(default)]
    pub attested: bool,
}

#[cfg(test)]
mod public_address_tests {
    use super::*;

    #[test]
    fn an_ipv6_address_is_printed_so_it_can_be_pasted() {
        let v6 = PublicAddress {
            hostname: None,
            ip: "2001:db8::1".to_owned(),
            port: 10042,
        };
        assert_eq!(v6.to_string(), "[2001:db8::1]:10042");
        assert!(v6.to_string().parse::<std::net::SocketAddr>().is_ok());
        let v4 = PublicAddress {
            hostname: Some("udp-ap1.isekai.tools".to_owned()),
            ip: "203.0.113.9".to_owned(),
            port: 10042,
        };
        assert_eq!(v4.to_string(), "udp-ap1.isekai.tools (203.0.113.9:10042)");
    }
}

/// The UDP service this Endpoint is declaring, inside itself.
///
/// **The proxy does not interpret it** (spec §7.7.3 — not "unimplemented",
/// *not implemented on purpose*). It is an address inside the Endpoint, which
/// is behind NAT by assumption, so nothing out there can reach it. The owner
/// forwards to it at the end of its own tunnel; this field is how the owner,
/// and whoever reads the listing, says what is being published.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicTarget {
    pub host: String,
    pub port: u16,
}

/// A Public UDP Listener (spec §7.7), and where to go to serve it.
///
/// **`relay` and `ticket` are how this stopped being a control-plane thing.**
/// The address belongs to a data plane now (phase-5), so the answer carries
/// which one and the signed paper that binding it needs.
#[derive(Debug, Clone, Deserialize)]
pub struct PublicListener {
    pub listener_id: String,
    pub owner_endpoint: String,
    pub public_address: PublicAddress,
    /// The region the address is **in**, not the one that was asked for.
    ///
    /// The allocation is one per user and permanent (§7.7.1), so a second
    /// listener asking for somewhere else is recorded and gets the first
    /// one's address anyway. Saying where it actually is is what stops the
    /// two disagreeing in silence.
    #[serde(default)]
    pub region: Option<String>,
    /// Which data plane holds the port — **absent means the control plane's
    /// own data path**, whose bind is authorized by the session's Endpoint
    /// Token and needs no ticket.
    #[serde(default)]
    pub relay: Option<RelayInfo>,
    /// **Only on the `/ticket` route.** Creation is idempotent and its reply
    /// is cached for 24 hours; a single-use ticket good for 45 seconds cannot
    /// live in a reply like that, so the server refuses to bundle one.
    #[serde(default)]
    pub ticket: Option<RelayTicket>,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
}

/// What `POST /v1/relay/sessions/{id}/renew` answers (spec §8.14.3).
#[derive(Debug, Clone, Deserialize)]
pub struct RelayLease {
    #[allow(dead_code)]
    pub session_id: String,
    pub role: RelayRole,
    /// When the leg now lapses.
    pub lease_expires_at: String,
}

/// What the proxy needs from a caller before it will issue a certificate, and
/// what it currently holds for this Endpoint (spec §8.6.1).
#[derive(Debug, Clone, Deserialize)]
pub struct CertificateParameters {
    /// The FQDN to put in the CSR's SAN.
    ///
    /// **Used verbatim.** The label comes from the Endpoint ID and the domain
    /// from the proxy's `--p2p-cert-domain`, which this side cannot know, so
    /// deriving it here would be reimplementing half an answer the proxy is
    /// already giving.
    pub hostname: String,
    /// The proxy's current certificate domain, for a caller that wants to
    /// derive a *peer's* name. Not needed to issue one's own.
    #[serde(default)]
    pub domain: String,
    /// The key types the proxy will accept (spec §8.6.2 rule 3). What it lists
    /// and what it accepts are the same set, so a key chosen from here cannot
    /// be refused afterwards.
    #[serde(default)]
    pub key_types: Vec<String>,
    /// Whether the proxy will still generate a key on request — the old route.
    /// Reported so a caller can tell "not supported" from "turned off".
    #[serde(default)]
    pub server_key_issuance: bool,
    /// How many issuances this Endpoint has left.
    #[serde(default)]
    pub issue_quota: Option<IssueQuota>,
    /// The certificate the proxy is holding, or `None` if it has never issued
    /// one. Present so a caller can notice its key no longer matches.
    #[serde(default)]
    pub certificate: Option<CachedCertificate>,
}

/// The issuance allowance for one Endpoint (spec §8.6.1).
#[derive(Debug, Clone, Deserialize)]
pub struct IssueQuota {
    pub limit: u32,
    pub window_secs: u64,
    pub remaining: u32,
    #[serde(default)]
    pub reset_at: Option<String>,
}

/// What the proxy has cached for this Endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct CachedCertificate {
    /// SHA-256 of the certificate's SubjectPublicKeyInfo, base64url.
    pub spki_sha256: String,
    pub not_after: String,
}

/// A certificate issued against a CSR (spec §8.6.2).
///
/// **No key and no PKCS#12, and their absence is the point**: the key stayed on
/// the device, so anything needing a PKCS#12 is assembled by the side holding
/// it.
#[derive(Debug, Clone, Deserialize)]
pub struct IssuedCertificate {
    pub hostname: String,
    /// The full chain, leaf first.
    pub cert_pem: String,
    /// SHA-256 of the SubjectPublicKeyInfo, base64url. **Check this against the
    /// local key before using the certificate** — it is also what §8.6.4 will
    /// pin.
    pub spki_sha256: String,
    #[serde(default)]
    pub issued_at: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
}

/// Whether a create answered with something it just made, or with what was
/// already there.
///
/// **The status is the only place this is stated.** `request_json_with` drops
/// it on every success, which is why the grant ledger had to infer it from how
/// old `created_at` looked — a guess that is wrong in both directions: a slow
/// round trip makes a fresh grant look like an update, and an operator's grant
/// created seconds ago looks like ours
/// (`isekai_p2p::grants::already_existed`).
///
/// **This reports the status; it does not decide what the status means.** The
/// upsert answer is the documented `200`; that a fresh row is a `201` is this
/// workspace's assumption and is written down nowhere outside its own notes.
/// So a caller that acts on the difference has to weigh the two readings
/// separately — `isekai_p2p::grants::existed_before` is where that
/// weighing lives, and why.
///
/// [`Unknown`](Self::Unknown) is not a failure: which success status a route
/// uses is the proxy's to choose, and anything else simply says nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// `201` — this call created it.
    Fresh,
    /// `200` — it was already there, and came back unchanged.
    Existing,
    /// Some other success. Nothing to read; fall back to whatever the caller
    /// did before this existed.
    Unknown,
}

impl Made {
    fn from_status(status: u16) -> Self {
        match status {
            201 => Made::Fresh,
            200 => Made::Existing,
            _ => Made::Unknown,
        }
    }
}

pub mod reading {
    //! How each issuer route's answers are read.
    //!
    //! **Beside the routes, not beside the callers.** A [`Reading`] is the call
    //! site saying what a status means *on this route*, and when every caller
    //! writes its own, the same `409` ends up read three ways — which is exactly
    //! what `docs/p2p_sdk_surface_from_portal.md` §4.3 counted on the three revoke
    //! routes. These are stated once, where the route is, so a facade grouping them
    //! adds no semantics of its own (`p2p_sdk_design.md` D15).
    //!
    //! **Every one of them has `token_self_replacing: false`.** That flag says a
    //! `401`/`403` is a wait because some other loop is about to hand this caller a
    //! different token; on these routes nothing is — whoever asks mints its own
    //! Endpoint Token and a refusal here is settled.
    //!
    //! **Most agree, and the ones that do not are named rather than counted.**
    //! This said "nine of the ten" and was written when there were ten; the
    //! count was wrong for a long time and nothing could notice, so the
    //! exceptions are listed instead -- a stale name is a broken link, where a
    //! stale number is just prose:
    //!
    //! - [`GRANT_REVOKE`] names the two slugs a missing grant arrives as.
    //! - [`CERTIFICATE_ISSUE`] names the one kind that is an order still
    //!   running rather than a refusal.
    //! - [`TICKET_REDEEM`] and [`KEY_REDEEM`] say which refusals leave the
    //!   secret unspent.
    //!
    //! The rest are collections, plain creates, or routes whose absence cannot
    //! be read by status anyway (see [`KEY_REDEMPTIONS`] and
    //! [`TICKET_REVOKE`]); they are written as one value named `PLAIN` so that
    //! sharing it is visible, and still named one per route, so that the next
    //! route whose answers stop agreeing moves on its own.
    //!
    //! **Do not compare these by address.** Equal `const` values may share one
    //! static — measured: `std::ptr::eq(&reading::GRANT_CREATE,
    //! &reading::TICKET_REVOKE)` is `true` — so a pointer says nothing about which
    //! route an answer came from. What a reading is for is reading an answer; the
    //! route is what the caller asked.
    //!
    //! **The revokes are where D5 looked**, and what each of the three knows
    //! turned out to be different — which is why only one of them ended up
    //! saying anything:
    //!
    //! - the grant delete names its absence (`grant-not-found`), so it is read by
    //!   slug — the reading `portal-server` arrived at independently and that this
    //!   module now holds for both of them;
    //! - the Ticket revoke **cannot report absence at all**: an unknown id answers
    //!   `204` ([`super::ProxyClient::revoke_ticket`] says so), so there is nothing
    //!   on that route for a reading to say;
    //! - the Provisioning Key revoke has nothing recorded either way, so it says
    //!   nothing, which leaves an id that was never there a failure.
    //!
    //! That last one is the direction this errs in on purpose: reading absence into
    //! an answer that did not state it would report a revocation that may not have
    //! happened, and `isekai_p2p::grants` exists to avoid removing too much.
    use crate::outcome::{Missing, Reading};

    /// The reading a route with nothing to say takes: no status carries a
    /// meaning this route assigns, and no kind asks to be read against its own.
    ///
    /// Named so that the routes which share it say so, and so that the one
    /// which does not — [`GRANT_REVOKE`] — is visibly the exception.
    const PLAIN: Reading = Reading {
        not_found: Missing::Unremarkable,
        conflict: Missing::Unremarkable,
        token_self_replacing: false,
        retryable_kinds: &[],
        fixable_kinds: &[],
        gone_kinds: &[],
    };

    /// [`super::ProxyClient::create_grant`] — `POST /v1/peer/grants`.
    ///
    /// **The upsert answers in the status, not with a conflict**: a pair that
    /// already has a grant for this protocol comes back `200` and becomes
    /// [`super::Made::Existing`], so a `409` carries no meaning this route
    /// assigns.
    pub const GRANT_CREATE: Reading = PLAIN;

    /// [`super::ProxyClient::list_grants`] — `GET /v1/peer/grants`.
    ///
    /// A collection: it answers with however many there are, including none, so
    /// neither `404` nor `409` arises.
    pub const GRANT_LIST: Reading = PLAIN;

    /// [`super::ProxyClient::create_ticket`] — `POST /v1/peer/tickets`.
    ///
    /// **Several Tickets may be live for one protocol** (§8.12.2), unlike a
    /// pairing code, so there is nothing for a `409` to collide with.
    pub const TICKET_CREATE: Reading = PLAIN;

    /// [`super::ProxyClient::list_tickets`] — `GET /v1/peer/tickets`.
    pub const TICKET_LIST: Reading = PLAIN;

    /// [`super::ProxyClient::create_provisioning_key`] —
    /// `POST /v1/peer/provisioning-keys`.
    pub const KEY_CREATE: Reading = PLAIN;

    /// [`super::ProxyClient::list_provisioning_keys`] —
    /// `GET /v1/peer/provisioning-keys`.
    pub const KEY_LIST: Reading = PLAIN;

    /// [`super::ProxyClient::revoke_grant`] —
    /// `DELETE /v1/peer/grants/{grant_id}`.
    ///
    /// **By slug, and that is the whole point.** A grant that lapsed on its own
    /// TTL is not there to delete, which is an ending the caller asked for; but
    /// a `404` whose body is not problem+json — an intermediary's page, a wrong
    /// base path, a proxy without this route — arrives with `problem: None`,
    /// and reading *that* as "already gone" would drop a grant from a ledger
    /// while it still stands at the proxy. So both statuses stay
    /// `Unremarkable` and the two slugs carry the meaning.
    ///
    /// **One slug, and not the generic one.** `portal-server`'s copy of this
    /// reading matched a bare `not-found` as well, from its first version
    /// (#221) and defensively — nothing records this route answering it. That
    /// is too wide for a reading the whole surface shares: `read` consults
    /// `gone_kinds` *before* the status, so any answer whose problem `type`
    /// ends in `not-found` — a gateway's own RFC 7807 for a route it does not
    /// have, on any status — would read as "already gone", and
    /// `settle_grants` would call `Ledger::removed` on grants that all still
    /// stand. That is the silent half of the mistake the bodiless-`404`
    /// reasoning above guards against.
    ///
    /// So the specific slug only. If this route is ever observed answering the
    /// bare one, it can be added **with that observation recorded** — and the
    /// cost of being wrong this way round is loud: a lapsed grant's delete
    /// fails and says so, which is the direction `isekai_p2p::grants` exists
    /// to err in.
    ///
    /// **`portal-server` had reached the rest of this reading on its own**,
    /// which is what `p2p_sdk_surface_from_portal.md` §4.3 counted as the
    /// three revokes disagreeing; both of its call sites read this constant
    /// now instead of its own copy.
    pub const GRANT_REVOKE: Reading = Reading {
        not_found: Missing::Unremarkable,
        conflict: Missing::Unremarkable,
        token_self_replacing: false,
        retryable_kinds: &[],
        fixable_kinds: &[],
        gone_kinds: &["grant-not-found"],
    };

    /// [`super::ProxyClient::revoke_ticket`] —
    /// `DELETE /v1/peer/tickets/{ticket_id}`.
    ///
    /// **Nothing to read: absence does not arrive here.** An unknown id answers
    /// `204`, "since the state the caller wanted is the state there is"
    /// (§8.12.6, and that method's own documentation). So the `404` and `409`
    /// branches of this reading describe answers this route does not send —
    /// which is also the answer to one of the three disagreements §4.3
    /// counted: `--revoke-ticket` dropping a `404` through `?` could never
    /// have cost anybody anything, because there is no `404` to drop.
    pub const TICKET_REVOKE: Reading = PLAIN;

    /// [`super::ProxyClient::revoke_provisioning_key`] —
    /// `DELETE /v1/peer/provisioning-keys/{key_id}`.
    ///
    /// **Silent on absence, deliberately.** Unlike the Ticket revoke above,
    /// nothing records whether this route answers `204` or `404` for an id that
    /// was never there, and unlike the grant delete, no slug for it has been
    /// observed. Reading absence into an answer that did not state it would
    /// report a revocation that may not have happened — and this revoke is the
    /// one that also deletes the Grants the key made, so a caller believing it
    /// had happened is the expensive mistake. An id that was never there
    /// arrives as an ordinary failure until the route is observed saying
    /// otherwise.
    pub const KEY_REVOKE: Reading = PLAIN;

    /// [`super::ProxyClient::peer_connect_measured`] and
    /// [`super::ProxyClient::peer_connect_with_grant_measured`] —
    /// `POST /v1/peer/connect`.
    ///
    /// **`token_self_replacing` stays false, and the first draft had it true.**
    /// The flag covers `401` *and* `403` (see `outcome::read`), so turning it on
    /// to excuse a token about to be renewed would also read a refused Grant as
    /// "come back later" — and a caller would retry a settled refusal for as
    /// long as it cared to. The renewal task starts only once a session exists;
    /// the token this call presents was minted moments earlier, so nothing is
    /// replacing it mid-call.
    ///
    /// The `404` is left plain. The slug for a listener that is not there has
    /// not been observed on *this* route, and it is not invented here: the one
    /// this codebase knows, `listener-not-found`, belongs to the
    /// public-listener route, and assuming the connect route reuses it is the
    /// guess [`Reading::gone_kinds`] warns against.
    pub const PEER_CONNECT: Reading = PLAIN;

    /// [`super::ProxyClient::issue_capability`] —
    /// `POST /v1/peer-listeners/{listener_id}/capability`.
    ///
    /// **`PLAIN`, and the `404` is deliberately not read as the listener being
    /// gone.** The listener id is in the path, so a `404` plausibly means its
    /// lease lapsed -- but the slug for that has not been observed on this
    /// route, and [`PEER_CONNECT`] already says what inventing one costs: the
    /// `listener-not-found` this codebase knows "belongs to the public-listener
    /// route, and assuming the connect route reuses it is the guess
    /// [`Reading::gone_kinds`] warns against". Same guess, same answer.
    pub const CAPABILITY_ISSUE: Reading = PLAIN;

    /// [`super::ProxyClient::create_pairing_code`] —
    /// `POST /v1/peer/pairing-codes`.
    ///
    /// Nothing here can be already gone: it mints a code, and issuing one
    /// replaces whatever this Endpoint had for the protocol rather than
    /// conflicting with it.
    pub const PAIRING_CREATE: Reading = PLAIN;

    /// [`super::ProxyClient::get_connection`] —
    /// `GET /v1/peer/connections/{connection_id}`.
    ///
    /// **`PLAIN`, and a `404` is deliberately *not* read as the connection
    /// having gone.** It is tempting: `ListenerCommand::Bind` reads the
    /// connection before binding, under `Manual` the id crossed from somewhere
    /// else, and by the time it arrives the initiator may well have given up --
    /// so `Outcome::Vanished`, whose own documentation names this route's
    /// `404 connection-not-found`, looks like the right answer.
    ///
    /// It is the wrong one by status, for the reason [`GRANT_REVOKE`] gives
    /// about a path that carries a grant id: "a `404` whose body is not
    /// problem+json -- an intermediary's page, a wrong base path, a proxy
    /// without this route -- arrives with `problem: None`". A listener behind a
    /// misconfigured `proxy_url` would report every bind as "the connection is
    /// no longer there", and a caller following that arm's contract would
    /// forget each one while the proxy works fine and nothing points at the
    /// configuration.
    ///
    /// Reading it from the slug instead is what [`GRANT_REVOKE`] does, and
    /// `Reading` cannot express it here: `gone_kinds` answers `AlreadyGone`,
    /// which is "what was to be removed was already not there" and not this.
    /// A `vanished_kinds` beside it would say exactly this, and is not added
    /// for one route nothing branches on yet.
    pub const CONNECTION_READ: Reading = PLAIN;

    /// [`super::ProxyClient::certificate_parameters`] —
    /// `GET /v1/peer/certificate/parameters`.
    ///
    /// `PLAIN`, and the `404` is not even reached: the method answers `Ok(None)`
    /// for `404` and `405` alike, because a proxy that does not know the route
    /// is one that issues no certificates rather than one that lost something.
    /// Nothing on this route can be *already gone* -- it asks what the
    /// deployment is configured for.
    pub const CERTIFICATE_PARAMETERS: Reading = PLAIN;

    /// [`super::ProxyClient::issue_certificate`] — `POST /v1/peer/certificate`.
    ///
    /// **`certificate-unavailable` is a wait, and it is the only one.** The ACME
    /// order behind it may still be running, so the same CSR asked again is the
    /// right request. `certificate-rate-limited` is deliberately not here: it is
    /// the Endpoint's issuance quota and "clears in days, not seconds" -- the
    /// words [`Reading::retryable_kinds`] uses about this very route when it
    /// explains why that field is an allowlist.
    ///
    /// `endpoint_cert::issue_with_retries` already spends three short waits on
    /// `certificate-unavailable` before anything escapes, so a caller reading
    /// `Busy` here is being told the order is still running after those.
    pub const CERTIFICATE_ISSUE: Reading = Reading {
        retryable_kinds: &["certificate-unavailable"],
        ..PLAIN
    };

    /// [`super::ProxyClient::create_peer_listener`] —
    /// `POST /v1/peer-listeners` (spec §8.3.1).
    ///
    /// Nothing to add to the statuses: a `403` is the ceiling or the
    /// entitlement refusing the protocol asked for, which asking again asks
    /// again; `429` and `503` are waits by status. Standing a listener up names
    /// nothing that could already be gone.
    pub const LISTENER_CREATE: Reading = PLAIN;

    /// [`super::ProxyClient::list_reachable_listeners`] and
    /// [`super::ProxyClient::list_enrollable_listeners`] —
    /// `GET /v1/peer/listeners` (spec §8.10).
    ///
    /// **One reading for the two**, because they are one route and a query
    /// parameter: the statuses are the same, and the answers differ in what
    /// they list rather than in how a failure reads.
    ///
    /// Nothing here can be *already gone*. A listing of what this Endpoint may
    /// reach answers an empty list when the answer is "nothing", so a `404`
    /// would be the route missing rather than a listener — which is why
    /// `not_found` stays a failure.
    pub const LISTENER_LIST: Reading = PLAIN;

    /// [`super::ProxyClient::list_relays`] — `GET /v1/peer/relays`.
    ///
    /// **Its `None` is a success, not an absence.** A proxy that does not
    /// choose relays by proximity answers so on this route, and
    /// `list_relays` reports that as `Ok(None)` rather than as an error — so
    /// there is nothing here for a `404` or a `409` to mean.
    pub const RELAY_LIST: Reading = PLAIN;

    /// [`super::ProxyClient::pair_with_code`] — `POST /v1/peer/pair`.
    ///
    /// Nothing to add to the statuses: a code that is wrong, spent or expired
    /// is a refusal, and asking again with the same string asks the same rule.
    pub const PAIRING_REDEEM: Reading = PLAIN;

    /// [`super::ProxyClient::redeem_ticket`] —
    /// `POST /v1/peer/tickets/redeem`.
    ///
    /// **Its refusals are uniform on purpose** (§8.12.4): unknown, expired,
    /// revoked and already-spent arrive as one `403 ticket-invalid`, so that
    /// holding a ticket tells an attacker nothing about which. By status that
    /// is `Refused`, which is right — none of the four becomes true by asking
    /// again.
    ///
    /// **But two answers on this route leave the Ticket unspent**, and they are
    /// the reason [`Reading::fixable_kinds`] exists at all — its documentation
    /// and `outcome.rs`'s `a_fixable_kind_is_rejected_not_refused` both use this
    /// route as the example. `protocol-not-allowed` means the protocol asked
    /// for is outside the Ticket's ceiling, and `grant-quota-exceeded` means
    /// the owner is at their limit: read as refusals a caller throws a
    /// spendable Ticket away, and read as waits it resends the same doomed
    /// request on a timer. Named here, they are `Rejected` — fix it and send it
    /// again. (`400` is the third such answer and already `Rejected` by
    /// status.)
    pub const TICKET_REDEEM: Reading = Reading {
        fixable_kinds: &["protocol-not-allowed", "grant-quota-exceeded"],
        ..PLAIN
    };

    /// [`super::ProxyClient::redeem_provisioning_key`] —
    /// `POST /v1/peer/provisioning-keys/redeem`.
    ///
    /// `403 provisioning-key-invalid` folds unknown, expired, revoked and
    /// malformed into one answer (§8.13.6), which by status is `Refused` — and
    /// that is right, because none of the four changes by asking again. The two
    /// waits say so by status too: `429 provisioning-slots-exhausted` carries
    /// its `Retry-After`, and `503 provisioning-unavailable` is the issuer's
    /// JWKS coming back.
    ///
    /// **`provisioning-binding-invalid` is the one that must not be folded in**,
    /// and the route says so itself: presenting a 256-bit secret is not
    /// guesswork, so that answer means the key is real and the CI is
    /// misconfigured — wrong branch, wrong repository, missing audience.
    /// Read as `Refused` an operator cannot tell a leak from a typo, which is
    /// the distinction the proxy spent a separate slug on. Named here, it is
    /// `Rejected`: fix the job's identity and redeem again.
    pub const KEY_REDEEM: Reading = Reading {
        fixable_kinds: &["provisioning-binding-invalid"],
        ..PLAIN
    };

    /// [`super::ProxyClient::provisioning_redemptions`] —
    /// `GET /v1/peer/provisioning-keys/{key_id}/redemptions`.
    ///
    /// **The one of the ten that names a thing**, and still not a `404` that
    /// can be read by status. [`Reading::gone_kinds`] spells out why: *any*
    /// `404` whose body is not problem+json — an intermediary's page, a wrong
    /// base path, a proxy built without the route — arrives as `Problem {
    /// status: 404, problem: None }`, and §8.13.7 is new enough that the last
    /// of those is a live possibility. Reading it as
    /// [`Missing::Vanished`](crate::outcome::Missing::Vanished) would tell a
    /// caller "that key is not here" for a deployment that cannot answer at
    /// all. The slug that *would* carry it is not named here because this route
    /// has not been observed answering one, and a guess in a constant reads
    /// like a fact.
    pub const KEY_REDEMPTIONS: Reading = PLAIN;
}

/// A standing authorization for one Endpoint to reach one listener (spec §8.8).
///
/// Where a [`Capability`] is a one-shot token the owner has to carry to the
/// initiator, a grant is a record the owner keeps: it authorizes the same
/// Endpoint repeatedly and is revoked by deleting it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub grant_id: String,
    /// The Endpoint being reached. Not a listener — see [`ProxyClient::create_grant`].
    pub owner_endpoint: String,
    /// **Only the two fields above are required, and the rest are optional for
    /// the same reason [`TicketListener`] is lax.** A grant arrives from
    /// `POST /v1/peer/tickets/redeem` (§8.12.3), where failing to parse it
    /// means a single-use ticket already spent, a grant already created, and a
    /// caller told the call failed — deterministically, so retrying fails the
    /// same way. An id and the Endpoint it lets you reach are what any of this
    /// needs; a missing `created_at` is not worth that, and the fields below
    /// are shown rather than acted on.
    ///
    /// The spec requires all of them, and this is not a claim that it will not.
    /// It is that the cost of being wrong is paid once and cannot be undone.
    #[serde(default)]
    pub allowed_endpoint: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    /// `manual`, `pairing`, `owner_match`, `ticket` or `provisioning` — how
    /// this grant came to exist.
    #[serde(default)]
    pub origin: Option<String>,
    /// Which Provisioning Key opened this door. **Only when `origin` is
    /// `provisioning`.**
    ///
    /// Present because revoking a key has to find what it made (§8.13.7), and
    /// because it is how an owner reading a grant list answers "which key let
    /// this in". A Ticket-made grant carries no such id — the reasons differ,
    /// and §8.12.10 leaves that one open.
    #[serde(default)]
    pub provisioning_key_id: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    /// Absent means it stands until revoked.
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GrantList {
    grants: Vec<Grant>,
}

/// A pairing code to display (spec §8.9.1). Returned once and not re-fetchable.
#[derive(Clone, Deserialize)]
pub struct PairingCode {
    /// Eight characters, shown as `XXXX-XXXX`.
    pub code: String,
    /// The Endpoint whoever redeems this will be let in to.
    pub owner_endpoint: String,
    pub protocol: String,
    pub expires_at: String,
}
crate::redacted_debug!(PairingCode { owner_endpoint, protocol, expires_at } redacting { code });

/// How long a Ticket lasts, and how long what it makes lasts.
///
/// **A struct rather than two more positional `Option<u64>`.** These sat side
/// by side in `create_ticket`, which is how the wrong one gets passed: the
/// proxy clamps rather than complains, so a transposition shows up as an
/// access that lasts the wrong length rather than as an error. `create_ticket`
/// warns in prose that "they are different quantities and the second is not
/// capped by the first"; this is that warning where the compiler can read it.
/// Same reasoning as `portal-client`'s `Mapped`, for the same kind of mistake.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TicketBounds {
    /// How long the paper is good for. `None` takes the proxy's default.
    ///
    /// Clamps to 60..=86,400.
    pub ticket_ttl: Option<u64>,

    /// How long whoever presents it may stay — the lifetime of the Grant a
    /// redemption makes.
    ///
    /// **Not capped by `ticket_ttl`**: a 15-minute Ticket making a 1-hour Grant
    /// is the intended case. Clamps to the same range, and cannot be unlimited
    /// — a Ticket is for one-off work, and work that ends should not leave
    /// authorization behind.
    pub grant_ttl: Option<u64>,
}

/// What bounds a Provisioning Key: how long, how long for what it makes, and
/// how many at once.
///
/// **A struct for the reason [`TicketBounds`] is one**, and more so: these were
/// three adjacent `Option<u64>`, and the tests show what that reads like —
/// `create_provisioning_key("isekai-portal-v1", None, None, None, None, None)`
/// says nothing about which five things were left to the proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProvisioningBounds {
    /// How long the key may be redeemed. `None` takes the proxy's default.
    pub key_ttl: Option<u64>,

    /// How long each Grant a redemption makes may stand.
    pub grant_ttl: Option<u64>,

    /// How many Grants the key may have live at once.
    ///
    /// The slot count a `429 provisioning-slots-exhausted` is about: it is what
    /// makes a standing arrangement bounded rather than open-ended.
    pub max_live_grants: Option<u64>,
}

/// A Ticket, as returned by issuing one (spec §8.12.2).
///
/// Where a pairing code names the owner and waits for a person to read it off a
/// screen, a Ticket is a 256-bit secret handed over out of band, and **several
/// can be live for the same protocol at once** — which is the half of §8.12
/// that pairing cannot do. Whoever redeems it binds themselves to it.
#[derive(Clone, Deserialize)]
pub struct Ticket {
    /// The secret itself, `tkt1_`-prefixed. **Returned by this call only and
    /// never re-fetchable** — the proxy keeps a SHA-256 of it and nothing more.
    ///
    /// The one required field, and everything else here is optional **because
    /// of** that sentence. A response this cannot parse is a ticket the proxy
    /// has already minted and will never show again: the operator would get an
    /// error, no secret to hand over, and no `ticket_id` to revoke the thing
    /// with. A missing `created_at` is not worth that.
    pub ticket: String,
    #[serde(default)]
    pub ticket_id: Option<String>,
    #[serde(default)]
    pub owner_endpoint: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    /// How long the Grant made by redeeming this will last. Never unlimited.
    #[serde(default)]
    pub grant_ttl: Option<u64>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    /// When the Ticket itself stops being redeemable. Unrelated to `grant_ttl`.
    #[serde(default)]
    pub expires_at: Option<String>,
}
crate::redacted_debug!(
    Ticket {
        ticket_id,
        owner_endpoint,
        protocol,
        grant_ttl,
        label,
        created_at,
        expires_at,
    } redacting { ticket }
);

/// One row of `GET /v1/peer/tickets` (spec §8.12.5) — the issue response
/// without the secret, plus who used it.
#[derive(Debug, Clone, Deserialize)]
pub struct TicketRecord {
    pub ticket_id: String,
    pub protocol: String,
    pub grant_ttl: u64,
    #[serde(default)]
    pub label: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    /// **Absent until redeemed** — the key is missing rather than null.
    #[serde(default)]
    pub redemption: Option<TicketRedemption>,
}

/// Who redeemed a Ticket, and what it made (spec §8.12.5).
///
/// This is the owner's audit face. Without it, a Ticket handed out is a key cut
/// for nobody in particular.
#[derive(Debug, Clone, Deserialize)]
pub struct TicketRedemption {
    pub endpoint_id: String,
    pub grant_id: String,
    pub redeemed_at: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TicketList {
    tickets: Vec<TicketRecord>,
}

/// What redeeming a Ticket returns (spec §8.12.3).
#[derive(Debug, Clone, Deserialize)]
pub struct RedeemedTicket {
    /// Indistinguishable from any other Grant except that `origin` is
    /// `ticket` — and §8.12.3 is explicit that `connect` must not tell them
    /// apart.
    pub grant: Grant,
    /// §8.10's answer, delivered with the grant so redeeming does not have to
    /// be followed by a listing. **Empty is not a failure**: the authorization
    /// exists, the far side just has nothing listening yet.
    #[serde(default)]
    pub listeners: Vec<TicketListener>,
}

/// What binds a Provisioning Key to something other than its own possession
/// (spec §8.13.4).
///
/// **`audience` is absent on purpose.** The proxy takes it from operator
/// configuration and refuses to let a caller name one: a workload mints tokens
/// for whatever audience it asks for, so a key naming another service's
/// audience would accept the tokens that service is holding. The issue response
/// echoes the configured value so CI knows what to mint for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisioningBinding {
    /// Possession alone. **Never for a public repository's CI.**
    None,
    /// A workload identity token from `issuer` whose `sub` matches exactly.
    /// No wildcards and no prefixes — cross a branch or a repository by
    /// issuing another key.
    Oidc { issuer: String, subject: String },
    /// The redeeming Endpoint Token's `sub` must equal the key owner's.
    Sub,
    /// Its `tenant_id` must equal the key owner's. Refused when either side
    /// has none: "unset matches unset" would let any caller without a tenant
    /// through.
    Tenant,
}

impl ProvisioningBinding {
    fn to_json(&self) -> serde_json::Value {
        match self {
            ProvisioningBinding::None => serde_json::json!({ "type": "none" }),
            ProvisioningBinding::Sub => serde_json::json!({ "type": "sub" }),
            ProvisioningBinding::Tenant => serde_json::json!({ "type": "tenant" }),
            ProvisioningBinding::Oidc { issuer, subject } => serde_json::json!({
                "type": "oidc",
                "issuer": issuer,
                "subject": subject,
            }),
        }
    }
}

/// A binding as the proxy reports it (spec §8.13.3).
///
/// **`kind` is a `String` rather than an enum**, unlike [`ProvisioningBinding`]
/// which the caller constructs. A type this does not recognise must not stop a
/// listing from parsing — the request side has to name something the server
/// knows, but the response side only has to be readable, and §8.13.9 has adding
/// types as an open question.
#[derive(Debug, Clone, Deserialize)]
pub struct BindingView {
    /// **Defaulted, because this sits inside a response that must always
    /// parse.** [`ProvisioningKey`] documents why every field but the secret
    /// is optional: an issue response this cannot read has already cost a
    /// minted key and one of four quota slots. A `binding` object arriving
    /// without a `type` would otherwise fail the whole response — which is the
    /// hole that typing this field opened, since the `serde_json::Value` it
    /// replaced parsed anything.
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    /// **The value a caller cannot guess and cannot set.** The proxy takes it
    /// from its own configuration, so echoing it here is how whoever configures
    /// the far side learns what to mint for.
    #[serde(default)]
    pub audience: Option<String>,
}

/// What a key is tied to, if anything.
///
/// **The question a key listing exists to answer.** An unbound key is a bare
/// bearer secret -- fine on a machine you own, wrong in a public repository --
/// and an operator cannot act on that without being told which is which. Both
/// `portal-server`'s `--provisioning-keys` and `portal-client`'s
/// `--enrollment-keys` had the same classification written out by hand, the
/// second commented "the same as on the server's side", over the same
/// [`BindingView`] reached from two different records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound<'a> {
    /// Nothing. **Whoever holds the secret can use it.**
    Nothing,
    /// A workload identity token, and the subject it must carry when the answer
    /// named one.
    Oidc { subject: Option<&'a str> },
    /// A kind this reading does not break out. **Not "unknown to this
    /// build"**: `sub` and `tenant` are kinds it asks for
    /// ([`ProvisioningBinding`]) and they land here, because nothing branches
    /// on them -- every caller prints them as they arrived.
    ///
    /// Shown rather than guessed at: a binding nobody here recognises is still
    /// a binding, and calling it unbound would be the one wrong answer.
    Other(&'a str),
}

/// Read what a key is tied to.
///
/// **Absent and empty both read as [`Bound::Nothing`], and that is the point.**
/// `binding` is `Option` because a key may have none, and `BindingView::kind`
/// is `#[serde(default)]` so that an object arriving without a `type` cannot
/// fail the whole response -- which means an empty string reaches here. Reading
/// either as "bound to something" would tell an operator a bare bearer secret
/// is safe to commit.
///
/// **One route reads absence differently, on purpose.** In a *listing* an
/// absent `binding` means the key has none. In an *issue* response it means the
/// answer did not say, which `portal-server` reports as "not reported" rather
/// than as "nothing" -- an operator who passed `--binding-oidc` must not read
/// silence as "it took". Those sites answer `None` themselves and call this
/// with `Some`.
pub fn bound_to(binding: Option<&BindingView>) -> Bound<'_> {
    match binding {
        None => Bound::Nothing,
        Some(binding) => match binding.kind.as_str() {
            "" | "none" => Bound::Nothing,
            "oidc" => Bound::Oidc {
                subject: binding.subject.as_deref(),
            },
            other => Bound::Other(other),
        },
    }
}

/// A Provisioning Key as issued (spec §8.13.3).
///
/// **`key` is the only required field**, for the reason [`Ticket`] gives: it is
/// returned by this call and never again, so a response this cannot parse is a
/// key the proxy has minted, counted against a quota of four, and will never
/// show. The rest is shown rather than acted on.
///
/// The plaintext field is `key` here and `key_plaintext` on the Identity side.
/// The two servers genuinely differ, and Identity's §8.8.2 says why it does not
/// follow this one.
#[derive(Clone, Deserialize)]
pub struct ProvisioningKey {
    /// The secret, `pvk1_`-prefixed. **Store it now or lose it.**
    ///
    /// `key_plaintext` is accepted as well. Not because anything sends it —
    /// the proxy says `key` and §8.13.3 agrees — but because the cost of a
    /// name this cannot match is asymmetric: the key is already minted and
    /// counted against a quota of four, so the caller loses a slot rather than
    /// a round trip. The same argument put an alias on Identity's side, and it
    /// holds here whether or not the two ever drift.
    #[serde(alias = "key_plaintext")]
    pub key: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub owner_endpoint: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    /// How long a Grant made by redeeming this lasts. Never unlimited, and
    /// narrower than a Ticket's — §8.13.5's re-redemption is what that
    /// narrowness assumes.
    #[serde(default)]
    pub grant_ttl: Option<i64>,
    #[serde(default)]
    pub max_live_grants: Option<i64>,
    #[serde(default)]
    pub live_grants: Option<i64>,
    #[serde(default)]
    pub redemption_count: Option<i64>,
    /// Includes the `audience` the operator configured, which is the value CI
    /// has to mint for. **Not settable by the caller** — a key naming another
    /// service's audience would accept the tokens that service holds.
    #[serde(default)]
    pub binding: Option<BindingView>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    /// When the key stops being redeemable. Unrelated to `grant_ttl`.
    #[serde(default)]
    pub expires_at: Option<String>,
}
crate::redacted_debug!(
    ProvisioningKey {
        key_id,
        owner_endpoint,
        protocol,
        grant_ttl,
        max_live_grants,
        live_grants,
        redemption_count,
        binding,
        label,
        created_at,
        expires_at,
    } redacting { key }
);

/// One row of `GET /v1/peer/provisioning-keys` (spec §8.13.7) — the issue
/// response without the secret, plus how full the key is.
#[derive(Debug, Clone, Deserialize)]
pub struct ProvisioningKeyRecord {
    pub key_id: String,
    #[serde(default)]
    pub owner_endpoint: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub grant_ttl: Option<i64>,
    #[serde(default)]
    pub max_live_grants: Option<i64>,
    /// Slots in use right now. **Not a running total** — a Grant that expires
    /// or is revoked frees its slot.
    #[serde(default)]
    pub live_grants: Option<i64>,
    /// Redemptions within the retention window, counting repeats: a long-lived
    /// runner that re-redeems all day is many here and one row in
    /// [`ProvisioningRedemption`].
    #[serde(default)]
    pub redemption_count: Option<i64>,
    #[serde(default)]
    pub binding: Option<BindingView>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ProvisioningKeyList {
    /// **`keys`, which is not what Identity calls the same idea.** Not
    /// defaulted: a listing is idempotent and cheap to repeat, so a shape this
    /// cannot read should say so rather than read as "this Endpoint has no
    /// keys" — which is what somebody sees just before issuing past the quota.
    keys: Vec<ProvisioningKeyRecord>,
}

/// Who came in on a Provisioning Key, and how often (spec §8.13.7).
///
/// **This is the compensation, not a convenience.** §8.13.1 admits the key is a
/// bearer credential; being able to answer "which job came in on it" is part of
/// what makes that acceptable to run.
#[derive(Debug, Clone, Deserialize)]
pub struct ProvisioningRedemption {
    pub endpoint_id: String,
    #[serde(default)]
    pub grant_id: Option<String>,
    /// The workload's `sub`, when the binding is `oidc`. The assertion itself
    /// is verified and discarded; this is what it proved.
    #[serde(default)]
    pub binding_subject: Option<String>,
    #[serde(default)]
    pub first_redeemed_at: Option<String>,
    /// The most recent redemption.
    #[serde(default)]
    pub redeemed_at: Option<String>,
    /// **Counted rather than inferred from the row count.** The record is
    /// unique per `(key, endpoint)` and re-redemption updates it, so rows count
    /// Endpoints and this counts visits.
    #[serde(default)]
    pub redeem_count: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct ProvisioningRedemptionList {
    redemptions: Vec<ProvisioningRedemption>,
}

/// What redeeming a Provisioning Key returns (spec §8.13.5).
///
/// **The same shape a Ticket redemption answers in**, deliberately, so that a
/// client which already redeems tickets needs no second parser — the proxy's
/// own handler says as much. The difference is in the grant: `origin` is
/// `provisioning` and `provisioning_key_id` names the key.
pub type RedeemedProvisioningKey = RedeemedTicket;

/// A listener named in a redemption response.
///
/// **Laxer than [`ReachableListener`], and kept that way after the question was
/// settled.** §8.12.3 used to say this array was §8.10's while printing an
/// example without `owner_endpoint` or `expires_at`; the spec now says those
/// are present and that "same content" never meant "optional". So the shorter
/// shape should not arrive.
///
/// This still does not require them, because of what requiring them costs when
/// one does go missing: a redemption that *succeeded* is reported as an error,
/// with the ticket single-use and already spent, the grant already created, and
/// nothing to retry — the spec makes the same point in that paragraph. Anything
/// absent here can be had from [`RedeemedTicket::grant`] or a later listing; a
/// spent ticket cannot.
#[derive(Debug, Clone, Deserialize)]
pub struct TicketListener {
    pub listener_id: String,
    pub protocol: String,
    #[serde(default)]
    pub owner_endpoint: Option<String>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

/// The URI scheme a pairing QR carries.
///
/// A QR holding the bare code scans to eight characters and nothing happens —
/// the phone shows the text and the person still has to find the app and type
/// it. A URI is what lets the scan land somewhere. This is settled here rather
/// than at each display site so the desktop apps and the mobile ones agree on
/// it before the mobile QR capture exists to disagree.
const PAIRING_SCHEME: &str = "isekai://pair?code=";

/// The parameter a pairing QR names its owner's Endpoint ID in.
const PAIRING_ENDPOINT_PARAM: &str = "ep";

/// What to put in a pairing QR for [`code`](PairingCode::code), shown by the
/// Endpoint `endpoint_id`: `isekai://pair?code=<code>&ep=<endpoint_id>`.
///
/// **The Endpoint ID in full** (Proxy spec §8.6.6, "起点の強化"). The code
/// commits to nothing, and it is the proxy that says which Endpoint a code
/// belongs to; the ID beside it is what the scanning side holds that answer
/// to, so that the first pairing trusts neither the proxy nor Identity. A
/// short fingerprint would not do: the proxy knows the real ID in advance and
/// has all the time it likes to find a key whose ID starts the same way.
///
/// An ID that is not one in full is left out, and the QR is then the code
/// alone: a reader refuses a cut-short one rather than pairing without it, so
/// putting it in would make the QR unusable.
pub fn pairing_uri(code: &str, endpoint_id: &str) -> String {
    // The code alphabet is digits and uppercase letters plus the display dash,
    // and an Endpoint ID is `ep:` and lowercase hex, so nothing here needs
    // escaping.
    if is_full_endpoint_id(endpoint_id) {
        format!("{PAIRING_SCHEME}{code}&{PAIRING_ENDPOINT_PARAM}={endpoint_id}")
    } else {
        format!("{PAIRING_SCHEME}{code}")
    }
}

/// What a scanned, pasted or typed pairing value carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingInput {
    /// The code to redeem.
    pub code: String,
    /// The Endpoint ID the QR named beside the code — `None` for a code typed
    /// in, or a QR from before IDs were put in it. **The pairing has to come
    /// back with this Endpoint** ([`PairingInput::check`]).
    pub endpoint: Option<String>,
}

/// Why a pairing value was refused before anything was sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingInputError {
    /// The QR names an Endpoint, but not one in full.
    #[error(
        "the pairing QR names an Endpoint that is not one in full ({0}); refusing it rather \
         than pairing without it"
    )]
    NotAnEndpointId(String),
    /// The QR names more than one Endpoint.
    #[error("the pairing QR names more than one Endpoint; refusing it")]
    SeveralEndpoints,
}

/// A pairing made with an Endpoint other than the one its QR named.
///
/// **The proxy answered for somebody else**: the code was its to map to an
/// Endpoint, and it mapped it elsewhere. Nothing is recorded and nothing should
/// be connected to. The Grant it made stays at the proxy — only its owner may
/// revoke one (spec §8.8.3) — and lets this device reach that Endpoint, which
/// it will not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the pairing QR named {scanned}, but the proxy paired this device with {answered}; \
     not the Endpoint that showed the code, so the pairing is refused"
)]
pub struct PairedWithAnother {
    /// The Endpoint the QR named.
    pub scanned: String,
    /// The Endpoint the proxy paired with.
    pub answered: String,
}

impl PairingInput {
    /// Read `input`: our pairing URI, with or without an Endpoint ID, or a bare
    /// code as typed.
    ///
    /// A bare value is not validated, as for [`pairing_code_from_input`]: the
    /// proxy decides whether a code is real. **An Endpoint ID is**, since it is
    /// this side's to check, and one that is not in full is refused rather
    /// than dropped — dropping it would turn a QR that was tampered with into
    /// a pairing that trusts the proxy.
    pub fn parse(input: &str) -> Result<Self, PairingInputError> {
        let Some(code) = pairing_code_in_uri(input) else {
            return Ok(Self {
                code: input.trim().to_owned(),
                endpoint: None,
            });
        };
        let query = input
            .trim()
            .strip_prefix(PAIRING_SCHEME)
            .unwrap_or_default()
            .split('#')
            .next()
            .unwrap_or_default();
        let mut named = query.split('&').skip(1).filter_map(|param| {
            param
                .strip_prefix(PAIRING_ENDPOINT_PARAM)
                .and_then(|rest| rest.strip_prefix('='))
        });
        let endpoint = match (named.next(), named.next()) {
            (None, _) => None,
            (Some(_), Some(_)) => return Err(PairingInputError::SeveralEndpoints),
            (Some(id), None) => {
                let id = id.trim();
                if !is_full_endpoint_id(id) {
                    return Err(PairingInputError::NotAnEndpointId(id.to_owned()));
                }
                Some(id.to_owned())
            }
        };
        Ok(Self {
            code: code.to_owned(),
            endpoint,
        })
    }

    /// Hold the Endpoint a pairing made a Grant to reach, `answered`, to the
    /// one the QR named. Nothing to hold it to for a code typed in.
    pub fn check(&self, answered: &str) -> Result<(), PairedWithAnother> {
        match &self.endpoint {
            Some(scanned) if scanned != answered => Err(PairedWithAnother {
                scanned: scanned.clone(),
                answered: answered.to_owned(),
            }),
            _ => Ok(()),
        }
    }
}

/// The pairing code inside a scanned value, or `None` when it is not one of
/// ours.
///
/// A camera pointed at the world reads whatever is in front of it — a poster, a
/// wifi QR, a URL — and handing any of that to the proxy would spend a request
/// to be told it is not a code. Only the scheme this project puts in its own QR
/// counts, which is why that prefix is defined once, here.
///
/// A scanner may hand back more than was encoded, so the code runs to the first
/// character that could not be part of one.
pub fn pairing_code_in_uri(input: &str) -> Option<&str> {
    let rest = input.trim().strip_prefix(PAIRING_SCHEME)?;
    let code = rest.split(['&', '#']).next().unwrap_or(rest).trim();
    (!code.is_empty()).then_some(code)
}

/// Recover a pairing code from whatever was scanned, pasted or typed.
///
/// Accepts both the URI and the bare code, because those are the two things
/// that end up in the field: one from a scanner, one from someone reading the
/// screen. A bare value is not validated — the proxy decides whether a code is
/// real, and this only has to stop the scheme prefix from being sent as part of
/// it. A scan should go through [`pairing_code_in_uri`] instead, which says no
/// to everything that is not ours.
pub fn pairing_code_from_input(input: &str) -> String {
    match pairing_code_in_uri(input) {
        Some(code) => code.to_owned(),
        None => input.trim().to_owned(),
    }
}

/// The audience a `binding` assertion is minted for when it is the **proxy**
/// that checks it (spec §8.13.5).
///
/// **Not Identity's.** The two servers take their audience from operator
/// configuration and refuse to let a caller name one, and the defaults differ
/// on purpose: a token minted for one is refused by the other. `isekai-p2p`'s
/// `IDENTITY_AUDIENCE` is the other half of the same rule.
///
/// Stated here because the route that checks it is here, and because it was
/// written out twice in `portal-*` before this — a constant that has to agree
/// with a server is the worst kind to keep two copies of.
pub const PROXY_AUDIENCE: &str = "isekai-proxy";

/// The fixed prefix on a Ticket secret (spec §8.12.2).
///
/// **Not a secret and not decoration.** It is there so that secret scanners and
/// `grep` can both find one that has escaped into a log or a commit.
pub const TICKET_PREFIX: &str = "tkt1_";

/// The fixed prefix on the one-string form below (spec §8.12.8).
pub const TICKET_TRANSFER_PREFIX: &str = "iskt1_";

/// A Provisioning Key's prefix (spec §8.13.3).
///
/// Fixed and not secret, so that a secret scanner can find one — and
/// **different from Identity's `enr1_` on purpose**: whoever picks a leaked one
/// up can tell at a glance which server to revoke it at.
pub const PROVISIONING_KEY_PREFIX: &str = "pvk1_";

/// An Enrollment Key's prefix (Identity §8.8.2).
pub const ENROLLMENT_KEY_PREFIX: &str = "enr1_";

/// Every secret prefix worth keeping out of a log, longest first.
///
/// **Longest first matters**: `iskt1_` must not be matched as an `i` followed
/// by `tkt1_`, which would leave the `iskt1_` visible and redact from the wrong
/// offset.
const SECRET_PREFIXES: [&str; 4] = [
    TICKET_TRANSFER_PREFIX,
    TICKET_PREFIX,
    PROVISIONING_KEY_PREFIX,
    ENROLLMENT_KEY_PREFIX,
];

/// The authority a proxy base URL names — `link.isekai.tools:6443`.
///
/// Shared so that the side writing a hand-over string and the side checking one
/// agree on what counts as "the same proxy". Falls back to the whole input
/// rather than erroring: a proxy URL that does not parse is a problem the
/// connect reports far better than this can.
pub fn proxy_authority(proxy_url: &str) -> &str {
    let rest = proxy_url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(proxy_url);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

/// Whether a transfer may be redeemed at the proxy a caller is configured for.
///
/// **The address is compared, never followed.** Redeeming sends the caller's
/// Endpoint Token to whichever proxy is used, so a link naming another
/// deployment has to be refused rather than obeyed — whoever trusts it points
/// their own configuration there, which is also where the Grant it makes will
/// live.
///
/// **Case-insensitively, because host names are.** A Ticket issued against
/// `Link.example…` must not be refused by a caller on the lowercase URL over
/// two addresses that read the same; what it still has to be is the host the
/// operator passed. A transfer naming no proxy — which is what a bare `tkt1_`
/// becomes — is for whichever proxy the caller is already using.
///
/// `configured` is an authority, as [`proxy_authority`] returns: comparing a
/// URL against it would never match.
///
/// Stated here because two callers need the same answer and each writes its own
/// sentence about it (`portal-client`'s `--redeem` and `isekai-sdk`'s
/// `redeem`); a rule that must agree across callers is the kind this module
/// keeps (`p2p_sdk_design.md` D15).
pub fn ticket_is_for(transfer: &TicketTransfer, configured: &str) -> bool {
    transfer.proxy.is_empty() || transfer.proxy.eq_ignore_ascii_case(configured)
}

/// A Ticket together with where to redeem it (spec §8.12.8).
#[derive(Clone, PartialEq, Eq)]
pub struct TicketTransfer {
    /// Where to redeem it: an **authority**, not a URL —
    /// `link.isekai.tools:6443`. The scheme is always `https`.
    ///
    /// **[`ticket_transfer`] always writes the port**, which §8.12.8 asks for:
    /// a bare host means 443, and this project's proxies are not there, so
    /// omitting it would leave the port to be told separately — the out-of-band
    /// step the one-string form exists to remove.
    ///
    /// A bare host can still *arrive*, since the spec permits one, and it is
    /// carried through as written rather than filled in. Whoever compares this
    /// against their own proxy is then comparing 443 against 443, which is what
    /// the shorter form meant.
    pub proxy: String,
    /// The `tkt1_` secret.
    pub ticket: String,
}
crate::redacted_debug!(TicketTransfer { proxy } redacting { ticket });

#[derive(Serialize, Deserialize)]
struct TicketTransferBody {
    p: String,
    t: String,
}

/// Pack a Ticket and its proxy into the one string to hand over.
///
/// **A Ticket on its own does not say where to spend it.** The redeeming side
/// needs a proxy to talk to, and asking whoever received it to also be told a
/// hostname is how half of them end up at the wrong one. §8.12.8 settles the
/// shape; this is that shape, in one place, so the two portal binaries cannot
/// disagree about it.
pub fn ticket_transfer(proxy: &str, ticket: &str) -> String {
    let body = TicketTransferBody {
        p: proxy.to_owned(),
        t: ticket.to_owned(),
    };
    // Unwrap: the value is two owned `String`s in a struct with no map keys
    // that can collide, so this cannot fail.
    let json = serde_json::to_vec(&body).expect("ticket transfer body is serialisable");
    format!(
        "{TICKET_TRANSFER_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
    )
}

/// Unpack what [`ticket_transfer`] made, or `None` if it is not one.
///
/// Also accepts a bare `tkt1_` secret, which arrives when someone was told the
/// proxy separately — the proxy is then empty and the caller uses its own. What
/// is *not* accepted is anything else, so a mistyped paste costs a message here
/// rather than a request and a `403`.
pub fn ticket_from_transfer(input: &str) -> Option<TicketTransfer> {
    let input = input.trim();
    // A link may carry it in the fragment, which §8.12.8 recommends over a path
    // or a query precisely so it stays out of Referer and access logs. Taking
    // the part after `#` costs nothing and means a copied link works.
    let input = input.rsplit('#').next().unwrap_or(input).trim();
    if let Some(encoded) = input.strip_prefix(TICKET_TRANSFER_PREFIX) {
        // **Both padding modes.** This encodes without, as §8.12.8's example
        // does, but `URL_SAFE_NO_PAD` *rejects* padding rather than tolerating
        // it — and padded urlsafe base64 is what the common encoders produce by
        // default (Python's `urlsafe_b64encode` among them). Two payload
        // lengths in three end up padded, so a proxy UI or a second
        // implementation emitting the same format would have every other
        // ticket refused here as "not a ticket". Strict out, liberal in.
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
            .ok()?;
        let body: TicketTransferBody = serde_json::from_slice(&raw).ok()?;
        if !body.t.starts_with(TICKET_PREFIX) {
            return None;
        }
        return Some(TicketTransfer {
            proxy: body.p,
            ticket: body.t,
        });
    }
    input.starts_with(TICKET_PREFIX).then(|| TicketTransfer {
        proxy: String::new(),
        ticket: input.to_owned(),
    })
}

/// Which kind of secret this text begins with, if any.
///
/// **The companion to [`redact_secrets`], and they belong together.** Redacting
/// keeps a secret out of a log after somebody has mistyped; this is what stops
/// the mistyping from sending it anywhere. A guard that knew only about Tickets
/// while the redaction knew about four kinds would keep the quieter half of the
/// promise.
///
/// Matches the prefix only, so it says "this looks like a Provisioning Key",
/// never "this is a valid one" — the point is to refuse before anything is
/// sent, not to judge the value.
pub fn secret_prefix(input: &str) -> Option<&'static str> {
    // Longest first, so `iskt1_` is not reported as `tkt1_` after an `i`.
    SECRET_PREFIXES
        .iter()
        .copied()
        .find(|prefix| input.starts_with(prefix))
}

/// Replace the body of anything that looks like a secret with `…`.
///
/// Covers all four: Tickets and their transfer envelopes (§8.12.8),
/// Provisioning Keys (§8.13.3) and Enrollment Keys (Identity §8.8.2). Both
/// specs ask clients to keep these out of their own logs, and the reason every
/// prefix is fixed is so that this is a substring search rather than a
/// judgement. Applied to text about to be printed or logged, not to values in
/// flight.
///
/// **The two keys belong here as much as a Ticket does**, and more: a Ticket is
/// single-use, while a key is a standing arrangement that a scanner would find
/// weeks later in a CI log.
pub fn redact_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((at, prefix)) = SECRET_PREFIXES
        .iter()
        .filter_map(|p| rest.find(p).map(|at| (at, *p)))
        .min_by_key(|(at, p)| (*at, std::cmp::Reverse(p.len())))
    {
        out.push_str(&rest[..at]);
        out.push_str(prefix);
        out.push('…');
        let after = &rest[at + prefix.len()..];
        // The secret runs to the first character base64url cannot contain.
        let end = after
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// A connection state to filter a listing by (spec §8.5.2).
///
/// Typed rather than a string because the proxy answers `400` to anything it
/// does not recognise — a set fixed by the spec is better spelled out than
/// spelled wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStateFilter {
    Relay,
    HolePunching,
    Direct,
    Closed,
    Failed,
}

impl ConnectionStateFilter {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::HolePunching => "hole_punching",
            Self::Direct => "direct",
            Self::Closed => "closed",
            Self::Failed => "failed",
        }
    }
}

/// A relay this Endpoint could be sent through, as `GET /v1/peer/relays`
/// offers it (the relay proximity plan §4.2).
///
/// The list is this Endpoint's own tenant pool plus the operator's, because one
/// listener serves same-tenant and cross-tenant connections alike and both have
/// to be measured. It is bounded at 16 and only contains nodes that could
/// actually serve, so every entry is worth a probe.
#[derive(Debug, Clone, Deserialize)]
pub struct RelayCandidate {
    pub dp_id: String,
    /// Where to reach it — the origin a leg would be dialled at, and so also
    /// the one to measure.
    pub base_url: String,
    /// The relay's certificate pins, as the control plane knows them.
    #[serde(default)]
    pub spki_sha256: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RelayCandidateList {
    #[serde(default)]
    relays: Vec<RelayCandidate>,
}

/// One measurement, in the shape both places that take one expect
/// (the relay proximity plan §5).
///
/// **`rtt_ms: None` means measured and unreachable, and it is not the same as
/// leaving the entry out.** Omitting says "not measured", and the control plane
/// reads the two differently: an unreachable relay is dropped from *this*
/// session's candidates, while an unmeasured one simply does not rank. Getting
/// this wrong is how a relay that has gone dark keeps being chosen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRttSample {
    pub dp_id: String,
    /// Milliseconds, or `None` for measured-and-unreachable.
    ///
    /// Serialized even when `None` — that null *is* the message.
    pub rtt_ms: Option<u32>,
}

/// Which address families this Endpoint reached one relay in, over the socket
/// mode a relay leg uses (the relay address-family plan §4-4).
///
/// **Only what was measured and worked.** An absent family means "nothing to
/// say", never "that family is broken" — the initiator cannot produce negative
/// evidence at all, because a sample that only resolves at `per_relay` is
/// dropped by a collection deadline of half the budget, and a dropped sample is
/// an omission. Building on positive evidence is what makes both ends' reports
/// mean the same thing (plan Q3).
///
/// The control plane intersects the two ends' sets. An empty intersection means
/// no family is named in the answer, which is today's behaviour (Q5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayReach {
    pub dp_id: String,
    /// `"v4"` / `"v6"`, in the wire spelling the control plane reads — the
    /// same one `RelayInfo.family` comes back in.
    ///
    /// Strings rather than an enum because this module builds without the
    /// `msquic` feature, while the `AddressFamily` the measurement produces
    /// lives behind it. [`transport::family_name`](crate::transport::family_name)
    /// is the one place that spelling is decided.
    ///
    /// Never empty on the wire. An entry with no families says nothing that
    /// leaving the entry out does not, and invites a reader to take it as
    /// "this relay works in neither family" — which a probe that timed out
    /// does not establish. [`reach_field`] drops such entries, so the
    /// invariant holds for every caller rather than only the careful ones.
    pub families: Vec<String>,
}

/// The `relay_reach` field for a request body, or `None` to leave it out.
///
/// **Absent means "nothing to report this round", not "the set is empty".**
/// Every route that carries this replaces the stored set, so a round that
/// measured no families must not be able to erase a set measured earlier. That
/// split is easy to reach: the round-trip probe runs on a connected socket and
/// survives the QMUX/TCP fallback, while a family landing counts only on an
/// unconnected binding — so a host that moves onto a network blocking UDP/443,
/// or behind a CLAT translator, reports good round trips and no families at
/// all. Sending `[]` there would cost the control plane a good set for the
/// next half hour.
///
/// Entries with no families are dropped for the same reason one of them is not
/// worth sending alone.
fn reach_field(reach: &[RelayReach]) -> Option<serde_json::Value> {
    let worth_sending: Vec<&RelayReach> = reach
        .iter()
        .filter(|entry| !entry.families.is_empty())
        .collect();
    if worth_sending.is_empty() {
        return None;
    }
    Some(serde_json::json!(worth_sending))
}

/// A listener this Endpoint can reach or enrol on (spec §8.10).
#[derive(Debug, Clone, Deserialize)]
pub struct ReachableListener {
    pub listener_id: String,
    /// The Endpoint running it. Unlike `listener_id` this survives a restart,
    /// so it is what identifies the device a grant was made against.
    pub owner_endpoint: String,
    pub protocol: String,
    /// Whatever the owner put there — typically a display name.
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ReachableListenerList {
    listeners: Vec<ReachableListener>,
}

impl PeerConnection {
    /// The statements in [`PeerConnection::video_key_log`]: none when the
    /// field is absent or `null`, and an error for anything else that is not
    /// a list of statements.
    pub fn key_log(&self) -> Result<Vec<Statement>, KeyLogError> {
        match &self.video_key_log {
            serde_json::Value::Null => Ok(Vec::new()),
            log => serde_json::from_value(log.clone())
                .map_err(|e| KeyLogError::Unreadable(e.to_string())),
        }
    }

    /// Who is on the other end, from `caller`'s point of view.
    ///
    /// Which field carries it depends on which call produced this: the connect
    /// response names the peer directly, while the reads name both parties and
    /// leave it to the reader to work out which one it is not. Asking here
    /// keeps callers from having to know that.
    pub fn other_party(&self, caller: &str) -> Option<&str> {
        if let Some(peer) = self.peer_endpoint.as_deref() {
            return Some(peer);
        }
        match (
            self.initiator_endpoint.as_deref(),
            self.target_endpoint.as_deref(),
        ) {
            (Some(initiator), Some(target)) if initiator == caller => Some(target),
            (Some(initiator), Some(_)) => Some(initiator),
            (Some(initiator), None) => Some(initiator),
            (None, other) => other,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ConnectionList {
    connections: Vec<PeerConnection>,
    /// Set when the proxy cut the list short (spec §8.5.3).
    #[serde(default)]
    truncated: bool,
}

/// What listing a listener's connections found.
#[derive(Debug, Clone)]
pub struct ListenerConnections {
    pub connections: Vec<PeerConnection>,
    /// The proxy had more than it would return. Whoever is waiting beyond the
    /// cut is not in `connections`, so this must not be treated as "all of
    /// them" (spec §8.5.3).
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerConnection {
    pub connection_id: String,
    pub state: String,
    pub listener_id: String,
    pub protocol: String,
    /// The other party, as `POST /v1/peer/connect` names it. **Only that
    /// response carries it** — the connection reads (`GET /v1/peer/connections/{id}`
    /// and the listener's listing) name both parties explicitly instead, so
    /// this is `None` there. Use [`Self::other_party`] rather than reaching for
    /// it directly.
    #[serde(default)]
    pub peer_endpoint: Option<String>,
    /// Present on the connection reads (spec §8.5.1, §8.5.3).
    #[serde(default)]
    pub initiator_endpoint: Option<String>,
    /// Present on the connection reads (spec §8.5.1, §8.5.3).
    #[serde(default)]
    pub target_endpoint: Option<String>,
    #[serde(default)]
    pub relay: Option<RelayInfo>,
    /// **The initiator's relay ticket**, carried in the `connect` response so
    /// it does not cost a second round trip (spec §8.14.1).
    ///
    /// `None` from a proxy that predates §8.14 — and, rarely, from one that
    /// could not sign. Either way the leg is opened without a ticket, which
    /// such a proxy accepts (`--relay-require-ticket` false) and a newer one
    /// refuses with `relay-ticket-required`. Only this response carries it; the
    /// connection reads never do.
    #[serde(default)]
    pub ticket: Option<RelayTicket>,
    #[serde(default)]
    pub relay_session_id: Option<String>,
    /// Where this connection's relay answers, when the control plane chose a
    /// registered one.
    ///
    /// **The target's only way to learn it.** The initiator is handed a
    /// `masque_uri`; a listener sees connections and nothing else, so without
    /// this it has nowhere to bind but the control plane — which is not where
    /// its ticket may be redeemed.
    #[serde(default)]
    pub relay_base_url: Option<String>,
    /// The address family to dial `relay_base_url` in — the **listener's** copy
    /// of [`RelayInfo::family`].
    ///
    /// **Repeated rather than shared because a listener does not read
    /// `relay`.** It takes `relay_base_url` from here (see that field), so a
    /// family carried only inside `relay` would reach the initiator and leave
    /// the listener dialling whatever it would have dialled anyway — and one
    /// end choosing is worse than neither, since it is the *pair* that has to
    /// match. The two are expected to agree; this one is what a listener acts
    /// on (plan Q4).
    #[serde(default)]
    pub relay_family: Option<String>,
    /// **The listener Endpoint's** name — the loopback FQDN the proxy assigned
    /// it — which the initiator dials its own QUIC at, so it can validate the
    /// per-Endpoint certificate the listener downloaded. `None` when the proxy
    /// has relay certificates disabled: the initiator then falls back to
    /// dialing `127.0.0.1` unvalidated, with nothing to hold a name against.
    ///
    /// **The name is the protocol's, and dates from when the only initiator was
    /// a camera viewer.** It is on the wire, so it stays here;
    /// `InitiatorSession::peer_hostname` is what callers above read it through,
    /// and nothing in this stack says "video" about it any more.
    #[serde(default)]
    pub video_host: Option<String>,
    /// The target's own statement about the key its certificate is for
    /// (spec §8.6.5), to be checked before dialing and then pinned in the
    /// handshake.
    ///
    /// **Absent is the ordinary case today** and means only that there is
    /// nothing to pin — a target that has not published one, or a proxy that
    /// does not carry the field. A statement that is *present and wrong* is the
    /// opposite of ordinary and must stop the connection.
    #[serde(default)]
    pub video_attestation: Option<Attestation>,
    /// The target's key history after the `known_key_seq` the request gave
    /// (Proxy spec §8.6.6) — all of it when none was given. Empty for a target
    /// that has never rotated, and from a proxy that does not carry the field.
    ///
    /// **Not to be believed because the proxy sent it**: it is self-verifying,
    /// and [`crate::key_log::KeyHistory::apply`] is what checks it.
    ///
    /// **Kept as it arrived and read by [`PeerConnection::key_log`]**, so that
    /// a history this build cannot read — `null`, or a statement of a shape it
    /// does not know — fails the pin it would have fed, and not the whole
    /// connect response. A connection with nothing to pin does not need it.
    #[serde(default)]
    pub video_key_log: serde_json::Value,
    #[serde(default)]
    pub candidates: Vec<Candidate>,
    #[serde(default)]
    pub peer_candidates: Vec<Candidate>,
    #[serde(default)]
    pub established_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

/// The P2P control-plane client.
#[derive(Clone)]
pub struct ProxyClient<T> {
    transport: T,
    key: EndpointIdentity,
    /// Shared so it can be replaced under a live client.
    ///
    /// An Endpoint Token lasts minutes (spec §5.3 recommends 5–15), while the
    /// client outlives it by hours — so it has to be renewed in place. Rebuilding
    /// the client instead would rebuild `transport`, and for the MASQUE transport
    /// that means tearing down the tunnel every relay leg is running over.
    ///
    /// Every clone of this client sees a replacement, which is the point: the
    /// sessions hand clones around and there is only ever one current token.
    endpoint_token: Arc<RwLock<String>>,
}

impl<T: ControlPlaneTransport> ProxyClient<T> {
    /// Create a client with an HTTP/3 transport, the Endpoint key (for PoP) and
    /// the Endpoint Token obtained from the Identity API.
    pub fn new(transport: T, key: EndpointIdentity, endpoint_token: impl Into<String>) -> Self {
        Self {
            transport,
            key,
            endpoint_token: Arc::new(RwLock::new(endpoint_token.into())),
        }
    }

    /// The Endpoint this client speaks for.
    pub fn endpoint_id(&self) -> &str {
        self.key.endpoint_id()
    }

    /// The Endpoint Token in force right now.
    ///
    /// The one source of truth for it: a relay leg opened later has to carry the
    /// current token, not the one the session started with.
    pub fn endpoint_token(&self) -> String {
        self.endpoint_token
            .read()
            .expect("endpoint token lock poisoned")
            .clone()
    }

    /// The same Endpoint, over a transport to somewhere else.
    ///
    /// **For the routes that do not live at the control plane.** Since §8.14 a
    /// relay leg's lease is replaced at the *data plane* — the relay's own host,
    /// not the one that chose it — so renewing means addressing a different
    /// origin with the same identity.
    ///
    /// **The token cell is shared, not copied.** Building a second client with
    /// [`new`](Self::new) would give it a token frozen at that instant, and a
    /// lease loop outlives an Endpoint Token by hours: it would start failing
    /// with `token-expired` a few minutes in, on a route whose retries look
    /// exactly like a relay being slow. Sharing means the renewal that replaces
    /// the token on the control-plane client replaces it here too.
    /// This client's transport, for a caller that needs to ask it something.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn with_transport<U: ControlPlaneTransport>(&self, transport: U) -> ProxyClient<U> {
        ProxyClient {
            transport,
            key: self.key.clone(),
            endpoint_token: Arc::clone(&self.endpoint_token),
        }
    }

    /// Use `endpoint_token` from now on, on this client and every clone of it.
    ///
    /// The next request carries it; requests already in flight carry the old one
    /// and are not retried, which is why renewal happens before expiry rather
    /// than in response to a 401.
    pub fn set_endpoint_token(&self, endpoint_token: impl Into<String>) {
        *self
            .endpoint_token
            .write()
            .expect("endpoint token lock poisoned") = endpoint_token.into();
    }

    /// `POST /v1/peer-listeners` (spec §8.3.1).
    pub async fn create_peer_listener(
        &self,
        protocol: &str,
        ttl: Option<u64>,
    ) -> Result<PeerListener, ProxyError> {
        let body = serde_json::json!({ "protocol": protocol, "ttl": ttl });
        self.request_json("POST", "/v1/peer-listeners", to_vec(&body))
            .await
    }

    /// `GET /v1/peer-listeners/{id}` (spec §8.3.2).
    pub async fn get_peer_listener(&self, listener_id: &str) -> Result<PeerListener, ProxyError> {
        self.request_json(
            "GET",
            &format!("/v1/peer-listeners/{listener_id}"),
            Vec::new(),
        )
        .await
    }

    /// `DELETE /v1/peer-listeners/{id}` (spec §8.3.3).
    pub async fn delete_peer_listener(&self, listener_id: &str) -> Result<(), ProxyError> {
        self.request_empty(
            "DELETE",
            &format!("/v1/peer-listeners/{listener_id}"),
            Vec::new(),
        )
        .await
    }

    /// `POST /v1/public-listeners` (spec §7.7.1) — declare a UDP service
    /// public.
    ///
    /// **Ask with the same key twice and you have one Listener, not two.**
    /// The address is the user's, allocated once and kept — but a *Listener*
    /// is a row, and each creation spends one of a per-Endpoint quota (default
    /// 8) that expired rows occupy until the sweep. A daemon that re-creates on
    /// every restart runs out after eight, and `429 listener-quota-exceeded`
    /// becomes its permanent answer.
    ///
    /// So `idempotency_key` is not optional in practice. The server keeps the
    /// first reply under it for 24 hours — longer than a Listener can live — so
    /// a restart within a Listener's lifetime gets the Listener it already had,
    /// and one after it has expired starts fresh, which is what starting fresh
    /// means.
    ///
    /// **Give it something stable about what is being published**, never
    /// something about this run: a fresh key per process makes every restart a
    /// new row again, which is the failure it exists to prevent.
    ///
    /// `region` is a request, not a choice: the allocation is per user and
    /// permanent, so it decides only the *first* one. Read
    /// [`PublicListener::region`] for where the address actually is.
    pub async fn create_public_listener(
        &self,
        target: &PublicTarget,
        region: Option<&str>,
        ttl: Option<u64>,
        idempotency_key: Option<&str>,
    ) -> Result<PublicListener, ProxyError> {
        let body = serde_json::json!({ "target": target, "region": region, "ttl": ttl });
        let extra: Vec<(String, String)> = idempotency_key
            .map(|key| vec![("idempotency-key".to_owned(), key.to_owned())])
            .unwrap_or_default();
        self.request_json_with("POST", "/v1/public-listeners", to_vec(&body), &extra)
            .await
    }

    /// `POST /v1/public-listeners/{id}/ticket` (phase-5 plan §4.3) — the paper
    /// that lets this Endpoint bind its public address.
    ///
    /// **The main path, not an optimization.** Nothing is bundled with the
    /// Listener, and a ticket runs 45 seconds against a Listener's day.
    ///
    /// **Ask once per bind attempt.** A ticket is single-use and the data
    /// plane spends it only after the bind succeeds, so a retry wrapped around
    /// the bind alone presents a spent or stale one and is refused — in a way
    /// that reads as the data plane turning this Endpoint away.
    ///
    /// **It is also how a moved allocation is noticed.** The server reads the
    /// ledger again here rather than repeating what the Listener's row
    /// remembers, so a data plane that retired shows up as a different address
    /// in the answer — the only place it can show up (plan §3.3).
    pub async fn issue_public_listener_ticket(
        &self,
        listener_id: &str,
    ) -> Result<PublicListener, ProxyError> {
        self.request_json(
            "POST",
            &format!("/v1/public-listeners/{listener_id}/ticket"),
            to_vec(&serde_json::json!({})),
        )
        .await
    }

    /// `DELETE /v1/public-listeners/{id}` (spec §7.7.2).
    ///
    /// **Stops the declaration, not the session.** A bound UDP session outlives
    /// this; what ends it is the session closing. Deleting is what makes the
    /// address stop being advertised and frees the quota slot.
    pub async fn delete_public_listener(&self, listener_id: &str) -> Result<(), ProxyError> {
        self.request_empty(
            "DELETE",
            &format!("/v1/public-listeners/{listener_id}"),
            Vec::new(),
        )
        .await
    }

    /// `POST /v1/peer-listeners/{id}/capability` (spec §8.4.1).
    pub async fn issue_capability(
        &self,
        listener_id: &str,
        allowed_endpoint: &str,
        protocol: &str,
        ttl: Option<u64>,
    ) -> Result<Capability, ProxyError> {
        let body = serde_json::json!({
            "allowed_endpoint": allowed_endpoint, "protocol": protocol, "ttl": ttl,
        });
        self.request_json(
            "POST",
            &format!("/v1/peer-listeners/{listener_id}/capability"),
            to_vec(&body),
        )
        .await
    }

    /// `POST /v1/peer/connect` (spec §8.5.1).
    pub async fn peer_connect(
        &self,
        capability: &str,
        listener_id: &str,
        protocol: &str,
        candidates: &[Candidate],
    ) -> Result<PeerConnection, ProxyError> {
        self.peer_connect_measured(capability, listener_id, protocol, candidates, &[], &[])
            .await
    }

    /// `POST /v1/peer/connect` carrying what the initiator measured
    /// (the relay proximity plan §4).
    ///
    /// **The initiator's measurements travel with the request rather than
    /// being stored.** It is here once, for this session; the target's are kept
    /// because a target has to be rankable before anyone connects to it. That
    /// asymmetry is what lets the relay be chosen with only one party present.
    pub async fn peer_connect_measured(
        &self,
        capability: &str,
        listener_id: &str,
        protocol: &str,
        candidates: &[Candidate],
        relay_rtt: &[RelayRttSample],
        relay_reach: &[RelayReach],
    ) -> Result<PeerConnection, ProxyError> {
        let mut body = serde_json::json!({
            "capability": capability,
            "listener_id": listener_id,
            "protocol": protocol,
            "candidates": candidates,
            "relay_rtt": relay_rtt,
        });
        if let Some(reach) = reach_field(relay_reach) {
            body["relay_reach"] = reach;
        }
        self.request_json("POST", "/v1/peer/connect", to_vec(&body))
            .await
    }

    /// `GET /v1/peer/connections/{id}` (spec §8.5.2).
    pub async fn get_connection(&self, connection_id: &str) -> Result<PeerConnection, ProxyError> {
        self.request_json(
            "GET",
            &format!("/v1/peer/connections/{connection_id}"),
            Vec::new(),
        )
        .await
    }

    /// `POST /v1/peer/connections/{id}/state` (spec §8.5.2).
    pub async fn report_state(
        &self,
        connection_id: &str,
        state: &str,
        candidates: &[Candidate],
    ) -> Result<PeerConnection, ProxyError> {
        let body = serde_json::json!({ "state": state, "candidates": candidates });
        self.request_json(
            "POST",
            &format!("/v1/peer/connections/{connection_id}/state"),
            to_vec(&body),
        )
        .await
    }

    /// Push a connection's lease out without saying anything about it
    /// (spec §8.5.4).
    ///
    /// A connection is leased for `--p2p-connect-ttl-secs` and reaped when that
    /// runs out, which is how a connect nobody followed through on is cleaned
    /// up. A party that is still using one has to say so before then, or the
    /// TTL becomes the longest two peers may stay connected — five minutes, by
    /// default, however well it is going.
    ///
    /// Neither the state nor the candidates are sent: an empty body leaves both
    /// as they are, so this cannot walk a connection that has reached `direct`
    /// back to where this caller last knew it was.
    pub async fn renew_connection(
        &self,
        connection_id: &str,
    ) -> Result<PeerConnection, ProxyError> {
        self.request_json(
            "POST",
            &format!("/v1/peer/connections/{connection_id}/state"),
            to_vec(&serde_json::json!({})),
        )
        .await
    }

    /// `POST /v1/peer/connections/{id}/ticket` (spec §8.14.2) — get a relay
    /// ticket for this Endpoint's leg of `connection_id`.
    ///
    /// **The target has no other way to get one.** Only the initiator sees the
    /// `connect` response, and the §8.11 event that tells a listener about a
    /// connection deliberately carries no ticket — an event is a fast path, not
    /// a record, so a value that could not be fetched again has no business
    /// being on it.
    ///
    /// **This is also how both sides re-ticket**, and re-ticketing is not a
    /// renewal of an old decision: the proxy looks at the authorization again
    /// (is the grant still in force, is the peer still un-revoked, has the
    /// connection ended) and refuses if it has changed. That is what makes a
    /// revoked grant reach a session that is already running.
    ///
    /// A proxy that predates §8.14 answers `404`. The caller carries on without
    /// a ticket, which that same proxy does not ask for.
    pub async fn issue_relay_ticket(&self, connection_id: &str) -> Result<RelayTicket, ProxyError> {
        self.request_json(
            "POST",
            &format!("/v1/peer/connections/{connection_id}/ticket"),
            to_vec(&serde_json::json!({})),
        )
        .await
    }

    /// `POST /v1/relay/sessions/{id}/renew` (spec §8.14.3) — spend a fresh
    /// ticket to push this leg's lease out.
    ///
    /// **The leg has to already exist.** This replaces a lease; it does not
    /// create one, and a session whose leg was never opened answers `404`.
    ///
    /// The lease only ever moves forward, so a renewal that overtakes a later
    /// one cannot pull the leg back in.
    pub async fn renew_relay_lease(
        &self,
        session_id: &str,
        ticket: &str,
    ) -> Result<RelayLease, ProxyError> {
        self.request_json(
            "POST",
            &format!("/v1/relay/sessions/{session_id}/renew"),
            to_vec(&serde_json::json!({ "ticket": ticket })),
        )
        .await
    }

    /// `POST /v1/peer/grants` (spec §8.8.1). Read with
    /// [`reading::GRANT_CREATE`].
    ///
    /// The caller is the owner, and no listener is named: a grant authorizes
    /// reaching **this Endpoint** over one protocol, through whichever listener
    /// it happens to be running. That is what lets an app be restarted without
    /// everyone it let in having to pair again.
    ///
    /// `expires_in` omitted means the grant stands until revoked, which is the
    /// usual case — a dated grant is closer to a capability. Named for what it
    /// dates rather than `ttl`, because `ttl` means the *Ticket's* lifetime one
    /// method over and the two were confusable enough to need a guard in
    /// `portal-server` (`check_grant_options`).
    ///
    /// **This is an upsert, and the [`Made`] says which happened.** A pair that
    /// already has a grant for this protocol gets the existing id back with its
    /// `created_at` untouched, and the `ttl` and `label` asked for here written
    /// onto it. Whether that was a creation or an edit matters to a caller
    /// keeping a ledger of what it made — adopting somebody else's grant means
    /// revoking it later — and the status is the only place the answer appears.
    pub async fn create_grant(
        &self,
        allowed_endpoint: &str,
        protocol: &str,
        expires_in: Option<u64>,
        label: Option<&str>,
    ) -> Result<(Grant, Made), ProxyError> {
        let body = serde_json::json!({
            "allowed_endpoint": allowed_endpoint,
            "protocol": protocol,
            "ttl": expires_in,
            "label": label,
        });
        let (grant, status) = self
            .request_json_status_with("POST", "/v1/peer/grants", to_vec(&body), &[])
            .await?;
        Ok((grant, Made::from_status(status)))
    }

    /// `GET /v1/peer/grants` (spec §8.8.2) — everyone this Endpoint has let in.
    ///
    /// Read with [`reading::GRANT_LIST`].
    pub async fn list_grants(&self) -> Result<Vec<Grant>, ProxyError> {
        let list: GrantList = self
            .request_json("GET", "/v1/peer/grants", Vec::new())
            .await?;
        Ok(list.grants)
    }

    /// `DELETE /v1/peer/grants/{grant_id}` (spec §8.8.3).
    ///
    /// Takes effect on the peer's next connect; anything already established
    /// stays up.
    ///
    /// Read with [`reading::GRANT_REVOKE`], whose two slugs are what "it was
    /// already gone" arrives as.
    pub async fn revoke_grant(&self, grant_id: &str) -> Result<(), ProxyError> {
        self.request_empty("DELETE", &format!("/v1/peer/grants/{grant_id}"), Vec::new())
            .await
    }

    /// `POST /v1/peer/pairing-codes` (spec §8.9.1).
    ///
    /// Issuing one invalidates this Endpoint's previous code for the same
    /// protocol — there is only ever one, because the owner is showing it on
    /// one screen. No listener is needed: someone can pair with a camera that
    /// is switched off and connect when it comes back.
    pub async fn create_pairing_code(
        &self,
        protocol: &str,
        ttl: Option<u64>,
    ) -> Result<PairingCode, ProxyError> {
        let body = serde_json::json!({ "protocol": protocol, "ttl": ttl });
        self.request_json("POST", "/v1/peer/pairing-codes", to_vec(&body))
            .await
    }

    /// `POST /v1/peer/tickets` (spec §8.12.2). Read with
    /// [`reading::TICKET_CREATE`].
    ///
    /// **Several of these can be live for the same protocol**, which is what a
    /// pairing code cannot do — there is one of those per (Endpoint, protocol)
    /// because a person is reading it off a screen. A Ticket is handed over out
    /// of band instead, so three CI jobs can each have their own.
    ///
    /// No listener is named: what redeeming makes is a Grant, and a Grant's key
    /// has no listener in it (§8.8). So this works on a node that is about to
    /// be switched off, and the Ticket still does when it comes back.
    ///
    /// The two lifetimes are [`TicketBounds`], which is where what each one
    /// means is written down — they are different quantities, the second is not
    /// capped by the first, and they used to be adjacent `Option<u64>`.
    pub async fn create_ticket(
        &self,
        protocol: &str,
        bounds: TicketBounds,
        label: Option<&str>,
    ) -> Result<Ticket, ProxyError> {
        // **The wire is unchanged**: the struct is how a caller says it, not a
        // change to what is said. `ttl` and `grant_ttl` are the field names
        // §8.12.2 names, and a test pins them.
        let body = serde_json::json!({
            "protocol": protocol,
            "ttl": bounds.ticket_ttl,
            "grant_ttl": bounds.grant_ttl,
            "label": label,
        });
        self.request_json("POST", "/v1/peer/tickets", to_vec(&body))
            .await
    }

    /// `GET /v1/peer/tickets` (spec §8.12.5) — this Endpoint's Tickets, newest
    /// first, each with who redeemed it if anyone has.
    ///
    /// Redeemed Tickets stay here until the sweep removes them, which is the
    /// point: a record that vanished the moment it was used would not be one.
    ///
    /// Read with [`reading::TICKET_LIST`].
    pub async fn list_tickets(&self) -> Result<Vec<TicketRecord>, ProxyError> {
        let list: TicketList = self
            .request_json("GET", "/v1/peer/tickets", Vec::new())
            .await?;
        Ok(list.tickets)
    }

    /// `DELETE /v1/peer/tickets/{ticket_id}` (spec §8.12.6).
    ///
    /// **A Grant already made from it is not withdrawn.** Tearing up the paper
    /// does not remove whoever already walked in; use
    /// [`revoke_grant`](Self::revoke_grant) for that. An unknown id also
    /// answers `204`, since the state the caller wanted is the state there is.
    ///
    /// Read with [`reading::TICKET_REVOKE`] — which, for that reason, has
    /// nothing to say about absence.
    pub async fn revoke_ticket(&self, ticket_id: &str) -> Result<(), ProxyError> {
        self.request_empty(
            "DELETE",
            &format!("/v1/peer/tickets/{ticket_id}"),
            Vec::new(),
        )
        .await
    }

    /// `POST /v1/peer/tickets/redeem` (spec §8.12.3) — **the caller becomes the
    /// `allowed_endpoint`.**
    ///
    /// Every way this can be refused for authorization reasons answers the same
    /// `403 ticket-invalid`: unknown, expired, already spent, malformed, or an
    /// owner whose Endpoint has been revoked. Do not try to tell them apart —
    /// the uniformity is deliberate (§8.12.4), and the three exceptions
    /// (`400`, `403 protocol-not-allowed`, `429 grant-quota-exceeded`) are the
    /// cases where the request does not stand up at all, and **leave the Ticket
    /// unspent**.
    ///
    /// Redeeming twice is not a way to refresh anything: an existing live Grant
    /// comes back `200` with its dates untouched, and the Ticket is spent all
    /// the same.
    pub async fn redeem_ticket(
        &self,
        ticket: &str,
        label: Option<&str>,
    ) -> Result<RedeemedTicket, ProxyError> {
        let body = serde_json::json!({ "ticket": ticket, "label": label });
        self.request_json("POST", "/v1/peer/tickets/redeem", to_vec(&body))
            .await
    }

    /// `POST /v1/peer/provisioning-keys` (spec §8.13.3) — put a standing
    /// arrangement in place.
    ///
    /// **Needs `peer-provisioning:create`, which `peer-connect:accept` does not
    /// imply.** A Ticket is the extension of handing somebody a piece of paper;
    /// this says "let whoever holds this in, from now on", and §8.13.2 keeps
    /// the two apart so the second cannot arrive on a token by accident.
    ///
    /// No listener is named: what redeeming makes is a Grant, whose key has no
    /// listener in it, so the key outlives any particular listener.
    ///
    /// `binding` is optional here — unlike Identity's Enrollment Key, where it
    /// cannot be omitted. §8.8.2 explains the asymmetry: what this creates is
    /// authorization, bounded by a slot count and a `grant_ttl` and revocable
    /// down to its derived Grants, whereas an Enrollment Key creates *subjects*
    /// that stand on their own keys afterwards. **`none` is still the wrong
    /// choice for a public repository's CI.**
    ///
    /// Read with [`reading::KEY_CREATE`].
    pub async fn create_provisioning_key(
        &self,
        protocol: &str,
        bounds: ProvisioningBounds,
        binding: Option<&ProvisioningBinding>,
        label: Option<&str>,
    ) -> Result<ProvisioningKey, ProxyError> {
        // Omitted rather than null, unlike the Ticket route above, and the
        // field names are §8.13.3's. The struct changes neither.
        let mut body = serde_json::json!({ "protocol": protocol });
        if let Some(v) = bounds.key_ttl {
            body["ttl"] = serde_json::json!(v);
        }
        if let Some(v) = bounds.grant_ttl {
            body["grant_ttl"] = serde_json::json!(v);
        }
        if let Some(v) = bounds.max_live_grants {
            body["max_live_grants"] = serde_json::json!(v);
        }
        if let Some(binding) = binding {
            body["binding"] = binding.to_json();
        }
        if let Some(label) = label {
            body["label"] = serde_json::json!(label);
        }
        self.request_json("POST", "/v1/peer/provisioning-keys", to_vec(&body))
            .await
    }

    /// `GET /v1/peer/provisioning-keys` (spec §8.13.7) — this Endpoint's keys,
    /// each with how full it is.
    ///
    /// `live_grants` against `max_live_grants` is the number that says whether
    /// a key is turning jobs away; the ceiling alone does not.
    ///
    /// Read with [`reading::KEY_LIST`].
    pub async fn list_provisioning_keys(&self) -> Result<Vec<ProvisioningKeyRecord>, ProxyError> {
        let list: ProvisioningKeyList = self
            .request_json("GET", "/v1/peer/provisioning-keys", Vec::new())
            .await?;
        Ok(list.keys)
    }

    /// `GET /v1/peer/provisioning-keys/{key_id}/redemptions` (spec §8.13.7).
    ///
    /// **Outlives the key.** Revoking or expiring one does not erase this:
    /// a key is stopped because of a leak, a compromise or somebody leaving,
    /// and that is the moment "who came in on it" matters most.
    ///
    /// Read with [`reading::KEY_REDEMPTIONS`].
    pub async fn provisioning_redemptions(
        &self,
        key_id: &str,
    ) -> Result<Vec<ProvisioningRedemption>, ProxyError> {
        let list: ProvisioningRedemptionList = self
            .request_json(
                "GET",
                &format!("/v1/peer/provisioning-keys/{key_id}/redemptions"),
                Vec::new(),
            )
            .await?;
        Ok(list.redemptions)
    }

    /// `DELETE /v1/peer/provisioning-keys/{key_id}` (spec §8.13.7).
    ///
    /// **This deletes the Grants the key made, which is the opposite of what
    /// revoking a Ticket does.** Tearing up a piece of paper does not remove
    /// whoever already walked in, and §8.12.6 leaves those Grants alone
    /// deliberately. Here the owner does not know who is inside without asking,
    /// so "stop this key" has to mean the door it opened closes — otherwise the
    /// operator watches a door they cannot shut for up to `grant_ttl`.
    ///
    /// **Running jobs are cut off.** Established connections are not torn down,
    /// but nothing new is authorized.
    ///
    /// Read with [`reading::KEY_REVOKE`], which says nothing about absence
    /// because nothing has been observed about it here.
    pub async fn revoke_provisioning_key(&self, key_id: &str) -> Result<(), ProxyError> {
        self.request_empty(
            "DELETE",
            &format!("/v1/peer/provisioning-keys/{key_id}"),
            Vec::new(),
        )
        .await
    }

    /// `POST /v1/peer/provisioning-keys/redeem` (spec §8.13.5) — **the caller
    /// becomes the `allowed_endpoint`.**
    ///
    /// **Redeeming again is how a long job keeps its authorization**, which is
    /// the reverse of a Ticket. `grant_ttl` is capped at an hour precisely
    /// because this extends it: the answer is `200` with `expires_at` moved to
    /// `max(existing, now + grant_ttl)`, never backwards, so a new job cannot
    /// shorten a running one's grant.
    ///
    /// Most refusals answer the same `403 provisioning-key-invalid` — unknown,
    /// expired, revoked, malformed, or an owner whose Endpoint has been
    /// revoked — and telling them apart is not the caller's business.
    /// **`403 provisioning-binding-invalid` is deliberately not one of them**:
    /// presenting a 256-bit secret is not guesswork, so that answer says the
    /// key is real and the CI is misconfigured (wrong branch, wrong repository,
    /// missing audience). Folding it in would leave an operator unable to tell
    /// a leak from a typo.
    pub async fn redeem_provisioning_key(
        &self,
        key: &str,
        assertion: Option<&str>,
        label: Option<&str>,
    ) -> Result<RedeemedProvisioningKey, ProxyError> {
        let body = serde_json::json!({
            "key": key,
            "assertion": assertion,
            "label": label,
        });
        self.request_json("POST", "/v1/peer/provisioning-keys/redeem", to_vec(&body))
            .await
    }

    /// `GET /v1/peer-listeners/{id}/events` (spec §8.11) — what happened, as it
    /// happens.
    ///
    /// The channel carries one event per line for as long as the stream lives,
    /// and ends when it does: the proxy closing it, the connection dropping, a
    /// subscriber that fell behind being cut off. Ending is not an error to
    /// report so much as a signal to reconnect and re-read the listing, which
    /// is what the caller does after any disconnection.
    ///
    /// **This is the fast path and not the record.** Nothing is replayed, so
    /// nothing here should be treated as the whole truth about anything — it
    /// says when to look, and §8.5.3 says what is there.
    pub async fn listener_events(
        &self,
        listener_id: &str,
    ) -> Result<mpsc::Receiver<ListenerEvent>, ProxyError>
    where
        T: EventStreamTransport,
    {
        let path = format!("/v1/peer-listeners/{listener_id}/events");
        let headers = self.auth_headers("GET", &path, &[]);
        let (status, mut chunks) = self
            .transport
            .open_stream("GET", &path, &headers)
            .await
            .map_err(ProxyError::Transport)?;
        if status != 200 {
            // Read what it said, within reason. A refusal tells the caller
            // whether this proxy has no such route at all or is refusing this
            // listener, and those want different responses — one is permanent
            // and one is not.
            let mut body = Vec::new();
            while body.len() < MAX_EVENT_LINE {
                match chunks.recv().await {
                    Some(Ok(chunk)) => body.extend_from_slice(&chunk),
                    _ => break,
                }
            }
            return Err(problem_error(&HttpResponse {
                status,
                body,
                headers: Vec::new(),
            }));
        }

        let (events, receiver) = mpsc::channel(32);
        tokio::spawn(async move {
            let mut buffer = Vec::new();
            let mut ready = Vec::new();
            while let Some(chunk) = chunks.recv().await {
                match chunk {
                    Ok(bytes) => buffer.extend_from_slice(&bytes),
                    Err(e) => {
                        tracing::debug!("listener event stream ended: {e}");
                        break;
                    }
                }
                Self::drain_lines(&mut buffer, &mut ready);
                // A line that never ends would grow this without limit. The
                // proxy sends one event per line, but nothing here should
                // depend on the other end being well behaved — and ending the
                // stream is what every other failure does, so the caller
                // already knows how to recover from it.
                if buffer.len() > MAX_EVENT_LINE {
                    tracing::warn!(
                        "listener event line exceeded {MAX_EVENT_LINE} bytes; ending the stream"
                    );
                    break;
                }
                for event in ready.drain(..) {
                    if events.send(event).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(receiver)
    }

    /// `GET /v1/peer-listeners/{id}/connections` (spec §8.5.3).
    ///
    /// How a listener finds out someone is waiting for it. `state` filters to
    /// one of the connection states; `Some("relay")` is what a listener that
    /// wants to bind is looking for.
    pub async fn list_listener_connections(
        &self,
        listener_id: &str,
        state: Option<ConnectionStateFilter>,
    ) -> Result<ListenerConnections, ProxyError> {
        let path = match state {
            Some(state) => format!(
                "/v1/peer-listeners/{listener_id}/connections?state={}",
                state.as_str()
            ),
            None => format!("/v1/peer-listeners/{listener_id}/connections"),
        };
        let list: ConnectionList = self.request_json("GET", &path, Vec::new()).await?;
        Ok(ListenerConnections {
            connections: list.connections,
            truncated: list.truncated,
        })
    }

    /// `POST /v1/peer/pair` with a code the owner displayed (spec §8.9.2).
    pub async fn pair_with_code(
        &self,
        code: &str,
        label: Option<&str>,
    ) -> Result<Grant, ProxyError> {
        let body = serde_json::json!({ "code": code, "label": label });
        self.request_json("POST", "/v1/peer/pair", to_vec(&body))
            .await
    }

    /// `POST /v1/peer/pair` on a listener of this Endpoint's own account
    /// (spec §8.9.3). Only listeners the owner opened to self-enrolment accept
    /// this, and they are the ones [`Self::list_enrollable_listeners`] returns.
    pub async fn pair_with_listener(
        &self,
        listener_id: &str,
        label: Option<&str>,
    ) -> Result<Grant, ProxyError> {
        let body = serde_json::json!({ "listener_id": listener_id, "label": label });
        self.request_json("POST", "/v1/peer/pair", to_vec(&body))
            .await
    }

    /// `GET /v1/peer/listeners` — what this Endpoint may connect to now.
    pub async fn list_reachable_listeners(&self) -> Result<Vec<ReachableListener>, ProxyError> {
        let list: ReachableListenerList = self
            .request_json("GET", "/v1/peer/listeners", Vec::new())
            .await?;
        Ok(list.listeners)
    }

    /// `GET /v1/peer/listeners?scope=owned` — what it may *enrol on*.
    ///
    /// Being in this list is not permission to connect: pairing with one
    /// produces the grant that is (spec §8.10).
    pub async fn list_enrollable_listeners(&self) -> Result<Vec<ReachableListener>, ProxyError> {
        let list: ReachableListenerList = self
            .request_json("GET", "/v1/peer/listeners?scope=owned", Vec::new())
            .await?;
        Ok(list.listeners)
    }

    /// `GET /v1/peer/relays` — the relays this Endpoint might be routed
    /// through, so that it can measure them (§4.2).
    ///
    /// Series B: an Endpoint Token authorizes it, which is why a listener can
    /// call it before anyone has connected.
    ///
    /// **`Ok(None)` for a proxy that has no such route**, which is every proxy
    /// deployed before relay selection existed. Measuring is an optimization
    /// layered on top of a control plane that already worked, so meeting one
    /// without it is a fact about the deployment and not an error — and a
    /// listener that treated it as one would log a failure every half hour for
    /// the life of the process. An empty `Some` is the different, later state:
    /// the proxy chooses relays, and none are registered.
    pub async fn list_relays(&self) -> Result<Option<Vec<RelayCandidate>>, ProxyError> {
        let resp = self.send("GET", "/v1/peer/relays", Vec::new()).await?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&resp.status) {
            return Err(problem_error(&resp));
        }
        let list: RelayCandidateList =
            serde_json::from_slice(&resp.body).map_err(ProxyError::Decode)?;
        Ok(Some(list.relays))
    }

    /// `PUT /v1/peer-listeners/{id}/relay-rtt` — what this listener measured
    /// (§4). Answers how many entries were stored.
    ///
    /// **A route of its own, on a cadence of its own.** A listener's lease is
    /// renewed by the side effect of reads and, in the steady state, from
    /// inside the event-stream task; a listener holding `/events` open never
    /// calls another listener route, so there is no existing request to carry
    /// this (§4.1).
    ///
    /// **The report replaces the set.** Anything this Endpoint reported before
    /// and leaves out now is forgotten, so a relay that dropped out of the pool
    /// cannot keep winning on a stale number.
    /// **`reach` replaces the stored set when it is sent, and is left out
    /// when there is nothing to report** — see [`reach_field`], which is what
    /// keeps a round that measured no families from erasing one measured
    /// earlier. The plan's §4-4 names only the initiator's two connect bodies,
    /// but the control plane intersects *both* ends' family sets (§7.2-2) and
    /// this PUT is the listener's only way to report, so it carries the field
    /// too.
    pub async fn report_relay_rtt(
        &self,
        listener_id: &str,
        samples: &[RelayRttSample],
        reach: &[RelayReach],
    ) -> Result<usize, ProxyError> {
        #[derive(Deserialize)]
        struct Stored {
            #[serde(default)]
            stored: usize,
        }
        let mut body = serde_json::json!({ "relay_rtt": samples });
        if let Some(reach) = reach_field(reach) {
            body["relay_reach"] = reach;
        }
        let stored: Stored = self
            .request_json(
                "PUT",
                &format!("/v1/peer-listeners/{listener_id}/relay-rtt"),
                to_vec(&body),
            )
            .await?;
        Ok(stored.stored)
    }

    /// `POST /v1/peer/connect` authorized by a grant rather than a capability
    /// (spec §8.4). Nothing has to be carried to the initiator for this.
    pub async fn peer_connect_with_grant(
        &self,
        listener_id: &str,
        protocol: &str,
        candidates: &[Candidate],
    ) -> Result<PeerConnection, ProxyError> {
        self.peer_connect_with_grant_measured(listener_id, protocol, candidates, &[], &[])
            .await
    }

    /// `POST /v1/peer/connect` on a grant, carrying what the initiator
    /// measured (§4).
    pub async fn peer_connect_with_grant_measured(
        &self,
        listener_id: &str,
        protocol: &str,
        candidates: &[Candidate],
        relay_rtt: &[RelayRttSample],
        relay_reach: &[RelayReach],
    ) -> Result<PeerConnection, ProxyError> {
        let mut body = serde_json::json!({
            "listener_id": listener_id,
            "protocol": protocol,
            "candidates": candidates,
            "relay_rtt": relay_rtt,
        });
        if let Some(reach) = reach_field(relay_reach) {
            body["relay_reach"] = reach;
        }
        self.request_json("POST", "/v1/peer/connect", to_vec(&body))
            .await
    }

    /// `GET /v1/peer/certificate/parameters` (spec §8.6.1).
    ///
    /// `None` when the proxy issues no certificates at all (no
    /// `--p2p-cert-domain`), and also what an older proxy answers by not
    /// knowing the route. Either way the caller falls back to a dev
    /// certificate.
    ///
    /// Touches no CA, so it is cheap to call before every issuance.
    pub async fn certificate_parameters(
        &self,
    ) -> Result<Option<CertificateParameters>, ProxyError> {
        let resp = self
            .send("GET", "/v1/peer/certificate/parameters", Vec::new())
            .await?;
        match resp.status {
            404 | 405 => Ok(None),
            s if (200..300).contains(&s) => serde_json::from_slice(&resp.body)
                .map(Some)
                .map_err(ProxyError::Decode),
            _ => Err(problem_error(&resp)),
        }
    }

    /// `POST /v1/peer/certificate` (spec §8.6.2).
    ///
    /// The CSR is covered by this request's PoP signature — §5.2 puts the body
    /// hash in the signed string — so the chain from Endpoint ID to public key
    /// is one somebody other than the proxy could check.
    ///
    /// `Ok(None)` if the route is not there, which is an older proxy.
    /// `attestation` is the target's own statement about the key it is asking
    /// for (spec §8.6.5), and is optional: a proxy that does not know the field
    /// ignores it, and an initiator that receives no statement simply has
    /// nothing to pin. It is checked **before** issuance, so a mistake in it
    /// costs no quota.
    pub async fn issue_certificate(
        &self,
        csr_pem: &str,
        attestation: Option<&Attestation>,
    ) -> Result<Option<IssuedCertificate>, ProxyError> {
        let mut request = serde_json::json!({ "csr_pem": csr_pem });
        if let Some(attestation) = attestation {
            request["attestation"] = serde_json::to_value(attestation)
                .expect("an attestation is plain data and always serialises");
        }
        let body = to_vec(&request);
        let resp = self.send("POST", "/v1/peer/certificate", body).await?;
        match resp.status {
            404 | 405 => Ok(None),
            s if (200..300).contains(&s) => serde_json::from_slice(&resp.body)
                .map(Some)
                .map_err(ProxyError::Decode),
            _ => Err(problem_error(&resp)),
        }
    }

    /// `POST /v1/peer/key-log` (spec §8.6.6) — publish this Endpoint's key
    /// history, for the Proxy to hand initiators in `video_key_log`.
    ///
    /// **Append only, and resending is a success.** `statements` is a run from
    /// seq 1 or from just past what the Proxy holds; those it already holds
    /// must be the same, and are then ignored (`appended: 0`). A different one
    /// at a held seq is a fork: `409 key-log-conflict`, and the Proxy keeps the
    /// first.
    ///
    /// **Each statement goes out as the bytes it was signed into.** They are
    /// placed in the body as they are, never parsed and written again.
    ///
    /// `attestation` is the certificate attestation by the new head key, for a
    /// rotation that changes the key. A rotation that keeps it (seq 1 setting
    /// up the commitment) leaves it out, and the one being served carries
    /// over.
    ///
    /// `Ok(None)` when this Proxy has no such route yet (`404`/`405`): the
    /// statement is kept and sent again later.
    pub async fn publish_key_log(
        &self,
        statements: &[&serde_json::value::RawValue],
        attestation: Option<&Attestation>,
    ) -> Result<Option<KeyLogPublished>, ProxyError> {
        #[derive(Serialize)]
        struct Body<'a> {
            statements: &'a [&'a serde_json::value::RawValue],
            #[serde(skip_serializing_if = "Option::is_none")]
            attestation: Option<&'a Attestation>,
        }
        let body = serde_json::to_vec(&Body {
            statements,
            attestation,
        })
        .expect("a key history is plain data and always serialises");
        let resp = self.send("POST", "/v1/peer/key-log", body).await?;
        match resp.status {
            404 | 405 => Ok(None),
            s if (200..300).contains(&s) => serde_json::from_slice(&resp.body)
                .map(Some)
                .map_err(ProxyError::Decode),
            _ => Err(problem_error(&resp)),
        }
    }

    // ---- request plumbing ----

    fn auth_headers(&self, method: &str, path: &str, body: &[u8]) -> Vec<(String, String)> {
        let pop = pop::sign_request(&self.key, method, path, body);
        let token = self
            .endpoint_token
            .read()
            .expect("endpoint token lock poisoned")
            .clone();
        let mut headers = vec![
            ("authorization".to_owned(), format!("Bearer {token}")),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        for (name, value) in pop.as_pairs() {
            headers.push((name.to_owned(), value.to_owned()));
        }
        headers
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, ProxyError> {
        self.send_with(method, path, body, &[]).await
    }

    async fn send_with(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        extra: &[(String, String)],
    ) -> Result<HttpResponse, ProxyError> {
        let mut headers = self.auth_headers(method, path, &body);
        headers.extend_from_slice(extra);
        self.transport
            .send(method, path, &headers, body)
            .await
            .map_err(ProxyError::Transport)
    }

    /// Read one NDJSON line off a chunked body, assembling across chunks.
    ///
    /// A line is not a chunk: one read can carry half an event or three of
    /// them, and treating chunk boundaries as record boundaries works right up
    /// until the network splits one somewhere else.
    fn drain_lines(buffer: &mut Vec<u8>, out: &mut Vec<ListenerEvent>) {
        while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=end).collect();
            let line = &line[..line.len() - 1];
            if line.is_empty() {
                continue;
            }
            match serde_json::from_slice::<ListenerEvent>(line) {
                Ok(event) => out.push(event),
                // One unreadable line is not a reason to abandon the stream:
                // the next one may be fine, and the listing is what this is
                // checked against anyway.
                Err(e) => tracing::debug!("ignoring an unreadable listener event: {e}"),
            }
        }
    }

    async fn request_json<R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<R, ProxyError> {
        self.request_json_with(method, path, body, &[]).await
    }

    /// As [`request_json`](Self::request_json), with headers of the caller's
    /// own.
    ///
    /// **Not covered by the PoP signature**, which is over the method, the path
    /// and the body (§8.0). That is the right shape for what goes here — an
    /// `Idempotency-Key` is the server's bookkeeping and changes nothing about
    /// what is being asked for — but it does mean these headers prove nothing,
    /// so nothing that has to be proven belongs in one.
    async fn request_json_with<R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        extra: &[(String, String)],
    ) -> Result<R, ProxyError> {
        self.request_json_status_with(method, path, body, extra)
            .await
            .map(|(value, _status)| value)
    }

    /// As [`request_json_with`](Self::request_json_with), keeping the status.
    ///
    /// **Only the routes that upsert have any use for it.** Everywhere else a
    /// success status says nothing a caller can act on, which is why
    /// [`request_json_with`] drops it — but on `POST /v1/peer/grants` it is the
    /// difference between having created a grant and having edited somebody
    /// else's, and nothing else in the answer states that (see [`Made`]).
    async fn request_json_status_with<R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        extra: &[(String, String)],
    ) -> Result<(R, u16), ProxyError> {
        let resp = self.send_with(method, path, body, extra).await?;
        if (200..300).contains(&resp.status) {
            let value = serde_json::from_slice(&resp.body).map_err(ProxyError::Decode)?;
            Ok((value, resp.status))
        } else {
            Err(problem_error(&resp))
        }
    }

    async fn request_empty(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(), ProxyError> {
        let resp = self.send(method, path, body).await?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(problem_error(&resp))
        }
    }
}

fn to_vec(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("json body serializes")
}

fn problem_error(resp: &HttpResponse) -> ProxyError {
    ProxyError::Problem {
        status: resp.status,
        problem: serde_json::from_slice(&resp.body).ok(),
        retry_after: resp.retry_after(),
    }
}

#[cfg(test)]
mod reading_tests {
    use super::reading;
    use super::{Problem, ProxyError};
    use crate::outcome::Outcome;

    fn refused(status: u16, kind: Option<&str>) -> ProxyError {
        ProxyError::Problem {
            status,
            problem: kind.map(|kind| Problem {
                type_uri: format!("https://link.example/problems/{kind}"),
                title: String::new(),
                status,
                detail: None,
            }),
            retry_after: None,
        }
    }

    fn gone(error: &ProxyError, reading: &'static crate::outcome::Reading) -> bool {
        matches!(
            Outcome::of_proxy(error, reading),
            Outcome::AlreadyGone { .. }
        )
    }

    /// **A bodiless `404` on the connection route is not "the connection is
    /// gone".** It is also what an intermediary's page, a wrong base path and a
    /// proxy without the route answer -- the hazard [`reading::GRANT_REVOKE`]
    /// above exists to avoid, which a reading by *status* walks straight into.
    ///
    /// Pinned because the first version of this reading did: it answered
    /// `Vanished` for every `404`, and a listener behind a misconfigured
    /// `proxy_url` would have reported each bind as a connection that had gone.
    #[test]
    fn a_bodiless_404_is_not_a_connection_that_vanished() {
        for kind in [None, Some("not-found")] {
            let outcome = Outcome::of_proxy(&refused(404, kind), &reading::CONNECTION_READ);
            assert!(
                !matches!(
                    outcome,
                    Outcome::Vanished { .. } | Outcome::AlreadyGone { .. }
                ),
                "a 404 this route cannot account for stays a failure: {kind:?} -> {outcome:?}",
            );
        }
    }

    /// The two new mint routes answer nothing special, and that is a decision
    /// rather than a default: a `404` where the listener id is in the path
    /// *looks* like the listener having lapsed, and the slug for that has not
    /// been observed here. [`reading::PEER_CONNECT`] says what inventing one
    /// costs.
    #[test]
    fn the_mint_routes_read_a_404_as_the_failure_it_is() {
        for reading in [&reading::CAPABILITY_ISSUE, &reading::PAIRING_CREATE] {
            let outcome = Outcome::of_proxy(&refused(404, Some("listener-not-found")), reading);
            assert!(
                !matches!(
                    outcome,
                    Outcome::AlreadyGone { .. } | Outcome::Vanished { .. }
                ),
                "not guessed: {outcome:?}",
            );
        }
    }

    /// **D5's answer, pinned.** Of the three revokes, the grant delete is the
    /// one that names its absence, and it is read from the slug and not from
    /// the status: a `404` with no problem document is also what a wrong base
    /// path or an intermediary answers, and reading *that* as "already gone"
    /// would let a caller drop a grant from its ledger while it still stands at
    /// the proxy.
    #[test]
    fn the_grant_revoke_reads_absence_by_slug_and_not_by_status() {
        assert!(gone(
            &refused(404, Some("grant-not-found")),
            &reading::GRANT_REVOKE
        ));
        // **And not the generic slug beside it.** A gateway's own problem
        // document for a route it does not have can carry `not-found`, and
        // `gone_kinds` is consulted before the status — so matching it would
        // read a misrouted request as "this grant is already gone", whatever
        // status it came with.
        assert!(!gone(
            &refused(404, Some("not-found")),
            &reading::GRANT_REVOKE
        ));
        assert!(!gone(&refused(404, None), &reading::GRANT_REVOKE));
        assert!(!gone(
            &refused(404, Some("something-else")),
            &reading::GRANT_REVOKE
        ));
        assert!(!gone(&refused(409, None), &reading::GRANT_REVOKE));
        // **A sanctioned kind wins over the status, deliberately.** `read`
        // consults the kind lists before the status, because a call site that
        // names a slug is saying this particular answer does not mean what its
        // status usually does. So the slug on a `403` still reads as gone —
        // an answer the proxy has no reason to send, and not one this reading
        // has to second-guess.
        assert!(gone(
            &refused(403, Some("grant-not-found")),
            &reading::GRANT_REVOKE
        ));
    }

    /// **And the other two say nothing about absence, for two different
    /// reasons.** The Ticket revoke answers `204` for an id that was never
    /// there, so nothing arrives for a reading to interpret; the Provisioning
    /// Key revoke has not been observed either way, and that one also deletes
    /// the Grants the key made — so reporting a revocation that may not have
    /// happened is the expensive mistake. Neither invents a slug.
    #[test]
    fn the_other_two_revokes_do_not_guess_at_a_slug() {
        for kind in [
            "ticket-not-found",
            "not-found",
            "provisioning-key-not-found",
        ] {
            assert!(
                !gone(&refused(404, Some(kind)), &reading::TICKET_REVOKE),
                "{kind}"
            );
            assert!(
                !gone(&refused(404, Some(kind)), &reading::KEY_REVOKE),
                "{kind}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A captured request: (method, path, headers, body).
    type Call = (String, String, Vec<(String, String)>, Vec<u8>);

    #[derive(Default)]
    struct MockTransport {
        calls: Mutex<Vec<Call>>,
        responses: Mutex<Vec<HttpResponse>>,
    }

    impl MockTransport {
        fn with_response(status: u16, body: &str) -> Self {
            let m = MockTransport::default();
            m.responses.lock().unwrap().push(HttpResponse {
                status,
                body: body.as_bytes().to_vec(),
                ..HttpResponse::default()
            });
            m
        }
    }

    impl ControlPlaneTransport for MockTransport {
        async fn send(
            &self,
            method: &str,
            path: &str,
            headers: &[(String, String)],
            body: Vec<u8>,
        ) -> anyhow::Result<HttpResponse> {
            self.calls.lock().unwrap().push((
                method.to_owned(),
                path.to_owned(),
                headers.to_vec(),
                body,
            ));
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(HttpResponse {
                    status: 500,
                    ..HttpResponse::default()
                }))
        }
    }

    fn client(transport: MockTransport) -> (ProxyClient<MockTransport>, EndpointIdentity) {
        let key = EndpointIdentity::generate();
        (
            ProxyClient::new(transport, key.clone(), "ENDPOINT.TOKEN"),
            key,
        )
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// **A statement goes out as the bytes it was signed into**: spacing and
    /// member order survive, since the Proxy compares what it receives.
    #[tokio::test]
    async fn a_key_log_is_sent_as_its_bytes() {
        let (client, _key) = client(MockTransport::with_response(
            200,
            r#"{"seq":1,"appended":1,"attested":true}"#,
        ));
        let kept = r#"{"seq": 1,  "new_jwk":{"y":"b","x":"a"}, "next_digest":"d"}"#;
        let raw = serde_json::value::RawValue::from_string(kept.to_owned()).unwrap();
        let published = client.publish_key_log(&[&raw], None).await.unwrap();
        assert_eq!(
            published,
            Some(KeyLogPublished {
                seq: 1,
                appended: 1,
                attested: true
            })
        );
        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = &calls[0];
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/peer/key-log")
        );
        let body = String::from_utf8(body.clone()).unwrap();
        assert_eq!(body, format!(r#"{{"statements":[{kept}]}}"#));
    }

    /// A Proxy without the route: kept for later, not an error.
    #[tokio::test]
    async fn a_proxy_without_the_key_log_route_is_not_an_error() {
        let (client, _key) = client(MockTransport::with_response(404, ""));
        let raw = serde_json::value::RawValue::from_string("{}".to_owned()).unwrap();
        assert_eq!(client.publish_key_log(&[&raw], None).await.unwrap(), None);
    }

    /// The `connect` response carries the initiator's relay ticket, and the
    /// two times on it mean different things (spec §8.14.1).
    #[tokio::test]
    async fn peer_connect_reads_the_relay_ticket() {
        let resp = r#"{"connection_id":"conn_1","state":"relay","listener_id":"pl_1",
            "protocol":"isekai-camera-v1","peer_endpoint":"ep:B",
            "relay":{"masque_uri":"https://p/x/","session_id":"sess_1"},
            "ticket":{"ticket":"eyJ.JWT.sig","role":"initiator",
                      "expires_at":"2026-07-13T08:40:45Z",
                      "lease_expires_at":"2026-07-13T09:00:00Z"},
            "peer_candidates":[],"created_at":"t","expires_at":"t"}"#;
        let (client, _key) = client(MockTransport::with_response(201, resp));
        let conn = client
            .peer_connect("cap_x", "pl_1", "isekai-camera-v1", &[])
            .await
            .unwrap();
        let ticket = conn.ticket.expect("a proxy with §8.14 sends one");
        assert_eq!(ticket.ticket, "eyJ.JWT.sig");
        assert_eq!(ticket.role, RelayRole::Initiator);
        // The lease outlives the paper — renewal is timed off the second.
        assert_ne!(ticket.expires_at, ticket.lease_expires_at);
    }

    /// **A proxy that predates §8.14 sends no ticket, and that is not an
    /// error.** The leg is opened without one, which that proxy accepts.
    #[tokio::test]
    async fn a_connect_response_without_a_ticket_still_parses() {
        let resp = r#"{"connection_id":"conn_1","state":"relay","listener_id":"pl_1",
            "protocol":"isekai-camera-v1","peer_endpoint":"ep:B",
            "relay":{"masque_uri":"https://p/x/","session_id":"sess_1"},
            "peer_candidates":[],"created_at":"t","expires_at":"t"}"#;
        let (client, _key) = client(MockTransport::with_response(201, resp));
        let conn = client
            .peer_connect("cap_x", "pl_1", "isekai-camera-v1", &[])
            .await
            .unwrap();
        assert!(conn.ticket.is_none());
    }

    /// **A public `relay` carries no `session_id`, and that has to parse.**
    /// The field was a required `String`, so the answer this whole route
    /// exists to give could not be read at all — the server omits it, because
    /// a public address has no second half to meet.
    #[tokio::test]
    async fn a_public_ticket_names_a_data_plane_and_no_session() {
        let resp = r#"{"listener_id":"ul_1","owner_endpoint":"ep:C","visibility":"public",
            "public_address":{"hostname":"udp-ap1.isekai.tools","ip":"203.0.113.9","port":10042},
            "region":"ap-northeast-1",
            "relay":{"masque_uri":"https://dp1.example:8443/.well-known/masque/udp/%2A/%2A/",
                     "dp_id":"dp1abc","spki_sha256":["aGFzaA"]},
            "ticket":{"ticket":"eyJ.JWT.sig","role":"public",
                      "expires_at":"t","lease_expires_at":"t2"},
            "status":"active","created_at":"c","expires_at":"e"}"#;
        let (client, key) = client(MockTransport::with_response(200, resp));
        let listener = client.issue_public_listener_ticket("ul_1").await.unwrap();

        let relay = listener.relay.expect("a data plane was named");
        assert_eq!(relay.dp_id.as_deref(), Some("dp1abc"));
        assert_eq!(relay.session_id, None, "there is no session to meet on");
        let ticket = listener.ticket.expect("a ticket");
        assert_eq!(ticket.role, RelayRole::Public);
        assert_eq!(listener.public_address.port, 10042);
        assert_eq!(
            listener.public_address.hostname.as_deref(),
            Some("udp-ap1.isekai.tools"),
            "the name has nowhere else to come from: the data plane reports a SocketAddr",
        );
        assert_eq!(listener.region.as_deref(), Some("ap-northeast-1"));

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, headers, _) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/public-listeners/ul_1/ticket")
        );
        assert_eq!(
            header(headers, pop::HEADER_ENDPOINT_ID),
            Some(key.endpoint_id()),
        );
    }

    /// **No `relay` means the control plane's own data path**, which needs no
    /// ticket — and creation never carries one anyway.
    #[tokio::test]
    async fn a_listener_on_the_control_plane_names_neither() {
        let resp = r#"{"listener_id":"ul_2","owner_endpoint":"ep:C","visibility":"public",
            "public_address":{"ip":"203.0.113.1","port":10007},
            "status":"active","created_at":"c","expires_at":"e"}"#;
        let (client, _key) = client(MockTransport::with_response(201, resp));
        let listener = client
            .create_public_listener(
                &PublicTarget {
                    host: "127.0.0.1".into(),
                    port: 51820,
                },
                Some("ap-northeast-1"),
                Some(3600),
                Some("publish:127.0.0.1:51820"),
            )
            .await
            .unwrap();
        assert!(
            listener.relay.is_none(),
            "this control plane holds the port"
        );
        assert!(
            listener.ticket.is_none(),
            "creation is idempotent; it bundles none"
        );
        assert!(listener.public_address.hostname.is_none());
        assert!(listener.region.is_none(), "not an echo of the request");

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, headers, body) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/public-listeners")
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["target"]["host"], "127.0.0.1");
        assert_eq!(sent["target"]["port"], 51820);
        assert_eq!(sent["region"], "ap-northeast-1");
        // **Without this, a restart is a second Listener.** Eight of those and
        // the Endpoint cannot publish again.
        assert_eq!(
            header(headers, "idempotency-key"),
            Some("publish:127.0.0.1:51820"),
        );
    }

    /// **It is not sent when there is none**, rather than sent empty — an empty
    /// key is a key, and the server would cache one reply under it for every
    /// caller that omitted one.
    #[tokio::test]
    async fn no_idempotency_key_means_no_header() {
        let resp = r#"{"listener_id":"ul_3","owner_endpoint":"ep:C","visibility":"public",
            "public_address":{"ip":"203.0.113.1","port":10007},
            "status":"active","created_at":"c","expires_at":"e"}"#;
        let (client, _key) = client(MockTransport::with_response(201, resp));
        client
            .create_public_listener(
                &PublicTarget {
                    host: "127.0.0.1".into(),
                    port: 51820,
                },
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let calls = client.transport.calls.lock().unwrap();
        let (_, _, headers, _) = calls.last().unwrap();
        assert!(header(headers, "idempotency-key").is_none());
    }

    #[tokio::test]
    async fn deleting_a_public_listener_hits_its_path() {
        let (client, _key) = client(MockTransport::with_response(204, ""));
        client.delete_public_listener("ul_1").await.unwrap();
        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, _) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("DELETE", "/v1/public-listeners/ul_1")
        );
    }

    /// Both relay-ticket calls go where §8.14 says, and carry a PoP over the
    /// body actually sent.
    #[tokio::test]
    async fn the_relay_ticket_calls_hit_the_right_paths() {
        let resp = r#"{"ticket":"eyJ.JWT.sig","role":"target",
            "expires_at":"t","lease_expires_at":"t2"}"#;
        let (client, key) = client(MockTransport::with_response(201, resp));
        let ticket = client.issue_relay_ticket("conn_1").await.unwrap();
        assert_eq!(ticket.role, RelayRole::Target);
        {
            let calls = client.transport.calls.lock().unwrap();
            let (method, path, headers, body) = calls.last().unwrap();
            assert_eq!(
                (method.as_str(), path.as_str()),
                ("POST", "/v1/peer/connections/conn_1/ticket")
            );
            assert_eq!(
                header(headers, pop::HEADER_ENDPOINT_ID),
                Some(key.endpoint_id())
            );
            assert_eq!(body, b"{}");
        }

        client
            .transport
            .responses
            .lock()
            .unwrap()
            .push(HttpResponse {
                status: 200,
                body: br#"{"session_id":"conn_1","role":"target","lease_expires_at":"t3"}"#
                    .to_vec(),
                ..HttpResponse::default()
            });
        let lease = client
            .renew_relay_lease("conn_1", "eyJ.JWT.sig")
            .await
            .unwrap();
        assert_eq!(lease.lease_expires_at, "t3");
        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        // Named for the relay session, not filed under /v1/peer: this route is
        // the data plane's, and moves with it.
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/relay/sessions/conn_1/renew"),
        );
        assert!(String::from_utf8_lossy(body).contains("eyJ.JWT.sig"));
    }

    #[tokio::test]
    async fn peer_connect_signs_and_parses() {
        let resp = r#"{"connection_id":"conn_1","state":"relay","listener_id":"pl_1",
            "protocol":"isekai-camera-v1","peer_endpoint":"ep:B",
            "relay":{"masque_uri":"https://p/.well-known/masque/udp/relay/sess_1/","session_id":"sess_1"},
            "peer_candidates":[],"created_at":"t","expires_at":"t"}"#;
        let (client, key) = client(MockTransport::with_response(201, resp));

        let candidates = vec![Candidate {
            r#type: CandidateType::Srflx,
            address: "203.0.113.10".into(),
            port: 41000,
        }];
        let conn = client
            .peer_connect("cap_x", "pl_1", "isekai-camera-v1", &candidates)
            .await
            .unwrap();
        assert_eq!(conn.connection_id, "conn_1");
        assert_eq!(conn.state, "relay");
        assert_eq!(conn.relay.unwrap().session_id.as_deref(), Some("sess_1"));

        // The request carried the Endpoint Token and a PoP over POST /v1/peer/connect.
        let calls = client.transport.calls.lock().unwrap();
        let (method, path, headers, body) = &calls[0];
        assert_eq!(method, "POST");
        assert_eq!(path, "/v1/peer/connect");
        assert_eq!(
            header(headers, "authorization").unwrap(),
            "Bearer ENDPOINT.TOKEN"
        );
        assert_eq!(header(headers, "x-endpoint-id").unwrap(), key.endpoint_id());
        assert!(header(headers, "x-pop-signature").is_some());
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["capability"], "cap_x");
        assert_eq!(sent["candidates"][0]["type"], "srflx");
    }

    fn reach(dp_id: &str, families: &[&str]) -> RelayReach {
        RelayReach {
            dp_id: dp_id.to_owned(),
            families: families.iter().map(|f| (*f).to_owned()).collect(),
        }
    }

    /// All three report paths carry it, which the plan's §4-4 does not say:
    /// it names the initiator's two connect bodies, but the control plane
    /// intersects *both* ends' sets (§7.2-2) and the listener's only way to
    /// report is the PUT. Miss one and the intersection is empty forever on
    /// that side, which looks exactly like "no common family" and is not.
    #[tokio::test]
    async fn every_report_path_carries_the_family_sets() {
        let connect = r#"{"connection_id":"pc_1","state":"relay","listener_id":"ln_1",
            "protocol":"mjpeg","peer_endpoint":"ep:B","peer_candidates":[],
            "created_at":"t","expires_at":"t"}"#;

        let (by_capability, _key) = client(MockTransport::with_response(201, connect));
        by_capability
            .peer_connect_measured(
                "cap",
                "ln_1",
                "mjpeg",
                &[],
                &[],
                &[reach("dp_1", &["v6", "v4"])],
            )
            .await
            .unwrap();
        assert_eq!(
            last_body(&by_capability)["relay_reach"],
            serde_json::json!([{ "dp_id": "dp_1", "families": ["v6", "v4"] }]),
            "the capability connect body"
        );

        let (by_grant, _key) = client(MockTransport::with_response(201, connect));
        by_grant
            .peer_connect_with_grant_measured("ln_1", "mjpeg", &[], &[], &[reach("dp_2", &["v4"])])
            .await
            .unwrap();
        assert_eq!(
            last_body(&by_grant)["relay_reach"],
            serde_json::json!([{ "dp_id": "dp_2", "families": ["v4"] }]),
            "the grant connect body"
        );

        let (listener, _key) = client(MockTransport::with_response(200, r#"{"stored":1}"#));
        listener
            .report_relay_rtt("ln_1", &[], &[reach("dp_3", &["v6"])])
            .await
            .unwrap();
        assert_eq!(
            last_body(&listener)["relay_reach"],
            serde_json::json!([{ "dp_id": "dp_3", "families": ["v6"] }]),
            "the listener's PUT"
        );
    }

    /// Nothing measured leaves the field **out**, because every route that
    /// carries it replaces the stored set: `[]` would erase a set measured on
    /// an earlier round. The split is routine rather than exotic — the
    /// round-trip probe runs on a connected socket and survives the QMUX/TCP
    /// fallback, while a family landing counts only on an unconnected binding,
    /// so a host behind a CLAT translator reports good round trips and no
    /// families at all.
    #[tokio::test]
    async fn nothing_measured_leaves_the_field_out() {
        let (listener, _key) = client(MockTransport::with_response(200, r#"{"stored":0}"#));
        listener.report_relay_rtt("ln_1", &[], &[]).await.unwrap();
        let sent = last_body(&listener);
        assert!(
            sent.get("relay_reach").is_none(),
            "absent is 'nothing to report'; [] would be 'the set is empty'"
        );
        assert!(
            sent.get("relay_rtt").is_some(),
            "the round trips still go, and still mean what they did"
        );
    }

    /// And an entry naming no families is dropped rather than sent, for every
    /// caller — the invariant is documented on `RelayReach::families`, so it
    /// is enforced here rather than only in the one caller that remembers.
    #[tokio::test]
    async fn an_entry_with_no_families_is_dropped_at_the_boundary() {
        let (listener, _key) = client(MockTransport::with_response(200, r#"{"stored":1}"#));
        listener
            .report_relay_rtt(
                "ln_1",
                &[],
                &[reach("dp_dark", &[]), reach("dp_fine", &["v4"])],
            )
            .await
            .unwrap();
        assert_eq!(
            last_body(&listener)["relay_reach"],
            serde_json::json!([{ "dp_id": "dp_fine", "families": ["v4"] }])
        );

        let (only_dark, _key) = client(MockTransport::with_response(200, r#"{"stored":0}"#));
        only_dark
            .report_relay_rtt("ln_1", &[], &[reach("dp_dark", &[])])
            .await
            .unwrap();
        assert!(
            last_body(&only_dark).get("relay_reach").is_none(),
            "nothing left worth sending is the same as nothing measured"
        );
    }

    fn last_body(client: &ProxyClient<MockTransport>) -> serde_json::Value {
        let calls = client.transport.calls.lock().unwrap();
        let (_, _, _, body) = calls.last().unwrap();
        serde_json::from_slice(body).unwrap()
    }

    /// Both halves of the answer are read, from the two places they live.
    ///
    /// A listener never looks at `relay`, so a family carried only there would
    /// reach the initiator and leave the listener dialling whatever it would
    /// have anyway — and one end choosing is worse than neither, because it is
    /// the pair that has to match (plan Q4).
    #[tokio::test]
    async fn the_chosen_family_is_read_from_both_fields() {
        let resp = r#"{"connection_id":"pc_1","state":"relay","listener_id":"ln_1",
            "protocol":"mjpeg","peer_endpoint":"ep:B","peer_candidates":[],
            "created_at":"t","expires_at":"t",
            "relay":{"masque_uri":"https://p/","session_id":"s1","family":"v6"},
            "relay_base_url":"https://dp1.example:8443","relay_family":"v6"}"#;
        let (client, _key) = client(MockTransport::with_response(201, resp));
        let connection = client
            .peer_connect_measured("cap", "ln_1", "mjpeg", &[], &[], &[])
            .await
            .unwrap();
        assert_eq!(
            connection.relay.as_ref().unwrap().family.as_deref(),
            Some("v6"),
            "the initiator's copy"
        );
        assert_eq!(
            connection.relay_family.as_deref(),
            Some("v6"),
            "the listener's copy, which is the one it can reach"
        );
    }

    /// And absent is the ordinary case: no common family, or a control plane
    /// that does not choose at all. Both must parse, because a response this
    /// cannot read costs the connection rather than the direct path.
    #[tokio::test]
    async fn a_response_that_names_no_family_still_parses() {
        let resp = r#"{"connection_id":"pc_1","state":"relay","listener_id":"ln_1",
            "protocol":"mjpeg","peer_endpoint":"ep:B","peer_candidates":[],
            "created_at":"t","expires_at":"t",
            "relay":{"masque_uri":"https://p/","session_id":"s1"},
            "relay_base_url":"https://dp1.example:8443"}"#;
        let (client, _key) = client(MockTransport::with_response(201, resp));
        let connection = client
            .peer_connect_measured("cap", "ln_1", "mjpeg", &[], &[], &[])
            .await
            .unwrap();
        assert_eq!(connection.relay.as_ref().unwrap().family, None);
        assert_eq!(connection.relay_family, None);
    }

    /// A dated grant sends the seconds asked for, and the caller reads the
    /// expiry back from the response rather than assuming its own number —
    /// the proxy clamps, so the two need not agree.
    #[tokio::test]
    async fn a_dated_grant_sends_its_ttl_and_reads_back_the_expiry() {
        let body = r#"{"grant_id":"gr_2","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"manual",
            "created_at":"2026-11-05T09:00:00Z","expires_at":"2026-11-05T10:00:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let (grant, made) = client
            .create_grant("ep:A", "mjpeg", Some(7200), None)
            .await
            .unwrap();
        assert_eq!(made, Made::Fresh, "a 201 says this call made it");
        assert_eq!(
            grant.expires_at.as_deref(),
            Some("2026-11-05T10:00:00Z"),
            "the server's expiry, which is an hour where two were asked for"
        );
        let sent = last_body(&client);
        assert_eq!(sent["ttl"], 7200, "the seconds asked for go on the wire");
        assert!(sent["label"].is_null(), "no label means none is sent");
    }
    fn binding(kind: &str, subject: Option<&str>) -> BindingView {
        BindingView {
            kind: kind.to_owned(),
            issuer: None,
            subject: subject.map(str::to_owned),
            audience: None,
        }
    }

    /// **Absent, empty and `"none"` all mean a bare bearer secret.**
    ///
    /// The three are not interchangeable on the wire -- a key may have no
    /// `binding` at all, and `kind` is `#[serde(default)]` so an object without
    /// a `type` yields an empty string -- but they are the same answer to the
    /// question a listing asks. Reading any of them as "bound to something"
    /// would tell an operator a secret is safe to commit.
    #[test]
    fn nothing_absent_and_empty_all_read_as_unbound() {
        assert_eq!(bound_to(None), Bound::Nothing);
        assert_eq!(bound_to(Some(&binding("", None))), Bound::Nothing);
        assert_eq!(bound_to(Some(&binding("none", None))), Bound::Nothing);
    }

    #[test]
    fn an_oidc_binding_carries_its_subject_when_there_is_one() {
        assert_eq!(
            bound_to(Some(&binding(
                "oidc",
                Some("repo:acme/app:ref:refs/heads/main")
            ))),
            Bound::Oidc {
                subject: Some("repo:acme/app:ref:refs/heads/main")
            },
        );
        assert_eq!(
            bound_to(Some(&binding("oidc", None))),
            Bound::Oidc { subject: None },
            "a binding whose subject the answer did not name is still bound",
        );
    }

    /// **An unrecognised kind is not unbound.** A binding nobody here knows
    /// about is still a binding, and calling it unbound is the one wrong answer
    /// -- it would tell an operator to treat a tied key as a bare secret.
    #[test]
    fn an_unknown_kind_is_reported_rather_than_guessed_at() {
        assert_eq!(
            bound_to(Some(&binding("spiffe", Some("spiffe://acme/sa/app")))),
            Bound::Other("spiffe"),
        );
    }

    /// A create that upserts says so in its status, which is the whole reason
    /// the status is kept here and nowhere else.
    ///
    /// **`created_at` cannot answer this.** The grant below reports being made
    /// a minute ago, which the ledger's 30-second window would read as "already
    /// there" — correct here by luck, and wrong for a fresh grant whose round
    /// trip was slow. The `200` says it outright.
    #[tokio::test]
    async fn a_create_that_upserts_says_so_in_its_status() {
        let body = r#"{"grant_id":"gr_3","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"manual",
            "created_at":"2026-11-05T09:00:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(200, body));
        let (grant, made) = client
            .create_grant("ep:A", "mjpeg", None, None)
            .await
            .unwrap();
        assert_eq!(made, Made::Existing, "a 200 is the upsert answer");
        assert_eq!(
            grant.grant_id, "gr_3",
            "and the existing id comes back, not a new one"
        );
    }

    /// Any other success leaves the caller where it was.
    ///
    /// **Not a failure.** Which success status a route uses is the proxy's to
    /// choose, and a reading the wire did not support is worse than no reading:
    /// the ledger falls back to the age heuristic it used before this existed.
    #[tokio::test]
    async fn an_unexpected_success_status_reads_as_unknown() {
        let body = r#"{"grant_id":"gr_4","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"manual"}"#;
        let (client, _key) = client(MockTransport::with_response(202, body));
        let (_grant, made) = client
            .create_grant("ep:A", "mjpeg", None, None)
            .await
            .unwrap();
        assert_eq!(made, Made::Unknown);
    }

    /// The shape of what goes out matters more than the plumbing: the server
    /// decides what a request means from these fields, and a rename on either
    /// side is otherwise only found on a device.
    #[tokio::test]
    async fn pairing_sends_the_two_shapes_the_proxy_distinguishes() {
        let body = r#"{"grant_id":"gr_1","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"pairing",
            "created_at":"2026-08-02T09:00:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let grant = client
            .pair_with_code("K7M2-QX4P", Some("laptop"))
            .await
            .unwrap();
        assert_eq!(grant.origin.as_deref(), Some("pairing"));
        assert_eq!(
            grant.owner_endpoint, "ep:B",
            "the grant names the Endpoint let in to, not a listener"
        );
        assert_eq!(
            grant.expires_at, None,
            "a paired grant stands until revoked"
        );

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        assert_eq!((method.as_str(), path.as_str()), ("POST", "/v1/peer/pair"));
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["code"], "K7M2-QX4P");
        assert_eq!(sent["label"], "laptop");
        assert!(sent["listener_id"].is_null(), "a code is not a listener id");
    }

    /// A ticket names no listener either, and carries the two lifetimes
    /// separately — sending one where the other belongs would silently change
    /// how long access lasts.
    #[tokio::test]
    async fn issuing_a_ticket_sends_both_lifetimes_and_no_listener() {
        let body = r#"{"ticket_id":"tkt_1","ticket":"tkt1_secret","owner_endpoint":"ep:B",
            "protocol":"mjpeg","grant_ttl":3600,"label":"ci",
            "created_at":"2026-08-28T08:30:00Z","expires_at":"2026-08-28T08:45:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let ticket = client
            .create_ticket(
                "mjpeg",
                TicketBounds {
                    ticket_ttl: Some(900),
                    grant_ttl: Some(3600),
                },
                Some("ci"),
            )
            .await
            .unwrap();
        assert_eq!(ticket.ticket, "tkt1_secret");
        assert_eq!(ticket.grant_ttl, Some(3600));

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/peer/tickets")
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["protocol"], "mjpeg");
        assert_eq!(sent["ttl"], 900, "the ticket's own life");
        assert_eq!(sent["grant_ttl"], 3600, "the life of what redeeming makes");
        assert!(
            sent["listener_id"].is_null(),
            "a ticket lands on a grant, which names no listener"
        );
    }

    /// Redeeming returns a grant that must be indistinguishable from any other
    /// (spec §8.12.3), and the listeners alongside it so the caller does not
    /// have to go and ask.
    #[tokio::test]
    async fn redeeming_a_ticket_returns_a_grant_and_the_listeners() {
        let body = r#"{"grant":{"grant_id":"gr_1","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"ticket",
            "created_at":"2026-08-28T08:32:00Z","expires_at":"2026-08-28T09:32:00Z"},
            "listeners":[{"listener_id":"pl_1","owner_endpoint":"ep:B",
                          "protocol":"mjpeg","expires_at":"2026-08-28T09:30:00Z"}]}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let redeemed = client.redeem_ticket("tkt1_secret", None).await.unwrap();
        assert_eq!(redeemed.grant.origin.as_deref(), Some("ticket"));
        assert_eq!(
            redeemed.grant.expires_at.as_deref(),
            Some("2026-08-28T09:32:00Z"),
            "a ticket's grant always ends"
        );
        assert_eq!(redeemed.listeners.len(), 1);

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/peer/tickets/redeem")
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["ticket"], "tkt1_secret");
        assert!(sent["label"].is_null());
    }

    /// The listener shape §8.12.3 prints beside the response is shorter than
    /// §8.10's, which the same paragraph says it is. Whichever the proxy
    /// actually sends, a redemption that worked must not come back as an error
    /// — the ticket is spent either way.
    #[tokio::test]
    async fn redeeming_accepts_the_shorter_listener_shape() {
        let body = r#"{"grant":{"grant_id":"gr_1","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"ticket",
            "created_at":"2026-08-28T08:32:00Z","expires_at":"2026-08-28T09:32:00Z"},
            "listeners":[{"listener_id":"pl_1","protocol":"mjpeg",
                          "metadata":{"name":"validator-01"}}]}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let redeemed = client.redeem_ticket("tkt1_secret", None).await.unwrap();
        assert_eq!(redeemed.listeners[0].listener_id, "pl_1");
        assert_eq!(redeemed.listeners[0].owner_endpoint, None);
    }

    /// The grant is what the ticket was spent on, so losing the response to a
    /// field nobody acts on would be the same bad trade as with the listeners.
    #[tokio::test]
    async fn redeeming_survives_a_grant_missing_its_descriptive_fields() {
        let body = r#"{"grant":{"grant_id":"gr_1","owner_endpoint":"ep:B"}}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let redeemed = client.redeem_ticket("tkt1_secret", None).await.unwrap();
        assert_eq!(redeemed.grant.grant_id, "gr_1");
        assert_eq!(
            redeemed.grant.owner_endpoint, "ep:B",
            "the peer to connect to is the one field this cannot do without"
        );
        assert_eq!(redeemed.grant.origin, None);
    }

    /// An authorised peer whose far side has not started yet is not a failure,
    /// and the absence of `listeners` must not be read as one.
    #[tokio::test]
    async fn redeeming_with_nothing_listening_yet_is_not_an_error() {
        let body = r#"{"grant":{"grant_id":"gr_1","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"ticket",
            "created_at":"2026-08-28T08:32:00Z","expires_at":"2026-08-28T09:32:00Z"}}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let redeemed = client.redeem_ticket("tkt1_secret", None).await.unwrap();
        assert!(redeemed.listeners.is_empty());
    }

    /// `redemption` is absent until somebody spends it — the key is missing,
    /// not null, so a required field here would fail to parse every unredeemed
    /// row.
    #[tokio::test]
    async fn an_unredeemed_ticket_parses_without_a_redemption() {
        let body = r#"{"tickets":[
            {"ticket_id":"tkt_1","protocol":"mjpeg","grant_ttl":3600,
             "created_at":"2026-08-28T08:30:00Z","expires_at":"2026-08-28T08:45:00Z"},
            {"ticket_id":"tkt_2","protocol":"mjpeg","grant_ttl":3600,
             "created_at":"2026-08-28T08:00:00Z","expires_at":"2026-08-28T08:15:00Z",
             "redemption":{"endpoint_id":"ep:A","grant_id":"gr_9",
                           "redeemed_at":"2026-08-28T08:02:00Z"}}]}"#;
        let (client, _key) = client(MockTransport::with_response(200, body));
        let tickets = client.list_tickets().await.unwrap();
        assert!(tickets[0].redemption.is_none());
        assert_eq!(
            tickets[1].redemption.as_ref().unwrap().endpoint_id,
            "ep:A",
            "who spent it is the whole point of the listing"
        );

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, ..) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("GET", "/v1/peer/tickets")
        );
    }

    /// Revoking is by id on the ticket route, not the grant one — the two are
    /// different objects and §8.12.6 turns on that.
    #[tokio::test]
    async fn revoking_a_ticket_uses_the_ticket_route() {
        let (client, _key) = client(MockTransport::with_response(204, ""));
        client.revoke_ticket("tkt_1").await.unwrap();
        let calls = client.transport.calls.lock().unwrap();
        let (method, path, ..) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("DELETE", "/v1/peer/tickets/tkt_1")
        );
    }

    /// The other pairing shape, and that an absent label is sent as null rather
    /// than as the string "null" or omitted.
    #[tokio::test]
    async fn enrolling_names_the_listener_and_sends_a_null_label() {
        let body = r#"{"grant_id":"gr_2","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"owner_match",
            "created_at":"2026-08-02T09:00:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        client.pair_with_listener("pl_1", None).await.unwrap();

        let calls = client.transport.calls.lock().unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&calls.last().unwrap().3).unwrap();
        assert_eq!(sent["listener_id"], "pl_1");
        assert!(sent["label"].is_null());
        assert!(sent["code"].is_null());
    }

    /// Grants are the owner's, not a listener's, and the route says so. A
    /// rename on either side is otherwise only found on a device, which is what
    /// this whole change was fixing.
    #[tokio::test]
    async fn granting_names_no_listener() {
        let body = r#"{"grant_id":"gr_1","owner_endpoint":"ep:B",
            "allowed_endpoint":"ep:A","protocol":"mjpeg","origin":"manual",
            "created_at":"2026-08-02T09:00:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let (grant, _made) = client
            .create_grant("ep:A", "mjpeg", None, Some("phone"))
            .await
            .unwrap();
        assert_eq!(grant.owner_endpoint, "ep:B");

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/peer/grants")
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["allowed_endpoint"], "ep:A");
        assert_eq!(sent["protocol"], "mjpeg");
        assert!(sent["ttl"].is_null(), "no ttl means until revoked");
        // **The label was passed and never checked.** A grant is the pair and
        // the protocol; the label is the only part that is purely for whoever
        // reads `--grants` later, which is exactly the part a silent drop
        // would never be noticed in.
        assert_eq!(sent["label"], "phone");
        assert!(
            sent.get("listener_id").is_none(),
            "a grant authorizes reaching this Endpoint, not one of its listeners"
        );
    }

    /// A line is not a chunk. The network splits the body wherever it likes, so
    /// an event can arrive in pieces and three can arrive together — reading a
    /// chunk as a record works until it does not, and then silently.
    #[test]
    fn events_are_assembled_across_whatever_the_chunks_are() {
        type Client = ProxyClient<MockTransport>;
        let mut buffer = Vec::new();
        let mut out = Vec::new();

        // Half an event.
        buffer.extend_from_slice(br#"{"type":"peer.connect.crea"#);
        Client::drain_lines(&mut buffer, &mut out);
        assert!(out.is_empty(), "half a line is not a line");

        // Its other half, then two whole ones in a single chunk.
        buffer.extend_from_slice(
            br#"ted","connection_id":"conn_1"}
{"type":"keepalive"}
{"type":"grant.revoked","grant_id":"gr_1"}
"#,
        );
        Client::drain_lines(&mut buffer, &mut out);
        assert!(buffer.is_empty(), "a complete line leaves nothing behind");
        assert!(matches!(
            out.as_slice(),
            [
                ListenerEvent::ConnectCreated { .. },
                ListenerEvent::Keepalive,
                ListenerEvent::GrantRevoked { .. }
            ]
        ));
    }

    /// The proxy may learn to say more than this client knows about, and a
    /// listener that fell over on the first unfamiliar line would be worse off
    /// than one that ignored it. Neither may take the stream down.
    #[test]
    fn an_unknown_or_unreadable_line_does_not_end_the_stream() {
        type Client = ProxyClient<MockTransport>;
        let mut buffer = Vec::new();
        let mut out = Vec::new();
        buffer.extend_from_slice(
            b"{\"type\":\"something.new\",\"whatever\":1}\nnot json at all\n\n{\"type\":\"keepalive\"}\n",
        );
        Client::drain_lines(&mut buffer, &mut out);
        assert!(matches!(
            out.as_slice(),
            [ListenerEvent::Unknown, ListenerEvent::Keepalive]
        ));
    }

    /// A line that never ends must not grow the buffer without limit. The
    /// proxy sends one event per line; nothing here should depend on the other
    /// end being well behaved.
    #[test]
    fn an_endless_line_is_not_buffered_without_limit() {
        type Client = ProxyClient<MockTransport>;
        let mut buffer = vec![b'x'; MAX_EVENT_LINE + 1];
        let mut out = Vec::new();
        Client::drain_lines(&mut buffer, &mut out);
        assert!(out.is_empty(), "there is no complete line in it");
        assert!(
            buffer.len() > MAX_EVENT_LINE,
            "the caller is the one that notices and ends the stream"
        );
    }

    /// A keepalive says nothing about the connection — no state and no
    /// candidates — so the proxy leaves both alone and only moves the deadline.
    /// Sending the state this side last knew about would walk a connection that
    /// had reached `direct` backwards.
    #[tokio::test]
    async fn renewing_a_connection_sends_an_empty_body() {
        let body = r#"{"connection_id":"conn_1","state":"direct","listener_id":"pl_1",
            "initiator_endpoint":"ep:A","target_endpoint":"ep:B","protocol":"mjpeg",
            "candidates":[],"peer_candidates":[],"created_at":"t","expires_at":"t",
            "updated_at":"t"}"#;
        let (client, _key) = client(MockTransport::with_response(200, body));
        let renewed = client.renew_connection("conn_1").await.unwrap();
        assert_eq!(renewed.state, "direct");

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/peer/connections/conn_1/state")
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert!(
            sent["state"].is_null(),
            "a keepalive must not set the state"
        );
        assert!(
            sent["candidates"].is_null(),
            "nor replace the candidates it does not have"
        );
    }

    /// Revocation addresses the grant by id alone; the proxy scopes it to the
    /// caller, so there is no listener to name here either.
    #[tokio::test]
    async fn revoking_addresses_the_grant_by_id_alone() {
        let (client, _key) = client(MockTransport::with_response(204, ""));
        client.revoke_grant("gr_1").await.unwrap();
        let calls = client.transport.calls.lock().unwrap();
        let (method, path, ..) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("DELETE", "/v1/peer/grants/gr_1")
        );
    }

    /// A code is minted against the Endpoint and a protocol, with no listener
    /// in the path or the body.
    #[tokio::test]
    async fn a_pairing_code_is_minted_against_the_endpoint() {
        let body = r#"{"code":"K7M2-QX4P","owner_endpoint":"ep:B","protocol":"mjpeg",
            "expires_at":"2026-08-02T09:05:00Z"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        let issued = client
            .create_pairing_code("mjpeg", Some(120))
            .await
            .unwrap();
        assert_eq!(issued.code, "K7M2-QX4P");
        assert_eq!(issued.owner_endpoint, "ep:B");

        let calls = client.transport.calls.lock().unwrap();
        let (method, path, _, body) = calls.last().unwrap();
        assert_eq!(
            (method.as_str(), path.as_str()),
            ("POST", "/v1/peer/pairing-codes")
        );
        let sent: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(sent["protocol"], "mjpeg");
        assert_eq!(sent["ttl"], 120);
    }

    /// A listing has to carry the owner Endpoint: it is what stays the same
    /// when the camera restarts and the listener id does not.
    #[tokio::test]
    async fn a_reachable_listener_names_the_endpoint_running_it() {
        let body = r#"{"listeners":[{"listener_id":"pl_new","owner_endpoint":"ep:B",
            "protocol":"mjpeg","metadata":{"label":"居間のカメラ"},
            "expires_at":"2026-08-02T10:00:00Z"}]}"#;
        let (client, _key) = client(MockTransport::with_response(200, body));
        let found = client.list_reachable_listeners().await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].listener_id, "pl_new");
        assert_eq!(found[0].owner_endpoint, "ep:B");
    }

    /// The filter goes in the query string, and a truncated answer has to
    /// survive the round trip — a listener that misses it believes it has seen
    /// everyone waiting.
    #[tokio::test]
    async fn listing_connections_filters_by_state_and_keeps_truncated() {
        let body = r#"{"connections":[{"connection_id":"conn_1","state":"relay",
            "listener_id":"pl_1","initiator_endpoint":"ep:A","target_endpoint":"ep:B",
            "protocol":"mjpeg","candidates":[],"peer_candidates":[],
            "created_at":"2026-08-02T09:00:00Z","expires_at":"2026-08-02T09:05:00Z",
            "updated_at":"2026-08-02T09:00:00Z"}],"truncated":true}"#;
        let (client, _key) = client(MockTransport::with_response(200, body));
        let listing = client
            .list_listener_connections("pl_1", Some(ConnectionStateFilter::Relay))
            .await
            .unwrap();

        assert!(listing.truncated);
        assert_eq!(listing.connections.len(), 1);
        // The listing names both parties; the listener is the target.
        assert_eq!(listing.connections[0].other_party("ep:B"), Some("ep:A"));

        let calls = client.transport.calls.lock().unwrap();
        assert_eq!(
            calls.last().unwrap().1,
            "/v1/peer-listeners/pl_1/connections?state=relay"
        );
    }

    /// Omitting the filter must not send an empty one — the proxy answers 400
    /// to a `?state` with no value.
    #[tokio::test]
    async fn listing_connections_without_a_filter_sends_no_query() {
        let (client, _key) = client(MockTransport::with_response(200, r#"{"connections":[]}"#));
        let listing = client
            .list_listener_connections("pl_1", None)
            .await
            .unwrap();
        assert!(!listing.truncated, "absent means not truncated");

        let calls = client.transport.calls.lock().unwrap();
        assert_eq!(
            calls.last().unwrap().1,
            "/v1/peer-listeners/pl_1/connections"
        );
    }

    #[tokio::test]
    async fn connecting_on_a_grant_sends_no_capability() {
        let body = r#"{"connection_id":"conn_1","state":"relay","listener_id":"pl_1",
            "peer_endpoint":"ep:B","protocol":"mjpeg"}"#;
        let (client, _key) = client(MockTransport::with_response(201, body));
        client
            .peer_connect_with_grant("pl_1", "mjpeg", &[])
            .await
            .unwrap();

        let calls = client.transport.calls.lock().unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&calls.last().unwrap().3).unwrap();
        assert!(
            sent.get("capability").is_none(),
            "sending a null capability would be a capability the proxy has to reject"
        );
        assert_eq!(sent["listener_id"], "pl_1");
    }

    #[tokio::test]
    async fn error_response_maps_to_problem() {
        let resp = r#"{"type":"https://proxy.isekai.link/problems/capability-invalid",
            "title":"Capability is invalid","status":403}"#;
        let (client, _key) = client(MockTransport::with_response(403, resp));
        let err = client
            .peer_connect("bad", "pl_1", "isekai-camera-v1", &[])
            .await
            .unwrap_err();
        match err {
            ProxyError::Problem {
                status, problem, ..
            } => {
                assert_eq!(status, 403);
                assert_eq!(problem.unwrap().kind(), "capability-invalid");
            }
            other => panic!("expected Problem, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn delete_accepts_204_no_content() {
        let (client, _key) = client(MockTransport::with_response(204, ""));
        client.delete_peer_listener("pl_1").await.unwrap();
        let calls = client.transport.calls.lock().unwrap();
        assert_eq!(calls[0].0, "DELETE");
        assert_eq!(calls[0].1, "/v1/peer-listeners/pl_1");
    }

    /// What a QR holds has to come back out of the field it is scanned into,
    /// and so does what someone reads off the screen instead.
    #[test]
    fn a_pairing_code_survives_the_uri_it_is_scanned_from() {
        let uri = pairing_uri("K7M2-QX4P", "ep:short");
        assert_eq!(
            uri, "isekai://pair?code=K7M2-QX4P",
            "a cut-short ID is left out"
        );
        let with_id = pairing_uri("K7M2-QX4P", &format!("ep:{}", "a".repeat(64)));
        for input in [
            uri.as_str(),
            with_id.as_str(),
            " isekai://pair?code=K7M2-QX4P ",
            "isekai://pair?code=K7M2-QX4P&v=1",
            "isekai://pair?code=K7M2-QX4P#x",
            "K7M2-QX4P",
            "  K7M2-QX4P  ",
        ] {
            assert_eq!(pairing_code_from_input(input), "K7M2-QX4P", "{input:?}");
        }
    }

    /// Anything else is passed through for the proxy to reject, rather than
    /// guessed at here.
    #[test]
    fn input_that_is_not_a_pairing_uri_is_left_alone() {
        assert_eq!(pairing_code_from_input("nonsense"), "nonsense");
        assert_eq!(
            pairing_code_from_input("https://example.test/pair?code=K7M2-QX4P"),
            "https://example.test/pair?code=K7M2-QX4P"
        );
    }

    #[test]
    fn a_ticket_transfer_round_trips() {
        let packed = ticket_transfer("link.isekai.tools:6443", "tkt1_QA81kTj0cA4Q8gL9");
        assert!(packed.starts_with(TICKET_TRANSFER_PREFIX));
        // The secret must not be readable in the packed form without decoding
        // it, or a shoulder-glance at a chat window is enough.
        assert!(!packed.contains("QA81kTj0cA4Q8gL9"));
        assert_eq!(
            ticket_from_transfer(&packed),
            Some(TicketTransfer {
                proxy: "link.isekai.tools:6443".to_owned(),
                ticket: "tkt1_QA81kTj0cA4Q8gL9".to_owned(),
            })
        );
    }

    #[test]
    fn a_bare_ticket_is_accepted_and_names_no_proxy() {
        assert_eq!(
            ticket_from_transfer("  tkt1_QA81kTj0cA4Q8gL9  "),
            Some(TicketTransfer {
                proxy: String::new(),
                ticket: "tkt1_QA81kTj0cA4Q8gL9".to_owned(),
            })
        );
    }

    #[test]
    fn a_ticket_is_taken_from_a_link_fragment() {
        // §8.12.8 asks for the fragment rather than the path or query, so that
        // it stays out of Referer and access logs. A person copying the whole
        // link should still be able to paste it.
        let packed = ticket_transfer("proxy.test", "tkt1_abc");
        let link = format!("https://example.test/join#{packed}");
        assert_eq!(
            ticket_from_transfer(&link).map(|t| t.ticket),
            Some("tkt1_abc".to_owned())
        );
    }

    #[test]
    fn anything_that_is_not_a_ticket_is_refused_before_the_network() {
        for input in [
            "nonsense",
            "K7M2-QX4P",
            "",
            // Right prefix, but the payload is not base64url.
            "iskt1_!!!!",
            // Decodes, but the inner value is not a ticket — so redeeming it
            // would spend a request to be told nothing useful.
            &format!(
                "iskt1_{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(br#"{"p":"proxy.test","t":"not-a-ticket"}"#)
            ),
        ] {
            assert_eq!(ticket_from_transfer(input), None, "{input:?}");
        }
    }

    #[test]
    fn a_padded_transfer_is_accepted_too() {
        // Not what this encodes, but what another implementation is likely to:
        // padded urlsafe base64 is the default of most encoders, and
        // `URL_SAFE_NO_PAD` refuses rather than ignores it.
        let padded = base64::engine::general_purpose::URL_SAFE
            .encode(br#"{"p":"proxy.testx","t":"tkt1_abc"}"#);
        assert!(padded.contains('='), "this fixture is meant to be padded");
        assert_eq!(
            ticket_from_transfer(&format!("iskt1_{padded}")),
            Some(TicketTransfer {
                proxy: "proxy.testx".to_owned(),
                ticket: "tkt1_abc".to_owned(),
            })
        );
    }

    #[test]
    fn an_authority_is_what_two_sides_compare() {
        assert_eq!(
            proxy_authority("https://link.isekai.tools:6443"),
            "link.isekai.tools:6443"
        );
        assert_eq!(proxy_authority("https://a.test/base?x=1#y"), "a.test");
        assert_eq!(proxy_authority("a.test:8443"), "a.test:8443");
    }

    /// The whole point of loosening this: a response that lost a field must
    /// still hand back the secret, because there is no second chance at it.
    #[test]
    fn a_ticket_response_missing_everything_but_the_secret_still_parses() {
        let ticket: Ticket = serde_json::from_str(r#"{"ticket":"tkt1_secret"}"#).unwrap();
        assert_eq!(ticket.ticket, "tkt1_secret");
        assert_eq!(ticket.ticket_id, None);
        assert_eq!(ticket.grant_ttl, None);
    }

    /// Detection and redaction have to know the same four things.
    ///
    /// The guard that refuses a secret in the wrong flag is what stops it being
    /// sent; redaction only keeps it out of the log afterwards. Knowing fewer
    /// kinds here than there would keep the quieter half of the promise.
    #[test]
    fn every_redacted_prefix_is_also_detectable() {
        for prefix in SECRET_PREFIXES {
            let value = format!("{prefix}AbCd1234");
            assert_eq!(secret_prefix(&value), Some(prefix), "{prefix}");
            assert_eq!(redact_secrets(&value), format!("{prefix}…"), "{prefix}");
        }
    }

    /// Longest-first here too: an `iskt1_` transfer is not "a ticket after an
    /// `i`", and telling somebody the wrong one is telling them the wrong flag.
    #[test]
    fn a_transfer_is_detected_as_a_transfer() {
        assert_eq!(
            secret_prefix("iskt1_AAaa-_09"),
            Some(TICKET_TRANSFER_PREFIX),
        );
    }

    /// A pairing code and an identifier are not secrets, and refusing them
    /// would refuse the flag's own argument.
    #[test]
    fn what_is_not_a_secret_is_not_detected() {
        assert_eq!(secret_prefix("ABCD-1234"), None);
        assert_eq!(secret_prefix("pvk_AbC12345"), None);
        assert_eq!(secret_prefix("enk_AbC12345"), None);
    }

    /// The two keys are redacted for the same reason a Ticket is, and more:
    /// a Ticket is single-use, while a key is a standing arrangement that a
    /// scanner would find in a CI log weeks later.
    #[test]
    fn both_kinds_of_key_are_redacted_too() {
        assert_eq!(
            redact_secrets("issued pvk1_9dQ2mR7xK0 and enr1_AbCd-_09 today"),
            "issued pvk1_… and enr1_… today",
        );
    }

    /// Longest-first matching, which is the one way this can go quietly wrong:
    /// read as `i` + `tkt1_`, an `iskt1_` transfer keeps its `is` and the
    /// redaction starts one prefix too late.
    #[test]
    fn a_transfer_is_not_read_as_a_ticket_after_an_i() {
        let redacted = redact_secrets("take iskt1_AAaa-_09 please");
        assert_eq!(redacted, "take iskt1_… please");
        assert!(!redacted.contains("itkt1_"));
    }

    /// A `pvk_` id is not a `pvk1_` secret, and neither is an `enk_` one.
    #[test]
    fn identifiers_that_merely_look_similar_are_left_alone() {
        assert_eq!(
            redact_secrets("key pvk_AbC12345 made grant gr_AbC12345 for enk_AbC12345"),
            "key pvk_AbC12345 made grant gr_AbC12345 for enk_AbC12345",
        );
    }

    #[test]
    fn redaction_keeps_the_prefix_and_drops_the_secret() {
        let line = "redeeming tkt1_QA81kTj0cA4Q8gL9 now";
        assert_eq!(redact_secrets(line), "redeeming tkt1_… now");
        // The longer prefix must win. Matching `tkt1_` first would leave the
        // `is` behind and redact from inside the word: `is` + `kt1_…`.
        let packed = ticket_transfer("proxy.test", "tkt1_abc");
        assert_eq!(
            redact_secrets(&format!("hand over {packed}")),
            "hand over iskt1_…"
        );
        // Both kinds on one line, each cut at its own end.
        assert_eq!(
            redact_secrets("iskt1_AAaa-_09 then tkt1_BBbb, done"),
            "iskt1_… then tkt1_…, done"
        );
    }

    #[test]
    fn redaction_leaves_everything_else_alone() {
        assert_eq!(redact_secrets("nothing to see"), "nothing to see");
        assert_eq!(
            redact_secrets("grant gr_AbC12345 from ticket tkt_AbC12345"),
            // `tkt_` is the id, not the secret, and is meant to be readable —
            // only `tkt1_` is the thing worth hiding.
            "grant gr_AbC12345 from ticket tkt_AbC12345"
        );
    }

    /// A scanner sees whatever is in front of it. Only this project's own QR
    /// should turn into a request; everything else has to read as "keep
    /// looking" rather than as a code the proxy will refuse.
    /// The Endpoint a QR names comes back out, a cut-short or doubled one is
    /// refused rather than dropped, and the pairing is held to it.
    #[test]
    fn a_pairing_qr_names_its_endpoint() {
        let id = format!("ep:{}", "0123456789abcdef".repeat(4));
        let other = format!("ep:{}", "f".repeat(64));
        let uri = pairing_uri("K7M2-QX4P", &id);
        assert_eq!(uri, format!("isekai://pair?code=K7M2-QX4P&ep={id}"));
        let read = PairingInput::parse(&format!(" {uri}#frag ")).unwrap();
        assert_eq!(
            read,
            PairingInput {
                code: "K7M2-QX4P".into(),
                endpoint: Some(id.clone())
            }
        );
        assert_eq!(read.check(&id), Ok(()));
        assert_eq!(
            read.check(&other),
            Err(PairedWithAnother {
                scanned: id.clone(),
                answered: other.clone()
            })
        );
        // Another parameter first, and the ID still counts.
        let reordered = PairingInput::parse(&format!("isekai://pair?code=K7M2-QX4P&v=1&ep={id}"));
        assert_eq!(reordered.unwrap().endpoint, Some(id.clone()));

        // Typed, or a QR from before: nothing to hold it to.
        for plain in ["K7M2-QX4P", "isekai://pair?code=K7M2-QX4P&v=1"] {
            let read = PairingInput::parse(plain).unwrap();
            assert_eq!(read.code, "K7M2-QX4P");
            assert_eq!(read.endpoint, None);
            assert_eq!(read.check(&other), Ok(()));
        }

        // Refused, not dropped.
        let short = format!("isekai://pair?code=K7M2-QX4P&ep={}", &id[..20]);
        assert!(matches!(
            PairingInput::parse(&short),
            Err(PairingInputError::NotAnEndpointId(_))
        ));
        let upper = format!("isekai://pair?code=K7M2-QX4P&ep={}", id.to_uppercase());
        assert!(PairingInput::parse(&upper).is_err());
        let empty = "isekai://pair?code=K7M2-QX4P&ep=";
        assert!(PairingInput::parse(empty).is_err());
        let doubled = format!("{uri}&ep={other}");
        assert_eq!(
            PairingInput::parse(&doubled),
            Err(PairingInputError::SeveralEndpoints)
        );
    }

    #[test]
    fn only_our_own_uri_counts_as_a_scan() {
        assert_eq!(
            pairing_code_in_uri(&pairing_uri("K7M2-QX4P", "")),
            Some("K7M2-QX4P")
        );
        assert_eq!(
            pairing_code_in_uri("isekai://pair?code=K7M2-QX4P&v=1"),
            Some("K7M2-QX4P")
        );
        for other in [
            "K7M2-QX4P",                                // a bare code is typed, not scanned
            "https://example.test/pair?code=K7M2-QX4P", // someone else's link
            "WIFI:S=cafe;T=WPA;P=hunter2;;",            // a wifi QR
            "isekai://pair?code=",                      // ours, but carrying nothing
            "",
        ] {
            assert_eq!(pairing_code_in_uri(other), None, "{other:?}");
        }
    }
}
