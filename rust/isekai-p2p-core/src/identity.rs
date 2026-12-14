//! Identity API client (spec §8.1 / §8.2 / §8.7 / §8.8): Endpoint registration,
//! Endpoint Token acquisition and renewal, unattended enrolment, and revocation.
//!
//! The Identity API (`ISEKAI-identity`) is HTTPS-only and serves HTTP/1.1 and
//! HTTP/2 on TCP plus HTTP/3 on QUIC at the same port, so this client is generic
//! over [`ControlPlaneTransport`]: pair it with [`crate::https::HttpsTransport`]
//! for h1/h2 or [`crate::transport::MasqueH3Transport`] for h3.
//!
//! # Three ways of saying who you are
//!
//! Most calls carry the user's Auth0 Access Token as `Authorization: Bearer`.
//! Token issuance and renewal additionally require Proof-of-Possession over the
//! request. Signatures use base64url(DER), the encoding the Identity API
//! requires.
//!
//! The unattended routes (§8.8) take a **third kind of credential**, and it does
//! not go in `Authorization`: it is neither an Auth0 token nor an Endpoint
//! Token, and mixing it into that header would leave "what is this checked
//! against?" unreadable from both ends. It goes in the body. [`IdentityAuth`] is
//! that choice, made once and threaded through.
//!
//! **PoP does not move.** §8.8.7 replaces the Auth0 side of "Auth0
//! authentication state plus possession of the Endpoint private key" and
//! nothing else — every route that wanted a PoP still wants one.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::endpoint::{EndpointIdentity, EndpointSigner};
use crate::pop;
use crate::proxy::ControlPlaneTransport;

/// Errors from Identity API calls.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("transport error: {0}")]
    Transport(#[from] anyhow::Error),
    #[error("Identity API returned {status}: {body}")]
    Api {
        status: u16,
        body: String,
        /// What `Retry-After` said, when it said anything.
        ///
        /// **Carried because guessing is worse than obeying.** §8.8.6 puts the
        /// sweep interval *into* this number on purpose: a slot frees at the
        /// next sweep rather than at the expiry, so a client that computes its
        /// own wait from the expiry comes back too early and takes a second
        /// `429`. The same applies to `503 enrollment-unavailable`, where what
        /// is being waited on is the issuer's JWKS coming back.
        retry_after: Option<Duration>,
    },
    #[error("failed to format timestamp")]
    Time,
}

impl IdentityError {
    /// How long the server asked the caller to wait, if it did.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            IdentityError::Api { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// The HTTP status, for the few decisions that turn on it.
    ///
    /// Most do not: §8.8.4's `403 enrollment-key-invalid` is deliberately
    /// uniform over unknown, expired, revoked and revoked-owner, and a caller
    /// that tries to tell those apart has rebuilt the oracle the uniformity
    /// exists to deny. The ones that do are `429` and `503`, which are about
    /// capacity and availability rather than authorization.
    pub fn status(&self) -> Option<u16> {
        match self {
            IdentityError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The problem's slug — the last segment of the `type` URI.
    ///
    /// **For saying more about a refusal, not for telling refusals apart.**
    /// The uniformity above is deliberate and this does not undo it: a caller
    /// that branches on these has rebuilt the oracle. What it is for is
    /// recognising a message whose cause is on *this* side, and explaining it
    /// — `pop-signature-invalid` is the case, since the server answers it both
    /// for a bad signature and for an Endpoint it cannot find.
    pub fn kind(&self) -> Option<String> {
        let IdentityError::Api { body, .. } = self else {
            return None;
        };
        let problem: Value = serde_json::from_str(body).ok()?;
        let uri = problem.get("type")?.as_str()?;
        Some(uri.rsplit('/').next().unwrap_or(uri).to_owned())
    }
}

/// How a request to the Identity API says who is making it.
///
/// **The unattended arm carries no `Authorization` header.** §8.8.4 puts the
/// enrolment key in the body precisely so that the header keeps one meaning,
/// and the server reads it from there.
#[derive(Debug, Clone, Copy)]
pub enum IdentityAuth<'a> {
    /// Route A: a human's Auth0 access token.
    Auth0(&'a str),
    /// §8.8: an Enrollment Key, plus the `binding` evidence when the key was
    /// issued with `binding.type: "oidc"`.
    ///
    /// **The assertion is minted per request, not per job.** §8.8.7 verifies
    /// `binding` on every renewal — that is the brake that stops a key
    /// outliving the job it was issued for — and a workload ID token lives
    /// 5–15 minutes against a renewal interval that is longer than that.
    Enrollment {
        key: &'a str,
        /// Present when the key was issued with `binding.type: "oidc"`.
        assertion: Option<&'a str>,
        /// **Present when the binding is `sub` or `tenant`** (§8.8.3), where
        /// the comparison is against an Auth0 principal that has to be there
        /// to compare with. Those two types are the attended case — rolling
        /// out fifty devices without walking each one through a challenge —
        /// and the server answers `400 assertion-required` without this.
        ///
        /// A key route carrying an Auth0 token is not a contradiction: the
        /// key still says which key, and the header says which person.
        auth0: Option<&'a str>,
    },
}

impl<'a> IdentityAuth<'a> {
    /// An enrolment key on its own — the `binding: none` case.
    pub const fn enrollment(key: &'a str) -> Self {
        IdentityAuth::Enrollment {
            key,
            assertion: None,
            auth0: None,
        }
    }

    /// Add the workload identity token an `oidc` binding wants.
    pub const fn with_assertion(self, assertion: &'a str) -> Self {
        match self {
            IdentityAuth::Enrollment { key, auth0, .. } => IdentityAuth::Enrollment {
                key,
                assertion: Some(assertion),
                auth0,
            },
            other => other,
        }
    }

    /// Add the Auth0 token a `sub` or `tenant` binding wants.
    pub const fn with_auth0(self, token: &'a str) -> Self {
        match self {
            IdentityAuth::Enrollment { key, assertion, .. } => IdentityAuth::Enrollment {
                key,
                assertion,
                auth0: Some(token),
            },
            other => other,
        }
    }
}

impl IdentityAuth<'_> {
    /// Add whatever this credential contributes to a JSON request body.
    fn apply_to_body(&self, body: &mut Value) {
        if let IdentityAuth::Enrollment { key, assertion, .. } = self {
            body["enrollment_key"] = json!(key);
            if let Some(assertion) = assertion {
                body["assertion"] = json!(assertion);
            }
        }
    }

    /// The `Authorization` bearer this credential contributes, if any.
    fn bearer(&self) -> Option<&str> {
        match self {
            IdentityAuth::Auth0(token) => Some(token),
            // **`None` unless a `sub`/`tenant` binding put one here**, and that
            // is load bearing on the self-revoke route: the server only reads
            // the body's key once Auth0 authentication has failed, so a token
            // sent needlessly takes the other branch.
            IdentityAuth::Enrollment { auth0, .. } => *auth0,
        }
    }
}

/// Why an Endpoint is being revoked (§8.7).
///
/// Typed because the vocabulary is closed and half of it is **not the
/// caller's**: `enrollment_idle` and `enrollment_key_revoked` are reasons
/// Identity writes itself (§8.8.8 / §8.8.9), and a request naming one is
/// refused. They appear in responses and listings, never in a request, so they
/// are absent here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeReason {
    DeviceLost,
    EndpointDeleted,
    AdminRevoke,
    SecurityIncident,
    /// **The Endpoint's task is over. Nothing went wrong.**
    ///
    /// The other four are all exceptions — something was lost, deleted,
    /// compromised, or overruled. A task-scoped Endpoint's revocation is none
    /// of those: it is the ordinary way every successful run ends, hundreds of
    /// times a day, and reusing `endpoint_deleted` for it would bury the
    /// operator's own deletions under them in the audit log.
    ///
    /// This is the Auth0 route's counterpart to the key route's
    /// `enrollment_released`, with one difference: **a request names this
    /// one.** Identity can see a slot being given back; it cannot see that a
    /// task finished.
    TaskFinished,
}

impl RevokeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            RevokeReason::DeviceLost => "device_lost",
            RevokeReason::EndpointDeleted => "endpoint_deleted",
            RevokeReason::AdminRevoke => "admin_revoke",
            RevokeReason::SecurityIncident => "security_incident",
            RevokeReason::TaskFinished => "task_finished",
        }
    }
}

/// Who is asking for an Endpoint to be revoked (§8.7, §8.8.7).
///
/// **Separate from [`IdentityAuth`] because the required fields swap.** On the
/// Auth0 route `reason` is mandatory; on the key route it must be absent —
/// Identity writes `enrollment_released` so that "the job tidied up" and "time
/// tidied up" stay tellable apart, which is the difference worth watching in a
/// CI deployment. Threading one `Option<&str>` through both would defer that to
/// a `400` from the server, which is late.
///
/// The key route also carries **no assertion**, and that is not an omission.
/// `binding` answers "who may *get* something with this key", and revocation
/// gets nothing; the job that died badly enough to be unable to mint an OIDC
/// token is exactly the job whose slot should come back.
///
/// **The two arms name their target differently, and have to.** An owner
/// revoking a lost device does not hold that device's private key — that is
/// what `device_lost` means — so the Auth0 arm takes an id. The key arm takes
/// the key itself, because it signs a PoP with it, and that is precisely what
/// confines self-revocation to the one Endpoint whose private key is in hand.
#[derive(Debug, Clone, Copy)]
pub enum RevokeAuth<'a> {
    Auth0 {
        token: &'a str,
        /// Any Endpoint this caller owns, or any at all for an admin.
        endpoint_id: &'a str,
        reason: RevokeReason,
    },
    Enrollment {
        key: &'a str,
        /// **This Endpoint and no other.** The PoP signed with it is the
        /// proof, so a leaked enrolment key alone stops nothing — not the
        /// other Endpoints it grew, and not an attended one.
        endpoint: &'a EndpointIdentity,
    },
}

/// Response of `POST /v1/endpoints/register/challenge` (§8.1.1).
#[derive(Debug, Clone, Deserialize)]
pub struct Challenge {
    pub challenge_id: String,
    pub challenge: String,
    pub expires_at: String,
}

/// Response of `POST /v1/endpoints/{id}/keys/rotate` (§8.12.2).
///
/// **The new Endpoint Token rides in the same object**, flattened: after a
/// rotation the old key can no longer get one (§4.4.4), and going to §8.2.1
/// with the new key would drop the narrowing.
#[derive(Debug, Clone, Deserialize)]
pub struct Rotated {
    /// The key now current.
    pub key: RotatedKey,
    /// The key retired. **Absent for a rotation that keeps the key** -- the
    /// seq 1 that only sets up the commitment, where nothing retired.
    #[serde(default)]
    pub previous_key: Option<RetiredKey>,
    /// What became of the rotation statement.
    pub key_log: StatementAccepted,
    /// The Endpoint Token bound to the current key.
    #[serde(flatten)]
    pub token: EndpointToken,
}

/// [`Rotated::key`].
#[derive(Debug, Clone, Deserialize)]
pub struct RotatedKey {
    pub thumbprint: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub activated_at: Option<String>,
}

/// [`Rotated::previous_key`].
#[derive(Debug, Clone, Deserialize)]
pub struct RetiredKey {
    pub thumbprint: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub retired_at: Option<String>,
    /// Until when tokens bound to the retired key are still accepted: keep
    /// the key until then, and discard it after.
    pub pop_accepted_until: String,
}

/// [`Rotated::key_log`].
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub struct StatementAccepted {
    /// The seq of the statement received.
    pub seq: u64,
    /// **`false` is a resend of bytes already held, and a success.**
    pub stored: bool,
}

/// The body of `POST /v1/endpoints/{id}/keys/rotate`.
///
/// **A struct rather than `json!`** so that the statement goes out as the
/// bytes it was signed into: `json!` would parse it into a `Value` and write
/// it again, and Identity keeps and serves what it receives (§8.12.7).
#[derive(Serialize)]
struct RotateBody<'a> {
    challenge_id: &'a str,
    timestamp: &'a str,
    old_key_signature: String,
    new_key_signature: String,
    rotation_statement: &'a RawValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl: Option<i64>,
    /// The enrolment credential, when that is what authorizes this, and the
    /// narrowing.
    #[serde(flatten)]
    extra: Value,
}

/// The declaration a key rotation signs, with the old key and the new key
/// both (identity spec §4.4.3): six lines, no trailing newline.
///
/// **Not the rotation statement** (`key_log::signing_input`): that one is for
/// initiators and outlives Identity; this one authorizes the switch at
/// Identity, and is bound to its challenge.
pub fn rotation_declaration(
    challenge: &str,
    endpoint_id: &str,
    old_jkt: &str,
    new_jkt: &str,
    timestamp: &str,
) -> String {
    format!(
        "isekai-endpoint-key-rotate-v1\n{challenge}\n{endpoint_id}\n{old_jkt}\n{new_jkt}\n{timestamp}"
    )
}

/// Response of `POST /v1/endpoints/register` (§8.1.2).
#[derive(Debug, Clone, Deserialize)]
pub struct Registration {
    pub endpoint_id: String,
    pub device_id: String,
    pub user_id: String,
    pub status: String,
    pub registered_at: String,
}

/// What a token is asked to be narrowed to.
///
/// # The two halves obey different rules
///
/// **`permissions` and `protocols` are remembered; `gateways` is not.**
///
/// A renewal returns `the current ceiling ∩ the token being refreshed`, so a
/// narrowing on those two axes survives *by not being re-sent* — which is why
/// [`refresh_token`](IdentityClient::refresh_token) takes none of them.
///
/// `gateways` is not a claim on the token at all. It selects which
/// entitlements' leases to start, and **the server states outright that it must
/// be given on every renewal**: omitting it renews the lease at every Gateway
/// offering the class. Treating the two halves alike is how a caller that named
/// one Gateway ends up with grants at all of them from the first renewal
/// onwards.
///
/// # Absent is not the same as empty
///
/// `None` asks for nothing in particular and gets the ceiling.
/// `Some(vec![])` asks for *none* of that axis — and **the server takes it
/// literally**: a token with no protocols is issued, starts no lease, and can
/// never connect. It is not refused, so a caller building this list from a
/// filter that matched nothing gets a `200` and a failure that surfaces much
/// later as "the grant never arrived".
///
/// Narrowing never widens: what is asked for is intersected with the ceiling
/// the user's entitlements set, so this cannot reach past them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Narrowing {
    /// The permissions this token should carry.
    pub permissions: Option<Vec<String>>,
    /// The protocol classes this token should carry.
    pub protocols: Option<Vec<String>>,
    /// **Not a claim, and not remembered.** Which entitlements' leases to start
    /// — the selector the distribution uses to decide which Gateways hear about
    /// this Endpoint.
    ///
    /// Omitting it starts a lease at *every* Gateway offering the class, which
    /// is how grants spread further than a task needs. Naming them is the
    /// intended operation — **on every renewal as well as at issue**, because
    /// unlike the other two axes the server does not carry this one forward.
    pub gateways: Option<Vec<String>>,
}

impl Narrowing {
    /// Whether this asks for anything at all.
    pub fn is_empty(&self) -> bool {
        self.permissions.is_none() && self.protocols.is_none() && self.gateways.is_none()
    }

    fn apply_to(&self, body: &mut Value) {
        if let Some(p) = &self.permissions {
            body["requested_permissions"] = json!(p);
        }
        if let Some(p) = &self.protocols {
            body["requested_protocols"] = json!(p);
        }
        if let Some(g) = &self.gateways {
            body["requested_gateways"] = json!(g);
        }
    }
}

/// Response of `POST /v1/tokens/endpoint` (§8.2.1).
#[derive(Clone, Deserialize)]
pub struct EndpointToken {
    pub endpoint_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub endpoint_id: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub protocols: Vec<String>,
}
crate::redacted_debug!(
    EndpointToken {
        token_type,
        expires_in,
        endpoint_id,
        permissions,
        protocols,
    } redacting { endpoint_token }
);

/// Response of `POST /v1/endpoints/enroll` (§8.8.5) — registration and the
/// first Endpoint Token in one round trip.
///
/// **Only two fields are required, and everything else is optional**, which is
/// the same call the `Ticket` and `Grant` types in [`crate::proxy`] make and
/// for a stronger reason. A response this cannot parse is an enrolment that
/// *succeeded*: a slot is spent, the Challenge is consumed, and — because one
/// key registers exactly one Endpoint — **that keypair can never be registered
/// again**. Every retry is `409`. A missing `device_id` is not worth that.
#[derive(Clone, Deserialize)]
pub struct Enrolled {
    pub endpoint_id: String,
    pub endpoint_token: String,
    /// Absent means the server did not say. Callers that drive a renewal loop
    /// should treat that as the §8.2.1 floor (300) rather than as zero.
    #[serde(default)]
    pub expires_in: Option<i64>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub registered_at: Option<String>,
    #[serde(default)]
    pub enrollment_key_id: Option<String>,
    /// Whether idle sweeping will retire this Endpoint (§8.8.8).
    #[serde(default)]
    pub ephemeral: Option<bool>,
    /// When the idle sweep would retire it. Present only when `ephemeral`.
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub protocols: Vec<String>,
}
crate::redacted_debug!(
    Enrolled {
        endpoint_id,
        expires_in,
        device_id,
        tenant_id,
        user_id,
        status,
        registered_at,
        enrollment_key_id,
        ephemeral,
        expires_at,
        permissions,
        protocols,
    } redacting { endpoint_token }
);

impl Enrolled {
    /// The Endpoint Token, in the shape the rest of this crate passes around.
    ///
    /// `expires_in` falls back to **300**, the floor §8.2.1 clamps a `ttl` to.
    /// Zero would be the wrong guess in the expensive direction: a renewal loop
    /// reading it would fall to its own 30-second minimum and hammer Identity
    /// for the length of the job.
    pub fn token(&self) -> EndpointToken {
        EndpointToken {
            endpoint_token: self.endpoint_token.clone(),
            token_type: "Bearer".to_owned(),
            expires_in: self.expires_in.unwrap_or(MIN_TOKEN_TTL_SECS),
            endpoint_id: self.endpoint_id.clone(),
            permissions: self.permissions.clone(),
            protocols: self.protocols.clone(),
        }
    }
}

/// The shortest Endpoint Token lifetime §8.2.1 will issue.
const MIN_TOKEN_TTL_SECS: i64 = 300;

/// What binds an Enrollment Key to something other than its own possession
/// (§8.8.3).
///
/// **`audience` is not here on purpose.** Both servers take it from operator
/// configuration and refuse to let a caller name one, because a workload can
/// mint a token for whatever audience it asks for — a key naming another
/// service's audience would accept the tokens that service is holding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// A bearer credential and nothing else. Never for a public repository's CI.
    None,
    /// A workload identity token from `issuer`, whose `sub` matches exactly.
    Oidc { issuer: String, subject: String },
    /// The Auth0 `sub` of whoever presents it. **Not usable unattended.**
    Sub,
    /// The Auth0 tenant of whoever presents it. **Not usable unattended.**
    Tenant,
}

impl Binding {
    fn to_json(&self) -> Value {
        match self {
            Binding::None => json!({ "type": "none" }),
            Binding::Sub => json!({ "type": "sub" }),
            Binding::Tenant => json!({ "type": "tenant" }),
            Binding::Oidc { issuer, subject } => json!({
                "type": "oidc",
                "issuer": issuer,
                "subject": subject,
            }),
        }
    }
}

/// What to ask for when issuing an Enrollment Key (§8.8.2).
///
/// `binding` has no default **because the server has none**: every other knob
/// here fails closed, and letting an omitted `binding` mean `none` would make
/// the shortest request the most dangerous one.
#[derive(Debug, Clone)]
pub struct NewEnrollmentKey {
    pub binding: Binding,
    pub permissions: Option<Vec<String>>,
    pub protocols: Option<Vec<String>>,
    pub ttl: Option<i64>,
    pub ephemeral: Option<bool>,
    pub endpoint_idle_ttl: Option<i64>,
    pub max_live_endpoints: Option<i64>,
    pub device_id_prefix: Option<String>,
    pub device_name_template: Option<String>,
    pub label: Option<String>,
}

impl NewEnrollmentKey {
    /// A key bound to `binding` and otherwise left to the server's defaults.
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            permissions: None,
            protocols: None,
            ttl: None,
            ephemeral: None,
            endpoint_idle_ttl: None,
            max_live_endpoints: None,
            device_id_prefix: None,
            device_name_template: None,
            label: None,
        }
    }
}

/// An Enrollment Key as issued (§8.8.2).
///
/// Lax for the same reason [`Enrolled`] is: `key` is **returned by this call
/// only and never re-fetchable**, so a response this cannot parse is a key the
/// server has minted, counted against the quota, and will never show again.
#[derive(Clone, Deserialize)]
pub struct IssuedEnrollmentKey {
    /// The secret, `enr1_`-prefixed. Store it now or lose it.
    ///
    /// **The wire name is `key_plaintext`.** §8.8.2's example used to say
    /// `key` and has been corrected (ISEKAI-identity#36) to match the server
    /// and its OpenAPI, which always said `key_plaintext`.
    ///
    /// `key` is still accepted, because the cost of not accepting it is
    /// asymmetric: the key is minted, counted against the quota and never
    /// shown again, so a name this cannot match costs the caller a key rather
    /// than a retry. That is worth one `alias` against a deployment running
    /// something older.
    #[serde(rename = "key_plaintext", alias = "key")]
    pub key: String,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub owner_sub: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub ephemeral: Option<bool>,
    #[serde(default)]
    pub endpoint_idle_ttl: Option<i64>,
    #[serde(default)]
    pub max_live_endpoints: Option<i64>,
    #[serde(default)]
    pub binding: Option<crate::proxy::BindingView>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    /// **Not authorization.** §8.8.2 says so outright: these flag the §8.8.10
    /// mismatches at issue time rather than in CI, and issuing succeeds with
    /// them present. Show them; do not act on them.
    #[serde(default)]
    pub warnings: Vec<String>,
}
crate::redacted_debug!(
    IssuedEnrollmentKey {
        key_id,
        owner_sub,
        tenant_id,
        permissions,
        protocols,
        ephemeral,
        endpoint_idle_ttl,
        max_live_endpoints,
        binding,
        label,
        created_at,
        expires_at,
        warnings,
    } redacting { key }
);

/// One row of `GET /v1/enrollment-keys` (§8.8.9) — the issue response without
/// the secret, plus how full it is.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrollmentKeyRecord {
    pub key_id: String,
    #[serde(default)]
    pub status: Option<String>,
    /// Slots in use right now. Not a running total.
    #[serde(default)]
    pub live_endpoints: Option<i64>,
    #[serde(default)]
    pub max_live_endpoints: Option<i64>,
    /// Registrations within the retention window.
    #[serde(default)]
    pub enrollment_count: Option<i64>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub ephemeral: Option<bool>,
    #[serde(default)]
    pub binding: Option<crate::proxy::BindingView>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct EnrollmentKeyList {
    /// **Not defaulted, unlike most fields here.** A listing is idempotent and
    /// costs nothing to repeat, so a shape this cannot read should say so: a
    /// silent empty list reads as "this owner has no keys", and an operator
    /// acting on that issues past the quota of 4 until the `429`.
    #[serde(alias = "keys")]
    items: Vec<EnrollmentKeyRecord>,
}

/// One Endpoint an Enrollment Key registered (§8.8.9).
///
/// **This outlives the key.** Revoking or expiring a key does not erase it,
/// because the moment a key is stopped — a leak, a compromise, someone leaving
/// — is the moment "who came in on it" matters most.
#[derive(Debug, Clone, Deserialize)]
pub struct EnrollmentRecord {
    pub endpoint_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    /// The `sub` of the workload that enrolled, when the binding was `oidc`.
    /// **Recorded as it was at enrolment**, not as the key reads now.
    #[serde(default)]
    pub binding_subject: Option<String>,
    #[serde(default)]
    pub enrolled_at: Option<String>,
    #[serde(default)]
    pub last_token_issued_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    /// `enrollment_released` means the job tidied up after itself;
    /// `enrollment_idle` means nothing did and the sweep got there. **The
    /// second one climbing is a CI problem, not a capacity one.**
    #[serde(default)]
    pub revoke_reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct EnrollmentList {
    #[serde(default)]
    enrollments: Vec<EnrollmentRecord>,
    #[serde(default)]
    next_cursor: Option<String>,
}

/// One row of `GET /v1/endpoints` (§8.1.3).
#[derive(Debug, Clone, Deserialize)]
pub struct EndpointSummary {
    pub endpoint_id: String,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub registered_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub revoke_reason: Option<String>,
    /// **Another live Endpoint shares this public key** (ISEKAI-identity#16).
    ///
    /// While this is true, **revoking this row does not stop the key** — the
    /// other row keeps working. §8.7 is the emergency exit, and an exit that
    /// looks taken while the door is open is the one thing it must not be, so
    /// anything that revokes has to say this out loud.
    #[serde(default)]
    pub duplicate_key: bool,
    /// Which Enrollment Key grew this row; `None` for an attended registration.
    #[serde(default)]
    pub enrollment_key_id: Option<String>,
    /// Whether the idle sweep will retire it (§8.8.8) — so a row visible today
    /// may not be tomorrow.
    #[serde(default)]
    pub ephemeral: bool,
    /// Last time a token was issued or renewed. **Not "connected now".**
    #[serde(default)]
    pub last_token_issued_at: Option<String>,
}

/// What `GET /v1/me` says the signed-in person is (`multitenancy.md` §5.4,
/// `guest_membership.md` §3 D5).
#[derive(Debug, Clone, Deserialize)]
pub struct Membership {
    /// The Auth0 `sub` this answer is about.
    pub sub: String,
    /// The tenant that was resolved — **not necessarily the `org_id`**. Reserved
    /// names are refused, and a token with no organization falls to the
    /// personal tenant.
    pub tenant_id: String,
    /// `organization` or `individual`.
    pub tenant_kind: String,
    /// `super_admin`, `tenant_admin`, `member` or `guest`.
    ///
    /// **`guest` only when a live guest membership actually won.** A row that
    /// has ended is not a guest, and a super administrator does not step down
    /// for one.
    pub role: String,
    /// A guest's contract end (RFC 3339).
    ///
    /// **Present whenever there is a membership row at all**, even one that has
    /// ended and even when `role` is no longer `guest` — that date is the
    /// reason this person's tokens are refused, so hiding it takes the
    /// explanation away with it.
    #[serde(default)]
    pub not_after: Option<String>,
    /// `expired`, `revoked` or `promoted` — why a membership no longer holds.
    ///
    /// **`revoked` arrives before `not_after` does**, which is the case worth
    /// carrying: without it a revoked guest is shown "good for another month"
    /// while every issue is refused.
    ///
    /// **`promoted` is not a refusal.** That person is an ordinary member
    /// again, and the row is only the record of what they were.
    #[serde(default)]
    pub membership_ended: Option<String>,
    /// **An administrator whom a guest membership outranks.**
    ///
    /// Administration is decided by a claim, so it can arrive *after* the
    /// membership; guest is the narrowing record and wins. Said out loud,
    /// because otherwise the person wonders where their administration went.
    #[serde(default)]
    pub demoted_to_guest: bool,
    /// `claim` or `config` — what made this caller an administrator. Absent for
    /// an ordinary member.
    #[serde(default)]
    pub admin_source: Option<String>,
}

impl EndpointToken {
    /// What the token says about the person it was issued to (spec §15.1.1).
    ///
    /// **Read from the token rather than asked for.** `principal_kind` is a
    /// claim, so it travels with the token down every route that issued it —
    /// including the Enrollment Key route, which has no Auth0 caller to ask
    /// about. `None` is a token from before the claim existed, and the
    /// deployment's own migration treats that as an ordinary member.
    ///
    /// **The signature is not checked here.** Everything this token does is
    /// checked by the servers that hold the signing key; reading the claim is
    /// for explaining a refusal to the person holding it, and a forged claim
    /// changes what they are told rather than what they may do.
    pub fn principal(&self) -> Option<Principal> {
        let claims = token_claims(&self.endpoint_token)?;
        Some(Principal {
            kind: claims.get("principal_kind")?.as_str()?.to_owned(),
            // **Only a guest carries one**, so its absence is not a fault.
            not_after: claims.get("principal_not_after").and_then(|v| v.as_i64()),
        })
    }
}

/// The `endpoint_id` claim of an Endpoint Token, read without checking the
/// signature.
///
/// **This is the ID the proxy acts under**, and it can differ from the one this
/// side derives from its key: Identity puts the registered ID in the token, and
/// an Endpoint registered before Identity required the full form may be
/// registered under a prefix of it. See [`crate::endpoint::is_full_endpoint_id`]
/// for why that matters.
///
/// `None` when the token is not a JWT or carries no such claim. Like
/// [`EndpointToken::principal`], this explains and withholds; it never grants.
pub fn endpoint_id_claim(endpoint_token: &str) -> Option<String> {
    token_claims(endpoint_token)?
        .get("endpoint_id")?
        .as_str()
        .map(str::to_owned)
}

/// The payload of a JWT, decoded but **not verified**.
fn token_claims(endpoint_token: &str) -> Option<Value> {
    endpoint_token
        .split('.')
        .nth(1)
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

/// The subject a token was issued to (spec §15.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// `guest` or `member`.
    ///
    /// **`admin` is deliberately not among them.** Administration is decided by
    /// a claim on the caller's own token, so the routes with no caller — a
    /// renewal on an Enrollment Key — could not say it, and the same Endpoint
    /// would change rank depending on how it renewed.
    pub kind: String,
    /// When a guest's contract ends (Unix seconds).
    ///
    /// **Separate from `exp`, on purpose.** `exp` is clamped to it, but
    /// verifying a JWT allows for clock skew, so `exp` alone cannot say where
    /// the contract's edge is. Anything derived from the contract — a grant, a
    /// relay lease — is cut against this.
    ///
    /// **It is a copy taken when the token was issued.** A contract shortened
    /// afterwards is not reflected until the next issue.
    pub not_after: Option<i64>,
}

impl Principal {
    /// Whether this token was issued to a guest.
    pub fn is_guest(&self) -> bool {
        self.kind == "guest"
    }
}

impl Membership {
    /// Whether this person is a guest right now.
    ///
    /// **The role rather than the row**, because the row outlives the
    /// membership: it is kept so that an ended contract can still be explained.
    pub fn is_guest(&self) -> bool {
        self.role == "guest"
    }
}

/// `GET /v1/endpoints` (§8.1.3).
#[derive(Debug, Clone, Deserialize)]
pub struct EndpointList {
    /// **Not defaulted**, for the reason the enrolment-key listing is not: an
    /// empty answer to a shape this cannot read says "you have no Endpoints",
    /// which is the worst possible answer to somebody looking for one to stop.
    pub items: Vec<EndpointSummary>,
    /// How many rows this filter hid because they are revoked.
    ///
    /// **`Some(0)` and `None` mean different things**, and the server is
    /// deliberate about it: `Some(0)` is "nothing revoked matched", `None` is
    /// "not counted, because you asked for revoked rows anyway". Showing them
    /// as the same would undo what the field is for — making the default
    /// filter's hiding visible.
    #[serde(default)]
    pub revoked_count: Option<u64>,
    /// **`None` is "no more here", not "that was everything"** — rows can be
    /// registered or revoked while a listing is being paged.
    #[serde(default)]
    pub next_cursor: Option<String>,
}

/// `GET /v1/endpoints/{endpoint_id}` (§8.1.4) — a row, plus what shares its key.
#[derive(Debug, Clone, Deserialize)]
pub struct EndpointDetail {
    #[serde(flatten)]
    pub summary: EndpointSummary,
    /// The other live Endpoints holding this same public key, within this
    /// tenant. **These are what keeps working after revoking this one.**
    #[serde(default)]
    pub duplicate_key_siblings: Vec<String>,
    /// Every key the Endpoint has had (§8.12.5), oldest first. Empty from an
    /// Identity that predates key rotation.
    #[serde(default)]
    pub key_history: Vec<KeyHistoryEntry>,
}

impl EndpointDetail {
    /// The thumbprint of the key Identity holds as current: the one entry not
    /// retired.
    ///
    /// **How a rotation whose answer was lost is settled** (§8.12.2): if this
    /// is the new key's thumbprint the rotation happened, and if not it did
    /// not. Resending the request cannot say -- its Challenge was spent.
    /// `None` when there is no history to read, which settles nothing.
    pub fn current_key_thumbprint(&self) -> Option<&str> {
        self.key_history
            .iter()
            .rev()
            .find(|entry| entry.retired_at.is_none())
            .map(|entry| entry.thumbprint.as_str())
    }
}

/// One key in [`EndpointDetail::key_history`]. No key material (§8.12.5).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct KeyHistoryEntry {
    pub thumbprint: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub activated_at: Option<String>,
    /// `None` for the current key.
    #[serde(default)]
    pub retired_at: Option<String>,
}

/// What revoking an Endpoint did (§8.7).
#[derive(Debug, Clone, Deserialize)]
pub struct Revoked {
    pub endpoint_id: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    /// `delivered` | `partial` | `failed` | `disabled`.
    ///
    /// **A `200` does not mean the Endpoint stopped.** Identity's own record is
    /// settled either way (fail-safe), but `failed` leaves the proxy's grants
    /// standing and `partial` means the proxy discarded them while its auth
    /// layer keeps letting the Endpoint through.
    #[serde(default)]
    pub proxy_notification: Option<String>,
    #[serde(default)]
    pub proxy_notification_detail: Option<String>,
    #[serde(default)]
    pub effects: Option<RevokeEffects>,
}

/// What a revocation tore down (§8.7).
///
/// **Every field is optional and zero is not silence.** "Nothing was there to
/// remove" and "the proxy was never told" both produce zeros, which is why
/// [`Revoked::proxy_notification`] has to be read beside this rather than
/// instead of it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RevokeEffects {
    #[serde(default)]
    pub revoked_tokens: Option<u64>,
    #[serde(default)]
    pub deleted_peer_listeners: Option<u64>,
    #[serde(default)]
    pub deleted_public_listeners: Option<u64>,
    #[serde(default)]
    pub deleted_capabilities: Option<u64>,
    #[serde(default)]
    pub closed_connections: Option<u64>,
    #[serde(default)]
    pub deleted_grants: Option<u64>,
    #[serde(default)]
    pub deleted_pairing_codes: Option<u64>,
    /// Absent rather than zero when the store could not be reached, so that a
    /// failure is not read as "there were none".
    #[serde(default)]
    pub revoked_policy_leases: Option<u64>,
    /// Whether this call is what made it stick.
    ///
    /// **`false` means somebody already revoked it** — a previous attempt, or
    /// the idle sweep. Worth printing: repeating a revocation whose
    /// notification failed is the documented recovery, and this says whether
    /// the repeat did anything.
    #[serde(default)]
    pub newly_revoked: Option<bool>,
}

/// What revoking an Enrollment Key did (§8.8.9).
#[derive(Debug, Clone, Deserialize)]
pub struct RevokedEnrollmentKey {
    pub key_id: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    /// Whether the cascade reached the proxy: `delivered` | `partial` |
    /// `failed` | `disabled`, and absent when there was nothing to revoke.
    ///
    /// **Carried for the same reason [`Revoked`] carries it.** A `200` here
    /// does not mean the Endpoints this key grew have stopped — one
    /// undelivered notification leaves their grants standing at the proxy,
    /// and revoking a key is what somebody does about a leak.
    #[serde(default)]
    pub proxy_notification: Option<String>,
    #[serde(default)]
    pub effects: Option<RevokeKeyEffects>,
}

/// Which derived Endpoints a key revocation took with it (§8.8.9).
///
/// **The two lists are the whole point.** An `ephemeral` key takes its
/// Endpoints down; a non-`ephemeral` one leaves them standing, because an
/// Endpoint revocation cannot be undone and one key registers one Endpoint —
/// retiring a long-lived runner's Endpoint means it cannot come back until
/// someone makes it a new keypair.
#[derive(Debug, Clone, Deserialize)]
pub struct RevokeKeyEffects {
    #[serde(default)]
    pub revoked_endpoints: Vec<String>,
    #[serde(default)]
    pub remaining_endpoints: Vec<String>,
    #[serde(default)]
    pub newly_revoked: Option<bool>,
}

/// A client for the ISEKAI Identity API over `T`.
///
/// The transport owns the base URL, so every request here is a path.
#[derive(Debug, Clone)]
pub struct IdentityClient<T> {
    transport: T,
}

/// What a Gateway is told about one access lease
/// (`docs/portal_gateway_plan.md` §1.2).
///
/// **`scope` is not here, and that is the design.** The centre holds a class
/// name and attribute values; the rules that turn them into permission live at
/// the enforcement point. A centre that never carries scope cannot invent a new
/// rule shape, whatever else it is talked into.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PolicyEvent {
    #[serde(rename = "type")]
    pub kind: String,
    pub access_lease_id: String,
    pub decision_id: String,
    pub version: i64,
    pub allowed_endpoint: String,
    pub protocol: String,
    /// Seconds left on the lease. `policy.granted` only.
    #[serde(default)]
    pub ttl: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<String>,
    /// **Strings, because that is what the wire carries.** Identity types this
    /// as a map of strings, so a number or an object is refused before this
    /// code sees it rather than by a check of ours that could be forgotten.
    #[serde(default)]
    pub attributes: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub constraints: Option<PolicyConstraints>,
    /// `policy.revoked` only, and always present on one: `lease-expired`,
    /// `entitlement-removed` or `endpoint-revoked`.
    #[serde(default)]
    pub reason: Option<String>,
}

impl PolicyEvent {
    /// Whether this row grants rather than withdraws.
    pub fn is_granted(&self) -> bool {
        self.kind == "policy.granted"
    }
}

/// What the centre asks the enforcement point to hold to.
///
/// **`window` is a label, not an expression.** What hours it means, in which
/// zone, around which holidays, is the Gateway's configuration — putting the
/// calendar in the centre is exactly the split this design avoids.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PolicyConstraints {
    #[serde(default)]
    pub grant_ttl: Option<u32>,
    #[serde(default)]
    pub max_concurrent: Option<u32>,
    #[serde(default)]
    pub window: Option<String>,
}

/// Everything in force for this Gateway right now, and where the stream should
/// pick up.
///
/// **This is the correctness guarantee, not the stream.** The table is rebuilt
/// from here on the rule "anything not in this list is dropped", which is why
/// the distinction between an empty list and a failed read matters so much: the
/// first is an instruction and the second is not an answer at all.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicySnapshot {
    /// The Gateway this is for. There is no way to ask for someone else's, so
    /// this comes back as confirmation rather than as a choice that was made.
    pub gateway: String,
    /// Hand to `GET /v1/policies/stream?after=<cursor>`.
    pub cursor: i64,
    /// **Required, deliberately.** An empty list is an instruction to drop
    /// every row, so a `#[serde(default)]` here would turn a `200` whose body
    /// has been renamed or reshaped into exactly that — the failure the rest of
    /// this design goes out of its way to make impossible to write by accident.
    /// Absent, the response fails to deserialize and the caller gets an error.
    pub items: Vec<PolicyEvent>,
}

impl<T: ControlPlaneTransport> IdentityClient<T> {
    /// Create a client that speaks to the Identity API over `transport`.
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// §8.1.1 — request a registration challenge for `key`.
    pub async fn register_challenge(
        &self,
        auth0_token: &str,
        key: &EndpointIdentity,
    ) -> Result<Challenge, IdentityError> {
        let body = json!({
            "endpoint_id": key.endpoint_id(),
            "public_key": key.public_jwk(),
        });
        self.post(
            "/v1/endpoints/register/challenge",
            IdentityAuth::Auth0(auth0_token),
            None,
            body,
        )
        .await
    }

    /// §8.1.2 — register the Endpoint by signing the challenge (§4.3).
    pub async fn register(
        &self,
        auth0_token: &str,
        key: &EndpointIdentity,
        challenge: &Challenge,
        device_name: Option<&str>,
    ) -> Result<Registration, IdentityError> {
        let endpoint_id = key.endpoint_id();
        let timestamp = now_rfc3339()?;
        let signature = sign_challenge(key, &challenge.challenge, endpoint_id, &timestamp);
        let mut body = json!({
            "challenge_id": challenge.challenge_id,
            "endpoint_id": endpoint_id,
            "timestamp": timestamp,
            "signature": signature,
        });
        if let Some(name) = device_name {
            body["device_name"] = json!(name);
        }
        self.post(
            "/v1/endpoints/register",
            IdentityAuth::Auth0(auth0_token),
            None,
            body,
        )
        .await
    }

    /// §8.2.1 — obtain an Endpoint Token (Auth0 AT + PoP over this request).
    ///
    /// **Issuing is where a narrowing is asked for.** Renewal cannot widen and
    /// therefore carries none ([`refresh_token`](Self::refresh_token)); asking
    /// for the ceiling back is what calling this again is for.
    pub async fn issue_token(
        &self,
        auth0_token: &str,
        key: &EndpointIdentity,
        narrowing: &Narrowing,
        ttl: Option<i64>,
    ) -> Result<EndpointToken, IdentityError> {
        let mut body = json!({ "endpoint_id": key.endpoint_id() });
        narrowing.apply_to(&mut body);
        if let Some(t) = ttl {
            body["ttl"] = json!(t);
        }
        // The PoP body hash must cover the exact bytes sent, so sign and send
        // the same serialization.
        let bytes = serde_json::to_vec(&body).expect("json body serializes");
        let pop = pop::sign_request(key, "POST", "/v1/tokens/endpoint", &bytes);
        self.post_bytes("/v1/tokens/endpoint", Some(auth0_token), Some(&pop), bytes)
            .await
    }

    // **There was a `register_and_issue` here, and it is gone on purpose.**
    //
    // Folding challenge → register → issue into one call put two server-side
    // writes behind one `Result`, so an issue refused after a registration the
    // server had accepted came back as a single failure. A caller could not
    // tell that an Endpoint now existed — and for a task-scoped one, nothing
    // revokes it and no sweep reaches it, so it stayed registered for good. A
    // narrowing the server refuses is refused at the issue, one call after the
    // registration, which made that the ordinary path rather than the rare one.
    //
    // Call the three in order and keep the registration's outcome. The count of
    // round trips is the same; what differs is that the middle one's success is
    // something the caller is told.

    // ---- §8.2.2 / §8.2.3: renewal ----

    /// §8.2.2 — a challenge for renewing this Endpoint's token.
    ///
    /// **No assertion, even on the key route.** §8.8.7 verifies `binding` at
    /// the refresh itself and not here, the same judgement §8.8.4 makes about
    /// enrolment: requiring the evidence twice only widens the window in which
    /// a short-lived OIDC token can expire between the two calls. A challenge
    /// lasts 120 seconds, is bound to the credential that fetched it, and
    /// mints nothing on its own.
    pub async fn refresh_challenge(
        &self,
        auth: IdentityAuth<'_>,
        endpoint_id: &str,
    ) -> Result<Challenge, IdentityError> {
        let mut body = json!({ "endpoint_id": endpoint_id });
        // The key, but never the assertion: see above.
        if let IdentityAuth::Enrollment { key, .. } = auth {
            body["enrollment_key"] = json!(key);
        }
        self.post("/v1/tokens/endpoint/refresh/challenge", auth, None, body)
            .await
    }

    /// §8.2.3 — renew the Endpoint Token by signing the challenge.
    ///
    /// **Renewal never widens.** The result is
    /// `current ceiling ∩ the token being refreshed`, monotonically, so
    /// `requested_permissions` and `requested_protocols` are not sent: they
    /// exist only to narrow further, and asking for the ceiling back is what
    /// re-issuing (§8.2.1) is for.
    ///
    /// **`gateways` is the exception, and not optional in practice.** It is a
    /// lease selector rather than a claim, and the server does not carry it
    /// forward — omitting it renews the lease at *every* Gateway offering the
    /// class. A caller that narrowed at issue and then stopped saying so
    /// spreads its grants across all of them from the first renewal onwards.
    ///
    /// PoP is required here whichever credential is used — §8.8.7 substitutes
    /// for the Auth0 half of §17's pair and leaves the key-possession half
    /// exactly where it was.
    pub async fn refresh_token(
        &self,
        auth: IdentityAuth<'_>,
        key: &EndpointIdentity,
        challenge: &Challenge,
        gateways: Option<&[String]>,
        ttl: Option<i64>,
    ) -> Result<EndpointToken, IdentityError> {
        let endpoint_id = key.endpoint_id();
        let timestamp = now_rfc3339()?;
        let signature = sign_challenge(key, &challenge.challenge, endpoint_id, &timestamp);
        let mut body = json!({
            "challenge_id": challenge.challenge_id,
            "endpoint_id": endpoint_id,
            "timestamp": timestamp,
            "signature": signature,
        });
        // **Re-sent every time, unlike the other two axes.** The server does
        // not remember this one: leaving it out renews the lease at every
        // Gateway offering the class.
        if let Some(g) = gateways {
            body["requested_gateways"] = json!(g);
        }
        if let Some(t) = ttl {
            body["ttl"] = json!(t);
        }
        auth.apply_to_body(&mut body);
        self.post_signed("/v1/tokens/endpoint/refresh", auth, key, body)
            .await
    }

    // ---- §8.8.4 / §8.8.5: unattended enrolment ----

    /// §8.8.4 — a challenge for enrolling `key` under `enrollment_key`.
    ///
    /// Carries no `Authorization` and creates no Endpoint. The challenge is
    /// bound to both the keypair and the enrolment key, so one taken with a
    /// different key cannot be spent here.
    pub async fn enroll_challenge(
        &self,
        auth: IdentityAuth<'_>,
        key: &EndpointIdentity,
    ) -> Result<Challenge, IdentityError> {
        let mut body = json!({
            "endpoint_id": key.endpoint_id(),
            "public_key": key.public_jwk(),
        });
        // The key, but not the assertion: `binding` is checked at §8.8.5 and
        // not here, so asking for the evidence twice only widens the window in
        // which a short-lived OIDC token can expire between the two calls.
        if let IdentityAuth::Enrollment { key, .. } = auth {
            body["enrollment_key"] = json!(key);
        }
        // `auth.bearer()` rather than nothing: a `sub`/`tenant` key needs the
        // Auth0 token here too, and §8.8.4's ordering puts the existing-
        // registration check behind it.
        self.post_bytes(
            "/v1/endpoints/enroll/challenge",
            auth.bearer(),
            None,
            serde_json::to_vec(&body).expect("json body serializes"),
        )
        .await
    }

    /// §8.8.5 — register unattended, receiving the first Endpoint Token with
    /// the registration.
    ///
    /// **One round trip on purpose.** §8.2.1 wants an Auth0 token, so a job
    /// handed only a registration would stop right there.
    ///
    /// The private key does not leave: what is sent is the public key from
    /// [`Self::enroll_challenge`] and a signature over
    /// `challenge ‖ endpoint_id ‖ timestamp` — **the same signed message
    /// §8.1.2 uses**, which is why [`sign_challenge`] serves both.
    pub async fn enroll(
        &self,
        auth: IdentityAuth<'_>,
        key: &EndpointIdentity,
        challenge: &Challenge,
        device_name: Option<&str>,
        ttl: Option<i64>,
    ) -> Result<Enrolled, IdentityError> {
        let endpoint_id = key.endpoint_id();
        let timestamp = now_rfc3339()?;
        let signature = sign_challenge(key, &challenge.challenge, endpoint_id, &timestamp);
        let mut body = json!({
            "challenge_id": challenge.challenge_id,
            "endpoint_id": endpoint_id,
            "timestamp": timestamp,
            "signature": signature,
        });
        if let Some(name) = device_name {
            body["device_name"] = json!(name);
        }
        if let Some(t) = ttl {
            body["ttl"] = json!(t);
        }
        auth.apply_to_body(&mut body);
        self.post("/v1/endpoints/enroll", auth, None, body).await
    }

    /// `GET /v1/policies/stream` — the changes, as they happen
    /// (identity spec §8.10.3).
    ///
    /// `after` is the `cursor` from a snapshot. **Omit it and the whole of what
    /// is in force streams first**, which is a second way to get the same
    /// answer `list_policies` gives — so pass the cursor unless that is what
    /// you want.
    ///
    /// # It ends, and that is not a fault
    ///
    /// **The server closes this at the expiry of the token that opened it.**
    /// A PoP covers one request, so an indefinite stream would be authenticated
    /// once and then trusted forever; ending it forces the check to be made
    /// again, and bounds how much can be missed to one token lifetime. A caller
    /// that treats the end as an error logs a fault every fifteen minutes; the
    /// right response is to reconcile and open a new one.
    ///
    /// # It is the fast path, not the record
    ///
    /// Nothing is replayed and a slow reader is cut off. Correctness comes from
    /// [`list_policies`](Self::list_policies), which is what a reconnect reads.
    /// **And expiry never appears here at all** — a lapsed lease is silent, so
    /// a subscriber that waits to be told will wait forever.
    pub async fn policy_stream(
        &self,
        endpoint_token: &str,
        key: &EndpointIdentity,
        after: Option<i64>,
    ) -> Result<tokio::sync::mpsc::Receiver<PolicyEvent>, IdentityError>
    where
        T: crate::proxy::EventStreamTransport,
    {
        let path = match after {
            Some(cursor) => format!("/v1/policies/stream?after={cursor}"),
            None => "/v1/policies/stream".to_owned(),
        };
        // **Signed over the path the request is actually made on**, query string
        // and all. Signing the bare path would leave the cursor unprotected,
        // and it is what decides how much history arrives.
        let pop = pop::sign_request(key, "GET", &path, &[]);
        let mut headers = vec![(
            "authorization".to_owned(),
            format!("Bearer {endpoint_token}"),
        )];
        headers.extend(
            pop.as_pairs()
                .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        let (status, mut chunks) = self
            .transport
            .open_stream("GET", &path, &headers)
            .await
            .map_err(IdentityError::Transport)?;
        if status != 200 {
            let mut body = Vec::new();
            while body.len() < MAX_POLICY_LINE {
                match chunks.recv().await {
                    Some(Ok(chunk)) => body.extend_from_slice(&chunk),
                    _ => break,
                }
            }
            return Err(IdentityError::Api {
                status,
                body: String::from_utf8_lossy(&body).into_owned(),
                // **None because this path cannot see headers**, not because
                // there are none to read. `open_stream` returns a status and a
                // body, so a `Retry-After` on `503 policy-stream-capacity` is
                // not available here; the caller's own backoff is what paces a
                // retry. Widening the trait to carry them is the fix if that
                // stops being enough.
                retry_after: None,
            });
        }

        let (events, receiver) = tokio::sync::mpsc::channel(32);
        tokio::spawn(async move {
            let mut buffer = Vec::new();
            while let Some(chunk) = chunks.recv().await {
                match chunk {
                    Ok(bytes) => buffer.extend_from_slice(&bytes),
                    Err(e) => {
                        tracing::debug!("the policy stream ended: {e}");
                        break;
                    }
                }
                // **Drained first, then measured.** The cap is on one
                // unterminated line, not on how much arrives at once: a full
                // replay (`after = None`) can deliver far more than this in a
                // single chunk, all of it complete lines, and checking first
                // ended the stream on a buffer that was about to be emptied.
                let mut ready = Vec::new();
                drain_policy_lines(&mut buffer, &mut ready);
                if buffer.len() > MAX_POLICY_LINE {
                    tracing::warn!(
                        "a policy line exceeded {MAX_POLICY_LINE} bytes; ending the stream"
                    );
                    break;
                }
                for event in ready {
                    if events.send(event).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(receiver)
    }

    /// `GET /v1/me` — who the signed-in person is here, and under what terms.
    ///
    /// **Identity answers rather than the caller reading its own token.** How a
    /// tenant is resolved and how an administrator is recognised are deployment
    /// settings, so a client that decoded the access token itself would hold a
    /// second copy of those rules and drift from the one that is enforced
    /// (`multitenancy.md` §5.4).
    ///
    /// **It answers `200` for everyone who can authenticate**, including
    /// somebody with no privileges at all — folding that into `403` would make
    /// "not an administrator", "invalid token" and "no tenant" one answer.
    pub async fn me(&self, auth0_token: &str) -> Result<Membership, IdentityError> {
        self.request(
            "GET",
            "/v1/me",
            IdentityAuth::Auth0(auth0_token),
            None,
            Vec::new(),
        )
        .await
    }

    /// §8.1.3 — the Endpoints this caller owns.
    ///
    /// **Revoked rows are hidden unless asked for**, which is why
    /// [`EndpointList::revoked_count`] exists and why anything showing this
    /// should show that too.
    pub async fn list_endpoints(
        &self,
        auth0_token: &str,
        status: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<EndpointList, IdentityError> {
        // **Percent-encoded.** A cursor is the server's opaque value and may
        // carry anything; splicing it in raw would let it end the query string
        // or add a parameter, and the failure would look like the listing
        // simply ignoring the page.
        let mut query = Vec::new();
        if let Some(status) = status {
            query.push(format!("status={}", encode_query(status)));
        }
        if let Some(cursor) = cursor {
            query.push(format!("cursor={}", encode_query(cursor)));
        }
        let path = if query.is_empty() {
            "/v1/endpoints".to_owned()
        } else {
            format!("/v1/endpoints?{}", query.join("&"))
        };
        self.request(
            "GET",
            &path,
            IdentityAuth::Auth0(auth0_token),
            None,
            Vec::new(),
        )
        .await
    }

    /// §8.12.7 — an Endpoint's key history as Identity holds it: `GET
    /// /v1/endpoints/{id}/key-log`, **with no credentials at all**.
    ///
    /// For an initiator to cross-check what the proxy hands it
    /// (`docs/pqc_key_continuity_plan.md` P5): the proxy cannot forge a
    /// statement, but it can withhold the newer ones. Not on the connect path,
    /// so that a connection works without Identity and does not tell it when.
    ///
    /// **An empty list is an answer, not an error**: Identity says the same for
    /// an Endpoint it does not know, one revoked, and one that has published
    /// nothing, so that the route does not confirm which IDs exist. It may
    /// also be behind the proxy, which a rotation publishes to first. The
    /// statements come as Identity stored them; nothing here verifies them --
    /// [`crate::key_log::KeyHistory::apply`] does.
    pub async fn key_log(
        &self,
        endpoint_id: &str,
    ) -> Result<Vec<crate::key_log::Statement>, IdentityError> {
        // The ID goes into the path as it is, so only what an Endpoint ID is
        // made of (`ep:` and hex) passes: a `/`, `?`, `#` or `%` would change
        // which path is asked for, as would `.` and `..` once the URL is
        // normalised, and whitespace would reach the request line.
        let id_chars = |c: char| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_');
        if endpoint_id.is_empty() || !endpoint_id.chars().all(id_chars) {
            return Err(IdentityError::Api {
                status: 0,
                body: format!("not an Endpoint ID to ask about: {endpoint_id:?}"),
                retry_after: None,
            });
        }
        #[derive(Deserialize)]
        struct Answer {
            statements: Vec<crate::key_log::Statement>,
        }
        let answer: Answer = self
            .request_raw(
                "GET",
                &format!("/v1/endpoints/{endpoint_id}/key-log"),
                None,
                None,
                Vec::new(),
            )
            .await?;
        Ok(answer.statements)
    }

    /// §8.1.4 — one Endpoint, and what else holds its key.
    pub async fn get_endpoint(
        &self,
        auth0_token: &str,
        endpoint_id: &str,
    ) -> Result<EndpointDetail, IdentityError> {
        self.request(
            "GET",
            &format!("/v1/endpoints/{endpoint_id}"),
            IdentityAuth::Auth0(auth0_token),
            None,
            Vec::new(),
        )
        .await
    }

    // ---- §8.7: revocation ----

    /// §8.7 — revoke an Endpoint, as its owner or as itself.
    ///
    /// [`RevokeAuth`] carries the asymmetry: the Auth0 route states a reason,
    /// the key route states none and gets `enrollment_released`. The key route
    /// signs a PoP, which is what confines it to **this** Endpoint — a leaked
    /// key alone stops nothing, including the other Endpoints it grew.
    ///
    /// **Best-effort at the end of a job.** The idle sweep is behind this, so a
    /// failure here costs a slot until then and nothing else; it is not a
    /// reason to fail work that otherwise succeeded.
    /// `GET /v1/policies` — everything in force for this Gateway
    /// (identity spec §8.10.2).
    ///
    /// Series B: an Endpoint Token and a PoP, and **no permission** — the
    /// distribution is scoped to whoever is named by the token, so there is
    /// nothing else to authorize and no way to ask for another Gateway's rows.
    pub async fn list_policies(
        &self,
        endpoint_token: &str,
        key: &EndpointIdentity,
    ) -> Result<PolicySnapshot, IdentityError> {
        let path = "/v1/policies";
        let pop = pop::sign_request(key, "GET", path, &[]);
        self.request_raw("GET", path, Some(endpoint_token), Some(&pop), Vec::new())
            .await
    }

    /// §8.7 — revoke an Endpoint, as its owner or as itself.
    ///
    /// [`RevokeAuth`] carries the asymmetry: the Auth0 route states a reason,
    /// the key route states none and gets `enrollment_released`. The key route
    /// signs a PoP, which is what confines it to **this** Endpoint — a leaked
    /// key alone stops nothing, including the other Endpoints it grew.
    ///
    /// **Best-effort at the end of a job.** The idle sweep is behind this, so a
    /// failure here costs a slot until then and nothing else; it is not a
    /// reason to fail work that otherwise succeeded.
    pub async fn revoke_endpoint(
        &self,
        auth: RevokeAuth<'_>,
        note: Option<&str>,
    ) -> Result<Revoked, IdentityError> {
        let mut body = json!({});
        if let Some(note) = note {
            body["note"] = json!(note);
        }
        match auth {
            RevokeAuth::Auth0 {
                token,
                endpoint_id,
                reason,
            } => {
                body["reason"] = json!(reason.as_str());
                let path = format!("/v1/endpoints/{endpoint_id}/revoke");
                self.post(&path, IdentityAuth::Auth0(token), None, body)
                    .await
            }
            RevokeAuth::Enrollment { key, endpoint } => {
                let path = format!("/v1/endpoints/{}/revoke", endpoint.endpoint_id());
                // No assertion, and no `Authorization`: the server only looks
                // for a key in the body once Auth0 auth has failed, so sending
                // a token here would take the other branch.
                let auth = IdentityAuth::enrollment(key);
                auth.apply_to_body(&mut body);
                self.post_signed(&path, auth, endpoint, body).await
            }
        }
    }

    // ---- §8.8.2 / §8.8.9: managing the keys themselves ----

    /// §8.8.2 — issue an Enrollment Key. Route A; **no PoP**, because the
    /// caller is a person and has no Endpoint key to bind to.
    ///
    /// The secret comes back once. Whatever the response `warnings` say is
    /// worth showing the operator: they name the §8.8.10 mismatches that
    /// otherwise surface as a failure in CI, days later.
    pub async fn create_enrollment_key(
        &self,
        auth0_token: &str,
        request: &NewEnrollmentKey,
    ) -> Result<IssuedEnrollmentKey, IdentityError> {
        let mut body = json!({ "binding": request.binding.to_json() });
        if let Some(v) = &request.permissions {
            body["permissions"] = json!(v);
        }
        if let Some(v) = &request.protocols {
            body["protocols"] = json!(v);
        }
        if let Some(v) = request.ttl {
            body["ttl"] = json!(v);
        }
        if let Some(v) = request.ephemeral {
            body["ephemeral"] = json!(v);
        }
        if let Some(v) = request.endpoint_idle_ttl {
            body["endpoint_idle_ttl"] = json!(v);
        }
        if let Some(v) = request.max_live_endpoints {
            body["max_live_endpoints"] = json!(v);
        }
        if let Some(v) = &request.device_id_prefix {
            body["device_id_prefix"] = json!(v);
        }
        if let Some(v) = &request.device_name_template {
            body["device_name_template"] = json!(v);
        }
        if let Some(v) = &request.label {
            body["label"] = json!(v);
        }
        self.post(
            "/v1/enrollment-keys",
            IdentityAuth::Auth0(auth0_token),
            None,
            body,
        )
        .await
    }

    /// §8.8.9 — this caller's Enrollment Keys, newest first.
    pub async fn list_enrollment_keys(
        &self,
        auth0_token: &str,
    ) -> Result<Vec<EnrollmentKeyRecord>, IdentityError> {
        let list: EnrollmentKeyList = self
            .request(
                "GET",
                "/v1/enrollment-keys",
                IdentityAuth::Auth0(auth0_token),
                None,
                Vec::new(),
            )
            .await?;
        Ok(list.items)
    }

    /// §8.8.9 — which Endpoints a key registered, and how each of them ended.
    ///
    /// A separate route from the listing because this grows: it is the audit
    /// face that makes a bearer credential acceptable to operate.
    pub async fn enrollment_key_enrollments(
        &self,
        auth0_token: &str,
        key_id: &str,
        cursor: Option<&str>,
    ) -> Result<(Vec<EnrollmentRecord>, Option<String>), IdentityError> {
        let path = match cursor {
            Some(cursor) => format!("/v1/enrollment-keys/{key_id}/enrollments?cursor={cursor}"),
            None => format!("/v1/enrollment-keys/{key_id}/enrollments"),
        };
        let list: EnrollmentList = self
            .request(
                "GET",
                &path,
                IdentityAuth::Auth0(auth0_token),
                None,
                Vec::new(),
            )
            .await?;
        Ok((list.enrollments, list.next_cursor))
    }

    /// §8.8.9 — stop a key, and say what became of what it grew.
    ///
    /// `revoke_endpoints` forces the derived Endpoints down whatever the key's
    /// `ephemeral` says. Leave it `None` for the default, which differs by
    /// key: `ephemeral` keys take their Endpoints with them, and others leave
    /// them running and name them in `remaining_endpoints`.
    pub async fn revoke_enrollment_key(
        &self,
        auth0_token: &str,
        key_id: &str,
        revoke_endpoints: Option<bool>,
        note: Option<&str>,
    ) -> Result<RevokedEnrollmentKey, IdentityError> {
        let mut body = json!({});
        if let Some(v) = revoke_endpoints {
            body["revoke_endpoints"] = json!(v);
        }
        if let Some(note) = note {
            body["note"] = json!(note);
        }
        self.post(
            &format!("/v1/enrollment-keys/{key_id}/revoke"),
            IdentityAuth::Auth0(auth0_token),
            None,
            body,
        )
        .await
    }

    // ---- §8.12: key rotation ----

    /// §8.12.1 — a challenge for making `new_key` the current key of
    /// `endpoint_id`.
    ///
    /// `new_key` may be the current key itself: that is the rotation that
    /// keeps the key and only hands Identity a statement -- the seq 1 that
    /// sets up the commitment -- and the server skips the checks that are
    /// about a new key (§8.12.1).
    ///
    /// Authorized as the owner (Auth0) or, for an unattended Endpoint, by its
    /// Enrollment Key. The challenge lasts 120 seconds and is bound to the
    /// Endpoint, its current key and `new_key`.
    pub async fn rotate_challenge(
        &self,
        auth: IdentityAuth<'_>,
        endpoint_id: &str,
        new_key: &Value,
    ) -> Result<Challenge, IdentityError> {
        let mut body = json!({ "new_public_key": new_key });
        auth.apply_to_body(&mut body);
        self.post(
            &format!("/v1/endpoints/{endpoint_id}/keys/rotate/challenge"),
            auth,
            None,
            body,
        )
        .await
    }

    /// §8.12.2 — make `new` the current key of `current`'s Endpoint, handing
    /// Identity the rotation statement that says so.
    ///
    /// Signed by the current key as PoP; the declaration (§4.4.3) is signed by
    /// both keys, which are the same key for a rotation that keeps it. `new`
    /// is any [`EndpointSigner`]: the current EC key for that rotation, the
    /// opened ML-DSA next key for one that replaces it.
    ///
    /// **`statement` is sent as these bytes and no others.** Every carrier
    /// compares what it receives, so a resend has to be the same bytes to read
    /// as a resend (`stored: false`) rather than a fork (`409
    /// key-log-conflict`).
    ///
    /// **`narrowing` is the one the Endpoint's tokens are issued with, and is
    /// not optional in practice.** The answer carries a new Endpoint Token,
    /// and minting it renews the Endpoint's Gateway leases the way an issue
    /// does: without `requested_gateways` that is every Gateway offering the
    /// class -- the widening [`Self::refresh_token`] re-sends the selector to
    /// avoid. It happens even when the token is not wanted.
    ///
    /// **Persist `new` before calling.** If the answer is lost, the rotation
    /// may have happened; §8.12.5's key history says which.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate(
        &self,
        auth: IdentityAuth<'_>,
        current: &EndpointIdentity,
        new: &impl EndpointSigner,
        challenge: &Challenge,
        statement: &RawValue,
        narrowing: &Narrowing,
        ttl: Option<i64>,
    ) -> Result<Rotated, IdentityError> {
        let endpoint_id = current.endpoint_id();
        let timestamp = now_rfc3339()?;
        let declaration = rotation_declaration(
            &challenge.challenge,
            endpoint_id,
            &current.key().jkt(),
            &new.jkt(),
            &timestamp,
        );
        let mut extra = json!({});
        auth.apply_to_body(&mut extra);
        narrowing.apply_to(&mut extra);
        let body = RotateBody {
            challenge_id: &challenge.challenge_id,
            timestamp: &timestamp,
            old_key_signature: current.sign_b64url(declaration.as_bytes()),
            new_key_signature: new.sign_b64url(declaration.as_bytes()),
            rotation_statement: statement,
            ttl,
            extra,
        };
        let bytes = serde_json::to_vec(&body).expect("json body serializes");
        let path = format!("/v1/endpoints/{endpoint_id}/keys/rotate");
        let pop = pop::sign_request(current, "POST", &path, &bytes);
        self.post_bytes(&path, auth.bearer(), Some(&pop), bytes)
            .await
    }

    /// POST a body that has to be signed by the Endpoint key.
    ///
    /// Separate from [`Self::post`] because the PoP covers a hash of the exact
    /// bytes sent, so the body has to be serialized once and both signed and
    /// sent — serializing twice risks two different byte strings.
    async fn post_signed<R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        auth: IdentityAuth<'_>,
        key: &EndpointIdentity,
        body: Value,
    ) -> Result<R, IdentityError> {
        let bytes = serde_json::to_vec(&body).expect("json body serializes");
        let pop = pop::sign_request(key, "POST", path, &bytes);
        self.post_bytes(path, auth.bearer(), Some(&pop), bytes)
            .await
    }

    async fn post<R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        auth: IdentityAuth<'_>,
        pop: Option<&pop::PopHeaders>,
        body: Value,
    ) -> Result<R, IdentityError> {
        let bytes = serde_json::to_vec(&body).expect("json body serializes");
        self.post_bytes(path, auth.bearer(), pop, bytes).await
    }

    async fn post_bytes<R: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        bearer: Option<&str>,
        pop: Option<&pop::PopHeaders>,
        body: Vec<u8>,
    ) -> Result<R, IdentityError> {
        self.request_raw("POST", path, bearer, pop, body).await
    }

    async fn request<R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        auth: IdentityAuth<'_>,
        pop: Option<&pop::PopHeaders>,
        body: Vec<u8>,
    ) -> Result<R, IdentityError> {
        self.request_raw(method, path, auth.bearer(), pop, body)
            .await
    }

    /// The one place a request is actually built and its answer read.
    ///
    /// **`bearer` is an `Option` and not a `&str`.** The unattended routes send
    /// no `Authorization` at all — and on the self-revoke route that is load
    /// bearing rather than cosmetic: the server only looks for a key in the
    /// body *after* Auth0 authentication has failed, so a request carrying both
    /// would take the other branch and be judged as a person.
    async fn request_raw<R: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        pop: Option<&pop::PopHeaders>,
        body: Vec<u8>,
    ) -> Result<R, IdentityError> {
        let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        if let Some(token) = bearer {
            headers.push(("authorization".to_owned(), format!("Bearer {token}")));
        }
        if let Some(pop) = pop {
            headers.extend(
                pop.as_pairs()
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value.to_owned())),
            );
        }
        let resp = self.transport.send(method, path, &headers, body).await?;
        if !(200..300).contains(&resp.status) {
            return Err(IdentityError::Api {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
                retry_after: resp.retry_after(),
            });
        }
        serde_json::from_slice(&resp.body).map_err(|e| IdentityError::Api {
            status: resp.status,
            body: format!("invalid response JSON: {e}"),
            // A body this cannot read is not a wait-and-retry, whatever the
            // header says.
            retry_after: None,
        })
    }
}

/// Percent-encode a query-string value.
///
/// Small and local rather than a dependency: the two values this escapes are a
/// status word and an opaque cursor, and the rule for both is "keep the
/// unreserved set, escape the rest".
fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Sign a registration/refresh challenge (spec §4.3): a base64url(DER)
/// signature over the concatenation `challenge ‖ endpoint_id ‖ timestamp`.
pub fn sign_challenge(
    key: &EndpointIdentity,
    challenge: &str,
    endpoint_id: &str,
    timestamp: &str,
) -> String {
    key.sign_b64url(&signed_message(challenge, endpoint_id, timestamp))
}

fn signed_message(challenge: &str, endpoint_id: &str, timestamp: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(challenge.len() + endpoint_id.len() + timestamp.len());
    buf.extend_from_slice(challenge.as_bytes());
    buf.extend_from_slice(endpoint_id.as_bytes());
    buf.extend_from_slice(timestamp.as_bytes());
    buf
}

fn now_rfc3339() -> Result<String, IdentityError> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| IdentityError::Time)
}

/// The largest policy line worth buffering.
///
/// A line that never ends would grow the buffer without limit. Ending the
/// stream is what every other failure here does, so the caller already knows
/// how to recover — by reconciling and opening a new one.
const MAX_POLICY_LINE: usize = 64 * 1024;

/// Split what has arrived into whole lines, dropping `keepalive` and anything
/// unreadable.
///
/// **One bad line does not end the stream.** The next may be fine, and the
/// reconciliation is what this is checked against in any case.
fn drain_policy_lines(buffer: &mut Vec<u8>, out: &mut Vec<PolicyEvent>) {
    while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
        let line: Vec<u8> = buffer.drain(..=end).collect();
        let line = &line[..line.len() - 1];
        if line.is_empty() {
            continue;
        }
        match serde_json::from_slice::<PolicyEvent>(line) {
            Ok(event) => out.push(event),
            // `keepalive` has no lease and lands here. It carries nothing, and
            // its only meaning is that the stream is still open — which is
            // already said by the fact that a chunk arrived.
            Err(e) => tracing::trace!("ignoring a policy line: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::Signature;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn challenge_signature_is_der_and_verifies() {
        let key = EndpointIdentity::generate();
        let endpoint_id = key.endpoint_id();
        let sig_b64 = sign_challenge(&key, "chal-value", endpoint_id, "2026-07-13T00:00:00Z");
        let der = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        let sig = Signature::from_der(&der).unwrap();
        let public = crate::endpoint::public_from_jwk(&key.public_jwk()).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from(public);
        let msg = signed_message("chal-value", endpoint_id, "2026-07-13T00:00:00Z");
        assert!(vk.verify(&msg, &sig).is_ok());
    }

    /// A cursor is the server's opaque value, so it has to survive the trip
    /// back unchanged — and must not be able to end the query or add to it.
    #[test]
    fn a_query_value_cannot_escape_its_parameter() {
        assert_eq!(encode_query("all"), "all");
        assert_eq!(encode_query("MTIzNA-_~.x"), "MTIzNA-_~.x");
        assert_eq!(encode_query("a&b=c"), "a%26b%3Dc");
        assert_eq!(encode_query("a b"), "a%20b");
        assert_eq!(encode_query("こ"), "%E3%81%93");
    }

    /// A request as sent: path, headers, body.
    type Sent = (String, Vec<(String, String)>, Vec<u8>);

    /// Answers every request with one canned response and keeps the request.
    struct Canned {
        status: u16,
        body: &'static str,
        sent: std::sync::Mutex<Vec<Sent>>,
    }

    impl ControlPlaneTransport for Canned {
        async fn send(
            &self,
            _method: &str,
            path: &str,
            headers: &[(String, String)],
            body: Vec<u8>,
        ) -> anyhow::Result<crate::proxy::HttpResponse> {
            self.sent
                .lock()
                .unwrap()
                .push((path.to_owned(), headers.to_vec(), body));
            Ok(crate::proxy::HttpResponse {
                status: self.status,
                body: self.body.as_bytes().to_vec(),
                ..Default::default()
            })
        }
    }

    /// The key log is asked for with no credentials, and read as statements;
    /// an empty list is an answer, and an ID that would change the path is
    /// not sent.
    #[tokio::test]
    async fn the_key_log_is_read_without_credentials() {
        let origin = EndpointIdentity::generate();
        let id = origin.endpoint_id().to_owned();
        let next =
            crate::endpoint::jwk_thumbprint(&EndpointIdentity::generate().public_jwk()).unwrap();
        let s1 = crate::key_log::Statement::sign(
            &id,
            1,
            &origin.key().jkt(),
            origin.key().as_ec(),
            origin.key(),
            &next,
        );
        let body = format!(
            r#"{{"statements":[{}]}}"#,
            serde_json::to_string(&s1).unwrap()
        );
        let transport = Canned {
            status: 200,
            body: Box::leak(body.into_boxed_str()),
            sent: Default::default(),
        };
        let client = IdentityClient::new(transport);
        let got = client.key_log(&id).await.unwrap();
        assert_eq!(got, vec![s1]);
        {
            let sent = client.transport.sent.lock().unwrap();
            assert_eq!(sent[0].0, format!("/v1/endpoints/{id}/key-log"));
            assert!(
                !sent[0].1.iter().any(|(name, _)| name == "authorization"
                    || name.starts_with("x-pop-")
                    || name == "x-endpoint-id"),
                "no credentials: {:?}",
                sent[0].1
            );
        }

        let empty = IdentityClient::new(Canned {
            status: 200,
            body: r#"{"statements":[]}"#,
            sent: Default::default(),
        });
        assert!(empty.key_log(&id).await.unwrap().is_empty());

        for bad in [
            "",
            "ep:a/../b",
            "ep:a?x=1",
            "ep:a#f",
            "ep:%2F",
            "..",
            ".",
            "ep:a b",
            "ep:a\r\nX: y",
        ] {
            assert!(client.key_log(bad).await.is_err(), "{bad}");
        }
        assert_eq!(client.transport.sent.lock().unwrap().len(), 1);
    }

    /// The rotation that keeps the key (seq 1): the statement goes out as
    /// its bytes, both declaration signatures verify under the one key, the
    /// PoP is by that key, and the answer -- with no `previous_key` -- reads.
    #[tokio::test]
    async fn a_rotation_that_keeps_the_key_sends_the_statement_as_its_bytes() {
        let current = EndpointIdentity::generate();
        let transport = Canned {
            status: 200,
            body: r#"{"key":{"thumbprint":"t","alg":"ES256","activated_at":"a"},
                "key_log":{"seq":1,"stored":false},
                "endpoint_token":"eyJ","token_type":"Bearer","expires_in":900,
                "endpoint_id":"ep:x"}"#,
            sent: Default::default(),
        };
        let client = IdentityClient::new(transport);
        let challenge = Challenge {
            challenge_id: "ch_1".into(),
            challenge: "nonce".into(),
            expires_at: "e".into(),
        };
        let kept = r#"{"seq": 1, "next_digest":"d"}"#;
        let raw = RawValue::from_string(kept.to_owned()).unwrap();
        let rotated = client
            .rotate(
                IdentityAuth::Auth0("at"),
                &current,
                current.key(),
                &challenge,
                &raw,
                &Narrowing {
                    gateways: Some(vec!["gw-a".into()]),
                    ..Narrowing::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(rotated.previous_key.is_none());
        assert_eq!(
            rotated.key_log,
            StatementAccepted {
                seq: 1,
                stored: false
            }
        );
        assert_eq!(rotated.token.endpoint_token, "eyJ");

        let sent = client.transport.sent.lock().unwrap();
        let (path, headers, body) = &sent[0];
        assert_eq!(
            path,
            &format!("/v1/endpoints/{}/keys/rotate", current.endpoint_id())
        );
        assert!(String::from_utf8_lossy(body).contains(&format!(r#""rotation_statement":{kept}"#)));
        assert!(
            headers
                .iter()
                .any(|(n, v)| n == "authorization" && v == "Bearer at")
        );
        let body: Value = serde_json::from_slice(body).unwrap();
        // The lease selector goes with it, or minting the answer's token
        // renews the leases at every Gateway.
        assert_eq!(body["requested_gateways"], json!(["gw-a"]));
        let jkt = current.key().jkt();
        let declaration = rotation_declaration(
            "nonce",
            current.endpoint_id(),
            &jkt,
            &jkt,
            body["timestamp"].as_str().unwrap(),
        );
        for field in ["old_key_signature", "new_key_signature"] {
            assert!(crate::endpoint::verify_b64url(
                &current.public_jwk(),
                declaration.as_bytes(),
                body[field].as_str().unwrap()
            ));
        }
    }

    /// A rotation that replaces the key: the declaration is signed by the EC
    /// key and by the ML-DSA one, each verifying by its own JWK, and PoP stays
    /// with the EC key that is still current.
    #[tokio::test]
    async fn a_rotation_to_ml_dsa_is_signed_by_both_keys() {
        let current = EndpointIdentity::generate();
        let new = crate::ml_dsa::MlDsaKey::generate();
        let transport = Canned {
            status: 200,
            body: r#"{"key":{"thumbprint":"n","alg":"ML-DSA-65","activated_at":"a"},
                "previous_key":{"thumbprint":"o","alg":"ES256","retired_at":"r",
                    "pop_accepted_until":"2026-12-05T08:40:03Z"},
                "key_log":{"seq":2,"stored":true},
                "endpoint_token":"eyJ","token_type":"Bearer","expires_in":900,
                "endpoint_id":"ep:x"}"#,
            sent: Default::default(),
        };
        let client = IdentityClient::new(transport);
        let challenge = Challenge {
            challenge_id: "ch_2".into(),
            challenge: "nonce".into(),
            expires_at: "e".into(),
        };
        let raw = RawValue::from_string(r#"{"seq":2}"#.to_owned()).unwrap();
        let rotated = client
            .rotate(
                IdentityAuth::Auth0("at"),
                &current,
                &new,
                &challenge,
                &raw,
                &Narrowing::default(),
                None,
            )
            .await
            .unwrap();
        let previous = rotated.previous_key.unwrap();
        assert_eq!(previous.pop_accepted_until, "2026-12-05T08:40:03Z");
        assert_eq!(previous.alg.as_deref(), Some("ES256"));

        let sent = client.transport.sent.lock().unwrap();
        let (_, headers, body) = &sent[0];
        let body: Value = serde_json::from_slice(body).unwrap();
        let declaration = rotation_declaration(
            "nonce",
            current.endpoint_id(),
            &current.key().jkt(),
            &EndpointSigner::jkt(&new),
            body["timestamp"].as_str().unwrap(),
        );
        let verifies = |jwk: &Value, field: &str| {
            crate::endpoint::verify_b64url(
                jwk,
                declaration.as_bytes(),
                body[field].as_str().unwrap(),
            )
        };
        assert!(verifies(&current.public_jwk(), "old_key_signature"));
        assert!(verifies(&new.public_jwk(), "new_key_signature"));
        assert!(!verifies(&current.public_jwk(), "new_key_signature"));
        // PoP names the Endpoint and is the EC key's.
        assert!(
            headers
                .iter()
                .any(|(n, v)| n.eq_ignore_ascii_case("x-endpoint-id") && v == current.endpoint_id())
        );
    }

    /// §8.12.5: the current key is the one not retired, which is what settles
    /// a rotation whose answer was lost.
    #[test]
    fn the_key_history_names_the_current_key() {
        let detail: EndpointDetail = serde_json::from_str(
            r#"{"endpoint_id":"ep:x","key_history":[
                {"thumbprint":"old","alg":"ES256","activated_at":"a","retired_at":"r"},
                {"thumbprint":"new","alg":"ML-DSA-65","activated_at":"r","retired_at":null}]}"#,
        )
        .unwrap();
        assert_eq!(detail.current_key_thumbprint(), Some("new"));
        assert_eq!(detail.key_history[0].alg.as_deref(), Some("ES256"));
        // An Identity from before rotation answers without a history, which
        // settles nothing.
        let older: EndpointDetail = serde_json::from_str(r#"{"endpoint_id":"ep:x"}"#).unwrap();
        assert_eq!(older.current_key_thumbprint(), None);
    }

    /// The Enrollment Key rides in the body of both calls, beside the
    /// statement.
    #[tokio::test]
    async fn an_unattended_rotation_carries_its_enrollment_key() {
        let current = EndpointIdentity::generate();
        let client = IdentityClient::new(Canned {
            status: 201,
            body: r#"{"challenge_id":"c","challenge":"n","expires_at":"e"}"#,
            sent: Default::default(),
        });
        let auth = IdentityAuth::Enrollment {
            key: "ek_1",
            assertion: None,
            auth0: None,
        };
        client
            .rotate_challenge(auth, current.endpoint_id(), &current.public_jwk())
            .await
            .unwrap();
        let sent = client.transport.sent.lock().unwrap();
        let body: Value = serde_json::from_slice(&sent[0].2).unwrap();
        assert_eq!(body["enrollment_key"], "ek_1");
        assert_eq!(body["new_public_key"], current.public_jwk());
        assert!(!sent[0].1.iter().any(|(n, _)| n == "authorization"));
    }

    #[test]
    fn deserializes_token_response() {
        let json = r#"{"endpoint_token":"eyJ...","token_type":"Bearer","expires_in":900,
            "endpoint_id":"ep:abc","permissions":["peer-connect:initiate"],
            "protocols":["isekai-camera-v1"]}"#;
        let tok: EndpointToken = serde_json::from_str(json).unwrap();
        assert_eq!(tok.endpoint_token, "eyJ...");
        assert_eq!(tok.expires_in, 900);
        assert_eq!(tok.permissions, vec!["peer-connect:initiate"]);
    }
    /// **The claim is what says a token belongs to a guest**, and it is the
    /// only signal that travels every route — a renewal on an Enrollment Key
    /// has no caller to ask about. Reading it is how a refusal further on gets
    /// explained instead of arriving as a bare `insufficient-permission`.
    #[test]
    fn a_token_says_which_kind_of_principal_it_was_issued_to() {
        let token = |claims: &str| EndpointToken {
            endpoint_token: format!(
                "header.{}.signature",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims)
            ),
            token_type: "Bearer".into(),
            expires_in: 900,
            endpoint_id: "ep:1".into(),
            permissions: Vec::new(),
            protocols: Vec::new(),
        };

        let guest = token(r#"{"principal_kind":"guest","principal_not_after":1767139199}"#)
            .principal()
            .expect("the claim is there");
        assert!(guest.is_guest());
        assert_eq!(guest.not_after, Some(1767139199));

        // **A member carries the claim too**, so that its absence means "older
        // than the claim" rather than "not a guest" — the deployment's own
        // migration turns on that distinction.
        let member = token(r#"{"principal_kind":"member"}"#)
            .principal()
            .expect("the claim is there");
        assert!(!member.is_guest());
        assert_eq!(member.not_after, None);

        // A token from before the claim existed, and one that is not a JWT at
        // all: neither is a guest, and neither is an error to the holder.
        assert!(token(r#"{"sub":"ep:1"}"#).principal().is_none());
        let opaque = EndpointToken {
            endpoint_token: "not-a-jwt".into(),
            ..token("{}")
        };
        assert!(opaque.principal().is_none());
    }

    /// The claim is read as issued, whatever form it is in: deciding whether
    /// it is full is the caller's, so that a truncated one can be named.
    #[test]
    fn the_endpoint_id_claim_is_read_as_issued() {
        let jwt = |claims: &str| {
            format!(
                "header.{}.signature",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims)
            )
        };
        let full = format!("ep:{}", "ab".repeat(32));
        assert_eq!(
            super::endpoint_id_claim(&jwt(&format!(r#"{{"endpoint_id":"{full}"}}"#))),
            Some(full)
        );
        assert_eq!(
            super::endpoint_id_claim(&jwt(r#"{"endpoint_id":"ep:f4d9c3"}"#)).as_deref(),
            Some("ep:f4d9c3")
        );
        assert_eq!(super::endpoint_id_claim(&jwt(r#"{"sub":"x"}"#)), None);
        assert_eq!(super::endpoint_id_claim(&jwt(r#"{"endpoint_id":7}"#)), None);
        assert_eq!(super::endpoint_id_claim("not-a-jwt"), None);
    }
}

#[cfg(test)]
mod display {
    use super::IdentityError;

    /// **`{:#}` does nothing to this type, and a caller that assumes otherwise
    /// loses the reason.** The alternate flag is `anyhow::Error`'s: it is what
    /// makes anyhow walk its chain. `thiserror` generates a `Display` that
    /// formats `{0}` plainly, so `{err:#}` on an `IdentityError::Transport`
    /// prints the head of the inner error and stops — the `Connection refused`
    /// at the end of it is gone.
    ///
    /// This is pinned because it bit the moment the inventory routes started
    /// answering this type instead of `anyhow::Error`
    /// (`docs/p2p_sdk_design.md` D12): two `portal-client` messages that had
    /// been printing the whole chain quietly started printing four words. A
    /// caller that wants the chain goes through anyhow, as the second
    /// assertion shows.
    #[test]
    fn the_alternate_flag_belongs_to_anyhow_not_to_this_type() {
        let inner = anyhow::anyhow!("Connection refused")
            .context("error sending request")
            .context("HTTPS request failed");
        let typed = IdentityError::Transport(inner);

        assert_eq!(
            format!("{typed:#}"),
            format!("{typed}"),
            "the alternate flag reaches nothing, so it cannot add the cause",
        );
        assert!(
            !format!("{typed:#}").contains("Connection refused"),
            "{typed:#}",
        );

        let chained = format!("{:#}", anyhow::Error::from(typed));
        assert!(chained.contains("Connection refused"), "{chained}");
        assert!(chained.contains("error sending request"), "{chained}");
    }
}
