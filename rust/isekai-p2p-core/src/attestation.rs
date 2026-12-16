//! The target's signed statement about its own video TLS key (spec §8.6.5).
//!
//! # What it is for
//!
//! Generating the video TLS key on the device stopped the proxy from reading
//! the relayed video. It did not stop the proxy *impersonating* the target: the
//! proxy derives the FQDN, holds the DNS for it and holds the ACME account, so
//! it can obtain a second, perfectly valid certificate for the same name. No
//! property of a certificate tells the two apart.
//!
//! **The one thing the proxy cannot do is sign as the target's Endpoint.** So
//! the target says, in its own hand, which key its certificate is for; the
//! initiator checks that and then requires the handshake to present that key.
//!
//! # Why it needs nothing else to check
//!
//! An Endpoint ID *is* derived from the public key (§4.2), so a statement
//! carries its own identity and a reader works it out from the signature. No
//! call to the Identity API and no trust in the proxy — which is the point,
//! since the proxy is the party this defends against.
//!
//! A proxy that drops a statement or serves a stale one is not attacking: the
//! initiator is then left with nothing to pin, which is where everybody starts.
//! What it cannot do is forge one.
//!
//! # After the key is replaced
//!
//! A replaced key no longer derives to the Endpoint ID, so the identity check
//! follows the Endpoint's own key history instead ([`crate::key_log`]): the
//! statement has to be by the history's head key. Still no call to Identity
//! and no trust in the proxy — the history is signed by the Endpoint, rooted
//! in the same derivation.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::endpoint::{
    EndpointIdentity, EndpointSigner, ThumbprintError, endpoint_id_from_jwk, jwk_thumbprint,
    verify_b64url,
};
use crate::key_log::KeyHistory;

/// The first line of the signed string.
///
/// There so this signature and a PoP signature (§5.2) cannot be taken for one
/// another: same key, same algorithm, and only the bytes being signed to keep
/// them apart.
const DOMAIN: &str = "isekai-p2p-cert-attestation-v1";

/// A target's statement that its certificate for a hostname is for the key with
/// a given SPKI digest, signed with its Endpoint key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    /// The Endpoint's public key — the same value the token's `cnf.jwk` holds.
    pub jwk: Value,
    /// When the statement stops being good.
    ///
    /// **Chosen by the signer, and not capped by anyone.** It is one of the
    /// signed lines, so nothing downstream can shorten it without destroying
    /// the signature — the proxy checks only that it parses and is in the
    /// future.
    ///
    /// It bounds the statement rather than the certificate. What is being
    /// vouched for is a *key*, and the key outlives any one certificate issued
    /// against it, so a statement may safely outlast the certificate that was
    /// current when it was made.
    pub expires_at: String,
    /// The key's signature over the canonical string, base64url: ES256, or
    /// ML-DSA-65 / ML-DSA-87 once the Endpoint has rotated to it.
    pub signature: String,
}

/// The five lines that get signed.
///
/// One function for both sides. A signer and a verifier that each build this
/// from the specification are a signer and a verifier that disagree the first
/// time either is edited.
fn canonical_string(
    endpoint_id: &str,
    hostname: &str,
    spki_sha256: &str,
    expires_at: &str,
) -> String {
    format!("{DOMAIN}\n{endpoint_id}\n{hostname}\n{spki_sha256}\n{expires_at}")
}

/// Sign a statement about the certificate `endpoint` is asking for.
///
/// **Under the Endpoint's stored ID, not one derived from the key.** The two
/// are the same until the key is replaced; after that the derived one names
/// nobody, and a verifier that pins the Endpoint by its key history checks
/// the statement against the name it paired with.
///
/// **By the attesting key** ([`EndpointIdentity::attesting_key`]): the head
/// of the key history the Proxy serves, which during a rotation is ahead of
/// the key PoP is signed with. An attestation by any other key is refused
/// (`400 attestation-invalid`), and an initiator refuses it too.
pub fn attest(
    endpoint: &EndpointIdentity,
    hostname: &str,
    spki_sha256: &str,
    expires_at: &str,
) -> Attestation {
    attest_with(
        endpoint.endpoint_id(),
        endpoint.attesting_key(),
        hostname,
        spki_sha256,
        expires_at,
    )
}

/// [`attest`] by a key that is not the Endpoint's EC one: **the head of its
/// key history**, which after a rotation is an ML-DSA key while PoP still
/// goes out under the EC key Identity has not yet let go of
/// (`docs/pqc_key_continuity_plan.md` P6, the state where step 5 failed).
///
/// `endpoint_id` is the stored ID, for the same reason as in [`attest`].
pub fn attest_with(
    endpoint_id: &str,
    key: &impl EndpointSigner,
    hostname: &str,
    spki_sha256: &str,
    expires_at: &str,
) -> Attestation {
    let message = canonical_string(endpoint_id, hostname, spki_sha256, expires_at);
    Attestation {
        jwk: key.public_jwk(),
        expires_at: expires_at.to_owned(),
        signature: key.sign_b64url(message.as_bytes()),
    }
}

/// Why a statement was not believed.
///
/// Told apart because they mean different things to a caller. None of them is a
/// reason to carry on: a statement that is present and wrong is the case this
/// exists to catch, and *absent* is a different thing entirely, which is why it
/// is not represented here.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AttestationError {
    #[error("signed by {found}, not by the endpoint being connected to ({expected})")]
    WrongEndpoint { expected: String, found: String },
    #[error("the signature does not verify")]
    BadSignature,
    #[error("expired at {0}")]
    Expired(String),
    #[error("the expiry ({0}) cannot be read")]
    UnreadableExpiry(String),
    #[error("the statement's key cannot be read: {0}")]
    UnreadableKey(#[from] ThumbprintError),
    /// Signed by a key that is not the head of the peer's key history — an
    /// older one, which may have been replaced because it leaked, so a
    /// statement by it is one anybody might have made.
    #[error("signed by a key that is not the head of the peer's key history (seq {head_seq})")]
    NotTheHeadKey { head_seq: u64 },
}

/// Check a statement about `spki_sha256`, for `hostname`, from the peer whose
/// keys `peer` holds.
///
/// The order is the spec's (§8.6.5, with Proxy spec §8.6.6's step 2), and the
/// order is the point: identity first, so that everything after it is known to
/// be the named Endpoint's own words rather than something the proxy wrote.
///
/// **Identity is the head of the peer's key history.** At seq 0 — no rotation
/// ever seen — that is the key the Endpoint ID derives from, which is the
/// check this always made. After a rotation it is the head key, compared by
/// thumbprint; a statement by any older key is refused. Either way the signed
/// text carries `peer`'s Endpoint ID, the one paired with, not one derived
/// from the statement's key.
///
/// The hostname and the digest are not compared separately — they are inside
/// the signed string, so a statement about a different name or a different key
/// fails to verify at step 2. Passing them in is what makes that true.
///
/// `now` is a parameter rather than read here, so expiry can be exercised at a
/// time of the test's choosing.
pub fn verify(
    attestation: &Attestation,
    peer: &KeyHistory,
    hostname: &str,
    spki_sha256: &str,
    now: OffsetDateTime,
) -> Result<(), AttestationError> {
    let head = peer.head();
    match &head.jwk {
        None => {
            let signer = endpoint_id_from_jwk(&attestation.jwk)?;
            if signer != peer.endpoint_id() {
                return Err(AttestationError::WrongEndpoint {
                    expected: peer.endpoint_id().to_owned(),
                    found: signer,
                });
            }
        }
        Some(head_jwk) => {
            if jwk_thumbprint(&attestation.jwk)? != jwk_thumbprint(head_jwk)? {
                return Err(AttestationError::NotTheHeadKey { head_seq: head.seq });
            }
        }
    }

    let message = canonical_string(
        peer.endpoint_id(),
        hostname,
        spki_sha256,
        &attestation.expires_at,
    );
    if !verify_b64url(&attestation.jwk, message.as_bytes(), &attestation.signature) {
        return Err(AttestationError::BadSignature);
    }

    let expiry = OffsetDateTime::parse(&attestation.expires_at, &Rfc3339)
        .map_err(|_| AttestationError::UnreadableExpiry(attestation.expires_at.clone()))?;
    if expiry <= now {
        return Err(AttestationError::Expired(attestation.expires_at.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "e4f9c3.p2p.isekai.tools";
    const SPKI: &str = "3q2-7w";
    const EXPIRES: &str = "2099-01-01T00:00:00Z";

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_800_000_000)
    }

    #[test]
    fn a_statement_verifies_against_the_endpoint_that_signed_it() {
        let key = EndpointIdentity::generate();
        let a = attest(&key, HOST, SPKI, EXPIRES);
        assert_eq!(
            verify(&a, &KeyHistory::new(key.endpoint_id()), HOST, SPKI, now()),
            Ok(())
        );
    }

    /// The whole point. A proxy can obtain a valid certificate for the same
    /// name, but it cannot produce this statement about *its* key, because it
    /// cannot sign as the target's Endpoint.
    #[test]
    fn a_statement_about_another_key_does_not_verify() {
        let key = EndpointIdentity::generate();
        let a = attest(&key, HOST, SPKI, EXPIRES);
        assert_eq!(
            verify(
                &a,
                &KeyHistory::new(key.endpoint_id()),
                HOST,
                "another-key",
                now()
            ),
            Err(AttestationError::BadSignature),
        );
    }

    /// Naming a different host does not let a statement be replayed onto it.
    #[test]
    fn a_statement_for_another_host_does_not_verify() {
        let key = EndpointIdentity::generate();
        let a = attest(&key, HOST, SPKI, EXPIRES);
        assert_eq!(
            verify(
                &a,
                &KeyHistory::new(key.endpoint_id()),
                "other.p2p.isekai.tools",
                SPKI,
                now()
            ),
            Err(AttestationError::BadSignature),
        );
    }

    /// Identity is checked before anything else, so the rest of the answer is
    /// known to be the named Endpoint's own words.
    #[test]
    fn a_statement_from_another_endpoint_is_rejected_as_such() {
        let key = EndpointIdentity::generate();
        let other = EndpointIdentity::generate();
        let a = attest(&key, HOST, SPKI, EXPIRES);
        assert!(matches!(
            verify(&a, &KeyHistory::new(other.endpoint_id()), HOST, SPKI, now()),
            Err(AttestationError::WrongEndpoint { .. }),
        ));
    }

    /// Swapping in another Endpoint's key changes who the statement is from,
    /// which is caught before the signature is even looked at.
    #[test]
    fn the_signer_is_taken_from_the_key_and_not_from_a_field() {
        let key = EndpointIdentity::generate();
        let other = EndpointIdentity::generate();
        let mut a = attest(&key, HOST, SPKI, EXPIRES);
        a.jwk = other.public_jwk();
        assert!(matches!(
            verify(&a, &KeyHistory::new(key.endpoint_id()), HOST, SPKI, now()),
            Err(AttestationError::WrongEndpoint { .. }),
        ));
    }

    #[test]
    fn an_expired_statement_is_refused() {
        let key = EndpointIdentity::generate();
        let a = attest(&key, HOST, SPKI, "2020-01-01T00:00:00Z");
        assert_eq!(
            verify(&a, &KeyHistory::new(key.endpoint_id()), HOST, SPKI, now()),
            Err(AttestationError::Expired("2020-01-01T00:00:00Z".to_owned())),
        );
    }

    /// The expiry is signed, so moving it invalidates the signature rather than
    /// extending the statement.
    #[test]
    fn the_expiry_cannot_be_pushed_out_afterwards() {
        let key = EndpointIdentity::generate();
        let mut a = attest(&key, HOST, SPKI, "2020-01-01T00:00:00Z");
        a.expires_at = EXPIRES.to_owned();
        assert_eq!(
            verify(&a, &KeyHistory::new(key.endpoint_id()), HOST, SPKI, now()),
            Err(AttestationError::BadSignature),
        );
    }

    /// The statement is made under the stored ID. For a first key that is the
    /// derived one, which is what keeps today's verifier (P2 changes it)
    /// accepting it; for a replaced key it is the name, not the derivation.
    #[test]
    fn a_statement_is_signed_under_the_stored_id() {
        use crate::endpoint::EndpointKey;
        let key = EndpointKey::generate();
        let stored = EndpointKey::generate().derive_endpoint_id();
        let endpoint = EndpointIdentity::new(stored.clone(), key.clone()).unwrap();
        let a = attest(&endpoint, HOST, SPKI, EXPIRES);
        let under_stored = canonical_string(&stored, HOST, SPKI, EXPIRES);
        assert!(verify_b64url(&a.jwk, under_stored.as_bytes(), &a.signature));
        let under_derived = canonical_string(&key.derive_endpoint_id(), HOST, SPKI, EXPIRES);
        assert!(!verify_b64url(
            &a.jwk,
            under_derived.as_bytes(),
            &a.signature
        ));
    }

    /// After a rotation to ML-DSA the head key attests, and the verifier takes
    /// it against the history; the EC key it rotated away from no longer can.
    #[test]
    fn the_ml_dsa_head_attests_after_a_rotation() {
        use crate::endpoint::EndpointKey;
        use crate::key_log::Statement;
        use crate::ml_dsa::MlDsaKey;
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let second = MlDsaKey::generate();
        let third = MlDsaKey::generate();
        let print = |key: &MlDsaKey| jwk_thumbprint(&key.public_jwk()).unwrap();
        let history = KeyHistory::new(&id)
            .apply(&[
                Statement::sign(
                    &id,
                    1,
                    &origin.jkt(),
                    Some(&origin),
                    &origin,
                    &print(&second),
                ),
                Statement::sign(&id, 2, &origin.jkt(), None, &second, &print(&third)),
            ])
            .unwrap();
        let a = attest_with(&id, &second, HOST, SPKI, EXPIRES);
        assert_eq!(a.jwk["kty"], "AKP");
        assert_eq!(verify(&a, &history, HOST, SPKI, now()), Ok(()));

        let endpoint = EndpointIdentity::first(origin);
        assert_eq!(
            verify(
                &attest(&endpoint, HOST, SPKI, EXPIRES),
                &history,
                HOST,
                SPKI,
                now()
            ),
            Err(AttestationError::NotTheHeadKey { head_seq: 2 }),
        );
        let mut forged = a.clone();
        forged.signature = second.sign_b64url(b"another statement");
        assert_eq!(
            verify(&forged, &history, HOST, SPKI, now()),
            Err(AttestationError::BadSignature),
        );
    }

    /// An ML-DSA-87 head attests, and the ML-DSA-65 key before it no longer
    /// can.
    #[test]
    fn an_ml_dsa_87_head_attests() {
        use crate::endpoint::{EndpointKey, EndpointSigner};
        use crate::key_log::Statement;
        use crate::ml_dsa::{MlDsa87TestKey, MlDsaKey};
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let second = MlDsaKey::generate();
        let third = MlDsa87TestKey::generate();
        let fourth = MlDsa87TestKey::generate();
        let print = |key: &dyn EndpointSigner| jwk_thumbprint(&key.public_jwk()).unwrap();
        let history = KeyHistory::new(&id)
            .apply(&[
                Statement::sign(
                    &id,
                    1,
                    &origin.jkt(),
                    Some(&origin),
                    &origin,
                    &print(&second),
                ),
                Statement::sign(&id, 2, &origin.jkt(), None, &second, &print(&third)),
                Statement::sign(&id, 3, &second.jkt(), None, &third, &print(&fourth)),
            ])
            .unwrap();
        let a = attest_with(&id, &third, HOST, SPKI, EXPIRES);
        assert_eq!(a.jwk["alg"], "ML-DSA-87");
        assert_eq!(verify(&a, &history, HOST, SPKI, now()), Ok(()));
        assert_eq!(
            verify(
                &attest_with(&id, &second, HOST, SPKI, EXPIRES),
                &history,
                HOST,
                SPKI,
                now()
            ),
            Err(AttestationError::NotTheHeadKey { head_seq: 3 }),
        );
    }

    /// A key the thumbprint cannot cover is refused as unreadable, rather than
    /// derived to the ID of an empty key.
    #[test]
    fn a_statement_with_an_unreadable_key_is_refused() {
        let key = EndpointIdentity::generate();
        let mut a = attest(&key, HOST, SPKI, EXPIRES);
        a.jwk.as_object_mut().unwrap().remove("y");
        assert!(matches!(
            verify(&a, &KeyHistory::new(key.endpoint_id()), HOST, SPKI, now()),
            Err(AttestationError::UnreadableKey(_))
        ));
    }

    /// After a rotation the statement is checked against the head key, under
    /// the Endpoint ID paired with — which the head key does not derive to.
    #[test]
    fn after_a_rotation_only_the_head_key_is_believed() {
        use crate::endpoint::{EndpointKey, jwk_thumbprint};
        use crate::key_log::Statement;
        let origin = EndpointKey::generate();
        let new = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let next = jwk_thumbprint(&EndpointKey::generate().public_jwk()).unwrap();
        let s1 = Statement::sign(&id, 1, &origin.jkt(), Some(&origin), &new, &next);
        let peer = KeyHistory::new(&id).apply(&[s1]).unwrap();

        let by_head = EndpointIdentity::new(id.clone(), new).unwrap();
        let a = attest(&by_head, HOST, SPKI, EXPIRES);
        assert_eq!(verify(&a, &peer, HOST, SPKI, now()), Ok(()));
        // Not believed at seq 0: the head key does not derive the ID.
        assert!(matches!(
            verify(&a, &KeyHistory::new(&id), HOST, SPKI, now()),
            Err(AttestationError::WrongEndpoint { .. })
        ));

        // The origin key, replaced, is refused — however good its signature.
        let by_origin = attest(&EndpointIdentity::first(origin), HOST, SPKI, EXPIRES);
        assert_eq!(
            verify(&by_origin, &peer, HOST, SPKI, now()),
            Err(AttestationError::NotTheHeadKey { head_seq: 1 })
        );

        // And the head key signing under another name does not verify.
        let elsewhere = EndpointIdentity::new(
            EndpointKey::generate().derive_endpoint_id(),
            by_head.key().clone(),
        )
        .unwrap();
        let a = attest(&elsewhere, HOST, SPKI, EXPIRES);
        assert_eq!(
            verify(&a, &peer, HOST, SPKI, now()),
            Err(AttestationError::BadSignature)
        );
    }

    /// A PoP signature and this one use the same key and algorithm; only the
    /// first line keeps them from being the same bytes.
    #[test]
    fn the_signed_string_is_domain_separated() {
        assert!(canonical_string("ep:a", HOST, SPKI, EXPIRES).starts_with(DOMAIN));
    }
}
