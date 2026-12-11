//! The Endpoint keypair: identity, JWK (`cnf`), and signing.
//!
//! An Endpoint is identified by an ECDSA P-256 keypair. The private key signs
//! Proof-of-Possession (and registration challenges); the public key is
//! published to the Identity API and embedded in the Endpoint Token as the
//! RFC 7800 `cnf.jwk`. The [`EndpointKey::endpoint_id`] derivation matches the
//! MASQUE proxy's server-side derivation exactly (spec §4.2), so a token's
//! `cnf` and its `endpoint_id` agree.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Prefix that all Endpoint IDs carry (spec §8.1).
pub const ENDPOINT_ID_PREFIX: &str = "ep:";

/// Errors from key handling.
#[derive(Debug, thiserror::Error)]
pub enum EndpointError {
    /// A private key could not be generated, parsed or serialized.
    #[error("endpoint key error: {0}")]
    Key(String),
}

/// An Endpoint's ECDSA P-256 keypair.
#[derive(Clone)]
pub struct EndpointKey {
    signing: SigningKey,
}

impl std::fmt::Debug for EndpointKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print private key material.
        f.debug_struct("EndpointKey")
            .field("endpoint_id", &self.endpoint_id())
            .finish_non_exhaustive()
    }
}

impl EndpointKey {
    /// Generate a fresh random Endpoint key.
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(),
        }
    }

    /// Load an Endpoint key from a PKCS#8 PEM string.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, EndpointError> {
        let signing =
            SigningKey::from_pkcs8_pem(pem).map_err(|e| EndpointError::Key(e.to_string()))?;
        Ok(Self { signing })
    }

    /// Serialize the private key to a PKCS#8 PEM string.
    ///
    /// The caller must persist this with owner-only (0600) permissions — it is
    /// long-lived key material that must never leave the Endpoint.
    pub fn to_pkcs8_pem(&self) -> Result<String, EndpointError> {
        self.signing
            .to_pkcs8_pem(LineEnding::LF)
            .map(|s| s.to_string())
            .map_err(|e| EndpointError::Key(e.to_string()))
    }

    /// The public key as a JWK — the value to publish as the token's `cnf.jwk`.
    ///
    /// **Written here rather than taken from `p256`**, which dropped its `jwk`
    /// feature in 0.14. The form is RFC 7518 §6.2.1 for P-256: the affine
    /// coordinates of the uncompressed SEC1 point, each 32 bytes, base64url
    /// without padding. Those two strings are the whole of what
    /// [`endpoint_id_from_jwk`] hashes, so this encoding is load-bearing --
    /// `endpoint_id_is_the_one_the_proxy_knows` pins a key to the id it had
    /// before the move, because a changed byte here renames every Endpoint
    /// that exists.
    pub fn public_jwk(&self) -> Value {
        let public = p256::PublicKey::from(*self.signing.verifying_key());
        let point = public.to_sec1_point(false);
        let (x, y) = (
            point.x().expect("an uncompressed point has an x"),
            point.y().expect("an uncompressed point has a y"),
        );
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        })
    }

    /// The canonical Endpoint ID (spec §4.2): `"ep:" + hex(SHA256(JWK Thumbprint))`.
    ///
    /// Note the spec applies SHA-256 to the RFC 7638 thumbprint (itself a
    /// SHA-256 digest); this is implemented literally to match the proxy.
    pub fn endpoint_id(&self) -> String {
        endpoint_id_from_jwk(&self.public_jwk())
    }

    /// Sign `message` (ECDSA P-256 / SHA-256), returning the base64url of the
    /// **ASN.1 DER** signature.
    ///
    /// DER is the encoding the Identity API requires (its verifier only accepts
    /// DER) and that the MASQUE proxy also accepts (its PoP verifier tries the
    /// fixed `r‖s` form first, then falls back to DER), so it works for every
    /// P2P Connect request.
    pub fn sign_b64url(&self, message: &[u8]) -> String {
        let signature: Signature = self.signing.sign(message);
        URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())
    }
}

/// The Endpoint ID a public JWK derives to.
///
/// **The identity is a property of the key, not a claim beside it.** That is
/// what lets a statement signed by an Endpoint be attributed without asking
/// anyone — see [`crate::attestation`], where the party being defended against
/// is the one that would otherwise be asked.
pub fn endpoint_id_from_jwk(jwk: &Value) -> String {
    let thumbprint = jwk_thumbprint(jwk);
    let digest = Sha256::digest(thumbprint);
    format!("{ENDPOINT_ID_PREFIX}{}", hex_encode(&digest))
}

/// Whether `id` is an Endpoint ID in full: `ep:` and 64 lowercase hex digits.
///
/// **What [`EndpointKey::endpoint_id`] produces, and the only form anything is
/// published under.** Identity registers only this form, but rows registered
/// before that rule may still carry a prefix of it (`ep:` and 6 to 63 digits),
/// and a token issued for such a row names that prefix. The proxy refuses an
/// attestation or a key history published under one (`400
/// attestation-invalid` / `400 key-log-invalid`): its state is kept per
/// presented ID, and a truncated ID would be a second place for the same
/// Endpoint, one with no history, where a key rotated away from would be the
/// pin again (#470).
pub fn is_full_endpoint_id(id: &str) -> bool {
    id.strip_prefix(ENDPOINT_ID_PREFIX).is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Whether `signature_b64` is `jwk`'s signature over `message`.
///
/// The counterpart to [`EndpointKey::sign_b64url`]: base64url of an ASN.1 DER
/// ECDSA P-256 signature. Anything it cannot parse is `false` — a signature
/// that cannot be read is not one that verified.
pub fn verify_b64url(jwk: &Value, message: &[u8], signature_b64: &str) -> bool {
    use p256::ecdsa::signature::Verifier as _;

    let Ok(bytes) = URL_SAFE_NO_PAD.decode(signature_b64) else {
        return false;
    };
    let Ok(signature) = Signature::from_der(&bytes) else {
        return false;
    };
    let Some(public) = public_from_jwk(jwk) else {
        return false;
    };
    p256::ecdsa::VerifyingKey::from(public)
        .verify(message, &signature)
        .is_ok()
}

/// The public key a P-256 JWK names, or `None` if it does not name one.
///
/// **The counterpart to [`EndpointKey::public_jwk`]**, and the other half of
/// what `p256`'s `jwk` feature used to do. `from_sec1_bytes` is what keeps this
/// safe: it rejects coordinates that are not a point on the curve, which a
/// parser that only checked the lengths would accept.
pub(crate) fn public_from_jwk(jwk: &Value) -> Option<p256::PublicKey> {
    let field = |k: &str| jwk.get(k).and_then(Value::as_str);
    if field("kty")? != "EC" || field("crv")? != "P-256" {
        return None;
    }
    let x = URL_SAFE_NO_PAD.decode(field("x")?).ok()?;
    let y = URL_SAFE_NO_PAD.decode(field("y")?).ok()?;
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&x);
    sec1[33..].copy_from_slice(&y);
    p256::PublicKey::from_sec1_bytes(&sec1).ok()
}

/// Compute the RFC 7638 JWK thumbprint (SHA-256) of an EC P-256 public JWK.
///
/// Members `crv`, `kty`, `x`, `y` in lexicographic order, whitespace-free.
pub fn jwk_thumbprint(jwk: &Value) -> [u8; 32] {
    let field = |k: &str| jwk.get(k).and_then(Value::as_str).unwrap_or_default();
    let canonical = format!(
        "{{\"crv\":{},\"kty\":{},\"x\":{},\"y\":{}}}",
        json_string(field("crv")),
        json_string(field("kty")),
        json_string(field("x")),
        json_string(field("y")),
    );
    Sha256::digest(canonical.as_bytes()).into()
}

fn json_string(s: &str) -> String {
    serde_json::to_string(s).expect("serializing a &str is infallible")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).expect("nibble < 16"));
        out.push(char::from_digit((b & 0x0f) as u32, 16).expect("nibble < 16"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn endpoint_id_is_prefixed_hex_and_stable() {
        let key = EndpointKey::generate();
        let id = key.endpoint_id();
        assert!(id.starts_with("ep:"));
        assert_eq!(id.len(), ENDPOINT_ID_PREFIX.len() + 64);
        assert!(
            id[3..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(key.endpoint_id(), id); // deterministic
    }

    /// Only the form this side derives counts as full. A prefix, one digit
    /// too many, uppercase (Identity refuses it), or no `ep:` is not.
    #[test]
    fn only_the_derived_form_is_a_full_endpoint_id() {
        let id = EndpointKey::generate().endpoint_id();
        assert!(is_full_endpoint_id(&id));
        let hex = &id[3..];
        for truncated in [6, 8, 32, 63] {
            assert!(
                !is_full_endpoint_id(&format!("ep:{}", &hex[..truncated])),
                "{truncated}"
            );
        }
        assert!(!is_full_endpoint_id(&format!("{id}0")));
        assert!(!is_full_endpoint_id(&format!(
            "ep:{}",
            hex.to_ascii_uppercase()
        )));
        assert!(!is_full_endpoint_id(hex));
        assert!(!is_full_endpoint_id(&format!("ep:{}g", &hex[..63])));
        assert!(!is_full_endpoint_id(""));
    }

    /// **The identity the proxy already knows.**
    ///
    /// An Endpoint ID is derived from the JWK, the JWK is now written here
    /// rather than by `p256` (whose `jwk` feature went in 0.14), and every
    /// Endpoint registered against the deployment is addressed by the id it got
    /// the first time. A byte changed in the encoding renames all of them, and
    /// nothing else in this file would notice: the other tests check that two
    /// keys agree with each other, which a uniformly wrong encoding satisfies.
    ///
    /// So one key, spelled out, with the id and coordinates recorded from the
    /// 0.13 implementation before the move. Not a secret: a test vector, and
    /// the scalar is written as hex rather than PEM so it is not mistaken for
    /// one (`secrets.yml` would refuse a `BEGIN PRIVATE KEY` block, rightly).
    #[test]
    fn endpoint_id_is_the_one_the_proxy_knows() {
        const SCALAR: &str = "1f2e3d4c5b6a79889796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
        let bytes: Vec<u8> = (0..SCALAR.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&SCALAR[i..i + 2], 16).unwrap())
            .collect();
        let key = EndpointKey {
            signing: SigningKey::from_slice(&bytes).unwrap(),
        };

        let jwk = key.public_jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["x"], "B9T7FR9xGxtRAZosysUkTNfp8T9dJ8AFLXjScHNAYrY");
        assert_eq!(jwk["y"], "bze-k0KwFD4FZJaBHgpZUhj4C3aMv5JLU5D9SAj89GE");
        assert_eq!(
            key.endpoint_id(),
            "ep:7a35071ef5b1d7ab7d74fcbec0e4cf33cf0642e204b19a3255703a96da82a783"
        );

        // And the parse side agrees with the encode side, which is what
        // `verify_b64url` depends on.
        let parsed = public_from_jwk(&jwk).expect("our own JWK parses");
        assert_eq!(
            p256::PublicKey::from(*key.signing.verifying_key()),
            parsed,
            "the coordinates name the same point"
        );
    }

    #[test]
    fn pkcs8_pem_round_trips() {
        let key = EndpointKey::generate();
        let pem = key.to_pkcs8_pem().unwrap();
        let loaded = EndpointKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(loaded.endpoint_id(), key.endpoint_id());
        assert_eq!(loaded.public_jwk(), key.public_jwk());
    }

    #[test]
    fn public_jwk_is_ec_p256() {
        let jwk = EndpointKey::generate().public_jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert!(jwk["x"].is_string() && jwk["y"].is_string());
    }

    #[test]
    fn signature_verifies_against_public_key() {
        let key = EndpointKey::generate();
        let sig_b64 = key.sign_b64url(b"hello");
        let bytes = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
        let signature = Signature::from_der(&bytes).unwrap();
        let public = public_from_jwk(&key.public_jwk()).unwrap();
        let vk = p256::ecdsa::VerifyingKey::from(public);
        assert!(vk.verify(b"hello", &signature).is_ok());
        assert!(vk.verify(b"tampered", &signature).is_err());
    }
}
