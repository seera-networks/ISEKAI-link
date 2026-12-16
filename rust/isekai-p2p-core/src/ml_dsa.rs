//! ML-DSA-65 keys, as far as the key history needs them before P6: **a next
//! key to commit to, and to seal.**
//!
//! A statement's `next_digest` names the key the next rotation moves to, and
//! that key cannot be changed later. Identity refuses `ES256` as a rotation
//! target (Identity spec §4.4.6: not even `ES256` to `ES256`), so a history
//! that commits to an EC next key can never rotate there. Its first rotation
//! has to be to ML-DSA, and so the commitment has to be to ML-DSA from seq 1
//! on (Proxy spec §8.6.6 makes it a SHOULD; `docs/pqc_key_continuity_plan.md`
//! P4c).
//!
//! What is here is what that needs: a key made from a 32-byte seed (FIPS 204's
//! ξ, RFC 9964's `priv`), its public key as an AKP JWK, the seed for sealing,
//! and signing and verifying for the rotation (P4c-2): the statement, the
//! declaration Identity takes from the new key, and an attestation by the new
//! head. Signatures are **pure ML-DSA with an empty context** (Identity spec
//! §4.4.3). PoP with it is P6.
//!
//! **ML-DSA-87 is verified, not made.** The Proxy already takes it as a head
//! (link-server 0.11.0-pre2), and an initiator that cannot read a head is cut
//! off from a peer it has pinned. So verification ships before anything
//! rotates to 87: a build that makes 87 keys (P6) then reaches initiators that
//! can already check them.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey};

use crate::endpoint::{EndpointSigner, KeyAlg};

/// The JOSE `alg` of the only parameter set made here.
pub const ML_DSA_65: &str = "ML-DSA-65";

/// The JOSE `alg` of ML-DSA-87: verified here, not made (P6).
pub const ML_DSA_87: &str = "ML-DSA-87";

/// What a parameter set named by `alg` is verified with, and the length of
/// its public key (FIPS 204 Table 2). `None` for any other `alg`: ML-DSA-44
/// is not taken (the Proxy refuses it too).
fn parameter_set(
    alg: &str,
) -> Option<(
    &'static dyn aws_lc_rs::signature::VerificationAlgorithm,
    usize,
)> {
    match alg {
        ML_DSA_65 => Some((&aws_lc_rs::signature::ML_DSA_65, 1952)),
        ML_DSA_87 => Some((&aws_lc_rs::signature::ML_DSA_87, 2592)),
        _ => None,
    }
}

/// Whether this build verifies an AKP key of `alg`.
pub(crate) fn verifies(alg: &str) -> bool {
    parameter_set(alg).is_some()
}

/// The length of a seed, the same for every ML-DSA parameter set.
pub const SEED_LEN: usize = 32;

/// A seed that does not make a key.
#[derive(Debug, thiserror::Error)]
#[error("not an {ML_DSA_65} seed: {0}")]
pub struct MlDsaError(String);

/// An ML-DSA-65 key, kept as its seed.
///
/// **The seed is the private key**: whoever has it has the key. It is wiped
/// when this is dropped, and never printed. **It lives on the heap**, so that
/// moving the key -- into a `NextKey`, out of a function -- copies a pointer
/// and leaves no copy of the seed behind that is not wiped.
#[derive(Clone)]
pub struct MlDsaKey {
    seed: Box<Zeroizing<[u8; SEED_LEN]>>,
    public: Vec<u8>,
}

impl std::fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("alg", &ML_DSA_65)
            .finish_non_exhaustive()
    }
}

impl MlDsaKey {
    /// A fresh key, from a seed out of the system's random source.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        aws_lc_rs::rand::fill(seed.as_mut()).expect("the system random source");
        Self::from_seed(seed.as_ref()).expect("a seed of the right length makes a key")
    }

    /// The key `seed` makes. The same seed always makes the same key.
    pub fn from_seed(seed: &[u8]) -> Result<Self, MlDsaError> {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|e| MlDsaError(e.to_string()))?;
        let mut kept = Box::new(Zeroizing::new([0u8; SEED_LEN]));
        kept.copy_from_slice(seed);
        Ok(Self {
            seed: kept,
            public: pair.public_key().as_ref().to_vec(),
        })
    }

    /// The seed, for sealing.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The JOSE `alg`: `ML-DSA-65`.
    pub fn alg(&self) -> &'static str {
        ML_DSA_65
    }

    /// The raw public key (FIPS 204's encoding, 1952 bytes).
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The public key as an AKP JWK (RFC 9964): `kty`, `alg` and `pub`, and
    /// **never `priv`**.
    pub fn public_jwk(&self) -> Value {
        json!({
            "kty": "AKP",
            "alg": ML_DSA_65,
            "pub": URL_SAFE_NO_PAD.encode(&self.public),
        })
    }

    /// Sign `message`: pure ML-DSA-65, empty context, base64url.
    ///
    /// The key is expanded from the seed for each signature rather than kept
    /// expanded, so that the seed stays the only copy of the private key.
    /// Expansion is cheap next to the network call every signature goes out
    /// on -- a PoP, once an Endpoint's key is this one, included.
    pub fn sign_b64url(&self, message: &[u8]) -> String {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.seed[..])
            .expect("the seed made this key once");
        let mut signature = Zeroizing::new(vec![0u8; ML_DSA_65_SIGNING.signature_len()]);
        let n = pair
            .sign(message, &mut signature)
            .expect("the buffer is the signature's length");
        URL_SAFE_NO_PAD.encode(&signature[..n])
    }
}

/// The key file of an Endpoint whose key is ML-DSA:
/// `{"alg":"ML-DSA-65","seed":"<base64url>"}`, the same plaintext a sealed
/// next key opens to.
#[derive(serde::Serialize, serde::Deserialize)]
struct KeyFile {
    alg: String,
    seed: String,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.seed.zeroize();
    }
}

impl MlDsaKey {
    /// The key as the text of an Endpoint's key file:
    /// `{"alg":"ML-DSA-65","seed":"<base64url>"}`. **The seed is the private
    /// key**, so this is a secret; it is wiped when dropped.
    pub fn to_key_file(&self) -> Zeroizing<String> {
        let file = KeyFile {
            alg: ML_DSA_65.to_owned(),
            seed: URL_SAFE_NO_PAD.encode(&self.seed[..]),
        };
        Zeroizing::new(serde_json::to_string(&file).expect("the key file serializes"))
    }

    /// The key a key file holds ([`MlDsaKey::to_key_file`]).
    pub fn from_key_file(text: &str) -> Result<Self, MlDsaError> {
        let file: KeyFile = serde_json::from_str(text)
            .map_err(|e| MlDsaError(format!("the key file does not parse: {e}")))?;
        if file.alg != ML_DSA_65 {
            return Err(MlDsaError(format!("a key of {}", file.alg)));
        }
        let seed = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&file.seed)
                .map_err(|e| MlDsaError(format!("the seed is not base64url: {e}")))?,
        );
        Self::from_seed(&seed)
    }
}

impl EndpointSigner for MlDsaKey {
    fn alg(&self) -> KeyAlg {
        KeyAlg::MlDsa65
    }

    fn public_jwk(&self) -> Value {
        MlDsaKey::public_jwk(self)
    }

    fn sign_b64url(&self, message: &[u8]) -> String {
        MlDsaKey::sign_b64url(self, message)
    }
}

/// Whether `signature_b64` is the ML-DSA signature of the AKP `jwk` over
/// `message`. For [`crate::endpoint::verify_b64url`], which dispatches here.
///
/// **`alg` decides the parameter set: ML-DSA-65 or ML-DSA-87.** An AKP key of
/// any other `alg` is `false`, as is a public key of the wrong length for its
/// `alg` -- checked here rather than left to the library, so that a 65 key
/// relabelled 87 (or the reverse) is refused by name of its size.
pub(crate) fn verify_b64url(jwk: &Value, message: &[u8], signature_b64: &str) -> bool {
    let Some((algorithm, public_len)) = jwk
        .get("alg")
        .and_then(Value::as_str)
        .and_then(parameter_set)
    else {
        return false;
    };
    let Some(Ok(public)) = jwk
        .get("pub")
        .and_then(Value::as_str)
        .map(|p| URL_SAFE_NO_PAD.decode(p))
    else {
        return false;
    };
    if public.len() != public_len {
        return false;
    }
    let Ok(signature) = URL_SAFE_NO_PAD.decode(signature_b64) else {
        return false;
    };
    UnparsedPublicKey::new(algorithm, public)
        .verify(message, &signature)
        .is_ok()
}

/// An ML-DSA-87 key, for tests only: nothing here makes one before P6, but
/// histories that rotate to one must verify.
#[cfg(test)]
pub(crate) struct MlDsa87TestKey(PqdsaKeyPair);

#[cfg(test)]
impl MlDsa87TestKey {
    pub(crate) fn generate() -> Self {
        Self(PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_87_SIGNING).unwrap())
    }
}

#[cfg(test)]
impl EndpointSigner for MlDsa87TestKey {
    fn alg(&self) -> KeyAlg {
        KeyAlg::MlDsa87
    }

    fn public_jwk(&self) -> Value {
        json!({
            "kty": "AKP",
            "alg": ML_DSA_87,
            "pub": URL_SAFE_NO_PAD.encode(self.0.public_key().as_ref()),
        })
    }

    fn sign_b64url(&self, message: &[u8]) -> String {
        let mut signature = vec![0u8; aws_lc_rs::signature::ML_DSA_87_SIGNING.signature_len()];
        let n = self.0.sign(message, &mut signature).unwrap();
        URL_SAFE_NO_PAD.encode(&signature[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::jwk_thumbprint;
    use aws_lc_rs::signature::ML_DSA_65 as VERIFY_65;

    #[test]
    fn a_seed_makes_the_same_key_every_time() {
        let key = MlDsaKey::generate();
        let again = MlDsaKey::from_seed(key.seed()).unwrap();
        assert_eq!(key.public_key(), again.public_key());
        assert_eq!(key.public_key().len(), 1952);
        assert_ne!(MlDsaKey::generate().public_key(), key.public_key());
    }

    #[test]
    fn only_a_32_byte_seed_makes_a_key() {
        assert!(MlDsaKey::from_seed(&[7u8; 31]).is_err());
        assert!(MlDsaKey::from_seed(&[7u8; 33]).is_err());
        MlDsaKey::from_seed(&[7u8; 32]).unwrap();
    }

    /// The public key is the seed's: what the seed signs, it verifies.
    #[test]
    fn the_public_key_verifies_what_the_seed_signs() {
        let key = MlDsaKey::generate();
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, key.seed()).unwrap();
        let mut signature = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
        let n = pair.sign(b"message", &mut signature).unwrap();
        UnparsedPublicKey::new(&VERIFY_65, key.public_key())
            .verify(b"message", &signature[..n])
            .unwrap();
        assert!(
            UnparsedPublicKey::new(&VERIFY_65, MlDsaKey::generate().public_key())
                .verify(b"message", &signature[..n])
                .is_err()
        );
    }

    /// An AKP JWK with no private part, whose thumbprint covers `alg`, `kty`
    /// and `pub` (RFC 9964).
    #[test]
    fn the_jwk_is_akp_and_public() {
        let key = MlDsaKey::generate();
        let jwk = key.public_jwk();
        assert_eq!(jwk["kty"], "AKP");
        assert_eq!(jwk["alg"], "ML-DSA-65");
        assert!(jwk.get("priv").is_none());
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["pub"].as_str().unwrap())
                .unwrap(),
            key.public_key()
        );
        let thumbprint = jwk_thumbprint(&jwk).unwrap();
        let mut other = jwk.clone();
        other["alg"] = "ML-DSA-87".into();
        assert_ne!(jwk_thumbprint(&other).unwrap(), thumbprint);
    }

    /// What it signs, `verify_b64url` takes, by the JWK alone; and nothing
    /// else does.
    #[test]
    fn a_signature_verifies_by_the_jwk() {
        let key = MlDsaKey::generate();
        let jwk = key.public_jwk();
        let signature = key.sign_b64url(b"message");
        assert!(crate::endpoint::verify_b64url(&jwk, b"message", &signature));
        assert!(!crate::endpoint::verify_b64url(
            &jwk, b"messagf", &signature
        ));
        assert!(!crate::endpoint::verify_b64url(
            &MlDsaKey::generate().public_jwk(),
            b"message",
            &signature
        ));
        // The parameter set is the JWK's `alg`: a 65 key labelled 87 is
        // refused, by its length before its signature.
        let mut other = jwk.clone();
        other["alg"] = "ML-DSA-87".into();
        assert!(!crate::endpoint::verify_b64url(
            &other, b"message", &signature
        ));
        let mut short = jwk.clone();
        short["pub"] = "AAAA".into();
        assert!(!crate::endpoint::verify_b64url(
            &short, b"message", &signature
        ));
        assert!(!crate::endpoint::verify_b64url(
            &jwk,
            b"message",
            "not base64!"
        ));
    }

    /// An ML-DSA-87 key's signature verifies by its JWK, and a key relabelled
    /// with the other parameter set, or with one not taken, does not.
    #[test]
    fn an_ml_dsa_87_signature_verifies_by_the_jwk() {
        let key = MlDsa87TestKey::generate();
        let jwk = key.public_jwk();
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["pub"].as_str().unwrap())
                .unwrap()
                .len(),
            2592
        );
        let signature = key.sign_b64url(b"message");
        assert!(crate::endpoint::verify_b64url(&jwk, b"message", &signature));
        assert!(!crate::endpoint::verify_b64url(
            &jwk, b"messagf", &signature
        ));
        assert!(!crate::endpoint::verify_b64url(
            &MlDsa87TestKey::generate().public_jwk(),
            b"message",
            &signature
        ));
        for alg in ["ML-DSA-65", "ML-DSA-44", "ML-DSA-87 "] {
            let mut other = jwk.clone();
            other["alg"] = alg.into();
            assert!(
                !crate::endpoint::verify_b64url(&other, b"message", &signature),
                "{alg}"
            );
        }
        assert!(verifies("ML-DSA-87") && verifies("ML-DSA-65"));
        assert!(!verifies("ML-DSA-44"));
    }

    #[test]
    fn it_signs_as_an_endpoint_signer() {
        let key = MlDsaKey::generate();
        let signer: &dyn EndpointSigner = &key;
        assert_eq!(signer.alg(), KeyAlg::MlDsa65);
        assert_eq!(signer.alg().as_str(), "ML-DSA-65");
        assert_eq!(
            signer.jkt(),
            URL_SAFE_NO_PAD.encode(jwk_thumbprint(&key.public_jwk()).unwrap())
        );
        assert!(crate::endpoint::verify_b64url(
            &signer.public_jwk(),
            b"m",
            &signer.sign_b64url(b"m")
        ));
    }

    #[test]
    fn the_seed_is_not_printed() {
        let key = MlDsaKey::from_seed(&[0xab; 32]).unwrap();
        let printed = format!("{key:?}");
        assert!(!printed.contains("ab, ab") && !printed.contains("171"));
    }
}
