//! The Endpoint keypair and the Endpoint's name: JWK (`cnf`), signing, and
//! the stored Endpoint ID.
//!
//! An Endpoint's first key is ECDSA P-256, or ML-DSA-65 for one registered
//! with it (Identity spec §4.5, stage 1); a rotation replaces either with an
//! ML-DSA-65 key (#470), and [`EndpointSigningKey`] is either. The private
//! key signs Proof-of-Possession (and registration challenges); the public
//! key is published to the Identity API and bound into the Endpoint Token
//! (RFC 7800 `cnf`).
//!
//! **The Endpoint ID is derived once, from the first key, and kept** (Identity
//! spec §4.2). [`EndpointKey::derive_endpoint_id`] matches the server-side
//! derivation exactly, and is what names a new Endpoint. After that the name
//! is [`EndpointIdentity::endpoint_id`], read from where it was stored: a key
//! that has been replaced (key continuity, #470) no longer derives to it.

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
    /// A stored Endpoint ID is not one in full (`ep:` and 64 lowercase hex).
    #[error("not a full Endpoint ID (`ep:` and 64 lowercase hex digits): {0:?}")]
    NotAnEndpointId(String),
}

/// The signature algorithm of an Endpoint key, as JOSE names it (`alg`).
///
/// So that what depends on the algorithm asks the key, rather than assuming
/// P-256. Nothing outside tests makes an ML-DSA-87 key yet
/// (`docs/pqc_key_continuity_plan.md`, P6); its signatures are verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAlg {
    /// ECDSA P-256 with SHA-256 (RFC 7518 §3.4).
    Es256,
    /// ML-DSA-65 (FIPS 204; RFC 9964's AKP JWK). What a key history rotates
    /// to (#470).
    MlDsa65,
    /// ML-DSA-87. Verified as a head another Endpoint rotated to; not made
    /// here before P6.
    MlDsa87,
}

impl KeyAlg {
    /// The JOSE `alg` value: `ES256`, `ML-DSA-65` or `ML-DSA-87`.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyAlg::Es256 => "ES256",
            KeyAlg::MlDsa65 => crate::ml_dsa::ML_DSA_65,
            KeyAlg::MlDsa87 => crate::ml_dsa::ML_DSA_87,
        }
    }
}

/// `ES256` or `ML-DSA-65` / `ML-DSA-87`, as JOSE names them, in either case.
impl std::str::FromStr for KeyAlg {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "ES256" => Ok(KeyAlg::Es256),
            "ML-DSA-65" => Ok(KeyAlg::MlDsa65),
            "ML-DSA-87" => Ok(KeyAlg::MlDsa87),
            _ => Err(format!(
                "`{s}` is not a key algorithm: ES256, ML-DSA-65 or ML-DSA-87"
            )),
        }
    }
}

impl std::fmt::Display for KeyAlg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What signs on an Endpoint's behalf, whichever algorithm it is.
///
/// The statement a rotation makes, the declaration Identity takes from the
/// new key (§8.12.2), an attestation, and -- through [`EndpointIdentity`],
/// whose key is EC or ML-DSA ([`EndpointSigningKey`]) -- PoP and token
/// requests.
///
/// Every signature is base64url without padding, and every one verifies with
/// [`verify_b64url`] against [`public_jwk`](Self::public_jwk).
pub trait EndpointSigner {
    /// The key's signature algorithm.
    fn alg(&self) -> KeyAlg;

    /// The public key as a JWK, with no private part.
    fn public_jwk(&self) -> Value;

    /// The RFC 7638 thumbprint of [`public_jwk`](Self::public_jwk), base64url
    /// without padding.
    fn jkt(&self) -> String {
        URL_SAFE_NO_PAD.encode(
            jwk_thumbprint(&self.public_jwk()).expect("our own JWK has every member it needs"),
        )
    }

    /// Sign `message`.
    fn sign_b64url(&self, message: &[u8]) -> String;
}

impl EndpointSigner for EndpointKey {
    fn alg(&self) -> KeyAlg {
        EndpointKey::alg(self)
    }

    fn public_jwk(&self) -> Value {
        EndpointKey::public_jwk(self)
    }

    fn jkt(&self) -> String {
        EndpointKey::jkt(self)
    }

    fn sign_b64url(&self, message: &[u8]) -> String {
        EndpointKey::sign_b64url(self, message)
    }
}

/// An Endpoint's keypair.
///
/// **Not the Endpoint's name.** What it derives to names an Endpoint only when
/// it is that Endpoint's first key; whatever signs on the Endpoint's behalf
/// takes an [`EndpointIdentity`], which carries the stored name beside it.
#[derive(Clone)]
pub struct EndpointKey {
    signing: SigningKey,
}

impl std::fmt::Debug for EndpointKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print private key material.
        f.debug_struct("EndpointKey")
            .field("alg", &self.alg())
            .field("jkt", &self.jkt())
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

    /// The private key as PKCS#8 DER, wiped from memory when dropped.
    ///
    /// For sealing ([`crate::seal`]), which keeps the key encrypted rather than
    /// as a PEM file. The same rule as [`Self::to_pkcs8_pem`] applies to
    /// anything this is written into.
    pub fn to_pkcs8_der(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, EndpointError> {
        self.signing
            .to_pkcs8_der()
            .map(|doc| zeroize::Zeroizing::new(doc.as_bytes().to_vec()))
            .map_err(|e| EndpointError::Key(e.to_string()))
    }

    /// Load an Endpoint key from PKCS#8 DER.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, EndpointError> {
        let signing =
            SigningKey::from_pkcs8_der(der).map_err(|e| EndpointError::Key(e.to_string()))?;
        Ok(Self { signing })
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

    /// The key's signature algorithm.
    pub fn alg(&self) -> KeyAlg {
        KeyAlg::Es256
    }

    /// The key's RFC 7638 thumbprint, base64url without padding — the value a
    /// token's `cnf.jkt` and a key history's `prev_jkt` / `new_jkt` carry.
    pub fn jkt(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.thumbprint())
    }

    fn thumbprint(&self) -> [u8; 32] {
        jwk_thumbprint(&self.public_jwk()).expect("our own JWK has every member it needs")
    }

    /// The Endpoint ID this key derives to (spec §4.2):
    /// `"ep:" + hex(SHA256(JWK Thumbprint))`.
    ///
    /// **The name of an Endpoint whose first key this is, and of no other.**
    /// That makes it right for naming a new Endpoint, and for checking seq 0
    /// of a key history; once the Endpoint has replaced its key, its name is
    /// the one it stored ([`EndpointIdentity::endpoint_id`]) and this is a
    /// different string.
    ///
    /// Note the spec applies SHA-256 to the RFC 7638 thumbprint (itself a
    /// SHA-256 digest); this is implemented literally to match the proxy.
    pub fn derive_endpoint_id(&self) -> String {
        endpoint_id_of_thumbprint(&self.thumbprint())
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

/// The Endpoint ID a public JWK derives to, or why it derives to none.
///
/// **The identity is a property of the first key, not a claim beside it.**
/// That is what lets a statement signed by an Endpoint be attributed without
/// asking anyone — see [`crate::attestation`], where the party being defended
/// against is the one that would otherwise be asked. A later key is tied to
/// the name by the Endpoint's key history instead (#470).
pub fn endpoint_id_from_jwk(jwk: &Value) -> Result<String, ThumbprintError> {
    Ok(endpoint_id_of_thumbprint(&jwk_thumbprint(jwk)?))
}

fn endpoint_id_of_thumbprint(thumbprint: &[u8; 32]) -> String {
    let digest = Sha256::digest(thumbprint);
    format!("{ENDPOINT_ID_PREFIX}{}", hex_encode(&digest))
}

/// The key an Endpoint signs with: its first key, which is EC P-256, or the
/// ML-DSA-65 key a rotation replaced it with (#470,
/// `docs/pqc_key_continuity_plan.md` P6).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum EndpointSigningKey {
    /// ECDSA P-256: the first key of an Endpoint registered with it.
    Ec(EndpointKey),
    /// ML-DSA-65: a key rotated to, or the first key of an Endpoint
    /// registered with it.
    MlDsa(crate::ml_dsa::MlDsaKey),
}

impl From<EndpointKey> for EndpointSigningKey {
    fn from(key: EndpointKey) -> Self {
        Self::Ec(key)
    }
}

impl From<crate::ml_dsa::MlDsaKey> for EndpointSigningKey {
    fn from(key: crate::ml_dsa::MlDsaKey) -> Self {
        Self::MlDsa(key)
    }
}

impl From<crate::seal::NextKey> for EndpointSigningKey {
    fn from(key: crate::seal::NextKey) -> Self {
        match key {
            crate::seal::NextKey::MlDsa65(key) => Self::MlDsa(key),
            crate::seal::NextKey::Es256(key) => Self::Ec(key),
        }
    }
}

impl EndpointSigningKey {
    /// A new key of the algorithm `alg`: ES256 or ML-DSA-65. **ML-DSA-87 is
    /// refused**: it is verified, and nothing here makes one yet.
    pub fn generate(alg: KeyAlg) -> Result<Self, EndpointError> {
        match alg {
            KeyAlg::Es256 => Ok(Self::Ec(EndpointKey::generate())),
            KeyAlg::MlDsa65 => Ok(Self::MlDsa(crate::ml_dsa::MlDsaKey::generate())),
            other => Err(EndpointError::Key(format!(
                "an Endpoint key is made as ES256 or ML-DSA-65, not {other}"
            ))),
        }
    }

    /// The Endpoint ID this key names **as a first key** (Identity spec
    /// §4.2): what it is registered under. A key rotated to does not name
    /// the Endpoint it signs for.
    pub fn derive_endpoint_id(&self) -> String {
        endpoint_id_from_jwk(&self.public_jwk()).expect("our own JWK has every member it needs")
    }

    /// The EC key, if this is one.
    pub fn as_ec(&self) -> Option<&EndpointKey> {
        match self {
            Self::Ec(key) => Some(key),
            Self::MlDsa(_) => None,
        }
    }

    /// The key's signature algorithm.
    pub fn alg(&self) -> KeyAlg {
        match self {
            Self::Ec(key) => key.alg(),
            Self::MlDsa(_) => KeyAlg::MlDsa65,
        }
    }

    /// The public key as a JWK, with no private part.
    pub fn public_jwk(&self) -> Value {
        match self {
            Self::Ec(key) => key.public_jwk(),
            Self::MlDsa(key) => key.public_jwk(),
        }
    }

    /// The RFC 7638 thumbprint of the public JWK, base64url.
    pub fn jkt(&self) -> String {
        match self {
            Self::Ec(key) => key.jkt(),
            Self::MlDsa(key) => EndpointSigner::jkt(key),
        }
    }

    /// Sign `message`: DER ECDSA, or pure ML-DSA with an empty context.
    pub fn sign_b64url(&self, message: &[u8]) -> String {
        match self {
            Self::Ec(key) => key.sign_b64url(message),
            Self::MlDsa(key) => key.sign_b64url(message),
        }
    }

    /// The text of the key's file: PKCS#8 PEM for an EC key, and
    /// `{"alg":"ML-DSA-65","seed":"<base64url>"}` for an ML-DSA one. **A
    /// secret**, wiped when dropped.
    pub fn to_key_file(&self) -> Result<zeroize::Zeroizing<String>, EndpointError> {
        match self {
            Self::Ec(key) => key.to_pkcs8_pem().map(zeroize::Zeroizing::new),
            Self::MlDsa(key) => Ok(key.to_key_file()),
        }
    }

    /// The key a key file holds ([`EndpointSigningKey::to_key_file`]),
    /// told apart by its first line.
    pub fn from_key_file(text: &str) -> Result<Self, EndpointError> {
        if text.trim_start().starts_with("-----BEGIN") {
            EndpointKey::from_pkcs8_pem(text).map(Self::Ec)
        } else if serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            // **Neither kind, so neither named** (#532). Read as an ML-DSA
            // file, a damaged key -- an EC one included -- was reported as
            // "not an ML-DSA-65 seed", which sends its reader after the wrong
            // algorithm. `IgnoredAny`, not `Value`: a `Value` would copy the
            // seed of every good ML-DSA file into strings nothing zeroizes.
            Err(EndpointError::Key(
                "the key file is neither a PEM key nor an ML-DSA-65 key file".to_owned(),
            ))
        } else {
            crate::ml_dsa::MlDsaKey::from_key_file(text)
                .map(Self::MlDsa)
                .map_err(|e| EndpointError::Key(e.to_string()))
        }
    }
}

impl EndpointSigner for EndpointSigningKey {
    fn alg(&self) -> KeyAlg {
        EndpointSigningKey::alg(self)
    }

    fn public_jwk(&self) -> Value {
        EndpointSigningKey::public_jwk(self)
    }

    fn jkt(&self) -> String {
        EndpointSigningKey::jkt(self)
    }

    fn sign_b64url(&self, message: &[u8]) -> String {
        EndpointSigningKey::sign_b64url(self, message)
    }
}

/// An Endpoint: the name it stored, and the key that currently signs for it.
///
/// **The name is not recomputed from the key.** It was derived once, from the
/// Endpoint's first key, and is read back from where that put it; a key
/// replaced since (#470) derives to something else. So everything that names
/// the Endpoint while signing for it — PoP's `X-Endpoint-Id`, a token request,
/// an attestation — takes this rather than an [`EndpointKey`].
///
/// **Two keys during a rotation.** Once the Proxy serves the statement that
/// makes a new key the head, and until Identity has switched to it, PoP and
/// tokens are still by the key Identity holds, but an attestation has to be
/// by the head an initiator pins ([`EndpointIdentity::with_attesting_key`]).
#[derive(Clone)]
pub struct EndpointIdentity {
    endpoint_id: String,
    key: EndpointSigningKey,
    attesting: Option<EndpointSigningKey>,
}

impl std::fmt::Debug for EndpointIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointIdentity")
            .field("endpoint_id", &self.endpoint_id)
            .field("key", &self.key)
            .field("attesting", &self.attesting)
            .finish()
    }
}

impl EndpointIdentity {
    /// A new Endpoint, named by its first key (seq 0), EC or ML-DSA.
    ///
    /// **Only for a key that has never been replaced.** This is the one place
    /// a name comes from a key; an Endpoint that already has a name reads it
    /// back with [`EndpointIdentity::new`].
    pub fn first(key: impl Into<EndpointSigningKey>) -> Self {
        let key = key.into();
        Self {
            endpoint_id: key.derive_endpoint_id(),
            key,
            attesting: None,
        }
    }

    /// A new Endpoint with a freshly generated EC P-256 key.
    pub fn generate() -> Self {
        Self::first(EndpointKey::generate())
    }

    /// A new Endpoint with a freshly generated key of the algorithm `alg`
    /// ([`EndpointSigningKey::generate`]).
    pub fn generate_with(alg: KeyAlg) -> Result<Self, EndpointError> {
        EndpointSigningKey::generate(alg).map(Self::first)
    }

    /// An Endpoint whose name was stored: `endpoint_id`, signed for by `key`.
    ///
    /// The name must be one in full. **Whether `key` may sign for it is not
    /// checked here**: a key that is not the first one is tied to the name by
    /// the key history, which this type does not hold.
    pub fn new(
        endpoint_id: impl Into<String>,
        key: impl Into<EndpointSigningKey>,
    ) -> Result<Self, EndpointError> {
        let endpoint_id = endpoint_id.into();
        if !is_full_endpoint_id(&endpoint_id) {
            return Err(EndpointError::NotAnEndpointId(endpoint_id));
        }
        Ok(Self {
            endpoint_id,
            key: key.into(),
            attesting: None,
        })
    }

    /// The same Endpoint, with attestations signed by `key` rather than by
    /// the key that signs PoP: the head of the key history the Proxy serves,
    /// while Identity still holds the key before it (a rotation's steps 4 to
    /// 5, `docs/pqc_key_continuity_plan.md` P6).
    pub fn with_attesting_key(mut self, key: impl Into<EndpointSigningKey>) -> Self {
        self.attesting = Some(key.into());
        self
    }

    /// The key attestations are signed with: the one set by
    /// [`EndpointIdentity::with_attesting_key`], or else the current key.
    pub fn attesting_key(&self) -> &EndpointSigningKey {
        self.attesting.as_ref().unwrap_or(&self.key)
    }

    /// The Endpoint's ID, as stored.
    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    /// The key that currently signs for the Endpoint: PoP and tokens.
    pub fn key(&self) -> &EndpointSigningKey {
        &self.key
    }

    /// The current key's algorithm.
    pub fn alg(&self) -> KeyAlg {
        self.key.alg()
    }

    /// The current key's RFC 7638 thumbprint, base64url.
    pub fn jkt(&self) -> String {
        self.key.jkt()
    }

    /// Whether the key is the one the name was derived from (seq 0): EC, or
    /// ML-DSA for an Endpoint registered with it. A key rotated to never is.
    pub fn is_first_key(&self) -> bool {
        self.key.derive_endpoint_id() == self.endpoint_id
    }

    /// The current key's public JWK. See [`EndpointSigningKey::public_jwk`].
    pub fn public_jwk(&self) -> Value {
        self.key.public_jwk()
    }

    /// Sign `message` with the current key. See
    /// [`EndpointSigningKey::sign_b64url`].
    pub fn sign_b64url(&self, message: &[u8]) -> String {
        self.key.sign_b64url(message)
    }
}

/// The current key: what PoP and token requests are signed with.
impl EndpointSigner for EndpointIdentity {
    fn alg(&self) -> KeyAlg {
        EndpointIdentity::alg(self)
    }

    fn public_jwk(&self) -> Value {
        EndpointIdentity::public_jwk(self)
    }

    fn jkt(&self) -> String {
        EndpointIdentity::jkt(self)
    }

    fn sign_b64url(&self, message: &[u8]) -> String {
        EndpointIdentity::sign_b64url(self, message)
    }
}

/// Whether `id` is an Endpoint ID in full: `ep:` and 64 lowercase hex digits.
///
/// **What [`EndpointKey::derive_endpoint_id`] produces, and the only form anything is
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
/// The counterpart to [`EndpointSigner::sign_b64url`], by the JWK's key type:
///
/// - `EC`: base64url of an ASN.1 DER ECDSA P-256 signature
///   ([`EndpointKey::sign_b64url`]).
/// - `AKP` with `alg` `ML-DSA-65` or `ML-DSA-87`: base64url of a pure ML-DSA
///   signature with an empty context (Identity spec §4.4.3; [`crate::ml_dsa`]).
///
/// Anything it cannot parse is `false` — a signature that cannot be read is
/// not one that verified — and so is any other key type.
pub fn verify_b64url(jwk: &Value, message: &[u8], signature_b64: &str) -> bool {
    match jwk.get("kty").and_then(Value::as_str) {
        Some("EC") => verify_es256(jwk, message, signature_b64),
        Some("AKP") => crate::ml_dsa::verify_b64url(jwk, message, signature_b64),
        _ => false,
    }
}

fn verify_es256(jwk: &Value, message: &[u8], signature_b64: &str) -> bool {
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

/// Why a JWK has no thumbprint.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ThumbprintError {
    /// `kty` is absent, not a string, or not one this side knows.
    #[error("JWK key type {0:?} is not one with a known thumbprint (EC, AKP)")]
    UnknownKty(Option<String>),
    /// A member the thumbprint covers is absent or not a string.
    #[error("JWK of key type {kty} lacks the string member {member:?}")]
    MissingMember {
        /// The key type whose required members were checked.
        kty: &'static str,
        /// The member that was missing.
        member: &'static str,
    },
}

/// Compute the RFC 7638 JWK thumbprint (SHA-256) of a public JWK.
///
/// The required members, in lexicographic order and whitespace-free:
///
/// | `kty` | members | |
/// | --- | --- | --- |
/// | `EC` | `crv`, `kty`, `x`, `y` | RFC 7638 §3.2 |
/// | `AKP` | `alg`, `kty`, `pub` | RFC 9964 (ML-DSA) |
///
/// **Anything else is an error, and so is a missing member.** Building the
/// string from empty members would give every malformed key the same
/// thumbprint — one that names an Endpoint.
pub fn jwk_thumbprint(jwk: &Value) -> Result<[u8; 32], ThumbprintError> {
    let kty = jwk.get("kty").and_then(Value::as_str);
    let (kty, members): (&'static str, &[&'static str]) = match kty {
        Some("EC") => ("EC", &["crv", "kty", "x", "y"]),
        Some("AKP") => ("AKP", &["alg", "kty", "pub"]),
        other => return Err(ThumbprintError::UnknownKty(other.map(str::to_owned))),
    };
    let mut canonical = String::from("{");
    for (i, member) in members.iter().enumerate() {
        let value = jwk
            .get(*member)
            .and_then(Value::as_str)
            .ok_or(ThumbprintError::MissingMember { kty, member })?;
        if i > 0 {
            canonical.push(',');
        }
        canonical.push_str(&json_string(member));
        canonical.push(':');
        canonical.push_str(&json_string(value));
    }
    canonical.push('}');
    Ok(Sha256::digest(canonical.as_bytes()).into())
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

    /// Both kinds of key file read back as the key written, told apart by
    /// their text; anything else is refused rather than guessed at.
    #[test]
    fn a_key_file_reads_back_whichever_its_kind() {
        for key in [
            EndpointSigningKey::from(EndpointKey::generate()),
            EndpointSigningKey::from(crate::ml_dsa::MlDsaKey::generate()),
        ] {
            let text = key.to_key_file().unwrap();
            let back = EndpointSigningKey::from_key_file(&text).unwrap();
            assert_eq!((back.alg(), back.jkt()), (key.alg(), key.jkt()));
            assert!(verify_b64url(
                &key.public_jwk(),
                b"m",
                &back.sign_b64url(b"m")
            ));
        }
        assert!(EndpointSigningKey::from_key_file(r#"{"alg":"ML-DSA-44","seed":"AAAA"}"#).is_err());
        let neither = EndpointSigningKey::from_key_file("broken-key")
            .unwrap_err()
            .to_string();
        assert!(
            neither.contains("neither a PEM key nor an ML-DSA-65 key file"),
            "{neither}"
        );
        assert!(!neither.contains("seed"), "{neither}");
    }

    /// An attesting key set apart signs attestations only; PoP stays with
    /// the key Identity holds. Without one, both are the same key.
    #[test]
    fn the_attesting_key_is_apart_from_the_pop_key() {
        let endpoint = EndpointIdentity::generate();
        assert_eq!(endpoint.attesting_key().jkt(), endpoint.jkt());
        let head = crate::ml_dsa::MlDsaKey::generate();
        let rotating = endpoint.clone().with_attesting_key(head.clone());
        assert_eq!(rotating.jkt(), endpoint.jkt());
        assert_eq!(rotating.attesting_key().jkt(), EndpointSigner::jkt(&head));
        assert!(rotating.is_first_key(), "the PoP key is still the first");
    }

    #[test]
    fn endpoint_id_is_prefixed_hex_and_stable() {
        let key = EndpointKey::generate();
        let id = key.derive_endpoint_id();
        assert!(id.starts_with("ep:"));
        assert_eq!(id.len(), ENDPOINT_ID_PREFIX.len() + 64);
        assert!(
            id[3..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(key.derive_endpoint_id(), id); // deterministic
    }

    /// Only the form this side derives counts as full. A prefix, one digit
    /// too many, uppercase (Identity refuses it), or no `ep:` is not.
    #[test]
    fn only_the_derived_form_is_a_full_endpoint_id() {
        let id = EndpointKey::generate().derive_endpoint_id();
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
            key.derive_endpoint_id(),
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
        assert_eq!(loaded.derive_endpoint_id(), key.derive_endpoint_id());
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

    /// A JWK the thumbprint does not cover is an error, not the thumbprint of
    /// empty strings: before, every one of these hashed to the same value.
    #[test]
    fn a_jwk_without_its_members_has_no_thumbprint() {
        let jwk = EndpointKey::generate().public_jwk();
        for member in ["crv", "kty", "x", "y"] {
            let mut broken = jwk.clone();
            broken.as_object_mut().unwrap().remove(member);
            assert!(jwk_thumbprint(&broken).is_err(), "{member}");
            assert!(endpoint_id_from_jwk(&broken).is_err(), "{member}");
        }
        let mut number = jwk.clone();
        number["x"] = serde_json::json!(1);
        assert_eq!(
            jwk_thumbprint(&number),
            Err(ThumbprintError::MissingMember {
                kty: "EC",
                member: "x"
            })
        );
        assert_eq!(
            jwk_thumbprint(&serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AA"})),
            Err(ThumbprintError::UnknownKty(Some("OKP".to_owned())))
        );
        assert_eq!(
            jwk_thumbprint(&serde_json::json!({"alg": "ML-DSA-65", "kty": "AKP"})),
            Err(ThumbprintError::MissingMember {
                kty: "AKP",
                member: "pub"
            })
        );
    }

    /// Extra members do not move a thumbprint (RFC 7638 §3.3), for either type.
    #[test]
    fn a_thumbprint_covers_only_the_required_members() {
        let jwk = EndpointKey::generate().public_jwk();
        let mut extra = jwk.clone();
        extra["alg"] = serde_json::json!("ES256");
        extra["kid"] = serde_json::json!("k");
        assert_eq!(jwk_thumbprint(&jwk), jwk_thumbprint(&extra));

        let akp = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": "AAAA"});
        let mut extra = akp.clone();
        extra["priv"] = serde_json::json!("secret");
        assert_eq!(jwk_thumbprint(&akp), jwk_thumbprint(&extra));
        assert_eq!(
            jwk_thumbprint(&akp).unwrap(),
            <[u8; 32]>::from(Sha256::digest(
                br#"{"alg":"ML-DSA-65","kty":"AKP","pub":"AAAA"}"#
            ))
        );
    }

    #[test]
    fn jkt_is_the_thumbprint_in_base64url() {
        let key = EndpointKey::generate();
        assert_eq!(key.alg(), KeyAlg::Es256);
        assert_eq!(key.alg().as_str(), "ES256");
        let jkt = URL_SAFE_NO_PAD.decode(key.jkt()).unwrap();
        assert_eq!(jkt, jwk_thumbprint(&key.public_jwk()).unwrap());
    }

    /// An Endpoint can be made with an ML-DSA-65 first key (Identity spec
    /// §4.5, stage 1): it is named by that key's AKP thumbprint, and it is
    /// the first key. The same key under another Endpoint's name is a key
    /// rotated to. ML-DSA-87 is verified, and not made.
    #[test]
    fn an_ml_dsa_key_can_be_the_first() {
        let made = EndpointIdentity::generate_with(KeyAlg::MlDsa65).unwrap();
        assert_eq!(made.alg(), KeyAlg::MlDsa65);
        assert_eq!(
            made.endpoint_id(),
            endpoint_id_from_jwk(&made.public_jwk()).unwrap()
        );
        assert_eq!(made.endpoint_id(), made.key().derive_endpoint_id());
        assert!(made.is_first_key());

        let other = EndpointKey::generate().derive_endpoint_id();
        let rotated = EndpointIdentity::new(other, made.key().clone()).unwrap();
        assert!(!rotated.is_first_key());

        assert_eq!(
            EndpointIdentity::generate_with(KeyAlg::Es256)
                .unwrap()
                .alg(),
            KeyAlg::Es256
        );
        assert!(EndpointIdentity::generate_with(KeyAlg::MlDsa87).is_err());
    }

    /// `--key-alg` and the like name an algorithm as JOSE does, in either
    /// case.
    #[test]
    fn key_algorithms_parse_by_their_jose_names() {
        assert_eq!("ES256".parse(), Ok(KeyAlg::Es256));
        assert_eq!("es256".parse(), Ok(KeyAlg::Es256));
        assert_eq!("ml-dsa-65".parse(), Ok(KeyAlg::MlDsa65));
        assert_eq!("ML-DSA-87".parse(), Ok(KeyAlg::MlDsa87));
        assert!("Ed25519".parse::<KeyAlg>().is_err());
        for alg in [KeyAlg::Es256, KeyAlg::MlDsa65, KeyAlg::MlDsa87] {
            assert_eq!(alg.as_str().parse(), Ok(alg));
        }
    }

    /// The first key names the Endpoint; a stored name is taken as given, so
    /// long as it is a name in full.
    #[test]
    fn an_identity_keeps_the_name_it_was_given() {
        let key = EndpointKey::generate();
        let first = EndpointIdentity::first(key.clone());
        assert_eq!(first.endpoint_id(), key.derive_endpoint_id());
        assert!(first.is_first_key());

        let other = EndpointKey::generate().derive_endpoint_id();
        let rotated = EndpointIdentity::new(other.clone(), key.clone()).unwrap();
        assert_eq!(rotated.endpoint_id(), other);
        assert!(!rotated.is_first_key());

        let truncated = other[..10].to_owned();
        assert!(matches!(
            EndpointIdentity::new(truncated, key),
            Err(EndpointError::NotAnEndpointId(_))
        ));
    }
}
