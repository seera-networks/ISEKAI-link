//! Sealing an Endpoint's **next key** under a password (Proxy spec §8.6.6,
//! "次の鍵の保管"; `docs/pqc_key_continuity_plan.md` §5.4, D3).
//!
//! A rotation statement commits to the key that will sign the next one
//! (`next_digest`). That key is used only when the Endpoint rotates, so it does
//! not have to sit on the device in the clear the way the current key does:
//! it is kept encrypted under a password that is **never stored** — typed when
//! the key is sealed (seq 1, and each rotation) and when it is opened.
//!
//! # The format
//!
//! ```json
//! { "v": 1, "endpoint_id": "ep:<64 hex>", "seq": 1,
//!   "kdf": { "alg": "argon2id", "version": 19, "m_kib": 65536, "t": 3, "p": 1,
//!            "salt": "<b64url 16 B>" },
//!   "aead": "xchacha20poly1305", "nonce": "<b64url 24 B>",
//!   "ciphertext": "<b64url>" }
//! ```
//!
//! - **The associated data is fixed by the spec**, byte for byte:
//!   `isekai-endpoint-next-key-seal-v1` LF `<endpoint_id>` LF `<seq>`, where
//!   `seq` is the statement whose `next_digest` names this key (decimal, no
//!   leading zero). A file exported from one device is opened by another
//!   build, so the two must not read it differently. `endpoint_id` and `seq`
//!   in the file are copies to rebuild it from; changing either fails the AEAD.
//! - **The plaintext names its algorithm**: `{"alg":"ML-DSA-65","seed":"<b64url
//!   32 B>"}`, or `{"alg":"ES256","pkcs8":"<b64url DER>"}`. An ML-DSA seed is
//!   32 bytes whatever the parameter set, so a file without `alg` could not be
//!   opened unambiguously. A new history commits to ML-DSA-65
//!   ([`crate::ml_dsa`] says why); ES256 is still read, for a history issued
//!   before that.
//! - **Nothing about the next key is outside the ciphertext.** Not its public
//!   key, not its thumbprint: the commitment means nobody sees the key until it
//!   is used. Whoever opens the file checks it against `next_digest` itself.
//! - Argon2id's cost is recorded in the file, and chosen per device
//!   ([`KdfParams::calibrate`]): the file can be stolen and attacked offline,
//!   so the password and this cost are all that stand in the way.

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::endpoint::{EndpointKey, EndpointSigner, KeyAlg, is_full_endpoint_id};
use crate::key_log::seal_associated_data as associated_data;
use crate::ml_dsa::{ML_DSA_65, MlDsaKey};

/// A key that can be sealed as a next key.
#[derive(Debug)]
pub enum NextKey {
    /// ML-DSA-65: what a new history commits to.
    MlDsa65(MlDsaKey),
    /// ES256: what a history issued before ML-DSA committed to. **Identity
    /// never takes it as a rotation target** (Identity spec §4.4.6), so a
    /// history committed to one cannot rotate at Identity.
    Es256(EndpointKey),
}

impl NextKey {
    /// A fresh ML-DSA-65 key.
    pub fn generate() -> Self {
        NextKey::MlDsa65(MlDsaKey::generate())
    }

    /// The key's algorithm.
    pub fn alg(&self) -> KeyAlg {
        match self {
            NextKey::MlDsa65(_) => KeyAlg::MlDsa65,
            NextKey::Es256(key) => key.alg(),
        }
    }

    /// The public key as a JWK: what a statement's `next_digest` commits to.
    pub fn public_jwk(&self) -> serde_json::Value {
        match self {
            NextKey::MlDsa65(key) => key.public_jwk(),
            NextKey::Es256(key) => key.public_jwk(),
        }
    }
}

/// **Once opened, the next key is the key a rotation moves to**, and signs as
/// one: the statement that makes it the head, the declaration Identity takes
/// from it, and attestations after.
impl EndpointSigner for NextKey {
    fn alg(&self) -> KeyAlg {
        NextKey::alg(self)
    }

    fn public_jwk(&self) -> serde_json::Value {
        NextKey::public_jwk(self)
    }

    fn sign_b64url(&self, message: &[u8]) -> String {
        match self {
            NextKey::MlDsa65(key) => key.sign_b64url(message),
            NextKey::Es256(key) => key.sign_b64url(message),
        }
    }
}

/// The only format version.
const FORMAT_VERSION: u32 = 1;
/// The only AEAD.
const AEAD: &str = "xchacha20poly1305";
/// The only KDF, and its version (0x13).
const KDF: &str = "argon2id";
const KDF_VERSION: u32 = 19;

/// The least memory a seal may be made with, in KiB.
///
/// **A floor, not a target**: OWASP's minimum for Argon2id. A device too small
/// for it is too small to keep a key worth stealing offline, and a file made
/// with less would be cheap to attack wherever it ends up.
pub const MIN_M_KIB: u32 = 19 * 1024;
/// The most a file may ask for, so that opening one cannot be made to
/// exhaust memory: 1 GiB.
pub const MAX_M_KIB: u32 = 1024 * 1024;
/// The most passes a file may ask for, for the same reason.
pub const MAX_T: u32 = 64;

/// What sealing or opening failed on.
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// The password is wrong, or the file was changed — the AEAD cannot tell
    /// the two apart, and neither can this.
    #[error("the sealed key does not open: the password is wrong, or the file has been changed")]
    WrongPasswordOrDamaged,
    /// The file opens under another Endpoint or another step of its history.
    #[error("the sealed key is for {found}, not {expected}")]
    NotThisKey {
        /// What the caller wanted.
        expected: String,
        /// What the file says.
        found: String,
    },
    /// The file is not one this build reads.
    #[error("the sealed key is not in a form this build reads: {0}")]
    Unreadable(String),
    /// Sealing could not be done.
    #[error("could not seal the key: {0}")]
    Seal(String),
}

/// Argon2id's cost: memory in KiB, passes, lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory, in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// The cost to start calibrating from: 64 MiB, one pass, one lane.
    pub const START: Self = Self {
        m_kib: 64 * 1024,
        t: 1,
        p: 1,
    };

    /// A cost that takes about `target` on this device.
    ///
    /// Memory stays at [`Self::START`] (memory is what makes the attack
    /// expensive on other hardware too), and the passes are scaled from **one
    /// timed pass**: a pass costs about the same each time, so `target / one
    /// pass` is the count. Trying 1, 2, 3, … passes in turn would spend the
    /// sum of them -- several seconds to reach one -- before anybody is asked
    /// for a password. The time is the device's; the plan asks for about a
    /// second.
    pub fn calibrate(target: Duration) -> Self {
        let started = Instant::now();
        // A throwaway derivation: only its duration is wanted.
        let _ = derive(b"calibration", &[0u8; 16], Self::START);
        let one = started.elapsed().max(Duration::from_millis(1));
        let t = target
            .as_nanos()
            .div_ceil(one.as_nanos())
            .clamp(1, MAX_T as u128) as u32;
        Self { t, ..Self::START }
    }

    fn check(self) -> Result<Params, SealError> {
        if self.m_kib < MIN_M_KIB || self.m_kib > MAX_M_KIB || self.t == 0 || self.t > MAX_T {
            return Err(SealError::Unreadable(format!(
                "a key derivation cost outside what this build accepts ({} KiB, {} passes)",
                self.m_kib, self.t
            )));
        }
        Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|e| SealError::Unreadable(format!("key derivation cost: {e}")))
    }
}

/// A sealed next key: the file, as it is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedKey {
    /// Format version, 1.
    pub v: u32,
    /// The Endpoint whose next key this is.
    pub endpoint_id: String,
    /// The statement whose `next_digest` names this key.
    pub seq: u64,
    /// How the encryption key was derived from the password.
    pub kdf: Kdf,
    /// The AEAD: `xchacha20poly1305`.
    pub aead: String,
    /// The nonce, base64url.
    pub nonce: String,
    /// The encrypted key, base64url.
    pub ciphertext: String,
}

/// The KDF member of a [`SealedKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    /// `argon2id`.
    pub alg: String,
    /// 19.
    pub version: u32,
    /// Memory, in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    /// The salt, base64url.
    pub salt: String,
}

/// The plaintext: the key, naming its algorithm.
///
/// **Wiped when dropped**: `seed` and `pkcs8` are the private key, as text.
#[derive(Serialize, Deserialize)]
struct Plaintext {
    alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pkcs8: Option<String>,
}

impl Drop for Plaintext {
    fn drop(&mut self) {
        for secret in [&mut self.seed, &mut self.pkcs8].into_iter().flatten() {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

fn derive(
    password: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.check()?);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|e| SealError::Seal(format!("key derivation: {e}")))?;
    Ok(key)
}

/// Seal `key` as the next key committed to by statement `seq` of
/// `endpoint_id`'s history.
pub fn seal(
    key: &NextKey,
    endpoint_id: &str,
    seq: u64,
    password: &[u8],
    params: KdfParams,
) -> Result<SealedKey, SealError> {
    if !is_full_endpoint_id(endpoint_id) {
        return Err(SealError::Seal(format!(
            "{endpoint_id} is not an Endpoint ID in full"
        )));
    }
    if seq == 0 {
        return Err(SealError::Seal("no statement has seq 0".into()));
    }
    let plain = match key {
        NextKey::MlDsa65(key) => Plaintext {
            alg: ML_DSA_65.to_owned(),
            seed: Some(URL_SAFE_NO_PAD.encode(key.seed())),
            pkcs8: None,
        },
        NextKey::Es256(key) => {
            let der = key
                .to_pkcs8_der()
                .map_err(|e| SealError::Seal(e.to_string()))?;
            Plaintext {
                alg: KeyAlg::Es256.as_str().to_owned(),
                seed: None,
                pkcs8: Some(URL_SAFE_NO_PAD.encode(der.as_slice())),
            }
        }
    };
    // Room for the whole of it up front, so that growing the buffer leaves no
    // copy of the key behind in memory that is not wiped.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *plaintext, &plain).expect("the plaintext serializes");
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);
    let enc = derive(password, &salt, params)?;
    let cipher = XChaCha20Poly1305::new(enc.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &plaintext,
                aad: &associated_data(endpoint_id, seq),
            },
        )
        .map_err(|_| SealError::Seal("encryption failed".into()))?;
    Ok(SealedKey {
        v: FORMAT_VERSION,
        endpoint_id: endpoint_id.to_owned(),
        seq,
        kdf: Kdf {
            alg: KDF.to_owned(),
            version: KDF_VERSION,
            m_kib: params.m_kib,
            t: params.t,
            p: params.p,
            salt: URL_SAFE_NO_PAD.encode(salt),
        },
        aead: AEAD.to_owned(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

impl SealedKey {
    /// Open the key, checking that it is `endpoint_id`'s, for statement `seq`.
    ///
    /// The check on the two is the AEAD's: they are rebuilt into the
    /// associated data from what the caller expects, so a file for another
    /// Endpoint or another step fails to open even if its copies were edited
    /// to match. They are compared first only to say so plainly.
    pub fn open(&self, endpoint_id: &str, seq: u64, password: &[u8]) -> Result<NextKey, SealError> {
        if self.endpoint_id != endpoint_id || self.seq != seq {
            return Err(SealError::NotThisKey {
                expected: format!("{endpoint_id} seq {seq}"),
                found: format!("{} seq {}", self.endpoint_id, self.seq),
            });
        }
        if self.v != FORMAT_VERSION {
            return Err(SealError::Unreadable(format!("format version {}", self.v)));
        }
        if self.aead != AEAD || self.kdf.alg != KDF || self.kdf.version != KDF_VERSION {
            return Err(SealError::Unreadable(format!(
                "{} with {} v{}",
                self.aead, self.kdf.alg, self.kdf.version
            )));
        }
        let b64 = |what: &str, s: &str| {
            URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|e| SealError::Unreadable(format!("{what}: {e}")))
        };
        let salt = b64("salt", &self.kdf.salt)?;
        let nonce = b64("nonce", &self.nonce)?;
        let ciphertext = b64("ciphertext", &self.ciphertext)?;
        let nonce: [u8; 24] = nonce
            .try_into()
            .map_err(|_| SealError::Unreadable("a nonce of the wrong size".into()))?;
        if salt.len() < 8 {
            return Err(SealError::Unreadable("a salt of the wrong size".into()));
        }
        let params = KdfParams {
            m_kib: self.kdf.m_kib,
            t: self.kdf.t,
            p: self.kdf.p,
        };
        let enc = derive(password, &salt, params)?;
        let cipher = XChaCha20Poly1305::new(enc.as_ref().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &associated_data(endpoint_id, seq),
                    },
                )
                .map_err(|_| SealError::WrongPasswordOrDamaged)?,
        );
        let plain: Plaintext = serde_json::from_slice(&plaintext)
            .map_err(|e| SealError::Unreadable(format!("the opened key: {e}")))?;
        let unreadable =
            |e: &dyn std::fmt::Display| SealError::Unreadable(format!("the opened key: {e}"));
        match (
            plain.alg.as_str(),
            plain.seed.as_deref(),
            plain.pkcs8.as_deref(),
        ) {
            (ML_DSA_65, Some(seed), None) => {
                let seed = Zeroizing::new(b64("the opened key", seed)?);
                MlDsaKey::from_seed(&seed)
                    .map(NextKey::MlDsa65)
                    .map_err(|e| unreadable(&e))
            }
            ("ES256", None, Some(pkcs8)) => {
                let der = Zeroizing::new(b64("the opened key", pkcs8)?);
                EndpointKey::from_pkcs8_der(&der)
                    .map(NextKey::Es256)
                    .map_err(|e| unreadable(&e))
            }
            (alg, _, _) => Err(SealError::Unreadable(format!(
                "a key of type {alg}, which this build cannot use"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The least a test can derive with, so the suite stays quick.
    const CHEAP: KdfParams = KdfParams {
        m_kib: MIN_M_KIB,
        t: 1,
        p: 1,
    };

    fn id() -> String {
        format!("ep:{}", "0123456789abcdef".repeat(4))
    }

    #[test]
    fn a_sealed_key_opens_with_its_password_only() {
        let key = NextKey::generate();
        assert_eq!(key.alg().as_str(), "ML-DSA-65");
        let sealed = seal(&key, &id(), 1, b"correct horse", CHEAP).unwrap();
        let opened = sealed.open(&id(), 1, b"correct horse").unwrap();
        assert!(matches!(opened, NextKey::MlDsa65(_)));
        assert_eq!(opened.public_jwk(), key.public_jwk());
        assert!(matches!(
            sealed.open(&id(), 1, b"wrong"),
            Err(SealError::WrongPasswordOrDamaged)
        ));
    }

    /// A history issued before ML-DSA sealed an ES256 key, and it still opens.
    #[test]
    fn an_es256_next_key_still_opens() {
        let key = NextKey::Es256(EndpointKey::generate());
        let sealed = seal(&key, &id(), 1, b"pw", CHEAP).unwrap();
        let opened = sealed.open(&id(), 1, b"pw").unwrap();
        assert_eq!(opened.alg().as_str(), "ES256");
        assert_eq!(opened.public_jwk(), key.public_jwk());
    }

    /// The file says nothing about the key: no public part, no thumbprint.
    #[test]
    fn the_file_shows_nothing_of_the_key() {
        let key = NextKey::generate();
        let sealed = seal(&key, &id(), 1, b"pw", CHEAP).unwrap();
        let text = serde_json::to_string(&sealed).unwrap();
        let jwk = key.public_jwk();
        let thumbprint = URL_SAFE_NO_PAD.encode(crate::endpoint::jwk_thumbprint(&jwk).unwrap());
        let NextKey::MlDsa65(ml) = &key else {
            unreachable!()
        };
        // Any 16 characters of the public key, and the seed.
        for part in [
            &jwk["pub"].as_str().unwrap()[100..116],
            &thumbprint,
            &URL_SAFE_NO_PAD.encode(ml.seed()),
            "ML-DSA",
        ] {
            assert!(!text.contains(part), "{text}");
        }
    }

    /// Another Endpoint or another step: refused by name, and by the AEAD
    /// when the file's copies are edited to match.
    #[test]
    fn a_file_for_another_endpoint_or_step_does_not_open() {
        let key = NextKey::generate();
        let sealed = seal(&key, &id(), 1, b"pw", CHEAP).unwrap();
        let other = format!("ep:{}", "f".repeat(64));
        assert!(matches!(
            sealed.open(&other, 1, b"pw"),
            Err(SealError::NotThisKey { .. })
        ));
        assert!(matches!(
            sealed.open(&id(), 2, b"pw"),
            Err(SealError::NotThisKey { .. })
        ));

        let mut moved = sealed.clone();
        moved.endpoint_id = other.clone();
        assert!(matches!(
            moved.open(&other, 1, b"pw"),
            Err(SealError::WrongPasswordOrDamaged)
        ));
        let mut renumbered = sealed.clone();
        renumbered.seq = 2;
        assert!(matches!(
            renumbered.open(&id(), 2, b"pw"),
            Err(SealError::WrongPasswordOrDamaged)
        ));
    }

    /// A cost the file asks for is bounded both ways before anything runs.
    #[test]
    fn a_cost_out_of_bounds_is_refused() {
        let key = NextKey::generate();
        let mut sealed = seal(&key, &id(), 1, b"pw", CHEAP).unwrap();
        sealed.kdf.m_kib = MAX_M_KIB + 1;
        assert!(matches!(
            sealed.open(&id(), 1, b"pw"),
            Err(SealError::Unreadable(_))
        ));
        sealed.kdf.m_kib = 1024;
        assert!(matches!(
            sealed.open(&id(), 1, b"pw"),
            Err(SealError::Unreadable(_))
        ));
        assert!(
            seal(
                &key,
                &id(),
                1,
                b"pw",
                KdfParams {
                    m_kib: 1024,
                    ..CHEAP
                }
            )
            .is_err()
        );
    }

    /// One timed pass, scaled: never zero passes, never past the bound.
    #[test]
    fn calibration_scales_one_pass() {
        let quick = KdfParams::calibrate(Duration::ZERO);
        assert_eq!(
            quick,
            KdfParams {
                t: 1,
                ..KdfParams::START
            }
        );
        let slow = KdfParams::calibrate(Duration::from_secs(3600));
        assert_eq!(slow.t, MAX_T);
        assert_eq!(slow.m_kib, KdfParams::START.m_kib);
    }

    #[test]
    fn the_associated_data_is_the_specs() {
        assert_eq!(
            associated_data(&id(), 12),
            format!("isekai-endpoint-next-key-seal-v1\n{}\n12", id()).into_bytes()
        );
    }

    #[test]
    fn sealing_needs_a_full_id_and_a_real_step() {
        let key = NextKey::generate();
        assert!(seal(&key, "ep:0123", 1, b"pw", CHEAP).is_err());
        assert!(seal(&key, &id(), 0, b"pw", CHEAP).is_err());
    }
}
