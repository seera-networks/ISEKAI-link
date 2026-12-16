//! The byte strings of key continuity (Proxy spec §8.6.6, #470): what a
//! rotation statement signs, what `next_digest` hashes, and what a sealed next
//! key is bound to.
//!
//! **And what an initiator does with a history** (P2 of
//! `docs/pqc_key_continuity_plan.md`): [`KeyHistory`] verifies statements from
//! the root, applies them to what it already holds, and says which key the
//! peer's attestation has to be by. Sealing a key and making the rotation come
//! later (P4).
//!
//! The encodings came first because every party has to produce the same
//! bytes: the Endpoint that signs, the Proxy and Identity that carry and
//! check, and every initiator that verifies. A difference anywhere reads, at
//! the initiator, as a forged or forked history.
//! `tests/vectors/key_continuity_v1.json` pins them, computed independently of
//! this code, for the Proxy to check against too.
//!
//! **No carrier is trusted.** The root is the Endpoint ID's own derivation and
//! every step is a signature and a hash, so whoever hands a history over can
//! hide statements or hand over old ones, and cannot forge one. The rules are
//! the Proxy's (its `key_log.rs`), so that it never serves what an initiator
//! must refuse.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::endpoint::{EndpointSigner, endpoint_id_from_jwk, jwk_thumbprint, verify_b64url};

/// First line of the text a rotation statement signs.
///
/// PoP, the certificate attestation and this may all be signed by the same
/// key, so each starts with its own line.
pub const ROTATION_CONTEXT: &str = "isekai-endpoint-key-rotation-v1";

/// Prefix hashed in front of the next key's thumbprint.
///
/// Without it, `SHA-256(thumbprint)` *is* the Endpoint ID derivation: the
/// commitment would publish the ID the next key would carry.
pub const NEXT_KEY_CONTEXT: &[u8] = b"isekai-endpoint-next-key-v1\n";

/// First line of the associated data a sealed next key is encrypted under.
pub const SEAL_CONTEXT: &str = "isekai-endpoint-next-key-seal-v1";

/// The text a rotation statement signs: six lines, **no trailing newline**.
///
/// ```text
/// isekai-endpoint-key-rotation-v1
/// <endpoint_id>    full form, ep: and 64 hex
/// <seq>            decimal, no leading zeros
/// <prev_jkt>       thumbprint of the previous head key, base64url
/// <new_jkt>        recomputed from new_jwk, never taken from the sender
/// <next_digest>
/// ```
///
/// One function for both sides, so that signing and verifying cannot drift
/// apart — the rule [`crate::attestation`] follows for its own text.
pub fn signing_input(
    endpoint_id: &str,
    seq: u64,
    prev_jkt: &str,
    new_jkt: &str,
    next_digest: &str,
) -> String {
    format!("{ROTATION_CONTEXT}\n{endpoint_id}\n{seq}\n{prev_jkt}\n{new_jkt}\n{next_digest}")
}

/// `next_digest` for a key, from its RFC 7638 thumbprint (the 32 raw bytes):
/// `base64url(SHA-256("isekai-endpoint-next-key-v1\n" || thumbprint))`.
pub fn next_digest(thumbprint: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(NEXT_KEY_CONTEXT);
    hasher.update(thumbprint);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// The associated data a next key is sealed under: three lines, no trailing
/// newline.
///
/// `seq` is the statement whose `next_digest` commits to the sealed key. The
/// bytes are fixed because a sealed file is exported and opened by other
/// builds; any difference makes it unopenable rather than wrong.
pub fn seal_associated_data(endpoint_id: &str, seq: u64) -> Vec<u8> {
    format!("{SEAL_CONTEXT}\n{endpoint_id}\n{seq}").into_bytes()
}

/// How many statements one Endpoint's history may hold.
///
/// The Proxy's cap, and none is ever dropped: a newly paired initiator walks
/// from the root to the head. An Endpoint that reaches it re-pairs.
pub const MAX_STATEMENTS: usize = 32;

/// One rotation statement, as the Proxy serves it in `video_key_log`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Statement {
    /// 1, 2, 3, … Seq 0 is the first key, which the Endpoint ID commits to and
    /// which needs no statement.
    pub seq: u64,
    /// The origin key. **At seq 1 only**, where it holds the authority; a
    /// later statement carrying one is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_jwk: Option<Value>,
    /// The key this statement makes the head.
    pub new_jwk: Value,
    /// The pre-commitment to the key after `new_jwk` ([`next_digest`]).
    pub next_digest: String,
    /// The origin key's signature. **At seq 1 only.**
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_signature: Option<String>,
    /// The new key's signature: proof that whoever published this holds it.
    pub new_signature: String,
}

impl Statement {
    /// Sign the statement that makes `new` the head at `seq`, committing to
    /// the key whose thumbprint is `next`.
    ///
    /// `origin` is the seq 0 key, and is required exactly when `seq` is 1:
    /// there nothing has been pre-committed, and the authority is the key the
    /// Endpoint ID derives from. After that only the pre-committed key may
    /// rotate, and the previous head signs nothing. `new` may be `origin`
    /// itself — the seq 1 that establishes a pre-commitment without replacing
    /// the key.
    ///
    /// `head_jkt` is the thumbprint of the key being replaced: the origin's at
    /// seq 1, the previous statement's `new_jwk` after that.
    ///
    /// `origin` and `new` are any [`EndpointSigner`]: the origin is EC, or
    /// ML-DSA for an Endpoint registered with it; `new` is the origin at
    /// seq 1, and the ML-DSA key a rotation opened after that.
    pub fn sign(
        endpoint_id: &str,
        seq: u64,
        head_jkt: &str,
        origin: Option<&dyn EndpointSigner>,
        new: &impl EndpointSigner,
        next: &[u8; 32],
    ) -> Self {
        assert_eq!(
            origin.is_some(),
            seq == 1,
            "the origin key signs seq 1 and nothing else"
        );
        let next_digest = next_digest(next);
        let text = signing_input(endpoint_id, seq, head_jkt, &new.jkt(), &next_digest);
        Self {
            seq,
            prev_jwk: origin.map(|key| key.public_jwk()),
            new_jwk: new.public_jwk(),
            next_digest,
            prev_signature: origin.map(|key| key.sign_b64url(text.as_bytes())),
            new_signature: new.sign_b64url(text.as_bytes()),
        }
    }

    /// What an initiator keeps for each statement it accepted, to tell a
    /// later different one at the same `seq`: SHA-256, base64url, of
    ///
    /// ```text
    /// isekai-endpoint-key-rotation-digest-v1
    /// <seq>
    /// <prev_jkt>       seq 1 only (of prev_jwk); empty after that
    /// <new_jkt>
    /// <next_digest>
    /// ```
    ///
    /// **Only what the signatures commit to**, not the statement as sent. A
    /// carrier can add a member to a JWK (a thumbprint ignores it) or replace
    /// an ECDSA signature by its other valid form without breaking anything
    /// that verifies; hashing the JSON would read either as a fork, which
    /// tells the user to re-pair with a peer that did nothing. After seq 1 the
    /// previous key is fixed by the chain, so it is left out and the digest
    /// needs no history to compute.
    ///
    /// `None` for a key whose thumbprint cannot be taken; such a statement
    /// never verifies either.
    pub fn digest(&self) -> Option<String> {
        let jkt = |jwk: &Value| jwk_thumbprint(jwk).ok().map(|t| URL_SAFE_NO_PAD.encode(t));
        let prev_jkt = match (self.seq, &self.prev_jwk) {
            (1, Some(origin)) => jkt(origin)?,
            _ => String::new(),
        };
        let text = format!(
            "{DIGEST_CONTEXT}\n{}\n{prev_jkt}\n{}\n{}",
            self.seq,
            jkt(&self.new_jwk)?,
            self.next_digest
        );
        Some(URL_SAFE_NO_PAD.encode(Sha256::digest(text.as_bytes())))
    }
}

/// First line of what [`Statement::digest`] hashes.
const DIGEST_CONTEXT: &str = "isekai-endpoint-key-rotation-digest-v1";

/// The key a history ends in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// 0 until a statement has been accepted.
    pub seq: u64,
    /// The head key. `None` at seq 0: what is known then is the Endpoint ID,
    /// which commits to a key without naming it.
    pub jwk: Option<Value>,
    /// What the head committed to as the next key. `None` at seq 0.
    pub next_digest: Option<String>,
}

/// Why a history was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyLogError {
    /// A statement does not verify, or does not extend the history.
    #[error("the key history is invalid at seq {seq}: {why}")]
    Invalid {
        /// The statement that failed.
        seq: u64,
        /// What was wrong with it.
        why: String,
    },
    /// A different statement at a `seq` already accepted: the peer's key has
    /// forked, and only re-pairing settles which branch is the peer's.
    #[error(
        "the peer's key history forks at seq {0}: two different statements for one step. \
         Re-pair to continue"
    )]
    Fork(u64),
    /// The carrier's history is not a list of statements this build can read.
    #[error("the key history cannot be read: {0}")]
    Unreadable(String),
    /// More than [`MAX_STATEMENTS`].
    #[error("the key history is longer than {MAX_STATEMENTS} statements")]
    TooLong,
}

/// What an initiator knows of one peer's keys: its Endpoint ID, the head, and
/// the digest of every statement accepted on the way.
///
/// **The digests are what catches a fork.** The head alone has nothing to
/// compare a different statement at an earlier `seq` with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHistory {
    endpoint_id: String,
    head: Head,
    digests: Vec<String>,
}

impl KeyHistory {
    /// A peer known only by its Endpoint ID: head seq 0.
    ///
    /// The ID is the one paired with, and goes into the signed text of every
    /// statement; one that is not in full never matches a signed one.
    pub fn new(endpoint_id: impl Into<String>) -> Self {
        Self {
            endpoint_id: endpoint_id.into(),
            head: Head {
                seq: 0,
                jwk: None,
                next_digest: None,
            },
            digests: Vec::new(),
        }
    }

    /// A history kept from an earlier connection: its head and the digest of
    /// each statement accepted on the way ([`KeyHistory::digests`]).
    ///
    /// **Taken as verified**, since it was when it was kept. What is checked is
    /// only that the parts fit together — one digest per step, a key exactly
    /// when past seq 0 — so that a damaged file reads as an error rather than
    /// as a shorter history, which would put the pin back on an older key.
    pub fn resume(
        endpoint_id: impl Into<String>,
        head: Head,
        digests: Vec<String>,
    ) -> Result<Self, KeyLogError> {
        let fits = digests.len() as u64 == head.seq
            && head.seq as usize <= MAX_STATEMENTS
            && head.jwk.is_some() == (head.seq > 0)
            && head.next_digest.is_some() == (head.seq > 0);
        if !fits {
            return Err(KeyLogError::Unreadable(format!(
                "a kept key history does not hold together (head seq {}, {} digests)",
                head.seq,
                digests.len()
            )));
        }
        Ok(Self {
            endpoint_id: endpoint_id.into(),
            head,
            digests,
        })
    }

    /// The peer's Endpoint ID.
    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    /// The key the history ends in.
    pub fn head(&self) -> &Head {
        &self.head
    }

    /// The digest of each accepted statement, seq 1 first ([`Statement::digest`]).
    pub fn digests(&self) -> &[String] {
        &self.digests
    }

    /// Apply `statements` — a history from any carrier — to what is held.
    ///
    /// - One at a `seq` already accepted must be the same statement. A
    ///   different one is a [`KeyLogError::Fork`] if it verifies as another
    ///   branch — on the steps before it, which `statements` must carry — and
    ///   [`KeyLogError::Invalid`] if not.
    /// - The rest must continue from the head, one `seq` at a time, and each
    ///   is verified (the rules on [`Statement`]). **One failure refuses the
    ///   whole history**, and nothing is applied.
    /// - A history shorter than what is held is not an error: a carrier handed
    ///   over an old one, and the head is the initiator's own.
    ///
    /// Returns the new state; `self` is left as it was, so that a caller
    /// persists only what verified.
    pub fn apply(&self, statements: &[Statement]) -> Result<Self, KeyLogError> {
        let mut sorted: Vec<&Statement> = statements.iter().collect();
        sorted.sort_by_key(|s| s.seq);
        let mut next = self.clone();
        for s in sorted {
            if s.seq == 0 {
                return Err(invalid(0, "seq starts at 1"));
            }
            if s.seq <= next.head.seq {
                let held = &next.digests[(s.seq - 1) as usize];
                if Some(held) != s.digest().as_ref() {
                    return Err(next.fork_or_invalid(statements, s));
                }
                continue;
            }
            if s.seq != next.head.seq + 1 {
                return Err(invalid(
                    s.seq,
                    &format!("does not follow the head (seq {})", next.head.seq),
                ));
            }
            if next.digests.len() >= MAX_STATEMENTS {
                return Err(KeyLogError::TooLong);
            }
            next.extend(s)?;
        }
        Ok(next)
    }

    /// `s` differs from the statement held for its step: a
    /// [`KeyLogError::Fork`] **only if `s` verifies as another branch** — on
    /// the held steps before it, found among `statements`, from the origin.
    ///
    /// A fork is kept by callers until the peer is paired again, so one that
    /// nobody signed must not count as one: anything at all can be sent for a
    /// held step, and digests are compared before any signature is checked.
    /// Only the peer's own keys can sign another branch. Without the steps
    /// before it there is nothing to verify `s` on, and it is refused as
    /// invalid.
    fn fork_or_invalid(&self, statements: &[Statement], s: &Statement) -> KeyLogError {
        let mut branch: Vec<Statement> = Vec::new();
        for (i, held) in self.digests[..(s.seq - 1) as usize].iter().enumerate() {
            let seq = i as u64 + 1;
            match statements
                .iter()
                .find(|t| t.seq == seq && t.digest().as_ref() == Some(held))
            {
                Some(t) => branch.push(t.clone()),
                None => {
                    return invalid(
                        s.seq,
                        &format!(
                            "differs from the statement held for this step, and the history \
                             does not carry the held step {seq} to verify it on"
                        ),
                    );
                }
            }
        }
        branch.push(s.clone());
        match KeyHistory::new(self.endpoint_id.as_str()).apply(&branch) {
            Ok(_) => KeyLogError::Fork(s.seq),
            Err(e) => invalid(
                s.seq,
                &format!(
                    "differs from the statement held for this step, and does not verify ({e})"
                ),
            ),
        }
    }

    /// Verify `s` as the statement after the head, and make it the head.
    fn extend(&mut self, s: &Statement) -> Result<(), KeyLogError> {
        let seq = s.seq;
        if carries_private_key(&s.new_jwk) || s.prev_jwk.as_ref().is_some_and(carries_private_key) {
            return Err(invalid(seq, "a jwk carries a private key"));
        }
        if URL_SAFE_NO_PAD.decode(&s.next_digest).map(|b| b.len()).ok() != Some(32) {
            return Err(invalid(seq, "next_digest is not a base64url SHA-256"));
        }
        let new_thumbprint = thumbprint_of(seq, &s.new_jwk)?;
        verifiable(seq, &s.new_jwk)?;
        let new_jkt = URL_SAFE_NO_PAD.encode(new_thumbprint);
        let own_digest = next_digest(&new_thumbprint);
        // Committing to its own key would leave the next rotation's authority
        // with the current key, which is what pre-commitment removes.
        if s.next_digest == own_digest {
            return Err(invalid(seq, "next_digest commits to new_jwk itself"));
        }

        let prev_jkt = match &self.head.next_digest {
            None => {
                // Seq 1: the authority is the origin key, which the Endpoint
                // ID is the commitment to.
                let (Some(origin), Some(prev_signature)) = (&s.prev_jwk, &s.prev_signature) else {
                    return Err(invalid(
                        seq,
                        "prev_jwk and prev_signature are required at seq 1",
                    ));
                };
                let derived = endpoint_id_from_jwk(origin)
                    .map_err(|e| invalid(seq, &format!("unusable prev_jwk: {e}")))?;
                if derived != self.endpoint_id {
                    return Err(invalid(
                        seq,
                        "prev_jwk is not the key the Endpoint ID derives from",
                    ));
                }
                let prev_jkt = URL_SAFE_NO_PAD.encode(thumbprint_of(seq, origin)?);
                let text =
                    signing_input(&self.endpoint_id, seq, &prev_jkt, &new_jkt, &s.next_digest);
                verifiable(seq, origin)?;
                if !verify_b64url(origin, text.as_bytes(), prev_signature) {
                    return Err(invalid(seq, "prev_signature does not verify"));
                }
                prev_jkt
            }
            Some(committed) => {
                // Seq 2 on: only the pre-committed key may rotate. The
                // previous key has no authority, so it signs nothing.
                if s.prev_jwk.is_some() || s.prev_signature.is_some() {
                    return Err(invalid(
                        seq,
                        "prev_jwk and prev_signature are only for seq 1",
                    ));
                }
                if *committed != own_digest {
                    return Err(invalid(
                        seq,
                        "new_jwk is not the key the previous statement committed to",
                    ));
                }
                let head = self.head.jwk.as_ref().expect("a head past seq 0 has a key");
                URL_SAFE_NO_PAD.encode(thumbprint_of(seq, head)?)
            }
        };
        let text = signing_input(&self.endpoint_id, seq, &prev_jkt, &new_jkt, &s.next_digest);
        if !verify_b64url(&s.new_jwk, text.as_bytes(), &s.new_signature) {
            return Err(invalid(seq, "new_signature does not verify"));
        }

        self.digests.push(
            s.digest()
                .expect("a statement that verified has thumbprints"),
        );
        self.head = Head {
            seq,
            jwk: Some(s.new_jwk.clone()),
            next_digest: Some(s.next_digest.clone()),
        };
        Ok(())
    }
}

/// The history to apply, from several carriers' copies of it.
///
/// **Every step any copy has, and only if none of them disagrees anywhere.**
/// Two statements for one `seq` that differ ([`Statement::digest`]) are a
/// fork, however long either copy is: whoever holds the next key of each step
/// of a branch can make that branch as long as they like, so "the longest that
/// verifies" would hand the choice to them. The result is the union by `seq`,
/// not any one copy — a copy that repeats a statement is not longer for it, and
/// one carrier hiding a step does not hide it from the others.
///
/// Verification, including gaps, is [`KeyHistory::apply`]'s; this only
/// compares.
pub fn merge(copies: &[&[Statement]]) -> Result<Vec<Statement>, KeyLogError> {
    let mut by_seq: std::collections::BTreeMap<u64, (String, &Statement)> =
        std::collections::BTreeMap::new();
    for copy in copies {
        for s in copy.iter() {
            let digest = s
                .digest()
                .ok_or_else(|| invalid(s.seq, "unusable key in a statement"))?;
            match by_seq.get(&s.seq) {
                Some((seen, _)) if *seen != digest => return Err(KeyLogError::Fork(s.seq)),
                Some(_) => {}
                None => {
                    by_seq.insert(s.seq, (digest, s));
                }
            }
        }
    }
    Ok(by_seq.into_values().map(|(_, s)| s.clone()).collect())
}

fn invalid(seq: u64, why: &str) -> KeyLogError {
    KeyLogError::Invalid {
        seq,
        why: why.to_owned(),
    }
}

/// Whether `jwk` holds private key material: `d` for EC (RFC 7518 §6.2.2),
/// `priv` for AKP (RFC 9964 -- for ML-DSA, the seed).
///
/// **Either member, whatever `kty` says.** A thumbprint ignores both, so a
/// statement carrying one verifies like any other, and would be kept and
/// served by every carrier and stored by every initiator.
fn carries_private_key(jwk: &Value) -> bool {
    jwk.get("d").is_some() || jwk.get("priv").is_some()
}

fn thumbprint_of(seq: u64, jwk: &Value) -> Result<[u8; 32], KeyLogError> {
    jwk_thumbprint(jwk).map_err(|e| invalid(seq, &format!("unusable key: {e}")))
}

/// Whether this build can check a signature by `jwk`: EC P-256, and AKP
/// ML-DSA-65 or ML-DSA-87 (what a history rotates to). Said apart from a bad
/// signature so that the failure names the cause.
fn verifiable(seq: u64, jwk: &Value) -> Result<(), KeyLogError> {
    let field = |k: &str| jwk.get(k).and_then(Value::as_str);
    match (field("kty"), field("alg")) {
        (Some("EC"), _) => Ok(()),
        (Some("AKP"), Some(alg)) if crate::ml_dsa::verifies(alg) => Ok(()),
        _ => Err(invalid(
            seq,
            "a key type this build cannot verify (EC P-256, ML-DSA-65 and ML-DSA-87 are supported)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::EndpointKey;

    fn thumbprint(key: &EndpointKey) -> [u8; 32] {
        jwk_thumbprint(&key.public_jwk()).unwrap()
    }

    /// `n` statements: seq `i` makes `keys[i]` the head and commits to
    /// `keys[i + 1]`, so `keys` holds `n + 2` keys and `keys[0]` names the
    /// Endpoint.
    fn chain(n: usize) -> (Vec<EndpointKey>, String, Vec<Statement>) {
        let keys: Vec<EndpointKey> = (0..n + 2).map(|_| EndpointKey::generate()).collect();
        let id = keys[0].derive_endpoint_id();
        let statements = (1..=n)
            .map(|i| {
                Statement::sign(
                    &id,
                    i as u64,
                    &keys[i - 1].jkt(),
                    (i == 1).then_some(&keys[0]),
                    &keys[i],
                    &thumbprint(&keys[i + 1]),
                )
            })
            .collect();
        (keys, id, statements)
    }

    fn why(result: Result<KeyHistory, KeyLogError>) -> String {
        match result {
            Err(KeyLogError::Invalid { why, .. }) => why,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// A kept history picks up where it stopped, and one whose parts do not
    /// fit is refused rather than read as shorter.
    #[test]
    fn a_kept_history_resumes() {
        let (_, id, statements) = chain(3);
        let first = KeyHistory::new(&id).apply(&statements[..2]).unwrap();
        let resumed =
            KeyHistory::resume(&id, first.head().clone(), first.digests().to_vec()).unwrap();
        assert_eq!(resumed, first);
        assert_eq!(
            resumed.apply(&statements).unwrap(),
            KeyHistory::new(&id).apply(&statements).unwrap()
        );

        let mut short = first.digests().to_vec();
        short.pop();
        assert!(KeyHistory::resume(&id, first.head().clone(), short).is_err());
        let keyless = Head {
            jwk: None,
            ..first.head().clone()
        };
        assert!(KeyHistory::resume(&id, keyless, first.digests().to_vec()).is_err());
    }

    #[test]
    fn no_statements_leave_the_head_at_seq_0() {
        let (_, id, _) = chain(0);
        let history = KeyHistory::new(&id).apply(&[]).unwrap();
        assert_eq!(history.head().seq, 0);
        assert_eq!(history.head().jwk, None);
        assert!(history.digests().is_empty());
    }

    /// The seq 1 every existing Endpoint owes: the same key, now committed to
    /// a next one.
    #[test]
    fn a_seq_1_that_keeps_the_key_verifies() {
        let origin = EndpointKey::generate();
        let next = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let s1 = Statement::sign(
            &id,
            1,
            &origin.jkt(),
            Some(&origin),
            &origin,
            &thumbprint(&next),
        );
        let history = KeyHistory::new(&id)
            .apply(std::slice::from_ref(&s1))
            .unwrap();
        assert_eq!(history.head().seq, 1);
        assert_eq!(history.head().jwk, Some(origin.public_jwk()));
        assert_eq!(history.digests(), [s1.digest().unwrap()]);
    }

    #[test]
    fn rotations_to_the_committed_keys_verify() {
        let (keys, id, statements) = chain(3);
        let history = KeyHistory::new(&id).apply(&statements).unwrap();
        assert_eq!(history.head().seq, 3);
        assert_eq!(history.head().jwk, Some(keys[3].public_jwk()));
        assert_eq!(history.digests().len(), 3);

        // In pieces, and in any order inside one carrier's list.
        let first = KeyHistory::new(&id).apply(&statements[..1]).unwrap();
        let mut rest = statements[1..].to_vec();
        rest.reverse();
        assert_eq!(first.apply(&rest).unwrap(), history);
    }

    /// From seq 2 on only the pre-committed key may rotate: the current key
    /// has no authority, which is the point when it is the one that leaked.
    #[test]
    fn a_key_nobody_committed_to_cannot_rotate() {
        let (keys, id, mut statements) = chain(2);
        let thief = EndpointKey::generate();
        statements[1] =
            Statement::sign(&id, 2, &keys[1].jkt(), None, &thief, &thumbprint(&keys[3]));
        assert!(why(KeyHistory::new(&id).apply(&statements)).contains("committed to"));
    }

    #[test]
    fn only_seq_1_carries_the_origin_key() {
        let (keys, id, mut statements) = chain(2);
        statements[1].prev_jwk = Some(keys[1].public_jwk());
        assert!(why(KeyHistory::new(&id).apply(&statements)).contains("only for seq 1"));

        let (_, id, mut statements) = chain(1);
        statements[0].prev_signature = None;
        assert!(why(KeyHistory::new(&id).apply(&statements)).contains("required at seq 1"));
    }

    #[test]
    fn seq_1_has_to_come_from_the_key_the_id_names() {
        let (_, _, statements) = chain(1);
        let other = EndpointKey::generate().derive_endpoint_id();
        assert!(why(KeyHistory::new(&other).apply(&statements)).contains("derives from"));
    }

    #[test]
    fn signatures_cover_every_line() {
        let (_, id, statements) = chain(2);
        let mut tampered = statements.clone();
        tampered[1].next_digest = next_digest(&thumbprint(&EndpointKey::generate()));
        assert!(why(KeyHistory::new(&id).apply(&tampered)).contains("new_signature"));

        let mut forged = statements.clone();
        forged[0].prev_signature = Some("AAAA".to_owned());
        assert!(why(KeyHistory::new(&id).apply(&forged)).contains("prev_signature"));
    }

    #[test]
    fn a_statement_may_not_commit_to_its_own_key() {
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let s1 = Statement::sign(
            &id,
            1,
            &origin.jkt(),
            Some(&origin),
            &origin,
            &thumbprint(&origin),
        );
        assert!(why(KeyHistory::new(&id).apply(&[s1])).contains("itself"));
    }

    /// A different statement at a step already accepted is a fork, whichever
    /// is newer.
    #[test]
    fn a_different_statement_at_a_held_seq_is_a_fork() {
        let (keys, id, statements) = chain(2);
        let held = KeyHistory::new(&id).apply(&statements).unwrap();
        let other = Statement::sign(
            &id,
            1,
            &keys[0].jkt(),
            Some(&keys[0]),
            &keys[1],
            &thumbprint(&EndpointKey::generate()),
        );
        assert_eq!(
            held.apply(std::slice::from_ref(&other)),
            Err(KeyLogError::Fork(1))
        );

        // And two inside one carrier's list.
        assert_eq!(
            KeyHistory::new(&id).apply(&[statements[0].clone(), other]),
            Err(KeyLogError::Fork(1))
        );
    }

    /// A different statement for a held step is a fork **only if the peer's
    /// keys signed it**: one nobody signed, or one with nothing to verify it
    /// on, is invalid. A fork is kept until pairing again, so anything that
    /// can be sent must not make one.
    #[test]
    fn only_a_signed_statement_makes_a_fork() {
        let (keys, id, statements) = chain(2);
        let held = KeyHistory::new(&id).apply(&statements).unwrap();

        // Unsigned junk at a held step.
        let mut junk = statements[0].clone();
        junk.next_digest = URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert!(why(held.apply(std::slice::from_ref(&junk))).contains("does not verify"));

        // Step 2 signed by the key step 1 committed to, but a different one.
        let other = Statement::sign(
            &id,
            2,
            &keys[1].jkt(),
            None,
            &keys[2],
            &thumbprint(&EndpointKey::generate()),
        );
        // Alone, there is no step 1 to verify it on.
        assert!(why(held.apply(std::slice::from_ref(&other))).contains("does not carry"));
        // With the held step 1, it is another branch.
        assert_eq!(
            held.apply(&[statements[0].clone(), other.clone()]),
            Err(KeyLogError::Fork(2))
        );

        // Step 2 signed by a key nobody committed to.
        let stranger = Statement::sign(
            &id,
            2,
            &keys[1].jkt(),
            None,
            &EndpointKey::generate(),
            &thumbprint(&EndpointKey::generate()),
        );
        assert!(why(held.apply(&[statements[0].clone(), stranger])).contains("does not verify"));
    }

    /// A carrier handing over an old history is not an error: the head is the
    /// initiator's own.
    #[test]
    fn a_shorter_history_changes_nothing() {
        let (_, id, statements) = chain(3);
        let held = KeyHistory::new(&id).apply(&statements).unwrap();
        assert_eq!(held.apply(&statements[..1]).unwrap(), held);
        assert_eq!(held.apply(&[]).unwrap(), held);
    }

    #[test]
    fn a_gap_after_the_head_is_refused() {
        let (_, id, statements) = chain(3);
        assert!(why(KeyHistory::new(&id).apply(&statements[1..])).contains("follow the head"));
        let mut zero = statements[0].clone();
        zero.seq = 0;
        assert!(why(KeyHistory::new(&id).apply(&[zero])).contains("starts at 1"));
    }

    #[test]
    fn nothing_past_the_cap_is_accepted() {
        let (_, id, statements) = chain(MAX_STATEMENTS + 1);
        assert_eq!(
            KeyHistory::new(&id).apply(&statements),
            Err(KeyLogError::TooLong)
        );
        assert_eq!(
            KeyHistory::new(&id)
                .apply(&statements[..MAX_STATEMENTS])
                .unwrap()
                .head()
                .seq,
            MAX_STATEMENTS as u64
        );
    }

    #[test]
    fn a_private_key_is_never_taken_in() {
        let (keys, id, mut statements) = chain(1);
        statements[0].new_jwk["d"] = serde_json::json!("secret");
        assert!(why(KeyHistory::new(&id).apply(&statements)).contains("private key"));
        let _ = keys;
    }

    /// An ML-DSA key's private part is `priv`, its seed; a statement whose
    /// new key carries it verifies (the thumbprint ignores it) and is refused
    /// all the same.
    #[test]
    fn an_ml_dsa_seed_is_never_taken_in() {
        use crate::ml_dsa::MlDsaKey;
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let second = MlDsaKey::generate();
        let third = MlDsaKey::generate();
        let print = |key: &MlDsaKey| jwk_thumbprint(&key.public_jwk()).unwrap();
        let s1 = Statement::sign(
            &id,
            1,
            &origin.jkt(),
            Some(&origin),
            &origin,
            &print(&second),
        );
        let mut s2 = Statement::sign(&id, 2, &origin.jkt(), None, &second, &print(&third));
        s2.new_jwk["priv"] = URL_SAFE_NO_PAD.encode(second.seed()).into();
        assert!(why(KeyHistory::new(&id).apply(&[s1.clone(), s2])).contains("private key"));

        // On the origin, at seq 1, as well.
        let mut s1 = s1;
        s1.prev_jwk.as_mut().unwrap()["priv"] = "secret".into();
        assert!(why(KeyHistory::new(&id).apply(&[s1])).contains("private key"));
    }

    /// A key type this build does not know is refused with its cause, rather
    /// than as a bad signature.
    #[test]
    fn an_unknown_key_type_is_refused_by_name() {
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let next = EndpointKey::generate();
        let mut s1 = Statement::sign(
            &id,
            1,
            &origin.jkt(),
            Some(&origin),
            &origin,
            &thumbprint(&next),
        );
        s1.new_jwk = serde_json::json!({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AAAA"});
        assert!(why(KeyHistory::new(&id).apply(&[s1])).contains("cannot verify"));
    }

    /// **The rotation P4c builds for**: seq 1 keeps the EC origin and commits
    /// to an ML-DSA-65 key; seq 2 makes that key the head, signed by it alone,
    /// and commits to the next ML-DSA-65 key.
    #[test]
    fn a_history_rotates_from_ec_to_ml_dsa() {
        use crate::ml_dsa::MlDsaKey;
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let second = MlDsaKey::generate();
        let third = MlDsaKey::generate();
        let print = |key: &MlDsaKey| jwk_thumbprint(&key.public_jwk()).unwrap();
        let s1 = Statement::sign(
            &id,
            1,
            &origin.jkt(),
            Some(&origin),
            &origin,
            &print(&second),
        );
        let s2 = Statement::sign(&id, 2, &origin.jkt(), None, &second, &print(&third));
        assert!(s2.prev_jwk.is_none() && s2.prev_signature.is_none());
        let history = KeyHistory::new(&id)
            .apply(&[s1.clone(), s2.clone()])
            .unwrap();
        assert_eq!(history.head().seq, 2);
        assert_eq!(history.head().jwk.as_ref(), Some(&second.public_jwk()));

        // Signed by anything but the committed key, it is refused.
        let impostor = MlDsaKey::generate();
        let forged = Statement::sign(&id, 2, &origin.jkt(), None, &impostor, &print(&third));
        assert!(why(KeyHistory::new(&id).apply(&[s1.clone(), forged])).contains("committed to"));
        // And with its signature taken from another statement, it does not verify.
        let mut swapped = s2.clone();
        swapped.new_signature = second.sign_b64url(b"something else");
        assert!(why(KeyHistory::new(&id).apply(&[s1, swapped])).contains("does not verify"));
    }

    /// **A head this build did not make**: EC → ML-DSA-65 → ML-DSA-87, the
    /// shape the Proxy already takes (link-server 0.11.0-pre2). An initiator
    /// must follow it, or the target it pinned is cut off when it moves to 87.
    #[test]
    fn a_history_rotates_on_from_ml_dsa_65_to_87() {
        use crate::endpoint::EndpointSigner;
        use crate::ml_dsa::{MlDsa87TestKey, MlDsaKey};
        let origin = EndpointKey::generate();
        let id = origin.derive_endpoint_id();
        let second = MlDsaKey::generate();
        let third = MlDsa87TestKey::generate();
        let fourth = MlDsa87TestKey::generate();
        let print = |key: &dyn EndpointSigner| jwk_thumbprint(&key.public_jwk()).unwrap();
        let s1 = Statement::sign(
            &id,
            1,
            &origin.jkt(),
            Some(&origin),
            &origin,
            &print(&second),
        );
        let s2 = Statement::sign(&id, 2, &origin.jkt(), None, &second, &print(&third));
        let s3 = Statement::sign(&id, 3, &second.jkt(), None, &third, &print(&fourth));
        let history = KeyHistory::new(&id)
            .apply(&[s1.clone(), s2.clone(), s3.clone()])
            .unwrap();
        assert_eq!(history.head().seq, 3);
        assert_eq!(history.head().jwk.as_ref(), Some(&third.public_jwk()));
        assert_eq!(history.head().jwk.as_ref().unwrap()["alg"], "ML-DSA-87");

        // Signed by an 87 key it did not commit to, it is refused.
        let impostor = MlDsa87TestKey::generate();
        let forged = Statement::sign(&id, 3, &second.jkt(), None, &impostor, &print(&fourth));
        assert!(
            why(KeyHistory::new(&id).apply(&[s1.clone(), s2.clone(), forged]))
                .contains("committed to")
        );
        // The committed key relabelled 65 is another key, and refused as one.
        let mut relabelled = s3;
        relabelled.new_jwk["alg"] = "ML-DSA-65".into();
        assert!(KeyHistory::new(&id).apply(&[s1, s2, relabelled]).is_err());
    }

    /// The same statement from two carriers is the same statement, whatever
    /// a carrier did to what the signatures do not cover: extra JWK members,
    /// another signature.
    #[test]
    fn the_digest_covers_only_what_is_signed() {
        let (_, id, statements) = chain(2);
        let s = &statements[0];
        let mut padded = s.clone();
        padded.new_jwk["kid"] = serde_json::json!("x");
        padded.prev_jwk.as_mut().unwrap()["use"] = serde_json::json!("sig");
        padded.new_signature = statements[1].new_signature.clone();
        assert_eq!(padded.digest(), s.digest());

        // Applied after the original, it is the same step and not a fork.
        let held = KeyHistory::new(&id).apply(&statements).unwrap();
        assert_eq!(held.apply(std::slice::from_ref(&padded)).unwrap(), held);

        // What is signed does move it.
        let mut other = s.clone();
        other.next_digest = next_digest(&thumbprint(&EndpointKey::generate()));
        assert_ne!(other.digest(), s.digest());
        let mut renumbered = statements[1].clone();
        renumbered.seq = 3;
        assert_ne!(renumbered.digest(), statements[1].digest());
    }

    #[test]
    fn merging_takes_every_step_only_when_nothing_disagrees() {
        let (keys, id, statements) = chain(3);
        let short: &[Statement] = &statements[..1];
        let long: &[Statement] = &statements;
        assert_eq!(merge(&[short, long]).unwrap(), statements);
        assert_eq!(merge(&[long, short]).unwrap(), statements);
        assert!(merge(&[]).unwrap().is_empty());

        // A copy padded with repeats does not win over a longer one.
        let padded = vec![statements[0].clone(); 3];
        assert_eq!(
            merge(&[&statements[..2], &padded]).unwrap(),
            statements[..2]
        );
        // And the steps two carriers each have part of are put together.
        assert_eq!(
            merge(&[&statements[..1], &statements[1..]]).unwrap(),
            statements
        );

        // A branch that is longer but differs anywhere is a fork, not a
        // longer history.
        let mut branch = statements[..1].to_vec();
        let k = EndpointKey::generate();
        branch.push(Statement::sign(
            &id,
            2,
            &keys[1].jkt(),
            None,
            &keys[2],
            &thumbprint(&k),
        ));
        let mut longer = branch.clone();
        longer.push(Statement::sign(
            &id,
            3,
            &keys[2].jkt(),
            None,
            &k,
            &thumbprint(&keys[0]),
        ));
        assert_eq!(merge(&[long, &longer]), Err(KeyLogError::Fork(2)));
    }
}
