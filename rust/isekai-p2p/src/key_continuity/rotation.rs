//! The rotation that replaces the key (`docs/pqc_key_continuity_plan.md`
//! P4c-2; the steps are P6's): the sealed next key becomes the Endpoint's key,
//! a statement says so, and the Proxy and then Identity are told.
//!
//! # The steps, and what is kept after each
//!
//! 1. The sealed next key is opened with the password -- the one thing a
//!    person has to do -- and becomes the key this rotation moves to.
//! 2. A key after it is generated and sealed under the same password.
//! 3. The statement that makes the opened key the head, and commits to the
//!    new sealed one, is signed.
//!
//!    **All three are kept in one file, `<key>.rotation.json`, written once
//!    and exclusively**, before anything else changes. The key moved to is in
//!    it in plaintext: Identity retires the old key in the same transaction
//!    that accepts the new one (Identity spec §8.12.2), so a device that
//!    loses the new key after that has lost the Endpoint. From that file the
//!    statement is appended to `<key>.key-log.json` and the sealed key
//!    replaces `<key>.next-key.json`; both are redone on the next call if a
//!    crash came between.
//! 4. The Proxy is handed the history ([`RotationCarriers::publish`]), with
//!    an attestation by the new key. **Before Identity**: from here
//!    initiators can pin the new key, and Identity answering first would
//!    leave a window in which the key that tokens are bound to is one no
//!    history yet names.
//! 5. Identity is asked to rotate ([`RotationCarriers::rotate`]): PoP by the
//!    old key, the declaration by both, the statement as its bytes.
//!
//! # When step 5 does not simply work
//!
//! - **The answer was lost** ([`RotateAnswer::Lost`]), or the process ended
//!   while waiting for it -- the phase is written as [`Phase::Unconfirmed`]
//!   *before* the request goes out, so a crash reads the same as a lost
//!   answer: Identity may have switched. Resending cannot say -- the Challenge is spent -- so the key
//!   Identity holds as current is read instead ([`RotationCarriers::current_key`],
//!   §8.12.5). Until it is known, nothing is sent again: a rotation that did
//!   happen would answer a resend with a refusal that reads like one that did
//!   not. An Endpoint that cannot read it (one authorized by an Enrollment
//!   Key; §8.12.5 is Auth0 only) asks the keys instead: Identity renews a
//!   token only for the key it holds (#500). Until one of the two says, the
//!   rotation stays [`Phase::Unconfirmed`] and keeps both keys.
//! - **Identity refused for good** ([`RotateAnswer::Refused`]):
//!   [`Phase::Stuck`]. The statement is out and cannot be taken back, so
//!   initiators pin the new key while Identity still holds the old one. In
//!   this state attestations are by the new key and PoP and tokens by the
//!   old, and the old key is kept with no end date. A person has to look.
//!
//! # One at a time
//!
//! Everything that writes the rotation file holds `<key>.rotation.lock`, an
//! OS file lock, for the whole of the call: two calls that both read
//! [`Phase::Published`] would both ask Identity, and the one that came second
//! would be refused by an Identity that had already switched and record
//! [`Phase::Stuck`] over the first one's [`Phase::Rotated`]. The other call
//! gets [`ContinuityError::RotationBusy`]. The lock goes with the process, so
//! a crash leaves nothing to clear by hand.
//!
//! # The key file
//!
//! Untouched until the end. Until then an Endpoint loads the key filed and
//! [`KeyContinuity::with_active_keys`] puts the rotated key where the phase
//! says. Once [`KeyContinuity::old_key_discardable`] says so,
//! [`KeyContinuity::put_rotated_key_in_place`] writes the new key over the old
//! one and removes the rotation file, and the next rotation can start.
//!
//! # The carriers
//!
//! [`RotationCarriers`] is a trait so that this can be tried without a
//! network; [`LiveCarriers`] is the real pair, and
//! [`carry_rotation_on`] is what a start runs.

use std::future::Future;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use isekai_p2p_core::endpoint::{
    jwk_thumbprint, EndpointIdentity, EndpointSigner, EndpointSigningKey, KeyAlg,
};
use isekai_p2p_core::identity::EndpointToken;
use isekai_p2p_core::key_log::{next_digest, KeyHistory, Statement};
use isekai_p2p_core::ml_dsa::{MlDsaKey, ML_DSA_65};
use isekai_p2p_core::seal::{self, NextKey, SealedKey};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use super::{
    check_password, jkt_of, Carrier, ContinuityError, Handed, KdfParams, KeyContinuity, WRITING,
};
use crate::secret::{create_secret, write_secret};

/// How long the old key is kept after a rotation that was settled by reading
/// Identity's key history rather than by its answer, which is what names the
/// time (`pop_accepted_until`).
///
/// Tokens bound to the old key stay good until they expire, and Identity
/// issues them for at most 900 seconds (§8.12.2's `ttl`). An hour is that
/// with room to spare: keeping a key longer costs nothing, and discarding it
/// early ends a session holding such a token.
pub const OLD_KEY_GRACE: time::Duration = time::Duration::hours(1);

/// The only format version of the rotation file.
const FORMAT_VERSION: u32 = 1;

/// Where a rotation stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Phase {
    /// Steps 1-3 are kept; nothing is out. The Proxy is next.
    Signed,
    /// The Proxy serves the statement (step 4): initiators may pin the new
    /// key from here on. Identity is next.
    Published,
    /// Identity is being asked, or was asked and no answer was recorded: lost
    /// on the way, or the process ended first. Whether it switched is read
    /// from its key history, and nothing is sent to it until that has said.
    Unconfirmed,
    /// Identity holds the new key (step 5). The old one is still needed for
    /// tokens already bound to it, until `discard_old_after`.
    Rotated {
        /// RFC 3339.
        discard_old_after: String,
    },
    /// Identity refused for good, after the statement was out. A person has
    /// to look; the old key is kept with no end date.
    Stuck {
        /// What Identity said.
        why: String,
    },
}

/// Count a step the rotation has reached and recorded
/// (`key_continuity.rotation_reached`). Every time it is entered: a rotation
/// that Identity has not switched goes back to `Published`, and that is
/// counted again.
fn count_step(phase: &Phase) {
    use isekai_stats::labels::RotationStep;
    let step = match phase {
        Phase::Signed => RotationStep::Signed,
        Phase::Published => RotationStep::Published,
        Phase::Unconfirmed => RotationStep::Unconfirmed,
        Phase::Rotated { .. } => RotationStep::Rotated,
        Phase::Stuck { .. } => RotationStep::Stuck,
    };
    isekai_stats::key_continuity().rotation_reached.inc(step);
}

impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Phase::Signed => f.write_str("signed and kept; the proxy has not taken it yet"),
            Phase::Published => {
                f.write_str("served by the proxy; Identity has not switched to the new key yet")
            }
            Phase::Unconfirmed => f.write_str(
                "Identity was asked and its answer was lost; whether it switched is not known \
                 yet, so both keys are kept",
            ),
            Phase::Rotated { discard_old_after } => write!(
                f,
                "done: Identity holds the new key. The old key is kept until {discard_old_after}"
            ),
            Phase::Stuck { why } => write!(
                f,
                "Identity refused it ({why}), after the proxy had begun serving it. The old key \
                 is kept, and a person has to look"
            ),
        }
    }
}

/// A rotation: the statement it makes the head, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The seq of the statement.
    pub seq: u64,
    /// Where it stands.
    pub phase: Phase,
}

impl std::fmt::Display for Rotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rotation to seq {}: {}", self.seq, self.phase)
    }
}

/// Which key does what, while a rotation is under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveKeys {
    /// The key PoP and token requests are signed with: the one Identity
    /// holds as current.
    pub pop: KeyInUse,
    /// The key attestations are signed with: the head of the history the
    /// Proxy serves, which is what an initiator pins.
    pub attest: KeyInUse,
}

/// One of the two keys a rotation is between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyInUse {
    /// The key the Endpoint loads from its key file.
    Current,
    /// The key the rotation moves to ([`KeyContinuity::rotated_key`]).
    Rotated,
}

/// What one [`KeyContinuity::advance_rotation`] came to.
#[derive(Debug, Clone)]
pub struct Advanced {
    /// Where the rotation stands now.
    pub rotation: Rotation,
    /// What the Proxy said, if it was asked this time.
    pub proxy: Option<Handed>,
    /// What Identity said when it did not switch, or why its key history
    /// could not be read, if either was asked this time.
    pub identity: Option<String>,
    /// The Endpoint Token Identity answered with, bound to the new key, when
    /// it switched this time. **Use it rather than asking for another**: one
    /// asked for afresh loses the narrowing (Identity spec §4.4.7).
    pub token: Option<EndpointToken>,
}

/// What Identity said to a rotation (§8.12.2), read by the carrier.
#[derive(Debug, Clone)]
pub enum RotateAnswer {
    /// It switched.
    Rotated {
        /// `previous_key.pop_accepted_until`: when tokens bound to the old
        /// key run out. `None` if the answer left it out, and then
        /// [`OLD_KEY_GRACE`] from now is used.
        pop_accepted_until: Option<String>,
        /// The token for the new key.
        token: Option<EndpointToken>,
    },
    /// It certainly did not switch, for a reason that may pass: a Challenge
    /// that expired, `429`, a `409 key-rotation-conflict`, unreachable before
    /// anything was sent. Asked again next time.
    NotRotated(String),
    /// It did not switch and will not: a fork (`409 key-log-conflict`), `409
    /// key-already-used`, `403`, a statement it does not take.
    Refused(String),
    /// The request went out and no answer came back: it may have switched.
    Lost(String),
}

/// What Identity's key history said about the current key (§8.12.5).
#[derive(Debug, Clone)]
pub enum CurrentKey {
    /// The thumbprint of the key it holds as current.
    Thumbprint(String),
    /// This sign-in cannot read it: §8.12.5 takes only the owner's.
    CannotLook(String),
    /// Reading failed; try again later.
    Failed(String),
}

/// The two carriers, as a rotation uses them.
///
/// **A trait so that the state machine can be tried without a network**;
/// [`LiveCarriers`] is the real pair.
pub trait RotationCarriers {
    /// Step 4: `POST /v1/peer/key-log` with the whole history and an
    /// attestation by `new_key`. [`Handed::Accepted`] with the new head is the
    /// yes.
    fn publish(&self, statements: &[&RawValue], new_key: &NextKey) -> impl Future<Output = Handed>;

    /// Step 5: §8.12.1 and §8.12.2, PoP by the current key, the declaration
    /// by both, `statement` as these bytes.
    fn rotate(&self, statement: &RawValue, new_key: &NextKey)
        -> impl Future<Output = RotateAnswer>;

    /// The key Identity holds as current: its key history (§8.12.5), or,
    /// for an Endpoint that cannot read it, which of the old key and
    /// `new_key` it renews a token for.
    fn current_key(&self, new_key: NextKey) -> impl Future<Output = CurrentKey>;
}

/// The rotation file.
#[derive(Serialize, Deserialize)]
struct RotationFile {
    v: u32,
    endpoint_id: String,
    seq: u64,
    /// The key moved to, **in plaintext** (step 1; see the module docs).
    new_key: PlainKey,
    /// The key after it, sealed: what `statement` commits to.
    next_sealed: SealedKey,
    /// As signed, and sent as these bytes and no others.
    statement: Box<RawValue>,
    phase: Phase,
}

/// An ML-DSA-65 key as its seed, base64url. Wiped when dropped.
#[derive(Serialize, Deserialize)]
struct PlainKey {
    alg: String,
    seed: String,
}

impl Drop for PlainKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl PlainKey {
    fn of(key: &MlDsaKey) -> Self {
        Self {
            alg: ML_DSA_65.to_owned(),
            seed: URL_SAFE_NO_PAD.encode(key.seed()),
        }
    }

    fn key(&self) -> Result<NextKey, String> {
        if self.alg != ML_DSA_65 {
            return Err(format!("a key of {}, not {ML_DSA_65}", self.alg));
        }
        let seed = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(&self.seed)
                .map_err(|e| e.to_string())?,
        );
        MlDsaKey::from_seed(&seed)
            .map(NextKey::MlDsa65)
            .map_err(|e| e.to_string())
    }
}

impl KeyContinuity {
    /// The rotation file.
    pub fn rotation_path(&self) -> &std::path::Path {
        &self.rotation
    }

    /// The rotation under way or finished, if there is one.
    pub fn rotation(&self, endpoint_id: &str) -> Result<Option<Rotation>, ContinuityError> {
        Ok(self.rotation_file(endpoint_id)?.map(|file| Rotation {
            seq: file.seq,
            phase: file.phase.clone(),
        }))
    }

    /// The key the rotation moves to, if there is a rotation.
    pub fn rotated_key(&self, endpoint_id: &str) -> Result<Option<NextKey>, ContinuityError> {
        let Some(file) = self.rotation_file(endpoint_id)? else {
            return Ok(None);
        };
        file.new_key
            .key()
            .map(Some)
            .map_err(|why| self.unreadable_rotation(why))
    }

    /// Which key signs what. Before the Proxy serves the statement both are
    /// the current key; once it does, attestations are the new key's; once
    /// Identity has switched, so are PoP and tokens.
    pub fn active_keys(&self, endpoint_id: &str) -> Result<ActiveKeys, ContinuityError> {
        let phase = self.rotation(endpoint_id)?.map(|r| r.phase);
        let (pop, attest) = match phase {
            None | Some(Phase::Signed) => (KeyInUse::Current, KeyInUse::Current),
            Some(Phase::Published | Phase::Unconfirmed | Phase::Stuck { .. }) => {
                (KeyInUse::Current, KeyInUse::Rotated)
            }
            Some(Phase::Rotated { .. }) => (KeyInUse::Rotated, KeyInUse::Rotated),
        };
        Ok(ActiveKeys { pop, attest })
    }

    /// `endpoint`, as its key file loaded it, **with the keys its rotation
    /// says sign what** ([`Self::active_keys`]): what every start of an
    /// Endpoint that may have rotated is to use.
    ///
    /// - No rotation, or one not yet served by the Proxy: `endpoint` as it is.
    /// - The Proxy serves the new head, Identity holds the old key
    ///   (`Published`, `Unconfirmed`, `Stuck`): PoP and tokens by the loaded
    ///   key, **attestations by the new one** -- an initiator pins the head,
    ///   and the Proxy refuses an attestation by any other key (`400
    ///   attestation-invalid`).
    /// - Identity has switched (`Rotated`): both by the new key.
    ///
    /// A key file that already holds the new key (it has been put in place)
    /// is used as it is.
    pub fn with_active_keys(
        &self,
        endpoint: EndpointIdentity,
    ) -> Result<EndpointIdentity, ContinuityError> {
        let id = endpoint.endpoint_id().to_owned();
        let active = self.active_keys(&id)?;
        if active.attest == KeyInUse::Current && active.pop == KeyInUse::Current {
            return Ok(endpoint);
        }
        let Some(rotated) = self.rotated_key(&id)? else {
            return Ok(endpoint);
        };
        let rotated = EndpointSigningKey::from(rotated);
        if rotated.jkt() == endpoint.jkt() {
            return Ok(endpoint);
        }
        Ok(match active.pop {
            KeyInUse::Rotated => EndpointIdentity::new(id, rotated)
                .map_err(|e| self.unreadable_rotation(e.to_string()))?,
            KeyInUse::Current => endpoint.with_attesting_key(rotated),
        })
    }

    /// Whether the key being rotated away from may be deleted: only once
    /// Identity has switched (by its answer, or its key history) **and**
    /// every token bound to the old key has run out.
    pub fn old_key_discardable(
        &self,
        endpoint_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, ContinuityError> {
        let Some(Rotation {
            phase: Phase::Rotated { discard_old_after },
            ..
        }) = self.rotation(endpoint_id)?
        else {
            return Ok(false);
        };
        let after = OffsetDateTime::parse(&discard_old_after, &Rfc3339)
            .map_err(|e| self.unreadable_rotation(format!("discard_old_after: {e}")))?;
        Ok(now >= after)
    }

    /// **Steps 1-3**: open the sealed next key with `password`, seal a new one
    /// after it under the same password, and sign the statement that makes
    /// the opened key the head. Kept, and nothing sent;
    /// [`Self::advance_rotation`] does that.
    ///
    /// Refused before anything is written when the history is not issued,
    /// when Identity refused it for good (an `ephemeral` Endpoint is never
    /// rotated, §4.4.8), when the head commits to an EC key (Identity never
    /// rotates to one, §4.4.6), and when a rotation is already kept.
    pub fn start_rotation(
        &self,
        endpoint_id: &str,
        password: &[u8],
        params: KdfParams,
    ) -> Result<Rotation, ContinuityError> {
        check_password(password)?;
        let _one_at_a_time = self.hold()?;
        let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(file) = self.rotation_file(endpoint_id)? {
            return Err(ContinuityError::RotationKept { seq: file.seq });
        }
        self.clear_stale_temporaries();
        let read = self.read(endpoint_id)?.ok_or(ContinuityError::NotIssued)?;
        let head = read
            .statements
            .last()
            .expect("a kept history is never empty")
            .clone();
        let mut refused = read.stored.refused;
        if *refused.of(Carrier::Identity) >= head.seq {
            return Err(ContinuityError::CannotRotate(format!(
                "{} refused this Endpoint's key history for good, and it is Identity that \
                 rotates the key",
                Carrier::Identity
            )));
        }
        // **Identity has to hold the head first.** It takes seq n+1 only on
        // top of seq n, and once seq n+1 is the head the start-up hand-over
        // stands aside for the rotation -- seq n would never reach it.
        let mut delivered = read.stored.delivered;
        if *delivered.of(Carrier::Identity) < head.seq {
            return Err(ContinuityError::NotHeldYet {
                carrier: Carrier::Identity,
                seq: head.seq,
            });
        }

        // Step 1.
        let new = self.sealed()?.open(endpoint_id, head.seq, password)?;
        let thumbprint =
            jwk_thumbprint(&new.public_jwk()).map_err(|_| ContinuityError::NextKeyMismatch)?;
        if next_digest(&thumbprint) != head.next_digest {
            return Err(ContinuityError::NextKeyMismatch);
        }
        let NextKey::MlDsa65(new_ml) = &new else {
            return Err(ContinuityError::CannotRotate(format!(
                "the history commits to an {} key, which Identity never takes as a rotation \
                 target; replacing this Endpoint's key means pairing again under a new ID",
                KeyAlg::Es256
            )));
        };

        // Step 2.
        let seq = head.seq + 1;
        let after = NextKey::generate();
        let next_sealed = seal::seal(&after, endpoint_id, seq, password, params)?;

        // Step 3. The previous head key is named, not asked to sign: after
        // seq 1 only the committed key has authority.
        let head_jkt = jkt_of(&head.new_jwk).ok_or_else(|| {
            ContinuityError::Write(anyhow::anyhow!("the head key has no thumbprint"))
        })?;
        let after_thumbprint =
            jwk_thumbprint(&after.public_jwk()).expect("a generated key has one");
        let statement = Statement::sign(endpoint_id, seq, &head_jkt, None, &new, &after_thumbprint);
        let mut chain = read.statements.clone();
        chain.push(statement.clone());
        KeyHistory::new(endpoint_id)
            .apply(&chain)
            .map_err(|e| ContinuityError::Write(anyhow::anyhow!("the new statement: {e}")))?;

        let file = RotationFile {
            v: FORMAT_VERSION,
            endpoint_id: endpoint_id.to_owned(),
            seq,
            new_key: PlainKey::of(new_ml),
            next_sealed,
            statement: RawValue::from_string(
                serde_json::to_string(&statement).expect("a statement serializes"),
            )
            .expect("a serialized statement is JSON"),
            phase: Phase::Signed,
        };
        // **Created, never replaced**: a second rotation started at the same
        // moment must not swap its key in under this one.
        let created =
            create_secret(&self.rotation, &serialize(&file)).map_err(ContinuityError::Write)?;
        if !created {
            return Err(ContinuityError::RotationKept { seq });
        }
        self.settle_locally(&file)?;
        count_step(&Phase::Signed);
        Ok(Rotation {
            seq,
            phase: Phase::Signed,
        })
    }

    /// **Steps 4 and 5**, from wherever the rotation stands: hand the Proxy
    /// the history, then ask Identity to switch, settling a lost answer from
    /// its key history. Call again until [`Phase::Rotated`]; each call asks
    /// Identity to rotate at most once.
    ///
    /// `Ok(None)` when there is no rotation. `now` is when this runs, for the
    /// time the old key may go.
    pub async fn advance_rotation<C: RotationCarriers>(
        &self,
        endpoint_id: &str,
        carriers: &C,
        now: OffsetDateTime,
    ) -> Result<Option<Advanced>, ContinuityError> {
        // Held until this returns, across every request it makes.
        let _one_at_a_time = self.hold()?;
        let Some(file) = self.rotation_file(endpoint_id)? else {
            return Ok(None);
        };
        {
            let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
            self.settle_locally(&file)?;
        }
        self.clear_stale_temporaries();
        let new = file
            .new_key
            .key()
            .map_err(|why| self.unreadable_rotation(why))?;
        let new_jkt = new.jkt();
        let mut advanced = Advanced {
            rotation: Rotation {
                seq: file.seq,
                phase: file.phase.clone(),
            },
            proxy: None,
            identity: None,
            token: None,
        };
        let mut asked_identity = false;
        loop {
            match advanced.rotation.phase.clone() {
                Phase::Signed => {
                    let read = self.read(endpoint_id)?.ok_or(ContinuityError::NotIssued)?;
                    let all: Vec<&RawValue> =
                        read.stored.statements.iter().map(AsRef::as_ref).collect();
                    let handed = match carriers.publish(&all, &new).await {
                        Handed::Accepted { seq } if seq < file.seq => Handed::Failed(format!(
                            "{} answered with seq {seq}, behind the rotation's seq {}",
                            Carrier::Proxy,
                            file.seq
                        )),
                        Handed::Accepted { seq } if seq > file.seq => Handed::Ahead { seq },
                        other => other,
                    };
                    let accepted = matches!(handed, Handed::Accepted { .. });
                    advanced.proxy = Some(handed);
                    if !accepted {
                        return Ok(Some(advanced));
                    }
                    self.mark_delivered(endpoint_id, Carrier::Proxy, file.seq)?;
                    self.set_phase(endpoint_id, Phase::Published, &mut advanced)?;
                }
                Phase::Published => {
                    if asked_identity {
                        return Ok(Some(advanced));
                    }
                    asked_identity = true;
                    // **Written before the request goes out.** A process that
                    // ends while it is in flight -- or after Identity switched
                    // and before that was recorded -- must find out from the
                    // key history next time, not by asking again.
                    self.set_phase(endpoint_id, Phase::Unconfirmed, &mut advanced)?;
                    match carriers.rotate(&file.statement, &new).await {
                        RotateAnswer::Rotated {
                            pop_accepted_until,
                            token,
                        } => {
                            // Read now, while it can still be replaced by
                            // something sure: a time that does not parse would
                            // leave the old key undecidable for good.
                            let after = pop_accepted_until
                                .and_then(|until| OffsetDateTime::parse(&until, &Rfc3339).ok())
                                .unwrap_or(now + OLD_KEY_GRACE);
                            advanced.token = token;
                            self.set_phase(
                                endpoint_id,
                                Phase::Rotated {
                                    discard_old_after: rfc3339(after),
                                },
                                &mut advanced,
                            )?;
                            self.mark_delivered(endpoint_id, Carrier::Identity, file.seq)?;
                        }
                        RotateAnswer::NotRotated(why) => {
                            advanced.identity = Some(why);
                            self.set_phase(endpoint_id, Phase::Published, &mut advanced)?;
                            return Ok(Some(advanced));
                        }
                        RotateAnswer::Refused(why) => {
                            advanced.identity = Some(why.clone());
                            self.set_phase(endpoint_id, Phase::Stuck { why }, &mut advanced)?;
                        }
                        // Already written as unconfirmed: the key history
                        // says, next round of this loop.
                        RotateAnswer::Lost(why) => advanced.identity = Some(why),
                    }
                }
                Phase::Unconfirmed => {
                    match carriers
                        .current_key(
                            file.new_key
                                .key()
                                .map_err(|why| self.unreadable_rotation(why))?,
                        )
                        .await
                    {
                        CurrentKey::Thumbprint(current) if current == new_jkt => {
                            self.set_phase(
                                endpoint_id,
                                Phase::Rotated {
                                    discard_old_after: rfc3339(now + OLD_KEY_GRACE),
                                },
                                &mut advanced,
                            )?;
                            self.mark_delivered(endpoint_id, Carrier::Identity, file.seq)?;
                        }
                        // **Still the old key, straight after a request whose
                        // answer this call lost, is not yet a no.** A request
                        // that timed out may still be going through at Identity,
                        // and one read as not switched is asked again -- with PoP
                        // by the old key, which a switch that lands meanwhile has
                        // retired, so it is refused for good. A later call reads
                        // again. A yes needs no such wait: a key Identity holds as
                        // current is not taken back.
                        CurrentKey::Thumbprint(_) if asked_identity => {
                            advanced.identity =
                                Some(format!(
                            "{}; Identity still holds the old key straight after it, which \
                             may be the request still going through: checked again at the \
                             next start",
                            advanced.identity.as_deref().unwrap_or("its answer was lost")
                        ));
                            return Ok(Some(advanced));
                        }
                        // Not switched: the rotation can be asked for again, with
                        // a new Challenge.
                        CurrentKey::Thumbprint(_) => {
                            self.set_phase(endpoint_id, Phase::Published, &mut advanced)?;
                        }
                        CurrentKey::CannotLook(why) | CurrentKey::Failed(why) => {
                            advanced.identity = Some(why);
                            return Ok(Some(advanced));
                        }
                    }
                }
                Phase::Rotated { .. } | Phase::Stuck { .. } => return Ok(Some(advanced)),
            }
        }
    }

    /// **Settle a rotation whose answer was lost**, by reading the key
    /// Identity holds as current with `cfg`'s sign-in, and nothing else: no
    /// rotation is sent. For the owner, when the Endpoint's own starts have
    /// not settled it: with an Enrollment Key a start can find out only by
    /// renewing a token, which needs Identity in reach (#500).
    ///
    /// `Ok(None)` when there is no rotation; a rotation in any other phase is
    /// returned as it is.
    pub async fn settle_unconfirmed(
        &self,
        cfg: &crate::P2pConfig,
    ) -> Result<Option<Advanced>, ContinuityError> {
        let id = cfg.endpoint.endpoint_id();
        match self.rotation(id)? {
            Some(Rotation {
                phase: Phase::Unconfirmed,
                ..
            }) => {}
            Some(rotation) => {
                return Ok(Some(Advanced {
                    rotation,
                    proxy: None,
                    identity: None,
                    token: None,
                }))
            }
            None => return Ok(None),
        }
        let Some(new) = self.rotated_key(id)? else {
            return Ok(None);
        };
        let current = crate::config::current_endpoint_key(cfg, new).await;
        self.settle_with(id, current, OffsetDateTime::now_utc())
            .map(Some)
    }

    /// [`Self::settle_unconfirmed`], once Identity has said.
    fn settle_with(
        &self,
        endpoint_id: &str,
        current: CurrentKey,
        now: OffsetDateTime,
    ) -> Result<Advanced, ContinuityError> {
        let _one_at_a_time = self.hold()?;
        let file = self
            .rotation_file(endpoint_id)?
            .ok_or_else(|| self.unreadable_rotation("it went away".into()))?;
        let mut advanced = Advanced {
            rotation: Rotation {
                seq: file.seq,
                phase: file.phase.clone(),
            },
            proxy: None,
            identity: None,
            token: None,
        };
        if file.phase != Phase::Unconfirmed {
            return Ok(advanced);
        }
        let new_jkt = file
            .new_key
            .key()
            .map_err(|why| self.unreadable_rotation(why))?
            .jkt();
        match current {
            CurrentKey::Thumbprint(current) if current == new_jkt => {
                self.set_phase(
                    endpoint_id,
                    Phase::Rotated {
                        discard_old_after: rfc3339(now + OLD_KEY_GRACE),
                    },
                    &mut advanced,
                )?;
                self.mark_delivered(endpoint_id, Carrier::Identity, file.seq)?;
            }
            // Not switched: the next start asks again, with a new Challenge.
            CurrentKey::Thumbprint(_) => {
                self.set_phase(endpoint_id, Phase::Published, &mut advanced)?
            }
            CurrentKey::CannotLook(why) | CurrentKey::Failed(why) => advanced.identity = Some(why),
        }
        Ok(advanced)
    }

    /// **The last step: the key rotated to becomes the key file at
    /// `key_path`**, and the rotation file goes. Only once
    /// [`Self::old_key_discardable`] says so -- before that, a session may hold
    /// a token bound to the old key -- and the old key is gone after it,
    /// written over. `Ok(true)` when it was done now.
    ///
    /// **The ID file first**: an ML-DSA key is not read without it, because
    /// its name cannot be derived from it. Then the key, atomically, unless it
    /// is already there (a crash after it, before the rotation file went).
    /// Refused, and nothing changed, when the ID file names another Endpoint
    /// or the key file holds neither key the rotation is between.
    pub fn put_rotated_key_in_place(
        &self,
        key_path: &std::path::Path,
        endpoint_id: &str,
        now: OffsetDateTime,
    ) -> Result<bool, ContinuityError> {
        let _one_at_a_time = self.hold()?;
        if !self.old_key_discardable(endpoint_id, now)? {
            return Ok(false);
        }
        let Some(file) = self.rotation_file(endpoint_id)? else {
            return Ok(false);
        };
        let new = EndpointSigningKey::from(
            file.new_key
                .key()
                .map_err(|why| self.unreadable_rotation(why))?,
        );
        // The key rotated from is the one the statement before names: from
        // seq 2 on, a statement does not carry it.
        let old_jkt = self.read(endpoint_id)?.and_then(|read| {
            read.statements
                .iter()
                .find(|statement| statement.seq + 1 == file.seq)
                .and_then(|statement| jkt_of(&statement.new_jwk))
        });
        let refused = |path: &std::path::Path, why: String| ContinuityError::Unreadable {
            path: path.to_path_buf(),
            why,
        };

        let filed = std::fs::read_to_string(key_path)
            .map(Zeroizing::new)
            .map_err(|e| refused(key_path, e.to_string()))?;
        let filed = EndpointSigningKey::from_key_file(&filed)
            .map_err(|e| refused(key_path, format!("{e:#}")))?
            .jkt();
        let in_place = filed == new.jkt();
        if !in_place && Some(&filed) != old_jkt.as_ref() {
            return Err(refused(
                key_path,
                "it holds neither the key rotated from nor the one rotated to, so it is left \
                 as it is"
                    .to_owned(),
            ));
        }

        let id_path = crate::config::endpoint_id_path(key_path);
        match crate::config::read_endpoint_id(&id_path)
            .map_err(|e| refused(&id_path, format!("{e:#}")))?
        {
            Some(stored) if stored == endpoint_id => {}
            Some(stored) => {
                return Err(refused(
                    &id_path,
                    format!("it names {stored}, and the rotation is of {endpoint_id}"),
                ))
            }
            None => crate::config::write_endpoint_id(&id_path, endpoint_id)
                .map_err(|e| refused(&id_path, format!("{e:#}")))?,
        }
        if !in_place {
            let text = new
                .to_key_file()
                .map_err(|e| refused(key_path, format!("{e:#}")))?;
            write_secret(key_path, text.as_bytes()).map_err(ContinuityError::Write)?;
        }
        let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        match std::fs::remove_file(&self.rotation) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(ContinuityError::Write(e.into())),
        }
    }

    /// Make the history and the sealed next key agree with the rotation file:
    /// append its statement, put its sealed key in place, and record as
    /// delivered what the phase says a carrier took. Each is done only if it
    /// is not already, so a crash between any two of them is mended by the
    /// next call. Held under [`WRITING`].
    fn settle_locally(&self, file: &RotationFile) -> Result<(), ContinuityError> {
        let read = self
            .read(&file.endpoint_id)?
            .ok_or(ContinuityError::NotIssued)?;
        let head = read.head();
        let mut stored = read.stored;
        let mut changed = false;
        if head + 1 == file.seq {
            stored.statements.push(file.statement.clone());
            changed = true;
        } else if head != file.seq {
            return Err(self.unreadable_rotation(format!(
                "it is for seq {}, and the history's head is seq {head}",
                file.seq
            )));
        }
        let took: &[Carrier] = match file.phase {
            Phase::Signed => &[],
            Phase::Published | Phase::Unconfirmed | Phase::Stuck { .. } => &[Carrier::Proxy],
            Phase::Rotated { .. } => &Carrier::ALL,
        };
        for carrier in took {
            let mark = stored.delivered.of(*carrier);
            if *mark < file.seq {
                *mark = file.seq;
                changed = true;
            }
        }
        if changed {
            self.write(&stored)?;
        }
        let in_place = self.sealed().ok();
        if in_place.as_ref() != Some(&file.next_sealed) {
            write_secret(
                &self.next,
                &serde_json::to_vec_pretty(&file.next_sealed).expect("a sealed key serializes"),
            )
            .map_err(ContinuityError::Write)?;
        }
        Ok(())
    }

    fn mark_delivered(
        &self,
        endpoint_id: &str,
        carrier: Carrier,
        seq: u64,
    ) -> Result<(), ContinuityError> {
        let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut now) = self.read(endpoint_id)? {
            let mark = now.stored.delivered.of(carrier);
            *mark = (*mark).max(seq);
            self.write(&now.stored)?;
        }
        Ok(())
    }

    fn set_phase(
        &self,
        endpoint_id: &str,
        phase: Phase,
        advanced: &mut Advanced,
    ) -> Result<(), ContinuityError> {
        let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut file = self
            .rotation_file(endpoint_id)?
            .ok_or_else(|| self.unreadable_rotation("it went away during the rotation".into()))?;
        // The lock keeps anyone else from writing it meanwhile; this says so
        // if something did anyway, rather than writing over what it wrote.
        if file.phase != advanced.rotation.phase {
            return Err(self.unreadable_rotation(format!(
                "it changed underneath this rotation: expected {:?}, found {:?}",
                advanced.rotation.phase, file.phase
            )));
        }
        file.phase = phase.clone();
        write_secret(&self.rotation, &serialize(&file)).map_err(ContinuityError::Write)?;
        count_step(&phase);
        advanced.rotation.phase = phase;
        Ok(())
    }

    fn rotation_file(&self, endpoint_id: &str) -> Result<Option<RotationFile>, ContinuityError> {
        let bytes = match std::fs::read(&self.rotation) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(self.unreadable_rotation(e.to_string())),
        };
        let file: RotationFile =
            serde_json::from_slice(&bytes).map_err(|e| self.unreadable_rotation(e.to_string()))?;
        if file.v != FORMAT_VERSION {
            return Err(self.unreadable_rotation(format!("format version {}", file.v)));
        }
        if file.endpoint_id != endpoint_id {
            return Err(self.unreadable_rotation(format!(
                "it is a rotation of {}, not of {endpoint_id}",
                file.endpoint_id
            )));
        }
        Ok(Some(file))
    }

    /// Take `<key>.rotation.lock`, or say that another call holds it.
    ///
    /// An OS lock on an open file (`flock`, `LockFileEx`): it is per open, so
    /// two calls in one process exclude each other as two processes do, and
    /// it ends with the process.
    fn hold(&self) -> Result<std::fs::File, ContinuityError> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let lock = options
            .open(&self.rotation_lock)
            .map_err(|e| ContinuityError::Unreadable {
                path: self.rotation_lock.clone(),
                why: e.to_string(),
            })?;
        match lock.try_lock() {
            Ok(()) => Ok(lock),
            Err(std::fs::TryLockError::WouldBlock) => Err(ContinuityError::RotationBusy),
            Err(std::fs::TryLockError::Error(e)) => Err(ContinuityError::Unreadable {
                path: self.rotation_lock.clone(),
                why: e.to_string(),
            }),
        }
    }

    /// Remove what an interrupted write of the rotation file left beside it:
    /// `write_secret` writes a temporary file first, and one left by a crash
    /// holds the plaintext seed under a name nothing else ever reads again.
    /// Only under [`Self::hold`], so that no write in progress is taken.
    fn clear_stale_temporaries(&self) {
        let (Some(dir), Some(name)) = (self.rotation.parent(), self.rotation.file_name()) else {
            return;
        };
        let mut prefix = name.to_os_string();
        prefix.push(".");
        let prefix = prefix.to_string_lossy().into_owned();
        let Ok(entries) = std::fs::read_dir(if dir.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            dir
        }) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && name.ends_with(".tmp") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    fn unreadable_rotation(&self, why: String) -> ContinuityError {
        ContinuityError::Unreadable {
            path: self.rotation.clone(),
            why,
        }
    }
}

/// The rotation file's bytes, in a buffer wiped afterwards: it holds a seed.
fn serialize(file: &RotationFile) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(16 * 1024));
    serde_json::to_writer_pretty(&mut *bytes, file).expect("a rotation serializes");
    bytes
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).expect("a time formats as RFC 3339")
}

mod live;
pub use live::{carry_rotation_on, LiveCarriers};

#[cfg(test)]
mod tests;
