//! An Endpoint's own key history: issuing it, keeping it, and handing it to
//! the carriers (Proxy spec §8.6.6; `docs/pqc_key_continuity_plan.md` P4).
//!
//! The initiator side ([`crate::peer`], [`crate::peer_store`]) pins a peer to
//! the head of that peer's history. This is the other side: the Endpoint that
//! is pinned **writes** the history, and has to get it to whoever an
//! initiator reads it from -- the Proxy (`POST /v1/peer/key-log`, served in
//! `video_key_log`) and Identity (the statement rides on a key rotation,
//! §8.12.2, and is served at `GET /v1/endpoints/{id}/key-log`).
//!
//! # What is kept, beside the key
//!
//! - `<key>.key-log.json`: the statements, **as the bytes they were signed
//!   into**, and how far each carrier has acknowledged them. A carrier
//!   compares what it receives with what it holds, so a resend has to be the
//!   same bytes; signing again makes a second statement for the same step,
//!   which is a fork, and a fork tells every initiator to re-pair.
//! - `<key>.next-key.json`: the next key, sealed under a password that is not
//!   kept anywhere ([`isekai_p2p_core::seal`]). The statement at the head
//!   commits to it; it is what the next rotation is signed with.
//! - `<key>.rotation.json`: a rotation under way, or done and not yet put in
//!   place -- including **the key it moves to, in plaintext** ([`rotation`]).
//!
//! # The order
//!
//! **The sealed key is written before the statement, and the statement before
//! anything is sent.** The other way round, a crash in between leaves a
//! published commitment to a key that is nowhere. Once the statement is kept,
//! it is sent as it is, to each carrier, until each has said yes.
//!
//! # Seq 1, and the rotations after it
//!
//! Seq 1 keeps the key: the origin key signs a statement that names itself and
//! commits to the next one, which is what closes the window the origin key
//! alone leaves open (spec "seq 1 の弱さと、その塞ぎ方"). The rotation that
//! changes the key (seq 2 onwards) is [`rotation`].

use std::future::Future;
use std::path::{Path, PathBuf};

use isekai_p2p_core::endpoint::{jwk_thumbprint, EndpointIdentity};
use isekai_p2p_core::identity::IdentityError;
use isekai_p2p_core::key_log::{KeyHistory, Statement};
use isekai_p2p_core::proxy::{ControlPlaneTransport, ProxyClient, ProxyError};
use isekai_p2p_core::seal::{self, NextKey, SealedKey};
// In this module's signatures, so a caller names them from here.
pub use isekai_p2p_core::seal::{KdfParams, SealError};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::config::P2pConfig;
use crate::secret::{create_secret, write_secret};

mod rotation;

/// This Endpoint's own key history, driven from an app's screen.
pub mod app;
pub use rotation::{
    carry_rotation_on, ActiveKeys, Advanced, CurrentKey, KeyInUse, LiveCarriers, Phase,
    RotateAnswer, Rotation, RotationCarriers, OLD_KEY_GRACE,
};

/// Who an Endpoint's history is handed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Carrier {
    /// `POST /v1/peer/key-log`, served to initiators in `video_key_log`.
    Proxy,
    /// The key-rotation route, served at `GET /v1/endpoints/{id}/key-log`.
    Identity,
}

impl Carrier {
    /// Both, in the order they are handed to: the Proxy first, so that the
    /// statement is being served before Identity hears of it.
    pub const ALL: [Carrier; 2] = [Carrier::Proxy, Carrier::Identity];
}

impl std::fmt::Display for Carrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Carrier::Proxy => "the proxy",
            Carrier::Identity => "Identity",
        })
    }
}

/// The shortest password a next key is sealed under, in characters.
///
/// The sealed file can be copied and attacked offline, at whatever pace the
/// attacker's hardware allows; the derivation cost slows each guess, and the
/// password is what decides how many guesses there are.
pub const MIN_PASSWORD_CHARS: usize = 12;

/// How long sealing should take on this device: the plan's "about a second".
pub const SEAL_TARGET: std::time::Duration = std::time::Duration::from_secs(1);

/// Where an Endpoint's history stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// **No statement yet.** Whoever holds the origin key -- including, one
    /// day, whoever recovers it from the public key -- can still write this
    /// Endpoint's seq 1. Worth saying every time the Endpoint starts.
    Unissued,
    /// A history, with its head at `seq`.
    Issued {
        /// The head.
        seq: u64,
        /// The carriers that have not yet acknowledged the head. Until they
        /// have, an initiator reading from them pins nothing new.
        waiting_for: Vec<Carrier>,
        /// The carriers that refused the head for good ([`Handed::Refused`]),
        /// and are not sent it again.
        refused_by: Vec<Carrier>,
    },
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Status::Unissued => f.write_str(
                "not issued: whoever holds this Endpoint's original key can still write its \
                 key history",
            ),
            Status::Issued {
                seq,
                waiting_for,
                refused_by,
            } if waiting_for.is_empty() && refused_by.is_empty() => {
                write!(
                    f,
                    "issued, head at seq {seq}, held by the proxy and Identity"
                )
            }
            Status::Issued {
                seq,
                waiting_for,
                refused_by,
            } => {
                let names = |carriers: &[Carrier], or: &str| {
                    carriers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(or)
                };
                let held: Vec<Carrier> = Carrier::ALL
                    .into_iter()
                    .filter(|c| !waiting_for.contains(c) && !refused_by.contains(c))
                    .collect();
                write!(f, "issued, head at seq {seq}")?;
                if !held.is_empty() {
                    write!(f, ", held by {}", names(&held, " and "))?;
                }
                if !waiting_for.is_empty() {
                    write!(f, ", not yet held by {}", names(waiting_for, " or "))?;
                }
                if !refused_by.is_empty() {
                    write!(
                        f,
                        ", refused for good by {} (not sent again)",
                        names(refused_by, " and ")
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// What handing the history to a carrier came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handed {
    /// The carrier had already acknowledged the head; nothing was sent.
    AlreadyThere,
    /// The carrier holds the history up to `seq` now.
    Accepted {
        /// The head the carrier acknowledged.
        seq: u64,
    },
    /// **The carrier does not take histories yet** (no such route). Kept,
    /// and sent again next time.
    NotYet,
    /// **The carrier holds this history past the head kept here**, up to
    /// `seq`. Not recorded as delivered: whoever signed beyond this device's
    /// head held the sealed next key and its password, and if that was not
    /// the owner, this Endpoint has been taken over. A person has to look.
    Ahead {
        /// The head the carrier holds.
        seq: u64,
    },
    /// **The carrier holds a different statement for a step of this
    /// history: a fork.** Whoever wrote it holds a key with authority over
    /// this Endpoint -- the origin key, before seq 1 was out -- and every
    /// initiator that sees both refuses to connect. Not something to retry
    /// past: the way out is a new Endpoint ID, which means pairing again.
    Fork(String),
    /// **The carrier will not take this Endpoint's history at all**, for a
    /// reason that waiting does not change: Identity does not rotate an
    /// `ephemeral` Endpoint (`403 key-rotation-not-allowed`, Identity spec
    /// §4.4.8), and seq 1 reaches it only as a rotation. Recorded against the
    /// head, so that starting again does not send it again; the other carrier
    /// still serves it. [`KeyContinuity::hand_again`] sends it anyway, for
    /// when the cause was something a person has since fixed.
    Refused(String),
    /// Anything else -- unreachable, refused for a reason that may pass.
    /// Kept, and sent again next time.
    Failed(String),
}

impl Handed {
    /// Whether a person has to look: a fork, or a history moved on elsewhere.
    /// Neither goes away by sending again.
    pub fn needs_attention(&self) -> bool {
        matches!(self, Handed::Fork(_) | Handed::Ahead { .. })
    }
}

impl std::fmt::Display for Handed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Handed::AlreadyThere => f.write_str("already held"),
            Handed::Accepted { seq } => write!(f, "accepted (head at seq {seq})"),
            Handed::NotYet => {
                f.write_str("does not take key histories yet; kept, and sent again next start")
            }
            Handed::Ahead { seq } => write!(
                f,
                "holds this history up to seq {seq}, past the head kept here: somebody rotated \
                 with the sealed next key. If that was not you, this Endpoint has been taken \
                 over -- revoke it and pair again under a new ID"
            ),
            Handed::Fork(why) => write!(
                f,
                "holds a different statement for this history ({why}): somebody else holds a \
                 key with authority over this Endpoint. Initiators that see both will refuse \
                 it -- pair again under a new ID"
            ),
            Handed::Refused(why) => write!(
                f,
                "will not take this Endpoint's key history ({why}); not sent again. The other \
                 carrier still serves it"
            ),
            Handed::Failed(why) => write!(f, "failed ({why}); kept, and sent again next start"),
        }
    }
}

/// Refuse a password shorter than [`MIN_PASSWORD_CHARS`].
///
/// [`KeyContinuity::issue_first`] does this too; it is here so that a caller
/// can say so before spending a second on [`KdfParams::calibrate`].
pub fn check_password(password: &[u8]) -> Result<(), ContinuityError> {
    if String::from_utf8_lossy(password).chars().count() < MIN_PASSWORD_CHARS {
        return Err(ContinuityError::WeakPassword);
    }
    Ok(())
}

/// A sealed next key that opened, and is the one the head commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedNextKey {
    /// Its JOSE `alg`: `ML-DSA-65`, or `ES256` for a history issued before
    /// ML-DSA.
    pub alg: &'static str,
}

impl CheckedNextKey {
    /// Whether Identity will take this key as a rotation target. **Never for
    /// ES256** (Identity spec §4.4.6), and the commitment cannot be changed:
    /// such a history ends at its head, and the Endpoint has to be paired
    /// again under a new ID before its key can be replaced.
    pub fn rotates_at_identity(&self) -> bool {
        self.alg != "ES256"
    }
}

impl std::fmt::Display for CheckedNextKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.rotates_at_identity() {
            write!(f, "an {} key", self.alg)
        } else {
            write!(
                f,
                "an {} key, which Identity never takes as a rotation target: this history \
                 cannot move to a new key, and replacing this Endpoint's key means pairing \
                 again under a new ID",
                self.alg
            )
        }
    }
}

/// What reading, issuing or exporting the history failed on.
#[derive(Debug, thiserror::Error)]
pub enum ContinuityError {
    /// The password is shorter than [`MIN_PASSWORD_CHARS`].
    #[error("the password has to be at least {MIN_PASSWORD_CHARS} characters")]
    WeakPassword,
    /// There is a history already; seq 1 is written once.
    #[error("this Endpoint's key history is already issued (head at seq {seq})")]
    AlreadyIssued {
        /// The head.
        seq: u64,
    },
    /// The key in use is not the one the Endpoint ID derives from, so it
    /// cannot sign seq 1.
    #[error(
        "the key in use is not the one {endpoint_id} was made from, so it cannot start \
         the key history; this Endpoint has to be paired again under a new ID"
    )]
    NotTheOrigin {
        /// The Endpoint.
        endpoint_id: String,
    },
    /// A sealed next key is kept but no history is: seq 1 may have been
    /// issued and its history lost, and then this file is the only key that
    /// can continue it. Never replaced on its own.
    #[error(
        "a sealed next key is already at {}, with no key history beside it. If this \
         Endpoint's seq 1 was ever handed to the proxy or Identity, that file is the only \
         key that can continue it: keep it, and restore the history. If it never was \
         (an earlier attempt stopped before it was sent), move the file aside and issue \
         again",
        path.display()
    )]
    NextKeyWithoutHistory {
        /// The sealed key.
        path: PathBuf,
    },
    /// The export destination already exists; it is left as it was.
    #[error("{} already exists; the sealed next key is written only to a new file", path.display())]
    ExportExists {
        /// The destination.
        path: PathBuf,
    },
    /// The history has not been issued, so there is nothing to export.
    #[error("this Endpoint's key history is not issued yet")]
    NotIssued,
    /// A file is there but cannot be used.
    #[error("{}: {why}", path.display())]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        why: String,
    },
    /// Sealing or opening the next key failed.
    #[error(transparent)]
    Seal(#[from] SealError),
    /// The sealed next key opened, but it is not the key the head commits
    /// to.
    #[error("the sealed next key is not the one the key history commits to")]
    NextKeyMismatch,
    /// Writing failed.
    #[error("{0:#}")]
    Write(anyhow::Error),
    /// A rotation is kept already -- under way, or done and waiting for its
    /// key to be put in place (P6). One at a time.
    #[error("a rotation to seq {seq} is kept already; it has to finish before another can start")]
    RotationKept {
        /// The statement it makes the head.
        seq: u64,
    },
    /// This history cannot rotate, and waiting does not change that.
    #[error("this Endpoint's key cannot be rotated: {0}")]
    CannotRotate(String),
    /// A carrier does not hold the head yet, and has to before the key can
    /// be rotated past it.
    #[error(
        "{carrier} does not hold seq {seq} of this key history yet; hand it over first \
         (`--key-log send`), then rotate"
    )]
    NotHeldYet {
        /// The carrier.
        carrier: Carrier,
        /// The head it does not hold.
        seq: u64,
    },
    /// Another call is advancing or starting a rotation of this Endpoint
    /// right now.
    #[error("another process is rotating this Endpoint's key right now")]
    RotationBusy,
}

/// The history file, as written.
#[derive(Serialize, Deserialize)]
struct Stored {
    endpoint_id: String,
    /// **Raw**, so that what was signed is what is kept and sent.
    statements: Vec<Box<RawValue>>,
    #[serde(default)]
    delivered: Delivered,
    /// The head each carrier refused for good ([`Handed::Refused`]); 0 for
    /// none.
    #[serde(default)]
    refused: Delivered,
}

/// A head per carrier: the one it acknowledged, or the one it refused.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
struct Delivered {
    #[serde(default)]
    proxy: u64,
    #[serde(default)]
    identity: u64,
}

impl Delivered {
    fn of(&mut self, carrier: Carrier) -> &mut u64 {
        match carrier {
            Carrier::Proxy => &mut self.proxy,
            Carrier::Identity => &mut self.identity,
        }
    }
}

/// A history, read and checked.
struct Read {
    stored: Stored,
    statements: Vec<Statement>,
}

impl Read {
    fn head(&self) -> u64 {
        self.statements.last().map_or(0, |s| s.seq)
    }
}

/// Serializes the read-modify-write of one history within this process.
///
/// **Between processes, nothing that matters rests on it.** Issuing creates
/// both files exclusively, so a second process issuing at the same moment
/// fails instead of mixing its key with the other's statement. What two
/// processes can still race on is the record of which carrier has the head,
/// and losing one of those costs a resend, which every carrier takes as a
/// success.
static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One Endpoint's history, kept beside its key.
#[derive(Debug, Clone)]
pub struct KeyContinuity {
    log: PathBuf,
    next: PathBuf,
    rotation: PathBuf,
    rotation_lock: PathBuf,
}

/// `<key>` with `suffix` added to its file name.
fn beside(key_path: &Path, suffix: &str) -> PathBuf {
    let mut name = key_path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    key_path.with_file_name(name)
}

impl KeyContinuity {
    /// The history kept beside the key at `key_path`.
    pub fn beside(key_path: &Path) -> Self {
        Self {
            log: beside(key_path, ".key-log.json"),
            next: beside(key_path, ".next-key.json"),
            rotation: beside(key_path, ".rotation.json"),
            rotation_lock: beside(key_path, ".rotation.lock"),
        }
    }

    /// The history file.
    pub fn log_path(&self) -> &Path {
        &self.log
    }

    /// The sealed next key.
    pub fn next_key_path(&self) -> &Path {
        &self.next
    }

    /// Where the history stands.
    pub fn status(&self, endpoint_id: &str) -> Result<Status, ContinuityError> {
        Ok(match self.read(endpoint_id)? {
            None => Status::Unissued,
            Some(read) => {
                let head = read.head();
                let mut delivered = read.stored.delivered;
                let mut refused = read.stored.refused;
                let (mut waiting_for, mut refused_by) = (Vec::new(), Vec::new());
                for carrier in Carrier::ALL {
                    if *delivered.of(carrier) >= head {
                        continue;
                    }
                    if *refused.of(carrier) >= head {
                        refused_by.push(carrier);
                    } else {
                        waiting_for.push(carrier);
                    }
                }
                Status::Issued {
                    seq: head,
                    waiting_for,
                    refused_by,
                }
            }
        })
    }

    /// **Issue seq 1**: keep the key, and commit to a new next key sealed
    /// under `password`.
    ///
    /// Nothing is sent; [`Self::hand_to_proxy`] and
    /// [`Self::hand_to_identity`] do that, and can be called again until both
    /// say yes. `params` is the cost of deriving the sealing key, normally
    /// [`KdfParams::calibrate`]d on this device.
    pub fn issue_first(
        &self,
        endpoint: &EndpointIdentity,
        password: &[u8],
        params: KdfParams,
    ) -> Result<Status, ContinuityError> {
        let id = endpoint.endpoint_id();
        check_password(password)?;
        let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(read) = self.read(id)? {
            return Err(ContinuityError::AlreadyIssued { seq: read.head() });
        }
        // The origin is the key the ID derives from: EC, or ML-DSA for an
        // Endpoint registered with it. A key rotated to never is.
        let origin = endpoint.key();
        if !endpoint.is_first_key() {
            return Err(ContinuityError::NotTheOrigin {
                endpoint_id: id.to_owned(),
            });
        }
        // Said before the password is spent on anything.
        if self.next.exists() {
            return Err(ContinuityError::NextKeyWithoutHistory {
                path: self.next.clone(),
            });
        }

        // The sealed key first: a statement committing to a key that is not
        // kept anywhere can never be followed.
        //
        // **Created, never replaced.** A sealed key with no history beside it
        // may be the only key that can continue a seq 1 already published --
        // the history lost, or restored from an older backup -- and another
        // process issuing at the same moment must not have its key swapped
        // underneath its statement. The in-process lock does not reach
        // either; an exclusive create does.
        //
        // **ML-DSA-65, not EC.** The commitment cannot be changed later, and
        // Identity never rotates to ES256 (Identity spec §4.4.6): a history
        // committed to an EC key could never rotate there.
        let next = NextKey::generate();
        let sealed = seal::seal(&next, id, 1, password, params)?;
        let created = create_secret(
            &self.next,
            &serde_json::to_vec_pretty(&sealed).expect("a sealed key serializes"),
        )
        .map_err(ContinuityError::Write)?;
        if !created {
            return Err(ContinuityError::NextKeyWithoutHistory {
                path: self.next.clone(),
            });
        }

        let thumbprint = jwk_thumbprint(&next.public_jwk()).expect("a generated key has one");
        let statement = Statement::sign(id, 1, &origin.jkt(), Some(origin), origin, &thumbprint);
        // Checked by the rules an initiator applies, before anything is kept.
        KeyHistory::new(id)
            .apply(std::slice::from_ref(&statement))
            .map_err(|e| ContinuityError::Write(anyhow::anyhow!("the new statement: {e}")))?;
        let raw = RawValue::from_string(
            serde_json::to_string(&statement).expect("a statement serializes"),
        )
        .expect("a serialized statement is JSON");
        let stored = Stored {
            endpoint_id: id.to_owned(),
            statements: vec![raw],
            delivered: Delivered::default(),
            refused: Delivered::default(),
        };
        // Created too: whoever made the sealed key above is the only one
        // that gets here, so a history already there is not this run's.
        let created = create_secret(
            &self.log,
            &serde_json::to_vec_pretty(&stored).expect("a key history serializes"),
        )
        .map_err(ContinuityError::Write)?;
        if !created {
            return Err(ContinuityError::Unreadable {
                path: self.log.clone(),
                why: "a key history appeared while seq 1 was being issued".into(),
            });
        }
        self.status(id)
    }

    /// Check that `password` opens the sealed next key, and that it is the
    /// key the head commits to.
    ///
    /// For saying, before the day it is needed, that the password written
    /// down is the right one. Says what kind of key it is, since a history
    /// issued before ML-DSA committed to one that cannot be rotated to.
    pub fn check_next_key(
        &self,
        endpoint_id: &str,
        password: &[u8],
    ) -> Result<CheckedNextKey, ContinuityError> {
        let read = self.read(endpoint_id)?.ok_or(ContinuityError::NotIssued)?;
        let head = read
            .statements
            .last()
            .expect("a kept history is never empty");
        let sealed = self.sealed()?;
        let next = sealed.open(endpoint_id, head.seq, password)?;
        let thumbprint =
            jwk_thumbprint(&next.public_jwk()).map_err(|_| ContinuityError::NextKeyMismatch)?;
        if isekai_p2p_core::key_log::next_digest(&thumbprint) != head.next_digest {
            return Err(ContinuityError::NextKeyMismatch);
        }
        Ok(CheckedNextKey {
            alg: next.alg().as_str(),
        })
    }

    /// Copy the sealed next key to `dest`, for keeping off the device.
    ///
    /// Sealed as it is: the password is still needed to use it. The copy is
    /// what lets a new device continue the history if this one is lost.
    pub fn export_next_key(&self, endpoint_id: &str, dest: &Path) -> Result<(), ContinuityError> {
        let read = self.read(endpoint_id)?.ok_or(ContinuityError::NotIssued)?;
        let sealed = self.sealed()?;
        if sealed.endpoint_id != endpoint_id || sealed.seq != read.head() {
            return Err(ContinuityError::Unreadable {
                path: self.next.clone(),
                why: format!(
                    "it is for {} seq {}, and the history's head is seq {}",
                    sealed.endpoint_id,
                    sealed.seq,
                    read.head()
                ),
            });
        }
        // **Created, never written over.** The destination is whatever a
        // person typed, and a slip that names the Endpoint key or its history
        // would otherwise replace it with this file.
        let created = create_secret(
            dest,
            &serde_json::to_vec_pretty(&sealed).expect("a sealed key serializes"),
        )
        .map_err(ContinuityError::Write)?;
        if !created {
            return Err(ContinuityError::ExportExists {
                path: dest.to_path_buf(),
            });
        }
        Ok(())
    }

    /// Hand the history to the proxy `proxy` talks to.
    ///
    /// The whole history goes: the Proxy ignores what it already holds, and
    /// a Proxy that lost it gets it back.
    pub async fn hand_to_proxy<T: ControlPlaneTransport>(
        &self,
        endpoint_id: &str,
        proxy: &ProxyClient<T>,
    ) -> Result<Handed, ContinuityError> {
        self.hand(endpoint_id, Carrier::Proxy, |statements| async move {
            let all: Vec<&RawValue> = statements.iter().map(|s| s.raw.as_ref()).collect();
            // No attestation: seq 1 keeps the key, and the one being served
            // carries over.
            match proxy.publish_key_log(&all, None).await {
                Ok(Some(published)) => Handed::Accepted { seq: published.seq },
                Ok(None) => Handed::NotYet,
                Err(e @ ProxyError::Problem { status: 409, .. })
                    if e.kind() == Some("key-log-conflict") =>
                {
                    Handed::Fork(e.to_string())
                }
                Err(e) => Handed::Failed(e.to_string()),
            }
        })
        .await
    }

    /// Hand the history to every carrier that does not hold the head yet:
    /// the Proxy, then Identity. A carrier that refused the head for good
    /// ([`Handed::Refused`]) is not sent it again.
    ///
    /// For an Endpoint starting up, and right after [`Self::issue_first`].
    /// Takes an Endpoint Token of its own for the Proxy. A carrier that cannot
    /// be reached is [`Handed::Failed`] rather than an error, so the other is
    /// still tried. `Ok(empty)` when nothing is waiting, or nothing is issued,
    /// or the head is a rotation's ([`Self::advance_rotation`] hands that).
    pub async fn hand_to_carriers(
        &self,
        cfg: &P2pConfig,
    ) -> Result<Vec<(Carrier, Handed)>, ContinuityError> {
        if self.rotating(cfg.endpoint.endpoint_id())? {
            return Ok(Vec::new());
        }
        let waiting = match self.status(cfg.endpoint.endpoint_id())? {
            Status::Unissued => return Ok(Vec::new()),
            Status::Issued { waiting_for, .. } => waiting_for,
        };
        self.hand_to(cfg, waiting).await
    }

    /// Whether the head is a rotation's statement, which goes to the Proxy
    /// with an attestation by the new key and to Identity as the rotation
    /// itself -- [`Self::advance_rotation`]'s to hand over, not this file's.
    fn rotating(&self, endpoint_id: &str) -> Result<bool, ContinuityError> {
        Ok(match self.rotation(endpoint_id)? {
            None => false,
            Some(rotation) => self
                .read(endpoint_id)?
                .is_some_and(|read| read.head() == rotation.seq),
        })
    }

    /// [`Self::hand_to_carriers`], and to the carriers that refused the head
    /// for good too: for a person who has fixed what the refusal was about,
    /// or wants to see that it still stands. A refusal again is recorded
    /// again; a yes is recorded as delivered.
    pub async fn hand_again(
        &self,
        cfg: &P2pConfig,
    ) -> Result<Vec<(Carrier, Handed)>, ContinuityError> {
        if self.rotating(cfg.endpoint.endpoint_id())? {
            return Ok(Vec::new());
        }
        let carriers = match self.status(cfg.endpoint.endpoint_id())? {
            Status::Unissued => return Ok(Vec::new()),
            Status::Issued {
                waiting_for,
                refused_by,
                ..
            } => Carrier::ALL
                .into_iter()
                .filter(|c| waiting_for.contains(c) || refused_by.contains(c))
                .collect(),
        };
        self.hand_to(cfg, carriers).await
    }

    async fn hand_to(
        &self,
        cfg: &P2pConfig,
        carriers: Vec<Carrier>,
    ) -> Result<Vec<(Carrier, Handed)>, ContinuityError> {
        let id = cfg.endpoint.endpoint_id();
        let mut handed = Vec::new();
        for carrier in carriers {
            let outcome = match carrier {
                Carrier::Proxy => match crate::config::issue_endpoint_token(cfg).await {
                    Err(e) => Handed::Failed(format!("no endpoint token: {e}")),
                    Ok(token) => match crate::config::proxy_client(cfg, &token.endpoint_token) {
                        Err(e) => Handed::Failed(format!("{e:#}")),
                        Ok(proxy) => self.hand_to_proxy(id, &proxy).await?,
                    },
                },
                Carrier::Identity => self.hand_to_identity(cfg).await?,
            };
            handed.push((carrier, outcome));
        }
        Ok(handed)
    }

    /// Hand the head statement to Identity, the way `cfg` authenticates.
    ///
    /// Identity takes a statement only with a key rotation, so seq 1 -- which
    /// keeps the key -- goes as a rotation from the current key to itself.
    pub async fn hand_to_identity(&self, cfg: &P2pConfig) -> Result<Handed, ContinuityError> {
        let endpoint = &cfg.endpoint;
        let current = endpoint.key().jkt();
        self.hand(
            endpoint.endpoint_id(),
            Carrier::Identity,
            |statements| async move {
                let head = statements.last().expect("a kept history is never empty");
                if head.statement.seq != 1
                    || jkt_of(&head.statement.new_jwk).as_deref() != Some(&current)
                {
                    // A later statement reaches Identity as the rotation it
                    // records (`advance_rotation`), and only that way.
                    return Handed::Failed(format!(
                        "seq {} goes to Identity with the rotation that makes it the head; only \
                         a seq 1 that keeps the key in use is handed over on its own",
                        head.statement.seq
                    ));
                }
                match crate::config::hand_identity_statement(cfg, &head.raw).await {
                    Ok(accepted) => Handed::Accepted { seq: accepted.seq },
                    Err(e) => identity_refusal(&e),
                }
            },
        )
        .await
    }

    /// Send what is kept to `carrier` unless it already has the head, and
    /// record it when it says yes -- or when it refuses for good.
    async fn hand<F, Fut>(
        &self,
        endpoint_id: &str,
        carrier: Carrier,
        send: F,
    ) -> Result<Handed, ContinuityError>
    where
        F: FnOnce(Vec<Kept>) -> Fut,
        Fut: Future<Output = Handed>,
    {
        let Some(read) = self.read(endpoint_id)? else {
            return Err(ContinuityError::NotIssued);
        };
        let head = read.head();
        let mut delivered = read.stored.delivered;
        if *delivered.of(carrier) >= head {
            return Ok(Handed::AlreadyThere);
        }
        let kept = read
            .stored
            .statements
            .into_iter()
            .zip(read.statements)
            .map(|(raw, statement)| Kept { raw, statement })
            .collect();
        let handed = send(kept).await;
        if let Handed::Refused(_) = handed {
            let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut now) = self.read(endpoint_id)? {
                let mark = now.stored.refused.of(carrier);
                *mark = (*mark).max(head);
                self.write(&now.stored)?;
            }
        }
        if let Handed::Accepted { seq } = handed {
            if seq < head {
                return Ok(Handed::Failed(format!(
                    "{carrier} answered with seq {seq}, behind the head at seq {head}"
                )));
            }
            // **Somebody else moved this history on.** The carrier ignored
            // what it already held and kept its longer history; the key this
            // device holds is no longer the head, and whoever signed past it
            // held the sealed next key and its password.
            if seq > head {
                return Ok(Handed::Ahead { seq });
            }
            // Read again under the lock: the other carrier may have been
            // recorded meanwhile.
            let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut now) = self.read(endpoint_id)? {
                let mark = now.stored.delivered.of(carrier);
                *mark = (*mark).max(head);
                self.write(&now.stored)?;
            }
        }
        Ok(handed)
    }

    fn sealed(&self) -> Result<SealedKey, ContinuityError> {
        let unreadable = |why: String| ContinuityError::Unreadable {
            path: self.next.clone(),
            why,
        };
        let bytes = std::fs::read(&self.next).map_err(|e| unreadable(e.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|e| unreadable(e.to_string()))
    }

    /// The history, checked from the root, or `None` when there is none.
    fn read(&self, endpoint_id: &str) -> Result<Option<Read>, ContinuityError> {
        let unreadable = |why: String| ContinuityError::Unreadable {
            path: self.log.clone(),
            why,
        };
        let bytes = match std::fs::read(&self.log) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(unreadable(e.to_string())),
        };
        let stored: Stored =
            serde_json::from_slice(&bytes).map_err(|e| unreadable(e.to_string()))?;
        if stored.endpoint_id != endpoint_id {
            return Err(unreadable(format!(
                "it is the history of {}, not of {endpoint_id}",
                stored.endpoint_id
            )));
        }
        if stored.statements.is_empty() {
            return Ok(None);
        }
        let statements = stored
            .statements
            .iter()
            .map(|raw| serde_json::from_str::<Statement>(raw.get()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| unreadable(e.to_string()))?;
        KeyHistory::new(endpoint_id)
            .apply(&statements)
            .map_err(|e| unreadable(e.to_string()))?;
        Ok(Some(Read { stored, statements }))
    }

    fn write(&self, stored: &Stored) -> Result<(), ContinuityError> {
        write_secret(
            &self.log,
            &serde_json::to_vec_pretty(stored).expect("a key history serializes"),
        )
        .map_err(ContinuityError::Write)
    }
}

/// A statement as kept: its bytes, and what they say.
struct Kept {
    raw: Box<RawValue>,
    statement: Statement,
}

fn jkt_of(jwk: &serde_json::Value) -> Option<String> {
    use base64::Engine as _;
    jwk_thumbprint(jwk)
        .ok()
        .map(|t| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t))
}

/// What an Identity refusal means for the statement.
fn identity_refusal(error: &anyhow::Error) -> Handed {
    let Some(identity) = error.downcast_ref::<IdentityError>() else {
        return Handed::Failed(format!("{error:#}"));
    };
    match (identity.status(), identity.kind().as_deref()) {
        (Some(409), Some("key-log-conflict")) => Handed::Fork(identity.to_string()),
        // Seen on the testbed for an `ephemeral` Endpoint (§4.4.8), which is
        // never rotated and so never takes a statement. The same answer comes
        // for a caller that is not the owner -- but a credential that issues
        // this Endpoint's tokens is the owner's, and the key-count limit does
        // not apply to a rotation that keeps the key. Either way, starting
        // again does not change it.
        (Some(403), Some("key-rotation-not-allowed")) => Handed::Refused(identity.to_string()),
        // An Identity from before §8.12.7: no such route. A `404` that names
        // the Endpoint is a different matter, and not one that waiting fixes.
        (Some(404), Some("endpoint-not-found")) => Handed::Failed(identity.to_string()),
        (Some(404 | 405), _) => Handed::NotYet,
        _ => Handed::Failed(identity.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_p2p_core::endpoint::EndpointKey;

    const CHEAP: KdfParams = KdfParams {
        m_kib: seal::MIN_M_KIB,
        t: 1,
        p: 1,
    };

    fn scratch(name: &str) -> (PathBuf, KeyContinuity) {
        let dir = std::env::temp_dir().join(format!(
            "isekai-key-continuity-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("endpoint.pem");
        let kept = KeyContinuity::beside(&key);
        (dir, kept)
    }

    #[test]
    fn nothing_kept_is_unissued() {
        let (dir, kept) = scratch("unissued");
        let endpoint = EndpointIdentity::generate();
        assert_eq!(
            kept.status(endpoint.endpoint_id()).unwrap(),
            Status::Unissued
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Seq 1 keeps the key, commits to a sealed next key that the password
    /// opens, and waits for both carriers.
    #[test]
    fn seq_1_keeps_the_key_and_commits_to_the_sealed_one() {
        let (dir, kept) = scratch("issue");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        let status = kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        assert_eq!(
            status,
            Status::Issued {
                seq: 1,
                waiting_for: vec![Carrier::Proxy, Carrier::Identity],
                refused_by: Vec::new(),
            }
        );
        let read = kept.read(id).unwrap().unwrap();
        assert_eq!(read.statements[0].new_jwk, endpoint.public_jwk());
        let checked = kept.check_next_key(id, b"twelve chars").unwrap();
        assert_eq!(checked.alg, "ML-DSA-65");
        assert!(checked.rotates_at_identity());
        // The commitment is to an AKP key.
        let sealed: SealedKey =
            serde_json::from_slice(&std::fs::read(kept.next_key_path()).unwrap()).unwrap();
        let next = sealed.open(id, 1, b"twelve chars").unwrap();
        assert_eq!(next.public_jwk()["kty"], "AKP");
        assert!(matches!(
            kept.check_next_key(id, b"not the password"),
            Err(ContinuityError::Seal(SealError::WrongPasswordOrDamaged))
        ));
        assert!(matches!(
            kept.issue_first(&endpoint, b"twelve chars", CHEAP),
            Err(ContinuityError::AlreadyIssued { seq: 1 })
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_short_password_is_refused_before_anything_is_written() {
        let (dir, kept) = scratch("short");
        let endpoint = EndpointIdentity::generate();
        assert!(matches!(
            kept.issue_first(&endpoint, b"eleven char", CHEAP),
            Err(ContinuityError::WeakPassword)
        ));
        assert!(!kept.next_key_path().exists());
        // Characters, not bytes.
        assert!(matches!(
            kept.issue_first(&endpoint, "パスワード".as_bytes(), CHEAP),
            Err(ContinuityError::WeakPassword)
        ));
        // The same floor, for a caller that says so before calibrating.
        assert!(matches!(
            check_password(b"eleven char"),
            Err(ContinuityError::WeakPassword)
        ));
        check_password(b"twelve chars").unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A history issued before ML-DSA, committed to an EC next key: it still
    /// opens, and says that it cannot move on.
    #[test]
    fn an_ec_commitment_is_said_to_be_a_dead_end() {
        let (dir, kept) = scratch("ec");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        let origin = endpoint.key().as_ec().unwrap();
        let next = NextKey::Es256(EndpointKey::generate());
        let sealed = seal::seal(&next, id, 1, b"twelve chars", CHEAP).unwrap();
        std::fs::write(kept.next_key_path(), serde_json::to_vec(&sealed).unwrap()).unwrap();
        let thumbprint = jwk_thumbprint(&next.public_jwk()).unwrap();
        let statement = Statement::sign(id, 1, &origin.jkt(), Some(origin), origin, &thumbprint);
        let stored = Stored {
            endpoint_id: id.to_owned(),
            statements: vec![
                RawValue::from_string(serde_json::to_string(&statement).unwrap()).unwrap(),
            ],
            delivered: Delivered::default(),
            refused: Delivered::default(),
        };
        std::fs::write(kept.log_path(), serde_json::to_vec(&stored).unwrap()).unwrap();

        let checked = kept.check_next_key(id, b"twelve chars").unwrap();
        assert_eq!(checked.alg, "ES256");
        assert!(!checked.rotates_at_identity());
        assert!(checked.to_string().contains("pairing again"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An Endpoint whose first key is ML-DSA-65 issues seq 1 with it: the
    /// history verifies from that key as its root, as a carrier and an
    /// initiator check it, and the sealed next key opens.
    #[test]
    fn an_ml_dsa_first_key_issues_seq_1() {
        let (dir, kept) = scratch("ml-dsa-origin");
        let endpoint =
            EndpointIdentity::generate_with(isekai_p2p_core::endpoint::KeyAlg::MlDsa65).unwrap();
        let id = endpoint.endpoint_id();
        let status = kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        assert!(matches!(status, Status::Issued { seq: 1, .. }), "{status}");

        let read = kept.read(id).unwrap().unwrap();
        assert_eq!(read.statements[0].prev_jwk, Some(endpoint.public_jwk()));
        let history = isekai_p2p_core::key_log::KeyHistory::new(id)
            .apply(&read.statements)
            .expect("verifies from the ML-DSA root");
        assert_eq!(history.head().seq, 1);

        assert_eq!(
            kept.check_next_key(id, b"twelve chars").unwrap().alg,
            "ML-DSA-65"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A key that replaced the origin without a statement cannot start the
    /// history: seq 1 is the origin's to sign.
    #[test]
    fn only_the_origin_key_issues_seq_1() {
        let (dir, kept) = scratch("origin");
        let id = EndpointKey::generate().derive_endpoint_id();
        let replaced = EndpointIdentity::new(id, EndpointKey::generate()).unwrap();
        assert!(matches!(
            kept.issue_first(&replaced, b"twelve chars", CHEAP),
            Err(ContinuityError::NotTheOrigin { .. })
        ));
        assert!(!kept.next_key_path().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A carrier gets the bytes that were kept; once it says yes it is not
    /// asked again, and the other carrier still is.
    #[tokio::test]
    async fn a_carrier_gets_the_kept_bytes_until_it_says_yes() {
        let (dir, kept) = scratch("hand");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        let on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(kept.log_path()).unwrap()).unwrap();
        let stored: Stored =
            serde_json::from_slice(&std::fs::read(kept.log_path()).unwrap()).unwrap();
        let bytes = stored.statements[0].get().to_owned();
        assert!(on_disk["statements"][0].is_object());

        // Not yet, then a failure: nothing recorded either time.
        for answer in [Handed::NotYet, Handed::Failed("down".into())] {
            let got = kept
                .hand(id, Carrier::Proxy, |_| async { answer.clone() })
                .await
                .unwrap();
            assert_eq!(got, answer);
        }
        let sent = kept
            .hand(id, Carrier::Proxy, |statements| {
                assert_eq!(statements[0].raw.get(), bytes);
                async { Handed::Accepted { seq: 1 } }
            })
            .await
            .unwrap();
        assert_eq!(sent, Handed::Accepted { seq: 1 });
        assert_eq!(
            kept.hand(id, Carrier::Proxy, |_| async { unreachable!() })
                .await
                .unwrap(),
            Handed::AlreadyThere
        );
        assert_eq!(
            kept.status(id).unwrap(),
            Status::Issued {
                seq: 1,
                waiting_for: vec![Carrier::Identity],
                refused_by: Vec::new(),
            }
        );
        // Rewriting the file kept the statement's bytes.
        let stored: Stored =
            serde_json::from_slice(&std::fs::read(kept.log_path()).unwrap()).unwrap();
        assert_eq!(stored.statements[0].get(), bytes);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A sealed key with no history beside it is never replaced: it may be
    /// all that can continue a published seq 1.
    #[test]
    fn a_lone_sealed_key_is_not_replaced() {
        let (dir, kept) = scratch("lone");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        let sealed = std::fs::read(kept.next_key_path()).unwrap();
        std::fs::remove_file(kept.log_path()).unwrap();
        assert_eq!(kept.status(id).unwrap(), Status::Unissued);
        assert!(matches!(
            kept.issue_first(&endpoint, b"twelve chars", CHEAP),
            Err(ContinuityError::NextKeyWithoutHistory { .. })
        ));
        assert_eq!(std::fs::read(kept.next_key_path()).unwrap(), sealed);
        assert!(!kept.log_path().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A carrier holding more than this device does is not a delivery.
    #[tokio::test]
    async fn a_carrier_ahead_of_the_head_is_not_a_delivery() {
        let (dir, kept) = scratch("ahead");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        let got = kept
            .hand(id, Carrier::Proxy, |_| async {
                Handed::Accepted { seq: 2 }
            })
            .await
            .unwrap();
        assert_eq!(got, Handed::Ahead { seq: 2 });
        assert!(matches!(
            kept.status(id).unwrap(),
            Status::Issued { waiting_for, .. } if waiting_for.contains(&Carrier::Proxy)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A fork is reported and not recorded as delivered.
    #[tokio::test]
    async fn a_fork_is_not_recorded_as_delivered() {
        let (dir, kept) = scratch("fork");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        let got = kept
            .hand(id, Carrier::Identity, |_| async {
                Handed::Fork("409".into())
            })
            .await
            .unwrap();
        assert_eq!(got, Handed::Fork("409".into()));
        assert!(matches!(
            kept.status(id).unwrap(),
            Status::Issued { waiting_for, .. } if waiting_for.contains(&Carrier::Identity)
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A carrier that refuses for good is recorded against the head and not
    /// waited for again; the other carrier still is, and a later yes from
    /// the refusing one still counts.
    #[tokio::test]
    async fn a_refusal_for_good_is_not_waited_for() {
        let (dir, kept) = scratch("refused");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        let got = kept
            .hand(id, Carrier::Identity, |_| async {
                Handed::Refused("403".into())
            })
            .await
            .unwrap();
        assert_eq!(got, Handed::Refused("403".into()));
        assert!(!got.needs_attention());
        let status = kept.status(id).unwrap();
        assert_eq!(
            status,
            Status::Issued {
                seq: 1,
                waiting_for: vec![Carrier::Proxy],
                refused_by: vec![Carrier::Identity],
            }
        );
        assert_eq!(
            status.to_string(),
            "issued, head at seq 1, not yet held by the proxy, refused for good by Identity \
             (not sent again)"
        );
        kept.hand(id, Carrier::Proxy, |_| async {
            Handed::Accepted { seq: 1 }
        })
        .await
        .unwrap();
        assert_eq!(
            kept.status(id).unwrap().to_string(),
            "issued, head at seq 1, held by the proxy, refused for good by Identity \
             (not sent again)"
        );
        // Sent directly, it still goes; a yes clears the refusal.
        kept.hand(id, Carrier::Identity, |_| async {
            Handed::Accepted { seq: 1 }
        })
        .await
        .unwrap();
        assert_eq!(
            kept.status(id).unwrap().to_string(),
            "issued, head at seq 1, held by the proxy and Identity"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The exported file is the sealed key as kept, for the head.
    #[test]
    fn the_exported_next_key_is_the_sealed_one() {
        let (dir, kept) = scratch("export");
        let endpoint = EndpointIdentity::generate();
        let id = endpoint.endpoint_id();
        let out = dir.join("exported.json");
        assert!(matches!(
            kept.export_next_key(id, &out),
            Err(ContinuityError::NotIssued)
        ));
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        kept.export_next_key(id, &out).unwrap();
        let exported: SealedKey = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        // Nothing is written over, least of all the key it belongs to.
        let key = dir.join("endpoint.pem");
        std::fs::write(&key, b"the endpoint key").unwrap();
        for existing in [&out, &key, &kept.log.clone()] {
            let before = std::fs::read(existing).unwrap();
            assert!(matches!(
                kept.export_next_key(id, existing),
                Err(ContinuityError::ExportExists { .. })
            ));
            assert_eq!(std::fs::read(existing).unwrap(), before);
        }
        assert_eq!(exported, kept.sealed().unwrap());
        assert_eq!(exported.seq, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A history kept for another Endpoint is not read as this one's.
    #[test]
    fn another_endpoints_history_is_refused() {
        let (dir, kept) = scratch("other");
        let endpoint = EndpointIdentity::generate();
        kept.issue_first(&endpoint, b"twelve chars", CHEAP).unwrap();
        let other = EndpointIdentity::generate();
        assert!(matches!(
            kept.status(other.endpoint_id()),
            Err(ContinuityError::Unreadable { .. })
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn identity_refusals_read_as_what_they_mean() {
        let api = |status: u16, kind: &str| {
            anyhow::Error::from(IdentityError::Api {
                status,
                body: format!(r#"{{"type":"https://isekai.tools/problems/{kind}"}}"#),
                retry_after: None,
            })
        };
        assert!(matches!(
            identity_refusal(&api(409, "key-log-conflict")),
            Handed::Fork(_)
        ));
        assert_eq!(identity_refusal(&api(404, "not-found")), Handed::NotYet);
        assert!(matches!(
            identity_refusal(&api(404, "endpoint-not-found")),
            Handed::Failed(_)
        ));
        assert!(matches!(
            identity_refusal(&api(400, "key-log-invalid")),
            Handed::Failed(_)
        ));
        assert!(matches!(
            identity_refusal(&api(403, "key-rotation-not-allowed")),
            Handed::Refused(_)
        ));
    }
}
