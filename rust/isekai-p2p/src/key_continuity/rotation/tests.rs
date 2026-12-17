//! The rotation against carriers played here: a Proxy that checks what it is
//! handed the way an initiator would, and an Identity that answers from a
//! script.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;

use isekai_p2p_core::endpoint::{EndpointIdentity, EndpointKey};

use super::super::{Carrier, Status};
use super::*;

const CHEAP: KdfParams = KdfParams {
    m_kib: seal::MIN_M_KIB,
    t: 1,
    p: 1,
};
const PASSWORD: &[u8] = b"twelve chars";

fn now() -> OffsetDateTime {
    OffsetDateTime::parse("2026-12-12T10:00:00Z", &Rfc3339).unwrap()
}

/// A history issued and held by both carriers at seq 1, ready to rotate.
fn issued(name: &str) -> (PathBuf, KeyContinuity, EndpointIdentity) {
    let dir =
        std::env::temp_dir().join(format!("isekai-key-rotation-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let kept = KeyContinuity::beside(&dir.join("endpoint.pem"));
    let endpoint = EndpointIdentity::generate();
    kept.issue_first(&endpoint, PASSWORD, CHEAP).unwrap();
    for carrier in Carrier::ALL {
        kept.mark_delivered(endpoint.endpoint_id(), carrier, 1)
            .unwrap();
    }
    (dir, kept, endpoint)
}

/// The carriers, played.
struct Played {
    endpoint_id: String,
    /// What the Proxy answers instead of checking, while there is any.
    proxy_says: Mutex<VecDeque<Handed>>,
    /// The history the Proxy holds, checked from the root on every publish.
    proxy_holds: Mutex<Vec<Statement>>,
    identity_says: Mutex<VecDeque<RotateAnswer>>,
    identity_asked: Mutex<Vec<String>>,
    history_says: Mutex<VecDeque<CurrentKey>>,
    /// Identity never answers: for a process that ends while it waits.
    identity_hangs: std::sync::atomic::AtomicBool,
}

impl Played {
    fn new(endpoint_id: &str) -> Self {
        Self {
            endpoint_id: endpoint_id.to_owned(),
            proxy_says: Mutex::default(),
            proxy_holds: Mutex::default(),
            identity_says: Mutex::default(),
            identity_asked: Mutex::default(),
            history_says: Mutex::default(),
            identity_hangs: Default::default(),
        }
    }

    fn identity(self, answers: impl IntoIterator<Item = RotateAnswer>) -> Self {
        self.identity_says.lock().unwrap().extend(answers);
        self
    }

    fn history(self, answers: impl IntoIterator<Item = CurrentKey>) -> Self {
        self.history_says.lock().unwrap().extend(answers);
        self
    }

    fn proxy(self, answers: impl IntoIterator<Item = Handed>) -> Self {
        self.proxy_says.lock().unwrap().extend(answers);
        self
    }

    fn times_identity_asked(&self) -> usize {
        self.identity_asked.lock().unwrap().len()
    }
}

fn rotated(until: &str) -> RotateAnswer {
    RotateAnswer::Rotated {
        pop_accepted_until: Some(until.into()),
        token: None,
    }
}

impl RotationCarriers for Played {
    async fn publish(&self, statements: &[&RawValue], new_key: &NextKey) -> Handed {
        if let Some(said) = self.proxy_says.lock().unwrap().pop_front() {
            return said;
        }
        let statements: Vec<Statement> = statements
            .iter()
            .map(|raw| serde_json::from_str(raw.get()).unwrap())
            .collect();
        // What an initiator would do with it, and the attestation's key is
        // the head it pins.
        let history = KeyHistory::new(&self.endpoint_id)
            .apply(&statements)
            .expect("the history verifies from the root");
        assert_eq!(history.head().jwk.as_ref(), Some(&new_key.public_jwk()));
        let seq = history.head().seq;
        *self.proxy_holds.lock().unwrap() = statements;
        Handed::Accepted { seq }
    }

    async fn rotate(&self, statement: &RawValue, new_key: &NextKey) -> RotateAnswer {
        let parsed: Statement = serde_json::from_str(statement.get()).unwrap();
        assert_eq!(parsed.new_jwk, new_key.public_jwk());
        self.identity_asked
            .lock()
            .unwrap()
            .push(statement.get().to_owned());
        if self
            .identity_hangs
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            std::future::pending::<()>().await;
        }
        self.identity_says
            .lock()
            .unwrap()
            .pop_front()
            .expect("Identity was asked more often than the test expected")
    }

    async fn current_key(&self, _new_key: NextKey) -> CurrentKey {
        self.history_says
            .lock()
            .unwrap()
            .pop_front()
            .expect("the key history was read more often than the test expected")
    }
}

/// **The whole of it.** The history moves to seq 2 under the ML-DSA key the
/// password opened, verifies from the root, is held by both carriers, and
/// commits to a new sealed key the same password opens.
#[tokio::test]
async fn a_rotation_moves_the_history_to_the_sealed_key() {
    let (dir, kept, endpoint) = issued("whole");
    let id = endpoint.endpoint_id();
    let committed = kept.sealed().unwrap().open(id, 1, PASSWORD).unwrap();

    let started = kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    assert_eq!(
        started,
        Rotation {
            seq: 2,
            phase: Phase::Signed
        }
    );
    // Kept before anything is out: the history's head is seq 2, and the
    // carriers do not have it.
    assert_eq!(
        kept.status(id).unwrap(),
        Status::Issued {
            seq: 2,
            waiting_for: vec![Carrier::Proxy, Carrier::Identity],
            refused_by: Vec::new(),
        }
    );
    assert_eq!(
        kept.rotated_key(id).unwrap().unwrap().public_jwk(),
        committed.public_jwk()
    );
    // Handed over by the rotation, not by the start-up hand-over, which
    // would send it with no attestation and to Identity as no rotation.
    assert!(kept.rotating(id).unwrap());

    let carriers = Played::new(id).identity([rotated("2026-12-12T10:15:00Z")]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(advanced.proxy, Some(Handed::Accepted { seq: 2 }));
    assert_eq!(
        advanced.rotation.phase,
        Phase::Rotated {
            discard_old_after: "2026-12-12T10:15:00Z".into()
        }
    );
    // Identity got the statement as it was kept.
    let read = kept.read(id).unwrap().unwrap();
    assert_eq!(
        carriers.identity_asked.lock().unwrap()[0],
        read.stored.statements[1].get()
    );
    assert_eq!(
        kept.status(id).unwrap(),
        Status::Issued {
            seq: 2,
            waiting_for: Vec::new(),
            refused_by: Vec::new(),
        }
    );
    let history = KeyHistory::new(id).apply(&read.statements).unwrap();
    assert_eq!(history.head().jwk.as_ref(), Some(&committed.public_jwk()));

    // The new sealed key is the one seq 2 commits to, and the same password
    // opens it.
    let checked = kept.check_next_key(id, PASSWORD).unwrap();
    assert_eq!(checked.alg, "ML-DSA-65");

    assert_eq!(
        kept.active_keys(id).unwrap(),
        ActiveKeys {
            pop: KeyInUse::Rotated,
            attest: KeyInUse::Rotated
        }
    );
    // The old key stays until the tokens bound to it have run out.
    assert!(!kept.old_key_discardable(id, now()).unwrap());
    let later = OffsetDateTime::parse("2026-12-12T10:15:00Z", &Rfc3339).unwrap();
    assert!(kept.old_key_discardable(id, later).unwrap());

    // Done is done: nothing more is asked, and no second rotation starts
    // before this one is put in place.
    kept.advance_rotation(id, &carriers, now()).await.unwrap();
    assert_eq!(carriers.times_identity_asked(), 1);
    assert!(matches!(
        kept.start_rotation(id, PASSWORD, CHEAP),
        Err(ContinuityError::RotationKept { seq: 2 })
    ));
    let _ = std::fs::remove_dir_all(dir);
}

/// The key moved to is kept in plaintext, so its file is the owner's alone.
#[cfg(unix)]
#[test]
fn the_rotation_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, kept, endpoint) = issued("mode");
    kept.start_rotation(endpoint.endpoint_id(), PASSWORD, CHEAP)
        .unwrap();
    let mode = std::fs::metadata(kept.rotation_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "mode {mode:o}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Until the Proxy takes it, Identity is not asked, and both keys are the
/// current one: no initiator can have pinned the new key yet.
#[tokio::test]
async fn identity_waits_for_the_proxy() {
    let (dir, kept, endpoint) = issued("proxy-first");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();

    let carriers = Played::new(id).proxy([Handed::Failed("down".into()), Handed::NotYet]);
    for expected in [Handed::Failed("down".into()), Handed::NotYet] {
        let advanced = kept
            .advance_rotation(id, &carriers, now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(advanced.proxy, Some(expected));
        assert_eq!(advanced.rotation.phase, Phase::Signed);
    }
    assert_eq!(carriers.times_identity_asked(), 0);
    assert_eq!(
        kept.active_keys(id).unwrap(),
        ActiveKeys {
            pop: KeyInUse::Current,
            attest: KeyInUse::Current
        }
    );

    // A fork stops it the same way, and says so.
    let carriers = Played::new(id).proxy([Handed::Fork("409".into())]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert!(advanced.proxy.unwrap().needs_attention());
    assert_eq!(advanced.rotation.phase, Phase::Signed);
    let _ = std::fs::remove_dir_all(dir);
}

/// Once the Proxy serves it, attestations are the new key's while PoP stays
/// with the old; Identity saying "not now" leaves it there, to ask again.
#[tokio::test]
async fn between_the_carriers_the_new_key_attests() {
    let (dir, kept, endpoint) = issued("between");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    // Signed, not served: the loaded key signs everything.
    let loaded = kept.with_active_keys(endpoint.clone()).unwrap();
    assert_eq!(loaded.attesting_key().jkt(), endpoint.jkt());
    let new_jkt = EndpointSigningKey::from(kept.rotated_key(id).unwrap().unwrap()).jkt();

    let carriers = Played::new(id).identity([
        RotateAnswer::NotRotated("410 challenge-expired".into()),
        rotated("2026-12-12T10:15:00Z"),
    ]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(advanced.rotation.phase, Phase::Published);
    assert_eq!(advanced.identity.as_deref(), Some("410 challenge-expired"));
    assert_eq!(
        kept.active_keys(id).unwrap(),
        ActiveKeys {
            pop: KeyInUse::Current,
            attest: KeyInUse::Rotated
        }
    );
    // **What a start uses**: PoP by the loaded key, the attestation -- and
    // so a certificate's -- by the head the Proxy serves.
    let loaded = kept.with_active_keys(endpoint.clone()).unwrap();
    assert_eq!(loaded.jkt(), endpoint.jkt());
    assert_eq!(loaded.attesting_key().jkt(), new_jkt);
    let attestation = isekai_p2p_core::attestation::attest(&loaded, "h", "s", "e");
    assert_eq!(attestation.jwk["alg"], "ML-DSA-65");
    // And so does whatever loads the key from its file.
    let key_path = dir.join("endpoint.pem");
    std::fs::write(&key_path, endpoint.key().to_key_file().unwrap().as_bytes()).unwrap();
    std::fs::write(crate::endpoint_id_path(&key_path), id).unwrap();
    for loaded in [
        crate::load_endpoint(&key_path).unwrap(),
        crate::load_or_generate_endpoint(&key_path).unwrap(),
    ] {
        assert_eq!(loaded.jkt(), endpoint.jkt());
        assert_eq!(loaded.attesting_key().jkt(), new_jkt);
    }
    assert_eq!(
        kept.status(id).unwrap(),
        Status::Issued {
            seq: 2,
            waiting_for: vec![Carrier::Identity],
            refused_by: Vec::new(),
        }
    );

    // The Proxy is not asked again; Identity is.
    let carriers_again = Played::new(id)
        .proxy([Handed::Failed("must not be asked".into())])
        .identity([rotated("2026-12-12T10:15:00Z")]);
    let advanced = kept
        .advance_rotation(id, &carriers_again, now())
        .await
        .unwrap()
        .unwrap();
    assert!(advanced.proxy.is_none());
    assert!(matches!(advanced.rotation.phase, Phase::Rotated { .. }));
    // Identity has switched: everything by the new key, under the same name.
    let loaded = kept.with_active_keys(endpoint.clone()).unwrap();
    assert_eq!(loaded.endpoint_id(), id);
    assert_eq!(loaded.jkt(), new_jkt);
    assert_eq!(loaded.attesting_key().jkt(), new_jkt);
    // A key file that already holds the new key is used as it is.
    let swapped = EndpointIdentity::new(
        id,
        EndpointSigningKey::from(kept.rotated_key(id).unwrap().unwrap()),
    )
    .unwrap();
    assert_eq!(kept.with_active_keys(swapped).unwrap().jkt(), new_jkt);
    let _ = std::fs::remove_dir_all(dir);
}

/// **An answer lost by an Endpoint that cannot read the key history is
/// settled by its owner**, from the key history alone: switched becomes
/// `Rotated`, not switched goes back to be asked again, and a reading that
/// fails changes nothing.
#[tokio::test]
async fn an_unconfirmed_rotation_is_settled_by_reading_alone() {
    for (name, current, expected) in [
        ("settle-switched", "new", "rotated"),
        ("settle-not", "old", "published"),
        ("settle-unread", "unread", "unconfirmed"),
    ] {
        let (dir, kept, endpoint) = issued(name);
        let id = endpoint.endpoint_id();
        kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
        let carriers = Played::new(id)
            .identity([RotateAnswer::Lost("reset".into())])
            .history([CurrentKey::CannotLook("an Enrollment Key".into())]);
        let advanced = kept
            .advance_rotation(id, &carriers, now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(advanced.rotation.phase, Phase::Unconfirmed);

        let current = match current {
            "new" => CurrentKey::Thumbprint(kept.rotated_key(id).unwrap().unwrap().jkt()),
            "old" => CurrentKey::Thumbprint(endpoint.jkt()),
            _ => CurrentKey::Failed("unreachable".into()),
        };
        let settled = kept.settle_with(id, current, now()).unwrap();
        let phase = kept.rotation(id).unwrap().unwrap().phase;
        assert_eq!(settled.rotation.phase, phase);
        match expected {
            "rotated" => {
                assert!(matches!(phase, Phase::Rotated { .. }), "{name}: {phase:?}");
                // Identity holds it, as recorded.
                assert!(matches!(
                    kept.status(id).unwrap(),
                    Status::Issued { waiting_for, .. } if waiting_for.is_empty()
                ));
            }
            "published" => assert_eq!(phase, Phase::Published, "{name}"),
            _ => {
                assert_eq!(phase, Phase::Unconfirmed, "{name}");
                assert!(settled.identity.is_some());
            }
        }
        // Nothing was sent to Identity again.
        assert_eq!(carriers.times_identity_asked(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A rotation taken to `Rotated` (the old key may go at 10:15), with the
/// old key in its key file and no ID file beside it yet: an Endpoint from
/// before IDs were stored.
async fn rotated_through(name: &str) -> (PathBuf, KeyContinuity, EndpointIdentity, PathBuf) {
    let (dir, kept, endpoint) = issued(name);
    let key_path = dir.join("endpoint.pem");
    std::fs::write(&key_path, endpoint.key().to_key_file().unwrap().as_bytes()).unwrap();
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let carriers = Played::new(id).identity([rotated("2026-12-12T10:15:00Z")]);
    kept.advance_rotation(id, &carriers, now()).await.unwrap();
    (dir, kept, endpoint, key_path)
}

/// **The end of a rotation.** Once the old key may go, the new one is
/// written over it, the ID it cannot be read without is stored, the
/// rotation file goes, and the next rotation can start.
#[tokio::test]
async fn a_finished_rotation_puts_the_new_key_in_place() {
    let (dir, kept, endpoint, key_path) = rotated_through("in-place").await;
    let id = endpoint.endpoint_id();
    let new = kept.rotated_key(id).unwrap().unwrap().jkt();
    let filed = || std::fs::read_to_string(&key_path).unwrap();
    let old = filed();
    let later = OffsetDateTime::parse("2026-12-12T10:15:00Z", &Rfc3339).unwrap();

    // Not while a token bound to the old key may be in use.
    assert!(!kept.put_rotated_key_in_place(&key_path, id, now()).unwrap());
    assert_eq!(filed(), old);

    // A key file that holds some third key is not written over.
    let third = EndpointIdentity::generate().key().to_key_file().unwrap();
    std::fs::write(&key_path, third.as_bytes()).unwrap();
    assert!(kept.put_rotated_key_in_place(&key_path, id, later).is_err());
    assert_eq!(filed(), *third);
    assert!(kept.rotation_path().exists());
    std::fs::write(&key_path, old.as_bytes()).unwrap();

    assert!(kept.put_rotated_key_in_place(&key_path, id, later).unwrap());
    assert!(!kept.rotation_path().exists());
    let loaded = crate::load_endpoint(&key_path).unwrap();
    assert_eq!(loaded.endpoint_id(), id);
    assert_eq!(loaded.jkt(), new);
    assert_eq!(loaded.attesting_key().jkt(), new);
    assert_eq!(
        std::fs::read_to_string(crate::config::endpoint_id_path(&key_path))
            .unwrap()
            .trim(),
        id
    );
    // Done: nothing more to do, and the next rotation can start.
    assert!(!kept.put_rotated_key_in_place(&key_path, id, later).unwrap());
    assert_eq!(kept.start_rotation(id, PASSWORD, CHEAP).unwrap().seq, 3);
    let _ = std::fs::remove_dir_all(dir);
}

/// A crash after the new key was written and before the rotation file went:
/// the next call finds the key in place and finishes.
#[tokio::test]
async fn a_key_already_in_place_finishes_the_rotation() {
    let (dir, kept, endpoint, key_path) = rotated_through("crashed").await;
    let id = endpoint.endpoint_id();
    let new = EndpointSigningKey::from(kept.rotated_key(id).unwrap().unwrap());
    std::fs::write(&key_path, new.to_key_file().unwrap().as_bytes()).unwrap();
    let later = OffsetDateTime::parse("2026-12-12T10:15:00Z", &Rfc3339).unwrap();
    assert!(kept.put_rotated_key_in_place(&key_path, id, later).unwrap());
    assert!(!kept.rotation_path().exists());
    assert_eq!(crate::load_endpoint(&key_path).unwrap().jkt(), new.jkt());
    let _ = std::fs::remove_dir_all(dir);
}

/// What a start runs is a future a task can hold: `camera-server` spawns it.
/// Checked by the compiler; there is nothing to run. Not an `async fn`,
/// whose future would not be required to be `Send`.
#[allow(dead_code, clippy::manual_async_fn)]
fn carrying_a_rotation_on_can_be_spawned(
    cfg: crate::P2pConfig,
) -> impl Future<Output = crate::P2pConfig> + Send + 'static {
    async move {
        let path = std::path::PathBuf::from("k");
        carry_rotation_on(cfg, &path, Some(&path)).await
    }
}

/// A rotation file that cannot be used does not stop the key from loading:
/// one left by a key deleted since, beside a new key, and one cut short. The
/// key filed signs, and the file is left for its owner.
#[test]
fn an_unusable_rotation_file_does_not_stop_a_start() {
    let (dir, kept, endpoint) = issued("unusable");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let key_path = dir.join("endpoint.pem");

    // The key deleted: a new Endpoint, and the old rotation left alone.
    let fresh = crate::load_or_generate_endpoint(&key_path).unwrap();
    assert_ne!(fresh.endpoint_id(), id);
    assert_eq!(crate::load_endpoint(&key_path).unwrap().jkt(), fresh.jkt());
    assert!(kept.rotation_path().exists());

    // Cut short.
    std::fs::write(kept.rotation_path(), b"{\"v\":").unwrap();
    let loaded = crate::load_endpoint(&key_path).unwrap();
    assert_eq!(loaded.attesting_key().jkt(), fresh.jkt());
    let _ = std::fs::remove_dir_all(dir);
}

/// **A lost answer is settled by the key history, never by asking again.**
/// The history names the new key: the rotation happened, and the old key is
/// kept for [`OLD_KEY_GRACE`], since no answer named the time.
#[tokio::test]
async fn a_lost_answer_that_did_switch() {
    let (dir, kept, endpoint) = issued("lost-switched");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let new_jkt = kept.rotated_key(id).unwrap().unwrap().jkt();

    let carriers = Played::new(id)
        .identity([RotateAnswer::Lost("connection reset".into())])
        .history([CurrentKey::Thumbprint(new_jkt)]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        advanced.rotation.phase,
        Phase::Rotated {
            discard_old_after: "2026-12-12T11:00:00Z".into()
        }
    );
    assert_eq!(carriers.times_identity_asked(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

/// The history still names the old key: it did not switch, and is asked
/// again -- on the next call, not in a loop within this one.
#[tokio::test]
async fn a_lost_answer_that_did_not_switch() {
    let (dir, kept, endpoint) = issued("lost-not");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();

    let carriers = Played::new(id)
        .identity([
            RotateAnswer::Lost("timed out".into()),
            rotated("2026-12-12T10:15:00Z"),
        ])
        .history([
            CurrentKey::Thumbprint(endpoint.key().jkt()),
            CurrentKey::Thumbprint(endpoint.key().jkt()),
        ]);
    // **Not believed in the call that lost the answer**: the request may
    // still be going through, and one asked again with the old key's PoP
    // after a switch lands is refused for good.
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(advanced.rotation.phase, Phase::Unconfirmed);
    assert!(
        advanced.identity.as_deref().unwrap().contains("next start"),
        "{:?}",
        advanced.identity
    );
    assert_eq!(carriers.times_identity_asked(), 1);
    assert_eq!(phase_on_disk(&kept, id), Phase::Unconfirmed);

    // The next call reads it again, and asks again.
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(advanced.rotation.phase, Phase::Rotated { .. }));
    assert_eq!(carriers.times_identity_asked(), 2);
    let _ = std::fs::remove_dir_all(dir);
}

/// An Endpoint that cannot read the key history stays unconfirmed, keeps
/// both keys, and is never asked to rotate again while it is.
#[tokio::test]
async fn a_lost_answer_that_cannot_be_checked() {
    let (dir, kept, endpoint) = issued("lost-unattended");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();

    let carriers = Played::new(id)
        .identity([RotateAnswer::Lost("timed out".into())])
        .history([
            CurrentKey::CannotLook("needs the owner's sign-in".into()),
            CurrentKey::Failed("503".into()),
        ]);
    for _ in 0..2 {
        let advanced = kept
            .advance_rotation(id, &carriers, now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(advanced.rotation.phase, Phase::Unconfirmed);
        assert!(advanced.identity.is_some());
    }
    assert_eq!(carriers.times_identity_asked(), 1);
    assert_eq!(
        kept.active_keys(id).unwrap(),
        ActiveKeys {
            pop: KeyInUse::Current,
            attest: KeyInUse::Rotated
        }
    );
    assert!(!kept
        .old_key_discardable(id, now() + time::Duration::days(365))
        .unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

/// Refused for good after the Proxy already serves it: stuck, the old key
/// kept with no end date, and Identity not asked again.
#[tokio::test]
async fn a_refusal_after_publishing_is_stuck() {
    let (dir, kept, endpoint) = issued("stuck");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();

    let carriers = Played::new(id).identity([RotateAnswer::Refused("409 key-already-used".into())]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        advanced.rotation.phase,
        Phase::Stuck {
            why: "409 key-already-used".into()
        }
    );
    assert!(advanced
        .rotation
        .to_string()
        .contains("a person has to look"));
    kept.advance_rotation(id, &carriers, now()).await.unwrap();
    assert_eq!(carriers.times_identity_asked(), 1);
    assert_eq!(
        kept.active_keys(id).unwrap(),
        ActiveKeys {
            pop: KeyInUse::Current,
            attest: KeyInUse::Rotated
        }
    );
    assert!(!kept
        .old_key_discardable(id, now() + time::Duration::days(365))
        .unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

/// A crash after the rotation file was written and before the history and
/// the sealed key followed it: the next call puts both in place.
#[tokio::test]
async fn a_crash_between_the_files_is_mended() {
    let (dir, kept, endpoint) = issued("crash");
    let id = endpoint.endpoint_id();
    let log_before = std::fs::read(kept.log_path()).unwrap();
    let next_before = std::fs::read(kept.next_key_path()).unwrap();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    std::fs::write(kept.log_path(), &log_before).unwrap();
    std::fs::write(kept.next_key_path(), &next_before).unwrap();
    assert_eq!(kept.read(id).unwrap().unwrap().head(), 1);

    let carriers = Played::new(id).identity([rotated("2026-12-12T10:15:00Z")]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(advanced.rotation.phase, Phase::Rotated { .. }));
    assert_eq!(kept.read(id).unwrap().unwrap().head(), 2);
    kept.check_next_key(id, PASSWORD).unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// What cannot rotate is refused before anything is written.
#[test]
fn what_cannot_rotate_is_refused_up_front() {
    // Not issued.
    let (dir, kept, _) = issued("refusals");
    let other = EndpointIdentity::generate();
    std::fs::remove_file(kept.log_path()).unwrap();
    assert!(matches!(
        kept.start_rotation(other.endpoint_id(), PASSWORD, CHEAP),
        Err(ContinuityError::NotIssued)
    ));
    let _ = std::fs::remove_dir_all(dir);

    // The wrong password.
    let (dir, kept, endpoint) = issued("wrong-password");
    assert!(matches!(
        kept.start_rotation(endpoint.endpoint_id(), b"not the password", CHEAP),
        Err(ContinuityError::Seal(_))
    ));
    assert!(!kept.rotation_path().exists());
    let _ = std::fs::remove_dir_all(dir);

    // Identity refused the history for good (an ephemeral Endpoint).
    let (dir, kept, endpoint) = issued("ephemeral");
    let id = endpoint.endpoint_id();
    {
        let mut read = kept.read(id).unwrap().unwrap();
        *read.stored.refused.of(Carrier::Identity) = 1;
        read.stored.delivered.identity = 0;
        kept.write(&read.stored).unwrap();
    }
    assert!(matches!(
        kept.start_rotation(id, PASSWORD, CHEAP),
        Err(ContinuityError::CannotRotate(_))
    ));
    assert!(!kept.rotation_path().exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// A history committed to an EC key, from before ML-DSA, cannot rotate:
/// Identity never takes ES256 as the target.
#[test]
fn an_ec_commitment_cannot_rotate() {
    let (dir, kept, endpoint) = issued("ec");
    let id = endpoint.endpoint_id();
    let origin = endpoint.key().as_ec().unwrap();
    let next = NextKey::Es256(EndpointKey::generate());
    std::fs::write(
        kept.next_key_path(),
        serde_json::to_vec(&seal::seal(&next, id, 1, PASSWORD, CHEAP).unwrap()).unwrap(),
    )
    .unwrap();
    let thumbprint = jwk_thumbprint(&next.public_jwk()).unwrap();
    let statement = Statement::sign(id, 1, &origin.jkt(), Some(origin), origin, &thumbprint);
    let mut read = kept.read(id).unwrap().unwrap();
    read.stored.statements =
        vec![RawValue::from_string(serde_json::to_string(&statement).unwrap()).unwrap()];
    kept.write(&read.stored).unwrap();

    let refused = kept.start_rotation(id, PASSWORD, CHEAP).unwrap_err();
    assert!(matches!(refused, ContinuityError::CannotRotate(_)));
    assert!(refused.to_string().contains("ES256"));
    assert!(!kept.rotation_path().exists());
    let _ = std::fs::remove_dir_all(dir);
}

fn phase_on_disk(kept: &KeyContinuity, id: &str) -> Phase {
    kept.rotation(id).unwrap().unwrap().phase
}

/// **The process ends while Identity is being asked.** What is on disk says
/// unconfirmed, so the next start reads the key history instead of asking
/// again -- which an Identity that had switched would refuse.
#[tokio::test]
async fn a_process_that_ends_mid_request_does_not_ask_again() {
    let (dir, kept, endpoint) = issued("in-flight");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let new_jkt = kept.rotated_key(id).unwrap().unwrap().jkt();

    let carriers = Played::new(id);
    carriers
        .identity_hangs
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let ended = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        kept.advance_rotation(id, &carriers, now()),
    )
    .await;
    assert!(ended.is_err(), "the request was still in flight");
    assert_eq!(phase_on_disk(&kept, id), Phase::Unconfirmed);

    let restarted = Played::new(id).history([CurrentKey::Thumbprint(new_jkt)]);
    let advanced = kept
        .advance_rotation(id, &restarted, now())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(advanced.rotation.phase, Phase::Rotated { .. }));
    assert_eq!(restarted.times_identity_asked(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// A second call while one holds the rotation is turned away, rather than
/// asking Identity a second time and writing over the first's answer.
#[tokio::test]
async fn a_second_caller_is_turned_away() {
    let (dir, kept, endpoint) = issued("busy");
    let id = endpoint.endpoint_id();
    let held = kept.hold().unwrap();
    assert!(matches!(
        kept.start_rotation(id, PASSWORD, CHEAP),
        Err(ContinuityError::RotationBusy)
    ));
    drop(held);
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();

    let held = kept.hold().unwrap();
    let carriers = Played::new(id);
    assert!(matches!(
        kept.advance_rotation(id, &carriers, now()).await,
        Err(ContinuityError::RotationBusy)
    ));
    assert_eq!(phase_on_disk(&kept, id), Phase::Signed);
    drop(held);
    let _ = std::fs::remove_dir_all(dir);
}

/// Identity takes seq n+1 only on top of seq n, so a head it does not hold
/// yet is handed over before any rotation starts.
#[test]
fn identity_has_to_hold_the_head_first() {
    let (dir, kept, endpoint) = issued("not-held");
    let id = endpoint.endpoint_id();
    {
        let mut read = kept.read(id).unwrap().unwrap();
        read.stored.delivered.identity = 0;
        kept.write(&read.stored).unwrap();
    }
    assert!(matches!(
        kept.start_rotation(id, PASSWORD, CHEAP),
        Err(ContinuityError::NotHeldYet {
            carrier: Carrier::Identity,
            seq: 1
        })
    ));
    assert!(!kept.rotation_path().exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// A `pop_accepted_until` that does not read as RFC 3339 is replaced, when
/// it arrives, by the grace from now -- never kept to fail every later
/// question about the old key.
#[tokio::test]
async fn an_unreadable_end_of_the_old_tokens_falls_back_to_the_grace() {
    let (dir, kept, endpoint) = issued("bad-time");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let carriers = Played::new(id).identity([rotated("2026-12-12 10:15:00")]);
    let advanced = kept
        .advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        advanced.rotation.phase,
        Phase::Rotated {
            discard_old_after: "2026-12-12T11:00:00Z".into()
        }
    );
    assert!(!kept.old_key_discardable(id, now()).unwrap());
    assert!(kept.old_key_discardable(id, now() + OLD_KEY_GRACE).unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

/// What a crash leaves between the phase and the delivered marks is mended,
/// and a temporary copy of the rotation file it left is removed.
#[tokio::test]
async fn what_a_crash_leaves_is_tidied() {
    let (dir, kept, endpoint) = issued("tidy");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let carriers = Played::new(id).identity([rotated("2026-12-12T10:15:00Z")]);
    kept.advance_rotation(id, &carriers, now()).await.unwrap();
    {
        let mut read = kept.read(id).unwrap().unwrap();
        read.stored.delivered.identity = 1;
        kept.write(&read.stored).unwrap();
    }
    let mut left = kept.rotation_path().as_os_str().to_owned();
    left.push(".4242.0.tmp");
    std::fs::write(&left, b"a seed").unwrap();
    let mut other = kept.next_key_path().as_os_str().to_owned();
    other.push(".4242.0.tmp");
    std::fs::write(&other, b"not this one's").unwrap();

    kept.advance_rotation(id, &Played::new(id), now())
        .await
        .unwrap();
    assert_eq!(
        kept.status(id).unwrap(),
        Status::Issued {
            seq: 2,
            waiting_for: Vec::new(),
            refused_by: Vec::new(),
        }
    );
    assert!(!std::path::Path::new(&left).exists());
    assert!(std::path::Path::new(&other).exists());
    let _ = std::fs::remove_dir_all(dir);
}

/// **Each step reached is counted** (`key_continuity.rotation_reached`), by
/// the names the explainer lists: a whole rotation passes through four.
#[tokio::test]
async fn each_step_reached_is_counted() {
    use isekai_stats::labels::RotationStep;
    let reached = &isekai_stats::key_continuity().rotation_reached;
    let steps = [
        RotationStep::Signed,
        RotationStep::Published,
        RotationStep::Unconfirmed,
        RotationStep::Rotated,
    ];
    let before: Vec<u64> = steps.iter().map(|s| reached.get(*s)).collect();

    let (dir, kept, endpoint) = issued("counted");
    let id = endpoint.endpoint_id();
    kept.start_rotation(id, PASSWORD, CHEAP).unwrap();
    let carriers = Played::new(id).identity([rotated("2026-12-12T10:15:00Z")]);
    kept.advance_rotation(id, &carriers, now())
        .await
        .unwrap()
        .unwrap();

    // Other tests rotate meanwhile, into the same process-wide values, so
    // this asks for at least one more of each, not exactly one.
    for (step, before) in steps.iter().zip(before) {
        assert!(reached.get(*step) > before, "{step:?}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
