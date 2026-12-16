use super::*;
use isekai_p2p_core::endpoint::{jwk_thumbprint, EndpointKey, EndpointSigner};
use isekai_p2p_core::key_log::Statement;
use isekai_p2p_core::proxy::HttpResponse;
use std::sync::{Arc, Mutex};

/// Identity's side: one canned answer, and a count of what was asked.
struct Identity {
    status: u16,
    body: Mutex<String>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Identity {
    fn answering(statements: &[Statement]) -> IdentityClient<Self> {
        Self::answering_to(statements, Default::default())
    }

    /// As [`Identity::answering`], recording each path asked in `asked`.
    fn answering_to(
        statements: &[Statement],
        asked: Arc<Mutex<Vec<String>>>,
    ) -> IdentityClient<Self> {
        IdentityClient::new(Self {
            status: 200,
            body: Mutex::new(serde_json::json!({ "statements": statements }).to_string()),
            asked,
        })
    }

    /// An Identity that takes the request and never answers.
    fn silent() -> IdentityClient<Self> {
        Self::failing(0)
    }

    fn failing(status: u16) -> IdentityClient<Self> {
        IdentityClient::new(Self {
            status,
            body: Mutex::new(r#"{"type":"about:blank","status":500}"#.into()),
            asked: Default::default(),
        })
    }
}

impl ControlPlaneTransport for Identity {
    async fn send(
        &self,
        _method: &str,
        path: &str,
        _headers: &[(String, String)],
        _body: Vec<u8>,
    ) -> anyhow::Result<HttpResponse> {
        self.asked.lock().unwrap().push(path.to_owned());
        if self.status == 0 {
            std::future::pending::<()>().await;
        }
        Ok(HttpResponse {
            status: self.status,
            body: self.body.lock().unwrap().clone().into_bytes(),
            ..Default::default()
        })
    }
}

/// A peer and the first `n` statements of its history: seq `i` makes
/// `keys[i]` the head and commits to `keys[i + 1]`.
struct Peer {
    id: String,
    keys: Vec<EndpointKey>,
    statements: Vec<Statement>,
}

fn peer(n: usize) -> Peer {
    let keys: Vec<EndpointKey> = (0..n + 2).map(|_| EndpointKey::generate()).collect();
    let id = keys[0].derive_endpoint_id();
    let print = |k: &EndpointKey| jwk_thumbprint(&k.public_jwk()).unwrap();
    let statements = (1..=n)
        .map(|i| {
            let origin = (i == 1).then_some(&keys[0] as &dyn EndpointSigner);
            Statement::sign(
                &id,
                i as u64,
                &keys[i - 1].jkt(),
                origin,
                &keys[i],
                &print(&keys[i + 1]),
            )
        })
        .collect();
    Peer {
        id,
        keys,
        statements,
    }
}

fn scratch(name: &str) -> PeerStore {
    let dir =
        std::env::temp_dir().join(format!("isekai-cross-check-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    PeerStore::in_dir(&dir, "test")
}

/// A store that paired with `p` and holds its first `kept` statements.
fn holding(name: &str, p: &Peer, kept: usize) -> PeerStore {
    let store = scratch(name);
    store.remember_pairing(&p.id).unwrap();
    let base = store.key_history(&p.id).unwrap();
    let history = base.apply(&p.statements[..kept]).unwrap();
    assert!(store.save_history(&base, &history).unwrap());
    store
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn cleanup(store: &PeerStore) {
    let _ = std::fs::remove_dir_all(store.path().parent().unwrap());
}

/// **What P5 is for**: Identity holds statements the proxy withheld. They are
/// kept, so the head this device holds moves past them.
#[tokio::test]
async fn statements_identity_holds_past_the_kept_head_are_kept() {
    let p = peer(3);
    let store = holding("moved-on", &p, 1);
    let asked = Arc::<Mutex<Vec<String>>>::default();
    let identity = Identity::answering_to(&p.statements, asked.clone());
    let found = check_with_identity(&store, &identity, &p.id, now())
        .await
        .unwrap();
    assert_eq!(found, CrossCheck::MovedOn { from: 1, to: 3 });
    let held = store.key_history(&p.id).unwrap();
    assert_eq!(held.head().seq, 3);
    assert_eq!(held.head().jwk.as_ref(), Some(&p.keys[3].public_jwk()));
    assert_eq!(
        asked.lock().unwrap().as_slice(),
        [format!("/v1/endpoints/{}/key-log", p.id)]
    );
    assert!(store
        .record(&p.id)
        .unwrap()
        .unwrap()
        .identity_checked_at
        .is_some());
    cleanup(&store);
}

/// Identity behind the kept head, or empty, agrees: a rotation publishes to
/// the proxy first, and Identity answers empty for an ID it will not confirm.
#[tokio::test]
async fn identity_behind_or_empty_agrees_and_moves_nothing() {
    let p = peer(2);
    let store = holding("behind", &p, 2);
    for (answer, reaches) in [
        (&p.statements[..1], 1),
        (&p.statements[..0], 0),
        (&p.statements[..], 2),
    ] {
        let found = check_with_identity(&store, &Identity::answering(answer), &p.id, now())
            .await
            .unwrap();
        assert_eq!(
            found,
            CrossCheck::Agrees {
                kept: 2,
                identity: reaches
            }
        );
        assert_eq!(store.key_history(&p.id).unwrap().head().seq, 2);
    }
    cleanup(&store);
}

/// A different statement for a kept step is a fork: recorded, the peer is no
/// longer due, and only pairing again clears it.
#[tokio::test]
async fn a_different_statement_from_identity_records_a_fork() {
    let p = peer(1);
    let store = holding("fork", &p, 1);
    let other = EndpointKey::generate();
    let next = jwk_thumbprint(&EndpointKey::generate().public_jwk()).unwrap();
    let s1b = Statement::sign(&p.id, 1, &p.keys[0].jkt(), Some(&p.keys[0]), &other, &next);
    let found = check_with_identity(&store, &Identity::answering(&[s1b]), &p.id, now())
        .await
        .unwrap();
    assert_eq!(
        found,
        CrossCheck::Forked {
            seq: 1,
            recorded: true
        }
    );
    let record = store.record(&p.id).unwrap().unwrap();
    assert_eq!(record.forked_at, Some(1));
    assert_eq!(
        store.key_history(&p.id).unwrap().head().seq,
        1,
        "the head is not moved"
    );
    let later = now() + time::Duration::days(2);
    assert!(store
        .due_for_identity_check(later, CHECK_EVERY)
        .unwrap()
        .is_empty());

    store.remember_pairing(&p.id).unwrap();
    assert_eq!(store.record(&p.id).unwrap().unwrap().forked_at, None);
    cleanup(&store);
}

/// A different statement nobody signed is no fork: anyone answering as
/// Identity could send one, and a fork stands until pairing again. And a peer
/// never paired with, pinned on a capability, has no way back from a fork, so
/// a signed one is reported and not recorded.
#[tokio::test]
async fn only_a_signed_fork_of_a_paired_peer_is_recorded() {
    let p = peer(1);
    let store = holding("unsigned-fork", &p, 1);
    let mut forged = p.statements[0].clone();
    forged.next_digest = p.statements[0].new_signature[..43].to_owned();
    let found = check_with_identity(&store, &Identity::answering(&[forged]), &p.id, now())
        .await
        .unwrap();
    assert!(matches!(found, CrossCheck::Unusable { .. }), "{found:?}");
    assert_eq!(store.record(&p.id).unwrap().unwrap().forked_at, None);
    cleanup(&store);

    let store = scratch("capability-fork");
    store.mark_sticky(&p.id).unwrap();
    let base = store.key_history(&p.id).unwrap();
    assert!(store
        .save_history(&base, &base.apply(&p.statements).unwrap())
        .unwrap());
    let other = EndpointKey::generate();
    let next = jwk_thumbprint(&EndpointKey::generate().public_jwk()).unwrap();
    let s1b = Statement::sign(&p.id, 1, &p.keys[0].jkt(), Some(&p.keys[0]), &other, &next);
    let found = check_with_identity(&store, &Identity::answering(&[s1b]), &p.id, now())
        .await
        .unwrap();
    assert_eq!(
        found,
        CrossCheck::Forked {
            seq: 1,
            recorded: false
        }
    );
    assert_eq!(store.record(&p.id).unwrap().unwrap().forked_at, None);
    cleanup(&store);
}

/// A history that does not verify keeps nothing and records no fork; the
/// check is still recorded, so it is not asked again at once.
#[tokio::test]
async fn an_unverifiable_history_from_identity_keeps_nothing() {
    let p = peer(2);
    let store = holding("unusable", &p, 1);
    let mut broken = p.statements.clone();
    broken[1].new_signature = broken[0].new_signature.clone();
    let found = check_with_identity(&store, &Identity::answering(&broken), &p.id, now())
        .await
        .unwrap();
    assert!(
        matches!(found, CrossCheck::Unusable { ref why } if why.contains("seq 2")),
        "{found:?}"
    );
    let record = store.record(&p.id).unwrap().unwrap();
    assert_eq!(record.forked_at, None);
    assert!(record.identity_checked_at.is_some());
    assert_eq!(store.key_history(&p.id).unwrap().head().seq, 1);
    cleanup(&store);
}

/// A failure to ask is an error and is not recorded: the peer stays due.
#[tokio::test]
async fn a_failure_to_ask_leaves_the_peer_due() {
    let p = peer(1);
    let store = holding("failing", &p, 1);
    for status in [500, 429] {
        assert!(
            check_with_identity(&store, &Identity::failing(status), &p.id, now())
                .await
                .is_err()
        );
    }
    assert_eq!(
        store.record(&p.id).unwrap().unwrap().identity_checked_at,
        None
    );
    assert_eq!(
        store.due_for_identity_check(now(), CHECK_EVERY).unwrap(),
        std::slice::from_ref(&p.id)
    );

    let outcomes = check_due(&store, &Identity::failing(500), now(), CHECK_EVERY)
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].1.is_err());
    cleanup(&store);
}

/// An Identity that never answers is a failure to ask after
/// [`ASK_TIMEOUT`], not a wait without end: a pairing that goes on to
/// connect, and the daily round, wait on this.
#[tokio::test(start_paused = true)]
async fn an_identity_that_never_answers_is_given_up_on() {
    let p = peer(1);
    let store = holding("silent", &p, 1);
    let started = tokio::time::Instant::now();
    let e = check_with_identity(&store, &Identity::silent(), &p.id, now())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("did not answer"), "{e}");
    assert_eq!(started.elapsed(), ASK_TIMEOUT);
    assert_eq!(
        store.record(&p.id).unwrap().unwrap().identity_checked_at,
        None,
        "still due"
    );
    cleanup(&store);
}

/// Due: paired or pinned, not forked, and last checked a day ago or never
/// (or at a time that does not parse).
#[tokio::test]
async fn which_peers_are_due() {
    let p = peer(1);
    let store = holding("due", &p, 1);
    // Known, but neither paired nor pinned.
    store
        .mark_identity_checked("ep:passer-by", now() - time::Duration::days(9))
        .unwrap();
    // Pinned on a capability, never paired.
    store.mark_sticky("ep:pinned").unwrap();
    let mut due = store.due_for_identity_check(now(), CHECK_EVERY).unwrap();
    due.sort();
    let mut expected = vec!["ep:pinned".to_owned(), p.id.clone()];
    expected.sort();
    assert_eq!(due, expected);

    let outcomes = check_due(
        &store,
        &Identity::answering(&p.statements),
        now(),
        CHECK_EVERY,
    )
    .await
    .unwrap();
    assert_eq!(outcomes.len(), 2);
    let an_hour_on = now() + time::Duration::hours(1);
    assert!(store
        .due_for_identity_check(an_hour_on, CHECK_EVERY)
        .unwrap()
        .is_empty());
    // **Asked for by hand** (`--check-key-logs`): every peer, however
    // recently checked -- and still not one that is neither paired nor
    // pinned.
    let outcomes = check_due(
        &store,
        &Identity::answering(&p.statements),
        an_hour_on,
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(outcomes.len(), 2);
    assert!(store
        .due_for_identity_check(now() + time::Duration::hours(23), CHECK_EVERY)
        .unwrap()
        .is_empty());
    let a_day_on = an_hour_on + time::Duration::hours(24);
    assert_eq!(
        store
            .due_for_identity_check(a_day_on, CHECK_EVERY)
            .unwrap()
            .len(),
        2
    );

    // A check time that does not parse counts as never.
    let path = store.path().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    let mut stored: serde_json::Value = serde_json::from_str(&text).unwrap();
    stored["peers"][&p.id]["identity_checked_at"] = "yesterday".into();
    std::fs::write(&path, stored.to_string()).unwrap();
    assert!(store
        .due_for_identity_check(now(), CHECK_EVERY)
        .unwrap()
        .contains(&p.id));
    cleanup(&store);
}

/// Only a fork that was recorded asks for a pairing: one that was not
/// recorded refuses nothing, and the rest are not forks.
#[test]
fn only_a_recorded_fork_needs_pairing_again() {
    assert!(CrossCheck::Forked {
        seq: 2,
        recorded: true
    }
    .needs_pairing_again());
    assert!(!CrossCheck::Forked {
        seq: 2,
        recorded: false
    }
    .needs_pairing_again());
    assert!(!CrossCheck::MovedOn { from: 0, to: 1 }.needs_pairing_again());
    assert!(!CrossCheck::Agrees {
        kept: 1,
        identity: 1
    }
    .needs_pairing_again());
    assert!(!CrossCheck::Unusable { why: String::new() }.needs_pairing_again());
}

/// A fork on record is reported on every round, though it is never due
/// again: an app that lost the round that found it hears of it next time.
#[tokio::test]
async fn an_apps_round_repeats_a_recorded_fork() {
    let dir = std::env::temp_dir().join(format!("cross-check-app-round-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = PeerStore::in_dir(&dir, "test");
    let (forked, fine) = (
        format!("ep:{}", "ab".repeat(32)),
        format!("ep:{}", "cd".repeat(32)),
    );
    std::fs::write(
        store.path(),
        serde_json::to_vec(&serde_json::json!({"peers": {
            &forked: {"paired": true, "sticky": true, "forked_at": 2,
                      "identity_checked_at": "2026-01-01T00:00:00Z"},
            &fine: {"paired": true, "identity_checked_at": "2999-01-01T00:00:00Z"},
        }}))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(store.forked_peers().unwrap(), vec![(forked.clone(), 2)]);

    // Nothing is due (one forked, one checked in the future), so Identity
    // -- nothing listens here -- is never asked.
    let identity = crate::enrollment::Identity::new("http://127.0.0.1:1".to_owned(), false);
    for _ in 0..2 {
        let round = round_for_an_app(&identity, &store).await.unwrap();
        assert_eq!(round.len(), 1, "{round:?}");
        assert_eq!(round[0].peer, forked);
        assert!(round[0].pair_again);
        assert!(round[0].detail.contains("seq 2"), "{}", round[0].detail);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
