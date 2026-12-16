//! What this device knows about the peers it connects to, kept between runs
//! (`docs/pqc_key_continuity_plan.md`, P2b; D6).
//!
//! One record per peer Endpoint ID:
//!
//! - **`paired`** — the ID came from a pairing, not from the proxy's say-so.
//! - **the key history's head and digests** — where the peer's key history
//!   stood the last time one was applied ([`KeyHistory`]). Kept so that the
//!   next connect asks the proxy only for what is newer (`known_key_seq`), and
//!   so that a different statement for a step already seen is caught as a fork.
//! - **`forked_at`** — two different statements for one step of this peer's
//!   key history, both signed by its keys, have been seen, from the proxy or
//!   from Identity ([`crate::cross_check`]). Every connection to it is refused
//!   until it is paired again ([`PeerStore::remember_pairing`] starts the
//!   record over). Only for a paired peer ([`PeerStore::mark_forked`]).
//! - **`identity_checked_at`** — when the key history was last cross-checked
//!   with Identity's copy ([`crate::cross_check`]).
//! - **`sticky`** — a connection to this peer has been pinned to its key at
//!   least once (Proxy spec §8.6.6, "固定の粘着"). From then on a connection
//!   without a verifiable statement is refused rather than validated by name:
//!   otherwise the proxy, which is the party pinning defends against, could
//!   undo it by dropping the statement.
//!
//! **Read failures are errors, not an empty store.** An empty store is the
//! state in which nothing is sticky and every key history starts over at
//! seq 0, so reading a damaged file as empty would quietly turn off what this
//! is for. The error names the file; deleting it is the way back, and is
//! visibly a decision to trust the proxy again.
//!
//! **One writer per process.** Updates are read-modify-write under a
//! process-wide lock and written atomically ([`crate::secret::write_secret`]).
//! Two processes sharing one file can lose one's update to the other's; what is
//! lost is a head that the next connect re-learns, or a `sticky` that the next
//! pinned connect sets again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::Context as _;
use isekai_p2p_core::key_log::{Head, KeyHistory};
use serde::{Deserialize, Serialize};

/// What is kept about one peer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    /// The ID came from a pairing on this device.
    #[serde(default)]
    pub paired: bool,
    /// A connection to this peer has been pinned to its key at least once.
    #[serde(default)]
    pub sticky: bool,
    /// The key history's head; absent at seq 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<Head>,
    /// The digest of each statement accepted, seq 1 first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digests: Vec<String>,
    /// The step at which two different statements were seen. Set, every
    /// connection to the peer is refused until it is paired again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_at: Option<u64>,
    /// When the key history was last cross-checked with Identity (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_checked_at: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    peers: BTreeMap<String, PeerRecord>,
}

/// The peers this device knows, in one JSON file.
#[derive(Debug, Clone)]
pub struct PeerStore {
    path: PathBuf,
}

/// Why the file could not be read: the two want different handling, since
/// only a file that does not parse is set aside on a pairing.
enum Unreadable {
    Io(std::io::Error),
    Damaged(serde_json::Error),
}

/// Serializes read-modify-write within this process.
static WRITING: Mutex<()> = Mutex::new(());

impl PeerStore {
    /// The store in the file at `path`. Nothing is read until it is asked.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `app`'s store in `dir`: `<app>-peers.json`.
    ///
    /// **One per application**, like the privacy consent beside it. Which
    /// peers have been pinned is also what an unnamed connect is narrowed by
    /// ([`crate::peer::name_the_peer`]), and a viewer's cameras are not
    /// candidates for a portal client's connect.
    pub fn in_dir(dir: &Path, app: &str) -> Self {
        Self::open(dir.join(format!("{app}-peers.json")))
    }

    /// Where the store is kept.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What is kept about `endpoint_id`, if anything.
    pub fn record(&self, endpoint_id: &str) -> anyhow::Result<Option<PeerRecord>> {
        Ok(self.load()?.peers.get(endpoint_id).cloned())
    }

    /// Every peer and its record.
    pub fn records(&self) -> anyhow::Result<BTreeMap<String, PeerRecord>> {
        Ok(self.load()?.peers)
    }

    /// The peers a connection has been pinned to at least once.
    pub fn sticky_peers(&self) -> anyhow::Result<Vec<String>> {
        Ok(self
            .load()?
            .peers
            .into_iter()
            .filter(|(_, r)| r.sticky)
            .map(|(id, _)| id)
            .collect())
    }

    /// The key history kept for `endpoint_id`, or one at seq 0.
    pub fn key_history(&self, endpoint_id: &str) -> anyhow::Result<KeyHistory> {
        let Some(record) = self.record(endpoint_id)? else {
            return Ok(KeyHistory::new(endpoint_id));
        };
        let head = record.head.clone().unwrap_or(Head {
            seq: 0,
            jwk: None,
            next_digest: None,
        });
        KeyHistory::resume(endpoint_id, head, record.digests).with_context(|| {
            format!(
                "the key history kept for {endpoint_id} in {} cannot be used",
                self.path.display()
            )
        })
    }

    /// The peers that were paired with on this device **and** have been
    /// pinned: what an unnamed connect is narrowed to
    /// ([`crate::peer::name_the_peer`]). A peer pinned on a capability handed
    /// over was never chosen as this device's server, and does not count.
    pub fn paired_pinned_peers(&self) -> anyhow::Result<Vec<String>> {
        Ok(self
            .load()?
            .peers
            .into_iter()
            .filter(|(_, r)| r.sticky && r.paired)
            .map(|(id, _)| id)
            .collect())
    }

    /// Record that this device paired with `endpoint_id`, **starting its
    /// record over**: the key history kept and the pin are dropped.
    ///
    /// Pairing is the one act that gives this device an Endpoint ID from
    /// outside the proxy, so it is the trust root, and the way out of a fork
    /// ([`crate::peer::PinRefused::Fork`]) — which would otherwise be met
    /// again on the next connect, against the digests kept from the branch
    /// that was abandoned.
    ///
    /// **A store that does not parse is set aside** (renamed with a
    /// `.damaged` suffix, not deleted) and a new one begun, loudly. Pairing is
    /// what the user does to put things right, and refusing it over this file
    /// would leave no way back short of deleting the file by hand.
    pub fn remember_pairing(&self, endpoint_id: &str) -> anyhow::Result<()> {
        if endpoint_id.is_empty() {
            anyhow::bail!("refusing to record a pairing with an empty Endpoint ID");
        }
        if let Err(Unreadable::Damaged(e)) = self.read() {
            let aside = self.path.with_extension("json.damaged");
            std::fs::rename(&self.path, &aside).with_context(|| {
                format!(
                    "{} does not parse ({e}) and cannot be set aside",
                    self.path.display()
                )
            })?;
            tracing::error!(
                "{} did not parse ({e}); set aside as {} and begun again. Every pin it held \
                 is gone, and the peers it named are trusted by name until pinned again",
                self.path.display(),
                aside.display()
            );
        }
        self.update(endpoint_id, |r| {
            *r = PeerRecord {
                paired: true,
                ..PeerRecord::default()
            }
        })
    }

    /// Keep `history`, worked out on top of `base` (what
    /// [`PeerStore::key_history`] gave), as the peer's — **if it is further
    /// along** than what is kept, and **if the record still holds `base`**.
    /// Returns whether it was kept.
    ///
    /// - A history that is not further along — a carrier handed over an old
    ///   one — leaves the record as it is; the head never moves back.
    /// - A record that no longer holds `base` changed while `history` was
    ///   being worked out: a pairing started it over, or another branch was
    ///   kept. Writing `history` then would put the steps of a record that is
    ///   gone into the new one.
    pub fn save_history(&self, base: &KeyHistory, history: &KeyHistory) -> anyhow::Result<bool> {
        let mut kept = false;
        self.update(history.endpoint_id(), |r| {
            let at = r.head.as_ref().map_or(0, |h| h.seq);
            if history.head().seq > at
                && r.digests.starts_with(base.digests())
                && history.digests().starts_with(&r.digests)
            {
                r.head = Some(history.head().clone());
                r.digests = history.digests().to_vec();
                kept = true;
            }
        })?;
        Ok(kept)
    }

    /// Record that `endpoint_id`'s key history forks at `seq`, against
    /// `kept` (what [`PeerStore::key_history`] gave). Returns whether it was
    /// recorded. The first fork seen is kept; only pairing again clears it.
    ///
    /// **Only for a paired peer**, since pairing again is the only way out: a
    /// peer pinned on a capability handed over has none on this device, and
    /// a fork recorded for it would refuse it for good. Its connections are
    /// refused while a carrier shows the fork, as before. **And only if the
    /// record still holds `kept`'s statement for `seq`**: a pairing that
    /// started the record over while the fork was being found leaves nothing
    /// for it to fork from.
    pub fn mark_forked(
        &self,
        endpoint_id: &str,
        seq: u64,
        kept: &KeyHistory,
    ) -> anyhow::Result<bool> {
        let step = seq.checked_sub(1).map(|i| i as usize);
        let mut recorded = false;
        self.update(endpoint_id, |r| {
            let held = step.and_then(|i| r.digests.get(i));
            if r.paired && held.is_some() && held == step.and_then(|i| kept.digests().get(i)) {
                r.forked_at.get_or_insert(seq);
                recorded = true;
            }
        })?;
        Ok(recorded)
    }

    /// Record that `endpoint_id`'s key history was cross-checked with
    /// Identity at `at`.
    pub fn mark_identity_checked(
        &self,
        endpoint_id: &str,
        at: time::OffsetDateTime,
    ) -> anyhow::Result<()> {
        let at = at
            .format(&time::format_description::well_known::Rfc3339)
            .context("formatting the time of a cross-check")?;
        self.update(endpoint_id, |r| r.identity_checked_at = Some(at))
    }

    /// The peers whose key history has forked on record, and at which step:
    /// connections to them are refused until they are paired again.
    pub fn forked_peers(&self) -> anyhow::Result<Vec<(String, u64)>> {
        Ok(self
            .load()?
            .peers
            .into_iter()
            .filter_map(|(id, r)| r.forked_at.map(|seq| (id, seq)))
            .collect())
    }

    /// The peers whose key history is due a cross-check with Identity at
    /// `now`: last checked `every` or longer ago, or never.
    ///
    /// **Only peers paired with or pinned**: for any other, nothing is held
    /// that a withheld statement could undo. A peer already forked is not
    /// asked about again; pairing again is what it needs. A check time that
    /// does not parse counts as never.
    pub fn due_for_identity_check(
        &self,
        now: time::OffsetDateTime,
        every: std::time::Duration,
    ) -> anyhow::Result<Vec<String>> {
        let every = time::Duration::try_from(every).unwrap_or(time::Duration::MAX);
        Ok(self
            .load()?
            .peers
            .into_iter()
            .filter(|(_, r)| (r.paired || r.sticky) && r.forked_at.is_none())
            .filter(|(_, r)| {
                r.identity_checked_at
                    .as_deref()
                    .and_then(|at| {
                        time::OffsetDateTime::parse(
                            at,
                            &time::format_description::well_known::Rfc3339,
                        )
                        .ok()
                    })
                    .is_none_or(|at| now - at >= every)
            })
            .map(|(id, _)| id)
            .collect())
    }

    /// Record that a connection to `endpoint_id` was pinned to its key.
    pub fn mark_sticky(&self, endpoint_id: &str) -> anyhow::Result<()> {
        self.update(endpoint_id, |r| r.sticky = true)
    }

    /// Change one record, creating it if absent, and write the store back.
    fn update(
        &self,
        endpoint_id: &str,
        change: impl FnOnce(&mut PeerRecord),
    ) -> anyhow::Result<()> {
        let _held = WRITING.lock().unwrap_or_else(|e| e.into_inner());
        let mut stored = self.load()?;
        let record = stored.peers.entry(endpoint_id.to_owned()).or_default();
        let before = record.clone();
        change(record);
        if *record == before {
            return Ok(());
        }
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed to create {}", dir.display()))?;
        }
        let json = serde_json::to_vec_pretty(&stored).expect("the store serializes");
        crate::secret::write_secret(&self.path, &json)
            .with_context(|| format!("failed to write {}", self.path.display()))
    }

    fn load(&self) -> anyhow::Result<Stored> {
        self.read().map_err(|e| match e {
            Unreadable::Io(e) => {
                anyhow::Error::from(e).context(format!("failed to read {}", self.path.display()))
            }
            Unreadable::Damaged(e) => anyhow::Error::from(e).context(format!(
                "{} does not parse. It records which peers have been pinned and how far \
                 their key histories have been followed; pairing again sets it aside, and \
                 deleting it trusts the proxy again about every peer it lists",
                self.path.display()
            )),
        })
    }

    fn read(&self) -> Result<Stored, Unreadable> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Stored::default()),
            Err(e) => return Err(Unreadable::Io(e)),
        };
        serde_json::from_slice(&bytes).map_err(Unreadable::Damaged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_p2p_core::endpoint::{jwk_thumbprint, EndpointKey};
    use isekai_p2p_core::key_log::Statement;

    fn scratch(name: &str) -> PeerStore {
        let dir =
            std::env::temp_dir().join(format!("isekai-peer-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        PeerStore::in_dir(&dir, "test")
    }

    fn cleanup(store: &PeerStore) {
        let _ = std::fs::remove_dir_all(store.path().parent().unwrap());
    }

    #[test]
    fn an_empty_store_knows_nothing() {
        let store = scratch("empty");
        assert_eq!(store.record("ep:a").unwrap(), None);
        assert!(store.sticky_peers().unwrap().is_empty());
        assert_eq!(store.key_history("ep:a").unwrap().head().seq, 0);
        assert!(!store.path().exists(), "reading writes nothing");
    }

    #[test]
    fn pairing_and_pinning_are_kept() {
        let store = scratch("kept");
        store.remember_pairing("ep:a").unwrap();
        store.mark_sticky("ep:b").unwrap();
        let again = PeerStore::open(store.path());
        assert!(again.record("ep:a").unwrap().unwrap().paired);
        assert!(!again.record("ep:a").unwrap().unwrap().sticky);
        assert_eq!(again.sticky_peers().unwrap(), ["ep:b"]);
        assert!(store.remember_pairing("").is_err());
        cleanup(&store);
    }

    /// The head moves forward only, and a kept history resumes.
    #[test]
    fn a_history_is_kept_and_never_moves_back() {
        let store = scratch("history");
        let keys: Vec<EndpointKey> = (0..4).map(|_| EndpointKey::generate()).collect();
        let id = keys[0].derive_endpoint_id();
        let t = |k: &EndpointKey| jwk_thumbprint(&k.public_jwk()).unwrap();
        let s1 = Statement::sign(
            &id,
            1,
            &keys[0].jkt(),
            Some(&keys[0]),
            &keys[1],
            &t(&keys[2]),
        );
        let s2 = Statement::sign(&id, 2, &keys[1].jkt(), None, &keys[2], &t(&keys[3]));
        let zero = KeyHistory::new(&id);
        let two = zero.apply(&[s1.clone(), s2]).unwrap();
        assert!(store.save_history(&zero, &two).unwrap());
        assert_eq!(store.key_history(&id).unwrap(), two);

        let one = zero.apply(&[s1]).unwrap();
        assert!(!store.save_history(&zero, &one).unwrap());
        assert_eq!(store.key_history(&id).unwrap(), two, "not moved back");

        // Worked out on a record that a pairing has since started over.
        store.remember_pairing(&id).unwrap();
        assert!(!store.save_history(&one, &two).unwrap());
        assert_eq!(
            store.key_history(&id).unwrap(),
            zero,
            "nothing carried over"
        );
        cleanup(&store);
    }

    /// Pairing again starts the peer over — the way out of a fork — and
    /// only a peer both paired and pinned narrows an unnamed connect.
    #[test]
    fn pairing_again_starts_the_peer_over() {
        let store = scratch("repair");
        store.mark_sticky("ep:a").unwrap();
        assert!(
            store.paired_pinned_peers().unwrap().is_empty(),
            "pinned, not paired"
        );
        store.remember_pairing("ep:a").unwrap();
        assert_eq!(
            store.record("ep:a").unwrap().unwrap(),
            PeerRecord {
                paired: true,
                ..PeerRecord::default()
            }
        );
        store.mark_sticky("ep:a").unwrap();
        assert_eq!(store.paired_pinned_peers().unwrap(), ["ep:a"]);
        cleanup(&store);
    }

    /// A damaged store is set aside by a pairing, and by nothing else.
    #[test]
    fn a_pairing_sets_a_damaged_store_aside() {
        let store = scratch("aside");
        store.mark_sticky("ep:a").unwrap();
        std::fs::write(store.path(), b"{ not json").unwrap();
        assert!(store.mark_sticky("ep:b").is_err());
        store.remember_pairing("ep:c").unwrap();
        assert_eq!(
            store.records().unwrap().keys().collect::<Vec<_>>(),
            ["ep:c"]
        );
        let aside = store.path().with_extension("json.damaged");
        assert_eq!(std::fs::read(aside).unwrap(), b"{ not json");
        cleanup(&store);
    }

    /// A damaged store is an error that names the file, not an empty store
    /// in which nothing is sticky.
    #[test]
    fn a_damaged_store_is_an_error() {
        let store = scratch("damaged");
        store.mark_sticky("ep:a").unwrap();
        std::fs::write(store.path(), b"{ not json").unwrap();
        let e = format!("{:#}", store.sticky_peers().unwrap_err());
        assert!(e.contains(&store.path().display().to_string()), "{e}");
        assert!(store.mark_sticky("ep:b").is_err(), "and is not overwritten");

        std::fs::write(
            store.path(),
            br#"{"peers":{"ep:a":{"sticky":true,"digests":["x"]}}}"#,
        )
        .unwrap();
        assert!(store.key_history("ep:a").is_err(), "digests without a head");
        cleanup(&store);
    }

    /// The first fork seen is the one kept, a store from before P5 reads
    /// with neither field, and pairing again clears the fork. Only a paired
    /// peer has one recorded, and only against a step the record holds.
    #[test]
    fn a_fork_is_kept_until_pairing_again() {
        let store = scratch("forked");
        let keys: Vec<EndpointKey> = (0..4).map(|_| EndpointKey::generate()).collect();
        let id = keys[0].derive_endpoint_id();
        let t = |k: &EndpointKey| jwk_thumbprint(&k.public_jwk()).unwrap();
        let s1 = Statement::sign(
            &id,
            1,
            &keys[0].jkt(),
            Some(&keys[0]),
            &keys[1],
            &t(&keys[2]),
        );
        let s2 = Statement::sign(&id, 2, &keys[1].jkt(), None, &keys[2], &t(&keys[3]));
        let two = KeyHistory::new(&id).apply(&[s1, s2]).unwrap();
        let record = |paired| {
            serde_json::to_vec(&serde_json::json!({"peers": {&id: {
                "paired": paired, "sticky": true,
                "head": two.head(), "digests": two.digests(),
            }}}))
            .unwrap()
        };
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();

        // Pinned on a capability, never paired: nothing to pair again with.
        std::fs::write(store.path(), record(false)).unwrap();
        assert!(!store.mark_forked(&id, 1, &two).unwrap());
        assert_eq!(store.record(&id).unwrap().unwrap().forked_at, None);

        std::fs::write(store.path(), record(true)).unwrap();
        let before = store.record(&id).unwrap().unwrap();
        assert_eq!((before.forked_at, before.identity_checked_at), (None, None));
        assert!(
            !store.mark_forked(&id, 3, &two).unwrap(),
            "no step 3 held to fork from"
        );
        assert!(store.mark_forked(&id, 2, &two).unwrap());
        store.mark_forked(&id, 1, &two).unwrap();
        assert_eq!(store.record(&id).unwrap().unwrap().forked_at, Some(2));
        store.remember_pairing(&id).unwrap();
        assert_eq!(store.record(&id).unwrap().unwrap().forked_at, None);

        // Found against the record a pairing has since started over.
        assert!(!store.mark_forked(&id, 1, &two).unwrap());
        assert_eq!(store.record(&id).unwrap().unwrap().forked_at, None);
        cleanup(&store);
    }
}
