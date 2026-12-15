//! Cross-checking a peer's key history with Identity's copy
//! (`docs/pqc_key_continuity_plan.md` P5; Identity spec §8.12.7, Proxy spec
//! §8.6.6 "止められた履歴").
//!
//! The proxy hands an initiator its peer's key history with every connect.
//! It cannot forge a statement, but it can **withhold** the newer ones and
//! keep showing an old head, with an attestation by the key the peer rotated
//! away from. Identity is a second carrier of the same history. Asking it now
//! and then, and keeping what it shows, moves the head this device holds past
//! anything the proxy withheld; the next connect then refuses an attestation
//! by the old key ([`isekai_p2p_core::attestation::AttestationError::NotTheHeadKey`]).
//!
//! **Not on the connect path**, so that a connection still works without
//! Identity, and Identity is not told when this device connects. The callers
//! are pairing ([`check_now`]), a long-running process's timer
//! ([`keep_checking`]), and an explicit request ([`check_due_now`] with
//! [`Duration::ZERO`]).
//!
//! What an answer leads to ([`CrossCheck`]):
//!
//! | Identity's history | then |
//! | --- | --- |
//! | past the kept head, and verifies | kept: the head moves on |
//! | the same, or shorter (or empty) | nothing: a rotation publishes to the proxy first, so Identity may be behind |
//! | a different statement for a kept step, signed by the peer's keys | **a paired peer is recorded as forked**, and every connection to it is refused until it is paired again |
//! | does not verify, or cannot be read | nothing moves; said, and asked again next time |
//!
//! A failure to ask (the network, Identity's `5xx`, its rate limit) is an
//! error and is not recorded, so the peer stays due.

use std::time::Duration;

use isekai_p2p_core::https::HttpsTransport;
use isekai_p2p_core::identity::IdentityClient;
use isekai_p2p_core::key_log::KeyLogError;
use isekai_p2p_core::proxy::ControlPlaneTransport;
use isekai_p2p_core::transport::MasqueH3Transport;
use rand::Rng as _;
use time::OffsetDateTime;

use crate::enrollment::Identity;
use crate::peer_store::PeerStore;

/// How often a peer's key history is cross-checked: once a day.
pub const CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// How long Identity has to answer one peer's key history. The HTTPS
/// transport has no timeout of its own, and a server that accepts a
/// connection and never answers would otherwise hold up whatever waits on
/// the check: a pairing that goes on to connect, or the daily round.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(20);

/// How long after it starts [`keep_checking`] first looks: a random point in
/// this range, so that devices started together do not ask Identity together,
/// and a process that only runs for a moment asks nothing.
pub const FIRST_LOOK: (Duration, Duration) =
    (Duration::from_secs(2 * 60), Duration::from_secs(10 * 60));

/// How often [`keep_checking`] looks for peers that are due. Each peer is
/// still asked about only once per [`CHECK_EVERY`]; looking more often than
/// that is what retries a peer whose check failed, an hour later rather than
/// a day.
pub const LOOK_EVERY: Duration = Duration::from_secs(60 * 60);

/// What a cross-check with Identity found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossCheck {
    /// Identity holds statements past the kept head. They verified, and the
    /// head this device holds is now `to`.
    MovedOn {
        /// The head kept before.
        from: u64,
        /// The head kept now.
        to: u64,
    },
    /// Identity's history agrees with what is kept, as far as it reaches.
    /// `identity` below `kept` is not a fault.
    Agrees {
        /// The head kept.
        kept: u64,
        /// How far Identity's history reaches.
        identity: u64,
    },
    /// Identity holds a different statement for step `seq` than the one
    /// kept, and the peer's keys signed it. Recorded for a paired peer:
    /// connections to it are refused until it is paired again
    /// ([`PeerStore::mark_forked`]).
    Forked {
        /// The step with two statements.
        seq: u64,
        /// Whether the fork was recorded: not for a peer that was never
        /// paired with, nor against a record started over meanwhile.
        recorded: bool,
    },
    /// Identity's history did not verify, or could not be read. Nothing was
    /// kept from it.
    Unusable {
        /// Why.
        why: String,
    },
}

impl CrossCheck {
    /// Whether this found a fork **and recorded it**, so that connections to
    /// the peer are refused until it is paired again: what an application
    /// has to tell a person, since nothing else will fix it.
    pub fn needs_pairing_again(&self) -> bool {
        matches!(self, CrossCheck::Forked { recorded: true, .. })
    }
}

impl std::fmt::Display for CrossCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CrossCheck::MovedOn { from, to } => write!(
                f,
                "Identity holds a newer key history; kept (seq {from} -> {to})"
            ),
            CrossCheck::Agrees { kept, identity } => write!(
                f,
                "agrees (kept seq {kept}, Identity's reaches seq {identity})"
            ),
            CrossCheck::Forked {
                seq,
                recorded: true,
            } => write!(
                f,
                "FORKED at seq {seq}: Identity holds another signed statement for a kept \
                 step. Connections to it are refused until it is paired again"
            ),
            CrossCheck::Forked {
                seq,
                recorded: false,
            } => write!(
                f,
                "FORKED at seq {seq}: Identity holds another signed statement for a kept \
                 step. Not recorded: never paired with on this device, or paired again \
                 meanwhile"
            ),
            CrossCheck::Unusable { why } => {
                write!(f, "Identity's copy is unusable ({why}); nothing kept")
            }
        }
    }
}

/// Cross-check `peer`'s key history with Identity's, keep what that settles,
/// and record when it was done.
///
/// `Err` is a failure to ask (including no answer within [`ASK_TIMEOUT`]), or
/// to read or write `store`; nothing is
/// recorded then, so the peer stays due ([`PeerStore::due_for_identity_check`]).
pub async fn check_with_identity<T: ControlPlaneTransport>(
    store: &PeerStore,
    identity: &IdentityClient<T>,
    peer: &str,
    now: OffsetDateTime,
) -> anyhow::Result<CrossCheck> {
    let statements = tokio::time::timeout(ASK_TIMEOUT, identity.key_log(peer))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "Identity did not answer within {}s about {peer}'s key history",
                ASK_TIMEOUT.as_secs()
            )
        })??;
    let kept = store.key_history(peer)?;
    let from = kept.head().seq;
    let reaches = statements.iter().map(|s| s.seq).max().unwrap_or(0);
    let found = match kept.apply(&statements) {
        Ok(history) if history.head().seq > from => {
            if store.save_history(&kept, &history)? {
                CrossCheck::MovedOn {
                    from,
                    to: history.head().seq,
                }
            } else {
                CrossCheck::Unusable {
                    why: "the record changed while it was checked (paired again?); \
                          asked again next time"
                        .into(),
                }
            }
        }
        Ok(_) => CrossCheck::Agrees {
            kept: from,
            identity: reaches,
        },
        Err(KeyLogError::Fork(seq)) => CrossCheck::Forked {
            seq,
            recorded: store.mark_forked(peer, seq, &kept)?,
        },
        Err(e) => CrossCheck::Unusable { why: e.to_string() },
    };
    store.mark_identity_checked(peer, now)?;
    match &found {
        CrossCheck::MovedOn { from, to } => tracing::info!(
            peer,
            from,
            to,
            "Identity holds a newer key history than this device did; kept"
        ),
        CrossCheck::Agrees { kept, identity } => {
            tracing::debug!(peer, kept, identity, "Identity's key history agrees")
        }
        CrossCheck::Forked {
            seq,
            recorded: true,
        } => tracing::error!(
            peer,
            seq,
            "Identity holds a different statement for a step of this peer's key \
             history than the one kept. Connections to it are refused until it is \
             paired again"
        ),
        CrossCheck::Forked {
            seq,
            recorded: false,
        } => tracing::error!(
            peer,
            seq,
            "Identity holds a different statement for a step of this peer's key \
             history than the one kept. Not recorded: the peer was never paired \
             with on this device, or was paired again meanwhile"
        ),
        CrossCheck::Unusable { why } => tracing::warn!(
            peer,
            "Identity's copy of the key history is unusable ({why}); nothing kept from it"
        ),
    }
    Ok(found)
}

/// Cross-check every peer last checked `every` or longer ago at `now`
/// ([`PeerStore::due_for_identity_check`]), one after another.
/// [`CHECK_EVERY`] is the daily round; [`Duration::ZERO`] is every peer.
///
/// Each peer's outcome is its own: one that fails does not stop the rest.
pub async fn check_due<T: ControlPlaneTransport>(
    store: &PeerStore,
    identity: &IdentityClient<T>,
    now: OffsetDateTime,
    every: Duration,
) -> anyhow::Result<Vec<(String, anyhow::Result<CrossCheck>)>> {
    let mut outcomes = Vec::new();
    for peer in store.due_for_identity_check(now, every)? {
        let found = check_with_identity(store, identity, &peer, now).await;
        if let Err(e) = &found {
            tracing::warn!(
                peer,
                "{e:#}; the key history is cross-checked again next time"
            );
        }
        outcomes.push((peer, found));
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests;

/// [`check_with_identity`] for `peer` now, over whichever transport
/// `identity` is reached by. What pairing calls: the pairing just started the
/// record over, and this fills in the history Identity holds.
pub async fn check_now(
    identity: &Identity,
    store: &PeerStore,
    peer: &str,
) -> anyhow::Result<CrossCheck> {
    let now = OffsetDateTime::now_utc();
    if identity.http3 {
        let client = IdentityClient::new(MasqueH3Transport::connect(&identity.url)?);
        check_with_identity(store, &client, peer, now).await
    } else {
        let client = IdentityClient::new(HttpsTransport::connect(&identity.url)?);
        check_with_identity(store, &client, peer, now).await
    }
}

/// [`check_due`] now, over whichever transport `identity` is reached by.
pub async fn check_due_now(
    identity: &Identity,
    store: &PeerStore,
    every: Duration,
) -> anyhow::Result<Vec<(String, anyhow::Result<CrossCheck>)>> {
    let now = OffsetDateTime::now_utc();
    if identity.http3 {
        let client = IdentityClient::new(MasqueH3Transport::connect(&identity.url)?);
        check_due(store, &client, now, every).await
    } else {
        let client = IdentityClient::new(HttpsTransport::connect(&identity.url)?);
        check_due(store, &client, now, every).await
    }
}

/// How long [`round_for_an_app`] spends asking Identity. Each peer already
/// has [`ASK_TIMEOUT`]; this bounds the round, however many peers are due.
pub const APP_ROUND_DEADLINE: Duration = Duration::from_secs(60);

/// One peer in what [`round_for_an_app`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoundOutcome {
    /// The peer.
    pub peer: String,
    /// Connections to it are refused until it is paired again: what an app
    /// has to tell a person, since nothing else will fix it.
    pub pair_again: bool,
    /// What was found, or why Identity could not be asked, in words.
    pub detail: String,
}

/// The daily round for an app that does not run all day, which calls this
/// each time it comes to the front: cross-check the peers that are due
/// ([`CHECK_EVERY`]) within [`APP_ROUND_DEADLINE`], **then name every peer
/// whose fork is on record**.
///
/// The second part is why this is not just [`check_due_now`]: a forked peer
/// is never due again ([`PeerStore::due_for_identity_check`]), so a round
/// reports a fork only once -- and an app can lose that one report (its
/// screen gone before the answer came, a status line overwritten). Read back
/// from the record, it is said on every call until the peer is paired again.
///
/// A deadline that passes leaves the rest of the due peers due for the next
/// call. The error is the record not being readable at all.
pub async fn round_for_an_app(
    identity: &Identity,
    store: &PeerStore,
) -> anyhow::Result<Vec<AppRoundOutcome>> {
    let checked = tokio::time::timeout(
        APP_ROUND_DEADLINE,
        check_due_now(identity, store, CHECK_EVERY),
    )
    .await
    .unwrap_or_else(|_| {
        tracing::warn!(
            "the key-history round took more than {}s; the peers not reached are \
             cross-checked next time",
            APP_ROUND_DEADLINE.as_secs()
        );
        Ok(Vec::new())
    });
    let mut outcomes: Vec<AppRoundOutcome> = match checked {
        Ok(checked) => checked
            .into_iter()
            .map(|(peer, found)| match found {
                Ok(found) => AppRoundOutcome {
                    peer,
                    pair_again: found.needs_pairing_again(),
                    detail: found.to_string(),
                },
                Err(e) => AppRoundOutcome {
                    peer,
                    pair_again: false,
                    detail: format!("{e:#}"),
                },
            })
            .collect(),
        Err(e) => {
            tracing::warn!("{e:#}; key histories are cross-checked next time");
            Vec::new()
        }
    };
    for (peer, seq) in store.forked_peers()? {
        match outcomes.iter_mut().find(|o| o.peer == peer) {
            Some(found) => found.pair_again = true,
            None => outcomes.push(AppRoundOutcome {
                peer,
                pair_again: true,
                detail: format!(
                    "its key history has two different signed statements for seq {seq}; \
                     connections to it are refused until it is paired again"
                ),
            }),
        }
    }
    Ok(outcomes)
}

/// The daily round, for a process that runs for a long time: first after a
/// random point in [`FIRST_LOOK`], then every [`LOOK_EVERY`], cross-check the
/// peers that are due ([`CHECK_EVERY`]). Never returns; spawn it, and drop or
/// abort the task to stop it.
///
/// A failure is said and waited out: a peer whose check failed stays due, and
/// is asked about again at the next look.
pub async fn keep_checking(identity: Identity, store: PeerStore) {
    let first = rand::thread_rng().gen_range(FIRST_LOOK.0..=FIRST_LOOK.1);
    tokio::time::sleep(first).await;
    loop {
        match check_due_now(&identity, &store, CHECK_EVERY).await {
            Ok(outcomes) if outcomes.is_empty() => {}
            Ok(outcomes) => tracing::info!(
                peers = outcomes.len(),
                failed = outcomes.iter().filter(|(_, r)| r.is_err()).count(),
                "cross-checked key histories with Identity"
            ),
            Err(e) => tracing::warn!("{e:#}; key histories are cross-checked at the next look"),
        }
        tokio::time::sleep(LOOK_EVERY).await;
    }
}
