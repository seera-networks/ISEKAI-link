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
//! are pairing, a long-running process's timer, and an explicit request.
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

use isekai_p2p_core::identity::IdentityClient;
use isekai_p2p_core::key_log::KeyLogError;
use isekai_p2p_core::proxy::ControlPlaneTransport;
use time::OffsetDateTime;

use crate::peer_store::PeerStore;

/// How often a peer's key history is cross-checked: once a day.
pub const CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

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

/// Cross-check `peer`'s key history with Identity's, keep what that settles,
/// and record when it was done.
///
/// `Err` is a failure to ask, or to read or write `store`; nothing is
/// recorded then, so the peer stays due ([`PeerStore::due_for_identity_check`]).
pub async fn check_with_identity<T: ControlPlaneTransport>(
    store: &PeerStore,
    identity: &IdentityClient<T>,
    peer: &str,
    now: OffsetDateTime,
) -> anyhow::Result<CrossCheck> {
    let statements = identity.key_log(peer).await?;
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

/// Cross-check every peer that is due at `now`, one after another.
///
/// Each peer's outcome is its own: one that fails does not stop the rest.
pub async fn check_due<T: ControlPlaneTransport>(
    store: &PeerStore,
    identity: &IdentityClient<T>,
    now: OffsetDateTime,
) -> anyhow::Result<Vec<(String, anyhow::Result<CrossCheck>)>> {
    let mut outcomes = Vec::new();
    for peer in store.due_for_identity_check(now, CHECK_EVERY)? {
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
