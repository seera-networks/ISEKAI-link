//! Reading this crate's answers into `isekai-stats`' labels.
//!
//! The counting itself is at each place it happens; what lives here is the one
//! translation every one of them needs.

use isekai_p2p_core::outcome::Outcome;
use isekai_stats::labels;

/// The arm of `outcome`, without its `explain`.
///
/// **Exhaustive on purpose**: a new arm in `Outcome` stops this compiling,
/// which is when its label has to be added to `isekai_stats::labels::Outcome`
/// (and to the explainer -- see that crate's `tests/explainer.rs`).
pub(crate) fn outcome(outcome: &Outcome) -> labels::Outcome {
    match outcome {
        Outcome::AlreadyGone { .. } => labels::Outcome::AlreadyGone,
        Outcome::Refused { .. } => labels::Outcome::Refused,
        Outcome::Reauthenticate { .. } => labels::Outcome::Reauthenticate,
        Outcome::Rejected { .. } => labels::Outcome::Rejected,
        Outcome::Busy { .. } => labels::Outcome::Busy,
        Outcome::Vanished { .. } => labels::Outcome::Vanished,
        Outcome::Unreachable(_) => labels::Outcome::Unreachable,
        Outcome::Malformed { .. } => labels::Outcome::Malformed,
    }
}

/// Count a connection that failed in the control plane or on its relay leg.
pub(crate) fn connect_failed(role: labels::Role, error: &crate::SessionError) {
    isekai_stats::connect()
        .failed
        .inc((role, outcome(&error.outcome())));
}

/// What a failed redemption reads as, the way `isekai-sdk`'s `SdkError` reads
/// the same failures, so that both doors count alike.
///
/// - A proxy's answer: [`Outcome::of_proxy`] under `reading`.
/// - [`PairedWithAnother`](isekai_p2p_core::proxy::PairedWithAnother): the
///   proxy answered, wrongly for this QR -- `Refused`.
/// - Anything else -- an input that does not read, or a transport that would
///   not build -- was refused before anything was sent: `Rejected`.
fn redeem_outcome(
    error: &anyhow::Error,
    reading: &isekai_p2p_core::outcome::Reading,
) -> labels::Outcome {
    use isekai_p2p_core::proxy::{PairedWithAnother, ProxyError};
    if let Some(answer) = error.downcast_ref::<ProxyError>() {
        outcome(&Outcome::of_proxy(answer, reading))
    } else if error.downcast_ref::<PairedWithAnother>().is_some() {
        labels::Outcome::Refused
    } else {
        labels::Outcome::Rejected
    }
}

/// Count a redemption through this crate's own door
/// (`PeerDirectory::pair`, `redeem_ticket`, `redeem_provisioning_key`).
pub(crate) fn redeemed<T>(
    kind: labels::Redemption,
    reading: &isekai_p2p_core::outcome::Reading,
    result: anyhow::Result<T>,
) -> anyhow::Result<T> {
    let pairing = isekai_stats::pairing();
    match &result {
        Ok(_) => pairing.redeemed.inc(kind),
        Err(error) => pairing.redeem_failed.inc(redeem_outcome(error, reading)),
    }
    result
}

/// Counting for the crates above this one that have no `isekai-stats` of their
/// own to call: `isekai-sdk`'s `Sdk::redeem` is a second door to the same
/// redemptions, and counts through here.
///
/// **Not part of this crate's API**: what it counts and how may change in any
/// release. Reading the counters is `isekai-stats`' (`docs/usage_stats_plan.md`
/// §4.1, D6).
#[doc(hidden)]
pub mod counting {
    use isekai_p2p_core::outcome::Outcome;
    pub use isekai_stats::labels::Redemption;

    /// A redemption that succeeded.
    pub fn redeemed(kind: Redemption) {
        isekai_stats::pairing().redeemed.inc(kind);
    }

    /// A redemption that failed, read as the caller would read it.
    pub fn redeem_failed(outcome: &Outcome) {
        isekai_stats::pairing()
            .redeem_failed
            .inc(super::outcome(outcome));
    }
}
