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
