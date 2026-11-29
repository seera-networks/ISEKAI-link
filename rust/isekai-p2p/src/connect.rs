//! Why a session did not come up (`docs/p2p_sdk_design.md` §7 stage 4).
//!
//! **The connect path funnels through one function.** `connect_over` has a
//! single fallible call — `attach` — and `attach` has three ways to fail: the
//! control plane refusing or not answering, an answer that carries no relay
//! edge, and the relay leg not standing up. Three shapes, and two of them are
//! already typed below; folding them into one `anyhow::Error` left every caller
//! walking the chain, which is what D12 and D14 took out of the layers above.

use isekai_p2p_core::outcome::Outcome;
use isekai_p2p_core::proxy::ProxyError;

/// Why a session did not come up.
///
/// **Read it with [`ConnectError::outcome`]** rather than by matching the arms:
/// the arms say where it failed and the [`Outcome`] says what the caller can do
/// — which for this call is the difference between "ask again", "ask somebody
/// for access" and "this will not work from here".
///
/// **`{:#}` on this type does not walk the chain**, as with every `thiserror`
/// type in this workspace: go through `anyhow::Error::from(..)` to print the
/// cause behind it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectError {
    /// No Endpoint Token, so no connect was attempted.
    ///
    /// Only the entries that mint one can answer this; the ones that take a
    /// token were handed it by a caller who already had it.
    #[error(transparent)]
    Token(#[from] crate::TokenError),

    /// The control plane refused the connect, or could not be reached.
    #[error("{source}")]
    Proxy {
        /// What the proxy said.
        #[source]
        source: ProxyError,
    },

    /// The proxy answered, and the answer carried no relay edge.
    ///
    /// **Not a refusal and not a network failure.** The request stood up and
    /// the answer did not: there is nothing to dial, so retrying reaches the
    /// same allocator. It is kept apart from the two because a caller that
    /// treats it as a refusal gives up on access it has.
    #[error("{explain}")]
    Malformed {
        /// What was missing.
        explain: String,
    },

    /// The relay leg did not stand up.
    ///
    /// Words rather than a type: `open_connect_relay` answers with
    /// `anyhow::Error` and this crate does not re-type the datapath, so the
    /// chain is formatted in when the failure is built — the same thing
    /// `Outcome::of_proxy` does with a transport cause.
    #[error("{explain}")]
    Relay {
        /// What was being attempted, and what the attempt said.
        explain: String,
    },
}

impl ConnectError {
    /// What the caller can do about it.
    ///
    /// **The two that are not the proxy's answer are `Unreachable` and
    /// `Malformed`**, and they are different on purpose: a relay leg that did
    /// not come up is a network failure to try again, while an answer with no
    /// relay edge is the control plane handing back something unusable —
    /// retrying reaches the same allocator, and a caller that reads it as a
    /// refusal gives up on access it actually has.
    pub fn outcome(&self) -> Outcome {
        match self {
            ConnectError::Token(error) => error.outcome(),
            ConnectError::Proxy { source } => {
                Outcome::of_proxy(source, &isekai_p2p_core::proxy::reading::PEER_CONNECT)
            }
            ConnectError::Malformed { explain } => Outcome::Malformed {
                explain: explain.clone(),
            },
            ConnectError::Relay { explain } => {
                Outcome::Unreachable(isekai_p2p_core::outcome::Unreachable::Transport {
                    explain: explain.clone(),
                })
            }
        }
    }

    /// The relay leg's failure, with its chain formatted in.
    pub(crate) fn relay(attempt: &str, error: anyhow::Error) -> Self {
        ConnectError::Relay {
            explain: format!("{attempt}: {error:#}"),
        }
    }

    /// A control-plane transport that would not even build.
    ///
    /// `ProxyError::Transport` is the honest arm: what failed is reaching the
    /// proxy, and every reading reports that as a wait.
    pub(crate) fn proxy_transport(error: anyhow::Error) -> Self {
        ConnectError::Proxy {
            source: ProxyError::Transport(error),
        }
    }

    /// An answer this call cannot use.
    pub(crate) fn malformed(explain: impl Into<String>) -> Self {
        ConnectError::Malformed {
            explain: explain.into(),
        }
    }
}

impl From<ProxyError> for ConnectError {
    fn from(source: ProxyError) -> Self {
        ConnectError::Proxy { source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(status: u16) -> ProxyError {
        ProxyError::Problem {
            status,
            problem: None,
            retry_after: None,
        }
    }

    /// **Neither status is a wait on this route**, which is what
    /// `token_self_replacing: false` buys. A `401` asks for a credential and a
    /// `403` is settled: the flag that would have excused the first covers the
    /// second too, so turning it on would have had a caller retry a refused
    /// Grant for as long as it cared to.
    #[test]
    fn a_refusal_here_is_not_a_wait_for_a_token_nobody_is_replacing() {
        assert!(matches!(
            ConnectError::from(refused(401)).outcome(),
            Outcome::Reauthenticate { .. }
        ));
        assert!(matches!(
            ConnectError::from(refused(403)).outcome(),
            Outcome::Refused { .. }
        ));
    }

    /// **An answer with no relay edge is neither.** The request stood up, so
    /// it is not a refusal; the answer is unusable, so retrying reaches the
    /// same allocator.
    #[test]
    fn an_answer_without_a_relay_is_malformed() {
        let error = ConnectError::Malformed {
            explain: "connect response has no relay info".to_owned(),
        };
        assert!(
            matches!(error.outcome(), Outcome::Malformed { .. }),
            "{error}"
        );
    }

    /// A relay leg that did not come up is the network, and carries its chain.
    #[test]
    fn a_relay_that_did_not_stand_up_is_unreachable_with_its_cause() {
        let error = ConnectError::relay(
            "open the connect leg",
            anyhow::anyhow!("connection refused").context("dialling the relay"),
        );
        match error.outcome() {
            Outcome::Unreachable(isekai_p2p_core::outcome::Unreachable::Transport { explain }) => {
                assert!(explain.contains("open the connect leg"), "{explain}");
                assert!(explain.contains("dialling the relay"), "{explain}");
                assert!(explain.contains("connection refused"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
    }
}
