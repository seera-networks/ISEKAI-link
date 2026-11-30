//! Why a session did not come up (`docs/p2p_sdk_design.md` §7 stage 4).
//!
//! **Both sides stand a session up the same few ways.** The initiating path
//! funnels through one function — `connect_over`'s only fallible call is
//! `attach` — and `attach` fails three ways: the control plane refusing or not
//! answering, an answer carrying no relay edge, and the relay leg not standing
//! up. The listening path is the same list with one more and one fewer:
//! `create` can fail at the control plane, `bind` at the relay leg *and* at
//! the ticket the leg needs (`Unauthorized`), and no answer it reads carries a
//! relay edge to be missing.
//!
//! So one type covers both, and each arm says which path can produce it.
//! Folding them into one `anyhow::Error` left every caller walking the chain,
//! which is what D12 and D14 took out of the layers above.

use isekai_p2p_core::bind::RelayError;
use isekai_p2p_core::outcome::{Outcome, Reading};
use isekai_p2p_core::proxy::ProxyError;

/// Why a session did not come up, **or why a call on a running one did not
/// answer**.
///
/// The second half is as of §3.28, which typed [`crate::listener::run`]'s reply
/// channels: minting a capability, showing a pairing code, listing and revoking
/// grants, and binding a leg by id are all control-plane calls on a session, and
/// they all fail the way `Proxy` describes. Widening this rather than adding a
/// type kept one answer for five commands, which is what a caller reading
/// replies off a channel wants — and the arms that cannot happen for a given
/// call are the ordinary cost of a per-type error rather than a per-call one.
///
/// **Read it with [`SessionError::outcome`]** rather than by matching the arms:
/// the arms say where it failed and the [`Outcome`] says what the caller can do
/// — which for this call is the difference between "ask again", "ask somebody
/// for access" and "this will not work from here".
///
/// **`{:#}` on this type does not walk the chain**, as with every `thiserror`
/// type in this workspace: go through `anyhow::Error::from(..)` to print the
/// cause behind it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// No Endpoint Token, so no connect was attempted.
    ///
    /// Only the entries that mint one can answer this; the ones that take a
    /// token were handed it by a caller who already had it.
    #[error(transparent)]
    Token(#[from] crate::TokenError),

    /// The control plane refused the connect, or could not be reached.
    ///
    /// **The proxy's words, printed once.** This arm adds no sentence of its
    /// own, and it does not link `source` as a cause either: `ProxyError` links
    /// none of its own — its `Transport` holds an `anyhow::Error` it does not
    /// mark — so a chain through here would end at the same words it started
    /// with, printed twice. That is the hazard #386 measured; `transparent`
    /// cannot express it because this arm also carries its route's reading.
    #[error("{answer}")]
    Proxy {
        /// What the proxy said.
        ///
        /// **Not called `source`, and that is load-bearing.** `thiserror`
        /// takes a field of that name as the error's cause whatever the
        /// `#[error(..)]` string says, so naming it `source` here linked a
        /// chain through an arm that adds no words — and `anyhow` then printed
        /// the same sentence twice (measured: `transport error: dialling:
        /// connection refused` repeated). `ProxyError` links no cause of its
        /// own, so there is nothing below to reach anyway.
        answer: ProxyError,
        /// How the route it came from reads its answers.
        ///
        /// **Carried rather than assumed.** Both paths end up here — a
        /// connect's `peer_connect` and a listener's `create_peer_listener` —
        /// and reading one under the other's `Reading` is wrong the moment
        /// either gains a rule. They are both `PLAIN` today, which is exactly
        /// when the mistake is free to make and invisible.
        reading: &'static Reading,
    },

    /// The proxy answered, and the answer carried no relay edge.
    ///
    /// **Only the initiating path produces this**: a connect's answer names the
    /// relay to dial, and a listener's `create` has nothing of the kind to
    /// carry.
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

    /// The control plane will not authorize a relay leg for this connection.
    ///
    /// **Only the listening path produces this.** A listener asks for a relay
    /// ticket before it opens its leg (proxy spec §8.14.2) — the initiator's
    /// arrives in the `connect` response, so it has nothing to ask for.
    ///
    /// **Settled either way, and which way matters**, which is why the
    /// refusal is read where the knowledge is: `relay_lease::verdict` already
    /// tells these three apart for the renewal loop, and this carries its
    /// conclusion rather than re-deriving it from a second `Reading` that
    /// would drift from it.
    #[error("{explain}")]
    Unauthorized {
        /// Which way the proxy refused.
        refusal: LegRefusal,
        /// The connection it was asked about, and what the proxy said.
        explain: String,
    },

    /// The relay leg did not stand up.
    ///
    /// **Four readings, not one.** This arm used to carry a formatted string,
    /// so a proxy with `--relay-require-ticket` answering `403`, a
    /// `masque_uri` that fails `check_relay_uri`, a local `UdpSocket::bind`
    /// that could not take the port, and a relay that never answered were one
    /// failure read as `Unreachable` — and a caller driving retries off
    /// [`SessionError::outcome`] had to bound them itself because this arm
    /// would never say stop. [`RelayError`] is what tells them apart, and
    /// [`RelayError::outcome`] is the reading.
    ///
    /// **`answer`, not `source`, for the reason the arm above gives.**
    /// `thiserror` links a field of that name as the cause whatever the
    /// `#[error(..)]` string says, and this string already prints it — which
    /// is how #386 came to print the same sentence twice.
    #[error("{attempt}: {answer}")]
    Relay {
        /// What was being attempted.
        attempt: &'static str,
        /// Why it did not stand up.
        answer: RelayError,
    },
}

/// Why the control plane would not authorize a relay leg.
///
/// The three refusing answers of `relay_lease::verdict`, which is where they
/// are read. The other two it returns — "this proxy does not lease legs" and
/// "might work next time" — are not refusals: the leg is opened anyway, so
/// they never reach here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegRefusal {
    /// **Permission is gone**, not just the leg: the connection was closed,
    /// the grant withdrawn, this Endpoint revoked. Asking again asks the same
    /// rule.
    PermissionGone,
    /// **The leg is gone, and only the leg.** The proxy holds no edge for this
    /// session — it restarted, or the other party's lease lapsed. The
    /// connection itself may be alive on a direct path, which is why this says
    /// nothing about the session.
    LegGone,
    /// **The proxy has an edge, just not where this asked.** The session was
    /// moved to another data plane; the operation can be repeated against the
    /// relay the answer names, which nothing in this crate can re-home a live
    /// leg onto.
    Elsewhere,
}

impl LegRefusal {
    /// What the caller can do about it.
    fn outcome(&self, explain: &str) -> Outcome {
        match self {
            LegRefusal::PermissionGone => Outcome::Refused {
                explain: explain.to_owned(),
            },
            LegRefusal::LegGone => Outcome::Vanished {
                explain: explain.to_owned(),
            },
            LegRefusal::Elsewhere => Outcome::Rejected {
                explain: explain.to_owned(),
            },
        }
    }
}

impl SessionError {
    /// What the caller can do about it.
    ///
    /// **Every arm has somewhere to ask.** `Token` and `Relay` both defer to
    /// the type they carry, and `Malformed` is the one this enum answers for
    /// itself: an answer with no relay edge is the control plane handing back
    /// something unusable, so retrying reaches the same allocator and a
    /// caller that reads it as a refusal gives up on access it actually has.
    pub fn outcome(&self) -> Outcome {
        match self {
            SessionError::Token(error) => error.outcome(),
            SessionError::Proxy { answer, reading } => Outcome::of_proxy(answer, reading),
            SessionError::Malformed { explain } => Outcome::Malformed {
                explain: explain.clone(),
            },
            SessionError::Unauthorized { refusal, explain } => refusal.outcome(explain),
            // **`with_context`, so the reading still says which leg.**
            // `RelayError` does not know whether it was a connect or a bind,
            // and an `Outcome` reading `invalid masque_uri: ...` with no leg
            // named is worse than the string this arm used to format.
            SessionError::Relay { attempt, answer } => answer.outcome().with_context(attempt),
        }
    }

    /// The relay leg's failure, kept as itself.
    pub(crate) fn relay(attempt: &'static str, answer: RelayError) -> Self {
        SessionError::Relay { attempt, answer }
    }

    /// A control-plane transport that would not even build.
    ///
    /// `ProxyError::Transport` is the honest arm: what failed is reaching the
    /// proxy, and every reading reports that as a wait — so the `Reading` here
    /// is the one the caller was heading for, and nothing turns on it.
    ///
    /// **The chain is flattened into the message on purpose.**
    /// `ProxyError::Transport` holds its `anyhow::Error` without marking it a
    /// source and its `Display` prints one line of it, so a caller that prints
    /// this — `camera-core::server` and `portal-core::session` both do, with
    /// `{:#}` — would otherwise get `transport error: invalid proxy target URI`
    /// where it used to get the `relative URL without a base` behind it.
    pub(crate) fn proxy_transport(error: anyhow::Error, reading: &'static Reading) -> Self {
        SessionError::Proxy {
            answer: ProxyError::Transport(anyhow::anyhow!("{error:#}")),
            reading,
        }
    }

    /// The proxy's own answer, read the way its route is read.
    pub(crate) fn proxy(answer: ProxyError, reading: &'static Reading) -> Self {
        SessionError::Proxy { answer, reading }
    }

    /// An answer this call cannot use.
    pub(crate) fn malformed(explain: impl Into<String>) -> Self {
        SessionError::Malformed {
            explain: explain.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(status: u16) -> SessionError {
        SessionError::proxy(
            ProxyError::Problem {
                status,
                problem: None,
                retry_after: None,
            },
            &isekai_p2p_core::proxy::reading::PEER_CONNECT,
        )
    }

    /// **Neither status is a wait on this route**, which is what
    /// `token_self_replacing: false` buys. A `401` asks for a credential and a
    /// `403` is settled: the flag that would have excused the first covers the
    /// second too, so turning it on would have had a caller retry a refused
    /// Grant for as long as it cared to.
    #[test]
    fn a_refusal_here_is_not_a_wait_for_a_token_nobody_is_replacing() {
        assert!(matches!(
            refused(401).outcome(),
            Outcome::Reauthenticate { .. }
        ));
        assert!(matches!(refused(403).outcome(), Outcome::Refused { .. }));
    }

    /// **An answer with no relay edge is neither.** The request stood up, so
    /// it is not a refusal; the answer is unusable, so retrying reaches the
    /// same allocator.
    #[test]
    fn an_answer_without_a_relay_is_malformed() {
        let error = SessionError::Malformed {
            explain: "connect response has no relay info".to_owned(),
        };
        assert!(
            matches!(error.outcome(), Outcome::Malformed { .. }),
            "{error}"
        );
    }

    /// **And the proxy arm prints its words once.** `#[error(transparent)]`
    /// delegates both `Display` and `source`, so a report through `anyhow` does
    /// not repeat the sentence — the thing `#[error("{source}")]` with a
    /// `#[source]` beside it does, and which #386 measured.
    #[test]
    fn a_proxy_failure_is_reported_once() {
        let error = SessionError::proxy_transport(
            anyhow::anyhow!("connection refused").context("dialling"),
            &isekai_p2p_core::proxy::reading::PEER_CONNECT,
        );
        let outcome = error.outcome();
        let reported = format!("{:#}", anyhow::Error::from(error));
        assert_eq!(reported.matches("dialling").count(), 1, "{reported}");

        // **And the cause is in the outcome, not in the report.**
        // `ProxyError::Transport` holds its `anyhow::Error` without marking it
        // a source, so nothing downstream can walk into it — which is why
        // `Outcome::of_proxy` formats the whole chain into `explain` itself.
        // The same split `isekai-sdk`'s own tests pin one layer up.
        match outcome {
            Outcome::Unreachable(isekai_p2p_core::outcome::Unreachable::Transport { explain }) => {
                assert!(explain.contains("connection refused"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// **The three refusals are three different things to do**, and flattening
    /// them was what made a withdrawn grant look like a relay that had
    /// restarted — the first must stop, the second says nothing about the
    /// session at all.
    #[test]
    fn the_three_ways_a_leg_is_refused_read_differently() {
        let refused = |refusal| SessionError::Unauthorized {
            refusal,
            explain: "conn_abc: the proxy said so".to_owned(),
        };
        assert!(matches!(
            refused(LegRefusal::PermissionGone).outcome(),
            Outcome::Refused { .. },
        ));
        assert!(matches!(
            refused(LegRefusal::LegGone).outcome(),
            Outcome::Vanished { .. },
        ));
        assert!(matches!(
            refused(LegRefusal::Elsewhere).outcome(),
            Outcome::Rejected { .. },
        ));
    }

    /// A relay leg that did not come up is the network, and carries its cause.
    #[test]
    fn a_relay_that_did_not_stand_up_is_unreachable_with_its_cause() {
        let error = SessionError::relay(
            "open the connect leg",
            RelayError::Unreachable {
                explain: "dialling the relay: connection refused".to_owned(),
            },
        );
        match error.outcome() {
            Outcome::Unreachable(isekai_p2p_core::outcome::Unreachable::Transport { explain }) => {
                // Which leg, as well as what happened to it.
                assert!(explain.contains("open the connect leg"), "{explain}");
                assert!(explain.contains("dialling the relay"), "{explain}");
                assert!(explain.contains("connection refused"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
        assert!(
            error.to_string().contains("open the connect leg"),
            "{error}"
        );
    }

    /// **A refused leg is not a network failure**, which is the whole reason
    /// this arm carries a type -- and a `403` is not a settled one either,
    /// because the credential it is about is replaced on a timer. Both
    /// readings live in `RelayError::outcome`; what this pins is that the arm
    /// defers to them instead of calling everything unreachable.
    #[test]
    fn a_refused_leg_is_read_as_what_it_is() {
        let error = |status| {
            SessionError::relay(
                "open the connect leg",
                RelayError::Refused {
                    status,
                    explain: format!("the proxy refused the leg with status {status}"),
                },
            )
        };
        match error(403).outcome() {
            Outcome::Busy { explain, .. } => {
                assert!(explain.contains("open the connect leg"), "{explain}");
                assert!(explain.contains("403"), "{explain}");
            }
            other => panic!("{other:?}"),
        }
        match error(404).outcome() {
            Outcome::Refused { explain } => assert!(explain.contains("404"), "{explain}"),
            other => panic!("{other:?}"),
        }
    }
}
