//! The usage counters of ISEKAI link: what is counted, and the list of it.
//!
//! Designed in `docs/usage_stats_plan.md` (Japanese); what is counted is
//! written down for people in `docs/usage-stats.en.md` and `.ja.md`, and
//! `tests/explainer.rs` keeps those lists and [`describe`] in step.
//!
//! - **Counting only, in memory.** Nothing here writes a file or opens a
//!   connection; keeping totals and sending them (opt-in) belong to the
//!   applications, through a crate that is not published (plan §4.1, D4).
//! - **One instance per process** (D5): each group has a function returning
//!   it, such as [`connect()`], and everything in the process counts into that.
//! - **[`Counter`] and [`Histogram`] only**, labelled from the fixed sets in
//!   [`labels`].
//! - **The `stats` feature (on by default) turns it all off**: every counter a
//!   no-op holding no storage, and [`ENABLED`] false.

#![forbid(unsafe_code)]

mod group;
pub mod labels;
mod metric;
mod path;

pub use group::{MetricInfo, MetricSnapshot};
pub use metric::{
    Buckets, Counter, DurationMs, ENABLED, Histogram, Kind, Metric, RttMs, Series, Value,
};
pub use path::{Pair, PathChange, PathTally};

use group::group;
use labels::{ConnectFailure, Family, Outcome, Role};

group! {
    /// Connections: the handshake with the peer on the initiator's side, and
    /// binding the relay leg on the listener's.
    pub struct Connect as "connect" in connect {
        /// Connections started: the initiator attaching to a listener, or the
        /// listener binding a relay leg for one.
        pub attempted: Counter<Role>,
        /// Connections that came up: the initiator's handshake with the peer
        /// completing, or the listener's relay leg binding.
        pub established: Counter<Role>,
        /// Connections that failed in the control plane or on the relay leg,
        /// by what the caller can do about it.
        pub failed: Counter<(Role, Outcome)>,
        /// Handshakes with the peer that failed: out of time, refused by the
        /// transport, or a certificate this side refused.
        pub failed_other: Counter<(Role, ConnectFailure)>,
        /// How long coming up took: the handshake for the initiator, the
        /// binding for the listener.
        pub time_to_established_ms: Histogram<DurationMs, Role>,
    }
}

group! {
    /// Paths: whether a connection got off the relay onto a direct path.
    pub struct Path as "path" in path {
        /// Connections whose traffic moved onto a direct path, counted once per
        /// connection, by the family of that path.
        pub became_direct: Counter<Family>,
        /// How long after the connection came up its traffic moved onto a
        /// direct path, for the first time.
        pub time_to_direct_ms: Histogram<DurationMs>,
        /// Times traffic went back from a direct path to the relay.
        pub fell_back_to_relay: Counter,
        /// Times traffic moved from one direct path to another.
        pub switched: Counter,
        /// Connections that ended without ever moving onto a direct path.
        pub relay_only: Counter,
    }
}

/// What every group counts, in order: the list the explainer and a report are
/// checked against.
pub fn describe() -> Vec<MetricInfo> {
    let mut all = Connect::describe();
    all.extend(Path::describe());
    all
}

/// Everything counted so far in this process, in the order of [`describe`].
pub fn snapshot() -> Vec<MetricSnapshot> {
    let mut all = connect().snapshot();
    all.extend(path().snapshot());
    all
}

/// What has been counted, as lines for a person: one per value and label
/// combination that is not zero, grouped by group. Empty when nothing was.
///
/// What `--stats` prints. A histogram is shown as its count and its buckets,
/// each bucket as `≤bound:count` (and `>last:count`) with empty ones left out.
pub fn render(snapshot: &[MetricSnapshot]) -> String {
    let mut out = String::new();
    let mut group = "";
    for metric in snapshot {
        for series in metric.series.iter().filter(|s| !s.value.is_zero()) {
            if metric.info.group != group {
                group = metric.info.group;
                out.push_str(group);
                out.push('\n');
            }
            out.push_str("  ");
            out.push_str(metric.info.name);
            if !series.labels.is_empty() {
                let labels: Vec<String> = series
                    .labels
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                out.push('{');
                out.push_str(&labels.join(","));
                out.push('}');
            }
            out.push(' ');
            match &series.value {
                Value::Counter(n) => out.push_str(&n.to_string()),
                Value::Histogram { bounds, counts, .. } => {
                    let total: u64 = counts.iter().sum();
                    let buckets: Vec<String> = counts
                        .iter()
                        .enumerate()
                        .filter(|(_, n)| **n > 0)
                        .map(|(i, n)| match bounds.get(i) {
                            Some(bound) => format!("≤{bound}:{n}"),
                            None => format!(">{}:{n}", bounds.last().copied().unwrap_or(0)),
                        })
                        .collect();
                    out.push_str(&format!("{total} ({})", buckets.join(" ")));
                }
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::labels::Label;

    #[test]
    fn a_pair_of_labels_covers_every_combination_once() {
        let mut seen: Vec<usize> = Vec::new();
        for role in Role::ALL {
            for outcome in Outcome::ALL {
                seen.push((*role, *outcome).index());
            }
        }
        seen.sort();
        assert_eq!(seen, (0..<(Role, Outcome)>::COUNT).collect::<Vec<_>>());
        assert_eq!(
            <(Role, Outcome)>::pairs((Role::Listener, Outcome::Busy).index()),
            vec![("role", "listener"), ("outcome", "busy")]
        );
    }

    #[test]
    fn names_are_unique_and_snake_case() {
        let all = describe();
        let mut names: Vec<String> = all.iter().map(MetricInfo::full_name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), all.len());
        for info in &all {
            assert!(
                info.name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "{}",
                info.name
            );
            assert!(
                !info.help.is_empty(),
                "{} has no doc comment",
                info.full_name()
            );
        }
    }

    #[test]
    fn a_histogram_is_written_bucket_by_bucket() {
        let h: Histogram<DurationMs> = Metric::new();
        for ms in [0, 100, 101, 16_000, 16_001] {
            h.observe((), ms);
        }
        let Value::Histogram { counts, sum, .. } = &h.series()[0].value else {
            panic!("not a histogram");
        };
        if ENABLED {
            assert_eq!(counts, &vec![2, 1, 0, 0, 0, 0, 0, 1, 1]);
            assert_eq!(*sum, 32_202);
        } else {
            assert!(counts.iter().all(|n| *n == 0));
        }
    }

    #[test]
    fn render_leaves_out_what_was_not_counted() {
        let c: Counter<Role> = Metric::new();
        c.inc(Role::Listener);
        let snapshot = vec![MetricSnapshot {
            info: Connect::describe()[0].clone(),
            series: c.series(),
        }];
        let shown = render(&snapshot);
        if ENABLED {
            assert_eq!(shown, "connect\n  attempted{role=listener} 1\n");
        } else {
            assert_eq!(shown, "");
        }
    }
}
