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
//! - **Read out two ways**: [`render`] for a person (`--stats`), and
//!   [`openmetrics`] for a scraper (`--metrics-addr`). Serving the latter is
//!   the application's; this crate only writes the text.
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
use labels::{
    ConnectFailure, Family, LeaseEnd, Outcome, PeerCheck, Redemption, Role, RotationStep,
};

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

group! {
    /// Relays: how far they are, and how a leg on one ended.
    pub struct Relay as "relay" in relay {
        /// Round trips to a relay that answered, the fastest of each
        /// measurement.
        pub rtt_ms: Histogram<RttMs>,
        /// Relays measured that did not answer within the time allowed.
        pub unreachable: Counter,
        /// Relay legs whose lease ended without being renewed, by why.
        pub lease_ended: Counter<LeaseEnd>,
    }
}

group! {
    /// Pairing: codes issued, and codes, tickets and keys redeemed.
    pub struct Pairing as "pairing" in pairing {
        /// Pairing codes issued by a listener.
        pub code_shown: Counter,
        /// Redemptions that succeeded, by what was redeemed.
        pub redeemed: Counter<Redemption>,
        /// Redemptions that failed, by what the caller can do about it.
        pub redeem_failed: Counter<Outcome>,
    }
}

group! {
    /// Key continuity: the peer's key history, and this device's own rotation.
    pub struct KeyContinuity as "key_continuity" in key_continuity {
        /// Peers' key histories checked on connecting, by what was found.
        pub peer_checked: Counter<PeerCheck>,
        /// Steps this device's own key rotation reached.
        pub rotation_reached: Counter<RotationStep>,
    }
}

/// What every group counts, in order: the list the explainer and a report are
/// checked against.
pub fn describe() -> Vec<MetricInfo> {
    let mut all = Connect::describe();
    all.extend(Path::describe());
    all.extend(Relay::describe());
    all.extend(Pairing::describe());
    all.extend(KeyContinuity::describe());
    all
}

/// Everything counted so far in this process, in the order of [`describe`].
pub fn snapshot() -> Vec<MetricSnapshot> {
    let mut all = connect().snapshot();
    all.extend(path().snapshot());
    all.extend(relay().snapshot());
    all.extend(pairing().snapshot());
    all.extend(key_continuity().snapshot());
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

/// The media type of [`openmetrics`], for a `Content-Type` header.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Everything in `snapshot` as OpenMetrics text, as `iroh-metrics` writes it.
///
/// **Every series, zeros included**, unlike [`render`]: a scraper tells a
/// value that stayed at zero from one that is not counted by whether it is
/// there. A counter is named `{group}_{name}_total`; a histogram has its
/// buckets **cumulative**, as the format requires (they are kept apart
/// here), ending in `+Inf`, then `_sum` and `_count`. Ends with `# EOF`.
pub fn openmetrics(snapshot: &[MetricSnapshot]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for metric in snapshot {
        let name = metric.info.full_name();
        let kind = match metric.info.kind {
            Kind::Counter => "counter",
            Kind::Histogram => "histogram",
        };
        let _ = writeln!(out, "# HELP {name} {}", escape_help(&metric.info.help));
        let _ = writeln!(out, "# TYPE {name} {kind}");
        for series in &metric.series {
            match &series.value {
                Value::Counter(n) => {
                    let _ = writeln!(out, "{name}_total{} {n}", labels(&series.labels, None));
                }
                Value::Histogram {
                    bounds,
                    counts,
                    sum,
                } => {
                    let mut below = 0;
                    for (i, n) in counts.iter().enumerate() {
                        below += n;
                        let le = bounds.get(i).map_or("+Inf".to_owned(), u64::to_string);
                        let _ = writeln!(
                            out,
                            "{name}_bucket{} {below}",
                            labels(&series.labels, Some(&le))
                        );
                    }
                    let plain = labels(&series.labels, None);
                    let _ = writeln!(out, "{name}_sum{plain} {sum}");
                    let _ = writeln!(out, "{name}_count{plain} {below}");
                }
            }
        }
    }
    out.push_str("# EOF\n");
    out
}

/// `{k="v",...}`, with `le` last when given, or nothing for no labels.
///
/// The values are this crate's own fixed strings (`labels`), which never hold
/// a quote, a backslash or a line break, so nothing needs escaping.
fn labels(pairs: &[(&str, &str)], le: Option<&str>) -> String {
    let mut all: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}=\"{v}\"")).collect();
    if let Some(le) = le {
        all.push(format!("le=\"{le}\""));
    }
    if all.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", all.join(","))
    }
}

/// A `# HELP` text: a backslash and a line break escaped, as the format asks.
fn escape_help(help: &str) -> String {
    help.replace('\\', "\\\\").replace('\n', "\\n")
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

    #[test]
    fn openmetrics_names_counters_total_and_sums_buckets() {
        let c: Counter<Role> = Metric::new();
        c.inc(Role::Listener);
        let h: Histogram<RttMs> = Metric::new();
        h.observe((), 5);
        h.observe((), 30);
        let snapshot = vec![
            MetricSnapshot {
                info: Connect::describe()[0].clone(),
                series: c.series(),
            },
            MetricSnapshot {
                info: Relay::describe()[0].clone(),
                series: h.series(),
            },
        ];
        let text = openmetrics(&snapshot);
        assert!(text.ends_with("# EOF\n"), "{text}");
        assert!(
            text.contains("# TYPE connect_attempted counter\n"),
            "{text}"
        );
        assert!(text.contains("# TYPE relay_rtt_ms histogram\n"), "{text}");
        // Zeros are written too: a scraper needs the series to be there.
        assert!(
            text.contains("connect_attempted_total{role=\"initiator\"} 0\n"),
            "{text}"
        );
        let (one, two) = if ENABLED { (1, 2) } else { (0, 0) };
        assert!(
            text.contains(&format!(
                "connect_attempted_total{{role=\"listener\"}} {one}\n"
            )),
            "{text}"
        );
        // Cumulative: 5 is under 10, and 30 is under 50 along with it.
        assert!(
            text.contains(&format!("relay_rtt_ms_bucket{{le=\"10\"}} {one}\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("relay_rtt_ms_bucket{{le=\"25\"}} {one}\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("relay_rtt_ms_bucket{{le=\"50\"}} {two}\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("relay_rtt_ms_bucket{{le=\"+Inf\"}} {two}\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("relay_rtt_ms_count {two}\n")),
            "{text}"
        );
        let sum = if ENABLED { 35 } else { 0 };
        assert!(
            text.contains(&format!("relay_rtt_ms_sum {sum}\n")),
            "{text}"
        );
    }

    #[test]
    fn openmetrics_lists_every_value() {
        let text = openmetrics(&snapshot());
        for info in describe() {
            assert!(
                text.contains(&format!("# TYPE {} ", info.full_name())),
                "{} is missing",
                info.full_name()
            );
        }
    }
}
