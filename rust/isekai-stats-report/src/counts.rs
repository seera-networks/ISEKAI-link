//! Counts in the shape a report carries them (`docs/usage_stats_plan.md`
//! §4.3): group, then `name{k="v",...}`, then a number for a counter or one
//! number per bucket for a histogram.
//!
//! **One shape for everything kept or sent.** The running totals, each day's
//! unsent counts and the report itself are all this, so adding one to another
//! is one operation, and what `--share-stats show` prints is what is sent.
//!
//! **Keys this build does not know are kept, not dropped.** A file written by
//! a newer build may hold a value this one does not count; adding to it, or
//! sending it, leaves it as it was. The server drops what it does not know
//! (plan §5.4), so nothing here has to.

use std::collections::BTreeMap;

use isekai_stats::{MetricSnapshot, Value};
use serde::{Deserialize, Serialize};

/// The key of the bucket above a histogram's last bound, as the server reads
/// it (plan §4.3).
pub const OVERFLOW_BUCKET: &str = "le_inf";

/// One value: a counter's count, or a histogram's per-bucket counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Count {
    Counter(u64),
    /// `le_N` and [`OVERFLOW_BUCKET`] to a count, **not cumulative**. No sum:
    /// none is sent (plan §4.3).
    Buckets(BTreeMap<String, u64>),
}

impl Count {
    fn is_zero(&self) -> bool {
        match self {
            Count::Counter(n) => *n == 0,
            Count::Buckets(b) => b.values().all(|n| *n == 0),
        }
    }

    fn add(&mut self, other: &Count) {
        match (self, other) {
            (Count::Counter(a), Count::Counter(b)) => *a = a.saturating_add(*b),
            (Count::Buckets(a), Count::Buckets(b)) => {
                for (bucket, n) in b {
                    let here = a.entry(bucket.clone()).or_insert(0);
                    *here = here.saturating_add(*n);
                }
            }
            // A key that changed kind between builds. Keeping what is there
            // is as good a guess as any, and the server checks the kind.
            _ => {}
        }
    }

    /// `self - before`, never below zero.
    fn minus(&self, before: Option<&Count>) -> Count {
        match (self, before) {
            (Count::Counter(a), Some(Count::Counter(b))) => Count::Counter(a.saturating_sub(*b)),
            (Count::Buckets(a), Some(Count::Buckets(b))) => Count::Buckets(
                a.iter()
                    .map(|(k, n)| (k.clone(), n.saturating_sub(b.get(k).copied().unwrap_or(0))))
                    .collect(),
            ),
            _ => self.clone(),
        }
    }

    fn without_zeros(&self) -> Option<Count> {
        match self {
            Count::Counter(0) => None,
            Count::Counter(n) => Some(Count::Counter(*n)),
            Count::Buckets(b) => {
                let kept: BTreeMap<String, u64> = b
                    .iter()
                    .filter(|(_, n)| **n > 0)
                    .map(|(k, n)| (k.clone(), *n))
                    .collect();
                (!kept.is_empty()).then_some(Count::Buckets(kept))
            }
        }
    }
}

/// Group to key to count.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Counts(pub BTreeMap<String, BTreeMap<String, Count>>);

impl Counts {
    /// Everything in `snapshot`, zeros left out.
    pub fn of(snapshot: &[MetricSnapshot]) -> Self {
        let mut out = Counts::default();
        for metric in snapshot {
            for series in &metric.series {
                let key = key(metric.info.name, &series.labels);
                let count = match &series.value {
                    Value::Counter(n) => Count::Counter(*n),
                    Value::Histogram { bounds, counts, .. } => Count::Buckets(
                        counts
                            .iter()
                            .enumerate()
                            .map(|(i, n)| (bucket(bounds.get(i).copied()), *n))
                            .collect(),
                    ),
                };
                if let Some(count) = count.without_zeros() {
                    out.0
                        .entry(metric.info.group.to_owned())
                        .or_default()
                        .insert(key, count);
                }
            }
        }
        out
    }

    /// Whether nothing is counted.
    pub fn is_empty(&self) -> bool {
        self.0.values().all(|g| g.values().all(Count::is_zero))
    }

    /// Adds `other` into this.
    pub fn add(&mut self, other: &Counts) {
        for (group, keys) in &other.0 {
            let here = self.0.entry(group.clone()).or_default();
            for (key, count) in keys {
                match here.get_mut(key) {
                    Some(mine) => mine.add(count),
                    None => {
                        here.insert(key.clone(), count.clone());
                    }
                }
            }
        }
    }

    /// What `self` has beyond `before`, zeros left out: the counts since
    /// `before` was taken, both being totals of the same process.
    pub fn since(&self, before: &Counts) -> Counts {
        let mut out = Counts::default();
        for (group, keys) in &self.0 {
            let earlier = before.0.get(group);
            for (key, count) in keys {
                let delta = count.minus(earlier.and_then(|g| g.get(key)));
                if let Some(delta) = delta.without_zeros() {
                    out.0
                        .entry(group.clone())
                        .or_default()
                        .insert(key.clone(), delta);
                }
            }
        }
        out
    }

    /// The same, with every zero left out: what a report carries (plan §4.3).
    pub fn without_zeros(&self) -> Counts {
        let mut out = Counts::default();
        for (group, keys) in &self.0 {
            for (key, count) in keys {
                if let Some(count) = count.without_zeros() {
                    out.0
                        .entry(group.clone())
                        .or_default()
                        .insert(key.clone(), count);
                }
            }
        }
        out
    }

    /// Lines for a person, as `isekai_stats::render` writes a snapshot: a
    /// group, then one indented line per value. Empty when nothing is counted.
    pub fn render(&self) -> String {
        // The last bound of each histogram, for its overflow bucket: kept
        // counts carry `le_inf`, which says "above the last" without saying
        // which that was.
        let last: BTreeMap<(String, String), u64> = isekai_stats::snapshot()
            .iter()
            .flat_map(|m| {
                m.series.first().and_then(|s| match &s.value {
                    Value::Histogram { bounds, .. } => bounds
                        .last()
                        .map(|b| ((m.info.group.to_owned(), m.info.name.to_owned()), *b)),
                    Value::Counter(_) => None,
                })
            })
            .collect();
        let mut out = String::new();
        for (group, keys) in &self.without_zeros().0 {
            out.push_str(group);
            out.push('\n');
            for (key, count) in keys {
                out.push_str("  ");
                out.push_str(&key.replace('"', ""));
                out.push(' ');
                match count {
                    Count::Counter(n) => out.push_str(&n.to_string()),
                    Count::Buckets(b) => {
                        let total: u64 = b.values().sum();
                        let mut buckets: Vec<(&String, &u64)> = b.iter().collect();
                        buckets.sort_by_key(|(k, _)| bound_of(k));
                        let shown: Vec<String> = buckets
                            .iter()
                            .map(|(k, n)| match bound_of(k) {
                                u64::MAX => {
                                    let name = key.split('{').next().unwrap_or(key);
                                    match last.get(&(group.clone(), name.to_owned())) {
                                        Some(b) => format!(">{b}:{n}"),
                                        None => format!(">:{n}"),
                                    }
                                }
                                b => format!("≤{b}:{n}"),
                            })
                            .collect();
                        out.push_str(&format!("{total} ({})", shown.join(" ")));
                    }
                }
                out.push('\n');
            }
        }
        out
    }
}

/// `name` or `name{k="v",...}`, labels in the order the crate gives them.
fn key(name: &str, labels: &[(&str, &str)]) -> String {
    if labels.is_empty() {
        return name.to_owned();
    }
    let pairs: Vec<String> = labels.iter().map(|(k, v)| format!("{k}=\"{v}\"")).collect();
    format!("{name}{{{}}}", pairs.join(","))
}

/// `le_N`, or [`OVERFLOW_BUCKET`] above the last bound.
fn bucket(bound: Option<u64>) -> String {
    match bound {
        Some(b) => format!("le_{b}"),
        None => OVERFLOW_BUCKET.to_owned(),
    }
}

/// A bucket key's bound, for ordering; the overflow (and anything unknown)
/// last.
fn bound_of(key: &str) -> u64 {
    key.strip_prefix("le_")
        .and_then(|b| b.parse().ok())
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn counts(v: serde_json::Value) -> Counts {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn written_as_a_report_writes_its_groups() {
        let c = counts(json!({
            "connect": {
                "attempted{role=\"initiator\"}": 3,
                "time_to_established_ms{role=\"initiator\"}": { "le_250": 2, "le_inf": 1 }
            }
        }));
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            json!({
                "connect": {
                    "attempted{role=\"initiator\"}": 3,
                    "time_to_established_ms{role=\"initiator\"}": { "le_250": 2, "le_inf": 1 }
                }
            })
        );
    }

    #[test]
    fn adding_sums_counters_and_buckets_and_keeps_what_it_does_not_know() {
        let mut a = counts(json!({
            "path": { "switched": 1, "time_to_direct_ms": { "le_100": 1 } },
            "future": { "something": 7 }
        }));
        a.add(&counts(json!({
            "path": { "switched": 2, "time_to_direct_ms": { "le_100": 1, "le_inf": 4 } },
            "relay": { "unreachable": 1 }
        })));
        assert_eq!(
            a,
            counts(json!({
                "path": { "switched": 3, "time_to_direct_ms": { "le_100": 2, "le_inf": 4 } },
                "relay": { "unreachable": 1 },
                "future": { "something": 7 }
            }))
        );
    }

    #[test]
    fn since_is_what_grew_and_leaves_out_what_did_not() {
        let before = counts(json!({
            "path": { "switched": 1, "relay_only": 5, "time_to_direct_ms": { "le_100": 1 } }
        }));
        let now = counts(json!({
            "path": { "switched": 4, "relay_only": 5, "time_to_direct_ms": { "le_100": 1, "le_250": 2 } },
            "relay": { "unreachable": 1 }
        }));
        assert_eq!(
            now.since(&before),
            counts(json!({
                "path": { "switched": 3, "time_to_direct_ms": { "le_250": 2 } },
                "relay": { "unreachable": 1 }
            }))
        );
    }

    #[test]
    fn a_snapshot_is_read_with_labels_buckets_and_no_zeros() {
        let mut snapshot = isekai_stats::snapshot();
        // Whatever this process has counted, a fresh read of it has no zeros
        // and only known groups.
        let c = Counts::of(&snapshot);
        assert!(!c.0.values().flat_map(|g| g.values()).any(Count::is_zero));
        // A hand-made series, to pin the key and bucket spelling.
        snapshot.truncate(0);
        let info = isekai_stats::describe()
            .into_iter()
            .find(|i| i.name == "time_to_established_ms")
            .unwrap();
        snapshot.push(MetricSnapshot {
            info,
            series: vec![isekai_stats::Series {
                labels: vec![("role", "listener")],
                value: Value::Histogram {
                    bounds: &[100, 250],
                    counts: vec![0, 2, 1],
                    sum: 900,
                },
            }],
        });
        assert_eq!(
            serde_json::to_value(Counts::of(&snapshot)).unwrap(),
            json!({ "connect": { "time_to_established_ms{role=\"listener\"}": { "le_250": 2, "le_inf": 1 } } })
        );
    }

    #[test]
    fn rendered_for_a_person() {
        let c = counts(json!({
            "connect": {
                "attempted{role=\"initiator\"}": 3,
                "time_to_established_ms{role=\"initiator\"}": { "le_inf": 1, "le_1000": 0, "le_250": 2 }
            }
        }));
        assert_eq!(
            c.render(),
            "connect\n  attempted{role=initiator} 3\n  time_to_established_ms{role=initiator} 3 (≤250:2 >16000:1)\n"
        );
        assert_eq!(Counts::default().render(), "");
    }
}
