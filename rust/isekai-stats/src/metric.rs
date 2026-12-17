//! The two kinds of value: a counter and a histogram.
//!
//! **No gauge.** What is sent is what changed over a day (plan §4.3), and the
//! value of something at one moment means nothing there.

use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::labels::Label;

/// Whether this build counts at all (the `stats` feature).
pub const ENABLED: bool = cfg!(feature = "stats");

/// Storage for `n` values, or for none when counting is off.
fn cells(n: usize) -> Box<[AtomicU64]> {
    let n = if ENABLED { n } else { 0 };
    (0..n).map(|_| AtomicU64::new(0)).collect()
}

/// Which kind a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Only goes up.
    Counter,
    /// Counts observations into fixed buckets.
    Histogram,
}

/// A value read out, for one combination of labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A counter's total.
    Counter(u64),
    /// A histogram's counts.
    Histogram {
        /// The upper bound of each bucket but the last, in milliseconds.
        bounds: &'static [u64],
        /// One count per bucket, **not cumulative**: `counts[i]` is the
        /// observations above `bounds[i - 1]` and at most `bounds[i]`, and the
        /// last is everything above the last bound.
        counts: Vec<u64>,
        /// The sum of every observation, in milliseconds.
        sum: u64,
    },
}

impl Value {
    /// Whether nothing has been counted.
    pub fn is_zero(&self) -> bool {
        match self {
            Value::Counter(n) => *n == 0,
            Value::Histogram { counts, .. } => counts.iter().all(|n| *n == 0),
        }
    }
}

/// One combination of labels and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Series {
    /// The `(name, value)` of each label, in order. Empty for a value with none.
    pub labels: Vec<(&'static str, &'static str)>,
    /// What has been counted.
    pub value: Value,
}

/// What a group field has to be.
pub trait Metric {
    /// Which kind it is.
    const KIND: Kind;
    /// A new one, at zero.
    fn new() -> Self;
    /// Every combination of labels, zeros included.
    fn series(&self) -> Vec<Series>;
}

/// A count that only goes up, one per value of `L`.
pub struct Counter<L: Label = ()> {
    cells: Box<[AtomicU64]>,
    _label: PhantomData<L>,
}

impl<L: Label> Counter<L> {
    /// Add one.
    pub fn inc(&self, label: L) {
        self.add(label, 1);
    }

    /// Add `n`.
    pub fn add(&self, label: L, n: u64) {
        if let Some(cell) = self.cells.get(label.index()) {
            cell.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// The total so far. Always zero when counting is off.
    pub fn get(&self, label: L) -> u64 {
        self.cells
            .get(label.index())
            .map_or(0, |cell| cell.load(Ordering::Relaxed))
    }
}

impl<L: Label> Metric for Counter<L> {
    const KIND: Kind = Kind::Counter;

    fn new() -> Self {
        Self {
            cells: cells(L::COUNT),
            _label: PhantomData,
        }
    }

    fn series(&self) -> Vec<Series> {
        (0..L::COUNT)
            .map(|i| Series {
                labels: L::pairs(i),
                value: Value::Counter(self.cells.get(i).map_or(0, |c| c.load(Ordering::Relaxed))),
            })
            .collect()
    }
}

impl<L: Label> std::fmt::Debug for Counter<L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Counter")
            .field("series", &self.series())
            .finish()
    }
}

/// The bucket bounds of a histogram, fixed per kind of value.
///
/// **Changing them breaks every sum across versions**, since a count in an old
/// bucket cannot be split into new ones. A value whose buckets have to change
/// gets a new name instead (plan §4.1, D9).
pub trait Buckets: 'static {
    /// The upper bound of each bucket but the last, in milliseconds, rising.
    const BOUNDS: &'static [u64];
}

/// How long something took: 100 ms to 16 s.
pub struct DurationMs;

impl Buckets for DurationMs {
    const BOUNDS: &'static [u64] = &[100, 250, 500, 1000, 2000, 4000, 8000, 16000];
}

/// A round trip: 10 ms to 800 ms.
pub struct RttMs;

impl Buckets for RttMs {
    const BOUNDS: &'static [u64] = &[10, 25, 50, 100, 200, 400, 800];
}

/// Observations in milliseconds, counted into the buckets of `B`, one set per
/// value of `L`.
pub struct Histogram<B: Buckets, L: Label = ()> {
    /// `L::COUNT` rows of `B::BOUNDS.len() + 1` buckets.
    counts: Box<[AtomicU64]>,
    /// One sum per value of `L`.
    sums: Box<[AtomicU64]>,
    _shape: PhantomData<(B, L)>,
}

impl<B: Buckets, L: Label> Histogram<B, L> {
    const WIDTH: usize = B::BOUNDS.len() + 1;

    /// Count one observation of `ms` milliseconds.
    pub fn observe(&self, label: L, ms: u64) {
        let row = label.index();
        let bucket = B::BOUNDS
            .iter()
            .position(|bound| ms <= *bound)
            .unwrap_or(B::BOUNDS.len());
        if let Some(cell) = self.counts.get(row * Self::WIDTH + bucket) {
            cell.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(sum) = self.sums.get(row) {
            sum.fetch_add(ms, Ordering::Relaxed);
        }
    }

    /// Count one observation of `took`, in whole milliseconds.
    pub fn observe_duration(&self, label: L, took: Duration) {
        self.observe(label, u64::try_from(took.as_millis()).unwrap_or(u64::MAX));
    }

    /// How many observations there have been. Always zero when counting is
    /// off.
    pub fn count(&self, label: L) -> u64 {
        let row = label.index();
        (0..Self::WIDTH)
            .filter_map(|i| self.counts.get(row * Self::WIDTH + i))
            .map(|cell| cell.load(Ordering::Relaxed))
            .sum()
    }

    fn row(&self, row: usize) -> Value {
        let load = |cell: Option<&AtomicU64>| cell.map_or(0, |c| c.load(Ordering::Relaxed));
        Value::Histogram {
            bounds: B::BOUNDS,
            counts: (0..Self::WIDTH)
                .map(|i| load(self.counts.get(row * Self::WIDTH + i)))
                .collect(),
            sum: load(self.sums.get(row)),
        }
    }
}

impl<B: Buckets, L: Label> Metric for Histogram<B, L> {
    const KIND: Kind = Kind::Histogram;

    fn new() -> Self {
        Self {
            counts: cells(L::COUNT * Self::WIDTH),
            sums: cells(L::COUNT),
            _shape: PhantomData,
        }
    }

    fn series(&self) -> Vec<Series> {
        (0..L::COUNT)
            .map(|i| Series {
                labels: L::pairs(i),
                value: self.row(i),
            })
            .collect()
    }
}

impl<B: Buckets, L: Label> std::fmt::Debug for Histogram<B, L> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Histogram")
            .field("series", &self.series())
            .finish()
    }
}
