//! What ISEKAI link's applications do with their usage counters, beyond
//! counting: for now, serve them to a scraper (`--metrics-addr`).
//!
//! Designed in `docs/usage_stats_plan.md` (Japanese), §4.2. Keeping totals
//! and sending them, opt-in, are stage S5's and will live here too (D4).

#![forbid(unsafe_code)]

mod serve;

pub use serve::{Serving, metrics_addr, serve};
