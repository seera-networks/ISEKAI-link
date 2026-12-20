//! What ISEKAI link's applications do with their usage counters, beyond
//! counting: serve them to a scraper (`--metrics-addr`), keep running totals
//! on the device, and -- only for those who choose to -- send each day's
//! counts (`--share-stats`).
//!
//! Designed in `docs/usage_stats_plan.md` (Japanese), §4.2 to §5. What is
//! sent is listed in `docs/usage-stats.*.md`, and covered by the privacy
//! policy's section 3.7.

#![forbid(unsafe_code)]

pub mod cli;
pub mod counts;
pub mod embedded;
pub mod local;
pub mod send;
mod serve;
pub mod session;

pub use counts::Counts;
pub use local::{Choice, Local};
pub use serve::{Serving, metrics_addr, serve};
pub use session::{Destination, Preview, Session};
