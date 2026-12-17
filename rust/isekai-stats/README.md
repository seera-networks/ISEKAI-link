# isekai-stats

The usage counters of [ISEKAI link](https://github.com/seera-networks/ISEKAI-link):
what is counted, and the list of every value counted.

- **It only counts, in memory.** Nothing here writes a file or opens a
  connection. Sending is opt-in and lives elsewhere, in the applications.
- **Counters and histograms only, with labels from fixed sets.** A label is an
  `enum`, so no host name, ID or error text can become one.
- **The `stats` feature (on by default) switches it all off.** Without it every
  counter is a no-op. An application built on `isekai-sdk` turns it off with
  `default-features = false` on that crate.

The names and the shape follow [`iroh-metrics`](https://docs.rs/iroh-metrics):
groups whose fields are the values, named `{group}_{value}`. `openmetrics()`
writes them as OpenMetrics text, as `iroh-metrics` does, for an application to
serve to Prometheus or a similar scraper; serving it is the application's.

What is counted, and what is never counted, is written down for people in
`docs/usage-stats.en.md` (and `.ja.md`) in the repository; a test keeps that
list and this crate's in step. The design is `docs/usage_stats_plan.md`
(Japanese).
