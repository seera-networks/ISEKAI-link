//! The usage statistics (`docs/usage_stats_plan.md` §4.5, S6b), for the
//! app's question and settings. What the files hold and when reports go is
//! `isekai_stats_report::embedded`'s; this only carries it across.
//!
//! **Call [`usage_start`] once the privacy policy is agreed to, and not
//! before** -- nothing is counted into a file or sent until then. Call
//! [`usage_flush`] whenever the app goes to the background: a phone app is
//! killed from there without notice, and what was counted since the last
//! flush is lost with it.

use std::sync::LazyLock;

use isekai_p2p_core::transport::MasqueH3Transport;
use isekai_privacy::Language;
use isekai_stats_report::embedded::Embedded;

use crate::ClientError;

/// The name the reports carry. The server knows four; the phone apps use the
/// desktop name of what they are (§4.3), and `os` tells them apart.
const APP: &str = "camera-client";

static USAGE: LazyLock<Embedded> = LazyLock::new(|| Embedded::new(APP, env!("CARGO_PKG_VERSION")));

fn failed(e: anyhow::Error) -> ClientError {
    ClientError::UsageStats(format!("{e:#}"))
}

/// The explainer to show before "share" is chosen, and its version, which
/// is what the choice is recorded against.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UsageExplainer {
    pub version: String,
    pub url_ja: String,
    pub url_en: String,
    pub text_ja: String,
    pub text_en: String,
}

/// The explainer this build carries.
#[uniffi::export]
pub fn usage_explainer() -> UsageExplainer {
    use isekai_privacy::stats;
    UsageExplainer {
        version: stats::VERSION.to_owned(),
        url_ja: stats::URL_JA.to_owned(),
        url_en: stats::URL_EN.to_owned(),
        text_ja: stats::TEXT_JA.to_owned(),
        text_en: stats::TEXT_EN.to_owned(),
    }
}

/// What the settings show.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UsageStatus {
    /// Whether this app shares now.
    pub shares: bool,
    /// "Share" was given to an older explainer: nothing is sent until it is
    /// asked again.
    pub outdated: bool,
    /// When sharing was chosen (RFC 3339), and the explainer's version then.
    pub agreed_at: Option<String>,
    pub agreed_version: Option<String>,
    /// The days not sent yet, `YYYY-MM-DD` (UTC), oldest first.
    pub waiting: Vec<String>,
    /// The day the totals started; none before anything was counted.
    pub totals_since: Option<String>,
    /// The totals on this device, one line per counter.
    pub totals: String,
}

/// Starts keeping counts, and sending them in the background if this app
/// shares. **Only once the privacy policy is agreed to.** Calling it again
/// only changes where reports go.
#[uniffi::export]
pub fn usage_start(proxy_url: String) -> Result<(), ClientError> {
    USAGE
        .start(&proxy_url, |to: &str| MasqueH3Transport::connect(to))
        .map_err(failed)
}

/// Whether to ask now: nothing answered yet, or "share" was given to an
/// older explainer. `false` before [`usage_start`], and when the files
/// cannot be read (said in the log): an app that cannot keep the answer
/// should not ask at every start.
#[uniffi::export]
pub fn usage_needs_asking() -> bool {
    USAGE.needs_asking().unwrap_or_else(|e| {
        tracing::warn!("usage statistics: {e:#}");
        false
    })
}

/// Records the answer. `share` only from a screen that showed the
/// explainer, in `language` (`"ja"` or `"en"`). **"Don't share" is recorded
/// too**, so it is not asked again; it also deletes the days not sent.
#[uniffi::export]
pub fn usage_answer(share: bool, language: String) -> Result<(), ClientError> {
    let language = match language.as_str() {
        "ja" => Language::Japanese,
        _ => Language::English,
    };
    USAGE.answer(share, language).map_err(failed)
}

/// What the settings show, read from the files now.
#[uniffi::export]
pub fn usage_status() -> Result<UsageStatus, ClientError> {
    let s = USAGE.status().map_err(failed)?;
    Ok(UsageStatus {
        shares: s.shares,
        outdated: s.outdated,
        agreed_at: s.agreed_at,
        agreed_version: s.agreed_version,
        waiting: s.waiting,
        totals_since: s.totals_since,
        totals: s.totals,
    })
}

/// What would be sent, as text: each waiting day's report as JSON, or an
/// example of what this run counted so far.
#[uniffi::export]
pub fn usage_preview() -> Result<String, ClientError> {
    USAGE.preview().map_err(failed)
}

/// Forgets the totals on this device. The choice and the unsent days stay.
#[uniffi::export]
pub fn usage_reset_totals() -> Result<(), ClientError> {
    USAGE.reset_totals().map_err(failed)
}

/// Adds what was counted since the last time to the files. Call it when the
/// app goes to the background.
#[uniffi::export]
pub fn usage_flush() {
    USAGE.flush();
}
