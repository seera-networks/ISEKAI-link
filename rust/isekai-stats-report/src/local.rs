//! What an application keeps on the device (`docs/usage_stats_plan.md` §4.2,
//! §4.4, §4.5; privacy policy §8): three files per application, under
//! `isekai_privacy::config_dir()`.
//!
//! - `{app}-stats-totals.json`: everything counted since the totals were last
//!   reset. Kept whether or not the user shares (§4.2); `--stats` shows it.
//! - `{app}-stats-consent.json`: the choice to share, recorded against the
//!   explainer's version (`isekai_privacy::stats::VERSION`), in the shape of
//!   the policy's own `Consent`.
//! - `{app}-stats-pending.json`: each day's counts not yet sent, only while
//!   sharing (§4.4).
//!
//! **Per application**, like the policy's consent record: choosing to share
//! in one does not make another share.
//!
//! **Read, add, write, under a lock.** The same application can run more than
//! once at a time (`portal-client` started twice), and each adds what it
//! counted. Every change takes `{app}-stats.lock` exclusively, reads, changes
//! and writes, so two runs cannot lose each other's counts. A file is written
//! whole to a temporary name and renamed over the old one, so a run killed
//! half-way leaves the old file rather than half of a new one. **Reading takes
//! the lock too**: on Windows a file open for reading cannot be renamed over,
//! so a `--share-stats status` reading at the wrong moment would otherwise
//! fail another run's write.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use isekai_privacy::Language;
use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};

use crate::counts::Counts;

/// How many finished days are kept unsent: as many as the server takes a
/// report for (a `period` at most 7 days back; ISEKAI-link-server #364). A day
/// older than that would only be refused, so it is dropped unsent (§4.4).
pub const KEEP_DAYS: i64 = 7;

/// The choice to share, as recorded: the same shape as the privacy policy's
/// `isekai_privacy::Consent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consent {
    /// The explainer's version that was shown.
    pub version: String,
    /// When, RFC 3339.
    pub accepted_at: String,
    /// In which language it was shown: `ja` or `en`.
    pub language: String,
}

/// Whether this application shares, as far as the record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    /// Nothing recorded, or sharing was turned off.
    Off,
    /// Shares: agreed to the explainer this build carries.
    On(Consent),
    /// Agreed to an older explainer. **Does not share** until asked again,
    /// since what is sent has changed since (§4.5).
    Outdated(Consent),
}

impl Choice {
    pub fn shares(&self) -> bool {
        matches!(self, Choice::On(_))
    }
}

/// That the question was answered "no", and when: all an application needs
/// to not ask again (§4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Asked {
    /// When, RFC 3339.
    at: String,
}

impl Asked {
    fn now() -> anyhow::Result<Self> {
        Ok(Self {
            at: OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .context("failed to format the time")?,
        })
    }
}

/// The running totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    /// The UTC day the totals started, `YYYY-MM-DD`; `None` before anything
    /// was counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default)]
    pub groups: Counts,
}

/// One day's counts, not sent yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day {
    /// Made with the day, and the same every time the day is sent again, so
    /// the server counts it once (§4.3).
    pub report_id: String,
    #[serde(default)]
    pub groups: Counts,
}

/// Every day not sent yet, and when sending may be tried again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// `YYYY-MM-DD` (UTC) to that day's counts.
    #[serde(default)]
    pub days: BTreeMap<String, Day>,
    /// Unix seconds before which nothing is sent: what the server asked for
    /// with `Retry-After`, or a pause after a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
    /// The destination `not_before` was written for, when the run named one
    /// (the camera windows, #559): another destination is not held by it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_for: Option<String>,
}

impl Pending {
    /// When sending is tried again, if that is still to come: what a person
    /// needs to see why a day stays (#559).
    pub fn next_try(&self) -> Option<OffsetDateTime> {
        self.not_before
            .filter(|t| *t > OffsetDateTime::now_utc().unix_timestamp())
            .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
    }
}

/// One application's files.
#[derive(Debug, Clone)]
pub struct Local {
    dir: PathBuf,
    app: String,
}

impl Local {
    /// `app`'s files under `isekai_privacy::config_dir()`.
    pub fn here(app: &str) -> anyhow::Result<Self> {
        Ok(Self::at(isekai_privacy::config_dir()?, app))
    }

    /// `app`'s files under `dir`.
    pub fn at(dir: impl Into<PathBuf>, app: &str) -> Self {
        Self {
            dir: dir.into(),
            app: app.to_owned(),
        }
    }

    fn path(&self, what: &str) -> PathBuf {
        self.dir.join(format!("{}-stats-{what}.json", self.app))
    }

    /// Where the totals are, for telling a person.
    pub fn totals_path(&self) -> PathBuf {
        self.path("totals")
    }

    /// Holds the lock while `f` runs.
    fn locked<T>(&self, f: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed to create {}", self.dir.display()))?;
        let path = self.dir.join(format!("{}-stats.lock", self.app));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        hold(&lock).with_context(|| format!("failed to lock {}", path.display()))?;
        let out = f();
        // Released when `lock` is dropped; said here so it is not moved
        // above `f` by accident.
        drop(lock);
        out
    }

    /// Whether the record says this application shares, read without the
    /// lock and without creating anything: for an unattended run, which
    /// writes nothing at all here, to say that it ignores the record.
    pub fn shares_on_record(&self) -> bool {
        read::<Consent>(&self.path("consent"))
            .ok()
            .flatten()
            .is_some_and(|c| c.version == isekai_privacy::stats::VERSION)
    }

    /// What the record says about sharing.
    pub fn choice(&self) -> anyhow::Result<Choice> {
        let consent: Option<Consent> = self.locked(|| read(&self.path("consent")))?;
        Ok(match consent {
            None => Choice::Off,
            Some(c) if c.version == isekai_privacy::stats::VERSION => Choice::On(c),
            Some(c) => Choice::Outdated(c),
        })
    }

    /// Records the choice to share, against the explainer shown in
    /// `language`.
    pub fn share(&self, language: Language) -> anyhow::Result<Consent> {
        let consent = Consent {
            version: isekai_privacy::stats::VERSION.to_owned(),
            accepted_at: OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .context("failed to format the time")?,
            language: match language {
                Language::Japanese => "ja",
                Language::English => "en",
            }
            .to_owned(),
        };
        self.locked(|| write(&self.path("consent"), &consent))?;
        Ok(consent)
    }

    /// Stops sharing: forgets the choice, and **deletes the counts not yet
    /// sent** (§4.4). The totals stay (§4.2).
    ///
    /// Also records that the question was answered, so an application that
    /// asks at its first start (§4.5) does not ask again: "no" is an answer.
    pub fn stop_sharing(&self) -> anyhow::Result<()> {
        self.locked(|| {
            remove(&self.path("consent"))?;
            remove(&self.path("pending"))?;
            write(&self.path("asked"), &Asked::now()?)
        })
    }

    /// Whether an application with a window should ask, once, at its start
    /// (§4.5): **nothing was ever answered here**, or the answer was "share"
    /// to an older explainer, which does not share until it is answered again.
    /// Turning sharing off from anywhere counts as an answer.
    pub fn needs_asking(&self) -> anyhow::Result<bool> {
        Ok(match self.choice()? {
            Choice::On(_) => false,
            Choice::Outdated(_) => true,
            Choice::Off => self
                .locked(|| read::<Asked>(&self.path("asked")))?
                .is_none(),
        })
    }

    /// The running totals.
    pub fn totals(&self) -> anyhow::Result<Totals> {
        Ok(self
            .locked(|| read(&self.totals_path()))?
            .unwrap_or_default())
    }

    /// Forgets the running totals.
    pub fn reset_totals(&self) -> anyhow::Result<()> {
        self.locked(|| remove(&self.totals_path()))
    }

    /// The days not sent yet.
    pub fn pending(&self) -> anyhow::Result<Pending> {
        Ok(self
            .locked(|| read(&self.path("pending")))?
            .unwrap_or_default())
    }

    /// Adds `counted` to the totals, and -- if the record says this
    /// application shares -- to `today`'s unsent counts. Days too old to be
    /// taken any more are dropped on the way.
    ///
    /// **Whether to share is read here, under the lock**, not remembered by
    /// the caller: `--share-stats off` takes the same lock to forget the choice
    /// and the unsent days, so a long run that started while sharing cannot
    /// write a day back after it (§4.4).
    ///
    /// **Each count lands once.** `Ok` means the totals took `counted`; the
    /// caller then treats it as kept, and does not offer it again. So an
    /// unsent day that cannot be written after the totals were is logged and
    /// left short, rather than returned as an error and added to the totals a
    /// second time on the next try.
    pub fn record(&self, counted: &Counts, today: Date) -> anyhow::Result<()> {
        if counted.is_empty() {
            return Ok(());
        }
        self.locked(|| {
            let mut totals: Totals = read(&self.totals_path())?.unwrap_or_default();
            totals.since.get_or_insert_with(|| day(today));
            totals.groups.add(counted);
            write(&self.totals_path(), &totals)?;
            let shares = read::<Consent>(&self.path("consent"))
                .ok()
                .flatten()
                .is_some_and(|c| c.version == isekai_privacy::stats::VERSION);
            if shares && let Err(e) = self.add_pending(counted, today) {
                tracing::warn!("today's usage counts were not kept for sending: {e:#}");
            }
            Ok(())
        })
    }

    /// Adds `counted` to `today`'s unsent day. Under the lock.
    fn add_pending(&self, counted: &Counts, today: Date) -> anyhow::Result<()> {
        let path = self.path("pending");
        let mut pending: Pending = read(&path)?.unwrap_or_default();
        pending
            .days
            .entry(day(today))
            .or_insert_with(|| Day {
                report_id: report_id(),
                groups: Counts::default(),
            })
            .groups
            .add(counted);
        drop_old(&mut pending, today);
        write(&path, &pending)
    }

    /// Changes the unsent days under the lock: for sending, which takes some
    /// days out and may set `not_before`. Days too old are dropped first.
    pub fn update_pending<T>(
        &self,
        today: Date,
        f: impl FnOnce(&mut Pending) -> T,
    ) -> anyhow::Result<T> {
        self.locked(|| {
            let path = self.path("pending");
            let Some(mut pending) = read::<Pending>(&path)? else {
                let mut empty = Pending::default();
                return Ok(f(&mut empty));
            };
            drop_old(&mut pending, today);
            let out = f(&mut pending);
            write(&path, &pending)?;
            Ok(out)
        })
    }
}

/// `YYYY-MM-DD`.
pub fn day(date: Date) -> String {
    let format = time::macros::format_description!("[year]-[month]-[day]");
    date.format(&format).expect("a date formats")
}

/// 128 random bits as 32 lowercase hex digits, as the server reads a
/// `report_id` (§4.3).
fn report_id() -> String {
    format!("{:032x}", rand::random::<u128>())
}

/// Drops days the server would no longer take.
fn drop_old(pending: &mut Pending, today: Date) {
    let oldest = day(today - time::Duration::days(KEEP_DAYS));
    pending.days.retain(|d, _| d.as_str() >= oldest.as_str());
}

fn read<T: for<'de> Deserialize<'de>>(path: &Path) -> anyhow::Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => {
            Ok(Some(serde_json::from_slice(&bytes).with_context(|| {
                format!("{} is not readable", path.display())
            })?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn write<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let mut file =
        File::create(&tmp).with_context(|| format!("failed to write {}", tmp.display()))?;
    file.write_all(&serde_json::to_vec_pretty(value)?)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to write {}", tmp.display()))?;
    drop(file);
    fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))
}

fn remove(path: &Path) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to remove {}", path.display())),
    }
}

/// Takes the exclusive OS lock on `file`, waiting for it; released when the
/// file is closed.
///
/// **Not std's `File::lock` on unix** (#558): std implements it only for some
/// unix targets, and on the others -- **Android among them** -- it answers
/// "lock() not supported", so every app there failed at its first read and
/// kept nothing. `flock` is what std uses where it does implement it, so the
/// lock is the same one: per open file, and two runs of the same app on a
/// desktop exclude each other as before. Taken here on every unix target, not
/// only on Android, so the host tests run the code the phones run.
#[cfg(unix)]
fn hold(file: &File) -> std::io::Result<()> {
    rustix::fs::flock(file, rustix::fs::FlockOperation::LockExclusive).map_err(Into::into)
}

/// Windows: std's `File::lock`, which is `LockFileEx` there.
#[cfg(not(unix))]
fn hold(file: &File) -> std::io::Result<()> {
    file.lock()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const TODAY: Date = time::macros::date!(2026 - 12 - 19);

    fn counts(v: serde_json::Value) -> Counts {
        serde_json::from_value(v).unwrap()
    }

    /// **The lock is taken, and it excludes** (#558): while one open of the
    /// lock file holds it, another open in the same process cannot take it,
    /// as another run could not, and it is let go afterwards. On unix this is
    /// the `flock` the phones take too, where std's `File::lock` answered
    /// "not supported".
    #[test]
    fn the_lock_is_held_while_f_runs() {
        fn try_take(path: &Path) -> bool {
            let other = OpenOptions::new().write(true).open(path).unwrap();
            #[cfg(unix)]
            let taken =
                rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                    .is_ok();
            #[cfg(not(unix))]
            let taken = other.try_lock().is_ok();
            taken
        }
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        let path = dir.path().join("portal-client-stats.lock");
        let taken = local.locked(|| Ok(try_take(&path))).unwrap();
        assert!(!taken, "a second open took the lock while it was held");
        assert!(try_take(&path), "the lock was not let go");
    }

    /// **An unattended run writes nothing here**, not even the lock, when it
    /// looks at whether the record says to share.
    #[test]
    fn looking_at_the_record_unattended_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path().join("isekai-link"), "portal-client");
        assert!(!local.shares_on_record());
        assert!(!dir.path().join("isekai-link").exists());
        local.share(Language::English).unwrap();
        assert!(local.shares_on_record());
    }

    #[test]
    fn nothing_recorded_means_not_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        assert_eq!(local.choice().unwrap(), Choice::Off);
        assert_eq!(local.totals().unwrap(), Totals::default());
        assert_eq!(local.pending().unwrap(), Pending::default());
    }

    #[test]
    fn the_choice_is_per_application_and_for_this_explainer_only() {
        let dir = tempfile::tempdir().unwrap();
        let client = Local::at(dir.path(), "portal-client");
        let server = Local::at(dir.path(), "portal-server");
        let consent = client.share(Language::English).unwrap();
        assert_eq!(consent.version, isekai_privacy::stats::VERSION);
        assert!(client.choice().unwrap().shares());
        assert_eq!(server.choice().unwrap(), Choice::Off);

        // Agreed to another version of the explainer: asked again first.
        let older = Consent {
            version: "2000-01-01".into(),
            ..consent
        };
        write(&client.path("consent"), &older).unwrap();
        assert_eq!(client.choice().unwrap(), Choice::Outdated(older));
        assert!(!client.choice().unwrap().shares());
    }

    #[test]
    fn totals_are_kept_whether_or_not_sharing_and_pending_only_when_sharing() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        let some = counts(json!({ "path": { "switched": 2 } }));
        local.record(&some, TODAY).unwrap();
        local.record(&some, TODAY).unwrap();
        assert_eq!(
            local.totals().unwrap().groups,
            counts(json!({ "path": { "switched": 4 } }))
        );
        assert_eq!(local.totals().unwrap().since.as_deref(), Some("2026-12-19"));
        assert_eq!(local.pending().unwrap(), Pending::default());

        local.share(Language::English).unwrap();
        local.record(&some, TODAY).unwrap();
        let pending = local.pending().unwrap();
        assert_eq!(pending.days.len(), 1);
        assert_eq!(pending.days["2026-12-19"].groups, some);
    }

    #[test]
    fn a_day_keeps_its_report_id_and_each_day_has_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        local.share(Language::English).unwrap();
        let some = counts(json!({ "path": { "switched": 1 } }));
        local.record(&some, TODAY).unwrap();
        let first = local.pending().unwrap().days["2026-12-19"]
            .report_id
            .clone();
        local.record(&some, TODAY).unwrap();
        let pending = local.pending().unwrap();
        assert_eq!(pending.days["2026-12-19"].report_id, first);
        assert_eq!(
            pending.days["2026-12-19"].groups,
            counts(json!({ "path": { "switched": 2 } }))
        );
        assert_eq!(first.len(), 32);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        local
            .record(&some, TODAY + time::Duration::days(1))
            .unwrap();
        let pending = local.pending().unwrap();
        assert_ne!(pending.days["2026-12-20"].report_id, first);
    }

    #[test]
    fn days_older_than_the_server_takes_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        local.share(Language::English).unwrap();
        let some = counts(json!({ "path": { "switched": 1 } }));
        local
            .record(&some, TODAY - time::Duration::days(8))
            .unwrap();
        local
            .record(&some, TODAY - time::Duration::days(7))
            .unwrap();
        local.record(&some, TODAY).unwrap();
        let days: Vec<String> = local.pending().unwrap().days.into_keys().collect();
        assert_eq!(days, ["2026-12-12", "2026-12-19"]);
    }

    #[test]
    fn stopping_forgets_the_choice_and_the_unsent_days_but_not_the_totals() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        local.share(Language::Japanese).unwrap();
        local
            .record(&counts(json!({ "path": { "switched": 1 } })), TODAY)
            .unwrap();
        local.stop_sharing().unwrap();
        assert_eq!(local.choice().unwrap(), Choice::Off);
        assert_eq!(local.pending().unwrap(), Pending::default());
        assert!(!local.totals().unwrap().groups.is_empty());
        // **A run that started while sharing writes no day back** after the
        // choice was withdrawn: the record is read when the counts are kept.
        local
            .record(&counts(json!({ "path": { "switched": 1 } })), TODAY)
            .unwrap();
        assert_eq!(local.pending().unwrap(), Pending::default());
        local.reset_totals().unwrap();
        assert_eq!(local.totals().unwrap(), Totals::default());
    }

    /// **A window asks once**: until something is answered, and again only
    /// when a "share" was given to an older explainer (§4.5).
    #[test]
    fn a_window_asks_until_answered_and_after_the_explainer_changes() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "camera-client");
        assert!(local.needs_asking().unwrap());
        local.stop_sharing().unwrap();
        assert!(!local.needs_asking().unwrap());
        local.share(Language::English).unwrap();
        assert!(!local.needs_asking().unwrap());
        // Another application's answer is not this one's.
        assert!(
            Local::at(dir.path(), "camera-server")
                .needs_asking()
                .unwrap()
        );

        let outdated = Consent {
            version: "2000-01-01".to_owned(),
            accepted_at: "2000-01-01T00:00:00Z".to_owned(),
            language: "en".to_owned(),
        };
        write(&local.path("consent"), &outdated).unwrap();
        assert!(local.needs_asking().unwrap());
        local.stop_sharing().unwrap();
        assert!(!local.needs_asking().unwrap());
    }

    /// **Two runs of the same application adding at once lose nothing.**
    #[test]
    fn concurrent_runs_add_up() {
        let dir = tempfile::tempdir().unwrap();
        let one = counts(json!({ "path": { "switched": 1 } }));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let local = Local::at(dir.path(), "portal-client");
                    local.share(Language::English).unwrap();
                    for _ in 0..25 {
                        local.record(&one, TODAY).unwrap();
                    }
                });
            }
        });
        let local = Local::at(dir.path(), "portal-client");
        let want = counts(json!({ "path": { "switched": 200 } }));
        assert_eq!(local.totals().unwrap().groups, want);
        assert_eq!(local.pending().unwrap().days["2026-12-19"].groups, want);
    }
}
