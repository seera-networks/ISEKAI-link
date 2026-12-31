//! One run of an application, as far as its usage counts go
//! (`docs/usage_stats_plan.md` §4.2, §4.4).
//!
//! - **At the start**, sends the finished days that are due (§4.4), in a task
//!   of its own, so the run's own work does not wait -- or, for a window
//!   that does not know its control plane yet ([`Destination`]), as soon as
//!   one has answered.
//! - **While it runs**, adds what was counted to the files every
//!   [`FLUSH_EVERY`], so a long run that is killed loses at most that much,
//!   and each count lands on the UTC day it was counted (to within that).
//!   After midnight (UTC), sends the day that ended at a random time in the
//!   rest of the new day, so the server is not asked by everyone at once.
//! - **At the end** ([`Session::finish`]), adds the rest, and waits a short
//!   time for a send still in flight. What does not arrive in time is sent
//!   again by a later run, with the same `report_id`, and so is never counted
//!   twice (§4.3).
//!
//! **Unattended runs count nothing into the files and send nothing** (§4.5):
//! an agent run or an enrolment from CI is not a person's device, and what it
//! kept would otherwise go out with that person's next run.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use isekai_p2p_core::proxy::ControlPlaneTransport;
use time::OffsetDateTime;

use crate::counts::Counts;
use crate::local::{Choice, Day, Local};
use crate::send::{Report, Round, Sender, send_due};

/// How often a running application adds what it counted to the files.
pub const FLUSH_EVERY: Duration = Duration::from_secs(600);

/// How long [`Session::finish`] waits for a send still in flight (§4.4).
pub const WAIT_AT_EXIT: Duration = Duration::from_secs(2);

/// Where a run's reports go, once the application knows it (#559).
///
/// For a window whose Proxy URL field starts at a default nobody chose:
/// sent to before anything was typed, a testbed's or a self-hosted
/// control plane's reports went to production, and a refusal there paused
/// sending for an hour. With this, **nothing is sent until the application
/// says a control plane answered at a URL** ([`Self::used`]), and reports go
/// to the last one that did -- never to a field being typed into.
#[derive(Debug, Default)]
pub struct Destination {
    url: Mutex<Option<String>>,
    changed: tokio::sync::Notify,
}

impl Destination {
    /// A control plane answered at `url`: reports go there from now on, and
    /// what is due is sent at once rather than at the next round.
    pub fn used(&self, url: &str) {
        let url = url.trim();
        if url.is_empty() {
            return;
        }
        {
            let mut current = self.url.lock().unwrap_or_else(|e| e.into_inner());
            if current.as_deref() == Some(url) {
                return;
            }
            *current = Some(url.to_owned());
        }
        self.changed.notify_one();
    }

    /// Where reports go now; `None` before any control plane has answered.
    pub fn get(&self) -> Option<String> {
        self.url.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// What a run does with its counts.
pub struct Session {
    /// `None` for an unattended run, or with nowhere to keep anything.
    local: Option<Local>,
    sender: Sender,
    /// The process's counts when they were last added to the files.
    last: Mutex<Counts>,
    /// The background loop, aborted at the end.
    sending: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Held for the length of each round of sending, so the end of the run
    /// waits for a round in flight and not for anything else.
    busy: Arc<tokio::sync::Mutex<()>>,
}

impl Session {
    /// Starts counting into `app`'s files, unless `unattended`.
    ///
    /// Never fails: with nowhere to keep counts, the run goes on and keeps
    /// none, saying so once.
    pub fn start(app: &str, version: &str, unattended: bool) -> Arc<Self> {
        Self::start_as(app, Sender::new(app, version), unattended)
    }

    /// The same, for an application whose reports carry another name than its
    /// files. The server takes only the names it knows, so a new application
    /// may have to report under one of those. **The files stay `app`'s own**,
    /// the choice to share among them: it is made per application (§4.5).
    pub fn start_as(app: &str, sender: Sender, unattended: bool) -> Arc<Self> {
        let local = if unattended {
            // **Said, not silently skipped** (§4.5): somebody who chose to
            // share and finds nothing sent from these runs should know why.
            if Local::here(app).is_ok_and(|l| l.shares_on_record()) {
                eprintln!(
                    "{app}: usage statistics are not shared from an unattended run, \
                     whatever --share-stats says"
                );
            }
            None
        } else {
            match Local::here(app) {
                Ok(local) => Some(local),
                Err(e) => {
                    tracing::warn!("usage counts are not kept: {e:#}");
                    None
                }
            }
        };
        Self::of(local, sender)
    }

    /// The same, with the files under `local`.
    pub fn with(local: Option<Local>, app: &str, version: &str) -> Arc<Self> {
        Self::of(local, Sender::new(app, version))
    }

    fn of(local: Option<Local>, sender: Sender) -> Arc<Self> {
        Arc::new(Self {
            local,
            sender,
            last: Mutex::new(Counts::of(&isekai_stats::snapshot())),
            sending: Mutex::new(None),
            busy: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    /// Whether this run sends, **as the record says now**: read each time,
    /// so `--share-stats off` (or `on`) from another terminal takes effect in
    /// a run that is already going, at its next flush or round.
    pub fn shares(&self) -> bool {
        self.local
            .as_ref()
            .is_some_and(|l| l.choice().is_ok_and(|c| c.shares()))
    }

    /// Whether this run keeps totals on the device.
    pub fn keeps(&self) -> bool {
        self.local.is_some()
    }

    /// This application's files; `None` when the run keeps nothing.
    pub fn local(&self) -> Option<&Local> {
        self.local.as_ref()
    }

    /// What would be sent, for a person to read before choosing (§4.5).
    pub fn preview(&self) -> anyhow::Result<Preview> {
        let waiting = match &self.local {
            Some(local) => local.pending()?,
            None => Default::default(),
        };
        if !waiting.days.is_empty() {
            return Ok(Preview::Waiting(
                waiting
                    .days
                    .iter()
                    .map(|(period, day)| self.sender.report(period, day))
                    .collect(),
            ));
        }
        Ok(Preview::Example(self.sender.report(
            &crate::local::day(OffsetDateTime::now_utc().date()),
            &Day {
                report_id: "0".repeat(32),
                groups: Counts::of(&isekai_stats::snapshot()),
            },
        )))
    }

    /// Adds what was counted since the last time to the files.
    pub fn flush(&self) {
        let Some(local) = &self.local else { return };
        let now = Counts::of(&isekai_stats::snapshot());
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let counted = now.since(&last);
        match local.record(&counted, OffsetDateTime::now_utc().date()) {
            Ok(()) => *last = now,
            // Kept in `last`'s difference, to be tried at the next flush.
            Err(e) => tracing::warn!("usage counts were not kept: {e:#}"),
        }
    }

    /// Starts the work in the background: sends what is due now, then keeps
    /// flushing, and sends each day after it ends. `connect` makes a fresh
    /// transport to the control plane for each round of sending.
    pub fn spawn<T, F>(self: &Arc<Self>, connect: F)
    where
        T: ControlPlaneTransport + Send + Sync + 'static,
        F: Fn() -> anyhow::Result<T> + Send + Sync + 'static,
    {
        self.run(None, move |_: &str| connect());
    }

    /// [`Self::spawn`], sending only once `to` has a URL, and to the one it
    /// has then: `connect` is given it. Until then the rounds send nothing
    /// and make no connection, so nothing is paused either; when `to` is
    /// first set, or changes, what is due goes at once.
    pub fn spawn_to<T, F>(self: &Arc<Self>, to: Arc<Destination>, connect: F)
    where
        T: ControlPlaneTransport + Send + Sync + 'static,
        F: Fn(&str) -> anyhow::Result<T> + Send + Sync + 'static,
    {
        self.run(Some(to), connect);
    }

    fn run<T, F>(self: &Arc<Self>, to: Option<Arc<Destination>>, connect: F)
    where
        T: ControlPlaneTransport + Send + Sync + 'static,
        F: Fn(&str) -> anyhow::Result<T> + Send + Sync + 'static,
    {
        if self.local.is_none() {
            return;
        }
        let me = self.clone();
        // **Taken here, before the task runs**, so a run that ends at once
        // still waits for its first round rather than aborting it unstarted.
        let first = self.busy.clone().try_lock_owned().ok();
        let task = tokio::spawn(async move {
            me.round(to.as_deref(), &connect).await;
            drop(first);
            let mut day = OffsetDateTime::now_utc().date();
            let mut send_at: Option<OffsetDateTime> = None;
            loop {
                let moved = match &to {
                    Some(to) => tokio::time::timeout(FLUSH_EVERY, to.changed.notified())
                        .await
                        .is_ok(),
                    None => {
                        tokio::time::sleep(FLUSH_EVERY).await;
                        false
                    }
                };
                if moved {
                    // **Not at the moment of the Open or the Connect** that
                    // set it: that would put the report beside the
                    // authenticated session, in time, at the same Proxy
                    // (§5.1). A random wait first, and then the URL as it
                    // is by then.
                    tokio::time::sleep(random_below(AFTER_MOVE_WITHIN)).await;
                    let _busy = me.busy.lock().await;
                    me.round(to.as_deref(), &connect).await;
                    continue;
                }
                me.flush();
                let now = OffsetDateTime::now_utc();
                if now.date() != day {
                    day = now.date();
                    send_at = Some(now + random_within_rest_of_day(now));
                }
                match send_at {
                    Some(at) if now < at => {}
                    _ => {
                        send_at = None;
                        let _busy = me.busy.lock().await;
                        me.round(to.as_deref(), &connect).await;
                    }
                }
            }
        });
        *self.sending.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
    }

    async fn round<T, F>(&self, to: Option<&Destination>, connect: &F)
    where
        T: ControlPlaneTransport,
        F: Fn(&str) -> anyhow::Result<T>,
    {
        let Some(local) = &self.local else { return };
        if !self.shares() {
            return;
        }
        let url = match to {
            None => String::new(),
            Some(to) => match to.get() {
                Some(url) => url,
                // Nowhere chosen yet: not a failure, so nothing is paused.
                None => return,
            },
        };
        match send_due(local, &self.sender, &url, || connect(&url)).await {
            Ok(Round {
                sent,
                refused,
                stopped,
            }) => {
                if sent + refused > 0 || stopped.is_some() {
                    tracing::debug!(sent, refused, ?stopped, "sent usage statistics");
                }
            }
            Err(e) => tracing::debug!("usage statistics were not sent: {e:#}"),
        }
    }

    /// Ends the run: adds the rest of the counts, and gives a send in flight
    /// up to `wait` to finish (§4.4).
    pub async fn finish(&self, wait: Duration) {
        self.flush();
        let task = self
            .sending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(task) = task {
            // The background loop never ends by itself; what is waited for is
            // the round it is in, if any. Past its round the loop is asleep,
            // and aborting a sleep loses nothing.
            let _ = tokio::time::timeout(wait, self.busy.lock()).await;
            task.abort();
        }
    }
}

/// What [`Session::preview`] found.
#[derive(Debug)]
pub enum Preview {
    /// The reports of the days not sent yet, oldest first, exactly as they
    /// would go out. The last may be today's, still being counted.
    Waiting(Vec<Report>),
    /// Nothing waits, so an example: what this process counted so far, as
    /// it would be sent for today. Its `report_id` is all zeros; a real one
    /// is made at random with the day.
    Example(Report),
}

/// How long after a [`Destination`] is set, at most, its round goes: the
/// round is not to follow the session's Open or Connect at once (§5.1).
pub const AFTER_MOVE_WITHIN: Duration = FLUSH_EVERY;

/// A random wait shorter than `limit`.
fn random_below(limit: Duration) -> Duration {
    Duration::from_millis(rand::random::<u64>() % (limit.as_millis().max(1) as u64))
}

/// A random wait that ends before the day `now` is in does.
fn random_within_rest_of_day(now: OffsetDateTime) -> time::Duration {
    let midnight = (now.date() + time::Duration::DAY).midnight().assume_utc();
    let rest = (midnight - now).whole_seconds().max(1) as u64;
    time::Duration::seconds((rand::random::<u64>() % rest) as i64)
}

/// What `choice` means, for a person.
pub fn describe(choice: &Choice) -> String {
    match choice {
        Choice::Off => "not shared".to_owned(),
        Choice::On(c) => format!(
            "shared (agreed {} to the explainer of {})",
            c.accepted_at, c.version
        ),
        Choice::Outdated(c) => format!(
            "not shared: agreed {} to the explainer of {}, and what is sent has changed since \
             (now {}); run --share-stats on to read it and agree again",
            c.accepted_at,
            c.version,
            isekai_privacy::stats::VERSION
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unattended_run_keeps_and_sends_nothing() {
        let session = Session::with(None, "portal-client", "0.11.0");
        assert!(!session.shares());
        // Nothing to write to, and nothing written.
        session.flush();
    }

    /// **What a person is shown is what would be sent**: the waiting days'
    /// reports when there are some, an example of this run's otherwise.
    #[test]
    fn the_preview_is_the_reports_or_an_example() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "camera-client");
        let session = Session::with(Some(local.clone()), "camera-client", "0.11.0");
        match session.preview().unwrap() {
            Preview::Example(report) => {
                assert_eq!(report.report_id, "0".repeat(32));
                assert_eq!(report.app, "camera-client");
            }
            other => panic!("{other:?}"),
        }
        local.share(isekai_privacy::Language::English).unwrap();
        let some: Counts =
            serde_json::from_value(serde_json::json!({ "path": { "switched": 1 } })).unwrap();
        local
            .record(&some, OffsetDateTime::now_utc().date())
            .unwrap();
        match session.preview().unwrap() {
            Preview::Waiting(reports) => {
                assert_eq!(reports.len(), 1);
                assert_eq!(reports[0].groups, some);
                assert_ne!(reports[0].report_id, "0".repeat(32));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_run_shares_only_with_a_current_choice() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        assert!(!Session::with(Some(local.clone()), "portal-client", "0.11.0").shares());
        local.share(isekai_privacy::Language::English).unwrap();
        assert!(Session::with(Some(local), "portal-client", "0.11.0").shares());
    }

    /// **Two that report under one name share separately**: the choice made in
    /// one is not the other's, and neither are the days it keeps.
    #[test]
    fn a_name_in_common_is_not_a_choice_in_common() {
        let dir = tempfile::tempdir().unwrap();
        let sender = || Sender::new("portal-client", "0.11.0");
        let client = Local::at(dir.path(), "portal-client");
        let companion = Local::at(dir.path(), "isekai-companion");
        let runs = || {
            (
                Session::of(Some(client.clone()), sender()),
                Session::of(Some(companion.clone()), sender()),
            )
        };
        client.share(isekai_privacy::Language::English).unwrap();
        let (c, i) = runs();
        assert_eq!((c.shares(), i.shares()), (true, false));

        companion.share(isekai_privacy::Language::English).unwrap();
        client.stop_sharing().unwrap();
        let (c, i) = runs();
        assert_eq!((c.shares(), i.shares()), (false, true));

        let some: Counts =
            serde_json::from_value(serde_json::json!({ "path": { "switched": 1 } })).unwrap();
        let today = OffsetDateTime::now_utc().date();
        companion.record(&some, today).unwrap();
        assert!(client.totals().unwrap().groups.is_empty());
        match i.preview().unwrap() {
            Preview::Waiting(reports) => assert_eq!(reports[0].app, "portal-client"),
            other => panic!("{other:?}"),
        }
    }

    /// **A run with nothing in flight ends at once**; one with a round in
    /// flight waits for it, up to the limit.
    #[tokio::test]
    async fn the_end_waits_only_for_a_round_in_flight() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "portal-client");
        local.share(isekai_privacy::Language::English).unwrap();
        let session = Session::with(Some(local), "portal-client", "0.11.0");
        // Nothing due: the first round makes no connection and is over.
        session.spawn(|| -> anyhow::Result<Never> { panic!("nothing was due") });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = std::time::Instant::now();
        session.finish(Duration::from_secs(5)).await;
        assert!(started.elapsed() < Duration::from_secs(1));

        // A round in flight is waited for, but only so long.
        let held = session.busy.clone().lock_owned().await;
        *session.sending.lock().unwrap() = Some(tokio::spawn(std::future::pending()));
        let started = std::time::Instant::now();
        session.finish(Duration::from_millis(200)).await;
        assert!(started.elapsed() >= Duration::from_millis(200));
        drop(held);
    }

    /// **Nothing goes anywhere before a control plane has answered** (#559):
    /// a day due at the start is neither sent nor paused while the
    /// destination is unset, and goes, to that URL, as soon as it is set.
    #[tokio::test(start_paused = true)]
    async fn a_held_run_sends_only_where_a_control_plane_answered() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "camera-server");
        local.share(isekai_privacy::Language::English).unwrap();
        let some: Counts =
            serde_json::from_value(serde_json::json!({ "path": { "switched": 1 } })).unwrap();
        let yesterday = OffsetDateTime::now_utc().date().previous_day().unwrap();
        local.record(&some, yesterday).unwrap();

        let session = Session::with(Some(local.clone()), "camera-server", "0.11.0");
        let to = Arc::new(Destination::default());
        let asked = Arc::new(Mutex::new(Vec::<String>::new()));
        session.spawn_to(Arc::clone(&to), {
            let asked = Arc::clone(&asked);
            move |url: &str| -> anyhow::Result<Never> {
                asked.lock().unwrap().push(url.to_owned());
                anyhow::bail!("no server here")
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            asked.lock().unwrap().is_empty(),
            "sent before anywhere was chosen"
        );
        let pending = local.pending().unwrap();
        assert!(pending.not_before.is_none(), "paused with nowhere to send");
        assert_eq!(pending.days.len(), 1);

        to.used("  https://proxy.example:6443 ");
        // Within the random wait after the move, short of the next flush.
        tokio::time::sleep(AFTER_MOVE_WITHIN).await;
        assert_eq!(*asked.lock().unwrap(), ["https://proxy.example:6443"]);
        // The same URL again changes nothing, and asks nothing.
        to.used("https://proxy.example:6443");
        tokio::time::sleep(AFTER_MOVE_WITHIN).await;
        assert_eq!(asked.lock().unwrap().len(), 1);
        session.finish(Duration::from_millis(100)).await;
    }

    /// A transport that is never made.
    struct Never;
    impl ControlPlaneTransport for Never {
        async fn send(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: Vec<u8>,
        ) -> anyhow::Result<isekai_p2p_core::proxy::HttpResponse> {
            unreachable!()
        }
    }

    #[test]
    fn the_wait_after_midnight_stays_inside_the_day() {
        let late = time::macros::datetime!(2026-12-19 23:59:30 UTC);
        for _ in 0..100 {
            let wait = random_within_rest_of_day(late);
            assert!(wait >= time::Duration::ZERO && wait < time::Duration::seconds(30));
        }
    }
}
