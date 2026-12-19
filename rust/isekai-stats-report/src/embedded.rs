//! The usage statistics for an application whose code lives behind an FFI
//! (`docs/usage_stats_plan.md` §4.5, S6b): the mobile apps, through
//! `portal-client-ffi` and `isekai-client-ffi`.
//!
//! An FFI call has no runtime of its own that outlives it, and the run needs
//! one: for sending in the background and adding the counts every
//! [`FLUSH_EVERY`](crate::session::FLUSH_EVERY). So [`Embedded`] keeps a small
//! runtime for that, made when the run starts.
//!
//! **A phone app is not told when it ends.** It is stopped, then killed
//! without notice. So the app calls [`Embedded::flush`] whenever it goes to
//! the background, and what was counted since is all that can be lost.
//!
//! Everything else is the same as for the desktop apps: the question asked
//! once after the privacy policy ([`Embedded::needs_asking`]), the answer
//! recorded only from a screen that showed the explainer
//! ([`Embedded::answer`]), and a section with the totals and a preview.

use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Context as _;
use isekai_p2p_core::proxy::ControlPlaneTransport;
use isekai_privacy::Language;

use crate::local::{Choice, Local};
use crate::session::{Preview, Session};

/// One application's usage statistics, for the life of the process.
pub struct Embedded {
    app: &'static str,
    version: &'static str,
    session: OnceLock<Arc<Session>>,
    /// Kept for as long as the process: the run's background work is on it.
    runtime: OnceLock<tokio::runtime::Runtime>,
    /// Where reports go, as the app said last.
    proxy_url: Arc<Mutex<String>>,
    /// Held while a start makes the run, so two starts at once -- an app's
    /// screen restarting its effect while the last call still runs -- make
    /// one run, not two that each add the same counts.
    starting: Mutex<()>,
}

/// What the settings show, read from the files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Whether this app shares now.
    pub shares: bool,
    /// Agreed to an older explainer: does not share until asked again.
    pub outdated: bool,
    /// When sharing was chosen (RFC 3339), and the explainer's version then;
    /// `None` when it was not.
    pub agreed_at: Option<String>,
    pub agreed_version: Option<String>,
    /// The days not sent yet, `YYYY-MM-DD`, oldest first.
    pub waiting: Vec<String>,
    /// The day the totals started; `None` before anything was counted.
    pub totals_since: Option<String>,
    /// The totals, one line per counter (`isekai_stats`' own form).
    pub totals: String,
}

impl Embedded {
    /// `app` is the name the reports carry: `portal-client` or
    /// `camera-client`. Makes nothing yet.
    pub fn new(app: &'static str, version: &'static str) -> Self {
        Self {
            app,
            version,
            session: OnceLock::new(),
            runtime: OnceLock::new(),
            proxy_url: Arc::new(Mutex::new(String::new())),
            starting: Mutex::new(()),
        }
    }

    /// Starts the run, the first time: keeping counts, and sending in the
    /// background if the record says so. **Only past the privacy policy.**
    /// Later calls only update where reports go.
    ///
    /// `connect` makes a fresh transport to `proxy_url` for each round, with
    /// no credentials (§5.1).
    pub fn start<T, F>(&self, proxy_url: &str, connect: F) -> anyhow::Result<()>
    where
        T: ControlPlaneTransport + Send + Sync + 'static,
        F: Fn(&str) -> anyhow::Result<T> + Send + Sync + 'static,
    {
        // A phone app is somebody's, never an unattended run.
        self.start_with(
            || Session::start(self.app, self.version, false),
            proxy_url,
            connect,
        )
    }

    /// [`Self::start`], with the run made by `session` the first time.
    fn start_with<T, F>(
        &self,
        session: impl FnOnce() -> Arc<Session>,
        proxy_url: &str,
        connect: F,
    ) -> anyhow::Result<()>
    where
        T: ControlPlaneTransport + Send + Sync + 'static,
        F: Fn(&str) -> anyhow::Result<T> + Send + Sync + 'static,
    {
        // Trimmed, as the apps trim it for their own connections: a stray
        // space from a pasted field would otherwise fail every round, quietly.
        proxy_url
            .trim()
            .clone_into(&mut self.proxy_url.lock().unwrap_or_else(|e| e.into_inner()));
        let _one_at_a_time = self.starting.lock().unwrap_or_else(|e| e.into_inner());
        if self.session.get().is_some() {
            return Ok(());
        }
        let runtime = match self.runtime.get() {
            Some(runtime) => runtime,
            None => {
                let made = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name("usage-stats")
                    .enable_all()
                    .build()
                    .context("failed to start the usage statistics' runtime")?;
                // Under `starting`, so nothing else sets it.
                let _ = self.runtime.set(made);
                self.runtime.get().expect("set above")
            }
        };
        let session = session();
        let target = Arc::clone(&self.proxy_url);
        {
            let _in = runtime.enter();
            session.spawn(move || {
                let to = target.lock().unwrap_or_else(|e| e.into_inner()).clone();
                connect(&to)
            });
        }
        let _ = self.session.set(session);
        Ok(())
    }

    fn local(&self) -> anyhow::Result<&Local> {
        self.session
            .get()
            .context("the usage statistics have not started")?
            .local()
            .context("usage statistics cannot be kept on this device")
    }

    /// Whether to ask now: nothing answered yet, or "share" given to an
    /// older explainer. `false` before [`Self::start`].
    pub fn needs_asking(&self) -> anyhow::Result<bool> {
        match self.session.get() {
            None => Ok(false),
            Some(_) => self.local()?.needs_asking(),
        }
    }

    /// Records the answer to the question. **"Don't share" is recorded
    /// too**, wherever it is given, so it is not asked again; it also stops
    /// sharing and deletes the days not sent.
    ///
    /// Call it with `share` only from a screen that showed the explainer in
    /// `language`.
    pub fn answer(&self, share: bool, language: Language) -> anyhow::Result<()> {
        let local = self.local()?;
        if share {
            local.share(language).map(drop)
        } else {
            local.stop_sharing()
        }
    }

    /// What the settings show.
    pub fn status(&self) -> anyhow::Result<Status> {
        let local = self.local()?;
        let (shares, outdated, agreed) = match local.choice()? {
            Choice::Off => (false, false, None),
            Choice::On(c) => (true, false, Some(c)),
            Choice::Outdated(c) => (false, true, Some(c)),
        };
        let totals = local.totals()?;
        Ok(Status {
            shares,
            outdated,
            agreed_at: agreed.as_ref().map(|c| c.accepted_at.clone()),
            agreed_version: agreed.map(|c| c.version),
            waiting: local.pending()?.days.into_keys().collect(),
            totals_since: totals.since,
            totals: totals.groups.render(),
        })
    }

    /// What would be sent, as text to show: the waiting days' reports, or
    /// an example made of what this process counted so far.
    pub fn preview(&self) -> anyhow::Result<String> {
        let session = self
            .session
            .get()
            .context("the usage statistics have not started")?;
        preview_text(&session.preview()?)
    }

    /// Forgets the totals. The choice and the unsent days stay.
    pub fn reset_totals(&self) -> anyhow::Result<()> {
        self.local()?.reset_totals()
    }

    /// Adds what was counted since the last time to the files. Call it when
    /// the app goes to the background: it may be killed from there unseen.
    pub fn flush(&self) {
        if let Some(session) = self.session.get() {
            session.flush();
        }
    }
}

/// [`Preview`] as text: each report as pretty JSON, or the example with a
/// line saying what it is.
pub fn preview_text(preview: &Preview) -> anyhow::Result<String> {
    Ok(match preview {
        Preview::Waiting(reports) => reports
            .iter()
            .map(serde_json::to_string_pretty)
            .collect::<Result<Vec<_>, _>>()?
            .join("\n\n"),
        Preview::Example(report) => format!(
            "# Nothing waits to be sent. An example: what this run counted so far,\n\
             # as it would be sent for today.\n{}",
            serde_json::to_string_pretty(report)?
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_p2p_core::proxy::HttpResponse;

    struct Never;
    impl ControlPlaneTransport for Never {
        async fn send(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: Vec<u8>,
        ) -> anyhow::Result<HttpResponse> {
            anyhow::bail!("not in a test")
        }
    }

    /// Everything before the start is answered without touching a file.
    #[test]
    fn nothing_before_the_start() {
        let usage = Embedded::new("camera-client", "0.11.0");
        assert!(!usage.needs_asking().unwrap());
        assert!(usage.status().is_err());
        assert!(usage.answer(true, Language::English).is_err());
        usage.flush();
    }

    /// **Starts at once make one run**, and the URL is kept trimmed.
    #[test]
    fn starts_at_once_make_one_run() {
        let dir = tempfile::tempdir().unwrap();
        let usage = Embedded::new("camera-client", "0.11.0");
        let made = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    usage
                        .start_with(
                            || {
                                made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                std::thread::sleep(std::time::Duration::from_millis(20));
                                Session::with(
                                    Some(Local::at(dir.path(), "camera-client")),
                                    "camera-client",
                                    "0.11.0",
                                )
                            },
                            " https://127.0.0.1:9 ",
                            |_| Ok::<_, anyhow::Error>(Never),
                        )
                        .unwrap();
                });
            }
        });
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(*usage.proxy_url.lock().unwrap(), "https://127.0.0.1:9");
    }

    /// **The whole round, from a phone's point of view**: asked once,
    /// "don't share" is kept, "share" is kept, the status follows, the
    /// preview names the app. Run from a plain thread, as an FFI call is.
    #[test]
    fn asked_once_then_as_answered() {
        let dir = tempfile::tempdir().unwrap();
        let usage = Embedded::new("camera-client", "0.11.0");
        let session = || {
            Session::with(
                Some(Local::at(dir.path(), "camera-client")),
                "camera-client",
                "0.11.0",
            )
        };
        usage
            .start_with(session, "https://127.0.0.1:9", |_| {
                Ok::<_, anyhow::Error>(Never)
            })
            .unwrap();
        // Only the first start makes a run.
        usage
            .start_with(
                || panic!("a second run"),
                "https://127.0.0.1:9",
                |_| Ok::<_, anyhow::Error>(Never),
            )
            .unwrap();

        assert!(usage.needs_asking().unwrap());
        usage.answer(false, Language::Japanese).unwrap();
        assert!(!usage.needs_asking().unwrap());
        assert!(!usage.status().unwrap().shares);

        usage.answer(true, Language::Japanese).unwrap();
        let status = usage.status().unwrap();
        assert!(status.shares);
        assert_eq!(
            status.agreed_version.as_deref(),
            Some(isekai_privacy::stats::VERSION)
        );
        assert!(usage.preview().unwrap().contains("\"camera-client\""));
        usage.flush();
        usage.reset_totals().unwrap();
    }
}
