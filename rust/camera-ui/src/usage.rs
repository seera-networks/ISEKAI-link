//! The usage statistics, as both camera apps show them
//! (`docs/usage_stats_plan.md` §4.2, §4.5): the question asked once at the
//! first start, and a section to change the answer, see what would be sent,
//! and see the totals kept on this machine.
//!
//! **Nothing here starts before the privacy policy is agreed to.** The app
//! calls [`UsagePanel::start`] past its `ConsentGate`, like everything else.
//!
//! **The default is not to share.** The question has no answer chosen, and
//! closing it without answering shares nothing; it is asked again at the next
//! start. "Share" is recorded only from the window that shows the explainer.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use camera_core::privacy::{self, Language};
use isekai_p2p_core::transport::MasqueH3Transport;
use isekai_stats_report::local::Totals;
use isekai_stats_report::session::WAIT_AT_EXIT;
use isekai_stats_report::{Choice, Destination, Session};

/// How often the section reads the files again: another run of the same app
/// may change them, and reading them every frame is for nothing.
const READ_EVERY: Duration = Duration::from_secs(2);

/// What the end of the program needs: the run, once it has started. Kept by
/// `main`, which outlives the window.
#[derive(Clone, Default)]
pub struct Ending(Arc<OnceLock<Arc<Session>>>);

impl Ending {
    /// Adds the rest of the counts, and gives a send in flight a moment
    /// (§4.4). Nothing to do if the window never got past the policy.
    pub async fn finish(&self) {
        if let Some(session) = self.0.get() {
            session.finish(WAIT_AT_EXIT).await;
        }
    }
}

/// Why the question's window is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// Asked by the app, at the start: nothing answered yet, or "share" was
    /// given to an older explainer.
    AtStart,
    /// The person ticked "share" in the section, which is recorded only
    /// from here.
    FromSection,
}

/// What the section shows, as last read.
struct Read {
    choice: Choice,
    totals: Totals,
    /// The days not sent yet.
    waiting: Vec<String>,
    /// When sending is tried again, if that is still to come.
    next_try: Option<String>,
    at: Instant,
}

/// The question, the section, and the run behind them.
pub struct UsagePanel {
    app: &'static str,
    version: &'static str,
    /// As `ConsentGate`: without a Japanese face, everything is in English.
    japanese_available: bool,
    language: Language,
    ending: Ending,
    /// Where reports go: **the last Proxy URL a control plane answered at**,
    /// set by the app ([`Self::destination`]), and nothing sent before (#559).
    destination: Arc<Destination>,
    asking: Option<Asking>,
    /// The preview's text while its window is open.
    preview: Option<String>,
    read: Option<Read>,
    error: Option<String>,
}

impl UsagePanel {
    /// `app` names the files, and the reports: `camera-server` or
    /// `camera-client`. `ending` is `main`'s, made before the window, which
    /// ends the run once the window has closed.
    pub fn new(
        app: &'static str,
        version: &'static str,
        japanese_available: bool,
        ending: Ending,
    ) -> Self {
        Self {
            app,
            version,
            japanese_available,
            language: if japanese_available {
                Language::preferred()
            } else {
                Language::English
            },
            ending,
            destination: Arc::default(),
            asking: None,
            preview: None,
            read: None,
            error: None,
        }
    }

    /// Call every frame past the privacy policy. Starts the run the first
    /// time -- keeping counts, and sending if the record says so, once a
    /// control plane has answered -- and asks the question if it is due.
    pub fn start(&mut self) {
        if self.ending.0.get().is_some() {
            return;
        }
        // A window is somebody's run, never an unattended one.
        self.start_with(Session::start(self.app, self.version, false));
    }

    /// Where reports go, for the app to say when a control plane answered:
    /// `destination().used(&proxy_url)` after an Open or a Connect that
    /// reached it. **Not the Proxy URL field**: it starts at a default
    /// nobody chose, and is half-typed while it is edited (#559).
    pub fn destination(&self) -> Arc<Destination> {
        Arc::clone(&self.destination)
    }

    /// [`Self::start`]'s first time, with the run made.
    fn start_with(&mut self, session: Arc<Session>) {
        // **A connection of its own each time**, with no credentials: the
        // report is not to be tied to the session or the account (§5.1).
        session.spawn_to(self.destination(), MasqueH3Transport::connect);
        if let Some(local) = session.local() {
            match local.needs_asking() {
                Ok(true) => self.asking = Some(Asking::AtStart),
                Ok(false) => {}
                Err(e) => self.error = Some(format!("{e:#}")),
            }
        }
        let _ = self.ending.0.set(session);
    }

    fn session(&self) -> Option<&Arc<Session>> {
        self.ending.0.get()
    }

    /// "ja / en", or only "en" without a Japanese face.
    fn bilingual(&self, ja: &str, en: &str) -> String {
        if self.japanese_available {
            format!("{ja} / {en}")
        } else {
            en.to_owned()
        }
    }

    /// Draw the windows: the question, and the preview. Call every frame,
    /// after [`Self::start`].
    pub fn windows(&mut self, ctx: &egui::Context) {
        self.question(ctx);
        self.preview_window(ctx);
    }

    fn question(&mut self, ctx: &egui::Context) {
        let Some(asking) = self.asking else { return };
        let Some(session) = self.session().cloned() else {
            return;
        };
        let Some(local) = session.local().cloned() else {
            self.asking = None;
            return;
        };
        let mut open = true;
        let mut answered = false;
        egui::Window::new(self.bilingual("利用統計", "Usage statistics"))
            .id(egui::Id::new("usage-stats-question"))
            .open(&mut open)
            .collapsible(false)
            .default_width(560.0)
            .default_height(520.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong(self.bilingual(
                        "動作の統計を、1 日 1 回送りますか？",
                        "Share statistics of how the app works, once a day?",
                    ));
                    if self.japanese_available {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button(self.language.other_label()).clicked() {
                                self.language = self.language.toggled();
                            }
                        });
                    }
                });
                if asking == Asking::AtStart && matches!(local.choice(), Ok(Choice::Outdated(_))) {
                    ui.label(self.bilingual(
                        "送る内容が変わったので、もう一度お尋ねします。答えるまで送りません。",
                        "What is sent has changed, so this asks again. Nothing is sent until \
                         it is answered.",
                    ));
                }
                let url = privacy::stats::url(self.language);
                ui.hyperlink_to(url, url);
                ui.separator();
                let height = (ui.available_height() - 72.0).max(120.0);
                egui::ScrollArea::vertical()
                    .max_height(height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| ui.label(privacy::stats::text(self.language)));
                ui.separator();
                if ui
                    .button(self.bilingual("送る内容の例を見る", "See what would be sent"))
                    .clicked()
                {
                    self.preview = Some(preview_text(&session));
                }
                ui.horizontal(|ui| {
                    // "Don't share" first: it is the default.
                    if ui
                        .button(self.bilingual("送らない", "Don't share"))
                        .clicked()
                    {
                        self.answer(&local, false);
                        answered = true;
                    }
                    if ui.button(self.bilingual("送る", "Share")).clicked() {
                        self.answer(&local, true);
                        answered = true;
                    }
                });
            });
        if answered || !open {
            // Closed without an answer: nothing is shared, and the question
            // comes back at the next start.
            self.asking = None;
            self.read = None;
        }
    }

    /// Records the question's answer.
    ///
    /// **"Don't share" is recorded wherever it is given**, from the section
    /// too: whoever closed the first question unanswered, or was sharing
    /// under an older explainer, and then declines from the section, has
    /// answered, and is not to be asked again at every start.
    fn answer(&mut self, local: &isekai_stats_report::Local, share: bool) {
        let done = if share {
            local.share(self.language).map(|consent| {
                tracing::info!(
                    version = %consent.version,
                    "usage statistics are shared from now on"
                )
            })
        } else {
            local.stop_sharing()
        };
        if let Err(e) = done {
            self.error = Some(format!("{e:#}"));
        }
    }

    fn preview_window(&mut self, ctx: &egui::Context) {
        let Some(text) = &self.preview else { return };
        let mut open = true;
        egui::Window::new(self.bilingual("送る内容", "What is sent"))
            .id(egui::Id::new("usage-stats-preview"))
            .open(&mut open)
            .default_width(480.0)
            .default_height(480.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| ui.monospace(text.as_str()));
            });
        if !open {
            self.preview = None;
        }
    }

    /// The settings section. Draw it inside a collapsing header, say.
    pub fn section(&mut self, ui: &mut egui::Ui) {
        let Some(session) = self.session().cloned() else {
            return;
        };
        let Some(local) = session.local().cloned() else {
            ui.label(self.bilingual(
                "この機器には利用統計を保存できません。",
                "Usage statistics cannot be kept on this machine.",
            ));
            return;
        };
        if self
            .read
            .as_ref()
            .is_none_or(|r| r.at.elapsed() >= READ_EVERY)
        {
            match (local.choice(), local.totals(), local.pending()) {
                (Ok(choice), Ok(totals), Ok(pending)) => {
                    self.read = Some(Read {
                        choice,
                        totals,
                        next_try: pending.next_try().map(|t| t.to_string()),
                        waiting: pending.days.into_keys().collect(),
                        at: Instant::now(),
                    })
                }
                (Err(e), ..) | (_, Err(e), _) | (.., Err(e)) => {
                    self.error = Some(format!("{e:#}"));
                    self.read = None;
                }
            }
        }
        let Some(Read {
            choice,
            totals,
            waiting,
            next_try,
            ..
        }) = self.read.as_ref().map(|r| Read {
            choice: r.choice.clone(),
            totals: r.totals.clone(),
            waiting: r.waiting.clone(),
            next_try: r.next_try.clone(),
            at: r.at,
        })
        else {
            self.show_error(ui);
            return;
        };

        let mut shares = choice.shares();
        if ui
            .checkbox(
                &mut shares,
                self.bilingual(
                    "利用統計を 1 日 1 回送る",
                    "Share usage statistics, once a day",
                ),
            )
            .changed()
        {
            if shares {
                // Recorded only once the explainer has been shown.
                self.asking = Some(Asking::FromSection);
            } else {
                match local.stop_sharing() {
                    Ok(()) => tracing::info!("usage statistics are not shared any more"),
                    Err(e) => self.error = Some(format!("{e:#}")),
                }
            }
            self.read = None;
        }
        let said = match &choice {
            Choice::Off => self.bilingual("送っていません。", "Not shared."),
            Choice::On(c) => self.bilingual(
                &format!(
                    "{} に、説明文書の版 {} に同意して送っています。",
                    c.accepted_at, c.version
                ),
                &format!(
                    "Shared since {}, agreeing to the explainer of {}.",
                    c.accepted_at, c.version
                ),
            ),
            Choice::Outdated(_) => self.bilingual(
                "送る内容が変わったので、もう一度選ぶまで送りません。",
                "What is sent has changed; nothing is sent until this is chosen again.",
            ),
        };
        ui.label(said);
        if !waiting.is_empty() {
            ui.label(format!(
                "{}: {}",
                self.bilingual("まだ送っていない日", "Not sent yet"),
                waiting.join(", ")
            ));
            if let Some(at) = &next_try {
                ui.label(self.bilingual(
                    &format!("次に送るのは {at} 以降です。"),
                    &format!("The next try is not before {at}."),
                ));
            }
        }
        if choice.shares() {
            ui.label(match self.destination.get() {
                Some(url) => self.bilingual(&format!("送り先: {url}"), &format!("Sent to: {url}")),
                None => self.bilingual(
                    "この窓が Proxy につながるまで、何も送りません。",
                    "Nothing is sent until this window has reached a Proxy.",
                ),
            });
        }
        ui.horizontal(|ui| {
            if ui
                .button(self.bilingual("送る内容を見る", "See what is sent"))
                .clicked()
            {
                self.preview = Some(preview_text(&session));
            }
            let url = privacy::stats::url(self.language);
            ui.hyperlink_to(self.bilingual("説明文書", "Explainer"), url);
        });

        ui.separator();
        let shown = totals.groups.render();
        match (&totals.since, shown.is_empty()) {
            (Some(since), false) => {
                ui.label(format!(
                    "{} ({since} -)",
                    self.bilingual("この機器での累計", "Counted on this machine")
                ));
                ui.monospace(shown);
            }
            _ => {
                ui.label(self.bilingual(
                    "この機器での累計: まだありません。",
                    "Counted on this machine: nothing yet.",
                ));
            }
        }
        if ui
            .button(self.bilingual("累計を消す", "Forget the totals"))
            .clicked()
        {
            if let Err(e) = local.reset_totals() {
                self.error = Some(format!("{e:#}"));
            }
            self.read = None;
        }
        self.show_error(ui);
    }

    fn show_error(&self, ui: &mut egui::Ui) {
        if let Some(error) = &self.error {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
    }
}

/// What [`Session::preview`] found, as text for the preview's window.
fn preview_text(session: &Session) -> String {
    session
        .preview()
        .and_then(|preview| isekai_stats_report::embedded::preview_text(&preview))
        .unwrap_or_else(|e| format!("{e:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_stats_report::Local;

    fn frame(panel: &mut UsagePanel, ctx: &egui::Context) {
        let _ = ctx.run_ui(egui::RawInput::default(), |ui| {
            panel.windows(&ui.ctx().clone());
            egui::CentralPanel::default().show_inside(ui, |ui| panel.section(ui));
        });
    }

    /// **Asked at the first start, and not again once answered**; the
    /// question and the section both draw, in either state.
    #[tokio::test]
    async fn asks_once_and_draws() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "camera-client");
        let ctx = egui::Context::default();

        let mut panel = UsagePanel::new("camera-client", "0.11.0", false, Ending::default());
        panel.start_with(Session::with(
            Some(local.clone()),
            "camera-client",
            "0.11.0",
        ));
        assert_eq!(panel.asking, Some(Asking::AtStart));
        frame(&mut panel, &ctx);
        assert!(panel.error.is_none(), "{:?}", panel.error);
        // Nothing was answered, so nothing is shared.
        assert!(!local.choice().unwrap().shares());
        panel.preview = Some(preview_text(panel.ending.0.get().unwrap()));
        assert!(panel
            .preview
            .as_deref()
            .unwrap()
            .contains("\"camera-client\""));
        frame(&mut panel, &ctx);

        local.stop_sharing().unwrap();
        let mut again = UsagePanel::new("camera-client", "0.11.0", true, Ending::default());
        again.start_with(Session::with(Some(local), "camera-client", "0.11.0"));
        assert_eq!(again.asking, None);
        frame(&mut again, &ctx);
        assert!(again.error.is_none(), "{:?}", again.error);
    }

    /// **"Don't share" from the section is an answer too**: after the first
    /// question was closed unanswered, it stops the question coming back.
    #[tokio::test]
    async fn declining_from_the_section_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::at(dir.path(), "camera-server");
        let mut panel = UsagePanel::new("camera-server", "0.11.0", false, Ending::default());
        panel.start_with(Session::with(
            Some(local.clone()),
            "camera-server",
            "0.11.0",
        ));
        assert!(local.needs_asking().unwrap());
        panel.answer(&local, false);
        assert!(!local.needs_asking().unwrap());
        assert!(!local.choice().unwrap().shares());
        panel.answer(&local, true);
        assert!(local.choice().unwrap().shares());
        assert!(panel.error.is_none(), "{:?}", panel.error);
    }
}
