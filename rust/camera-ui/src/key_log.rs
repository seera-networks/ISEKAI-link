//! This Endpoint's own key history, as both camera apps show it (key
//! continuity, P4 and P6): where it stands, issuing it, checking the
//! password, rotating the key, and exporting the sealed next key.
//!
//! **The same panel for the camera and the viewer.** A key history and its
//! rotation are the Endpoint's, not its role's. What differs is said by
//! [`Program`]: what the next start is (the camera's server restarting, the
//! viewer's next connect), and where to issue the history.
//!
//! **The panel never reaches for a configuration itself.** Drawing it returns
//! the [`Action`] that was asked for, and the app hands that to
//! [`KeyLogPanel::act`] with the configuration it has, if any -- the two apps
//! keep theirs in different places, and only issuing and sending again need
//! one.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use camera_core::key_continuity::app::standing;
use camera_core::key_continuity::{KdfParams, KeyContinuity, Status, SEAL_TARGET};
use camera_core::P2pConfig;
use zeroize::Zeroizing;

/// What the panel says about the app it is in.
#[derive(Debug, Clone, Copy)]
pub struct Program {
    /// After a rotation is started: how its carriers are reached, which is
    /// the next start.
    pub after_rotate: &'static str,
    /// What a start logs while the history is unissued, after "...can still
    /// write it.".
    pub issue_where: &'static str,
}

/// What a click asked for. Carries the passwords, which the panel has already
/// taken out of its fields.
pub enum Action {
    Issue {
        password: Zeroizing<String>,
        again: Zeroizing<String>,
    },
    Check(Zeroizing<String>),
    Rotate(Zeroizing<String>),
    SendAgain,
    Export(PathBuf),
}

/// What the window shows of the key history.
#[derive(Default)]
struct View {
    /// Where it stands, in words; `None` until read.
    status: Option<String>,
    /// Whether there is a key to keep a history of, which is what offers
    /// anything at all.
    keyed: bool,
    /// Whether it is unissued, which is what decides the controls offered.
    unissued: bool,
    /// Whether this Endpoint's history is here and readable, which is what
    /// checking, rotating, exporting and sending again need (#533).
    held: bool,
    /// Whether a carrier refused it for good, which offers sending again.
    refused: bool,
    /// The key rotation kept beside the key, in words, if there is one. One
    /// at a time: while there is, no other is offered.
    rotation: Option<String>,
    /// What the last action said, one line per carrier or result.
    said: Vec<String>,
    /// Whether one of the history's actions is running.
    busy: bool,
    /// **The key the panel shows**, set by the window and only by it
    /// ([`KeyLogPanel::show`]) -- never by a task finishing (#520).
    ///
    /// Reads and actions run in tasks of their own, and nothing orders them:
    /// a read started for a key the field no longer names, an action's
    /// follow-up for the key it was clicked on, a start the window has since
    /// stopped. Each writes only while this still names its key, so whichever
    /// finishes last cannot put another key's history -- or what was said
    /// about it -- under this one.
    target: Option<String>,
}

impl View {
    /// Whether what was read or said about `key_path` belongs on the panel.
    /// The first read of a panel nobody has pointed at a key yet decides.
    fn shows(&mut self, key_path: &str) -> bool {
        match &self.target {
            None => {
                self.target = Some(key_path.to_owned());
                true
            }
            Some(target) => target == key_path,
        }
    }
}

/// Write what an action said about the key at `key_path`, if the panel still
/// shows that key, and end its busy state either way.
fn tell(view: &Mutex<View>, key_path: &str, said: Vec<String>) {
    let mut v = view.lock().unwrap();
    v.busy = false;
    if v.shows(key_path) {
        v.said = said;
    }
}

/// The key history's panel, and the fields it keeps between frames.
pub struct KeyLogPanel {
    program: Program,
    view: Arc<Mutex<View>>,
    /// The password fields. Emptied, and the fields' undo history dropped, as
    /// soon as an action has taken them. Best effort: what the text box
    /// copied while it was being typed into is freed, not wiped.
    password: String,
    again: String,
    export: String,
    /// Named, so that each panel's stored text-box state can be dropped.
    password_id: egui::Id,
    again_id: egui::Id,
}

impl KeyLogPanel {
    /// `export` is the file name the export field starts with.
    pub fn new(program: Program, export: &str) -> Self {
        Self {
            program,
            view: Arc::default(),
            password: String::new(),
            again: String::new(),
            export: export.to_owned(),
            password_id: egui::Id::new("key-log-password"),
            again_id: egui::Id::new("key-log-again"),
        }
    }

    /// Point the panel at the key at `key_path`, from the window. Answers
    /// whether that is another key than it showed: then what was said and
    /// read about the last one is gone, and whatever is still running for it
    /// writes nothing here (#520).
    pub fn show(&self, key_path: &str) -> bool {
        let mut v = self.view.lock().unwrap();
        if v.target.as_deref() == Some(key_path) {
            return false;
        }
        *v = View {
            target: Some(key_path.to_owned()),
            busy: v.busy,
            ..View::default()
        };
        true
    }

    /// Read the key history of the key at `key_path` -- the first time, and
    /// again whenever `key_path` has changed since. For an app whose key path
    /// is a field that can be edited while the panel shows.
    pub fn read_for(&self, key_path: &str) {
        if self.show(key_path) {
            self.refresh(key_path, None);
        }
    }

    /// Read where the key history of the key at `key_path` stands into the
    /// panel, and with `hand_over`, hand it first to whatever carrier does not
    /// hold it yet. In a task of its own: beside the session, never in its
    /// way.
    pub fn refresh(&self, key_path: &str, hand_over: Option<P2pConfig>) {
        tokio::spawn(self.refresher().run(key_path.to_owned(), hand_over));
    }

    /// [`Self::refresh`], for a task that outlives the borrow of the panel:
    /// the session's, which hands the history over once it stands up.
    pub fn refresher(&self) -> Refresher {
        Refresher {
            view: Arc::clone(&self.view),
            program: self.program,
        }
    }

    /// Draw the panel. Returns what was clicked, for [`Self::act`].
    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let (status, keyed, unissued, held, refused, rotation, said, busy) = {
            let v = self.view.lock().unwrap();
            (
                v.status.clone(),
                v.keyed,
                v.unissued,
                v.held,
                v.refused,
                v.rotation.clone(),
                v.said.clone(),
                v.busy,
            )
        };
        ui.label("Key history:");
        ui.label(status.as_deref().unwrap_or("reading…"));
        if let Some(rotation) = &rotation {
            ui.label(rotation);
        }
        for line in &said {
            ui.label(line);
        }
        let password = |ui: &mut egui::Ui, label: &str, id: egui::Id, value: &mut String| {
            ui.horizontal(|ui| {
                ui.label(label);
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(value).password(true).id(id),
                );
            });
        };
        let ctx = ui.ctx().clone();
        let mut action = None;
        if keyed && unissued {
            ui.label(
                "Issuing seals a new next key under a password that is stored nowhere. Write it \
                 down: without it the history cannot be continued, and continuing means pairing \
                 again. At least 12 characters.",
            );
            password(ui, "Password:", self.password_id, &mut self.password);
            password(ui, "Again:", self.again_id, &mut self.again);
            if ui
                .add_enabled(!busy, egui::Button::new("Issue key history"))
                .clicked()
            {
                let (password, again) = self.take_passwords(&ctx);
                action = Some(Action::Issue { password, again });
            }
        } else if held {
            if refused
                && ui
                    .add_enabled(!busy, egui::Button::new("Send again"))
                    .on_hover_text("Hand the history to the carrier that refused it, once more")
                    .clicked()
            {
                action = Some(Action::SendAgain);
            }
            password(ui, "Password:", self.password_id, &mut self.password);
            if ui
                .add_enabled(!busy, egui::Button::new("Check password"))
                .clicked()
            {
                action = Some(Action::Check(self.take_passwords(&ctx).0));
            }
            if rotation.is_none()
                && ui
                    .add_enabled(!busy, egui::Button::new("Rotate key"))
                    .on_hover_text(format!(
                        "Move this Endpoint to the sealed next key, which the password opens. \
                         Nothing is sent now. {}",
                        self.program.after_rotate
                    ))
                    .clicked()
            {
                action = Some(Action::Rotate(self.take_passwords(&ctx).0));
            }
            ui.horizontal(|ui| {
                ui.label("Export sealed next key to:");
                ui.add_enabled(!busy, egui::TextEdit::singleline(&mut self.export));
                if ui.add_enabled(!busy, egui::Button::new("Export")).clicked() {
                    action = Some(Action::Export(PathBuf::from(&self.export)));
                }
            });
        }
        action
    }

    /// Take the password fields: empty them, and drop what the text boxes
    /// keep of their own -- their undo history holds the text too.
    fn take_passwords(&mut self, ctx: &egui::Context) -> (Zeroizing<String>, Zeroizing<String>) {
        for id in [self.password_id, self.again_id] {
            egui::text_edit::TextEditState::default().store(ctx, id);
        }
        (
            Zeroizing::new(std::mem::take(&mut self.password)),
            Zeroizing::new(std::mem::take(&mut self.again)),
        )
    }

    fn said(&self, key_path: &str, said: Vec<String>) {
        tell(&self.view, key_path, said);
    }

    /// Do what [`Self::ui`] returned, for the key at `key_path`. `cfg` is
    /// what issuing hands the history over with, and what sending again
    /// needs; `None` when the app has none to give (issuing then keeps the
    /// history, and the next start sends it).
    pub fn act(&self, action: Action, key_path: &str, cfg: Option<P2pConfig>) {
        // Loaded, never generated: a key history for a key made a moment ago
        // would be the history of an Endpoint nobody has paired with.
        let endpoint = match camera_core::load_endpoint(Path::new(key_path)) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                return self.said(
                    key_path,
                    vec![format!("no Endpoint key at {key_path}: {e:#}")],
                );
            }
        };
        let kept = KeyContinuity::beside(Path::new(key_path));
        let id = endpoint.endpoint_id().to_owned();
        let view = Arc::clone(&self.view);
        let program = self.program;
        let key_path = key_path.to_owned();
        match action {
            Action::Issue { password, again } => {
                if *password != *again {
                    return self.said(
                        &key_path,
                        vec!["The two passwords differ; nothing was issued.".into()],
                    );
                }
                // Before the second of sealing, not after it.
                if let Err(e) = camera_core::key_continuity::check_password(password.as_bytes()) {
                    return self.said(&key_path, vec![e.to_string()]);
                }
                self.view.lock().unwrap().busy = true;
                tokio::spawn(async move {
                    // About a second of work on purpose: off the runtime's
                    // threads.
                    let issued = tokio::task::spawn_blocking({
                        let kept = kept.clone();
                        move || {
                            kept.issue_first(
                                &endpoint,
                                password.as_bytes(),
                                KdfParams::calibrate(SEAL_TARGET),
                            )
                        }
                    })
                    .await;
                    let said = match issued {
                        Ok(Ok(_)) => Vec::new(),
                        Ok(Err(e)) => vec![e.to_string()],
                        Err(e) => vec![format!("issuing stopped: {e}")],
                    };
                    let failed = !said.is_empty();
                    tell(&view, &key_path, said);
                    if !failed {
                        refresh(view, program, key_path, cfg).await;
                    }
                });
            }
            Action::Check(password) => {
                self.view.lock().unwrap().busy = true;
                tokio::spawn(async move {
                    let checked = tokio::task::spawn_blocking(move || {
                        kept.check_next_key(&id, password.as_bytes())
                    })
                    .await;
                    let line = match checked {
                        Ok(Ok(checked)) => {
                            format!("The password opens the sealed next key: {checked}.")
                        }
                        Ok(Err(e)) => e.to_string(),
                        Err(e) => format!("checking stopped: {e}"),
                    };
                    tell(&view, &key_path, vec![line]);
                });
            }
            // Steps 1-3 of a key rotation, off the runtime's threads. The
            // carriers are the next start's
            // ([`camera_core::key_continuity::carry_rotation_on`]): a session
            // holds the keys it started with.
            Action::Rotate(password) => {
                self.view.lock().unwrap().busy = true;
                tokio::spawn(async move {
                    let started = tokio::task::spawn_blocking({
                        let kept = kept.clone();
                        move || {
                            kept.start_rotation(
                                &id,
                                password.as_bytes(),
                                KdfParams::calibrate(SEAL_TARGET),
                            )
                        }
                    })
                    .await;
                    let said = match started {
                        Ok(Ok(_)) => vec![format!(
                            "Signed and kept; nothing has been sent. {}",
                            program.after_rotate
                        )],
                        Ok(Err(e)) => vec![e.to_string()],
                        Err(e) => vec![format!("rotating stopped: {e}")],
                    };
                    tell(&view, &key_path, said);
                    refresh(view, program, key_path, None).await;
                });
            }
            Action::SendAgain => {
                let Some(cfg) = cfg else {
                    return self.said(
                        &key_path,
                        vec![
                            "Not signed in, so nothing could be sent; sign in and try again."
                                .into(),
                        ],
                    );
                };
                self.view.lock().unwrap().busy = true;
                tokio::spawn(async move {
                    let said = match kept.hand_again(&cfg).await {
                        Ok(handed) => handed
                            .into_iter()
                            .map(|(carrier, handed)| format!("{carrier}: {handed}"))
                            .collect(),
                        Err(e) => vec![e.to_string()],
                    };
                    tell(&view, &key_path, said);
                    refresh(view, program, key_path, None).await;
                });
            }
            Action::Export(out) => {
                let line = match kept.export_next_key(&id, &out) {
                    Ok(()) => format!(
                        "Wrote the sealed next key to {}. It opens only with the password; keep \
                         it off this device.",
                        out.display()
                    ),
                    Err(e) => e.to_string(),
                };
                self.said(&key_path, vec![line]);
            }
        }
    }
}

/// What [`KeyLogPanel::refresher`] gives a task to refresh the panel with.
#[derive(Clone)]
pub struct Refresher {
    view: Arc<Mutex<View>>,
    program: Program,
}

impl Refresher {
    /// [`KeyLogPanel::refresh`], awaited.
    pub async fn run(self, key_path: String, hand_over: Option<P2pConfig>) {
        refresh(self.view, self.program, key_path, hand_over).await
    }

    /// Start the panel over for a new start -- the camera's Open, the
    /// viewer's connect -- once its key rotation has been carried on: what
    /// the last action said is dropped, and where the history stands now is
    /// read, **whether or not the start goes on to succeed** (#520).
    ///
    /// What an action said is about the moment it was done -- "nothing has
    /// been sent; stop and start" -- and a start is what makes it stale. And
    /// carrying a rotation on changes who holds the head, before anything
    /// else in the start; read only once the session stood up, a start that
    /// failed after carrying it left "not yet held" on the panel.
    ///
    /// Only for the key the window shows ([`KeyLogPanel::show`]): a start the
    /// window has since stopped, for a key it no longer names, changes
    /// nothing.
    pub async fn anew(self, key_path: String) {
        {
            let mut v = self.view.lock().unwrap();
            if !v.shows(&key_path) {
                return;
            }
            v.said.clear();
        }
        refresh(self.view, self.program, key_path, None).await
    }
}

/// Read where the key history stands into `view`, handing it over first with
/// `hand_over`, if given, to whatever carrier does not hold it yet.
async fn refresh(
    view: Arc<Mutex<View>>,
    program: Program,
    key_path: String,
    hand_over: Option<P2pConfig>,
) {
    let endpoint = match camera_core::load_endpoint(Path::new(&key_path)) {
        Ok(endpoint) => endpoint,
        Err(_) => {
            // No key yet: nothing to keep a history of, nor a rotation --
            // nothing read about a key that was there before is left.
            let mut v = view.lock().unwrap();
            if v.shows(&key_path) {
                v.status = Some("no Endpoint key yet".to_owned());
                v.keyed = false;
                v.unissued = false;
                v.held = false;
                v.refused = false;
                v.rotation = None;
            }
            return;
        }
    };
    let id = endpoint.endpoint_id();
    let kept = KeyContinuity::beside(Path::new(&key_path));
    let mut said = Vec::new();
    if let Some(cfg) = &hand_over {
        let waiting = matches!(kept.status(id), Ok(Status::Issued { waiting_for, .. }) if !waiting_for.is_empty());
        if waiting {
            match kept.hand_to_carriers(cfg).await {
                Ok(handed) => {
                    for (carrier, handed) in handed {
                        if handed.needs_attention() {
                            tracing::error!("key history, {carrier}: {handed}");
                        }
                        said.push(format!("{carrier}: {handed}"));
                    }
                }
                Err(e) => said.push(e.to_string()),
            }
        }
    }
    let standing = standing(&endpoint, kept.status(id));
    // Said at every start that hands over, which is each session's -- and
    // only when issuing is what is called for: a key rotated to has a
    // history, just not here (#533).
    if hand_over.is_some() && standing.unissued {
        tracing::warn!("{}", unissued(program));
    }
    let rotation = kept.rotation(id);
    let mut v = view.lock().unwrap();
    // Read for a key the panel no longer shows: written nowhere.
    if !v.shows(&key_path) {
        return;
    }
    v.keyed = true;
    v.rotation = match rotation {
        Ok(rotation) => rotation.map(|rotation| format!("Key {rotation}")),
        Err(e) => Some(format!("Key rotation unreadable: {e}")),
    };
    v.unissued = standing.unissued;
    v.held = standing.held;
    v.refused = standing.refused;
    v.status = Some(standing.status);
    if !said.is_empty() {
        v.said = said;
    }
}

/// What a start logs while seq 1 is not issued.
fn unissued(program: Program) -> String {
    format!(
        "this Endpoint's key history is not issued: whoever holds its original key can still \
         write it. {}",
        program.issue_where
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reminder_says_where_to_issue_it() {
        let line = unissued(Program {
            after_rotate: "",
            issue_where: "Issue it under \"Key history\" in the window",
        });
        assert!(
            line.ends_with("Issue it under \"Key history\" in the window"),
            "{line}"
        );
    }

    /// A key path with no key reads as such, and offers nothing to do.
    #[tokio::test]
    async fn no_key_yet_is_said_and_offers_nothing() {
        let view = Arc::new(Mutex::new(View::default()));
        let program = Program {
            after_rotate: "",
            issue_where: "",
        };
        let missing = std::env::temp_dir()
            .join(format!("camera-ui-no-key-{}", std::process::id()))
            .join("k.pem");
        refresh(
            Arc::clone(&view),
            program,
            missing.display().to_string(),
            None,
        )
        .await;
        let v = view.lock().unwrap();
        assert_eq!(v.status.as_deref(), Some("no Endpoint key yet"));
        assert!(!v.keyed);
    }

    /// The panel shows the key the window points it at, and only that: what
    /// was read or said about another key -- a read that finishes late, an
    /// action's answer, a start since stopped -- is written nowhere (#520).
    #[tokio::test]
    async fn only_the_key_the_window_shows_is_written() {
        let program = Program {
            after_rotate: "",
            issue_where: "",
        };
        let panel = KeyLogPanel::new(program, "");
        let dir = std::env::temp_dir().join(format!("camera-ui-said-{}", std::process::id()));
        let one = dir.join("one.pem").display().to_string();
        let other = dir.join("other.pem").display().to_string();
        let view = || panel.view.lock().unwrap();

        assert!(panel.show(&one));
        assert!(!panel.show(&one), "the same key is not another");
        tell(&panel.view, &one, vec!["about one".into()]);
        refresh(Arc::clone(&panel.view), program, one.clone(), None).await;
        assert_eq!(
            view().said,
            ["about one"],
            "a read of the same key keeps it"
        );

        view().rotation = Some("Key rotation of one".into());
        assert!(panel.show(&other));
        assert!(view().said.is_empty() && view().rotation.is_none());
        assert_eq!(view().status, None);

        // Late, for the key the window has left.
        refresh(Arc::clone(&panel.view), program, one.clone(), None).await;
        tell(&panel.view, &one, vec!["about one".into()]);
        panel.refresher().anew(one.clone()).await;
        assert_eq!(view().status, None, "{:?}", view().status);
        assert!(view().said.is_empty());

        // For the key it shows: a missing key leaves no rotation behind.
        view().rotation = Some("stale".into());
        tell(&panel.view, &other, vec!["about other".into()]);
        panel.refresher().anew(other.clone()).await;
        assert!(view().said.is_empty(), "a new start drops what was said");
        assert_eq!(view().status.as_deref(), Some("no Endpoint key yet"));
        assert!(view().rotation.is_none() && !view().keyed);
    }
}
