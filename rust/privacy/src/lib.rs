//! The privacy policy, and whether this user has agreed to it.
//!
//! Using ISEKAI link needs an account, and an account means personal
//! information — so every application asks for agreement before it does
//! anything, and remembers the answer.
//!
//! **One text, five applications.** `camera-server`, `camera-client`, the iOS
//! viewer, `portal-server` and `portal-client` all show what is in
//! `docs/privacy-policy.*.md`, compiled in here rather than copied into each.
//! The iOS app reaches it through the FFI for the same reason: applications
//! agreeing to five slightly different documents is worse than having no
//! document at all.
//!
//! **The two families ask differently, and that is all that differs.** A
//! desktop camera application draws the text and offers a button; a portal
//! binary has no window, so it prints the text and refuses to start until
//! `--accept-privacy-policy` is passed. Both record the same answer in the same
//! place, and both are re-asked when [`VERSION`] moves.
//!
//! **The agreement records a version.** Consent to one text is not consent to
//! the next one, so [`Consent`] stores which version was agreed and
//! [`needs_agreement`] compares it against [`VERSION`]. Revising the policy is
//! then a matter of editing the documents and bumping the constant; every
//! application asks again on its next start.

pub mod stats;

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

/// Which version of the policy this build carries.
///
/// Bump it whenever the documents change in a way a person would want to know
/// about. A test keeps it in step with what the documents themselves say.
pub const VERSION: &str = "2027-01-01";

/// Where the authoritative copy of the Japanese text lives.
///
/// Shown beside the bundled text: the bundled copy is what was agreed to and
/// works with no network, and this is the one that stays current.
///
/// `main` rather than a tag, deliberately — the point of the link is to be the
/// current wording, while the version that was *agreed to* is recorded with the
/// answer and is the bundled text.
pub const URL_JA: &str =
    "https://github.com/seera-networks/ISEKAI-link/blob/main/docs/privacy-policy.ja.md";
/// The same for the English text.
pub const URL_EN: &str =
    "https://github.com/seera-networks/ISEKAI-link/blob/main/docs/privacy-policy.en.md";

/// The policy in Japanese.
pub const TEXT_JA: &str = include_str!("../../../docs/privacy-policy.ja.md");
/// The policy in English.
pub const TEXT_EN: &str = include_str!("../../../docs/privacy-policy.en.md");

/// Which rendering of the policy to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Japanese,
    English,
}

impl Language {
    /// The text itself.
    pub fn text(self) -> &'static str {
        match self {
            Self::Japanese => TEXT_JA,
            Self::English => TEXT_EN,
        }
    }

    /// Where the current copy of *this* rendering lives.
    ///
    /// Per language, so following the link does not land on a document in the
    /// language the reader just switched away from.
    pub fn url(self) -> &'static str {
        match self {
            Self::Japanese => URL_JA,
            Self::English => URL_EN,
        }
    }

    /// What to put on the control that switches to the *other* language.
    pub fn other_label(self) -> &'static str {
        match self {
            Self::Japanese => "English",
            Self::English => "日本語",
        }
    }

    /// What to call the rendering that is on screen.
    ///
    /// **In the language on screen**, because it labels the link to the text
    /// this reader has just read — and a feature built on "agreeing to a
    /// document you cannot read is not agreement" should not caption it in the
    /// language they did not choose.
    pub fn this_label(self) -> &'static str {
        match self {
            Self::Japanese => "この文書",
            Self::English => "This text",
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            Self::Japanese => Self::English,
            Self::English => Self::Japanese,
        }
    }

    /// The language to open with, from the environment's own preference.
    ///
    /// Japanese when the locale asks for it, English otherwise — the policy has
    /// to be readable before anyone has had a chance to set a preference,
    /// because agreeing to a document you cannot read is not agreement.
    pub fn preferred() -> Self {
        let locale = std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LC_MESSAGES"))
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default();
        if locale.to_ascii_lowercase().starts_with("ja") {
            Self::Japanese
        } else {
            Self::English
        }
    }
}

/// A recorded agreement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consent {
    /// The [`VERSION`] that was shown. Agreement is to a specific text.
    pub version: String,
    /// When, as an RFC 3339 timestamp — the evidence half of the record.
    pub accepted_at: String,
    /// Which rendering was on screen, so it is known what was actually read.
    pub language: String,
}

impl Consent {
    fn now(language: Language) -> Self {
        Self {
            version: VERSION.to_owned(),
            accepted_at: rfc3339_now(),
            language: match language {
                Language::Japanese => "ja",
                Language::English => "en",
            }
            .to_owned(),
        }
    }
}

/// Whether `consent` still covers the policy this build carries.
///
/// Separate from the IO so the decision can be tested on its own, and so a
/// caller that keeps consent somewhere else — the iOS app keeps it in
/// `UserDefaults` — can use the same rule.
pub fn needs_agreement(consent: Option<&Consent>) -> bool {
    match consent {
        Some(consent) => consent.version != VERSION,
        None => true,
    }
}

/// Read the recorded agreement for this user, if there is one.
///
/// A missing or unreadable record reads as "not agreed": the cost of asking
/// again is a dialog, and the cost of assuming agreement that cannot be shown
/// is that there is no record of it.
pub fn load(app: &str) -> Option<Consent> {
    let path = consent_path(app).ok()?;
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Record that this user agreed to the current policy.
pub fn save(app: &str, language: Language) -> anyhow::Result<Consent> {
    let consent = Consent::now(language);
    let path = consent_path(app)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
    }
    let json = serde_json::to_vec_pretty(&consent)?;
    std::fs::write(&path, json)
        .with_context(|| format!("failed to record consent at {}", path.display()))?;
    Ok(consent)
}

/// Forget this user's agreement, so it is asked again.
///
/// **There has to be a way back.** An agreement that cannot be withdrawn on
/// the machine that recorded it is a setting, not an agreement.
///
/// Here rather than in the caller, because the file's name is this module's to
/// know: a `withdraw` that rebuilt the path would go on reporting success
/// against a record that had moved.
pub fn forget(app: &str) -> anyhow::Result<()> {
    let path = consent_path(app)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        // Nothing recorded is the state this asks for, not a failure.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to remove {}", path.display())),
    }
}

/// Where this user's agreement is kept.
///
/// Deliberately **not** beside the working directory, unlike the Endpoint key
/// and the token store. Those are per-installation working files; an agreement
/// is a fact about a person, and one that appears or disappears depending on
/// which directory the application was started from is not a record of anything.
fn consent_path(app: &str) -> anyhow::Result<PathBuf> {
    Ok(config_dir()?.join(format!("{app}-privacy-consent.json")))
}

/// The per-user configuration directory, by each platform's own convention.
///
/// **Public, and shared beyond the consent record** — `camera-core` keeps the
/// list of paired Endpoints beside it — so that what it says when there is
/// nowhere to write names no one caller.
pub fn config_dir() -> anyhow::Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("APPDATA")
            .context("APPDATA is not set, so there is nowhere to keep settings")?;
        return Ok(Path::new(&base).join("ISEKAI link"));
    }
    // iOS alongside macOS, and not with the XDG branch below: an app container's
    // root is not writable, so `$HOME/.config` cannot even be created there —
    // `failed to create …/.config/isekai-link: Operation not permitted (os error
    // 1)`, seen on a device. `Library` is one of the three places that are.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let home = std::env::var_os("HOME")
            .context("HOME is not set, so there is nowhere to keep settings")?;
        return Ok(Path::new(&home)
            .join("Library/Application Support")
            .join("ISEKAI link"));
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    {
        if let Some(base) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Ok(Path::new(&base).join("isekai-link"));
        }
        let home = std::env::var_os("HOME").context(
            "neither XDG_CONFIG_HOME nor HOME is set, so there is nowhere to \
                      keep settings",
        )?;
        Ok(Path::new(&home).join(".config").join("isekai-link"))
    }
}

fn rfc3339_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| String::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consent(version: &str) -> Consent {
        Consent {
            version: version.to_owned(),
            accepted_at: "2026-08-05T00:00:00Z".to_owned(),
            language: "ja".to_owned(),
        }
    }

    /// Nothing recorded means nobody has been asked yet.
    #[test]
    fn no_record_means_it_has_to_be_asked() {
        assert!(needs_agreement(None));
    }

    #[test]
    fn agreeing_to_this_version_is_enough() {
        assert!(!needs_agreement(Some(&consent(VERSION))));
    }

    /// The point of recording a version. Someone who agreed to last year's
    /// text has not agreed to this one, and a policy that can be revised
    /// without re-asking is a policy nobody has agreed to.
    #[test]
    fn agreeing_to_another_version_is_not() {
        assert!(needs_agreement(Some(&consent("2020-01-01"))));
        assert!(needs_agreement(Some(&consent(""))));
    }

    /// The documents state their own version, and this constant decides when
    /// everyone is asked again. If they drift, the applications would ask for
    /// agreement to a text that says it is something else.
    #[test]
    fn the_documents_and_the_constant_agree_on_the_version() {
        for (name, text) in [("ja", TEXT_JA), ("en", TEXT_EN)] {
            assert!(
                text.contains(VERSION),
                "privacy-policy.{name}.md does not state version {VERSION}",
            );
        }
    }

    /// **Written as `[text](address)`, not as a bare address.** GitHub takes a
    /// bare one to go on until a space, so in Japanese, with `）` and the rest
    /// of the sentence straight after it, the link went nowhere.
    #[test]
    fn every_address_is_a_markdown_link() {
        for (name, text) in [
            ("privacy-policy.ja", TEXT_JA),
            ("privacy-policy.en", TEXT_EN),
            ("usage-stats.ja", stats::TEXT_JA),
            ("usage-stats.en", stats::TEXT_EN),
        ] {
            let mut addresses = 0;
            for (at, _) in text.match_indices("https://") {
                addresses += 1;
                assert!(text[..at].ends_with("]("), "a bare address in {name}.md");
            }
            assert!(addresses > 0, "{name}.md links to nothing");
        }
    }

    /// Both renderings have to be real documents — an empty or stub one would
    /// mean somebody is agreeing to nothing.
    #[test]
    fn both_languages_are_present() {
        assert!(TEXT_JA.len() > 1000, "the Japanese text is missing");
        assert!(TEXT_EN.len() > 1000, "the English text is missing");
        assert!(TEXT_JA.contains("プライバシーポリシー"));
        assert!(TEXT_EN.contains("Privacy Policy"));
    }

    /// **Both families of application have to be named in the thing people
    /// agree to.** The portal binaries were added to this crate's callers
    /// before the documents mentioned them, which would have had an operator
    /// agreeing to a policy about cameras.
    #[test]
    fn both_documents_cover_both_families() {
        for (name, text) in [("ja", TEXT_JA), ("en", TEXT_EN)] {
            for program in [
                "camera-server",
                "camera-client",
                "portal-server",
                "portal-client",
            ] {
                assert!(
                    text.contains(program),
                    "privacy-policy.{name}.md does not mention {program}",
                );
            }
            // The flag the portal programs refuse to start without. A policy
            // that does not say how to answer it is one nobody can get past.
            assert!(
                text.contains("--accept-privacy-policy"),
                "privacy-policy.{name}.md does not say how the portal programs ask",
            );
        }
    }

    /// **Both Android apps are named in the scope**, by the names people see
    /// in the store. Each was added by hand when it was named (#469, #492),
    /// and nothing held the documents to keeping them.
    #[test]
    fn both_documents_name_the_android_apps() {
        for (name, text) in [("ja", TEXT_JA), ("en", TEXT_EN)] {
            // The documents are wrapped at ~80 columns, so a name can be
            // split over two lines; read them with the line breaks folded.
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            for app in ["ISEKAI Companion", "ISEKAI LocalLine"] {
                assert!(
                    text.contains(app),
                    "privacy-policy.{name}.md does not name {app}",
                );
            }
        }
    }

    /// **Where the relays run is stated in full.** The policy once said Tokyo
    /// only, while a relay was already running in San Jose (#297); a reader
    /// deciding about a transfer abroad needs both.
    #[test]
    fn both_documents_say_where_the_relays_are() {
        // Without the line breaks, which can fall inside a name, and as one
        // phrase: "Tokyo" alone is also in the operator's address.
        let folded = |text: &str| text.split_whitespace().collect::<String>();
        for (name, text, relays) in [
            (
                "ja",
                TEXT_JA,
                "リレーサーバは日本国内（東京）および米国（カリフォルニア州サンノゼ）",
            ),
            (
                "en",
                TEXT_EN,
                "relay servers in Japan (Tokyo) and the United States (San Jose, California)",
            ),
        ] {
            assert!(
                folded(text).contains(&folded(relays)),
                "privacy-policy.{name}.md does not say where the relays are",
            );
        }
    }

    /// **The chats ISEKAI LocalLine saves are in section 8**, and so is that
    /// signing out leaves them: the sentence before it says what signing out
    /// deletes, and on its own it reads as if nothing else were kept.
    #[test]
    fn both_documents_say_that_chats_stay_on_the_device() {
        // Without the line breaks, which can fall inside a phrase.
        let folded = |text: &str| text.split_whitespace().collect::<String>();
        for (name, text, phrases) in [
            (
                "ja",
                TEXT_JA,
                [
                    "ISEKAI LocalLine の場合: チャットの内容",
                    "ISEKAI LocalLine のチャットは、サインアウトしても端末に残ります。",
                ],
            ),
            (
                "en",
                TEXT_EN,
                [
                    "for ISEKAI LocalLine: your chats",
                    "Chats in ISEKAI LocalLine stay on the device after you sign out.",
                ],
            ),
        ] {
            let (_, rest) = text.split_once("## 8.").expect("no section 8");
            let (stored, _) = rest.split_once("## 9.").expect("no section 9");
            for phrase in phrases {
                assert!(
                    folded(stored).contains(&folded(phrase)),
                    "section 8 of privacy-policy.{name}.md does not say: {phrase}",
                );
            }
        }
    }

    /// **What reaches the contact address is covered too**: what arrives with a
    /// message (section 3), what it is used for (4), who holds it and where (6
    /// and 10), and for how long (7). The Android applications open a draft to
    /// that address (`Feedback.kt`), so what the draft holds is part of it.
    #[test]
    fn both_documents_cover_what_people_write_to_us() {
        // Without the line breaks, which can fall inside a phrase.
        let folded = |text: &str| text.split_whitespace().collect::<String>();
        for (name, text, phrases) in [
            (
                "ja",
                TEXT_JA,
                [
                    (3, "送信元のメールアドレス"),
                    (3, "アプリの名前と版、Android の版だけをあらかじめ記載します。"),
                    (4, "お問い合わせ、ご意見および第 9 節の請求への対応"),
                    (6, "| Microsoft Corporation | 米国 | 第 3.8 節の情報 |"),
                    (7, "| お問い合わせの際にいただく情報（第 3.8 節） | 取得から3年 |"),
                    (10, "メールサービスの提供事業者により**米国**において保管されます。"),
                ],
            ),
            (
                "en",
                TEXT_EN,
                [
                    (3, "the email address you write from"),
                    (3, "Only the name and version of the application and the version of Android are filled in"),
                    (4, "To answer your enquiries, feedback and requests under section 9"),
                    (6, "| Microsoft Corporation | United States | the information in section 3.8 |"),
                    (7, "| What you send when you write to us (section 3.8) | 3 years from when we receive it |"),
                    (10, "is stored in **the United States** by our email provider."),
                ],
            ),
        ] {
            for (section, phrase) in phrases {
                let (_, rest) = text
                    .split_once(&format!("\n## {section}. "))
                    .expect("the section is there");
                let (body, _) = rest
                    .split_once(&format!("\n## {}. ", section + 1))
                    .expect("the next section is there");
                assert!(
                    folded(body).contains(&folded(phrase)),
                    "section {section} of privacy-policy.{name}.md does not say: {phrase}",
                );
            }
        }
    }

    /// Nothing is still waiting to be filled in.
    ///
    /// This replaces a check that the placeholders were *present*, which passed
    /// for the wrong reason: the note at the top of the draft mentioned `{{...}}`
    /// itself, so the check matched the note rather than any unfilled field and
    /// would have kept passing after every field was filled. Reading the two
    /// documents as they will be published is the useful direction.
    ///
    /// **A question left for somebody counts as unfilled too.** #608 carried
    /// `[TO CONFIRM: ...]` and `【要確認: ...】` while a contract was being
    /// signed, and this looked for `{{` alone, so it passed. Whitespace is
    /// taken out before looking, because the documents are wrapped by hand and
    /// a marker can sit across two lines. The marks are in capitals, so that
    /// "we may ask you to confirm" stays an ordinary sentence.
    #[test]
    fn nothing_is_left_to_fill_in() {
        for (name, text) in [("ja", TEXT_JA), ("en", TEXT_EN)] {
            let text: String = text.split_whitespace().collect();
            for mark in ["{{", "TOCONFIRM", "要確認", "TODO", "TBD", "FIXME"] {
                assert!(
                    !text.contains(mark),
                    "privacy-policy.{name}.md still has {mark:?} in it",
                );
            }
        }
    }

    /// The two renderings have to name the same operator and the same contact.
    ///
    /// They are edited separately and by different people, which is exactly how
    /// one ends up telling a reader to write to an address the other does not
    /// mention.
    #[test]
    fn both_documents_name_the_same_operator() {
        for (name, text) in [("ja", TEXT_JA), ("en", TEXT_EN)] {
            assert!(
                text.contains("support@seera-networks.com"),
                "privacy-policy.{name}.md does not give the contact address",
            );
        }
        assert!(TEXT_JA.contains("セーラ・ネットワークス株式会社"));
        assert!(TEXT_EN.contains("SEERA Networks"));
    }

    /// **Each rendering has to be the one it says it is.** Every test above
    /// reads `TEXT_JA` and `TEXT_EN` directly, so nothing held `text()` to
    /// returning them — a `Language` that handed back the wrong document, or
    /// an empty one, would have passed the whole suite while showing somebody
    /// a policy in a language they did not choose. (cargo-mutants found this:
    /// `replace Language::text -> &'static str with ""` was missed.)
    #[test]
    fn a_language_hands_back_its_own_document() {
        assert!(Language::Japanese.text().contains("プライバシーポリシー"));
        assert!(Language::English.text().contains("Privacy Policy"));
        assert_ne!(Language::Japanese.text(), Language::English.text());
        // And not the other one's, which "contains" alone would allow if the
        // documents ever quoted each other.
        assert!(!Language::Japanese
            .text()
            .starts_with("# ISEKAI link Privacy"));
    }

    /// The link under the policy is the one that stays current, and following
    /// it must not land on the document the reader just switched away from.
    #[test]
    fn each_link_points_at_the_text_beside_it() {
        assert!(Language::Japanese.url().ends_with("privacy-policy.ja.md"));
        assert!(Language::English.url().ends_with("privacy-policy.en.md"));
        assert_eq!(Language::Japanese.toggled().url(), Language::English.url());
    }

    /// **The environment is process-wide**, and two tests that each point
    /// `XDG_CONFIG_HOME` at their own directory will take each other's.
    ///
    /// It passed under `cargo test` and failed the moment cargo-mutants ran
    /// the same suite — the ordering had been doing the work. Held rather than
    /// hoped for.
    ///
    /// Poisoning is ignored on purpose: a panic in one of these tests has
    /// already failed that test, and turning it into a second, confusing
    /// failure in the other helps nobody.
    ///
    /// **And it puts back what it found.** The directory it points at is a
    /// `TempDir` that is deleted when the test ends, so leaving the variable
    /// behind would aim anything added to this binary later at a path that no
    /// longer exists -- a failure that depends on test order, which is what
    /// this exists to stop.
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    struct OwnedEnvironment {
        _held: std::sync::MutexGuard<'static, ()>,
        was: Option<std::ffi::OsString>,
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    impl Drop for OwnedEnvironment {
        fn drop(&mut self) {
            match &self.was {
                Some(was) => std::env::set_var("XDG_CONFIG_HOME", was),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    fn config_dir_to_itself(dir: &std::path::Path) -> OwnedEnvironment {
        static ENVIRONMENT: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let held = ENVIRONMENT.lock().unwrap_or_else(|e| e.into_inner());
        let was = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", dir);
        OwnedEnvironment { _held: held, was }
    }

    /// **Recorded, read back, and forgotten** — the three together, because
    /// separately none of them says anything: a `save` that wrote nowhere and
    /// a `load` that always answered `None` agree with each other perfectly.
    ///
    /// (On Windows and macOS the directory comes from `APPDATA` and `HOME`
    /// instead, which is why this is `cfg`-gated rather than written three
    /// times.)
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    #[test]
    fn an_agreement_is_written_down_read_back_and_withdrawn() {
        let dir = tempfile::tempdir().expect("a place to keep it");
        let _environment = config_dir_to_itself(dir.path());
        let app = "test-app";

        // Nothing recorded yet, which is the state every first run is in.
        assert!(load(app).is_none());
        assert!(needs_agreement(load(app).as_ref()));

        let written = save(app, Language::Japanese).expect("recorded");
        // **Where it landed, not just that it round-trips.** A `config_dir`
        // that answered with a relative path would save and load perfectly
        // well against the working directory — which is the one place an
        // agreement must not live, since it would then depend on where the
        // program was started from. (cargo-mutants: `replace config_dir with
        // Ok(Default::default())` was missed until this line.)
        let expected = dir
            .path()
            .join("isekai-link")
            .join(format!("{app}-privacy-consent.json"));
        assert!(expected.is_file(), "nothing at {}", expected.display());
        assert_eq!(written.version, VERSION);
        assert_eq!(written.language, "ja");
        // **The timestamp is the evidence half of the record**, so it has to
        // be a time rather than whatever was cheapest to produce.
        assert!(
            time::OffsetDateTime::parse(
                &written.accepted_at,
                &time::format_description::well_known::Rfc3339,
            )
            .is_ok(),
            "accepted_at is {:?}",
            written.accepted_at,
        );

        let read = load(app).expect("what was just written");
        assert_eq!(read.version, written.version);
        assert_eq!(read.accepted_at, written.accepted_at);
        assert!(!needs_agreement(Some(&read)));

        // **Another program's answer is not this one's.** Two programs on one
        // machine are two installations to the person running them.
        assert!(load("another-app").is_none());

        forget(app).expect("withdrawn");
        assert!(load(app).is_none(), "the record outlived the withdrawal");
        // Withdrawing what is not there is the state it asks for, not an error
        // -- a second `--withdraw-privacy-consent` must not fail.
        forget(app).expect("withdrawing nothing");
    }

    /// **"Nothing to remove" is not the same as "could not remove it."** Only
    /// the first is the state a withdrawal asks for; reporting the second as
    /// success tells somebody their agreement is gone while the record is
    /// still there and the next run still proceeds.
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "ios")))]
    #[test]
    fn a_record_that_cannot_be_removed_is_reported() {
        let dir = tempfile::tempdir().expect("a place to keep it");
        let _environment = config_dir_to_itself(dir.path());
        let app = "undeletable-app";
        // A directory where the record goes: `remove_file` refuses it, with
        // something that is not `NotFound`.
        let path = dir
            .path()
            .join("isekai-link")
            .join(format!("{app}-privacy-consent.json"));
        std::fs::create_dir_all(&path).expect("a thing that is not a file");
        forget(app).expect_err("a record that is still there is not forgotten");
    }

    #[test]
    fn the_other_language_is_offered_by_name() {
        assert_eq!(Language::Japanese.other_label(), "English");
        assert_eq!(Language::English.other_label(), "日本語");
        assert_eq!(Language::Japanese.toggled(), Language::English);
    }

    /// **Both labels follow the text, not the machine.** The one naming the
    /// other language is in that language; the one naming this text is in
    /// this one. Captioning the Japanese policy "This text" is the small
    /// version of the mistake this whole module exists to avoid.
    #[test]
    fn each_rendering_names_itself_in_its_own_language() {
        assert_eq!(Language::Japanese.this_label(), "この文書");
        assert_eq!(Language::English.this_label(), "This text");
        for language in [Language::Japanese, Language::English] {
            assert_ne!(language.this_label(), language.other_label());
        }
    }
}
