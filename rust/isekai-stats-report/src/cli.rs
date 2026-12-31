//! The command-line side, shared by `portal-client`, `portal-server` and
//! `isekai-companion` (`docs/usage_stats_plan.md` §4.2, §4.5): `--share-stats`,
//! `--reset-stats` and what `--stats` prints. The last of the three reports
//! under another name than its files have ([`commands_as`]).
//!
//! Everything here reads and writes the files on this device and nothing
//! else; none of it opens a connection.

use std::io::{BufRead as _, IsTerminal as _, Write as _};

use isekai_privacy::Language;
use time::OffsetDateTime;

use crate::local::{Choice, Local};
use crate::send::Sender;
use crate::session::{Session, describe};

/// What `--share-stats` was asked to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Share {
    /// Show the explainer, ask, and record the choice to share.
    On,
    /// Stop sharing, and delete what was not sent.
    Off,
    /// Say whether this application shares.
    Status,
    /// Print the reports that would be sent, as they would be sent.
    Show,
}

/// Reads `--share-stats`'s value, for argh's `from_str_fn`.
pub fn share(value: &str) -> Result<Share, String> {
    match value {
        "on" => Ok(Share::On),
        "off" => Ok(Share::Off),
        "status" => Ok(Share::Status),
        "show" => Ok(Share::Show),
        other => Err(format!(
            "--share-stats takes on, off, status or show, not {other:?}"
        )),
    }
}

/// Does what `--share-stats` or `--reset-stats` asked, and returns the exit
/// code; `None` when neither was given and the run goes on.
pub fn commands(app: &str, version: &str, share: Option<Share>, reset: bool) -> Option<i32> {
    commands_as(app, &Sender::new(app, version), share, reset)
}

/// [`commands`], for an application whose reports carry another name than its
/// files: see [`Session::start_as`].
pub fn commands_as(app: &str, sender: &Sender, share: Option<Share>, reset: bool) -> Option<i32> {
    if share.is_none() && !reset {
        return None;
    }
    let done = Local::here(app).and_then(|local| {
        if reset {
            local.reset_totals()?;
            eprintln!(
                "forgot {app}'s usage totals ({})",
                local.totals_path().display()
            );
        }
        match share {
            None => Ok(0),
            Some(Share::On) => turn_on(app, sender, &local),
            Some(Share::Off) => {
                local.stop_sharing()?;
                eprintln!(
                    "{app} does not share usage statistics any more; what was not sent yet is deleted"
                );
                Ok(0)
            }
            Some(Share::Status) => {
                status(app, &local)?;
                Ok(0)
            }
            Some(Share::Show) => {
                show(app, sender, &local)?;
                Ok(0)
            }
        }
    });
    Some(done.unwrap_or_else(|e| {
        eprintln!("Error: {e:#}");
        1
    }))
}

/// Shows the explainer and asks. **Only a person at a terminal can agree**:
/// sharing is a choice somebody makes, and a script piping `yes` is not that.
/// Nor is a `yes` to a text that went into a file, so stdout, which the text
/// is on, has to be the terminal as well.
fn turn_on(app: &str, sender: &Sender, local: &Local) -> anyhow::Result<i32> {
    if local.choice()?.shares() {
        eprintln!("{app} already shares usage statistics (--share-stats status)");
        return Ok(0);
    }
    let language = Language::preferred();
    println!("{}", isekai_privacy::stats::text(language));
    println!("({})", isekai_privacy::stats::url(language));
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        anyhow::bail!(
            "agreeing to share usage statistics needs a person at a terminal, reading: run \
             `{app} --share-stats on` in one, with nothing redirected, read the text it \
             prints, and answer"
        );
    }
    // The explainer says a report names the application, so say which name.
    if sender.app != app {
        match language {
            Language::Japanese => println!(
                "{app} のレポートの「アプリ」は {} になります。送るかどうかの選択は別々です。",
                sender.app
            ),
            Language::English => println!(
                "{app}'s reports name the application as {}. The choice to share is {app}'s own.",
                sender.app
            ),
        }
    }
    let question = match language {
        Language::Japanese => format!(
            "{app} から、上の利用統計を 1 日 1 回送りますか？ 送る場合は yes と入力してください: "
        ),
        Language::English => {
            format!("Share the usage statistics above from {app}, once a day? Type yes to agree: ")
        }
    };
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("yes") {
        local.share(language)?;
        eprintln!("{app} shares usage statistics from now on; --share-stats off stops it");
    } else {
        eprintln!("nothing changed: {app} does not share usage statistics");
    }
    Ok(0)
}

fn status(app: &str, local: &Local) -> anyhow::Result<()> {
    let choice = local.choice()?;
    eprintln!("{app}: usage statistics {}", describe(&choice));
    let pending = local.pending()?;
    if !pending.days.is_empty() {
        let days: Vec<&str> = pending.days.keys().map(String::as_str).collect();
        eprintln!("  not sent yet: {}", days.join(", "));
    }
    if let Some(at) = pending.next_try() {
        eprintln!("  the next try is not before {at}");
    }
    let totals = local.totals()?;
    match totals.since {
        Some(since) => eprintln!("  totals kept since {since} (--stats shows them)"),
        None => eprintln!("  no totals kept yet"),
    }
    Ok(())
}

/// The reports as they would go out, on stdout, so they can be read or
/// saved.
fn show(app: &str, sender: &Sender, local: &Local) -> anyhow::Result<()> {
    let choice = local.choice()?;
    if !matches!(choice, Choice::On(_)) {
        eprintln!(
            "{app}: usage statistics {}; nothing is sent",
            describe(&choice)
        );
    }
    let pending = local.pending()?;
    if pending.days.is_empty() {
        eprintln!("nothing waits to be sent");
        return Ok(());
    }
    let today = crate::local::day(OffsetDateTime::now_utc().date());
    for (period, day) in &pending.days {
        if *period >= today {
            eprintln!("{period} is still being counted; it is sent after the day ends (UTC):");
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&sender.report(period, day))?
        );
    }
    Ok(())
}

/// What `--stats` prints at the end of a run: this run's counts, then the
/// totals kept on this device.
pub fn print_stats(app: &str, session: &Session) {
    let this_run = isekai_stats::render(&isekai_stats::snapshot());
    if this_run.is_empty() {
        eprintln!("Counted this run: nothing.");
    } else {
        eprint!("Counted this run:\n{this_run}");
    }
    if !session.keeps() {
        eprintln!("(this run keeps no totals)");
        return;
    }
    match Local::here(app).and_then(|l| l.totals()) {
        Ok(totals) => {
            let shown = totals.groups.render();
            match (totals.since, shown.is_empty()) {
                (Some(since), false) => eprint!("Counted since {since}:\n{shown}"),
                _ => eprintln!("Counted on this device so far: nothing."),
            }
        }
        Err(e) => eprintln!("the totals could not be read: {e:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_four_words_and_nothing_else() {
        assert_eq!(share("on"), Ok(Share::On));
        assert_eq!(share("off"), Ok(Share::Off));
        assert_eq!(share("status"), Ok(Share::Status));
        assert_eq!(share("show"), Ok(Share::Show));
        assert!(share("yes").is_err());
        assert!(share("ON").is_err());
    }

    #[test]
    fn nothing_asked_means_the_run_goes_on() {
        assert_eq!(commands("portal-client", "0.11.0", None, false), None);
    }
}
