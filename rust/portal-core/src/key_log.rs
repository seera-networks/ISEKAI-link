//! This Endpoint's own key history (key continuity, P4 and P6), for both
//! binaries: `--key-log` and what a start does with the history.
//!
//! **The same for a server and a client.** A key history and its rotation
//! are the Endpoint's, not its role's: an initiator's goes to the same
//! carriers (the Proxy, then Identity) in the same order as a target's, so
//! that one that later pins initiators finds it where it finds a target's.
//! The only difference is the certificate key: a server has one, and the
//! attestation a rotation sends names it; a client has none yet, and its
//! history goes without one ([`isekai_p2p::key_continuity::LiveCarriers`]).

use std::future::Future;
use std::path::Path;

use anyhow::Context;
use isekai_p2p::key_continuity::{
    check_password, Carrier, Handed, KdfParams, KeyContinuity, Status, SEAL_TARGET,
};
use isekai_p2p::P2pConfig;

/// What `--key-log` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLogAction {
    Status,
    Init,
    Check,
    ExportNext,
    Send,
    Rotate,
}

impl std::str::FromStr for KeyLogAction {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "status" => Ok(Self::Status),
            "init" => Ok(Self::Init),
            "check" => Ok(Self::Check),
            "export-next" => Ok(Self::ExportNext),
            "send" => Ok(Self::Send),
            "rotate" => Ok(Self::Rotate),
            other => Err(format!(
                "`{other}` is not a key-log action: status, init, check, export-next, send or \
                 rotate"
            )),
        }
    }
}

/// Refuse `--key-log-out` where it would be ignored, and `export-next`
/// without it, before anything is read or sent.
pub fn check_out(action: Option<KeyLogAction>, out: Option<&Path>) -> anyhow::Result<()> {
    match (action, out) {
        (Some(KeyLogAction::ExportNext), None) => {
            anyhow::bail!("--key-log export-next needs --key-log-out, the file to write")
        }
        (Some(KeyLogAction::ExportNext), Some(_)) | (_, None) => Ok(()),
        (_, Some(_)) => anyhow::bail!(
            "--key-log-out is where --key-log export-next writes, and this run exports nothing"
        ),
    }
}

/// The program the history belongs to, for what is said about it.
#[derive(Debug, Clone, Copy)]
pub struct Program {
    /// Its name, as a person types it: `portal-server`.
    pub name: &'static str,
    /// What "the next start" is for it, after "The next": `start of
    /// portal-server`, or `run of portal-client that connects`.
    pub next_start: &'static str,
}

/// A password from the terminal, never echoed. **Never from anywhere else**:
/// not an argument, not the environment, not a file -- each of those is the
/// password stored on the device, which is what sealing the next key exists
/// to avoid.
fn read_password(prompt: &str) -> anyhow::Result<zeroize::Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(zeroize::Zeroizing::new)
        .context("read the password from the terminal (this needs one)")
}

/// `--key-log`: the key history of the Endpoint whose key is at `key`.
///
/// `status`, `check`, `export-next` and `rotate` touch nothing but the files
/// beside the key, and never call `config`. `init` issues seq 1 locally
/// first and only then signs in (`config`) to hand it over, so a sign-in
/// that fails costs nothing: the statement is kept, and the next start
/// sends it. `send` signs in and hands it again, to a carrier that refused
/// it for good as well.
pub async fn run<F, Fut>(
    program: Program,
    key: &Path,
    out: Option<&Path>,
    action: KeyLogAction,
    config: F,
) -> anyhow::Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = anyhow::Result<P2pConfig>>,
{
    // Loaded, never generated: a key history for a key made a moment ago
    // would be the history of an Endpoint nobody has paired with.
    let endpoint = isekai_p2p::load_endpoint(key)
        .with_context(|| format!("no Endpoint key at {}", key.display()))?;
    let id = endpoint.endpoint_id();
    let kept = KeyContinuity::beside(key);
    match action {
        KeyLogAction::Status => {
            println!("endpoint id : {id}");
            println!("key         : {}", endpoint.alg());
            // As the apps' panels say it: a key rotated to with no history
            // beside it is not "not issued" (#533).
            let status = kept.status(id)?;
            println!(
                "key history : {}",
                isekai_p2p::key_continuity::app::standing(&endpoint, Ok(status)).status
            );
            if let Some(rotation) = kept.rotation(id)? {
                println!("key {rotation}");
            }
            if kept.next_key_path().exists() {
                println!("next key    : {} (sealed)", kept.next_key_path().display());
            }
        }
        KeyLogAction::Check => {
            let password = read_password("Password for the sealed next key: ")?;
            let checked = kept.check_next_key(id, password.as_bytes())?;
            println!(
                "The password opens the sealed next key, and it is the key the history commits \
                 to: {checked}."
            );
            if !checked.rotates_at_identity() {
                anyhow::bail!("this Endpoint's key history cannot move to a new key");
            }
        }
        KeyLogAction::ExportNext => {
            let out = out.expect("checked with the arguments");
            kept.export_next_key(id, out)?;
            println!(
                "Wrote the sealed next key to {}. It opens only with the password; keep it \
                 off this device, so that a new one can continue the history if this one is lost.",
                out.display()
            );
        }
        KeyLogAction::Init => {
            // Said before the password is asked for, not after.
            if let Status::Issued { seq, .. } = kept.status(id)? {
                anyhow::bail!("this Endpoint's key history is already issued (head at seq {seq})");
            }
            println!(
                "Issuing this Endpoint's key history. A new next key is made and sealed under a \
                 password, which is not stored anywhere: write it down somewhere safe. Without \
                 it the history cannot be continued, and continuing means pairing again."
            );
            let password = read_password("Password (at least 12 characters): ")?;
            // Before the second prompt and the second of sealing, not after.
            check_password(password.as_bytes())?;
            let again = read_password("The same password again: ")?;
            if *password != *again {
                anyhow::bail!("the two passwords differ; nothing was issued");
            }
            println!("Sealing the next key (about a second)...");
            let status = kept.issue_first(
                &endpoint,
                password.as_bytes(),
                KdfParams::calibrate(SEAL_TARGET),
            )?;
            println!("key history : {status}");
            println!("next key    : {} (sealed)", kept.next_key_path().display());

            let cfg = match config().await {
                Ok(cfg) => cfg,
                Err(e) => {
                    println!(
                        "Not handed over yet ({e:#}). It is kept, and the next {} sends it.",
                        program.next_start
                    );
                    return Ok(());
                }
            };
            say_handed(kept.hand_to_carriers(&cfg).await?)?;
        }
        KeyLogAction::Rotate => {
            // Steps 1-3, here and offline. The carriers are the next start's:
            // a session already running holds the keys it started with, and
            // goes on with them until it is restarted.
            println!(
                "Rotating this Endpoint to the sealed next key. Its password opens it, and a \
                 new next key is sealed under the same password."
            );
            let password = read_password("Password for the sealed next key: ")?;
            println!("Opening and sealing (a second or two)...");
            let rotation =
                kept.start_rotation(id, password.as_bytes(), KdfParams::calibrate(SEAL_TARGET))?;
            println!("key {rotation}");
            println!(
                "Nothing has been sent. The next {} (with the same --key) hands it to the proxy \
                 and then Identity; restart one that is running.",
                program.next_start
            );
        }
        KeyLogAction::Send => {
            if let Status::Unissued = kept.status(id)? {
                anyhow::bail!(
                    "this Endpoint's key history is not issued yet: `--key-log init` issues it"
                );
            }
            let cfg = config().await?;
            // A rotation whose answer was lost and that no start has settled
            // yet: settled here from the key history (the owner's sign-in),
            // or by which key Identity renews a token for (an Enrollment
            // Key). No rotation is sent.
            if let Some(settled) = kept.settle_unconfirmed(&cfg).await? {
                println!("key {}", settled.rotation);
                if let Some(said) = settled.identity {
                    println!("Identity    : {said}");
                }
            }
            let handed = kept.hand_again(&cfg).await?;
            if handed.is_empty() {
                println!("Both carriers hold the history already; nothing was sent.");
            }
            say_handed(handed)?;
            println!("key history : {}", kept.status(id)?);
        }
    }
    Ok(())
}

/// One line per carrier, and an error when one of them needs a person.
fn say_handed(handed: Vec<(Carrier, Handed)>) -> anyhow::Result<()> {
    let mut attention = false;
    for (carrier, handed) in handed {
        println!("{carrier:<11} : {handed}");
        attention |= handed.needs_attention();
    }
    if attention {
        anyhow::bail!("this Endpoint's key history needs a person to look at it");
    }
    Ok(())
}

/// Say where the key history stands, and hand it to whatever does not hold
/// it yet. **Spawned beside the run, never in its way**: a carrier that is
/// down, or one that does not take histories yet, costs a line in the log.
///
/// **An unissued history is said at every start**, as a warning. Only the
/// statements from seq 1 on protect the Endpoint: a key taken before seq 1
/// is issued can write the history itself, and a peer that pins this
/// Endpoint later starts from whatever is there by then.
pub async fn keep_key_history(program: Program, cfg: P2pConfig, key: std::path::PathBuf) {
    let kept = KeyContinuity::beside(&key);
    let status = match kept.status(cfg.endpoint.endpoint_id()) {
        Ok(status) => status,
        Err(e) => return tracing::warn!("key history: {e}"),
    };
    match &status {
        Status::Unissued if cfg.endpoint.is_first_key() => tracing::warn!("{}", unissued(program)),
        // A key rotated to: the history exists, at the carriers; only this
        // device lacks it. Nothing to warn about at every start (#533).
        Status::Unissued => tracing::info!(
            "key history: {}",
            isekai_p2p::key_continuity::app::standing(&cfg.endpoint, Ok(status.clone())).status
        ),
        // Nothing to send. A carrier that refused for good is said once a
        // start, as a fact rather than a fault.
        Status::Issued {
            waiting_for,
            refused_by,
            ..
        } if waiting_for.is_empty() => {
            if !refused_by.is_empty() {
                tracing::info!("key history: {status}");
            }
        }
        Status::Issued { .. } => match kept.hand_to_carriers(&cfg).await {
            Ok(handed) => {
                for (carrier, handed) in handed {
                    if handed.needs_attention() {
                        tracing::error!("key history, {carrier}: {handed}");
                    } else {
                        tracing::info!("key history, {carrier}: {handed}");
                    }
                }
            }
            Err(e) => tracing::warn!("key history: {e}"),
        },
    }
}

/// What a start says while seq 1 is not issued.
fn unissued(program: Program) -> String {
    format!(
        "this Endpoint's key history is not issued: whoever holds its original key can still \
         write it. Run `{} --key-log init` (with the same --key) to issue it",
        program.name
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_parse_and_an_unknown_one_names_the_rest() {
        assert_eq!("status".parse(), Ok(KeyLogAction::Status));
        assert_eq!("init".parse(), Ok(KeyLogAction::Init));
        assert_eq!("check".parse(), Ok(KeyLogAction::Check));
        assert_eq!("export-next".parse(), Ok(KeyLogAction::ExportNext));
        assert_eq!("send".parse(), Ok(KeyLogAction::Send));
        assert_eq!("rotate".parse(), Ok(KeyLogAction::Rotate));
        let e = "rotat".parse::<KeyLogAction>().unwrap_err();
        assert!(e.contains("rotate"), "{e}");
    }

    #[test]
    fn the_out_file_goes_with_export_next_and_nothing_else() {
        let out = Path::new("n.json");
        assert!(check_out(None, None).is_ok());
        assert!(check_out(Some(KeyLogAction::Status), None).is_ok());
        assert!(check_out(Some(KeyLogAction::ExportNext), Some(out)).is_ok());
        assert!(check_out(Some(KeyLogAction::ExportNext), None).is_err());
        assert!(check_out(Some(KeyLogAction::Rotate), Some(out)).is_err());
        assert!(check_out(None, Some(out)).is_err());
    }

    #[test]
    fn the_reminder_names_the_program_to_run() {
        let line = unissued(Program {
            name: "portal-client",
            next_start: "run of portal-client that connects",
        });
        assert!(line.contains("`portal-client --key-log init`"), "{line}");
    }
}
