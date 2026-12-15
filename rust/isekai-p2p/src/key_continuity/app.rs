//! This Endpoint's own key history, for an app that drives it from a screen
//! rather than from a command line: the phone apps' FFIs (key continuity
//! P8c). What `camera-ui`'s panel and `portal-client --key-log` do, as
//! functions that answer in sentences a screen can show.
//!
//! Every function takes the path of the Endpoint key, and reads the key and
//! what is kept beside it there ([`KeyContinuity::beside`]). **None of them
//! makes a key**: a key history for a key made a moment ago would be the
//! history of an Endpoint nobody has paired with.

use std::path::Path;

use super::{KdfParams, KeyContinuity, Status, SEAL_TARGET};
use crate::P2pConfig;

/// Where this Endpoint's key history stands, for a screen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    /// There is a key. Without one there is nothing to keep a history of,
    /// and the rest says so.
    pub keyed: bool,
    /// Where the history stands, in words.
    pub status: String,
    /// **No statement yet**: whoever holds the original key can still write
    /// the history. What the screen offers to fix, with a password.
    pub unissued: bool,
    /// A carrier refused the head for good. Sending it again is offered.
    pub refused: bool,
    /// A rotation that is under way, in words.
    pub rotation: Option<String>,
    /// What handing the history over just now said, a line per carrier.
    pub said: Vec<String>,
}

/// Where the history kept beside `key_path` stands -- **handing it over
/// first with `hand_over`**, if given, to whichever carrier has not taken it
/// yet. What an app calls when its screen for this is shown, and after a
/// connect: it is how a history issued while offline reaches the Proxy.
pub async fn view(key_path: &Path, hand_over: Option<&P2pConfig>) -> View {
    let id = match crate::load_endpoint(key_path) {
        Ok(endpoint) => endpoint.endpoint_id().to_owned(),
        Err(_) => {
            return View {
                status: "no Endpoint key yet".to_owned(),
                ..View::default()
            }
        }
    };
    let kept = KeyContinuity::beside(key_path);
    let mut said = Vec::new();
    if let Some(cfg) = hand_over {
        let waiting = matches!(
            kept.status(&id),
            Ok(Status::Issued { waiting_for, .. }) if !waiting_for.is_empty()
        );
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
    let status = kept.status(&id);
    View {
        keyed: true,
        unissued: matches!(status, Ok(Status::Unissued)),
        refused: matches!(&status, Ok(Status::Issued { refused_by, .. }) if !refused_by.is_empty()),
        rotation: match kept.rotation(&id) {
            Ok(rotation) => rotation.map(|rotation| format!("Key {rotation}")),
            Err(e) => Some(format!("Key rotation unreadable: {e}")),
        },
        status: match status {
            Ok(status) => status.to_string(),
            Err(e) => format!("unreadable: {e}"),
        },
        said,
    }
}

/// Issue the history's first statement (seq 1), sealing the next key with
/// `password` -- typed twice, as `again`.
///
/// **About a second of work on purpose** (the sealing key is derived to cost
/// that on this device): call it off the main thread. Nothing is sent; a
/// [`view`] with a configuration hands the history over.
pub fn issue(key_path: &Path, password: &[u8], again: &[u8]) -> Result<(), String> {
    if password != again {
        return Err("The two passwords differ; nothing was issued.".to_owned());
    }
    // Before the second of sealing, not after it.
    super::check_password(password).map_err(|e| e.to_string())?;
    let endpoint = crate::load_endpoint(key_path)
        .map_err(|e| format!("no Endpoint key at {}: {e:#}", key_path.display()))?;
    KeyContinuity::beside(key_path)
        .issue_first(&endpoint, password, KdfParams::calibrate(SEAL_TARGET))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Whether `password` opens the sealed next key, in words: worth saying
/// before the day it is needed. About a second of work, like [`issue`].
pub fn check(key_path: &Path, password: &[u8]) -> String {
    let endpoint = match crate::load_endpoint(key_path) {
        Ok(endpoint) => endpoint,
        Err(e) => return format!("no Endpoint key at {}: {e:#}", key_path.display()),
    };
    match KeyContinuity::beside(key_path).check_next_key(endpoint.endpoint_id(), password) {
        Ok(checked) => format!("The password opens the sealed next key: {checked}."),
        Err(e) => e.to_string(),
    }
}

/// Copy the sealed next key to `dest`, for keeping off this device. It opens
/// only with the password.
pub fn export(key_path: &Path, dest: &Path) -> Result<(), String> {
    let endpoint = crate::load_endpoint(key_path)
        .map_err(|e| format!("no Endpoint key at {}: {e:#}", key_path.display()))?;
    KeyContinuity::beside(key_path)
        .export_next_key(endpoint.endpoint_id(), dest)
        .map_err(|e| e.to_string())
}

/// Hand the history to every carrier again, those that refused it included:
/// for a person who has fixed what a refusal was about. A line per carrier.
pub async fn send_again(key_path: &Path, cfg: &P2pConfig) -> Vec<String> {
    match KeyContinuity::beside(key_path).hand_again(cfg).await {
        Ok(handed) => handed
            .into_iter()
            .map(|(carrier, handed)| format!("{carrier}: {handed}"))
            .collect(),
        Err(e) => vec![e.to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "isekai-p2p-app-key-history-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("endpoint.pem")
    }

    /// No key: said, and nothing to do. A key: unissued until issued, then
    /// issued; the password opens what was sealed, and the sealed key can be
    /// exported. Issuing twice, or with two passwords, is refused.
    #[tokio::test]
    async fn a_key_history_is_issued_checked_and_exported() {
        let key = scratch("issue");
        let none = view(&key, None).await;
        assert!(!none.keyed, "{none:?}");
        assert!(!none.unissued);

        let endpoint = crate::load_or_generate_endpoint(&key).unwrap();
        let fresh = view(&key, None).await;
        assert!(fresh.keyed && fresh.unissued, "{fresh:?}");

        let password = b"correct horse battery staple";
        assert!(issue(&key, password, b"something else").is_err());
        assert!(view(&key, None).await.unissued, "nothing was issued");

        issue(&key, password, password).unwrap();
        let issued = view(&key, None).await;
        assert!(issued.keyed && !issued.unissued, "{issued:?}");
        assert!(issue(&key, password, password).is_err(), "issued once");

        assert!(check(&key, password).starts_with("The password opens"));
        assert!(!check(&key, b"not the password at all").starts_with("The password opens"));

        let out = key.with_file_name("exported.json");
        export(&key, &out).unwrap();
        let exported = std::fs::read_to_string(&out).unwrap();
        assert!(exported.contains(endpoint.endpoint_id()), "{exported}");
        let _ = std::fs::remove_dir_all(key.parent().unwrap());
    }

    /// A key kept elsewhere is adopted where there is none, and ignored where
    /// there is one; forgetting removes the key and everything beside it.
    #[tokio::test]
    async fn a_kept_key_is_adopted_once_and_forgotten_with_its_history() {
        let key = scratch("adopt");
        let old = isekai_p2p_core::endpoint::EndpointKey::generate();
        let pem = old.to_pkcs8_pem().unwrap();
        // Left by a key that is gone: not the adopted key's.
        let gone = isekai_p2p_core::endpoint::EndpointKey::generate();
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(crate::endpoint_id_path(&key), gone.derive_endpoint_id()).unwrap();
        let adopted = crate::adopt_endpoint_key(&key, &pem).unwrap();
        assert_eq!(adopted.endpoint_id(), old.derive_endpoint_id());
        assert!(crate::endpoint_id_path(&key).exists());

        let other = isekai_p2p_core::endpoint::EndpointKey::generate();
        let again = crate::adopt_endpoint_key(&key, &other.to_pkcs8_pem().unwrap()).unwrap();
        assert_eq!(
            again.endpoint_id(),
            adopted.endpoint_id(),
            "the key there stays"
        );
        assert!(crate::adopt_endpoint_key(&scratch("bad"), "not a key").is_err());

        issue(
            &key,
            b"correct horse battery staple",
            b"correct horse battery staple",
        )
        .unwrap();
        let kept = KeyContinuity::beside(&key);
        assert!(kept.log_path().exists() && kept.next_key_path().exists());
        crate::forget_endpoint(&key).unwrap();
        for gone in [
            key.as_path(),
            crate::endpoint_id_path(&key).as_path(),
            kept.log_path(),
            kept.next_key_path(),
        ] {
            assert!(!gone.exists(), "{}", gone.display());
        }
        crate::forget_endpoint(&key).unwrap();
        assert!(!view(&key, None).await.keyed);
        let _ = std::fs::remove_dir_all(key.parent().unwrap());
    }
}
