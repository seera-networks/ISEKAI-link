//! The Endpoint key both binaries load or make: `--key`, and `--key-alg` for
//! what a new one is.

use std::path::Path;

use isekai_p2p::agent::EndpointIdentity;
use isekai_p2p::KeyAlg;

/// This Endpoint's own key history, driven from an app's screen.
pub use isekai_p2p::key_continuity::app as key_history;
/// A key kept elsewhere moved into a key file, and a key file forgotten with
/// everything beside it -- for the phone app, which kept its key elsewhere
/// before key continuity P8c.
pub use isekai_p2p::{adopt_endpoint_key, forget_endpoint, load_endpoint};

/// What `--key-alg` says in `--help`, and what this file accepts.
pub const KEY_ALGS: &str = "es256 or ml-dsa-65";

/// Load the Endpoint whose key is at `path`, or make one of the algorithm
/// `alg` (ES256 when not given) if there is none.
///
/// **`alg` chooses a new key, and is refused for a first key of another
/// kind** rather than ignored: someone who asked for ML-DSA-65 and got the
/// ES256 key already on disk -- or one another start made at the same moment
/// -- would believe the Endpoint is one it is not. Moving a key to ML-DSA-65
/// is a rotation (`--key-log`), which keeps the Endpoint; a new key would be
/// a new Endpoint. **A key rotated to is not checked**: it is the same
/// Endpoint, and a service whose command line still says `--key-alg es256`
/// keeps starting after the rotation that `--key-log` advises.
pub fn load_or_generate(path: &Path, alg: Option<KeyAlg>) -> anyhow::Result<EndpointIdentity> {
    check(alg)?;
    let endpoint = isekai_p2p::load_or_generate_endpoint_with(path, alg.unwrap_or(KeyAlg::Es256))?;
    if let Some(asked) = alg {
        anyhow::ensure!(
            !endpoint.is_first_key() || endpoint.alg() == asked,
            "{}",
            mismatch(path, endpoint.alg(), asked)
        );
    }
    Ok(endpoint)
}

/// A key for one run that is never written (`--agent`), of the algorithm
/// `alg` (ES256 when not given).
pub fn generate(alg: Option<KeyAlg>) -> anyhow::Result<EndpointIdentity> {
    check(alg)?;
    Ok(EndpointIdentity::generate_with(
        alg.unwrap_or(KeyAlg::Es256),
    )?)
}

/// Refuse an algorithm no new Endpoint key is made as, before anything is
/// read or written.
fn check(alg: Option<KeyAlg>) -> anyhow::Result<()> {
    match alg {
        None | Some(KeyAlg::Es256) | Some(KeyAlg::MlDsa65) => Ok(()),
        Some(other) => anyhow::bail!("--key-alg {other}: a new Endpoint key is {KEY_ALGS}"),
    }
}

/// Why `--key-alg` was refused, and **the way on that exists in that
/// direction** (#508): a rotation moves a key to ML-DSA-65 -- every next key
/// is sealed as one, and Identity never rotates to ES256 -- so it is the way
/// from ES256 to ML-DSA-65 and no way back.
fn mismatch(path: &Path, held: KeyAlg, asked: KeyAlg) -> String {
    let way_on = match asked {
        KeyAlg::MlDsa65 => format!(
            "to move it to {asked}, rotate it with --key-log (init, then rotate), which keeps \
             the Endpoint"
        ),
        _ => format!(
            "nothing moves an Endpoint back to {asked}: a rotation only goes to ML-DSA-65. An \
             {asked} key would be a new Endpoint -- a new key file and ID, registered and \
             paired again"
        ),
    };
    format!(
        "the Endpoint key at {} is already {held}, and --key-alg {asked} only chooses what a \
         new key is. Drop --key-alg to use this key; {way_on}",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "portal-core-endpoint-key-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("k.pem")
    }

    /// A new key is what was asked for; asked again it loads; asked for as
    /// another kind it is refused, and the key is left as it was.
    #[test]
    fn a_new_key_is_the_kind_asked_for_and_a_kept_one_is_not_changed() {
        let path = scratch("kinds");
        let made = load_or_generate(&path, Some(KeyAlg::MlDsa65)).unwrap();
        assert_eq!(made.alg(), KeyAlg::MlDsa65);
        assert_eq!(
            load_or_generate(&path, Some(KeyAlg::MlDsa65))
                .unwrap()
                .endpoint_id(),
            made.endpoint_id()
        );
        assert_eq!(
            load_or_generate(&path, None).unwrap().endpoint_id(),
            made.endpoint_id()
        );
        let e = load_or_generate(&path, Some(KeyAlg::Es256))
            .unwrap_err()
            .to_string();
        assert!(e.contains("already ML-DSA-65"), "{e}");
        // No rotation reaches ES256, so none is advised (#508).
        assert!(!e.contains("--key-log"), "{e}");
        assert!(e.contains("new Endpoint"), "{e}");
        assert_eq!(
            isekai_p2p::load_endpoint(&path).unwrap().endpoint_id(),
            made.endpoint_id()
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// An ES256 first key asked to be ML-DSA-65 is pointed at the rotation
    /// that gets it there.
    #[test]
    fn an_es256_key_asked_for_as_ml_dsa_is_pointed_at_a_rotation() {
        let path = scratch("to-ml-dsa");
        load_or_generate(&path, None).unwrap();
        let e = load_or_generate(&path, Some(KeyAlg::MlDsa65))
            .unwrap_err()
            .to_string();
        assert!(e.contains("already ES256"), "{e}");
        assert!(e.contains("--key-log (init, then rotate)"), "{e}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A key rotated to is the same Endpoint, whatever `--key-alg` says: a
    /// service started with `--key-alg es256` keeps starting after its key
    /// was moved to ML-DSA-65.
    #[test]
    fn a_key_rotated_to_is_not_held_to_the_flag() {
        let path = scratch("rotated");
        let first = load_or_generate(&path, Some(KeyAlg::Es256)).unwrap();
        // What putting the rotated key in place leaves: an ML-DSA key under
        // the ID the first key named.
        let rotated = isekai_p2p::agent::EndpointIdentity::generate_with(KeyAlg::MlDsa65).unwrap();
        std::fs::write(&path, rotated.key().to_key_file().unwrap().as_bytes()).unwrap();
        let loaded = load_or_generate(&path, Some(KeyAlg::Es256)).unwrap();
        assert_eq!(loaded.endpoint_id(), first.endpoint_id());
        assert_eq!(loaded.alg(), KeyAlg::MlDsa65);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn the_default_is_es256_and_ml_dsa_87_is_not_made() {
        let path = scratch("default");
        assert_eq!(load_or_generate(&path, None).unwrap().alg(), KeyAlg::Es256);
        assert!(load_or_generate(&scratch("87"), Some(KeyAlg::MlDsa87)).is_err());
        assert!(!scratch("87").exists());
        assert_eq!(generate(None).unwrap().alg(), KeyAlg::Es256);
        assert_eq!(
            generate(Some(KeyAlg::MlDsa65)).unwrap().alg(),
            KeyAlg::MlDsa65
        );
        assert!(generate(Some(KeyAlg::MlDsa87)).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
