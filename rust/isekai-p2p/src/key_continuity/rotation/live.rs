//! The real carriers, and what a start does with a rotation.
//!
//! **A rotation goes on when its Endpoint starts, before its session stands
//! up**, and nowhere else. Every step changes which key signs what, and a
//! session that has started holds its keys for its whole life: one that moved
//! on underneath it would attest with a key the Proxy no longer takes, or sign
//! PoP with one Identity has retired. So the steps run first, the Endpoint is
//! loaded again with the keys they leave in use, and the session starts with
//! those.

use std::path::Path;

use isekai_p2p_core::attestation::attest_with;
use isekai_p2p_core::proxy::ProxyError;
use isekai_p2p_core::seal::NextKey;
use serde_json::value::RawValue;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::{CurrentKey, RotateAnswer, RotationCarriers};
use crate::config::P2pConfig;
use crate::key_continuity::{Handed, KeyContinuity};

/// The Proxy and Identity, as `cfg` reaches them, for an Endpoint whose
/// certificate key has the SPKI digest `spki_sha256` -- or that keeps none.
pub struct LiveCarriers<'a> {
    cfg: &'a P2pConfig,
    spki_sha256: Option<String>,
}

impl<'a> LiveCarriers<'a> {
    /// `spki_sha256` is of this device's certificate key
    /// ([`crate::endpoint_cert::spki_sha256`]): the attestation step 4 sends
    /// names it.
    ///
    /// **`None` for an Endpoint that keeps no certificate key**, which today
    /// is an initiator: the Proxy issues certificates for a target's
    /// listener only (Proxy spec §8.6.2). Its history goes without an
    /// attestation. Should initiators come to hold certificates, theirs is
    /// passed here, and the rotation attests it as a target's does.
    pub fn new(cfg: &'a P2pConfig, spki_sha256: Option<String>) -> Self {
        Self { cfg, spki_sha256 }
    }
}

impl RotationCarriers for LiveCarriers<'_> {
    /// **The attestation names the certificate the Proxy holds**, and the
    /// Proxy refuses one that does not (its hostname and SPKI are checked
    /// against the live certificate):
    ///
    /// - one for this device's certificate key: attested by the new key;
    /// - none, or one that has expired, or the Proxy issues no certificates
    ///   at all: the history goes without an
    ///   attestation, which the Proxy allows when there is nothing to attest,
    ///   and the session's certificate is then issued with the new key's;
    /// - one for some other key -- this device's was lost: nothing is handed
    ///   over. The new key does not vouch for a key this device no longer
    ///   holds. The session issues a certificate for the key it has, and the
    ///   next start goes on;
    /// - any live one, for an Endpoint that keeps no certificate key: nothing
    ///   is handed over either, for the same reason, and each start says so.
    ///   It is not what an initiator meets today, and the history stays here
    ///   until it is sent.
    async fn publish(&self, statements: &[&RawValue], new_key: &NextKey) -> Handed {
        let token = match crate::config::issue_endpoint_token(self.cfg).await {
            Ok(token) => token,
            Err(e) => return Handed::Failed(format!("no endpoint token: {e}")),
        };
        let proxy = match crate::config::proxy_client(self.cfg, &token.endpoint_token) {
            Ok(proxy) => proxy,
            Err(e) => return Handed::Failed(format!("{e:#}")),
        };
        // `None` from a Proxy that issues no certificates: it holds none, and
        // takes the history without an attestation, as the hand-over at
        // start does.
        let params = match proxy.certificate_parameters().await {
            Ok(params) => params,
            Err(e) => return Handed::Failed(e.to_string()),
        };
        let now = OffsetDateTime::now_utc();
        // A time that does not parse is taken as live: the attestation is then
        // sent, and the Proxy says if it is wrong.
        let live = params
            .as_ref()
            .and_then(|p| p.certificate.as_ref())
            .filter(|held| {
                OffsetDateTime::parse(&held.not_after, &Rfc3339).map_or(true, |until| until > now)
            });
        let attestation = match attesting(
            live.map(|held| held.spki_sha256.as_str()),
            self.spki_sha256.as_deref(),
        ) {
            Ok(None) => None,
            Ok(Some(ours)) => Some(attest_with(
                self.cfg.endpoint.endpoint_id(),
                new_key,
                &params
                    .as_ref()
                    .expect("a held certificate came with them")
                    .hostname,
                ours,
                &super::rfc3339(now + crate::endpoint_cert::ATTESTATION_LIFETIME),
            )),
            Err(why) => return Handed::Failed(why.to_owned()),
        };
        match proxy
            .publish_key_log(statements, attestation.as_ref())
            .await
        {
            Ok(Some(published)) => Handed::Accepted { seq: published.seq },
            Ok(None) => Handed::NotYet,
            Err(e @ ProxyError::Problem { status: 409, .. })
                if e.kind() == Some("key-log-conflict") =>
            {
                Handed::Fork(e.to_string())
            }
            Err(e) => Handed::Failed(e.to_string()),
        }
    }

    async fn rotate(&self, statement: &RawValue, new_key: &NextKey) -> RotateAnswer {
        crate::config::rotate_endpoint_key(self.cfg, new_key, statement).await
    }

    async fn current_key(&self, new_key: NextKey) -> CurrentKey {
        crate::config::current_endpoint_key(self.cfg, new_key).await
    }
}

/// Which certificate key the attestation names, from the SPKI digest of the
/// live certificate the Proxy holds (`held`) and of this device's
/// certificate key (`ours`): `Ok(None)` to send the history without one, and
/// `Err` to send nothing ([`LiveCarriers::publish`] has the cases).
fn attesting<'a>(
    held: Option<&str>,
    ours: Option<&'a str>,
) -> Result<Option<&'a str>, &'static str> {
    match (held, ours) {
        (None, _) => Ok(None),
        (Some(held), Some(ours)) if held == ours => Ok(Some(ours)),
        (Some(_), None) => Err(
            "the Proxy holds a certificate for this Endpoint, and this program keeps no \
             certificate key: the new key does not vouch for a key this device does not hold, so \
             nothing is handed over",
        ),
        (Some(_), Some(_)) => Err(
            "the Proxy's certificate for this Endpoint is for another certificate key than this \
             device's, and the new key does not vouch for a key this device does not hold: this \
             start issues a certificate for the one it has, and the next hands the rotation over",
        ),
    }
}

/// **What a start does with a rotation kept beside `key_path`**, before its
/// session stands up: take it as far as the carriers let it
/// ([`KeyContinuity::advance_rotation`]), put the new key in place once the
/// old one may go ([`KeyContinuity::put_rotated_key_in_place`]), and return
/// `cfg` with the Endpoint loaded again -- with the keys that leaves in use.
///
/// `cert_key_path` is this device's certificate key, which step 4's
/// attestation names (it is generated here if it is not there yet, as the
/// session would). `None` for an Endpoint that keeps none -- an initiator --
/// whose history goes without an attestation ([`LiveCarriers::new`]).
///
/// **Never fatal.** Each step that fails is logged, and the session starts
/// with the keys the rotation is at: a carrier that is down costs a start's
/// worth of waiting, and nothing more.
///
/// **One process at a time**, by a lock beside the rotation file
/// (`<key>.rotation.json.lock`), held until the key is loaded again. Two
/// clients started together on one key would otherwise both send the
/// rotation to Identity, and the second, signed with a key Identity has just
/// retired, would read as a refusal. The second waits, and finds the
/// rotation where the first left it. A lock that cannot be taken skips the
/// rotation for this start.
///
/// **The Endpoint Token Identity answers a rotation with is dropped.** It
/// carries the narrowing of the token session (Identity spec §4.4.7), and a
/// start asks for its own with the same narrowing (`cfg.narrowing`), as every
/// start does.
pub async fn carry_rotation_on(
    mut cfg: P2pConfig,
    key_path: &Path,
    cert_key_path: Option<&Path>,
) -> P2pConfig {
    let kept = KeyContinuity::beside(key_path);
    let id = cfg.endpoint.endpoint_id().to_owned();
    match kept.rotation(&id) {
        Ok(Some(_)) => {}
        Ok(None) => return cfg,
        // Said by the loader already, which went on with the key filed.
        Err(_) => return cfg,
    }
    let Some(_held) = hold_rotation(kept.rotation_path()).await else {
        return cfg;
    };
    let now = OffsetDateTime::now_utc();
    let spki_sha256 = cert_key_path
        .map(|path| {
            crate::endpoint_cert::load_or_generate_cert_key(path)
                .map(|key| crate::endpoint_cert::spki_sha256(&key))
        })
        .transpose();
    match spki_sha256 {
        Ok(spki_sha256) => {
            let carriers = LiveCarriers::new(&cfg, spki_sha256);
            match kept.advance_rotation(&id, &carriers, now).await {
                Ok(Some(advanced)) => {
                    if let Some(handed) = &advanced.proxy {
                        say(
                            handed.needs_attention(),
                            format!("key rotation, proxy: {handed}"),
                        );
                    }
                    if let Some(said) = &advanced.identity {
                        tracing::warn!("key rotation, Identity: {said}");
                    }
                    let stuck = matches!(advanced.rotation.phase, super::Phase::Stuck { .. });
                    say(stuck, format!("key {}", advanced.rotation));
                }
                Ok(None) => {}
                Err(e) => tracing::error!("key rotation: {e}"),
            }
        }
        Err(e) => tracing::warn!(
            "key rotation: not handed over this start, for want of the certificate key: {e}"
        ),
    }
    match kept.put_rotated_key_in_place(key_path, &id, now) {
        Ok(true) => tracing::info!(
            path = %key_path.display(),
            "key rotation: the new key is in place, and the old one is gone"
        ),
        Ok(false) => {}
        Err(e) => tracing::error!("key rotation: the new key could not be put in place: {e}"),
    }
    match crate::config::load_endpoint(key_path) {
        Ok(endpoint) if endpoint.endpoint_id() == id => cfg.endpoint = endpoint,
        Ok(endpoint) => tracing::error!(
            "key rotation: the key at {} is now {}'s, not {id}'s; going on as {id}",
            key_path.display(),
            endpoint.endpoint_id()
        ),
        Err(e) => tracing::error!("key rotation: {e:#}; going on with the keys loaded at start"),
    }
    cfg
}

/// Wait for the lock beside `rotation`, and hold it while the returned file
/// is open. `None`, said, if it cannot be taken.
async fn hold_rotation(rotation: &Path) -> Option<std::fs::File> {
    let mut path = rotation.as_os_str().to_owned();
    path.push(".lock");
    let path = std::path::PathBuf::from(path);
    let shown = path.display().to_string();
    let held = tokio::task::spawn_blocking(move || {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)?;
        file.lock()?;
        Ok::<_, std::io::Error>(file)
    })
    .await;
    match held {
        Ok(Ok(file)) => Some(file),
        Ok(Err(e)) => {
            tracing::warn!(
                "key rotation: not carried on this start, for want of the lock {shown}: {e}"
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                "key rotation: not carried on this start, for want of the lock {shown}: {e}"
            );
            None
        }
    }
}

fn say(attention: bool, line: String) {
    if attention {
        tracing::error!("{line}");
    } else {
        tracing::info!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::{attesting, hold_rotation};

    /// The lock is held while its file is open, and free once it is dropped:
    /// a second process's attempt fails in between.
    #[tokio::test]
    async fn a_rotation_is_held_by_one_process_at_a_time() {
        let dir = std::env::temp_dir().join(format!("rotation-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rotation = dir.join("k.pem.rotation.json");
        let lock = dir.join("k.pem.rotation.json.lock");

        let held = hold_rotation(&rotation).await.expect("taken");
        let other = std::fs::File::open(&lock).unwrap();
        assert!(matches!(
            other.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(held);
        other.try_lock().expect("free once dropped");
        drop(other);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The attestation names the certificate the Proxy holds, and only a key
    /// this device keeps: none held is no attestation, with a certificate key
    /// or without one (an initiator); one held for another key, or for any
    /// key when this device keeps none, sends nothing.
    #[test]
    fn the_attestation_names_only_a_certificate_this_device_holds_the_key_of() {
        assert_eq!(attesting(None, Some("ours")), Ok(None));
        assert_eq!(attesting(None, None), Ok(None));
        assert_eq!(attesting(Some("ours"), Some("ours")), Ok(Some("ours")));
        let other = attesting(Some("theirs"), Some("ours")).unwrap_err();
        assert!(other.contains("another certificate key"), "{other}");
        let none = attesting(Some("theirs"), None).unwrap_err();
        assert!(none.contains("keeps no certificate key"), "{none}");
    }
}
