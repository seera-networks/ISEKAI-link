//! Shared configuration and Endpoint Token acquisition.
//!
//! A [`P2pConfig`] says how to reach the Identity API and the proxy, which Auth0
//! token authenticates to the Identity API, and which Endpoint key to prove
//! possession of. [`issue_endpoint_token`] turns that into an Endpoint Token,
//! which the session facades then use for the proxy control plane and relay
//! data path.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use isekai_p2p_core::endpoint::{EndpointIdentity, EndpointSigner, EndpointSigningKey, KeyAlg};
use isekai_p2p_core::https::HttpsTransport;
use isekai_p2p_core::identity::Narrowing;
use isekai_p2p_core::identity::{
    EndpointToken, IdentityAuth, IdentityClient, IdentityError, RevokeAuth,
};
use isekai_p2p_core::outcome::{Missing, Outcome, Reading};
use isekai_p2p_core::proxy::{ControlPlaneTransport, ProxyClient};
use isekai_p2p_core::seal::NextKey;
use isekai_p2p_core::transport::MasqueH3Transport;

use crate::auth::{Credential, Enrollment};
use crate::key_continuity::{CurrentKey, RotateAnswer};
use crate::token::TokenError;

/// Everything a P2P session needs to reach the services and identify itself.
///
/// Cloneable because a session keeps one: issuing an Endpoint Token is not a
/// startup step but something that happens every few minutes for as long as the
/// session lives, and all of this is what it takes.
#[derive(Clone)]
pub struct P2pConfig {
    /// Identity API base URL (HTTPS), e.g. `https://identity.isekai.tools:9443`.
    pub identity_url: String,
    /// Reach the Identity API over HTTP/3 (QUIC) instead of HTTP/1.1 + HTTP/2.
    pub identity_http3: bool,
    /// Proxy base URL, e.g. `https://link.isekai.tools:6443`.
    pub proxy_url: String,
    /// How this session proves who it is to the Identity API — a person's Auth0
    /// sign-in, or an Enrollment Key for a job with nobody at the keyboard.
    ///
    /// **Never sent to the proxy**, whichever it is: the proxy sees only the
    /// Endpoint Token this obtains, and a PoP over each request.
    pub credential: Credential,
    /// P2P protocol string, e.g. `isekai-camera-v1`.
    pub protocol: String,
    /// Device display name recorded at registration.
    pub device_name: Option<String>,
    /// Requested Endpoint Token TTL, in seconds (`None` = server default).
    pub token_ttl: Option<i64>,
    /// The Endpoint: its stored ID, and the keypair proven on every proxy
    /// request via PoP.
    pub endpoint: EndpointIdentity,
    /// What the Endpoint Token should be narrowed to, and which Gateways
    /// should hear about this Endpoint.
    ///
    /// **The two halves travel differently.** A renewal cannot widen, so the
    /// remembered axes — permissions and protocols — are asked for once, at
    /// issue. The selector is not remembered and goes out again at every
    /// renewal; see `IdentityClient::refresh_token`. Leaving this at its
    /// default is what every caller before agent mode did, and gets the
    /// ceiling.
    pub narrowing: Narrowing,
}

impl P2pConfig {
    /// This Endpoint's ID (`ep:...`), as stored ([`P2pConfig::endpoint`]).
    pub fn endpoint_id(&self) -> &str {
        self.endpoint.endpoint_id()
    }
}

/// Where the Endpoint whose key is at `key_path` keeps its ID: beside the key,
/// as `<key path>.id`.
///
/// **Beside it so that the two move together.** Copying a key to another
/// machine without its ID still works while the key is the first one (the ID
/// is derived again); it stops working once the key has been replaced, and the
/// name next to the key is what makes that hard to get wrong.
pub fn endpoint_id_path(key_path: &Path) -> PathBuf {
    let mut name = key_path.file_name().unwrap_or_default().to_os_string();
    name.push(".id");
    key_path.with_file_name(name)
}

/// Put a key that was kept elsewhere -- an app's keychain, before key
/// continuity P8c -- at `path`, and load the Endpoint it is.
///
/// **Only where there is no key yet**: one already at `path` is the Endpoint,
/// and is loaded as it is, whatever `pem` says. That is what makes this safe
/// to call on every start with whatever the old store still holds -- and why
/// the old copy should be removed once this has succeeded: after the key at
/// `path` is rotated, the old one is a key Identity has retired, and adopting
/// it again (the file lost) would bring back an Endpoint that cannot sign.
///
/// `pem` is an EC P-256 key as PKCS#8 PEM -- every key an app kept before
/// this -- and is the Endpoint's first, so its ID is derived and stored
/// beside it.
pub fn adopt_endpoint_key(path: &Path, pem: &str) -> anyhow::Result<EndpointIdentity> {
    if !path.exists() {
        isekai_p2p_core::endpoint::EndpointKey::from_pkcs8_pem(pem)
            .context("the key to adopt is not an EC P-256 PKCS#8 PEM")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed to create {}", dir.display()))?;
        }
        // **Whatever is beside a missing key belongs to a key that is gone.**
        // An ID left there would name the adopted key's Endpoint after the
        // old one, and every later start would refuse the pair -- with the
        // key now there, adopting would never be tried again.
        remove_beside(path)?;
        // Another start may have made one meanwhile; then that one stays.
        crate::secret::create_secret(path, pem.as_bytes())?;
    }
    load_or_generate_endpoint(path)
}

/// Remove the Endpoint key at `path` and everything kept beside it -- its
/// ID, its key history, its sealed next key, a rotation -- so that the next
/// start makes a new Endpoint. What "reset" in an app does.
///
/// **There is no undoing this**: the Endpoint those files were is gone from
/// this device, and anything paired with it has to pair with the new one. A
/// file that is not there is not an error.
pub fn forget_endpoint(path: &Path) -> anyhow::Result<()> {
    remove_beside(path)?;
    remove_if_there(path)
}

/// Remove what is kept beside the key at `path` -- its ID, key history,
/// sealed next key and rotation -- but not the key.
fn remove_beside(path: &Path) -> anyhow::Result<()> {
    let kept = crate::key_continuity::KeyContinuity::beside(path);
    for file in [
        kept.log_path(),
        kept.next_key_path(),
        kept.rotation_path(),
        &endpoint_id_path(path),
    ] {
        remove_if_there(file)?;
    }
    Ok(())
}

fn remove_if_there(file: &Path) -> anyhow::Result<()> {
    match std::fs::remove_file(file) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("failed to remove {}", file.display())),
    }
}

/// Load the Endpoint whose key is at `path`, generating and persisting one
/// (EC P-256, PKCS#8 PEM) on first use. [`load_or_generate_endpoint_with`]
/// makes another kind.
///
/// **With the keys a rotation under way says sign what**
/// ([`crate::key_continuity::KeyContinuity::with_active_keys`]): once the
/// Proxy serves a new head, attestations are by it, and once Identity has
/// switched, so is everything. The key file itself is not changed.
///
/// **The ID is derived once and stored** ([`endpoint_id_path`]), because a key
/// replaced later (#470) no longer derives to it. A key with no stored ID — any
/// Endpoint made before this was written — has never been replaced, so its ID
/// is derived now and written, and the Endpoint keeps the name it had.
///
/// Both files are written owner-only (`0600`) and atomically. The key is
/// long-lived material that must never leave the Endpoint; the ID is not
/// secret, and is written the same way so that it is never half there.
pub fn load_or_generate_endpoint(path: &Path) -> anyhow::Result<EndpointIdentity> {
    load_or_generate_endpoint_with(path, KeyAlg::Es256)
}

/// [`load_or_generate_endpoint`], generating a key of the algorithm `alg`
/// when there is none: ES256, or ML-DSA-65 (Identity spec §4.5, stage 1).
///
/// **`alg` says what a new key is, and nothing about a key that is there**,
/// which is loaded whatever it is: a key rotated from ES256 to ML-DSA-65 is
/// the same Endpoint. A caller that wants a mismatch refused compares
/// [`EndpointSigningKey::alg`] itself.
///
/// **An ML-DSA-65 key is not made without its ID stored.** An EC first key
/// can be told from a key rotated to, so its ID is derived again when the
/// file cannot be written; an ML-DSA one only while no key history is beside
/// it (`first_of`), and once one is, a key whose ID file is missing would not
/// load. So if the ID cannot be written the new key is removed again, and
/// this fails.
pub fn load_or_generate_endpoint_with(
    path: &Path,
    alg: KeyAlg,
) -> anyhow::Result<EndpointIdentity> {
    Ok(with_active_keys(
        path,
        load_or_generate_as_filed(path, alg)?,
    ))
}

/// The Endpoint `path` and the ID beside it make, with the keys the rotation
/// beside it says sign what.
///
/// **A rotation file that cannot be used is said, not fatal**: the Endpoint
/// goes on with the key filed, as it would with no rotation. Refusing would
/// stop every program that loads the key -- `--key-log status`, the one that
/// looks into it, included -- over a file that may belong to a key deleted
/// since (a new key was generated beside it), or to a write cut short. What
/// the filed key cannot do is then refused where it is done: an attestation
/// by a key that is not the head, a PoP by a key Identity no longer holds.
fn with_active_keys(path: &Path, endpoint: EndpointIdentity) -> EndpointIdentity {
    let kept = crate::key_continuity::KeyContinuity::beside(path);
    match kept.with_active_keys(endpoint.clone()) {
        Ok(endpoint) => endpoint,
        Err(e) => {
            tracing::error!(
                rotation = %kept.rotation_path().display(),
                "{e}; going on with the key at {} as filed, which signs everything",
                path.display()
            );
            endpoint
        }
    }
}

fn load_or_generate_as_filed(path: &Path, alg: KeyAlg) -> anyhow::Result<EndpointIdentity> {
    let id_path = endpoint_id_path(path);
    if !path.exists() {
        // **Whatever ID is there belongs to a key that is gone.** Keeping it
        // would name the new key's Endpoint after the old one, and every PoP
        // would fail as a signature the server cannot match to the name.
        // Removed before the key is made, so that an ID on disk is only ever
        // one derived from the key that is there.
        if id_path.exists() {
            tracing::warn!(
                path = %id_path.display(),
                "removing an Endpoint ID stored beside a key that no longer exists",
            );
            match std::fs::remove_file(&id_path) {
                Ok(()) => {}
                // Another first start removed it first.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed to remove the stale Endpoint ID at {}",
                            id_path.display()
                        )
                    })
                }
            }
        }
        let endpoint = EndpointIdentity::generate_with(alg)?;
        let pem = endpoint.key().to_key_file()?;
        // **Created only if still absent.** Two first starts on one path
        // would otherwise each write a key and then an ID, and could leave
        // one's key beside the other's ID -- a pair every later start refuses.
        // The one that loses reads the winner's key below instead.
        let created = crate::secret::create_secret(path, pem.as_bytes())
            .with_context(|| format!("failed to write key at {}", path.display()))?;
        if created {
            if endpoint.key().as_ec().is_some() {
                store_derived_id(&id_path, &endpoint);
            } else if let Err(e) = write_endpoint_id(&id_path, endpoint.endpoint_id()) {
                // Nothing has used the key yet: no Endpoint is lost.
                let _ = std::fs::remove_file(path);
                return Err(e).with_context(|| {
                    format!(
                        "an {} key is not kept without its Endpoint ID, and the ID could not \
                         be written at {}; the new key was removed again",
                        endpoint.alg(),
                        id_path.display()
                    )
                });
            }
            return Ok(endpoint);
        }
    }
    let key = read_key(path)?;
    match read_endpoint_id(&id_path)? {
        Some(stored) => endpoint_of(key, stored, path, &id_path),
        None => {
            let endpoint = first_of(key, path, &id_path)?;
            store_derived_id(&id_path, &endpoint);
            Ok(endpoint)
        }
    }
}

/// Store the ID a first key derives to, **and carry on if it cannot be**.
///
/// It can always be derived again while the key is the first one, so a key
/// kept where this process may read but not write -- a secret mounted
/// read-only, a root-owned directory -- keeps working as it did before IDs
/// were stored. It has to be writable before the key can be replaced (P4),
/// which is when this stops being a warning.
fn store_derived_id(id_path: &Path, endpoint: &EndpointIdentity) {
    if let Err(e) = write_endpoint_id(id_path, endpoint.endpoint_id()) {
        tracing::warn!(
            path = %id_path.display(),
            error = %format!("{e:#}"),
            "could not store the Endpoint ID beside its key; deriving it from the key \
             again next time, which holds until the key is replaced",
        );
    }
}

/// Load the Endpoint whose key is at `path`, **writing nothing**.
///
/// For a run that must leave no trace — and one that should fail rather than
/// make an Endpoint when the key is not there. Without a stored ID the key is
/// taken to be the first one, as [`load_or_generate_endpoint`] would, but the
/// ID it derives is not written. A rotation under way is applied as
/// [`load_or_generate_endpoint`] applies it.
pub fn load_endpoint(path: &Path) -> anyhow::Result<EndpointIdentity> {
    let id_path = endpoint_id_path(path);
    let key = read_key(path)?;
    let endpoint = match read_endpoint_id(&id_path)? {
        Some(stored) => endpoint_of(key, stored, path, &id_path)?,
        None => first_of(key, path, &id_path)?,
    };
    Ok(with_active_keys(path, endpoint))
}

/// The Endpoint a key with no stored ID makes: one named by the key, which
/// only a first key can be.
///
/// **An EC key is always taken as the first**: nothing rotates to EC. An
/// ML-DSA key may be the first (registered with it) or one rotated to, and
/// only the files beside it tell: **with no key history and no rotation file
/// beside it, it is the first**, since a rotation needs both and leaves the
/// history behind. That is what lets a first ML-DSA key whose ID file was
/// never written -- a start that lost a race to make the key, or stopped
/// between writing the key and its ID -- load as the Endpoint it is.
/// **With either file there, it is refused**: deriving a name from a key
/// rotated to would be a different Endpoint that nothing has registered.
fn first_of(
    key: EndpointSigningKey,
    key_path: &Path,
    id_path: &Path,
) -> anyhow::Result<EndpointIdentity> {
    let kept = crate::key_continuity::KeyContinuity::beside(key_path);
    match key {
        EndpointSigningKey::Ec(key) => Ok(EndpointIdentity::first(key)),
        other if !kept.log_path().exists() && !kept.rotation_path().exists() => {
            Ok(EndpointIdentity::first(other))
        }
        other => anyhow::bail!(
            "the Endpoint key at {} is {}, and the Endpoint ID that belongs with it is not at \
             {}: with a key history beside it, it may be a key rotated to, and an Endpoint's \
             name cannot be derived from any key but its first. Put the ID file back beside \
             the key. (If this key is the Endpoint's first -- it was registered as {} -- its \
             ID is {}.)",
            key_path.display(),
            other.alg(),
            id_path.display(),
            other.alg(),
            other.derive_endpoint_id(),
        ),
    }
}

/// The key file: an EC P-256 key as PKCS#8 PEM, or an ML-DSA-65 key a
/// rotation replaced it with ([`EndpointSigningKey::from_key_file`]).
fn read_key(path: &Path) -> anyhow::Result<EndpointSigningKey> {
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to read Endpoint key at {}", path.display()))?,
    );
    EndpointSigningKey::from_key_file(&text)
        .with_context(|| format!("the Endpoint key at {} cannot be read", path.display()))
}

pub(crate) fn read_endpoint_id(id_path: &Path) -> anyhow::Result<Option<String>> {
    match std::fs::read_to_string(id_path) {
        Ok(text) => Ok(Some(text.trim().to_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            Err(e).with_context(|| format!("failed to read Endpoint ID at {}", id_path.display()))
        }
    }
}

pub(crate) fn write_endpoint_id(id_path: &Path, endpoint_id: &str) -> anyhow::Result<()> {
    crate::secret::write_secret(id_path, format!("{endpoint_id}\n").as_bytes())
        .with_context(|| format!("failed to write Endpoint ID at {}", id_path.display()))
}

/// The Endpoint a key and a stored ID make.
///
/// **An EC key must derive to the ID.** Every Endpoint's first key is EC, and
/// nothing rotates to an EC key (Identity spec §4.4.6), so an EC key that
/// derives to something else is a key and an ID from different Endpoints —
/// one file copied without the other — and every request would be refused as
/// a signature that does not match the name. Said here, naming both files.
///
/// **An ML-DSA key derives to nothing**: it was rotated to, and the ID is
/// what names the Endpoint it signs for. Whether it may is for the key
/// history to say, and Identity refuses a PoP by a key it does not hold.
fn endpoint_of(
    key: EndpointSigningKey,
    stored: String,
    key_path: &Path,
    id_path: &Path,
) -> anyhow::Result<EndpointIdentity> {
    let endpoint = EndpointIdentity::new(stored, key)
        .with_context(|| format!("the Endpoint ID at {} cannot be read", id_path.display()))?;
    if let Some(ec) = endpoint.key().as_ec().filter(|_| !endpoint.is_first_key()) {
        anyhow::bail!(
            "the Endpoint ID at {} ({}) is not the one the key at {} derives to ({}), and this \
             is an EC key, which nothing rotates to: the two files belong to different \
             Endpoints. Put back the ID that came with this key, or delete the ID file to \
             derive it again",
            id_path.display(),
            endpoint.endpoint_id(),
            key_path.display(),
            ec.derive_endpoint_id(),
        );
    }
    Ok(endpoint)
}

/// Obtain an Endpoint Token over whichever Identity API transport the config
/// selects, registering or enrolling first when that is what is needed.
pub async fn issue_endpoint_token(cfg: &P2pConfig) -> Result<EndpointToken, TokenError> {
    // The Identity API serves h1/h2 on TCP+TLS and h3 on QUIC at the same port;
    // pick one. The two branches build different concrete transports, so the
    // register/issue work is shared via the generic `issue`.
    let token = if cfg.identity_http3 {
        let transport =
            MasqueH3Transport::connect(&cfg.identity_url).map_err(unreachable_identity)?;
        issue(&IdentityClient::new(transport), cfg).await
    } else {
        let transport = HttpsTransport::connect(&cfg.identity_url).map_err(unreachable_identity)?;
        issue(&IdentityClient::new(transport), cfg).await
    }?;
    say_if_guest(&token);
    Ok(token)
}

/// Say, once, that this token belongs to a guest.
///
/// **Ahead of the refusal rather than after it**, because what a guest is
/// refused for is everything that opens a door to somebody else — creating a
/// Peer Listener, a pairing code, a Ticket, a capability, a grant — and the
/// proxy answers all of them with a bare `insufficient-permission` that says
/// nothing about a membership. Read at issue, the token says so plainly, and
/// the one line covers every path that would otherwise learn it the hard way.
///
/// **Once per process.** This runs on every renewal, every few minutes, for as
/// long as the session lasts.
fn say_if_guest(token: &EndpointToken) {
    static SAID: std::sync::Once = std::sync::Once::new();
    let Some(principal) = token.principal() else {
        return;
    };
    if !principal.is_guest() {
        return;
    }
    SAID.call_once(|| {
        tracing::warn!(
            until = principal
                .not_after
                .map(rfc3339)
                .unwrap_or_else(|| "unstated".to_owned()),
            permissions = token.permissions.join(", "),
            "this sign-in is a guest of the tenant: it may connect, and it may not open a \
             way in for anyone else -- no Peer Listener, pairing code, Ticket, capability \
             or grant. Everything it holds stops at the date above",
        );
    });
}

/// A Unix second as the RFC 3339 the rest of this API speaks, so that one
/// number is not printed in two shapes depending on who read it.
fn rfc3339(unix: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| unix.to_string())
}

/// Read the policies in force for this Endpoint as a Gateway (identity §8.10.2).
///
/// **Branches on the transport like [`issue_endpoint_token`] does**, and for the
/// same reason: which one Identity is reached over is a deployment's choice, and
/// both can answer a plain GET. (The *stream* is a different matter — only the
/// H3 transport implements `EventStreamTransport` today, which is a later
/// phase's problem.)
pub async fn list_policies(
    cfg: &P2pConfig,
    endpoint_token: &str,
) -> anyhow::Result<isekai_p2p_core::identity::PolicySnapshot> {
    if cfg.identity_http3 {
        let client = IdentityClient::new(MasqueH3Transport::connect(&cfg.identity_url)?);
        Ok(client.list_policies(endpoint_token, &cfg.endpoint).await?)
    } else {
        let client = IdentityClient::new(HttpsTransport::connect(&cfg.identity_url)?);
        Ok(client.list_policies(endpoint_token, &cfg.endpoint).await?)
    }
}

/// Subscribe to the policy stream (identity §8.10.3).
///
/// **Only the H3 transport could do this until now.** `EventStreamTransport`
/// is implemented for both since this phase, so the branch here is the same
/// runtime choice every other Identity call makes rather than a limitation.
pub async fn policy_stream(
    cfg: &P2pConfig,
    endpoint_token: &str,
    after: Option<i64>,
) -> anyhow::Result<PolicyStream> {
    if cfg.identity_http3 {
        let client = IdentityClient::new(MasqueH3Transport::connect(&cfg.identity_url)?);
        let events = client
            .policy_stream(endpoint_token, &cfg.endpoint, after)
            .await?;
        Ok(PolicyStream {
            events,
            _transport: Box::new(client),
        })
    } else {
        let client = IdentityClient::new(HttpsTransport::connect(&cfg.identity_url)?);
        let events = client
            .policy_stream(endpoint_token, &cfg.endpoint, after)
            .await?;
        Ok(PolicyStream {
            events,
            _transport: Box::new(client),
        })
    }
}

/// A policy stream, and the client it is being read over.
///
/// **The client has to outlive the stream.** Returning the receiver alone left
/// the `IdentityClient` — and with it the last handle on the H3 channel — to be
/// dropped at the end of the call that opened it, tearing the QUIC connection
/// down while the stream was still being read. `listener_events` escapes this
/// only because its caller happens to keep the client alive.
///
/// The HTTPS transport survives either way, since `reqwest`'s response owns
/// what it needs — which is exactly why this would have gone unnoticed on the
/// deployment it was tested against.
pub struct PolicyStream {
    events: tokio::sync::mpsc::Receiver<isekai_p2p_core::identity::PolicyEvent>,
    /// Held, not read.
    _transport: Box<dyn std::any::Any + Send>,
}

impl PolicyStream {
    /// The next event, or `None` when the stream has ended.
    pub async fn recv(&mut self) -> Option<isekai_p2p_core::identity::PolicyEvent> {
        self.events.recv().await
    }
}

/// Give an unattended Endpoint's slot back (§8.7 with an Enrollment Key).
///
/// **Only meaningful on [`Credential::Enrollment`]**, and an error on anything
/// else: an attended Endpoint is a device's identity, not something a process
/// exiting should retire.
///
/// The request carries the key and a PoP and nothing else. No `binding`
/// evidence — that answers "who may *get* something with this key", and this
/// gets nothing, so the job that died badly enough to be unable to mint an OIDC
/// token is exactly the one whose slot should come back. No reason either:
/// Identity writes `enrollment_released`, which is what keeps "the job tidied
/// up" tellable apart from "the sweep did".
/// Returns whether anything was actually revoked. `false` means this run has no
/// slot to give back — either it never enrolled, or the Endpoint was already
/// there and somebody else's process is using it.
pub async fn release_enrollment(cfg: &P2pConfig) -> anyhow::Result<bool> {
    let Credential::Enrollment(enrollment) = &cfg.credential else {
        anyhow::bail!("only an Endpoint enrolled with a key can return its own slot");
    };
    // **Only the run that took a slot owes one back**, which covers two cases at
    // once. A run that failed before enrolling — a bound key with no workload
    // identity to mint from, an unreachable Identity — never spent one, and
    // revoking would buy a round trip to be told so plus a warning about
    // leaking something nobody took. And a run that found the Endpoint already
    // registered did not spend one either; revoking there destroys an Endpoint
    // another process is still serving on.
    if !enrollment.registered_here() {
        return Ok(false);
    }
    let auth = RevokeAuth::Enrollment {
        key: &enrollment.key,
        endpoint: &cfg.endpoint,
    };
    if cfg.identity_http3 {
        let client = IdentityClient::new(MasqueH3Transport::connect(&cfg.identity_url)?);
        client.revoke_endpoint(auth, None).await?;
    } else {
        let client = IdentityClient::new(HttpsTransport::connect(&cfg.identity_url)?);
        client.revoke_endpoint(auth, None).await?;
    }
    Ok(true)
}

/// A control-plane client for `cfg`'s proxy, authenticated with `endpoint_token`.
///
/// Handed out rather than built per call, so
/// a caller that needs more than one call — issuing a certificate takes two —
/// does not open a connection per request.
pub fn proxy_client(
    cfg: &P2pConfig,
    endpoint_token: &str,
) -> anyhow::Result<ProxyClient<MasqueH3Transport>> {
    Ok(ProxyClient::new(
        MasqueH3Transport::connect(&cfg.proxy_url)?,
        cfg.endpoint.clone(),
        endpoint_token,
    ))
}

async fn issue<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
) -> Result<EndpointToken, TokenError> {
    match &cfg.credential {
        Credential::Auth0 {
            token,
            source,
            register,
            registered,
            // Set through `mark_registration_attempt` below, which takes it on
            // the credential rather than from here.
            attempted: _,
        } => {
            // The source when there is one, and only then the starting token:
            // this runs again every few minutes for the life of the session, so
            // by the second call the captured token may already be the stale
            // one.
            let auth0 = match source {
                Some(source) => source.auth0_token().await.map_err(|e| {
                    TokenError::credential("could not obtain a current Auth0 token", e)
                })?,
                None => token.clone(),
            };
            // **The narrowing goes to both arms.** It used to reach neither:
            // `issue_token` was called with `None, None` and
            // `register_and_issue` ended the same way, so a caller that had
            // asked for one protocol got a token carrying every protocol its
            // user is entitled to. An agent runtime registers a fresh key for
            // every task, so it takes the `register` arm every time — the one
            // where the narrowing was furthest from reaching the wire.
            if !*register {
                return client
                    .issue_token(&auth0, &cfg.endpoint, &cfg.narrowing, cfg.token_ttl)
                    .await
                    // **The path a settled installation is always on**, and so
                    // the one a guest's contract ends underneath: `--register`
                    // is for a key's first use, and every renewal after it
                    // comes through here.
                    .map_err(|e| explain_issue_failure(e, cfg, false));
            }
            // **Registration happens once; the renewals issue.** `register`
            // is a static argument re-read on every renewal, so without this
            // the second one would register the same keypair again and take
            // `409`, and every renewal after it would too. A task outliving one
            // token would lose its Endpoint Token partway through.
            //
            // **The cell settles on the registration, not on the token.**
            // `register_and_issue` does both and returns one `Result`, so an
            // issue that failed after a registration that succeeded reported a
            // failure — leaving the cell empty and the Endpoint registered. For
            // agent mode that is an Endpoint nothing revokes and no sweep
            // reaches, made by exactly the ordinary case: a narrowing the
            // server refuses, which is refused at the issue and not at the
            // registration.
            // **Whether this call did the registering.** An issue refused
            // straight after a registration this tenant accepted cannot be a
            // tenant mismatch, and telling an agent run — which generates a key
            // and registers on every task — to "make a new key" would send it
            // after a cause that is not there.
            // `AtomicBool` and not `Cell`: the future this lives in is sent
            // to a task, so everything it holds has to cross threads.
            let registered_here = std::sync::atomic::AtomicBool::new(false);
            let registered_id = registered
                .get_or_try_init(|| async {
                    // **A key rotated to is an Endpoint already registered.**
                    // Registering would send that key as a new Endpoint's
                    // (Identity derives the ID from it), which is not this
                    // one -- and an ML-DSA registration besides.
                    if !cfg.endpoint.is_first_key() {
                        tracing::info!(
                            "this Endpoint's key was rotated to, so it is registered; issuing"
                        );
                        return Ok(cfg.endpoint.endpoint_id().to_owned());
                    }
                    let challenge = client.register_challenge(&auth0, &cfg.endpoint).await;
                    let registered = match challenge {
                        Ok(challenge) => {
                            // **Here, and not one call earlier.** What this
                            // guards against is never learning the outcome: a
                            // registration the server accepts whose answer is
                            // lost leaves the cell empty and the Endpoint in
                            // existence. Marking before the *challenge* would
                            // claim an Endpoint for every run that could not
                            // reach Identity at all, and send its operator
                            // hunting one that was never made.
                            cfg.credential.mark_registration_attempt();
                            client
                                .register(
                                    &auth0,
                                    &cfg.endpoint,
                                    &challenge,
                                    cfg.device_name.as_deref(),
                                )
                                .await
                                .map(|_| ())
                        }
                        Err(e) => Err(e),
                    };
                    match registered {
                        // **The keypair's id, not the one the response echoed**
                        // — the same reasoning the enrolment cell gives. What
                        // this records is which keypair this credential spent
                        // its registration on, which is a local fact.
                        Ok(()) => {
                            registered_here.store(true, std::sync::atomic::Ordering::Relaxed);
                            Ok(cfg.endpoint.endpoint_id().to_owned())
                        }
                        // **`409` means it is already there, which is what this
                        // cell wanted.** Registration can reach the server and
                        // still fail here — a dropped response, a body that will
                        // not parse — and `get_or_try_init` does not remember
                        // failures, so without this arm every renewal would
                        // register again, take `409` again, and keep doing that
                        // while a plain issue would have worked.
                        Err(e) if e.status() == Some(409) => {
                            tracing::info!("this Endpoint is already registered; issuing instead");
                            Ok(cfg.endpoint.endpoint_id().to_owned())
                        }
                        // A membership that has ended refuses the
                        // registration too, and this is a guest's very first
                        // call -- the one where "403" with nothing attached is
                        // least likely to be recognised.
                        Err(e) => Err(membership_refusal(e, "could not register this Endpoint")),
                    }
                })
                .await?;

            // **The cell belongs to the credential; the registration belongs
            // to the keypair.** Sharing one `Credential` between configs with
            // different keys would let the second skip registration and issue
            // for an Endpoint that was never registered — which fails at the
            // proxy, naming nothing that points back here.
            if registered_id != cfg.endpoint.endpoint_id() {
                return Err(TokenError::Mismatched {
                    explain: format!(
                        "this credential already registered {registered_id}, but this config \
                         carries {}. Give each keypair its own Credential.",
                        cfg.endpoint.endpoint_id(),
                    ),
                });
            }
            // **Always a separate call**, which costs nothing: §8.1's
            // registration answers with the Endpoint's record and no token, so
            // `register_and_issue` made this same call itself.
            client
                .issue_token(&auth0, &cfg.endpoint, &cfg.narrowing, cfg.token_ttl)
                .await
                .map_err(|e| {
                    explain_issue_failure(
                        e,
                        cfg,
                        registered_here.load(std::sync::atomic::Ordering::Relaxed),
                    )
                })
        }
        Credential::Enrollment(enrollment) => unattended(client, cfg, enrollment).await,
    }
}

/// The audience Identity checks a `binding` assertion against (§8.8.3).
///
/// **Not the proxy's.** Both servers take this from operator configuration and
/// refuse to let a caller name one, and the two defaults differ on purpose: a
/// token minted for one is then refused by the other.
const IDENTITY_AUDIENCE: &str = "isekai-identity";

/// Enrol once, and renew from then on (§8.8.5 / §8.8.7).
///
/// **The first call registers and the rest refresh**, and which one this is has
/// to be decided by shared state rather than by asking the server: a second
/// enrolment presents the same keypair, takes `409 endpoint-already-registered`
/// — one key registers exactly one Endpoint — and does not free the slot it
/// spent. `Enrollment::cell` is an `Arc<OnceCell<_>>` so that every clone of the
/// config, including the renewal task's, sees the same answer.
async fn unattended<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
    enrollment: &Enrollment,
) -> Result<EndpointToken, TokenError> {
    // Set by whichever caller actually enrols, and read back below. The
    // enrolment response carries the first Endpoint Token with it (§8.8.5), so
    // the caller that did the work already holds one and must not go on to
    // spend a renewal round trip getting a second.
    let mut minted: Option<EndpointToken> = None;
    let enrolled_id = enrollment
        .cell()
        .get_or_try_init(|| async {
            // Taken before the attempt, so the `409` arm can tell "somebody
            // else registered this" from "our own earlier attempt did".
            // **A key rotated to is an Endpoint already enrolled** (#497), as
            // on the registering path. Asking for an enrolment challenge
            // with it is refused outright (`400 invalid-request`: the ID is
            // not the key's own), not answered `409`. Not by this run, so
            // nothing is owed back on the way out.
            if !cfg.endpoint.is_first_key() {
                tracing::info!("this Endpoint's key was rotated to, so it is enrolled; renewing");
                return Ok(crate::auth::Registered {
                    endpoint_id: cfg.endpoint.endpoint_id().to_owned(),
                    by_us: false,
                });
            }
            let attempted_before = enrollment.mark_attempt();
            match enrol(client, cfg, enrollment).await {
                Ok(enrolled) => {
                    minted = Some(enrolled.token());
                    // **The keypair's id, not the one the response echoed.**
                    // What this records is which keypair this credential has
                    // spent itself on, and that is a local fact — §8.8.4 has
                    // already bound the id to the public key, so the echo adds
                    // nothing and would make the guard depend on the server
                    // agreeing about a value we derived.
                    Ok(crate::auth::Registered {
                        endpoint_id: cfg.endpoint.endpoint_id().to_owned(),
                        by_us: true,
                    })
                }
                // **`409` means it is already there, which is a success for
                // this cell's purpose.** The enrolment can reach the server and
                // still fail here — the connection drops while the body is
                // read, or the body is a shape `Enrolled` cannot parse, which
                // is a case that type documents. `get_or_try_init` does not
                // remember failures, so without this every later call would
                // enrol again, take `409` again, and the renewal loop would
                // retry that forever while a plain refresh would have worked.
                Err(e) if already_registered(&e) => {
                    tracing::info!(
                        "this Endpoint is already enrolled; renewing instead of registering",
                    );
                    Ok(crate::auth::Registered {
                        endpoint_id: cfg.endpoint.endpoint_id().to_owned(),
                        // **Whose slot this is turns on whether we tried
                        // before.** A `409` on the first attempt means somebody
                        // else registered — another process, an earlier run —
                        // and the slot is not ours. A `409` after an attempt of
                        // our own means that attempt reached the server and the
                        // answer did not come back, which is the very case the
                        // comment above cites: **we spent the slot**, and
                        // recording otherwise would leak it silently until the
                        // idle sweep.
                        by_us: attempted_before,
                    })
                }
                Err(e) => Err(e),
            }
        })
        .await?;

    // **The cell belongs to the credential; the registration belongs to the
    // keypair.** One Enrollment Key may grow several Endpoints (that is what
    // `max_live_endpoints` counts), so sharing one `Credential` between configs
    // with different keys would otherwise let the second skip enrolment and
    // renew an Endpoint that was never registered. Each keypair needs its own
    // `Credential`, and saying so here beats a `403` from §8.2.3 that names
    // nothing.
    if enrolled_id.endpoint_id != cfg.endpoint.endpoint_id() {
        return Err(TokenError::Mismatched {
            explain: format!(
                "this Enrollment Key credential already enrolled {}, but this config carries \
                 {}. One key registers one Endpoint per keypair — give each keypair its own \
                 Credential.",
                enrolled_id.endpoint_id,
                cfg.endpoint.endpoint_id(),
            ),
        });
    }

    match minted {
        Some(token) => Ok(token),
        // Somebody else enrolled — either a previous call of ours, or a
        // concurrent one that won. Either way this Endpoint exists now and the
        // way to a token is a renewal.
        None => refresh(client, cfg, enrollment).await,
    }
}

/// Whether this failure is the Identity API saying the Endpoint is already
/// registered (§8.8.5).
///
/// Read by status rather than by the problem's slug: `409` is the only one that
/// route answers, which is also why [`REGISTERING`] reads the `404` as nothing
/// in particular — giving it a meaning here would invent one the route never
/// sends.
fn already_registered(error: &TokenError) -> bool {
    // **The chain walk is gone with the type** (D14): the answer is in the arm,
    // and a credential failure — a different arm now rather than one more
    // `anyhow` string among the Identity ones — cannot be mistaken for it.
    let TokenError::Identity { source, .. } = error else {
        return false;
    };
    matches!(
        Outcome::of_identity(source, &REGISTERING),
        Outcome::AlreadyGone { .. }
    )
}

/// How the register call reads an answer: its `409` is "already there".
const REGISTERING: Reading = Reading {
    not_found: Missing::Unremarkable,
    conflict: Missing::Done,
    token_self_replacing: false,
    retryable_kinds: &[],
    fixable_kinds: &[],
    gone_kinds: &[],
};

/// §8.8.4 → §8.8.5: a challenge, then registration and the first token.
async fn enrol<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
    enrollment: &Enrollment,
) -> Result<isekai_p2p_core::identity::Enrolled, TokenError> {
    let auth0 = enrollment_auth0(enrollment).await?;
    // **Minted before the challenge so that a failed mint costs nothing.** A
    // challenge is one-shot and lives 120 seconds, so taking one and then
    // discovering the runner cannot mint a token wastes it. The assertion is
    // one round trip older by the time §8.8.5 checks it, which is nothing
    // against the 5–15 minutes it lives.
    let assertion = enrollment_assertion(enrollment).await?;
    let auth = identity_auth(enrollment, assertion.as_deref(), auth0.as_deref());
    // The challenge takes no assertion (§8.8.4); `enroll_challenge` drops it.
    let challenge = client
        .enroll_challenge(auth, &cfg.endpoint)
        .await
        .map_err(|error| {
            key_refusal(error, enrollment, "could not obtain an enrolment challenge")
        })?;
    client
        .enroll(
            auth,
            &cfg.endpoint,
            &challenge,
            cfg.device_name.as_deref(),
            cfg.token_ttl,
        )
        .await
        .map_err(|error| key_refusal(error, enrollment, "could not enrol this Endpoint"))
}

/// §8.2.2 → §8.2.3 with an Enrollment Key in place of the Auth0 token (§8.8.7).
async fn refresh<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
    enrollment: &Enrollment,
) -> Result<EndpointToken, TokenError> {
    let auth0 = enrollment_auth0(enrollment).await?;
    // **Minted again, every renewal**, and before the challenge for the same
    // reason as in `enrol`. §8.8.7 verifies the binding each time, which is
    // exactly what stops the key working after the job that owns the workload
    // identity has ended.
    let assertion = enrollment_assertion(enrollment).await?;
    let auth = identity_auth(enrollment, assertion.as_deref(), auth0.as_deref());
    // **The key is re-checked at every renewal** (§8.8.7), so this is where an
    // expiry is met by a session that has been up for days -- the case where
    // the bare `403` is least readable and `is_permanent` ends the renewals.
    let challenge = client
        .refresh_challenge(auth, cfg.endpoint.endpoint_id())
        .await
        .map_err(|error| key_refusal(error, enrollment, "could not obtain a renewal challenge"))?;
    client
        // **The selector is re-sent, unlike the other two axes.** The server
        // remembers a narrowing of permissions and protocols and does not
        // remember this one, so a renewal that stayed quiet about it would
        // renew the lease at every Gateway offering the class — undoing at the
        // first renewal what the issue had asked for.
        .refresh_token(
            auth,
            &cfg.endpoint,
            &challenge,
            cfg.narrowing.gateways.as_deref(),
            cfg.token_ttl,
        )
        .await
        .map_err(|error| key_refusal(error, enrollment, "could not renew the endpoint token"))
}

fn identity_auth<'a>(
    enrollment: &'a Enrollment,
    assertion: Option<&'a str>,
    auth0: Option<&'a str>,
) -> IdentityAuth<'a> {
    IdentityAuth::Enrollment {
        key: &enrollment.key,
        assertion,
        auth0,
    }
}

async fn enrollment_assertion(enrollment: &Enrollment) -> Result<Option<String>, TokenError> {
    match &enrollment.assertion {
        Some(source) => Ok(Some(source.assertion(IDENTITY_AUDIENCE).await.map_err(
            |e| {
                TokenError::credential(
                    "could not mint a workload identity token for the Identity API",
                    e,
                )
            },
        )?)),
        None => Ok(None),
    }
}

async fn enrollment_auth0(enrollment: &Enrollment) -> Result<Option<String>, TokenError> {
    match &enrollment.auth0 {
        Some(source) => Ok(Some(source.auth0_token().await.map_err(|e| {
            TokenError::credential("could not obtain a current Auth0 token", e)
        })?)),
        None => Ok(None),
    }
}

/// Hand Identity a rotation statement whose key is the current one (§8.12.7):
/// the seq 1 that sets up the commitment without replacing the key.
///
/// Identity takes a statement only through its key-rotation route, so this is
/// a rotation from the current key to itself -- a challenge (§8.12.1), then the
/// rotation (§8.12.2) -- and Identity keeps the statement and changes nothing
/// else. The Endpoint Token it answers with is bound to the same key, so it is
/// not needed and is dropped.
///
/// **Authorized like a renewal**: the owner's Auth0 token, or for an
/// unattended Endpoint its Enrollment Key. `statement` goes out as its bytes.
pub async fn hand_identity_statement(
    cfg: &P2pConfig,
    statement: &serde_json::value::RawValue,
) -> anyhow::Result<isekai_p2p_core::identity::StatementAccepted> {
    if cfg.identity_http3 {
        let transport = MasqueH3Transport::connect(&cfg.identity_url)?;
        keep_key_with_statement(&IdentityClient::new(transport), cfg, statement).await
    } else {
        let transport = HttpsTransport::connect(&cfg.identity_url)?;
        keep_key_with_statement(&IdentityClient::new(transport), cfg, statement).await
    }
}

async fn keep_key_with_statement<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
    statement: &serde_json::value::RawValue,
) -> anyhow::Result<isekai_p2p_core::identity::StatementAccepted> {
    let (auth0, assertion) = rotation_credentials(cfg).await?;
    let auth = rotation_auth(cfg, auth0.as_deref(), assertion.as_deref());
    let challenge = client
        .rotate_challenge(auth, cfg.endpoint.endpoint_id(), &cfg.endpoint.public_jwk())
        .await?;
    let rotated = client
        .rotate(
            auth,
            &cfg.endpoint,
            cfg.endpoint.key(),
            &challenge,
            statement,
            // **The same narrowing and lifetime as every issue**: the answer
            // carries a token, and minting it renews the Gateway leases.
            &cfg.narrowing,
            cfg.token_ttl,
        )
        .await?;
    Ok(rotated.key_log)
}

/// What `cfg` authorizes a key rotation with (§8.12.1, §8.12.2): the
/// owner's Auth0 token, or an unattended Endpoint's Enrollment assertion and
/// Auth0 token. **Owned here**, so that the [`IdentityAuth`] borrowing them
/// outlives both calls of a rotation.
async fn rotation_credentials(cfg: &P2pConfig) -> anyhow::Result<(Option<String>, Option<String>)> {
    Ok(match &cfg.credential {
        Credential::Auth0 { token, source, .. } => (
            Some(match source {
                Some(source) => source.auth0_token().await?,
                None => token.clone(),
            }),
            None,
        ),
        Credential::Enrollment(enrollment) => (
            enrollment_auth0(enrollment).await?,
            enrollment_assertion(enrollment).await?,
        ),
    })
}

fn rotation_auth<'a>(
    cfg: &'a P2pConfig,
    auth0: Option<&'a str>,
    assertion: Option<&'a str>,
) -> IdentityAuth<'a> {
    match &cfg.credential {
        Credential::Auth0 { .. } => IdentityAuth::Auth0(auth0.unwrap_or_default()),
        Credential::Enrollment(enrollment) => identity_auth(enrollment, assertion, auth0),
    }
}

/// **Step 5 of a rotation**: ask Identity to move this Endpoint from the key
/// PoP is signed with to `new` -- a challenge (§8.12.1), then the rotation
/// (§8.12.2), with `statement` as its bytes -- and say what it did.
///
/// **What was sent decides what a failure means.** Nothing Identity says
/// before the rotation itself, and nothing in `4xx` (the spec answers client
/// errors before it switches the key), can have switched it. A rotation that
/// went out and came back with no answer, a `5xx`, or an answer that does not
/// name `new` might have, and is [`RotateAnswer::Lost`]: settled by reading
/// the key history, never by asking again.
pub(crate) async fn rotate_endpoint_key(
    cfg: &P2pConfig,
    new: &(impl EndpointSigner + Sync),
    statement: &serde_json::value::RawValue,
) -> RotateAnswer {
    if cfg.identity_http3 {
        match MasqueH3Transport::connect(&cfg.identity_url) {
            Ok(transport) => {
                rotate_with(&IdentityClient::new(transport), cfg, new, statement).await
            }
            Err(e) => RotateAnswer::NotRotated(format!("{e:#}")),
        }
    } else {
        match HttpsTransport::connect(&cfg.identity_url) {
            Ok(transport) => {
                rotate_with(&IdentityClient::new(transport), cfg, new, statement).await
            }
            Err(e) => RotateAnswer::NotRotated(format!("{e:#}")),
        }
    }
}

async fn rotate_with<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
    new: &(impl EndpointSigner + Sync),
    statement: &serde_json::value::RawValue,
) -> RotateAnswer {
    let (auth0, assertion) = match rotation_credentials(cfg).await {
        Ok(credentials) => credentials,
        Err(e) => return RotateAnswer::NotRotated(format!("no credential for Identity: {e:#}")),
    };
    let auth = rotation_auth(cfg, auth0.as_deref(), assertion.as_deref());
    let challenge = match client
        .rotate_challenge(auth, cfg.endpoint.endpoint_id(), &new.public_jwk())
        .await
    {
        Ok(challenge) => challenge,
        Err(e) => return rotation_refusal(&e, false),
    };
    let rotated = client
        .rotate(
            auth,
            &cfg.endpoint,
            new,
            &challenge,
            statement,
            // The same narrowing and lifetime as every issue.
            &cfg.narrowing,
            cfg.token_ttl,
        )
        .await;
    match rotated {
        Ok(rotated) if rotated.key.thumbprint == new.jkt() => RotateAnswer::Rotated {
            pop_accepted_until: rotated.previous_key.map(|old| old.pop_accepted_until),
            token: Some(rotated.token),
        },
        // A yes about some other key is no answer about this one.
        Ok(rotated) => RotateAnswer::Lost(format!(
            "Identity answered that {} is current, which is not the key rotated to",
            rotated.key.thumbprint
        )),
        Err(e) => rotation_refusal(&e, true),
    }
}

/// What Identity's refusal of a rotation means; `sent` is whether the rotation
/// itself went out, rather than only its challenge.
fn rotation_refusal(error: &IdentityError, sent: bool) -> RotateAnswer {
    let said = error.to_string();
    match (error.status(), error.kind().as_deref()) {
        // **For good**: starting again does not change any of these.
        (Some(409), Some("key-log-conflict" | "key-already-used"))
        | (Some(400), Some("key-log-invalid"))
        | (Some(403), Some("key-rotation-not-allowed" | "endpoint-revoked"))
        | (Some(404), Some("endpoint-not-found")) => RotateAnswer::Refused(said),
        // Everything else in `4xx` may pass -- a Challenge that expired, `429
        // key-rotation-too-frequent`, `409 key-rotation-conflict`, and `400
        // key-algorithm-not-allowed` from an Identity that does not take
        // ML-DSA keys yet -- and is asked again next time.
        (Some(400..=499), _) => RotateAnswer::NotRotated(said),
        // **Anything else after the rotation went out might have switched**:
        // a `5xx`, no answer, and a `2xx` that would not decode, which the
        // client reports as an error carrying its status.
        _ if sent => RotateAnswer::Lost(said),
        _ => RotateAnswer::NotRotated(said),
    }
}

/// The key Identity holds as this Endpoint's current one, for a rotation to
/// `new` whose answer was lost.
///
/// - **The owner's sign-in reads it** (§8.12.5).
/// - **An Enrollment Key cannot** -- §8.12.5 is Auth0 only -- **so the keys
///   are asked instead** ([`key_that_renews`]): Identity renews a token only
///   for PoP by the key it holds as current (#500).
pub(crate) async fn current_endpoint_key(cfg: &P2pConfig, new: NextKey) -> CurrentKey {
    let (token, source) = match &cfg.credential {
        Credential::Auth0 { token, source, .. } => (token, source),
        Credential::Enrollment(enrollment) => {
            return if cfg.identity_http3 {
                match MasqueH3Transport::connect(&cfg.identity_url) {
                    Ok(transport) => {
                        key_that_renews(&IdentityClient::new(transport), cfg, enrollment, new).await
                    }
                    Err(e) => CurrentKey::Failed(format!("{e:#}")),
                }
            } else {
                match HttpsTransport::connect(&cfg.identity_url) {
                    Ok(transport) => {
                        key_that_renews(&IdentityClient::new(transport), cfg, enrollment, new).await
                    }
                    Err(e) => CurrentKey::Failed(format!("{e:#}")),
                }
            };
        }
    };
    let auth0 = match source {
        Some(source) => match source.auth0_token().await {
            Ok(token) => token,
            Err(e) => return CurrentKey::Failed(format!("no Auth0 token: {e:#}")),
        },
        None => token.clone(),
    };
    let id = cfg.endpoint.endpoint_id();
    let detail = if cfg.identity_http3 {
        match MasqueH3Transport::connect(&cfg.identity_url) {
            Ok(transport) => {
                IdentityClient::new(transport)
                    .get_endpoint(&auth0, id)
                    .await
            }
            Err(e) => return CurrentKey::Failed(format!("{e:#}")),
        }
    } else {
        match HttpsTransport::connect(&cfg.identity_url) {
            Ok(transport) => {
                IdentityClient::new(transport)
                    .get_endpoint(&auth0, id)
                    .await
            }
            Err(e) => return CurrentKey::Failed(format!("{e:#}")),
        }
    };
    match detail {
        Ok(detail) => match detail.current_key_thumbprint() {
            Some(current) => CurrentKey::Thumbprint(current.to_owned()),
            None => CurrentKey::Failed("Identity listed no key for this Endpoint".to_owned()),
        },
        Err(e) if matches!(e.status(), Some(401 | 403)) => CurrentKey::CannotLook(e.to_string()),
        Err(e) => CurrentKey::Failed(e.to_string()),
    }
}

/// **Which of the two keys Identity renews a token for**: the one it holds as
/// current, for an Endpoint that cannot read its key history (#500).
///
/// A renewal (§8.2.2 / §8.2.3, as [`refresh`] does it) takes PoP by the
/// current key and no other -- `pop_accepted_until` covers the tokens already
/// bound to a retired key, not new ones -- so a renewal **by `new`** that goes
/// through is Identity saying it switched, and one **by the loaded key**
/// (`cfg.endpoint`, the old key while the rotation is unconfirmed) that goes
/// through is Identity saying it did not. `new` first: a lost answer usually
/// means the rotation went through and its reply did not.
///
/// Neither, and nothing is known: [`CurrentKey::Failed`], to be tried again.
/// The refusals are not read for their reason. Identity answers
/// `pop-signature-invalid` for a key it does not hold and for much else, and
/// only a yes says which key it holds.
///
/// The tokens are dropped. The start that asked issues its own, with the keys
/// the answer leaves in use.
async fn key_that_renews<T: ControlPlaneTransport>(
    client: &IdentityClient<T>,
    cfg: &P2pConfig,
    enrollment: &Enrollment,
    new: NextKey,
) -> CurrentKey {
    let mut by_new = cfg.clone();
    by_new.endpoint =
        match EndpointIdentity::new(cfg.endpoint.endpoint_id(), EndpointSigningKey::from(new)) {
            Ok(endpoint) => endpoint,
            Err(e) => return CurrentKey::Failed(format!("the key rotated to: {e}")),
        };
    let new_refused = match refresh(client, &by_new, enrollment).await {
        Ok(_) => return CurrentKey::Thumbprint(by_new.endpoint.jkt()),
        Err(e) => e,
    };
    match refresh(client, cfg, enrollment).await {
        Ok(_) => CurrentKey::Thumbprint(cfg.endpoint.jkt()),
        Err(old_refused) => CurrentKey::Failed(format!(
            "Identity renewed a token for neither key, so which one it holds is not known yet: \
             the new key: {new_refused}; the old key: {old_refused}"
        )),
    }
}

/// How long before an Endpoint Token expires to replace it.
///
/// A renewal is one Identity round-trip; a token that lapses stops every proxy
/// call the session makes, including the bind that admits a new viewer. The
/// margin is generous for that reason.
const RENEW_MARGIN: Duration = Duration::from_secs(60);
/// Never renew more often than this, whatever a server says the TTL is.
const RENEW_MIN: Duration = Duration::from_secs(30);
/// How often to renew a token whose lifetime is **not** known.
///
/// Under the shortest TTL the spec recommends (§5.3 says 5–15 minutes), so a
/// token that might be a five-minute one is still replaced before the earliest
/// moment it could expire. This is a floor for ignorance and nothing else — a
/// token that *states* its lifetime is renewed against that instead, or a camera
/// running for weeks would reissue a fifteen-minute token every four minutes for
/// no reason.
const RENEW_UNKNOWN: Duration = Duration::from_secs(240);

/// How often to re-ask after a refusal that only a person can lift.
///
/// **Slow because nothing here changes it, and finite because somebody else
/// might.** An entitlement added while this process runs should reach it
/// without a restart, and five minutes is short against how long it takes to
/// notice an error and act on it, long against the transient retries this must
/// not be confused with.
const REFUSED_RETRY: Duration = Duration::from_secs(300);

/// When to renew, given what the Identity API said the token's lifetime is.
///
/// `None` — the caller supplied a token rather than issuing one, so its lifetime
/// is not known here — takes the interval that is safe without knowing.
///
/// **Public because the facade's control-plane cache asks the same question**
/// (`p2p_sdk_design.md` D13): how long a token it just issued can be relied on
/// for. A second margin written next to the cache would be a second number to
/// keep in step with the `RENEW_MARGIN` below — private, and deliberately so:
/// the margin is this module's to choose — and the two would drift the first
/// time one of them was tuned.
pub fn renew_delay(expires_in: Option<i64>) -> Duration {
    let Some(expires_in) = expires_in else {
        return RENEW_UNKNOWN;
    };
    let lifetime = Duration::from_secs(expires_in.max(0) as u64);
    // No upper bound: the peer said how long it is good for, and renewing more
    // often than that is traffic nobody asked for. The lower bound stops a
    // lapsed or absurdly short TTL turning into a busy loop.
    lifetime.saturating_sub(RENEW_MARGIN).max(RENEW_MIN)
}

/// How long to wait after `failures` consecutive renewal failures.
///
/// Doubling from [`RENEW_MIN`], capped at [`RENEW_UNKNOWN`]. Some failures never
/// stop being failures — a revoked refresh token means "sign in again", and
/// nothing this loop does will change that — so retrying every thirty seconds
/// forever is a request the Identity API can never satisfy, repeated for as long
/// as the camera is on. Backing off keeps the transient case fast and stops the
/// permanent one being a stream of traffic.
fn retry_delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(8);
    (RENEW_MIN * 2u32.saturating_pow(doublings)).min(RENEW_UNKNOWN)
}

/// Say what `pop-signature-invalid` usually means here, which is not what it
/// says.
///
/// **The server answers it for an Endpoint it cannot find, on purpose.**
/// Identity looks the Endpoint up by `(tenant, endpoint_id)` and, finding
/// nothing — "including one belonging to another tenant" — reports a signature
/// failure rather than admitting the id is unknown. That is the right answer to
/// give a stranger and a confusing one to give the owner: the key is fine, the
/// signature is fine, and what changed is which tenant the *token* names.
///
/// Signing in to an organization is exactly what changes it, so this is the
/// error a machine meets the first time it does. An Endpoint cannot follow:
/// its id is derived from its keypair and the same key cannot be registered
/// twice, so the answer is a new key registered under the organization.
///
/// **Not with a key the ID was not derived from** (#521) -- normally one the
/// Endpoint rotated to. Then there is a likelier reading to rule out first:
/// Identity still holds an earlier key of this Endpoint and has not switched
/// to the one signing (a rotation that reached the Proxy and not Identity, or
/// one made by another tool). Making a new key on the tenant reading would
/// throw away an Endpoint that is fine, so that reading comes first and the
/// tenant one after it -- a rotated Endpoint can meet a changed sign-in too.
/// Nothing here claims a rotation it has not seen: a key copied beside
/// another Endpoint's `.id` looks the same from here.
fn pop_failure_advice(error: &IdentityError, cfg: &P2pConfig) -> Option<String> {
    if error.kind().as_deref() != Some("pop-signature-invalid") {
        return None;
    }
    if !cfg.endpoint.is_first_key() {
        return Some(format!(
            // Worded apart from the tenant advice below on purpose: the phone
            // app matches that one's opening words to answer with a sign-in
            // hint, which is not the first thing to check here.
            "Identity did not accept the {} key {} signed with (thumbprint {}). That is not \
             the key this Endpoint's ID was derived from -- normally because the Endpoint \
             rotated to it -- so check first whether Identity has switched to it: see where \
             the key history and its rotation stand (`--key-log status`, or the Key history \
             panel). A rotation handed to the proxy and not yet to Identity is carried on at \
             the next start if this program started it; one made by another tool has to be \
             finished by that tool. Identity gives the same answer for an Endpoint it does not \
             find in the tenant the Auth0 token names, so if Identity holds this key and you \
             have signed in to another organization or a personal account since, the way on \
             is a new key registered under the sign-in you mean. That is a new Endpoint, and \
             everything paired with this one has to pair again, so rule out the rotation \
             first",
            cfg.endpoint.alg(),
            cfg.endpoint.endpoint_id(),
            cfg.endpoint.jkt(),
        ));
    }
    Some(format!(
        "Identity could not verify {}. It answers this both for a bad signature and for an \
         Endpoint it does not find in the tenant the Auth0 token names, so the usual cause is \
         that this Endpoint was registered before signing in to an organization -- or without \
         one. A registration cannot move between tenants, because the Endpoint ID is derived \
         from the keypair and one key registers once: make a new key and register it while \
         signed in to the organization you mean",
        cfg.endpoint.endpoint_id(),
    ))
}

/// Say what `enrollment-key-invalid` covers, since the server will not.
///
/// **§8.8.4 makes the answer uniform on purpose**: unknown, expired, revoked
/// and revoked-owner are one reply, so that holding a key tells an attacker
/// nothing about which. That uniformity is right on the wire and unhelpful to
/// the person reading a failed job, who gets "invalid" for a key they put in a
/// secret store and have not touched since.
///
/// **Expiry is the common one**, because a key lives seven days by default and
/// 30 at the most (§8.8.1), and nothing counts down to it: the only sign is
/// this, on a schedule nobody chose. So the four are named, with that one
/// first.
///
/// **And which key**, from [`Enrollment::source`]. A CI run holds two, with
/// different permissions, and reissuing the wrong one leaves the job failing
/// on the same line.
fn key_refused_advice(error: &IdentityError, enrollment: &Enrollment) -> Option<String> {
    if error.kind().as_deref() != Some("enrollment-key-invalid") {
        return None;
    }
    let named = match &enrollment.source {
        Some(source) => format!("the Enrollment Key in {source}"),
        None => "the Enrollment Key".to_owned(),
    };
    let replace = match &enrollment.source {
        Some(source) => format!("put it back in {source}"),
        None => "replace the secret".to_owned(),
    };
    Some(format!(
        "{named} was refused. The server answers the same way for all four reasons, so it \
         cannot say which: the key has expired (they live seven days by default, 30 at the \
         most, and nothing warns before it), or it was revoked, or its owner was, or it is \
         not a key this deployment knows. Issue another with \
         `portal-client --issue-enrollment-key` and {replace} -- naming the same \
         `--permissions` as the key it replaces, since leaving them out burns in the \
         server's default set rather than this role's"
    ))
}

/// The unattended paths' failure: the advice when the key is what was refused,
/// and which of the four calls it was otherwise.
///
/// Both, when there is advice — `during` first, the way the `anyhow` context
/// that used to carry it printed. "Invalid" says nothing about *when*, and a
/// renewal that fails days into a session is a different thing to look at than
/// an enrolment that never got off the ground.
fn key_refusal(error: IdentityError, enrollment: &Enrollment, during: &'static str) -> TokenError {
    let explain = match key_refused_advice(&error, enrollment) {
        Some(advice) => format!("{during}: {advice}"),
        None => during.to_owned(),
    };
    TokenError::identity(explain, error)
}

/// The same, for a refusal that is about the membership rather than the key.
fn membership_refusal(error: IdentityError, during: &'static str) -> TokenError {
    let explain = match membership_advice(&error) {
        Some(advice) => format!("{during}: {advice}"),
        None => during.to_owned(),
    };
    TokenError::identity(explain, error)
}

/// A transport to the Identity API that would not even build.
///
/// **`IdentityError::Transport` is the honest arm for it**: what failed is
/// reaching Identity, and a wait is the right reading. It is the *credential*
/// failures that must not land there — that is what [`TokenError::Credential`]
/// is for.
fn unreachable_identity(error: anyhow::Error) -> TokenError {
    TokenError::identity(
        "could not open a connection to the Identity API",
        IdentityError::Transport(error),
    )
}

/// Say what a membership refusal means for the person holding the token.
///
/// **Identity tells these two apart deliberately** (`guest_membership.md`
/// §3 D5), and the difference is what the person does next: an expiry is asked
/// to be extended, a revocation is asked about. Folded together they are a
/// `403` that reads as a bug in the tool.
///
/// **The date is not hidden from the person it is about.** Concealing whether
/// something exists is a rule about third parties, and this is a guest asking
/// after their own membership — so the server states the moment, and this keeps
/// it.
///
/// A guest refused for lack of a permission is the third shape, and the one
/// worth catching: it arrives as an ordinary `insufficient-permission` whose
/// detail happens to begin "guests cannot".
///
/// **Call this where the failure is reported, not where it is returned.** It
/// answers with an `anyhow::Error`, and `IdentityError` takes an `anyhow::Error`
/// by `#[from]` — so inside a function that returns `IdentityError`,
/// `.map_err(explain_membership_refusal)?` compiles, puts the `403` in the
/// `Transport` arm, and leaves it to be read as a network failure worth
/// retrying forever. That is what it did to `enrollment::issue` when these
/// routes became typed; `a_wrapped_refusal_loses_its_status` pins it.
pub fn explain_membership_refusal(error: IdentityError) -> anyhow::Error {
    match membership_advice(&error) {
        Some(advice) => anyhow::Error::from(error).context(advice),
        None => error.into(),
    }
}

/// What to tell the holder, when a refusal is about their membership.
///
/// Public because the advice has to outlive the `anyhow` wrapper it used to
/// arrive in: a caller holding an `IdentityError` — which, since D12, is every
/// caller of the inventory routes — can ask for the sentence without giving up
/// the type that says what the answer was.
pub fn membership_advice(error: &IdentityError) -> Option<&'static str> {
    let advice = match error.kind().as_deref() {
        Some("membership-expired") => {
            "this guest membership has ended. Everything it was issued stops with it -- ask \
             whoever invited you to extend it, which is one call on their side and takes \
             effect at the next renewal"
        }
        Some("membership-revoked") => {
            "this guest membership was revoked, which is not the same as running out: an \
             administrator of the tenant ended it early. The date it would have run to is \
             no longer the point"
        }
        // **Only when the server said it is about being a guest.** Every other
        // `insufficient-permission` is a narrowed token or a missing
        // entitlement, and answering those with a sentence about guests sends
        // the reader somewhere with nothing to find.
        Some("insufficient-permission") if error.to_string().contains("guests cannot") => {
            "a guest may connect and may not open a way in for anyone else. This is the \
             membership doing what it is for, not a permission that can be granted \
             separately"
        }
        _ => return None,
    };
    Some(advice)
}

/// Choose which explanation an issue's refusal gets, if any.
///
/// **Two guesses that must not talk over each other.** A membership refusal is
/// an answer about the *person*, stated by the server; the cross-tenant
/// explanation is this crate's guess about the *keypair*, offered when a run
/// that did not register here is refused. The membership answer wins, because
/// one of them was told to us and the other was inferred.
fn explain_issue_failure(
    error: IdentityError,
    cfg: &P2pConfig,
    registered_here: bool,
) -> TokenError {
    const DURING: &str = "could not issue an Endpoint Token";
    if membership_advice(&error).is_some() {
        return membership_refusal(error, DURING);
    }
    if registered_here {
        return TokenError::identity(DURING, error);
    }
    // **A `409` lands here too**, and that one *is* the cross-tenant collision:
    // the keypair is registered somewhere, this tenant cannot see it, and the
    // issue that follows is refused for exactly the reason `pop_failure_advice`
    // gives.
    let explain = match pop_failure_advice(&error, cfg) {
        Some(advice) => format!("{DURING}: {advice}"),
        None => DURING.to_owned(),
    };
    TokenError::identity(explain, error)
}

/// Whether retrying this failure could ever produce a different answer.
///
/// **`403` is the line.** The Identity API answers `403` when a rule refused
/// the request — `protocol-not-allowed` when the ceiling does not hold the
/// protocol asked for, `insufficient-permission`, `endpoint-revoked` — and none
/// of those turns on anything the caller can do from here. Everything else is
/// left retryable on purpose: `429` and `503` say when to come back, a `401`
/// is usually an Auth0 token the source is about to replace, and a transport
/// error is the network.
/// **The credential arm is deliberately not permanent.** A source that could
/// not hand over a token may manage on the next pass — a refresh that raced an
/// expiry, an authorization server briefly away — and where the cause really is
/// "sign in again", the app that owns the source has already been told. The
/// `Mismatched` arm does not arise here at all: a renewal repeats the config
/// whose registration the cell has already agreed with.
fn is_permanent(error: &TokenError) -> bool {
    matches!(error.outcome(), Outcome::Refused { .. })
}

/// Keep `proxy`'s Endpoint Token current for as long as the returned guard
/// lives.
///
/// `expires_in` is the lifetime of the token the session started with, when it
/// is known. Failures are logged and retried rather than propagated: the token
/// in force keeps working until it expires, so a transient Identity outage costs
/// nothing, and the alternative — ending a session that is streaming fine — is
/// worse than trying again.
pub fn spawn_token_renewal(
    cfg: P2pConfig,
    proxy: ProxyClient<MasqueH3Transport>,
    expires_in: Option<i64>,
) -> TokenRenewal {
    let mut delay = renew_delay(expires_in);
    let mut failures = 0u32;
    // Whether the refusal has already been reported, so it is said once rather
    // than every time the slow retry comes round.
    let mut refused = false;
    TokenRenewal(tokio::spawn(async move {
        loop {
            tokio::time::sleep(delay).await;
            match issue_endpoint_token(&cfg).await {
                Ok(token) => {
                    proxy.set_endpoint_token(&token.endpoint_token);
                    failures = 0;
                    // Whoever was going to act has acted; if it is ever refused
                    // again, that is news.
                    refused = false;
                    delay = renew_delay(Some(token.expires_in));
                    tracing::debug!(
                        expires_in = token.expires_in,
                        next = ?delay,
                        "endpoint token renewed",
                    );
                }
                Err(e) if is_permanent(&e) => {
                    // **`{:#}` is `anyhow`'s flag.** `TokenError`'s own
                    // `Display` is the one sentence it adds, so the status, the
                    // body and a transport cause all arrive only by going
                    // through `anyhow::Error` — and this message is the only
                    // place a refusal is ever said out loud.
                    let e = anyhow::Error::from(e);
                    // **Said once, loudly, and then asked for rarely.** A `403`
                    // is an authorization decision: the ceiling has to gain the
                    // protocol, or the Endpoint has to stop being revoked, and
                    // nothing this loop does brings either about. Retrying it
                    // every thirty seconds at `warn`, among the transient
                    // failures that look identical, is how the one failure
                    // somebody must act on becomes invisible.
                    //
                    // **But it is not asked for never.** Somebody reads that
                    // error and adds the entitlement a minute later, and a loop
                    // that had given up would let this process's token lapse
                    // anyway — every proxy call failing, nothing further
                    // logged, and a restart the only way back. So the asking
                    // slows to [`REFUSED_RETRY`] rather than stopping, and says
                    // nothing more unless the answer changes.
                    //
                    // The session is left alone either way: the token in force
                    // keeps working until it expires, and ending one that is
                    // forwarding fine is the worse of the two answers.
                    if !refused {
                        refused = true;
                        tracing::error!(
                            "the Endpoint Token cannot be renewed, and retrying will not \
                             change that: {e:#}. Somebody has to act — an entitlement to \
                             grant, or an Endpoint registered where this sign-in points. \
                             This keeps asking every {}s in case that happens; the session \
                             works until the current token expires",
                            REFUSED_RETRY.as_secs(),
                        );
                    } else {
                        tracing::debug!("still refused: {e:#}");
                    }
                    failures = 0;
                    delay = REFUSED_RETRY;
                }
                Err(e) => {
                    failures += 1;
                    delay = retry_delay(failures);
                    // The cause, for the reason the arm above gives.
                    let e = anyhow::Error::from(e);
                    // A failure here is not the end of the session — the token
                    // in force keeps working until it expires — but it is the
                    // beginning of one, so it is worth saying loudly once the
                    // retries start piling up. Where the cause is "sign in
                    // again", the source says so and the app's sign-in state has
                    // already been marked (see `auth0::RefreshingAuth0Token`);
                    // there is nothing this loop can do about it but keep asking
                    // more and more slowly.
                    tracing::warn!(
                        failures,
                        retry_in = ?delay,
                        "could not renew the endpoint token; the session keeps working \
                         until the current one expires: {e:#}",
                    );
                }
            }
        }
    }))
}

/// Stops the renewal when the session it belongs to goes away.
///
/// A detached renewal would keep asking the Identity API for tokens nobody
/// holds, for as long as the process runs.
pub struct TokenRenewal(tokio::task::JoinHandle<()>);

impl Drop for TokenRenewal {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_p2p_core::endpoint::EndpointKey;
    use isekai_p2p_core::ml_dsa::MlDsaKey;

    fn problem(status: u16, kind: &str) -> IdentityError {
        IdentityError::Api {
            status,
            body: format!(
                r#"{{"type":"https://identity.isekai.tools/problems/{kind}","status":{status}}}"#
            ),
            retry_after: None,
        }
    }

    fn a_config() -> P2pConfig {
        P2pConfig {
            identity_url: "http://127.0.0.1:1".to_owned(),
            identity_http3: false,
            proxy_url: String::new(),
            credential: crate::Credential::auth0("AT", None, false),
            protocol: "isekai-portal-v1".to_owned(),
            device_name: None,
            token_ttl: None,
            endpoint: EndpointIdentity::generate(),
            narrowing: Default::default(),
        }
    }

    /// **The slug is read off the body**, because the status alone cannot tell
    /// this refusal from the others a `401` covers.
    #[test]
    fn the_problem_slug_is_readable() {
        assert_eq!(
            problem(401, "pop-signature-invalid").kind().as_deref(),
            Some("pop-signature-invalid"),
        );
        assert_eq!(IdentityError::Time.kind(), None);
        assert_eq!(
            IdentityError::Api {
                status: 500,
                body: "not json".to_owned(),
                retry_after: None,
            }
            .kind(),
            None,
        );
    }

    /// **Identity answers `pop-signature-invalid` for an Endpoint it cannot
    /// find, deliberately.** To its owner that reads as "your key is broken",
    /// when the key is fine and the tenant moved — which is what signing in to
    /// an organization does. The explanation has to come from this side.
    #[test]
    fn a_tenant_mismatch_is_explained_rather_than_read_as_a_bad_key() {
        let cfg = a_config();
        let text = pop_failure_advice(&problem(401, "pop-signature-invalid"), &cfg)
            .expect("this one is explained");
        assert!(text.contains(cfg.endpoint.endpoint_id()), "{text}");
        assert!(text.contains("tenant"), "{text}");
        assert!(text.contains("new key"), "{text}");
    }

    /// **Said once and then asked for slowly, like the other refusals.**
    /// Nothing the renewal loop does registers an Endpoint in another tenant,
    /// and a token source that holds its tokens in memory never notices a
    /// re-login elsewhere — so left transient, the five-line explanation would
    /// be read out at `warn` every few minutes for the life of the process.
    #[test]
    fn a_tenant_mismatch_is_not_retried_every_few_minutes() {
        let cfg = a_config();
        let explained = explain_issue_failure(problem(401, "pop-signature-invalid"), &cfg, false);
        assert!(is_permanent(&explained));
        // The `401`s that are not this are still worth retrying: an Auth0 token
        // the source is about to replace is one of them.
        let other = explain_issue_failure(problem(401, "token-invalid"), &cfg, false);
        assert!(!is_permanent(&other));
    }

    /// **With a key rotated to, a new key is not the first advice** (#521):
    /// the likelier cause is an Identity that has not switched to it yet, and
    /// a new key would throw the Endpoint away. The tenant reading is still
    /// given, after it -- a rotated Endpoint can meet a changed sign-in too.
    #[test]
    fn a_rotated_key_is_told_to_check_the_rotation_before_starting_over() {
        let first = EndpointIdentity::generate();
        let rotated = EndpointIdentity::new(
            first.endpoint_id(),
            isekai_p2p_core::endpoint::EndpointKey::generate(),
        )
        .unwrap();
        assert!(!rotated.is_first_key());
        let cfg = P2pConfig {
            endpoint: rotated,
            ..a_config()
        };
        let text = pop_failure_advice(&problem(401, "pop-signature-invalid"), &cfg)
            .expect("this one is explained");
        assert!(text.contains(first.endpoint_id()), "{text}");
        assert!(text.contains(&cfg.endpoint.jkt()), "{text}");
        assert!(text.contains("--key-log status"), "{text}");
        let rotation = text.find("rotated to").expect("the rotation is named");
        let tenant = text.find("tenant").expect("the tenant reading is kept");
        let new_key = text.find("new key").expect("and its way on");
        assert!(
            rotation < tenant && tenant < new_key,
            "rotation first: {text}"
        );
        assert!(text.ends_with("rule out the rotation first"), "{text}");
        // What the phone app matches to answer with a sign-in hint instead.
        assert!(!text.contains("Identity could not verify"), "{text}");
    }

    /// Every other refusal is left as it came: this explains one message, it
    /// does not narrate them all.
    #[test]
    fn other_refusals_are_not_dressed_up() {
        let plain = pop_failure_advice(&problem(403, "insufficient-permission"), &a_config());
        assert!(plain.is_none(), "{plain:?}");
    }

    fn api_error(status: u16) -> TokenError {
        TokenError::identity(
            "could not renew the endpoint token",
            IdentityError::Api {
                status,
                body: String::new(),
                retry_after: None,
            },
        )
    }

    /// **"Invalid" is four answers wearing one name**, and the server will not
    /// say which — deliberately, so that holding a key reveals nothing. The
    /// person reading a failed job is owed the list, and expiry first: a key
    /// lives seven days by default and nothing counts down to it.
    #[test]
    fn a_refused_enrollment_key_says_what_that_covers() {
        let text = key_refused_advice(
            &problem(403, "enrollment-key-invalid"),
            &Enrollment::new("enr1_SECRET"),
        )
        .expect("a refused key is explained");
        assert!(text.contains("expired"), "{text}");
        assert!(text.contains("seven days"), "{text}");
        assert!(text.contains("--issue-enrollment-key"), "{text}");
    }

    /// **The remedy has to name a key**, because a CI run holds two with
    /// different permissions and the server's answer names neither. Without
    /// this the operator reissues whichever comes to mind, and half the time
    /// the job fails again on the same line.
    #[test]
    fn a_refusal_names_where_the_key_came_from() {
        let text = key_refused_advice(
            &problem(403, "enrollment-key-invalid"),
            &Enrollment::new("enr1_SECRET").from_source("ISEKAI_SERVER_ENROLLMENT_KEY"),
        )
        .expect("a refused key is explained");
        assert!(text.contains("ISEKAI_SERVER_ENROLLMENT_KEY"), "{text}");
        // And what a replacement has to carry, since omitting `--permissions`
        // burns in the server default and not the role's (§9.5, §15.2).
        assert!(text.contains("--permissions"), "{text}");
    }

    /// Everything else passes through as it came: this explains one refusal,
    /// not every one.
    #[test]
    fn other_enrolment_failures_are_left_alone() {
        let plain = key_refused_advice(
            &problem(403, "insufficient-permission"),
            &Enrollment::new("enr1_SECRET"),
        );
        assert!(plain.is_none(), "{plain:?}");
        // And the failure still says which call it was, which is the whole of
        // what this layer knows about it.
        let error = key_refusal(
            problem(403, "insufficient-permission"),
            &Enrollment::new("enr1_SECRET"),
            "could not obtain a renewal challenge",
        );
        assert!(error.to_string().contains("renewal challenge"), "{error}");
    }

    fn problem_with(status: u16, kind: &str, detail: &str) -> IdentityError {
        IdentityError::Api {
            status,
            body: format!(
                r#"{{"type":"https://identity.isekai.tools/problems/{kind}","status":{status},"detail":"{detail}"}}"#
            ),
            retry_after: None,
        }
    }

    /// **Expired and revoked are two different things to do something about**,
    /// and Identity separates them on purpose. A guest whose contract ran out
    /// asks for an extension; one who was cut off early asks why. Folded
    /// together they read as a fault in the tool.
    #[test]
    fn the_two_ways_a_membership_ends_are_told_apart() {
        let expired = explain_membership_refusal(problem_with(
            403,
            "membership-expired",
            "membership expired at 2026-09-01T00:00:00Z",
        ));
        let text = format!("{expired:#}");
        assert!(text.contains("has ended"), "{text}");
        // **The server's own date survives.** It is the answer to "how long
        // ago", and this is the person the date is about.
        assert!(text.contains("2026-09-01T00:00:00Z"), "{text}");

        let revoked = explain_membership_refusal(problem_with(
            403,
            "membership-revoked",
            "membership was revoked at 2026-09-01T00:00:00Z",
        ));
        let text = format!("{revoked:#}");
        assert!(text.contains("revoked"), "{text}");
        assert!(text.contains("not the same as running out"), "{text}");
    }

    /// The refusal a guest actually meets most is an ordinary
    /// `insufficient-permission`; only the detail says it is about a
    /// membership. Explaining the ones that do not say so would send every
    /// narrowed token's operator looking for a guest membership nobody has.
    #[test]
    fn only_a_permission_refusal_that_names_guests_is_explained_as_one() {
        let guest = explain_membership_refusal(problem_with(
            403,
            "insufficient-permission",
            "guests cannot issue enrollment keys",
        ));
        assert!(format!("{guest:#}").contains("open a way in"));

        let narrowed = explain_membership_refusal(problem_with(
            403,
            "insufficient-permission",
            "token lacks peer-listener:private:create",
        ));
        assert!(!format!("{narrowed:#}").contains("open a way in"));
    }

    /// **The two explanations have to compose.** A membership refusal is about
    /// the person and must not then be second-guessed as a cross-tenant
    /// keypair; everything else must still reach the explanation it had.
    #[test]
    fn a_membership_refusal_is_not_then_blamed_on_the_tenant() {
        let cfg = a_config();
        // The run that has not registered here is exactly the one the
        // cross-tenant explanation is written for, so this is where the two
        // would collide.
        let membership = explain_issue_failure(
            problem_with(
                403,
                "membership-expired",
                "membership expired at 2026-09-01T00:00:00Z",
            ),
            &cfg,
            false,
        );
        let text = membership.to_string();
        assert!(text.contains("has ended"), "{text}");
        assert!(!text.contains("tenant"), "{text}");
        // **The server's own date is still underneath**, now one layer down
        // rather than one `anyhow` context along: this is what the renewal
        // loop prints and what the holder acts on.
        let reported = format!("{:#}", anyhow::Error::from(membership));
        assert!(reported.contains("2026-09-01T00:00:00Z"), "{reported}");

        // And the case that explanation exists for still gets it.
        let pop = explain_issue_failure(problem(401, "pop-signature-invalid"), &cfg, false);
        assert!(pop.to_string().contains("tenant"), "{pop}");

        // A run that did register here is told neither story.
        let plain = explain_issue_failure(problem(401, "pop-signature-invalid"), &cfg, true);
        assert!(!plain.to_string().contains("tenant"), "{plain}");
    }

    /// **A rule refused, and asking again asks the same rule.** `403` is the
    /// only status the renewal loop stops on, because it is the only one whose
    /// answer is settled somewhere the caller cannot reach.
    #[test]
    fn a_refusal_is_permanent_and_the_rest_are_not() {
        assert!(is_permanent(&api_error(403)));
        for retryable in [401, 429, 500, 503] {
            assert!(
                !is_permanent(&api_error(retryable)),
                "{retryable} may well succeed next time",
            );
        }
    }

    /// **A credential that could not be minted is not a refusal.** It used to
    /// be impossible to confuse the two here, because a credential failure was
    /// an `anyhow` string with no `IdentityError` under it; with the arm it has
    /// to be said. The renewal keeps asking, because the source may well hand
    /// over a working token on the next pass.
    #[test]
    fn a_credential_failure_is_not_permanent() {
        let error = TokenError::credential(
            "could not obtain a current Auth0 token",
            anyhow::anyhow!("the refresh token has expired"),
        );
        assert!(!is_permanent(&error));
        assert!(matches!(
            error.outcome(),
            isekai_p2p_core::outcome::Outcome::Reauthenticate { .. }
        ));
    }

    #[test]
    fn a_transport_failure_is_not_permanent() {
        assert!(!is_permanent(&unreachable_identity(anyhow::anyhow!(
            "connection reset"
        ))));
    }

    /// **Attaching advice by wrapping costs the status**, which is how a `403`
    /// on `enrollment::issue` came to be read as a network failure once that
    /// route returned `IdentityError`: the arm takes an `anyhow::Error` by
    /// `#[from]`, so the wrap compiles and the refusal arrives as `Transport`.
    /// Hence [`explain_membership_refusal`] is for the reporting side and
    /// [`membership_advice`] for everyone else.
    #[test]
    fn a_wrapped_refusal_loses_its_status() {
        let refusal = problem_with(403, "membership-revoked", "revoked at 2026-09-01T00:00:00Z");
        assert_eq!(refusal.status(), Some(403));
        let wrapped = IdentityError::from(explain_membership_refusal(refusal));
        assert_eq!(wrapped.status(), None);
        assert_eq!(wrapped.kind(), None);
        assert!(matches!(
            TokenError::identity("could not issue an Endpoint Token", wrapped).outcome(),
            isekai_p2p_core::outcome::Outcome::Unreachable(_)
        ));
        // Where the type survives, the refusal reads as one.
        let kept = membership_refusal(
            problem_with(403, "membership-revoked", "revoked at 2026-09-01T00:00:00Z"),
            "could not issue an Endpoint Token",
        );
        assert!(matches!(
            kept.outcome(),
            isekai_p2p_core::outcome::Outcome::Refused { .. }
        ));
    }
    /// A token is replaced a margin before it lapses, not as it lapses: the
    /// renewal is a round-trip that can fail, and there has to be room to try
    /// again while the current token still works.
    #[test]
    fn a_token_is_replaced_before_it_expires() {
        assert_eq!(renew_delay(Some(300)), Duration::from_secs(240));
        assert_eq!(renew_delay(Some(180)), Duration::from_secs(120));
    }

    /// An unknown lifetime — the caller issued the token itself and only handed
    /// over the string — is treated as the shortest the spec recommends (§5.3
    /// says 5–15 minutes), so the replacement still lands before the earliest
    /// moment it could expire.
    #[test]
    fn an_unknown_lifetime_renews_inside_the_shortest_ttl() {
        assert_eq!(renew_delay(None), Duration::from_secs(240));
        assert!(renew_delay(None) < Duration::from_secs(300));
    }

    /// A stated lifetime is believed, however long. Clamping it to the
    /// unknown-lifetime interval would have a camera running for weeks reissue
    /// a fifteen-minute token every four minutes — four times the traffic the
    /// token's own expiry asks for, forever.
    #[test]
    fn a_stated_lifetime_is_not_shortened_to_the_unknown_one() {
        assert_eq!(renew_delay(Some(900)), Duration::from_secs(840));
        assert_eq!(renew_delay(Some(86_400)), Duration::from_secs(86_340));
        assert!(renew_delay(Some(900)) > RENEW_UNKNOWN);
    }

    /// A lapsed or absurdly short TTL must not turn into a busy loop against
    /// the Identity API.
    #[test]
    fn a_short_lifetime_still_has_a_floor() {
        assert_eq!(renew_delay(Some(0)), RENEW_MIN);
        assert_eq!(renew_delay(Some(-1)), RENEW_MIN);
        assert_eq!(renew_delay(Some(60)), RENEW_MIN);
    }

    fn scratch_key(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("isekai-p2p-key-{}-{name}.pem", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(endpoint_id_path(&path));
        path
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(endpoint_id_path(path));
    }

    #[test]
    fn the_id_file_sits_beside_the_key() {
        assert_eq!(
            endpoint_id_path(Path::new("/etc/isekai/endpoint-key.pem")),
            Path::new("/etc/isekai/endpoint-key.pem.id")
        );
        assert_eq!(endpoint_id_path(Path::new("key")), Path::new("key.id"));
    }

    #[test]
    fn a_new_endpoint_stores_its_key_and_its_id() {
        let path = scratch_key("new");

        // First call generates and persists both.
        let generated = load_or_generate_endpoint(&path).expect("generate");
        assert!(generated.is_first_key());
        let id_path = endpoint_id_path(&path);
        assert_eq!(
            std::fs::read_to_string(&id_path).unwrap(),
            format!("{}\n", generated.endpoint_id())
        );
        #[cfg(unix)]
        for file in [&path, &id_path] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{} must be owner-only", file.display());
        }

        // Second call reloads the identical Endpoint, and so does a read-only
        // load.
        let reloaded = load_or_generate_endpoint(&path).expect("reload");
        assert_eq!(generated.endpoint_id(), reloaded.endpoint_id());
        assert_eq!(generated.key().jkt(), reloaded.key().jkt());
        assert_eq!(
            load_endpoint(&path).unwrap().endpoint_id(),
            generated.endpoint_id()
        );

        cleanup(&path);
    }

    /// **The completion condition of P1**: an Endpoint made before IDs were
    /// stored has only its key, and keeps the name that key derives to.
    #[test]
    fn a_key_without_a_stored_id_keeps_its_name() {
        let path = scratch_key("legacy");
        let key = EndpointKey::generate();
        std::fs::write(&path, key.to_pkcs8_pem().unwrap()).unwrap();
        let id_path = endpoint_id_path(&path);

        // A read-only load derives it and writes nothing.
        let read = load_endpoint(&path).unwrap();
        assert_eq!(read.endpoint_id(), key.derive_endpoint_id());
        assert!(!id_path.exists(), "load_endpoint must not write");

        // The first load that may write stores it.
        let loaded = load_or_generate_endpoint(&path).unwrap();
        assert_eq!(loaded.endpoint_id(), key.derive_endpoint_id());
        assert_eq!(
            std::fs::read_to_string(&id_path).unwrap().trim(),
            key.derive_endpoint_id()
        );

        cleanup(&path);
    }

    /// A new key can be ML-DSA-65, named by its own thumbprint and stored
    /// with its ID. A key that is there is loaded whatever is asked for a new
    /// one. Without its ID file it does not load -- it could be a key rotated
    /// to -- and the refusal says what the ID would be if it is the first.
    #[test]
    fn a_new_key_can_be_ml_dsa_and_keeps_its_id() {
        let path = scratch_key("ml-dsa-first");
        let id_path = endpoint_id_path(&path);
        let made = load_or_generate_endpoint_with(&path, KeyAlg::MlDsa65).unwrap();
        assert_eq!(made.alg(), KeyAlg::MlDsa65);
        assert!(made.is_first_key());
        assert_eq!(
            std::fs::read_to_string(&id_path).unwrap().trim(),
            made.endpoint_id()
        );

        // Loaded as it is, by either call.
        let again = load_or_generate_endpoint(&path).unwrap();
        assert_eq!(again.endpoint_id(), made.endpoint_id());
        assert_eq!(again.alg(), KeyAlg::MlDsa65);
        assert_eq!(load_endpoint(&path).unwrap().jkt(), made.jkt());

        // Its ID file never written -- a start that lost the race to make
        // it, or stopped in between: with nothing beside it, it is the first
        // key, and loads as the Endpoint it is. The start that may write
        // stores the ID again.
        std::fs::remove_file(&id_path).unwrap();
        assert_eq!(
            load_endpoint(&path).unwrap().endpoint_id(),
            made.endpoint_id()
        );
        assert!(!id_path.exists(), "load_endpoint must not write");
        assert_eq!(
            load_or_generate_endpoint(&path).unwrap().endpoint_id(),
            made.endpoint_id()
        );
        assert_eq!(
            std::fs::read_to_string(&id_path).unwrap().trim(),
            made.endpoint_id()
        );

        // With a key history beside it, it may be a key rotated to: refused,
        // saying what the ID is if it is the first.
        std::fs::remove_file(&id_path).unwrap();
        let kept = crate::key_continuity::KeyContinuity::beside(&path);
        std::fs::write(kept.log_path(), b"{}").unwrap();
        let e = format!("{:#}", load_endpoint(&path).unwrap_err());
        assert!(e.contains(made.endpoint_id()), "{e}");
        assert!(e.contains("Put the ID file back"), "{e}");
        let _ = std::fs::remove_file(kept.log_path());

        cleanup(&path);
    }

    /// An ID left behind by a key that was deleted would name the new key's
    /// Endpoint after the old one.
    #[test]
    fn a_new_key_replaces_a_stale_id() {
        let path = scratch_key("stale");
        let stale = EndpointKey::generate().derive_endpoint_id();
        std::fs::write(endpoint_id_path(&path), format!("{stale}\n")).unwrap();

        let made = load_or_generate_endpoint(&path).unwrap();
        assert_ne!(made.endpoint_id(), stale);
        assert!(made.is_first_key());
        assert_eq!(
            std::fs::read_to_string(endpoint_id_path(&path))
                .unwrap()
                .trim(),
            made.endpoint_id()
        );

        cleanup(&path);
    }

    /// An EC key and an ID that do not belong together are refused, naming
    /// both files; so is an ID that is not one.
    #[test]
    fn a_key_and_an_id_from_different_endpoints_are_refused() {
        let path = scratch_key("mixed");
        let key = EndpointKey::generate();
        std::fs::write(&path, key.to_pkcs8_pem().unwrap()).unwrap();
        let id_path = endpoint_id_path(&path);

        let other = EndpointKey::generate().derive_endpoint_id();
        std::fs::write(&id_path, &other).unwrap();
        for loaded in [load_endpoint(&path), load_or_generate_endpoint(&path)] {
            let text = format!("{:#}", loaded.unwrap_err());
            assert!(text.contains(&other), "{text}");
            assert!(text.contains(&key.derive_endpoint_id()), "{text}");
            assert!(text.contains(&id_path.display().to_string()), "{text}");
        }
        // Nothing was overwritten on the way.
        assert_eq!(std::fs::read_to_string(&id_path).unwrap(), other);

        std::fs::write(&id_path, &other[..10]).unwrap();
        let text = format!("{:#}", load_endpoint(&path).unwrap_err());
        assert!(text.contains("not a full Endpoint ID"), "{text}");

        cleanup(&path);
    }

    /// Identity, played: every path asked, and for any of them an answer that
    /// reads both as a token and as a challenge.
    struct Asked(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl ControlPlaneTransport for Asked {
        async fn send(
            &self,
            method: &str,
            path: &str,
            _headers: &[(String, String)],
            _body: Vec<u8>,
        ) -> anyhow::Result<isekai_p2p_core::proxy::HttpResponse> {
            self.0.lock().unwrap().push(format!("{method} {path}"));
            Ok(isekai_p2p_core::proxy::HttpResponse {
                status: 200,
                body: br#"{"endpoint_token":"eyJ","token_type":"Bearer","expires_in":900,
                    "endpoint_id":"ep:x",
                    "challenge_id":"chl_1","challenge":"c","expires_at":"2099-01-01T00:00:00Z"}"#
                    .to_vec(),
                ..Default::default()
            })
        }
    }

    /// **A key rotated to is not registered again**, `register` or not:
    /// Identity would take it as a new Endpoint's first key. The token is
    /// issued straight away, under the stored name.
    #[tokio::test]
    async fn a_rotated_key_is_not_registered_again() {
        let origin = EndpointIdentity::generate();
        let rotated = EndpointIdentity::new(origin.endpoint_id(), MlDsaKey::generate()).unwrap();
        // **Nor enrolled again** (#497): Identity refuses the enrolment
        // challenge for a key that does not derive to the ID with `400`, not
        // the `409` an enrolled Endpoint gets, and every start failed. It
        // renews, and owes no slot back.
        let enrollment = Enrollment::new("ek_test");
        let cfg = P2pConfig {
            narrowing: Default::default(),
            identity_url: "https://identity.invalid".into(),
            identity_http3: false,
            proxy_url: "https://proxy.invalid".into(),
            credential: Credential::Enrollment(enrollment.clone()),
            protocol: "p".into(),
            device_name: None,
            token_ttl: None,
            endpoint: rotated.clone(),
        };
        let asked = std::sync::Arc::default();
        let client = IdentityClient::new(Asked(std::sync::Arc::clone(&asked)));
        issue(&client, &cfg).await.unwrap();
        let asked = asked.lock().unwrap().clone();
        assert!(asked.iter().all(|p| !p.contains("enroll")), "{asked:?}");
        assert!(!asked.is_empty());
        assert!(!enrollment.registered_here());

        let cfg = P2pConfig {
            narrowing: Default::default(),
            identity_url: "https://identity.invalid".into(),
            identity_http3: false,
            proxy_url: "https://proxy.invalid".into(),
            credential: Credential::auth0("auth0", None, true),
            protocol: "p".into(),
            device_name: None,
            token_ttl: None,
            endpoint: rotated,
        };
        let asked = std::sync::Arc::default();
        let client = IdentityClient::new(Asked(std::sync::Arc::clone(&asked)));
        issue(&client, &cfg).await.unwrap();
        let asked = asked.lock().unwrap().clone();
        assert!(asked.iter().all(|p| !p.contains("register")), "{asked:?}");
        assert_eq!(asked.len(), 1, "{asked:?}");
    }

    /// Identity, played from a script: one answer per request, in order,
    /// and every path asked.
    struct Scripted {
        answers: std::sync::Mutex<std::collections::VecDeque<anyhow::Result<(u16, String)>>>,
        asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl ControlPlaneTransport for Scripted {
        async fn send(
            &self,
            method: &str,
            path: &str,
            _headers: &[(String, String)],
            _body: Vec<u8>,
        ) -> anyhow::Result<isekai_p2p_core::proxy::HttpResponse> {
            self.asked.lock().unwrap().push(format!("{method} {path}"));
            let (status, body) = self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("asked more")?;
            Ok(isekai_p2p_core::proxy::HttpResponse {
                status,
                body: body.into_bytes(),
                ..Default::default()
            })
        }
    }

    fn answer(status: u16, kind: &str) -> anyhow::Result<(u16, String)> {
        Ok((
            status,
            format!(
                r#"{{"type":"https://isekai.tools/problems/{kind}","title":"t","status":{status}}}"#
            ),
        ))
    }

    const CHALLENGE: &str =
        r#"{"challenge_id":"chl_1","challenge":"c","expires_at":"2099-01-01T00:00:00Z"}"#;

    /// **What a rotation's answer means turns on whether the rotation went
    /// out.** Every answer is played against a real client, and read the way
    /// the rotation reads it.
    #[tokio::test]
    async fn a_rotation_is_read_by_what_was_sent() {
        let origin = EndpointIdentity::generate();
        let new = MlDsaKey::generate();
        let statement = serde_json::value::RawValue::from_string("{}".into()).unwrap();
        let cfg = P2pConfig {
            narrowing: Default::default(),
            identity_url: "https://identity.invalid".into(),
            identity_http3: false,
            proxy_url: "https://proxy.invalid".into(),
            credential: Credential::auth0("auth0", None, false),
            protocol: "p".into(),
            device_name: None,
            token_ttl: None,
            endpoint: origin,
        };
        let switched = format!(
            r#"{{"key":{{"thumbprint":"{}"}},
                "previous_key":{{"thumbprint":"old","pop_accepted_until":"2026-12-12T10:15:00Z"}},
                "key_log":{{"seq":2,"stored":true}},
                "endpoint_token":"eyJ","token_type":"Bearer","expires_in":900,"endpoint_id":"ep:x"}}"#,
            new.jkt()
        );
        let other = switched.replace(&new.jkt(), "someone-else");
        type Answers = Vec<anyhow::Result<(u16, String)>>;
        let cases: Vec<(&str, Answers, &str)> = vec![
            (
                "switched",
                vec![Ok((200, CHALLENGE.into())), Ok((200, switched))],
                "rotated",
            ),
            (
                "another key",
                vec![Ok((200, CHALLENGE.into())), Ok((200, other))],
                "lost",
            ),
            (
                "no answer",
                vec![Ok((200, CHALLENGE.into())), Err(anyhow::anyhow!("reset"))],
                "lost",
            ),
            (
                "5xx",
                vec![Ok((200, CHALLENGE.into())), answer(502, "bad-gateway")],
                "lost",
            ),
            (
                "a yes that does not decode",
                vec![
                    Ok((200, CHALLENGE.into())),
                    Ok((200, r#"{"key":{}}"#.into())),
                ],
                "lost",
            ),
            (
                "unreachable first",
                vec![Err(anyhow::anyhow!("reset"))],
                "not",
            ),
            (
                "5xx at the challenge",
                vec![answer(503, "unavailable")],
                "not",
            ),
            (
                "ML-DSA not taken yet",
                vec![answer(400, "key-algorithm-not-allowed")],
                "not",
            ),
            (
                "too soon",
                vec![
                    Ok((200, CHALLENGE.into())),
                    answer(429, "key-rotation-too-frequent"),
                ],
                "not",
            ),
            (
                "a fork",
                vec![Ok((200, CHALLENGE.into())), answer(409, "key-log-conflict")],
                "refused",
            ),
            (
                "ephemeral",
                vec![answer(403, "key-rotation-not-allowed")],
                "refused",
            ),
        ];
        for (case, answers, expected) in cases {
            let asked = std::sync::Arc::default();
            let client = IdentityClient::new(Scripted {
                answers: std::sync::Mutex::new(answers.into()),
                asked: std::sync::Arc::clone(&asked),
            });
            let answer = rotate_with(&client, &cfg, &new, &statement).await;
            let read = match &answer {
                RotateAnswer::Rotated {
                    pop_accepted_until,
                    token,
                } => {
                    assert_eq!(pop_accepted_until.as_deref(), Some("2026-12-12T10:15:00Z"));
                    assert!(token.is_some());
                    "rotated"
                }
                RotateAnswer::Lost(_) => "lost",
                RotateAnswer::NotRotated(_) => "not",
                RotateAnswer::Refused(_) => "refused",
            };
            assert_eq!(read, expected, "{case}: {answer:?}");
            let asked = asked.lock().unwrap();
            assert!(
                asked[0].ends_with("/keys/rotate/challenge"),
                "{case}: {asked:?}"
            );
        }
    }

    /// Identity, played as holding one key: it renews a token only for PoP by
    /// that key -- the ML-DSA one (`holds_new`), the EC one, or neither
    /// (`None`). Told apart by the signature's size: ML-DSA-65's is 3,309
    /// bytes, ES256's 64.
    struct Holds {
        holds_new: Option<bool>,
        asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl ControlPlaneTransport for Holds {
        async fn send(
            &self,
            method: &str,
            path: &str,
            _headers: &[(String, String)],
            body: Vec<u8>,
        ) -> anyhow::Result<isekai_p2p_core::proxy::HttpResponse> {
            let (status, body) = if path.ends_with("/challenge") {
                (200, CHALLENGE.to_owned())
            } else {
                let sent: serde_json::Value = serde_json::from_slice(&body)?;
                let by_new = sent["signature"].as_str().unwrap().len() > 1000;
                self.asked.lock().unwrap().push(format!(
                    "{method} {path} by {}",
                    if by_new { "new" } else { "old" }
                ));
                if self.holds_new == Some(by_new) {
                    (
                        200,
                        r#"{"endpoint_token":"eyJ","token_type":"Bearer","expires_in":900,
                            "endpoint_id":"ep:x"}"#
                            .to_owned(),
                    )
                } else {
                    answer(401, "pop-signature-invalid")?
                }
            };
            Ok(isekai_p2p_core::proxy::HttpResponse {
                status,
                body: body.into_bytes(),
                ..Default::default()
            })
        }
    }

    /// **An Endpoint that cannot read its key history asks the keys** (#500):
    /// a lost answer from Identity left an `--enroll` server signing with the
    /// key Identity had retired, and every start ended at `401`. Which key
    /// Identity renews a token for is which key it holds -- the new one asked
    /// first, since a lost answer is usually a rotation that went through.
    #[tokio::test]
    async fn an_enrolled_endpoint_finds_its_current_key_by_renewing() {
        let origin = EndpointIdentity::generate();
        let cfg = P2pConfig {
            narrowing: Default::default(),
            identity_url: "https://identity.invalid".into(),
            identity_http3: false,
            proxy_url: "https://proxy.invalid".into(),
            credential: Credential::Enrollment(Enrollment::new("ek_test")),
            protocol: "p".into(),
            device_name: None,
            token_ttl: None,
            endpoint: origin.clone(),
        };
        let Credential::Enrollment(enrollment) = &cfg.credential else {
            unreachable!()
        };
        for (holds_new, expected, renewals) in [
            (Some(true), "new", vec!["new"]),
            (Some(false), "old", vec!["new", "old"]),
            (None, "neither", vec!["new", "old"]),
        ] {
            let new = MlDsaKey::generate();
            let new_jkt = new.jkt();
            let asked = std::sync::Arc::default();
            let client = IdentityClient::new(Holds {
                holds_new,
                asked: std::sync::Arc::clone(&asked),
            });
            let current = key_that_renews(&client, &cfg, enrollment, NextKey::MlDsa65(new)).await;
            let read = match &current {
                CurrentKey::Thumbprint(jkt) if *jkt == new_jkt => "new",
                CurrentKey::Thumbprint(jkt) if *jkt == origin.jkt() => "old",
                CurrentKey::Failed(_) => "neither",
                other => panic!("{other:?}"),
            };
            assert_eq!(read, expected, "{holds_new:?}: {current:?}");
            let asked = asked.lock().unwrap();
            let by: Vec<&str> = asked
                .iter()
                .map(|a| a.rsplit(' ').next().unwrap())
                .collect();
            assert_eq!(by, renewals, "{asked:?}");
            assert!(
                asked
                    .iter()
                    .all(|a| a.contains("/v1/tokens/endpoint/refresh by")),
                "{asked:?}"
            );
        }
    }

    /// An ML-DSA key -- one rotated to, with the key history beside it -- is
    /// read with the ID beside it, and signs for that name; without the ID it
    /// is refused, since no name can be derived from it. Neither load writes
    /// anything.
    #[test]
    fn an_ml_dsa_key_signs_for_its_stored_id() {
        let path = scratch_key("ml-dsa");
        let origin = EndpointIdentity::generate();
        let key = MlDsaKey::generate();
        std::fs::write(&path, key.to_key_file().as_bytes()).unwrap();
        let id_path = endpoint_id_path(&path);
        let history = crate::key_continuity::KeyContinuity::beside(&path)
            .log_path()
            .to_path_buf();
        std::fs::write(&history, b"{}").unwrap();

        for loaded in [load_endpoint(&path), load_or_generate_endpoint(&path)] {
            let text = format!("{:#}", loaded.unwrap_err());
            assert!(text.contains("ML-DSA-65"), "{text}");
            assert!(text.contains(&id_path.display().to_string()), "{text}");
        }
        assert!(!id_path.exists(), "no ID was derived and written");

        std::fs::write(&id_path, origin.endpoint_id()).unwrap();
        for loaded in [load_endpoint(&path), load_or_generate_endpoint(&path)] {
            let endpoint = loaded.unwrap();
            assert_eq!(endpoint.endpoint_id(), origin.endpoint_id());
            assert_eq!(endpoint.alg(), isekai_p2p_core::endpoint::KeyAlg::MlDsa65);
            assert!(!endpoint.is_first_key());
            let signature = endpoint.sign_b64url(b"m");
            assert!(isekai_p2p_core::endpoint::verify_b64url(
                &key.public_jwk(),
                b"m",
                &signature
            ));
        }
        // Not overwritten with a PEM.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), *key.to_key_file());
        let _ = std::fs::remove_file(&history);
        cleanup(&path);
    }

    /// Several first starts on one path end with one Endpoint: every caller
    /// gets the key that stayed, and the ID beside it is that key's.
    #[test]
    fn racing_first_starts_agree_on_one_endpoint() {
        // An ML-DSA key too, whose ID cannot be derived once it has a
        // history: a start that reads the key before its ID is written takes
        // it as the first key it is.
        for (round, alg) in (0..20)
            .map(|r| (r, KeyAlg::Es256))
            .chain((20..30).map(|r| (r, KeyAlg::MlDsa65)))
        {
            let path = scratch_key(&format!("race-{round}"));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let ids: Vec<String> = (0..8)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        load_or_generate_endpoint_with(&path, alg)
                            .unwrap()
                            .endpoint_id()
                            .to_owned()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|t| t.join().unwrap())
                .collect();
            assert!(ids.windows(2).all(|w| w[0] == w[1]), "{ids:?}");
            assert_eq!(load_endpoint(&path).unwrap().endpoint_id(), ids[0]);
            assert_eq!(load_endpoint(&path).unwrap().alg(), alg);
            cleanup(&path);
        }
    }

    /// A key kept where the ID cannot be written beside it still loads, as it
    /// did before IDs were stored.
    #[cfg(unix)]
    #[test]
    fn a_key_in_a_read_only_place_still_loads() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("isekai-p2p-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("key.pem");
        let key = EndpointKey::generate();
        std::fs::write(&path, key.to_pkcs8_pem().unwrap()).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        // Root writes regardless of the mode, so there is nothing to show there.
        let writable = std::fs::write(dir.join("probe"), b"").is_ok();
        let loaded = load_or_generate_endpoint(&path);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let loaded = loaded.expect("a read-only key still loads");
        assert_eq!(loaded.endpoint_id(), key.derive_endpoint_id());
        if !writable {
            assert!(!endpoint_id_path(&path).exists());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `load_endpoint` does not make an Endpoint that is not there.
    #[test]
    fn a_read_only_load_needs_the_key() {
        let path = scratch_key("absent");
        assert!(load_endpoint(&path).is_err());
        assert!(!path.exists());
        assert!(!endpoint_id_path(&path).exists());
    }
}
