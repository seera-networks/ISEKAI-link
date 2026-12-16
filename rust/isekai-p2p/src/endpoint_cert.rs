//! The certificate this Endpoint presents on a peer connection: the key this
//! device holds, the request that gets it signed, and a self-signed fallback.
//!
//! **Not about video.** The listener that presents it happens to carry MJPEG
//! today and a forwarded TCP service tomorrow; what the certificate settles is
//! *which Endpoint answered*, which is the same question either way. Moved out
//! of `camera-core::tls` in plan §4.4, phase 1c-iii, so `portal-server` gets it
//! rather than a second copy of it.
//!
//! # The key is generated here and never leaves
//!
//! The relay carries the peer connection's ciphertext. While the proxy
//! generated the key that opens it, the encryption on that leg protected the
//! peers from everyone *except* the proxy sitting in the middle of it. So the
//! key is made on the device, kept at `0600`, and what goes to the proxy is a
//! certificate request — a public key and a name (spec §8.6.2).
//!
//! There is no path that accepts a key from the proxy. The old route that
//! handed one over is not called, not even as a fallback: the proxies that
//! needed it are gone and will not be deployed again, and a fallback nobody can
//! reach is a way for the key to leave the device that nobody can test either.
//!
//! Separate from the Endpoint key on purpose. That one is a signing-only
//! identity, ideally never out of secure storage and never handed to a QUIC
//! stack; reusing one key across two protocols is its own hazard.
//!
//! The same key is reused across issuances. A new one spends an issuance slot —
//! five per seven days — and would invalidate any pinning built on it later.
//!
//! # A self-signed development certificate
//!
//! Without a proxy that issues anything, the listener presents [`dev_cert`] and
//! the initiator dials with validation disabled (dev only), so any self-signed
//! certificate works. This is not used for the proxy or Identity API TLS, which
//! are real.
//!
//! # Why there is a PKCS#12 bundle, and why only on Windows
//!
//! `isekai_link_utils::make_msquic_async_listener` loads credentials two
//! different ways. On Unix it points msquic at the PEM files. On Windows it
//! either imports a **PKCS#12** blob (`PFXImportCertStore`) or, without one,
//! falls back to building a certificate context by hand — and that fallback
//! imports the private key through an **RSA** provider
//! (`ProviderType::rsa_full()`). `rcgen` generates ECDSA P-256, so the fallback
//! fails with `ASN1 bad tag value met` and the dev certificate is unusable on
//! Windows. Handing it the PKCS#12 path instead takes the branch that copes
//! with modern keys.
//!
//! The bundle is built with OpenSSL, which is a dependency worth having only
//! where it earns its keep. On Linux and macOS that would mean linking against
//! whatever OpenSSL the system ships, and the PEM path already works there — so
//! [`DevCert::pkcs12`] is `None` off Windows and nothing links OpenSSL.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
// The same re-export module the camera used, from inside the crate that owns
// it: `agent` is where this crate gathers the `isekai-p2p-core` names its API
// speaks in.
use crate::agent::{
    attest, Attestation, EndpointIdentity, IssuedCertificate, MasqueH3Transport, ProxyClient,
    ProxyError,
};
use crate::secret::write_secret;
use isekai_p2p_core::outcome::{Outcome, Reading};
use isekai_p2p_core::proxy::reading;
use rcgen::KeyPair;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// What the video listener needs to present a certificate: the chain the proxy
/// issued, and the key this device kept.
///
/// The same three fields [`DevCert`] carries, because the listener cannot tell
/// the difference and should not have to.
pub struct EndpointCert {
    /// The FQDN the certificate is for.
    pub hostname: String,
    /// The issued chain, leaf first.
    pub cert_pem: String,
    /// The device's key. **Never sent anywhere** — it is here because the
    /// listener has to be given it.
    pub key_pem: String,
    /// The pair as PKCS#12, on the platform that needs it. See the module docs.
    pub pkcs12: Option<String>,
}

/// Why a relay certificate could not be issued (D15 = B, as everywhere else).
///
/// **Three arms, cut by what the caller can do**, which is [`Outcome`]'s own
/// rule and not a count of the ways this can fail. There are eight of those --
/// two routes, a CSR, an expiry format, a missing issuing route, two
/// disagreements about what came back, and assembling the bundle -- and a
/// caller that branched on them would be reading a list of implementation
/// steps.
///
/// **What this replaced.** `anyhow` for 108 lines, which the facade could not
/// wrap: `isekai_sdk::Sdk::certificate` had to name
/// `Box<dyn Error + Send + Sync>` because an `SdkError` arm carrying those
/// words would promise a [`Reading`] it could not supply, and it had to find
/// the proxy's answer by downcasting through the chain to apply the retry
/// `Sdk::call` gives every other route. Both of those go away with this.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateError {
    /// The proxy refused the call, or could not be reached.
    ///
    /// **Two routes end up here**, and each carries its own reading: asking for
    /// the parameters is a `GET` with nothing to retry, and asking for a
    /// certificate is a `POST` whose `certificate-unavailable` is an ACME order
    /// still running. Reading one under the other's `Reading` would turn a wait
    /// into a refusal, or the reverse.
    #[error("{answer}")]
    Proxy {
        /// What the proxy said.
        ///
        /// **Not called `source`**, for the reason
        /// [`crate::SessionError::Proxy`] gives at length: `thiserror` would
        /// link it as this arm's cause whatever the `#[error]` string says, and
        /// an arm that adds no words of its own then prints the same sentence
        /// twice.
        answer: ProxyError,
        /// How the route it came from reads its answers.
        reading: &'static Reading,
    },

    /// The proxy answered, and the answer cannot be used.
    ///
    /// **A disagreement between the two sides**, which is what
    /// [`Outcome::Malformed`] names. Three ways to get here, and they are one
    /// arm because a caller does the same thing with all three: a proxy that
    /// answers the parameters route and not the issuing one, a certificate
    /// issued for another name, and one issued for another key.
    ///
    /// **Retrying costs an issuance**, which is why these are not reported as
    /// anything a caller is invited to repeat. The quota is per Endpoint and
    /// `certificate-rate-limited` "clears in days, not seconds".
    #[error("{explain}")]
    Malformed {
        /// What did not line up, with both sides' values where there are two.
        explain: String,
    },

    /// The proxy refused the attestation, which takes the certificate with it.
    ///
    /// **Most often this device does not hold the key the proxy pins.** The
    /// proxy takes an attestation only by the head of the Endpoint's key
    /// history, and the head moved on without this device: rotated by another
    /// tool, or the rotation file that held the new key was lost. Nothing here
    /// can mend that -- the key that would is not on this device -- so the
    /// error says so, and what to do. Read like [`Self::Proxy`]: the words are
    /// added, the outcome is the proxy's.
    #[error("{answer}. {explain}")]
    AttestationRefused {
        /// What the proxy said. Boxed: it is the larger half, and this error
        /// is in every `Result` of this module.
        answer: Box<ProxyError>,
        /// Which key this device attested with, and what to do.
        explain: String,
    },

    /// Something this host had to do first failed, so **nothing was sent**.
    ///
    /// Reading or generating the key, building the CSR, formatting the
    /// statement's expiry, assembling the bundle that comes back.
    #[error("{step}: {explain}")]
    Local {
        /// Which step, in the words of what it was trying to do.
        step: &'static str,
        /// What failed, with its causes flattened in -- `anyhow`'s `{:#}`,
        /// because the layers below here report with it and a `#[source]` on a
        /// field would print the top line twice.
        explain: String,
    },
}

impl CertificateError {
    /// What the caller can do about it.
    ///
    /// **`Local` is [`Outcome::Rejected`], and that is a deliberate departure
    /// from [`crate::RelayError`]**, whose own `Local` is reported as a
    /// transport failure "because `Outcome` has no arm for 'this host could not
    /// set itself up'". The reasoning there turns on a bound port coming free,
    /// so "retrying is not always wrong". Nothing here is like that: a key file
    /// that will not parse parses no better on the second read, and rcgen
    /// refusing a CSR refuses it again. What *is* true of all of them is
    /// `Rejected`'s own definition -- "the request did not stand up. **The
    /// state did not move**, so it can be fixed and sent again" -- and the fix
    /// is this host's, which `Unreachable` would point away from.
    pub fn outcome(&self) -> Outcome {
        match self {
            CertificateError::Proxy { answer, reading } => Outcome::of_proxy(answer, reading),
            CertificateError::AttestationRefused { answer, .. } => {
                Outcome::of_proxy(answer, &reading::CERTIFICATE_ISSUE)
            }
            CertificateError::Malformed { explain } => Outcome::Malformed {
                explain: explain.clone(),
            },
            CertificateError::Local { step, explain } => Outcome::Rejected {
                explain: format!("{step}: {explain}"),
            },
        }
    }

    /// An `anyhow` failure from the layers below, named by the step it was in.
    ///
    /// `{:#}` rather than `{}`: the context those functions add is the useful
    /// half, and without the flag only the outermost line survives.
    fn local(step: &'static str, failed: anyhow::Error) -> Self {
        CertificateError::Local {
            step,
            explain: format!("{failed:#}"),
        }
    }
}

/// Obtain the video listener's certificate, with the key never leaving here.
///
/// Three outcomes, and the caller treats the last two the same way:
///
/// | | |
/// | --- | --- |
/// | issued | a chain for a key this device generated (spec §8.6.2) |
/// | `None` | the proxy issues no certificates, or is older than the CSR route |
/// | error | [`CertificateError`], whose `outcome()` says what to do |
///
/// `None` is not a failure. A proxy without `--p2p-cert-domain` never issued
/// anything, and one older than the CSR route still answers the old
/// `GET /v1/peer/certificate` — but that route hands over a key the proxy
/// generated, which is the thing being removed, so this does not fall back to
/// it. The caller uses a dev certificate and the peer skips validation, exactly
/// as it did before any of this existed.
pub async fn issue(
    proxy: &ProxyClient<MasqueH3Transport>,
    endpoint_key: &EndpointIdentity,
    key: &KeyPair,
) -> Result<Option<EndpointCert>, CertificateError> {
    let parameters =
        proxy
            .certificate_parameters()
            .await
            .map_err(|answer| CertificateError::Proxy {
                answer,
                reading: &reading::CERTIFICATE_PARAMETERS,
            })?;
    let Some(params) = parameters else {
        // The proxy issues no certificates — no `--p2p-cert-domain` — so there
        // is nothing to ask for. The listener presents a development
        // certificate and the peer skips validation, as it did before any of
        // this existed.
        tracing::warn!("proxy issues no relay certificate; using a development one");
        return Ok(None);
    };
    // Said before asking, because the answer costs an issuance slot and the
    // reason is not otherwise visible: the proxy cannot know this device lost
    // its key, and this device cannot know what the proxy is holding.
    let local = spki_sha256(key);
    match &params.certificate {
        Some(cached) if cached.spki_sha256 != local => tracing::warn!(
            held = %cached.spki_sha256,
            local = %local,
            "the certificate the proxy holds is for another key — this device's is new or was \
             lost, and reissuing spends one of the Endpoint's issuances",
        ),
        _ => {}
    }

    // Said when it is nearly gone, because the way this is found out otherwise
    // is a `429` that lasts a week. Deleting the key file to test reissuance —
    // a reasonable thing to do — spends one each time.
    if let Some(quota) = &params.issue_quota {
        if quota.remaining <= 1 {
            tracing::warn!(
                remaining = quota.remaining,
                limit = quota.limit,
                reset_at = ?quota.reset_at,
                "few certificate issuances left for this Endpoint; a new key would need one",
            );
        } else {
            tracing::debug!(
                remaining = quota.remaining,
                limit = quota.limit,
                "issuance quota"
            );
        }
    }

    let csr = certificate_request(key, &params.hostname)
        .map_err(|e| CertificateError::local("build the certificate request", e))?;

    // Say, in this Endpoint's own hand, which key the certificate is for.
    //
    // **This is what the proxy cannot forge.** It can obtain a second valid
    // certificate for the same name — it owns the name and the ACME account —
    // but it cannot sign as this Endpoint, so an initiator that checks this
    // statement and then pins the key it names is talking to this device or to
    // nobody (spec §8.6.5).
    //
    // Published on the issuance request, so a certificate and the statement
    // about it are settled together and a cached re-issue carries a fresh one.
    // Optional, and ignored by a proxy that does not know the field, so sending
    // it costs nothing where it is not yet understood.
    //
    // The expiry is this side's to choose — it is one of the signed lines, so
    // nothing downstream can shorten it without breaking the signature, and the
    // proxy checks only that it is in the future. Deliberately *not* the
    // `not_after` of whatever certificate the proxy happens to be holding: that
    // is the expiry of the certificate being replaced, so on every renewal the
    // statement would expire with the old one, and on a camera that has been
    // off past it the statement would arrive already expired and be refused
    // before the CA was even asked.
    let expires_at = (OffsetDateTime::now_utc() + ATTESTATION_LIFETIME)
        .format(&Rfc3339)
        .map_err(|e| CertificateError::Local {
            step: "format the attestation's expiry",
            explain: e.to_string(),
        })?;
    let attestation = match attestation_withheld(&proxy.endpoint_token()) {
        None => Some(attest(endpoint_key, &params.hostname, &local, &expires_at)),
        Some(why) => {
            // Issued without one rather than not issued: the proxy refuses the
            // whole request over an attestation it cannot store, and this
            // Endpoint has no attestation obligation under such an ID either.
            // What is lost is only what an initiator could have pinned.
            tracing::warn!("issuing without an attestation: {why}");
            None
        }
    };

    let issued = issue_with_retries(proxy, &csr, attestation.as_ref())
        .await
        .map_err(|answer| {
            if attestation_refused(&answer, attestation.is_some()) {
                CertificateError::AttestationRefused {
                    explain: not_the_head(endpoint_key),
                    answer: Box::new(answer),
                }
            } else {
                CertificateError::Proxy {
                    answer,
                    reading: &reading::CERTIFICATE_ISSUE,
                }
            }
        })?;
    let Some(issued) = issued else {
        // `parameters` answered and this did not. They arrived in the same
        // change, so this is not a version this proxy can be — something is
        // answering for the route that should be issuing.
        return Err(CertificateError::Malformed {
            explain: "the proxy has the certificate parameters route but not the issuing one"
                .to_owned(),
        });
    };

    // Checked rather than trusted. A certificate for a different key is one
    // this listener cannot present, and finding that out at the TLS handshake
    // would say nothing about why.
    // Signed over `params.hostname`, presented as `issued.hostname`. They are
    // the same name in every case the proxy produces, and if they ever were not
    // the statement would fail to verify at every initiator — which reads as an
    // attack rather than as the disagreement it is.
    if issued.hostname != params.hostname {
        return Err(CertificateError::Malformed {
            explain: format!(
                "the proxy issued a certificate for {}, but the statement is about {}",
                issued.hostname, params.hostname,
            ),
        });
    }
    if issued.spki_sha256 != local {
        return Err(CertificateError::Malformed {
            explain: format!(
                "the proxy issued a certificate for another key (issued {}, local {})",
                issued.spki_sha256, local,
            ),
        });
    }
    tracing::info!(
        hostname = %issued.hostname,
        not_after = ?issued.not_after,
        "issued a relay certificate for a key that stayed on this device",
    );
    bundle(&issued.hostname, &issued.cert_pem, key)
        .map(Some)
        .map_err(|e| CertificateError::local("assemble the certificate bundle", e))
}

/// Whether the proxy refused the attestation this device sent (`400
/// attestation-invalid`).
fn attestation_refused(answer: &ProxyError, sent: bool) -> bool {
    sent && matches!(answer, ProxyError::Problem { status: 400, .. })
        && answer.kind() == Some("attestation-invalid")
}

/// What to say about [`CertificateError::AttestationRefused`]: which key this
/// device attested with, and what to do about it.
///
/// - **The key file's own key**: the history has most likely moved on to a key
///   this device does not hold (#470: a rotation by another tool, or a lost
///   rotation file), and the way back is to put that key in the key file.
/// - **The key a rotation of this device's moves to** (its rotation file
///   says the proxy serves it, and Identity still takes the key file's): this
///   device does hold the head, so that advice would be wrong -- the key file
///   is what PoP still signs with, and replacing it would stop the start at
///   Identity instead. The rotation is pointed at, and the key file is to be
///   left alone.
fn not_the_head(endpoint: &EndpointIdentity) -> String {
    let key = endpoint.attesting_key();
    if key.jkt() != endpoint.jkt() {
        return format!(
            "This device attested {} with the {} key {} that its own key rotation moves to, \
             which the proxy should be serving as the head. Leave the key file as it is: it \
             holds the key Identity still takes, and the rotation replaces it once Identity \
             has switched. portal-server's `--key-log status` (camera-server's window) says \
             where the rotation stands",
            endpoint.endpoint_id(),
            key.alg(),
            key.jkt(),
        );
    }
    format!(
        "This device attested {} with its {} key {}. The proxy takes an attestation only by \
         the head of the Endpoint's key history, so if the history has moved on to another \
         key -- rotated without this device, by another tool or with its rotation file lost \
         -- this device cannot attest until it holds that key: put it in the Endpoint's key \
         file, with the Endpoint ID in the ID file beside it, and start again",
        endpoint.endpoint_id(),
        key.alg(),
        key.jkt(),
    )
}

/// How long a statement stands.
///
/// It bounds the *statement*, not the certificate. What is vouched for is a
/// key, and the key is reused across issuances, so a statement outliving any
/// one certificate is not a statement about something that stopped being true.
/// A fresh one goes out with every issuance, so this only has to outlast the
/// gap between them.
pub(crate) const ATTESTATION_LIFETIME: time::Duration = time::Duration::days(90);

/// How long to wait between attempts when the proxy has nothing to say about it.
///
/// **The proxy's `Retry-After` wins when there is one**, which there is on
/// `certificate-unavailable`. These cover the case where there is not: an ACME
/// order that is merely slow, without turning a broken proxy into a minute of
/// silence at startup.
///
/// This used to say the transport could not see headers. It can, since the
/// enrolment work needed the same thing for `429 …-slots-exhausted`, so the
/// "better answer" that comment pointed at is now one line.
const ISSUANCE_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
];

/// The longest single wait to honour from a `Retry-After`.
///
/// The proxy advertises 30, so honouring the header cannot make startup worse
/// than the header being honest. A cap is still wanted: the value arrives from
/// outside, and three unbounded waits is a camera that never reports why it has
/// not started.
const MAX_HONOURED_RETRY_AFTER: Duration = Duration::from_secs(30);

/// Issue, retrying the answers that say retrying is the point.
///
/// **`certificate-unavailable` means an order is in flight or the CA was
/// slow** — a condition that clears on its own, and the first issuance for an
/// Endpoint is exactly when it happens. Failing on it would mean a camera that
/// cannot start the first time it is asked to.
///
/// Nothing else is retried. `certificate-rate-limited` clears in days, not
/// seconds, and `csr-invalid` is a fault on this side that will read the same
/// however many times it is sent.
async fn issue_with_retries(
    proxy: &ProxyClient<MasqueH3Transport>,
    csr: &str,
    attestation: Option<&Attestation>,
) -> Result<Option<IssuedCertificate>, ProxyError> {
    let mut delays = ISSUANCE_RETRY_DELAYS.iter();
    loop {
        let error = match proxy.issue_certificate(csr, attestation).await {
            Ok(issued) => return Ok(issued),
            Err(e) => e,
        };
        let retryable = matches!(
            &error,
            ProxyError::Problem { problem, .. }
                if problem.as_ref().map(|p| p.kind()) == Some("certificate-unavailable")
        );
        let Some(fallback) = delays.next().filter(|_| retryable) else {
            return Err(error);
        };
        // **What the proxy said, when it said anything.** It knows how long its
        // own ACME order has been running; this side is guessing.
        let delay = error
            .retry_after()
            .map(|asked| asked.min(MAX_HONOURED_RETRY_AFTER))
            .unwrap_or(*fallback);
        tracing::info!(?delay, "the proxy is not ready to issue yet: {error}");
        tokio::time::sleep(delay).await;
    }
}

/// Load the video TLS key, generating and persisting one on first use.
///
/// Reused across issuances: see the module docs for why a fresh key is not
/// free. Written `0600` and never sent — a caller that logs, backs up or syncs
/// this file has undone the point of it.
pub fn load_or_generate_cert_key(path: &Path) -> Result<KeyPair, CertificateError> {
    if let Some(key) = read_key(path)? {
        return Ok(key);
    }
    // P-256: on the proxy's accepted list, the same curve as the Endpoint key,
    // and the smallest handshake of the options.
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| {
        CertificateError::Local {
            step: "generate the certificate key",
            explain: e.to_string(),
        }
    })?;
    // Written through a temporary and renamed into place, so a crash between
    // the two leaves either the old file or none — never a half-written one.
    // A truncated key here is not a lost file: `read_key` would find it, fail
    // to parse it, and go on failing at every start, because a key is only
    // generated when there is nothing there at all.
    write_secret(path, key.serialize_pem().as_bytes()).map_err(|e| {
        CertificateError::local(
            "store the certificate key",
            e.context(format!("at {}", path.display())),
        )
    })?;

    // Read back rather than returning what was just generated. Two processes
    // starting together both generate, and the rename means one file wins; the
    // one that reads its own key would hold a key its own file does not have,
    // and would find out at the next start when the certificate it had issued
    // no longer matched. Whatever is on disk is the key.
    read_key(path)?.ok_or_else(|| CertificateError::Local {
        step: "read back the certificate key",
        explain: format!("it vanished after writing {}", path.display()),
    })
}

/// The key at `path`, or `None` if there is no file there.
///
/// A file that is present and unreadable is an error rather than a reason to
/// generate: overwriting it would throw away the identity a certificate was
/// issued against, and spend one of the Endpoint's issuances doing it.
fn read_key(path: &Path) -> Result<Option<KeyPair>, CertificateError> {
    let pem = match std::fs::read_to_string(path) {
        Ok(pem) => pem,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CertificateError::Local {
                step: "read the certificate key",
                explain: format!("failed to read {}: {e}", path.display()),
            })
        }
    };
    KeyPair::from_pem(&pem).map(Some).map_err(|e| {
        // **"failed to parse" stays in these words.** A test asserts on them,
        // because a truncated file reading as "no key here" would generate a
        // new one and spend an issuance -- see the function's own note.
        CertificateError::Local {
            step: "read the certificate key",
            explain: format!("failed to parse {}: {e}", path.display()),
        }
    })
}

/// A PKCS#10 certificate request for `hostname`, signed by `key`.
///
/// [`isekai_p2p_core::certificate::certificate_request`] builds it: §7.4.2 states
/// its CSR rules as identical to §8.6.2 rules 1–8, so the managed-domain route
/// and this one ask for the same thing and there is one place that knows what
/// that is.
pub fn certificate_request(key: &KeyPair, hostname: &str) -> anyhow::Result<String> {
    isekai_p2p_core::certificate::certificate_request(key, hostname)
}

/// SHA-256 of `key`'s SubjectPublicKeyInfo, base64url without padding.
///
/// The proxy reports the same value for what it has issued and cached, so
/// comparing them answers "is the certificate it holds still one this device
/// can use" — which nothing else can answer, since only this device has the key.
pub fn spki_sha256(key: &KeyPair) -> String {
    isekai_p2p_core::certificate::spki_sha256(key)
}

/// Why this Endpoint must not publish an attestation under `endpoint_token`,
/// or `None` when it may.
///
/// **Only a positively truncated ID withholds.** The token names the ID the
/// proxy acts under ([`isekai_p2p_core::identity::endpoint_id_claim`]), and the
/// proxy refuses an attestation under anything but the full form, with `400
/// attestation-invalid` -- and with it the certificate it was attached to
/// (#470, Addendum 1). A token this side cannot read is left to the proxy
/// rather than guessed at: the attestation is optional, and dropping it on a
/// guess would silently give up the pin.
///
/// Public so a caller can show the same reason as a state, not only as a log
/// line: an Endpoint in this position cannot attest or rotate until it is
/// registered again under its full ID.
pub fn attestation_withheld(endpoint_token: &str) -> Option<String> {
    let id = isekai_p2p_core::identity::endpoint_id_claim(endpoint_token)?;
    if isekai_p2p_core::endpoint::is_full_endpoint_id(&id) {
        return None;
    }
    Some(format!(
        "the Endpoint Token names {id}, not a full Endpoint ID (ep: and 64 hex digits). The \
         proxy accepts an attestation or a key history only under the full ID, so this \
         Endpoint cannot attest or rotate its key until it is registered again under it"
    ))
}

/// The SPKI digest of a certificate, in the form the attestation names.
///
/// The same value [`spki_sha256`] computes for a key, arrived at from the other
/// side: a certificate presented in a handshake. Comparing the two is what
/// makes a statement about a key into a statement about *this connection*.
///
/// `None` for anything that will not parse — a certificate that cannot be read
/// is not one that matched.
pub fn spki_sha256_of_certificate(der: &[u8]) -> Option<String> {
    isekai_p2p_core::certificate::spki_sha256_of_certificate(der)
}

/// Assemble what the listener needs from an issued chain and the local key.
///
/// The PKCS#12 is built here because this is the only side that can: the
/// issuance response deliberately carries no key.
pub fn bundle(hostname: &str, cert_pem: &str, key: &KeyPair) -> anyhow::Result<EndpointCert> {
    let key_pem = key.serialize_pem();
    let pkcs12 = pkcs12_bundle(cert_pem, &key_pem)?;
    Ok(EndpointCert {
        hostname: hostname.to_owned(),
        cert_pem: cert_pem.to_owned(),
        key_pem,
        pkcs12,
    })
}

/// A PEM certificate and its private key, plus — on Windows — the same pair
/// packaged as PKCS#12.
pub struct DevCert {
    pub cert_pem: String,
    pub key_pem: String,
    /// Base64 (standard alphabet) PKCS#12 with an empty password, in the shape
    /// `isekai_link_utils::make_msquic_async_listener` expects, or `None`
    /// where this build does not produce one (everywhere but Windows — see the
    /// module docs).
    pub pkcs12: Option<String>,
}

/// Generate a self-signed certificate for `subject_alt_names`
/// (e.g. `["localhost", "127.0.0.1"]`).
pub fn dev_cert(subject_alt_names: Vec<String>) -> anyhow::Result<DevCert> {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .context("failed to generate a self-signed development certificate")?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let pkcs12 = pkcs12_bundle(&cert_pem, &key_pem)?;
    Ok(DevCert {
        cert_pem,
        key_pem,
        pkcs12,
    })
}

/// The friendly name carried inside the bundle. Only ever seen in a certificate
/// store listing, so it just has to say where it came from.
#[cfg(windows)]
const PKCS12_FRIENDLY_NAME: &str = "ISEKAI-link dev certificate";

/// Package the PEM pair as base64 PKCS#12.
///
/// Empty password, matching the `PCWSTR::null()` that
/// `make_msquic_async_listener` passes to `PFXImportCertStore`.
#[cfg(windows)]
fn pkcs12_bundle(cert_pem: &str, key_pem: &str) -> anyhow::Result<Option<String>> {
    use base64::Engine as _;

    let cert = openssl::x509::X509::from_pem(cert_pem.as_bytes())
        .context("failed to parse the generated development certificate")?;
    let key = openssl::pkey::PKey::private_key_from_pem(key_pem.as_bytes())
        .context("failed to parse the generated development private key")?;
    let bundle = openssl::pkcs12::Pkcs12::builder()
        .name(PKCS12_FRIENDLY_NAME)
        .pkey(&key)
        .cert(&cert)
        .build2("")
        .context("failed to build a PKCS#12 bundle for the development certificate")?;
    let der = bundle
        .to_der()
        .context("failed to serialise the PKCS#12 bundle")?;
    Ok(Some(base64::engine::general_purpose::STANDARD.encode(der)))
}

/// No bundle off Windows: the PEM path is what gets used there, and building
/// one would drag in a system OpenSSL for nothing (see the module docs).
#[cfg(not(windows))]
fn pkcs12_bundle(_cert_pem: &str, _key_pem: &str) -> anyhow::Result<Option<String>> {
    Ok(None)
}

#[cfg(test)]
mod attestation_tests {
    use super::{attestation_refused, attestation_withheld, not_the_head, CertificateError};
    use base64::Engine as _;
    use isekai_p2p_core::endpoint::EndpointIdentity;
    use isekai_p2p_core::outcome::Outcome;
    use isekai_p2p_core::proxy::{Problem, ProxyError};

    fn jwt(claims: &str) -> String {
        format!(
            "header.{}.signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims)
        )
    }

    fn refused(status: u16, kind: &str) -> ProxyError {
        ProxyError::Problem {
            status,
            problem: Some(Problem {
                type_uri: format!("https://isekai.tools/problems/{kind}"),
                title: String::new(),
                status,
                detail: Some("attestation jwk is not this endpoint's pin key".into()),
            }),
            retry_after: None,
        }
    }

    /// **A refused attestation says which key this device signed with, and how
    /// to get the one its history moved on to.** An Endpoint rotated without
    /// this device -- by another tool, or with its rotation file lost --
    /// otherwise stops at every start with the proxy's bare `400`.
    #[test]
    fn a_refused_attestation_names_the_key_and_the_way_back() {
        assert!(attestation_refused(
            &refused(400, "attestation-invalid"),
            true
        ));
        // Not sent, so not this device's attestation that was refused.
        assert!(!attestation_refused(
            &refused(400, "attestation-invalid"),
            false
        ));
        assert!(!attestation_refused(&refused(400, "csr-invalid"), true));
        assert!(!attestation_refused(
            &refused(429, "certificate-rate-limited"),
            true
        ));

        let endpoint = EndpointIdentity::generate();
        let error = CertificateError::AttestationRefused {
            answer: Box::new(refused(400, "attestation-invalid")),
            explain: not_the_head(&endpoint),
        };
        let text = error.to_string();
        assert!(text.contains("not this endpoint's pin key"), "{text}");
        assert!(text.contains(&endpoint.jkt()), "{text}");
        assert!(text.contains("ES256"), "{text}");
        assert!(text.contains("key file"), "{text}");
        // **Not that advice mid-rotation**: there the device attests with the
        // key its rotation moves to and signs PoP with the key file's, which
        // Identity still takes. Replacing the key file would break that.
        let rotating = endpoint
            .clone()
            .with_attesting_key(isekai_p2p_core::ml_dsa::MlDsaKey::generate());
        let said = not_the_head(&rotating);
        assert!(said.contains(&rotating.attesting_key().jkt()), "{said}");
        assert!(said.contains("ML-DSA-65"), "{said}");
        assert!(said.contains("Leave the key file"), "{said}");
        assert!(!said.contains("put it in"), "{said}");
        // Read as the proxy's answer -- a refusal -- not as a disagreement.
        assert!(
            matches!(error.outcome(), Outcome::Rejected { .. }),
            "{:?}",
            error.outcome()
        );
    }

    /// A token for a row registered under a prefix of the ID: publishing would
    /// cost the certificate it rides on (`400 attestation-invalid`).
    #[test]
    fn a_truncated_endpoint_id_withholds_the_attestation_and_says_why() {
        let why = attestation_withheld(&jwt(r#"{"endpoint_id":"ep:f4d9c3"}"#))
            .expect("a prefix is withheld");
        assert!(why.contains("ep:f4d9c3"), "{why}");
        assert!(why.contains("full Endpoint ID"), "{why}");
    }

    #[test]
    fn a_full_endpoint_id_attests() {
        let full = format!("ep:{}", "0123456789abcdef".repeat(4));
        assert_eq!(
            attestation_withheld(&jwt(&format!(r#"{{"endpoint_id":"{full}"}}"#))),
            None
        );
    }

    /// Not knowing is not the same as knowing it is truncated: the
    /// attestation goes, and the proxy decides.
    #[test]
    fn a_token_without_a_readable_claim_attests() {
        assert_eq!(attestation_withheld(&jwt(r#"{"sub":"x"}"#)), None);
        assert_eq!(attestation_withheld("opaque"), None);
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;
    // The CSR and digest helpers are shared with the managed-domain route now,
    // so this names what the tests build with rather than what `tls` imports.
    use rcgen::CertificateParams;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("isekai-tls-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("endpoint-cert.pem")
    }

    /// The same key comes back, because a new one costs an issuance — five per
    /// seven days — and would invalidate anything pinned to the old one.
    #[test]
    fn the_key_is_generated_once_and_then_reused() {
        let path = temp_path("reuse");
        let _ = std::fs::remove_file(&path);

        let first = load_or_generate_cert_key(&path).expect("generate");
        let again = load_or_generate_cert_key(&path).expect("load");

        assert_eq!(
            spki_sha256(&first),
            spki_sha256(&again),
            "a restart must not order a new certificate",
        );
        let _ = std::fs::remove_file(&path);
    }

    /// It is a private key on disk. Anything that widens this has undone the
    /// reason the key is generated here at all.
    #[cfg(unix)]
    #[test]
    fn the_key_file_is_owner_only_from_the_start() {
        use std::os::unix::fs::PermissionsExt as _;

        let path = temp_path("mode");
        let _ = std::fs::remove_file(&path);
        load_or_generate_cert_key(&path).expect("generate");

        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the certificate key must be 0600");
        let _ = std::fs::remove_file(&path);
    }

    /// The two sides of the same value. A statement names a key by the digest
    /// of its SPKI; a handshake presents a certificate. If those did not agree
    /// for the same key, pinning would refuse every honest connection.
    #[test]
    fn a_certificate_digests_to_the_same_value_as_its_key() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
        let mut params =
            CertificateParams::new(vec!["e4f9c3.p2p.isekai.tools".to_owned()]).expect("params");
        params.distinguished_name = {
            let mut dn = rcgen::DistinguishedName::new();
            dn.push(rcgen::DnType::CommonName, "e4f9c3.p2p.isekai.tools");
            dn
        };
        let certificate = params.self_signed(&key).expect("self-signed");

        assert_eq!(
            spki_sha256_of_certificate(certificate.der()),
            Some(spki_sha256(&key)),
        );
    }

    /// A certificate for a different key digests differently — which is the
    /// whole of the pin.
    #[test]
    fn another_key_gives_another_digest() {
        let mine = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("mine");
        let theirs = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("theirs");
        let params = CertificateParams::new(vec!["host".to_owned()]).expect("params");
        let certificate = params.self_signed(&theirs).expect("self-signed");

        assert_ne!(
            spki_sha256_of_certificate(certificate.der()),
            Some(spki_sha256(&mine)),
        );
    }

    /// Anything unreadable is not a match, rather than an error to handle in
    /// the middle of a handshake.
    #[test]
    fn a_certificate_that_will_not_parse_is_not_a_match() {
        assert_eq!(spki_sha256_of_certificate(b"not a certificate"), None);
    }

    /// A key file that is there but unreadable is not a reason to make a new
    /// one. Overwriting it throws away the identity a certificate was issued
    /// against and spends one of five issuances a week doing it — so a
    /// truncated file has to be a loud failure, not a quiet fresh start.
    #[test]
    fn an_unreadable_key_is_an_error_and_not_a_new_one() {
        let path = temp_path("truncated");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "-----BEGIN PRIVATE KEY-----\ntruncated").expect("write");

        let err = load_or_generate_cert_key(&path).expect_err("must not silently replace it");
        assert!(
            format!("{err:#}").contains("failed to parse"),
            "the error should name what it could not read: {err:#}",
        );
        let _ = std::fs::remove_file(&path);
    }

    /// **`Local` is fixable here, not a network failure**, which is a
    /// deliberate departure from `RelayError::Local` -- see
    /// [`CertificateError::outcome`]. Pinned because the difference is one
    /// `Outcome` arm and the reason for it is not in the type.
    #[test]
    fn a_local_failure_says_the_state_did_not_move() {
        let failed = CertificateError::Local {
            step: "read the certificate key",
            explain: "failed to parse /tmp/k.pem".to_owned(),
        };
        assert!(
            matches!(failed.outcome(), Outcome::Rejected { .. }),
            "a key that will not parse parses no better on a retry, and nothing was sent: {:?}",
            failed.outcome(),
        );
        assert!(
            !matches!(failed.outcome(), Outcome::Unreachable(_)),
            "and it must not read as the network, which would send a caller into backoff",
        );
    }

    /// A disagreement about what came back is the proxy's answer being
    /// unusable, not a refusal: the request stood up and the certificate is
    /// real, it is just not the one that was asked for.
    #[test]
    fn a_certificate_for_another_key_is_a_disagreement() {
        let failed = CertificateError::Malformed {
            explain: "the proxy issued a certificate for another key".to_owned(),
        };
        assert!(matches!(failed.outcome(), Outcome::Malformed { .. }));
    }

    /// **The two routes read one answer differently, and that is why they have
    /// separate readings.**
    ///
    /// `certificate-unavailable` means an ACME order is still running, so on
    /// the issuing route it is a wait whatever status carries it --
    /// `retryable_kinds` is consulted before the status for exactly that
    /// reason. On the parameters route the kind means nothing, and the status
    /// is read as it stands.
    ///
    /// The real answer carries `503`, where both readings would say `Busy`
    /// anyway. The status here is chosen to make the rule visible rather than
    /// to describe a case the proxy produces -- which is the point: both
    /// readings were `PLAIN` for one revision, and that is when sharing one is
    /// free to do and invisible.
    #[test]
    fn the_issuing_route_reads_an_unavailable_order_as_a_wait() {
        let answer = ProxyError::Problem {
            status: 403,
            problem: Some(isekai_p2p_core::proxy::Problem {
                type_uri: "https://isekai.tools/problems/certificate-unavailable".to_owned(),
                title: "not yet".to_owned(),
                status: 403,
                detail: None,
            }),
            retry_after: Some(Duration::from_secs(2)),
        };
        let on_issue = CertificateError::Proxy {
            answer,
            reading: &reading::CERTIFICATE_ISSUE,
        };
        assert!(
            matches!(
                on_issue.outcome(),
                Outcome::Busy {
                    after: Some(after),
                    ..
                } if after == Duration::from_secs(2)
            ),
            "a wait, with the proxy's own number: {:?}",
            on_issue.outcome(),
        );

        let answer = ProxyError::Problem {
            status: 403,
            problem: Some(isekai_p2p_core::proxy::Problem {
                type_uri: "https://isekai.tools/problems/certificate-unavailable".to_owned(),
                title: "not yet".to_owned(),
                status: 403,
                detail: None,
            }),
            retry_after: Some(Duration::from_secs(2)),
        };
        let on_parameters = CertificateError::Proxy {
            answer,
            reading: &reading::CERTIFICATE_PARAMETERS,
        };
        assert!(
            matches!(on_parameters.outcome(), Outcome::Refused { .. }),
            "the kind is not this route's to honour: {:?}",
            on_parameters.outcome(),
        );
    }

    /// **`certificate-rate-limited` is not a wait**, on either route. It is the
    /// Endpoint's issuance quota, which `Reading::retryable_kinds` says
    /// "clears in days, not seconds" -- a caller that retries it hammers a
    /// days-long refusal. The `429` it comes with still reads as `Busy`, so
    /// what this pins is that the *kind* adds nothing: the answer is whatever
    /// the status says, and `after` is only what the proxy sent.
    #[test]
    fn the_quota_is_not_in_the_retryable_kinds() {
        assert!(
            !reading::CERTIFICATE_ISSUE
                .retryable_kinds
                .contains(&"certificate-rate-limited"),
            "retrying a week-long refusal is the mistake this list exists to avoid",
        );
    }

    /// The proxy checks the SAN against the name it derived (spec §8.6.2 rule
    /// 6) and rejects anything else, so the request has to carry exactly the
    /// hostname it was given — not one this side worked out.
    #[test]
    fn the_request_asks_for_the_name_it_was_given() {
        let path = temp_path("csr");
        let _ = std::fs::remove_file(&path);
        let key = load_or_generate_cert_key(&path).expect("generate");

        let csr = certificate_request(&key, "e4f9c3.p2p.isekai.tools").expect("csr");

        assert!(csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(csr.len() < 8 * 1024, "the proxy caps the CSR at 8 KiB");
        let der = pem_body(&csr);
        assert!(
            contains(&der, b"e4f9c3.p2p.isekai.tools"),
            "the SAN has to be the hostname the proxy gave",
        );
        assert!(
            !contains(&der, b"rcgen self signed cert"),
            "rcgen's default CN is not in the SAN, and ACME order validation \
             refuses a CN that is not",
        );
        let _ = std::fs::remove_file(&path);
    }

    /// The digest is over the public key, so it is the same whoever computes
    /// it — which is what makes comparing it to the proxy's answer meaningful.
    #[test]
    fn two_keys_do_not_share_a_digest() {
        let a = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a");
        let b = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("b");
        assert_ne!(spki_sha256(&a), spki_sha256(&b));
        assert_eq!(spki_sha256(&a), spki_sha256(&a));
    }

    fn pem_body(pem: &str) -> Vec<u8> {
        use base64::Engine as _;
        let body: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .expect("base64")
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// The bundle has to be present, decodable, and readable back as PKCS#12 —
    /// the shape `make_msquic_async_listener` hands to `PFXImportCertStore`.
    #[test]
    fn windows_dev_cert_carries_a_parseable_pkcs12_bundle() {
        use base64::Engine as _;

        let dev = dev_cert(vec!["localhost".to_owned()]).expect("generate");
        let encoded = dev.pkcs12.expect("Windows builds package a PKCS#12 bundle");
        let der = base64::engine::general_purpose::STANDARD
            .decode(&encoded)
            .expect("bundle is standard base64");
        let parsed = openssl::pkcs12::Pkcs12::from_der(&der).expect("bundle is PKCS#12");
        // Empty password, as `PFXImportCertStore` is called with a null one.
        let parsed = parsed
            .parse2("")
            .expect("bundle opens with an empty password");
        assert!(parsed.cert.is_some(), "bundle carries the certificate");
        assert!(parsed.pkey.is_some(), "bundle carries the private key");
    }
}
