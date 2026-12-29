pub mod cert;

use bytes::Bytes;
use h3_util::msquic_async::{
    h3_msquic_async::{msquic, msquic_async},
    H3MsQuicAsyncConnector,
};
use http::{Request, Uri};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use std::{convert::Infallible, net::SocketAddr, sync::Arc};
use tokio::{sync::mpsc, task::JoinSet};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tower::{Service, ServiceBuilder, ServiceExt};
use tower_http::auth::AddAuthorizationLayer;

#[derive(serde::Deserialize)]
pub struct CertificateResponse {
    pub hostname: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub pkcs12: String,
}

isekai_p2p_core::redacted_debug!(CertificateResponse { hostname, cert_pem } redacting { key_pem, pkcs12 });

/// Body for `PUT /udp_mode`.
///
/// `mode` must be `"shared"`, `"dedicated"`, or `null` / omitted to reset
/// to the server default.
#[derive(Debug, serde::Serialize)]
pub struct UdpModeSettingRequest {
    pub mode: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct UdpModeSettingResponse {
    /// `"shared"`, `"dedicated"`, or `null` (server default).
    pub mode: Option<String>,
}

pub fn make_msquic_async_client_config(
    registration: Option<Arc<msquic_async::Registration>>,
    alpn: &str,
) -> anyhow::Result<(Arc<msquic_async::Registration>, Arc<msquic::Configuration>)> {
    let registration = if let Some(registration) = registration {
        registration
    } else {
        Arc::new(msquic_async::Registration::new(
            &msquic::RegistrationConfig::default(),
        )?)
    };
    let alpn = [msquic::BufferRef::from(alpn)];
    let configuration = registration.open_configuration(
        &alpn,
        Some(
            &msquic::Settings::new()
                .set_IdleTimeoutMs(30_000)
                // Keep the connection from going idle into the timeout above.
                // Ten seconds leaves two attempts inside it.
                //
                // The peer usually pings too, and one side's keepalive is enough to
                // hold both ends open — a PING is ack-eliciting, so it resets the
                // receiver's idle timer and the sender's alike. This is here so that
                // staying up does not depend on the peer being configured that way.
                .set_KeepAliveIntervalMs(10_000)
                .set_PeerBidiStreamCount(100)
                .set_PeerUnidiStreamCount(100)
                .set_DatagramReceiveEnabled()
                .set_StreamMultiReceiveEnabled()
                // Accept observed-address reports from the peer so the caller
                // can learn how its address is seen (e.g. the MASQUE relay's
                // view of this server's public address).
                .set_ReceiveObservedAddressReports(),
        ),
    )?;

    let cred_config = msquic::CredentialConfig::new_client();
    configuration.load_credential(&cred_config)?;
    Ok((registration, Arc::new(configuration)))
}

/// How long a path may go without sending before it gets a PING.
///
/// Matches `isekai_p2p::peer::DIRECT_PATH_KEEPALIVE`, which documents why this
/// is `PathKeepAliveIntervalMs` and not the connection keepalive next to it.
const PATH_KEEP_ALIVE_INTERVAL_MS: u32 = 10_000;

/// Listener settings that only some callers want.
#[derive(Debug, Default, Clone, Copy)]
pub struct ListenerOptions {
    /// Offer the multipath transport parameter.
    ///
    /// Both ends have to offer it for it to be negotiated, and a peer that does
    /// not simply gets the connection it always got — so this is safe to turn on
    /// before the other side has it. What it buys is that a validated path
    /// becomes an *additional* active path rather than somewhere to migrate to,
    /// which is how a direct path stops decaying while it waits
    /// (`docs/p2p_mode_migration_plan.md` risk #24).
    ///
    /// Off by default: the legacy direct mode already migrates the way it always
    /// has, and this is not the change that fixes anything there.
    pub multipath: bool,
}

/// Let [`sslkeylog_file`] act on `SSLKEYLOGFILE`, for the rest of the process.
///
/// **Called by the apps' own `main`, not by any library.** This crate and
/// `isekai-p2p` are published, and plenty of developers keep
/// `SSLKEYLOGFILE` set in their shell for a browser. If the libraries read it
/// themselves, every program built on them would write its secrets there
/// without asking. The portal and camera binaries call this; the phone FFIs do
/// not.
///
/// It covers the connections to the Proxy as well: the flag is
/// [`isekai_p2p_core::sslkeylog`]'s, which the connectors built there and
/// here read.
pub fn allow_sslkeylogfile() {
    isekai_p2p_core::sslkeylog::allow();
}

/// The file `SSLKEYLOGFILE` names, opened to append, or `None`. It is `None`
/// when the variable is unset or empty, and when the program never called
/// [`allow_sslkeylogfile`].
///
/// **For debugging only.** It is the NSS key log format that curl, browsers
/// and Wireshark use. Every listener and every peer connection this process
/// makes then writes its TLS secrets there once the handshake completes. That
/// is enough to decrypt the whole connection, so it is read from the
/// environment and never from a config file or a flag. The first time any
/// connection, this one or one to the Proxy, is about to write it, a `warn!`
/// says so ([`isekai_p2p_core::sslkeylog::allowed`]).
///
/// The connections to the Proxy are made inside `h3-util`'s connector, which
/// opens the file itself when told it may (`allow_sslkeylogfile(true)` on
/// `H3MsQuicAsyncConnector`); the connectors built in `isekai-p2p-core` and
/// in this crate pass it [`isekai_p2p_core::sslkeylog::allowed`].
///
/// A new handle is opened on each call. With append mode, each connection's
/// writes go to the end of the file, so they do not overwrite each other.
/// Lines can still be mixed together when two handshakes finish at the same
/// moment. `msquic-async` writes each line with `writeln!` on an unbuffered
/// `File`, which takes several `write` calls. In a test run with many
/// connections in parallel, 20 of 172 lines came out mixed. With one
/// connection at a time, none did.
///
/// On unix, the file is refused unless it is safe to write secrets to. These
/// are the checks `h3-util` makes of the file it opens for the Proxy
/// connections, so that one `SSLKEYLOGFILE` is used by every connection or by
/// none:
/// - the path itself must not be a symbolic link, dangling or not, so that a
///   link planted there cannot send the secrets elsewhere (links in the
///   directories above it are still followed);
/// - it must be a regular file: a FIFO or a device is refused, and opening
///   one does not block;
/// - it must be owned by the effective user and have no group or other
///   permission bits. A file this creates is mode 0600;
/// - it must have exactly one hard link, so that a link to another of the
///   user's files cannot be planted at the path. The open also passes
///   `O_NOCTTY`, so that a terminal named there does not become the
///   controlling terminal before it is refused. (`h3-util` has made these two
///   since 0.0.7-p6.)
///
/// A file that cannot be opened or is refused is reported and skipped. The
/// connection goes ahead without it.
pub fn sslkeylog_file() -> Option<std::fs::File> {
    if !isekai_p2p_core::sslkeylog::allowed() {
        return None;
    }
    let path = std::env::var_os("SSLKEYLOGFILE").filter(|p| !p.is_empty())?;
    match open_sslkeylog_file(std::path::Path::new(&path)) {
        // The one-time `warn!` that says where the secrets go came from
        // `allowed()` above, which every writer of the file asks.
        Ok(file) => Some(file),
        Err(e) => {
            tracing::warn!(
                "SSLKEYLOGFILE is set but {} cannot be used: {e}",
                std::path::Path::new(&path).display()
            );
            None
        }
    }
}

/// Opens `path` to append, and on unix refuses it unless it is safe to write
/// secrets to (see [`sslkeylog_file`]).
fn open_sslkeylog_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW fails on a link in the last component, including a
        // dangling one that O_CREAT would otherwise create the target of.
        // O_NONBLOCK keeps a FIFO from blocking the open; it is refused below.
        // O_NOCTTY keeps a terminal from becoming the process's controlling
        // terminal in the moment before it is refused.
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::io::{Error, ErrorKind};
        use std::os::unix::fs::MetadataExt;
        // Checked on the open handle, so it is the file that will be written.
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(Error::new(ErrorKind::InvalidInput, "not a regular file"));
        }
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("owned by uid {}, not {euid}", meta.uid()),
            ));
        }
        // A hard link planted at the path passes every check above when it
        // is to one of the user's own files, and the secrets would be appended
        // to that file.
        if meta.nlink() != 1 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!("has {} hard links; it must have one", meta.nlink()),
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "mode {:o} lets others in; it must be 0600 or stricter",
                    meta.mode() & 0o7777
                ),
            ));
        }
    }
    Ok(file)
}

pub fn make_msquic_async_listener(
    registration: Option<Arc<msquic_async::Registration>>,
    alpn: &str,
    addr: Option<SocketAddr>,
    cert_pem: &str,
    key_pem: &str,
    pkcs12: Option<&str>,
) -> anyhow::Result<(Arc<msquic_async::Registration>, msquic_async::Listener)> {
    make_msquic_async_listener_with(
        registration,
        alpn,
        addr,
        cert_pem,
        key_pem,
        pkcs12,
        ListenerOptions::default(),
    )
}

pub fn make_msquic_async_listener_with(
    registration: Option<Arc<msquic_async::Registration>>,
    alpn: &str,
    addr: Option<SocketAddr>,
    cert_pem: &str,
    key_pem: &str,
    pkcs12: Option<&str>,
    options: ListenerOptions,
) -> anyhow::Result<(Arc<msquic_async::Registration>, msquic_async::Listener)> {
    let registration = if let Some(registration) = registration {
        registration
    } else {
        Arc::new(msquic_async::Registration::new(
            &msquic::RegistrationConfig::default(),
        )?)
    };
    let alpn = [msquic::BufferRef::from(alpn)];
    let settings = msquic::Settings::new()
        .set_IdleTimeoutMs(30_000)
        // **The same constant the dialling half uses**, and it has to be: this
        // is the listener end of the same connection, and `portal-core` sizes
        // its datagrams from it for *both* directions. Written as 1248 here
        // until P1 of `docs/portal_mtu_plan.md` — raising one end alone would
        // have left this one refusing every datagram at the new limit.
        .set_MaximumMtu(isekai_p2p_core::mtu::PEER_MTU)
        // **The same opt-in as the dialling half** (`isekai_p2p::peer`), and
        // for the same reason: seera-msquic 2.7.0 put
        // `QUIC_CONNECTION_EVENT_PATH_VALIDATED` behind a setting. Set on both
        // ends because which end sees it depends on which one sent the
        // `PATH_CHALLENGE` — the server for the initial path, and either for a
        // path added later.
        .set_PathValidatedEventEnabled()
        // Keeps the *connection* from going idle. It does not keep a path warm:
        // it is re-armed by any activity anywhere on the connection, so on a
        // connection that is carrying traffic it never fires at all. Keeping an
        // idle path alive is `PathKeepAliveIntervalMs` below.
        .set_KeepAliveIntervalMs(10_000)
        .set_PeerBidiStreamCount(100)
        .set_PeerUnidiStreamCount(100)
        .set_DatagramReceiveEnabled()
        .set_StreamMultiReceiveEnabled();
    let settings = if options.multipath {
        settings
            .set_MultipathEnabled()
            // How long a path may go without sending before it gets a PING,
            // counted per path and reset by nothing. Both ends have to set it —
            // each connection's timer runs off its own settings, and the default
            // is 0, which sends no PING at all.
            //
            // **The peer's half of this is also how a camera knows its viewer is
            // still there.** Once the video moves to the direct path, these
            // PINGs are the only thing left crossing the relay leg, and
            // `ListenerSession::renew_connections` renews that connection's
            // lease only while something is. Dropping the setting on either end
            // would look like a keepalive tidy-up and show up as viewers cut off
            // one connect TTL into watching.
            .set_PathKeepAliveIntervalMs(PATH_KEEP_ALIVE_INTERVAL_MS)
    } else {
        settings
    };
    let configuration = registration.open_configuration(&alpn, Some(&settings))?;

    #[cfg(not(windows))]
    {
        use std::io::Write;
        use tempfile::NamedTempFile;
        let mut cert_file = NamedTempFile::new()?;
        cert_file.write_all(cert_pem.as_bytes())?;
        let cert_path = cert_file.into_temp_path();
        let cert_path = cert_path.to_string_lossy().into_owned();

        let mut key_file = NamedTempFile::new()?;
        key_file.write_all(key_pem.as_bytes())?;
        let key_path = key_file.into_temp_path();
        let key_path = key_path.to_string_lossy().into_owned();

        let cred_config =
            msquic::CredentialConfig::new().set_credential(msquic::Credential::CertificateFile(
                msquic::CertificateFile::new(key_path.to_string(), cert_path.to_string()),
            ));
        configuration.load_credential(&cred_config)?;
    }

    #[cfg(windows)]
    {
        use base64::{engine::general_purpose, Engine as _};
        use schannel::cert_context::{CertContext, KeySpec};
        use schannel::cert_store::{CertAdd, Memory};
        use schannel::crypt_prov::{AcquireOptions, ProviderType};
        use schannel::RawPointer;
        use windows::core::PCWSTR;
        use windows::Win32::Security::Cryptography::{
            CertEnumCertificatesInStore, PFXImportCertStore, CRYPT_INTEGER_BLOB,
            PKCS12_PREFER_CNG_KSP,
        };

        if let Some(pkcs12) = pkcs12 {
            let pkcs12_bytes = general_purpose::STANDARD.decode(pkcs12)?;
            let mut blob = CRYPT_INTEGER_BLOB {
                cbData: pkcs12_bytes.len() as u32,
                pbData: pkcs12_bytes.as_ptr() as *mut u8,
            };
            let store = unsafe {
                PFXImportCertStore(&mut blob, PCWSTR::null(), PKCS12_PREFER_CNG_KSP)
                    .map_err(|e| anyhow::anyhow!("Failed to import PKCS#12 store: {e:?}"))?
            };
            let cert_ctx_ptr = unsafe { CertEnumCertificatesInStore(store, None) };
            if cert_ctx_ptr.is_null() {
                return Err(anyhow::anyhow!("No certificates found in PKCS#12 store"));
            }
            let cred_config = msquic::CredentialConfig::new().set_credential(
                msquic::Credential::CertificateContext(cert_ctx_ptr as *const _ as *mut _),
            );
            configuration.load_credential(&cred_config)?;
        } else {
            let mut store = Memory::new()
                .map_err(|e| anyhow::anyhow!("Failed to create memory store: {e:?}"))?
                .into_store();

            let name = String::from("ISEKAI-link-temp-cert");

            let cert_ctx = CertContext::from_pem(cert_pem)
                .map_err(|e| anyhow::anyhow!("Failed to execute CertContext::from_pem: {e:?}"))?;

            let mut options = AcquireOptions::new();
            options.container(&name);

            let type_ = ProviderType::rsa_full();

            let mut container = match options.acquire(type_) {
                Ok(container) => container,
                Err(_) => options
                    .new_keyset(true)
                    .acquire(type_)
                    .map_err(|e| anyhow::anyhow!("Failed to acquire new keyset: {e:?}"))?,
            };
            let key = key_pem.as_bytes();
            println!("{}", String::from_utf8_lossy(&key[..100]));
            container
                .import()
                .import_pkcs8_pem(key_pem.as_bytes())
                .map_err(|e| anyhow::anyhow!("Failed to import PKCS8 PEM: {e:?}"))?;

            cert_ctx
                .set_key_prov_info()
                .container(&name)
                .type_(type_)
                .keep_open(true)
                .key_spec(KeySpec::key_exchange())
                .set()
                .map_err(|e| anyhow::anyhow!("Failed to set key provider info: {e:?}"))?;

            let context = store
                .add_cert(&cert_ctx, CertAdd::Always)
                .map_err(|e| anyhow::anyhow!("Failed to add certificate to store: {e:?}"))?;

            let cred_config = msquic::CredentialConfig::new().set_credential(
                msquic::Credential::CertificateContext(unsafe { context.as_ptr() }),
            );

            configuration.load_credential(&cred_config)?;
        }
    }

    let listener = msquic_async::Listener::new(&registration, configuration)?;
    // Before `start`: a connection takes the file when it arrives, and one
    // that arrived first would never be logged.
    if let Some(file) = sslkeylog_file() {
        listener.set_sslkeylog_file(file)?;
    }
    listener.start(&alpn, addr)?;
    Ok((registration, listener))
}

pub async fn create_normal_channel(
    uri: Uri,
    reg: Arc<msquic_async::Registration>,
    config: Arc<msquic::Configuration>,
    config_qmux: Arc<msquic::Configuration>,
    is_unconnected: bool,
) -> anyhow::Result<channel_masque::H3Channel<H3MsQuicAsyncConnector, Full<Bytes>>> {
    let connector =
        H3MsQuicAsyncConnector::new(uri.clone(), config, Some(config_qmux), is_unconnected, reg)
            .allow_sslkeylogfile(isekai_p2p_core::sslkeylog::allowed());
    let channel = channel_masque::H3Channel::<_, Full<Bytes>>::new(connector, uri.clone(), None);
    Ok(channel)
}

/// Fetch a TLS certificate from the MASQUE server by making an HTTP/3 request over msquic.
pub async fn get_certificate(
    uri: Uri,
    jwt: &str,
    channel: channel_masque::H3Channel<H3MsQuicAsyncConnector, Full<Bytes>>,
) -> anyhow::Result<CertificateResponse> {
    let mut channel = ServiceBuilder::new()
        .option_layer((!jwt.is_empty()).then(|| AddAuthorizationLayer::bearer(jwt)))
        .service(channel);
    let uri = Uri::builder()
        .scheme(uri.scheme().cloned().expect("URI scheme is required"))
        .authority(uri.authority().cloned().expect("URI authority is required"))
        .path_and_query("/certificate")
        .build()?;
    let request = Request::builder()
        .uri(uri)
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = channel
        .ready()
        .await
        .map_err(|e| {
            tracing::error!("channel ready error: {e}");
            anyhow::anyhow!("channel ready error: {e}")
        })?
        .call(request)
        .await
        .map_err(|e| {
            tracing::error!("channel call error: {e}");
            anyhow::anyhow!("channel call error: {e}")
        })?;
    response.status().is_success().then(|| ()).ok_or_else(|| {
        anyhow::anyhow!(
            "Failed to get certificate: HTTP status {}",
            response.status()
        )
    })?;
    let data = response
        .into_body()
        .collect()
        .await
        .map_err(|e| {
            tracing::error!("response body collect error: {e}");
            anyhow::anyhow!("response body collect error: {e}")
        })?
        .to_bytes();
    Ok(serde_json::from_slice::<CertificateResponse>(&data)
        .map_err(|e| anyhow::anyhow!("Failed to parse certificate response: {e}"))?)
}

pub async fn get_public_address(
    uri: Uri,
    jwt: &str,
    channel: channel_masque::H3Channel<H3MsQuicAsyncConnector, Full<Bytes>>,
) -> anyhow::Result<SocketAddr> {
    let mut channel = ServiceBuilder::new()
        .option_layer((!jwt.is_empty()).then(|| AddAuthorizationLayer::bearer(jwt)))
        .service(channel);
    let uri = Uri::builder()
        .scheme(uri.scheme().cloned().expect("URI scheme is required"))
        .authority(uri.authority().cloned().expect("URI authority is required"))
        .path_and_query("/public_address")
        .build()?;
    let request = Request::builder()
        .uri(uri)
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = channel
        .ready()
        .await
        .map_err(|e| {
            tracing::error!("channel ready error: {e}");
            anyhow::anyhow!("channel ready error: {e}")
        })?
        .call(request)
        .await
        .map_err(|e| {
            tracing::error!("channel call error: {e}");
            anyhow::anyhow!("channel call error: {e}")
        })?;
    response.status().is_success().then(|| ()).ok_or_else(|| {
        anyhow::anyhow!(
            "Failed to get public address: HTTP status {}",
            response.status()
        )
    })?;
    let data = response
        .into_body()
        .collect()
        .await
        .map_err(|e| {
            tracing::error!("response body collect error: {e}");
            anyhow::anyhow!("response body collect error: {e}")
        })?
        .to_bytes();
    Ok(String::from_utf8(data.to_vec())
        .map_err(|e| anyhow::anyhow!("Failed to convert response body to UTF-8 string: {e}"))?
        .parse()
        .map_err(|e| anyhow::anyhow!("Failed to parse public address: {e}"))?)
}

pub async fn get_udp_mode(
    uri: Uri,
    jwt: &str,
    channel: channel_masque::H3Channel<H3MsQuicAsyncConnector, Full<Bytes>>,
) -> anyhow::Result<UdpModeSettingResponse> {
    let mut channel = ServiceBuilder::new()
        .option_layer((!jwt.is_empty()).then(|| AddAuthorizationLayer::bearer(jwt)))
        .service(channel);
    let uri = Uri::builder()
        .scheme(uri.scheme().cloned().expect("URI scheme is required"))
        .authority(uri.authority().cloned().expect("URI authority is required"))
        .path_and_query("/udp_mode")
        .build()?;
    let request = Request::builder()
        .uri(uri)
        .body(Full::new(Bytes::new()))
        .unwrap();

    let response = channel
        .ready()
        .await
        .map_err(|e| {
            tracing::error!("channel ready error: {e}");
            anyhow::anyhow!("channel ready error: {e}")
        })?
        .call(request)
        .await
        .map_err(|e| {
            tracing::error!("channel call error: {e}");
            anyhow::anyhow!("channel call error: {e}")
        })?;

    response.status().is_success().then(|| ()).ok_or_else(|| {
        anyhow::anyhow!("Failed to get udp mode: HTTP status {}", response.status())
    })?;
    let data = response
        .into_body()
        .collect()
        .await
        .map_err(|e| {
            tracing::error!("response body collect error: {e}");
            anyhow::anyhow!("response body collect error: {e}")
        })?
        .to_bytes();
    Ok(serde_json::from_slice::<UdpModeSettingResponse>(&data)
        .map_err(|e| anyhow::anyhow!("Failed to parse UDP mode setting response: {e}"))?)
}

pub async fn set_udp_mode(
    uri: Uri,
    jwt: &str,
    channel: channel_masque::H3Channel<H3MsQuicAsyncConnector, Full<Bytes>>,
    mode: &str,
) -> anyhow::Result<UdpModeSettingResponse> {
    let mut channel = ServiceBuilder::new()
        .option_layer((!jwt.is_empty()).then(|| AddAuthorizationLayer::bearer(jwt)))
        .service(channel);
    let uri = Uri::builder()
        .scheme(uri.scheme().cloned().expect("URI scheme is required"))
        .authority(uri.authority().cloned().expect("URI authority is required"))
        .path_and_query("/udp_mode")
        .build()?;
    let udp_mode_setting_request = UdpModeSettingRequest {
        mode: Some(mode.to_string()),
    };
    let request = Request::builder()
        .uri(uri)
        .method("PUT")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(
            &udp_mode_setting_request,
        )?)))
        .unwrap();

    let response = channel
        .ready()
        .await
        .map_err(|e| {
            tracing::error!("channel ready error: {e}");
            anyhow::anyhow!("channel ready error: {e}")
        })?
        .call(request)
        .await
        .map_err(|e| {
            tracing::error!("channel call error: {e}");
            anyhow::anyhow!("channel call error: {e}")
        })?;
    response.status().is_success().then(|| ()).ok_or_else(|| {
        anyhow::anyhow!("Failed to set udp mode: HTTP status {}", response.status())
    })?;
    let data = response
        .into_body()
        .collect()
        .await
        .map_err(|e| {
            tracing::error!("response body collect error: {e}");
            anyhow::anyhow!("response body collect error: {e}")
        })?
        .to_bytes();
    Ok(serde_json::from_slice::<UdpModeSettingResponse>(&data)
        .map_err(|e| anyhow::anyhow!("Failed to parse UDP mode setting response: {e}"))?)
}

pub async fn create_masque_channel(
    uri: Uri,
    reg: Arc<msquic_async::Registration>,
    config: Arc<msquic::Configuration>,
    config_qmux: Arc<msquic::Configuration>,
    is_unconnected: bool,
    conn_tx: Option<mpsc::Sender<h3_util::msquic_async::Established>>,
) -> anyhow::Result<
    channel_masque::H3Channel<
        h3_util::msquic_async::H3MsQuicAsyncConnector,
        StreamBody<ReceiverStream<Result<Frame<Bytes>, Infallible>>>,
    >,
> {
    let connector = h3_util::msquic_async::H3MsQuicAsyncConnector::new(
        uri.clone(),
        config,
        Some(config_qmux),
        is_unconnected,
        reg,
    )
    .allow_sslkeylogfile(isekai_p2p_core::sslkeylog::allowed());
    // Optionally hand the underlying QUIC connection back to the caller so it
    // can poll connection events (e.g. observed-address reports).
    let connector = if let Some(conn_tx) = conn_tx {
        connector.with_channel(conn_tx)
    } else {
        connector
    };
    let channel = channel_masque::H3Channel::<
        _,
        StreamBody<ReceiverStream<Result<Frame<Bytes>, Infallible>>>,
    >::new(connector, uri.clone(), None);
    Ok(channel)
}

pub async fn create_forward_masque_connection(
    jwt: &str,
    listen_addr: SocketAddr,
    channel: channel_masque::H3Channel<
        h3_util::msquic_async::H3MsQuicAsyncConnector,
        StreamBody<ReceiverStream<Result<Frame<Bytes>, Infallible>>>,
    >,
    tasks: &mut JoinSet<Result<(), anyhow::Error>>,
    shutdown_token: CancellationToken,
    public_addresses_out: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
) -> anyhow::Result<()> {
    let channel = ServiceBuilder::new()
        .layer(AddAuthorizationLayer::bearer(jwt))
        .service(channel);

    let mut client = channel_masque::MasqueClient::new(channel, None);

    tasks.spawn(async move {
        let mut events = client
            .start(channel_masque::MasqueClientMode::Forward(listen_addr), shutdown_token)
            .await
            .map_err(|e| {
                tracing::error!("Failed to start MasqueClient: {e:?}");
                anyhow::anyhow!("Failed to start MasqueClient: {e:?}")
            })?;
        while let Some(event) = events.recv().await {
            match event {
                channel_masque::MasqueClientEvent::PublicAddresses(public_addrs) => {
                    tracing::info!("public addresses: {:?}", public_addrs);
                    if let Some(ref out) = public_addresses_out {
                        let formatted = public_addrs
                            .iter()
                            .map(|a| a.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        *out.lock().unwrap() = Some(formatted);
                    }
                }
                channel_masque::MasqueClientEvent::NewRemoteHost(
                    remote_addr,
                    mapped_remote_addr,
                ) => {
                    tracing::info!(
                        "new remote host event: {remote_addr}, mapped address: {mapped_remote_addr}"
                    );
                }
                channel_masque::MasqueClientEvent::ResponseBodyEnded => {
                    tracing::info!("response body ended event");
                }
                channel_masque::MasqueClientEvent::ResponseBodyReceiveError(error) => {
                    tracing::warn!("response body receive error event: {error}");
                }
                channel_masque::MasqueClientEvent::NotificationChannelClosed => {
                    tracing::warn!("notification channel closed event");
                }
                channel_masque::MasqueClientEvent::SocketRegistrationFailed {
                    remote_addr,
                    error,
                } => {
                    tracing::warn!("socket registration failed for {remote_addr}: {error}");
                }
                channel_masque::MasqueClientEvent::ContextIdRegistrationFailed {
                    context_id,
                    remote_addr,
                    stage,
                    error,
                } => {
                    tracing::warn!(
                        "context_id registration failed (context_id={context_id}, remote={remote_addr}, stage={stage:?}): {error}"
                    );
                }
                channel_masque::MasqueClientEvent::CompressionAssignSendFailed {
                    context_id,
                    remote_addr,
                    error,
                } => {
                    tracing::warn!(
                        "compression assign send failed (context_id={context_id}, remote={remote_addr}): {error}"
                    );
                }
            }
        }
        tracing::debug!("MasqueClient event loop exited");
        Ok::<(), anyhow::Error>(())
    });
    Ok(())
}

/// Print `name version` and exit, if this invocation asked for it.
///
/// Only when it is the **first** argument — see the note inside on why.
///
/// **Called before anything else a `main` does**, which is the whole point.
/// `portal-client` run with no arguments generates an Endpoint key on its way
/// to telling you what it wanted instead; a `--version` that did that would
/// leave a file behind for answering a question. Asking argh after it parses
/// would be tidier to read and would still come after whatever the binary
/// does first, so this reads the arguments itself.
///
/// Here rather than four times over: the four shipped binaries print the one
/// string people paste into a bug report, and four copies is how they come to
/// disagree. The argh binaries also declare a `--version` switch so `--help`
/// lists it; this is what actually answers.
pub fn print_version_if_asked(name: &str, version: &str) {
    // **`args_os`, not `args`.** The latter panics on an argument that is not
    // valid Unicode, and this runs before anything else, so a path like
    // `--key /tmp/<invalid>.pem` would abort with a backtrace where argh used
    // to print one line and exit 1. The camera binaries never touched argv at
    // all before this; they are not going to start by panicking on one.
    //
    // **The first argument only.** Scanning them all cannot tell a flag from a
    // value: argh takes an option's value verbatim even when it starts with
    // `-`, so `--note -V` would print a version and exit 0 while the operator
    // believed a revocation ran, and `-- --version` would answer something
    // argh would have rejected. Nothing here knows which options take values,
    // and guessing wrong turns a real command into a silent no-op. Requiring
    // it first is a restriction that can be written down; the other is a trap.
    let Some(first) = std::env::args_os().nth(1) else {
        return;
    };
    if first == *std::ffi::OsStr::new("--version") || first == *std::ffi::OsStr::new("-V") {
        println!("{name} {version}");
        std::process::exit(0);
    }
}

/// [`print_version_if_asked`] for the calling crate, which is what every
/// caller wants: `CARGO_PKG_*` are expanded where the macro is used, not here.
#[macro_export]
macro_rules! version_if_asked {
    () => {
        $crate::print_version_if_asked(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
    };
}

#[cfg(test)]
mod sslkeylog_tests {
    use super::sslkeylog_file;
    use std::io::Write;

    /// One test, because `SSLKEYLOGFILE` is the process's: the cases would race
    /// each other as separate tests.
    #[test]
    fn sslkeylogfile_is_opened_to_append_only_when_set_and_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.log");

        // Set, but not allowed: a library never acts on it by itself.
        std::env::set_var("SSLKEYLOGFILE", &path);
        assert!(
            sslkeylog_file().is_none(),
            "only an app that allowed it logs"
        );
        assert!(!path.exists());
        super::allow_sslkeylogfile();

        std::env::remove_var("SSLKEYLOGFILE");
        assert!(sslkeylog_file().is_none());
        std::env::set_var("SSLKEYLOGFILE", "");
        assert!(sslkeylog_file().is_none(), "an empty value is not a path");

        std::env::set_var("SSLKEYLOGFILE", &path);
        sslkeylog_file().unwrap().write_all(b"first\n").unwrap();
        // A second handle, as the next connection gets, adds to the file.
        sslkeylog_file().unwrap().write_all(b"second\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first\nsecond\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the secrets are the owner's alone");
        }

        std::env::set_var("SSLKEYLOGFILE", dir.path().join("missing").join("keys.log"));
        assert!(
            sslkeylog_file().is_none(),
            "a file that cannot be opened is skipped"
        );
        std::env::remove_var("SSLKEYLOGFILE");
    }

    /// The files `sslkeylog_file` refuses on unix: the same ones `h3-util`
    /// refuses for the Proxy connections. Calls the opener directly, so it
    /// does not touch `SSLKEYLOGFILE` and cannot race the test above.
    #[cfg(unix)]
    #[test]
    fn a_key_log_file_that_is_not_safe_is_refused() {
        use super::open_sslkeylog_file;
        use std::io::ErrorKind;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // A file of the owner's alone is used, and one this creates is 0600.
        let own = dir.path().join("own.log");
        open_sslkeylog_file(&own).unwrap();
        let mode = std::fs::metadata(&own).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // Readable by the group or others: refused, and left as it was.
        let shared = dir.path().join("shared.log");
        std::fs::write(&shared, "").unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = open_sslkeylog_file(&shared).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        let mode = std::fs::metadata(&shared).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "the check does not change the file");

        // A link to a file that would pass: refused all the same.
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&own, &link).unwrap();
        assert!(
            open_sslkeylog_file(&link).is_err(),
            "a symbolic link is refused"
        );

        // A hard link to a file that would pass, as another user could plant
        // where hard links are not protected: refused, and nothing is written
        // to the file it shares.
        let hard = dir.path().join("hard.log");
        std::fs::hard_link(&own, &hard).unwrap();
        let e = open_sslkeylog_file(&hard).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        assert_eq!(std::fs::read(&own).unwrap(), b"");
        std::fs::remove_file(&hard).unwrap();
        open_sslkeylog_file(&own).expect("one link again: used");

        // A dangling link: refused, and its target is not created.
        let target = dir.path().join("elsewhere.log");
        let dangling = dir.path().join("dangling.log");
        std::os::unix::fs::symlink(&target, &dangling).unwrap();
        assert!(open_sslkeylog_file(&dangling).is_err());
        assert!(!target.exists(), "O_CREAT did not follow the link");

        // A directory is not a regular file.
        assert!(open_sslkeylog_file(dir.path()).is_err());

        // A FIFO: the open does not block, and it is refused -- by the open
        // itself (ENXIO, a write-only non-blocking open with no reader) or,
        // with a reader, by the regular-file check.
        let fifo = dir.path().join("fifo");
        let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(open_sslkeylog_file(&fifo).is_err(), "a FIFO is refused");
    }
}
