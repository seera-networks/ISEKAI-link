//! What the two echo binaries share: getting signed in.
//!
//! **Not about echoing, which is why it is here rather than in either.** A
//! credential, a key and two URLs are what every application built on this
//! stack starts with, and repeating them in both files would bury the twenty
//! lines that are actually the example.

use std::path::PathBuf;

use isekai_sdk::{Auth0Config, Auth0TokenSource, Credential, P2pConfig, RefreshingAuth0Token};

/// What an app reports when it cannot even be built.
pub type Failed = Box<dyn std::error::Error + Send + Sync>;

/// The protocol both ends speak.
///
/// **Both ends have to agree, and the proxy enforces it**: a token narrowed to
/// one protocol reaches no listener on another. It is `isekai-portal-v1` here
/// because that is what a development proxy is configured for, not because an
/// echo has anything to do with portals.
pub const PROTOCOL: &str = "isekai-portal-v1";

/// What [`sign_in`] needs, gathered from whichever binary is asking.
///
/// **Not an `argh::FromArgs`, and it was one for a revision.** `argh` has no
/// flatten, so each binary declares its own options anyway -- which left this
/// derive parsed by nobody and already drifted from both CLIs (it carried no
/// default for `key` while both of them had one). A struct that only looks
/// like it defines the arguments is worse than a plain one.
pub struct Common {
    /// The control plane.
    pub proxy_url: String,
    /// Where Endpoint Tokens come from.
    pub identity_url: String,
    /// The Auth0 token store written by `portal-client --login`.
    pub auth0_tokens: PathBuf,
    /// This Endpoint's signing key, generated on first use.
    pub key: PathBuf,
    /// Register the Endpoint before issuing a token.
    pub register: bool,
}

/// How long to wait for msquic to go idle before leaving anyway.
///
/// The same five seconds `portal-core` and `camera-core` wait: generous next to
/// cancelled tasks dropping a connection, and short enough that Ctrl-C does not
/// look ignored. Exceeding it costs a peer a timeout instead of a close.
const DRAIN_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// Wind msquic down and leave with `code`. **Never returns.**
///
/// **Call this instead of returning from `main`.** Returning drops the tokio
/// runtime and with it the msquic registration, which runs
/// `RegistrationClose` -- a blocking call that waits uninterruptibly on any
/// outstanding handle, and the process aborts. Measured, twice: `echo-server`
/// ended in `SIGABRT` on Ctrl-C a line after printing "withdrawing the
/// listener", and `isekai-p2p`'s own `public-udp-service` example "ended in a
/// core dump" and then hung before it was given this shape.
///
/// [`isekai_sdk::drain`] is the facade's half: it drains the registration and
/// then **leaks** it, deliberately, so nothing below can block an exit. What
/// is left is not to run any destructor afterwards, which is what `_exit` is
/// for -- `std::process::exit` still runs what C has registered.
///
/// There is nothing to gain from closing a registration in a process that is
/// about to stop existing.
pub async fn leave(code: i32) -> ! {
    if !isekai_sdk::drain(DRAIN_WITHIN).await {
        eprintln!("msquic still had live handles; leaving anyway");
    }
    // Before `_exit`, which runs nothing -- and the ids and echoes a person is
    // reading are the whole output of these two programs.
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    // SAFETY: `_exit` ends the process. Nothing after it runs, which is the
    // point: every destructor left is one that can block.
    unsafe { libc_exit(code) }
}

unsafe extern "C" {
    #[link_name = "_exit"]
    fn libc_exit(code: i32) -> !;
}

/// The largest line either binary carries, and the buffer both use.
///
/// **A datagram is all-or-nothing and `recv` discards the rest.** A longer
/// line would be echoed truncated and printed as though it were the answer, so
/// the client refuses one and both sides say so if a read fills the buffer --
/// in programs whose whole contract is "what went in comes back", a silently
/// shortened answer is the worst outcome.
pub const MAX_LINE: usize = 2048;

/// Sign in and describe this Endpoint.
///
/// **The refreshing source, not a token.** A token has minutes of life and
/// these processes run for hours: the session's own renewal asks this source
/// for a current access token every few minutes, and without one a listener
/// would start answering `401` to every peer the moment the first token
/// lapsed. `Credential::auth0`'s second argument is where that goes.
///
/// **`register` is read once, when the Endpoint is created.** It reaches the
/// wire through registration only, and a second registration of the same key
/// answers `409` -- so passing it on every run is harmless, and changing
/// `device_name` later renames nothing.
pub async fn sign_in(common: &Common, device_name: &str) -> Result<P2pConfig, Failed> {
    // **Said and exited, rather than returned.** The loader's own message
    // already names the path; wrapping it would print it twice, and a
    // `String` error reaches `main` as a quoted `Debug`. What a person
    // running this for the first time needs is the next command.
    let tokens = match RefreshingAuth0Token::load(&common.auth0_tokens) {
        Ok(tokens) => tokens,
        Err(e) => {
            eprintln!("{e}");
            eprintln!("Run `portal-client --login --organization org_…` first.");
            std::process::exit(2);
        }
    };
    let source = RefreshingAuth0Token::new(
        Auth0Config::default(),
        tokens,
        // Written back here, so a refresh this process does is not lost to the
        // next one.
        Some(common.auth0_tokens.clone()),
    );
    Ok(P2pConfig {
        identity_url: common.identity_url.clone(),
        identity_http3: false,
        proxy_url: common.proxy_url.clone(),
        credential: Credential::auth0(
            Auth0TokenSource::auth0_token(source.as_ref()).await?,
            Some(source.clone()),
            common.register,
        ),
        protocol: PROTOCOL.to_owned(),
        device_name: Some(device_name.to_owned()),
        token_ttl: None,
        key: isekai_sdk::load_or_generate_key(&common.key)?,
        // Everything this account is entitled to. A narrowing is what an app
        // reaches for when a stolen token should not open the rest of a
        // person's access; it is not what an example needs.
        narrowing: Default::default(),
    })
}
