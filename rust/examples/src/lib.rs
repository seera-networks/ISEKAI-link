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

/// The arguments both binaries take, so the two read the same way.
#[derive(argh::FromArgs)]
pub struct Common {
    /// the control plane
    #[argh(option, default = "String::from(\"https://link.isekai.tools:6443\")")]
    pub proxy_url: String,
    /// where Endpoint Tokens come from
    #[argh(
        option,
        default = "String::from(\"https://identity.isekai.tools:9443\")"
    )]
    pub identity_url: String,
    /// the Auth0 token store written by `portal-client --login`
    #[argh(option)]
    pub auth0_tokens: PathBuf,
    /// this Endpoint's signing key, generated on first use
    #[argh(option)]
    pub key: PathBuf,
    /// register the Endpoint before issuing a token (first run with a new key)
    #[argh(switch)]
    pub register: bool,
}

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
