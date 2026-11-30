//! What the two echo binaries share: getting signed in.
//!
//! **Not about echoing, which is why it is here rather than in either.** A
//! credential, a key and two URLs are what every application built on this
//! stack starts with, and repeating them in both files would bury the twenty
//! lines that are actually the example.

use std::path::PathBuf;

use isekai_sdk::{
    Auth0Config, Auth0TokenSource, Credential, P2pConfig, ReachableListener, RefreshingAuth0Token,
};

/// What an app reports when it cannot even be built.
pub type Failed = Box<dyn std::error::Error + Send + Sync>;

/// The protocol both ends speak.
///
/// **Both ends have to agree, and the proxy enforces it**: a token narrowed to
/// one protocol reaches no listener on another. It is `isekai-portal-v1` here
/// because that is what a development proxy is configured for, not because an
/// echo has anything to do with portals.
pub const PROTOCOL: &str = "isekai-portal-v1";

/// The ALPN the QUIC pair speaks, which is **not** [`PROTOCOL`].
///
/// Two different agreements, and conflating them is easy because portal's
/// happen to be the same string. [`PROTOCOL`] is what the *proxy* enforces: a
/// token narrowed to one protocol reaches no listener on another, so it has to
/// be a protocol the deployment is configured for. This is what the two QUIC
/// ends agree between themselves, inside the tunnel, where the proxy has no
/// say -- so an application picks its own, and only the other end has to know
/// it.
///
/// `isekai_sdk::quic::{bind, connect}` take it as an argument for that reason;
/// `portal_core::transport` passes `PORTAL_ALPN` and `camera-core` its own.
pub const ALPN: &str = "isekai-echo-v1";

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

/// Send the stack's own reasons to stderr, filtered by `RUST_LOG`.
///
/// **Without this the programs cannot be debugged, and that was measured.**
/// Everything below here explains itself through `tracing`:
/// `direct_path::leg_of` warns "no relay leg claims this connection, though
/// others are claimed" when the way a leg is identified has stopped working,
/// `keep_on_the_best_path` says at `info` which path it moved onto and why,
/// and `isekai-p2p` says what the control plane answered. The first version of
/// these examples installed no subscriber, and a report of "it stays on the
/// relay" arrived with nothing in it that could say why.
///
/// **To stderr, so a pipe still works.** `echo hello | echo-client` reads the
/// echo off stdout; logs there would mix into it.
///
/// Useful settings:
///
/// ```sh
/// RUST_LOG=warn     # quieter: only what is going wrong
/// RUST_LOG=debug     # everything, msquic's own bookkeeping included
/// ```
///
/// With `RUST_LOG` unset it uses [`WHAT_TO_SAY`], which is `info` plus the two
/// modules that decide whether there is a direct path.
pub fn say_why() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(tracing_subscriber::filter::LevelFilter::INFO.into())
                .parse_lossy(
                    // `RUST_LOG=`, set and empty, is not a filter: it parses
                    // as nothing and leaves only the `info` default, quietly
                    // dropping the two directives that matter here.
                    std::env::var("RUST_LOG")
                        .ok()
                        .filter(|set| !set.trim().is_empty())
                        .unwrap_or_else(|| WHAT_TO_SAY.to_owned()),
                ),
        )
        .init();
}

/// What the examples log when `RUST_LOG` says nothing: `info`, plus the two
/// modules that decide whether there is a direct path.
///
/// **Because the reasons are split across both levels.** The leg not being on
/// an unconnected binding is `info`, "no relay leg claims this connection" is
/// `warn` -- but "no relay leg has reported" is `debug`, and so is most of what
/// the mover says about which path it is judging. At plain `info` a run can
/// still stay on the relay and not say why, which is the one outcome these
/// examples exist to explain.
///
/// **Target names are module paths, so a module that moves breaks this
/// silently.** The mover was `portal_core::path` until the §3.25 lift and this
/// still said so for a commit: the filter parses, the run is quieter, and
/// nothing reports a directive that matches nothing.
pub const WHAT_TO_SAY: &str = "info,isekai_p2p::direct_path=debug,isekai_p2p::path=debug";

/// The listener to reach, out of everything this Endpoint may connect to.
///
/// **The rule is `portal_core::session::choose_listener`'s**, which is the one
/// place in this workspace that had already thought it through, and its
/// reasoning is worth having here rather than paraphrased:
///
/// > **An Endpoint can be listed more than once, and it is not an ambiguity.**
/// > A server killed without withdrawing -- `kill -9`, a panic, an error on the
/// > way up -- leaves its listener listed until the lease expires, so a restart
/// > puts two rows there under one Endpoint ID.
///
/// So: keep what this token can actually reach (a token narrowed to one
/// protocol reaches no listener on another), take the newest row per Endpoint,
/// and only then call more than one an ambiguity -- which it is, because then
/// they are different *devices* and only a person knows which was meant.
pub fn newest_per_endpoint(
    reachable: &[ReachableListener],
    protocol: &str,
) -> Result<ReachableListener, Failed> {
    let mut matching: Vec<&ReachableListener> = reachable
        .iter()
        .filter(|l| l.protocol == protocol)
        .collect();
    // Latest deadline first, so the first row for an owner is the live one.
    // `listener_id` breaks a tie, so two registrations of the same second
    // answer the same way twice rather than at random.
    matching.sort_by(|a, b| {
        b.expires_at
            .cmp(&a.expires_at)
            .then_with(|| a.listener_id.cmp(&b.listener_id))
    });
    let mut seen = std::collections::HashSet::new();
    matching.retain(|l| seen.insert(l.owner_endpoint.clone()));

    match matching.as_slice() {
        [only] => Ok((*only).clone()),
        // **The likely cause first.** A grant outlives the listener it was made
        // against, so "nothing reachable" almost always means the far side is
        // not running -- and telling somebody to pair again sends them to an
        // operator for something they already have.
        [] => Err(format!(
            "nothing reachable on {protocol}. Is the server running? A grant outlives the listener it was made against, so having paired is not the same as having something to connect to."
        )
        .into()),
        several => {
            let mut said = format!("{} Endpoints are reachable; name one with --listener:
", several.len());
            for listener in several {
                said.push_str(&format!(
                    "  {}  on {}  (until {})
",
                    listener.listener_id, listener.owner_endpoint, listener.expires_at,
                ));
            }
            Err(said.into())
        }
    }
}

/// How long to wait for msquic to go idle before leaving anyway.
///
/// The same five seconds `portal-core` and `camera-core` wait: generous next to
/// cancelled tasks dropping a connection, and short enough that Ctrl-C does not
/// look ignored. Exceeding it costs a peer a timeout instead of a close.
pub const DRAIN_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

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
