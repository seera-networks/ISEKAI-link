//! The side with the local ports.
//!
//! Connects to a portal server and maps local ports onto the services it
//! offers. Phase 1c-iii-c-ii of `docs/portal_plan.md`, and UDP since 3b.
//!
//! ```text
//! portal-client --auth0-token … --key ep.pem \
//!               --listener pl_… --capability … \
//!               --map 5432:db --map udp:5353:dns
//! ```
//!
//! **The local ports are this side's own business** (plan §4.3): nothing about
//! `--map` reaches the server, which only ever sees the service name.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use argh::FromArgs;
use isekai_p2p::agent::{set_excluded_local_prefixes, ExcludedPrefixes};
use isekai_p2p::P2pConfig;
use portal_core::demand::server::{Server, ServerDialer};
use portal_core::demand::OnDemand;
use portal_core::server::Protocol;
use tokio_util::sync::CancellationToken;

/// Map local TCP and UDP ports onto a portal server's services over ISEKAI
/// link.
///
/// A service is asked for **by name**. Which local port stands for which name
/// is this machine's business and nothing about it is sent, so the mapping can
/// be whatever suits you.
#[derive(FromArgs)]
#[argh(
    example = "\
portal-client --login

portal-client --pair ABCD-1234

portal-client --map 5432:db --map udp:5353:dns",
    note = "\
Sign in once with --login. It runs the Auth0 device flow -- a code and a URL to
open -- and saves tokens beside the Endpoint key that refresh from then on, so
nothing else here needs a token.

--auth0-token still works and cannot be refreshed: when it expires the session
ends a few minutes later, mid-forward.
",
    note = "\
--map takes `port:service`, or `udp:port:service` for a UDP one. TCP without
the prefix. Repeatable, and the port is yours to choose:

  --map 5432:db           reach `db` at 127.0.0.1:5432
  --map 15432:db          the same service on a port that is free
  --map udp:5353:dns      reach `dns` at 127.0.0.1:5353

A UDP forward can carry datagrams larger than 1163 bytes, on a stream of their
own, when the peer is new enough to receive them. Those are retransmitted if
they are lost, which is right for a large DNS answer and wrong for anything
stale once it is late:

  --map udp+no-retrans:5353:dns   give up on a lost one instead

That applies to what this end sends. Replies always retransmit.

The protocol has to be said and cannot be guessed: the server looks a name up
under a protocol, so asking for `dns` over TCP is refused with the same answer
as a name that does not exist.

Forwarded ports bind to loopback unless --bind says otherwise, because a
forward reachable from your network is a second door onto the server's
services.
",
    note = "\
The server's operator has to let you in first, and there are three ways in.

PAIRING, which is the one to use: they run `portal-server --pair` and read you
the code; you run `--pair <code>` once. That makes a standing grant, and after
it every connect needs only --map -- the current listener is looked up for you,
so the server can restart without breaking anything.

A TICKET, when nobody is reading a code aloud: they run `portal-server
--ticket` and send you the one string it prints; you run `--redeem <string>`
once. Same standing grant afterwards, except it expires on its own -- which is
the point, for work that ends.

Either of those can be given together with --map, and then the same run goes
on to forward -- there is no reason to start this twice, and the second run
would only have to be told the peer the first one was just told.

A CAPABILITY, for being let in once: run --whoami, send them the Endpoint ID,
and they issue one with --allow. Pass it with --capability and --listener. It
is one-shot and expires in 300 seconds at most, so have the command ready
before they issue it.

--whoami prints the Endpoint ID from --key alone, and asks Identity for the
role beside it -- which needs the sign-in, and waits up to ten seconds. The
Endpoint ID is printed either way, and it is the only thing on stdout."
)]
struct Args {
    // **A `//` comment, not a `///` one.** argh_derive joins every doc line
    // into the description it prints, so a rationale written above this field
    // as documentation ends up in `--help` as a paragraph about a macro the
    // reader cannot see. This file learned that the hard way.
    //
    // `version_if_asked!` at the top of `main` is what answers, before argh
    // runs and before anything with a side effect. The switch is declared here
    // only so `--help` lists it, which is why nothing reads it.
    /// print the version and exit. Must be the first argument; -V also works
    #[argh(switch)]
    #[allow(dead_code)]
    version: bool,
    /// agree to the privacy policy and carry on. It is recorded, so this is
    /// asked once rather than on every run -- and again when the policy changes
    #[argh(switch)]
    accept_privacy_policy: bool,
    /// print the privacy policy and exit
    #[argh(switch)]
    show_privacy_policy: bool,
    /// print what this run counted as it exits -- connections, and whether
    /// they went direct (docs/usage-stats.en.md) -- and the totals kept on this
    /// machine. Printing sends nothing
    #[argh(switch)]
    stats: bool,
    /// forget the usage totals kept on this machine, and exit
    #[argh(switch)]
    reset_stats: bool,
    /// share usage statistics once a day, or not: `on` shows what is sent and
    /// asks, `off` stops and deletes what was not sent, `status` says which,
    /// `show` prints what would be sent. Off unless turned on; exits after
    #[argh(option, from_str_fn(isekai_stats_report::cli::share))]
    share_stats: Option<isekai_stats_report::cli::Share>,
    /// forget this program's recorded agreement to the privacy policy and exit
    #[argh(switch)]
    withdraw_privacy_consent: bool,
    /// identity API base URL (HTTPS). Defaults to the deployment the camera
    /// apps use
    #[argh(
        option,
        default = "String::from(\"https://identity.isekai.tools:9443\")"
    )]
    identity_url: String,
    /// reach the Identity API over HTTP/3 instead of HTTP/1.1 + HTTP/2
    #[argh(switch)]
    identity_http3: bool,
    /// proxy base URL. Defaults to the deployment the camera apps use
    #[argh(option, default = "String::from(\"https://link.isekai.tools:6443\")")]
    proxy_url: String,
    /// auth0 access token, used to obtain the Endpoint Token and to ask
    /// Identity what this sign-in is. Cannot be refreshed -- `--login` is the
    /// way to stay signed in
    #[argh(option)]
    auth0_token: Option<String>,
    /// sign in to Auth0 once, saving tokens that refresh from then on, and
    /// exit. This is what lets a server be left running: an --auth0-token
    /// expires and takes the session with it
    #[argh(switch)]
    login: bool,
    /// where the saved sign-in lives. Defaults to the Endpoint key's name with
    /// `-auth0.json` in place of its extension
    #[argh(option)]
    auth0_tokens: Option<PathBuf>,
    /// P2P protocol string
    #[argh(option, default = "String::from(\"isekai-portal-v1\")")]
    protocol: String,
    /// register the Endpoint before issuing a token (needed on first use of a
    /// freshly generated key)
    #[argh(switch)]
    register: bool,
    /// device display name recorded at registration
    #[argh(option)]
    device_name: Option<String>,
    /// path to this Endpoint's signing key. Generated on first use, with the
    /// Endpoint ID stored beside it as `<path>.id`; keep both, because a new
    /// key is a new Endpoint ID and the capability you were issued stops
    /// meaning anything. Defaults to `portal-client.pem`, and is
    /// refused with --agent, whose key never reaches the filesystem
    #[argh(option)]
    key: Option<PathBuf>,
    /// what a new Endpoint key is made as: es256 (the default) or ml-dsa-65,
    /// for --key and for --agent's. Only for a key not made yet, and refused
    /// for one that is another kind -- `--key-log rotate` moves a key to
    /// ML-DSA-65 and keeps the Endpoint. ML-DSA-65 needs an Identity that
    /// registers it
    #[argh(option)]
    key_alg: Option<isekai_p2p::KeyAlg>,
    /// run one task as the signed-in person, under a key that lives only for
    /// it. Needs --auth0-tokens, and refuses --key
    #[argh(switch)]
    agent: bool,
    /// the Auth0 Organization to sign in to, as an `org_…` id. **This decides
    /// which tenant an Endpoint is registered under**: without one, Identity
    /// files it personally. Only meaningful with --login
    #[argh(option)]
    organization: Option<String>,
    /// sign in by typing a code into a browser somewhere else, for a host
    /// whose browser is not on it. Cannot carry --organization
    #[argh(switch)]
    device_code: bool,
    /// which Gateway should hear about this Endpoint (repeatable). Not a
    /// permission -- it selects which entitlement raises a lease, and omitting
    /// it raises one at every Gateway offering the protocol
    #[argh(option)]
    gateway: Vec<String>,
    /// what this task is called, recorded at registration so the audit log
    /// says which run made the Endpoint
    #[argh(option)]
    task: Option<String>,
    /// print this Endpoint's ID and exit -- what the server needs for --allow
    #[argh(switch)]
    whoami: bool,
    /// redeem a pairing code the server's operator showed. What it makes is a
    /// standing grant: after this, connecting needs neither --listener nor
    /// --capability, and survives the server restarting. Add --map to go
    /// straight on and forward; without one this stops after pairing
    #[argh(option)]
    pair: Option<String>,
    /// redeem a TICKET the server's operator sent you. Takes the one string
    /// --ticket printed, which says which proxy to redeem at. What it makes is
    /// a grant that expires on its own. Add --map to go straight on and
    /// forward; without one this stops after redeeming
    #[argh(option)]
    redeem: Option<String>,
    /// a name for this device, recorded with the grant so the operator can see
    /// what they let in
    #[argh(option)]
    label: Option<String>,
    /// which paired server to connect to, by its Endpoint ID. Only needed when
    /// paired with more than one. With --pair, the server the code has to
    /// belong to: the Endpoint ID the server printed beside it, which the
    /// pairing is then held to
    #[argh(option)]
    peer: Option<String>,
    /// the server's listener id. Only for the one-shot --capability path; a
    /// grant finds the current listener itself
    #[argh(option)]
    listener: Option<String>,
    /// a one-shot capability the server issued for this Endpoint. --pair is
    /// what standing access wants
    #[argh(option)]
    capability: Option<String>,
    /// a local port to map onto a service, as `port:name` or
    /// `udp:port:name`. TCP without the prefix. `udp+no-retrans:` gives up on
    /// a lost oversize datagram instead of retransmitting it. Repeatable
    #[argh(option)]
    map: Vec<String>,
    /// the address to bind mapped ports on. Loopback by default, because a
    /// forward reachable from the network is a second open door onto the
    /// server's services
    #[argh(option, default = "std::net::IpAddr::from([127, 0, 0, 1])")]
    bind: std::net::IpAddr,
    /// bind the mapped ports without connecting to the server, connect when
    /// something first uses one, and disconnect when nothing has for a while
    /// (--idle-timeout). A server that cannot be reached is then found out by
    /// the first use rather than at start. Needs --map and a standing grant,
    /// so not with --capability, nor with --enroll or --agent
    #[argh(switch)]
    on_demand: bool,
    /// with --on-demand, how many seconds the connection is kept with nothing
    /// using it. Default 300
    #[argh(option)]
    idle_timeout: Option<u64>,
    /// stay on the relay: offer no direct-path candidate, so no direct path is
    /// probed and every byte crosses the relay. For reproducing what a session
    /// behind two unpunchable NATs does, on a machine where punching works
    #[argh(switch)]
    relay_only: bool,
    /// register this Endpoint with an ENROLLMENT KEY instead of signing in.
    /// For a job with nobody at the keyboard. The key comes from
    /// ISEKAI_ENROLLMENT_KEY or --enrollment-key-file, never from an argument
    #[argh(switch)]
    enroll: bool,
    /// read the Enrollment Key from this file rather than
    /// ISEKAI_ENROLLMENT_KEY
    #[argh(option)]
    enrollment_key_file: Option<PathBuf>,
    /// read the Provisioning Key from this file rather than
    /// ISEKAI_PROVISIONING_KEY. Redeeming it is what authorises this Endpoint
    /// to reach the server, and this run redeems it again to extend the grant
    #[argh(option)]
    provisioning_key_file: Option<PathBuf>,
    /// where to get the workload identity token a bound key needs: `github`
    /// (GitHub Actions), `files` (one per audience, see --oidc-token-file) or
    /// `none`. Default `none`
    #[argh(option, default = "String::from(\"none\")")]
    oidc: String,
    /// an `audience=path` pair for --oidc files. Repeatable, and both
    /// audiences are needed: the Identity API and the proxy deliberately want
    /// different tokens
    #[argh(option)]
    oidc_token_file: Vec<String>,
    /// issue an ENROLLMENT KEY and print it once, then exit. This is what lets
    /// a job register an Endpoint of its own. Needs a sign-in: you are
    /// delegating what you can already do
    #[argh(switch)]
    issue_enrollment_key: bool,
    /// which protocols the derived Endpoints may use. Defaults to --protocol.
    /// Cannot exceed what you have yourself
    #[argh(option)]
    enrollment_protocols: Vec<String>,
    /// which permissions the derived Endpoints get. Defaults to
    /// `peer-connect:initiate` alone, which is all a job needs -- see the
    /// --issue-enrollment-key note
    #[argh(option)]
    permissions: Vec<String>,
    /// how long the key stays usable, in seconds. Clamped to 60..=2592000
    /// (30 days), default 604800. There is no unlimited
    #[argh(option)]
    enrollment_ttl: Option<i64>,
    /// how many derived Endpoints may be alive at once. Clamped to 1..=32,
    /// default 4. Match it to how many jobs run in parallel
    #[argh(option)]
    max_live_endpoints: Option<i64>,
    /// how long a derived Endpoint may go unused before it is retired, in
    /// seconds. Clamped to 900..=604800, default 3600. It is the insurance for
    /// a job that could not return its own slot, so shorter is safer
    #[argh(option)]
    endpoint_idle_ttl: Option<i64>,
    /// bind the key to a workload identity issuer, so the key alone will not
    /// register anything. Needs --binding-subject. REQUIRED unless you pass
    /// --binding-none
    #[argh(option)]
    binding_oidc: Option<String>,
    /// the exact `sub` the bound workload must present. No wildcards
    #[argh(option)]
    binding_subject: Option<String>,
    /// issue a key that anything holding it can use. Only for a machine whose
    /// secret store is yours -- never for a public repository
    #[argh(switch)]
    binding_none: bool,
    /// what the key is for. Shown only to you. 128 bytes at most
    #[argh(option)]
    enrollment_label: Option<String>,
    /// print the enrollment keys you have issued, and exit
    #[argh(switch)]
    enrollment_keys: bool,
    /// print which Endpoints came in on a key and how each ended, by the id
    /// --enrollment-keys prints, and exit
    #[argh(option)]
    enrollment_key_enrollments: Option<String>,
    /// stop an enrollment key, by the id --enrollment-keys prints. An
    /// `ephemeral` key takes its derived Endpoints with it
    #[argh(option)]
    revoke_enrollment_key: Option<String>,
    /// print the Endpoints this account owns, and exit. Revoked ones are
    /// hidden unless --endpoint-status says otherwise, and how many were
    /// hidden is printed so you know to ask
    #[argh(switch)]
    endpoints: bool,
    /// measure the relays this Endpoint could be routed through, print what
    /// they answered, and exit. This is the number the control plane ranks on,
    /// so it is also the answer to "why did my connection go that way"
    #[argh(switch)]
    relays: bool,
    /// cross-check the key history of every server this device paired with
    /// or pinned against Identity's copy, print what was found, and exit.
    /// Identity is asked with no credentials, and the proxy not at all. A
    /// forwarding run (--map) does this by itself once a day
    #[argh(switch)]
    check_key_logs: bool,
    /// this Endpoint's own key history, and exit: `status`; `init` to issue
    /// it (asks for a password, twice, from the terminal -- it seals the next
    /// key and is never stored; lose it and continuing means pairing again);
    /// `check` that the password opens the sealed next key; `export-next` to
    /// copy that sealed key to --key-log-out, for keeping off this device;
    /// `send` to hand it again to every carrier without it, and to settle a
    /// key rotation whose answer was lost; `rotate` to move this Endpoint to
    /// the sealed next key (asks for its password; sends nothing -- the next
    /// run that connects hands it to the proxy, then Identity, and once the
    /// old key may go, puts the new one in its place). Refused with --agent,
    /// whose key has no history
    #[argh(option)]
    key_log: Option<portal_core::key_log::KeyLogAction>,
    /// where --key-log export-next writes the sealed next key
    #[argh(option)]
    key_log_out: Option<PathBuf>,
    /// path to this client's configuration: which of the host's own addresses
    /// its connections may use. Only the `[network]` section, and an absent
    /// file means nothing is excluded -- see --example-config
    #[argh(option, default = "PathBuf::from(DEFAULT_CONFIG)")]
    config: PathBuf,
    /// print a starter configuration on stdout and exit
    #[argh(switch)]
    example_config: bool,
    /// an address and prefix this host must not open its own connections from,
    /// as `172.17.0.0/16`, or a bare address for a single one. Repeatable, and
    /// **added to** the `[network]` section of --config rather than replacing
    /// it. For interfaces the proxy and the relay cannot answer on -- a
    /// container bridge, a VPN that does not route to them
    #[argh(option)]
    exclude_local: Vec<String>,
    /// which Endpoints to list: `active` (default), `revoked` or `all`
    #[argh(option)]
    endpoint_status: Option<String>,
    /// retire an Endpoint, by the id --endpoints prints. NEEDS --reason. THIS
    /// CANNOT BE UNDONE, and the keypair cannot register again -- a device
    /// that comes back needs a new key
    #[argh(option)]
    revoke_endpoint: Option<String>,
    /// why an Endpoint is being retired: `device_lost`, `endpoint_deleted`,
    /// `admin_revoke`, `security_incident` or `task_finished`. It lands in the
    /// audit log
    #[argh(option)]
    reason: Option<String>,
    /// free text kept with the revocation, for whoever reads the audit log
    #[argh(option)]
    note: Option<String>,
}

/// Where a stored key lives when `--key` said nothing.
///
/// **The default moved off the argument on purpose.** As an argh default,
/// `--key` could not tell "the operator named this path" from "nobody said
/// anything", and agent mode has to: naming a path is a refusal, and a path
/// this constant supplied is not.
const DEFAULT_KEY: &str = "portal-client.pem";

/// How long an agent run waits for its Grant to be made.
///
/// **Tens of seconds, not minutes.** The Gateway's stream delivers in seconds
/// when it is connected; when it is not, what is being waited on is its
/// reconnect and the reconciliation that follows (identity §8.10.2), and a task
/// that sat through that would be a task nobody could tell from a hung one.
const GRANT_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

use isekai_p2p::agent::PROXY_AUDIENCE;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    isekai_link_utils::version_if_asked!();
    // `SSLKEYLOGFILE` is acted on here, by the app, and not by the libraries.
    isekai_link_utils::allow_sslkeylogfile();
    // **stderr, and `info` unless `RUST_LOG` says otherwise.**
    //
    // Two fixes in one. `fmt()` writes to *stdout* by default, which puts log
    // lines in among the ids this program prints for the operator to copy —
    // every other binary in this workspace sets stderr and this one did not.
    //
    // And `from_default_env()` defaults to `ERROR`, so `warn!` and below were
    // dropped: a service refused, a target that would not answer, a datagram
    // too large to send. `from_env_lossy` rather than `try_from_default_env`
    // keeps the old leniency — one bad directive in `RUST_LOG` skips that
    // directive rather than throwing the whole variable away, which matters
    // because reaching for `RUST_LOG` is what somebody does when confused
    // already.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();
    let args: Args = argh::from_env();
    // **Before the policy is asked about**: these only read and write this
    // program's own files, open nothing, and exit.
    if let Some(code) = isekai_stats_report::cli::commands(
        APP,
        env!("CARGO_PKG_VERSION"),
        args.share_stats,
        args.reset_stats,
    ) {
        portal_core::shutdown::leave(code).await
    }
    // **Before `run`, and before anything `run` would do.** Registering a
    // device and then asking whether personal information may be collected is
    // asking after the fact. Nothing here opens a transport, so it costs a
    // process that has not agreed nothing but the reading.
    match privacy_gate(&args) {
        // `leave` never returns, so these are the end of `main` rather than a
        // value it produces; `return leave(..).await` makes the `.await`
        // unreachable and says so at every build.
        Ok(Some(code)) => portal_core::shutdown::leave(code).await,
        Ok(None) => {}
        Err(e) => {
            eprintln!("Error: {e:#}");
            portal_core::shutdown::leave(1).await
        }
    }
    // **Every path out of `run` goes through the same wind-down**, which is the
    // only shape that works here: `PeerDirectory`, the sessions and the
    // one-shot commands all open control-plane transports on the shared msquic
    // registration, and a process that returns while those handles are live
    // drops the registration into `RegistrationClose` and aborts. Hardware
    // found it twice — once after a successful pairing, once on a connect that
    // was correctly refused — and both times the exit code contradicted what
    // had been printed a line earlier.
    // **Never returns**, and that is the fix for Ctrl+C not stopping these
    // programs once traffic had started: returning from `main` drops the
    // runtime and then the registrations, and `RegistrationClose` blocks
    // uninterruptibly on a configuration's rundown reference that no timeout
    // covers. `portal_core::shutdown` has the whole of it.
    // **Filled in by `run` once an Endpoint exists**, so that returning the
    // slot does not depend on which way `run` left.
    let mut enrolled: Option<P2pConfig> = None;
    // **Taken by `run` when it revokes**, which it does before folding the
    // connection. What stays here is every way out that never got that far.
    let mut task: Option<P2pConfig> = None;
    let stats = args.stats;
    // **After the policy, before the work.** Counts are kept and, if this
    // program shares, the finished days sent, on a connection of their own
    // (docs/usage_stats_plan.md §4.4, §5.1). Not for an unattended run (§4.5).
    let usage =
        isekai_stats_report::Session::start(APP, env!("CARGO_PKG_VERSION"), unattended(&args));
    let proxy_url = args.proxy_url.clone();
    usage.spawn(move || isekai_p2p_core::transport::MasqueH3Transport::connect(&proxy_url));
    let mut code = match run(args, &mut enrolled, &mut task).await {
        Ok(()) => 0,
        Err(e) => {
            // Printed here because `_exit` skips the reporting `main` would
            // have done by returning the error.
            eprintln!("Error: {e:#}");
            1
        }
    };
    // **Here, and not beside the connection.** `run` returns from several
    // places once the Endpoint exists — no `--map` to forward, a refused
    // connect, a port already bound — and the run that fails before forwarding
    // starts is exactly the one whose slot should come back. Doing it on the
    // way out covers all of them, and a new early return cannot forget it.
    if let Some(cfg) = enrolled {
        portal_core::ci::release_the_slot(&cfg).await;
    }
    // The same reasoning for the task Endpoint, for the returns that happen
    // before the ordinary revocation point.
    if let Some(cfg) = task {
        code = revoke_or_report(&cfg, code).await;
    }
    usage
        .finish(isekai_stats_report::session::WAIT_AT_EXIT)
        .await;
    if stats {
        isekai_stats_report::cli::print_stats(APP, &usage);
    }
    portal_core::shutdown::leave(code).await
}

/// Whether this run keeps no usage counts and sends none
/// (`docs/usage_stats_plan.md` §4.5): an `--agent` task or an enrolment
/// (`--enroll`, a Provisioning Key), which is not a person's run and is often
/// CI, so what it kept would go out with the next run of whoever uses this
/// machine; or a run that only prints a template, which is no use of the
/// service and has not been asked about the policy at all.
fn unattended(args: &Args) -> bool {
    prints_a_template_only(args)
        || args.agent
        || args.enroll
        || args.provisioning_key_file.is_some()
        || std::env::var_os(portal_core::ci::PROVISIONING_KEY_VAR).is_some()
}

/// A task that is aborted when this is dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Refuse whatever `--check-key-logs` would otherwise drop, by name.
///
/// What it does use — `--identity-url`, `--identity-http3` — and what every
/// run applies — `--config`, `--exclude-local` — pass, as do options with a
/// default, which cannot be told apart from not given.
fn check_key_logs_alone(args: &Args) -> anyhow::Result<()> {
    let given = [
        ("--login", args.login),
        ("--organization", args.organization.is_some()),
        ("--device-code", args.device_code),
        ("--auth0-token", args.auth0_token.is_some()),
        ("--auth0-tokens", args.auth0_tokens.is_some()),
        ("--register", args.register),
        ("--device-name", args.device_name.is_some()),
        ("--key", args.key.is_some()),
        ("--key-alg", args.key_alg.is_some()),
        ("--agent", args.agent),
        ("--gateway", !args.gateway.is_empty()),
        ("--task", args.task.is_some()),
        ("--whoami", args.whoami),
        ("--pair", args.pair.is_some()),
        ("--redeem", args.redeem.is_some()),
        ("--label", args.label.is_some()),
        ("--peer", args.peer.is_some()),
        ("--listener", args.listener.is_some()),
        ("--capability", args.capability.is_some()),
        ("--map", !args.map.is_empty()),
        ("--on-demand", args.on_demand),
        ("--idle-timeout", args.idle_timeout.is_some()),
        ("--relay-only", args.relay_only),
        ("--enroll", args.enroll),
        ("--enrollment-key-file", args.enrollment_key_file.is_some()),
        (
            "--provisioning-key-file (or its environment variable)",
            args.provisioning_key_file.is_some()
                || std::env::var_os(portal_core::ci::PROVISIONING_KEY_VAR).is_some(),
        ),
        ("--oidc-token-file", !args.oidc_token_file.is_empty()),
        ("--issue-enrollment-key", args.issue_enrollment_key),
        ("--enrollment-keys", args.enrollment_keys),
        (
            "--enrollment-key-enrollments",
            args.enrollment_key_enrollments.is_some(),
        ),
        (
            "--revoke-enrollment-key",
            args.revoke_enrollment_key.is_some(),
        ),
        ("--endpoints", args.endpoints),
        ("--endpoint-status", args.endpoint_status.is_some()),
        ("--revoke-endpoint", args.revoke_endpoint.is_some()),
        ("--reason", args.reason.is_some()),
        ("--note", args.note.is_some()),
        ("--relays", args.relays),
        ("--key-log", args.key_log.is_some()),
        ("--key-log-out", args.key_log_out.is_some()),
    ];
    let named: Vec<&str> = given
        .iter()
        .filter(|(_, set)| *set)
        .map(|(name, _)| *name)
        .collect();
    anyhow::ensure!(
        named.is_empty(),
        "--check-key-logs only asks Identity and prints; drop {}",
        named.join(", ")
    );
    Ok(())
}

/// What portal-client's key history says about it.
const PROGRAM: portal_core::key_log::Program = portal_core::key_log::Program {
    name: "portal-client",
    next_start: "run of portal-client that connects",
};

/// Refuse whatever `--key-log` would otherwise drop, by name.
///
/// What it uses passes: `--key`, and what signing in to hand the history
/// over takes (`--auth0-token`, `--auth0-tokens`, `--enroll` and its key and
/// assertions, `--identity-url`, `--proxy-url`, `--protocol`). `--agent` is
/// refused first, and on its own: its key is made for one task and never
/// written, so it has no history to keep.
fn key_log_alone(args: &Args) -> anyhow::Result<()> {
    anyhow::ensure!(
        !args.agent,
        "--key-log is about a key kept on this device, and an --agent run's key is not kept: \
         it has no history"
    );
    let given = [
        ("--key-alg", args.key_alg.is_some()),
        ("--login", args.login),
        ("--organization", args.organization.is_some()),
        ("--device-code", args.device_code),
        ("--register", args.register),
        ("--device-name", args.device_name.is_some()),
        ("--gateway", !args.gateway.is_empty()),
        ("--task", args.task.is_some()),
        ("--whoami", args.whoami),
        ("--pair", args.pair.is_some()),
        ("--redeem", args.redeem.is_some()),
        ("--label", args.label.is_some()),
        ("--peer", args.peer.is_some()),
        ("--listener", args.listener.is_some()),
        ("--capability", args.capability.is_some()),
        ("--map", !args.map.is_empty()),
        ("--on-demand", args.on_demand),
        ("--idle-timeout", args.idle_timeout.is_some()),
        ("--relay-only", args.relay_only),
        (
            "--provisioning-key-file (or its environment variable)",
            args.provisioning_key_file.is_some()
                || std::env::var_os(portal_core::ci::PROVISIONING_KEY_VAR).is_some(),
        ),
        ("--issue-enrollment-key", args.issue_enrollment_key),
        ("--enrollment-keys", args.enrollment_keys),
        (
            "--enrollment-key-enrollments",
            args.enrollment_key_enrollments.is_some(),
        ),
        (
            "--revoke-enrollment-key",
            args.revoke_enrollment_key.is_some(),
        ),
        ("--endpoints", args.endpoints),
        ("--endpoint-status", args.endpoint_status.is_some()),
        ("--revoke-endpoint", args.revoke_endpoint.is_some()),
        ("--reason", args.reason.is_some()),
        ("--note", args.note.is_some()),
        ("--relays", args.relays),
    ];
    let named: Vec<&str> = given
        .iter()
        .filter(|(_, set)| *set)
        .map(|(name, _)| *name)
        .collect();
    anyhow::ensure!(
        named.is_empty(),
        "--key-log runs on its own and exits; drop {}",
        named.join(", ")
    );
    Ok(())
}

/// `--check-key-logs`: cross-check every server this device paired with or
/// pinned, however recently it was checked, and say what each answer was.
///
/// **An error if any could not be asked, or has forked**, so that a script
/// running this sees it in the exit code.
async fn check_key_logs(args: &Args) -> anyhow::Result<()> {
    let store = portal_core::session::peer_store()?;
    let identity = isekai_p2p::enrollment::Identity::new(&args.identity_url, args.identity_http3);
    let outcomes =
        isekai_p2p::cross_check::check_due_now(&identity, &store, std::time::Duration::ZERO)
            .await?;
    if outcomes.is_empty() {
        println!(
            "no server to check: none in {} has been paired with or pinned (forked ones \
             are not asked about again until paired again)",
            store.path().display()
        );
        return Ok(());
    }
    let mut wrong = 0;
    for (peer, found) in &outcomes {
        match found {
            Ok(found) => {
                if matches!(found, isekai_p2p::cross_check::CrossCheck::Forked { .. }) {
                    wrong += 1;
                }
                println!("{peer}: {found}");
            }
            Err(e) => {
                wrong += 1;
                println!("{peer}: not checked: {e:#}");
            }
        }
    }
    anyhow::ensure!(
        wrong == 0,
        "{wrong} of {} servers could not be checked or have forked",
        outcomes.len()
    );
    Ok(())
}

/// Revoke the task's Endpoint, and let a failure reach the exit code.
///
/// **Unlike returning an enrolment slot, this is not best effort.** A slot
/// comes back by itself at the next idle sweep; an Endpoint registered on the
/// Auth0 route has no sweep behind it at all (plan §2.4), so a revocation that
/// did not happen leaves it registered for good. The task's own result is kept
/// when it failed — an exit code already saying "this went wrong" should not be
/// overwritten by a second reason — but a task that succeeded and could not put
/// its Endpoint away did not entirely succeed.
async fn revoke_or_report(cfg: &P2pConfig, code: i32) -> i32 {
    match portal_core::agent::revoke_the_task_endpoint(cfg).await {
        Ok(()) => code,
        Err(e) => {
            eprintln!(
                "Error: the task ran but its Endpoint could not be revoked: {e:#}\n\
                 It stays registered -- nothing sweeps Endpoints registered this way -- \
                 though its Grants lapse when the lease does. Revoke it by hand with \
                 `portal-client --revoke-endpoint {} --reason task_finished`",
                cfg.endpoint_id(),
            );
            if code == 0 {
                1
            } else {
                code
            }
        }
    }
}

async fn run(
    args: Args,
    enrolled: &mut Option<P2pConfig>,
    task: &mut Option<P2pConfig>,
) -> anyhow::Result<()> {
    if args.example_config {
        // Before the key and the token: this is what somebody runs when they
        // have neither and want to know what the file can say.
        print!("{}", portal_core::network::EXAMPLE);
        return Ok(());
    }

    // **Before every way out of this function.** `--whoami`, `--relays`,
    // `--endpoints` and a dozen others return early and all of them dial the
    // control plane, so a list read further down would be accepted and
    // silently ignored on exactly the runs that are easiest to debug with it.
    //
    // `--config` defaults to a file that need not exist, and an absent one
    // excludes nothing: this binary has never needed a configuration file and
    // still does not. One that exists and cannot be read is an error, because
    // half-applying it is worse than refusing it.
    let excluded = {
        // **A path the operator named has to be there.** Absent, the default is
        // simply "no file", which is how this binary has always run; absent
        // after being asked for by name is a typo, and letting it through would
        // drop the exclusions silently -- the failure this flag is arranged
        // against everywhere else.
        let named = args.config != std::path::Path::new(DEFAULT_CONFIG);
        let from_file = match (args.config.exists(), named) {
            (true, _) => portal_core::network::load(&args.config)?.exclude_local,
            (false, true) => anyhow::bail!(
                "no configuration file at {} (--config named it)",
                args.config.display(),
            ),
            (false, false) => Vec::new(),
        };
        ExcludedPrefixes::union(&args.exclude_local, &from_file)?
    };
    set_excluded_local_prefixes(excluded)?;

    // **First, because the rest of this function reads the key's path.** Agent
    // mode has none, and what the token store defaults to is the first thing
    // that would quietly paper over that.
    portal_core::login::check_sign_in_args(
        args.login,
        args.organization.is_some(),
        args.device_code,
    )?;
    portal_core::agent::check_args(portal_core::agent::Given {
        agent: args.agent,
        key: args.key.is_some(),
        auth0_tokens: args.auth0_tokens.is_some(),
        auth0_token: args.auth0_token.is_some(),
        enroll: args.enroll,
        whoami: args.whoami,
        pair: args.pair.is_some(),
        redeem: args.redeem.is_some(),
        // **Named, not read.** Whether the key parses is a later question;
        // this one is only whether the operator described a second authority,
        // and the environment variable describes one as surely as the flag.
        provisioning: args.provisioning_key_file.is_some()
            || std::env::var_os(portal_core::ci::PROVISIONING_KEY_VAR).is_some(),
        capability: args.capability.is_some() || args.listener.is_some(),
        admin: args.issue_enrollment_key
            || args.enrollment_keys
            || args.enrollment_key_enrollments.is_some()
            || args.revoke_enrollment_key.is_some()
            || args.endpoints
            || args.revoke_endpoint.is_some(),
        login: args.login,
        relays: args.relays,
        gateway: !args.gateway.is_empty(),
        task: args.task.is_some(),
    })?;
    let key_path = args
        .key
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_KEY));
    let tokens = args
        .auth0_tokens
        .clone()
        .unwrap_or_else(|| portal_core::login::tokens_beside(&key_path));
    // **Before the key**, which signing in does not need — and a corrupt
    // `portal-client.pem` should not block the one command that has nothing to
    // do with it. `portal-server` orders these the same way.
    // **Before signing in, and before the key**: Identity answers this with
    // no credentials at all, and the proxy is not asked. Every other action
    // is refused by name rather than quietly dropped, `--login` included.
    if args.check_key_logs {
        check_key_logs_alone(&args)?;
        return check_key_logs(&args).await;
    }
    // **Before signing in, and before anything else that would touch the
    // key**: `--key-log` reads it and never generates one. Only what signing
    // in to hand the history over uses passes with it.
    portal_core::key_log::check_out(args.key_log, args.key_log_out.as_deref())?;
    if let Some(action) = args.key_log {
        key_log_alone(&args)?;
        return portal_core::key_log::run(
            PROGRAM,
            &key_path,
            args.key_log_out.as_deref(),
            action,
            // **An enrolled run owes its slot back** like any other, once it
            // has a config to enrol with: `init` and `send` sign in.
            || async {
                let key = isekai_p2p::load_endpoint(&key_path)?;
                let cfg = config(&args, &tokens, key).await?;
                if args.enroll {
                    *enrolled = Some(cfg.clone());
                }
                Ok(cfg)
            },
        )
        .await;
    }
    if args.login {
        return portal_core::login::sign_in(
            &tokens,
            args.organization.as_deref(),
            args.device_code,
        )
        .await;
    }

    // **Before the key**, because none of these need an Endpoint of this
    // client's own: issuing a key is route A, and §8.8.2 asks for no PoP
    // precisely because the caller is a person.
    // **Before the dispatch below, not after it.** Put after, these never fire
    // for a run that takes the admin path — `--endpoints --reason device_lost`
    // dropped `--reason` exactly as a forwarding run did, which is the bug this
    // guard was written to close, entered from a different flag.
    if args.reason.is_some() || args.note.is_some() {
        anyhow::ensure!(
            args.revoke_endpoint.is_some(),
            "--reason and --note describe a --revoke-endpoint, and this run has none",
        );
    }
    // **The fifth time this shape has come up.** `--relays` returns before
    // anything is forwarded or redeemed, so anything describing the session
    // would be accepted and then quietly ignored. Refuse instead of dropping.
    if args.relays {
        // **Every other way in, not just the obvious flags.** A Provisioning
        // Key arrives from the environment rather than the command line, so
        // leaving it out is the quiet version of the same bug: the key would be
        // read, never redeemed, and its absence from the output would look like
        // the key was wrong.
        let provisioning_named = args.provisioning_key_file.is_some()
            || std::env::var_os(portal_core::ci::PROVISIONING_KEY_VAR).is_some();
        anyhow::ensure!(
            args.map.is_empty()
                && args.pair.is_none()
                && args.redeem.is_none()
                && args.peer.is_none()
                && !args.on_demand
                && !provisioning_named,
            "--relays only measures and prints; it forwards nothing, so drop the rest of the run",
        );
        // The admin path returns before `--relays` is ever reached, so these
        // would be silently ignored rather than refused.
        anyhow::ensure!(
            !(args.endpoints
                || args.revoke_endpoint.is_some()
                || args.issue_enrollment_key
                || args.enrollment_keys
                || args.enrollment_key_enrollments.is_some()
                || args.revoke_enrollment_key.is_some()),
            "--relays asks the proxy about this Endpoint; the account-level commands are a \
             separate run",
        );
    }
    if let Some(status) = &args.endpoint_status {
        anyhow::ensure!(
            args.endpoints,
            "--endpoint-status describes --endpoints, which this run is not asking for",
        );
        // **Checked here rather than left to the server.** An unknown value
        // answers `400`, but a *plausible* typo — `revoked_only`, `everything` —
        // is what somebody writes while hunting a row they cannot find, and
        // being told the accepted words beats being told the request was bad.
        anyhow::ensure!(
            matches!(status.as_str(), "active" | "revoked" | "all"),
            "--endpoint-status takes `active`, `revoked` or `all`, not `{status}`",
        );
    }

    if args.issue_enrollment_key
        || args.enrollment_keys
        || args.enrollment_key_enrollments.is_some()
        || args.revoke_enrollment_key.is_some()
        || args.endpoints
        || args.revoke_endpoint.is_some()
    {
        return enrollment_admin(&args, &tokens).await;
    }

    // **Generated, never written.** A stored key would make the next run the
    // same Endpoint, inheriting this task's Grants; and revoking it would still
    // leave the file, so a revoked Endpoint's private key would sit on disk
    // looking like a working one. `load_or_generate_endpoint` writes, so agent
    // mode does not call it.
    let key = if args.agent {
        let key = portal_core::endpoint_key::generate(args.key_alg)?;
        tracing::info!(
            endpoint_id = %key.endpoint_id(),
            task = args.task.as_deref().unwrap_or("-"),
            "made a key for this task; it is not written anywhere",
        );
        key
    } else {
        // **Said out loud, because a generated key looks exactly like a loaded
        // one until it fails.** `--key` defaults, so running from a different
        // directory than last time silently makes a *second* Endpoint — and the
        // failure is `capability-endpoint-mismatch` from the proxy, several
        // steps later, naming nothing that points back here.
        if !key_path.exists() {
            tracing::info!(path = %key_path.display(), "generating a new Endpoint key");
        }
        portal_core::endpoint_key::load_or_generate(&key_path, args.key_alg)?
    };
    if args.whoami {
        // Before any network call: this is what the operator needs in order to
        // ask the other side for a capability, and it costs nothing to answer.
        println!("{}", key.endpoint_id());
        // **And which organization this run belongs to**, which is the other
        // half of "who am I here": it decides the tenant an Endpoint registers
        // into, and it was previously knowable only by decoding a token by
        // hand.
        //
        // **On stderr, because stdout is the answer.** `EP=$(portal-client
        // --whoami)` is how the guide tells people to use this, and a second
        // line on stdout would put a sentence inside their Endpoint ID.
        eprintln!(
            "organization: {}",
            portal_core::login::signed_in_organization(&tokens, args.auth0_token.as_deref()),
        );
        // **And what this sign-in is in that tenant.** A guest is narrowed to
        // `peer-connect:initiate` and everything they hold ends on a date, and
        // that date is not written anywhere on this machine -- it is the answer
        // to every refusal they are about to meet, so this is where to read it.
        eprintln!("role: {}", this_role(&args, &tokens).await);
        return Ok(());
    }

    if let (Some(_), Some(_)) = (&args.pair, &args.redeem) {
        anyhow::bail!("--pair and --redeem are two ways in; use one");
    }
    portal_core::ci::check_unattended_args(
        args.enroll,
        args.auth0_token.is_some(),
        args.register,
        &args.oidc,
        &args.oidc_token_file,
    )?;
    // **Before the catalogue and before the network.** A missing key is a fact
    // about the arguments; reported later it hides behind whatever else fails
    // first, and the operator fixes the wrong thing.
    if args.enroll {
        portal_core::ci::require_key(
            args.enrollment_key_file.as_deref(),
            portal_core::ci::ENROLLMENT_KEY_VAR,
        )?;
    }
    let provisioning = portal_core::ci::secret_from(
        args.provisioning_key_file.as_deref(),
        portal_core::ci::PROVISIONING_KEY_VAR,
    )?;
    if provisioning.is_some() && (args.pair.is_some() || args.redeem.is_some()) {
        anyhow::bail!("a Provisioning Key and --pair/--redeem are different ways in; use one");
    }
    // **Refused on the arguments alone, before anything is spent.** Redeeming
    // is what says which peer, so naming one as well is either redundant or
    // wrong -- and finding out which would mean using up a single-use ticket
    // first, only to stop.
    //
    // **Except with --pair**, where it is the ID the server printed beside the
    // code, and the pairing is held to it (Proxy spec §8.6.6). That is the
    // same check as a URI carrying `&ep=`, in a form no shell splits: the
    // `&` in a URI ends the command in cmd.exe and in an unquoted paste.
    if args.peer.is_some() && (args.redeem.is_some() || provisioning.is_some()) {
        anyhow::bail!("--peer is not needed here: being let in is what names the peer");
    }
    if let Some(code) = &args.pair {
        // **A secret put in the wrong flag must not be sent as a code.** The
        // proxy would refuse it, but only after the secret had travelled in a
        // `code` field and landed in whatever that failure is logged to. They
        // are easy to mix up: all of them are "the thing they sent me".
        //
        // **All four prefixes, not just a ticket's.** A pairing code is eight
        // characters somebody reads aloud; everything with one of these
        // prefixes is a secret, and two of them are standing arrangements
        // rather than a single use, so putting one here is the more expensive
        // mistake of the two.
        if let Some(prefix) = isekai_p2p::agent::secret_prefix(code) {
            anyhow::bail!(
                "that is {}, not a pairing code{}\n\
                 Nothing was sent. ({})",
                what_it_is(prefix),
                match prefix {
                    isekai_p2p::agent::TICKET_PREFIX
                    | isekai_p2p::agent::TICKET_TRANSFER_PREFIX => " -- redeem it with --redeem.",
                    _ => ".",
                },
                isekai_p2p::agent::redact_secrets(code),
            );
        }
    }
    // Everything a ticket can be wrong about is settled before authenticating.
    let ticket = args
        .redeem
        .as_deref()
        .map(|t| check_ticket(&args, t))
        .transpose()?;

    let maps = maps(&args.map, args.bind)?;
    let idle = on_demand(&args)?;
    let letting_in = args.pair.is_some() || ticket.is_some() || provisioning.is_some();
    // `--relays` forwards nothing on purpose: it is a question about the
    // network, asked before deciding to trust it with a session.
    if maps.is_empty() && !letting_in && !args.relays {
        anyhow::bail!("nothing to forward; pass at least one --map port:service");
    }

    let cfg = config(&args, &tokens, key).await?;
    // **A key rotation goes on here**, before anything uses the key, as it
    // does at a server's start (`--key-log rotate` starts one). Never fatal. Not for an agent run, whose key was made for this task and
    // has no history. No certificate key: an initiator holds no certificate,
    // so its history goes to the proxy without an attestation.
    let cfg = if args.agent {
        cfg
    } else {
        isekai_p2p::key_continuity::carry_rotation_on(cfg, &key_path, None).await
    };
    // From here on this Endpoint may exist, so every way out owes a slot back.
    if args.enroll {
        *enrolled = Some(cfg.clone());
    }
    // And every way out of an agent run owes a revocation. The clone shares the
    // credential, so it sees the registration cell the first issue fills in —
    // which is what says whether there is anything to revoke.
    if args.agent {
        *task = Some(cfg.clone());
    }

    if args.relays {
        return show_relays(&cfg).await;
    }

    // **Being let in and connecting are one command when both were asked for.**
    // Redeeming used to exit, so anyone starting out ran the same client twice
    // -- and the second run had to be told which peer, which the first one had
    // just been told. Without `--map` there is nothing to forward, so it still
    // stops after saying what it got.
    // **Made before anything that needs stopping**, so the grant keeper can
    // take it rather than a token nobody holds — with a throwaway, its
    // cooperative arm never fires and the only stop is `Drop`'s `abort`, which
    // can cut a redemption mid-request and leave msquic a handle for the drain
    // to wait on.
    let shutdown = CancellationToken::new();
    // **Held, not used** — underscored so that reads as intent rather than an
    // oversight. It is bound this far out because a provisioning grant is
    // capped at an hour precisely because redeeming again extends it: a client
    // that redeemed once would inherit the narrow ceiling without the thing
    // that makes it workable, and dropping the guard early is exactly that.
    let mut _keeper = None;
    let admitted_by = match (&args.pair, &ticket, &provisioning) {
        (Some(code), _, _) => {
            let input = pairing_input(code, args.peer.as_deref())?;
            Some(redeem(&cfg, &input, args.label.as_deref(), !maps.is_empty()).await?)
        }
        (None, Some(transfer), _) => {
            Some(redeem_ticket(&cfg, transfer, args.label.as_deref(), !maps.is_empty()).await?)
        }
        (None, None, Some(key)) => {
            let (owner, held) = redeem_provisioning(
                &cfg,
                key,
                portal_core::ci::assertions(&args.oidc, &args.oidc_token_file)?,
                args.label.as_deref(),
                !maps.is_empty(),
                shutdown.clone(),
            )
            .await?;
            _keeper = held;
            Some(owner)
        }
        (None, None, None) => None,
    };
    if maps.is_empty() {
        return Ok(());
    }
    // **The key history is handed over beside a run that forwards**, and
    // only one: a run that stops after pairing would leave in the middle of
    // the hand-over, and wait for it on the way out. Not an agent run's key,
    // which has no history.
    if !args.agent {
        tokio::spawn(portal_core::key_log::keep_key_history(
            PROGRAM,
            cfg.clone(),
            key_path.clone(),
        ));
    }
    // **The peer we were just let in by**, which is better than working it out:
    // a client paired with more than one server would otherwise have to be told
    // by hand what it has this second been told by the proxy. The two cannot
    // both be set -- that is refused above, on the arguments.
    let peer = admitted_by.as_deref().or(args.peer.as_deref());
    // **A grant unless a capability was handed over.** The two are not
    // alternatives of equal standing: a grant is what an installation should be
    // running on, and the capability path is for the guest who was let in once.
    let reach = match (&args.capability, &args.listener) {
        (Some(capability), Some(listener_id)) => portal_core::session::Reach::Capability {
            capability,
            listener_id,
        },
        (Some(_), None) => {
            anyhow::bail!("--capability needs --listener, which names the one it is for")
        }
        (None, Some(_)) => anyhow::bail!(
            "--listener is only for the --capability path. On a grant the current listener \
             is found for you -- drop it, or add --capability"
        ),
        (None, None) => portal_core::session::Reach::Grant {
            peer,
            // **Only agent mode waits.** Its Endpoint was registered seconds
            // ago, so its Grant is still travelling; every other client's has
            // stood since it paired, and for those an empty answer means the
            // server is not running — which waiting does not change.
            wait: args.agent.then_some(GRANT_WAIT),
        },
    };

    // **Created here, registered only when first polled.** `terminate_signal`
    // is an `async fn`: making and pinning the future runs none of its body, so
    // SIGTERM keeps its default disposition until a `select!` polls it. That is
    // why the connect below polls it too, rather than leaving it to the later
    // `select!`. Pinned once so both can poll the same handler.
    let terminate = terminate_signal();
    tokio::pin!(terminate);

    // Which servers have been pinned, and how far their keys have moved. A
    // client with nowhere to keep it connects as before P2b, and says so.
    let peers = match portal_core::session::peer_store() {
        Ok(store) => Some(store),
        Err(e) => {
            tracing::warn!("{e:#}; no record of pinned servers is kept");
            None
        }
    };
    let routing = match args.relay_only {
        true => portal_core::session::Routing::RelayOnly,
        false => portal_core::session::Routing::PreferDirect,
    };
    if let Some(idle) = idle {
        let portal_core::session::Reach::Grant { peer, .. } = reach else {
            unreachable!("`on_demand` refuses --capability and --listener");
        };
        let server = OnDemand::start(
            ServerDialer::new(
                cfg.clone(),
                peer.map(str::to_owned),
                routing,
                peers.clone(),
                shutdown.clone(),
            ),
            idle,
            shutdown.clone(),
        );
        if let Err(e) = start_forwards(&Via::OnDemand(server.clone()), maps, &shutdown).await {
            shutdown.cancel();
            server.stopped().await;
            return Err(e);
        }
        println!("ready");
        let cross_checking = keep_cross_checking(&cfg, peers);
        // Only a signal ends this: a connection that ends is made again when
        // something asks.
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = &mut terminate => {}
        }
        drop(cross_checking);
        // Nothing to revoke or give back: `on_demand` refuses the runs that
        // would have.
        portal_core::shutdown::hard_exit_on_second_signal();
        shutdown.cancel();
        server.stopped().await;
        return Ok(());
    }
    // **A stop during the connect ends the connect.** `terminate_signal` is an
    // `async fn`, so nothing is registered until it is first polled, and that
    // used to be the `select!` further down. A SIGTERM during the connect met
    // the default disposition and killed the process on the spot (exit 143),
    // before `main` could return the enrolment slot, which then stayed out until
    // the idle sweep -- two in a row filled the canary's key for a quarter of an
    // hour (2026-10-17). Polled here, it is registered as the connect starts,
    // and a server that never answers cannot hold the stop either: leaving
    // through an error is the way out that returns the slot.
    //
    // The hatch is armed on receipt, as below and for the same reason
    // (`hard_exit_on_second_signal`), and the token cancelled so the grant
    // keeper finishes what it is doing before it is dropped.
    let connected = tokio::select! {
        connected = portal_core::session::connect(&cfg, reach, routing, peers.as_ref(), &shutdown) => {
            connected.context("connect to the portal server")?
        }
        _ = tokio::signal::ctrl_c() => {
            portal_core::shutdown::hard_exit_on_second_signal();
            shutdown.cancel();
            anyhow::bail!("interrupted before the connection to the portal server was up");
        }
        _ = &mut terminate => {
            portal_core::shutdown::hard_exit_on_second_signal();
            shutdown.cancel();
            anyhow::bail!("stopped (SIGTERM) before the connection to the portal server was up");
        }
    };
    println!("connection id: {}", connected.session.connection_id());

    // **Closed on the way out of a failure, not dropped.** A `?` here — and
    // `--map 5432:db` with 5432 already bound is enough — would leave the
    // forwards uncancelled, the connection never reported closed (so the relay
    // leg stays reserved until the proxy expires it), and the registration
    // dropped during the unwind, which is the `RegistrationClose` this whole
    // change is about.
    if let Err(e) = start_forwards(&Via::Connected(&connected), maps, &shutdown).await {
        connected.close().await;
        return Err(e);
    }
    // **One line, last, on stdout.** A CI step needs a point to wait for that
    // means "the ports are bound", and grepping the forward lines would mean
    // knowing how many to expect. `camera-core`'s `synthetic_server` prints the
    // same word and `ios-ffi.yml` waits on it with `grep -q '^ready$'`.
    println!("ready");
    let cross_checking = keep_cross_checking(&cfg, peers);

    // **Both ways this can end without us**, and watching only one of them is
    // the worse failure: the forwarded ports stay bound over a connection that
    // is gone, so anything connecting to them is accepted and then goes quiet
    // rather than being refused.
    //
    // `ended` is the proxy withdrawing the session -- a revoked Endpoint, or a
    // relay leg the proxy would not re-ticket. That second one is what a
    // revoked Grant looks like from here since the proxy started leasing legs
    // (proxy spec §8.14): it reaches a session that is already running, at its
    // next lease rather than at its next connect. The connection ending is the
    // server exiting.
    //
    // `ended()` is bound rather than awaited inline because it hands back an
    // owned token, and a temporary inside the `select!` is dropped before it is
    // polled.
    let ended = connected.session.ended();
    // **Where the relay leg is**, which is not the session's business: the leg
    // can go while the connection carries on over a direct path, and a
    // replacement answers somewhere new. `keep_on_the_best_path` needs it so
    // that nothing falls back to a relay that has gone -- and so that a
    // replacement is attached as a path when one turns up.
    let relay_leg = connected.session.relay_leg();
    let peer = connected.peer.connection().clone();
    // **Armed only when the stop was an interrupt**, because the hatch turns the
    // *next* Ctrl+C into an immediate exit. On the other two arms nobody has
    // pressed anything yet, and arming there would make a user's first press
    // skip reporting the connection closed — which leaves the relay leg
    // reserved until the proxy expires it.
    let mut interrupted = false;
    // SIGTERM as well as SIGINT, because a job that stops this with a plain
    // `kill` is the ordinary case in CI, and on the enrolment path the way out
    // is what returns the slot.
    tokio::select! {
        _ = tokio::signal::ctrl_c() => { interrupted = true; }
        _ = &mut terminate => { interrupted = true; }
        _ = ended.cancelled() => {
            tracing::warn!("the session ended; the forwards are going with it");
        }
        // **Both jobs, one task.** This moves the forwards onto a direct path
        // when one turns up, and returns when the connection is no longer
        // usable — which is what this arm is here for. They cannot be two
        // tasks: a connection's events are a single queue, so a second poller
        // would take events belonging to the first.
        _ = portal_core::path::keep_on_the_best_path(
            peer,
            shutdown.clone(),
            relay_leg,
            // The CLI has the log, which says the route and the numbers and
            // why they changed -- more than a channel could carry.
            portal_core::path::PathReports::default(),
        ) => {
            tracing::warn!("the peer connection closed; the forwards are going with it");
        }
    }
    drop(cross_checking);
    if interrupted {
        // **Armed before the revocation, not after.** Nothing polls the signal
        // handlers once the `select!` has returned, so a revocation placed
        // ahead of this would make the process deaf for the whole of its
        // window — a second Ctrl+C doing nothing, and a CI runner's SIGTERM
        // grace period running out into a SIGKILL. A second press means "stop
        // now", and that answer has to keep working.
        portal_core::shutdown::hard_exit_on_second_signal();
        // **Before the close, and only here.** `connected.close()` reports the
        // connection closed and can wait out its timeout, which is exactly
        // what the hatch above exists to escape — so on a forced stop the
        // revocation has to come first or it does not come at all (plan §2.6).
        // The cost is that the close then reports under a revoked Endpoint and
        // warns about the listener's leg, which the proxy expires on its own;
        // an Endpoint nothing sweeps is the more expensive of the two.
        revoke_if_pending(task).await;
    }
    // **Told to stop before it is dropped.** Dropping the keeper aborts it,
    // which can cut a redemption mid-request and leave msquic a handle the
    // drain then waits on; cancelling first lets it finish what it is doing
    // and return.
    shutdown.cancel();
    connected.close().await;
    if !interrupted {
        // **After the close on an ordinary ending**, because revoking first
        // would make `report_state` fail on every successful run: it goes
        // through the auth layer that just stopped honouring this Endpoint, so
        // the close would wait out its timeout and warn that the listener's leg
        // stays reserved -- every time, for nothing. Nothing is racing the
        // wind-down here, so the ordering §2.6 asks for costs nothing to give
        // up.
        revoke_if_pending(task).await;
    }
    Ok(())
}

/// How long an on-demand connection is kept unused, or `None` for a run that
/// connects at start.
///
/// Refuses, on the arguments alone, what connecting later cannot do.
fn on_demand(args: &Args) -> anyhow::Result<Option<std::time::Duration>> {
    if !args.on_demand {
        anyhow::ensure!(
            args.idle_timeout.is_none(),
            "--idle-timeout is how long an --on-demand connection is kept, and this run \
             connects at start and stays connected",
        );
        return Ok(None);
    }
    anyhow::ensure!(
        !args.map.is_empty(),
        "--on-demand connects when a mapped port is used; pass at least one --map port:service",
    );
    anyhow::ensure!(
        args.capability.is_none() && args.listener.is_none(),
        "--on-demand connects again and again, and a --capability is good for one connection \
         within seconds of being issued; pair with the server instead",
    );
    // **These Endpoints depend on the connection being up.** An enrolled one
    // is retired once its token goes unrenewed for long enough, and only a
    // connection renews it: a quiet spell would end the run's access for good.
    // An agent's is revoked on the way out, which has to know whether it was
    // registered, and here registering waits for the first use.
    anyhow::ensure!(
        !args.enroll && !args.agent,
        "--on-demand is for a client left running under its own key, and an --enroll or --agent \
         run's Endpoint lasts for one task; leave --on-demand out",
    );
    let idle = args.idle_timeout.map(std::time::Duration::from_secs);
    anyhow::ensure!(
        idle != Some(std::time::Duration::ZERO),
        "--idle-timeout is in seconds, and at least 1",
    );
    Ok(Some(idle.unwrap_or(portal_core::demand::IDLE)))
}

/// **The daily cross-check with Identity** (`isekai_p2p::cross_check`), until
/// what this returns is dropped.
///
/// It moves the kept heads past anything the proxy withheld, for the next
/// connect; a connection already up is already pinned. Aborted on the way out,
/// so that nothing is mid-request then.
fn keep_cross_checking(
    cfg: &P2pConfig,
    peers: Option<isekai_p2p::peer_store::PeerStore>,
) -> Option<AbortOnDrop> {
    let store = peers?;
    Some(AbortOnDrop(tokio::spawn(
        isekai_p2p::cross_check::keep_checking(
            isekai_p2p::enrollment::Identity::new(cfg.identity_url.clone(), cfg.identity_http3),
            store,
        ),
    )))
}

/// Revoke the task's Endpoint if there is one, leaving it for the way out if
/// that fails.
///
/// **Failing does not report here.** `main` tries once more — after the
/// connection is closed, seconds later and past whatever was in the way — and
/// says so then. Two bounded attempts are cheap against an Endpoint that stays
/// registered for good.
async fn revoke_if_pending(task: &mut Option<P2pConfig>) {
    let Some(cfg) = task.take() else { return };
    if let Err(e) = portal_core::agent::revoke_the_task_endpoint(&cfg).await {
        tracing::debug!("revoking the task Endpoint failed, will try once more: {e:#}");
        *task = Some(cfg);
    }
}

/// The path `--config` reads when nothing names one.
///
/// Named so the check in [`run`] can tell "the operator did not ask for a file"
/// from "the operator named one that is not there".
const DEFAULT_CONFIG: &str = "portal-client.toml";

/// Whether this run does nothing but write a starter file.
///
/// **Not a use of the service, so not something to ask about**, and
/// `portal-server`'s copy of this says what goes wrong without it: the gate
/// prints the policy on stderr and exits non-zero, so
/// `portal-client --example-config > portal-client.toml` truncates that file to
/// zero bytes and the *next* step fails on an empty one. Measured on a machine
/// that had not agreed, which is the only machine where the line is ever run.
fn prints_a_template_only(args: &Args) -> bool {
    args.example_config
}

/// Answer the privacy-policy flags, and refuse a run that has not agreed.
///
/// `Ok(None)` carries on; `Ok(Some(code))` is a run that did what it was asked
/// and should now stop.
fn privacy_gate(args: &Args) -> anyhow::Result<Option<i32>> {
    if prints_a_template_only(args) {
        return Ok(None);
    }
    if args.withdraw_privacy_consent {
        portal_core::consent::withdraw(APP)?;
        eprintln!("forgot this machine's agreement to the privacy policy for {APP}");
        return Ok(Some(0));
    }
    match portal_core::consent::gate(APP, args.accept_privacy_policy, args.show_privacy_policy)? {
        portal_core::consent::Decision::Proceed => Ok(None),
        portal_core::consent::Decision::Printed => Ok(Some(0)),
    }
}

/// The name this program's agreement is recorded under.
///
/// **Its own, not shared with `portal-server`.** Two programs on one machine
/// are two installations to the person running them, which is the same reason
/// the two camera applications are recorded apart.
const APP: &str = "portal-client";

/// What Identity says this sign-in is, for `--whoami`.
///
/// **Best effort, and it has to be.** Every other line `--whoami` prints comes
/// from the key and the saved tokens, so the command has always answered with
/// no network at all — and what it answers is what the operator needs in order
/// to ask the far side for a capability. A control plane that cannot be reached
/// must not take the Endpoint ID down with it, so a failure is reported in
/// place of the role rather than raised.
async fn this_role(args: &Args, tokens: &std::path::Path) -> String {
    // **Outside the budget below, and deliberately.** This can refresh the
    // Auth0 sign-in, and a refresh dropped halfway is how a rotated refresh
    // token is lost: Auth0 has issued the new one and invalidated the old, and
    // the future that would have written it to disk never got there -- leaving
    // a store whose next use is `--login`. Every other command runs this
    // uncancelled, and one line of output is not worth being the exception.
    //
    // Not `?`: being signed out is one of the answers here, not an error.
    let auth = match portal_core::login::authenticate(tokens, args.auth0_token.as_deref()).await {
        Ok(auth) => auth,
        Err(e) => return format!("unknown -- not signed in ({e})"),
    };
    let identity = isekai_p2p::enrollment::Identity::new(&args.identity_url, args.identity_http3);
    // **Bounded, because the transport is not.** The HTTP client is built with
    // no timeout, so a host that black-holes packets leaves the call hanging
    // rather than failing -- and `EP=$(portal-client --whoami)` waits for the
    // process to exit, so the hang is the operator's too.
    //
    // **Only this call**, so that the host named in the message is the host
    // that did not answer. Sharing the budget with the sign-in above would
    // blame Identity for Auth0 being slow, and leave whatever was left of ten
    // seconds for the round trip that is actually being timed.
    match tokio::time::timeout(
        WHOAMI_WAIT,
        isekai_p2p::membership::me(&identity, &auth.token),
    )
    .await
    {
        Ok(Ok(me)) => isekai_p2p::membership::describe(&me),
        // **Through anyhow, because `{:#}` means nothing to the typed error.**
        // The alternate flag is what makes anyhow walk its chain;
        // `IdentityError`'s `Display` formats its inner error plainly, so
        // `{e:#}` would print "transport error: HTTPS request failed" and drop
        // the `Connection refused` that says *why* the host did not answer —
        // which is the whole point of naming the host in this message.
        Ok(Err(e)) => format!(
            "unknown -- could not ask Identity ({:#})",
            anyhow::Error::from(e)
        ),
        Err(_) => format!(
            "unknown -- {} had not answered in {WHOAMI_WAIT:?}",
            args.identity_url
        ),
    }
}

/// How long `--whoami` waits for Identity before answering without it.
const WHOAMI_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// One row of [`show_relays`], header included, so the two cannot drift apart.
fn relay_row(rtt: &str, families: &str, probe: &str, dp_id: &str, base_url: &str) -> String {
    format!("{rtt:<14} {families:<8} {probe:<18} {dp_id:<28} {base_url}")
}

/// `--relays` — measure this Endpoint's relay candidates and print them.
///
/// **The same probe a real session runs**, so the round trips it prints are
/// what the control plane would be given, not an approximation of them. The
/// `families` column is a second, different probe — a relay leg's unconnected
/// socket rather than the control plane's connected one — because that is the
/// mode whose answer decides whether a direct path can form. The `probe`
/// column is what that cost, per family, in milliseconds — the number
/// `docs/relay_address_family_plan.md` §8-6 defers the initiator's budget
/// decision to, and the reason this command is the fastest way to collect it:
/// it runs the same observation a listener runs, on demand, instead of once a
/// half hour into a journal.
///
/// It reports nothing: a diagnostic that quietly replaced the stored
/// measurements would make looking at the system change it.
async fn show_relays(cfg: &P2pConfig) -> anyhow::Result<()> {
    let token = isekai_p2p::issue_endpoint_token(cfg).await?.endpoint_token;
    let proxy = isekai_p2p::proxy_client(cfg, &token)?;
    tracing::debug!(proxy_url = cfg.proxy_url, "asking which relays to measure");
    let Some(candidates) = proxy.list_relays().await.context("list relays")? else {
        // Said plainly, because the operator asking this question is trying to
        // explain a slow connection and needs to know this cannot be the cause.
        println!("This proxy does not choose relays by proximity.");
        return Ok(());
    };
    if candidates.is_empty() {
        // Not a failure. With no registered relay the control plane's own data
        // path is the only one there is, and nothing is being chosen between.
        println!("No registered relays; the control plane relays for itself.");
        return Ok(());
    }

    let opts = isekai_p2p::relay_rtt::ProbeOptions::default();
    let samples = isekai_p2p::relay_rtt::measure(&candidates, &opts).await;
    let measured: std::collections::HashMap<_, _> = samples
        .iter()
        .map(|s| (s.dp_id.as_str(), s.rtt_ms))
        .collect();
    // **Which families answer, alongside the round trips.** An operator
    // explaining why a direct path never formed between a v6 listener and a v4
    // initiator is asking this question, and it costs two more dials per relay
    // in a command that was already dialling every one of them.
    let families: std::collections::HashMap<_, _> =
        isekai_p2p::relay_rtt::observe_families(&candidates, opts.per_relay, opts.budget)
            .await
            .into_iter()
            .map(|one| (one.dp_id.clone(), one))
            .collect();

    // Named, because `families` is not guessable from its values.
    println!(
        "{}",
        relay_row("rtt", "families", "probe", "dp_id", "base_url")
    );
    for candidate in &candidates {
        // Three states, kept apart because they mean different things to the
        // choice: a number ranks, `unreachable` is dropped from a session's
        // candidates, and `not measured` leaves the node unranked.
        let verdict = match measured.get(candidate.dp_id.as_str()) {
            Some(Some(ms)) => format!("{ms} ms"),
            Some(None) => "unreachable".to_owned(),
            // Short enough to stay inside its column. With a header above
            // the rows, a value that overflows shifts `families`, `dp_id` and
            // `base_url` right on that row alone -- and this is the ordinary
            // outcome for a far relay that misses the budget, so an operator
            // reading down the `families` column would land on `dp_id` text.
            // The reason is spelled out once, below the rows.
            None => "not measured".to_owned(),
        };
        // Four states, and the empty one is not "neither family works": a
        // relay that did not answer, or that answered only through a CLAT
        // translator's connected socket, reports nothing rather than ruling a
        // family out — see `relay_rtt::families_answered`.
        let observed = families.get(&candidate.dp_id);
        let answers = match observed.map(|one| one.families()) {
            Some(families) if families.is_empty() => "none".to_owned(),
            Some(families) => families
                .iter()
                .map(|family| match family {
                    isekai_p2p::relay_rtt::AddressFamily::V4 => "v4",
                    isekai_p2p::relay_rtt::AddressFamily::V6 => "v6",
                })
                .collect::<Vec<_>>()
                .join(","),
            None => "?".to_owned(),
        };
        // **What asking cost, per family.** The initiator has roughly 750 ms
        // for a whole measurement round, so whether it can afford to ask this
        // is a question about these milliseconds. Both are shown because the
        // *dead* family is the expensive one, and it is the one that would eat
        // the budget.
        // **Labelled, because the set is not fixed.** Only the families worth
        // asking about are probed, so a single-stack relay has one value --
        // an unlabelled number there reads as v4 even for a v6-only relay.
        let probe = match observed {
            Some(one) if one.probes.is_empty() => "none".to_owned(),
            Some(one) => one
                .probes
                .iter()
                .map(|p| {
                    let family = match p.family {
                        isekai_p2p::relay_rtt::AddressFamily::V4 => "v4",
                        isekai_p2p::relay_rtt::AddressFamily::V6 => "v6",
                    };
                    format!("{family}={}", p.took.as_millis())
                })
                .collect::<Vec<_>>()
                .join(" "),
            None => "-".to_owned(),
        };
        println!(
            "{}",
            relay_row(
                &verdict,
                &answers,
                &probe,
                &candidate.dp_id,
                &candidate.base_url
            )
        );
    }

    if candidates
        .iter()
        .any(|c| !measured.contains_key(c.dp_id.as_str()))
    {
        println!("\n`not measured` means the round ran out of time, not that the relay is down.");
    }

    let fastest = samples
        .iter()
        .filter_map(|s| s.rtt_ms.map(|ms| (ms, &s.dp_id)))
        .min();
    match fastest {
        // **"Would prefer", not "will get".** This side is half the answer: the
        // control plane takes the worse of the two parties' numbers for each
        // relay and minimises that, so the peer's measurements can move it.
        Some((ms, dp_id)) => println!("\nThis end would prefer {dp_id} at {ms} ms."),
        None => println!("\nNothing answered; selection falls back to pool order."),
    }
    Ok(())
}

/// What a secret prefix means, in words a person can act on.
fn what_it_is(prefix: &str) -> &'static str {
    match prefix {
        isekai_p2p::agent::TICKET_PREFIX | isekai_p2p::agent::TICKET_TRANSFER_PREFIX => "a ticket",
        isekai_p2p::agent::PROVISIONING_KEY_PREFIX => "a Provisioning Key",
        isekai_p2p::agent::ENROLLMENT_KEY_PREFIX => "an Enrollment Key",
        _ => "a secret",
    }
}

/// What `--pair` hands to the pairing: the code as given, held to `--peer`
/// when there is one.
///
/// `--peer` is checked here, before anything is sent: an ID that is not one in
/// full would otherwise be left out of the URI (`pairing_uri` drops it) and
/// the pairing would trust the proxy while the operator believes it does not.
/// A URI that already names an Endpoint has to name the same one.
fn pairing_input(code: &str, peer: Option<&str>) -> anyhow::Result<String> {
    let Some(peer) = peer else {
        return Ok(code.to_owned());
    };
    if !isekai_p2p::agent::is_full_endpoint_id(peer) {
        anyhow::bail!(
            "--peer {peer} is not an Endpoint ID in full; give the whole `ep:` ID the server \
             printed, which the pairing is held to"
        );
    }
    let read = isekai_p2p::agent::PairingInput::parse(code)?;
    if let Some(named) = read.endpoint.as_deref().filter(|named| *named != peer) {
        anyhow::bail!("the pairing URI names {named}, but --peer names {peer}; which is it?");
    }
    Ok(isekai_p2p::agent::pairing_uri(&read.code, peer))
}

/// Redeem a pairing code, and say what it paired with.
///
/// Returns the Endpoint that let us in, so a caller that also has `--map` can
/// go straight there rather than working out which peer this was.
async fn redeem(
    cfg: &P2pConfig,
    code: &str,
    label: Option<&str>,
    then_connect: bool,
) -> anyhow::Result<String> {
    // Whatever was scanned, pasted or typed: a URI from a QR, or the eight
    // characters with or without their dash.
    // Passed on as it is: a scanned URI names the server's Endpoint, and
    // `pair` holds the pairing to it.
    let directory = isekai_p2p::PeerDirectory::open(cfg)
        .await
        .context("open the proxy control plane")?;
    let grant = directory
        .pair(code, label)
        .await
        .context("redeem the pairing code")?;
    println!("paired with : {}", grant.owner_endpoint);
    println!("grant       : {}", grant.grant_id);
    // Not fatal: the pairing stands, and a later `--peer` names it anyway.
    // **The server's key history from Identity, straight away**: pairing has
    // just started its record over, and this is the history the first connect
    // is then held to. Not fatal either: the connect learns it from the
    // proxy, and the daily check asks again.
    match portal_core::session::remember_pairing(cfg, &grant.owner_endpoint).await {
        Ok(Ok(found)) => println!("key history : {found}"),
        Ok(Err(e)) => tracing::warn!(
            "{e:#}; the server's key history was not cross-checked with Identity, and is \
             at the next daily check"
        ),
        Err(e) => tracing::warn!("{e:#}; the pairing is not recorded on this device"),
    }
    if !then_connect {
        println!("\nConnect with --map alone; the listener is found for you.");
    }
    Ok(grant.owner_endpoint)
}

/// Redeem a ticket, and say what it let us into.
///
/// The transfer has already been checked by [`check_ticket`], which runs before
/// anything authenticates — including the authority check, which is why this
/// takes a [`TicketTransfer`] rather than a string.
///
/// Returns the Endpoint that let us in, for the same reason [`redeem`] does.
async fn redeem_ticket(
    cfg: &P2pConfig,
    transfer: &isekai_p2p::agent::TicketTransfer,
    label: Option<&str>,
    then_connect: bool,
) -> anyhow::Result<String> {
    let directory = isekai_p2p::PeerDirectory::open(cfg)
        .await
        .context("open the proxy control plane")?;
    let redeemed = directory
        .redeem_ticket(&transfer.ticket, label)
        .await
        .context("redeem the ticket")?;
    let grant = &redeemed.grant;
    println!("let in by   : {}", grant.owner_endpoint);
    println!("grant       : {}", grant.grant_id);
    match &grant.expires_at {
        Some(at) => println!("expires at  : {at}"),
        // The proxy is required to put a finite life on a ticket's grant, so
        // this should not happen; say so rather than printing nothing, because
        // "access that never lapses" is the one thing tickets exist to avoid.
        None => println!("expires at  : never -- unexpected for a ticket"),
    }
    if redeemed.listeners.is_empty() && !then_connect {
        println!("\nNothing is listening on that Endpoint yet. That is not a failure:");
        println!("you are authorised, and --map will find it once the server is up.");
    } else if !then_connect {
        println!("\nConnect with --map alone; the listener is found for you.");
    }
    Ok(grant.owner_endpoint.clone())
}

/// Redeem a Provisioning Key, and keep the grant it made alive.
///
/// Returns the Endpoint that let us in and, when this run goes on to forward,
/// the guard that re-redeems. **Unlike a ticket this runs every time**: a
/// second redemption answers `200` and extends the grant rather than being
/// refused, which is the whole reason its ceiling can be an hour.
async fn redeem_provisioning(
    cfg: &P2pConfig,
    key: &str,
    assertions: Option<Arc<dyn isekai_p2p::AssertionSource>>,
    label: Option<&str>,
    then_connect: bool,
    shutdown: CancellationToken,
) -> anyhow::Result<(String, Option<portal_core::grant::GrantKeeper>)> {
    let directory = isekai_p2p::PeerDirectory::open(cfg)
        .await
        .context("open the proxy control plane")?;
    // Minted for this call. The proxy checks the binding on every redemption,
    // which is what stops a leaked key working once the job has ended.
    let assertion = match &assertions {
        Some(source) => Some(
            source
                .assertion(PROXY_AUDIENCE)
                .await
                .context("could not mint a workload identity token for the proxy")?,
        ),
        None => None,
    };
    let redeemed = directory
        .redeem_provisioning_key(key, assertion.as_deref(), label)
        .await
        .context("redeem the provisioning key")?;
    let grant = &redeemed.grant;
    println!("let in by   : {}", grant.owner_endpoint);
    println!("grant       : {}", grant.grant_id);
    match &grant.expires_at {
        Some(at) => println!("expires at  : {at}  (extended while this runs)"),
        // The proxy is required to put a finite life on one of these, so this
        // should not happen; say so rather than printing nothing.
        None => println!("expires at  : never -- unexpected for a provisioning key"),
    }
    let owner = grant.owner_endpoint.clone();
    if !then_connect {
        println!("\nNothing is being forwarded, so this grant is not being kept alive.");
        println!("Run again with --map when there is work to do.");
        return Ok((owner, None));
    }
    let keeper = portal_core::grant::keep_the_grant(
        directory,
        key.to_owned(),
        assertions,
        grant.expires_at.clone(),
        label.map(str::to_owned),
        shutdown,
    );
    Ok((owner, Some(keeper)))
}

/// SIGTERM on Unix, and a future that never completes elsewhere.
///
/// Windows has no SIGTERM; `ctrl_c` covers the interactive case there, and the
/// unattended one does not arise because CI runs this on Linux.
async fn terminate_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            // A process that cannot install the handler should still run; it
            // simply dies on SIGTERM the way it always did.
            Err(e) => {
                tracing::warn!("could not listen for SIGTERM: {e}");
                std::future::pending::<()>().await;
            }
        }
    }
    #[cfg(not(unix))]
    std::future::pending::<()>().await;
}

/// Check a ticket's shape and where it wants to be redeemed, before anything
/// on the network happens.
///
/// **The string says which proxy, and that is not the same as choosing it.**
/// Redeeming presents this Endpoint's token, and PoP signs the method, path and
/// body but not the authority — so nothing binds those credentials to the proxy
/// they were meant for. Taking the address out of a pasted string would mean
/// whoever composed the string picks where the token goes.
///
/// So a mismatch stops here, before `--auth0-token` is even read, and names the
/// flag to pass. It also keeps what follows honest: every later `--map` builds
/// its config from `--proxy-url` again, and a grant made at some other proxy
/// would be looked up at this one and not found.
fn check_ticket(args: &Args, ticket: &str) -> anyhow::Result<isekai_p2p::agent::TicketTransfer> {
    let Some(transfer) = isekai_p2p::agent::ticket_from_transfer(ticket) else {
        // Deliberately does not echo the value back: it is a secret until it is
        // spent, and a failed paste is exactly the moment somebody copies the
        // whole line into a bug report.
        anyhow::bail!(
            "that is not a ticket -- expected the `iskt1_` string the operator sent, \
             or a bare `tkt1_` secret"
        );
    };
    let configured = isekai_p2p::agent::proxy_authority(&args.proxy_url);
    // **The rule is `ticket_is_for`'s**, beside the type it is about, because
    // the SDK's `redeem` has to answer it the same way; what stays here is the
    // sentence an operator gets. Case-insensitive because host names are, and
    // the security property is unchanged -- it still has to be the host the
    // operator passed.
    if !isekai_p2p::agent::ticket_is_for(&transfer, configured) {
        anyhow::bail!(
            "this ticket is for {}, but --proxy-url is {configured}.\n\
             Redeeming sends this Endpoint's token to whichever proxy is used, so \
             the address is not taken from the ticket on its own.\n\
             If you trust it: --proxy-url https://{} --redeem …\n\
             Pass it to every later command too -- that is where the grant lives.",
            transfer.proxy,
            transfer.proxy,
        );
    }
    Ok(transfer)
}

/// What the mapped ports are forwarded over.
enum Via<'a> {
    /// The connection made at start.
    Connected(&'a portal_core::session::Connected),
    /// One made when a port is used (`--on-demand`).
    OnDemand(OnDemand<Server>),
}

/// Bind each mapped port and start forwarding it.
///
/// Separate so the caller can close the session when one fails; see there.
async fn start_forwards(
    via: &Via<'_>,
    maps: Vec<Mapped>,
    shutdown: &CancellationToken,
) -> anyhow::Result<()> {
    for Mapped {
        protocol,
        local,
        service,
        no_retrans,
    } in maps
    {
        let (name, shutdown) = (service.clone(), shutdown.clone());
        let forwarding = match (via, protocol) {
            (Via::Connected(connected), Protocol::Tcp) => {
                let conn = connected.peer.connection().clone();
                portal_core::client::forward(conn, local, name, shutdown).await
            }
            // `Arc::clone` and not a binding kept here: `Connected::close`
            // drops the last one before it waits for msquic, and one held by
            // this loop would make that wait time out.
            (Via::Connected(connected), Protocol::Udp) => {
                let sessions = std::sync::Arc::clone(&connected.sessions);
                portal_core::udp::forward(sessions, local, name, no_retrans, shutdown).await
            }
            (Via::OnDemand(server), Protocol::Tcp) => {
                portal_core::client::forward_on_demand(server.clone(), local, name, shutdown).await
            }
            (Via::OnDemand(server), Protocol::Udp) => {
                let server = server.clone();
                portal_core::udp::forward_on_demand(server, local, name, no_retrans, shutdown).await
            }
        }
        .with_context(|| format!("forward {protocol} {local} to `{service}`"))?;
        println!("{protocol} {forwarding} -> {service}");
    }
    Ok(())
}

/// The P2P configuration these arguments describe.
///
/// Built in one place because three paths need it — pairing, a grant connect
/// and a capability connect — and only the last of those used to exist.
async fn config(
    args: &Args,
    tokens: &std::path::Path,
    key: isekai_p2p::agent::EndpointIdentity,
) -> anyhow::Result<P2pConfig> {
    let credential = if args.enroll {
        // The client's own variable: this key carries `peer-connect:initiate`
        // and the server's carries what a listener needs, so they are two keys
        // and two variables.
        portal_core::ci::enrollment_credential(
            args.enrollment_key_file.as_deref(),
            portal_core::ci::ENROLLMENT_KEY_VAR,
            &args.oidc,
            &args.oidc_token_file,
        )?
    } else {
        let auth = portal_core::login::authenticate(tokens, args.auth0_token.as_deref()).await?;
        // **The whole point of the source.** The Endpoint Token renewal runs
        // every few minutes for the life of the session and needs a current
        // Auth0 token each time; without one it reuses one that expires.
        // **Agent mode always registers**, because its key was made moments
        // ago and no Endpoint exists for it yet. The operator does not have to
        // say so, and `--register` on its own would be a way to get it wrong.
        isekai_p2p::Credential::auth0(auth.token, auth.source, args.register || args.agent)
    };
    Ok(P2pConfig {
        narrowing: narrowing(args),
        identity_url: args.identity_url.clone(),
        identity_http3: args.identity_http3,
        proxy_url: args.proxy_url.clone(),
        credential,
        protocol: args.protocol.clone(),
        // The task's name, so the audit log says which run made this Endpoint.
        // A device name would be a lie here: nothing about this key belongs to
        // a device. `--task` is refused without `--agent`, so this displaces
        // nothing an attended run asked for.
        device_name: args.task.clone().or_else(|| args.device_name.clone()),
        token_ttl: None,
        endpoint: key,
    })
}

/// What this run asks its Endpoint Token to be narrowed to.
///
/// **Empty outside agent mode**, which leaves every existing caller at the
/// ceiling it has always had. Narrowing is the thing agent mode exists to do,
/// and doing it to an attended client that never asked would take away
/// protocols its operator is entitled to.
fn narrowing(args: &Args) -> isekai_p2p::Narrowing {
    if !args.agent {
        return Default::default();
    }
    // **Said, because the quiet case is the expensive one.** A selector is not
    // required (§3.1), but omitting it raises a lease at *every* Gateway
    // offering the protocol, which spreads this task's Grants across all of
    // them. That is a fine default for one Gateway and a surprise for ten, and
    // the difference is invisible from here.
    if args.gateway.is_empty() {
        tracing::warn!(
            protocol = %args.protocol,
            "no --gateway given: every Gateway offering this protocol will start a lease \
             for this Endpoint",
        );
    }
    isekai_p2p::Narrowing {
        // **One protocol, the one this task speaks.** The token's ceiling is
        // every protocol the person is entitled to, and a task that forwards
        // one service has no use for the rest.
        protocols: Some(vec![args.protocol.clone()]),
        gateways: (!args.gateway.is_empty()).then(|| args.gateway.clone()),
        // Permissions are left alone: what a portal client needs is the same
        // for every task, and narrowing them here would be guessing.
        permissions: None,
    }
}

/// Answer the Enrollment Key commands, which need no key of this Endpoint's own.
///
/// **Route A, with no PoP.** The caller is a person rather than an Endpoint, so
/// there is no Endpoint private key to bind the request to (§8.8.2) — which is
/// also why `--login` is the whole of what these need.
async fn enrollment_admin(args: &Args, tokens: &Path) -> anyhow::Result<()> {
    // **Settled on the arguments, before anything authenticates.** A missing or
    // half-given binding is a typo, and a sign-in tells the operator nothing
    // they did not already know. `portal-server` does the same with its own
    // binding flags, and `portal-client` with a ticket's authority.
    let request = args
        .issue_enrollment_key
        .then(|| enrollment_request(args))
        .transpose()?;
    // Same reasoning: a missing or misspelled reason is a fact about the
    // arguments, and a sign-in adds nothing to saying so.
    let reason = args
        .revoke_endpoint
        .is_some()
        .then(|| revoke_reason(args))
        .transpose()?;
    let auth = portal_core::login::authenticate(tokens, args.auth0_token.as_deref()).await?;
    let identity = isekai_p2p::enrollment::Identity::new(&args.identity_url, args.identity_http3);
    let token = &auth.token;

    if let Some(key_id) = &args.revoke_enrollment_key {
        let revoked = isekai_p2p::enrollment::revoke(&identity, token, key_id)
            .await
            .with_context(|| format!("revoke enrollment key {key_id}"))?;
        println!("revoked     : {}", revoked.key_id);
        // **The two lists are the answer, not decoration.** An `ephemeral` key
        // takes its Endpoints down; one that is not leaves them running,
        // because an Endpoint revocation cannot be undone and one key
        // registers one Endpoint — retiring a long-lived runner's Endpoint
        // means it cannot come back until somebody makes it a new keypair.
        if let Some(effects) = &revoked.effects {
            for id in &effects.revoked_endpoints {
                println!("  retired   : {id}");
            }
            for id in &effects.remaining_endpoints {
                println!("  still up  : {id}  (revoke it yourself if you meant to)");
            }
        }
        println!("No new Endpoints can be registered with it, and no derived Endpoint");
        println!("can renew its token. The record of who came in stays.");
    }

    if let Some(request) = &request {
        let issued = isekai_p2p::enrollment::issue(&identity, token, request)
            .await
            // **The advice belongs here, where it is printed.** A guest is
            // refused this route by name and the server's answer is an ordinary
            // `insufficient-permission`; attaching the sentence inside
            // `enrollment::issue` instead would wrap the typed refusal in an
            // `anyhow::Error` and take it back as a transport failure.
            .map_err(isekai_p2p::config::explain_membership_refusal)
            .context("issue an enrollment key")?;
        // The secret first: everything else in the response is optional, and a
        // missing `created_at` must not cost the operator the one string they
        // came for.
        println!("\nPut this in the job's secret store as ISEKAI_ENROLLMENT_KEY:\n");
        println!("  {}", issued.key);
        println!();
        match &issued.key_id {
            Some(id) => println!("key id      : {id}  (--revoke-enrollment-key takes this)"),
            None => println!("key id      : not reported -- --enrollment-keys will list it"),
        }
        if let Some(at) = &issued.expires_at {
            println!("expires at  : {at}");
        }
        if !issued.permissions.is_empty() {
            println!("permissions : {}", issued.permissions.join(", "));
        }
        if !issued.protocols.is_empty() {
            println!("protocols   : {}", issued.protocols.join(", "));
        }
        if let Some(slots) = issued.max_live_endpoints {
            println!("slots       : {slots} Endpoints alive at once");
        }
        print_enrollment_binding(issued.binding.as_ref());
        // **Not authorization, and said so.** §8.8.2 is explicit that issuing
        // succeeds with these present; they name the §8.8.10 mismatches that
        // otherwise surface in CI days later.
        for warning in &issued.warnings {
            println!("warning     : {warning}");
        }
        println!("\nThe job also needs a Provisioning Key from the server side --");
        println!("portal-server --provisioning-key. They are different objects issued");
        println!("by different servers, and revoked at different ones.");
    }

    if let (Some(endpoint_id), Some(reason)) = (&args.revoke_endpoint, reason) {
        // **Looked up first, so the answer can say what stays.** A row whose
        // key another live row shares keeps working after this (#16), and an
        // emergency exit that looks taken while the door is open is the one
        // thing §8.7 must not be. A failed lookup does not stop the
        // revocation — that is what was asked for.
        // **A failed lookup is not "no siblings".** Treating the two as one
        // would print a clean revocation while the key may still work
        // elsewhere, which is the state this whole command exists to refuse.
        let before = isekai_p2p::endpoints::get(&identity, token, endpoint_id).await;
        let revoked = isekai_p2p::endpoints::revoke(
            &identity,
            token,
            endpoint_id,
            reason,
            args.note.as_deref(),
        )
        .await
        .with_context(|| format!("revoke {endpoint_id}"))?;
        println!("revoked     : {}", revoked.endpoint_id);
        if let Some(at) = &revoked.revoked_at {
            println!("at          : {at}");
        }
        print_effects(revoked.effects.as_ref());
        // **A `200` does not mean the Endpoint stopped**, and §8.7 says so.
        // Identity's own record is settled either way; whether the proxy heard
        // is a separate fact, and the one that decides if anything is still
        // reachable.
        match revoked.proxy_notification.as_deref() {
            Some("delivered") => println!("proxy       : told, and enforcing it"),
            Some("partial") => println!(
                "proxy       : TOLD BUT NOT ENFORCING -- its revocation set is full, and this \
                 Endpoint keeps getting through until it restarts",
            ),
            Some("failed") => println!(
                "proxy       : NOT TOLD -- its grants and listeners for this Endpoint stand. \
                 Repeat this once the proxy is reachable; it is idempotent",
            ),
            Some("disabled") => println!(
                "proxy       : not told -- this deployment has no PROXY_INTERNAL_URL, so \
                 nothing there has changed",
            ),
            other => println!("proxy       : {}", other.unwrap_or("not reported")),
        }
        // **The server's word for why**, which is what decides whether repeating
        // helps: `unreachable` and `gave up after …` are worth another try once
        // the path is open, and the rest usually are not.
        if let Some(detail) = &revoked.proxy_notification_detail {
            println!("              ({detail})");
        }
        // Matched by value, not by reference: the error arm hands its failure
        // to anyhow for the chain, and `anyhow::Error::from` needs to own it.
        // `before` is not read after this.
        match before {
            // **`duplicate_key` decides, and the list only names names.** A row
            // can be flagged with an empty list — the siblings are same-tenant
            // only — and gating on the list alone would print nothing in
            // exactly the case the flag was raised for.
            Ok(detail)
                if detail.summary.duplicate_key || !detail.duplicate_key_siblings.is_empty() =>
            {
                println!("\nTHE KEY STILL WORKS. Another Endpoint shares it, so revoking this row");
                println!("stopped a name and not a credential.");
                for id in &detail.duplicate_key_siblings {
                    println!("  still live : {id}");
                }
                if detail.duplicate_key_siblings.is_empty() {
                    println!("  (the other rows are not in this tenant, so they are not named)");
                }
            }
            Ok(_) => {}
            // Through anyhow for the reason `--whoami` gives above: this
            // message is read after a revocation has already gone through, when
            // the operator is deciding whether the credential is really
            // stopped, and "connection refused" against a TLS failure is the
            // part that answers it.
            Err(e) => println!(
                "\ncould not check whether another Endpoint shares this key: {:#}\n\
                 Look it up with --endpoints before trusting that the key is stopped.",
                anyhow::Error::from(e)
            ),
        }
    }

    if args.endpoints {
        let status = args.endpoint_status.as_deref();
        // **Paged through, because the point is finding a row to act on.**
        // Printing one page and saying more exist leaves the id somebody came
        // for out of reach, with no flag to go further. The enrolment records
        // follow their cursor for the same reason.
        let mut cursor: Option<String> = None;
        let mut shown = 0usize;
        let mut hidden = None;
        let mut truncated = false;
        for _ in 0..100 {
            let page = isekai_p2p::endpoints::list(&identity, token, status, cursor.as_deref())
                .await
                .context("list endpoints")?;
            for endpoint in &page.items {
                print_endpoint(endpoint);
                shown += 1;
            }
            // The count is over the whole filter rather than the page, so the
            // first answer is the one to keep.
            hidden = hidden.or(page.revoked_count);
            match page.next_cursor {
                Some(next) => {
                    cursor = Some(next);
                    truncated = true;
                }
                None => {
                    truncated = false;
                    break;
                }
            }
        }
        if shown == 0 {
            println!("No endpoints.");
        }
        // **Said even when it is zero.** The default filter hides revoked rows,
        // and the server counts them separately so that the hiding is visible
        // rather than silent.
        if let Some(hidden) = hidden {
            println!("\n{hidden} revoked endpoint(s) not shown -- --endpoint-status all");
        }
        // **"No more here" is not "that was everything".** Rows can be
        // registered or revoked while the pages are walked, so a listing that
        // ended is a snapshot rather than a census.
        if truncated {
            println!("Stopped after 100 pages; there are more rows than this shows.");
        }
    }

    if args.enrollment_keys {
        let keys = isekai_p2p::enrollment::list(&identity, token)
            .await
            .context("list enrollment keys")?;
        if keys.is_empty() {
            println!("No enrollment keys issued.");
        }
        for key in &keys {
            let label = key
                .label
                .as_deref()
                .map(|l| format!(", {l}"))
                .unwrap_or_default();
            let slots = match (key.live_endpoints, key.max_live_endpoints) {
                (Some(live), Some(max)) => format!("{live}/{max} slots"),
                (Some(live), None) => format!("{live} live"),
                _ => "slots unknown".to_owned(),
            };
            // Which of these is a bare bearer credential is the question worth
            // answering here, the same as on the server's side -- which is why
            // the reading is [`isekai_p2p::agent::bound_to`] rather than a
            // second copy of it. The subject is not shown: this listing is
            // about which keys are bare, and an enrollment key's subject is a
            // detail `--enrollment-key-enrollments` reports per registration.
            let bound = match isekai_p2p::agent::bound_to(key.binding.as_ref()) {
                isekai_p2p::agent::Bound::Nothing => "UNBOUND".to_owned(),
                isekai_p2p::agent::Bound::Oidc { .. } => "oidc".to_owned(),
                isekai_p2p::agent::Bound::Other(kind) => kind.to_owned(),
            };
            println!(
                "key         : {}  {bound}, {slots}, {}{label}",
                key.key_id,
                key.status.as_deref().unwrap_or("?"),
            );
        }
    }

    if let Some(key_id) = &args.enrollment_key_enrollments {
        let rows = isekai_p2p::enrollment::enrollments(&identity, token, key_id)
            .await
            .with_context(|| format!("list enrollments of {key_id}"))?;
        if rows.is_empty() {
            println!("Nothing has registered with {key_id}.");
        }
        for row in &rows {
            let subject = row
                .binding_subject
                .as_deref()
                .map(|s| format!("  as {s}"))
                .unwrap_or_default();
            // **`enrollment_released` against `enrollment_idle` is the axis
            // worth watching.** The first means the job tidied up after itself;
            // the second means nothing did and the sweep got there, which is a
            // CI problem rather than a capacity one.
            let ended = match (row.status.as_deref(), row.revoke_reason.as_deref()) {
                (_, Some(reason)) => format!("  ended {reason}"),
                (Some(status), None) => format!("  {status}"),
                _ => String::new(),
            };
            println!("registered  : {}{subject}{ended}", row.endpoint_id);
        }
    }
    Ok(())
}

/// The reason these arguments name, refused before anything authenticates.
///
/// **Required, and not defaulted.** §8.7 makes it mandatory, and a default
/// would write somebody else's word into an audit log that gets read during an
/// incident. The vocabulary is closed and half of it is Identity's own —
/// `enrollment_idle` and `enrollment_released` are what the sweep and a job
/// write, and naming one here is refused by the server.
fn revoke_reason(args: &Args) -> anyhow::Result<isekai_p2p::agent::RevokeReason> {
    use isekai_p2p::agent::RevokeReason;
    let Some(reason) = args.reason.as_deref() else {
        anyhow::bail!(
            "--revoke-endpoint needs --reason: device_lost, endpoint_deleted, admin_revoke, \
             security_incident or task_finished. It goes in the audit log, so it is not \
             guessed for you"
        );
    };
    match reason {
        "device_lost" => Ok(RevokeReason::DeviceLost),
        "endpoint_deleted" => Ok(RevokeReason::EndpointDeleted),
        "admin_revoke" => Ok(RevokeReason::AdminRevoke),
        "security_incident" => Ok(RevokeReason::SecurityIncident),
        // **The one that is not an exception.** An agent run writes this for
        // itself; by hand it is for finishing what a run could not
        // (`revoke_or_report` prints this command when its own attempt failed).
        "task_finished" => Ok(RevokeReason::TaskFinished),
        // Named rather than lumped in with a typo: somebody reaching for these
        // has read them in a listing, and the answer is that Identity writes
        // them and a request may not.
        "enrollment_idle" | "enrollment_released" | "enrollment_key_revoked" => anyhow::bail!(
            "`{reason}` is a reason Identity writes for itself -- the idle sweep, a job \
             returning its slot, a key being revoked. A request cannot claim one"
        ),
        other => anyhow::bail!(
            "unknown --reason `{other}`: device_lost, endpoint_deleted, admin_revoke, \
             security_incident or task_finished"
        ),
    }
}

/// Say what the revocation destroyed, when there was anything.
///
/// **Zero is not silence.** "Nothing was torn down" and "the proxy was never
/// told" produce the same zeros, which is why the notification line is printed
/// beside this rather than instead of it.
fn print_effects(effects: Option<&isekai_p2p::agent::RevokeEffects>) {
    let Some(effects) = effects else {
        return;
    };
    // **Every counter, because a missing one reads as nothing happened.** An
    // Endpoint with only a public listener and live tokens would otherwise be
    // reported as "nothing was there to remove" while both were torn down.
    let counted: Vec<String> = [
        ("tokens", effects.revoked_tokens),
        ("peer listeners", effects.deleted_peer_listeners),
        ("public listeners", effects.deleted_public_listeners),
        ("grants", effects.deleted_grants),
        ("capabilities", effects.deleted_capabilities),
        ("connections", effects.closed_connections),
        ("pairing codes", effects.deleted_pairing_codes),
        ("policy leases", effects.revoked_policy_leases),
    ]
    .iter()
    .filter_map(|(label, n)| match n {
        Some(n) if *n > 0 => Some(format!("{n} {label}")),
        _ => None,
    })
    .collect();
    if counted.is_empty() {
        println!("torn down   : nothing was there to remove");
    } else {
        println!("torn down   : {}", counted.join(", "));
    }
    // **Worth saying when it is false.** Repeating a revocation whose
    // notification failed is the documented recovery, and this is what tells
    // the operator whether the repeat did anything or the first one had.
    if effects.newly_revoked == Some(false) {
        println!("note        : it was already revoked; this call changed nothing at Identity");
    }
}

/// Print one Endpoint the way somebody looking for what to stop needs it.
fn print_endpoint(e: &isekai_p2p::agent::EndpointSummary) {
    let name = e.device_name.as_deref().unwrap_or("(no name)");
    let status = e.status.as_deref().unwrap_or("?");
    let mut notes = Vec::new();
    if e.ephemeral {
        notes.push("ephemeral".to_owned());
    }
    if let Some(key) = &e.enrollment_key_id {
        notes.push(format!("from {key}"));
    }
    if let Some(reason) = &e.revoke_reason {
        notes.push(reason.clone());
    }
    // **First, and in capitals.** Revoking a row whose key another live row
    // shares does not stop the key (ISEKAI-identity#16), and somebody reading
    // this list is choosing what to stop.
    if e.duplicate_key {
        notes.insert(0, "SHARES ITS KEY".to_owned());
    }
    let notes = if notes.is_empty() {
        String::new()
    } else {
        format!("  ({})", notes.join(", "))
    };
    println!("endpoint    : {}  {status}  {name}{notes}", e.endpoint_id);
}

/// What to ask for when issuing, refused before anything authenticates.
///
/// **`binding` cannot be omitted**, and this insists on the same thing §8.8.2
/// does: every other knob fails closed, so letting the shortest request be the
/// most dangerous one would be backwards. `--binding-none` is how somebody says
/// they meant it.
fn enrollment_request(args: &Args) -> anyhow::Result<isekai_p2p::agent::NewEnrollmentKey> {
    // **The contradiction is matched first.** Reaching the half-given arms with
    // `--binding-none` also set answers a narrower question than the one the
    // operator got wrong.
    if args.binding_none && (args.binding_oidc.is_some() || args.binding_subject.is_some()) {
        anyhow::bail!("--binding-none and --binding-oidc are two answers; give one");
    }
    let binding = match (&args.binding_oidc, &args.binding_subject, args.binding_none) {
        (Some(issuer), Some(subject), false) => isekai_p2p::agent::Binding::Oidc {
            issuer: issuer.clone(),
            subject: subject.clone(),
        },
        (None, None, true) => isekai_p2p::agent::Binding::None,
        (None, None, false) => anyhow::bail!(
            "--issue-enrollment-key needs a binding: --binding-oidc with --binding-subject, \
             or --binding-none to say the key alone is enough. Omitting it would make the \
             shortest command the most dangerous one"
        ),
        (Some(_), None, _) => anyhow::bail!(
            "--binding-oidc needs --binding-subject: an issuer without a subject would let any \
             workload that issuer knows about register"
        ),
        (None, Some(_), _) => anyhow::bail!(
            "--binding-subject needs --binding-oidc, which says who vouches for that subject"
        ),
        // Unreachable: the contradiction is refused above.
        (_, _, true) => unreachable!("--binding-none with a binding is refused above"),
    };
    let mut request = isekai_p2p::agent::NewEnrollmentKey::new(binding);
    // **Narrow by default, and this is the one place it matters.** The server
    // burns the *ceiling* into the key when `permissions` is omitted, and the
    // ceiling is the deployment's `DEFAULT_PERMISSIONS` — so in a deployment
    // that enabled `peer-provisioning:create` for its portal server, an omitted
    // list would hand every CI Endpoint the power to mint Provisioning Keys of
    // its own. A job needs `peer-connect:initiate` and nothing else.
    request.permissions = Some(if args.permissions.is_empty() {
        vec!["peer-connect:initiate".to_owned()]
    } else {
        args.permissions.clone()
    });
    request.protocols = Some(if args.enrollment_protocols.is_empty() {
        vec![args.protocol.clone()]
    } else {
        args.enrollment_protocols.clone()
    });
    request.ttl = args.enrollment_ttl;
    request.max_live_endpoints = args.max_live_endpoints;
    request.endpoint_idle_ttl = args.endpoint_idle_ttl;
    request.label = args.enrollment_label.clone();
    Ok(request)
}

/// Show a key's binding, including the audience the job has to mint for.
fn print_enrollment_binding(binding: Option<&isekai_p2p::agent::BindingView>) {
    let Some(binding) = binding else {
        println!("bound to    : not reported -- check with --enrollment-keys");
        return;
    };
    // The reading is `bound_to`'s, the same as the server's twin of this
    // function: `"none" | ""` was right here and was *not* there, so the two
    // binaries disagreed about a binding object that arrived without a `type`.
    match isekai_p2p::agent::bound_to(Some(binding)) {
        isekai_p2p::agent::Bound::Oidc { .. } => {
            println!(
                "bound to    : {} / {}",
                binding.issuer.as_deref().unwrap_or("?"),
                binding.subject.as_deref().unwrap_or("?"),
            );
            // **The value the job cannot guess and nobody can set.** Identity
            // takes it from its own configuration, and it is deliberately not
            // the proxy's — a token minted for one is refused by the other.
            match binding.audience.as_deref() {
                Some(audience) => println!("audience    : {audience}  (the job mints for this)"),
                None => println!("audience    : not reported -- ask the Identity operator"),
            }
        }
        isekai_p2p::agent::Bound::Nothing => {
            println!("bound to    : nothing -- the key alone can register Endpoints.");
            println!("              Never do this for a public repository's CI.");
        }
        isekai_p2p::agent::Bound::Other(kind) => println!("bound to    : {kind}"),
    }
}

/// One `--map`, parsed.
///
/// A struct rather than a wider tuple: the fourth thing is an option rather
/// than another coordinate, and `(Protocol, SocketAddr, String, bool)` at four
/// call sites is how a `bool` ends up in the wrong position.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mapped {
    protocol: Protocol,
    local: SocketAddr,
    service: String,
    /// `udp+no-retrans:`. Oversize datagrams on this forward are given up on
    /// at the first detected loss rather than retransmitted.
    no_retrans: bool,
}

/// Parse `port:name` or `udp:port:name` into what to bind and what to ask for.
///
/// The address is assembled rather than formatted and re-parsed, which is what
/// lets `--bind ::1` work: an IPv6 address needs brackets in a `host:port`
/// string and does not have them here.
///
/// **The protocol has to be said and cannot be inferred.** The server looks a
/// name up under a protocol, so a `--map` that guessed wrong would be refused
/// with the same byte as a name that does not exist — a correct catalogue entry
/// reported as "the peer does not offer it". The prefix is optional only because
/// TCP is the common case; it is never ambiguous, since `udp` and `tcp` are not
/// port numbers.
///
/// **Options ride on the protocol word, as `udp+no-retrans:`.** They cannot go
/// on the end: a service name is arbitrary UTF-8, so `5353:dns,no-retrans`
/// would be ambiguous with a service actually called that. The first element is
/// matched against a known set, which leaves no such question.
/// Whether `head` is a protocol word, with its `+options` if it has any.
///
/// **The whole word, not a prefix of it.** An earlier version of the parser
/// accepted anything starting `tcp` or `udp` as the protocol word and then fell
/// back to TCP for what it did not recognise — so `udp6:5353:dns` and
/// `udp-no-retrans:5353:dns`, the two likeliest typos, became silent **TCP**
/// forwards of a service the catalogue offers over UDP. Before the option
/// existed they failed with "`udp6` is not a port", and failing is the
/// behaviour to keep.
fn names_a_protocol(head: &str) -> bool {
    matches!(head.split('+').next(), Some("tcp" | "udp"))
}

fn maps(maps: &[String], bind: std::net::IpAddr) -> anyhow::Result<Vec<Mapped>> {
    maps.iter()
        .map(|m| {
            let (head, rest) = match m.split_once(':') {
                Some((head, rest)) if names_a_protocol(head) => (head, rest),
                _ => ("tcp", m.as_str()),
            };
            let mut words = head.split('+');
            let protocol = match words.next() {
                Some("udp") => Protocol::Udp,
                // `tcp` is the only other thing `names_a_protocol` lets
                // through, and the no-prefix case arrives as the literal.
                _ => Protocol::Tcp,
            };
            let mut no_retrans = false;
            for word in words {
                match word {
                    "no-retrans" => {
                        // **Refused rather than ignored on TCP.** A stream is
                        // reliable by nature and there is nothing here to opt
                        // out of, so accepting the word would promise something
                        // this does not do.
                        anyhow::ensure!(
                            protocol == Protocol::Udp,
                            "`no-retrans` is for UDP forwards, in --map `{m}`",
                        );
                        no_retrans = true;
                    }
                    other => anyhow::bail!("unknown --map option `{other}`, in `{m}`"),
                }
            }
            let (port, service) = rest.split_once(':').with_context(|| {
                format!("--map wants `port:service` or `udp:port:service`, got `{m}`")
            })?;
            let port: u16 = port
                .parse()
                .with_context(|| format!("`{port}` is not a port, in --map `{m}`"))?;
            Ok(Mapped {
                protocol,
                local: SocketAddr::new(bind, port),
                service: service.to_owned(),
                no_retrans,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use isekai_p2p::agent::RevokeReason;

    fn args_with(reason: Option<&str>) -> Args {
        let mut args: Args = argh::FromArgs::from_args(&["portal-client"], &[]).expect("defaults");
        args.revoke_endpoint = Some("ep:abc".to_owned());
        args.reason = reason.map(str::to_owned);
        args
    }

    fn one_map(m: &str) -> anyhow::Result<Mapped> {
        let mut parsed = maps(&[m.to_owned()], "127.0.0.1".parse().unwrap())?;
        Ok(parsed.pop().expect("one"))
    }

    /// The shapes that worked before `no-retrans` existed still mean what they
    /// meant, which is the part a new option is most likely to break.
    #[test]
    fn the_shapes_that_worked_before_still_do() {
        let tcp = one_map("5432:db").expect("tcp by default");
        assert_eq!((tcp.protocol, tcp.no_retrans), (Protocol::Tcp, false));
        assert_eq!(tcp.local.port(), 5432);
        assert_eq!(tcp.service, "db");

        for m in ["tcp:5432:db", "udp:5353:dns"] {
            let parsed = one_map(m).unwrap_or_else(|e| panic!("{m}: {e:#}"));
            assert!(!parsed.no_retrans, "{m} did not ask for it");
        }
        assert_eq!(
            one_map("udp:5353:dns").expect("udp").protocol,
            Protocol::Udp
        );
    }

    /// **The option rides on the protocol word.** On the end it would be
    /// ambiguous with a service called `no-retrans`, since a service name is
    /// arbitrary UTF-8.
    #[test]
    fn no_retrans_is_asked_for_on_the_protocol_word() {
        let parsed = one_map("udp+no-retrans:5353:dns").expect("parse");
        assert_eq!(parsed.protocol, Protocol::Udp);
        assert!(parsed.no_retrans);
        assert_eq!(parsed.service, "dns", "and the service is untouched");
        assert_eq!(parsed.local.port(), 5353);
    }

    /// A service may legitimately be called this, and saying so must not turn
    /// into asking for the option.
    #[test]
    fn a_service_called_no_retrans_is_just_a_service() {
        let parsed = one_map("udp:5353:no-retrans").expect("parse");
        assert_eq!(parsed.service, "no-retrans");
        assert!(!parsed.no_retrans, "it named a service, it did not ask");
    }

    /// **Refused rather than ignored.** A stream is reliable by nature, so
    /// there is nothing on a TCP forward to opt out of, and accepting the word
    /// would promise something that does not happen.
    #[test]
    fn no_retrans_on_a_tcp_forward_is_refused() {
        let err = one_map("tcp+no-retrans:5432:db").expect_err("refused");
        assert!(
            format!("{err:#}").contains("no-retrans` is for UDP"),
            "{err:#}",
        );
    }

    /// **A mistyped protocol word fails rather than becoming TCP.** These two
    /// are the typos the `+options` parser made silent, and the second is the
    /// nastier one: a TCP forward of a UDP service, refused by the peer with
    /// the same byte a missing service gets.
    #[test]
    fn a_mistyped_protocol_word_is_not_quietly_tcp() {
        for m in ["udp6:5353:dns", "udp-no-retrans:5353:dns"] {
            let err = one_map(m).expect_err(m);
            let message = format!("{err:#}");
            assert!(message.contains("is not a port"), "{m}: {message}");
        }
    }

    #[test]
    fn an_unknown_map_option_says_so() {
        let err = one_map("udp+nonsense:5353:dns").expect_err("refused");
        assert!(
            format!("{err:#}").contains("unknown --map option"),
            "{err:#}",
        );
    }

    #[test]
    fn a_reason_is_required() {
        let err = revoke_reason(&args_with(None)).unwrap_err();
        assert!(format!("{err:#}").contains("--reason"));
    }

    /// **Identity's own vocabulary is refused with its own message.** Somebody
    /// reaching for one of these has read it in a listing, and "unknown reason"
    /// would not answer why it cannot be used.
    #[test]
    fn identitys_own_reasons_are_refused_by_name() {
        for reason in [
            "enrollment_idle",
            "enrollment_released",
            "enrollment_key_revoked",
        ] {
            let err = revoke_reason(&args_with(Some(reason))).unwrap_err();
            let message = format!("{err:#}");
            assert!(message.contains("Identity writes for itself"), "{message}");
        }
    }

    #[test]
    fn a_typo_names_what_is_accepted() {
        let err = revoke_reason(&args_with(Some("lost"))).unwrap_err();
        assert!(format!("{err:#}").contains("device_lost"));
    }

    #[test]
    fn the_four_the_caller_may_use_parse() {
        for (text, expected) in [
            ("device_lost", RevokeReason::DeviceLost),
            ("endpoint_deleted", RevokeReason::EndpointDeleted),
            ("admin_revoke", RevokeReason::AdminRevoke),
            ("security_incident", RevokeReason::SecurityIncident),
        ] {
            assert_eq!(revoke_reason(&args_with(Some(text))).unwrap(), expected);
        }
    }

    /// `--pair CODE --peer ID` holds the pairing to the server's ID the same
    /// way a URI's `&ep=` does, and an ID that would be dropped is refused.
    #[test]
    fn pair_with_peer_holds_the_pairing_to_it() {
        let id = format!("ep:{}", "0123456789abcdef".repeat(4));
        let other = format!("ep:{}", "f".repeat(64));
        assert_eq!(pairing_input("K7QM-3XPD", None).unwrap(), "K7QM-3XPD");
        let held = pairing_input("K7QM-3XPD", Some(&id)).unwrap();
        let read = isekai_p2p::agent::PairingInput::parse(&held).unwrap();
        assert_eq!(read.code, "K7QM-3XPD");
        assert_eq!(read.endpoint.as_deref(), Some(id.as_str()));
        // The same ID twice is fine; two different ones are not.
        let uri = isekai_p2p::agent::pairing_uri("K7QM-3XPD", &id);
        assert_eq!(pairing_input(&uri, Some(&id)).unwrap(), uri);
        assert!(pairing_input(&uri, Some(&other)).is_err());
        // Cut short would be dropped from the URI, so it is refused.
        assert!(pairing_input("K7QM-3XPD", Some("ep:0123")).is_err());
    }

    /// `--check-key-logs` runs alone: what it does not use is refused by
    /// name, `--login` included, and what it does use passes.
    #[test]
    fn check_key_logs_refuses_what_it_would_drop() {
        let parse = |rest: &[&str]| -> Args {
            argh::FromArgs::from_args(&["portal-client"], rest).expect("parses")
        };
        assert!(check_key_logs_alone(&parse(&["--check-key-logs"])).is_ok());
        assert!(check_key_logs_alone(&parse(&[
            "--check-key-logs",
            "--identity-url",
            "https://identity.example:9443",
            "--identity-http3",
        ]))
        .is_ok());
        for extra in [
            &["--login"][..],
            &["--endpoint-status", "revoked"],
            &["--reason", "device_lost"],
            &["--note", "n"],
            &["--listener", "pl_x"],
            &["--gateway", "g"],
            &["--task", "t"],
            &["--register"],
            &["--map", "5432:db"],
            &["--on-demand"],
            &["--idle-timeout", "20"],
            &["--key", "k.pem"],
        ] {
            let mut given = vec!["--check-key-logs"];
            given.extend_from_slice(extra);
            let e = check_key_logs_alone(&parse(&given))
                .unwrap_err()
                .to_string();
            assert!(e.contains(extra[0]), "{extra:?}: {e}");
        }
        let e = check_key_logs_alone(&parse(&["--check-key-logs", "--key-log", "status"]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("--key-log"), "{e}");
    }

    /// What cannot connect later, and what would be accepted and do nothing,
    /// is refused on the arguments.
    #[test]
    fn on_demand_needs_a_port_and_a_grant() {
        let ask = |rest: &[&str]| {
            on_demand(&argh::FromArgs::from_args(&["portal-client"], rest).expect("parses"))
        };
        let seconds = |n| Some(std::time::Duration::from_secs(n));
        assert_eq!(ask(&["--map", "5432:db"]).unwrap(), None);
        assert_eq!(
            ask(&["--on-demand", "--map", "5432:db"]).unwrap(),
            seconds(300)
        );
        assert_eq!(
            ask(&["--on-demand", "--idle-timeout", "20", "--map", "5432:db"]).unwrap(),
            seconds(20),
        );
        for refused in [
            &["--on-demand"][..],
            &["--idle-timeout", "20", "--map", "5432:db"],
            &["--on-demand", "--idle-timeout", "0", "--map", "5432:db"],
            &["--on-demand", "--map", "5432:db", "--listener", "pl_x"],
            &["--on-demand", "--map", "5432:db", "--capability", "c"],
            &["--on-demand", "--map", "5432:db", "--enroll"],
            &["--on-demand", "--map", "5432:db", "--agent"],
        ] {
            assert!(ask(refused).is_err(), "{refused:?}");
        }
    }

    /// `--key-log` runs alone too: what signing in to hand the history over
    /// uses passes, an `--agent` run is refused for having no history, and
    /// the rest is refused by name.
    #[test]
    fn key_log_refuses_what_it_would_drop() {
        let parse = |rest: &[&str]| -> Args {
            argh::FromArgs::from_args(&["portal-client"], rest).expect("parses")
        };
        assert!(key_log_alone(&parse(&["--key-log", "status"])).is_ok());
        assert!(key_log_alone(&parse(&[
            "--key-log",
            "send",
            "--key",
            "k.pem",
            "--auth0-tokens",
            "t.json",
            "--enroll",
            "--enrollment-key-file",
            "e.key",
        ]))
        .is_ok());
        let e = key_log_alone(&parse(&["--key-log", "init", "--agent"]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("--agent"), "{e}");
        for extra in [
            &["--login"][..],
            &["--map", "5432:db"],
            &["--pair", "K7QM-3XPD"],
            &["--whoami"],
            &["--relays"],
            &["--register"],
            &["--endpoints"],
            &["--key-alg", "ml-dsa-65"],
        ] {
            let mut given = vec!["--key-log", "status"];
            given.extend_from_slice(extra);
            let e = key_log_alone(&parse(&given)).unwrap_err().to_string();
            assert!(e.contains(extra[0]), "{extra:?}: {e}");
        }
    }
}
