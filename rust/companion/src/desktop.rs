use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{ensure, Context as _};
use argh::FromArgs;
use companion::addresses::{self, Addresses};
use companion::names;
use companion_core::portal::Portals;
use companion_core::{Hosts, Settings};
use companion_helper::{routes, ASKED_AT};
use isekai_p2p::agent::{is_full_endpoint_id, set_excluded_local_prefixes, ExcludedPrefixes};
use isekai_p2p::{Credential, P2pConfig};
use portal_core::demand::server::ServerDialer;
use portal_core::demand::OnDemand;
use portal_core::session::Routing;
use tokio_util::sync::CancellationToken;

/// Reach portal servers' services at addresses and names of their own.
///
/// Opens a tunnel for the hosts in the configuration, and connects to a server
/// when something first uses one of its services.
#[derive(FromArgs)]
#[argh(
    example = "\
isekai-companion --example-config > companion.toml

isekai-companion --key portal-client.pem",
    note = "\
Sign in and pair with each server first, with portal-client: --login, then
--pair. This uses the same key and the same sign-in, and never makes a key.

The tunnel is opened by a helper that the administrator installs, and that has
to allow it: see https://github.com/seera-networks/ISEKAI-link/blob/main/docs/companion.md"
)]
struct Args {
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
    /// `show` prints what would be sent. Off unless turned on, and a choice
    /// apart from portal-client's; exits after
    #[argh(option, from_str_fn(isekai_stats_report::cli::share))]
    share_stats: Option<isekai_stats_report::cli::Share>,
    /// the hosts, and which services they have. Default companion.toml
    #[argh(option, default = "PathBuf::from(\"companion.toml\")")]
    config: PathBuf,
    /// print a starter for --config and exit
    #[argh(switch)]
    example_config: bool,
    /// this Endpoint's signing key: portal-client's, which is where the default
    /// portal-client.pem comes from
    #[argh(option, default = "PathBuf::from(\"portal-client.pem\")")]
    key: PathBuf,
    /// where the saved sign-in lives. Defaults to the key's name with
    /// `-auth0.json` in place of its extension, as portal-client leaves it
    #[argh(option)]
    auth0_tokens: Option<PathBuf>,
    /// identity API base URL (HTTPS)
    #[argh(
        option,
        default = "String::from(\"https://identity.isekai.tools:9443\")"
    )]
    identity_url: String,
    /// reach the Identity API over HTTP/3 instead of HTTP/1.1 + HTTP/2
    #[argh(switch)]
    identity_http3: bool,
    /// proxy base URL
    #[argh(option, default = "String::from(\"https://link.isekai.tools:6443\")")]
    proxy_url: String,
    /// how many seconds a connection is kept with nothing using it. Default 300
    #[argh(option)]
    idle_timeout: Option<u64>,
    /// stay on the relay: offer no direct-path candidate
    #[argh(switch)]
    relay_only: bool,
    /// an address and prefix this host must not open its own connections from,
    /// as `172.17.0.0/16`. Repeatable, and added to the `[network]` section of
    /// --config. The tunnel's own addresses always are
    #[argh(option)]
    exclude_local: Vec<String>,
    /// where to ask for the tunnel. Default: where the helper is installed to
    /// listen
    #[argh(option, default = "PathBuf::from(ASKED_AT)")]
    helper: PathBuf,
}

/// The name this program's agreement to the privacy policy is recorded under,
/// and its usage totals and the choice to share them.
const APP: &str = "isekai-companion";

/// What a run exits with that has not been told of an agreement. **Of its own**,
/// for whatever started it not to do so again: on Linux,
/// `isekai-companion.service`.
const NOT_AGREED: i32 = 78;

/// And the one its usage reports carry. **portal-client's for now**: the
/// server takes only names it knows, and this does what that does. Whether
/// there are any reports is this program's own choice, under [`APP`].
const REPORTS_AS: &str = "portal-client";

/// Whose key history it is, and who says what about it.
const PROGRAM: portal_core::key_log::Program = portal_core::key_log::Program {
    name: "portal-client",
    next_start: "run of portal-client or isekai-companion that connects",
};

const EXAMPLE: &str = r#"# The hosts ISEKAI Companion makes, and the services they have.
#
# Each host has an address of its own, which it keeps, and a name:
#
#   [host.home]                   is home.isekai.internal
#   [host."wiki.corp.example"]    is that name itself, so that https works. The
#                                 administrator has to allow it, in the
#                                 helper's configuration
#
# `server` is the Endpoint ID of a portal server this device is paired with, and
# `ports` says which port of the host is which of its services. Any other port is
# refused, without asking the server.

# [host.home]
# server = "ep:..."
# ports = { "tcp/80" = "web", "tcp/22" = "ssh", "udp/53" = "dns" }

# Which of this machine's own addresses must not carry the connections, as in
# portal-client's configuration. At most 15: the tunnel's own are one more.
[network]
exclude_local = []
"#;

pub async fn main() -> anyhow::Result<()> {
    isekai_link_utils::version_if_asked!();
    // `SSLKEYLOGFILE` is acted on here, by the app, and not by the libraries.
    isekai_link_utils::allow_sslkeylogfile();
    // What a person is to copy goes to stdout, so this does not.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
                .from_env_lossy(),
        )
        .init();
    let args: Args = argh::from_env();
    // **Every way out is `leave`**, which does not close msquic's registration:
    // that waits for what may never come (`portal_core::shutdown`).
    // These only read and write this program's own files, open nothing, and
    // exit.
    let sender = isekai_stats_report::send::Sender::new(REPORTS_AS, env!("CARGO_PKG_VERSION"));
    if let Some(code) =
        isekai_stats_report::cli::commands_as(APP, &sender, args.share_stats, args.reset_stats)
    {
        portal_core::shutdown::leave(code).await
    }
    if args.example_config {
        print!("{EXAMPLE}");
        portal_core::shutdown::leave(0).await
    }
    // Before anything that collects what the policy is about.
    match portal_core::consent::gate(APP, args.accept_privacy_policy, args.show_privacy_policy) {
        Ok(portal_core::consent::Decision::Proceed) => {}
        Ok(portal_core::consent::Decision::Printed) => portal_core::shutdown::leave(0).await,
        Err(e) => {
            eprintln!("Error: {e:#}");
            portal_core::shutdown::leave(NOT_AGREED).await
        }
    }
    let usage = isekai_stats_report::Session::start_as(APP, sender, false);
    let stats = args.stats;
    let proxy_url = args.proxy_url.clone();
    usage.spawn(move || isekai_p2p_core::transport::MasqueH3Transport::connect(&proxy_url));
    let code = match run(args).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("Error: {e:#}");
            1
        }
    };
    usage
        .finish(isekai_stats_report::session::WAIT_AT_EXIT)
        .await;
    if stats {
        isekai_stats_report::cli::print_stats(APP, &usage);
    }
    portal_core::shutdown::leave(code).await
}

async fn run(args: Args) -> anyhow::Result<()> {
    let idle = args.idle_timeout.map(Duration::from_secs);
    ensure!(
        idle != Some(Duration::ZERO),
        "--idle-timeout is in seconds, and at least 1"
    );
    let kept_at = addresses::path()?;
    let hosts = hosts(&args.config, &kept_at)?;

    // **Before anything is dialed.** The tunnel's address is one of this
    // machine's from here on, and no way to anywhere.
    let mut excluded = args.exclude_local.clone();
    excluded.push(format!("{}/24", hosts.tunnel()));
    let network = portal_core::network::load_section(&args.config)?;
    let excluded = ExcludedPrefixes::union(&excluded, &network.exclude_local)
        .context("the addresses not to connect from, one of which is the tunnel's own")?;
    set_excluded_local_prefixes(excluded)?;

    // **Not made here if it is missing**: a new key is a new device, which is
    // paired with nobody.
    let key = isekai_p2p::load_endpoint(&args.key).with_context(|| {
        format!(
            "there has to be a key at {}. Sign in and pair with `portal-client` first, and name \
             its key with --key",
            args.key.display()
        )
    })?;

    // The tunnel before the sign-in: what is wrong with it is this machine's
    // to say, and at once.
    let settings = Settings::DESKTOP;
    let (device, without_names) = companion::open(&args.helper, &hosts, &settings).await?;
    save(&hosts, &kept_at);

    let cfg = config(&args, key).await?;
    // A rotation under way goes on before anything uses the key.
    let cfg = isekai_p2p::key_continuity::carry_rotation_on(cfg, &args.key, None).await;

    // Which servers have been pinned, and how far their keys have moved.
    let peers = portal_core::session::peer_store()
        .inspect_err(|e| tracing::warn!("{e:#}; no record of pinned servers is kept"))
        .ok();

    let shutdown = CancellationToken::new();
    let servers: Vec<_> = hosts
        .servers()
        .map(|server| {
            let dialer = ServerDialer::new(
                cfg.clone(),
                Some(server.to_string()),
                match args.relay_only {
                    true => Routing::RelayOnly,
                    false => Routing::PreferDirect,
                },
                peers.clone(),
                shutdown.clone(),
            );
            // By the names it is known by here, as an Endpoint ID says little.
            let known_as = hosts.of_server(server).collect::<Vec<_>>().join(", ");
            let connection = tracing::info_span!("server", hosts = %known_as).in_scope(|| {
                OnDemand::start(
                    dialer,
                    idle.unwrap_or(portal_core::demand::IDLE),
                    shutdown.clone(),
                )
            });
            (server.clone(), connection)
        })
        .collect();
    let portals = Portals::new(servers.clone(), settings.tcp_buffer);

    print_hosts(&hosts);
    let names = names::of(&hosts);
    // Not the end of this: the other VPN may be turned off, and then it is.
    let way = companion::check_way(&hosts);
    let mut tunnel = tokio::spawn(companion_core::run(
        device,
        hosts,
        portals,
        settings,
        shutdown.clone(),
    ));
    println!("ready");

    // What `portal-client` does beside a run, for the same Endpoint: hand its
    // own key history to whoever lacks it, and check the servers' once a day.
    tokio::spawn(portal_core::key_log::keep_key_history(
        PROGRAM,
        cfg.clone(),
        args.key.clone(),
    ));
    let mut beside = tokio::task::JoinSet::new();
    match way {
        Ok(()) => drop(beside.spawn(tell_of_names(names, without_names))),
        Err(e) => tracing::warn!("{e:#}"),
    }
    if let Some(peers) = peers {
        beside.spawn(isekai_p2p::cross_check::keep_checking(
            isekai_p2p::enrollment::Identity::new(cfg.identity_url.clone(), cfg.identity_http3),
            peers,
        ));
    }

    let ended = tokio::select! {
        ended = &mut tunnel => Some(ended),
        _ = tokio::signal::ctrl_c() => None,
        _ = terminated() => None,
    };
    if ended.is_none() {
        portal_core::shutdown::hard_exit_on_second_signal();
    }
    beside.shutdown().await;
    // The applications are told, then the servers.
    shutdown.cancel();
    let ended = match ended {
        Some(ended) => ended,
        None => tunnel.await,
    };
    for (_, server) in &servers {
        server.stopped().await;
    }
    ended?.context("the tunnel is gone")
}

/// The table, at the addresses kept for it in `kept_at`, and clear of whatever
/// else this machine has routes to.
fn hosts(config: &Path, kept_at: &Path) -> anyhow::Result<Hosts> {
    let text = std::fs::read_to_string(config).with_context(|| {
        format!(
            "read the hosts from {} (--example-config prints a starter)",
            config.display()
        )
    })?;
    let mut kept = Addresses::load(kept_at)?;
    let table = routes::table().context("read this machine's routes")?;
    let before = kept.net;
    if let Some(by) = kept.make_way(&table)? {
        tracing::warn!(
            "{before}/24 is in use on this machine, by {by}. The hosts move to {}/24: their \
             addresses have changed",
            kept.net
        );
    }
    let hosts = Hosts::parse(&text, kept.net, &kept.hosts)
        .with_context(|| format!("in {}", config.display()))?;
    ensure!(
        hosts.names().next().is_some(),
        "{} has no [host.…] in it, so there is nothing to reach",
        config.display()
    );
    for server in hosts.servers() {
        ensure!(
            is_full_endpoint_id(server),
            "`{server}` is not a whole Endpoint ID, which `portal-server` prints when it starts"
        );
    }
    Ok(hosts)
}

/// Keep the addresses `hosts` has. Once the tunnel is open, so that they are
/// the ones in use.
fn save(hosts: &Hosts, path: &Path) {
    let now = Addresses {
        net: hosts.network(),
        hosts: hosts.assigned().clone(),
    };
    // Not worth a write each time, which could go wrong each time.
    if Addresses::load(path).is_ok_and(|kept| kept == now) && path.exists() {
        return;
    }
    if let Err(e) = now.save(path) {
        tracing::warn!("the hosts may have other addresses the next time: {e:#}");
    }
}

async fn config(
    args: &Args,
    key: isekai_p2p::agent::EndpointIdentity,
) -> anyhow::Result<P2pConfig> {
    let tokens = args
        .auth0_tokens
        .clone()
        .unwrap_or_else(|| portal_core::login::tokens_beside(&args.key));
    ensure!(
        tokens.exists(),
        "there is no sign-in at {}. Sign in with `portal-client --login`",
        tokens.display()
    );
    let auth = portal_core::login::authenticate(&tokens, None).await?;
    Ok(P2pConfig {
        narrowing: Default::default(),
        identity_url: args.identity_url.clone(),
        identity_http3: args.identity_http3,
        proxy_url: args.proxy_url.clone(),
        // Registered when it was paired.
        credential: Credential::auth0(auth.token, auth.source, false),
        protocol: portal_core::PORTAL_ALPN.to_owned(),
        device_name: None,
        token_ttl: None,
        endpoint: key,
    })
}

fn print_hosts(hosts: &Hosts) {
    for (name, address) in hosts.names() {
        println!("{address} {name}");
        for (protocol, port, target) in hosts.services(address) {
            println!("    {protocol}/{port} {}", target.service);
        }
    }
}

/// Say which hosts can be reached by address only, and what to do about it.
async fn tell_of_names(names: names::Names, without: Option<String>) {
    // Looked up whatever the helper said: they may be in the hosts file by now.
    let missing = names::not_found(names).await;
    if missing.is_empty() {
        return;
    }
    tracing::warn!(
        "this machine does not find these hosts by name{}. Their addresses work, and so do the \
         names once these lines are in {}:\n{}",
        without.map_or(String::new(), |why| format!(" ({why})")),
        names::HOSTS_FILE,
        names::for_etc_hosts(&missing)
    );
}

/// Told to stop in the way services are.
#[cfg(unix)]
async fn terminated() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut signal) => {
            signal.recv().await;
        }
        // It ends the process at once then, as it would any other.
        Err(e) => {
            tracing::warn!("could not listen for SIGTERM: {e}");
            std::future::pending().await
        }
    }
}

/// The console window closed, or the user signing out. Windows ends the process
/// a few seconds later, which is long enough to tell the servers.
#[cfg(windows)]
async fn terminated() {
    use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_logoff, ctrl_shutdown};
    let listening = (|| {
        Ok((
            ctrl_break()?,
            ctrl_close()?,
            ctrl_logoff()?,
            ctrl_shutdown()?,
        ))
    })();
    match listening {
        Ok((mut ctrl_break, mut close, mut logoff, mut shutdown)) => tokio::select! {
            _ = ctrl_break.recv() => {}
            _ = close.recv() => {}
            _ = logoff.recv() => {}
            _ = shutdown.recv() => {}
        },
        Err::<_, std::io::Error>(e) => {
            tracing::warn!("could not listen for the console being closed: {e}");
            std::future::pending().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Endpoint ID of nobody's.
    pub fn server() -> String {
        let key = portal_core::endpoint_key::generate(None).unwrap();
        key.endpoint_id().to_owned()
    }

    #[test]
    fn the_example_is_one_that_loads() {
        let network = portal_core::network::section_of(EXAMPLE).unwrap();
        assert!(network.exclude_local.is_empty());
        // The host in it as well, once it is not a comment.
        let filled = EXAMPLE
            .replace("# [host.home]", "[host.home]")
            .replace("# server", "server")
            .replace("# ports", "ports");
        let hosts = Hosts::parse(&filled, [198, 19, 83, 0].into(), &Default::default()).unwrap();
        let (name, address) = hosts.names().next().unwrap();
        assert_eq!(name, "home.isekai.internal");
        assert_eq!(hosts.services(address).len(), 3);
    }

    #[test]
    fn a_configuration_with_nothing_to_reach_is_said_to_be_one() {
        let dir = tempfile::tempdir().unwrap();
        let (config, kept_at) = (dir.path().join("companion.toml"), dir.path().join("a.json"));
        let read = |text: &str| {
            std::fs::write(&config, text).unwrap();
            let hosts = hosts(&config, &kept_at);
            hosts.map(|_| ()).map_err(|e| format!("{e:#}"))
        };
        assert!(read(EXAMPLE).unwrap_err().contains("nothing to reach"));
        let host = |server: &str| format!("[host.a]\nserver = \"{server}\"\nports = {{}}");
        assert!(read(&host("ep:short")).unwrap_err().contains("not a whole"));
        assert_eq!(read(&host(&server())), Ok(()));
        std::fs::remove_file(&config).unwrap();
        let missing = hosts(&config, &kept_at).err().unwrap();
        assert!(format!("{missing:#}").contains("--example-config"));
    }

    #[test]
    fn addresses_are_kept_and_written_only_when_they_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("addresses.json");
        let hosts = |names: &[&str]| {
            let host = |name: &&str| format!("[host.{name}]\nserver = \"ep:a\"\nports = {{}}\n");
            let text: String = names.iter().map(host).collect();
            let kept = Addresses::load(&path).unwrap();
            Hosts::parse(&text, kept.net, &kept.hosts).unwrap()
        };
        save(&hosts(&["b"]), &path);
        let written = std::fs::metadata(&path).unwrap().modified().unwrap();
        save(&hosts(&["b"]), &path);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            written
        );
        save(&hosts(&["a", "b"]), &path);
        let kept = Addresses::load(&path).unwrap().hosts;
        assert_eq!(kept["b.isekai.internal"], 10);
        assert_eq!(kept["a.isekai.internal"], 11);
    }
}

/// With a helper that is a test, which only Linux has the parts for.
#[cfg(all(test, target_os = "linux"))]
mod tests_of_a_run {
    use std::io::{BufRead as _, BufReader};
    use std::net::Ipv4Addr;
    use std::os::unix::net::{UnixDatagram, UnixListener};

    use super::*;

    /// A UDP packet to `to`, from the tunnel's address.
    fn udp(to: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
        let len = 28 + payload.len() as u16;
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 198, 19, 83, 1];
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet.extend(to.octets());
        let sum: u32 = packet
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
            .sum();
        let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend(5000_u16.to_be_bytes());
        packet.extend(port.to_be_bytes());
        packet.extend((len - 20).to_be_bytes());
        // No checksum, which IPv4 allows.
        packet.extend([0, 0]);
        packet.extend(payload);
        packet
    }

    /// From the arguments to a tunnel that is served, with a helper that is
    /// this test and a control plane that is not there. **Nothing here reaches
    /// a real one**: every address is this machine's.
    #[tokio::test]
    async fn a_run_serves_the_tunnel_it_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
        // Not what the person running this keeps. The only test here to look.
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        portal_core::endpoint_key::load_or_generate(Path::new(&at("key.pem")), None).unwrap();
        let signed_in =
            r#"{"access_token":"none","refresh_token":null,"expires_at_unix":9999999999}"#;
        std::fs::write(at("key-auth0.json"), signed_in).unwrap();
        let config = format!(
            "[host.home]\nserver = \"{}\"\nports = {{ \"udp/7\" = \"echo\" }}",
            tests::server()
        );
        std::fs::write(at("companion.toml"), config).unwrap();

        let (app, tunnel) = UnixDatagram::pair().unwrap();
        tunnel.set_nonblocking(true).unwrap();
        let listener = UnixListener::bind(at("helper.sock")).unwrap();
        let helper = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut asked = String::new();
            BufReader::new(&stream).read_line(&mut asked).unwrap();
            companion_helper::socket::give(&stream, "isekai0", &tunnel).unwrap();
            asked
        });

        let (key, tokens) = (at("key.pem"), at("key-auth0.json"));
        let (config, socket) = (at("companion.toml"), at("helper.sock"));
        let nowhere = "https://127.0.0.1:1";
        let args = [
            ["--config", &config],
            ["--key", &key],
            ["--auth0-tokens", &tokens],
            ["--helper", &socket],
            ["--identity-url", nowhere],
            ["--proxy-url", nowhere],
        ];
        let args = Args::from_args(&["isekai-companion"], &args.concat()).unwrap();

        let app = tokio::net::UnixDatagram::from_std({
            app.set_nonblocking(true).unwrap();
            app
        })
        .unwrap();
        let using = async {
            let mut answer = [0; 1500];
            // Its name, answered here.
            let mut question = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            question.extend(b"\x04home\x06isekai\x08internal\0\0\x01\0\x01");
            let names = Ipv4Addr::new(198, 19, 83, 53);
            app.send(&udp(names, 53, &question)).await.unwrap();
            let len = app.recv(&mut answer).await.unwrap();
            assert_eq!(answer[len - 4..len], [198, 19, 83, 10]);
            // Its service, refused: port unreachable, once the dial has failed.
            let home = Ipv4Addr::new(198, 19, 83, 10);
            app.send(&udp(home, 7, b"hello")).await.unwrap();
            app.recv(&mut answer).await.unwrap();
            assert_eq!(answer[20..22], [3, 3]);
        };
        let using = tokio::time::timeout(Duration::from_secs(60), using);
        tokio::select! {
            ended = run(args) => panic!("{ended:?}"),
            used = using => used.expect("in time"),
        }
        let asked = helper.join().unwrap();
        assert!(asked.contains(r#""names":["isekai.internal"]"#), "{asked}");
        let kept = Addresses::load(&addresses::path().unwrap()).unwrap();
        assert_eq!(kept.hosts["home.isekai.internal"], 10);
    }
}
