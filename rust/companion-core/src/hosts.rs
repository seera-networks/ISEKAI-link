//! Which address and port stands for which service of which server.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::{ensure, Context as _};
use portal_core::frame::MAX_NAME;
use portal_core::server::Protocol;
use serde::Deserialize;

/// What a name without a dot in it is put under.
pub const DOMAIN: &str = "isekai.internal";

/// The last parts of the addresses that are not a host's: the tunnel's own, the
/// name server's, and smoltcp's, which nothing is ever sent to.
const TUNNEL: u8 = 1;
const NAMES: u8 = 53;
const INNER: u8 = 254;
/// Where hosts start, which leaves the low ones for whatever comes later.
const FIRST: u8 = 10;

/// The service a connection is for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    /// The server, by its Endpoint ID.
    pub server: Arc<str>,
    pub service: Arc<str>,
}

/// The last part of each host's address, by name.
///
/// **To be kept, and given back to [`Hosts::parse`]**: people write addresses
/// down.
pub type Assigned = BTreeMap<String, u8>;

struct Host {
    server: Arc<str>,
    ports: HashMap<(Protocol, u16), Target>,
}

/// What is known of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Name {
    Host(Ipv4Addr),
    /// It is no host, and a host's name ends in it.
    Above,
    Unknown,
}

/// The table, on one /24.
pub struct Hosts {
    /// Its first address, the one that ends in zero.
    net: Ipv4Addr,
    by_name: BTreeMap<String, u8>,
    by_address: HashMap<u8, Host>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    host: BTreeMap<String, Entry>,
    /// For [`portal_core::network::section_of`], and so not a mistake here.
    #[serde(default, rename = "network")]
    _network: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    server: String,
    ports: BTreeMap<String, String>,
}

impl Hosts {
    /// Read the table from its file.
    ///
    /// ```toml
    /// [host.home]                       # home.isekai.internal
    /// server = "ep:…"
    /// ports  = { "tcp/13305" = "lemonade", "udp/53" = "dns" }
    ///
    /// [host."wiki.corp.example"]        # that name itself
    /// server = "ep:…"
    /// ports  = { "tcp/443" = "wiki" }
    /// ```
    ///
    /// A `[network]` section may be there too, and is for others to read.
    ///
    /// `net` is any address of the /24 to use. A host in `assigned` keeps its
    /// address, and a new one gets one that was never given to another: see
    /// [`assigned`](Self::assigned).
    pub fn parse(text: &str, net: Ipv4Addr, assigned: &Assigned) -> anyhow::Result<Self> {
        let file: File = toml::from_str(text).context("the hosts are not valid TOML")?;
        let [a, b, c, _] = net.octets();
        let mut hosts = Self {
            net: Ipv4Addr::new(a, b, c, 0),
            by_name: BTreeMap::new(),
            by_address: HashMap::new(),
        };
        // Two spellings of one name are one name.
        let mut entries = BTreeMap::new();
        for (written, entry) in file.host {
            let name = full_name(&written).with_context(|| format!("host `{written}`"))?;
            let ports = ports(&entry).with_context(|| format!("host `{written}`"))?;
            let server = Arc::from(entry.server);
            ensure!(
                entries
                    .insert(name.clone(), Host { server, ports })
                    .is_none(),
                "`{name}` is there twice"
            );
        }

        // **Those that have an address first**, or a new host could take one.
        // A host that has gone keeps its own too, for when it comes back.
        let usable = |last: &u8| (FIRST..INNER).contains(last) && *last != NAMES;
        for (name, &last) in assigned {
            let free = !hosts.by_name.values().any(|&taken| taken == last);
            if usable(&last) && free {
                hosts.by_name.insert(name.clone(), last);
            }
        }
        // **All of those before any that is new**, so that what is held by no
        // host here is known to be free.
        let (known, new): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .partition(|(name, _)| hosts.by_name.contains_key(name));
        for (name, host) in known.into_iter().chain(new) {
            let last = match hosts.by_name.get(&name) {
                Some(&last) => last,
                None => {
                    let taken: Vec<u8> = hosts.by_name.values().copied().collect();
                    let last = (FIRST..INNER)
                        .find(|last| usable(last) && !taken.contains(last))
                        // Rather than refuse, take back what a host that has
                        // gone was holding.
                        .or_else(|| hosts.reclaim())
                        .context("there are more hosts than addresses for them")?;
                    hosts.by_name.insert(name, last);
                    last
                }
            };
            hosts.by_address.insert(last, host);
        }
        Ok(hosts)
    }

    /// Take an address from a name that is no longer configured.
    fn reclaim(&mut self) -> Option<u8> {
        let gone = self
            .by_name
            .iter()
            .find(|(_, last)| !self.by_address.contains_key(last))
            .map(|(name, _)| name.clone())?;
        self.by_name.remove(&gone)
    }

    /// Every address given out, to be kept for next time.
    pub fn assigned(&self) -> &Assigned {
        &self.by_name
    }

    /// The /24, by its first address.
    pub fn network(&self) -> Ipv4Addr {
        self.net
    }

    /// The address the tunnel itself has, and so the source of every packet
    /// that is an application's.
    pub fn tunnel(&self) -> Ipv4Addr {
        self.address(TUNNEL)
    }

    /// The address names are asked for at.
    pub fn name_server(&self) -> Ipv4Addr {
        self.address(NAMES)
    }

    pub(crate) fn inner(&self) -> Ipv4Addr {
        self.address(INNER)
    }

    fn address(&self, last: u8) -> Ipv4Addr {
        let [a, b, c, _] = self.net.octets();
        Ipv4Addr::new(a, b, c, last)
    }

    /// Whether `address` is one of the /24 that a packet can be for.
    pub(crate) fn contains(&self, address: Ipv4Addr) -> bool {
        address.octets()[..3] == self.net.octets()[..3] && !matches!(address.octets()[3], 0 | 255)
    }

    fn host(&self, address: Ipv4Addr) -> Option<&Host> {
        self.contains(address)
            .then(|| self.by_address.get(&address.octets()[3]))?
    }

    /// The host names that are configured.
    pub fn names(&self) -> impl Iterator<Item = (&str, Ipv4Addr)> {
        self.by_name
            .iter()
            .filter(|(_, last)| self.by_address.contains_key(last))
            .map(|(name, &last)| (name.as_str(), self.address(last)))
    }

    /// The services at `address`, in the order of their ports.
    pub fn services(&self, address: Ipv4Addr) -> Vec<(Protocol, u16, &Target)> {
        let ports = self.host(address).map(|host| &host.ports);
        let mut services: Vec<_> = ports
            .into_iter()
            .flatten()
            .map(|(&(protocol, port), target)| (protocol, port, target))
            .collect();
        services.sort_by_key(|&(protocol, port, _)| (protocol == Protocol::Udp, port));
        services
    }

    /// What a name is, which is in lower case.
    pub(crate) fn look_up(&self, name: &str) -> Name {
        let mut found = Name::Unknown;
        for (host, address) in self.names() {
            match host.strip_suffix(name) {
                Some("") => return Name::Host(address),
                Some(above) if above.ends_with('.') => found = Name::Above,
                _ => {}
            }
        }
        found
    }

    /// The server behind an address.
    pub(crate) fn server(&self, address: Ipv4Addr) -> Option<&Arc<str>> {
        self.host(address).map(|host| &host.server)
    }

    /// The service behind an address and a port.
    pub(crate) fn target(
        &self,
        protocol: Protocol,
        address: Ipv4Addr,
        port: u16,
    ) -> Option<&Target> {
        self.host(address)?.ports.get(&(protocol, port))
    }

    /// The names of the hosts whose services `server` has.
    pub fn of_server<'a>(&'a self, server: &'a str) -> impl Iterator<Item = &'a str> {
        self.names()
            .filter(move |&(_, address)| self.server(address).is_some_and(|it| **it == *server))
            .map(|(name, _)| name)
    }

    /// Every server a host names, once.
    pub fn servers(&self) -> impl Iterator<Item = &Arc<str>> {
        let servers: std::collections::BTreeSet<_> =
            self.by_address.values().map(|host| &host.server).collect();
        servers.into_iter()
    }
}

/// The name as it is asked for: in lower case, and under [`DOMAIN`] when it has
/// no dot.
fn full_name(written: &str) -> anyhow::Result<String> {
    let name = written.to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    ensure!(
        name.split('.').all(label),
        "not a host name: letters, digits and `-`, in parts of at most 63 with a dot between"
    );
    // An address is not looked up, so a name that reads as one never would be.
    ensure!(
        !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit())),
        "a host name does not end in a number"
    );
    let name = match name.contains('.') {
        true => name.to_owned(),
        false => format!("{name}.{DOMAIN}"),
    };
    ensure!(name.len() <= 253, "longer than a host name can be");
    Ok(name)
}

fn ports(entry: &Entry) -> anyhow::Result<HashMap<(Protocol, u16), Target>> {
    ensure!(
        entry.server.starts_with("ep:"),
        "`server` is the server's Endpoint ID, which starts with `ep:`, not `{}`",
        entry.server,
    );
    let server: Arc<str> = Arc::from(entry.server.as_str());
    let mut ports = HashMap::new();
    for (written, service) in &entry.ports {
        let (protocol, port) = written
            .split_once('/')
            .and_then(|(protocol, port)| {
                let protocol = match protocol {
                    "tcp" => Protocol::Tcp,
                    "udp" => Protocol::Udp,
                    _ => return None,
                };
                let port = port.parse().ok().filter(|&port| port != 0)?;
                Some((protocol, port))
            })
            .with_context(|| format!("`{written}` is not `tcp/<port>` or `udp/<port>`"))?;
        ensure!(
            (1..=MAX_NAME).contains(&service.len()),
            "the service for `{written}` must be 1 to {MAX_NAME} bytes long"
        );
        let target = Target {
            server: Arc::clone(&server),
            service: Arc::from(service.as_str()),
        };
        // `tcp/080` is `tcp/80` again.
        ensure!(
            ports.insert((protocol, port), target).is_none(),
            "port {port} is there twice"
        );
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 0);
    const TWO: &str = r#"
        [host.home]
        server = "ep:home"
        ports = { "tcp/13305" = "lemonade", "udp/53" = "dns" }

        [host."Wiki.Corp.Example"]
        server = "ep:corp"
        ports = { "tcp/443" = "wiki" }
    "#;

    fn parse(text: &str) -> anyhow::Result<Hosts> {
        Hosts::parse(text, NET, &Assigned::new())
    }

    impl Hosts {
        fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
            match self.look_up(name) {
                Name::Host(address) => Some(address),
                _ => None,
            }
        }
    }

    fn at(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(198, 19, 83, last)
    }

    #[test]
    fn a_port_leads_to_its_service_and_no_other_does() {
        let hosts = parse(TWO).unwrap();
        let home = hosts.address_of("home.isekai.internal").unwrap();
        let wiki = hosts.address_of("wiki.corp.example").unwrap();
        assert_eq!((home, wiki), (at(10), at(11)));

        let target = hosts.target(Protocol::Tcp, home, 13305).unwrap();
        assert_eq!((&*target.server, &*target.service), ("ep:home", "lemonade"));
        assert!(hosts.target(Protocol::Udp, home, 13305).is_none());
        assert!(hosts.target(Protocol::Tcp, home, 443).is_none());
        assert!(hosts.target(Protocol::Tcp, at(12), 443).is_none());
        // The same last part on another network.
        let elsewhere = Ipv4Addr::new(10, 0, 0, 10);
        assert!(hosts.target(Protocol::Tcp, elsewhere, 13305).is_none());
        assert_eq!(hosts.look_up("home"), Name::Unknown);
        for above in ["isekai.internal", "internal", "corp.example"] {
            assert_eq!(hosts.look_up(above), Name::Above, "{above}");
        }
        for other in ["kai.internal", "a.home.isekai.internal", ""] {
            assert_eq!(hosts.look_up(other), Name::Unknown, "{other}");
        }
        assert_eq!(hosts.servers().count(), 2);
    }

    #[test]
    fn an_address_is_kept_whatever_comes_and_goes() {
        let first = parse(TWO).unwrap();
        let wiki = "[host.\"wiki.corp.example\"]\nserver = \"ep:c\"\nports = {}\n";
        let new = "[host.another]\nserver = \"ep:n\"\nports = {}\n";
        // `home` has gone, and `another` sorts before `wiki`.
        let second = Hosts::parse(&format!("{new}{wiki}"), NET, first.assigned()).unwrap();
        assert_eq!(second.address_of("wiki.corp.example"), Some(at(11)));
        assert_eq!(second.address_of("another.isekai.internal"), Some(at(12)));
        assert_eq!(second.address_of("home.isekai.internal"), None);
        assert_eq!(second.names().count(), 2);
        // And back.
        let third = Hosts::parse(TWO, NET, second.assigned()).unwrap();
        assert_eq!(third.address_of("home.isekai.internal"), Some(at(10)));
    }

    #[test]
    fn a_kept_address_that_cannot_be_is_given_anew() {
        let kept = Assigned::from([
            ("home.isekai.internal".to_owned(), NAMES),
            ("wiki.corp.example".to_owned(), 0),
        ]);
        let hosts = Hosts::parse(TWO, NET, &kept).unwrap();
        assert_eq!(hosts.address_of("home.isekai.internal"), Some(at(10)));
        assert_eq!(hosts.address_of("wiki.corp.example"), Some(at(11)));
        // One address for two.
        let kept = Assigned::from([
            ("home.isekai.internal".to_owned(), 20),
            ("wiki.corp.example".to_owned(), 20),
        ]);
        let hosts = Hosts::parse(TWO, NET, &kept).unwrap();
        assert_ne!(
            hosts.address_of("home.isekai.internal"),
            hosts.address_of("wiki.corp.example"),
        );
    }

    #[test]
    fn a_full_network_takes_back_what_is_not_used_and_then_says_so() {
        let many = |from: usize, to: usize| -> String {
            (from..to)
                .map(|i| format!("[host.h{i}]\nserver = \"ep:s\"\nports = {{}}\n"))
                .collect()
        };
        // .10 to .253 without .53.
        let full = parse(&many(0, 243)).unwrap();
        assert!(full
            .names()
            .all(|(_, address)| address != full.name_server()));
        let next = Hosts::parse(&many(1, 244), NET, full.assigned()).unwrap();
        assert_eq!(next.names().count(), 243);
        // Only the new one has moved in, whatever its name sorts before.
        let gone_and_new = many(0, 242) + "[host.aaa]\nserver = \"ep:s\"\nports = {}\n";
        let next = Hosts::parse(&gone_and_new, NET, full.assigned()).unwrap();
        for i in 0..242 {
            let name = format!("h{i}.isekai.internal");
            assert_eq!(next.address_of(&name), full.address_of(&name), "{name}");
        }
        assert_eq!(
            next.address_of("aaa.isekai.internal"),
            full.address_of("h242.isekai.internal"),
        );
        assert!(parse(&many(0, 244)).is_err());
    }

    #[test]
    fn what_a_host_has_can_be_listed() {
        let hosts = parse(TWO).unwrap();
        let list = |address| {
            let services = hosts.services(address).into_iter();
            services
                .map(|(protocol, port, target)| format!("{protocol}/{port} {}", target.service))
                .collect::<Vec<_>>()
        };
        assert_eq!(list(at(10)), ["tcp/13305 lemonade", "udp/53 dns"]);
        assert_eq!(list(at(12)), [""; 0]);
        assert_eq!(
            hosts.of_server("ep:corp").collect::<Vec<_>>(),
            ["wiki.corp.example"]
        );
    }

    #[test]
    fn the_network_section_is_somebody_elses() {
        assert!(parse(&format!("{TWO}\n[network]\nexclude_local = []")).is_ok());
        assert!(parse(&format!("{TWO}\n[netowrk]\nexclude_local = []")).is_err());
    }

    #[test]
    fn what_is_wrong_is_said() {
        let host = |name: &str, body: &str| format!("[host.\"{name}\"]\n{body}\n");
        let good = "server = \"ep:s\"\nports = { \"tcp/80\" = \"web\" }";
        for name in ["home", "my-home", "my_home", "home2"] {
            assert!(parse(&host(name, good)).is_ok(), "{name}");
        }
        for name in ["", "-a", "a-", "a..b", "a b", "caf\u{e9}", "10.0.0.1", "7"] {
            assert!(parse(&host(name, good)).is_err(), "{name}");
        }
        for body in [
            "ports = {}",
            "server = \"home\"\nports = {}",
            "server = \"ep:s\"\nports = { \"80\" = \"web\" }",
            "server = \"ep:s\"\nports = { \"sctp/80\" = \"web\" }",
            "server = \"ep:s\"\nports = { \"tcp/0\" = \"web\" }",
            "server = \"ep:s\"\nports = { \"tcp/70000\" = \"web\" }",
            "server = \"ep:s\"\nports = { \"tcp/80\" = \"\" }",
            "server = \"ep:s\"\nports = { \"tcp/80\" = \"a\", \"tcp/080\" = \"b\" }",
            "server = \"ep:s\"\nport = {}",
        ] {
            assert!(parse(&host("home", body)).is_err(), "{body}");
        }
        // One name, written two ways.
        let twice = host("home", good) + &host("Home.isekai.internal.", good);
        assert!(parse(&twice).is_err());
    }
}
