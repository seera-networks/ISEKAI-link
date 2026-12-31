//! The hosts' names, and whether this machine finds them.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use companion_core::{Hosts, DOMAIN};

/// What the tunnel is to be asked about: [`DOMAIN`] for all that is under it,
/// and any other host by its own name.
pub fn domains(hosts: &Hosts) -> Vec<String> {
    let under = |name: &str| {
        let above = name.strip_suffix(DOMAIN);
        above.is_some_and(|above| above.is_empty() || above.ends_with('.'))
    };
    let domains: BTreeSet<_> = hosts
        .names()
        .map(|(name, _)| if under(name) { DOMAIN } else { name })
        .map(str::to_owned)
        .collect();
    domains.into_iter().collect()
}

/// Hosts, each at its address in the tunnel.
pub type Names = Vec<(String, IpAddr)>;

pub fn of(hosts: &Hosts) -> Names {
    hosts
        .names()
        .map(|(name, address)| (name.to_owned(), address.into()))
        .collect()
}

/// Those of `names` that programs on this machine do not find where they are.
/// The tunnel has to be running.
///
/// **Asked as any program does**, since there is more than one way for it to
/// go wrong: a machine may have systemd-resolved and not use it, or have rules
/// for names from its domain, beside which Windows ignores the helper's.
pub async fn not_found(names: Names) -> Names {
    let mut missing = Vec::new();
    for (name, address) in names {
        let asked = tokio::net::lookup_host((name.as_str(), 0));
        let found = match tokio::time::timeout(Duration::from_secs(5), asked).await {
            Ok(Ok(found)) => found.map(|found: SocketAddr| found.ip()).collect(),
            _ => Vec::new(),
        };
        if found != [address] {
            tracing::debug!(name, ?found, "not found where it is");
            missing.push((name, address));
        }
    }
    missing
}

/// Where names can be written down for this machine to find.
pub const HOSTS_FILE: &str = match cfg!(windows) {
    true => r"C:\Windows\System32\drivers\etc\hosts",
    false => "/etc/hosts",
};

/// What to put in [`HOSTS_FILE`] for `names`.
pub fn for_etc_hosts(names: &[(String, IpAddr)]) -> String {
    let line = |(name, address): &(String, IpAddr)| format!("  {address} {name}\n");
    names.iter().map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use companion_core::Assigned;

    /// The two halves each have their own, as neither needs the other's.
    #[test]
    fn the_helper_knows_the_same_domain() {
        assert_eq!(DOMAIN, companion_helper::DOMAIN);
    }

    #[tokio::test]
    async fn a_name_found_elsewhere_is_not_found() {
        // An address for a name, as it is found there and nowhere else on any
        // machine. `localhost` is `::1` too on some.
        let at = |last| ("127.0.0.1".to_owned(), IpAddr::from([127, 0, 0, last]));
        assert_eq!(not_found(vec![at(1), at(2)]).await, [at(2)]);
    }

    #[test]
    fn a_line_for_etc_hosts_has_the_address_first() {
        let at = |name: &str, last| (name.to_owned(), IpAddr::from([198, 19, 83, last]));
        assert_eq!(
            for_etc_hosts(&[at("home", 1), at("wiki.corp.example", 2)]),
            "  198.19.83.1 home\n  198.19.83.2 wiki.corp.example\n"
        );
    }

    #[test]
    fn a_name_of_ours_is_asked_for_by_the_domain() {
        let host = |name: &str| format!("[host.\"{name}\"]\nserver = \"ep:a\"\nports = {{}}\n");
        let names = [
            "home",
            "a.b.isekai.internal",
            "wiki.corp.example",
            "notisekai.internal",
        ];
        let text: String = names.into_iter().map(host).collect();
        let net = [198, 19, 83, 0].into();
        let hosts = Hosts::parse(&text, net, &Assigned::new()).unwrap();
        assert_eq!(
            domains(&hosts),
            ["isekai.internal", "notisekai.internal", "wiki.corp.example"]
        );
        assert_eq!(of(&hosts).len(), 4);
    }
}
