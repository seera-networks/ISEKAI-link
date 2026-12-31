//! What the administrator allows, and what is asked for held against it.

use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{ensure, Context as _};
use serde::Deserialize;

use crate::protocol::Request;
use crate::{routes, DOMAIN};

/// Who may have a tunnel, and which names it may have.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// By user name. Nobody else, root included.
    #[serde(default)]
    pub users: Vec<String>,
    /// Names besides those under [`DOMAIN`], each with all that is under it.
    ///
    /// **For the administrator to say, and not the user**: a name taken here is
    /// taken from everybody on this machine, and whoever has the tunnel answers
    /// for it.
    #[serde(default)]
    pub names: Vec<String>,
}

/// `$read` is when the file is read, and `$users` is how a user is named.
macro_rules! example {
    ($read:literal, $users:literal) => {
        concat!(
            "# Who may open ISEKAI Companion's tunnel on this machine, and for which names.\n",
            $read,
            "\n",
            $users,
            r#"#
# Whoever is named can also send this machine packets that claim to come from
# anywhere, as anybody with a tunnel can.
users = []

# Real host names a tunnel may answer for, each with all that is under it.
# Names under `isekai.internal` need no entry.
#
# **A name listed here is redirected for every user of this machine**, while
# somebody's tunnel has it. Leave out what you would not hand to the users above.
names = [
  # "wiki.corp.example",
]
"#
        )
    };
}

/// What `--example-config` prints.
#[cfg(target_os = "linux")]
pub const EXAMPLE: &str = example!(
    "# Read each time one is asked for, so a change needs no restart.\n",
    "# By user name. Nobody may until somebody is named here.\n"
);
#[cfg(windows)]
pub const EXAMPLE: &str = example!(
    "# Read when the service starts: after a change, as an administrator,\n\
     #   Restart-Service IsekaiCompanionHelper\n",
    "# By user name, or by SID. Nobody may until somebody is named here. In single\n\
     # quotes where there is a backslash: 'CORP\\alice'.\n"
);

/// [`EXAMPLE`], with these in it. Both are lists with commas, and may be empty.
pub fn filled_in(users: &str, names: &str) -> anyhow::Result<String> {
    let listed = |list: &str| -> Vec<String> {
        let all = list.split(',').map(str::trim);
        all.filter(|one| !one.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let names = listed(names);
    for name in &names {
        let one = Config {
            names: vec![name.clone()],
            ..Config::default()
        };
        one.check_name(name.trim_end_matches('.').to_ascii_lowercase().as_str())?;
    }
    // As TOML has them, whatever is in them.
    let quoted = |list: Vec<String>| list.into_iter().map(toml::Value::String);
    let users: Vec<_> = quoted(listed(users)).map(|one| one.to_string()).collect();
    let names: String = quoted(names).map(|one| format!("\n  {one},")).collect();
    Ok(EXAMPLE
        .replace("\nusers = []", &format!("\nusers = [{}]", users.join(", ")))
        .replace("\nnames = [", &format!("\nnames = [{names}")))
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!("nobody has been allowed a tunnel: read {}", path.display())
        })?;
        toml::from_str(&text).with_context(|| format!("in {}", path.display()))
    }

    /// Refuse what is no tunnel of Companion's.
    pub fn check(&self, request: &Request) -> anyhow::Result<()> {
        let Request {
            address,
            mtu,
            name_server,
            names,
        } = request;
        let host = |address: &Ipv4Addr| !matches!(address.octets()[3], 0 | 255);
        ensure!(
            routes::in_range(*address) && host(address),
            "a tunnel is not put at {address}"
        );
        ensure!(
            name_server.octets()[..3] == address.octets()[..3]
                && host(name_server)
                && name_server != address,
            "{name_server} is not an address in the tunnel"
        );
        ensure!(*mtu >= 1280, "an MTU of {mtu} is too small");
        names.iter().try_for_each(|name| self.check_name(name))
    }

    fn check_name(&self, name: &str) -> anyhow::Result<()> {
        let label = |label: &str| {
            !label.is_empty()
                && !label.starts_with('-')
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        };
        ensure!(
            name.len() <= 253 && name.split('.').all(label),
            "`{}` is not a host name in lower case",
            name.escape_debug()
        );
        let under = |domain: &str| {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            let above = name.strip_suffix(domain.as_str());
            !domain.is_empty()
                && above.is_some_and(|above| above.is_empty() || above.ends_with('.'))
        };
        let allowed = under(DOMAIN) || self.names.iter().any(|domain| under(domain));
        ensure!(
            allowed,
            "`{name}` is not among the names a tunnel may have on this machine"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            address: Ipv4Addr::new(198, 19, 83, 1),
            mtu: 1500,
            name_server: Ipv4Addr::new(198, 19, 83, 53),
            names: vec!["isekai.internal".to_owned()],
        }
    }

    fn config(names: &[&str]) -> Config {
        Config {
            users: Vec::new(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
        }
    }

    #[test]
    fn the_example_loads_and_allows_nobody() {
        let example: Config = toml::from_str(EXAMPLE).unwrap();
        assert_eq!(example, Config::default());
        assert!(toml::from_str::<Config>("user = [\"a\"]").is_err());
    }

    #[test]
    fn what_is_filled_in_is_what_is_read() {
        let read =
            |users, names| -> Config { toml::from_str(&filled_in(users, names).unwrap()).unwrap() };
        assert_eq!(filled_in("", " , ").unwrap(), EXAMPLE);
        let config = read(
            "CORP\\alice, o'brien,,a\"b",
            "wiki.corp.example,Lab.Example.",
        );
        assert_eq!(config.users, ["CORP\\alice", "o'brien", "a\"b"]);
        assert_eq!(config.names, ["wiki.corp.example", "Lab.Example."]);
        assert!(config.check_name("a.lab.example").is_ok());
        for bad in ["*.corp.example", "https://wiki.corp.example", "a b", "."] {
            assert!(filled_in("alice", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_tunnel_is_in_its_range_and_whole() {
        let bad = |change: fn(&mut Request)| {
            let mut request = request();
            change(&mut request);
            config(&[]).check(&request).is_err()
        };
        assert!(!bad(|_| {}));
        assert!(bad(|r| r.address = Ipv4Addr::new(192, 168, 1, 1)));
        assert!(bad(|r| r.address = Ipv4Addr::new(198, 19, 83, 0)));
        assert!(bad(|r| r.address = Ipv4Addr::new(198, 19, 83, 255)));
        assert!(bad(|r| r.name_server = Ipv4Addr::new(198, 19, 84, 53)));
        assert!(bad(|r| r.name_server = Ipv4Addr::new(198, 19, 83, 0)));
        assert!(bad(|r| r.name_server = r.address));
        assert!(bad(|r| r.mtu = 1279));
        assert!(bad(|r| r.names.push("example.com".to_owned())));
    }

    #[test]
    fn names_are_ours_or_the_administrators_to_give() {
        let config = config(&["Wiki.Corp.Example.", "lab.example", ""]);
        for good in [
            "isekai.internal",
            "home.isekai.internal",
            "wiki.corp.example",
            "a.wiki.corp.example",
            "my_host.lab.example",
        ] {
            assert!(config.check_name(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            ".",
            "internal",
            "corp.example",
            "notisekai.internal",
            "xlab.example",
            "a..lab.example",
            "-a.lab.example",
            "~lab.example",
            "a b.lab.example",
            "LAB.example",
            "lab.example.",
        ] {
            assert!(config.check_name(bad).is_err(), "{bad}");
        }
    }
}
