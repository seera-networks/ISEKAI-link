//! The addresses given out, which stay the same from one run to the next.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use companion_core::Assigned;
use companion_helper::routes::{self, RANGE};
use companion_helper::setup::INTERFACE;
use serde::{Deserialize, Serialize};

/// The /24 a machine starts with. Any would do; this is not one that is written
/// in anybody's example.
const FIRST: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addresses {
    /// The /24, by its first address.
    pub net: Ipv4Addr,
    /// The last part of each host's.
    pub hosts: Assigned,
}

impl Default for Addresses {
    fn default() -> Self {
        Self {
            net: FIRST,
            hosts: Assigned::new(),
        }
    }
}

/// Where they are kept: beside what else this user's ISEKAI programs keep.
pub fn path() -> anyhow::Result<PathBuf> {
    Ok(isekai_privacy::config_dir()?.join("companion-addresses.json"))
}

impl Addresses {
    /// What was kept at `path`, or a new start.
    ///
    /// **A file that cannot be read is an error**, and not a new start: that
    /// would give other addresses to hosts whose own were written down.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = match std::fs::read(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).context(format!("read {}", path.display())),
        };
        serde_json::from_slice(&text).with_context(|| {
            format!(
                "{} is damaged. Without it, hosts may get other addresses than before",
                path.display()
            )
        })
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Whole or not at all, for the next start to read.
        isekai_p2p::secret::write_secret(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Move to another /24 if this machine uses this one for something else.
    /// Says by which interface.
    ///
    /// `table` is [`routes::table`]'s.
    pub fn make_way(&mut self, table: &str) -> anyhow::Result<Option<String>> {
        let taken = |net| routes::in_the_way(table, net, Some(INTERFACE));
        let Some(by) = taken(self.net) else {
            return Ok(None);
        };
        // The next one, and round from the end of the range to its start.
        let (range, bits) = RANGE;
        let (range, size) = (u32::from(range), 1_u32 << (32 - bits));
        let from = u32::from(self.net).wrapping_sub(range);
        self.net = (1..size >> 8)
            .map(|n| Ipv4Addr::from(range + from.wrapping_add(n << 8) % size))
            .find(|&net| taken(net).is_none())
            .with_context(|| {
                format!(
                    "all of {}/{bits} is in use on this machine, by {by}",
                    RANGE.0
                )
            })?;
        Ok(Some(by))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(routes: &[(&str, Ipv4Addr, u8)]) -> String {
        let row = |(interface, to, bits): &(&str, Ipv4Addr, u8)| {
            let to = u32::from_ne_bytes(to.octets());
            let mask = u32::from_ne_bytes((u32::MAX << (32 - bits)).to_be_bytes());
            format!("{interface}\t{to:08X}\t0\t1\t0\t0\t0\t{mask:08X}\t0\t0\t0\n")
        };
        format!("Iface\n{}", routes.iter().map(row).collect::<String>())
    }

    #[test]
    fn they_are_the_same_the_next_time() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not there yet").join("addresses.json");
        assert_eq!(Addresses::load(&path).unwrap(), Addresses::default());
        let kept = Addresses {
            net: Ipv4Addr::new(198, 18, 7, 0),
            hosts: Assigned::from([("home.isekai.internal".to_owned(), 10)]),
        };
        kept.save(&path).unwrap();
        assert_eq!(Addresses::load(&path).unwrap(), kept);

        std::fs::write(&path, "{").unwrap();
        assert!(Addresses::load(&path).is_err(), "damaged");
        assert!(Addresses::load(dir.path()).is_err(), "not a file");
    }

    #[test]
    fn a_network_in_use_is_moved_out_of() {
        let mut addresses = Addresses::default();
        let own = table(&[(INTERFACE, FIRST, 24), ("eth0", Ipv4Addr::UNSPECIFIED, 1)]);
        assert_eq!(addresses.make_way(&own).unwrap(), None);
        assert_eq!(addresses.net, FIRST);

        let next = Ipv4Addr::new(198, 19, 84, 0);
        let two = table(&[("clash", FIRST, 24), ("lab", next, 24)]);
        assert_eq!(addresses.make_way(&two).unwrap().as_deref(), Some("clash"));
        assert_eq!(addresses.net, Ipv4Addr::new(198, 19, 85, 0));

        // Around the end.
        let half = table(&[("clash", Ipv4Addr::new(198, 19, 0, 0), 16)]);
        addresses.make_way(&half).unwrap();
        assert_eq!(addresses.net, Ipv4Addr::new(198, 18, 0, 0));

        let all = table(&[("clash", RANGE.0, 15)]);
        let error = addresses.make_way(&all).unwrap_err().to_string();
        assert!(error.contains("clash"), "{error}");
    }
}
