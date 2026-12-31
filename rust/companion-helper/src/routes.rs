//! What else this machine sends to the addresses a tunnel would take.

use std::net::Ipv4Addr;

/// The addresses a tunnel may be on: a range set aside for tests of equipment
/// (RFC 2544), which no network at home or at work should have.
pub const RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 15);

/// Shorter than this is a route to everything, or to a good part of it, as a
/// VPN has. The tunnel's own is the longer one and wins.
const WIDE: u8 = 8;

/// One line of this machine's table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The interface's name.
    pub interface: String,
    pub to: Ipv4Addr,
    pub bits: u8,
}

/// Whose route in `table` shares addresses with the /24 of `address`: its
/// interface's name. Routes through `except` do not count.
pub fn in_the_way(table: &[Route], address: Ipv4Addr, except: Option<&str>) -> Option<String> {
    let shares = |route: &&Route| {
        let both = u32::MAX << (32 - route.bits.clamp(1, 24));
        route.bits >= WIDE && (u32::from(route.to) ^ u32::from(address)) & both == 0
    };
    let mut others = table
        .iter()
        .filter(|route| Some(&*route.interface) != except);
    others.find(shares).map(|route| route.interface.clone())
}

/// This machine's table.
#[cfg(target_os = "linux")]
pub fn table() -> std::io::Result<Vec<Route>> {
    Ok(parse(&std::fs::read_to_string("/proc/net/route")?))
}

/// The table as Linux writes it.
#[cfg(target_os = "linux")]
fn parse(table: &str) -> Vec<Route> {
    let route = |line: &str| {
        let mut fields = line.split_ascii_whitespace();
        let (interface, to) = (fields.next()?, fields.next()?);
        let mask = fields.nth(5)?;
        // As the bytes are in memory, which is the order of the network.
        let number = |hex: &str| {
            let raw = u32::from_str_radix(hex, 16).ok()?;
            Some(u32::from_be_bytes(raw.to_ne_bytes()))
        };
        Some(Route {
            interface: interface.to_owned(),
            to: number(to)?.into(),
            bits: number(mask)?.leading_ones() as u8,
        })
    };
    table.lines().skip(1).filter_map(route).collect()
}

/// This machine's table.
#[cfg(windows)]
pub fn table() -> std::io::Result<Vec<Route>> {
    crate::windows::net::routes()
}

/// Whether `address` is in [`RANGE`].
pub fn in_range(address: Ipv4Addr) -> bool {
    let (range, bits) = RANGE;
    (u32::from(address) ^ u32::from(range)) >> (32 - bits) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: Ipv4Addr = Ipv4Addr::new(198, 19, 83, 1);

    fn table(routes: &[(&str, [u8; 4], u8)]) -> Vec<Route> {
        let route = |&(interface, to, bits): &(&str, [u8; 4], u8)| Route {
            interface: interface.to_owned(),
            to: to.into(),
            bits,
        };
        routes.iter().map(route).collect()
    }

    #[test]
    fn a_route_that_shares_addresses_is_found() {
        for (to, bits) in [
            ([198, 19, 83, 0], 24),
            ([198, 19, 83, 128], 25),
            ([198, 19, 83, 7], 32),
            ([198, 18, 0, 0], 15),
            ([198, 0, 0, 0], 8),
        ] {
            let table = table(&[("eth0", [10, 0, 0, 0], 8), ("tun7", to, bits)]);
            assert_eq!(in_the_way(&table, NET, None).as_deref(), Some("tun7"));
            assert_eq!(in_the_way(&table, NET, Some("tun7")), None);
        }
    }

    #[test]
    fn others_are_not_in_the_way() {
        let table = table(&[
            ("eth0", [0, 0, 0, 0], 0),
            // How a VPN takes everything and leaves the default route be.
            ("wg0", [128, 0, 0, 0], 1),
            ("eth0", [192, 168, 1, 0], 24),
            ("tun7", [198, 19, 84, 0], 24),
            ("tun7", [198, 18, 0, 0], 16),
        ]);
        assert_eq!(in_the_way(&table, NET, None), None);
        assert_eq!(in_the_way(&[], NET, None), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernels_table_is_read() {
        let mut text =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\n".to_owned();
        let routes = [("eth0", [0, 0, 0, 0], 0), ("tun7", [198, 19, 84, 0], 24)];
        for (interface, to, bits) in routes {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            text += &format!(
                "{interface}\t{:08X}\t00000000\t0001\t0\t0\t100\t{:08X}\t0\t0\t0\n",
                u32::from_ne_bytes(to),
                u32::from_ne_bytes(mask.to_be_bytes()),
            );
        }
        text += "and nonsense\n";
        let [eth0, tun7] = routes.map(|(interface, to, bits)| (interface, to, bits as u8));
        assert_eq!(parse(&text), table(&[eth0, tun7]));
        assert_eq!(parse(""), []);
    }

    #[test]
    fn the_range_is_two_sixteens() {
        for (address, is) in [
            ([198, 18, 0, 0], true),
            ([198, 19, 255, 255], true),
            ([198, 17, 255, 255], false),
            ([198, 20, 0, 0], false),
            ([10, 19, 83, 1], false),
        ] {
            assert_eq!(in_range(Ipv4Addr::from(address)), is, "{address:?}");
        }
    }
}
