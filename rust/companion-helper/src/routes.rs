//! What else this machine sends to the addresses a tunnel would take.

use std::net::Ipv4Addr;

/// The addresses a tunnel may be on: a range set aside for tests of equipment
/// (RFC 2544), which no network at home or at work should have.
pub const RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 15);

/// Shorter than this is a route to everything, or to a good part of it, as a
/// VPN has. The tunnel's own is the longer one and wins.
const WIDE: u32 = 8;

/// The kernel's table, as [`in_the_way`] reads it.
pub fn table() -> std::io::Result<String> {
    std::fs::read_to_string("/proc/net/route")
}

/// Whose route in `table` shares addresses with the /24 of `address`: its
/// interface's name. Routes through `except` do not count.
pub fn in_the_way(table: &str, address: Ipv4Addr, except: Option<&str>) -> Option<String> {
    let ours = u32::from(address);
    table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        let (interface, destination) = (fields.next()?, fields.next()?);
        let mask = fields.nth(5)?;
        // As the bytes are in memory, which is the order of the network.
        let number = |hex: &str| {
            let raw = u32::from_str_radix(hex, 16).ok()?;
            Some(u32::from_be_bytes(raw.to_ne_bytes()))
        };
        let (destination, mask) = (number(destination)?, number(mask)?);
        let both = mask & 0xffff_ff00;
        let shares = mask.leading_ones() >= WIDE && (destination ^ ours) & both == 0;
        (shares && Some(interface) != except).then(|| interface.to_owned())
    })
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

    /// A table as the kernel writes it.
    fn table(routes: &[(&str, [u8; 4], u8)]) -> String {
        let mut table =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\n".to_owned();
        for (interface, to, bits) in routes {
            let mask = u32::MAX.checked_shl(32 - u32::from(*bits)).unwrap_or(0);
            table += &format!(
                "{interface}\t{:08X}\t00000000\t0001\t0\t0\t100\t{:08X}\t0\t0\t0\n",
                u32::from_ne_bytes(*to),
                u32::from_ne_bytes(mask.to_be_bytes()),
            );
        }
        table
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
        assert_eq!(in_the_way("", NET, None), None);
        assert_eq!(in_the_way("a header\nand nonsense\n", NET, None), None);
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
