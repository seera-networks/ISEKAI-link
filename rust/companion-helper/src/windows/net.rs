//! The adapter's address, and this machine's routes.

use std::io;
use std::net::Ipv4Addr;

use anyhow::Context as _;
use windows_sys::core::GUID;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, CreateUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2,
    GetIpInterfaceEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};
use windows_sys::Win32::System::Registry::REG_OPTION_NON_VOLATILE;

use super::{check, Key};
use crate::protocol::Request;
use crate::routes::Route;

/// Give the adapter its MTU and its address. The route to the /24 comes with
/// that: none is added, and none replaced.
pub fn configure(luid: NET_LUID_LH, guid: &GUID, request: &Request) -> anyhow::Result<()> {
    keep_out_of_dns(guid).context("keep its address out of the domain's DNS")?;
    // SAFETY: each row is numbers, of which all zeroes is one, and is set up by
    // the function that is there for that before it is used.
    unsafe {
        let mut interface: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut interface);
        interface.Family = AF_INET;
        interface.InterfaceLuid = luid;
        check(GetIpInterfaceEntry(&mut interface)).context("read its settings")?;
        // What it was read with is not what it may be written with.
        interface.SitePrefixLength = 0;
        interface.NlMtu = request.mtu.into();
        check(SetIpInterfaceEntry(&mut interface)).context("set its MTU")?;

        let mut address: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut address);
        address.InterfaceLuid = luid;
        address.Address.Ipv4.sin_family = AF_INET;
        address.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(request.address.octets());
        address.OnLinkPrefixLength = 24;
        // There is nobody else in there to have it already, and to wait for.
        address.DadState = IpDadStatePreferred;
        check(CreateUnicastIpAddressEntry(&address)).context("set its address")
    }
}

/// A machine in a domain tells that domain's name server every address it has.
/// **Not this one**: whoever looked the machine up would be sent into a tunnel
/// that only the machine itself has.
fn keep_out_of_dns(guid: &GUID) -> io::Result<()> {
    let interface = Key::make(
        &format!(
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{}",
            braced(guid)
        ),
        REG_OPTION_NON_VOLATILE,
    )?;
    interface.set_number("RegistrationEnabled", 0)?;
    interface.set_number("DisableDynamicUpdate", 1)
}

fn braced(guid: &GUID) -> String {
    let GUID {
        data1,
        data2,
        data3,
        data4: [a, b, rest @ ..],
    } = guid;
    let rest: String = rest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{{{data1:08x}-{data2:04x}-{data3:04x}-{a:02x}{b:02x}-{rest}}}")
}

/// This machine's table.
pub fn routes() -> io::Result<Vec<Route>> {
    let mut table = std::ptr::null_mut();
    // SAFETY: `table` has room for the answer.
    check(unsafe { GetIpForwardTable2(AF_INET, &mut table) })?;
    // SAFETY: it is there until it is freed below, with as many rows as it says.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table).Table).cast(),
            (*table).NumEntries as usize,
        )
    };
    let routes = rows.iter().map(|row| {
        let row: &windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2 = row;
        let to = row.DestinationPrefix;
        // SAFETY: only IPv4 has been asked for.
        let address = unsafe { to.Prefix.Ipv4.sin_addr.S_un.S_addr };
        Route {
            interface: name(&row.InterfaceLuid)
                .unwrap_or_else(|| format!("interface {}", row.InterfaceIndex)),
            to: Ipv4Addr::from(address.to_ne_bytes()),
            bits: to.PrefixLength,
        }
    });
    let routes = routes.collect();
    // SAFETY: nothing refers to it any more.
    unsafe { FreeMibTable(table.cast()) };
    Ok(routes)
}

/// What a person knows the interface by.
fn name(luid: &NET_LUID_LH) -> Option<String> {
    let mut name = [0; IF_MAX_STRING_SIZE as usize + 1];
    // SAFETY: there is as much room as it is told.
    let done = unsafe { ConvertInterfaceLuidToAlias(luid, name.as_mut_ptr(), name.len()) };
    check(done).ok()?;
    let len = name.iter().position(|&unit| unit == 0)?;
    Some(String::from_utf16_lossy(&name[..len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guid_is_written_as_the_registry_has_it() {
        let guid = GUID::from_u128(0x01234567_89ab_cdef_0123_456789abcdef);
        assert_eq!(braced(&guid), "{01234567-89ab-cdef-0123-456789abcdef}");
    }

    /// Every machine has these.
    #[test]
    fn this_machines_routes_have_loopback_in_them() {
        let routes = routes().unwrap();
        let loopback = |route: &Route| route.to == Ipv4Addr::new(127, 0, 0, 0) && route.bits == 8;
        let loopback = routes.iter().find(|route| loopback(route));
        assert!(!loopback.expect("127.0.0.0/8").interface.is_empty());
    }
}
