//! The adapter's address, and the names that are sent its way.

use super::wide;
use anyhow::{bail, Result};
use std::net::Ipv4Addr;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};
use windows_sys::Win32::System::Registry::*;

fn check(what: &str, e: u32) -> Result<()> {
    if e != 0 {
        bail!("{what}: {}", std::io::Error::from_raw_os_error(e as i32));
    }
    Ok(())
}

/// The /24 comes with the address: no route is added, and none is replaced.
pub fn configure(luid: NET_LUID_LH, ip: Ipv4Addr, mtu: u32) -> Result<()> {
    unsafe {
        let mut i: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut i);
        i.Family = AF_INET;
        i.InterfaceLuid = luid;
        check("GetIpInterfaceEntry", GetIpInterfaceEntry(&mut i))?;
        i.SitePrefixLength = 0;
        i.NlMtu = mtu;
        check("SetIpInterfaceEntry", SetIpInterfaceEntry(&mut i))?;

        let mut a: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut a);
        a.InterfaceLuid = luid;
        a.Address.Ipv4.sin_family = AF_INET;
        a.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        a.OnLinkPrefixLength = 24;
        // Nobody else is on this link to object to the address.
        a.DadState = IpDadStatePreferred;
        check(
            "CreateUnicastIpAddressEntry",
            CreateUnicastIpAddressEntry(&a),
        )
    }
}

const NRPT: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{7d1c9a52-3f0e-4a61-9c6b-15e7a1000002}";

/// Sends these names, and a leading dot's whole suffix, to `server`.
///
/// **One key with a fixed name**, so that what a crash left behind is found and
/// removed by the next start without a record of it having been kept.
fn set_names(names: &[String], server: Ipv4Addr) -> Result<()> {
    let list: Vec<u16> = names.iter().flat_map(|n| wide(n)).chain([0]).collect();
    let server = wide(&server.to_string());
    unsafe {
        let mut k: HKEY = std::ptr::null_mut();
        check(
            "RegCreateKeyEx",
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(NRPT).as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut k,
                std::ptr::null_mut(),
            ),
        )?;
        let set = |name: &str, kind, data: *const u8, len: usize| {
            check(
                name,
                RegSetValueExW(k, wide(name).as_ptr(), 0, kind, data, len as u32),
            )
        };
        let r = set("Name", REG_MULTI_SZ, list.as_ptr().cast(), list.len() * 2)
            .and_then(|_| {
                set(
                    "GenericDNSServers",
                    REG_SZ,
                    server.as_ptr().cast(),
                    server.len() * 2,
                )
            })
            // 8: "this rule carries a DNS server", and no DNSSEC or DirectAccess.
            .and_then(|_| set("ConfigOptions", REG_DWORD, 8u32.to_le_bytes().as_ptr(), 4))
            .and_then(|_| set("Version", REG_DWORD, 2u32.to_le_bytes().as_ptr(), 4));
        RegCloseKey(k);
        r
    }
}

/// The rule for as long as this lives, however its owner comes to leave.
pub struct Names(());
impl Names {
    pub fn set(names: &[String], server: Ipv4Addr) -> Result<Self> {
        // Before the first write: one that fails halfway is undone too.
        let guard = Self(());
        set_names(names, server)?;
        Ok(guard)
    }
}
impl Drop for Names {
    fn drop(&mut self) {
        clear_names();
    }
}

/// Whether there was anything to remove.
pub fn clear_names() -> bool {
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(NRPT).as_ptr()) == 0 }
}
