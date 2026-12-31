//! Having Windows ask the tunnel for its names, and for no others: rules in
//! the Name Resolution Policy Table.
//!
//! **A rule is for every user of the machine**, which is why the administrator
//! says what may be in one.

use std::io;
use std::net::Ipv4Addr;

use anyhow::{ensure, Context as _};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteTreeW, RegOpenKeyExW, RegQueryInfoKeyW, HKEY_LOCAL_MACHINE, KEY_READ,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ,
};

use super::{wide, Key};

/// The machine's own rules, and the ones its domain gives it.
const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

/// What Windows takes in one rule. It says nothing of more, and ignores them.
const IN_A_RULE: usize = 50;

/// **A few rules, always the same ones**, so that what a crash has left is found
/// without a record of it.
const MOST_RULES: u32 = 8;

fn rule(n: u32) -> String {
    format!(r"{RULES}\{{0e1b6c0a-93f4-4a57-8d53-2c8f5ad0b7{n:02x}}}")
}

/// The rules, for as long as this lives.
pub struct Names(());

impl Names {
    /// Have `names` asked for at `server`, each with all that is under it.
    pub fn take(names: &[String], server: Ipv4Addr) -> anyhow::Result<Self> {
        ensure!(
            !has_keys(POLICY),
            "the domain of this machine has rules of its own for names, and Windows ignores any \
             other beside those"
        );
        // With a dot it is what is under the name, and without it the name.
        let names: Vec<_> = names
            .iter()
            .flat_map(|name| [name.clone(), format!(".{name}")])
            .collect();
        ensure!(
            names.len() <= IN_A_RULE * MOST_RULES as usize,
            "there are too many names"
        );
        // Before the first is written: one that fails halfway is undone too.
        let taken = Self(());
        write(&names, server).context("write the rules for names")?;
        forget_answers();
        Ok(taken)
    }
}

impl Drop for Names {
    fn drop(&mut self) {
        clear();
    }
}

/// Remove the rules. Whether there were any.
pub fn clear() -> bool {
    let removed = (0..MOST_RULES)
        // SAFETY: the path ends in zero.
        .filter(|&n| unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(&rule(n)).as_ptr()) == 0 })
        .count();
    if removed > 0 {
        forget_answers();
    }
    removed > 0
}

fn write(names: &[String], server: Ipv4Addr) -> io::Result<()> {
    let bytes =
        |text: Vec<u16>| -> Vec<u8> { text.into_iter().flat_map(u16::to_le_bytes).collect() };
    // **To stay, unlike what is made in it**: nobody could put a rule that stays
    // into one that does not.
    Key::make(RULES, REG_OPTION_NON_VOLATILE)?;
    for (n, names) in (0..).zip(names.chunks(IN_A_RULE)) {
        // Gone when Windows starts again, whatever became of this process.
        let rule = Key::make(&rule(n), REG_OPTION_VOLATILE)?;
        rule.set_number("Version", 2)?;
        // That there is a server in it, and nothing of DNSSEC or DirectAccess.
        rule.set_number("ConfigOptions", 8)?;
        rule.set(
            "GenericDNSServers",
            REG_SZ,
            &bytes(wide(&server.to_string())),
        )?;
        let names = names.iter().flat_map(|name| wide(name)).chain([0]);
        rule.set("Name", REG_MULTI_SZ, &bytes(names.collect()))?;
    }
    Ok(())
}

/// Whether there is anything in the key at `path`.
fn has_keys(path: &str) -> bool {
    let (mut key, mut keys) = (std::ptr::null_mut(), 0);
    // SAFETY: the path ends in zero, `key` and `keys` have room for the answers,
    // and null is for those that are not wanted.
    unsafe {
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(path).as_ptr(),
            0,
            KEY_READ,
            &mut key,
        ) != 0
        {
            return false;
        }
        RegQueryInfoKeyW(
            key,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut keys,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        RegCloseKey(key);
    }
    keys > 0
}

/// Have Windows forget what it has been answered so far, as `ipconfig /flushdns`
/// does. **It remembers that a name was not there**, for minutes, and would not
/// ask about a host that has been looked for before there was a tunnel; nor
/// would it forget one of ours when the tunnel is gone.
fn forget_answers() {
    // SAFETY: the names end in zero, and the function takes nothing and says
    // whether it worked. It is in no header, and has been there since Windows
    // 2000.
    unsafe {
        let library = wide("dnsapi.dll");
        let library = LoadLibraryExW(
            library.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if library.is_null() {
            return;
        }
        if let Some(flush) = GetProcAddress(library, c"DnsFlushResolverCache".as_ptr().cast()) {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(flush);
            flush();
        }
    }
}
