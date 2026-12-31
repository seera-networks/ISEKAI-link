//! What the helper does with a request.

use std::ffi::CString;
use std::fs::File;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, ensure, Context as _};
use serde::Deserialize;

use crate::protocol::{read_request, send, Reply, Request};
use crate::{routes, DOMAIN};

/// The tunnel's interface. **One name, and so one tunnel**: two would answer
/// for the same names.
pub const INTERFACE: &str = "isekai0";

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

/// What `--example-config` prints.
pub const EXAMPLE: &str = r#"# Who may open ISEKAI Companion's tunnel on this machine, and for which names.
# Read each time one is asked for, so a change needs no restart.

# By user name. Nobody may until somebody is named here.
#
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
"#;

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| {
            format!("nobody has been allowed a tunnel: read {}", path.display())
        })?;
        toml::from_str(&text).with_context(|| format!("in {}", path.display()))
    }

    fn check_user(&self, uid: u32) -> anyhow::Result<()> {
        let allowed = self.users.iter().any(|name| uid_of(name) == Some(uid));
        ensure!(
            allowed,
            "user {uid} is not among those who may have a tunnel"
        );
        Ok(())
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

fn uid_of(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: `name` is a C string, and what comes back is read before anything
    // else here asks for another: the helper has one thread.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    // SAFETY: null, or a record that is valid until the next such call.
    unsafe { entry.as_ref() }.map(|entry| entry.pw_uid)
}

/// Answer the one request on `stream`.
///
/// An error has been told to whoever asked.
pub fn answer(stream: &UnixStream, config: &Path) -> anyhow::Result<()> {
    match open(stream, config) {
        Ok((device, without_names)) => {
            let reply = Reply::Opened {
                interface: INTERFACE.to_owned(),
                without_names,
            };
            // Ours is closed on return. Theirs is what the tunnel lives by.
            send(stream, &reply, Some(device.as_fd()))
        }
        Err(e) => {
            // They may have gone, which is no worse than having been refused.
            let _ = send(stream, &Reply::Refused(format!("{e:#}")), None);
            Err(e)
        }
    }
}

fn open(stream: &UnixStream, config: &Path) -> anyhow::Result<(OwnedFd, Option<String>)> {
    let uid = rustix::net::sockopt::socket_peercred(stream)?.uid.as_raw();
    // Before a byte of theirs is read.
    let config = Config::load(config)?;
    config.check_user(uid)?;
    let request = read_request(stream)?;
    check(&request, &config)?;

    let table = routes::table().context("read this machine's routes")?;
    if let Some(other) = routes::in_the_way(&table, request.address, Some(INTERFACE)) {
        bail!("{} is in use here already, by {other}", request.address);
    }
    let device = create()?;
    configure(&request).with_context(|| format!("set up {INTERFACE}"))?;
    let without_names = take_names(&request).err().map(|e| format!("{e:#}"));
    eprintln!(
        "{INTERFACE} at {} for user {uid}, with {}",
        request.address,
        match &without_names {
            None => request.names.join(", "),
            Some(why) => format!("no names: {why}"),
        }
    );
    Ok((device, without_names))
}

/// Refuse what is no tunnel of Companion's.
fn check(request: &Request, config: &Config) -> anyhow::Result<()> {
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
    names.iter().try_for_each(|name| config.check_name(name))
}

fn create() -> anyhow::Result<OwnedFd> {
    let in_use = |e: &std::io::Error| e.raw_os_error() == Some(libc::EBUSY);
    let mut made = attach(libc::IFF_TUN_EXCL);
    if made.as_ref().is_err_and(in_use) && remove_left_over()? {
        made = attach(libc::IFF_TUN_EXCL);
    }
    made.map_err(|e| match in_use(&e) {
        true => anyhow::anyhow!("there is a tunnel already, {INTERFACE}: is Companion running?"),
        false => anyhow::Error::new(e).context(format!("make {INTERFACE}")),
    })
}

/// Remove [`INTERFACE`] if nobody has it open. `false` if somebody has.
///
/// A device usually goes with whoever had it. One they told the kernel to keep
/// does not, and would be in the way of every tunnel after it.
fn remove_left_over() -> anyhow::Result<bool> {
    // Refused while another has it.
    let Ok(left) = attach(0) else {
        return Ok(false);
    };
    // SAFETY: TUNSETPERSIST takes a number, and 0 is not to keep it.
    let done = unsafe { libc::ioctl(left.as_raw_fd(), libc::TUNSETPERSIST as _, 0) };
    if done < 0 {
        return Err(std::io::Error::last_os_error()).context(format!("remove a left {INTERFACE}"));
    }
    eprintln!("removed an {INTERFACE} that somebody had left");
    Ok(true)
}

/// Open [`INTERFACE`], making it if it is not there. With `IFF_TUN_EXCL`, only
/// if it is not.
fn attach(only: libc::c_int) -> std::io::Result<OwnedFd> {
    let device = File::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")
        .map_err(|e| std::io::Error::new(e.kind(), format!("open /dev/net/tun: {e}")))?;
    let mut request = named();
    // Whole IP packets, and nothing before them.
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | only) as _;
    // SAFETY: TUNSETIFF reads and writes an `ifreq`, which this is.
    let made = unsafe { libc::ioctl(device.as_raw_fd(), libc::TUNSETIFF as _, &mut request) };
    match made {
        0.. => Ok(device.into()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// The address, its route with it, and up.
fn configure(request: &Request) -> anyhow::Result<()> {
    // Nothing answers to IPv6 in there, and an address of it would be one more
    // for every program that lists them. Not there to be written to when the
    // machine has no IPv6.
    let ipv6 = format!("/proc/sys/net/ipv6/conf/{INTERFACE}/disable_ipv6");
    if Path::new(&ipv6).exists() {
        if let Err(e) = std::fs::write(&ipv6, "1") {
            eprintln!("{INTERFACE} has IPv6, which it has no use for: {e}");
        }
    }

    // Any socket will do to ask through.
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let set = |what: &str, which: libc::c_ulong, request: &mut libc::ifreq| {
        // SAFETY: each `which` below takes an `ifreq` with the member set that
        // is set there.
        let done = unsafe { libc::ioctl(socket.as_raw_fd(), which as _, request) };
        if done < 0 {
            return Err(std::io::Error::last_os_error()).context(what.to_owned());
        }
        Ok(())
    };
    let mut mtu = named();
    mtu.ifr_ifru.ifru_mtu = request.mtu.into();
    set("its MTU", libc::SIOCSIFMTU as _, &mut mtu)?;
    let mut address = named();
    address.ifr_ifru.ifru_addr = sockaddr(request.address);
    set("its address", libc::SIOCSIFADDR as _, &mut address)?;
    let mut mask = named();
    mask.ifr_ifru.ifru_netmask = sockaddr(Ipv4Addr::new(255, 255, 255, 0));
    set("its netmask", libc::SIOCSIFNETMASK as _, &mut mask)?;
    let mut flags = named();
    flags.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as _;
    set("bring it up", libc::SIOCSIFFLAGS as _, &mut flags)
}

fn named() -> libc::ifreq {
    // SAFETY: an `ifreq` is numbers and a union of them, and all zeroes is one.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(INTERFACE.bytes()) {
        *to = from as _;
    }
    request
}

fn sockaddr(address: Ipv4Addr) -> libc::sockaddr {
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(address.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: a `sockaddr_in` is a `sockaddr` of the same size, by design.
    unsafe { std::mem::transmute(address) }
}

/// Have systemd-resolved ask the tunnel for its names, and for no others.
///
/// It forgets all of this with the interface.
fn take_names(request: &Request) -> anyhow::Result<()> {
    if request.names.is_empty() {
        return Ok(());
    }
    let server = request.name_server.to_string();
    // `~`: asked there for what is under it, and not added to what is typed.
    let names: Vec<String> = request
        .names
        .iter()
        .map(|name| format!("~{name}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    // First what it is not for, so that it is not asked for a moment.
    resolvectl("default-route", &["no"])?;
    // What this machine asks of its other name servers is none of ours: it
    // speaks neither, and nothing between could listen or change an answer.
    resolvectl("dnsovertls", &["no"])?;
    resolvectl("dnssec", &["no"])?;
    resolvectl("llmnr", &["no"])?;
    resolvectl("mdns", &["no"])?;
    resolvectl("domain", &names)?;
    resolvectl("dns", &[&server])
}

fn resolvectl(what: &str, values: &[&str]) -> anyhow::Result<()> {
    let done = Command::new("/usr/bin/resolvectl")
        .args([what, INTERFACE])
        .args(values)
        .env_clear()
        .output()
        .context("this machine has no systemd-resolved (run resolvectl)")?;
    ensure!(
        done.status.success(),
        "systemd-resolved did not take it (resolvectl {what}): {}",
        String::from_utf8_lossy(&done.stderr).trim()
    );
    Ok(())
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

    /// Root too, which can have a tunnel without asking.
    #[test]
    fn only_who_is_named_may_ask() {
        let config = Config {
            users: vec!["nobody-has-this-name".to_owned(), "daemon".to_owned()],
            names: Vec::new(),
        };
        assert_eq!(uid_of("root"), Some(0));
        let daemon = uid_of("daemon").expect("every Linux has one");
        assert!(config.check_user(daemon).is_ok());
        for other in [0, daemon + 1, u32::MAX] {
            assert!(config.check_user(other).is_err(), "{other}");
        }
    }

    /// The end of the whole path, up to where root would be needed.
    #[test]
    fn whoever_is_not_named_is_told_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let ask = |config: &Path| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let refused = format!("{:#}", answer(&theirs, config).unwrap_err());
            let mut said = String::new();
            drop(theirs);
            std::io::Read::read_to_string(&mut &ours, &mut said).unwrap();
            let reply: Reply = serde_json::from_str(&said).unwrap();
            assert_eq!(reply, Reply::Refused(refused.clone()));
            refused
        };
        assert!(ask(&path).contains("nobody has been allowed"), "no file");
        std::fs::write(&path, EXAMPLE).unwrap();
        assert!(ask(&path).contains("not among those"));
    }

    #[test]
    fn a_tunnel_is_in_its_range_and_whole() {
        let bad = |change: fn(&mut Request)| {
            let mut request = request();
            change(&mut request);
            check(&request, &config(&[])).is_err()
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
