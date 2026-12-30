//! ISEKAI Companion's tunnel on a desktop: which addresses it has, and having
//! it opened. The program around it is `main.rs`, and what becomes of its
//! packets is `companion-core`.
#![cfg(any(target_os = "linux", windows))]

pub mod addresses;
pub mod names;
#[cfg(windows)]
mod pipe;

use std::net::{IpAddr, UdpSocket};
use std::path::Path;

use anyhow::Context as _;
use companion_core::{Hosts, Settings};
use companion_helper::protocol::Request;

/// A tunnel's packets.
#[cfg(target_os = "linux")]
pub type Device = companion_core::fd::Device;
#[cfg(windows)]
pub type Device = pipe::Device;

/// A tunnel for `hosts`, from the helper that is asked at `helper`: the device,
/// and why its names cannot be asked for, if they cannot.
pub async fn open(
    helper: &Path,
    hosts: &Hosts,
    settings: &Settings,
) -> anyhow::Result<(Device, Option<String>)> {
    let request = Request {
        address: hosts.tunnel(),
        mtu: settings.mtu.try_into().context("the tunnel's MTU")?,
        name_server: hosts.name_server(),
        names: names::domains(hosts),
    };
    let (device, interface, without_names) = ask(helper, request).await?;
    tracing::info!(%interface, "the tunnel is open");
    Ok((device, without_names))
}

#[cfg(target_os = "linux")]
async fn ask(helper: &Path, request: Request) -> anyhow::Result<(Device, String, Option<String>)> {
    let helper = helper.to_owned();
    let asking =
        tokio::task::spawn_blocking(move || companion_helper::socket::open(&helper, &request));
    let tunnel = asking.await??;
    Ok((
        Device::new(tunnel.device)?,
        tunnel.interface,
        tunnel.without_names,
    ))
}

#[cfg(windows)]
use pipe::ask;

/// Whether what is sent to `hosts` goes into the tunnel, which is open.
///
/// **Not a matter of the routes the helper has looked at.** A VPN may take all
/// traffic before those count, by tables and rules of its own, and then the
/// hosts are looked for at the other end of it. So this machine is asked which
/// way it would go, as this user.
pub fn check_way(hosts: &Hosts) -> anyhow::Result<()> {
    const LIST: &str = match cfg!(windows) {
        true => "",
        false => ": `ip rule` lists what comes before the main table",
    };
    let from = || {
        // Connecting picks the way and sends nothing.
        let socket = UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
        socket.connect((hosts.name_server(), 53))?;
        socket.local_addr().map(|address| address.ip())
    };
    let elsewhere = match from() {
        Ok(from) if from == IpAddr::from(hosts.tunnel()) => return Ok(()),
        Ok(from) => format!("leaves from {from}"),
        Err(e) => format!("goes nowhere: {e}"),
    };
    anyhow::bail!(
        "what is sent to {}/24 does not go into the tunnel, but {elsewhere}. Another VPN on this \
         machine probably takes all traffic{LIST}. The hosts are out of reach until that range is \
         left out of it, or it is turned off",
        hosts.network()
    )
}
