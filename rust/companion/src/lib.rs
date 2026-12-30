//! ISEKAI Companion's tunnel on Linux: which addresses it has, and having it
//! opened. The program around it is `main.rs`, and what becomes of its packets
//! is `companion-core`.
#![cfg(target_os = "linux")]

pub mod addresses;
pub mod names;

use std::net::{IpAddr, UdpSocket};
use std::path::Path;

use anyhow::Context as _;
use companion_core::fd::Device;
use companion_core::{Hosts, Settings};
use companion_helper::protocol::{self, Request};

/// A tunnel for `hosts`, from the helper at `socket`: the device, and why its
/// names cannot be asked for, if they cannot.
pub async fn open(
    socket: &Path,
    hosts: &Hosts,
    settings: &Settings,
) -> anyhow::Result<(Device, Option<String>)> {
    let request = Request {
        address: hosts.tunnel(),
        mtu: settings.mtu.try_into().context("the tunnel's MTU")?,
        name_server: hosts.name_server(),
        names: names::domains(hosts),
    };
    let socket = socket.to_owned();
    let tunnel = tokio::task::spawn_blocking(move || protocol::open(&socket, &request)).await??;
    tracing::info!(interface = %tunnel.interface, "the tunnel is open");
    Ok((Device::new(tunnel.device)?, tunnel.without_names))
}

/// Whether what is sent to `hosts` goes into the tunnel, which is open.
///
/// **Not a matter of the routes the helper has looked at.** A VPN may have
/// tables of its own and rules that put them first, for all traffic, and then
/// the hosts are looked for at the other end of it. So the kernel is asked
/// which way it would go, as this user.
pub fn check_way(hosts: &Hosts) -> anyhow::Result<()> {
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
         machine probably takes all traffic: `ip rule` lists what comes before the main table. \
         The hosts are out of reach until that range is left out of it, or it is turned off",
        hosts.network()
    )
}
