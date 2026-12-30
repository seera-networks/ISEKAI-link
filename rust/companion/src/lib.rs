//! ISEKAI Companion's tunnel on Linux: which addresses it has, and having it
//! opened. The program around it is `main.rs`, and what becomes of its packets
//! is `companion-core`.
#![cfg(target_os = "linux")]

pub mod addresses;
pub mod names;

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
