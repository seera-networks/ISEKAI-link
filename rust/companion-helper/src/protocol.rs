//! One request and one reply, each a line of JSON. How they travel, and the
//! tunnel with them, is each platform's own.

use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// The most either side reads. A few hundred names fit.
pub const MAX_LINE: usize = 64 * 1024;

/// How long the helper may take to answer: what takes the time is
/// systemd-resolved when it has yet to start, and Windows installing a driver.
pub const PATIENCE: Duration = Duration::from_secs(30);

/// How long whoever asks has to have asked.
pub const TO_ASK: Duration = Duration::from_secs(5);

/// The tunnel wanted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The tunnel's own address. All of its /24 goes into the tunnel.
    pub address: Ipv4Addr,
    pub mtu: u16,
    /// Where names are asked for: another address of the /24.
    pub name_server: Ipv4Addr,
    /// The names to be asked for there, each with all that is under it.
    pub names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// It is there, and with this message.
    Opened {
        interface: String,
        /// Why this machine does not ask the tunnel for its names, if it does
        /// not. The addresses work without.
        without_names: Option<String>,
    },
    Refused(String),
}
