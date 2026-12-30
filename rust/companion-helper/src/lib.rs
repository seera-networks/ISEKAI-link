//! Opening ISEKAI Companion's tunnel, which only root may
//! (`docs/companion_tunnel_plan.md` §6.2).
//!
//! ```text
//!   companion (the user)            companion-helper (root)
//!     Request  ───────────────────▶  may this user? may it have these names?
//!                                    make the TUN, its address, its names
//!     the TUN itself  ◀────────────  and leave
//! ```
//!
//! **The tunnel is handed over and not kept.** No packet passes through the
//! helper, and nothing it set up outlives the tunnel: the device is gone with
//! the last descriptor of it, and its address, its route and its names with
//! the device. So there is nothing to undo, however the user's side ends.
//!
//! (Whoever holds a TUN device may also tell the kernel to keep it. Companion
//! does not, and one that somebody else has left is taken away when the next
//! tunnel is asked for.)
#![cfg(target_os = "linux")]

pub mod protocol;
pub mod routes;
pub mod setup;

/// Where the helper is asked, unless told otherwise.
pub const SOCKET: &str = "/run/isekai-companion.sock";

/// Who may ask, and for what: written by the administrator.
pub const CONFIG: &str = "/etc/isekai-companion.toml";

/// The domain anybody who may have a tunnel may have the names of. It is of no
/// use to anything else: `.internal` is set aside, and this part of it is ours.
pub const DOMAIN: &str = "isekai.internal";
