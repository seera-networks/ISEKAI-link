//! Opening ISEKAI Companion's tunnel, which only an administrator may
//! (`docs/companion_tunnel_plan.md` §6).
//!
//! ```text
//!   companion (the user)            companion-helper (root, or SYSTEM)
//!     Request  ───────────────────▶  may this user? may it have these names?
//!                                    make the TUN, its address, its names
//! ```
//!
//! **On Linux the tunnel is handed over and not kept.** No packet passes
//! through the helper, which leaves once it has answered, and nothing it set up
//! outlives the tunnel: the device is gone with the last descriptor of it, and
//! its address, its route and its names with the device. So there is nothing to
//! undo, however the user's side ends. (Whoever holds a TUN device may also tell
//! the kernel to keep it. Companion does not, and one that somebody else has
//! left is taken away when the next tunnel is asked for.)
//!
//! **On Windows it cannot be**, so the helper is a service and carries the
//! packets over the pipe it was asked on, without looking at them. The tunnel
//! is there for as long as the pipe is, and the service undoes what it set up.
#![cfg(any(target_os = "linux", windows))]

pub mod config;
pub mod protocol;
pub mod routes;
#[cfg(target_os = "linux")]
pub mod setup;
#[cfg(target_os = "linux")]
pub mod socket;
#[cfg(windows)]
pub mod windows;

/// Where the helper is asked, unless told otherwise.
#[cfg(target_os = "linux")]
pub const ASKED_AT: &str = "/run/isekai-companion.sock";
/// The same, a named pipe.
///
/// **Under a prefix only administrators and SYSTEM may create names in.** On an
/// ordinary name any user could stand first while the service is stopped, which
/// then could not start at all.
#[cfg(windows)]
pub const ASKED_AT: &str = r"\\.\pipe\ProtectedPrefix\Administrators\isekai-companion";

/// Who may ask, and for what: written by the administrator. On Windows it is
/// beside the helper, where only an administrator can write: in `%ProgramData%`
/// any user could have made it first.
#[cfg(target_os = "linux")]
pub const CONFIG: &str = "/etc/isekai-companion.toml";

/// The tunnel's interface. **One name, and so one tunnel**: two would answer
/// for the same names.
#[cfg(target_os = "linux")]
pub const INTERFACE: &str = "isekai0";
#[cfg(windows)]
pub const INTERFACE: &str = "ISEKAI Companion";

/// The domain anybody who may have a tunnel may have the names of. It is of no
/// use to anything else: `.internal` is set aside, and this part of it is ours.
pub const DOMAIN: &str = "isekai.internal";
