//! Whether this process may write its TLS secrets to `SSLKEYLOGFILE`.
//!
//! **Off until a program's own `main` calls [`allow`], and no library does.**
//! These crates are published, and plenty of developers keep `SSLKEYLOGFILE`
//! set in their shell for a browser. If the libraries acted on it by
//! themselves, every program built on them would write its secrets there
//! without asking. The portal and camera binaries opt in (through
//! `isekai_link_utils::allow_sslkeylogfile`); the phone FFIs do not.
//!
//! The flag lives here, at the bottom of the crate graph, because the
//! connectors to the Proxy are built here ([`crate::transport`],
//! [`crate::bind`]) and this crate cannot see `isekai-link-utils`.

use std::sync::atomic::{AtomicBool, Ordering};

static ALLOWED: AtomicBool = AtomicBool::new(false);

/// Let this process act on `SSLKEYLOGFILE`, for the rest of its life.
pub fn allow() {
    ALLOWED.store(true, Ordering::Relaxed);
}

/// Whether [`allow`] has been called.
///
/// **Every connection that is about to write the file asks this first**, so
/// this is where the one-time `warn!` lives: the first time it answers `true`
/// with `SSLKEYLOGFILE` set, it says where the secrets go. Not every writer
/// could say it -- the connectors to Identity and the Proxy hand the file to
/// `h3-util`, which opens it itself and logs only at `info!`.
pub fn allowed() -> bool {
    let allowed = ALLOWED.load(Ordering::Relaxed);
    if allowed && let Some(path) = std::env::var_os("SSLKEYLOGFILE").filter(|p| !p.is_empty()) {
        static ANNOUNCED: std::sync::Once = std::sync::Once::new();
        ANNOUNCED.call_once(|| {
            tracing::warn!(
                "SSLKEYLOGFILE is set: TLS secrets are written to {}",
                std::path::Path::new(&path).display()
            )
        });
    }
    allowed
}
