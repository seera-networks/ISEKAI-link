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
pub fn allowed() -> bool {
    ALLOWED.load(Ordering::Relaxed)
}
