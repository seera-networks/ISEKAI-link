//! ISEKAI Companion on a desktop: portal servers' services at addresses and
//! names of their own, connected to when something asks for one.
//!
//! The user's half (`docs/companion_tunnel_plan.md` §6). It has the keys and
//! speaks to the network; what needs an administrator's rights is `companion-helper`'s.

#[cfg(any(target_os = "linux", windows))]
mod desktop;

#[cfg(any(target_os = "linux", windows))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    desktop::main().await
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("Error: ISEKAI Companion is for Linux and Windows only, so far");
    std::process::exit(1);
}
