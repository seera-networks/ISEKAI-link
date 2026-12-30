//! ISEKAI Companion on a desktop: portal servers' services at addresses and
//! names of their own, connected to when something asks for one.
//!
//! The user's half (`docs/companion_tunnel_plan.md` §6). It has the keys and
//! speaks to the network; what needs root is `companion-helper`'s.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    linux::main().await
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Error: ISEKAI Companion is for Linux only, so far");
    std::process::exit(1);
}
