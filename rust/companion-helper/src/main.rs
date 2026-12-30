//! Opens ISEKAI Companion's tunnel for a user who may have one.
//!
//! Runs as root, for as long as one request takes: systemd starts it with the
//! connection as its standard input (`isekai-companion-helper.socket`).

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Error: ISEKAI Companion's tunnel is for Linux only, so far");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::ErrorKind;
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use anyhow::Context as _;
    use argh::FromArgs;
    use companion_helper::{setup, CONFIG};

    /// Open ISEKAI Companion's tunnel for a user who may have one. Runs as
    /// root, started by isekai-companion-helper.socket.
    #[derive(FromArgs)]
    struct Args {
        /// who may ask, and for which names. Default /etc/isekai-companion.toml
        #[argh(option, default = "PathBuf::from(CONFIG)")]
        config: PathBuf,
        /// print a starter for --config and exit
        #[argh(switch)]
        example_config: bool,
        /// listen here and answer one request after another, rather than the
        /// one on standard input. For a machine without systemd. **Anybody can
        /// connect to it**, and is then held to --config
        #[argh(option)]
        listen: Option<PathBuf>,
        /// print the version and exit
        #[argh(switch)]
        version: bool,
    }

    /// Listen at `path`, over the socket of one that has gone: stopping leaves
    /// its own there.
    fn listen(path: &Path) -> std::io::Result<UnixListener> {
        match UnixListener::bind(path) {
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                // **Only a socket that nobody answers at.** Any other file, and
                // a helper that is running, stay as they are.
                let left = UnixStream::connect(path)
                    .is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
                    && std::fs::symlink_metadata(path)?.file_type().is_socket();
                if !left {
                    return Err(e);
                }
                std::fs::remove_file(path)?;
                UnixListener::bind(path)
            }
            bound => bound,
        }
    }

    pub fn main() -> anyhow::Result<()> {
        let args: Args = argh::from_env();
        if args.version {
            println!("companion-helper {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        if args.example_config {
            print!("{}", setup::EXAMPLE);
            return Ok(());
        }
        let Some(path) = args.listen else {
            let connection = std::io::stdin();
            let connection = std::os::fd::AsFd::as_fd(&connection).try_clone_to_owned()?;
            return setup::answer(&UnixStream::from(connection), &args.config).context(
                "answer the request on standard input (isekai-companion-helper.socket starts this)",
            );
        };
        let listener = listen(&path).with_context(|| format!("listen at {}", path.display()))?;
        let anybody = std::os::unix::fs::PermissionsExt::from_mode(0o666);
        std::fs::set_permissions(&path, anybody)?;
        loop {
            let (connection, _) = listener.accept()?;
            if let Err(e) = setup::answer(&connection, &args.config) {
                eprintln!("refused: {e:#}");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_socket_left_behind_is_taken_over_and_nothing_else_is() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("helper.sock");
            let first = listen(&path).unwrap();
            assert!(listen(&path).is_err(), "one is running");
            drop(first);
            assert!(path.exists());
            listen(&path).unwrap();

            let file = dir.path().join("file");
            std::fs::write(&file, "kept").unwrap();
            assert!(listen(&file).is_err());
            assert_eq!(std::fs::read(&file).unwrap(), b"kept");
        }
    }
}
