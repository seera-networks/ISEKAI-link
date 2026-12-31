//! Opens ISEKAI Companion's tunnel for a user who may have one.
//!
//! On Linux it runs as root, for as long as one request takes: systemd starts it
//! with the connection as its standard input (`isekai-companion-helper.socket`).
//! On Windows it is a service.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux::main()
}

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    windows::main()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {
    eprintln!("Error: ISEKAI Companion's tunnel is for Linux and Windows only, so far");
    std::process::exit(1);
}

#[cfg(windows)]
mod windows {
    use std::fs::File;
    use std::io::Write as _;
    use std::path::PathBuf;

    use anyhow::Context as _;
    use argh::FromArgs;
    use companion_helper::config;
    use companion_helper::windows::service;

    /// Open ISEKAI Companion's tunnel for a user who may have one. A service,
    /// which its installer installs.
    #[derive(FromArgs)]
    struct Args {
        /// be the service. Only Windows can start it as one
        #[argh(switch)]
        service: bool,
        /// who may ask, and for which names. Default: helper.toml beside this
        /// program
        #[argh(option)]
        config: Option<PathBuf>,
        /// print a starter for --config and exit
        #[argh(switch)]
        example_config: bool,
        /// write --config, if it is not there yet. For installing it
        #[argh(switch)]
        new_config: bool,
        /// with --new-config: who may have a tunnel, with commas between them
        #[argh(option, default = "String::new()")]
        users: String,
        /// with --new-config: the real host names a tunnel may have, with commas
        /// between them
        #[argh(option, default = "String::new()")]
        names: String,
        /// remove what --new-config has written. For an installation that failed
        #[argh(switch)]
        undo_new_config: bool,
        /// remove what the service has left on this machine, its driver
        /// included, once it is stopped. For uninstalling it
        #[argh(switch)]
        clean_up: bool,
        /// print the version and exit
        #[argh(switch)]
        version: bool,
    }

    pub fn main() -> anyhow::Result<()> {
        let args: Args = argh::from_env();
        let config = match args.config {
            Some(config) => config,
            None => std::env::current_exe()?.with_file_name("helper.toml"),
        };
        if args.version {
            println!("companion-helper {}", env!("CARGO_PKG_VERSION"));
        } else if args.example_config {
            print!("{}", config::EXAMPLE);
        } else if args.new_config {
            // Looked at first: what is not to be used need not be right.
            if config.exists() {
                println!("{} stays as it is", config.display());
                return Ok(());
            }
            let text = config::filled_in(&args.users, &args.names)?;
            let written = File::create_new(&config).and_then(|mut file| {
                // One cut short would be taken for the administrator's own.
                file.write_all(text.as_bytes())
                    .inspect_err(|_| drop(std::fs::remove_file(&config)))
            });
            written.with_context(|| format!("write {}", config.display()))?;
        } else if args.undo_new_config {
            std::fs::remove_file(&config)
                .with_context(|| format!("remove {}", config.display()))?;
        } else if args.clean_up {
            service::clean_up()?;
        } else if args.service {
            service::run(config)?;
        } else {
            anyhow::bail!("this is a service, and Windows starts it. See --help");
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::ErrorKind;
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use anyhow::Context as _;
    use argh::FromArgs;
    use companion_helper::{config, setup, CONFIG};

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
            print!("{}", config::EXAMPLE);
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
