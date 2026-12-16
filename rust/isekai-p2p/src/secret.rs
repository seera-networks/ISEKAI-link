//! Writing long-lived secrets to disk.
//!
//! Two things live here that a plain `fs::write` does not give:
//!
//! **The permissions are set before the content exists.** Writing and then
//! calling `set_permissions` leaves a window — however short — in which the
//! file holds a private key or a refresh token and is readable by anyone on the
//! machine. Creating it `0600` closes that window rather than narrowing it.
//!
//! **The replacement is atomic.** A write interrupted partway leaves a
//! truncated file where a valid one used to be; for a token store that means the
//! next start finds unreadable JSON and asks the operator to sign in again, and
//! for a key it means the Endpoint's identity is gone. Writing a temporary file
//! beside the target and renaming over it means the target is either the old
//! contents or the new ones.
//!
//! **The rename is flushed too.** A rename is a change to the directory, and
//! until the directory reaches the disk a crash can bring back the old name --
//! the old contents, after a caller has already acted on the new ones. That
//! matters most for the key history (`key_continuity`): a statement published
//! and then lost locally can only be signed again, and a second statement for
//! the same step is a fork. So the directory is synced after the rename, where
//! the platform allows it.
//!
//! **Windows is not covered by the first part.** `set_permissions` there only
//! toggles the read-only flag, and restricting the ACL needs the Win32 security
//! APIs. The file inherits the directory's ACL instead, so on Windows the
//! protection is whatever the containing directory provides — which is the same
//! situation the Endpoint key beside it has always been in, and worth fixing for
//! both together rather than for one.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

/// Write `contents` to `path`, owner-only and atomically.
pub fn write_secret(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let temp = write_temp(path, contents)?;
    std::fs::rename(&temp, path)
        .with_context(|| format!("failed to move {} into place", temp.display()))?;
    sync_dir(path);
    Ok(())
}

/// Write `contents` to `path` **only if nothing is there yet**, owner-only and
/// atomically. `Ok(false)` means something already was, and it is untouched.
///
/// **For a value two processes may both try to create**, where the second
/// must take the first's rather than replace it: an Endpoint key, whose ID is
/// written next to it and has to be derived from the key that stayed. The
/// temporary file is hard-linked to the name, which fails if the name exists
/// -- an exclusive create that still never shows a half-written file.
///
/// A filesystem without hard links falls back to the rename, and with it to
/// last-writer-wins.
pub fn create_secret(path: &Path, contents: &[u8]) -> anyhow::Result<bool> {
    let temp = write_temp(path, contents)?;
    let linked = std::fs::hard_link(&temp, path);
    match linked {
        Ok(()) => {
            let _ = std::fs::remove_file(&temp);
            sync_dir(path);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&temp);
            Ok(false)
        }
        Err(_) => {
            std::fs::rename(&temp, path)
                .with_context(|| format!("failed to move {} into place", temp.display()))?;
            sync_dir(path);
            Ok(true)
        }
    }
}

/// Flush the directory `path` is in, so that a rename into it survives a
/// crash.
///
/// **Best effort.** The file itself is already on disk; what a failure here
/// risks is the old name coming back after a crash, and failing the write over
/// that would report as lost a value that is in place. Windows cannot open a
/// directory this way, and does not need to: its rename is journaled with the
/// file system's metadata.
fn sync_dir(path: &Path) {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
            tracing::debug!("could not flush {}: {e}", dir.display());
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// The contents, written owner-only and flushed to a temporary file beside
/// `path`.
fn write_temp(path: &Path, contents: &[u8]) -> anyhow::Result<PathBuf> {
    let temp = temp_beside(path);
    write_temp_at(&temp, contents)?;
    Ok(temp)
}

fn write_temp_at(temp: &Path, contents: &[u8]) -> anyhow::Result<()> {
    // Any leftover from an interrupted earlier write: `create_new` below fails
    // on an existing file, which is what makes the mode it asks for binding.
    let _ = std::fs::remove_file(temp);

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    {
        use std::io::Write as _;
        let mut file = options
            .open(temp)
            .with_context(|| format!("failed to create {}", temp.display()))?;
        file.write_all(contents)
            .with_context(|| format!("failed to write {}", temp.display()))?;
        // Before the rename, or a crash can leave the name pointing at content
        // that never reached the disk.
        file.sync_all()
            .with_context(|| format!("failed to flush {}", temp.display()))?;
    }
    Ok(())
}

/// A temporary name in the same directory, so the rename stays on one
/// filesystem — across filesystems it is a copy, and no longer atomic.
fn temp_beside(path: &Path) -> PathBuf {
    // **The process and a counter**, so that two writers in one process --
    // two threads making the same key -- do not share one temporary file.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.{n}.tmp", std::process::id()));
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("isekai-secret-{}-{name}", std::process::id()))
    }

    #[test]
    fn writes_the_contents() {
        let path = scratch("plain");
        let _ = std::fs::remove_file(&path);
        write_secret(&path, b"shhh").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"shhh");
        let _ = std::fs::remove_file(&path);
    }

    /// Replacing has to work as often as writing does — a token store is
    /// rewritten on every refresh.
    #[test]
    fn replaces_an_existing_file() {
        let path = scratch("replace");
        let _ = std::fs::remove_file(&path);
        write_secret(&path, b"first").unwrap();
        write_secret(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        let _ = std::fs::remove_file(&path);
    }

    /// The permissions come from the create, so they hold for the contents and
    /// not just for the moment afterwards.
    #[cfg(unix)]
    #[test]
    fn the_file_is_owner_only_from_the_start() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = scratch("mode");
        let _ = std::fs::remove_file(&path);
        write_secret(&path, b"secret").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode was {:o}", mode & 0o777);
        // And a replacement does not widen it back.
        write_secret(&path, b"secret again").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode was {:o}", mode & 0o777);
        let _ = std::fs::remove_file(&path);
    }

    /// A temporary left by an interrupted write must not stop the next one.
    #[test]
    fn a_leftover_temporary_does_not_block_the_write() {
        let path = scratch("leftover");
        let _ = std::fs::remove_file(&path);
        // The name is not predictable from outside any more (it carries a
        // counter), so the leftover is placed at a name given to the writer.
        let temp = scratch("leftover.tmp");
        std::fs::write(&temp, b"junk").unwrap();
        write_temp_at(&temp, b"fresh").unwrap();
        assert_eq!(std::fs::read(&temp).unwrap(), b"fresh");
        let _ = std::fs::remove_file(&temp);
    }

    #[test]
    fn create_secret_does_not_replace_what_is_there() {
        let path = scratch("create");
        let _ = std::fs::remove_file(&path);
        assert!(create_secret(&path, b"first").unwrap());
        assert!(!create_secret(&path, b"second").unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with(&*path.file_name().unwrap().to_string_lossy())
                    && name.ends_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0, "the temporary file is removed");
        std::fs::remove_file(&path).unwrap();
    }
}
