//! Private-key file handling for the CLI (`PUBLIC_API.md` §6, `STATE_MODELS.md`, NK-CRYPTO-058).
//!
//! Reading refuses any file with a group or other permission bit set (`mode & 0o077 != 0`), checked with `fstat` on
//! the **open descriptor** so that the check and the read refer to the same file. A symbolic link is refused:
//! the path is inspected with `lstat` first, and the opened descriptor must name the same device and inode, so
//! a link swapped in between the two calls is detected. A path that is not a regular file (directory, FIFO,
//! socket, device) is refused from the `lstat` result, before `open`: opening a FIFO that has no writer blocks
//! the caller indefinitely, so the type has to be established first. Input is bounded with `take(limit + 1)`.
//!
//! Writing creates the file with mode `0600` and `O_CREAT | O_EXCL` (which does not follow a symbolic link in
//! the final component, even a dangling one); an existing path is refused. The data is flushed with `fsync`;
//! if writing or flushing fails, the partial file is removed, so a failure never leaves a truncated secret.
//!
//! Limitations: Unix only (on other platforms both functions return `UnsupportedOperation`; no weaker
//! fallback). File ownership is not checked (that needs `geteuid`, which `std` does not expose); a symbolic
//! link in a parent directory is followed, as with any path. The `lstat` and the `open` are two system calls: a
//! path replaced by a FIFO between them (which needs write access to the containing directory) can still block
//! the caller, because avoiding that needs `O_NONBLOCK`, which `std` does not expose portably.

use crate::errors::{Error, ErrorKind};
use crate::provider::Secret;
use std::path::Path;

/// Read a private-key file of at most `limit` bytes.
///
/// # Errors
/// `InvalidKey` ("private key file permissions too open") if `mode & 0o077 != 0`; `InvalidKey` for a non-regular
/// file or I/O failure; `ResourceLimitExceeded` if the file holds more than `limit` bytes.
#[cfg(unix)]
pub fn read_private_key_file(path: &Path, limit: usize) -> Result<Secret<Vec<u8>>, Error> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    let link = std::fs::symlink_metadata(path)
        .map_err(|_| Error::new(ErrorKind::InvalidKey, "private key file cannot be opened"))?;
    if link.file_type().is_symlink() {
        return Err(Error::new(
            ErrorKind::InvalidKey,
            "private key path is a symbolic link",
        ));
    }
    // Before `open`: a FIFO with no writer would block the caller there indefinitely.
    if !link.file_type().is_file() {
        return Err(Error::new(
            ErrorKind::InvalidKey,
            "private key path is not a regular file",
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|_| Error::new(ErrorKind::InvalidKey, "private key file cannot be opened"))?;
    let meta = file.metadata().map_err(|_| {
        Error::new(
            ErrorKind::InvalidKey,
            "private key file cannot be inspected",
        )
    })?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidKey,
            "private key path is not a regular file",
        ));
    }
    if meta.dev() != link.dev() || meta.ino() != link.ino() {
        return Err(Error::new(
            ErrorKind::InvalidKey,
            "private key path changed while it was opened",
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::InvalidKey,
            "private key file permissions too open",
        ));
    }
    let mut buf = Vec::new();
    let cap = u64::try_from(limit)
        .ok()
        .and_then(|l| l.checked_add(1))
        .ok_or(Error::new(ErrorKind::ResourceLimitExceeded, "limit"))?;
    let mut reader = file.take(cap);
    if reader.read_to_end(&mut buf).is_err() {
        zeroize::Zeroize::zeroize(&mut buf);
        return Err(Error::new(
            ErrorKind::InvalidKey,
            "private key file cannot be read",
        ));
    }
    if buf.len() > limit {
        zeroize::Zeroize::zeroize(&mut buf);
        return Err(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "private key file exceeds the input limit",
        ));
    }
    Ok(Secret::new(buf))
}

/// Create `path` with mode `0600` (`O_CREAT | O_EXCL`) and write `bytes`.
///
/// # Errors
/// `InvalidKey` ("output file exists or cannot be created") if the path exists or creation fails.
#[cfg(unix)]
pub fn create_private_key_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| {
            Error::new(
                ErrorKind::InvalidKey,
                "output file exists or cannot be created",
            )
        })?;
    write_or_remove(&mut f, path, bytes, std::fs::File::sync_all)
}

/// Write `bytes`, then `flush` (`fsync` for a file). On any failure remove `path`, so no partial secret
/// remains, and report the failure and whether the removal worked.
#[cfg(unix)]
fn write_or_remove<W: std::io::Write>(
    w: &mut W,
    path: &Path,
    bytes: &[u8],
    flush: impl FnOnce(&W) -> std::io::Result<()>,
) -> Result<(), Error> {
    if w.write_all(bytes).is_ok() && flush(w).is_ok() {
        return Ok(());
    }
    // Best effort. The file was created with mode 0600, and the message says if it is still there, because
    // `O_EXCL` then blocks a retry until the user deletes it.
    let message = if std::fs::remove_file(path).is_ok() {
        "private key file cannot be written; the partial file was removed"
    } else {
        "private key file cannot be written; the partial file could not be removed"
    };
    Err(Error::new(ErrorKind::InvalidKey, message))
}

/// Unsupported platform: refuse rather than weaken the check.
///
/// # Errors
/// Always `UnsupportedOperation`.
#[cfg(not(unix))]
pub fn read_private_key_file(_path: &Path, _limit: usize) -> Result<Secret<Vec<u8>>, Error> {
    Err(Error::new(
        ErrorKind::UnsupportedOperation,
        "private key files are supported on Unix only",
    ))
}

/// Unsupported platform: refuse rather than weaken the check.
///
/// # Errors
/// Always `UnsupportedOperation`.
#[cfg(not(unix))]
pub fn create_private_key_file(_path: &Path, _bytes: &[u8]) -> Result<(), Error> {
    Err(Error::new(
        ErrorKind::UnsupportedOperation,
        "private key files are supported on Unix only",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn tmp(tag: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        std::env::temp_dir().join(format!(
            "nk-keyfile-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ))
    }

    fn mode(p: &Path, m: u32) {
        let r = std::fs::set_permissions(p, std::fs::Permissions::from_mode(m));
        assert!(r.is_ok(), "set_permissions failed");
    }

    #[test]
    fn mode_0644_is_refused_and_0600_is_accepted() {
        let p = tmp("mode");
        std::fs::write(&p, b"key").unwrap();
        for bad in [0o644, 0o640, 0o604, 0o660, 0o666, 0o777, 0o601] {
            mode(&p, bad);
            let e = read_private_key_file(&p, 100).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidKey, "mode {bad:o}");
            assert!(e.to_string().contains("permissions too open"));
        }
        for ok in [0o600, 0o400] {
            mode(&p, ok);
            assert_eq!(
                read_private_key_file(&p, 100).unwrap().expose_secret(),
                b"key",
                "mode {ok:o}"
            );
        }
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn input_is_bounded_at_limit_plus_one() {
        let p = tmp("limit");
        std::fs::write(&p, [7u8; 11]).unwrap();
        mode(&p, 0o600);
        assert_eq!(
            read_private_key_file(&p, 11).unwrap().expose_secret().len(),
            11
        );
        assert_eq!(
            read_private_key_file(&p, 10).unwrap_err().kind(),
            ErrorKind::ResourceLimitExceeded
        );
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn non_regular_and_missing_paths_are_refused() {
        assert_eq!(
            read_private_key_file(Path::new("/"), 10)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidKey
        );
        assert_eq!(
            read_private_key_file(&tmp("missing"), 10)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidKey
        );
    }

    /// Run `f` on another thread. A call that blocks is reported as `None` after ten seconds, instead of hanging
    /// the whole test run; the reader stuck in `open(2)` is then released through `fifo` so that the thread does
    /// not outlive the test.
    fn within_deadline<T: Send + 'static>(
        fifo: &Path,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).ok();
        if got.is_none() {
            // Opening the other end completes the rendezvous that the stuck `open(2)` is waiting for.
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fifo);
        }
        got
    }

    // Miri cannot start a process (`posix_spawn` is an unsupported foreign function there), and a FIFO cannot be
    // made without one: `nokitty-core` has no `unsafe` and no dependency that could call `mkfifo(3)`. The test runs in
    // every ordinary `cargo test` run. The branch that refuses a non-regular file is the one that
    // `non_regular_and_missing_paths_are_refused` reaches with a directory, and that test runs under Miri.
    #[test]
    #[cfg_attr(miri, ignore = "Miri cannot spawn the `mkfifo` utility")]
    fn a_fifo_is_refused_before_it_is_opened() {
        // Mode 0600, so the only reason to refuse is the file type, not the permission check.
        let p = tmp("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&p)
            .status();
        assert!(
            made.is_ok_and(|s| s.success()),
            "the `mkfifo` utility is required by this test"
        );
        let probe = p.clone();
        let got = within_deadline(&p, move || read_private_key_file(&probe, 100));
        let _ = std::fs::remove_file(&p);
        let e = got
            .expect("read_private_key_file blocked in open(2) on a FIFO that has no writer")
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKey);
        assert!(e.to_string().contains("not a regular file"), "{e}");
    }

    /// Removes the path when dropped, so that a failing assertion does not leave the file behind.
    struct Cleanup(PathBuf);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    // Miri implements `socket(2)` for `AF_INET` and `AF_INET6` only, so it cannot create the Unix-domain socket that
    // this test binds. The directory case below is the same branch of `read_private_key_file`, and it is reached
    // under Miri by `non_regular_and_missing_paths_are_refused`. The test runs in every ordinary `cargo test` run.
    #[test]
    #[cfg_attr(miri, ignore = "Miri supports only AF_INET and AF_INET6 sockets")]
    fn directories_and_sockets_are_refused_as_not_regular_files() {
        let socket = tmp("socket");
        // A socket left by an earlier, aborted run would make `bind` fail with "address in use".
        let _ = std::fs::remove_file(&socket);
        let _cleanup = Cleanup(socket.clone());
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        for path in [Path::new("/"), socket.as_path()] {
            let e = read_private_key_file(path, 10).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidKey, "{}", path.display());
            assert!(
                e.to_string().contains("not a regular file"),
                "{}: {e}",
                path.display()
            );
        }
    }

    #[test]
    fn symbolic_links_are_refused_for_reading_and_writing() {
        let target = tmp("target");
        std::fs::write(&target, b"key").unwrap();
        mode(&target, 0o600);
        assert!(read_private_key_file(&target, 100).is_ok());
        let link = tmp("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = read_private_key_file(&link, 100).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKey);
        assert!(e.to_string().contains("symbolic link"));
        // O_EXCL refuses a link in the final component, dangling or not, and the target is untouched.
        assert!(create_private_key_file(&link, b"new").is_err());
        let dangling = tmp("dangling");
        std::os::unix::fs::symlink(tmp("nowhere"), &dangling).unwrap();
        assert!(create_private_key_file(&dangling, b"new").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"key");
        for p in [&link, &dangling, &target] {
            let _ = std::fs::remove_file(p);
        }
    }

    struct FailingWriter {
        accept: usize,
    }
    impl std::io::Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.accept == 0 {
                return Err(std::io::Error::other("disk full"));
            }
            let n = buf.len().min(self.accept);
            self.accept -= n;
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_or_flush_removes_the_partial_file() {
        let p = tmp("partial");
        std::fs::write(&p, b"par").unwrap();
        let e = write_or_remove(&mut FailingWriter { accept: 3 }, &p, b"secret", |_| Ok(()))
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKey);
        assert!(!p.exists(), "partial file must be removed");
        std::fs::write(&p, b"secret").unwrap();
        let e = write_or_remove(&mut FailingWriter { accept: 100 }, &p, b"secret", |_| {
            Err(std::io::Error::other("fsync failed"))
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKey);
        assert!(!p.exists(), "unflushed file must be removed");
        // Success leaves the file.
        std::fs::write(&p, b"").unwrap();
        assert!(
            write_or_remove(
                &mut FailingWriter { accept: 100 },
                &p,
                b"secret",
                |_| Ok(())
            )
            .is_ok()
        );
        assert!(p.exists());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_partial_file_that_cannot_be_removed_is_reported_as_such() {
        // The path does not exist, so the removal after the failed write fails too.
        let gone = tmp("no-such-directory").join("key");
        let e = write_or_remove(&mut FailingWriter { accept: 0 }, &gone, b"secret", |_| {
            Ok(())
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidKey);
        let text = e.to_string();
        assert!(text.contains("could not be removed"), "{text}");
        assert!(!text.contains("was removed"), "{text}");
    }

    #[test]
    fn creation_is_exclusive_and_mode_0600() {
        let p = tmp("create");
        create_private_key_file(&p, b"secret").unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            create_private_key_file(&p, b"other").unwrap_err().kind(),
            ErrorKind::InvalidKey
        );
        assert_eq!(
            std::fs::read(&p).unwrap(),
            b"secret",
            "existing file must not be overwritten"
        );
        assert_eq!(
            read_private_key_file(&p, 100).unwrap().expose_secret(),
            b"secret"
        );
        std::fs::remove_file(&p).unwrap();
    }
}
