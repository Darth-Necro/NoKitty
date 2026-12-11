//! File handling for the CLI: bounded reads, exclusive creation, and cleanup of the outputs of a command that
//! fails part-way. No cryptography is performed here.
//!
//! Guarantees, with the test that covers each:
//!
//! - An input path that is not a regular file (directory, FIFO, socket, device) is refused *before* it is opened,
//!   so a FIFO that has no writer cannot block the process inside `open(2)`. Symbolic links are followed, as for
//!   any input path, and the file they lead to is checked. Tests: directory, FIFO, link to a regular file and
//!   link to a FIFO. There is no test for devices or sockets in this module (`keyfile` tests a socket).
//! - Input is bounded: the size is checked on the open descriptor and the read itself is limited with
//!   `take(limit + 1)`, which also holds if the file grows after the check. Test: the exact limit. The growth
//!   case is by construction and has no test.
//! - Outputs are created exclusively (`O_EXCL`); an existing path is never overwritten, truncated or followed.
//!   A public output that could not be written, or could not be flushed to stable storage, is removed.
//!   Tests: the removal logic with injected failures here, and the real `write_new` against a real
//!   `RLIMIT_FSIZE` failure in `tests/output_cleanup.rs` (needs a native OpenSSL, so it is `#[ignore]`d).
//! - A command with a public output and a secret output creates the public one first and the secret one last. If
//!   the secret cannot be created the public output is removed again. After any error that the command returns,
//!   no secret file exists and no output exists without its counterpart.
//!
//! Limitations:
//!
//! - The regular-file test and the `open(2)` that follows are two system calls, so a path replaced by a FIFO
//!   between them (which needs write access to the containing directory) can still block the process. Closing
//!   that window needs `O_NONBLOCK`, which `std` does not expose portably.
//! - Cleanup is best effort. The message says when a partial file or the public output could not be removed.
//! - "After any returned error" excludes a process that is killed. Killed between the two creations it leaves the
//!   public output only; killed during the secret write it can leave a partial mode-0600 secret file, which
//!   then blocks a retry (`O_EXCL`) until the user deletes it.
//! - Without private-key-file support (non-Unix) every secret output is refused, so the public output is created
//!   and removed again before the command fails. That platform is not built or run in CI.

use super::Failure;
use nokitty::{Error, ErrorKind, keyfile};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

/// Refuse anything that is not a regular file before it is opened. Symbolic links are followed.
fn require_regular_file(path: &str) -> Result<(), Failure> {
    let meta = std::fs::metadata(path)
        .map_err(|e| Failure::input(format!("cannot open {path:?}: {}", e.kind())))?;
    if !meta.is_file() {
        return Err(Failure::input(format!("{path:?} is not a regular file")));
    }
    Ok(())
}

/// Read at most `limit` bytes of a regular file. The type is checked before the file is opened and the size
/// through `metadata()` on the open descriptor; the read itself is bounded with `take(limit + 1)`, which defeats
/// growth between the check and the read.
pub(super) fn read_bounded(path: &str, limit: usize) -> Result<Vec<u8>, Failure> {
    require_regular_file(path)?;
    let f = File::open(path)
        .map_err(|e| Failure::input(format!("cannot open {path:?}: {}", e.kind())))?;
    let meta = f
        .metadata()
        .map_err(|e| Failure::input(format!("cannot stat {path:?}: {}", e.kind())))?;
    if !meta.is_file() {
        return Err(Failure::input(format!("{path:?} is not a regular file")));
    }
    if usize::try_from(meta.len()).map_or(true, |n| n > limit) {
        return Err(Failure::from(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "input file exceeds the limit",
        )));
    }
    let mut buf = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Failure::input(format!("cannot read {path:?}: {}", e.kind())))?;
    if buf.len() > limit {
        return Err(Failure::from(Error::new(
            ErrorKind::ResourceLimitExceeded,
            "input file exceeds the limit",
        )));
    }
    Ok(buf)
}

/// A newly created output that is pushed to stable storage once it is written, so that write errors which only
/// surface at that point (network file systems, quotas) are reported instead of being lost when the handle drops.
trait Output: Write {
    fn finish(&mut self) -> io::Result<()>;
}

impl Output for File {
    fn finish(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

/// Create a public output file exclusively (`O_EXCL`): an existing file is never overwritten. If the file is
/// created but cannot be written and flushed completely, it is removed.
pub(super) fn write_new(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    write_exclusive(path, bytes, |p| {
        OpenOptions::new().write(true).create_new(true).open(p)
    })
}

/// `write_new` with the creation step passed in, so that the failure paths can be exercised without a full disk.
fn write_exclusive<W: Output>(
    path: &str,
    bytes: &[u8],
    create: impl FnOnce(&str) -> io::Result<W>,
) -> Result<(), Failure> {
    let mut w = create(path)
        .map_err(|e| Failure::input(format!("cannot create {path:?}: {}", e.kind())))?;
    write_or_remove(&mut w, path, bytes)
}

/// Write `bytes` and `finish`; on failure remove `path`, which the caller has just created, and say whether that
/// worked.
fn write_or_remove<W: Output>(w: &mut W, path: &str, bytes: &[u8]) -> Result<(), Failure> {
    let Err(e) = w.write_all(bytes).and_then(|()| w.finish()) else {
        return Ok(());
    };
    let outcome = if std::fs::remove_file(path).is_ok() {
        "the partial file was removed"
    } else {
        "the partial file could not be removed"
    };
    Err(Failure::input(format!(
        "cannot write {path:?}: {}; {outcome}",
        e.kind()
    )))
}

/// Create a secret output file: exclusive, mode 0600 (`keyfile`).
pub(super) fn write_secret(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    keyfile::create_private_key_file(Path::new(path), bytes).map_err(Failure::from)
}

/// Create a public output and then a secret output (key pair, or ciphertext and shared secret).
///
/// The public file is created first and the secret last. If the public file cannot be created nothing else is
/// written, so no secret exists to be orphaned. If the secret cannot be created the public file, which this call
/// created, is removed again. On success both exist.
pub(super) fn write_public_then_secret(
    public_path: &str,
    public: &[u8],
    secret_path: &str,
    secret: &[u8],
) -> Result<(), Failure> {
    write_public_then_secret_with(public_path, public, secret_path, secret, |path| {
        std::fs::remove_file(path)
    })
}

/// `write_public_then_secret` with the removal step passed in, so that a removal that fails can be exercised.
fn write_public_then_secret_with(
    public_path: &str,
    public: &[u8],
    secret_path: &str,
    secret: &[u8],
    remove_public: impl FnOnce(&str) -> io::Result<()>,
) -> Result<(), Failure> {
    write_new(public_path, public)?;
    write_secret(secret_path, secret).map_err(|mut failure| {
        let outcome = if remove_public(public_path).is_ok() {
            "was removed"
        } else {
            "could not be removed"
        };
        failure.message = format!(
            "{}; the public output {public_path:?} {outcome}",
            failure.message
        );
        failure
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    /// A scratch directory that is removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "nk-cli-fileio-{}-{}-{tag}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let made = std::fs::create_dir(&dir);
            assert!(made.is_ok(), "cannot create {}: {made:?}", dir.display());
            Scratch(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn exists(path: &str) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    fn mkfifo(path: &str) {
        let made = std::process::Command::new("mkfifo")
            .args(["-m", "600", path])
            .status();
        assert!(
            made.is_ok_and(|s| s.success()),
            "the `mkfifo` utility is required by this test"
        );
    }

    /// Run `f` on another thread. A call that blocks is reported as `None` after ten seconds, instead of hanging
    /// the whole test run; the blocked reader is then released through `fifo` so that the thread does not
    /// outlive the test.
    fn within_deadline<T: Send + 'static>(
        fifo: &str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        let got = rx.recv_timeout(Duration::from_secs(10)).ok();
        if got.is_none() {
            // Opening the other end completes the rendezvous that the stuck `open(2)` is waiting for.
            let _ = OpenOptions::new().read(true).write(true).open(fifo);
        }
        got
    }

    /// Stands in for a created output: accepts `accept` bytes and then fails; `finish` fails if `sync_fails`.
    struct Sink {
        accept: usize,
        sync_fails: bool,
    }

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.accept == 0 {
                return Err(io::Error::other("disk full"));
            }
            let n = buf.len().min(self.accept);
            self.accept -= n;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Output for Sink {
        fn finish(&mut self) -> io::Result<()> {
            if self.sync_fails {
                Err(io::Error::other("deferred write error"))
            } else {
                Ok(())
            }
        }
    }

    /// A `create` step that really creates the file exclusively, so that its removal is observable, and then
    /// hands out `sink` in place of the file handle.
    fn creating(sink: Sink) -> impl FnOnce(&str) -> io::Result<Sink> {
        move |path| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map(|_| sink)
        }
    }

    // ------------------------------------------------------------------------------------- reading

    #[test]
    fn a_regular_file_is_read_and_the_limit_is_exact() {
        let dir = Scratch::new("limit");
        let path = dir.path("in.bin");
        std::fs::write(&path, [7u8; 10]).unwrap();
        assert_eq!(read_bounded(&path, 10).unwrap(), vec![7u8; 10]);
        let failure = read_bounded(&path, 9).unwrap_err();
        assert_eq!(
            failure.code,
            i32::from(ErrorKind::ResourceLimitExceeded.exit_code())
        );
    }

    #[test]
    fn a_missing_input_is_reported_as_cannot_open() {
        let dir = Scratch::new("missing");
        let failure = read_bounded(&dir.path("absent"), 10).unwrap_err();
        assert!(
            failure.message.starts_with("cannot open "),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_directory_is_refused_as_not_a_regular_file() {
        let dir = Scratch::new("dir");
        let sub = dir.path("sub");
        std::fs::create_dir(&sub).unwrap();
        let failure = read_bounded(&sub, 10).unwrap_err();
        assert!(
            failure.message.contains("is not a regular file"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_fifo_is_refused_without_blocking_in_open() {
        let dir = Scratch::new("fifo");
        let fifo = dir.path("pipe");
        mkfifo(&fifo);
        let probe = fifo.clone();
        let failure = within_deadline(&fifo, move || read_bounded(&probe, 1024))
            .expect("read_bounded blocked in open(2) on a FIFO that has no writer")
            .unwrap_err();
        assert!(
            failure.message.contains("is not a regular file"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_symbolic_link_is_followed_to_a_regular_file_but_not_to_a_fifo() {
        let dir = Scratch::new("symlink");
        let (target, link) = (dir.path("target"), dir.path("link"));
        std::fs::write(&target, b"abc").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(read_bounded(&link, 10).unwrap(), b"abc");

        let fifo = dir.path("pipe");
        mkfifo(&fifo);
        let to_fifo = dir.path("to-pipe");
        std::os::unix::fs::symlink(&fifo, &to_fifo).unwrap();
        let failure = within_deadline(&fifo, move || read_bounded(&to_fifo, 10))
            .expect("read_bounded blocked in open(2) on a link to a FIFO")
            .unwrap_err();
        assert!(
            failure.message.contains("is not a regular file"),
            "{}",
            failure.message
        );
    }

    // ------------------------------------------------------------------------------------- writing

    #[test]
    fn write_new_never_overwrites_an_existing_file() {
        let dir = Scratch::new("excl");
        let path = dir.path("out");
        write_new(&path, b"first").unwrap();
        let failure = write_new(&path, b"second").unwrap_err();
        assert!(
            failure.message.starts_with("cannot create "),
            "{}",
            failure.message
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
    }

    #[test]
    fn a_failed_write_removes_the_partial_output() {
        let dir = Scratch::new("partial");
        let path = dir.path("out.bin");
        let sink = Sink {
            accept: 3,
            sync_fails: false,
        };
        let failure = write_exclusive(&path, b"signature", creating(sink)).unwrap_err();
        assert!(
            failure.message.starts_with("cannot write "),
            "{}",
            failure.message
        );
        assert!(
            failure.message.contains("the partial file was removed"),
            "{}",
            failure.message
        );
        assert!(!exists(&path), "the partial output must be removed");
    }

    #[test]
    fn an_error_that_only_surfaces_at_flush_is_not_reported_as_success() {
        let dir = Scratch::new("deferred");
        let path = dir.path("out.bin");
        let sink = Sink {
            accept: 100,
            sync_fails: true,
        };
        let failure = write_exclusive(&path, b"signature", creating(sink)).unwrap_err();
        assert!(
            failure.message.contains("the partial file was removed"),
            "{}",
            failure.message
        );
        assert!(
            !exists(&path),
            "an output that could not be flushed must be removed"
        );
    }

    #[test]
    fn a_complete_write_leaves_the_file_in_place() {
        let dir = Scratch::new("complete");
        let path = dir.path("out.bin");
        let sink = Sink {
            accept: 100,
            sync_fails: false,
        };
        write_exclusive(&path, b"signature", creating(sink)).unwrap();
        assert!(exists(&path));
    }

    #[test]
    fn a_partial_file_that_cannot_be_removed_is_reported_as_such() {
        let dir = Scratch::new("stuck");
        // The path does not exist, so `remove_file` fails: the message must not claim a removal.
        let gone = dir.path("no-such-directory/out.bin");
        let mut sink = Sink {
            accept: 0,
            sync_fails: false,
        };
        let failure = write_or_remove(&mut sink, &gone, b"signature").unwrap_err();
        assert!(
            failure.message.contains("could not be removed"),
            "{}",
            failure.message
        );
        assert!(!failure.message.contains("was removed"));
    }

    // ------------------------------------------------------------------ public output, then secret

    #[test]
    fn both_outputs_are_created_and_only_the_secret_is_private() {
        let dir = Scratch::new("pair-ok");
        let (public, secret) = (dir.path("k.pub"), dir.path("k.key"));
        write_public_then_secret(&public, b"PUBLIC", &secret, b"SECRET").unwrap();
        assert_eq!(std::fs::read(&public).unwrap(), b"PUBLIC");
        assert_eq!(std::fs::read(&secret).unwrap(), b"SECRET");
        assert_eq!(
            std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn an_existing_public_output_means_no_secret_is_ever_written() {
        let dir = Scratch::new("pair-public-exists");
        let (public, secret) = (dir.path("k.pub"), dir.path("k.key"));
        std::fs::write(&public, b"keep me").unwrap();
        let failure = write_public_then_secret(&public, b"new", &secret, b"SECRET").unwrap_err();
        assert!(
            failure.message.starts_with("cannot create "),
            "{}",
            failure.message
        );
        assert_eq!(std::fs::read(&public).unwrap(), b"keep me");
        assert!(
            !exists(&secret),
            "a secret must not be written when the public output cannot be created"
        );
    }

    #[test]
    fn a_secret_that_cannot_be_created_removes_the_public_output() {
        let dir = Scratch::new("pair-secret-fails");
        let (public, secret) = (dir.path("k.pub"), dir.path("k.key"));
        std::fs::write(&secret, b"existing secret").unwrap();
        let failure = write_public_then_secret(&public, b"PUBLIC", &secret, b"NEW").unwrap_err();
        assert!(
            failure.message.contains("was removed"),
            "{}",
            failure.message
        );
        assert!(!exists(&public), "the public output must not be orphaned");
        assert_eq!(
            std::fs::read(&secret).unwrap(),
            b"existing secret",
            "an existing secret must not be touched"
        );

        // The secret's directory does not exist: same outcome.
        let unreachable = dir.path("no-such-directory/k.key");
        let failure =
            write_public_then_secret(&public, b"PUBLIC", &unreachable, b"NEW").unwrap_err();
        assert_ne!(failure.code, 0);
        assert!(!exists(&public), "the public output must not be orphaned");
    }

    #[test]
    fn a_public_output_that_cannot_be_removed_is_reported_as_such() {
        let dir = Scratch::new("pair-stuck");
        let (public, secret) = (dir.path("k.pub"), dir.path("k.key"));
        std::fs::write(&secret, b"existing secret").unwrap();
        let failure = write_public_then_secret_with(&public, b"PUBLIC", &secret, b"NEW", |_| {
            Err(io::Error::other("injected removal failure"))
        })
        .unwrap_err();
        assert!(
            failure.message.contains("could not be removed"),
            "{}",
            failure.message
        );
        assert!(!failure.message.contains("was removed"));
        assert!(
            exists(&public),
            "the injected removal did nothing, so the file is still there, as the message says"
        );
    }

    #[test]
    fn naming_one_path_for_both_outputs_leaves_nothing_behind() {
        let dir = Scratch::new("pair-same");
        let both = dir.path("same");
        let failure = write_public_then_secret(&both, b"PUBLIC", &both, b"SECRET").unwrap_err();
        assert_ne!(failure.code, 0);
        assert!(!exists(&both), "neither output may remain");
    }
}
