//! Private-key file handling for the CLI (`PUBLIC_API.md` §6, `STATE_MODELS.md`, NK-CRYPTO-058).
//!
//! Reading refuses any file with a group or other permission bit set (`mode & 0o077 != 0`), checked with `fstat` on
//! the **open descriptor** so that the check and the read refer to the same file. Input is bounded with
//! `take(limit + 1)`. Writing creates the file with mode `0600` and `O_CREAT | O_EXCL`; an existing path is
//! refused. Unix only: on other platforms both functions return `UnsupportedOperation` (no weaker fallback).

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
    use std::os::unix::fs::PermissionsExt;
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
    use std::io::Write;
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
    f.write_all(bytes)
        .map_err(|_| Error::new(ErrorKind::InvalidKey, "private key file cannot be written"))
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
