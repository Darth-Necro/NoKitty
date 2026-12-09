//! Bounded, symlink-refusing file reads for explicitly selected targets.

use std::io::Read;
use std::path::Path;

/// Largest input accepted (bytes). A certificate chain of 16 certificates fits with a wide margin.
pub const MAX_INPUT_BYTES: usize = 256 * 1024;

/// Why a target could not be read. Strings are stable report values.
pub(crate) type ReadError = &'static str;

/// Read a regular file of at most [`MAX_INPUT_BYTES`]. The path is `lstat`ed first and a symbolic link is
/// refused; on Unix the opened descriptor must be the same device and inode (a link swapped in between is
/// detected). The read itself is bounded with `take`, so growth after the size check cannot exceed the limit.
pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>, ReadError> {
    let link = std::fs::symlink_metadata(path).map_err(|e| io_reason(&e))?;
    if link.file_type().is_symlink() {
        return Err("symbolic-link-refused");
    }
    let file = std::fs::File::open(path).map_err(|e| io_reason(&e))?;
    let meta = file.metadata().map_err(|e| io_reason(&e))?;
    if !meta.is_file() {
        return Err("not-a-regular-file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != link.dev() || meta.ino() != link.ino() {
            return Err("path-changed-while-opening");
        }
    }
    if usize::try_from(meta.len()).map_or(true, |n| n > MAX_INPUT_BYTES) {
        return Err("exceeds-size-limit");
    }
    let mut buf = Vec::new();
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_reason(&e))?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err("exceeds-size-limit");
    }
    Ok(buf)
}

fn io_reason(e: &std::io::Error) -> ReadError {
    match e.kind() {
        std::io::ErrorKind::NotFound => "not-found",
        std::io::ErrorKind::PermissionDenied => "permission-denied",
        _ => "io-error",
    }
}
