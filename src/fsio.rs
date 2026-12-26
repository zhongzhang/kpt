//! Bounded, non-blocking reads of user-named files (keyfiles, `--notes-file`).

use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::WipeVec;

/// Opens `path` for reading without blocking on a FIFO (a pasted or typed
/// path must never freeze kpt while unlocked). O_NONBLOCK is a no-op for
/// regular files; callers reject non-regular files via `metadata()` after open.
pub fn open_read_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Reads a regular file safely into a zeroized buffer, enforcing `max_bytes`
/// on the opened file descriptor (avoids 32-bit `u64 -> usize` truncation and
/// metadata-to-read TOCTOU races).
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let f = open_read_nonblocking(path).map_err(crate::error::io_at(path))?;
    let meta = f.metadata().map_err(crate::error::io_at(path))?;
    if !meta.is_file() {
        return Err(Error::Other(format!("{} is not a regular file", path.display())));
    }
    if meta.len() > max_bytes as u64 {
        return Err(Error::Limit(format!("{} exceeds {} MiB file size limit", path.display(), max_bytes >> 20)));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0).min(max_bytes);
    let mut buf = WipeVec::with_capacity(cap);
    let mut limited = f.take(max_bytes as u64 + 1);
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = limited.read(&mut *chunk).map_err(crate::error::io_at(path))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    if buf.len() > max_bytes {
        return Err(Error::Limit(format!("{} exceeds {} MiB file size limit", path.display(), max_bytes >> 20)));
    }
    Ok(buf.into_zeroizing())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn read_bounded_file_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated path; mkfifo has no other preconditions.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(read_bounded_file(&fifo, 1024).is_err());
        });
        let rejected = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("read_bounded_file blocked on a FIFO");
        assert!(rejected, "FIFO must be rejected as not a regular file");
    }
}
