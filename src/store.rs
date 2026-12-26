//! Safe file handling: open with change tracking, atomic verified save.
//!
//! Save protocol (crash at any point leaves either the old or the new file,
//! never a truncated one):
//!
//! 1. Do all crypto in memory first, including any hardware-key challenge.
//! 2. Decrypt-verify the new bytes in memory against the in-memory model.
//! 3. Re-read the file on disk; if its SHA-256 differs from what we opened,
//!    write our edits to a 0600 Time-Machine-excluded `.kpt-conflict-*` file.
//! 4. Backup: with `backups = N > 0`, the current disk bytes become `.kpt.bak`
//!    (existing slots shift up to the first gap; skipped when `.kpt.bak`
//!    already equals them); after a KDF/cipher change made in kpt, they become
//!    a new unique `.kpt-prev-<ts>-<id>.kdbx` (always).
//! 5. Stage the new vault to a temp file (O_EXCL, 0600, fsync / `F_FULLFSYNC`),
//!    re-check disk SHA-256, then rename over target and fsync the directory.
//!
//! kpt never deletes a file next to the vault (rotation overwrites only its
//! own oldest slot). A save refused at step 3 changes nothing; one refused
//! later keeps at most one valid shift, and a retry never shifts again. Old
//! copies (`.kpt.orig` from older kpt, `.kpt.bak*` outside the rotation,
//! `.kpt-prev-*`) and crash-left vault temps are only reported (`save_note`).
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::crypto::sha256;
use crate::error::{io_at, Error, Result};
use crate::format::Database;
use crate::kdf::KdfLimits;
use crate::keys::CompositeKey;

pub struct OpenFile {
    pub path: PathBuf,
    pub db: Database,
    disk_hash: [u8; 32],
    disk_cipher: crate::crypto::OuterCipher,
    disk_kdf: crate::kdf::Kdf,
    pub dirty: bool,
    pub read_only: bool,
    /// Set by a save that changed KDF/cipher: the kept pre-change copy.
    pub kept_copy: Option<PathBuf>,
}

pub const MAX_DB_FILE: u64 = 1 << 30;
pub const MAX_BACKUPS: usize = 10;

pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = crate::fsio::open_read_nonblocking(path).map_err(io_at(path))?;
    let meta = f.metadata().map_err(io_at(path))?;
    if !meta.is_file() {
        return Err(Error::Other(format!("{} is not a regular file", path.display())));
    }
    if meta.len() > MAX_DB_FILE {
        return Err(Error::Limit("database file larger than 1 GiB".into()));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0).min(MAX_DB_FILE as usize);
    let mut buf = Vec::with_capacity(cap);
    f.take(MAX_DB_FILE + 1).read_to_end(&mut buf).map_err(io_at(path))?;
    if buf.len() as u64 > MAX_DB_FILE {
        return Err(Error::Limit("database file larger than 1 GiB".into()));
    }
    Ok(buf)
}

fn is_read_only(path: &Path, legacy_kdbx3: bool) -> bool {
    if legacy_kdbx3 {
        return true;
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::metadata(path).map(|m| m.permissions().readonly()).unwrap_or(false)
        || !can_write_path(path)
        || !can_write_path(parent)
}

impl OpenFile {
    pub fn open(path: &Path, key: CompositeKey, limits: &KdfLimits) -> Result<OpenFile> {
        // Resolve symlinks once: saves replace the real file (rename over a
        // symlink would otherwise replace the link with a regular file).
        let real = fs::canonicalize(path).map_err(io_at(path))?;
        let path = real.as_path();
        let data = read_bounded(path)?;
        let disk_hash = sha256(&[&data]);
        let db = Database::open(&data, key, limits)?;
        let read_only = is_read_only(path, db.legacy_kdbx3);
        let disk_cipher = db.header.cipher;
        let disk_kdf = db.header.kdf.clone();
        Ok(OpenFile {
            path: path.to_path_buf(),
            db,
            disk_hash,
            disk_cipher,
            disk_kdf,
            dirty: false,
            read_only,
            kept_copy: None,
        })
    }

    pub fn reload(&mut self, limits: &KdfLimits) -> Result<bool> {
        let data = read_bounded(&self.path)?;
        let disk_hash = sha256(&[&data]);
        if !self.dirty && disk_hash == self.disk_hash {
            self.read_only = is_read_only(&self.path, self.db.legacy_kdbx3);
            return Ok(false);
        }
        self.db.reload(&data, limits)?;
        self.disk_hash = disk_hash;
        self.disk_cipher = self.db.header.cipher;
        self.disk_kdf = self.db.header.kdf.clone();
        self.dirty = false;
        self.kept_copy = None;
        self.read_only = is_read_only(&self.path, self.db.legacy_kdbx3);
        Ok(true)
    }

    pub fn save_conflict_copy(&mut self) -> Result<PathBuf> {
        if self.read_only {
            return Err(Error::Other("database is read-only".into()));
        }
        let saved_dict = self.db.header.kdf_dict.clone();
        let res = (|| -> Result<PathBuf> {
            let (bytes, t) = self.db.save_kdbx4_verified()?;
            self.db.verify_bytes(&bytes, &t)?;
            self.db.reconfirm_written(&bytes)?;
            self.write_unique_excluded(self.conflict_path(), || self.conflict_path(), &bytes)
        })();
        if res.is_err() {
            self.db.header.kdf_dict = saved_dict;
        }
        res
    }

    /// SHA-256 of the file as last read or written by this session.
    pub fn disk_hash(&self) -> [u8; 32] {
        self.disk_hash
    }

    /// True if the file on disk no longer matches what we loaded.
    pub fn changed_on_disk(&self) -> bool {
        match read_bounded(&self.path) {
            Ok(d) => sha256(&[&d]) != self.disk_hash,
            Err(_) => true,
        }
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut n = self.path.file_name().unwrap_or_default().to_os_string();
        n.push(suffix);
        self.path.with_file_name(n)
    }

    fn conflict_path(&self) -> PathBuf {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.sibling(&format!(".kpt-conflict-{ts}-{}.kdbx", hex::encode(crate::rng::bytes::<3>())))
    }

    fn prev_path(&self) -> PathBuf {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.sibling(&format!(".kpt-prev-{ts}-{}.kdbx", hex::encode(crate::rng::bytes::<3>())))
    }

    fn slot(&self, i: usize) -> PathBuf {
        if i == 0 {
            self.backup_path()
        } else {
            self.sibling(&format!(".kpt.bak.{i}"))
        }
    }

    fn write_unique_excluded(
        &self,
        first_dest: PathBuf,
        next_dest: impl FnMut() -> PathBuf,
        data: &[u8],
    ) -> Result<PathBuf> {
        let tmp = stage_atomic_opts(&first_dest, data, None, true)?;
        commit_unique_atomic(&tmp, first_dest, next_dest)
    }

    fn rotate(&self, backups: usize) -> Result<()> {
        let top =
            (0..backups).find(|&i| fs::symlink_metadata(self.slot(i)).is_err()).unwrap_or(backups.saturating_sub(1));
        for i in 0..=top {
            let s = self.slot(i);
            if fs::symlink_metadata(&s).is_ok_and(|m| m.is_dir()) {
                return Err(Error::Other(format!("refusing to overwrite directory at {}", s.display())));
            }
        }
        for i in (1..=top).rev() {
            let to = self.slot(i);
            fs::rename(self.slot(i - 1), &to).map_err(io_at(&to))?;
        }
        Ok(())
    }

    fn backup_is_current(&self, current: &[u8]) -> bool {
        use std::io::Read;
        let p = self.backup_path();
        #[cfg(unix)]
        let f = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(&p)
        };
        #[cfg(not(unix))]
        let f = {
            if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                return false;
            }
            File::open(&p)
        };
        let Ok(f) = f else { return false };
        let Ok(m) = f.metadata() else { return false };
        if !m.is_file() || m.len() != current.len() as u64 {
            return false;
        }
        let mut buf = Vec::with_capacity(current.len());
        if f.take(current.len() as u64 + 1).read_to_end(&mut buf).is_err() {
            return false;
        }
        buf == current
    }

    pub fn backup_path(&self) -> PathBuf {
        let mut n = self.path.file_name().unwrap_or_default().to_os_string();
        n.push(".kpt.bak");
        self.path.with_file_name(n)
    }

    pub fn save(&mut self) -> Result<()> {
        self.save_with_backups(0)
    }

    pub fn save_with_backups(&mut self, backups: usize) -> Result<()> {
        let saved_cipher = self.db.header.cipher;
        let saved_compressed = self.db.header.compressed;
        let saved_kdf = self.db.header.kdf.clone();
        let saved_dict = self.db.header.kdf_dict.clone();
        let r = self.save_inner(backups.min(MAX_BACKUPS));
        if r.is_err() {
            self.db.header.cipher = saved_cipher;
            self.db.header.compressed = saved_compressed;
            self.db.header.kdf = saved_kdf;
            self.db.header.kdf_dict = saved_dict;
        }
        r
    }

    pub fn stale_copies(&self, backups: usize) -> Vec<PathBuf> {
        let backups = backups.min(MAX_BACKUPS);
        let mut v = vec![self.sibling(".kpt.orig")];
        if backups == 0 {
            v.push(self.backup_path());
        }
        v.retain(|p| fs::symlink_metadata(p).is_ok());
        let Some(base_os) = self.path.file_name() else { return v };
        let Some(Ok(rd)) = self.path.parent().map(fs::read_dir) else { return v };
        let mut bak_extra: Vec<(usize, PathBuf)> = vec![];
        let mut other: Vec<PathBuf> = vec![];
        for e in rd.flatten() {
            let p = e.path();
            if self.kept_copy.as_ref() == Some(&p) {
                continue;
            }
            let fname = e.file_name();
            if let Some(suf) = strip_exact_prefix(&fname, base_os, false) {
                if let Some(idx_s) = suf.strip_prefix(".kpt.bak.") {
                    if let Ok(idx) = idx_s.parse::<usize>() {
                        if idx >= backups.max(1) && idx_s.bytes().all(|b| b.is_ascii_digit()) {
                            bak_extra.push((idx, p));
                        }
                    }
                } else if is_prev_name(suf) || is_conflict_name(suf) {
                    other.push(p);
                }
            } else if let Some(suf) = strip_exact_prefix(&fname, base_os, true) {
                if let Some(mid) = suf.strip_suffix(".tmp") {
                    if is_crash_tmp_mid(mid) {
                        other.push(p);
                    }
                }
            }
        }
        bak_extra.sort_by_key(|(i, _)| *i);
        v.extend(bak_extra.into_iter().map(|(_, p)| p));
        other.sort();
        v.extend(other);
        v
    }

    /// One line for the user after a save: the kept pre-crypto-change copy and
    /// any old copies kpt leaves alone. Empty when there is nothing to say.
    pub fn save_note(&self, backups: usize) -> String {
        let name =
            |p: &Path| p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned());
        let mut parts = vec![];
        if let Some(p) = &self.kept_copy {
            parts.push(format!(
                "previous file kept as {} (delete it once the vault opens on your other devices)",
                name(p)
            ));
        }
        let stale = self.stale_copies(backups);
        if let Some(first) = stale.first() {
            let more = if stale.len() > 1 { format!(" +{}", stale.len() - 1) } else { String::new() };
            parts.push(format!("old copies left untouched: {}{more} (delete by hand when sure)", name(first)));
        }
        parts.join("; ")
    }

    fn recheck_disk(&self, tmps: &[&Path], bytes: &[u8]) -> Result<()> {
        let changed = read_bounded(&self.path).map(|d| sha256(&[&d]) != self.disk_hash);
        if !matches!(changed, Ok(false)) {
            for t in tmps {
                let _ = fs::remove_file(t);
            }
        }
        if changed? {
            let side = self.write_unique_excluded(self.conflict_path(), || self.conflict_path(), bytes)?;
            return Err(Error::ConflictKept(side.display().to_string()));
        }
        Ok(())
    }

    fn save_inner(&mut self, backups: usize) -> Result<()> {
        if self.read_only {
            if self.db.legacy_kdbx3 {
                return Err(Error::Unsupported(
                    "read-only: KDBX 3.1 file (upgrade it to KDBX 4 in KeePassXC first)".into(),
                ));
            }
            return Err(Error::Other(format!("{} is read-only; not replacing it", self.path.display())));
        }
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let meta = fs::metadata(&self.path).map_err(io_at(&self.path))?;
        if meta.permissions().readonly() || !can_write_path(&self.path) || !can_write_path(parent) {
            return Err(Error::Other(format!("{} is read-only; not replacing it", self.path.display())));
        }
        if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Other("interrupted".into()));
        }
        let (bytes, transformed) = self.db.save_kdbx4_verified()?;
        self.db.verify_bytes(&bytes, &transformed)?;
        drop(transformed);
        self.db.reconfirm_written(&bytes)?;
        if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Other("interrupted".into()));
        }
        let _dir_lock = lock_dir_best_effort(parent)?;
        cleanup_stale_tmp(&self.path);
        let current = read_bounded(&self.path)?;
        if sha256(&[&current]) != self.disk_hash {
            let side = self.write_unique_excluded(self.conflict_path(), || self.conflict_path(), &bytes)?;
            return Err(Error::ConflictKept(side.display().to_string()));
        }
        let crypto_changed = self.db.header.cipher != self.disk_cipher || self.db.header.kdf != self.disk_kdf;
        let bak = if crypto_changed {
            Some(self.prev_path())
        } else if backups > 0 && !self.backup_is_current(&current) {
            Some(self.backup_path())
        } else {
            None
        };
        let tmp = stage_atomic(&self.path, &bytes, Some(&self.path))?;
        fault("after-tmp-fsync");
        let bak_tmp = match &bak {
            Some(dest) => match stage_atomic_tag(dest, &current, None, true, ".bk") {
                Ok(t) => Some(t),
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
            },
            None => None,
        };
        fault("after-backup-stage");
        let staged: Vec<&Path> = std::iter::once(tmp.as_path()).chain(bak_tmp.as_deref()).collect();
        self.recheck_disk(&staged, &bytes)?;
        let mut kept = None;
        if let (Some(dest), Some(btmp)) = (bak, &bak_tmp) {
            let r = if crypto_changed { Ok(()) } else { self.rotate(backups) };
            fault("after-rotate");
            let commit_r = r.and_then(|()| {
                if crypto_changed {
                    commit_unique_atomic(btmp, dest, || self.prev_path()).map(|p| {
                        kept = Some(p);
                    })
                } else {
                    commit_atomic(btmp, &dest)
                }
            });
            if let Err(e) = commit_r {
                let _ = fs::remove_file(btmp);
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            fault("after-backup-commit");
        }
        #[cfg(test)]
        tests::BEFORE_COMMIT.with(|h| {
            if let Some(f) = &*h.borrow() {
                f(&self.path)
            }
        });
        self.recheck_disk(&[&tmp], &bytes)?;
        if let Err(e) = commit_atomic(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fault("after-rename");
        self.kept_copy = kept;
        self.disk_hash = sha256(&[&bytes]);
        self.disk_cipher = self.db.header.cipher;
        self.disk_kdf = self.db.header.kdf.clone();
        self.dirty = false;
        Ok(())
    }
}

/// Debug builds only (like `--yubikey-mock`): `KPT_FAULT=<step>` SIGKILLs the
/// process at that save step, for crash-consistency tests. No-op in release.
pub(crate) fn fault(step: &str) {
    #[cfg(debug_assertions)]
    if std::env::var("KPT_FAULT").is_ok_and(|v| v == step) {
        unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
        }
    }
    #[cfg(not(debug_assertions))]
    let _ = step;
}

fn cleanup_stale_tmp(db: &Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (Some(dir), Some(base_os)) = (db.parent(), db.file_name()) else { return };
    let Ok(rd) = fs::read_dir(dir) else { return };
    let euid = unsafe { libc::geteuid() };
    for e in rd.flatten() {
        let fname = e.file_name();
        let Some(rest) = strip_exact_prefix(&fname, base_os, true) else { continue };
        let Some(rest) = rest.strip_suffix(".bk.tmp") else { continue };
        let Some((mid, hex)) = rest.rsplit_once('.') else { continue };
        if !(mid == ".kpt.bak" || is_prev_name(mid)) || !is_hex_lower(hex, 12) {
            continue;
        }
        let Ok(m) = fs::symlink_metadata(e.path()) else { continue };
        if !m.is_file() || m.uid() != euid || (m.permissions().mode() & 0o7733) != 0o600 {
            continue;
        }
        let old = m.modified().ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d.as_secs() > 600);
        if old {
            let _ = fs::remove_file(e.path());
        }
    }
}

fn strip_exact_prefix<'a>(name: &'a std::ffi::OsStr, base: &std::ffi::OsStr, leading_dot: bool) -> Option<&'a str> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = name.as_bytes();
        let bytes = if leading_dot { bytes.strip_prefix(b".")? } else { bytes };
        let rest = bytes.strip_prefix(base.as_bytes())?;
        std::str::from_utf8(rest).ok()
    }
    #[cfg(not(unix))]
    {
        let s = name.to_str()?;
        let b = base.to_str()?;
        let s = if leading_dot { s.strip_prefix('.')? } else { s };
        s.strip_prefix(b)
    }
}

fn is_hex_lower(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_ts_id_kdbx(mid: &str, prefix: &str) -> bool {
    let Some(r) = mid.strip_prefix(prefix).and_then(|r| r.strip_suffix(".kdbx")) else { return false };
    let Some((ts, id)) = r.split_once('-') else { return false };
    !ts.is_empty() && ts.bytes().all(|b| b.is_ascii_digit()) && is_hex_lower(id, 6)
}

fn is_prev_name(mid: &str) -> bool {
    is_ts_id_kdbx(mid, ".kpt-prev-")
}

fn is_conflict_name(mid: &str) -> bool {
    is_ts_id_kdbx(mid, ".kpt-conflict-")
}

fn is_crash_tmp_mid(mid: &str) -> bool {
    if let Some(hex) = mid.strip_prefix('.') {
        if is_hex_lower(hex, 12) {
            return true;
        }
    }
    mid.rsplit_once('.').is_some_and(|(head, hex)| is_conflict_name(head) && is_hex_lower(hex, 12))
}

#[cfg(unix)]
fn lock_dir_best_effort(dir: &Path) -> Result<Option<File>> {
    lock_dir_with_timeout(dir, std::time::Duration::from_secs(15))
}

#[cfg(unix)]
fn lock_dir_with_timeout(dir: &Path, timeout: std::time::Duration) -> Result<Option<File>> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let Ok(f) = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(dir) else {
        return Ok(None);
    };
    let start = crate::clock::MonoTime::now();
    loop {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(f));
        }
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => {
                if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(Error::Other("interrupted".into()));
                }
                if start.elapsed() >= timeout {
                    return Err(Error::Other(
                        "another kpt save is in progress in this directory; retry shortly".into(),
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            _ => return Ok(None),
        }
    }
}

#[cfg(not(unix))]
fn lock_dir_best_effort(_dir: &Path) -> Result<Option<File>> {
    Ok(None)
}

#[cfg(unix)]
fn full_sync(f: &File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        loop {
            let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_FULLFSYNC) };
            if r == 0 {
                return Ok(());
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
    }
    loop {
        match f.sync_all() {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

pub fn write_atomic(target: &Path, data: &[u8], perm_src: Option<&Path>) -> Result<()> {
    let tmp = stage_atomic_opts(target, data, perm_src, false)?;
    let r = commit_atomic(&tmp, target);
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

pub fn write_atomic_excluded(target: &Path, data: &[u8]) -> Result<()> {
    let tmp = stage_atomic_opts(target, data, None, true)?;
    let r = commit_atomic(&tmp, target);
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Best-effort macOS Time Machine exclusion set directly on an open file
/// descriptor prior to atomic rename (avoids post-write backup window and
/// symlink swap races). Uses the standard binary property list encoding of
/// `"com.apple.backupd"` required by `backupd`.
#[cfg(target_os = "macos")]
fn fexclude_from_backup(f: &File) {
    use std::os::unix::io::AsRawFd;
    // `bplist00` representation of the string "com.apple.backupd" (61 bytes;
    // validated by `plutil -lint -` and `plutil -p -`).
    const TM_EXCLUDE_BPLIST: [u8; 61] = [
        0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x5f, 0x10, 0x11, 0x63, 0x6f, 0x6d, 0x2e, 0x61, 0x70, 0x70,
        0x6c, 0x65, 0x2e, 0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0x64, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c,
    ];
    unsafe {
        libc::fsetxattr(
            f.as_raw_fd(),
            c"com.apple.metadata:com_apple_backup_excludeItem".as_ptr(),
            TM_EXCLUDE_BPLIST.as_ptr().cast::<libc::c_void>(),
            TM_EXCLUDE_BPLIST.len(),
            0,
            0,
        );
    }
}

#[cfg(not(target_os = "macos"))]
fn fexclude_from_backup(_f: &File) {}

/// Non-mutating write-permission check (`access(W_OK)`): never opens the file
/// with `O_WRONLY`, avoiding spurious `IN_CLOSE_WRITE` events for KeePassXC/sync.
#[cfg(unix)]
fn can_write_path(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(not(unix))]
fn can_write_path(_path: &Path) -> bool {
    true
}

fn sync_parent_dir(target: &Path) {
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if let Ok(d) = File::open(dir) {
        let _ = full_sync(&d);
    }
}

fn commit_atomic(tmp: &Path, target: &Path) -> Result<()> {
    fs::rename(tmp, target).map_err(io_at(target))?;
    sync_parent_dir(target);
    Ok(())
}

fn link_exclusive(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    match fs::hard_link(tmp, dest) {
        Ok(()) => {
            let _ = fs::remove_file(tmp);
            sync_parent_dir(dest);
            Ok(())
        }
        Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENOTSUP | libc::ENOSYS | libc::EXDEV)) => {
            if fs::symlink_metadata(dest).is_ok() {
                return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "already exists"));
            }
            fs::rename(tmp, dest)?;
            sync_parent_dir(dest);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn commit_unique_atomic(tmp: &Path, first_dest: PathBuf, mut next_dest: impl FnMut() -> PathBuf) -> Result<PathBuf> {
    let mut dest = first_dest;
    for _ in 0..16 {
        match link_exclusive(tmp, &dest) {
            Ok(()) => return Ok(dest),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => dest = next_dest(),
            Err(e) => {
                let _ = fs::remove_file(tmp);
                return Err(io_at(&dest)(e));
            }
        }
    }
    let _ = fs::remove_file(tmp);
    Err(Error::Other("could not allocate unique sibling filename".into()))
}

fn stage_atomic(target: &Path, data: &[u8], perm_src: Option<&Path>) -> Result<PathBuf> {
    stage_atomic_opts(target, data, perm_src, false)
}

fn stage_atomic_opts(target: &Path, data: &[u8], perm_src: Option<&Path>, exclude_backup: bool) -> Result<PathBuf> {
    stage_atomic_tag(target, data, perm_src, exclude_backup, "")
}

/// `tag` = ".bk" marks backup-staging temps (`.<name>.<hex>.bk.tmp`), the only
/// temps stale-cleanup may remove; no vault temp can carry that tail.
fn stage_atomic_tag(
    target: &Path,
    data: &[u8],
    perm_src: Option<&Path>,
    exclude_backup: bool,
    tag: &str,
) -> Result<PathBuf> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let base = target.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mode =
        perm_src.and_then(|p| fs::metadata(p).ok()).map(|m| (m.permissions().mode() & 0o644) | 0o600).unwrap_or(0o600);
    let mut tmp: Option<PathBuf> = None;
    let mut file = None;
    for _ in 0..16 {
        let suffix = hex::encode(crate::rng::bytes::<6>());
        let p = dir.join(format!(".{base}.{suffix}{tag}.tmp"));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p) {
            Ok(f) => {
                tmp = Some(p);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_at(target)(e)),
        }
    }
    let (tmp, mut f) = match (tmp, file) {
        (Some(t), Some(f)) => (t, f),
        _ => return Err(Error::Other("could not create temp file".into())),
    };
    let res = (|| -> Result<()> {
        if exclude_backup {
            fexclude_from_backup(&f);
            #[cfg(target_os = "macos")]
            {
                use std::os::unix::io::AsRawFd;
                // Keep exported sensitive plaintext out of macOS Unified Buffer Cache.
                let _ = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_NOCACHE, 1) };
            }
        }
        f.write_all(data)?;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(mode)) {
            if !matches!(e.raw_os_error(), Some(libc::EPERM | libc::ENOTSUP | libc::ENOSYS)) {
                return Err(e.into());
            }
        }
        full_sync(&f)?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

pub fn create_new(path: &Path, name: &str, key: CompositeKey, kdf: crate::kdf::Kdf) -> Result<()> {
    create_new_with_cipher(path, name, key, crate::crypto::OuterCipher::ChaCha20, kdf).map(|_| ())
}

pub fn create_new_with_cipher(
    path: &Path,
    name: &str,
    key: CompositeKey,
    cipher: crate::crypto::OuterCipher,
    kdf: crate::kdf::Kdf,
) -> Result<Option<u32>> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(Error::Other(format!("{} already exists", path.display())));
    }
    let mut db = Database::new_empty_with_cipher(name, key, cipher, kdf)?;
    let (bytes, t) = db.save_kdbx4_verified()?;
    db.verify_bytes(&bytes, &t)?;
    db.reconfirm_written(&bytes)?;
    let pinned_serial = db.key.pinned_yubikey_serial();
    let tmp = stage_atomic_opts(path, &bytes, None, false)?;
    match link_exclusive(&tmp, path) {
        Ok(()) => Ok(pinned_serial),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            Err(Error::Other(format!("{} already exists", path.display())))
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(io_at(path)(e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::Kdf;
    use std::cell::RefCell;

    type Hook = Option<Box<dyn Fn(&Path)>>;
    thread_local! {
        pub(super) static BEFORE_COMMIT: RefCell<Hook> = const { RefCell::new(None) };
    }

    fn key() -> CompositeKey {
        CompositeKey::new().with_password(b"race")
    }

    /// Another program saves while kpt is writing its backups: its file must
    /// survive and kpt's edits must land in a conflict side file (before the
    /// fix the late writer was silently overwritten and was not in .kpt.bak).
    #[test]
    fn concurrent_write_during_backups_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("r.kdbx");
        create_new(&p, "r", key(), Kdf::Aes { rounds: 1 }).unwrap();
        let mut f = OpenFile::open(&p, key(), &KdfLimits::default()).unwrap();
        let g = f.db.root_group_path().unwrap();
        f.db.add_entry(&g, &[("Title", "mine")]).unwrap();
        BEFORE_COMMIT.with(|h| *h.borrow_mut() = Some(Box::new(|p: &Path| fs::write(p, b"theirs").unwrap())));
        let r = f.save();
        BEFORE_COMMIT.with(|h| *h.borrow_mut() = None);
        let side = match r {
            Err(Error::ConflictKept(s)) => PathBuf::from(s),
            other => panic!("expected ConflictKept, got {other:?}"),
        };
        assert_eq!(fs::read(&p).unwrap(), b"theirs", "concurrent writer overwritten");
        let s = OpenFile::open(&side, key(), &KdfLimits::default()).unwrap();
        assert!(s.db.entries(None, true).iter().any(|e| e.title == "mine"), "our edit lost");
    }

    #[test]
    fn cleanup_stale_tmp_handles_0644_but_skips_unsafe_or_readonly_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.kdbx");
        fs::write(&db, b"x").unwrap();
        let old_644 = dir.path().join(".v.kdbx.kpt.bak.0123456789ab.bk.tmp");
        let old_664 = dir.path().join(".v.kdbx.kpt.bak.abcdef012345.bk.tmp");
        let old_400 = dir.path().join(".v.kdbx.kpt.bak.111111111111.bk.tmp");
        let old_755 = dir.path().join(".v.kdbx.kpt.bak.222222222222.bk.tmp");
        let vault_tmp = dir.path().join(".v.kdbx.333333333333.tmp");
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for (p, mode) in
            [(&vault_tmp, 0o600), (&old_644, 0o644), (&old_664, 0o664), (&old_400, 0o400), (&old_755, 0o755)]
        {
            fs::write(p, b"t").unwrap();
            let ft = fs::File::options().write(true).open(p).unwrap();
            ft.set_modified(past).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        }
        cleanup_stale_tmp(&db);
        assert!(!old_644.exists(), "stale 0644 temp file should be cleaned up");
        assert!(old_664.exists(), "group-writable temp file must not be removed");
        assert!(old_400.exists(), "read-only 0400 file must not be removed");
        assert!(old_755.exists(), "executable 0755 file must not be removed");
        assert!(vault_tmp.exists(), "crash-left vault temp may hold the only copy of edits");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn write_atomic_excluded_sets_valid_time_machine_bplist_xattr() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("secret.png");
        write_atomic_excluded(&dest, b"payload").unwrap();
        let cpath = std::ffi::CString::new(dest.as_os_str().as_bytes()).unwrap();
        let mut buf = [0u8; 128];
        let n = unsafe {
            libc::getxattr(
                cpath.as_ptr(),
                c"com.apple.metadata:com_apple_backup_excludeItem".as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        assert_eq!(n, 61, "expected 61-byte bplist00 Time Machine exclusion xattr, got {n}");
        assert!(buf[..8] == *b"bplist00", "expected bplist00 header");
        assert!(buf[..61].windows(17).any(|w| w == b"com.apple.backupd"));
    }

    /// HistoryMaxItems=0 (KeePassXC: no history) drops existing history items on the next edit.
    #[test]
    fn history_max_items_zero_clears_history() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("h.kdbx");
        create_new(&p, "h", key(), Kdf::Aes { rounds: 1 }).unwrap();
        let mut f = OpenFile::open(&p, key(), &KdfLimits::default()).unwrap();
        let g = f.db.root_group_path().unwrap();
        let ep = f.db.add_entry(&g, &[("Title", "t")]).unwrap();
        let count = |f: &OpenFile| f.db.entry(&ep).unwrap().child("History").map_or(0, |h| h.elems().count());
        for i in 0..3 {
            f.db.edit_entry(&ep, |e, _| crate::db::set_field(e, "Notes", &format!("r{i}"), false)).unwrap();
        }
        assert_eq!(count(&f), 3);
        f.db.root.child_or_insert("Meta").set_child_text("HistoryMaxItems", "0");
        f.db.edit_entry(&ep, |e, _| crate::db::set_field(e, "Notes", "r9", false)).unwrap();
        assert_eq!(count(&f), 0, "HistoryMaxItems=0 kept old history items");
    }

    #[cfg(unix)]
    #[test]
    fn lock_dir_errors_when_held_past_timeout_instead_of_racing() {
        let dir = tempfile::tempdir().unwrap();
        let held = lock_dir_with_timeout(dir.path(), std::time::Duration::from_millis(100)).unwrap();
        assert!(held.is_some());
        let contended = lock_dir_with_timeout(dir.path(), std::time::Duration::from_millis(25));
        assert!(contended.is_err(), "expected busy error while dir flock is held, got {contended:?}");
        drop(held);
        assert!(lock_dir_with_timeout(dir.path(), std::time::Duration::from_millis(100)).unwrap().is_some());
    }
}
