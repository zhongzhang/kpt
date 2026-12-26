//! Secret-holding buffers.
//!
//! `SecretBytes` owns a fixed-size heap allocation that is
//!  * best-effort `mlock`ed (never swapped) on Unix,
//!  * excluded from core dumps on Linux (`MADV_DONTDUMP`),
//!  * zeroized on drop, and
//!  * never resized (so no stale copies are left behind by reallocation).
//!
//! `Protected` holds a field value encrypted under a per-process session key
//! (ChaCha20 with a fresh random nonce per value), so that plaintext secrets
//! exist in memory only while they are being displayed, copied or saved.
//! This mirrors KeePass's in-memory protection and limits the CVE-2023-32784
//! class of memory-dump attacks. It is not a defence against an attacker who
//! can read process memory at will (that attacker can read the session key).

use std::fmt;
use std::sync::OnceLock;

use chacha20::cipher::{KeyIvInit, StreamCipher};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub struct SecretBytes {
    buf: Box<[u8]>,
    locked: bool,
}

impl SecretBytes {
    pub fn new(len: usize) -> Self {
        let buf = vec![0u8; len].into_boxed_slice();
        let locked = lock_region(buf.as_ptr(), buf.len());
        SecretBytes { buf, locked }
    }

    pub fn from_slice(data: &[u8]) -> Self {
        let mut s = Self::new(data.len());
        s.buf.copy_from_slice(data);
        s
    }

    /// Takes ownership of a Vec, copying into a locked buffer and wiping the Vec.
    pub fn from_vec(mut v: Vec<u8>) -> Self {
        let s = Self::from_slice(&v);
        v.zeroize();
        s
    }

    pub fn expose(&self) -> &[u8] {
        &self.buf
    }

    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Constant-time equality.
    pub fn ct_eq(&self, other: &[u8]) -> bool {
        self.buf.len() == other.len() && bool::from(self.buf.ct_eq(other))
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        SecretBytes::from_slice(&self.buf)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked {
            unlock_region(self.buf.as_ptr(), self.buf.len());
        }
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {}])", self.buf.len())
    }
}

#[cfg(unix)]
static LOCKED_PAGES: std::sync::Mutex<std::collections::BTreeMap<usize, usize>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[cfg(unix)]
fn page_size() -> Option<usize> {
    static PAGE: OnceLock<usize> = OnceLock::new();
    let p = *PAGE.get_or_init(|| {
        let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if v > 0 && (v as usize).is_power_of_two() {
            v as usize
        } else {
            0
        }
    });
    (p > 0).then_some(p)
}

#[cfg(unix)]
fn page_range(ptr: *const u8, len: usize) -> Option<(usize, usize, usize)> {
    if len == 0 {
        return None;
    }
    let page = page_size()?;
    let start = (ptr as usize) & !(page - 1);
    let end = (ptr as usize).saturating_add(len).saturating_add(page - 1) & !(page - 1);
    (end > start).then_some((start, end, page))
}

#[cfg(unix)]
fn lock_region(ptr: *const u8, len: usize) -> bool {
    let Some((start, end, page)) = page_range(ptr, len) else { return false };
    let mut map = LOCKED_PAGES.lock().unwrap_or_else(|e| e.into_inner());
    let mut locked_all = true;
    let mut p = start;
    while p < end {
        let count = map.entry(p).or_insert(0);
        if *count == 0 {
            // SAFETY: `[p, p + page)` covers part of a live allocation owned by the caller.
            unsafe {
                #[cfg(target_os = "linux")]
                {
                    libc::madvise(p as *mut libc::c_void, page, libc::MADV_DONTDUMP);
                }
                if libc::mlock(p as *const libc::c_void, page) != 0 {
                    locked_all = false;
                }
            }
        }
        *count += 1;
        p += page;
    }
    if !locked_all {
        // Roll back refcounts we incremented; unlock any page whose refcount returns to 0.
        let mut p = start;
        while p < end {
            if let Some(c) = map.get_mut(&p) {
                *c -= 1;
                if *c == 0 {
                    map.remove(&p);
                    unsafe {
                        libc::munlock(p as *const libc::c_void, page);
                    }
                }
            }
            p += page;
        }
        return false;
    }
    true
}

#[cfg(unix)]
fn unlock_region(ptr: *const u8, len: usize) {
    let Some((start, end, page)) = page_range(ptr, len) else { return };
    // Reference-counted per page so dropping a short-lived SecretBytes on the
    // same 16 KiB Apple Silicon nano-zone page never unlocks CompositeKey.parts.
    let mut map = LOCKED_PAGES.lock().unwrap_or_else(|e| e.into_inner());
    let mut p = start;
    while p < end {
        if let Some(c) = map.get_mut(&p) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&p);
                // SAFETY: matches the page-aligned mlock above.
                unsafe {
                    libc::munlock(p as *const libc::c_void, page);
                }
            }
        }
        p += page;
    }
}

#[cfg(not(unix))]
fn lock_region(_ptr: *const u8, _len: usize) -> bool {
    false
}
#[cfg(not(unix))]
fn unlock_region(_ptr: *const u8, _len: usize) {}

/// A growable byte buffer for plaintext (decompressed XML, the save payload)
/// that wipes its old allocation every time it grows and its contents on drop.
/// A plain `Zeroizing<Vec>` only wipes the final allocation: each doubling
/// `realloc` frees the previous copy with the plaintext still in it.
#[derive(Default)]
pub struct WipeVec(Vec<u8>);

impl WipeVec {
    pub fn with_capacity(n: usize) -> Self {
        WipeVec(Vec::with_capacity(n))
    }

    /// Like `with_capacity`, but an allocation failure is `None`, not an abort.
    pub fn try_with_capacity(n: usize) -> Option<Self> {
        let mut v = Vec::new();
        v.try_reserve_exact(n).ok()?;
        Some(WipeVec(v))
    }

    pub fn extend_from_slice(&mut self, d: &[u8]) {
        let need = self.0.len().saturating_add(d.len());
        if need > self.0.capacity() {
            let mut n = Vec::with_capacity(need.max(self.0.capacity().saturating_mul(2)).max(64));
            n.extend_from_slice(&self.0);
            self.0.zeroize(); // wipes the whole old allocation, spare capacity included
            self.0 = n;
        }
        self.0.extend_from_slice(d);
    }

    pub fn push(&mut self, b: u8) {
        self.extend_from_slice(&[b]);
    }

    pub fn truncate(&mut self, len: usize) {
        if len < self.0.len() {
            self.0[len..].zeroize();
            self.0.truncate(len);
        }
    }

    /// Hands the buffer over without copying (still wiped on drop).
    pub fn into_zeroizing(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut self.0))
    }
}

impl std::ops::Deref for WipeVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::io::Write for WipeVec {
    fn write(&mut self, d: &[u8]) -> std::io::Result<usize> {
        self.extend_from_slice(d);
        Ok(d.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for WipeVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// ---------------------------------------------------------------------------
// Session-key protected values
// ---------------------------------------------------------------------------

/// Per-process 32-byte session key. On Unix, allocated on its own dedicated
/// `mmap` page, `mlock`ed (never unlocked when short-lived `SecretBytes` on
/// shared malloc pages are dropped — critical on Apple Silicon's 16 KiB nano
/// zone), excluded from core dumps on Linux (`MADV_DONTDUMP`), and marked
/// hardware read-only (`PROT_READ`) once initialized.
enum SessionKey {
    #[cfg(unix)]
    MmapPage(*const u8),
    Heap(SecretBytes),
}

// SAFETY: The `MmapPage` pointer targets an immutable, process-lifetime
// read-only anonymous mapping of at least 32 bytes.
unsafe impl Send for SessionKey {}
unsafe impl Sync for SessionKey {}

impl SessionKey {
    fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(unix)]
            SessionKey::MmapPage(p) => {
                // SAFETY: Valid process-lifetime read-only mapping of >= 32 bytes.
                unsafe { std::slice::from_raw_parts(*p, 32) }
            }
            SessionKey::Heap(s) => s.expose(),
        }
    }

    fn init() -> Self {
        #[cfg(unix)]
        {
            let page_len = page_size().unwrap_or(4096).max(4096);
            // SAFETY: Anonymous private RW mapping of one OS page.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    page_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED && !ptr.is_null() {
                unsafe {
                    #[cfg(target_os = "linux")]
                    {
                        libc::madvise(ptr, page_len, libc::MADV_DONTDUMP);
                        libc::madvise(ptr, page_len, libc::MADV_WIPEONFORK);
                    }
                    libc::mlock(ptr, page_len);
                    let key_slice = std::slice::from_raw_parts_mut(ptr.cast::<u8>(), 32);
                    crate::rng::fill(key_slice);
                    libc::mprotect(ptr, page_len, libc::PROT_READ);
                }
                return SessionKey::MmapPage(ptr.cast::<u8>());
            }
        }
        let mut k = SecretBytes::new(32);
        crate::rng::fill(k.expose_mut());
        SessionKey::Heap(k)
    }
}

static SESSION_KEY: OnceLock<SessionKey> = OnceLock::new();

fn session_key() -> &'static [u8] {
    SESSION_KEY.get_or_init(SessionKey::init).as_slice()
}

/// A secret string value stored encrypted in memory.
#[derive(Clone)]
pub struct Protected {
    nonce: [u8; 12],
    ct: Vec<u8>,
}

impl Protected {
    pub fn new(plain: &[u8]) -> Self {
        let mut nonce = [0u8; 12];
        crate::rng::fill(&mut nonce);
        let mut ct = plain.to_vec();
        let mut c = chacha20::ChaCha20::new(session_key().into(), (&nonce).into());
        c.apply_keystream(&mut ct);
        Protected { nonce, ct }
    }

    #[allow(clippy::should_implement_trait)] // infallible; FromStr would add an Err type
    pub fn from_str(s: &str) -> Self {
        Self::new(s.as_bytes())
    }

    /// Decrypts into a zeroizing buffer.
    pub fn reveal(&self) -> Zeroizing<Vec<u8>> {
        let mut pt = Zeroizing::new(self.ct.clone());
        let mut c = chacha20::ChaCha20::new(session_key().into(), (&self.nonce).into());
        c.apply_keystream(&mut pt);
        pt
    }

    /// Decrypts into a zeroizing String (zero-copy when valid UTF-8; lossy fallback otherwise).
    pub fn reveal_string(&self) -> Zeroizing<String> {
        let mut b = self.reveal();
        match String::from_utf8(std::mem::take(&mut *b)) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                let mut raw = e.into_bytes();
                let lossy = String::from_utf8_lossy(&raw).into_owned();
                raw.zeroize();
                Zeroizing::new(lossy)
            }
        }
    }

    pub fn len(&self) -> usize {
        self.ct.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ct.is_empty()
    }

    /// Constant-time comparison of two protected values.
    pub fn ct_eq(&self, other: &Protected) -> bool {
        // Identical nonce + ciphertext (e.g. a cloned unchanged field) avoids decryption entirely.
        if self.nonce == other.nonce && self.ct.len() == other.ct.len() && bool::from(self.ct.ct_eq(&other.ct)) {
            return true;
        }
        let a = self.reveal();
        let b = other.reveal();
        a.len() == b.len() && bool::from(a.as_slice().ct_eq(b.as_slice()))
    }
}

impl Drop for Protected {
    fn drop(&mut self) {
        self.ct.zeroize();
    }
}

impl fmt::Debug for Protected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Protected([REDACTED; {}])", self.ct.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_roundtrip_and_ciphertext_differs() {
        let p = Protected::from_str("hunter2-hunter2");
        assert_eq!(&*p.reveal_string(), "hunter2-hunter2");
        assert_ne!(p.ct.as_slice(), b"hunter2-hunter2");
        let q = Protected::from_str("hunter2-hunter2");
        assert_ne!(p.nonce, q.nonce);
        assert!(p.ct_eq(&q));
        assert!(!p.ct_eq(&Protected::from_str("hunter3-hunter2")));
    }
    #[test]
    fn wipevec_grows_and_keeps_content() {
        let mut w = WipeVec::default();
        for i in 0..10_000u32 {
            w.extend_from_slice(&i.to_le_bytes());
        }
        assert_eq!(w.len(), 40_000);
        assert_eq!(&w[4..8], &1u32.to_le_bytes());
        let z = w.into_zeroizing();
        assert_eq!(z.len(), 40_000);
    }
    #[test]
    fn secret_bytes_ct_eq() {
        let s = SecretBytes::from_slice(b"abc");
        assert!(s.ct_eq(b"abc"));
        assert!(!s.ct_eq(b"abd"));
        assert!(!s.ct_eq(b"ab"));
        assert_eq!(format!("{:?}", s), "SecretBytes([REDACTED; 3])");
    }
    #[cfg(unix)]
    #[test]
    fn session_key_lives_on_dedicated_page() {
        let k = session_key();
        assert_eq!(k.len(), 32);
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        assert_eq!((k.as_ptr() as usize) % page, 0, "SESSION_KEY is not page-aligned");
    }
}
