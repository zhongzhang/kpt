//! KDBX 4 VariantDictionary (used for KDF parameters and public custom data)
//! and the KDF implementations (AES-KDF, Argon2d, Argon2id).
//!
//! The dictionary is kept as an ordered list of raw entries so that unknown
//! keys and value types survive a load/save round-trip byte-for-byte.

use crate::crypto::{aes_kdf, uuid_const};
use crate::error::{Error, Result};
use crate::secret::SecretBytes;

pub const KDF_AES_KDBX3: [u8; 16] = uuid_const(*b"c9d9f39a628a4460bf740d08c18a4fea");
pub const KDF_AES_KDBX4: [u8; 16] = uuid_const(*b"7c02bb8279a74ac0927d114a00648238");
pub const KDF_ARGON2D: [u8; 16] = uuid_const(*b"ef636ddf8c29444b91f7a9a403e30a0c");
pub const KDF_ARGON2ID: [u8; 16] = uuid_const(*b"9e298b1956db4773b23dfc3ec6f0a1e6");

/// Default hardened KDBX 4 Argon2id parameters (1 GiB RAM, 8 iterations, 8 threads).
pub const DEFAULT_ARGON2_MIB: u64 = 1024;
pub const DEFAULT_ARGON2_ITERATIONS: u64 = 8;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 8;

pub const VT_U32: u8 = 0x04;
pub const VT_U64: u8 = 0x05;
pub const VT_BOOL: u8 = 0x08;
pub const VT_I32: u8 = 0x0C;
pub const VT_I64: u8 = 0x0D;
pub const VT_STR: u8 = 0x18;
pub const VT_BYTES: u8 = 0x42;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdEntry {
    pub vtype: u8,
    pub key: String,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct VariantDict {
    pub version: u16,
    pub entries: Vec<VdEntry>,
}

const MAX_VD_ENTRIES: usize = 1024;

impl VariantDict {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut p = 0usize;
        let take = |p: &mut usize, n: usize| -> Result<&[u8]> {
            let end = p.checked_add(n).ok_or_else(|| Error::Format("variant dict overflow".into()))?;
            if end > data.len() {
                return Err(Error::Format("truncated variant dictionary".into()));
            }
            let s = &data[*p..end];
            *p = end;
            Ok(s)
        };
        let ver = u16::from_le_bytes(take(&mut p, 2)?.try_into().unwrap());
        if ver & 0xFF00 != 0x0100 {
            return Err(Error::Unsupported(format!("variant dictionary version {ver:#06x}")));
        }
        let mut entries = Vec::new();
        loop {
            let t = take(&mut p, 1)?[0];
            if t == 0 {
                break;
            }
            if entries.len() >= MAX_VD_ENTRIES {
                return Err(Error::Limit("too many variant dictionary entries".into()));
            }
            let kl = i32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
            if kl < 0 {
                return Err(Error::Format("negative key length".into()));
            }
            let key = String::from_utf8(take(&mut p, kl as usize)?.to_vec())
                .map_err(|_| Error::Format("variant dictionary key not UTF-8".into()))?;
            let vl = i32::from_le_bytes(take(&mut p, 4)?.try_into().unwrap());
            if vl < 0 {
                return Err(Error::Format("negative value length".into()));
            }
            let value = take(&mut p, vl as usize)?.to_vec();
            let need = match t {
                VT_U32 | VT_I32 => Some(4),
                VT_U64 | VT_I64 => Some(8),
                VT_BOOL => Some(1),
                _ => None,
            };
            if let Some(n) = need {
                if value.len() != n {
                    return Err(Error::Format(format!("variant '{key}' has wrong size")));
                }
            }
            if entries.iter().any(|e: &VdEntry| e.key == key) {
                return Err(Error::Format(format!("duplicate variant dictionary key '{key}'")));
            }
            entries.push(VdEntry { vtype: t, key, value });
        }
        Ok(VariantDict { version: ver, entries })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        for e in &self.entries {
            out.push(e.vtype);
            out.extend_from_slice(&(e.key.len() as i32).to_le_bytes());
            out.extend_from_slice(e.key.as_bytes());
            out.extend_from_slice(&(e.value.len() as i32).to_le_bytes());
            out.extend_from_slice(&e.value);
        }
        out.push(0);
        out
    }

    pub fn get(&self, key: &str) -> Option<&VdEntry> {
        self.entries.iter().find(|e| e.key == key)
    }

    pub fn get_bytes(&self, key: &str) -> Option<&[u8]> {
        self.get(key).filter(|e| e.vtype == VT_BYTES).map(|e| e.value.as_slice())
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        let e = self.get(key)?;
        match e.vtype {
            VT_U64 => Some(u64::from_le_bytes(e.value[..8].try_into().ok()?)),
            VT_U32 => Some(u32::from_le_bytes(e.value[..4].try_into().ok()?) as u64),
            _ => None,
        }
    }

    pub fn get_u32(&self, key: &str) -> Option<u32> {
        let e = self.get(key)?;
        match e.vtype {
            VT_U32 => Some(u32::from_le_bytes(e.value[..4].try_into().ok()?)),
            VT_U64 => u32::try_from(u64::from_le_bytes(e.value[..8].try_into().ok()?)).ok(),
            _ => None,
        }
    }

    pub fn set(&mut self, key: &str, vtype: u8, value: Vec<u8>) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.key == key) {
            e.vtype = vtype;
            e.value = value;
        } else {
            self.entries.push(VdEntry { vtype, key: key.into(), value });
        }
    }
}

// ---------------------------------------------------------------------------
// KDF
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kdf {
    Aes { rounds: u64 },
    Argon2 { id: bool, memory: u64, iterations: u64, parallelism: u32, version: u32 },
}

impl Default for Kdf {
    fn default() -> Self {
        Self::default_desktop()
    }
}

impl Kdf {
    /// Default hardened desktop Argon2id KDF (1 GiB memory, 8 rounds, 8 threads).
    pub const fn default_desktop() -> Self {
        Kdf::Argon2 {
            id: true,
            memory: DEFAULT_ARGON2_MIB << 20,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
            version: 0x13,
        }
    }
}

/// Safety rails against malicious files (DoS by absurd parameters), checked
/// before the KDF runs. Defaults: Argon2 memory <= 1 GiB, memory x iterations
/// <= 64 GiB, AES-KDF <= 2^30 rounds. A real DB that exceeds them gets a clear
/// error naming the limit and the override flag (`--allow-huge-kdf`).
pub struct KdfLimits {
    pub max_argon2_memory: u64,
    pub max_iterations: u64,
    pub max_parallelism: u32,
    pub max_aes_rounds: u64,
    /// Upper bound for Argon2 memory(MiB) x iterations.
    pub max_argon2_cost_mib_iters: u64,
}

impl Default for KdfLimits {
    fn default() -> Self {
        KdfLimits {
            // The KDF runs before the password can be checked, so any file the
            // user opens can demand this much RAM: 1 GiB (KeePassXC's default
            // is 64 MiB); more needs --allow-huge-kdf.
            max_argon2_memory: 1 << 30,
            max_iterations: 1 << 20,
            max_parallelism: 256,
            max_aes_rounds: 1 << 30,
            max_argon2_cost_mib_iters: 64 << 10,
        }
    }
}

impl KdfLimits {
    /// No limits (used only to re-read bytes we just produced ourselves).
    pub fn unlimited() -> Self {
        KdfLimits {
            max_argon2_memory: u64::MAX,
            max_iterations: u64::MAX,
            max_parallelism: u32::MAX,
            max_aes_rounds: u64::MAX,
            max_argon2_cost_mib_iters: u64::MAX,
        }
    }
}

impl Kdf {
    pub fn from_dict(d: &VariantDict) -> Result<(Self, Vec<u8>)> {
        let uuid = d.get_bytes("$UUID").ok_or_else(|| Error::Format("KDF parameters lack $UUID".into()))?;
        if uuid == KDF_AES_KDBX4 || uuid == KDF_AES_KDBX3 {
            let rounds = d.get_u64("R").ok_or_else(|| Error::Format("AES-KDF lacks R".into()))?;
            let seed = d.get_bytes("S").ok_or_else(|| Error::Format("AES-KDF lacks S".into()))?;
            Ok((Kdf::Aes { rounds }, seed.to_vec()))
        } else if uuid == KDF_ARGON2D || uuid == KDF_ARGON2ID {
            let salt = d.get_bytes("S").ok_or_else(|| Error::Format("Argon2 lacks S".into()))?;
            let memory = d.get_u64("M").ok_or_else(|| Error::Format("Argon2 lacks M".into()))?;
            let iterations = d.get_u64("I").ok_or_else(|| Error::Format("Argon2 lacks I".into()))?;
            let parallelism = d.get_u32("P").ok_or_else(|| Error::Format("Argon2 lacks P".into()))?;
            let version = d.get_u32("V").unwrap_or(0x13);
            if d.get_bytes("K").is_some_and(|k| !k.is_empty()) || d.get_bytes("A").is_some_and(|a| !a.is_empty()) {
                return Err(Error::Unsupported("Argon2 secret key / associated data".into()));
            }
            Ok((Kdf::Argon2 { id: uuid == KDF_ARGON2ID, memory, iterations, parallelism, version }, salt.to_vec()))
        } else {
            Err(Error::Unsupported(format!("KDF {}", hex::encode(uuid))))
        }
    }

    pub fn check_limits(&self, l: &KdfLimits) -> Result<()> {
        match *self {
            Kdf::Aes { rounds } => {
                if rounds > l.max_aes_rounds {
                    return Err(Error::Limit(format!(
                        "AES-KDF rounds {rounds} > {} (pass --allow-huge-kdf if you trust this file)",
                        l.max_aes_rounds
                    )));
                }
            }
            Kdf::Argon2 { memory, iterations, parallelism, version, .. } => {
                if memory > l.max_argon2_memory {
                    return Err(Error::Limit(format!(
                        "Argon2 memory {} MiB > limit {} MiB (pass --allow-huge-kdf if you trust this file)",
                        memory >> 20,
                        l.max_argon2_memory >> 20
                    )));
                }
                if iterations == 0 || iterations > l.max_iterations {
                    return Err(Error::Limit(format!("Argon2 iterations {iterations} out of range")));
                }
                if parallelism == 0 || parallelism > l.max_parallelism {
                    return Err(Error::Limit(format!("Argon2 parallelism {parallelism} out of range")));
                }
                // Bound the total cost too (memory x iterations), not only each
                // parameter: 64 MiB x 2^20 iterations would run for days.
                // Default budget 64 GiB*iter (e.g. 1 GiB x 64, 64 MiB x 1024).
                let mib_up = memory.div_ceil(1 << 20).max(1); // round UP: sub-MiB memory still costs
                if mib_up.saturating_mul(iterations) > l.max_argon2_cost_mib_iters {
                    return Err(Error::Limit(format!(
                        "Argon2 cost {} MiB x {} iterations exceeds the safety budget (use --allow-huge-kdf if this is really your database)",
                        memory >> 20,
                        iterations
                    )));
                }
                if version != 0x10 && version != 0x13 {
                    return Err(Error::Unsupported(format!("Argon2 version {version:#x}")));
                }
            }
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        match *self {
            Kdf::Aes { rounds } => format!("AES-KDF, {rounds} rounds"),
            Kdf::Argon2 { id, memory, iterations, parallelism, .. } => format!(
                "{}, {} MiB, {} iterations, {} threads",
                if id { "Argon2id" } else { "Argon2d" },
                memory >> 20,
                iterations,
                parallelism
            ),
        }
    }

    /// Transforms the 32-byte composite raw key.
    pub fn transform(&self, raw: &[u8; 32], seed: &[u8]) -> Result<SecretBytes> {
        match *self {
            Kdf::Aes { rounds } => aes_kdf(raw, seed, rounds),
            Kdf::Argon2 { id, memory, iterations, parallelism, version } => {
                argon2_transform(id, memory, iterations, parallelism, version, raw, seed)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Hardened & multi-threaded RFC 9106 Argon2 (Argon2id / Argon2d)
// ---------------------------------------------------------------------------

const SYNC_POINTS: usize = 4;
const ADDRESSES_IN_BLOCK: usize = 128;

/// Page-aligned Argon2 working block matrix backed by a dedicated anonymous
/// `mmap` region on Unix (`MADV_DONTDUMP`/`MADV_WIPEONFORK` on Linux) with
/// explicit volatile `Zeroize` before `munmap`.
struct LockedBlocks {
    #[cfg(unix)]
    ptr: *mut argon2::Block,
    #[cfg(unix)]
    blocks: usize,
    #[cfg(unix)]
    byte_len: usize,
    #[cfg(not(unix))]
    vec: zeroize::Zeroizing<Vec<argon2::Block>>,
    wiped: bool,
}

impl LockedBlocks {
    fn allocate(blocks: usize, memory_bytes: u64) -> Result<Self> {
        #[cfg(unix)]
        {
            let byte_len = blocks
                .checked_mul(argon2::Block::SIZE)
                .filter(|&n| n > 0)
                .ok_or_else(|| Error::Limit("invalid Argon2 block count".into()))?;
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    byte_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED || raw.is_null() || (raw as usize) % std::mem::align_of::<argon2::Block>() != 0 {
                if raw != libc::MAP_FAILED && !raw.is_null() {
                    unsafe {
                        libc::munmap(raw, byte_len);
                    }
                }
                return Err(Error::Limit(format!("cannot allocate {} MiB for Argon2", memory_bytes >> 20)));
            }
            #[cfg(target_os = "linux")]
            unsafe {
                libc::madvise(raw, byte_len, libc::MADV_DONTDUMP);
                libc::madvise(raw, byte_len, libc::MADV_WIPEONFORK);
            }
            Ok(LockedBlocks { ptr: raw.cast::<argon2::Block>(), blocks, byte_len, wiped: false })
        }
        #[cfg(not(unix))]
        {
            let mut vec = zeroize::Zeroizing::new(Vec::new());
            vec.try_reserve_exact(blocks)
                .map_err(|_| Error::Limit(format!("cannot allocate {} MiB for Argon2", memory_bytes >> 20)))?;
            vec.resize(blocks, argon2::Block::default());
            Ok(LockedBlocks { vec, wiped: false })
        }
    }

    fn as_mut_slice(&mut self) -> &mut [argon2::Block] {
        self.wiped = false;
        #[cfg(unix)]
        {
            // SAFETY: `ptr` points to a valid `mmap` allocation of `blocks` initialized
            // (kernel-zeroed) `argon2::Block`s exclusively borrowed via `&mut self`.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.blocks) }
        }
        #[cfg(not(unix))]
        {
            self.vec.as_mut_slice()
        }
    }

    fn wipe(&mut self) {
        if self.wiped {
            return;
        }
        #[cfg(unix)]
        {
            let blocks = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.blocks) };
            for b in blocks {
                zeroize::Zeroize::zeroize(b);
            }
        }
        #[cfg(not(unix))]
        {
            for b in self.vec.as_mut_slice() {
                zeroize::Zeroize::zeroize(b);
            }
        }
        self.wiped = true;
    }
}

impl Drop for LockedBlocks {
    fn drop(&mut self) {
        self.wipe();
        #[cfg(unix)]
        unsafe {
            libc::munmap(self.ptr.cast::<libc::c_void>(), self.byte_len);
        }
    }
}

fn argon2_transform(
    id: bool,
    memory: u64,
    iterations: u64,
    parallelism: u32,
    version: u32,
    raw: &[u8; 32],
    seed: &[u8],
) -> Result<SecretBytes> {
    if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(Error::Other("interrupted".into()));
    }
    let m_kib = u32::try_from(memory / 1024).map_err(|_| Error::Limit("Argon2 memory too large".into()))?;
    let t_cost = u32::try_from(iterations).map_err(|_| Error::Limit("iterations".into()))?;
    let params = argon2::Params::new(m_kib, t_cost, parallelism, Some(32))
        .map_err(|e| Error::Format(format!("Argon2 params: {e}")))?;
    let alg = if id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2d };
    let ver = if version == 0x10 { argon2::Version::V0x10 } else { argon2::Version::V0x13 };
    let blocks = params.block_count();
    // Spawn helper threads only when multi-lane (`p > 1`) and the matrix is large
    // enough (>= 4 MiB) to amortize ~40 us of OS thread creation.
    let workers = if parallelism <= 1 || blocks < 4096 {
        1
    } else {
        let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        (parallelism as usize).min(cpus).max(1)
    };
    argon2_self_test(alg, ver, parallelism, m_kib, t_cost, workers)?;
    let mut mem = LockedBlocks::allocate(blocks, memory)?;
    let mut out = SecretBytes::new(32);
    let out_arr: &mut [u8; 32] = out.expose_mut().try_into().expect("32-byte SecretBytes");
    let spec = Argon2Spec { params: &params, alg, ver };
    argon2_compute(&spec, raw, seed, out_arr, mem.as_mut_slice(), workers)?;
    // `argon2_compute` volatile-zeroizes all `blocks` in parallel before returning `Ok`.
    mem.wiped = true;
    Ok(out)
}

/// Known-answer check of the hand-rolled (threaded, NEON on Apple Silicon)
/// Argon2 against the RustCrypto `argon2` crate, run before every derive with
/// the real algorithm, version, lane count and worker count, and the real
/// memory up to 520 KiB per lane (segments of 130 blocks, so the Argon2id
/// 128-address refill runs). `verify_bytes` re-reads a saved file with the key
/// this same code derived, so a wrong KDF result would otherwise write a vault
/// that KeePassXC (and a fixed kpt) can never open. Catches deterministic
/// defects; not races, nor bugs that appear only above 520 KiB per lane.
fn argon2_self_test(
    alg: argon2::Algorithm,
    ver: argon2::Version,
    lanes: u32,
    m_kib: u32,
    t_cost: u32,
    workers: usize,
) -> Result<()> {
    let m_kib = m_kib.min(lanes.saturating_mul(520));
    let params = argon2::Params::new(m_kib, t_cost.min(2), lanes, Some(32))
        .map_err(|e| Error::Format(format!("Argon2 params: {e}")))?;
    let (pwd, salt) = ([0x5Au8; 32], [0xC3u8; 32]);
    let mut expect = [0u8; 32];
    // Reference matrix in our own arena too (wiped on drop): no unwiped heap matrix.
    let mut ref_mem = LockedBlocks::allocate(params.block_count(), u64::from(m_kib) * 1024)?;
    argon2::Argon2::new(alg, ver, params.clone())
        .hash_password_into_with_memory(&pwd, &salt, &mut expect, ref_mem.as_mut_slice())
        .map_err(|e| Error::Format(format!("Argon2 reference: {e}")))?;
    drop(ref_mem);
    let mut mem = LockedBlocks::allocate(params.block_count(), u64::from(m_kib) * 1024)?;
    let mut got = [0u8; 32];
    argon2_compute(&Argon2Spec { params: &params, alg, ver }, &pwd, &salt, &mut got, mem.as_mut_slice(), workers)?;
    mem.wiped = true;
    if got != expect {
        return Err(Error::Other("Argon2 self-test failed: this build computes a wrong key; refusing to use it".into()));
    }
    Ok(())
}

struct Argon2Spec<'a> {
    params: &'a argon2::Params,
    alg: argon2::Algorithm,
    ver: argon2::Version,
}

#[derive(Copy, Clone)]
struct SharedMatrix {
    ptr: *mut argon2::Block,
    len: usize,
}

// SAFETY: Within each RFC 9106 `(pass, slice)` barrier phase, each lane writes
// exclusively to its own `(lane, slice)` segment and only reads either earlier
// blocks in its own lane or finished slices (`!= slice`) of other lanes. Every
// cross-lane read asserts `(lane_index / segment_length) != slice` before access.
unsafe impl Send for SharedMatrix {}
unsafe impl Sync for SharedMatrix {}

impl SharedMatrix {
    #[inline(always)]
    unsafe fn read(&self, idx: usize) -> &argon2::Block {
        assert!(idx < self.len);
        // SAFETY: Caller guarantees `idx` is not concurrently mutated in this phase.
        unsafe { &*self.ptr.add(idx) }
    }

    #[inline(always)]
    unsafe fn write(&self, idx: usize, val: argon2::Block) {
        assert!(idx < self.len);
        // SAFETY: Caller guarantees `idx` belongs exclusively to this thread's lane/segment.
        unsafe {
            *self.ptr.add(idx) = val;
        }
    }

    #[inline(always)]
    unsafe fn ptr_mut(&self, idx: usize) -> *mut argon2::Block {
        assert!(idx < self.len);
        // SAFETY: Caller guarantees `idx` belongs exclusively to this thread's lane/segment.
        unsafe { self.ptr.add(idx) }
    }

    unsafe fn wipe_range(&self, start: usize, count: usize) {
        assert!(start.saturating_add(count) <= self.len);
        if count == 0 {
            return;
        }
        let blocks = unsafe { std::slice::from_raw_parts_mut(self.ptr.add(start), count) };
        for b in blocks {
            zeroize::Zeroize::zeroize(b);
        }
    }
}

#[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
const PERMUTE_TRUNC: u64 = u32::MAX as u64;

#[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
#[rustfmt::skip]
macro_rules! permute_step {
    ($a:expr, $b:expr, $c:expr, $d:expr) => {
        $a = $a.wrapping_add($b).wrapping_add(2u64.wrapping_mul(($a & PERMUTE_TRUNC).wrapping_mul($b & PERMUTE_TRUNC)));
        $d = ($d ^ $a).rotate_right(32);
        $c = $c.wrapping_add($d).wrapping_add(2u64.wrapping_mul(($c & PERMUTE_TRUNC).wrapping_mul($d & PERMUTE_TRUNC)));
        $b = ($b ^ $c).rotate_right(24);

        $a = $a.wrapping_add($b).wrapping_add(2u64.wrapping_mul(($a & PERMUTE_TRUNC).wrapping_mul($b & PERMUTE_TRUNC)));
        $d = ($d ^ $a).rotate_right(16);
        $c = $c.wrapping_add($d).wrapping_add(2u64.wrapping_mul(($c & PERMUTE_TRUNC).wrapping_mul($d & PERMUTE_TRUNC)));
        $b = ($b ^ $c).rotate_right(63);
    };
}

#[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
#[rustfmt::skip]
macro_rules! permute {
    (
        $v0:expr, $v1:expr, $v2:expr, $v3:expr,
        $v4:expr, $v5:expr, $v6:expr, $v7:expr,
        $v8:expr, $v9:expr, $v10:expr, $v11:expr,
        $v12:expr, $v13:expr, $v14:expr, $v15:expr,
    ) => {
        permute_step!($v0, $v4, $v8, $v12);
        permute_step!($v1, $v5, $v9, $v13);
        permute_step!($v2, $v6, $v10, $v14);
        permute_step!($v3, $v7, $v11, $v15);
        permute_step!($v0, $v5, $v10, $v15);
        permute_step!($v1, $v6, $v11, $v12);
        permute_step!($v2, $v7, $v8, $v13);
        permute_step!($v3, $v4, $v9, $v14);
    };
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod neon {
    use core::arch::aarch64::*;

    const ROR24_TBL: [u8; 16] = [3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10];
    const ROR16_TBL: [u8; 16] = [2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9];

    #[inline(always)]
    unsafe fn fblamka(x: uint64x2_t, y: uint64x2_t) -> uint64x2_t {
        // SAFETY: Baseline ARM64 NEON instructions, constant-time under PSTATE.DIT.
        unsafe {
            let xy = vmull_u32(vmovn_u64(x), vmovn_u64(y));
            vaddq_u64(vaddq_u64(x, y), vshlq_n_u64::<1>(xy))
        }
    }

    #[inline(always)]
    unsafe fn g2(
        a: &mut uint64x2_t,
        b: &mut uint64x2_t,
        c: &mut uint64x2_t,
        d: &mut uint64x2_t,
        tbl24: uint8x16_t,
        tbl16: uint8x16_t,
    ) {
        // SAFETY: Pure register-only NEON vector ops.
        unsafe {
            *a = fblamka(*a, *b);
            *d = vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(veorq_u64(*d, *a))));
            *c = fblamka(*c, *d);
            *b = vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(veorq_u64(*b, *c)), tbl24));

            *a = fblamka(*a, *b);
            *d = vreinterpretq_u64_u8(vqtbl1q_u8(vreinterpretq_u8_u64(veorq_u64(*d, *a)), tbl16));
            *c = fblamka(*c, *d);
            let bc = veorq_u64(*b, *c);
            *b = vorrq_u64(vshlq_n_u64::<1>(bc), vshrq_n_u64::<63>(bc));
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn blamka_round(
        a0: &mut uint64x2_t,
        a1: &mut uint64x2_t,
        b0: &mut uint64x2_t,
        b1: &mut uint64x2_t,
        c0: &mut uint64x2_t,
        c1: &mut uint64x2_t,
        d0: &mut uint64x2_t,
        d1: &mut uint64x2_t,
        tbl24: uint8x16_t,
        tbl16: uint8x16_t,
    ) {
        // SAFETY: Pure register-only NEON vector ops.
        unsafe {
            // Column step: (v0..v3, v4..v7, v8..v11, v12..v15)
            g2(a0, b0, c0, d0, tbl24, tbl16);
            g2(a1, b1, c1, d1, tbl24, tbl16);

            // Diagonal rotate: b <<< 1, c <<< 2, d <<< 3
            let mut db0 = vextq_u64::<1>(*b0, *b1);
            let mut db1 = vextq_u64::<1>(*b1, *b0);
            let mut dc0 = *c1;
            let mut dc1 = *c0;
            let mut dd0 = vextq_u64::<1>(*d1, *d0);
            let mut dd1 = vextq_u64::<1>(*d0, *d1);

            g2(a0, &mut db0, &mut dc0, &mut dd0, tbl24, tbl16);
            g2(a1, &mut db1, &mut dc1, &mut dd1, tbl24, tbl16);

            // Un-rotate back to original positions
            *b0 = vextq_u64::<1>(db1, db0);
            *b1 = vextq_u64::<1>(db0, db1);
            *c0 = dc1;
            *c1 = dc0;
            *d0 = vextq_u64::<1>(dd0, dd1);
            *d1 = vextq_u64::<1>(dd1, dd0);
        }
    }

    #[inline(always)]
    pub(super) unsafe fn prefetch_read_block(blk: *const argon2::Block) {
        let p = blk.cast::<u8>();
        // SAFETY: `prfm` is a non-faulting architectural cache hint; 1024 B = 8 x 128 B Apple Silicon lines.
        unsafe {
            core::arch::asm!(
                "prfm pldl1keep, [{p}]",
                "prfm pldl1keep, [{p}, #128]",
                "prfm pldl1keep, [{p}, #256]",
                "prfm pldl1keep, [{p}, #384]",
                "prfm pldl1keep, [{p}, #512]",
                "prfm pldl1keep, [{p}, #640]",
                "prfm pldl1keep, [{p}, #768]",
                "prfm pldl1keep, [{p}, #896]",
                p = in(reg) p,
                options(nostack, preserves_flags),
            );
        }
    }

    #[inline(always)]
    pub(super) unsafe fn prefetch_write_block(blk: *mut argon2::Block) {
        let p = blk.cast::<u8>();
        // SAFETY: `prfm` is a non-faulting architectural cache hint; brings `dst` lines into L1 in exclusive state during Blake2b rounds.
        unsafe {
            core::arch::asm!(
                "prfm pstl1keep, [{p}]",
                "prfm pstl1keep, [{p}, #128]",
                "prfm pstl1keep, [{p}, #256]",
                "prfm pstl1keep, [{p}, #384]",
                "prfm pstl1keep, [{p}, #512]",
                "prfm pstl1keep, [{p}, #640]",
                "prfm pstl1keep, [{p}, #768]",
                "prfm pstl1keep, [{p}, #896]",
                p = in(reg) p,
                options(nostack, preserves_flags),
            );
        }
    }

    #[inline(always)]
    pub(super) fn compress_into(
        dst: &mut argon2::Block,
        rhs: &argon2::Block,
        lhs: &argon2::Block,
        xor_dst: bool,
        r_blk: &mut argon2::Block,
        q_blk: &mut argon2::Block,
    ) {
        let xp = rhs.as_ref().as_ptr();
        let yp = lhs.as_ref().as_ptr();
        let rp = r_blk.as_mut().as_mut_ptr();
        let qp = q_blk.as_mut().as_mut_ptr();
        let dp = dst.as_mut().as_mut_ptr();
        // SAFETY: All five blocks are valid `[u64; 128]` arrays; offsets `0..128` in steps of 2 are in-bounds.
        unsafe {
            let tbl24 = vld1q_u8(ROR24_TBL.as_ptr());
            let tbl16 = vld1q_u8(ROR16_TBL.as_ptr());

            // R = X ^ Y, and run the 8 row rounds directly into Q without an intermediate pass.
            for row in 0..8 {
                let base = row * 16;
                let mut a0 = veorq_u64(vld1q_u64(xp.add(base)), vld1q_u64(yp.add(base)));
                let mut a1 = veorq_u64(vld1q_u64(xp.add(base + 2)), vld1q_u64(yp.add(base + 2)));
                let mut b0 = veorq_u64(vld1q_u64(xp.add(base + 4)), vld1q_u64(yp.add(base + 4)));
                let mut b1 = veorq_u64(vld1q_u64(xp.add(base + 6)), vld1q_u64(yp.add(base + 6)));
                let mut c0 = veorq_u64(vld1q_u64(xp.add(base + 8)), vld1q_u64(yp.add(base + 8)));
                let mut c1 = veorq_u64(vld1q_u64(xp.add(base + 10)), vld1q_u64(yp.add(base + 10)));
                let mut d0 = veorq_u64(vld1q_u64(xp.add(base + 12)), vld1q_u64(yp.add(base + 12)));
                let mut d1 = veorq_u64(vld1q_u64(xp.add(base + 14)), vld1q_u64(yp.add(base + 14)));

                vst1q_u64(rp.add(base), a0);
                vst1q_u64(rp.add(base + 2), a1);
                vst1q_u64(rp.add(base + 4), b0);
                vst1q_u64(rp.add(base + 6), b1);
                vst1q_u64(rp.add(base + 8), c0);
                vst1q_u64(rp.add(base + 10), c1);
                vst1q_u64(rp.add(base + 12), d0);
                vst1q_u64(rp.add(base + 14), d1);

                blamka_round(&mut a0, &mut a1, &mut b0, &mut b1, &mut c0, &mut c1, &mut d0, &mut d1, tbl24, tbl16);

                vst1q_u64(qp.add(base), a0);
                vst1q_u64(qp.add(base + 2), a1);
                vst1q_u64(qp.add(base + 4), b0);
                vst1q_u64(qp.add(base + 6), b1);
                vst1q_u64(qp.add(base + 8), c0);
                vst1q_u64(qp.add(base + 10), c1);
                vst1q_u64(qp.add(base + 12), d0);
                vst1q_u64(qp.add(base + 14), d1);
            }

            // Column pass + feed-forward write straight into `dst` (eliminates a separate 128-word pass!).
            for col in 0..8 {
                let b = col * 2;
                let mut a0 = vld1q_u64(qp.add(b));
                let mut a1 = vld1q_u64(qp.add(b + 16));
                let mut b0 = vld1q_u64(qp.add(b + 32));
                let mut b1 = vld1q_u64(qp.add(b + 48));
                let mut c0 = vld1q_u64(qp.add(b + 64));
                let mut c1 = vld1q_u64(qp.add(b + 80));
                let mut d0 = vld1q_u64(qp.add(b + 96));
                let mut d1 = vld1q_u64(qp.add(b + 112));

                blamka_round(&mut a0, &mut a1, &mut b0, &mut b1, &mut c0, &mut c1, &mut d0, &mut d1, tbl24, tbl16);

                a0 = veorq_u64(a0, vld1q_u64(rp.add(b)));
                a1 = veorq_u64(a1, vld1q_u64(rp.add(b + 16)));
                b0 = veorq_u64(b0, vld1q_u64(rp.add(b + 32)));
                b1 = veorq_u64(b1, vld1q_u64(rp.add(b + 48)));
                c0 = veorq_u64(c0, vld1q_u64(rp.add(b + 64)));
                c1 = veorq_u64(c1, vld1q_u64(rp.add(b + 80)));
                d0 = veorq_u64(d0, vld1q_u64(rp.add(b + 96)));
                d1 = veorq_u64(d1, vld1q_u64(rp.add(b + 112)));

                if xor_dst {
                    vst1q_u64(dp.add(b), veorq_u64(vld1q_u64(dp.add(b)), a0));
                    vst1q_u64(dp.add(b + 16), veorq_u64(vld1q_u64(dp.add(b + 16)), a1));
                    vst1q_u64(dp.add(b + 32), veorq_u64(vld1q_u64(dp.add(b + 32)), b0));
                    vst1q_u64(dp.add(b + 48), veorq_u64(vld1q_u64(dp.add(b + 48)), b1));
                    vst1q_u64(dp.add(b + 64), veorq_u64(vld1q_u64(dp.add(b + 64)), c0));
                    vst1q_u64(dp.add(b + 80), veorq_u64(vld1q_u64(dp.add(b + 80)), c1));
                    vst1q_u64(dp.add(b + 96), veorq_u64(vld1q_u64(dp.add(b + 96)), d0));
                    vst1q_u64(dp.add(b + 112), veorq_u64(vld1q_u64(dp.add(b + 112)), d1));
                } else {
                    vst1q_u64(dp.add(b), a0);
                    vst1q_u64(dp.add(b + 16), a1);
                    vst1q_u64(dp.add(b + 32), b0);
                    vst1q_u64(dp.add(b + 48), b1);
                    vst1q_u64(dp.add(b + 64), c0);
                    vst1q_u64(dp.add(b + 80), c1);
                    vst1q_u64(dp.add(b + 96), d0);
                    vst1q_u64(dp.add(b + 112), d1);
                }
            }
        }
    }
}

#[inline(always)]
fn compress_into(
    dst: &mut argon2::Block,
    rhs: &argon2::Block,
    lhs: &argon2::Block,
    xor_dst: bool,
    r_blk: &mut argon2::Block,
    q_blk: &mut argon2::Block,
) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        neon::compress_into(dst, rhs, lhs, xor_dst, r_blk, q_blk);
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        for ((rw, qw), (&xw, &yw)) in
            r_blk.as_mut().iter_mut().zip(q_blk.as_mut().iter_mut()).zip(rhs.as_ref().iter().zip(lhs.as_ref().iter()))
        {
            let v = xw ^ yw;
            *rw = v;
            *qw = v;
        }
        let q_words = q_blk.as_mut();
        for chunk in q_words.chunks_exact_mut(16) {
            permute!(
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9],
                chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
            );
        }
        for i in 0..8 {
            let b = i * 2;
            permute!(
                q_words[b],
                q_words[b + 1],
                q_words[b + 16],
                q_words[b + 17],
                q_words[b + 32],
                q_words[b + 33],
                q_words[b + 48],
                q_words[b + 49],
                q_words[b + 64],
                q_words[b + 65],
                q_words[b + 80],
                q_words[b + 81],
                q_words[b + 96],
                q_words[b + 97],
                q_words[b + 112],
                q_words[b + 113],
            );
        }
        if xor_dst {
            for ((dw, &qw), &rw) in dst.as_mut().iter_mut().zip(q_blk.as_ref().iter()).zip(r_blk.as_ref().iter()) {
                *dw ^= qw ^ rw;
            }
        } else {
            for ((dw, &qw), &rw) in dst.as_mut().iter_mut().zip(q_blk.as_ref().iter()).zip(r_blk.as_ref().iter()) {
                *dw = qw ^ rw;
            }
        }
    }
}

#[inline(always)]
fn compress_self(
    block: &mut argon2::Block,
    zero: &argon2::Block,
    r_blk: &mut argon2::Block,
    q_blk: &mut argon2::Block,
) {
    let copy = *block;
    compress_into(block, zero, &copy, false, r_blk, q_blk);
}

fn blake2b_long(inputs: &[&[u8]], out: &mut [u8]) -> Result<()> {
    use blake2::digest::{Digest, Update, VariableOutput};
    use blake2::{Blake2b512, Blake2bVar};
    use zeroize::Zeroize;

    let len_bytes = u32::try_from(out.len())
        .map(|v| v.to_le_bytes())
        .map_err(|_| Error::Format("Argon2 output too long".into()))?;
    if out.len() <= 64 {
        let mut d = Blake2bVar::new(out.len()).map_err(|_| Error::Format("Blake2bVar".into()))?;
        Update::update(&mut d, &len_bytes);
        for inp in inputs {
            Update::update(&mut d, inp);
        }
        d.finalize_variable(out).map_err(|_| Error::Format("Blake2bVar finalize".into()))?;
        return Ok(());
    }
    let mut d = Blake2b512::new();
    Digest::update(&mut d, len_bytes);
    for inp in inputs {
        Digest::update(&mut d, inp);
    }
    let mut last = d.finalize();
    out[..32].copy_from_slice(&last[..32]);
    let mut counter = 0usize;
    let out_len = out.len();
    for chunk in out[32..].chunks_exact_mut(32).take_while(|_| {
        counter += 32;
        out_len - counter > 64
    }) {
        let next = Blake2b512::digest(last);
        last.zeroize();
        last = next;
        chunk.copy_from_slice(&last[..32]);
    }
    let rem = out_len - counter;
    let mut vd = Blake2bVar::new(rem).map_err(|_| Error::Format("Blake2bVar".into()))?;
    Update::update(&mut vd, &last);
    last.zeroize();
    vd.finalize_variable(&mut out[counter..]).map_err(|_| Error::Format("Blake2bVar finalize".into()))?;
    Ok(())
}

fn argon2_compute(
    spec: &Argon2Spec<'_>,
    pwd: &[u8],
    salt: &[u8],
    out: &mut [u8; 32],
    memory_blocks: &mut [argon2::Block],
    workers: usize,
) -> Result<()> {
    use blake2::{Blake2b512, Digest};
    use zeroize::Zeroize;

    if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(Error::Other("interrupted".into()));
    }
    let params = spec.params;
    let alg = spec.alg;
    let ver = spec.ver;
    let lanes = params.p_cost() as usize;
    if lanes == 0 {
        return Err(Error::Format("Argon2 lanes must be >= 1".into()));
    }
    if salt.len() < argon2::MIN_SALT_LEN {
        return Err(Error::Format("Argon2 salt too short".into()));
    }
    let block_count = params.block_count();
    let memory_blocks =
        memory_blocks.get_mut(..block_count).ok_or_else(|| Error::Format("Argon2 memory buffer too small".into()))?;
    let lane_length = block_count / lanes;
    let segment_length = lane_length / SYNC_POINTS;
    if segment_length < 2 {
        return Err(Error::Format("Argon2 segment length too small".into()));
    }
    let iterations = params.t_cost() as usize;
    let alg_u32: u32 = match alg {
        argon2::Algorithm::Argon2d => 0,
        argon2::Algorithm::Argon2i => 1,
        argon2::Algorithm::Argon2id => 2,
    };
    let ver_u32: u32 = u32::from(ver);

    // H_0 = Blake2b-512(p || out_len || m || t || v || y || |P| || P || |S| || S || 0 || 0)
    let mut h = Blake2b512::new();
    h.update(params.p_cost().to_le_bytes());
    h.update(32u32.to_le_bytes());
    h.update(params.m_cost().to_le_bytes());
    h.update(params.t_cost().to_le_bytes());
    h.update(ver_u32.to_le_bytes());
    h.update(alg_u32.to_le_bytes());
    h.update((pwd.len() as u32).to_le_bytes());
    h.update(pwd);
    h.update((salt.len() as u32).to_le_bytes());
    h.update(salt);
    h.update(0u32.to_le_bytes()); // no secret key K
    h.update(0u32.to_le_bytes()); // no associated data A
    let mut h0: [u8; 64] = h.finalize().into();

    let workers = workers.clamp(1, lanes);
    let matrix = SharedMatrix { ptr: memory_blocks.as_mut_ptr(), len: block_count };
    let h0_ref: &[u8; 64] = &h0;
    let aborted = std::sync::atomic::AtomicBool::new(false);
    let aborted_ref = &aborted;

    let run_worker = |tid: usize, active_workers: usize, barrier: Option<&std::sync::Barrier>| {
        #[cfg(target_os = "macos")]
        if tid > 0 {
            unsafe {
                let _ = libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0);
            }
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            crate::harden::enable_dit();
        }
        let sync = || {
            if let Some(b) = barrier {
                b.wait();
            }
        };
        // Phase 0: Initialize blocks 0 and 1 of each assigned lane.
        let mut raw_block = [0u8; argon2::Block::SIZE];
        for lane in (tid..lanes).step_by(active_workers) {
            for i in 0u32..2u32 {
                let l = lane as u32;
                blake2b_long(&[h0_ref, &i.to_le_bytes(), &l.to_le_bytes()], &mut raw_block)
                    .expect("fixed 1024-byte blake2b_long");
                let mut blk = argon2::Block::default();
                for (dst, chunk) in blk.as_mut().iter_mut().zip(raw_block.chunks_exact(8)) {
                    *dst = u64::from_le_bytes(chunk.try_into().unwrap());
                }
                // SAFETY: `lane` is partitioned uniquely to `tid`.
                unsafe {
                    matrix.write(lane * lane_length + (i as usize), blk);
                }
                blk.zeroize();
            }
        }
        raw_block.zeroize();
        sync();

        let zero_block = argon2::Block::default();
        let mut address_block = argon2::Block::default();
        let mut input_block = argon2::Block::default();
        let mut r_scratch = argon2::Block::default();
        let mut q_scratch = argon2::Block::default();

        for pass in 0..iterations {
            let xor_dst = ver != argon2::Version::V0x10 && pass != 0;
            for slice in 0..SYNC_POINTS {
                let data_independent = alg == argon2::Algorithm::Argon2i
                    || (alg == argon2::Algorithm::Argon2id && pass == 0 && slice < SYNC_POINTS / 2);

                for lane in (tid..lanes).step_by(active_workers) {
                    if data_independent {
                        address_block.zeroize();
                        input_block.zeroize();
                        input_block.as_mut()[..6].copy_from_slice(&[
                            pass as u64,
                            lane as u64,
                            slice as u64,
                            block_count as u64,
                            iterations as u64,
                            alg_u32 as u64,
                        ]);
                    }
                    let first_block = if pass == 0 && slice == 0 {
                        if data_independent {
                            input_block.as_mut()[6] += 1;
                            compress_into(
                                &mut address_block,
                                &zero_block,
                                &input_block,
                                false,
                                &mut r_scratch,
                                &mut q_scratch,
                            );
                            compress_self(&mut address_block, &zero_block, &mut r_scratch, &mut q_scratch);
                        }
                        2
                    } else {
                        0
                    };

                    let base_index = lane * lane_length + slice * segment_length;
                    let mut prev_index = if slice == 0 && first_block == 0 {
                        base_index + lane_length - 1
                    } else {
                        base_index + first_block - 1
                    };

                    for block in first_block..segment_length {
                        let cur_index = base_index + block;
                        let rand = if data_independent {
                            let addr_idx = block % ADDRESSES_IN_BLOCK;
                            if addr_idx == 0 {
                                input_block.as_mut()[6] += 1;
                                compress_into(
                                    &mut address_block,
                                    &zero_block,
                                    &input_block,
                                    false,
                                    &mut r_scratch,
                                    &mut q_scratch,
                                );
                                compress_self(&mut address_block, &zero_block, &mut r_scratch, &mut q_scratch);
                            }
                            address_block.as_ref()[addr_idx]
                        } else {
                            // SAFETY: `prev_index` is in `lane`, owned by `tid`.
                            unsafe { matrix.read(prev_index).as_ref()[0] }
                        };

                        let ref_lane = if pass == 0 && slice == 0 { lane } else { ((rand >> 32) as usize) % lanes };

                        let ref_area_size = if pass == 0 {
                            if slice == 0 {
                                block - 1
                            } else if ref_lane == lane {
                                slice * segment_length + block - 1
                            } else {
                                slice * segment_length - usize::from(block == 0)
                            }
                        } else if ref_lane == lane {
                            lane_length - segment_length + block - 1
                        } else {
                            lane_length - segment_length - usize::from(block == 0)
                        };

                        let mut map = rand & 0xFFFF_FFFF;
                        map = (map * map) >> 32;
                        let rel_pos = ref_area_size - 1 - (((ref_area_size as u64) * map) >> 32) as usize;
                        let start_pos =
                            if pass != 0 && slice != SYNC_POINTS - 1 { (slice + 1) * segment_length } else { 0 };
                        let lane_index = (start_pos + rel_pos) % lane_length;
                        // Runtime safety gate: cross-lane reads never touch the active `slice`.
                        assert!(ref_lane == lane || (lane_index / segment_length) != slice);
                        let ref_index = ref_lane * lane_length + lane_index;

                        // SAFETY: `prev_index` is in our `lane`; `ref_index` is either in our
                        // `lane` or in a completed slice `!= slice` that no thread mutates now;
                        // `cur_index` is in our exclusive `(lane, slice)` segment.
                        // Note: `cur_index` can never equal `prev_index` or `ref_index`, so
                        // `&mut matrix[cur_index]` never aliases `&matrix[prev_index]` / `&matrix[ref_index]`.
                        assert!(
                            cur_index != prev_index
                                && cur_index != ref_index
                                && cur_index < matrix.len
                                && prev_index < matrix.len
                                && ref_index < matrix.len
                        );
                        unsafe {
                            let ref_ptr = matrix.ptr.add(ref_index);
                            let dst_ptr = matrix.ptr_mut(cur_index);
                            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
                            {
                                neon::prefetch_read_block(ref_ptr);
                                if xor_dst {
                                    neon::prefetch_write_block(dst_ptr);
                                }
                            }
                            let prev_blk = &*matrix.ptr.add(prev_index);
                            let ref_blk = &*ref_ptr;
                            let dst_blk = &mut *dst_ptr;
                            compress_into(dst_blk, prev_blk, ref_blk, xor_dst, &mut r_scratch, &mut q_scratch);
                        }
                        prev_index = cur_index;
                    }
                }
                if slice == SYNC_POINTS - 1
                    && tid == 0
                    && crate::clipboard::STOP.load(std::sync::atomic::Ordering::Relaxed)
                {
                    aborted_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                sync();
                if aborted_ref.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
            }
            if aborted_ref.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
        }
        address_block.zeroize();
        input_block.zeroize();
        r_scratch.zeroize();
        q_scratch.zeroize();
    };

    let mut ran_parallel = false;
    let mut final_block = argon2::Block::default();
    if workers > 1 {
        let barrier = std::sync::Barrier::new(workers);
        // Deadlock-free startup gate: helper threads wait until all `workers - 1`
        // OS threads have spawned before entering `barrier` (0 = wait, 1 = go, 2 = abort).
        let gate = (std::sync::Mutex::new(0u8), std::sync::Condvar::new());
        let final_ref = &mut final_block;
        std::thread::scope(|scope| {
            let mut spawn_ok = true;
            for tid in 1..workers {
                let barrier = &barrier;
                let gate = &gate;
                let res =
                    std::thread::Builder::new().name(format!("kpt-argon2-{tid}")).spawn_scoped(scope, move || {
                        {
                            let (lock, cvar) = gate;
                            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                            while *st == 0 {
                                st = cvar.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                            if *st != 1 {
                                return;
                            }
                        }
                        run_worker(tid, workers, Some(barrier));
                        // Wait while thread 0 folds the final lane blocks, then wipe our lanes in parallel.
                        barrier.wait();
                        for lane in (tid..lanes).step_by(workers) {
                            // SAFETY: Disjoint lane ownership after final_block fold completed.
                            unsafe {
                                matrix.wipe_range(lane * lane_length, lane_length);
                            }
                        }
                    });
                if res.is_err() {
                    spawn_ok = false;
                    break;
                }
            }
            {
                let (lock, cvar) = &gate;
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                *st = if spawn_ok { 1 } else { 2 };
                cvar.notify_all();
            }
            if spawn_ok {
                ran_parallel = true;
                run_worker(0, workers, Some(&barrier));
                // SAFETY: Final barrier inside `run_worker` completed; all lanes are quiescent.
                unsafe {
                    *final_ref = *matrix.read(lane_length - 1);
                    for l in 1..lanes {
                        *final_ref ^= matrix.read(l * lane_length + (lane_length - 1));
                    }
                }
                barrier.wait();
                for lane in (0..lanes).step_by(workers) {
                    // SAFETY: Disjoint lane ownership after final_block fold completed.
                    unsafe {
                        matrix.wipe_range(lane * lane_length, lane_length);
                    }
                }
                if lanes * lane_length < block_count {
                    unsafe {
                        matrix.wipe_range(lanes * lane_length, block_count - lanes * lane_length);
                    }
                }
            }
        });
    }
    if !ran_parallel {
        run_worker(0, 1, None);
        final_block = memory_blocks[lane_length - 1];
        for l in 1..lanes {
            final_block ^= &memory_blocks[l * lane_length + (lane_length - 1)];
        }
        for b in memory_blocks.iter_mut() {
            b.zeroize();
        }
    }
    h0.zeroize();
    if aborted.load(std::sync::atomic::Ordering::Relaxed) {
        final_block.zeroize();
        return Err(Error::Other("interrupted".into()));
    }

    let mut final_bytes = [0u8; argon2::Block::SIZE];
    for (chunk, word) in final_bytes.chunks_exact_mut(8).zip(final_block.as_ref().iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let r = blake2b_long(&[&final_bytes], out);
    final_block.zeroize();
    final_bytes.zeroize();
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vd_roundtrip_preserves_unknown() {
        let mut d = VariantDict { version: 0x0100, entries: vec![] };
        d.set("$UUID", VT_BYTES, KDF_ARGON2ID.to_vec());
        d.set("M", VT_U64, (64u64 << 20).to_le_bytes().to_vec());
        d.set("X-unknown", VT_STR, b"keep me".to_vec());
        let b = d.serialize();
        let e = VariantDict::parse(&b).unwrap();
        assert_eq!(d, e);
        assert_eq!(e.serialize(), b);
    }
    #[test]
    fn vd_rejects_truncation() {
        let mut d = VariantDict { version: 0x0100, entries: vec![] };
        d.set("S", VT_BYTES, vec![1; 32]);
        let b = d.serialize();
        for n in 0..b.len() - 1 {
            assert!(VariantDict::parse(&b[..n]).is_err());
        }
    }
    #[test]
    fn limits() {
        let k = Kdf::Argon2 { id: true, memory: 1 << 40, iterations: 2, parallelism: 2, version: 0x13 };
        assert!(k.check_limits(&KdfLimits::default()).is_err());
    }
    #[test]
    fn default_limit_refuses_pre_auth_multi_gib_argon2() {
        let at = |m: u64| Kdf::Argon2 { id: true, memory: m, iterations: 2, parallelism: 2, version: 0x13 };
        assert!(at(1 << 30).check_limits(&KdfLimits::default()).is_ok());
        let e = at(4 << 30).check_limits(&KdfLimits::default()).unwrap_err().to_string();
        assert!(e.contains("--allow-huge-kdf"), "{e}");
    }

    #[test]
    fn parallel_argon2_matches_reference_across_modes_versions_and_lanes() {
        let raw = [0x5Au8; 32];
        let salt = [0xC3u8; 32];
        for id in [true, false] {
            for version in [argon2::Version::V0x13, argon2::Version::V0x10] {
                for lanes in [2u32, 3, 4, 7] {
                    for t_cost in [1u32, 3] {
                        let m_kib = lanes * 64; // multiple of 4 * lanes, exercises >128-address blocks too
                        let params = argon2::Params::new(m_kib, t_cost, lanes, Some(32)).unwrap();
                        let alg = if id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2d };
                        let mut expect = [0u8; 32];
                        argon2::Argon2::new(alg, version, params.clone())
                            .hash_password_into(&raw, &salt, &mut expect)
                            .unwrap();
                        let spec = Argon2Spec { params: &params, alg, ver: version };
                        for workers in [1usize, 2, 4, lanes as usize] {
                            let mut mem = LockedBlocks::allocate(params.block_count(), (m_kib as u64) * 1024).unwrap();
                            let mut got = [0u8; 32];
                            argon2_compute(&spec, &raw, &salt, &mut got, mem.as_mut_slice(), workers).unwrap();
                            assert_eq!(
                                got, expect,
                                "mismatch for id={id} ver={version:?} lanes={lanes} t={t_cost} workers={workers}"
                            );
                            assert!(
                                mem.as_mut_slice().iter().all(|b| b.as_ref().iter().all(|&w| w == 0)),
                                "argon2_compute failed to wipe working matrix for workers={workers}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn locked_blocks_page_aligned_and_large_multilane_transform() {
        // 8 MiB (>= 4 MiB threshold) exercises the automatic multi-threaded path in `Kdf::transform`.
        let raw = [0x11u8; 32];
        let salt = [0x22u8; 32];
        let kdf = Kdf::Argon2 { id: true, memory: 8 << 20, iterations: 2, parallelism: 4, version: 0x13 };
        let got = kdf.transform(&raw, &salt).unwrap();
        let params = argon2::Params::new(8 << 10, 2, 4, Some(32)).unwrap();
        let mut expect = [0u8; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(&raw, &salt, &mut expect)
            .unwrap();
        assert_eq!(got.expose(), &expect);
    }

    #[test]
    fn argon2_self_test_passes_for_all_modes_and_lane_counts() {
        for alg in [argon2::Algorithm::Argon2id, argon2::Algorithm::Argon2d] {
            for ver in [argon2::Version::V0x13, argon2::Version::V0x10] {
                for p in [1u32, 2, 3, 8, 24] {
                    for (m_kib, workers) in [(8 * p, 1), (64 * p, p as usize), (1 << 20, 1), (1 << 20, p as usize)] {
                        argon2_self_test(alg, ver, p, m_kib, 2, workers).unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn locked_blocks_wipe_zeroes_all_bytes() {
        let mut mem = LockedBlocks::allocate(1024, 1 << 20).unwrap();
        for (i, blk) in mem.as_mut_slice().iter_mut().enumerate() {
            blk.as_mut().fill((i as u64).wrapping_add(0xDEAD_BEEF_CAFE_BABE));
        }
        assert!(mem.as_mut_slice().iter().any(|b| b.as_ref().iter().any(|&w| w != 0)));
        mem.wipe();
        assert!(mem.as_mut_slice().iter().all(|b| b.as_ref().iter().all(|&w| w == 0)));
    }

    #[test]
    fn variant_dict_rejects_duplicate_keys() {
        let mut d = VariantDict { version: 0x0100, entries: Vec::new() };
        d.entries.push(VdEntry { vtype: VT_BYTES, key: "S".into(), value: vec![1; 32] });
        d.entries.push(VdEntry { vtype: VT_BYTES, key: "S".into(), value: vec![2; 32] });
        let raw = d.serialize();
        assert!(matches!(VariantDict::parse(&raw), Err(Error::Format(_))));
    }
}
