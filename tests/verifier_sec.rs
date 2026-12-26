//! Security re-audit tests (review-2 fresh verifier), updated to assert the fixed behaviour.
#![allow(unsafe_op_in_unsafe_fn)] // test-only allocator shim forwarding to System
//! Adversarial security verifier PoCs (review-2 re-audit, b136fed).
//! Run with: cargo test --test verifier_sec -- --test-threads=1 --nocapture
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

// ---------------------------------------------------------------------------
// Poisoning-free "freed big block" inspector: counts >=1 MiB deallocations that
// still contain non-zero bytes while ARMED.
// ---------------------------------------------------------------------------
struct Inspect;
static ARMED: AtomicBool = AtomicBool::new(false);
static BIG_NONZERO: AtomicUsize = AtomicUsize::new(0);
static BIG_ZERO: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Inspect {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        System.alloc_zeroed(l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        System.realloc(p, l, n)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::SeqCst) && l.size() >= (1 << 20) {
            let s = std::slice::from_raw_parts(p, l.size());
            if s.iter().any(|&b| b != 0) {
                BIG_NONZERO.fetch_add(1, Ordering::SeqCst);
            } else {
                BIG_ZERO.fetch_add(1, Ordering::SeqCst);
            }
        }
        System.dealloc(p, l)
    }
}
#[global_allocator]
static A: Inspect = Inspect;
static SERIAL: Mutex<()> = Mutex::new(());

fn reset() {
    BIG_NONZERO.store(0, Ordering::SeqCst);
    BIG_ZERO.store(0, Ordering::SeqCst);
}

/// CONTROL: the stock argon2 0.5 `hash_password_into` frees its 1 MiB matrix unwiped (S3-4 baseline).
#[test]
fn argon2_control_stock_api_leaves_matrix_unwiped() {
    let _g = SERIAL.lock().unwrap();
    let a = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(1024, 1, 1, Some(32)).unwrap(),
    );
    let mut out = [0u8; 32];
    reset();
    ARMED.store(true, Ordering::SeqCst);
    a.hash_password_into(b"pw-pw-pw", b"saltsaltsaltsaltsaltsaltsaltsalt", &mut out).unwrap();
    ARMED.store(false, Ordering::SeqCst);
    eprintln!("control: nonzero={} zero={}", BIG_NONZERO.load(Ordering::SeqCst), BIG_ZERO.load(Ordering::SeqCst));
    assert!(BIG_NONZERO.load(Ordering::SeqCst) >= 1, "control did not observe an unwiped matrix");
}

/// FIX: kpt's Kdf::transform must never free an unwiped >=1MiB heap block
/// (on Unix it uses a dedicated `mlock`ed `mmap` arena wiped before `munmap`,
/// so zero >=1MiB matrix blocks even enter the malloc heap) and must match the
/// stock argon2 output across all (id, version) variants.
#[test]
fn argon2_kpt_transform_wipes_matrix_and_matches_stock_output() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let seed = b"saltsaltsaltsaltsaltsaltsaltsalt";
    let raw = [7u8; 32];
    for (id, ver) in [(true, 0x13u32), (false, 0x13), (true, 0x10), (false, 0x10)] {
        let k = kpt::kdf::Kdf::Argon2 { id, memory: 1 << 20, iterations: 2, parallelism: 2, version: ver };
        reset();
        ARMED.store(true, Ordering::SeqCst);
        let got = k.transform(&raw, seed).unwrap();
        ARMED.store(false, Ordering::SeqCst);
        let (nz, z) = (BIG_NONZERO.load(Ordering::SeqCst), BIG_ZERO.load(Ordering::SeqCst));
        eprintln!("kpt id={id} v={ver:#x}: nonzero={nz} zero={z}");
        assert_eq!(nz, 0, "kpt freed an unwiped >=1MiB block (id={id} v={ver:#x})");
        #[cfg(not(unix))]
        assert!(z >= 1, "matrix dealloc not observed");
        let alg = if id { argon2::Algorithm::Argon2id } else { argon2::Algorithm::Argon2d };
        let v = if ver == 0x10 { argon2::Version::V0x10 } else { argon2::Version::V0x13 };
        let a = argon2::Argon2::new(alg, v, argon2::Params::new(1024, 2, 2, Some(32)).unwrap());
        let mut want = [0u8; 32];
        a.hash_password_into(&raw, seed, &mut want).unwrap();
        assert_eq!(got.expose(), &want[..], "output differs from stock argon2");
    }
}

// ---------------------------------------------------------------------------
// term_safe_line coverage
// ---------------------------------------------------------------------------
#[test]
fn term_safe_escapes_c0_c1_and_listed_bidi() {
    use kpt::cli::term_safe_line;
    for bad in ["\x1b]52;c;SGVsbG8=\x07", "\u{9b}31m", "\r", "\u{202e}", "\u{2067}", "\x7f"] {
        let s = term_safe_line(bad, true);
        assert!(!s.chars().any(|c| c.is_control() && c != '\t'), "{bad:?} -> {s:?}");
    }
    assert_eq!(term_safe_line("\x1b", false), "\x1b", "pipes must stay raw");
}

/// Fixed after re-audit: format chars are escaped; newlines only in one-line contexts.
#[test]
fn term_safe_format_chars_and_line_newlines_escaped() {
    use kpt::cli::term_safe_line;
    for c in ['\u{200e}', '\u{200f}', '\u{061c}', '\u{200b}', '\u{2028}', '\u{feff}'] {
        let s = c.to_string();
        assert_ne!(term_safe_line(&s, true), s, "U+{:04X}", c as u32);
    }
    assert_eq!(term_safe_line("Bank\nEvil/Fake", true), "Bank\\u{a}Evil/Fake");
}

// ---------------------------------------------------------------------------
// End-to-end via the binary
// ---------------------------------------------------------------------------
const PW: &str = "verifier-pw";
struct Env {
    dir: tempfile::TempDir,
}
impl Env {
    fn new() -> Env {
        Env { dir: tempfile::tempdir().unwrap() }
    }
    fn p(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kpt"));
        c.env("KPT_CONFIG", self.p("config.toml")).env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
        c
    }
    fn run(&self, args: &[&str]) -> Output {
        let mut c = self.cmd();
        c.arg("--pw-stdin").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
        ch.wait_with_output().unwrap()
    }
    fn create(&self) -> PathBuf {
        let db = self.p("t.kdbx");
        let o =
            self.run(&["create", db.to_str().unwrap(), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"]);
        assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
        db
    }
    /// Runs kpt under a pseudo-terminal (`script`), password on fd 3 from a file.
    fn run_tty(&self, args: &str) -> std::process::Output {
        let pwf = self.p("pw.txt");
        std::fs::write(&pwf, format!("{PW}\n")).unwrap();
        let cmdline = format!(
            "KPT_CONFIG='{}' '{}' --pw-fd 3 {} 3<'{}'",
            self.p("config.toml").display(),
            env!("CARGO_BIN_EXE_kpt"),
            args,
            pwf.display()
        );
        let mut c = Command::new("script");
        #[cfg(target_os = "macos")]
        c.args(["-q", "/dev/null", "/bin/bash", "-c", &cmdline]);
        #[cfg(not(target_os = "macos"))]
        c.env("SHELL", "/bin/bash").args(["-qec", &cmdline, "/dev/null"]);
        c.stdin(Stdio::null()).output().unwrap()
    }
}

/// Builds a copy of `db` whose KdfParameters VariantDict has one entry with a
/// terminal-control key and a wrong-size U32 value -> pre-auth Format error that
/// echoes the key.
fn evil_header(db: &Path, out: &Path) {
    let d = std::fs::read(db).unwrap();
    let mut o = d[..12].to_vec();
    let mut p = 12;
    loop {
        let id = d[p];
        let len = u32::from_le_bytes(d[p + 1..p + 5].try_into().unwrap()) as usize;
        let v = &d[p + 5..p + 5 + len];
        p += 5 + len;
        if id == 11 {
            let key = b"\x1b]0;PWNED\x07\x1b[2J";
            let mut vd = vec![0x00, 0x01];
            vd.push(0x04); // U32
            vd.extend_from_slice(&(key.len() as i32).to_le_bytes());
            vd.extend_from_slice(key);
            vd.extend_from_slice(&3i32.to_le_bytes());
            vd.extend_from_slice(&[1, 2, 3]);
            vd.push(0);
            o.push(11);
            o.extend_from_slice(&(vd.len() as u32).to_le_bytes());
            o.extend_from_slice(&vd);
        } else {
            o.push(id);
            o.extend_from_slice(&(len as u32).to_le_bytes());
            o.extend_from_slice(v);
        }
        if id == 0 {
            break;
        }
    }
    o.extend_from_slice(&d[p..]);
    std::fs::write(out, o).unwrap();
}

/// NEW FINDING: a crafted file injects raw ESC sequences into the terminal via
/// stderr error messages BEFORE any credential check (`kpt info`, `kpt ls`).
#[test]
fn preauth_header_error_is_escaped_on_tty() {
    let e = Env::new();
    let db = e.create();
    let evil = e.p("evil.kdbx");
    evil_header(&db, &evil);
    // pipe: stderr carries the raw ESC
    let o = e.run(&["info", evil.to_str().unwrap()]);
    eprintln!("info stderr (pipe): {:?}", String::from_utf8_lossy(&o.stderr));
    assert!(o.stderr.contains(&0x1b), "no raw ESC on stderr");
    // tty (both streams on a pty): fixed after re-audit — error text is escaped
    for cmd in [format!("info '{}'", evil.display()), format!("ls '{}'", evil.display())] {
        let o = e.run_tty(&cmd);
        let t = &o.stdout;
        eprintln!("tty `{cmd}`: {:?}", String::from_utf8_lossy(t));
        assert!(!t.windows(4).any(|w| w == b"\x1b]0;"), "OSC title sequence reached the tty raw for `{cmd}`");
        assert!(String::from_utf8_lossy(t).contains("u{1b}"), "escaped form missing for `{cmd}`");
    }
}

/// S3-1 regression on a tty: entry text with C1 CSI / bidi (survives the XML
/// writer) must be escaped in `ls` output on a tty; pipes stay raw.
#[test]
fn s3_1_ls_escapes_on_tty() {
    let e = Env::new();
    let db = e.create();
    let data = std::fs::read(&db).unwrap();
    let mut d = kpt::format::Database::open(
        &data,
        kpt::keys::CompositeKey::new().with_password(PW.as_bytes()),
        &kpt::kdf::KdfLimits::default(),
    )
    .unwrap();
    let root = d.root_group_path().unwrap();
    d.add_entry(&root, &[("Title", "T\u{9b}1m\u{202e}x")]).unwrap();
    let bytes = d.save_kdbx4().unwrap();
    std::fs::write(&db, bytes).unwrap();
    let ds = db.to_str().unwrap();
    let o = e.run_tty(&format!("ls '{ds}'"));
    assert!(o.status.success(), "ls failed under tty: stderr={}", String::from_utf8_lossy(&o.stderr));
    let s = String::from_utf8_lossy(&o.stdout);
    assert!(!s.contains('\u{9b}') && !s.contains('\u{202e}'), "ls leaked raw C1/bidi: {s:?}");
    assert!(s.contains("T\\u{9b}1m\\u{202e}x"), "ls missing escaped title: {s:?}");
    // pipe stays raw (keepassxc-cli parity)
    let o = e.run(&["ls", ds]);
    assert!(String::from_utf8_lossy(&o.stdout).contains('\u{9b}'), "pipe output not raw");
}

/// `Added entry {entry}` echoes argv raw (operator-controlled; info only).
#[test]
fn added_entry_message_is_escaped_on_tty() {
    let e = Env::new();
    let db = e.create();
    let o = e.run_tty(&format!("add '{}' $'Z\\x1b]0;ARGV\\x07'", db.display()));
    assert!(o.status.success(), "add failed under tty: stderr={}", String::from_utf8_lossy(&o.stderr));
    let s = String::from_utf8_lossy(&o.stdout);
    eprintln!("add tty: {s:?}");
    assert!(!o.stdout.windows(4).any(|w| w == b"\x1b]0;"), "argv echo reached the tty raw");
    assert!(s.contains("Added entry Z\\u{1b}]0;ARGV\\u{7}"), "escaped add message missing: {s:?}");
}
