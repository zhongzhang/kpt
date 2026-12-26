//! Fault-injection simulation harness (debug builds only: KPT_FAULT and
//! --yubikey-mock exist only with debug_assertions).
//!
//! Every check re-opens files in a FRESH `kpt` process with FRESH credentials
//! (password on stdin + keyfile + optional mock YubiKey) and, for vaults
//! without the YubiKey factor, also with `keepassxc-cli` (differential).
//! Nothing here reuses a cached transformed key.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

pub const PW: &str = "sim pw ⚡ 7";
pub type Titles = BTreeSet<String>;
type SeenCache = BTreeMap<PathBuf, ((u64, i64, i64), Titles)>;

pub fn root() -> PathBuf {
    let p = std::env::var_os("KPT_SIM_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    std::fs::create_dir_all(&p).unwrap();
    p
}

pub fn titles(v: &[&str]) -> Titles {
    v.iter().map(|s| s.to_string()).collect()
}

pub struct Sim {
    _tmp: tempfile::TempDir,
    pub base: PathBuf,
    /// Directory holding the vault (and every sibling kpt may write).
    pub dir: PathBuf,
    pub db: PathBuf,
    pub kf: PathBuf,
    pub mock: Option<PathBuf>,
    /// Outside directory: planted-link targets, never written by kpt.
    pub outside: PathBuf,
    pub cfg: PathBuf,
    /// Copies already verified, keyed by (inode, mtime): kpt writes copies by
    /// rename (new inode), so an unchanged key means unchanged bytes.
    seen: std::sync::Mutex<SeenCache>,
    /// Every state the vault has held (copies may hold any of them).
    pub history: std::sync::Mutex<Vec<Titles>>,
}

/// Result of a run: exit code, or the signal that killed it.
pub fn code(o: &Output) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    o.status.code().unwrap_or_else(|| 1000 + o.status.signal().unwrap_or(0))
}
pub fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
pub fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Waits for a child up to `t`; SIGKILLs it on timeout (returns None).
pub fn wait_timeout(mut ch: Child, t: Duration) -> Option<Output> {
    let start = Instant::now();
    loop {
        match ch.try_wait().unwrap() {
            Some(_) => return Some(ch.wait_with_output().unwrap()),
            None if start.elapsed() > t => {
                let _ = ch.kill();
                let _ = ch.wait();
                return None;
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

impl Sim {
    /// New sandbox with a fresh vault holding `init` entries. `yk`: add the
    /// mock-YubiKey factor (then keepassxc-cli cannot open it).
    pub fn new(yk: bool, backups: usize, init: &[&str]) -> Sim {
        Sim::new_at(&root(), yk, backups, init)
    }
    pub fn new_at(at: &Path, yk: bool, backups: usize, init: &[&str]) -> Sim {
        let tmp = tempfile::Builder::new().prefix("sim").tempdir_in(at).unwrap();
        let base = tmp.path().to_path_buf();
        let dir = base.join("vault");
        let outside = base.join("outside");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let kf = base.join("key.bin");
        std::fs::write(&kf, kpt::rng::bytes::<128>()).unwrap();
        let mock = yk.then(|| {
            let m = base.join("yk.hex");
            std::fs::write(&m, hex::encode(kpt::rng::bytes::<20>())).unwrap();
            m
        });
        let cfg = base.join("config.toml");
        std::fs::write(&cfg, format!("backups = {backups}\n")).unwrap();
        let s = Sim {
            _tmp: tmp,
            base,
            db: dir.join("v.kdbx"),
            dir,
            kf,
            mock,
            outside,
            cfg,
            seen: Default::default(),
            history: Default::default(),
        };
        let o = s.run(&["create", s.db_s(), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"], &[]);
        assert_eq!(code(&o), 0, "create: {}", err(&o));
        let mut st = Titles::new();
        s.history.lock().unwrap().push(st.clone());
        for t in init {
            let o = s.add(t, &[]);
            assert_eq!(code(&o), 0, "add {t}: {}", err(&o));
            st.insert(t.to_string());
            s.history.lock().unwrap().push(st.clone());
        }
        s
    }
    pub fn db_s(&self) -> &str {
        self.db.to_str().unwrap()
    }
    pub fn sib(&self, suffix: &str) -> PathBuf {
        self.dir.join(format!("v.kdbx{suffix}"))
    }
    pub fn set_backups(&self, n: usize) {
        std::fs::write(&self.cfg, format!("backups = {n}\n")).unwrap();
    }

    /// `kpt` command with this sandbox's credentials. `mock` overrides the
    /// YubiKey secret file (wrong-key tests).
    pub fn cmd_with(&self, kf: Option<&Path>, mock: Option<&Path>) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kpt"));
        c.env("KPT_CONFIG", &self.cfg).env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY").env_remove("KPT_FAULT");
        c.arg("--pw-stdin").arg("--no-remember");
        if let Some(k) = kf {
            c.arg("-k").arg(k);
        }
        if let Some(m) = mock {
            c.arg("--yubikey-mock").arg(m);
        }
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        c
    }
    pub fn cmd(&self) -> Command {
        self.cmd_with(Some(&self.kf), self.mock.as_deref())
    }
    pub fn spawn(&self, args: &[&str], env: &[(&str, &str)]) -> Child {
        let mut c = self.cmd();
        c.args(args);
        for (k, v) in env {
            c.env(k, v);
        }
        feed(c.spawn().unwrap())
    }
    pub fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        wait_timeout(self.spawn(args, env), Duration::from_secs(120)).expect("kpt hung (>120 s)")
    }
    pub fn add(&self, title: &str, env: &[(&str, &str)]) -> Output {
        self.run(&["add", self.db_s(), title, "-u", "u"], env)
    }

    /// Title set of `path` read by a fresh kpt process with fresh credentials.
    pub fn titles_kpt(&self, path: &Path) -> Result<Titles, String> {
        let mut c = self.cmd();
        c.args(["ls", path.to_str().unwrap(), "-R"]);
        let o = wait_timeout(feed(c.spawn().unwrap()), Duration::from_secs(60)).ok_or("kpt ls hung")?;
        if code(&o) != 0 {
            return Err(format!("kpt ls exit {}: {}", code(&o), err(&o).trim()));
        }
        Ok(out(&o)
            .lines()
            .filter(|l| !l.ends_with('/') && !l.is_empty())
            .map(|l| l.rsplit('/').next().unwrap().to_string())
            .collect())
    }
    pub fn titles_kpxc(&self, path: &Path) -> Result<Titles, String> {
        let Some(bin) = kpxc_bin() else {
            return Err("keepassxc-cli not found".into());
        };
        let mut c = Command::new(bin);
        c.args(["ls", "-q", "-R", "-f", "-k"]).arg(&self.kf).arg(path);
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let o =
            wait_timeout(feed(c.spawn().map_err(|e| e.to_string())?), Duration::from_secs(60)).ok_or("kpxc hung")?;
        if code(&o) != 0 {
            return Err(format!("keepassxc-cli exit {}: {}", code(&o), err(&o).trim()));
        }
        Ok(out(&o)
            .lines()
            .filter(|l| !l.ends_with('/') && !l.is_empty() && !l.starts_with('['))
            .map(|l| l.rsplit('/').next().unwrap().to_string())
            .collect())
    }
    pub fn read(&self, path: &Path) -> Result<Titles, String> {
        let a = self.titles_kpt(path)?;
        if self.mock.is_none() {
            if kpxc_bin().is_some() {
                let b = self.titles_kpxc(path)?;
                if a != b {
                    return Err(format!("kpt/keepassxc-cli disagree on {}: {a:?} vs {b:?}", path.display()));
                }
            } else {
                static NOTED: std::sync::Once = std::sync::Once::new();
                NOTED.call_once(|| eprintln!("sim: keepassxc-cli not found; skipping differential checks"));
            }
        }
        Ok(a)
    }

    /// Copies kpt may have written beside the vault.
    pub fn copies(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let n = p.file_name().unwrap().to_string_lossy();
                (n.starts_with("v.kdbx.kpt.bak") || n.starts_with("v.kdbx.kpt-"))
                    && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
            })
            .collect();
        v.sort();
        v
    }
    /// Leftover temp files (`.v.kdbx.*.tmp`).
    pub fn tmps(&self) -> usize {
        std::fs::read_dir(&self.dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count()
    }

    /// THE invariant, run after every simulated step:
    /// (a)+(b) the vault reopens in a fresh process with fresh credentials and
    /// holds exactly `old` or `new`; every kpt copy (.kpt.bak*, .kpt-prev-*,
    /// .kpt-conflict-*) reopens and holds one of the `history` states.
    /// (c) is checked by `Snap::assert_same` on files kpt must not touch.
    /// Returns true if the vault holds `new`.
    pub fn check(&self, old: &Titles, new: &Titles, history: &[Titles]) -> Result<bool, String> {
        let v = self.read(&self.db)?;
        let is_new = if &v == new {
            true
        } else if &v == old {
            false
        } else {
            return Err(format!("vault holds neither old nor new: {v:?} (old {old:?}, new {new:?})"));
        };
        {
            let mut h = self.history.lock().unwrap();
            if !h.contains(&v) {
                h.push(v.clone());
            }
        }
        for c in self.copies() {
            let m = std::fs::symlink_metadata(&c).map_err(|e| e.to_string())?;
            let k = (m.ino(), m.mtime(), m.mtime_nsec());
            let cached = self.seen.lock().unwrap().get(&c).filter(|(kk, _)| *kk == k).map(|(_, t)| t.clone());
            let t = match cached {
                Some(t) => t,
                None => {
                    let t = self.read(&c)?;
                    self.seen.lock().unwrap().insert(c.clone(), (k, t.clone()));
                    t
                }
            };
            if !history.contains(&t) && !self.history.lock().unwrap().contains(&t) {
                return Err(format!("{} holds an unknown state {t:?}", c.display()));
            }
        }
        Ok(is_new)
    }
}

fn kpxc_bin() -> Option<&'static Path> {
    static BIN: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        if let Some(p) = std::env::var_os("KEEPASSXC_CLI").filter(|v| !v.is_empty()).map(PathBuf::from) {
            if p.is_file() {
                return Some(p);
            }
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let cand = dir.join("keepassxc-cli");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mac = PathBuf::from("/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli");
            if mac.is_file() {
                return Some(mac);
            }
        }
        None
    })
    .as_deref()
}

fn feed(mut ch: Child) -> Child {
    if let Some(mut i) = ch.stdin.take() {
        let _ = i.write_all(format!("{PW}\n").as_bytes());
    }
    ch
}

/// Snapshot of files kpt must never delete or modify: kind + sha256 (regular),
/// link target (symlink), inode (to catch replace-by-rename).
#[derive(PartialEq, Debug, Clone)]
pub struct Snap(pub BTreeMap<PathBuf, String>);

pub fn describe(p: &Path) -> String {
    match std::fs::symlink_metadata(p) {
        Err(_) => "MISSING".into(),
        Ok(m) => {
            let ft = m.file_type();
            if ft.is_symlink() {
                format!("link->{}", std::fs::read_link(p).unwrap().display())
            } else if ft.is_dir() {
                let mut n: Vec<_> = std::fs::read_dir(p).unwrap().flatten().map(|e| e.file_name()).collect();
                n.sort();
                format!("dir ino={} {n:?}", m.ino())
            } else if ft.is_fifo() {
                format!("fifo ino={}", m.ino())
            } else {
                format!(
                    "file ino={} mode={:o} sha={}",
                    m.ino(),
                    m.mode() & 0o7777,
                    hex::encode(kpt::crypto::sha256(&[&std::fs::read(p).unwrap()]))
                )
            }
        }
    }
}

impl Snap {
    pub fn of(paths: &[PathBuf]) -> Snap {
        Snap(paths.iter().map(|p| (p.clone(), describe(p))).collect())
    }
    /// Every regular file / link / fifo under `dir` (recursive), except names
    /// for which `skip` is true.
    pub fn tree(dir: &Path, skip: &dyn Fn(&Path) -> bool) -> Snap {
        let mut v = vec![];
        fn walk(d: &Path, v: &mut Vec<PathBuf>, skip: &dyn Fn(&Path) -> bool) {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                let p = e.path();
                if skip(&p) {
                    continue;
                }
                if e.file_type().unwrap().is_dir() {
                    walk(&p, v, skip);
                }
                v.push(p);
            }
        }
        walk(dir, &mut v, skip);
        Snap::of(&v)
    }
    pub fn assert_same(&self, what: &str) -> Result<(), String> {
        for (p, d) in &self.0 {
            let now = describe(p);
            if &now != d {
                return Err(format!("{what}: {} changed: {d} -> {now}", p.display()));
            }
        }
        Ok(())
    }
}

/// Tiny xorshift RNG (no new crates); seed printed by callers for replay.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}
pub fn seed() -> u64 {
    std::env::var("KPT_SIM_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| u64::from_le_bytes(kpt::rng::bytes::<8>()) | 1)
}
