//! Non-secret preferences: ~/.config/kpt/config.toml (0600). Stores the last
//! database path and, per database, the chosen YubiKey serial + slot and key
//! file PATH — never passwords, responses or key material.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DbPrefs {
    pub yubikey_serial: Option<u32>,
    pub yubikey_slot: Option<u8>,
    pub keyfile: Option<PathBuf>,
}

/// Unknown keys are an error (a typo like `backup = 3` must not silently
/// become the default); such a file is `broken`: warned about, never rewritten.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub last_db: Option<PathBuf>,
    #[serde(default = "d_clip")]
    pub clipboard_seconds: u64,
    #[serde(default = "d_idle")]
    pub idle_lock_seconds: u64,
    #[serde(default = "d_backups")]
    pub backups: usize,
    #[serde(default)]
    pub databases: BTreeMap<String, DbPrefs>,
    /// The file existed but did not parse: never overwrite it.
    #[serde(skip)]
    pub broken: bool,
    #[serde(skip)]
    broken_detail: Option<String>,
    #[serde(skip)]
    source_path: Option<PathBuf>,
    /// File text at load (None = no file): `save` skips if it changed since.
    #[serde(skip)]
    loaded: Option<String>,
}
fn d_clip() -> u64 {
    10
}
fn d_idle() -> u64 {
    300
}
/// One rotating `.kpt.bak` unless the config says otherwise (`backups = 0` opts out).
fn d_backups() -> usize {
    1
}
impl Default for Config {
    fn default() -> Self {
        Config {
            last_db: None,
            clipboard_seconds: 10,
            idle_lock_seconds: 300,
            backups: d_backups(),
            databases: BTreeMap::new(),
            broken: false,
            broken_detail: None,
            source_path: None,
            loaded: None,
        }
    }
}

pub fn path() -> Option<PathBuf> {
    resolve_path(
        std::env::var_os("KPT_CONFIG").filter(|v| !v.is_empty()).map(PathBuf::from),
        std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from),
        dirs::home_dir(),
        dirs::config_dir(),
        cfg!(target_os = "macos"),
    )
}

/// Resolves the config file path.
///
/// Order:
/// 1. `KPT_CONFIG` override (if set and non-empty).
/// 2. On macOS: `$XDG_CONFIG_HOME/kpt/config.toml` if set and **absolute** (per
///    XDG Base Directory Spec); else `~/.config/kpt/config.toml` if it already
///    exists; else preserve an existing `~/Library/Application Support/kpt/config.toml`;
///    else default to `~/.config/kpt/config.toml`.
/// 3. Elsewhere: `dirs::config_dir()/kpt/config.toml`.
fn resolve_path(
    kpt_config: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    platform_config_dir: Option<PathBuf>,
    macos: bool,
) -> Option<PathBuf> {
    if let Some(p) = kpt_config.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p);
    }
    if macos {
        // Per XDG Base Directory Specification, relative XDG_CONFIG_HOME must
        // be ignored (prevents CWD-dependent config hijacking).
        if let Some(xdg) = xdg_config_home.filter(|p| p.is_absolute()) {
            return Some(xdg.join("kpt").join("config.toml"));
        }
        let dot_config = home_dir.map(|h| h.join(".config").join("kpt").join("config.toml"));
        if let Some(ref p) = dot_config {
            if p.symlink_metadata().is_ok() {
                return Some(p.clone());
            }
        }
        if let Some(ref legacy_dir) = platform_config_dir {
            let legacy = legacy_dir.join("kpt").join("config.toml");
            if legacy.symlink_metadata().is_ok() {
                return Some(legacy);
            }
        }
        if let Some(p) = dot_config {
            return Some(p);
        }
    }
    platform_config_dir.map(|d| d.join("kpt").join("config.toml"))
}

const MAX_CONFIG_BYTES: usize = 1 << 20;

enum ReadCfg {
    Missing,
    Ok(String),
    Broken(String),
}

fn read_config_state(p: &std::path::Path) -> ReadCfg {
    use std::io::Read;
    let f = match crate::fsio::open_read_nonblocking(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(p).is_ok() {
                return ReadCfg::Broken("dangling symlink".into());
            }
            return ReadCfg::Missing;
        }
        Err(e) => return ReadCfg::Broken(e.to_string()),
    };
    let m = match f.metadata() {
        Ok(m) => m,
        Err(e) => return ReadCfg::Broken(e.to_string()),
    };
    if !m.is_file() {
        return ReadCfg::Broken("not a regular file".into());
    }
    if m.len() > MAX_CONFIG_BYTES as u64 {
        return ReadCfg::Broken("exceeds 1 MiB size limit".into());
    }
    let cap = usize::try_from(m.len()).unwrap_or(0).min(MAX_CONFIG_BYTES);
    let mut buf = Vec::with_capacity(cap);
    if let Err(e) = f.take(MAX_CONFIG_BYTES as u64 + 1).read_to_end(&mut buf) {
        return ReadCfg::Broken(e.to_string());
    }
    if buf.len() > MAX_CONFIG_BYTES {
        return ReadCfg::Broken("exceeds 1 MiB size limit".into());
    }
    match String::from_utf8(buf) {
        Ok(s) => ReadCfg::Ok(s),
        Err(_) => ReadCfg::Broken("not valid UTF-8".into()),
    }
}

impl Config {
    pub fn load() -> Config {
        let Some(p) = path() else { return Config::default() };
        Self::load_from_path(p)
    }

    fn load_from_path(p: PathBuf) -> Config {
        let broken = |reason: &str| Config {
            backups: 0,
            broken: true,
            broken_detail: Some(format!("{}: {reason}", p.display())),
            source_path: Some(p.clone()),
            ..Config::default()
        };
        let text = match read_config_state(&p) {
            ReadCfg::Ok(t) => t,
            ReadCfg::Missing => return Config { source_path: Some(p), ..Config::default() },
            ReadCfg::Broken(reason) => return broken(&reason),
        };
        match toml::from_str::<Config>(&text) {
            Ok(mut c) => {
                if let Some((db, bad_slot)) = c
                    .databases
                    .iter()
                    .find_map(|(k, v)| v.yubikey_slot.filter(|&s| s != 1 && s != 2).map(|s| (k, s)))
                {
                    return broken(&format!("invalid yubikey_slot {bad_slot} for {db} (must be 1 or 2)"));
                }
                c.loaded = Some(text);
                c.source_path = Some(p);
                c.clipboard_seconds = c.clipboard_seconds.clamp(1, 3600);
                c.idle_lock_seconds = c.idle_lock_seconds.clamp(15, 86400);
                c.backups = c.backups.min(crate::store::MAX_BACKUPS);
                c
            }
            Err(e) => broken(e.message()),
        }
    }
    pub fn broken_detail(&self) -> Option<&str> {
        self.broken.then_some(self.broken_detail.as_deref()).flatten()
    }
    pub fn save(&mut self) {
        if self.broken {
            return;
        }
        let Some(p) = self.source_path.clone().or_else(path) else { return };
        let unchanged = match (read_config_state(&p), &self.loaded) {
            (ReadCfg::Missing, None) => true,
            (ReadCfg::Ok(cur), Some(prev)) => cur == *prev,
            _ => false,
        };
        if !unchanged {
            return;
        }
        let target = std::fs::canonicalize(&p).unwrap_or(p);
        if let Some(d) = target.parent() {
            if !d.exists() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    if let Some(grandparent) = d.parent() {
                        let _ = std::fs::create_dir_all(grandparent);
                    }
                    let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d);
                }
                #[cfg(not(unix))]
                {
                    let _ = std::fs::create_dir_all(d);
                }
            }
        }
        if let Ok(s) = toml::to_string_pretty(self) {
            if crate::store::write_atomic_excluded(&target, s.as_bytes()).is_ok() {
                self.loaded = Some(s);
            }
        }
    }
    pub fn prefs(&self, db: &std::path::Path) -> DbPrefs {
        let k = std::fs::canonicalize(db).unwrap_or(db.to_path_buf()).to_string_lossy().into_owned();
        self.databases.get(&k).cloned().unwrap_or_default()
    }
    pub fn set_prefs(&mut self, db: &std::path::Path, p: DbPrefs) {
        let k = std::fs::canonicalize(db).unwrap_or(db.to_path_buf()).to_string_lossy().into_owned();
        self.databases.insert(k, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_path_prefers_kpt_config_then_xdg_then_dot_config_on_macos() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let app_sup = home.join("Library/Application Support");
        let xdg = tmp.path().join("xdg");
        let override_p = tmp.path().join("custom.toml");

        // 1. KPT_CONFIG always wins (empty KPT_CONFIG is ignored).
        assert_eq!(
            resolve_path(Some(override_p.clone()), Some(xdg.clone()), Some(home.clone()), Some(app_sup.clone()), true),
            Some(override_p)
        );
        assert_eq!(
            resolve_path(Some(PathBuf::new()), Some(xdg.clone()), Some(home.clone()), Some(app_sup.clone()), true),
            Some(xdg.join("kpt/config.toml"))
        );
        // 2. Absolute XDG_CONFIG_HOME is respected on macOS; relative XDG_CONFIG_HOME is ignored.
        assert_eq!(
            resolve_path(None, Some(xdg.clone()), Some(home.clone()), Some(app_sup.clone()), true),
            Some(xdg.join("kpt/config.toml"))
        );
        assert_eq!(
            resolve_path(None, Some(PathBuf::from("relative/cfg")), Some(home.clone()), Some(app_sup.clone()), true),
            Some(home.join(".config/kpt/config.toml"))
        );
        // 3. Default on macOS is ~/.config/kpt/config.toml when no legacy Application Support file exists.
        assert_eq!(
            resolve_path(None, None, Some(home.clone()), Some(app_sup.clone()), true),
            Some(home.join(".config/kpt/config.toml"))
        );
        // 4. Existing legacy ~/Library/Application Support/kpt/config.toml is preserved when ~/.config lacks one,
        //    but absolute XDG_CONFIG_HOME still overrides legacy.
        let legacy = app_sup.join("kpt/config.toml");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, b"").unwrap();
        assert_eq!(resolve_path(None, None, Some(home.clone()), Some(app_sup.clone()), true), Some(legacy.clone()));
        assert_eq!(
            resolve_path(None, Some(xdg.clone()), Some(home.clone()), Some(app_sup.clone()), true),
            Some(xdg.join("kpt/config.toml"))
        );
        // 5. Once ~/.config/kpt/config.toml exists, it takes precedence over legacy Application Support.
        let dot_cfg = home.join(".config/kpt/config.toml");
        std::fs::create_dir_all(dot_cfg.parent().unwrap()).unwrap();
        std::fs::write(&dot_cfg, b"").unwrap();
        assert_eq!(resolve_path(None, None, Some(home.clone()), Some(app_sup.clone()), true), Some(dot_cfg));
        // 6. Non-macOS uses platform_config_dir directly.
        let linux_cfg = tmp.path().join("linux_cfg");
        assert_eq!(
            resolve_path(None, None, Some(home), Some(linux_cfg.clone()), false),
            Some(linux_cfg.join("kpt/config.toml"))
        );
    }

    #[test]
    fn backups_default_one_explicit_zero_honored() {
        assert_eq!(Config::default().backups, 1);
        assert_eq!(toml::from_str::<Config>("").unwrap().backups, 1);
        assert_eq!(toml::from_str::<Config>("idle_lock_seconds = 60\n").unwrap().backups, 1);
        assert_eq!(toml::from_str::<Config>("backups = 0\n").unwrap().backups, 0);
        assert_eq!(toml::from_str::<Config>("backups = 3\n").unwrap().backups, 3);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_config_is_broken_and_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("config.toml");
        let missing = tmp.path().join("missing-target.toml");
        std::os::unix::fs::symlink(&missing, &link).unwrap();
        assert!(matches!(read_config_state(&link), ReadCfg::Broken(ref r) if r.contains("dangling symlink")));
        let mut cfg = Config {
            broken: false,
            broken_detail: None,
            source_path: Some(link.clone()),
            loaded: None,
            ..Config::default()
        };
        cfg.backups = 2;
        cfg.save();
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_link(&link).unwrap(), missing);
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_to_overwrite_newly_created_broken_or_unreadable_config() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("config.toml");
        let mut cfg = Config { source_path: Some(p.clone()), loaded: None, ..Config::default() };
        std::fs::write(&p, b"\xff\xfeinvalid").unwrap();
        cfg.backups = 2;
        cfg.save();
        assert_eq!(std::fs::read(&p).unwrap(), b"\xff\xfeinvalid");

        if unsafe { libc::geteuid() } != 0 {
            std::fs::write(&p, b"backups = 5\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
            cfg.save();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), b"backups = 5\n");
        }
    }

    #[cfg(unix)]
    #[test]
    fn read_config_state_rejects_fifo_without_blocking_and_oversized_files() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("cfg.fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(matches!(read_config_state(&fifo), ReadCfg::Broken(_)));
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).expect("read_config_state blocked on FIFO"));

        let big = tmp.path().join("big.toml");
        std::fs::File::create(&big).unwrap().set_len(MAX_CONFIG_BYTES as u64 + 1).unwrap();
        assert!(matches!(read_config_state(&big), ReadCfg::Broken(ref r) if r.contains("1 MiB")));
    }

    #[test]
    fn load_rejects_invalid_yubikey_slot_as_broken_without_overwriting() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("config.toml");
        let raw = "[databases.\"/tmp/v.kdbx\"]\nyubikey_serial = 12345678\nyubikey_slot = 3\n";
        std::fs::write(&p, raw).unwrap();
        let mut cfg = Config::load_from_path(p.clone());
        assert!(cfg.broken);
        assert_eq!(cfg.backups, 0);
        assert!(cfg.broken_detail().unwrap().contains("yubikey_slot 3"));
        cfg.backups = 2;
        cfg.save();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), raw);
    }
}
