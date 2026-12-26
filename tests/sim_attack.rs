//! Attack / failure simulations: lockout, corrupt config, filesystem faults,
//! planted siblings, sync artifacts, file mode. Debug builds only.
//!   cargo test --test sim_attack -- --nocapture --test-threads 2
//! Env: KPT_SIM_DIR, KPT_SIM_HEAVY_MIB (lockout Argon2 MiB, default 256).
#![cfg(debug_assertions)]
#[path = "sim/common.rs"]
mod common;
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn mkfifo(p: &Path) {
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}
fn set_old_mtime(p: &Path) {
    let f = std::fs::File::options().write(true).open(p).unwrap();
    f.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600)).unwrap();
}
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}
/// Sandbox + kpt binary copy under /tmp (the workspace mount denies uid
/// 65534 even with group 0), for the non-root tests.
fn nobody_sim(backups: usize) -> Option<Sim> {
    if !is_root() || !Path::new("/usr/bin/setpriv").exists() {
        return None;
    }
    static BIN: std::sync::Once = std::sync::Once::new();
    BIN.call_once(|| {
        std::fs::create_dir_all("/tmp/kpt-sim-nobody").unwrap();
        std::fs::set_permissions("/tmp/kpt-sim-nobody", std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_kpt"), "/tmp/kpt-sim-nobody/kpt").unwrap();
        std::fs::set_permissions("/tmp/kpt-sim-nobody/kpt", std::fs::Permissions::from_mode(0o755)).unwrap();
    });
    Some(Sim::new_at(Path::new("/tmp/kpt-sim-nobody"), false, backups, &["A"]))
}
/// Runs kpt as `nobody` (uid 65534). The sandbox is chowned to nobody first.
fn as_nobody(s: &Sim, args: &[&str]) -> Option<std::process::Output> {
    Command::new("chown").args(["-R", "65534:65534"]).arg(&s.base).status().unwrap();
    std::fs::set_permissions(&s.base, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut c = Command::new("/usr/bin/setpriv");
    c.args(["--reuid=65534", "--regid=65534", "--clear-groups", "/tmp/kpt-sim-nobody/kpt"]);
    c.env("KPT_CONFIG", &s.cfg).args(["--pw-stdin", "--no-remember", "-k"]).arg(&s.kf).args(args);
    c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut ch = c.spawn().unwrap();
    use std::io::Write;
    ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
    wait_timeout(ch, Duration::from_secs(60))
}

// ---------------------------------------------------------------- lockout
/// Heavy Argon2 via `resave --argon2-mib`: the pre-change copy is kept and
/// opens under phone-like limits (library, fresh CompositeKey: re-derives
/// from scratch). Wrong YubiKey secret / missing keyfile: clean failure,
/// no disk change.
#[test]
fn lockout_heavy_kdf_keeps_openable_copy() {
    let mib: u64 = std::env::var("KPT_SIM_HEAVY_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(256);
    let s = Sim::new(false, 0, &["A", "B"]);
    let t = std::time::Instant::now();
    let o =
        s.run(&["resave", s.db_s(), "--argon2-mib", &mib.to_string(), "--argon2-iter", "2", "--argon2-par", "2"], &[]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    eprintln!("lockout: resave to {mib} MiB took {:?}; stderr: {}", t.elapsed(), err(&o).trim());
    assert!(err(&o).contains("previous file kept as"));
    let prev: Vec<PathBuf> = s.copies().into_iter().filter(|p| p.to_string_lossy().contains("kpt-prev-")).collect();
    assert_eq!(prev.len(), 1);
    assert_eq!(std::fs::metadata(&prev[0]).unwrap().permissions().mode() & 0o777, 0o600);
    // fresh-process readers (kpt + keepassxc-cli) open both
    let t = std::time::Instant::now();
    assert_eq!(s.read(&s.db).unwrap(), titles(&["A", "B"]));
    eprintln!("lockout: fresh kpt + keepassxc-cli read of the {mib} MiB vault took {:?}", t.elapsed());
    assert_eq!(s.read(&prev[0]).unwrap(), titles(&["A", "B"]));
    let key = || kpt::keys::CompositeKey::new().with_password(PW.as_bytes()).with_keyfile(&s.kf).unwrap();
    for phone_mib in [64u64, 128, 256] {
        let phone = kpt::kdf::KdfLimits { max_argon2_memory: phone_mib << 20, ..Default::default() };
        let heavy = kpt::store::OpenFile::open(&s.db, key(), &phone);
        let kept = kpt::store::OpenFile::open(&prev[0], key(), &phone).map(|f| f.db.entries(None, true).len());
        eprintln!(
            "lockout: phone limit {phone_mib} MiB: heavy vault opens={} ; kept .kpt-prev opens={:?}",
            heavy.is_ok(),
            kept.as_ref().ok()
        );
        if mib > phone_mib {
            assert!(heavy.is_err(), "limit not enforced");
        }
        assert_eq!(kept.unwrap(), 2);
    }
    // wrong factors: clean failure, nothing on disk changes
    let snap = Snap::tree(&s.base, &|_| false);
    let bad_kf = s.base.join("other.key");
    std::fs::write(&bad_kf, b"not the key").unwrap();
    let snap2 = Snap::tree(&s.base, &|_| false);
    for (label, kf) in [
        ("wrong keyfile", Some(bad_kf.as_path())),
        ("missing keyfile", None),
        ("absent keyfile path", Some(Path::new("/nonexistent/k"))),
    ] {
        let mut c = s.cmd_with(kf, None);
        c.args(["add", s.db_s(), "Z"]);
        let mut ch = c.spawn().unwrap();
        use std::io::Write;
        ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
        let o = wait_timeout(ch, Duration::from_secs(120)).expect("hang");
        eprintln!("lockout: {label}: exit {} ({})", code(&o), err(&o).trim());
        assert!(code(&o) != 0);
        snap2.assert_same(label).unwrap();
    }
    let _ = snap;
    // YubiKey vault: wrong mock secret
    let y = Sim::new(true, 0, &["A"]);
    let snap = Snap::tree(&y.base, &|_| false);
    let wrong = y.base.join("wrong.hex");
    std::fs::write(&wrong, hex::encode([7u8; 20])).unwrap();
    let snap_after_plant = Snap::tree(&y.base, &|_| false);
    let mut c = y.cmd_with(Some(&y.kf), Some(&wrong));
    c.args(["add", y.db_s(), "Z"]);
    let mut ch = c.spawn().unwrap();
    use std::io::Write;
    ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
    let o = wait_timeout(ch, Duration::from_secs(60)).expect("hang");
    eprintln!("lockout: wrong mock YubiKey: exit {} ({})", code(&o), err(&o).trim());
    assert_eq!(code(&o), 4);
    snap_after_plant.assert_same("wrong yk").unwrap();
    let _ = snap;
    // the kept copy of a YubiKey vault opens with fresh mock + keyfile in-process too
    let o = y.run(&["resave", y.db_s(), "--argon2-mib", "8"], &[]);
    assert_eq!(code(&o), 0, "{}", err(&o));
    let secret = hex::decode(std::fs::read_to_string(y.mock.as_ref().unwrap()).unwrap().trim()).unwrap();
    let prev = y.copies().into_iter().find(|p| p.to_string_lossy().contains("kpt-prev-")).unwrap();
    let k = kpt::keys::CompositeKey::new()
        .with_password(PW.as_bytes())
        .with_keyfile(&y.kf)
        .unwrap()
        .with_responder(Box::new(kpt::yubikey::MockYubiKey::new(&secret, true)));
    let phone = kpt::kdf::KdfLimits { max_argon2_memory: 4 << 20, ..Default::default() };
    assert!(kpt::store::OpenFile::open(&prev, k, &phone).is_ok());
}

// ---------------------------------------------------------- corrupt config
#[test]
fn corrupt_config_fuzz() {
    // (label, expect warning, setup)
    type Setup = Box<dyn Fn(&Path)>;
    let w = |b: &'static [u8]| -> Setup { Box::new(move |p: &Path| std::fs::write(p, b).unwrap()) };
    let cases: Vec<(&str, bool, Setup)> = vec![
        ("missing", false, Box::new(|p: &Path| std::fs::remove_file(p).unwrap())),
        ("empty", false, w(b"")),
        ("valid backups=2", false, w(b"backups = 2\n")),
        ("truncated", true, w(b"backups = 2\n[databases.\"/x")),
        ("truncated value", true, w(b"backups =")),
        ("invalid utf8", true, w(b"backups = 1\n# \xff\xfe\n")),
        ("backups=\"x\"", true, w(b"backups = \"x\"\n")),
        ("backups=-1", true, w(b"backups = -1\n")),
        ("backups=999 (valid, clamped to 10)", false, w(b"backups = 999\n")),
        ("backups=1e9", true, w(b"backups = 1e9\n")),
        ("duplicate key", true, w(b"backups = 1\nbackups = 2\n")),
        ("unknown key typo", true, w(b"backup = 3\n")),
        ("nested unknown key", true, w(b"[databases.\"/a\"]\nkeyfil = \"/k\"\n")),
        (
            "directory",
            true,
            Box::new(|p: &Path| {
                std::fs::remove_file(p).unwrap();
                std::fs::create_dir(p).unwrap();
            }),
        ),
        (
            "symlink to /dev/zero",
            true,
            Box::new(|p: &Path| {
                std::fs::remove_file(p).unwrap();
                std::os::unix::fs::symlink("/dev/zero", p).unwrap();
            }),
        ),
        (
            "symlink to 2 MiB sparse file",
            true,
            Box::new(|p: &Path| {
                std::fs::remove_file(p).unwrap();
                let big = p.with_file_name("big.toml");
                std::fs::File::create(&big).unwrap().set_len(2 << 20).unwrap();
                std::os::unix::fs::symlink(&big, p).unwrap();
            }),
        ),
        (
            "dangling symlink",
            true,
            Box::new(|p: &Path| {
                std::fs::remove_file(p).unwrap();
                std::os::unix::fs::symlink("/nonexistent/kpt-config-target.toml", p).unwrap();
            }),
        ),
        (
            "fifo",
            true,
            Box::new(|p: &Path| {
                std::fs::remove_file(p).unwrap();
                mkfifo(p);
            }),
        ),
        (
            "mode 000",
            !is_root(),
            Box::new(|p: &Path| {
                std::fs::write(p, b"backups = 1\n").unwrap();
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o000)).unwrap();
            }),
        ),
    ];
    let mut fails = vec![];
    for (label, warn, setup) in &cases {
        let s = Sim::new(false, 0, &["A"]);
        std::fs::write(s.sib(".kpt.orig"), b"legacy").unwrap();
        std::fs::write(s.sib(".kpt.bak.3"), b"stray").unwrap();
        setup(&s.cfg);
        let rot: usize = match *label {
            "valid backups=2" => 2,
            "backups=999 (valid, clamped to 10)" => 10,
            "mode 000" if is_root() => 1,
            _ => 0,
        };
        let is_unreadable_cfg = *label == "mode 000" && !is_root();
        let skip = |p: &Path| {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            p == s.dir
                || (is_unreadable_cfg && p == s.cfg)
                || n == "v.kdbx"
                || (rot > 0 && n == "v.kdbx.kpt.bak")
                || n.strip_prefix("v.kdbx.kpt.bak.").and_then(|i| i.parse::<usize>().ok()).is_some_and(|i| i < rot)
        };
        let snap = Snap::tree(&s.base, &skip);
        let t = std::time::Instant::now();
        let o = s.add("X", &[]);
        let warned = err(&o).contains("config file did not parse");
        let r = (|| -> Result<String, String> {
            if code(&o) != 0 {
                return Err(format!("exit {}: {}", code(&o), err(&o)));
            }
            if warned != *warn {
                return Err(format!("warned={warned}, expected {warn}: {}", err(&o)));
            }
            snap.assert_same("config/siblings")?;
            if is_unreadable_cfg {
                let mode = std::fs::symlink_metadata(&s.cfg).map_err(|e| e.to_string())?.permissions().mode() & 0o777;
                if mode != 0 {
                    return Err(format!("mode 000 config changed mode to {mode:o}"));
                }
                std::fs::set_permissions(&s.cfg, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
                if std::fs::read(&s.cfg).map_err(|e| e.to_string())? != b"backups = 1\n" {
                    return Err("mode 000 config contents modified".into());
                }
            }
            if s.read(&s.db)? != titles(&["A", "X"]) {
                return Err("vault content".into());
            }
            let baks = s.copies().iter().filter(|p| p.to_string_lossy().ends_with(".kpt.bak")).count();
            Ok(format!("warned={warned} new .kpt.bak={baks} {:?}", t.elapsed()))
        })();
        let line = format!(
            "config {label:<36} {}",
            match &r {
                Ok(m) => format!("PASS {m}"),
                Err(e) => format!("FAIL {e}"),
            }
        );
        eprintln!("{line}");
        if r.is_err() {
            fails.push(line);
        }
    }
    // mode 000 as a non-root user: unreadable -> broken -> warned, untouched
    if let Some(s) = nobody_sim(0) {
        std::fs::write(&s.cfg, b"backups = 1\n").unwrap();
        Command::new("chown").args(["-R", "65534:65534"]).arg(&s.base).status().unwrap();
        std::fs::set_permissions(&s.cfg, std::fs::Permissions::from_mode(0o000)).unwrap();
        match as_nobody(&s, &["add", s.db_s(), "X"]) {
            None => eprintln!("config mode 000 non-root: SKIPPED (no setpriv/root)"),
            Some(o) => {
                let warned = err(&o).contains("config file did not parse");
                let ok = code(&o) == 0 && warned && std::fs::read(&s.cfg).unwrap() == b"backups = 1\n";
                let line = format!(
                    "config mode 000 as nobody              {} exit={} warned={warned}",
                    if ok { "PASS" } else { "FAIL" },
                    code(&o)
                );
                eprintln!("{line}");
                if !ok {
                    fails.push(line + &err(&o));
                }
            }
        }
    }
    // edited mid-session: kpt loaded the config, then someone edits it before
    // kpt saves its remembered-keyfile prefs -> kpt must keep their edit.
    for edit in [false, true] {
        let s = Sim::new(false, 0, &["A"]);
        let mut c = Command::new(env!("CARGO_BIN_EXE_kpt"));
        c.env("KPT_CONFIG", &s.cfg).args(["--pw-stdin", "-k"]).arg(&s.kf).args(["add", s.db_s(), "X"]);
        c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        let mut ch = c.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(400)); // Config::load ran; kpt now blocks on the password
        let theirs = b"backups = 0\n# edited by another kpt\n";
        if edit {
            std::fs::write(&s.cfg, theirs).unwrap();
        }
        use std::io::Write;
        ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
        let o = wait_timeout(ch, Duration::from_secs(60)).expect("hang");
        let now = std::fs::read(&s.cfg).unwrap();
        let line = if edit {
            let ok = code(&o) == 0 && now == theirs;
            format!(
                "config edited mid-session              {} (their edit kept: {})",
                if ok { "PASS" } else { "FAIL" },
                now == theirs
            )
        } else {
            // control: without an edit kpt does write (proves the check can see a write)
            let ok = code(&o) == 0 && String::from_utf8_lossy(&now).contains("keyfile");
            format!("config control (no edit, kpt writes)   {} (written: {ok})", if ok { "PASS" } else { "FAIL" })
        };
        eprintln!("{line}");
        if line.contains("FAIL") {
            fails.push(line);
        }
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

// --------------------------------------------------------- filesystem faults
fn run_fsize(s: &Sim, limit: u64, ignore_sigxfsz: bool, args: &[&str]) -> std::process::Output {
    let mut c = s.cmd();
    c.args(args);
    unsafe {
        c.pre_exec(move || {
            let r = libc::rlimit { rlim_cur: limit, rlim_max: limit };
            libc::setrlimit(libc::RLIMIT_FSIZE, &r);
            if ignore_sigxfsz {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    let mut ch = c.spawn().unwrap();
    use std::io::Write;
    ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
    wait_timeout(ch, Duration::from_secs(60)).expect("hang")
}

#[test]
fn filesystem_faults() {
    let mut fails = vec![];
    let mut rec = |line: String, ok: bool| {
        let l = format!("{} {line}", if ok { "PASS" } else { "FAIL" });
        eprintln!("fs: {l}");
        if !ok {
            fails.push(l);
        }
    };
    // EFBIG via RLIMIT_FSIZE, both SIGXFSZ dispositions, with/without backups
    for backups in [0usize, 1] {
        for ign in [true, false] {
            let s = Sim::new(false, backups, &["A"]);
            let old = s.read(&s.db).unwrap();
            let before = Snap::tree(&s.dir, &|_| false);
            let limit = std::fs::metadata(&s.db).unwrap().len() / 2;
            let o = run_fsize(&s, limit, ign, &["add", s.db_s(), "X"]);
            let r = s.check(&old, &old, std::slice::from_ref(&old));
            let tmps = s.tmps();
            // with SIGXFSZ ignored, kpt removes its temp; killed by SIGXFSZ, a temp may stay
            let clean = if ign { before.assert_same("dir").is_ok() } else { true };
            rec(
                format!("EFBIG backups={backups} sigxfsz_ignored={ign}: exit {} vault_old={:?} tmp_left={tmps} dir_unchanged={clean} [{}]", code(&o), r, err(&o).trim().lines().last().unwrap_or("")),
                r.is_ok() && code(&o) != 0 && clean,
            );
        }
    }
    // ENOSPC: try a tiny tmpfs
    {
        let s = Sim::new(false, 1, &["A"]);
        let mnt = s.base.join("mnt");
        std::fs::create_dir(&mnt).unwrap();
        let ok = Command::new("mount")
            .args(["-t", "tmpfs", "-o", "size=64k", "tmpfs"])
            .arg(&mnt)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            eprintln!("fs: ENOSPC: SKIPPED (mount -t tmpfs not permitted in this container)");
        } else {
            // vault + filler leaving room for less than one more copy
            let db2 = mnt.join("v.kdbx");
            std::fs::copy(&s.db, &db2).unwrap();
            let free = nix_statvfs(&mnt);
            let fill = free.saturating_sub(std::fs::metadata(&db2).unwrap().len() / 2);
            std::fs::write(mnt.join("filler"), vec![0u8; fill as usize]).unwrap_or(());
            let o = s.run(&["add", db2.to_str().unwrap(), "X"], &[]);
            let v = s.read(&db2);
            rec(
                format!("ENOSPC: exit {} vault={v:?} [{}]", code(&o), err(&o).trim()),
                v == Ok(titles(&["A"])) || v == Ok(titles(&["A", "X"])),
            );
            let _ = Command::new("umount").arg(&mnt).status();
        }
    }
    // read-only directory and read-only vault file (0400)
    if is_root() {
        let s = Sim::new(false, 0, &["A"]);
        std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let o = s.add("X", &[]);
        let v = s.read(&s.db).unwrap();
        eprintln!("fs: read-only dir as root: exit {} vault={v:?} (root ignores mode bits)", code(&o));
        std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Some(s) = nobody_sim(0) {
            Command::new("chown").args(["-R", "65534:65534"]).arg(&s.base).status().unwrap();
            std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let before = Snap::tree(&s.dir, &|_| false);
            if let Some(o) = as_nobody(&s, &["add", s.db_s(), "X"]) {
                std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
                let same = before.assert_same("ro dir");
                rec(
                    format!("read-only dir as nobody: exit {} unchanged={:?} [{}]", code(&o), same, err(&o).trim()),
                    code(&o) != 0 && same.is_ok(),
                );
            }
        }
        if let Some(s) = nobody_sim(0) {
            Command::new("chown").args(["-R", "65534:65534"]).arg(&s.base).status().unwrap();
            std::fs::set_permissions(&s.db, std::fs::Permissions::from_mode(0o400)).unwrap();
            let before = Snap::tree(&s.dir, &|_| false);
            if let Some(o) = as_nobody(&s, &["add", s.db_s(), "X"]) {
                let same = before.assert_same("ro file");
                rec(
                    format!("read-only vault 0400 as nobody: exit {} unchanged={:?}", code(&o), same),
                    code(&o) != 0 && same.is_ok(),
                );
            }
        }
    } else {
        let s = Sim::new(false, 0, &["A"]);
        let before = Snap::tree(&s.dir, &|_| false);
        std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let o = s.add("X", &[]);
        std::fs::set_permissions(&s.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let same = before.assert_same("ro dir");
        rec(
            format!("read-only dir: exit {} unchanged={:?} [{}]", code(&o), same, err(&o).trim()),
            code(&o) != 0 && same.is_ok(),
        );
        let s = Sim::new(false, 0, &["A"]);
        std::fs::set_permissions(&s.db, std::fs::Permissions::from_mode(0o400)).unwrap();
        let before = Snap::tree(&s.dir, &|_| false);
        let o = s.add("X", &[]);
        let same = before.assert_same("ro file");
        std::fs::set_permissions(&s.db, std::fs::Permissions::from_mode(0o600)).unwrap();
        rec(format!("read-only vault 0400: exit {} unchanged={:?}", code(&o), same), code(&o) != 0 && same.is_ok());
    }
    // rotation rename failure: a non-empty dir in a rotation slot
    for slot in [".kpt.bak.1", ".kpt.bak.2"] {
        let s = Sim::new(false, 3, &["A"]);
        assert_eq!(code(&s.add("B", &[])), 0); // .kpt.bak = {A}
        assert_eq!(code(&s.add("C", &[])), 0); // .kpt.bak = {A,B}, .1 = {A}
        let d = s.sib(slot);
        if d.exists() {
            std::fs::rename(&d, s.base.join("moved-away")).unwrap();
        }
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("keep.txt"), b"user data").unwrap();
        let old = s.read(&s.db).unwrap();
        let before = Snap::tree(&s.dir, &|_| false);
        let o = s.add("X", &[]);
        let r = s.check(&old, &titles(&["A", "B", "C", "X"]), &[titles(&["A"]), titles(&["A", "B"])]);
        let dir_same = Snap::of(&[d.join("keep.txt")]).assert_same("slot dir");
        let names_before: Vec<_> = before.0.keys().cloned().collect();
        let all_present = names_before.iter().all(|p| std::fs::symlink_metadata(p).is_ok());
        rec(
            format!("rotation blocked by dir at {slot}: exit {} vault_new={r:?} keep.txt intact={} names_all_present={all_present} [{}]", code(&o), dir_same.is_ok(), err(&o).trim()),
            code(&o) != 0 && r == Ok(false) && dir_same.is_ok(),
        );
    }
    assert!(fails.is_empty(), "{fails:#?}");
}

fn nix_statvfs(p: &Path) -> u64 {
    let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(c.as_ptr(), &mut st) };
    st.f_bavail as u64 * st.f_frsize as u64
}

// ---------------------------------------------------------- planted siblings
/// Every sibling name kpt uses, planted as symlink-to-outside, hardlink to
/// the vault, non-empty dir, FIFO; backups 0 and 3; plain save + crypto
/// change. Outside targets and the vault must never be lost or modified.
#[test]
fn planted_siblings() {
    let mut names: Vec<String> = vec![".kpt.bak".into(), ".kpt.orig".into()];
    names.extend((1..=9).map(|i| format!(".kpt.bak.{i}")));
    let mut fails = vec![];
    let mut n = 0;
    for backups in [0usize, 1, 3] {
        for name in &names {
            for kind in ["symlink", "hardlink", "dir", "fifo"] {
                let s = Sim::new(false, backups, &["A"]);
                let target = s.outside.join("victim.txt");
                std::fs::write(&target, b"outside data").unwrap();
                let p = s.sib(name);
                if std::fs::symlink_metadata(&p).is_ok() {
                    std::fs::rename(&p, s.base.join("prior-copy")).unwrap();
                }
                match kind {
                    "symlink" => std::os::unix::fs::symlink(&target, &p).unwrap(),
                    "hardlink" => std::fs::hard_link(&s.db, &p).unwrap(),
                    "dir" => {
                        std::fs::create_dir(&p).unwrap();
                        std::fs::write(p.join("f"), b"x").unwrap();
                    }
                    _ => mkfifo(&p),
                }
                let in_rotation = backups > 0
                    && (name == ".kpt.bak"
                        || name
                            .strip_prefix(".kpt.bak.")
                            .and_then(|i| i.parse::<usize>().ok())
                            .is_some_and(|i| i < backups));
                let outside = Snap::tree(&s.outside, &|_| false);
                let planted = Snap::of(std::slice::from_ref(&p));
                let old = titles(&["A"]);
                let o1 = s.add("X", &[]);
                let o2 = s.run(&["resave", s.db_s(), "--cipher", "twofish"], &[]);
                let r = (|| -> Result<String, String> {
                    outside.assert_same("outside target")?;
                    let v = s.read(&s.db)?;
                    if v != old && v != titles(&["A", "X"]) {
                        return Err(format!("vault {v:?}"));
                    }
                    if !in_rotation {
                        planted.assert_same("planted sibling outside rotation")?;
                    }
                    if in_rotation && kind == "dir" {
                        planted.assert_same("directory in rotation slot must not be moved")?;
                    }
                    if code(&o1) != 0 && !(in_rotation && kind == "dir") {
                        return Err(format!("save refused unexpectedly: {}", err(&o1)));
                    }
                    if kind == "hardlink" {
                        // the hardlinked name still holds the original vault bytes or a kpt copy
                        if let Ok(m) = std::fs::symlink_metadata(&p) {
                            if m.is_file() {
                                s.read(&p)?;
                            }
                        }
                    }
                    Ok(format!("add exit {} resave exit {}", code(&o1), code(&o2)))
                })();
                n += 1;
                match r {
                    Ok(m) => {
                        if code(&o1) != 0 {
                            eprintln!("planted backups={backups} {name} {kind}: PASS (refused) {m}");
                        }
                    }
                    Err(e) => {
                        let l = format!("planted backups={backups} {name} {kind} in_rotation={in_rotation}: FAIL {e}");
                        eprintln!("{l}");
                        fails.push(l);
                    }
                }
            }
        }
    }
    // stale-temp-name plants (cleanup_stale_tmp scope)
    for kind in [
        "regular 0600 old",
        "regular 0600 fresh",
        "regular 0644 old",
        "symlink old",
        "hardlink-to-vault old",
        "regular 0664 old",
    ] {
        let s = Sim::new(false, 0, &["A"]);
        let target = s.outside.join("victim.txt");
        std::fs::write(&target, b"outside data").unwrap();
        let p = s.dir.join(".v.kdbx.0123456789ab.tmp");
        match kind {
            "symlink old" => std::os::unix::fs::symlink(&target, &p).unwrap(),
            "hardlink-to-vault old" => {
                set_old_mtime(&s.db);
                std::fs::hard_link(&s.db, &p).unwrap();
            }
            _ => {
                std::fs::write(&p, b"user file that looks like a kpt temp").unwrap();
                let mode = if kind.contains("0644") {
                    0o644
                } else if kind.contains("0664") {
                    0o664
                } else {
                    0o600
                };
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
                if kind.contains("old") {
                    set_old_mtime(&p);
                }
            }
        }
        let outside = Snap::tree(&s.outside, &|_| false);
        let o = s.add("X", &[]);
        let gone = std::fs::symlink_metadata(&p).is_err();
        let ok = code(&o) == 0 && outside.assert_same("outside").is_ok() && s.read(&s.db) == Ok(titles(&["A", "X"]));
        let l = format!("planted temp-name {kind:<22}: {} deleted_by_kpt={gone}", if ok { "PASS" } else { "FAIL" });
        eprintln!("{l}");
        if !ok {
            fails.push(l);
        }
    }
    // a user's own regular file sitting in a rotation slot (e.g. a hand copy
    // named v.kdbx.kpt.bak.2, or left from a larger `backups` setting): by
    // design rotation shifts it and the oldest slot is overwritten. Recorded,
    // not asserted: this is the one place kpt still destroys bytes it did not
    // write in this session.
    for slot in [".kpt.bak", ".kpt.bak.1", ".kpt.bak.2"] {
        let s = Sim::new(false, 3, &["A", "B", "C"]); // all three slots now exist
        let p = s.sib(slot);
        std::fs::write(&p, b"user's own file").unwrap();
        let mut saves_survived = 0;
        for k in 0..4 {
            assert_eq!(code(&s.add(&format!("n{k}"), &[])), 0);
            let alive = std::fs::read_dir(&s.dir)
                .unwrap()
                .flatten()
                .any(|e| std::fs::read(e.path()).ok().as_deref() == Some(b"user's own file".as_slice()));
            if !alive {
                break;
            }
            saves_survived += 1;
        }
        eprintln!("planted regular user file at rotation slot {slot} (backups=3): survives {saves_survived} saves, then overwritten by rotation [DESIGN NOTE]");
    }
    eprintln!("planted_siblings: {n} sibling cases, {} failed", fails.len());
    assert!(fails.is_empty(), "{fails:#?}");
}

/// Attacker loop re-planting symlinks at every sibling name while kpt saves.
#[test]
fn planted_symlink_race_loop() {
    let s = Sim::new(false, 3, &["A"]);
    let target = s.outside.join("victim.txt");
    std::fs::write(&target, b"outside data").unwrap();
    let outside = Snap::tree(&s.outside, &|_| false);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let names: Vec<PathBuf> =
        [".kpt.bak", ".kpt.bak.1", ".kpt.bak.2", ".kpt.bak.3", ".kpt.orig"].iter().map(|n| s.sib(n)).collect();
    let (st, tg, nm) = (stop.clone(), target.clone(), names.clone());
    let h = std::thread::spawn(move || {
        let mut plants = 0u64;
        while !st.load(std::sync::atomic::Ordering::Relaxed) {
            for p in &nm {
                let tmp = p.with_extension("plant");
                let _ = std::fs::remove_file(&tmp);
                if std::os::unix::fs::symlink(&tg, &tmp).is_ok() && std::fs::rename(&tmp, p).is_ok() {
                    plants += 1;
                }
            }
        }
        plants
    });
    let mut expect = titles(&["A"]);
    let (mut ok, mut refused) = (0, 0);
    for i in 0..60 {
        let t = format!("r{i}");
        let o = if i % 10 == 9 {
            s.run(&["resave", s.db_s(), "--cipher", if i % 20 == 9 { "aes256" } else { "chacha20" }], &[])
        } else {
            s.add(&t, &[])
        };
        if code(&o) == 0 {
            ok += 1;
            if i % 10 != 9 {
                expect.insert(t);
            }
        } else {
            refused += 1;
            eprintln!("race: iter {i} refused: {}", err(&o).trim());
        }
        outside.assert_same("outside target").unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let plants = h.join().unwrap();
    let v = s.read(&s.db).unwrap();
    eprintln!("race: 60 saves (ok {ok}, refused {refused}), attacker plants {plants}, outside target intact, vault has all {} successful adds: {}", expect.len() - 1, v == expect);
    assert_eq!(v, expect);
    outside.assert_same("outside").unwrap();
}

/// Sync-client artifacts and the new-file mode rule.
#[test]
fn sync_artifacts_and_mode() {
    let s = Sim::new(false, 3, &["A"]);
    let arts: Vec<PathBuf> = [
        "v (conflicted copy).kdbx",
        "v.kdbx.icloud",
        ".v.kdbx.icloud",
        "v.sync-conflict-20261221-ABCD123.kdbx",
        "v (Alice's Laptop's conflicted copy 2026-12-21).kdbx",
    ]
    .iter()
    .map(|n| s.dir.join(n))
    .collect();
    for a in &arts {
        std::fs::copy(&s.db, a).unwrap();
    }
    let snap = Snap::of(&arts);
    let mut cur = titles(&["A"]);
    for i in 0..5 {
        let t = format!("s{i}");
        assert_eq!(code(&s.add(&t, &[])), 0);
        cur.insert(t);
    }
    assert_eq!(code(&s.run(&["resave", s.db_s(), "--cipher", "aes256"], &[])), 0);
    s.set_backups(0);
    assert_eq!(code(&s.add("z", &[])), 0);
    cur.insert("z".into());
    snap.assert_same("sync artifacts").unwrap();
    assert_eq!(s.read(&s.db).unwrap(), cur);
    eprintln!("sync artifacts: 5 artifacts untouched over 7 saves: PASS");
    for (src, want) in [(0o600, 0o600), (0o640, 0o640), (0o644, 0o644), (0o666, 0o644), (0o755, 0o644), (0o400, 0o400)]
    {
        let s = Sim::new(false, 1, &["A"]);
        std::fs::set_permissions(&s.db, std::fs::Permissions::from_mode(src)).unwrap();
        let o = s.add("X", &[]);
        let m = std::fs::metadata(&s.db).unwrap().permissions().mode() & 0o7777;
        let bak = std::fs::metadata(s.sib(".kpt.bak")).map(|m| m.permissions().mode() & 0o777).ok();
        eprintln!(
            "mode: src {src:o} -> vault {m:o} (want {want:o}) exit {} .kpt.bak mode {:?}",
            code(&o),
            bak.map(|b| format!("{b:o}"))
        );
        assert_eq!(m, want);
    }
}
