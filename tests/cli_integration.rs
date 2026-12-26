//! CLI integration tests: run the built `kpt` binary end-to-end. No extra
//! dev-deps (std::process::Command on CARGO_BIN_EXE_kpt). Every test uses its
//! own temp dir and KPT_CONFIG so the developer's real config is never touched.
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PW: &str = "correct horse ⚡ battery";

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
    fn cfg(&self) -> PathBuf {
        self.p("config.toml")
    }
    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_kpt"));
        c.env("KPT_CONFIG", self.cfg()).env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY");
        c
    }
    /// Runs `kpt --pw-stdin ARGS` feeding `pw` on stdin.
    fn run_pw(&self, pw: &str, args: &[&str]) -> Output {
        let mut c = self.cmd();
        c.arg("--pw-stdin").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        // kpt may exit before reading stdin (e.g. missing file): EPIPE is not a failure.
        let _ = ch.stdin.take().unwrap().write_all(format!("{pw}\n").as_bytes());
        ch.wait_with_output().unwrap()
    }
    fn run(&self, args: &[&str]) -> Output {
        self.run_pw(PW, args)
    }
    fn create(&self, name: &str) -> PathBuf {
        let db = self.p(name);
        let o =
            self.run(&["create", db.to_str().unwrap(), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"]);
        assert_ok(&o);
        db
    }
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("killed by signal")
}
fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
fn assert_ok(o: &Output) {
    assert_eq!(code(o), 0, "stdout: {}\nstderr: {}", out(o), err(o));
}
fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}
/// Opens DB through the library (the CLI no longer prints entries).
fn lib_open(db: &Path) -> kpt::store::OpenFile {
    let key = kpt::keys::CompositeKey::new().with_password(PW.as_bytes());
    kpt::store::OpenFile::open(db, key, &kpt::kdf::KdfLimits::default()).unwrap()
}
/// Reads ATTR of entry SPEC (as resolved by the CLI) via the library; None if absent.
fn lib_field(db: &Path, spec: &str, attr: &str) -> Option<String> {
    let f = lib_open(db);
    let p = f.db.resolve_entry(spec).unwrap();
    kpt::db::field(f.db.entry(&p).unwrap(), attr).map(|v| v.to_string())
}

#[test]
fn generate_needs_no_db() {
    let e = Env::new();
    let o = e.cmd().args(["generate", "-L", "40", "--no-symbols"]).output().unwrap();
    assert_ok(&o);
    let pw = out(&o);
    let pw = pw.trim_end();
    assert_eq!(pw.chars().count(), 40);
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()), "{pw}");
    let o = e.cmd().args(["generate", "-w", "5"]).output().unwrap();
    assert_ok(&o);
    assert_eq!(out(&o).split_whitespace().count(), 5);
}

#[test]
fn create_info_and_refuse_overwrite() {
    let e = Env::new();
    let db = e.create("a.kdbx");
    let o = e.cmd().args(["info", s(&db)]).output().unwrap();
    assert_ok(&o);
    assert!(out(&o).contains("KDBX 4.0"), "{}", out(&o));
    assert!(out(&o).contains("Argon2"), "{}", out(&o));
    let before = std::fs::read(&db).unwrap();
    let o = e.run(&["create", s(&db), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert_eq!(before, std::fs::read(&db).unwrap(), "create overwrote an existing db");
    // file mode is owner-only
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&db).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn crud_flow_and_exit_codes() {
    let e = Env::new();
    let db = e.create("crud.kdbx");
    let d = s(&db);
    assert_ok(&e.run(&["mkdir", d, "Work"]));
    assert_ok(&e.run(&["mkdir", d, "Work/Cloud"]));
    assert_ok(&e.run(&["add", d, "Work/GitHub", "-u", "octo", "--url", "https://github.com", "-g", "-L", "32"]));
    assert_ok(&e.run(&["add", d, "Bank", "-u", "me"]));
    // ls root: groups then entries
    let o = e.run(&["ls", d]);
    assert_ok(&o);
    let l = out(&o);
    assert!(l.contains("Work/") && l.contains("Bank"), "{l}");
    assert!(!l.contains("GitHub"), "non-recursive ls leaked a subgroup entry: {l}");
    let o = e.run(&["ls", d, "-R"]);
    assert!(out(&o).contains("Work/GitHub"), "{}", out(&o));
    let o = e.run(&["ls", d, "Work"]);
    assert!(out(&o).contains("Cloud/") && out(&o).contains("GitHub"), "{}", out(&o));
    // add stored the generated password and the username (read back via the library)
    assert_eq!(lib_field(&db, "Work/GitHub", "UserName").as_deref(), Some("octo"));
    assert_eq!(lib_field(&db, "GitHub", "Password").unwrap().chars().count(), 32);
    // missing attribute -> 1, missing entry -> 6
    assert_eq!(code(&e.run(&["clip", d, "GitHub", "-a", "Nope"])), 1);
    assert_eq!(code(&e.run(&["totp", d, "Missing"])), 6);
    assert_eq!(code(&e.run(&["totp", d, "GitHub"])), 1);
    // search
    let o = e.run(&["search", d, "gith"]);
    assert_ok(&o);
    assert_eq!(out(&o).lines().next(), Some("Work/GitHub"));
    // edit creates history and keeps other fields
    assert_ok(&e.run(&["edit", d, "GitHub", "-u", "octocat", "-t", "GitHub2"]));
    assert_eq!(lib_field(&db, "Work/GitHub2", "UserName").as_deref(), Some("octocat"));
    assert_eq!(lib_field(&db, "Work/GitHub2", "URL").as_deref(), Some("https://github.com"));
    // ambiguity is an error, not a silent pick
    assert_ok(&e.run(&["add", d, "Work/Cloud/Bank"]));
    let o = e.run(&["totp", d, "Bank"]);
    assert_eq!(code(&o), 1);
    assert!(err(&o).contains("ambiguous"), "{}", err(&o));
    let o = e.run(&["totp", d, "Work/Cloud/Bank"]);
    assert_eq!(code(&o), 1, "full path must resolve (fails only for missing TOTP): {}", err(&o));
    assert!(err(&o).contains("TOTP"), "{}", err(&o));
    // rm: first to recycle bin, then gone from ls / search
    let o = e.run(&["rm", d, "Work/GitHub2"]);
    assert_ok(&o);
    assert!(out(&o).starts_with("Recycled"), "{}", out(&o));
    assert!(!out(&e.run(&["ls", d, "-R"])).contains("GitHub2"));
    assert_eq!(code(&e.run(&["rm", d, "Work/GitHub2"])), 6);
    // verify is lossless; wrong password -> 2; file untouched by failures
    assert_ok(&e.run(&["verify", d]));
    let before = std::fs::read(&db).unwrap();
    let o = e.run_pw("wrong", &["ls", d]);
    assert_eq!(code(&o), 4, "{}", err(&o));
    let o = e.run_pw("wrong", &["add", d, "X"]);
    assert_eq!(code(&o), 4);
    assert_eq!(before, std::fs::read(&db).unwrap());
    // no such file / not a kdbx -> 1
    assert_eq!(code(&e.run(&["ls", s(&e.p("missing.kdbx"))])), 1);
    std::fs::write(e.p("junk.kdbx"), b"not a database").unwrap();
    assert_eq!(code(&e.run(&["ls", s(&e.p("junk.kdbx"))])), 1);
    // usage error from clap -> 2 (bad credentials are 4 since review-2)
    let o = e.cmd().args(["ls"]).output().unwrap();
    assert_eq!(code(&o), 2);
}

#[test]
fn secrets_never_reach_config_or_argv_paths() {
    let e = Env::new();
    let db = e.create("c.kdbx");
    assert_ok(&e.run(&["add", s(&db), "E", "-g"]));
    let cfg = std::fs::read_to_string(e.cfg()).unwrap_or_default();
    assert!(!cfg.contains(PW), "password in config");
    assert!(cfg.contains("last_db"), "{cfg}");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(e.cfg()).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn broken_config_is_left_untouched() {
    let e = Env::new();
    std::fs::write(e.cfg(), b"this is = = not toml [").unwrap();
    let db = e.create("b.kdbx");
    let o = e.run(&["ls", s(&db)]);
    assert_ok(&o);
    assert!(err(&o).contains("config file did not parse"), "{}", err(&o));
    assert_eq!(std::fs::read(e.cfg()).unwrap(), b"this is = = not toml [");
}

fn run_fd(e: &Env, fd: i32, pw: &str, args: &[&str]) -> Output {
    // pipe -> child fd `fd`
    let mut fds = [0i32; 2];
    // O_CLOEXEC: tests run in parallel threads, so a plain pipe would leak into
    // other tests' children; and the pipe's own numbers can collide with `fd`
    // (e.g. w == 7), which made the old "dup2 then close(w)" close the target.
    #[cfg(target_os = "linux")]
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    #[cfg(not(target_os = "linux"))]
    unsafe {
        // no pipe2 on macOS: set close-on-exec right after (tiny race, test-only)
        assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
        for f in fds {
            libc::fcntl(f, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    let (r, w) = (fds[0], fds[1]);
    let mut c = e.cmd();
    c.arg("--pw-fd").arg(fd.to_string()).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    unsafe {
        c.pre_exec(move || {
            if r == fd {
                // dup2 would be a no-op: just drop close-on-exec
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else if libc::dup2(r, fd) < 0 {
                // dup2 clears close-on-exec on the new fd; w (if != fd) is
                // closed by exec via O_CLOEXEC
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let ch = c.spawn().unwrap();
    unsafe {
        libc::close(r);
        let b = format!("{pw}\n");
        libc::write(w, b.as_ptr() as *const _, b.len());
        libc::close(w);
    }
    ch.wait_with_output().unwrap()
}

#[test]
fn pw_fd() {
    let e = Env::new();
    let db = e.create("fd.kdbx");
    assert_ok(&run_fd(&e, 3, PW, &["ls", s(&db)]));
    assert_ok(&run_fd(&e, 7, PW, &["ls", s(&db)]));
    assert_eq!(code(&run_fd(&e, 3, "nope", &["ls", s(&db)])), 4);
    for low in ["0", "1", "2"] {
        let o = e.cmd().args(["--pw-fd", low, "ls", s(&db)]).stdin(Stdio::null()).output().unwrap();
        assert_eq!(code(&o), 1, "fd {low}");
        assert!(err(&o).contains(">= 3"), "{}", err(&o));
    }
    // closed fd -> clean error, not a hang
    let o = e.cmd().args(["--pw-fd", "9", "ls", s(&db)]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(code(&o), 1, "{}", err(&o));
}

#[test]
fn pw_stdin_crlf_and_eof() {
    let e = Env::new();
    let db = e.create("crlf.kdbx");
    // Windows-style line end is stripped
    assert_ok(&e.run_pw(&format!("{PW}\r"), &["ls", s(&db)]));
    // empty stdin = empty password = wrong key (4), not a crash
    let o = e.cmd().args(["--pw-stdin", "ls", s(&db)]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(code(&o), 4, "{}", err(&o));
}

#[test]
fn kdbx3_is_read_only_in_cli() {
    let e = Env::new();
    let src = format!("{}/tests/data/Format300.kdbx", env!("CARGO_MANIFEST_DIR"));
    let db = e.p("old.kdbx");
    std::fs::copy(src, &db).unwrap();
    let before = std::fs::read(&db).unwrap();
    assert_ok(&e.run_pw("a", &["ls", s(&db)]));
    let o = e.run_pw("a", &["add", s(&db), "New"]);
    assert_eq!(code(&o), 1, "{}", err(&o));
    assert!(err(&o).contains("read-only"), "{}", err(&o));
    assert_eq!(before, std::fs::read(&db).unwrap());
    assert!(!e.p("old.kdbx.kpt.bak").exists());
    let o = e.cmd().args(["info", s(&db)]).output().unwrap();
    assert!(out(&o).contains("read-only"), "{}", out(&o));
}

#[test]
fn keyfile_only_db_and_remembered_keyfile() {
    let e = Env::new();
    let data = format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"));
    let db = e.p("kf.kdbx");
    std::fs::copy(format!("{data}/FileKeyHex.kdbx"), &db).unwrap();
    let kf = e.p("kf.key");
    std::fs::copy(format!("{data}/FileKeyHex.key"), &kf).unwrap();
    let o = e.cmd().args(["--no-password", "-k", s(&kf), "ls", s(&db)]).output().unwrap();
    assert_ok(&o);
    // key file is remembered (path only) and reused without -k
    let cfg = std::fs::read_to_string(e.cfg()).unwrap();
    assert!(cfg.contains("kf.key"), "{cfg}");
    let o = e.cmd().args(["--no-password", "ls", s(&db)]).output().unwrap();
    assert_ok(&o);
    // --no-remember ignores it -> no key at all
    let o = e.cmd().args(["--no-password", "--no-remember", "ls", s(&db)]).output().unwrap();
    assert_ne!(code(&o), 0);
    // a missing key file is an error (1), not BadKey
    let o = e.cmd().args(["--no-password", "--no-remember", "-k", s(&e.p("none.key")), "ls", s(&db)]).output().unwrap();
    assert_eq!(code(&o), 1, "{}", err(&o));
}

#[test]
fn resave_keeps_one_backup_by_default_and_respects_config() {
    let e = Env::new();
    let db = e.create("r.kdbx");
    // No backups key: one .kpt.bak holding the previous file, never a .kpt.bak.1.
    std::fs::remove_file(e.cfg()).ok();
    let before = std::fs::read(&db).unwrap();
    assert_ok(&e.run(&["resave", s(&db)]));
    assert_eq!(std::fs::read(e.p("r.kdbx.kpt.bak")).unwrap(), before, ".kpt.bak is not the previous file");
    for _ in 0..2 {
        assert_ok(&e.run(&["resave", s(&db)]));
    }
    assert!(!e.p("r.kdbx.kpt.orig").exists());
    assert!(!e.p("r.kdbx.kpt.bak.1").exists());
    assert_ok(&e.run(&["ls", s(&e.p("r.kdbx.kpt.bak"))]));

    // Explicit backups = 0 is honored: no new copy, the existing .kpt.bak is left as is.
    std::fs::write(e.cfg(), "backups = 0\n").unwrap();
    let bak = std::fs::read(e.p("r.kdbx.kpt.bak")).unwrap();
    assert_ok(&e.run(&["resave", s(&db)]));
    assert_eq!(std::fs::read(e.p("r.kdbx.kpt.bak")).unwrap(), bak, "backups = 0 touched .kpt.bak");
    std::fs::remove_file(e.p("r.kdbx.kpt.bak")).unwrap();
    for _ in 0..2 {
        assert_ok(&e.run(&["resave", s(&db)]));
    }
    assert!(!e.p("r.kdbx.kpt.bak").exists());

    std::fs::write(e.cfg(), "backups = 2\n").unwrap();
    for _ in 0..3 {
        assert_ok(&e.run(&["resave", s(&db)]));
    }
    assert!(!e.p("r.kdbx.kpt.orig").exists());
    for b in ["r.kdbx.kpt.bak", "r.kdbx.kpt.bak.1"] {
        assert!(e.p(b).exists(), "{b}");
        assert_ok(&e.run(&["ls", s(&e.p(b))]));
    }
    assert!(!e.p("r.kdbx.kpt.bak.2").exists());

    // A cipher change deletes nothing and keeps the pre-change file, named on stderr.
    let o = e.run(&["resave", s(&db), "--cipher", "aes256"]);
    assert_ok(&o);
    assert!(err(&o).contains("previous file kept as r.kdbx.kpt-prev-"), "{}", err(&o));
    for b in ["r.kdbx.kpt.bak", "r.kdbx.kpt.bak.1"] {
        assert!(e.p(b).exists(), "{b} deleted by a cipher change");
    }
    let prev: Vec<_> = std::fs::read_dir(e.p(""))
        .unwrap()
        .flatten()
        .map(|x| x.path())
        .filter(|x| x.file_name().unwrap().to_string_lossy().starts_with("r.kdbx.kpt-prev-"))
        .collect();
    assert_eq!(prev.len(), 1, "{prev:?}");
    assert_ok(&e.run(&["ls", s(&prev[0])]));
}

/// A typo'd or broken config never drives a destructive step: it is reported,
/// left untouched, treated as backups = 0 (no rotation), and nothing is deleted.
#[test]
fn broken_or_typod_config_is_reported_untouched_and_deletes_nothing() {
    let e = Env::new();
    let db = e.create("c.kdbx");
    std::fs::write(e.cfg(), "backups = 2\n").unwrap();
    for _ in 0..3 {
        assert_ok(&e.run(&["resave", s(&db)]));
    }
    let baks: Vec<Vec<u8>> =
        ["c.kdbx.kpt.bak", "c.kdbx.kpt.bak.1"].iter().map(|b| std::fs::read(e.p(b)).unwrap()).collect();
    for bad in [
        "backup = 3\n",
        "backups = \"x\"\n",
        "backups = -1\n",
        "backups = 1e9\n",
        "backups = 2\nbackups = 3\n",
        "backups =\n",
    ] {
        std::fs::write(e.cfg(), bad).unwrap();
        let o = e.run(&["resave", s(&db)]);
        assert_ok(&o);
        assert!(err(&o).contains("config file did not parse"), "{bad:?}: {}", err(&o));
        assert!(err(&o).contains("old copies left untouched"), "{bad:?}: {}", err(&o));
        assert!(err(&o).contains("untouched files: c.kdbx.kpt.bak, c.kdbx.kpt.bak.1"), "{bad:?}: {}", err(&o));
        assert_eq!(std::fs::read_to_string(e.cfg()).unwrap(), bad, "broken config rewritten");
        for (b, was) in ["c.kdbx.kpt.bak", "c.kdbx.kpt.bak.1"].iter().zip(&baks) {
            assert_eq!(&std::fs::read(e.p(b)).unwrap(), was, "{bad:?} changed {b}");
        }
    }
    std::fs::write(e.cfg(), "backup = 3\n").unwrap();
    let o = e.run(&["resave", s(&db)]);
    assert_ok(&o);
    assert!(err(&o).contains("unknown field"), "missing parse reason: {}", err(&o));
}

/// Exit code 3: another writer replaces the file while kpt is between open and
/// save. Timing-based: uses a KDF slow enough (~100+ ms) to win the race and
/// retries a few times.
#[test]
fn conflict_exit_3_keeps_side_file() {
    let e = Env::new();
    let db = e.p("x.kdbx");
    let o = e.run(&["create", s(&db), "--argon2-mib", "64", "--argon2-iter", "6", "--argon2-par", "1"]);
    assert_ok(&o);
    let other = e.p("other.kdbx");
    let o = e.run(&["create", s(&other), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"]);
    assert_ok(&o);
    let other_bytes = std::fs::read(&other).unwrap();
    let mine_bytes = std::fs::read(&db).unwrap();
    let mut got = None;
    for i in 0..16u64 {
        // start every attempt from the original file (a lost race left `other` in place)
        std::fs::write(&db, &mine_bytes).unwrap();
        let mut c = e.cmd();
        c.args(["--pw-stdin", "add", s(&db), "Mine"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut ch = c.spawn().unwrap();
        ch.stdin.take().unwrap().write_all(format!("{PW}\n").as_bytes()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20 + 25 * (i % 8)));
        // "KeePassXC saves": atomic replace with different content
        let tmp = e.p(".swap");
        std::fs::write(&tmp, &other_bytes).unwrap();
        std::fs::rename(&tmp, &db).unwrap();
        let o = ch.wait_with_output().unwrap();
        if code(&o) == 3 {
            got = Some(o);
            break;
        }
        // lost the race (swapped before kpt read it, or after it saved): retry
    }
    let o = got.expect("never hit the conflict window");
    assert!(err(&o).contains("NOT overwritten"), "{}", err(&o));
    assert_eq!(std::fs::read(&db).unwrap(), other_bytes, "the other writer's file was overwritten");
    let side: Vec<_> = std::fs::read_dir(e.dir.path())
        .unwrap()
        .flatten()
        .filter(|d| d.file_name().to_string_lossy().contains(".kpt-conflict-"))
        .collect();
    assert_eq!(side.len(), 1);
    // the side file holds kpt's write (read back via the library)
    lib_field(&side[0].path(), "Mine", "Title").expect("side file lacks the new entry");
}

#[cfg(debug_assertions)]
#[test]
fn yubikey_mock_flow_debug_only() {
    let e = Env::new();
    let sec = e.p("yk.hex");
    std::fs::write(&sec, "1ce30fd78d20dcfa40b50c18779afb0f02288db7").unwrap();
    let db = e.p("yk.kdbx");
    let o = e.run(&[
        "--yubikey-mock",
        s(&sec),
        "create",
        s(&db),
        "--argon2-mib",
        "1",
        "--argon2-iter",
        "1",
        "--argon2-par",
        "1",
    ]);
    assert_ok(&o);
    assert_ok(&e.run(&["--yubikey-mock", s(&sec), "add", s(&db), "Y", "-g"]));
    assert_eq!(code(&e.run(&["--no-remember", "ls", s(&db)])), 4, "opened without the YubiKey");
    std::fs::write(&sec, "00000000000000000000000000000000000000ff").unwrap();
    assert_eq!(code(&e.run(&["--yubikey-mock", s(&sec), "ls", s(&db)])), 4);
}

#[test]
fn read_only_commands_do_not_rewrite_config() {
    use std::os::unix::fs::MetadataExt;
    let e = Env::new();
    let db = e.create("cfg.kdbx");
    assert_ok(&e.run(&["ls", s(&db)])); // first unlock may record prefs
    let m1 = std::fs::metadata(e.cfg()).unwrap();
    let c1 = std::fs::read(e.cfg()).unwrap();
    for args in [&["ls", s(&db)][..], &["search", s(&db), "x"], &["verify", s(&db)]] {
        assert_ok(&e.run(args));
    }
    let m2 = std::fs::metadata(e.cfg()).unwrap();
    // write_atomic renames a new file into place: same inode == not rewritten
    assert_eq!((m1.ino(), m1.mtime_nsec()), (m2.ino(), m2.mtime_nsec()));
    assert_eq!(c1, std::fs::read(e.cfg()).unwrap());
}

#[test]
fn io_errors_name_the_path() {
    let e = Env::new();
    let missing = e.p("no-such.kdbx");
    for args in [&["ls", s(&missing)][..], &["info", s(&missing)]] {
        let o = e.run(args);
        assert_eq!(code(&o), 1);
        assert!(err(&o).contains("no-such.kdbx"), "stderr: {}", err(&o));
    }
    let db = e.create("k.kdbx");
    let kf = e.p("no-such.key");
    let o = e.run(&["--keyfile", s(&kf), "ls", s(&db)]);
    assert_ne!(code(&o), 0);
    assert!(err(&o).contains("no-such.key"), "stderr: {}", err(&o));
}

/// kpt is text-only, but attachments added elsewhere (KeePassXC) must survive every
/// CLI save byte-for-byte: add, edit (which also snapshots history) and rm of another entry.
#[test]
fn cli_saves_preserve_existing_attachment_bytes() {
    let e = Env::new();
    let db = e.create("att.kdbx");
    let d = s(&db);
    assert_ok(&e.run(&["add", d, "Doc", "-u", "u"]));
    assert_ok(&e.run(&["add", d, "Other"]));
    let payload: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    {
        let mut f = lib_open(&db);
        let p = f.db.resolve_entry("Doc").unwrap();
        f.db.add_attachment(&p, "scan.jpg", &payload, true).unwrap();
        f.save().unwrap();
    }
    assert_ok(&e.run(&["add", d, "New", "-u", "n"]));
    assert_ok(&e.run(&["edit", d, "Doc", "-u", "u2"]));
    assert_ok(&e.run(&["rm", d, "Other"]));
    assert_ok(&e.run(&["verify", d]));
    let f = lib_open(&db);
    let ent = f.db.entry(&f.db.resolve_entry("Doc").unwrap()).unwrap();
    assert_eq!(kpt::db::field(ent, "UserName").as_deref().map(String::as_str), Some("u2"));
    let names: Vec<String> = f.db.attachments(ent).into_iter().map(|a| a.0).collect();
    assert_eq!(names, vec!["scan.jpg"]);
    assert_eq!(f.db.get_attachment(ent, "scan.jpg").unwrap().as_slice(), payload.as_slice());
}

#[test]
fn chacha20_default_cipher_rotation_kdf_upgrade_and_10_word_passphrase() {
    let e = Env::new();
    // `-w` with no count generates the hardened 10-word passphrase (~129 bits).
    let g10 = e.cmd().args(["generate", "-w"]).output().unwrap();
    assert_ok(&g10);
    assert_eq!(out(&g10).split_whitespace().count(), 10);

    // New vaults default to ChaCha20 outer cipher.
    let db = e.create("pq.kdbx");
    let info0 = out(&e.cmd().args(["info", s(&db)]).output().unwrap());
    assert!(info0.contains("Cipher: ChaCha20"), "{info0}");
    assert_ok(&e.run(&["add", s(&db), "VaultItem", "-u", "alice", "-g"]));
    let pw_before = lib_field(&db, "VaultItem", "Password").unwrap();

    // Refuses creating or upgrading past the 1 GiB pre-auth limit without --allow-huge-kdf.
    let huge = e.p("huge.kdbx");
    let o_huge = e.run(&["create", s(&huge), "--argon2-mib", "2048", "--argon2-iter", "1", "--argon2-par", "1"]);
    assert_ne!(code(&o_huge), 0);
    assert!(err(&o_huge).contains("--allow-huge-kdf"), "{}", err(&o_huge));

    // In-place resave upgrades both cipher and multi-lane Argon2id (>= 8 MiB exercises parallel worker threads).
    let r1 = e.run(&[
        "resave",
        s(&db),
        "--cipher",
        "aes256",
        "--argon2-mib",
        "8",
        "--argon2-iter",
        "2",
        "--argon2-par",
        "4",
    ]);
    assert_ok(&r1);
    let info1 = out(&e.cmd().args(["info", s(&db)]).output().unwrap());
    assert!(info1.contains("Cipher: AES-256-CBC"), "{info1}");
    assert!(info1.contains("Argon2id, 8 MiB, 2 iterations, 4 threads"), "{info1}");

    // Rotate back to ChaCha20 via `--cipher chacha20` and verify entry secret survived bit-for-bit.
    assert_ok(&e.run(&["resave", s(&db), "--cipher", "chacha20"]));
    let info2 = out(&e.cmd().args(["info", s(&db)]).output().unwrap());
    assert!(info2.contains("Cipher: ChaCha20"), "{info2}");
    let pw_after = lib_field(&db, "VaultItem", "Password").unwrap();
    assert_eq!(pw_before, pw_after);
}

#[test]
fn create_refuses_empty_password_and_ls_r_respects_group_and_compat_resolution() {
    let e = Env::new();
    let empty_db = e.p("empty.kdbx");
    let o = e
        .cmd()
        .args(["--pw-stdin", "create", s(&empty_db), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_ne!(code(&o), 0);
    assert!(!empty_db.exists());

    let db = e.create("compat.kdbx");
    let d = s(&db);
    assert_ok(&e.run(&["mkdir", d, "Work"]));
    assert_ok(&e.run(&["mkdir", d, "Work/Cloud"]));
    assert_ok(&e.run(&["add", d, "Bank", "-u", "root-u"]));
    assert_ok(&e.run(&["add", d, "Work/Cloud/Bank", "-u", "cloud-u"]));

    let ls_work = e.run(&["ls", "-R", d, "Work"]);
    assert_ok(&ls_work);
    let ls_out = out(&ls_work);
    assert!(ls_out.contains("Work/Cloud/Bank"), "{ls_out}");
    assert!(!ls_out.lines().any(|l| l == "Bank"), "{ls_out}");

    assert_eq!(lib_field(&db, "/Bank", "UserName").as_deref(), Some("root-u"));

    let ambig = e.run(&["totp", d, "Bank"]);
    assert_eq!(code(&ambig), 1);
    assert!(err(&ambig).contains("Work/Cloud/Bank"), "{}", err(&ambig));

    let opened = kpt::store::OpenFile::open(
        &db,
        kpt::keys::CompositeKey::new().with_password(PW.as_bytes()),
        &kpt::kdf::KdfLimits::default(),
    )
    .unwrap();
    let root_entry = opened.db.entries(None, false).into_iter().find(|x| x.group_path.is_empty()).unwrap();
    let hex_id = kpt::db::uuid_hex(&root_entry.uuid);
    assert_eq!(lib_field(&db, &hex_id, "UserName").as_deref(), Some("root-u"));

    let ref_pw = format!("{{REF:U@I:{hex_id}}}");
    let ref_secret_note = format!("secret={{REF:P@I:{hex_id}}}");
    let mut f = opened;
    let g = f.db.root_group_path().unwrap();
    f.db.edit_entry(&root_entry.path, |e, _| kpt::db::set_field(e, "Password", "ROOT-TOP-SECRET", true)).unwrap();
    f.db.add_entry(&g, &[("Title", "RefEntry"), ("Password", &ref_pw), ("Notes", &ref_secret_note)]).unwrap();
    f.save().unwrap();
    {
        let f = lib_open(&db);
        let ent = f.db.entry(&f.db.resolve_entry("RefEntry").unwrap()).unwrap();
        let raw = kpt::db::field(ent, "Password").unwrap();
        assert_eq!(f.db.resolve_field_ref(ent, &raw).as_str(), "root-u");
    }

    assert_ok(&e.run(&["rm", d, "Work/Cloud/Bank"]));
    let perm_rm = e.run(&["rm", d, "Recycle Bin/Bank"]);
    assert_ok(&perm_rm);
    assert!(out(&perm_rm).starts_with("Deleted"), "{}", out(&perm_rm));

    assert_eq!(code(&e.run(&["add", d, "BadLen", "-g", "-L", "0"])), 2);
    let printed = e.run(&["add", d, "GenPrint", "-g", "-L", "20", "--print"]);
    assert_ok(&printed);
    let gen_pw = out(&printed);
    assert_eq!(gen_pw.trim_end().len(), 20);
    assert_eq!(lib_field(&db, "GenPrint", "Password").unwrap(), gen_pw.trim_end());
}

#[test]
fn read_only_ls_keeps_last_db() {
    let e = Env::new();
    let primary = e.create("primary.kdbx");
    let secondary = e.create("secondary.kdbx");
    assert_ok(&e.run(&["add", s(&primary), "Doc", "-u", "u"]));
    assert_ok(&e.run(&["ls", s(&secondary)]));
    let cfg = std::fs::read_to_string(e.cfg()).unwrap();
    assert!(cfg.contains("primary.kdbx"), "read-only ls hijacked last_db:\n{cfg}");
}

#[test]
fn version_includes_commit_hash_and_timestamp() {
    let e = Env::new();
    let o = e.run(&["--version"]);
    assert_ok(&o);
    let ver = out(&o);
    assert!(ver.starts_with(&format!("kpt {}", env!("CARGO_PKG_VERSION"))), "{ver}");
    if let Ok(g) = Command::new("git").args(["rev-parse", "--short=7", "HEAD"]).output() {
        if g.status.success() {
            let hash = String::from_utf8_lossy(&g.stdout).trim().to_string();
            let ct = Command::new("git").args(["log", "-1", "--format=%cI"]).output().unwrap();
            let ts = String::from_utf8_lossy(&ct.stdout).trim().to_string();
            assert!(ver.contains(&hash) && ver.contains(&ts), "expected {hash} and {ts} in: {ver}");
        }
    }
}

#[test]
fn protected_title_is_masked_in_cli_ls_and_search() {
    let e = Env::new();
    let db = e.create("prot.kdbx");
    assert_ok(&e.run(&["add", s(&db), "TopSecretTitle", "-u", "alice"]));
    let mut f = kpt::store::OpenFile::open(
        &db,
        kpt::keys::CompositeKey::new().with_password(PW.as_bytes()),
        &kpt::kdf::KdfLimits::default(),
    )
    .unwrap();
    let ep = f.db.resolve_entry("TopSecretTitle").unwrap();
    f.db.edit_entry(&ep, |ent, _| kpt::db::set_field(ent, "Title", "TopSecretTitle", true)).unwrap();
    f.save().unwrap();

    let ls = e.run(&["ls", s(&db)]);
    assert_ok(&ls);
    assert!(!out(&ls).contains("TopSecretTitle") && out(&ls).contains("••••••••"), "{}", out(&ls));
    let sr = e.run(&["search", s(&db), "alice"]);
    assert_ok(&sr);
    assert!(!out(&sr).contains("TopSecretTitle") && out(&sr).contains("••••••••"), "{}", out(&sr));
}

#[cfg(unix)]
#[test]
fn sigint_interrupts_password_read_in_bench_without_hanging() {
    let e = Env::new();
    let db = e.create("sig.kdbx");
    let mut c = e.cmd();
    c.args(["--pw-stdin", "bench", s(&db)]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch = c.spawn().unwrap();
    let _hold_stdin = ch.stdin.take();
    std::thread::sleep(std::time::Duration::from_millis(200));
    unsafe {
        libc::kill(ch.id() as libc::pid_t, libc::SIGINT);
    }
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = ch.try_wait().unwrap() {
            assert!(!status.success(), "expected interrupted exit");
            return;
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "SIGINT hung read_line_fd in bench");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Default backups = 1 on a folder left by older kpt: the legacy .kpt.orig and
/// .kpt.bak.N are never touched (listed instead); only the rotation slot
/// .kpt.bak is replaced, and it opens in a fresh process.
#[test]
fn default_backup_leaves_legacy_copies_untouched() {
    let e = Env::new();
    let db = e.create("l.kdbx");
    std::fs::remove_file(e.cfg()).ok();
    for (n, body) in [("l.kdbx.kpt.orig", "orig"), ("l.kdbx.kpt.bak.1", "b1"), ("l.kdbx.kpt.bak.2", "b2")] {
        std::fs::write(e.p(n), body).unwrap();
    }
    let o = e.run(&["resave", s(&db)]);
    assert_ok(&o);
    for (n, body) in [("l.kdbx.kpt.orig", "orig"), ("l.kdbx.kpt.bak.1", "b1"), ("l.kdbx.kpt.bak.2", "b2")] {
        assert_eq!(std::fs::read_to_string(e.p(n)).unwrap(), body, "{n} touched");
    }
    assert!(err(&o).contains("old copies left untouched"), "{}", err(&o));
    assert_ok(&e.run(&["ls", s(&e.p("l.kdbx.kpt.bak"))]));
    assert_ok(&e.run(&["ls", s(&db)]));
}

#[test]
fn ssss_default_1024_roundtrip_and_vault_unlock() {
    let e = Env::new();
    let gen = e.cmd().args(["generate", "-w", "10"]).output().unwrap();
    assert_ok(&gen);
    let pass = out(&gen).trim().to_string();

    let db = e.p("ssss-vault.kdbx");
    assert_ok(&e.run_pw(
        &pass,
        &["create", s(&db), "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"],
    ));
    assert_ok(&e.run_pw(&pass, &["add", s(&db), "Email", "-u", "bob"]));

    let split = e.run_pw(&pass, &["ssss", "split", "-t", "2", "-n", "3", "-w", "vault"]);
    assert_ok(&split);
    assert!(err(&split).contains("1024-bit"), "stderr: {}", err(&split));
    let shares: Vec<String> = out(&split).lines().map(|l| l.to_string()).collect();
    assert_eq!(shares.len(), 3);
    for (idx, sh) in shares.iter().enumerate() {
        let prefix = format!("vault-{}-", idx + 1);
        assert!(sh.starts_with(&prefix), "unexpected share format: {sh}");
        assert_eq!(sh.len() - prefix.len(), 256, "default -s must be 1024-bit (256 hex chars)");
    }

    let mut comb = e.cmd();
    comb.args(["sss", "combine", "-t", "2", "-q"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch = comb.spawn().unwrap();
    ch.stdin.take().unwrap().write_all(format!("{}\n{}\n", shares[1], shares[2]).as_bytes()).unwrap();
    let comb_out = ch.wait_with_output().unwrap();
    assert_ok(&comb_out);
    assert!(err(&comb_out).is_empty(), "quiet combine wrote stderr: {}", err(&comb_out));
    let recovered = out(&comb_out).trim_end_matches('\n').to_string();
    assert_eq!(recovered, pass);

    let ls = e.run_pw(&recovered, &["ls", s(&db)]);
    assert_ok(&ls);
    assert!(out(&ls).contains("Email"), "{}", out(&ls));

    let mut comb_all = e.cmd();
    comb_all.args(["ssss", "combine", "-t", "2"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch2 = comb_all.spawn().unwrap();
    ch2.stdin.take().unwrap().write_all(format!("{}\n", shares.join("\n")).as_bytes()).unwrap();
    let comb_all_out = ch2.wait_with_output().unwrap();
    assert_ok(&comb_all_out);
    assert_eq!(out(&comb_all_out).trim_end_matches('\n'), pass);
}

#[test]
fn ssss_hex_nodiff_and_error_rejections() {
    let e = Env::new();
    let yk_hex = "00112233445566778899aabbccddeeff00112233";

    let split_exact = e.run_pw(yk_hex, &["ssss", "split", "-t", "2", "-n", "3", "-s", "160", "-x", "-w", "yk2"]);
    assert_ok(&split_exact);
    let shares: Vec<String> = out(&split_exact).lines().map(|l| l.to_string()).collect();
    assert_eq!(shares.len(), 3);
    assert_eq!(shares[0].rsplit_once('-').unwrap().1.len(), 40);

    let mut comb = e.cmd();
    comb.args(["ssss", "combine", "-t", "2", "-x"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch = comb.spawn().unwrap();
    ch.stdin.take().unwrap().write_all(format!("{}\n{}\n", shares[0], shares[2]).as_bytes()).unwrap();
    let comb_out = ch.wait_with_output().unwrap();
    assert_ok(&comb_out);
    assert_eq!(out(&comb_out).trim(), yk_hex);

    let split_def = e.run_pw(yk_hex, &["ssss", "split", "-t", "2", "-n", "3", "-x"]);
    assert_ok(&split_def);
    assert!(err(&split_def).contains("left-padded to 256 hex digits"), "{}", err(&split_def));
    let def_shares: Vec<String> = out(&split_def).lines().map(|l| l.to_string()).collect();
    assert_eq!(def_shares[0].rsplit_once('-').unwrap().1.len(), 256);

    let mut comb_def = e.cmd();
    comb_def.args(["ssss", "combine", "-t", "2", "-x"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch_def = comb_def.spawn().unwrap();
    ch_def.stdin.take().unwrap().write_all(format!("{}\n{}\n", def_shares[0], def_shares[1]).as_bytes()).unwrap();
    let comb_def_out = ch_def.wait_with_output().unwrap();
    assert_ok(&comb_def_out);
    let expected_padded = format!("{}{yk_hex}", "0".repeat(216));
    assert_eq!(out(&comb_def_out).trim(), expected_padded);

    let split_nd = e.run_pw("plain-nodiff", &["ssss", "split", "-t", "2", "-n", "3", "-s", "128", "-D", "-q"]);
    assert_ok(&split_nd);
    let nd_shares: Vec<String> = out(&split_nd).lines().map(|l| l.to_string()).collect();

    let mut comb_nd = e.cmd();
    comb_nd.args(["ssss", "combine", "-t", "2", "-D"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch_nd = comb_nd.spawn().unwrap();
    ch_nd.stdin.take().unwrap().write_all(format!("{}\n{}\n", nd_shares[0], nd_shares[1]).as_bytes()).unwrap();
    let comb_nd_out = ch_nd.wait_with_output().unwrap();
    assert_ok(&comb_nd_out);
    assert_eq!(out(&comb_nd_out).trim(), "plain-nodiff");

    let mut bad_all = shares.clone();
    let last = bad_all.last_mut().unwrap();
    let flip = if last.ends_with('0') { '1' } else { '0' };
    last.pop();
    last.push(flip);
    let mut comb_bad = e.cmd();
    comb_bad.args(["ssss", "combine", "-t", "2", "-x"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut ch_bad = comb_bad.spawn().unwrap();
    ch_bad.stdin.take().unwrap().write_all(format!("{}\n", bad_all.join("\n")).as_bytes()).unwrap();
    assert_ne!(code(&ch_bad.wait_with_output().unwrap()), 0);

    assert_ne!(code(&e.run_pw("ab", &["ssss", "split", "-t", "2", "-n", "256", "-s", "8", "-x"])), 0);
    assert_ne!(code(&e.run_pw("secret", &["ssss", "split", "-t", "2", "-n", "3", "-w", "bad-token"])), 0);
    assert_ne!(code(&e.run_pw("secret", &["ssss", "split", "-t", "3", "-n", "2"])), 0);
    assert_ne!(code(&e.cmd().args(["--no-password", "ssss", "split", "-t", "2", "-n", "3"]).output().unwrap()), 0);
}
