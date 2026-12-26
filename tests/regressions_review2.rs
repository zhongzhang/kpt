//! Analyst-code leg (review-2): each test FAILS (or panics) on 44adc7d and
//! demonstrates one bug. Expected-after-fix behaviour is what is asserted.
use std::io::Write;
use std::process::{Command, Stdio};

use kpt::db;
use kpt::format::Database;
use kpt::kdf::{Kdf, KdfLimits};
use kpt::keys::CompositeKey;

fn fast() -> Kdf {
    Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 }
}
fn newdb() -> Database {
    Database::new_empty("t", CompositeKey::new().with_password(b"pw"), fast()).unwrap()
}

/// B1: parse_time does `i64 - EPOCH_OFFSET` unchecked; a crafted/corrupt time
/// field (base64 of i64::MIN) panics with overflow (overflow-checks=true in
/// release too, panic=abort). Reached from `entries()` -> every ls/search/TUI draw.
#[test]
fn b1_parse_time_overflow_must_not_panic() {
    let s = db::b64(&i64::MIN.to_le_bytes());
    let r = std::panic::catch_unwind(|| db::parse_time(&s));
    assert!(r.is_ok(), "parse_time panicked on attacker-controlled input");
}

/// B1b: same, end-to-end through entries() (the path `kpt ls` / TUI refresh take).
#[test]
fn b1b_entries_with_crafted_expiry_must_not_panic() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    let p = d.add_entry(&root, &[("Title", "x")]).unwrap();
    let e = db::get_mut(&mut d.root, &p).unwrap();
    let t = e.child_mut("Times").unwrap();
    t.set_child_text("Expires", "True");
    t.set_child_text("ExpiryTime", &db::b64(&i64::MIN.to_le_bytes()));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.entries(None, false).len()));
    assert!(r.is_ok());
}

/// B2: edit_entry snapshots into History even when the closure changes
/// nothing; the TUI's commit_edit always calls it, so Ctrl-S on an unchanged
/// entry adds a history item, bumps LastModificationTime and marks dirty.
#[test]
fn b2_noop_edit_must_not_create_history() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    let p = d.add_entry(&root, &[("Title", "x"), ("Password", "p")]).unwrap();
    d.edit_entry(&p, |_e, _d| {}).unwrap();
    let n = d.entry(&p).unwrap().child("History").map_or(0, |h| h.elems().count());
    assert_eq!(n, 0, "no-op edit produced {n} history item(s)");
}

/// B3: resolve_group silently returns the FIRST of two same-named groups,
/// while resolve_entry reports ambiguity. `kpt mkdir`/`add`/`ls` then act on
/// an arbitrary one.
#[test]
fn b3_duplicate_group_names_are_ambiguous() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    d.add_group(&root, "Dup").unwrap();
    d.add_group(&root, "Dup").unwrap();
    assert!(d.resolve_group("Dup").is_err(), "ambiguous group name resolved silently");
}

/// B4: the Argon2 memory-limit error tells the user to pass
/// `--max-kdf-memory`, a flag that does not exist (the real one is
/// `--allow-huge-kdf`).
#[test]
fn b4_limit_error_names_a_real_flag() {
    let k = Kdf::Argon2 { id: true, memory: 1 << 40, iterations: 2, parallelism: 2, version: 0x13 };
    let msg = k.check_limits(&KdfLimits::default()).unwrap_err().to_string();
    assert!(msg.contains("--allow-huge-kdf"), "message: {msg}");
}

/// B5: an entry in a SUB-group of the recycle bin is "recycled" again (moved
/// to the bin root) instead of being deleted permanently (KeePassXC checks
/// all ancestors; kpt only the direct parent).
#[test]
fn b5_delete_inside_bin_subgroup_is_permanent() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    let p = d.add_entry(&root, &[("Title", "a")]).unwrap();
    assert!(!d.delete_entry(&p).unwrap()); // creates the bin
    let bin = d.groups().into_iter().find(|g| g.is_recycle_bin).unwrap().path;
    let sub = d.add_group(&bin, "sub").unwrap();
    let p2 = d.add_entry(&sub, &[("Title", "b")]).unwrap();
    assert!(d.delete_entry(&p2).unwrap(), "entry under bin/sub was recycled, not deleted");
}

fn kpt() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kpt"))
}

/// B6: clap usage errors exit 2, the same code main.rs uses for BadKey
/// ("wrong credentials"); scripts cannot tell a typo from a wrong password.
#[test]
fn b6_usage_error_exit_code_differs_from_badkey() {
    let st = kpt().arg("--no-such-flag").stderr(Stdio::null()).status().unwrap();
    // usage errors keep clap's 2; wrong credentials moved to 4 (see exit_code_badkey_is_4)
    assert_eq!(st.code(), Some(2));
}

/// B7: `kpt bench DB` unlocks a temp COPY through cli::unlock, which writes
/// the copy's path into config.last_db (and -k/-y prefs under the copy's
/// path). Afterwards `kpt` with no argument tries to open a deleted temp file.
#[test]
fn b7_bench_must_not_rewrite_last_db() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    let db = dir.path().join("b.kdbx");
    let run = |args: &[&str]| {
        let mut c = kpt()
            .args(args)
            .env("KPT_CONFIG", &cfg)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(b"pw\n").unwrap();
        assert!(c.wait().unwrap().success(), "{args:?}");
    };
    let dbs = db.to_str().unwrap();
    run(&["create", dbs, "--pw-stdin", "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"]);
    run(&["ls", dbs, "--pw-stdin"]); // sets last_db = b.kdbx
    run(&["bench", dbs, "--pw-stdin"]);
    let text = std::fs::read_to_string(&cfg).unwrap();
    assert!(!text.contains("kpt-bench"), "bench polluted config:\n{text}");
}

/// Wrong credentials now exit 4 (documented exit codes).
#[test]
fn exit_code_badkey_is_4() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.toml");
    let db = dir.path().join("b.kdbx");
    let dbs = db.to_str().unwrap();
    let run = |args: &[&str], pw: &[u8]| {
        let mut c = kpt()
            .args(args)
            .env("KPT_CONFIG", &cfg)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(pw).unwrap();
        c.wait().unwrap().code()
    };
    assert_eq!(
        run(&["create", dbs, "--pw-stdin", "--argon2-mib", "1", "--argon2-iter", "1", "--argon2-par", "1"], b"pw\n"),
        Some(0)
    );
    assert_eq!(run(&["ls", dbs, "--pw-stdin"], b"wrong\n"), Some(4));
    assert_eq!(run(&["totp", dbs, "nope", "--pw-stdin"], b"pw\n"), Some(6));
    assert_eq!(run(&["mkdir", dbs, "/", "--pw-stdin"], b"pw\n"), Some(1), "empty group name must be rejected");
}

/// A no-op `kpt edit` must not save or add history.
#[test]
fn b2_cli_noop_edit_reports_no_changes() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    let p = d.add_entry(&root, &[("Title", "x")]).unwrap();
    assert!(!d.edit_entry(&p, |_e, _d| {}).unwrap());
    assert!(d.edit_entry(&p, |e, _d| db::set_field(e, "UserName", "u", false)).unwrap());
    let n = d.entry(&p).unwrap().child("History").map_or(0, |h| h.elems().count());
    assert_eq!(n, 1);
}

/// TOTP: a broken legacy "TOTP Settings" falls through to a valid `otp` field.
#[test]
fn b15_totp_falls_through_broken_legacy() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    let p = d
        .add_entry(
            &root,
            &[("Title", "t"), ("TOTP Settings", "30;6"), ("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")],
        )
        .unwrap();
    assert!(kpt::totp::Totp::from_entry(d.entry(&p).unwrap()).is_some());
}

/// S3-1: control/bidi characters from the database are escaped for terminals.
#[test]
fn s3_1_term_safe_escapes_escape_sequences() {
    use kpt::cli::term_safe_line;
    let evil = "a\u{1b}]52;c;SGVsbG8=\u{7}b\u{202e}c";
    let safe = term_safe_line(evil, true);
    assert!(!safe.chars().any(|c| c.is_control()), "{safe}");
    assert!(safe.contains("\\u{1b}") && safe.contains("\\u{202e}"));
    assert_eq!(term_safe_line(evil, false), evil, "pipes must get raw bytes");
}

/// B17: out-of-range generator sizes are usage errors (exit 2), not silently clamped.
#[test]
fn b17_generate_ranges_are_validated() {
    let bin = env!("CARGO_BIN_EXE_kpt");
    let run = |a: &[&str]| std::process::Command::new(bin).args(a).output().unwrap();
    assert_eq!(run(&["generate", "-L", "1000"]).status.code(), Some(2));
    assert_eq!(run(&["generate", "-L", "2"]).status.code(), Some(2));
    assert_eq!(run(&["generate", "-w", "50"]).status.code(), Some(2));
    let o = run(&["generate", "-L", "512"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim_end().chars().count(), 512);
    let o = run(&["generate", "-w", "3"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout).split_whitespace().count(), 3);
}

/// Security re-audit #2: format/bidi characters and newlines in one-line contexts are escaped.
#[test]
fn reaudit_term_safe_line_escapes_format_chars_and_newlines() {
    use kpt::cli::term_safe_line;
    for c in ['\u{200e}', '\u{200f}', '\u{61c}', '\u{200b}', '\u{2028}', '\u{feff}'] {
        let s = format!("a{c}b");
        assert!(!term_safe_line(&s, true).contains(c), "{:x}", c as u32);
    }
    assert_eq!(term_safe_line("fake\nrow", true), "fake\\u{a}row");
}
