//! store.rs: default zero-backup atomic save, opt-in backup rotation, pre-crypto-change copy kept,
//! nothing beside the vault ever deleted, conflict detection (0600 excluded), symlink save, read-only refusal, failed-save atomicity, stale tmp cleanup.
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use kpt::error::Error;
use kpt::kdf::{Kdf, KdfLimits};
use kpt::keys::{ChallengeResponder, CompositeKey};
use kpt::secret::SecretBytes;
use kpt::store::{self, OpenFile};

fn fast() -> Kdf {
    Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 }
}
fn key() -> CompositeKey {
    CompositeKey::new().with_password(b"pw")
}
fn mk(dir: &Path, n: &str) -> PathBuf {
    let p = dir.join(n);
    store::create_new(&p, "t", key(), fast()).unwrap();
    p
}
fn open(p: &Path) -> OpenFile {
    OpenFile::open(p, key(), &KdfLimits::default()).unwrap()
}
fn add(f: &mut OpenFile, title: &str) {
    let g = f.db.root_group_path().unwrap();
    f.db.add_entry(&g, &[("Title", title)]).unwrap();
    f.dirty = true;
}
fn titles(p: &Path) -> Vec<String> {
    open(p).db.entries(None, true).into_iter().map(|e| e.title.clone()).collect()
}
fn sib(p: &Path, suf: &str) -> PathBuf {
    PathBuf::from(format!("{}{suf}", p.display()))
}

#[test]
fn default_save_leaves_no_backups_or_orig_and_opt_in_rotates_and_keeps_pre_crypto_copy() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut f = open(&p);
    add(&mut f, "default-save");
    f.save().unwrap();
    assert!(!f.dirty);
    assert!(!sib(&p, ".kpt.orig").exists(), "default save must never create .kpt.orig");
    assert!(!sib(&p, ".kpt.bak").exists(), "default save must not create .kpt.bak");

    let mut generations = vec![std::fs::read(&p).unwrap()];
    for i in 0..5 {
        add(&mut f, &format!("e{i}"));
        f.save_with_backups(3).unwrap();
        generations.push(std::fs::read(&p).unwrap());
        assert!(!sib(&p, ".kpt.orig").exists());
    }
    let n = generations.len() - 1;
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), generations[n - 1]);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.1")).unwrap(), generations[n - 2]);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.2")).unwrap(), generations[n - 3]);
    assert!(!sib(&p, ".kpt.bak.3").exists());
    assert_eq!(std::fs::metadata(sib(&p, ".kpt.bak")).unwrap().permissions().mode() & 0o777, 0o600);

    // A cipher/KDF change keeps the pre-change file (the copy known to open
    // everywhere) as a new unique .kpt-prev-*.kdbx and leaves the rotation alone.
    let before = std::fs::read(&p).unwrap();
    f.db.set_cipher(kpt::crypto::OuterCipher::Aes256Cbc);
    f.save_with_backups(3).unwrap();
    let kept = f.kept_copy.clone().expect("pre-change copy kept");
    assert!(kept.file_name().unwrap().to_string_lossy().starts_with("db.kdbx.kpt-prev-"));
    assert_eq!(std::fs::read(&kept).unwrap(), before);
    assert_eq!(std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), generations[n - 1], "rotation untouched");
    assert!(f.save_note(3).contains("previous file kept as db.kdbx.kpt-prev-"));
    let tmp: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp.is_empty(), "{tmp:?}");
}

#[test]
fn conflict_detected_and_edits_kept_in_side_file() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "c.kdbx");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut a = open(&p);
    let mut b = open(&p);
    add(&mut b, "from-b");
    b.save().unwrap();
    let after_b = std::fs::read(&p).unwrap();
    assert!(a.changed_on_disk());
    add(&mut a, "from-a");
    let r = a.save();
    let side = match r {
        Err(Error::ConflictKept(s)) => PathBuf::from(s),
        other => panic!("expected ConflictKept, got {other:?}"),
    };
    assert_eq!(std::fs::read(&p).unwrap(), after_b, "b's save was overwritten");
    assert_eq!(titles(&side), vec!["from-a".to_string()]);
    assert_eq!(std::fs::metadata(&side).unwrap().permissions().mode() & 0o777, 0o600);
    // a second attempt from the stale session still refuses (hash not adopted)
    let r2 = a.save();
    assert!(matches!(r2, Err(Error::ConflictKept(_))), "{r2:?}");
    assert!(a.dirty, "a stale session must stay dirty after a refused save");
}

#[test]
fn deleted_file_on_disk_is_an_error_not_a_recreate() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "gone.kdbx");
    let mut f = open(&p);
    std::fs::remove_file(&p).unwrap();
    add(&mut f, "x");
    assert!(f.save().is_err());
    assert!(!p.exists(), "save re-created a file that was deleted on disk");
}

#[test]
fn symlink_target_is_replaced_link_kept() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("real")).unwrap();
    let real = mk(&d.path().join("real"), "vault.kdbx");
    let link = d.path().join("link.kdbx");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut f = OpenFile::open(&link, key(), &KdfLimits::default()).unwrap();
    add(&mut f, "via-link");
    f.save_with_backups(1).unwrap();
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "symlink replaced by a regular file");
    assert_eq!(titles(&real), vec!["via-link".to_string()]);
    assert!(sib(&real, ".kpt.bak").exists());
    assert!(!sib(&link, ".kpt.bak").exists());
}

#[test]
fn permissions_preserved() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "perm.kdbx");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    f.save().unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
}

#[test]
fn read_only_file_refused_untouched() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: root ignores mode bits for the rename path");
    }
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "ro.kdbx");
    let mut f = open(&p);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    let before = std::fs::read(&p).unwrap();
    add(&mut f, "x");
    let r = f.save();
    assert!(r.is_err(), "saved over a 0400 file");
    assert!(format!("{}", r.unwrap_err()).contains("read-only"));
    assert_eq!(std::fs::read(&p).unwrap(), before);
    assert!(!sib(&p, ".kpt.bak").exists(), "backup written before the read-only refusal");
    assert!(f.dirty);
}

#[test]
fn read_only_directory_fails_cleanly() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root bypasses directory permissions
    }
    let d = tempfile::tempdir().unwrap();
    let sub = d.path().join("ro");
    std::fs::create_dir(&sub).unwrap();
    let p = mk(&sub, "db.kdbx");
    let before = std::fs::read(&p).unwrap();
    let mut f = open(&p);
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o500)).unwrap();
    add(&mut f, "x");
    let r = f.save();
    std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err());
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

#[test]
fn kdbx3_session_is_read_only() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("old.kdbx");
    std::fs::copy(format!("{}/tests/data/Format300.kdbx", env!("CARGO_MANIFEST_DIR")), &p).unwrap();
    let mut f = OpenFile::open(&p, CompositeKey::new().with_password(b"a"), &KdfLimits::default()).unwrap();
    assert!(f.read_only);
    let r = f.save();
    assert!(matches!(r, Err(Error::Unsupported(_))), "{r:?}");
    assert!(!sib(&p, ".kpt.orig").exists());
}

/// A responder that fails on save (YubiKey removed / touch timeout): the file
/// and its backups must be untouched, and the in-memory header restored.
struct FailAfter {
    inner: kpt::yubikey::MockYubiKey,
    left: std::sync::atomic::AtomicUsize,
}
impl ChallengeResponder for FailAfter {
    fn respond(&self, c: &[u8]) -> kpt::error::Result<SecretBytes> {
        if self.left.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            self.left.store(0, std::sync::atomic::Ordering::SeqCst);
            return Err(Error::Hardware("timeout waiting for touch".into()));
        }
        self.inner.respond(c)
    }
    fn describe(&self) -> String {
        "fail-after".into()
    }
    fn reconfirm_cheap(&self) -> bool {
        true
    }
}

#[test]
fn yubikey_timeout_during_save_leaves_disk_untouched() {
    let d = tempfile::tempdir().unwrap();
    let sec = hex::decode("1ce30fd78d20dcfa40b50c18779afb0f02288db7").unwrap();
    let p = d.path().join("yk.kdbx");
    let k = || {
        CompositeKey::new().with_password(b"pw").with_responder(Box::new(kpt::yubikey::MockYubiKey::new(&sec, true)))
    };
    store::create_new(&p, "t", k(), fast()).unwrap();
    let before = std::fs::read(&p).unwrap();
    // 1 response allowed (open), then the save's challenge fails
    let failing = CompositeKey::new()
        .with_password(b"pw")
        .with_responder(Box::new(FailAfter { inner: kpt::yubikey::MockYubiKey::new(&sec, true), left: 1.into() }));
    let mut f = OpenFile::open(&p, failing, &KdfLimits::default()).unwrap();
    let dict_before = f.db.header.kdf_dict.serialize();
    add(&mut f, "x");
    assert!(f.save().is_err());
    assert_eq!(std::fs::read(&p).unwrap(), before);
    assert!(!sib(&p, ".kpt.bak").exists());
    assert_eq!(f.db.header.kdf_dict.serialize(), dict_before, "header not restored after failed save");
    assert!(std::fs::metadata(&p).unwrap().len() > 0);
}

#[test]
/// Only stale backup-staging temps are removed; vault temps are kept (they
/// may hold unsaved edits after a crash, see crash_left_vault_temp_survives).
fn stale_tmp_cleanup_only_touches_own_old_files() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "t.kdbx");
    let ours_old = d.path().join(".t.kdbx.kpt.bak.0123456789ab.bk.tmp");
    let ours_new = d.path().join(".t.kdbx.kpt.bak.ba9876543210.bk.tmp");
    let foreign = d.path().join(".t.kdbx.notours.tmp");
    // Distinct hex digits from `ours_old` so case-insensitive filesystems
    // (macOS APFS) don't alias the two paths to the same file.
    let upper = d.path().join(".t.kdbx.1111111111AB.tmp");
    for f in [&ours_old, &ours_new, &foreign, &upper] {
        std::fs::write(f, b"x").unwrap();
        std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for f in [&ours_old, &foreign, &upper] {
        let ft = std::fs::File::options().write(true).open(f).unwrap();
        ft.set_modified(old).unwrap();
    }
    let mut f = open(&p);
    add(&mut f, "x");
    f.save().unwrap();
    assert!(!ours_old.exists(), "stale own tmp not cleaned");
    assert!(ours_new.exists(), "fresh tmp (maybe another kpt mid-save) removed");
    assert!(foreign.exists() && upper.exists(), "foreign file removed");
}

#[test]
fn write_atomic_creates_0600_without_perm_src() {
    let d = tempfile::tempdir().unwrap();
    let t = d.path().join("f");
    store::write_atomic(&t, b"abc", None).unwrap();
    assert_eq!(std::fs::read(&t).unwrap(), b"abc");
    assert_eq!(std::fs::metadata(&t).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn non_regular_file_refused() {
    let d = tempfile::tempdir().unwrap();
    assert!(OpenFile::open(d.path(), key(), &KdfLimits::default()).is_err());
    assert!(OpenFile::open(Path::new("/dev/null"), key(), &KdfLimits::default()).is_err());
}

/// Nothing next to the vault is ever deleted by a save, whatever `backups`
/// is (0 = default, or the value a broken config falls back to): old copies
/// are reported, not removed. Rotation only overwrites its own slots.
#[test]
fn save_never_deletes_old_copies_and_reports_them() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let legacy = [".kpt.orig", ".kpt.bak", ".kpt.bak.1", ".kpt.bak.2", ".kpt.bak.9"];
    for n in legacy {
        std::fs::write(sib(&p, n), n.as_bytes()).unwrap();
    }
    let mut f = open(&p);
    add(&mut f, "a");
    f.save().unwrap();
    for n in legacy {
        assert_eq!(std::fs::read(sib(&p, n)).unwrap(), n.as_bytes(), "{n} touched by a backups=0 save");
    }
    let note = f.save_note(0);
    assert!(note.contains("old copies left untouched: db.kdbx.kpt.orig +4"), "{note}");
    assert_eq!(f.stale_copies(0).len(), 5);
    // backups = 2: only the rotation slots .kpt.bak/.kpt.bak.1 change.
    let cur = std::fs::read(&p).unwrap();
    add(&mut f, "b");
    f.save_with_backups(2).unwrap();
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), cur);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.1")).unwrap(), b".kpt.bak");
    for n in [".kpt.orig", ".kpt.bak.2", ".kpt.bak.9"] {
        assert_eq!(std::fs::read(sib(&p, n)).unwrap(), n.as_bytes(), "{n} touched outside the rotation");
    }
    assert_eq!(f.stale_copies(2).len(), 3);
}

/// A refused save (conflict) rotates nothing: every generation survives.
#[test]
fn refused_save_rotates_nothing() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    std::fs::write(sib(&p, ".kpt.bak"), b"g0").unwrap();
    std::fs::write(sib(&p, ".kpt.bak.1"), b"g1").unwrap();
    let mut f = open(&p);
    add(&mut f, "mine");
    let mut g = open(&p);
    add(&mut g, "theirs");
    g.save().unwrap();
    assert!(matches!(f.save_with_backups(3), Err(Error::ConflictKept(_))));
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), b"g0");
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.1")).unwrap(), b"g1");
    assert!(!sib(&p, ".kpt.bak.2").exists());
}

/// A rotation rename that fails refuses the save instead of overwriting a
/// generation; the vault and every backup are unchanged.
#[test]
fn rotation_failure_refuses_save_and_loses_nothing() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    std::fs::write(sib(&p, ".kpt.bak"), b"g0").unwrap();
    // A non-empty directory at .kpt.bak.1 makes rename(.kpt.bak -> .kpt.bak.1) fail.
    std::fs::create_dir(sib(&p, ".kpt.bak.1")).unwrap();
    std::fs::write(sib(&p, ".kpt.bak.1").join("x"), b"x").unwrap();
    let vault = std::fs::read(&p).unwrap();
    let mut f = open(&p);
    add(&mut f, "mine");
    assert!(f.save_with_backups(2).is_err());
    assert!(f.dirty, "edits stay in memory");
    assert_eq!(std::fs::read(&p).unwrap(), vault);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), b"g0");
    assert!(sib(&p, ".kpt.bak.1").join("x").exists());
    let tmp: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp.is_empty(), "{tmp:?}");
}

/// The new vault never becomes group/world-writable from a loose source mode.
#[test]
fn loose_source_mode_is_tightened() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    f.save().unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644);
}

/// A save whose final rename keeps failing must not rotate on every retry:
/// three retries with backups=3 leave the older generations intact (D1).
#[test]
fn retried_failed_commit_does_not_wipe_rotation() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let vault = std::fs::read(&p).unwrap();
    std::fs::write(sib(&p, ".kpt.bak"), b"g0").unwrap();
    std::fs::write(sib(&p, ".kpt.bak.1"), b"g1").unwrap();
    let mut f = open(&p);
    add(&mut f, "mine");
    // First save: .kpt.bak = old vault. Restoring the old vault afterwards is
    // the on-disk state a failed final rename leaves; then retry 3 times.
    assert!(f.save_with_backups(3).is_ok());
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), vault);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.1")).unwrap(), b"g0");
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.2")).unwrap(), b"g1");
    std::fs::write(&p, &vault).unwrap();
    for _ in 0..3 {
        let mut g = open(&p);
        add(&mut g, "retry");
        assert!(g.save_with_backups(3).is_ok());
        std::fs::write(&p, &vault).unwrap();
    }
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.1")).unwrap(), b"g0", "older generation wiped");
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.2")).unwrap(), b"g1", "oldest generation wiped");
}

/// A vault temp left by a crash before the rename (the only copy of those
/// edits) is never deleted by a later save, however old; it is reported (B1).
#[test]
fn crash_left_vault_temp_survives_and_is_reported() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let t = d.path().join(".db.kdbx.0123456789ab.tmp");
    std::fs::copy(&p, &t).unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options().write(true).open(&t).unwrap().set_modified(past).unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    f.save().unwrap();
    assert!(t.exists(), "crash-left vault temp deleted");
    assert!(f.save_note(0).contains(".db.kdbx.0123456789ab.tmp"), "{}", f.save_note(0));
}

/// A save killed after rotation but before `.kpt.bak` was written leaves a gap;
/// the retry must fill the gap, not shift again (round-2 finding, backups=3).
#[test]
fn retry_after_interrupted_rotation_keeps_every_generation() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let vault = std::fs::read(&p).unwrap();
    std::fs::write(sib(&p, ".kpt.bak.1"), b"A").unwrap();
    std::fs::write(sib(&p, ".kpt.bak.2"), b"B").unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    f.save_with_backups(3).unwrap();
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak")).unwrap(), vault);
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.1")).unwrap(), b"A");
    assert_eq!(std::fs::read(sib(&p, ".kpt.bak.2")).unwrap(), b"B");
}

/// A symlink at `.kpt.bak` pointing at the vault is not treated as an
/// up-to-date backup: a real copy of the old vault is written (round 2).
#[test]
fn symlinked_backup_slot_is_not_current() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let vault = std::fs::read(&p).unwrap();
    std::os::unix::fs::symlink(&p, sib(&p, ".kpt.bak")).unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    f.save_with_backups(2).unwrap();
    let all: Vec<Vec<u8>> = [".kpt.bak", ".kpt.bak.1"]
        .iter()
        .filter_map(|s| {
            std::fs::symlink_metadata(sib(&p, s))
                .ok()
                .filter(|m| m.is_file())
                .map(|_| std::fs::read(sib(&p, s)).unwrap())
        })
        .collect();
    assert!(all.contains(&vault), "no real copy of the previous vault");
}

/// A crash-left vault temp of a kept copy opened as a vault
/// (`.v.kdbx.kpt-prev-….kdbx.<hex>.tmp`) is never removed by saves of `v.kdbx`
/// (round 3): only `.bk.tmp` backup-staging temps are cleaned.
#[test]
fn kept_copy_vault_temp_survives_main_vault_save() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let t = d.path().join(".db.kdbx.kpt-prev-1766000000-abcdef.kdbx.0123456789ab.tmp");
    std::fs::copy(&p, &t).unwrap();
    std::fs::set_permissions(&t, std::fs::Permissions::from_mode(0o600)).unwrap();
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options().write(true).open(&t).unwrap().set_modified(past).unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    f.save_with_backups(2).unwrap();
    assert!(t.exists(), "kept-copy vault temp deleted");
}

#[test]
fn directory_in_backup_slot_with_empty_next_slot_is_not_moved() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let bak0 = sib(&p, ".kpt.bak");
    std::fs::create_dir(&bak0).unwrap();
    std::fs::write(bak0.join("keep.txt"), b"user").unwrap();
    let mut f = open(&p);
    add(&mut f, "x");
    assert!(f.save_with_backups(3).is_err());
    assert!(bak0.is_dir() && bak0.join("keep.txt").exists(), "directory at .kpt.bak was moved or altered");
    assert!(!sib(&p, ".kpt.bak.1").exists(), "directory relocated into .kpt.bak.1");

    std::fs::remove_dir_all(&bak0).unwrap();
    std::fs::write(&bak0, b"g0").unwrap();
    let bak1 = sib(&p, ".kpt.bak.1");
    std::fs::create_dir(&bak1).unwrap();
    std::fs::write(bak1.join("keep2.txt"), b"user2").unwrap();
    assert!(f.save_with_backups(3).is_err());
    assert!(bak1.is_dir() && bak1.join("keep2.txt").exists(), "directory at .kpt.bak.1 was moved");
    assert!(!sib(&p, ".kpt.bak.2").exists(), "directory relocated into .kpt.bak.2");
    assert_eq!(std::fs::read(&bak0).unwrap(), b"g0");
}

#[test]
fn stale_copies_lists_conflict_files_and_high_bak_indices_and_ignores_non_hex_tmps() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let conflict = sib(&p, ".kpt-conflict-1766000000-abcdef.kdbx");
    let bak10 = sib(&p, ".kpt.bak.10");
    let non_hex_tmp = d.path().join(".db.kdbx.nothexstring.tmp");
    let valid_tmp = d.path().join(".db.kdbx.0123456789ab.tmp");
    for f in [&conflict, &bak10, &non_hex_tmp, &valid_tmp] {
        std::fs::write(f, b"x").unwrap();
    }
    let f = open(&p);
    let names: Vec<String> =
        f.stale_copies(2).iter().map(|x| x.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert!(names.iter().any(|n| n == "db.kdbx.kpt-conflict-1766000000-abcdef.kdbx"), "{names:?}");
    assert!(names.iter().any(|n| n == "db.kdbx.kpt.bak.10"), "{names:?}");
    assert!(names.iter().any(|n| n == ".db.kdbx.0123456789ab.tmp"), "{names:?}");
    assert!(!names.iter().any(|n| n == ".db.kdbx.nothexstring.tmp"), "unrelated .tmp matched: {names:?}");
}

#[test]
fn reload_clears_kept_copy() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let mut f = open(&p);
    f.db.set_cipher(kpt::crypto::OuterCipher::Aes256Cbc);
    f.save().unwrap();
    assert!(f.kept_copy.is_some());
    let mut other = open(&p);
    add(&mut other, "ext");
    other.save().unwrap();
    assert!(f.reload(&KdfLimits::default()).unwrap());
    assert!(f.kept_copy.is_none());
}

#[test]
fn conflict_during_crypto_change_creates_no_orphan_prev_copy() {
    let d = tempfile::tempdir().unwrap();
    let p = mk(d.path(), "db.kdbx");
    let mut a = open(&p);
    let mut b = open(&p);
    add(&mut b, "from-b");
    b.save().unwrap();
    a.db.set_cipher(kpt::crypto::OuterCipher::Aes256Cbc);
    assert!(matches!(a.save(), Err(Error::ConflictKept(_))));
    let prevs: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".kpt-prev-"))
        .collect();
    assert!(prevs.is_empty(), "orphan .kpt-prev created on failed crypto-change save: {prevs:?}");
}

#[cfg(unix)]
#[test]
fn open_rejects_fifo_without_blocking() {
    let d = tempfile::tempdir().unwrap();
    let fifo = d.path().join("v.kdbx");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(OpenFile::open(&fifo, key(), &KdfLimits::default()).is_err());
    });
    assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).expect("OpenFile::open blocked on FIFO"));
}
