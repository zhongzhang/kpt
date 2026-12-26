//! Regression tests for audit round 1 findings (A-1, A-2, A-9 via KDBX3 n/a,
//! C2, C3, C4, C10, A-6, A-8). Each was a PoC that succeeded on 5551a44.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use kpt::db;
use kpt::error::Result;
use kpt::format::Database;
use kpt::kdf::{Kdf, KdfLimits};
use kpt::keys::{ChallengeResponder, CompositeKey};
use kpt::secret::SecretBytes;
use kpt::store::OpenFile;
use kpt::xml::{Element, Node};
use kpt::yubikey::MockYubiKey;

const SECRET: &str = "1ce30fd78d20dcfa40b50c18779afb0f02288db7";
fn sec() -> Vec<u8> {
    hex::decode(SECRET).unwrap()
}
fn fast() -> Kdf {
    Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 }
}
fn scratch(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join("kpt-r1-regress").join(n);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn key_a() -> CompositeKey {
    CompositeKey::new().with_password(b"pw").with_responder(Box::new(MockYubiKey::new(&sec(), true)))
}
fn mkdb(p: &Path) {
    kpt::store::create_new(p, "t", key_a(), fast()).unwrap();
}
fn opens(p: &Path, k: CompositeKey) -> bool {
    OpenFile::open(p, k, &KdfLimits::default()).is_ok()
}

fn find_value<'a>(e: &'a mut Element, key: &str) -> Option<&'a mut Element> {
    for n in e.children.iter_mut() {
        if let Node::Elem(s) = n {
            if s.name == "String" && s.child_text("Key").as_deref() == Some(key) {
                return s.child_mut("Value");
            }
        }
    }
    None
}
fn field_of(d: &Database, title: &str, k: &str) -> String {
    for er in d.entries(None, true) {
        let e = d.entry(&er.path).unwrap();
        if db::plain_field(e, "Title") == title {
            return db::field(e, k).map(|z| z.to_string()).unwrap_or_default();
        }
    }
    "<none>".into()
}

#[test]
fn a1_control_chars_never_written() {
    let mut d = Database::new_empty("c", CompositeKey::new().with_password(b"x"), fast()).unwrap();
    let g = d.root_group_path().unwrap();
    d.add_entry(
        &g,
        &[("Title", "C"), ("Password", "pw"), ("Notes", "p1\u{0c}p2 \u{1b}[0m\u{1}end"), ("UserName", "  sp  ")],
    )
    .unwrap();
    let bytes = d.save_kdbx4().unwrap();
    let d2 = Database::open(&bytes, CompositeKey::new().with_password(b"x"), &KdfLimits::default()).unwrap();
    assert_eq!(field_of(&d2, "C", "Notes"), "p1p2 [0mend");
    assert_eq!(field_of(&d2, "C", "UserName"), "  sp  ");
    std::fs::write(std::env::temp_dir().join("kpt-r1-ctrl.kdbx"), &bytes).unwrap();
}

#[test]
fn a12_crlf_preserved() {
    let mut d = Database::new_empty("c", CompositeKey::new().with_password(b"x"), fast()).unwrap();
    let g = d.root_group_path().unwrap();
    d.add_entry(&g, &[("Title", "D"), ("Password", "pw"), ("Notes", "a\r\nb")]).unwrap();
    let bytes = d.save_kdbx4().unwrap();
    let d2 = Database::open(&bytes, CompositeKey::new().with_password(b"x"), &KdfLimits::default()).unwrap();
    assert_eq!(field_of(&d2, "D", "Notes"), "a\r\nb");
    std::fs::write(std::env::temp_dir().join("kpt-r1-crlf.kdbx"), &bytes).unwrap();
}

#[test]
fn a2_protected_one_is_decrypted_like_keepassxc() {
    let k = || CompositeKey::new().with_password(b"x");
    let mut d = Database::new_empty("p", k(), fast()).unwrap();
    let g = d.root_group_path().unwrap();
    let pa = d.add_entry(&g, &[("Title", "A"), ("Password", "alpha-secret")]).unwrap();
    d.add_entry(&g, &[("Title", "B"), ("Password", "bravo-secret")]).unwrap();
    find_value(db::get_mut(&mut d.root, &pa).unwrap(), "Password").unwrap().set_attr("Protected", "1");
    let bytes = d.save_kdbx4().unwrap();
    let d2 = Database::open(&bytes, k(), &KdfLimits::default()).unwrap();
    assert_eq!(field_of(&d2, "A", "Password"), "alpha-secret");
    assert_eq!(field_of(&d2, "B", "Password"), "bravo-secret");
}

#[test]
fn a2_protected_on_unknown_element_refused() {
    let k = || CompositeKey::new().with_password(b"x");
    let mut d = Database::new_empty("p", k(), fast()).unwrap();
    let g = d.root_group_path().unwrap();
    let pa = d.add_entry(&g, &[("Title", "A"), ("Password", "alpha")]).unwrap();
    {
        let e = db::get_mut(&mut d.root, &pa).unwrap();
        let mut x = Element::with_text("FutureThing", "c2VjcmV0");
        x.set_attr("Protected", "True");
        e.children.push(Node::Elem(x));
    }
    let bytes = d.save_kdbx4().unwrap();
    let r = Database::open(&bytes, k(), &KdfLimits::default());
    assert!(r.is_err(), "file with Protected on a non-decrypted element must be refused");
}

struct Stale {
    inner: MockYubiKey,
    first: Mutex<Option<Vec<u8>>>,
}
impl ChallengeResponder for Stale {
    fn respond(&self, c: &[u8]) -> Result<SecretBytes> {
        let mut g = self.first.lock().unwrap();
        let r = self.inner.respond(g.get_or_insert_with(|| c.to_vec()))?;
        Ok(r)
    }
    fn describe(&self) -> String {
        "stale".into()
    }
}

#[test]
fn c2_stale_response_refused_and_file_untouched() {
    let d = scratch("c2");
    let p = d.join("db.kdbx");
    mkdb(&p);
    let before = std::fs::read(&p).unwrap();
    let k = CompositeKey::new()
        .with_password(b"pw")
        .with_responder(Box::new(Stale { inner: MockYubiKey::new(&sec(), true), first: Mutex::new(None) }));
    let mut f = OpenFile::open(&p, k, &KdfLimits::default()).unwrap();
    f.dirty = true;
    assert!(f.save().is_err());
    assert_eq!(std::fs::read(&p).unwrap(), before);
    assert!(opens(&p, key_a()));
}

#[test]
fn c3_other_key_at_save_refused() {
    let d = scratch("c3");
    let p = d.join("db.kdbx");
    mkdb(&p);
    let before = std::fs::read(&p).unwrap();
    let mut f = OpenFile::open(&p, key_a(), &KdfLimits::default()).unwrap();
    // simulate key B answering at save time (CompositeKey keeps the unlock challenge)
    f.db.key.responder = Some(Box::new(MockYubiKey::new(&[0x42u8; 20], true)));
    f.dirty = true;
    assert!(f.save().is_err());
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

struct WriterDuringTouch {
    inner: MockYubiKey,
    path: PathBuf,
    payload: Vec<u8>,
    calls: AtomicUsize,
}
impl ChallengeResponder for WriterDuringTouch {
    fn respond(&self, c: &[u8]) -> Result<SecretBytes> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
            std::fs::write(&self.path, &self.payload).unwrap();
        }
        self.inner.respond(c)
    }
    fn describe(&self) -> String {
        "writer".into()
    }
}

#[test]
fn c4_concurrent_write_during_touch_detected_and_edits_kept() {
    let d = scratch("c4");
    let p = d.join("db.kdbx");
    mkdb(&p);
    let other = OpenFile::open(&p, key_a(), &KdfLimits::default()).unwrap().db.save_kdbx4().unwrap();
    let k = CompositeKey::new().with_password(b"pw").with_responder(Box::new(WriterDuringTouch {
        inner: MockYubiKey::new(&sec(), true),
        path: p.clone(),
        payload: other.clone(),
        calls: AtomicUsize::new(0),
    }));
    let mut f = OpenFile::open(&p, k, &KdfLimits::default()).unwrap();
    f.dirty = true;
    let r = f.save();
    assert!(r.is_err(), "conflict must be detected");
    assert_eq!(std::fs::read(&p).unwrap(), other, "other program's save must survive");
    let side: Vec<_> = std::fs::read_dir(&d)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".kpt-conflict-"))
        .collect();
    assert_eq!(side.len(), 1, "our version must be kept next to the file");
    assert!(opens(&side[0].path(), key_a()));
}

struct Timeout;
impl ChallengeResponder for Timeout {
    fn respond(&self, _c: &[u8]) -> Result<SecretBytes> {
        Err(kpt::error::Error::Hardware("timeout".into()))
    }
    fn describe(&self) -> String {
        "t".into()
    }
}

#[test]
fn c10_failed_save_leaves_state_unchanged() {
    let d = scratch("c10");
    let p = d.join("db.kdbx");
    mkdb(&p);
    let mut f = OpenFile::open(&p, key_a(), &KdfLimits::default()).unwrap();
    let s0 = f.db.header.kdf_dict.get_bytes("S").unwrap().to_vec();
    f.db.key.responder = Some(Box::new(Timeout));
    f.dirty = true;
    assert!(f.save().is_err());
    assert_eq!(f.db.header.kdf_dict.get_bytes("S").unwrap(), &s0[..]);
}

#[test]
fn a6_kdf_cost_bounded() {
    let l = KdfLimits::default();
    assert!(Kdf::Argon2 { id: true, memory: 64 << 20, iterations: 1 << 20, parallelism: 1, version: 0x13 }
        .check_limits(&l)
        .is_err());
    assert!(Kdf::Aes { rounds: 1 << 34 }.check_limits(&l).is_err());
    // KeePassXC-typical settings pass
    assert!(Kdf::Argon2 { id: true, memory: 1 << 30, iterations: 10, parallelism: 8, version: 0x13 }
        .check_limits(&l)
        .is_ok());
    assert!(Kdf::Aes { rounds: 60_000_000 }.check_limits(&l).is_ok());
}

#[test]
fn passive_save_roundtrip_still_works() {
    let d = scratch("ok");
    let p = d.join("db.kdbx");
    mkdb(&p);
    for _ in 0..3 {
        let mut f = OpenFile::open(&p, key_a(), &KdfLimits::default()).unwrap();
        f.dirty = true;
        f.save().unwrap();
    }
    assert!(opens(&p, key_a()));
}

/// R2B-2: a responder that answers the PREVIOUS challenge (touch slot: no
/// reconfirm) must not get a second chance after the first refusal.
struct PrevAnswer {
    inner: MockYubiKey,
    prev: Mutex<Option<Vec<u8>>>,
}
impl ChallengeResponder for PrevAnswer {
    fn respond(&self, c: &[u8]) -> Result<SecretBytes> {
        let mut g = self.prev.lock().unwrap();
        let use_c = g.clone().unwrap_or_else(|| c.to_vec());
        *g = Some(c.to_vec());
        self.inner.respond(&use_c)
    }
    fn describe(&self) -> String {
        "prev".into()
    }
}

#[test]
fn r2b2_stale_guard_is_sticky_on_touch_slots() {
    let d = scratch("r2b2");
    let p = d.join("db.kdbx");
    mkdb(&p);
    // unlock with the real responder semantics (first answer correct)
    let k = CompositeKey::new()
        .with_password(b"pw")
        .with_responder(Box::new(PrevAnswer { inner: MockYubiKey::new(&sec(), true), prev: Mutex::new(None) }));
    let mut f = OpenFile::open(&p, k, &KdfLimits::default()).unwrap();
    for _ in 0..5 {
        f.dirty = true;
        let _ = f.save();
        assert!(opens(&p, key_a()), "target must stay openable with the real key");
    }
}

#[test]
fn r2a1_submib_argon_cost_refused() {
    let l = KdfLimits::default();
    assert!(Kdf::Argon2 { id: true, memory: 1023 << 10, iterations: 1 << 20, parallelism: 1, version: 0x13 }
        .check_limits(&l)
        .is_err());
    assert!(Kdf::Aes { rounds: 1 << 31 }.check_limits(&l).is_err());
}

#[test]
fn r2a2_tmp_cleanup_spares_foreign_files() {
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("r2a2");
    let p = d.join("x");
    mkdb(&p);
    let foreign = [".xyz.cafe0000beef.tmp", ".x-report.0123456789ab.tmp", ".x.0123456789ab.tmp.keep"];
    for f in foreign {
        std::fs::write(d.join(f), b"user").unwrap();
        std::fs::set_permissions(d.join(f), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for f in foreign {
        std::fs::File::options().write(true).open(d.join(f)).unwrap().set_modified(old).unwrap();
    }
    let mut f = OpenFile::open(&p, key_a(), &KdfLimits::default()).unwrap();
    f.dirty = true;
    f.save().unwrap();
    for x in foreign {
        assert!(d.join(x).exists(), "{x} must not be deleted");
    }
}

#[test]
fn r2a5_control_char_group_name_still_saves() {
    let d = scratch("r2a5");
    let p = d.join("db.kdbx");
    mkdb(&p);
    let mut f = OpenFile::open(&p, key_a(), &KdfLimits::default()).unwrap();
    let g = f.db.root_group_path().unwrap();
    f.db.add_group(&g, "bad\u{1b}name").unwrap();
    f.dirty = true;
    f.save().expect("save must succeed (control chars stripped as KeePassXC does)");
    assert!(opens(&p, key_a()));
}

#[test]
fn r2a3_protected_value_outside_entry_refused() {
    let k = || CompositeKey::new().with_password(b"x");
    let mut d = Database::new_empty("p", k(), fast()).unwrap();
    let g = d.root_group_path().unwrap();
    d.add_entry(&g, &[("Title", "A"), ("Password", "alpha")]).unwrap();
    let mut s = Element::new("String");
    s.children.push(Node::Elem(Element::with_text("Key", "k")));
    let mut v = Element::with_text("Value", "c2VjcmV0");
    v.set_attr("Protected", "True");
    s.children.push(Node::Elem(v));
    d.root.child_mut("Root").unwrap().children.push(Node::Elem(s));
    let bytes = d.save_kdbx4().unwrap();
    assert!(Database::open(&bytes, k(), &KdfLimits::default()).is_err());
}
