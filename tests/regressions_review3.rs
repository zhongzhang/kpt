//! Review-3 regressions: each test asserts the fixed behaviour.
use kpt::db;
use kpt::format::Database;
use kpt::kdf::Kdf;
use kpt::keys::CompositeKey;

fn fast() -> Kdf {
    Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 }
}
fn newdb() -> Database {
    Database::new_empty("t", CompositeKey::new().with_password(b"pw"), fast()).unwrap()
}

/// Review-2 m9: restoring an old version must not move the entry's
/// LocationChanged back in time (it says where the entry lives, not what it holds;
/// KeePassXC merge uses it to decide moves).
#[test]
fn m9_history_restore_keeps_location_changed() {
    let mut d = newdb();
    let root = d.root_group_path().unwrap();
    let p = d.add_entry(&root, &[("Title", "x"), ("Password", "old")]).unwrap();
    d.edit_entry(&p, |e, _| db::set_field(e, "Password", "new", true)).unwrap();
    let marker = db::b64(&123_456_789_i64.to_le_bytes());
    db::get_mut(&mut d.root, &p).unwrap().child_mut("Times").unwrap().set_child_text("LocationChanged", &marker);
    assert!(d.restore_history(&p, 0).unwrap());
    let e = d.entry(&p).unwrap();
    assert_eq!(db::field(e, "Password").unwrap().as_str(), "old");
    assert_eq!(e.child("Times").and_then(|t| t.child_text("LocationChanged")).as_deref(), Some(marker.as_str()));
}
