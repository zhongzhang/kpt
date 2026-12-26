//! Opens KeePassXC's own test databases (copied from keepassxc 2.7.9 tests/data).
use kpt::format::Database;
use kpt::kdf::KdfLimits;
use kpt::keys::CompositeKey;
use kpt::yubikey::MockYubiKey;

fn d(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn lim() -> KdfLimits {
    KdfLimits::default()
}

fn open(name: &str, key: CompositeKey) -> kpt::error::Result<Database> {
    Database::open(&d(name), key, &lim())
}

#[test]
fn yubikey_protected_kdbx4() {
    let secret = hex::decode("1ce30fd78d20dcfa40b50c18779afb0f02288db7").unwrap();
    let k = CompositeKey::new().with_password(b"a").with_responder(Box::new(MockYubiKey::new(&secret, true)));
    let db = open("YubiKeyProtectedPasswords.kdbx", k).expect("open yubikey db");
    assert!(!db.entries(None, true).is_empty());
    // without CR: must fail
    assert!(open("YubiKeyProtectedPasswords.kdbx", CompositeKey::new().with_password(b"a")).is_err());
    // fixed-64 mode: must fail
    let k = CompositeKey::new().with_password(b"a").with_responder(Box::new(MockYubiKey::new(&secret, false)));
    assert!(open("YubiKeyProtectedPasswords.kdbx", k).is_err());
}

#[test]
fn yubikey_roundtrip_reopen() {
    let secret = hex::decode("1ce30fd78d20dcfa40b50c18779afb0f02288db7").unwrap();
    let mk = || CompositeKey::new().with_password(b"a").with_responder(Box::new(MockYubiKey::new(&secret, true)));
    let mut db = open("YubiKeyProtectedPasswords.kdbx", mk()).unwrap();
    let before = {
        let mut s = String::new();
        kpt::xml::canonical(&db.root, &mut s, 0);
        s
    };
    let bytes = db.save_kdbx4().unwrap();
    let db2 = Database::open(&bytes, mk(), &lim()).unwrap();
    let after = {
        let mut s = String::new();
        kpt::xml::canonical(&db2.root, &mut s, 0);
        s
    };
    assert_eq!(before, after);
    assert!(Database::open(&bytes, CompositeKey::new().with_password(b"a"), &lim()).is_err());
}

#[test]
fn password_dbs() {
    for (f, pw) in [
        ("NewDatabase.kdbx", "a"),
        ("Format400.kdbx", "t"),
        ("Format300.kdbx", "a"),
        ("NonAscii.kdbx", "Δöض"),
        ("Compressed.kdbx", ""),
        ("ProtectedStrings.kdbx", "masterpw"),
    ] {
        let r = open(f, CompositeKey::new().with_password(pw.as_bytes()));
        assert!(r.is_ok(), "{f}: {:?}", r.err());
        assert!(open(f, CompositeKey::new().with_password(b"wrong")).is_err(), "{f} wrong pw accepted");
    }
}

#[test]
fn keyfile_dbs() {
    let kf = |n: &str| d(n);
    let cases: Vec<(&str, Option<&str>, &str)> = vec![
        ("KeyFileProtected.kdbx", Some("a"), "KeyFileProtected.key"),
        ("KeyFileProtectedNoPassword.kdbx", None, "KeyFileProtectedNoPassword.key"),
        ("FileKeyXmlV2.kdbx", None, "FileKeyXmlV2.keyx"),
        ("FileKeyXml.kdbx", None, "FileKeyXml.key"),
        ("FileKeyHex.kdbx", None, "FileKeyHex.key"),
        ("FileKeyBinary.kdbx", None, "FileKeyBinary.key"),
        ("FileKeyHashed.kdbx", None, "FileKeyHashed.key"),
    ];
    for (db, pw, key) in cases {
        let mut k = CompositeKey::new();
        if let Some(p) = pw {
            k = k.with_password(p.as_bytes());
        }
        let k = k.with_keyfile_bytes(&kf(key)).unwrap();
        let r = open(db, k);
        assert!(r.is_ok(), "{db}: {:?}", r.err());
    }
    for bad in ["FileKeyXmlBrokenBase64.key", "FileKeyXmlV2BrokenHex.keyx", "FileKeyXmlV2HashFail.keyx"] {
        assert!(CompositeKey::new().with_keyfile_bytes(&kf(bad)).is_err(), "{bad} accepted");
    }
}

#[test]
fn broken_header_hash_rejected() {
    assert!(open("BrokenHeaderHash.kdbx", CompositeKey::new().with_password(b"")).is_err());
}

#[test]
fn kdbx4_roundtrip_all() {
    {
        let (f, pw) = ("Format400.kdbx", "t");
        let mut db = open(f, CompositeKey::new().with_password(pw.as_bytes())).unwrap();
        let mut a = String::new();
        kpt::xml::canonical(&db.root, &mut a, 0);
        let bytes = db.save_kdbx4().unwrap();
        let db2 = Database::open(&bytes, CompositeKey::new().with_password(pw.as_bytes()), &lim()).unwrap();
        let mut b = String::new();
        kpt::xml::canonical(&db2.root, &mut b, 0);
        assert_eq!(a, b, "{f}");
        assert_eq!(db.binaries.len(), db2.binaries.len());
    }
}
