//! H1 / Outlier-2 #1: foreign XML injected directly into the decrypted DOM
//! (Meta, Group, Entry, History entry, unknown attributes, CDATA-ish text,
//! whitespace) must survive a kpt save byte-for-byte in canonical form.
//! Set KPT_TORTURE_OUT=<dir> to also write the saved files for a KeePassXC check.
use kpt::format::Database;
use kpt::kdf::KdfLimits;
use kpt::keys::CompositeKey;
use kpt::xml::{Element, Node};

fn d(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn first_mut<'a>(e: &'a mut Element, name: &str) -> Option<&'a mut Element> {
    if e.name == name {
        return Some(e);
    }
    for c in e.children.iter_mut() {
        if let Node::Elem(x) = c {
            if let Some(f) = first_mut(x, name) {
                return Some(f);
            }
        }
    }
    None
}

fn foreign(tag: &str) -> Element {
    let mut e = Element::with_text(tag, "  keep  me <&> ünïcødé 💾  ");
    e.attrs.push(("xmlns:x".into(), "urn:example:plugin".into()));
    e.attrs.push(("Weird".into(), "a\"b'c".into()));
    let mut kid = Element::new("Nested");
    kid.children.push(Node::Elem(Element::with_text("Leaf", "v")));
    e.children.push(Node::Elem(kid));
    e
}

fn canon(db: &Database) -> String {
    let mut s = String::new();
    kpt::xml::canonical(&db.root, &mut s, 0);
    s
}

#[test]
fn foreign_xml_survives_save() {
    for (f, pw) in [
        ("Format400.kdbx", "t"),
        ("NewDatabase.kdbx", "a"),
        ("NewDatabaseBrowser.kdbx", "a"),
        ("RecycleBinWithData.kdbx", "123"),
        ("RecycleBinDisabled.kdbx", "123"),
        ("RecycleBinEmpty.kdbx", "123"),
    ] {
        let key = || CompositeKey::new().with_password(pw.as_bytes());
        let mut db = match Database::open(&d(f), key(), &KdfLimits::default()) {
            Ok(db) if !db.legacy_kdbx3 => db,
            Ok(_) => continue,
            Err(e) => panic!("{f}: {e:?}"),
        };
        first_mut(&mut db.root, "Meta").unwrap().children.push(Node::Elem(foreign("PluginMeta")));
        let g = first_mut(&mut db.root, "Group").unwrap();
        g.children.push(Node::Elem(foreign("PluginGroup")));
        g.attrs.push(("UnknownGroupAttr".into(), "1".into()));
        if let Some(e) = first_mut(&mut db.root, "Entry") {
            e.children.push(Node::Elem(foreign("PluginEntry")));
            if let Some(h) = first_mut(e, "History") {
                if let Some(he) = first_mut(h, "Entry") {
                    he.children.push(Node::Elem(foreign("PluginHistory")));
                }
            }
        }
        let before = canon(&db);
        for tag in ["PluginMeta", "PluginGroup", "UnknownGroupAttr"] {
            assert!(before.contains(tag), "{f}: injection of {tag} failed");
        }
        let bytes = db.save_kdbx4().unwrap();
        let db2 = Database::open(&bytes, key(), &KdfLimits::default()).unwrap();
        let after = canon(&db2);
        assert_eq!(before, after, "{f}: foreign XML changed across save");
        assert_eq!((db.header.major, db.header.minor), (db2.header.major, db2.header.minor), "{f}: version changed");
        assert_eq!(db.binaries.len(), db2.binaries.len(), "{f}: binaries");
        // second save (fresh seeds again) is also lossless
        let mut db2 = db2;
        let bytes2 = db2.save_kdbx4().unwrap();
        let db3 = Database::open(&bytes2, key(), &KdfLimits::default()).unwrap();
        assert_eq!(after, canon(&db3), "{f}: second save");
        if let Ok(dir) = std::env::var("KPT_TORTURE_OUT") {
            std::fs::write(format!("{dir}/{f}"), &bytes2).unwrap();
        }
    }
}
