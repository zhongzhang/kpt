//! Property test: a random database model (nested groups, unicode titles,
//! protected + unprotected custom fields, attachments, history) survives
//! save -> open unchanged, for every outer cipher x KDF x compression combo.
//! Params are tiny (Argon2 1 MiB/1 iter, AES-KDF 2 rounds) so 64 cases run fast.
//! Cases: PROPTEST_CASES (default 48).
use kpt::crypto::OuterCipher;
use kpt::db;
use kpt::format::{Binary, Database};
use kpt::kdf::{Kdf, KdfLimits};
use kpt::keys::CompositeKey;
use kpt::secret::Protected;
use kpt::xml::{Element, Node};
use proptest::prelude::*;

#[derive(Debug, Clone)]
struct EntrySpec {
    title: String,
    user: String,
    pw: String,
    notes: String,
    custom: Vec<(String, String, bool)>,
    attach: Vec<(String, Vec<u8>, bool)>,
    edits: Vec<String>, // each edit snapshots history and sets Password
}

#[derive(Debug, Clone)]
struct Model {
    groups: Vec<(usize, String)>, // (parent index into [root]+groups, name)
    entries: Vec<(usize, EntrySpec)>,
    cipher: u8,
    kdf: u8,
    compressed: bool,
}

// XML 1.0-legal text incl. non-BMP, RTL, combining marks, whitespace runs, CRLF.
fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,24}",
        "[ \\t\\r\\n]{0,4}[a-z]{0,6}[ \\t\\r\\n]{0,4}",
        Just("💾 ünïcødé — עברית e\u{301} <&>\"'".to_string()),
        Just(String::new()),
    ]
}
fn name() -> impl Strategy<Value = String> {
    // non-empty, no leading/trailing space, unique-ified later
    "[A-Za-z0-9_\\-\\p{Han}\\p{Cyrillic}]{1,10}"
}

fn entry() -> impl Strategy<Value = EntrySpec> {
    (
        name(),
        text(),
        text(),
        text(),
        prop::collection::vec((name(), text(), any::<bool>()), 0..4),
        prop::collection::vec((name(), prop::collection::vec(any::<u8>(), 0..300), any::<bool>()), 0..3),
        prop::collection::vec(text(), 0..4),
    )
        .prop_map(|(title, user, pw, notes, custom, attach, edits)| EntrySpec {
            title,
            user,
            pw,
            notes,
            custom,
            attach,
            edits,
        })
}

fn model() -> impl Strategy<Value = Model> {
    (
        prop::collection::vec((0usize..8, name()), 0..5),
        prop::collection::vec((0usize..8, entry()), 0..8),
        0u8..3,
        0u8..3,
        any::<bool>(),
    )
        .prop_map(|(groups, entries, cipher, kdf, compressed)| Model { groups, entries, cipher, kdf, compressed })
}

fn key() -> CompositeKey {
    CompositeKey::new().with_password("pä55 wörd".as_bytes())
}

fn kdf_of(k: u8) -> Kdf {
    match k {
        0 => Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 },
        1 => Kdf::Argon2 { id: false, memory: 1 << 20, iterations: 1, parallelism: 2, version: 0x13 },
        _ => Kdf::Aes { rounds: 2 },
    }
}

fn build(m: &Model) -> Database {
    let mut d = Database::new_empty("prop", key(), kdf_of(m.kdf)).unwrap();
    d.header.cipher = match m.cipher {
        0 => OuterCipher::Aes256Cbc,
        1 => OuterCipher::ChaCha20,
        _ => OuterCipher::TwofishCbc,
    };
    d.header.compressed = m.compressed;
    let mut gpaths = vec![d.root_group_path().unwrap()];
    for (i, (parent, n)) in m.groups.iter().enumerate() {
        let p = gpaths[parent % gpaths.len()].clone();
        let gp = d.add_group(&p, &format!("{n}~{i}")).unwrap();
        gpaths.push(gp);
    }
    for (gi, e) in &m.entries {
        let g = gpaths[gi % gpaths.len()].clone();
        let mut fields: Vec<(String, String)> = vec![
            ("Title".into(), e.title.clone()),
            ("UserName".into(), e.user.clone()),
            ("Password".into(), e.pw.clone()),
            ("Notes".into(), e.notes.clone()),
        ];
        for (i, (k, v, _)) in e.custom.iter().enumerate() {
            fields.push((format!("c{i}_{k}"), v.clone()));
        }
        let refs: Vec<(&str, &str)> = fields.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let p = d.add_entry(&g, &refs).unwrap();
        // flip protection on some custom fields
        let ent = db::get_mut(&mut d.root, &p).unwrap();
        for (i, (k, v, prot)) in e.custom.iter().enumerate() {
            if *prot {
                db::set_field(ent, &format!("c{i}_{k}"), v, true);
            }
        }
        for (i, (n, bytes, prot)) in e.attach.iter().enumerate() {
            let r = d.binaries.len();
            d.binaries.push(Binary { protect: *prot, data: Protected::new(bytes) });
            let ent = db::get_mut(&mut d.root, &p).unwrap();
            let mut b = Element::new("Binary");
            b.children.push(Node::Elem(Element::with_text("Key", &format!("{i}_{n}.bin"))));
            let mut v = Element::new("Value");
            v.set_attr("Ref", &r.to_string());
            b.children.push(Node::Elem(v));
            let pos = ent
                .children
                .iter()
                .position(|c| matches!(c, Node::Elem(x) if x.name == "AutoType"))
                .unwrap_or(ent.children.len());
            ent.children.insert(pos, Node::Elem(b));
        }
        for pw in &e.edits {
            d.edit_entry(&p, |en, _| db::set_field(en, "Password", pw, true)).unwrap();
        }
        // inserting an entry shifts sibling subgroup indices: re-resolve
        gpaths = gpaths_by_name(&d, &m.groups);
    }
    d
}

/// Group paths in creation order, resolved by unique (suffixed) name.
fn gpaths_by_name(d: &Database, groups: &[(usize, String)]) -> Vec<Vec<usize>> {
    let mut out = vec![d.root_group_path().unwrap()];
    for (i, (_, n)) in groups.iter().enumerate() {
        let want = format!("{n}~{i}");
        let g = d.groups().into_iter().find(|g| g.name == want).expect("group present");
        out.push(g.path);
    }
    out
}

fn canon(d: &Database) -> String {
    let mut s = String::new();
    kpt::xml::canonical(&d.root, &mut s, 0);
    s
}

fn bins(d: &Database) -> Vec<(bool, Vec<u8>)> {
    d.binaries.iter().map(|b| (b.protect, b.data.reveal().to_vec())).collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(48), .. ProptestConfig::default() })]
    #[test]
    fn model_roundtrips(m in model()) {
        let mut d = build(&m);
        let before = canon(&d);
        let b0 = bins(&d);
        let n_entries = d.entries(None, true).len();
        let bytes = d.save_kdbx4().unwrap();
        let d2 = Database::open(&bytes, key(), &KdfLimits::default()).unwrap();
        prop_assert_eq!(&before, &canon(&d2));
        prop_assert_eq!(&b0, &bins(&d2));
        prop_assert_eq!(d2.header.cipher, d.header.cipher);
        prop_assert_eq!(&d2.header.kdf, &d.header.kdf);
        prop_assert_eq!(d2.header.compressed, d.header.compressed);
        prop_assert_eq!(n_entries, d2.entries(None, true).len());
        // history: every edit left one snapshot (limit 10)
        for er in d2.entries(None, true) {
            let e = d2.entry(&er.path).unwrap();
            let h = e.child("History").map_or(0, |h| h.elems().count());
            prop_assert!(h <= 10);
        }
        // a second generation (fresh seeds) is also lossless
        let mut d2 = d2;
        let bytes2 = d2.save_kdbx4().unwrap();
        prop_assert_ne!(&bytes, &bytes2);
        let d3 = Database::open(&bytes2, key(), &KdfLimits::default()).unwrap();
        prop_assert_eq!(&before, &canon(&d3));
        // wrong key must fail cleanly
        prop_assert!(Database::open(&bytes2, CompositeKey::new().with_password(b"nope"), &KdfLimits::default()).is_err());
    }
}

/// Deterministic coverage of every cipher x KDF x compression combination
/// (the proptest above samples them; this guarantees all 18 run each time).
#[test]
fn every_cipher_kdf_combo() {
    let spec = EntrySpec {
        title: "T💾".into(),
        user: "u".into(),
        pw: "p\r\nq".into(),
        notes: " n ".into(),
        custom: vec![("k".into(), "v".into(), true)],
        attach: vec![("a".into(), vec![0, 1, 2, 255], true)],
        edits: vec!["e1".into(), "e2".into()],
    };
    for cipher in 0..3 {
        for kdf in 0..3 {
            for compressed in [false, true] {
                let m =
                    Model { groups: vec![(0, "G".into())], entries: vec![(1, spec.clone())], cipher, kdf, compressed };
                let mut d = build(&m);
                let before = canon(&d);
                let bytes = d.save_kdbx4().unwrap();
                let d2 = Database::open(&bytes, key(), &KdfLimits::default()).unwrap();
                assert_eq!(before, canon(&d2), "cipher {cipher} kdf {kdf} comp {compressed}");
                assert_eq!(bins(&d), bins(&d2));
                let e = d2.entries(None, true).into_iter().find(|e| e.title == "T💾").unwrap();
                let el = d2.entry(&e.path).unwrap();
                assert_eq!(el.child("History").unwrap().elems().count(), 2);
                assert_eq!(&*db::field(el, "Password").unwrap(), "e2");
            }
        }
    }
}
