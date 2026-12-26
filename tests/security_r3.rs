//! Review-3 security leg: regression PoCs and cheap no-panic fuzz targets
//! (stable-toolchain substitutes for the cargo-fuzz targets F3/F7/F8 designed
//! in review-2). Iterations: KPT_FUZZ_ITERS (default 3000).
use kpt::crypto::InnerStream;
use kpt::db::{self, parse_time};
use kpt::format::Database;
use kpt::kdf::{Kdf, KdfLimits};
use kpt::keys::CompositeKey;
use kpt::xml::{self, Element};
use proptest::prelude::*;

fn key() -> CompositeKey {
    CompositeKey::new().with_password(b"r3")
}

fn sample_db() -> Database {
    let mut d = Database::new_empty("r3", key(), Kdf::Aes { rounds: 1 }).unwrap();
    let g = d.root_group_path().unwrap();
    let sub = d.add_group(&g, "Sub").unwrap();
    d.add_entry(&sub, &[("Title", "B"), ("Notes", "n\r\nline")]).unwrap();
    let p = d
        .add_entry(
            &g,
            &[
                ("Title", "A"),
                ("UserName", "u"),
                ("Password", "pw"),
                ("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=30"),
            ],
        )
        .unwrap();
    d.edit_entry(&p, |e, _| db::set_field(e, "Password", "pw2", true)).unwrap();
    d
}

fn root_uuid(d: &Database) -> String {
    db::get(&d.root, &d.root_group_path().unwrap()).unwrap().child_text("UUID").unwrap()
}

/// (d) A crafted Meta/RecycleBinUUID naming the ROOT group made every entry
/// "already in the bin": `kpt ls`/search showed nothing and every `kpt rm`
/// deleted permanently. Now such a value is ignored and a real bin is created.
#[test]
fn recycle_bin_uuid_equal_to_root_is_ignored() {
    let mut d = sample_db();
    let ru = root_uuid(&d);
    let m = d.root.child_mut("Meta").unwrap();
    m.set_child_text("RecycleBinEnabled", "True");
    m.set_child_text("RecycleBinUUID", &ru);
    let es = d.entries(None, false);
    assert_eq!(es.len(), 2, "entries hidden by a root 'recycle bin'");
    let p = d.resolve_entry("A").unwrap();
    assert!(!d.would_delete_permanently(&p));
    assert!(!d.delete_entry(&p).unwrap(), "delete was permanent");
    let bin = d.recycle_bin_uuid().unwrap();
    assert_ne!(bin, ru);
    // the entry is in the new bin, not gone
    assert!(d.entries(None, true).iter().any(|e| e.title == "A"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]
    /// F8: any 8-byte KDBX4 time (and any string) parses or returns None, never panics.
    #[test]
    fn parse_time_never_panics(v in any::<i64>(), s in ".{0,40}") {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(v.to_le_bytes());
        let _ = parse_time(&b);
        let _ = parse_time(&s);
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn iters() -> usize {
    std::env::var("KPT_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000)
}

const TOKENS: [&[u8]; 14] = [
    b"<Group>",
    b"</Group>",
    b"<Entry>",
    b"</Entry>",
    b"<History>",
    b"</History>",
    b"<ExpiryTime>AAAAAAAAAIA=</ExpiryTime>",
    b"<Expires>True</Expires>",
    b"<RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID>",
    b"<HistoryMaxItems>-1</HistoryMaxItems>",
    b"<Binary><Key>a</Key><Value Ref=\"99\"/></Binary>",
    b"&#27;",
    b"&#x9B;",
    b"<UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID>",
];

fn mutate(r: &mut Rng, src: &[u8]) -> Vec<u8> {
    // Mostly structure-preserving edits at tag boundaries, so a useful share
    // of mutants is still well-formed XML and reaches the DOM consumers.
    let tags: Vec<usize> = src.iter().enumerate().filter(|(_, &b)| b == b'<').map(|(i, _)| i).collect();
    let mut d = src.to_vec();
    for _ in 0..1 + r.below(3) {
        let tags_now: Vec<usize> = d.iter().enumerate().filter(|(_, &b)| b == b'<').map(|(i, _)| i).collect();
        if tags_now.len() < 2 {
            break;
        }
        let i = tags_now[r.below(tags_now.len())];
        match r.below(6) {
            0 | 1 => {
                let t = TOKENS[r.below(TOKENS.len())];
                d.splice(i..i, t.iter().copied());
            }
            2 | 3 => {
                // duplicate a tag-aligned span of the ORIGINAL (moves/repeats subtrees)
                let a = r.below(tags.len());
                let b = (a + 1 + r.below(24)).min(tags.len() - 1);
                let c = src[tags[a]..tags[b]].to_vec();
                d.splice(i..i, c);
            }
            4 => {
                // drop a tag-aligned span
                let k = tags_now.iter().position(|&t| t == i).unwrap_or(0);
                let e = tags_now[(k + 1 + r.below(4)).min(tags_now.len() - 1)];
                d.drain(i..e);
            }
            _ => {
                // flip a byte inside text content (between '>' and '<')
                let j = r.below(d.len());
                if d[j] != b'<' && d[j] != b'>' && d[j] != b'&' {
                    let pal = b"aZ09 =+/\x1b";
                    d[j] = pal[r.below(pal.len())];
                }
            }
        }
    }
    d
}

/// Byte-level mutator for short non-XML strings (TOTP URIs).
fn mutate_bytes(r: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut d = src.to_vec();
    for _ in 0..1 + r.below(4) {
        if d.is_empty() {
            break;
        }
        let i = r.below(d.len());
        match r.below(4) {
            0 => d[i] = r.next() as u8,
            1 => d.insert(i, b"%&=?;0F9"[r.below(8)]),
            2 => {
                let n = r.below(8).min(d.len() - i);
                d.drain(i..i + n);
            }
            _ => {
                let c = d[i..].to_vec();
                d.extend_from_slice(&c[..c.len().min(16)]);
            }
        }
    }
    d
}

/// Exercises every DOM consumer the CLI/TUI runs on an opened file.
fn consume(mut d: Database, deep: bool) {
    let _ = d.groups();
    let es = d.entries(None, true);
    let _ = kpt::search::rank(&es, "a");
    for e in &es {
        let _ = d.resolve_entry(&e.uuid);
        if let Some(el) = d.entry(&e.path) {
            for n in db::field_names(el) {
                let _ = db::field(el, &n);
            }
            let _ = d.attachments(el);
            if let Some(t) = kpt::totp::Totp::from_entry(el) {
                let _ = t.code_at(1_700_000_000);
            }
        }
    }
    if let Some(e) = es.first() {
        let _ = d.edit_entry(&e.path, |el, _| db::set_field(el, "Title", "x", false));
        let _ = d.restore_history(&e.path, 0);
    }
    if let Some(e) = d.entries(None, true).last() {
        let _ = d.delete_entry(&e.path);
    }
    d.compact_binaries();
    if deep {
        if let Ok((b, t)) = d.save_kdbx4_verified() {
            d.verify_bytes(&b, &t).expect("a file kpt just wrote must verify");
            Database::open(&b, key(), &KdfLimits::default()).expect("a file kpt just wrote must reopen");
        }
    }
}

/// F3 (post-auth DOM): mutated inner XML -> parse -> all DOM consumers -> save
/// -> reopen. This is the code a key holder's crafted file reaches.
#[test]
fn fuzz_dom_consumers() {
    let d = sample_db();
    let mut st = InnerStream::new(3, &[0u8; 64]).unwrap();
    let seed = xml::write(&d.root, &mut st).unwrap().to_vec();
    consume(d, true);
    let mut r = Rng(0x5eed_0003);
    let mut parsed = 0;
    for i in 0..iters() {
        let m = mutate(&mut r, &seed);
        let mut st = InnerStream::new(3, &[0u8; 64]).unwrap();
        if let Ok(root) = xml::parse(&m, &mut st) {
            parsed += 1;
            let mut db = Database::new_empty("f", key(), Kdf::Aes { rounds: 1 }).unwrap();
            db.root = root;
            consume(db, i % 8 == 0);
        }
    }
    assert!(parsed * 10 >= iters(), "mutator too destructive: {parsed} parsed");
    eprintln!("fuzz_dom_consumers: {parsed}/{} mutants reached the DOM consumers", iters());
}

/// F7: arbitrary `otp` strings (otpauth URI / KeeOtp query) never panic.
#[test]
fn fuzz_totp_uri() {
    let seeds: [&[u8]; 3] = [
        b"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=30&algorithm=SHA256",
        b"key=JBSWY3DPEHPK3PXP&size=10&step=1&otpHashMode=Sha512",
        b"otpauth://totp/x?secret=%4A%42SWY3DPEHPK3PXP&encoder=steam",
    ];
    let mut r = Rng(77);
    for _ in 0..iters() * 3 {
        let pick = r.below(seeds.len());
        let m = mutate_bytes(&mut r, seeds[pick]);
        let mut e = Element::new("Entry");
        db::set_field(&mut e, "otp", &String::from_utf8_lossy(&m), true);
        if let Some(t) = kpt::totp::Totp::from_entry(&e) {
            let _ = t.code_at(r.next());
        }
    }
}
