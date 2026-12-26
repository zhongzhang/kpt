//! Memory-residue gate (review-3 security leg): a scanning allocator counts
//! heap blocks that are FREED while still holding a canary secret. Every
//! realloc goes through alloc + copy + dealloc, so the stale copy a growing
//! Vec/String leaves behind is seen too. One #[test] only (one thread).
#![allow(unsafe_op_in_unsafe_fn)] // test-only allocator shim forwarding to System
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kpt::db;
use kpt::format::Database;
use kpt::kdf::{Kdf, KdfLimits};
use kpt::keys::CompositeKey;

const CANARY: &[u8] = b"CaNaRy-7Qz9Wv3pX";
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);

struct Scan;
unsafe impl GlobalAlloc for Scan {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if ARMED.load(Ordering::Relaxed) {
            let s = std::slice::from_raw_parts(p, l.size());
            if s.windows(CANARY.len()).any(|w| w == CANARY) {
                HITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let new = self.alloc(Layout::from_size_align_unchecked(n, l.align()));
        if !new.is_null() {
            std::ptr::copy_nonoverlapping(p, new, l.size().min(n));
            self.dealloc(p, l);
        }
        new
    }
}
#[global_allocator]
static A: Scan = Scan;

fn armed<T>(f: impl FnOnce() -> T) -> (T, usize) {
    HITS.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let r = f();
    ARMED.store(false, Ordering::SeqCst);
    (r, HITS.load(Ordering::SeqCst))
}

fn key() -> CompositeKey {
    CompositeKey::new().with_password(b"residue")
}

/// A database whose Notes start with the canary followed by ~300 KiB, so every
/// buffer that holds the XML has to grow several times; the Title is the
/// canary too and is marked protected (ProtectTitle).
fn build(compressed: bool) -> Vec<u8> {
    let mut d = Database::new_empty("r", key(), Kdf::Aes { rounds: 1 }).unwrap();
    d.header.compressed = compressed;
    let mp = d.root.child_mut("Meta").unwrap().child_mut("MemoryProtection").unwrap();
    mp.set_child_text("ProtectTitle", "True");
    let notes = format!("{}{}", std::str::from_utf8(CANARY).unwrap(), "x".repeat(300 << 10));
    let title = format!("T {}", std::str::from_utf8(CANARY).unwrap());
    let g = d.root_group_path().unwrap();
    d.add_entry(&g, &[("Title", title.as_str()), ("Notes", notes.as_str())]).unwrap();
    d.save_kdbx4().unwrap()
}

#[test]
fn no_freed_block_holds_plaintext() {
    // positive control: the scanner must see a plain growing Vec's stale copy
    let (_, ctl) = armed(|| {
        let mut v = CANARY.to_vec();
        v.extend_from_slice(&[0u8; 4096]);
        drop(zeroize::Zeroizing::new(v));
    });
    assert!(ctl >= 1, "scanner blind: control saw {ctl}");
    let mut report = Vec::new();
    for compressed in [false, true] {
        let bytes = build(compressed);
        // open: decrypt, (gunzip), XML parse. The DOM itself is kept (not freed).
        let (db, open_hits) = armed(|| Database::open(&bytes, key(), &KdfLimits::default()).unwrap());
        let mut db = db;
        // save: XML writer, payload, (gzip).
        let (_, save_hits) = armed(|| db.save_kdbx4().unwrap());
        // list + search copies of the PROTECTED title.
        let (_, list_hits) = armed(|| {
            let es = db.entries(None, true);
            let _ = kpt::search::rank(&es, "CaNaRy");
            assert!(es.iter().any(|e| e.title.contains("CaNaRy")));
            assert!(db::field_is_protected(db.entry(&es[0].path).unwrap(), "Title"));
        });
        // drop(db): unprotected Notes (300 KiB starting with CANARY) must also be wiped on Database drop.
        let (_, drop_hits) = armed(|| drop(db));
        report.push(format!(
            "compressed={compressed}: open={open_hits} save={save_hits} list={list_hits} drop={drop_hits}"
        ));
        // gzip: flate2/miniz keep their 32 KiB window in an unwiped Box (dependency
        // internals, recorded as won't-fix); the canary sits ~300 KiB before the
        // end of the stream, so it is not in that window here.
        assert_eq!((open_hits, save_hits, list_hits, drop_hits), (0, 0, 0, 0), "{report:?}");
    }
    eprintln!("{report:?}");
}
