#![allow(unsafe_op_in_unsafe_fn)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kpt::ssss::{
    combine_shares, decode_text_secret, parse_text_secret, split_secret, CombineOpts, SplitOpts,
};

const CANARY: &[u8] = b"SsSsCaNaRy-9Xk4Vm2pQ";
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

#[test]
fn no_freed_block_holds_ssss_secret_canary() {
    let (_, ctl) = armed(|| {
        let mut v = CANARY.to_vec();
        v.extend_from_slice(&[0u8; 4096]);
        drop(zeroize::Zeroizing::new(v));
    });
    assert!(ctl >= 1, "scanner blind: control saw {ctl}");

    let canary_str = std::str::from_utf8(CANARY).unwrap();

    for (bits, diffusion) in [(1024, true), (256, false)] {
        let (_, hits) = armed(|| {
            let (sec, _) = parse_text_secret(canary_str, bits).unwrap();
            let shares = split_secret(sec.expose(), &SplitOpts {
                threshold: 3,
                shares: 5,
                security_bits: bits,
                token: Some("canary".into()),
                diffusion,
            })
            .unwrap();
            drop(sec);

            let (rec, _) = combine_shares(&shares[1..4], &CombineOpts { threshold: 3, diffusion }).unwrap();
            let text = decode_text_secret(rec.expose()).unwrap();
            assert_eq!(text.as_str(), canary_str);
            drop(text);
            drop(rec);
            drop(shares);
        });
        assert_eq!(hits, 0, "leaked secret canary on freed heap block (bits={bits}, diffusion={diffusion})");
    }
}
