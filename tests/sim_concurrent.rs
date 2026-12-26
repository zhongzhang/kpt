//! Concurrent-writer stress: two kpt processes add entries to the same vault
//! in a loop. Zero lost writes: every exit-0 add is in the final vault; every
//! exit-3 conflict left a conflict file holding that edit (parent-directory
//! `flock` serializes concurrent kpt commits without extra lockfiles).
//!   cargo test --test sim_concurrent -- --ignored --nocapture
//! Env: KPT_SIM_ITERS (total adds, default 1000), KPT_SIM_BACKUPS (default 1), KPT_SIM_DIR.
#![cfg(debug_assertions)]
#[path = "sim/common.rs"]
mod common;
use common::*;
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
#[ignore]
fn two_writers_no_lost_writes() {
    let total: usize = std::env::var("KPT_SIM_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
    let workers = 2;
    let backups: usize = std::env::var("KPT_SIM_BACKUPS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let s = Arc::new(Sim::new(false, backups, &["A"]));
    let t0 = std::time::Instant::now();
    let hs: Vec<_> = (0..workers)
        .map(|w| {
            let s = s.clone();
            std::thread::spawn(move || {
                let mut res = vec![];
                for i in 0..total / workers {
                    let t = format!("w{w}-{i}");
                    let o = s.add(&t, &[]);
                    res.push((t, code(&o), err(&o)));
                }
                res
            })
        })
        .collect();
    let res: Vec<(String, i32, String)> = hs.into_iter().flat_map(|h| h.join().unwrap()).collect();
    let elapsed = t0.elapsed();
    let mut by_code: BTreeMap<i32, usize> = BTreeMap::new();
    for (_, c, _) in &res {
        *by_code.entry(*c).or_default() += 1;
    }
    let fin = s.read(&s.db).unwrap();
    // conflict files: titles in each
    let conflicts: Vec<_> = s.copies().into_iter().filter(|p| p.to_string_lossy().contains("kpt-conflict-")).collect();
    let mut in_conflicts = std::collections::BTreeSet::new();
    for c in &conflicts {
        in_conflicts.extend(s.titles_kpt(c).unwrap());
    }
    let lost: Vec<_> = res.iter().filter(|(t, c, _)| *c == 0 && !fin.contains(t)).map(|(t, _, _)| t.clone()).collect();
    let conflict_missing: Vec<_> =
        res.iter().filter(|(t, c, _)| *c == 3 && !in_conflicts.contains(t)).map(|(t, _, _)| t.clone()).collect();
    let other: Vec<_> = res
        .iter()
        .filter(|(_, c, _)| *c != 0 && *c != 3)
        .map(|(t, c, e)| format!("{t} exit {c}: {}", e.trim()))
        .collect();
    eprintln!(
        "concurrent (backups={backups}): {} adds by {workers} writers in {elapsed:?}; exit codes {by_code:?}; final vault {} entries; {} conflict files; LOST (exit 0 but missing) = {}; conflict edits missing = {}; other errors = {}",
        res.len(),
        fin.len(),
        conflicts.len(),
        lost.len(),
        conflict_missing.len(),
        other.len()
    );
    for l in lost.iter().take(10) {
        eprintln!("  lost: {l}");
    }
    for l in other.iter().take(10) {
        eprintln!("  other: {l}");
    }
    assert!(lost.is_empty() && conflict_missing.is_empty(), "lost {lost:?} conflict_missing {conflict_missing:?}");
}
