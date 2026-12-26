//! Crash consistency + self-consistent model bug, by subprocess fault
//! injection. Debug builds only (KPT_FAULT is compiled out of release).
//!   cargo test --test sim_crash -- --nocapture
//!   cargo test --test sim_crash -- --ignored --nocapture   # random-kill loop
//! Env: KPT_SIM_DIR (sandbox root), KPT_SIM_N (kill-loop saves, default 300),
//! KPT_SIM_SEED (replay).
#![cfg(debug_assertions)]
#[path = "sim/common.rs"]
mod common;
use common::*;
use std::time::{Duration, Instant};

const STEPS: [&str; 5] =
    ["after-backup-stage", "after-tmp-fsync", "after-rotate", "after-backup-commit", "after-rename"];

fn cipher_of(s: &Sim) -> String {
    let o = s.run(&["info", s.db_s()], &[]);
    let t = out(&o);
    ["Twofish", "ChaCha20", "AES"].iter().find(|c| t.contains(*c)).unwrap_or(&"?").to_string()
}

/// SIGKILL at every save step, for add and for a crypto change, with and
/// without backups, with and without the YubiKey factor. After each kill:
/// the invariant, then a normal save must still work (no wedged state).
#[test]
fn kill_at_every_save_step() {
    let mut rows = vec![];
    let mut fails = vec![];
    for yk in [false, true] {
        for backups in [0usize, 1, 2] {
            for op in ["add", "resave-cipher"] {
                for step in STEPS {
                    let s = Sim::new(yk, backups, &["A", "B"]);
                    // pre-existing copies + sync artifacts kpt must not touch
                    std::fs::write(s.sib(".kpt.orig"), b"old kpt copy").unwrap();
                    std::fs::copy(&s.db, s.dir.join("v (conflicted copy).kdbx")).unwrap();
                    if backups > 0 {
                        // one normal save so a .kpt.bak exists and rotation has work
                        assert_eq!(code(&s.add("C", &[])), 0);
                    }
                    let old = s.read(&s.db).unwrap();
                    let protect = Snap::of(&[s.sib(".kpt.orig"), s.dir.join("v (conflicted copy).kdbx")]);
                    let old_cipher = cipher_of(&s);
                    let mut new = old.clone();
                    let o = if op == "add" {
                        new.insert("X".into());
                        s.run(&["add", s.db_s(), "X"], &[("KPT_FAULT", step)])
                    } else {
                        s.run(&["resave", s.db_s(), "--cipher", "twofish"], &[("KPT_FAULT", step)])
                    };
                    let killed = code(&o) == 1009;
                    let hist = vec![titles(&["A", "B"]), old.clone()];
                    let r = s.check(&old, &new, &hist).and_then(|is_new| {
                        protect.assert_same("protected")?;
                        let c = cipher_of(&s);
                        let landed = if op == "add" { is_new } else { c == "Twofish" };
                        if op != "add" && c != old_cipher && c != "Twofish" {
                            return Err(format!("cipher {c}"));
                        }
                        // the design: only a kill after the vault rename lands the save
                        let want = !killed || step == "after-rename";
                        if landed != want {
                            return Err(format!("landed={landed} want={want}"));
                        }
                        let prev = s.copies().iter().filter(|p| p.to_string_lossy().contains("kpt-prev-")).count();
                        if op != "add" && landed && prev != 1 {
                            return Err(format!("crypto change landed but {prev} .kpt-prev copies"));
                        }
                        let tmps = s.tmps();
                        // recovery: next normal save works and passes the invariant
                        let cur = s.read(&s.db)?;
                        let mut nx = cur.clone();
                        nx.insert("Y".into());
                        let o2 = s.add("Y", &[]);
                        if code(&o2) != 0 {
                            return Err(format!("save after crash failed: {}", err(&o2)));
                        }
                        if !s.check(&cur, &nx, &[titles(&["A", "B"]), cur.clone(), old.clone()])? {
                            return Err("recovery save did not land".into());
                        }
                        protect.assert_same("protected after recovery")?;
                        Ok(format!("killed={killed} landed={landed} prev={prev} tmp_left={tmps}"))
                    });
                    let line = format!(
                        "yk={yk} backups={backups} {op:<13} {step:<20} {}",
                        match &r {
                            Ok(m) => format!("PASS {m}"),
                            Err(e) => format!("FAIL {e}"),
                        }
                    );
                    eprintln!("{line}");
                    if r.is_err() {
                        fails.push(line.clone());
                    }
                    rows.push(line);
                }
            }
        }
    }
    eprintln!("kill_at_every_save_step: {} cases, {} failed", rows.len(), fails.len());
    assert!(fails.is_empty(), "{fails:#?}");
}

/// SIGKILL at a random moment after spawn, hundreds of times; mixes adds and
/// crypto changes; the invariant after every kill.
#[test]
#[ignore]
fn random_kill_loop() {
    let n: usize = std::env::var("KPT_SIM_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let seed = seed();
    eprintln!("random_kill_loop seed={seed} n={n}");
    let mut rng = Rng(seed);
    let s = Sim::new(false, 2, &["A"]);
    // typical add duration (unkilled)
    let mut durs = vec![];
    let mut st = titles(&["A"]);
    for i in 0..5 {
        let t = Instant::now();
        assert_eq!(code(&s.add(&format!("warm{i}"), &[])), 0);
        durs.push(t.elapsed());
        st.insert(format!("warm{i}"));
        s.history.lock().unwrap().push(st.clone());
    }
    durs.sort();
    let d = durs[2].as_micros() as u64;
    eprintln!("median add {} ms", d / 1000);
    let mut cur = s.read(&s.db).unwrap();
    let mut hist = vec![cur.clone()];
    let (mut landed, mut kept_old, mut finished, mut fails) = (0, 0, 0, vec![]);
    let ciphers = ["aes256", "chacha20", "twofish"];
    let t0 = Instant::now();
    let mut done = 0;
    for i in 0..n {
        done += 1;
        let crypto = i % 25 == 24;
        let title = format!("t{i}");
        let mut new = cur.clone();
        let mut ch = if crypto {
            s.spawn(&["resave", s.db_s(), "--cipher", ciphers[rng.below(3) as usize]], &[])
        } else {
            new.insert(title.clone());
            s.spawn(&["add", s.db_s(), &title], &[])
        };
        // half uniform over the whole run, half in its last 40% (the save window)
        let delay = if rng.below(2) == 0 { rng.below(d * 12 / 10) } else { d * 6 / 10 + rng.below(d * 4 / 10) };
        std::thread::sleep(Duration::from_micros(delay));
        let _ = ch.kill();
        let o = ch.wait_with_output().unwrap();
        if o.status.success() {
            finished += 1;
        }
        match s.check(&cur, &new, &hist) {
            Ok(true) => {
                landed += 1;
                cur = new;
                hist.push(cur.clone());
            }
            Ok(false) => kept_old += 1,
            Err(e) => {
                eprintln!("FAIL iter {i}: {e}");
                fails.push((i, e));
                break;
            }
        }
    }
    let tmps = s.tmps();
    eprintln!(
        "random_kill_loop: {done}/{n} kills in {:?}: landed={landed} kept_old={kept_old} (exited normally before kill: {finished}), fails={}, temp files left={tmps}, copies={}",
        t0.elapsed(),
        fails.len(),
        s.copies().len()
    );
    assert!(fails.is_empty(), "seed {seed}: {fails:?}");
}

/// A self-consistent serializer bug (an entry dropped in memory; verify
/// passes): the save "succeeds". Where does a good copy survive?
#[test]
fn model_bug_keeps_previous_copy_only_where_promised() {
    let bad = [("KPT_FAULT", "model-drop-entry")];
    let good = titles(&["A", "B", "C"]);
    let mut report = vec![];
    // backups=0: no prior copy anywhere (finding)
    {
        let s = Sim::new(false, 0, &["A", "B", "C"]);
        let o = s.add("D", &bad);
        assert_eq!(code(&o), 0, "bad save should 'succeed': {}", err(&o));
        let v = s.read(&s.db).unwrap();
        assert_eq!(v, titles(&["B", "C", "D"]), "model bug not injected as expected");
        let any_good = s.copies().iter().any(|c| s.read(c).ok().as_ref() == Some(&good));
        report.push(format!("backups=0: save exit 0, vault={v:?}, good copy on disk: {any_good}"));
        assert!(!any_good);
    }
    // backups=N: good copy survives exactly N bad saves
    for n in [1usize, 3] {
        let s = Sim::new(false, n, &["A", "B", "C"]);
        let mut survived = 0;
        for k in 1..=n + 1 {
            let o = s.add(&format!("D{k}"), &bad);
            assert_eq!(code(&o), 0, "{}", err(&o));
            let any_good = s.copies().iter().any(|c| s.read(c).ok().as_ref() == Some(&good));
            if any_good {
                survived = k;
            }
        }
        report.push(format!("backups={n}: good copy survives {survived} consecutive bad saves (gone after {})", n + 1));
        assert_eq!(survived, n, "backups={n}");
    }
    // crypto change: kept .kpt-prev copy even with backups=0
    {
        let s = Sim::new(true, 0, &["A", "B", "C"]);
        let o = s.run(&["resave", s.db_s(), "--cipher", "twofish"], &bad);
        assert_eq!(code(&o), 0, "{}", err(&o));
        assert!(err(&o).contains("previous file kept as"), "{}", err(&o));
        let v = s.read(&s.db).unwrap();
        let prev: Vec<_> = s.copies().into_iter().filter(|p| p.to_string_lossy().contains("kpt-prev-")).collect();
        assert_eq!(prev.len(), 1);
        assert_eq!(s.read(&prev[0]).unwrap(), good);
        report.push(format!("crypto change (yk, backups=0): vault={v:?}, .kpt-prev holds {good:?}"));
    }
    for r in &report {
        eprintln!("model-bug: {r}");
    }
}
