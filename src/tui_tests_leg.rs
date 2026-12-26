use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use ratatui::backend::TestBackend;

const PW: &str = "tui-pw";

fn fast() -> crate::kdf::Kdf {
    crate::kdf::Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 }
}

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("t.kdbx");
    crate::store::create_new(&p, "TuiDB", CompositeKey::new().with_password(PW.as_bytes()), fast()).unwrap();
    let mut f = OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    let root = f.db.root_group_path().unwrap();
    let g = f.db.add_group(&root, "Work").unwrap();
    f.db.add_entry(&root, &[("Title", "Bank"), ("UserName", "alice"), ("Password", "s3cr3t-BANK")]).unwrap();
    let g = f.db.resolve_group("Work").unwrap_or(g);
    f.db.add_entry(&g, &[("Title", "GitHub"), ("UserName", "octo"), ("Password", "s3cr3t-GH")]).unwrap();
    f.save().unwrap();
    (d, p)
}

fn new_app(p: &Path) -> App {
    let args = KeyArgs { no_remember: true, ..Default::default() };
    let mut a = App::new(p, &args, &Config::default(), Unlock::new("", vec![], vec![], 0));
    a.theme = Theme { mono: true };
    a
}

fn ev(code: KeyCode, m: KeyModifiers) -> KeyEvent {
    KeyEvent { code, modifiers: m, kind: KeyEventKind::Press, state: KeyEventState::NONE }
}
fn ch(c: char) -> KeyEvent {
    ev(KeyCode::Char(c), KeyModifiers::NONE)
}
fn ctrl(c: char) -> KeyEvent {
    ev(KeyCode::Char(c), KeyModifiers::CONTROL)
}
fn k(code: KeyCode) -> KeyEvent {
    ev(code, KeyModifiers::NONE)
}

/// Feeds keys the way main_loop does (unlock screen vs. browse), running the
/// deferred unlock/save steps main_loop would run on the next tick.
fn press(app: &mut App, cfg: &mut Config, keys: &[KeyEvent]) {
    for kv in keys {
        if app.file.is_none() {
            unlock_key(app, *kv);
        } else {
            key(app, *kv);
        }
        if app.unlock.busy {
            app.unlock.busy = false;
            app.try_unlock(cfg);
        }
        if app.save_pending {
            app.save_pending = false;
            app.do_save();
        }
        if app.reload_pending {
            app.reload_pending = false;
            app.do_reload();
        }
        if app.conflict_rescue_pending {
            app.conflict_rescue_pending = false;
            app.do_conflict_rescue();
        }
    }
}
fn typ(app: &mut App, cfg: &mut Config, s: &str) {
    let v: Vec<KeyEvent> = s.chars().map(ch).collect();
    press(app, cfg, &v);
}

fn screen(app: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| draw(f, app)).unwrap();
    let buf = t.backend().buffer().clone();
    let mut s = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            s.push_str(buf[(x, y)].symbol());
        }
        s.push('\n');
    }
    s
}

fn unlocked(p: &Path) -> (App, Config) {
    let mut app = new_app(p);
    let mut cfg = Config::default();
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.is_some(), "unlock failed: {:?}", app.unlock.error);
    (app, cfg)
}

#[test]
fn unlock_screen_masks_password_and_reports_wrong_key() {
    let (_d, p) = fixture();
    let mut app = new_app(&p);
    let mut cfg = Config::default();
    typ(&mut app, &mut cfg, "wrongpw");
    let s = screen(&mut app, 100, 30);
    assert!(s.contains("Unlock"), "{s}");
    assert!(!s.contains("wrongpw"), "password echoed on the unlock screen");
    assert!(s.contains("••••••••"));
    assert!(!s.contains("•••••••••"), "unlock mask exceeded constant 8-bullet width");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.is_none());
    assert!(app.unlock.error.as_deref().unwrap_or("").contains("wrong credentials"), "{:?}", app.unlock.error);
    assert!(app.unlock.pw.s.is_empty(), "password field not cleared after a failed unlock");
}

#[test]
fn browse_search_view_reveal() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let s = screen(&mut app, 100, 30);
    assert!(s.contains("TuiDB") && s.contains("Bank") && s.contains("Work"), "{s}");
    assert!(!s.contains("s3cr3t"), "secret on the browse screen");
    press(&mut app, &mut cfg, &[ch('/')]);
    typ(&mut app, &mut cfg, "gith");
    assert_eq!(app.current_entry().map(|e| e.title.as_str()), Some("GitHub"));
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, reveal: false, .. }));
    let s = screen(&mut app, 100, 30);
    assert!(s.contains("octo") && !s.contains("s3cr3t-GH"), "{s}");
    press(&mut app, &mut cfg, &[ch('v')]);
    let s = screen(&mut app, 100, 30);
    assert!(s.contains("s3cr3t-GH"), "reveal did not show the password");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc)]);
    assert!(app.search.is_none() && matches!(app.modal, Modal::None));
}

#[test]
fn edit_commit_creates_history_and_marks_dirty_then_save() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    // select Bank (root group, first entry)
    assert_eq!(app.current_entry().map(|e| e.title.clone()).as_deref(), Some("Bank"));
    press(&mut app, &mut cfg, &[ch('e'), k(KeyCode::Tab)]); // Title -> UserName
    press(&mut app, &mut cfg, &[ctrl('e'), ctrl('u')]); // clear before cursor
    typ(&mut app, &mut cfg, "bob");
    press(&mut app, &mut cfg, &[ctrl('s')]);
    assert!(matches!(app.modal, Modal::None), "commit did not close the modal");
    assert!(app.file.as_ref().unwrap().dirty);
    let path = app.current_entry().unwrap().path.clone();
    let e = app.db().entry(&path).unwrap();
    assert_eq!(&*db::field(e, "UserName").unwrap(), "bob");
    assert_eq!(e.child("History").unwrap().elems().count(), 1);
    assert!(screen(&mut app, 100, 30).contains("[+] unsaved"), "dirty marker missing");
    press(&mut app, &mut cfg, &[ch('s')]);
    assert!(!app.file.as_ref().unwrap().dirty, "{}", app.status);
    let f2 = OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    assert!(f2.db.entries(None, false).iter().any(|e| e.username == "bob"));
}

#[test]
fn edit_esc_returns_to_normal_then_needs_two_presses_to_discard() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('e')]);
    typ(&mut app, &mut cfg, "zzz");
    // 1st Esc leaves [INSERT] and drops into [NORMAL] keeping draft edits
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && !app.esc_armed);
    // 2nd Esc arms discard in [NORMAL]
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && app.esc_armed);
    // 3rd Esc discards and closes
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None));
    assert!(!app.file.as_ref().unwrap().dirty);
}

#[test]
fn add_entry_and_reject_duplicate_custom_field() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('a')]);
    typ(&mut app, &mut cfg, "NewOne");
    // add two custom fields with the same default name -> rejected
    press(&mut app, &mut cfg, &[ctrl('n'), ctrl('n'), ctrl('s')]);
    assert!(matches!(app.modal, Modal::Entry { insert: true, .. }), "duplicate field names accepted");
    assert!(app.status.contains("duplicated"), "{}", app.status);
    // delete the selected custom field (sel is on the last custom field; BackTab -> delete -> commit)
    press(&mut app, &mut cfg, &[k(KeyCode::BackTab), ctrl('d'), ctrl('s')]);
    assert!(matches!(app.modal, Modal::None), "{}", app.status);
    assert!(app.entries.iter().any(|e| e.title == "NewOne"));
}

#[test]
fn delete_to_recycle_bin_with_confirm() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('d'), ch('n')]);
    assert!(app.entries.iter().any(|e| e.title == "Bank"), "'n' deleted the entry");
    press(&mut app, &mut cfg, &[ch('d'), ch('y')]);
    assert!(app.status.contains("Recycle Bin"), "{}", app.status);
    assert!(app.db().entries(None, false).iter().all(|e| e.title != "Bank"));
    assert!(app.groups.iter().any(|g| g.is_recycle_bin));
}

#[test]
fn quit_with_unsaved_asks() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    app.mark_dirty();
    press(&mut app, &mut cfg, &[ch('q')]);
    assert!(!app.quit && matches!(app.modal, Modal::Confirm { .. }));
    press(&mut app, &mut cfg, &[ch('n')]);
    assert!(!app.quit);
    press(&mut app, &mut cfg, &[ch('q'), ch('y')]);
    assert!(app.quit);
}

#[test]
fn lock_parks_unsaved_and_resumes_only_for_same_file() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('A')]);
    typ(&mut app, &mut cfg, "Parked");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.as_ref().unwrap().dirty);
    press(&mut app, &mut cfg, &[ch('L')]);
    assert!(app.file.is_none() && app.parked.is_some());
    let s = screen(&mut app, 100, 30);
    assert!(!s.contains("Bank") && s.contains("unsaved changes"), "{s}");
    // resume with the right password
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.groups.iter().any(|g| g.name == "Parked"), "parked edits not resumed");
    // lock again, swap the file on disk, unlock: must NOT resume
    press(&mut app, &mut cfg, &[ch('L')]);
    let other = p.with_file_name("other.kdbx");
    crate::store::create_new(&other, "Other", CompositeKey::new().with_password(PW.as_bytes()), fast()).unwrap();
    std::fs::rename(&other, &p).unwrap();
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.is_none() && app.parked.is_some(), "parked session handed back for a swapped file");
    // Esc once warns, twice discards
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(!app.quit);
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(app.quit && app.parked.is_none());
}

/// review-4: a stale "Esc again to DISCARD" must not survive typing / a failed unlock.
#[test]
fn r4_unlock_discard_arming_resets_after_other_keys() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('A')]);
    typ(&mut app, &mut cfg, "Parked");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    press(&mut app, &mut cfg, &[ch('L')]);
    assert!(app.file.is_none() && app.parked.is_some());
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(!app.quit && app.unlock.esc_armed);
    typ(&mut app, &mut cfg, "wrong");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.is_none(), "wrong password unlocked");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(!app.quit && app.parked.is_some(), "single Esc after a failed unlock discarded parked edits");
    assert!(app.unlock.error.as_deref().unwrap_or("").contains("DISCARD"), "{:?}", app.unlock.error);
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(app.quit && app.parked.is_none());
}

#[test]
fn generator_bounds_and_history_cursor_do_not_panic() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('p')]);
    for _ in 0..40 {
        press(&mut app, &mut cfg, &[ch('-')]);
    }
    assert!(matches!(app.modal, Modal::Generator { len: 8, .. }));
    for _ in 0..200 {
        press(&mut app, &mut cfg, &[ch('+')]);
    }
    assert!(matches!(app.modal, Modal::Generator { len: 128, .. }));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    // history modal: cursor beyond the list is clamped at draw time
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('H')]);
    for _ in 0..50 {
        press(&mut app, &mut cfg, &[ch('j')]);
    }
    let _ = screen(&mut app, 100, 30);
}

#[test]
fn every_modal_renders_on_tiny_and_huge_terminals() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let modals: Vec<Vec<KeyEvent>> = vec![
        vec![],
        vec![ch('?')],
        vec![k(KeyCode::Enter)],
        vec![k(KeyCode::Enter), ch('H')],
        vec![ch('e')],
        vec![ch('a')],
        vec![ch('d')],
        vec![ch('A')],
        vec![ch('p')],
        vec![ch('/')],
    ];
    for m in modals {
        app.modal = Modal::None;
        app.search = None;
        app.refresh();
        press(&mut app, &mut cfg, &m);
        for (w, h) in [(1, 1), (10, 3), (20, 5), (80, 24), (300, 100)] {
            let _ = screen(&mut app, w, h);
        }
    }
    // unlock screen too
    let mut a2 = new_app(&p);
    for (w, h) in [(1, 1), (10, 3), (80, 24)] {
        let _ = screen(&mut a2, w, h);
    }
}

#[test]
fn input_editor_unicode_cursor() {
    let mut i = Input::default();
    for c in "héllo 世界 🔑".chars() {
        i.key(&ch(c), false);
    }
    i.key(&k(KeyCode::Left), false);
    i.key(&k(KeyCode::Backspace), false); // removes the space before 🔑
    assert_eq!(i.s, "héllo 世界🔑");
    i.key(&ctrl('w'), false);
    assert_eq!(i.s, "héllo 🔑");
    i.key(&k(KeyCode::Home), false);
    i.key(&k(KeyCode::Delete), false);
    assert_eq!(i.s, "éllo 🔑");
    i.key(&ctrl('k'), false);
    assert_eq!(i.s, "");
    // Alt-Enter only inserts a newline in multiline fields
    i.key(&ev(KeyCode::Enter, KeyModifiers::ALT), false);
    assert_eq!(i.s, "");
    i.key(&ev(KeyCode::Enter, KeyModifiers::ALT), true);
    assert_eq!(i.s, "\n");
    assert_eq!(i.render(false), "⏎");
}

/// Outlier-2 #2 (review-2): an accidental YubiKey touch types a Yubico-OTP modhex string plus Enter
/// into the focused terminal. Modhex has no `s`, `y`, `q` or uppercase letters, so it can never save,
/// confirm a delete, quit or restore history. Pins that: the file on disk is never written and no
/// delete happens, whichever pane has focus.
#[test]
fn yubikey_otp_keystrokes_cannot_save_or_delete() {
    // 'c' (copy) is left out only because the test runs without a clipboard.
    let otp = "bbbbbbdefghijklnrtuvbdefghijklnrtuvbdefghi";
    let (_d, p) = fixture();
    let before = std::fs::read(&p).unwrap();
    for pane in [Pane::Entries, Pane::Groups] {
        let (mut app, mut cfg) = unlocked(&p);
        app.pane = pane;
        let n0 = app.db().entries(None, false).len();
        typ(&mut app, &mut cfg, otp);
        press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
        typ(&mut app, &mut cfg, otp);
        press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
        assert!(!app.quit);
        assert_eq!(app.db().entries(None, false).len(), n0, "an entry was deleted/recycled");
        assert_eq!(std::fs::read(&p).unwrap(), before, "file written by OTP keystrokes");
    }
}

/// UX verifier M1: a KDBX4 file without write permission opens read-only; mutations are refused.
#[test]
fn verifier_m1_unwritable_file_opens_read_only() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, p) = fixture();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444)).unwrap();
    let (mut app, mut cfg) = unlocked(&p);
    assert!(app.file.as_ref().unwrap().read_only, "0444 KDBX4 not read-only");
    let n0 = app.db().entries(None, false).len();
    press(&mut app, &mut cfg, &[ch('e')]);
    assert!(!matches!(app.modal, Modal::Entry { insert: true, .. }), "edit opened on a read-only file");
    press(&mut app, &mut cfg, &[ch('d'), ch('y'), ch('a')]);
    assert_eq!(app.db().entries(None, false).len(), n0);
    assert!(!app.file.as_ref().unwrap().dirty);
    assert!(screen(&mut app, 100, 30).contains("[read-only]"));
}

/// UX verifier M2/m1/m4: F1 opens help from Edit and returns to the same form; `q` filters;
/// help over an Edit form + lock parks the form; a stale "Esc again" does not survive a lock.
#[test]
fn verifier_m2_help_from_edit_returns_and_lock_parks_form() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('e'), k(KeyCode::Tab)]);
    typ(&mut app, &mut cfg, "Z");
    press(&mut app, &mut cfg, &[k(KeyCode::F(1))]);
    assert!(matches!(app.modal, Modal::Help { .. }));
    typ(&mut app, &mut cfg, "q");
    assert!(matches!(app.modal, Modal::Help { .. }), "q closed help instead of filtering");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc)]); // clear filter, close
    assert!(matches!(app.modal, Modal::Entry { insert: true, .. }), "help did not return to the form");
    // Esc to [NORMAL], Esc to arm discard, then open help and lock from there
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc)]);
    assert!(app.esc_armed);
    press(&mut app, &mut cfg, &[k(KeyCode::F(1)), ctrl('l')]);
    assert!(app.file.is_none() && app.parked_modal.is_some(), "form lost when locking from help");
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }), "form not restored");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(
        matches!(app.modal, Modal::Entry { insert: false, .. }),
        "first Esc after unlock discarded the restored form"
    );
}

// ---- review-3 (KISS UX pass) -------------------------------------------------

/// Ctrl-C is "back" in every modal and in search; it never copies a secret (review-2 m6).
#[test]
fn r3_ctrl_c_is_back_never_copy() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }));
    press(&mut app, &mut cfg, &[ctrl('c')]);
    assert!(matches!(app.modal, Modal::None) && app.clip_left.is_none() && !app.quit);
    press(&mut app, &mut cfg, &[ch('p'), ctrl('c')]);
    assert!(matches!(app.modal, Modal::None) && app.clip_left.is_none() && !app.quit);
    press(&mut app, &mut cfg, &[ch('/'), ctrl('c')]);
    assert!(app.search.is_none() && !app.quit);
    // dirty Entry: Ctrl-C in [INSERT] drops to [NORMAL]; next Ctrl-C arms discard;
    // a subsequent Ctrl-C never discards (only a deliberate Esc does).
    press(&mut app, &mut cfg, &[ch('e'), k(KeyCode::Tab)]);
    typ(&mut app, &mut cfg, "Z");
    press(&mut app, &mut cfg, &[ctrl('c')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && !app.esc_armed);
    press(&mut app, &mut cfg, &[ctrl('c')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && app.esc_armed);
    press(&mut app, &mut cfg, &[ctrl('c')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && app.esc_armed);
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None));
}

/// Colliding hidden aliases are gone: in Entry [NORMAL] on a std field `r`/`h` do nothing (`v` reveals, `H` = history).
#[test]
fn r3_view_aliases_removed() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('r'), ch('h')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, reveal: false, .. }));
    press(&mut app, &mut cfg, &[ch('v')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, reveal: true, .. }));
    press(&mut app, &mut cfg, &[ch('H')]);
    assert!(matches!(app.modal, Modal::History { .. }));
}

/// The keys of the open screen show once (global footer), not twice; state badges show once.
#[test]
fn r3_one_hint_line_one_badge() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    let s = screen(&mut app, 100, 24);
    assert_eq!(s.matches("reveal").count(), 1, "View hint drawn more than once:\n{s}");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('e')]);
    let s = screen(&mut app, 100, 24);
    assert_eq!(s.matches("keep changes").count(), 1, "Edit hint drawn more than once:\n{s}");
    press(&mut app, &mut cfg, &[k(KeyCode::Tab)]);
    typ(&mut app, &mut cfg, "Z");
    press(&mut app, &mut cfg, &[ctrl('s')]);
    let s = screen(&mut app, 100, 24);
    assert_eq!(s.matches("[+] unsaved").count(), 1, "unsaved badge drawn more than once:\n{s}");
}

/// Entry keys act only in the Entries pane (review-2 m5): in narrow mode the Groups
/// pane is the only one drawn, so `d` must not target an entry that is off screen.
#[test]
fn r3_entry_keys_need_entries_pane() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('h')]);
    let _ = screen(&mut app, 60, 20);
    press(&mut app, &mut cfg, &[ch('d')]);
    assert!(matches!(app.modal, Modal::None), "delete confirm opened from the Groups pane");
    assert!(app.status.contains("Entries pane"));
    press(&mut app, &mut cfg, &[ch('e')]);
    assert!(matches!(app.modal, Modal::None));
    press(&mut app, &mut cfg, &[ch('l'), ch('e')]);
    assert!(matches!(app.modal, Modal::Entry { insert: true, .. }));
}

/// Locking keeps a half-typed group name, like an Edit form (review-2 m8).
#[test]
fn r3_lock_keeps_group_name_prompt() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('h'), ch('A')]);
    typ(&mut app, &mut cfg, "Work2");
    press(&mut app, &mut cfg, &[ctrl('l')]);
    assert!(app.file.is_none() && app.parked_modal.is_some());
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    match &app.modal {
        Modal::Prompt { input, .. } => assert_eq!(input.s, "Work2"),
        _ => panic!("prompt not restored"),
    }
}

/// Cursors stay inside their field: long help filter, long custom-field name (m2, m3).
#[test]
fn r3_cursor_stays_in_field() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::F(1))]);
    typ(&mut app, &mut cfg, &"x".repeat(200));
    let mut t = Terminal::new(TestBackend::new(50, 12)).unwrap();
    t.draw(|f| draw(f, &mut app)).unwrap();
    let c = t.get_cursor_position().unwrap();
    assert!(c.x < 50 && c.y < 12, "help cursor outside frame: {c:?}");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc), ch('e'), ctrl('n')]);
    typ(&mut app, &mut cfg, &"n".repeat(40));
    let mut t = Terminal::new(TestBackend::new(80, 24)).unwrap();
    t.draw(|f| draw(f, &mut app)).unwrap();
    let c = t.get_cursor_position().unwrap();
    // name column: modal x (3) + border (1) + "▶ [" (3) + up to NAME_W - 2 chars
    assert!(c.x < 3 + 1 + 3 + 14, "custom-field name cursor left its column: {c:?}");
}

/// One generator: from Edit it is shown, Enter uses the value, Esc keeps the old one;
/// unknown keys do not regenerate.
#[test]
fn r3_one_generator_from_edit() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let pw_of = |app: &App| match &app.modal {
        Modal::Entry { fields, .. } => {
            fields.iter().find(|f| f.name.s == "Password").unwrap().effective_value().to_string()
        }
        _ => panic!("not in Entry"),
    };
    press(&mut app, &mut cfg, &[ch('e')]);
    let old = pw_of(&app);
    press(&mut app, &mut cfg, &[k(KeyCode::F(5))]);
    let shown = match &app.modal {
        Modal::Generator { value, into_edit: true, .. } => value.to_string(),
        _ => panic!("generator not shown"),
    };
    press(&mut app, &mut cfg, &[ch('x')]);
    assert!(matches!(&app.modal, Modal::Generator { value, .. } if value.as_str() == shown), "x regenerated");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert_eq!(pw_of(&app), old, "Esc changed the password");
    press(&mut app, &mut cfg, &[k(KeyCode::F(5))]);
    let shown = match &app.modal {
        Modal::Generator { value, .. } => value.to_string(),
        _ => panic!(),
    };
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert_eq!(pw_of(&app), shown, "Enter did not use the shown value");
    assert!(app.clip_left.is_none(), "generator-from-edit copied to the clipboard");
    // lock while the generator (and even nested Help!) is open over the form keeps the form
    press(&mut app, &mut cfg, &[k(KeyCode::F(5)), ch('?'), ctrl('l')]);
    assert!(app.parked_modal.is_some());
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert_eq!(pw_of(&app), shown);
}

/// review-4: Ctrl-S conflict rescue must not silently drop a parked open Entry form.
#[test]
fn r4_conflict_rescue_refuses_with_open_edit_form() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('e')]);
    assert!(matches!(app.modal, Modal::Entry { insert: true, .. }));
    typ(&mut app, &mut cfg, "UNSAVED");
    press(&mut app, &mut cfg, &[ctrl('l')]);
    assert!(app.file.is_none() && app.parked_modal.is_some());
    // another program rewrites the vault while locked
    let mut other =
        OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
            .unwrap();
    let root = other.db.root_group_path().unwrap();
    other.db.add_entry(&root, &[("Title", "External")]).unwrap();
    other.save().unwrap();
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.unlock.conflict_fresh.is_none(), "conflict_fresh should not be held with an open edit form");
    assert!(app.unlock.error.as_deref().unwrap_or("").contains("open edit form"), "{:?}", app.unlock.error);
    press(&mut app, &mut cfg, &[ctrl('s')]);
    assert!(app.file.is_none(), "rescue opened the fresh file and dropped the open form");
    assert!(app.parked.is_some() && app.parked_modal.is_some(), "parked form lost");
}

fn edit_field_val(app: &App, name: &str) -> String {
    let Modal::Entry { fields, .. } = &app.modal else { panic!("not in Entry") };
    fields.iter().find(|f| f.name.s == name).unwrap().effective_value().to_string()
}

/// review-4 M2: bracketed paste inserts TAB/Enter/Esc as text into the focused field.
#[test]
fn r4_bracketed_paste_is_text_never_keys() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('e'), k(KeyCode::Tab), k(KeyCode::Tab)]); // Title -> UserName -> Password
    let (pw0, url0) = (edit_field_val(&app, "Password"), edit_field_val(&app, "URL"));
    paste(&mut app, "ab\tc\r\nd\u{1b}x");
    assert!(matches!(app.modal, Modal::Entry { insert: true, .. }), "paste closed or committed the form");
    assert_eq!(edit_field_val(&app, "Password"), format!("{pw0}ab\tcdx"));
    assert_eq!(edit_field_val(&app, "URL"), url0, "pasted tail spilled into URL");
    // multiline Notes keeps the newline
    press(&mut app, &mut cfg, &[k(KeyCode::Tab), k(KeyCode::Tab)]); // URL -> Notes
    let n0 = edit_field_val(&app, "Notes");
    paste(&mut app, "l1\r\nl2");
    assert_eq!(edit_field_val(&app, "Notes"), format!("{n0}l1\nl2"));
    // Browse with no text field focused: a paste is ignored, never run as commands
    let mut guard = 0;
    while !matches!(app.modal, Modal::None) && guard < 4 {
        press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
        guard += 1;
    }
    paste(&mut app, "dd:q\n");
    assert!(matches!(app.modal, Modal::None) && !app.quit, "paste ran browse commands");
}

/// review-4 M2: unlock-screen paste fills the password; a pasted newline never submits.
#[test]
fn r4_bracketed_paste_on_unlock_screen() {
    let (_d, p) = fixture();
    let mut app = new_app(&p);
    let mut cfg = Config::default();
    paste(&mut app, &format!("{PW}\n"));
    assert!(app.file.is_none() && !app.unlock.busy, "pasted newline submitted the unlock");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.is_some(), "unlock with pasted password failed: {:?}", app.unlock.error);
}

/// review-4 M3: Alt/Meta+char never types the bare letter (masked password, unlock, browse).
#[test]
fn r4_alt_char_never_types_bare_letter() {
    let alt = |c| ev(KeyCode::Char(c), KeyModifiers::ALT);
    let (_d, p) = fixture();
    let mut app = new_app(&p);
    let mut cfg = Config::default();
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[alt('b'), alt('x')]);
    assert_eq!(app.unlock.pw.s, PW, "Alt-char typed into the unlock password");
    press(&mut app, &mut cfg, &[alt('f'), k(KeyCode::Enter)]);
    assert!(app.file.is_some(), "unlock failed: {:?}", app.unlock.error);
    // browse: Alt-d is not `d` (delete)
    press(&mut app, &mut cfg, &[alt('d')]);
    assert!(matches!(app.modal, Modal::None), "Alt-d acted as d");
    // Entry [INSERT], masked Password: no letter inserted; Alt-r still toggles name editing elsewhere
    press(&mut app, &mut cfg, &[ch('e'), k(KeyCode::Tab), k(KeyCode::Tab)]); // Password
    let pw0 = edit_field_val(&app, "Password");
    press(&mut app, &mut cfg, &[alt('b'), alt('q'), alt('f')]);
    assert_eq!(edit_field_val(&app, "Password"), pw0, "Alt-char typed into the masked password");
}

fn r5_external_change(p: &Path) {
    let mut other =
        OpenFile::open(p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default()).unwrap();
    let root = other.db.root_group_path().unwrap();
    other.db.add_entry(&root, &[("Title", "External")]).unwrap();
    other.save().unwrap();
}

/// review-5: a parked one-line Prompt (`:` / group name) must not block the Ctrl-S rescue of committed edits.
#[test]
fn r5_parked_prompt_does_not_block_conflict_rescue() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('A')]);
    typ(&mut app, &mut cfg, "Committed");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch(':')]);
    app.lock_now();
    assert!(matches!(app.parked_modal, Some(Modal::Prompt { .. })));
    r5_external_change(&p);
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.unlock.error.as_deref().unwrap_or("").contains("Ctrl-S"));
    press(&mut app, &mut cfg, &[ctrl('s')]);
    assert!(app.file.is_some() && app.parked.is_none() && app.parked_modal.is_none(), "{:?}", app.unlock.error);
    let side = std::fs::read_dir(p.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|q| q.to_string_lossy().contains("conflict"))
        .expect("no conflict file");
    let f = OpenFile::open(&side, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    assert!(f.db.groups().iter().any(|g| g.name == "Committed"), "committed edits missing from export");
    assert!(app.status.contains("open prompt discarded"), "silent prompt drop: {}", app.status);
}

/// review-5: paste is linear (a 1 MB paste must not freeze the UI) and keeps CRLF/CR/LF semantics.
#[test]
fn r5_large_paste_is_linear_and_semantics_kept() {
    let mut i = Input::new("XY");
    i.cur = 1;
    let t = std::time::Instant::now();
    i.paste(&"x".repeat(1 << 20), false);
    assert!(t.elapsed() < Duration::from_secs(2), "1 MB paste took {:?}", t.elapsed());
    assert_eq!((i.s.len(), i.cur), ((1 << 20) + 2, (1 << 20) + 1));
    let mut i = Input::new("");
    i.paste("l1\nl2\r\nl3\rl4\t\u{1b}[31m\u{9b}é", false);
    assert_eq!(i.s, "l1l2l3l4\t[31mé");
    let mut i = Input::new("");
    i.paste("l1\nl2\r\nl3\rl4", true);
    assert_eq!((i.s.as_str(), i.cur), ("l1\nl2\nl3\nl4", 11));
}

/// review-5: search left open under View must not let Alt+letter act as the bare letter.
#[test]
fn r5_alt_letter_ignored_in_view_opened_from_search() {
    let alt = |c| ev(KeyCode::Char(c), KeyModifiers::ALT);
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('/')]);
    typ(&mut app, &mut cfg, "Bank");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && app.search.is_some());
    press(&mut app, &mut cfg, &[alt('i')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }), "Alt-i acted as `i` in NORMAL");
    // search line: Alt-b types nothing
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc), ch('/')]);
    typ(&mut app, &mut cfg, "ab cd");
    press(&mut app, &mut cfg, &[alt('b')]);
    assert_eq!(app.search.as_ref().unwrap().s, "ab cd");
}

/// review-6: `L` locks from Entry [NORMAL] even when a search query is active beneath it.
#[test]
fn r6_shift_l_locks_from_view_under_search() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('/')]);
    typ(&mut app, &mut cfg, "Bank");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && app.search.is_some());
    press(&mut app, &mut cfg, &[ch('L')]);
    assert!(app.file.is_none(), "L failed to lock from Entry [NORMAL] while search was open");
}

/// review-6: Ctrl-O / F8 and Ctrl-D in Entry [INSERT] must exit name-editing mode.
#[test]
fn r6_edit_ctrl_o_and_ctrl_d_clear_editing_name() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('e'), ctrl('n'), ctrl('d')]);
    let Modal::Entry { fields, sel, editing_name, insert: true, .. } = &app.modal else {
        panic!("not in Entry INSERT")
    };
    assert!(!*editing_name, "Ctrl-D left editing_name=true on standard field '{}'", fields[*sel].name.s);
    assert!(fields[*sel].std);
    press(&mut app, &mut cfg, &[ctrl('n'), ctrl('o')]);
    let Modal::Entry { fields, sel, editing_name, insert: true, .. } = &app.modal else {
        panic!("not in Entry INSERT")
    };
    assert!(!*editing_name, "Ctrl-O left editing_name=true on TOTP field '{}'", fields[*sel].name.s);
    assert_eq!(fields[*sel].name.s, "otp");
}

/// review-6: any non-Ctrl-S key or paste on the unlock screen drops `conflict_fresh`.
#[test]
fn r6_conflict_fresh_cleared_by_other_input() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('A')]);
    typ(&mut app, &mut cfg, "Unsaved");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    app.lock_now();
    r5_external_change(&p);
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.unlock.conflict_fresh.is_some());
    // Any other key (e.g. Esc) clears conflict_fresh so later Ctrl-S cannot unlock without creds.
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ctrl('s')]);
    assert!(app.unlock.conflict_fresh.is_none());
    assert!(app.file.is_none(), "Ctrl-S unlocked after Esc cleared conflict_fresh");
    // Same for paste on the unlock screen (also clears the stale Ctrl-S prompt).
    app.unlock.esc_armed = false;
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.unlock.conflict_fresh.is_some());
    paste(&mut app, "x");
    assert!(app.unlock.conflict_fresh.is_none(), "paste did not clear conflict_fresh");
    assert!(app.unlock.error.is_none(), "stale Ctrl-S prompt remained after paste: {:?}", app.unlock.error);
}

/// review-6: failed reload keeps the open database and unsaved edits intact;
/// clean unchanged reload reports up-to-date without re-decrypting.
#[test]
fn r6_reload_failure_preserves_session_and_edits() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    app.reload_from_disk(false);
    assert!(app.reload_pending);
    app.reload_pending = false;
    app.do_reload();
    assert!(app.status.contains("up to date"), "status: {}", app.status);
    press(&mut app, &mut cfg, &[ch('A')]);
    typ(&mut app, &mut cfg, "UnsavedGroup");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.as_ref().unwrap().dirty);
    // Simulate transient cloud-sync corruption / missing file.
    std::fs::write(&p, b"not a kdbx file").unwrap();
    app.reload_from_disk(true);
    assert!(app.reload_pending);
    app.reload_pending = false;
    app.do_reload();
    let f = app.file.as_ref().expect("failed reload locked out the open session");
    assert!(f.dirty, "unsaved dirty flag lost after failed reload");
    assert!(f.db.groups().iter().any(|g| g.name == "UnsavedGroup"), "unsaved edit lost");
    assert!(app.status.contains("Reload failed"), "status: {}", app.status);
}

/// review-7: a YubiKey-keyed reload draws a touch prompt before blocking,
/// then main_loop runs it (pending flag) instead of the key handler.
#[test]
fn r7_yubikey_reload_prompts_before_blocking() {
    let (_d, p) = fixture();
    let (mut app, _cfg) = unlocked(&p);
    let f = app.file.as_mut().unwrap();
    f.db.key = CompositeKey::new()
        .with_password(PW.as_bytes())
        .with_responder(Box::new(crate::yubikey::MockYubiKey::new(&[7u8; 20], true)));
    app.reload_from_disk(false);
    assert!(app.reload_pending, "YubiKey reload ran synchronously without a touch prompt");
    assert!(app.status.contains("TOUCH YOUR YUBIKEY"), "status: {}", app.status);
    app.reload_pending = false;
    app.do_reload();
    assert!(app.file.is_some());
    assert!(!app.status.contains("TOUCH YOUR YUBIKEY"), "status: {}", app.status);
}

/// review-6: Ctrl-Y must not confirm destructive dialogs.
#[test]
fn r6_ctrl_y_does_not_confirm_delete() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let n0 = app.entries.len();
    press(&mut app, &mut cfg, &[ch('d')]);
    assert!(matches!(app.modal, Modal::Confirm { .. }));
    press(&mut app, &mut cfg, &[ctrl('y')]);
    assert!(matches!(app.modal, Modal::None));
    assert_eq!(app.entries.len(), n0, "Ctrl-Y confirmed delete");
}

/// review-6: HistoryMaxItems pruning ignores pretty-printed whitespace nodes in `<History>`.
#[test]
fn r6_history_pruning_ignores_whitespace_nodes() {
    let (_d, p) = fixture();
    let mut f = OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    // Set HistoryMaxItems=2 and inject pretty-printed whitespace nodes into <History>.
    let meta = f.db.root.child_or_insert("Meta");
    meta.set_child_text("HistoryMaxItems", "2");
    let ep = f.db.entries(None, true)[0].path.clone();
    // Edit 3 times, appending whitespace Node::Text after each Entry like KeePassXC's pretty-printer.
    for i in 1..=3 {
        f.db.edit_entry(&ep, |e, _| {
            if let Some(h) = e.child_mut("History") {
                h.children.push(crate::xml::Node::Text("\n  ".into()));
            }
            crate::db::set_field(e, "Notes", &format!("rev-{i}"), false);
        })
        .unwrap();
    }
    let hist = f.db.entry(&ep).unwrap().child("History").unwrap();
    assert_eq!(hist.elems().count(), 2, "HistoryMaxItems=2 did not prune oldest Entry elements");
}

/// Touch feedback: `run_with_touch` handles touch-received while the worker (KDF) is
/// still running, and both Unlock and Save screens render the confirmation.
#[test]
fn yubikey_touch_redraws_before_kdf_finishes() {
    let (_d, p) = fixture();
    let mut app = new_app(&p);
    let mut term = Terminal::new(TestBackend::new(80, 24)).unwrap();
    let tx_slot = app.touch_tx.clone();
    let (go_tx, go_rx) = mpsc::channel();
    let before = app.last_input;
    std::thread::sleep(Duration::from_millis(10));
    let released = run_blocking(
        &mut term,
        &mut app,
        move || {
            let _ = tx_slot.lock().unwrap().as_ref().unwrap().send(false);
            let ok = go_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            std::thread::sleep(Duration::from_millis(30));
            ok
        },
        |app, _| {
            app.unlock.error = Some("✓ YubiKey touched — decrypting…".into());
            let _ = go_tx.send(());
        },
    );
    assert!(released && app.last_input > before, "touch was not handled until the worker finished");
    assert!(app.last_input.elapsed() >= Duration::from_millis(25), "touch timestamp overwritten after KDF finished");
    let text: String = term.backend().buffer().content.iter().map(|c| c.symbol()).collect();
    assert!(text.contains("YubiKey touched"), "unlock screen did not redraw on touch");
    // Save screen renders while `app.file` is taken by the save worker.
    let (mut app2, _cfg) = unlocked(&p);
    app2.file = None;
    app2.saving = true;
    app2.ok("YubiKey touched — encrypting & saving…");
    assert!(screen(&mut app2, 80, 24).contains("YubiKey touched"), "save screen missing touch confirmation");
}

/// `:e!` on a dirty session discards edits even when the file is unchanged, and keeps the key.
#[test]
fn r7_forced_reload_discards_edits_and_keeps_key() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('A')]);
    typ(&mut app, &mut cfg, "Discard");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    app.reload_from_disk(true);
    assert!(app.reload_pending);
    app.reload_pending = false;
    app.do_reload();
    let f = app.file.as_mut().unwrap();
    assert!(!f.dirty && !f.db.groups().iter().any(|g| g.name == "Discard"), "forced reload kept edits");
    f.save().unwrap();
    OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .expect("key lost by reload");
}

/// HistoryMaxSize applies only to the items HistoryMaxItems keeps.
#[test]
fn r7_history_max_size_after_max_items() {
    let (_d, p) = fixture();
    let mut f = OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    let meta = f.db.root.child_or_insert("Meta");
    meta.set_child_text("HistoryMaxItems", "3");
    meta.set_child_text("HistoryMaxSize", "70000"); // 3 x ~20 KB fit, 4 do not
    let ep = f.db.entries(None, true)[0].path.clone();
    for i in 1..=5 {
        let notes = format!("{i}{}", "x".repeat(20_000));
        f.db.edit_entry(&ep, |e, _| crate::db::set_field(e, "Notes", &notes, false)).unwrap();
    }
    assert_eq!(f.db.entry(&ep).unwrap().child("History").unwrap().elems().count(), 3);
}

/// Entry [NORMAL] arrow navigation + single-key copy (`y`/`c`/`Space`) across
/// standard fields, custom fields, TOTP, and read-only attachment rows.
#[test]
fn view_cursor_navigates_and_copies_selected_item() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    {
        let db = &mut app.file.as_mut().unwrap().db;
        db.edit_entry(&ep, |e, _| {
            crate::db::set_field(e, "API_Key", "secret-api-99", true);
            crate::db::set_field(e, "otp", "otpauth://totp/?secret=JBSWY3DPEHPK3PXP", true);
        })
        .unwrap();
        db.attach_initial(&ep, "a.txt", b"first", true).unwrap();
        db.attach_initial(&ep, "b.txt", b"second", true).unwrap();
    }
    app.refresh();

    // Opening Entry starts cursor on Password in [NORMAL] mode.
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    let pw_idx = match &app.modal {
        Modal::Entry { fields, .. } => fields.iter().position(|f| f.name.s == "Password").unwrap(),
        _ => panic!("expected Entry modal"),
    };
    assert!(matches!(app.modal, Modal::Entry { insert: false, reveal: false, sel, .. } if sel == pw_idx));
    let s = screen(&mut app, 90, 30);
    assert!(s.contains("▶ Password:"), "Password should be highlighted by default:\n{s}");
    assert!(!s.contains("secret-api-99"), "protected custom field leaked unmasked");

    // Up selects UserName; Down moves down to custom field, TOTP, and Attachment [2].
    press(&mut app, &mut cfg, &[k(KeyCode::Up)]);
    let s_up = screen(&mut app, 90, 30);
    assert!(s_up.contains("▶ UserName:"), "Up did not move to UserName:\n{s_up}");

    // Jump to last item (Attachment [2]: b.txt, name + size) -> Enter only explains (read-only row).
    press(&mut app, &mut cfg, &[ch('G')]);
    let s_bot = screen(&mut app, 90, 30);
    assert!(s_bot.contains("▶ Attachment [2]: b.txt (6 bytes)"), "G did not highlight 2nd attachment:\n{s_bot}");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }), "Enter on an attachment left [NORMAL]");
    assert!(app.status.contains("KeePassXC"), "{}", app.status);

    // Move to custom field API_Key and press y (does not crash or reveal).
    let api_idx = match &app.modal {
        Modal::Entry { fields, .. } => fields.iter().position(|f| f.name.s == "API_Key").unwrap(),
        _ => panic!("expected Entry modal"),
    };
    if let Modal::Entry { sel, .. } = &mut app.modal {
        *sel = api_idx;
    }
    press(&mut app, &mut cfg, &[ch('y')]);
    assert!(
        app.status.contains("API_Key copied") || app.status.starts_with("clipboard:"),
        "y on custom field did not attempt copy: {}",
        app.status
    );
    // Enter on a non-attachment field enters [INSERT] on that field; Esc -> Esc closes Entry.
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::Entry { insert: true, .. }));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None));
}

/// Unified Vim Entry mode: [NORMAL] keeps protected fields sealed, `i` enters
/// [INSERT] on the highlighted field, `Esc` returns to [NORMAL] keeping edits,
/// `u` undoes, `o`+Tab adds/fills custom fields,
/// and `s` commits + saves to disk while staying in [NORMAL].
#[test]
fn unified_vim_entry_normal_insert_undo_custom_and_save() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);

    // Open Entry [NORMAL]: cursor on Password, protected field stays sealed in RAM.
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    match &app.modal {
        Modal::Entry { fields, sel, insert: false, .. } => {
            assert_eq!(fields[*sel].name.s, "Password");
            assert!(
                fields[*sel].value.s.is_empty() && fields[*sel].sealed.is_some(),
                "Password must stay sealed in NORMAL"
            );
        }
        _ => panic!("expected Entry [NORMAL]"),
    }

    // `i` enters [INSERT] on Password (unseals it), type "!9", Esc returns to [NORMAL] (re-seals it).
    press(&mut app, &mut cfg, &[ch('i')]);
    typ(&mut app, &mut cfg, "!9");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    match &app.modal {
        Modal::Entry { fields, sel, insert: false, .. } => {
            assert!(fields[*sel].value.s.is_empty() && fields[*sel].sealed.is_some(), "Password must re-seal on Esc");
            assert_eq!(fields[*sel].effective_value().as_str(), "s3cr3t-BANK!9");
        }
        _ => panic!("expected Entry [NORMAL] after Esc"),
    }
    assert!(screen(&mut app, 90, 24).contains("[NORMAL] [+]"), "dirty draft badge missing");

    // `u` in [NORMAL] undoes the Password change cleanly.
    press(&mut app, &mut cfg, &[ch('u')]);
    assert_eq!(edit_field_val(&app, "Password"), "s3cr3t-BANK");

    // `o` adds a custom field; Ctrl-U + name + Tab moves directly to its value; Ctrl-P protects it.
    press(&mut app, &mut cfg, &[ch('o'), ctrl('u')]);
    typ(&mut app, &mut cfg, "Recovery");
    press(&mut app, &mut cfg, &[k(KeyCode::Tab)]);
    typ(&mut app, &mut cfg, "code-42");
    press(&mut app, &mut cfg, &[ctrl('p'), k(KeyCode::Esc)]);
    assert_eq!(edit_field_val(&app, "Recovery"), "code-42");
    if let Modal::Entry { fields, .. } = &app.modal {
        let rf = fields.iter().find(|f| f.name.s == "Recovery").unwrap();
        assert!(rf.protected && rf.value.s.is_empty() && rf.sealed.is_some());
    }

    // `s` in [NORMAL] commits draft atomically AND writes to disk while staying in [NORMAL].
    press(&mut app, &mut cfg, &[ch('s')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }), "s should stay in Entry [NORMAL]");
    assert!(!app.file.as_ref().unwrap().dirty, "s in NORMAL did not save to disk: {}", app.status);
    let f2 = OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    let ep = f2.db.resolve_entry("Bank").unwrap();
    let ent = f2.db.entry(&ep).unwrap();
    assert_eq!(db::field(ent, "Recovery").unwrap().as_str(), "code-42");
    assert!(db::field_is_protected(ent, "Recovery"));
    assert_eq!(ent.child("History").unwrap().elems().count(), 1);
}

/// Smart otpauth:// paste replaces the template instead of doubling it, and
/// [NORMAL] immediately shows a live TOTP row from the uncommitted draft.
#[test]
fn smart_otpauth_paste_replaces_template_and_shows_live_totp() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[ch('e'), ctrl('o')]);
    paste(&mut app, "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(edit_field_val(&app, "otp"), "otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    let s = screen(&mut app, 90, 24);
    assert!(s.contains("TOTP:") && s.contains("••••••"), "live TOTP row missing in NORMAL draft:\n{s}");
}

/// HistoryItem supports arrow row selection (starting on Password) and single-key copy.
#[test]
fn history_item_selects_and_copies_old_fields() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    app.file.as_mut().unwrap().db.edit_entry(&ep, |e, _| db::set_field(e, "Password", "new-pw-2", true)).unwrap();
    app.refresh();

    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('H'), k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::HistoryItem { reveal: false, .. }));
    let s = screen(&mut app, 90, 24);
    assert!(s.contains("▶ Password:"), "HistoryItem did not start on Password:\n{s}");
    assert!(!s.contains("s3cr3t-BANK"), "HistoryItem leaked masked password");
    press(&mut app, &mut cfg, &[k(KeyCode::Up)]);
    let s_up = screen(&mut app, 90, 24);
    assert!(s_up.contains("▶ UserName:"), "Up in HistoryItem did not move to UserName:\n{s_up}");
    press(&mut app, &mut cfg, &[ch('y')]);
    assert!(
        app.status.contains("UserName copied") || app.status.starts_with("clipboard:"),
        "y in HistoryItem did not attempt copy: {}",
        app.status
    );
}

/// Browse [2FA]/[att] badges, Search Ctrl-Y/Ctrl-T,
/// Generator `y` + nested Help stack, and dirty-quit `s` (save & quit).
#[test]
fn browse_tags_search_copy_and_dirty_quit_save() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    {
        let db = &mut app.file.as_mut().unwrap().db;
        db.edit_entry(&ep, |e, _| db::set_field(e, "otp", "otpauth://totp/?secret=JBSWY3DPEHPK3PXP", true)).unwrap();
        db.attach_initial(&ep, "doc.txt", b"doc", true).unwrap();
    }
    app.mark_dirty();
    app.refresh();

    // 1. Browse list shows [2FA] and [att] tags without decrypting secrets.
    let s = screen(&mut app, 100, 24);
    assert!(s.contains("[2FA]") && s.contains("[att]"), "Browse tags missing:\n{s}");
    assert!(!s.contains("JBSWY3DPEHPK3PXP"), "TOTP secret leaked on Browse");

    // 2. Search Ctrl-Y copies Password and Ctrl-T copies TOTP without closing Search.
    press(&mut app, &mut cfg, &[ch('/')]);
    typ(&mut app, &mut cfg, "Bank");
    press(&mut app, &mut cfg, &[ctrl('y')]);
    assert!(app.search.is_some());
    assert!(
        app.status.contains("Password copied") || app.status.starts_with("clipboard:"),
        "Search Ctrl-Y failed: {}",
        app.status
    );
    press(&mut app, &mut cfg, &[ctrl('t')]);
    assert!(app.search.is_some());
    assert!(
        app.status.contains("TOTP copied") || app.status.starts_with("clipboard:"),
        "Search Ctrl-T failed: {}",
        app.status
    );
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);

    // 3. Nested Entry -> Generator -> Help -> Esc -> Generator -> y sets Password and returns to Entry.
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ctrl('g')]);
    let gen_pw = match &app.modal {
        Modal::Generator { value, into_edit: true, .. } => value.to_string(),
        _ => panic!("expected Generator"),
    };
    press(&mut app, &mut cfg, &[ch('?')]);
    assert!(matches!(app.modal, Modal::Help { under: Ctx::Generator, .. }));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::Generator { into_edit: true, .. }), "Help did not return to Generator");
    press(&mut app, &mut cfg, &[ch('y')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }), "Generator y did not return to Entry");
    assert_eq!(edit_field_val(&app, "Password"), gen_pw, "Generator y did not set Password");
    // Discard Entry draft (Esc arms, Esc discards) so we can test Browse dirty-quit `s`.
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None));

    // 4. Dirty-quit `q` -> `s` saves DB to disk and quits.
    assert!(app.file.as_ref().unwrap().dirty);
    press(&mut app, &mut cfg, &[ch('q')]);
    assert!(matches!(app.modal, Modal::Confirm { action: Action::Quit, .. }));
    press(&mut app, &mut cfg, &[ch('s')]);
    assert!(!app.file.as_ref().unwrap().dirty, "dirty-quit `s` did not save");
    assert!(app.quit, "dirty-quit `s` did not quit after successful save");
}

/// Deep-review regression: History & HistoryItem track explicit `entry_path` so
/// renaming an entry out of an active Search filter never soft-locks History or
/// inspects/restores a different entry.
#[test]
fn history_uses_explicit_entry_path_even_when_search_filters_entry_out() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let bank_path = app.db().resolve_entry("Bank").unwrap();
    // Search "Bank" -> open Entry -> edit Title to "Zebra" -> Esc -> s (commits & stays in NORMAL).
    press(&mut app, &mut cfg, &[ch('/')]);
    typ(&mut app, &mut cfg, "Bank");
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('g'), ch('i'), ctrl('u')]);
    typ(&mut app, &mut cfg, "Zebra");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('s')]);
    // Search filter "Bank" no longer matches "Zebra", so current_entry() is None!
    assert!(app.current_entry().is_none(), "expected empty search results after rename");
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }));

    // Open History: must target `bank_path` ("Zebra"), NOT soft-lock or show empty!
    press(&mut app, &mut cfg, &[ch('H')]);
    assert!(matches!(&app.modal, Modal::History { entry_path, .. } if entry_path == &bank_path));
    let hs = screen(&mut app, 100, 24);
    assert!(hs.contains("differs: Title"), "History missed renamed entry diff:\n{hs}");

    // Enter -> HistoryItem -> Esc -> History -> Esc -> returns cleanly to Zebra's Entry modal.
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(matches!(&app.modal, Modal::HistoryItem { entry_path, .. } if entry_path == &bank_path));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(&app.modal, Modal::History { entry_path, .. } if entry_path == &bank_path));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(&app.modal, Modal::Entry { path: Some(ep), insert: false, .. } if ep == &bank_path));

    // Restore old version from History -> restores "Bank" on `bank_path`.
    press(&mut app, &mut cfg, &[ch('H'), ch('R'), ch('y')]);
    let ent = app.db().entry(&bank_path).unwrap();
    assert_eq!(db::plain_field(ent, "Title"), "Bank");
    assert!(matches!(&app.modal, Modal::Entry { path: Some(ep), .. } if ep == &bank_path));
}

/// Deep-review regression: a protected Title must stay masked in the Entry border
/// (both [NORMAL] and [INSERT]) and in History, and locking must reset `reveal = false`.
#[test]
fn protected_title_masked_in_entry_and_lock_resets_reveal_without_orphaning_prompt() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    // Edit Title twice with protected values so both current entry AND history item have protected Title.
    app.file.as_mut().unwrap().db.edit_entry(&ep, |e, _| db::set_field(e, "Title", "TOP-SECRET-OLD", true)).unwrap();
    app.file.as_mut().unwrap().db.edit_entry(&ep, |e, _| db::set_field(e, "Title", "TOP-SECRET-CUR", true)).unwrap();
    app.refresh();

    // [NORMAL] masked: Entry border & body must mask protected Title.
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    let s_norm = screen(&mut app, 90, 24);
    assert!(s_norm.contains("•••••••• [NORMAL]"), "expected masked border title:\n{s_norm}");
    assert!(!s_norm.contains("TOP-SECRET-CUR"), "protected Title leaked in NORMAL:\n{s_norm}");

    // History list masks protected Title in both popup border AND history rows.
    press(&mut app, &mut cfg, &[ch('H')]);
    let s_hist = screen(&mut app, 90, 24);
    assert!(s_hist.contains("History of '••••••••'"), "History border leaked protected Title:\n{s_hist}");
    assert!(!s_hist.contains("TOP-SECRET-OLD"), "History row leaked protected old Title:\n{s_hist}");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);

    // [INSERT] starts revealed by default so the user sees what they are editing;
    // Ctrl-R toggles masking back on (and off), and lock_now() still resets reveal=false.
    press(&mut app, &mut cfg, &[ch('g'), ch('i')]);
    assert!(matches!(app.modal, Modal::Entry { reveal: true, insert: true, .. }));
    press(&mut app, &mut cfg, &[ctrl('r')]);
    let s_ins = screen(&mut app, 90, 24);
    assert!(s_ins.contains("•••••••• [INSERT]"), "expected masked INSERT border title after ^R:\n{s_ins}");

    // Type an edit in INSERT, reveal, and verify lock_now() resets reveal=false and seals all fields.
    press(&mut app, &mut cfg, &[ctrl('r'), ch('!')]);
    assert!(matches!(app.modal, Modal::Entry { reveal: true, insert: true, .. }));
    app.lock_now();
    match &app.parked_modal {
        Some(Modal::Entry { reveal, fields, .. }) => {
            assert!(!reveal, "lock_now() left reveal=true on parked Entry");
            assert!(fields[0].value.s.is_empty() && fields[0].sealed.is_some(), "protected Title not sealed on lock");
        }
        _ => panic!("expected parked Entry"),
    }
    app.unlock.pw.set(PW);
    app.try_unlock(&mut cfg);
    assert!(matches!(app.modal, Modal::Entry { reveal: false, insert: true, .. }));
    let s_after = screen(&mut app, 90, 24);
    assert!(s_after.contains("•••••••• [INSERT]"), "Title auto-revealed after unlock:\n{s_after}");

    // Locking while an empty Ex prompt sits over a pristine Entry on a clean DB must NOT park an orphan prompt.
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('s'), ch(':')]);
    assert!(matches!(app.modal, Modal::Prompt { action: Action::ExCommand, .. }));
    app.lock_now();
    assert!(app.parked.is_none() && app.parked_modal.is_none(), "orphaned child Prompt over pristine Entry");
}

/// Deep-review regression: Ctrl-P is refused on standard fields (preserving KeePassXC
/// MemoryProtection), and committing with an empty custom field via `s` refreshes the
/// modal cleanly (no permanent `[+]` dirty badge).
#[test]
fn ctrl_p_refused_on_std_fields_and_stay_open_commit_clears_empty_custom_field() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    // Password is selected by default (std + protected).
    press(&mut app, &mut cfg, &[ctrl('p')]);
    assert!(app.status.contains("custom fields"), "status={}", app.status);
    if let Modal::Entry { fields, dirty_draft, .. } = &app.modal {
        assert!(fields[2].protected, "Password protection was toggled");
        assert!(!dirty_draft, "refused Ctrl-P marked draft dirty");
    } else {
        panic!("expected Entry");
    }
    // In INSERT on Title (std + unprotected), Ctrl-P is also refused.
    press(&mut app, &mut cfg, &[ch('g'), ch('i'), ctrl('p')]);
    assert!(app.status.contains("custom fields"), "status={}", app.status);
    if let Modal::Entry { fields, .. } = &app.modal {
        assert!(!fields[0].protected, "Title protection was toggled");
    }
    // Add a custom field with an empty value, leave INSERT, press `s` (stay_open=true):
    // DB skips materializing absent empty fields, so stay_open must reload fields & clear [+].
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('o'), k(KeyCode::Esc)]);
    let s_dirty = screen(&mut app, 90, 24);
    assert!(s_dirty.contains("[+]"), "expected dirty draft tag:\n{s_dirty}");
    press(&mut app, &mut cfg, &[ch('s')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, dirty_draft: false, .. }));
    let s_clean = screen(&mut app, 90, 24);
    assert!(!s_clean.contains("[+]"), "entry stuck dirty after s:\n{s_clean}");
    // Single Esc closes immediately because the refreshed modal is pristine.
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None));
}

/// Deep-review regression: dirty Entry `q` doesn't arm Esc-discard, `:wq` in Entry saves
/// and returns to Browse without quitting the app, and `:e!` discards dirty Entry draft.
#[test]
fn entry_q_ex_wq_and_ex_e_bang_behave_consistently() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ex = |app: &mut App, cfg: &mut Config, cmd: &str| {
        press(app, cfg, &[ch(':')]);
        if let Modal::Prompt { input, .. } = &mut app.modal {
            input.set(cmd);
        }
        press(app, cfg, &[k(KeyCode::Enter)]);
    };

    // 1. `q` on dirty Entry must NOT pre-arm `esc_armed`.
    press(&mut app, &mut cfg, &[ch('e')]);
    typ(&mut app, &mut cfg, "-edit");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('q')]);
    assert!(!app.esc_armed, "q armed esc_armed");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::Entry { .. }) && app.esc_armed, "first Esc after q must only arm");

    // 2. `:e!` discards dirty Entry draft even when disk file is unchanged.
    ex(&mut app, &mut cfg, "e!");
    assert!(matches!(app.modal, Modal::None), ":e! left dirty Entry modal open");
    assert!(app.status.contains("Draft discarded"), "status={}", app.status);

    // 3. `:wq` from Entry commits, closes Entry to Browse, saves to disk, and does NOT quit app.
    press(&mut app, &mut cfg, &[ch('e')]);
    typ(&mut app, &mut cfg, "-saved");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    ex(&mut app, &mut cfg, "wq");
    assert!(matches!(app.modal, Modal::None), ":wq did not close Entry to Browse");
    assert!(!app.quit && !app.quit_after_save, ":wq from Entry must not quit the whole app");
    assert!(!app.file.as_ref().unwrap().dirty, ":wq did not save to disk");
    assert!(app.entries.iter().any(|e| e.title == "Bank-saved"));
}

/// Deep-review regression: non-mutating keys (Ctrl-A, no-op Backspace, `r`->Esc, Ctrl-O on
/// existing TOTP) never clobber `undo`, and `TimeOtp-Secret-Base32` jumps without shadowing `otp`.
#[test]
fn non_mutating_keys_preserve_undo_and_timeotp_jumps_without_shadowing() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    app.file
        .as_mut()
        .unwrap()
        .db
        .edit_entry(&ep, |e, _| db::set_field(e, "TimeOtp-Secret-Base32", "JBSWY3DPEHPK3PXP", true))
        .unwrap();
    app.refresh();

    // Edit Title -> Esc -> enter INSERT -> run non-mutating keys -> Esc -> u must still undo Title edit!
    press(&mut app, &mut cfg, &[ch('e')]);
    typ(&mut app, &mut cfg, "2");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert_eq!(edit_field_val(&app, "Title"), "Bank2");
    // Enter INSERT on Title, hit Ctrl-A then Backspace at col 0 (no-op!), then Ctrl-O (jumps to existing TimeOtp).
    press(&mut app, &mut cfg, &[ch('i'), ctrl('a'), k(KeyCode::Backspace), ctrl('o')]);
    if let Modal::Entry { fields, sel, .. } = &app.modal {
        assert_eq!(fields[*sel].name.s, "TimeOtp-Secret-Base32", "Ctrl-O did not jump to TimeOtp-Secret-Base32");
        assert!(!fields.iter().any(|f| f.name.s == "otp"), "Ctrl-O added shadowing otp");
    } else {
        panic!("expected Entry");
    }
    // Leave INSERT, press `r` on custom TimeOtp field then immediately Esc without typing.
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('r'), k(KeyCode::Esc)]);
    // `u` must still undo the earlier Title -> "Bank2" edit!
    press(&mut app, &mut cfg, &[ch('u')]);
    assert_eq!(edit_field_val(&app, "Title"), "Bank", "non-mutating keys clobbered undo");
}

/// Cancelling attachment removal returns to the entry and leaves the attachment in place.
#[test]
fn attachment_remove_cancel_returns_to_entry() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    app.file.as_mut().unwrap().db.attach_initial(&ep, "old.jpg", b"\xff\xd8bytes", true).unwrap();
    app.refresh();

    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('G'), ch('d')]);
    assert!(matches!(app.modal, Modal::Confirm { action: Action::RemoveAttachment(..), .. }));
    press(&mut app, &mut cfg, &[ch('n')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }), "cancel did not return to Entry");
    let names: Vec<String> =
        app.db().attachments(app.db().entry(&ep).unwrap()).into_iter().map(|(n, _, _)| n).collect();
    assert_eq!(names, vec!["old.jpg"]);
}

/// Deep-review regression: `entry_has_totp` handles empty protected fields, HOTP URIs, and
/// protected `TOTP Settings`; `Protected::ct_eq` fast path & cross-nonce compare both work.
#[test]
fn entry_has_totp_edge_cases_and_protected_ct_eq() {
    let mut e1 = crate::xml::Element::new("Entry");
    db::set_field(&mut e1, "otp", "", true);
    assert!(!db::entry_has_totp(&e1), "empty protected otp falsely marked as TOTP");

    let mut e2 = crate::xml::Element::new("Entry");
    db::set_field(&mut e2, "otp", "otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP&counter=1", false);
    assert!(!db::entry_has_totp(&e2), "unprotected HOTP URI falsely marked as TOTP");

    let mut e3 = crate::xml::Element::new("Entry");
    db::set_field(&mut e3, "TOTP Seed", "JBSWY3DPEHPK3PXP", true);
    db::set_field(&mut e3, "TOTP Settings", "30;6", true);
    assert!(db::entry_has_totp(&e3), "protected TOTP Settings not detected as TOTP");

    let p1 = crate::secret::Protected::from_str("secret-value");
    let p1_clone = p1.clone();
    let p2 = crate::secret::Protected::from_str("secret-value");
    let p3 = crate::secret::Protected::from_str("other-value!");
    assert!(p1.ct_eq(&p1_clone), "same-nonce fast path failed");
    assert!(p1.ct_eq(&p2), "cross-nonce equal compare failed");
    assert!(!p1.ct_eq(&p3), "different secret compared equal");
}
