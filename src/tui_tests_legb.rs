use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use ratatui::backend::TestBackend;

const PW: &str = "legb-pw";

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("b.kdbx");
    let kdf = crate::kdf::Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 };
    crate::store::create_new(&p, "LegB", CompositeKey::new().with_password(PW.as_bytes()), kdf).unwrap();
    let mut f = OpenFile::open(&p, CompositeKey::new().with_password(PW.as_bytes()), &crate::kdf::KdfLimits::default())
        .unwrap();
    let root = f.db.root_group_path().unwrap();
    f.db.add_entry(&root, &[("Title", "Bank"), ("UserName", "alice"), ("Password", "pw-BANK")]).unwrap();
    f.save().unwrap();
    (d, p)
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
fn draw_at(app: &mut App, w: u16, h: u16) -> String {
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
    let args = KeyArgs { no_remember: true, ..Default::default() };
    let mut app = App::new(p, &args, &Config::default(), Unlock::new("", vec![], vec![], 0));
    app.theme = Theme { mono: true };
    let mut cfg = Config::default();
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert!(app.file.is_some(), "unlock failed: {:?}", app.unlock.error);
    (app, cfg)
}
fn field_val(app: &App, name: &str) -> Option<String> {
    match &app.modal {
        Modal::Entry { fields, .. } => {
            fields.iter().find(|f| f.name.s == name).map(|f| f.effective_value().as_str().to_string())
        }
        _ => None,
    }
}

/// B-F1 regression: two INSERT bursts, then `u u` in [NORMAL].
/// The first `u` undoes burst 2; the second `u` (no snapshot left) silently
/// reverted the WHOLE draft incl. burst 1, with no undo back.
#[test]
fn legb_second_u_keeps_draft() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]); // NORMAL on Password
                                                     // burst 1: UserName
    press(&mut app, &mut cfg, &[ch('g'), k(KeyCode::Down), ch('i')]);
    typ(&mut app, &mut cfg, "-one");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    // burst 2: Title
    press(&mut app, &mut cfg, &[ch('g'), ch('i')]);
    typ(&mut app, &mut cfg, "-two");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert_eq!(field_val(&app, "UserName").as_deref(), Some("alice-one"));
    assert_eq!(field_val(&app, "Title").as_deref(), Some("Bank-two"));
    press(&mut app, &mut cfg, &[ch('u')]);
    assert_eq!(field_val(&app, "Title").as_deref(), Some("Bank"), "first u undoes burst 2");
    assert_eq!(field_val(&app, "UserName").as_deref(), Some("alice-one"));
    press(&mut app, &mut cfg, &[ch('u')]);
    // Fixed: the second `u` keeps the draft.
    assert_eq!(field_val(&app, "UserName").as_deref(), Some("alice-one"));
    assert!(app.status.contains("Nothing more to undo"), "{}", app.status);
}

/// Lock in [INSERT] with a dirty protected field: protected plaintext is
/// wiped from the parked form, reveal is reset, and unlock resumes the exact draft.
#[test]
fn legb_lock_in_insert_seals_wipes_and_resumes_draft() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('v'), ch('i')]); // reveal on, INSERT on Password
    typ(&mut app, &mut cfg, "-NEW");
    press(&mut app, &mut cfg, &[ctrl('l')]);
    assert!(app.file.is_none() && app.parked.is_some());
    match &app.parked_modal {
        Some(Modal::Entry { fields, reveal, insert: true, .. }) => {
            assert!(!*reveal);
            for f in fields.iter().filter(|f| f.protected) {
                assert!(f.value.s.is_empty(), "protected plaintext left in parked field {}", f.name.s);
            }
        }
        _ => panic!("draft not parked"),
    }
    let scr = draw_at(&mut app, 90, 24);
    assert!(!scr.contains("pw-BANK"), "secret on lock screen");
    typ(&mut app, &mut cfg, PW);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert_eq!(field_val(&app, "Password").as_deref(), Some("pw-BANK-NEW"));
    press(&mut app, &mut cfg, &[ctrl('s')]);
    assert!(app.file.as_ref().unwrap().dirty);
}

/// Every reload path refuses while a draft is dirty; only `:e!` / `:q!` discard.
#[test]
fn legb_reload_paths_refuse_with_dirty_draft() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ex = |app: &mut App, cfg: &mut Config, cmd: &str| {
        press(app, cfg, &[ch(':')]);
        if let Modal::Prompt { input, .. } = &mut app.modal {
            input.set(cmd);
        }
        press(app, cfg, &[k(KeyCode::Enter)]);
    };
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('i')]);
    typ(&mut app, &mut cfg, "-draft");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    for (name, f) in [
        (
            "ctrl-r",
            &mut (|a: &mut App, c: &mut Config| press(a, c, &[ctrl('r')])) as &mut dyn FnMut(&mut App, &mut Config),
        ),
        (":e", &mut |a: &mut App, c: &mut Config| ex(a, c, "e")),
        (":q", &mut |a: &mut App, c: &mut Config| ex(a, c, "q")),
        ("q", &mut |a: &mut App, c: &mut Config| press(a, c, &[ch('q')])),
        ("ctrl-c", &mut |a: &mut App, c: &mut Config| press(a, c, &[ctrl('c'), ctrl('c'), ctrl('c')])),
        ("F5-in-normal", &mut |a: &mut App, c: &mut Config| press(a, c, &[k(KeyCode::F(5)), k(KeyCode::Esc)])),
    ] {
        f(&mut app, &mut cfg);
        assert_eq!(field_val(&app, "Password").as_deref(), Some("pw-BANK-draft"), "draft lost via {name}");
        app.esc_armed = false;
    }
}

/// Deterministic key-fuzz of the Entry modal (no clipboard / lock / quit keys),
/// rendering after every key at two sizes: no panic allowed.
#[test]
fn legb_entry_modal_key_fuzz_never_panics() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let keys: Vec<KeyEvent> = vec![
        k(KeyCode::Enter),
        k(KeyCode::Esc),
        k(KeyCode::Down),
        k(KeyCode::Up),
        k(KeyCode::Tab),
        k(KeyCode::BackTab),
        k(KeyCode::Backspace),
        k(KeyCode::Delete),
        k(KeyCode::Left),
        k(KeyCode::Right),
        k(KeyCode::Home),
        k(KeyCode::End),
        k(KeyCode::PageDown),
        k(KeyCode::PageUp),
        k(KeyCode::F(2)),
        k(KeyCode::F(6)),
        k(KeyCode::F(7)),
        k(KeyCode::F(8)),
        k(KeyCode::F(9)),
        k(KeyCode::F(10)),
        ch('i'),
        ch('a'),
        ch('o'),
        ch('d'),
        ch('X'),
        ch('u'),
        ch('g'),
        ch('G'),
        ch('j'),
        ch('k'),
        ch('r'),
        ch('v'),
        ch('H'),
        ch('?'),
        ch('漢'),
        ch('😀'),
        ch('\u{301}'),
        ch('x'),
        ctrl('n'),
        ctrl('d'),
        ctrl('o'),
        ctrl('p'),
        ctrl('x'),
        ctrl('u'),
        ctrl('w'),
        ctrl('k'),
        ctrl('h'),
        ctrl('j'),
        ctrl('g'),
        ctrl('s'),
        ctrl('r'),
        ev(KeyCode::Char('r'), KeyModifiers::ALT),
        ev(KeyCode::Enter, KeyModifiers::ALT),
    ];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for step in 0..6000u32 {
        if matches!(app.modal, Modal::None) {
            press(&mut app, &mut cfg, &[if step % 2 == 0 { k(KeyCode::Enter) } else { ch('o') }]);
        }
        if step % 211 == 0 {
            paste(&mut app, "pasted\r\n多字节\u{0}\u{1b}[31m");
        }
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let kv = keys[(seed % keys.len() as u64) as usize];
        press(&mut app, &mut cfg, &[kv]);
        // Close confirms/prompts/help/settings/generator so the fuzz stays in Entry.
        if matches!(
            app.modal,
            Modal::Confirm { .. }
                | Modal::Prompt { .. }
                | Modal::Help { .. }
                | Modal::Generator { .. }
                | Modal::FileSettings { .. }
                | Modal::History { .. }
                | Modal::HistoryItem { .. }
        ) && seed % 3 == 0
        {
            press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
        }
        if step % 7 == 0 {
            let _ = draw_at(&mut app, 80, 24);
            let _ = draw_at(&mut app, 20, 6);
        }
        app.esc_armed = app.esc_armed && seed % 5 != 0;
    }
}

// ---- key pins (2026-12-28): today's save / quit / lock / delete key behaviour ----

fn ex(app: &mut App, cfg: &mut Config, cmd: &str) {
    press(app, cfg, &[ch(':')]);
    if let Modal::Prompt { input, .. } = &mut app.modal {
        input.set(cmd);
    }
    press(app, cfg, &[k(KeyCode::Enter)]);
}
fn dirty(app: &App) -> bool {
    app.file.as_ref().unwrap().dirty
}
/// Entry [NORMAL] with an edited Password draft.
fn with_draft(p: &Path) -> (App, Config) {
    let (mut app, mut cfg) = unlocked(p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('i'), ch('x'), k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }));
    (app, cfg)
}

#[test]
fn pin_entry_normal_f10_keeps_in_memory_ctrl_s_and_w_write_disk() {
    let (_d, p) = fixture();
    let before = std::fs::read(&p).unwrap();
    let (mut app, mut cfg) = with_draft(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::F(10))]);
    assert!(matches!(app.modal, Modal::None) && dirty(&app), "{}", app.status);
    assert!(app.status.contains("unsaved"), "{}", app.status);
    assert_eq!(std::fs::read(&p).unwrap(), before, "F10 wrote the file");
    // Browse Ctrl-S writes the disk
    press(&mut app, &mut cfg, &[ctrl('s')]);
    assert!(!dirty(&app), "{}", app.status);
    let saved = std::fs::read(&p).unwrap();
    assert_ne!(saved, before);
    // Entry [NORMAL] Ctrl-S: commit + disk write, entry stays open
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('i'), ch('y'), k(KeyCode::Esc), ctrl('s')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && !dirty(&app), "{}", app.status);
    let saved2 = std::fs::read(&p).unwrap();
    assert_ne!(saved2, saved);
    // :w with a draft commits and saves; :q! in the Entry discards the draft only
    press(&mut app, &mut cfg, &[ch('i'), ch('z'), k(KeyCode::Esc)]);
    ex(&mut app, &mut cfg, "w");
    assert!(!dirty(&app) && std::fs::read(&p).unwrap() != saved2, "{}", app.status);
    assert_eq!(field_val(&app, "Password").as_deref(), Some("pw-BANKxyz"));
    press(&mut app, &mut cfg, &[ch('i'), ch('!'), k(KeyCode::Esc)]);
    ex(&mut app, &mut cfg, "q!");
    assert!(matches!(app.modal, Modal::None) && !app.quit && !dirty(&app), "{}", app.status);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert_eq!(field_val(&app, "Password").as_deref(), Some("pw-BANKxyz"));
}

#[test]
fn pin_search_ctrl_s_and_quit_confirm_ctrl_s_f10_never_save_or_quit() {
    let (_d, p) = fixture();
    let before = std::fs::read(&p).unwrap();
    let (mut app, mut cfg) = unlocked(&p);
    app.mark_dirty();
    press(&mut app, &mut cfg, &[ch('/'), ch('b'), ctrl('s')]);
    assert_eq!(app.search.as_ref().map(|s| s.s.as_str()), Some("b"));
    assert!(dirty(&app));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    for key in [ctrl('s'), k(KeyCode::F(10))] {
        press(&mut app, &mut cfg, &[ch('q')]);
        assert!(matches!(app.modal, Modal::Confirm { .. }));
        press(&mut app, &mut cfg, &[key]);
        assert!(matches!(app.modal, Modal::None) && !app.quit && dirty(&app), "{}", app.status);
    }
    ex(&mut app, &mut cfg, "q");
    assert!(!app.quit && app.status.contains("Unsaved"), "{}", app.status);
    ex(&mut app, &mut cfg, "q!");
    assert!(app.quit);
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

#[test]
fn pin_shift_l_is_text_in_insert_and_search_ctrl_n_p_move() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('i'), ch('L')]);
    assert!(app.file.is_some(), "L locked in INSERT");
    assert_eq!(field_val(&app, "Password").as_deref(), Some("pw-BANKL"));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc), k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None));
    let root = app.db().root_group_path().unwrap();
    app.file.as_mut().unwrap().db.add_entry(&root, &[("Title", "Bank2")]).unwrap();
    app.refresh();
    press(&mut app, &mut cfg, &[ch('/'), ch('b')]);
    assert_eq!(app.esel.selected(), Some(0));
    press(&mut app, &mut cfg, &[ctrl('n')]);
    assert_eq!(app.esel.selected(), Some(1));
    press(&mut app, &mut cfg, &[ctrl('p')]);
    assert_eq!(app.esel.selected(), Some(0));
    assert_eq!(app.search.as_ref().map(|s| s.s.as_str()), Some("b"));
}

#[test]
fn pin_delete_confirm_s_cancels_and_dd_guard_is_300ms() {
    let (_d, p) = fixture();
    let before = std::fs::read(&p).unwrap();
    let (mut app, mut cfg) = unlocked(&p);
    let n = app.entries.len();
    press(&mut app, &mut cfg, &[ch('d'), ch('s')]);
    assert!(matches!(app.modal, Modal::None) && app.entries.len() == n && !dirty(&app), "{}", app.status);
    assert_eq!(std::fs::read(&p).unwrap(), before);
    // an aged confirm: the second `d` cancels
    press(&mut app, &mut cfg, &[ch('d')]);
    if let Modal::Confirm { opened_at, .. } = &mut app.modal {
        *opened_at -= Duration::from_millis(400);
    }
    press(&mut app, &mut cfg, &[ch('d')]);
    assert!(matches!(app.modal, Modal::None) && app.entries.len() == n);
    // `dd` inside 300 ms keeps the confirm open; `y` still needed
    press(&mut app, &mut cfg, &[ch('d'), ch('d')]);
    assert!(matches!(app.modal, Modal::Confirm { .. }));
    press(&mut app, &mut cfg, &[ch('y')]);
    assert!(app.status.contains("Recycle Bin") && dirty(&app), "{}", app.status);
}

#[test]
fn pin_custom_field_delete_keys_in_insert_and_normal() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    app.file.as_mut().unwrap().db.add_attachment(&ep, "note.txt", b"hello", false).unwrap();
    app.refresh();
    // INSERT Ctrl-D on a standard field: nothing happens
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('i'), ctrl('d')]);
    assert_eq!(field_val(&app, "Password").as_deref(), Some("pw-BANK"));
    assert!(matches!(app.modal, Modal::Entry { insert: true, undo: None, .. }));
    // add custom field "New fieldpin" = 1 and write it to disk
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('o')]);
    typ(&mut app, &mut cfg, "pin");
    press(&mut app, &mut cfg, &[k(KeyCode::Tab), ch('1'), k(KeyCode::Esc), ch('s')]);
    assert!(!dirty(&app), "{}", app.status);
    assert_eq!(field_val(&app, "New fieldpin").as_deref(), Some("1"));
    // NORMAL `d` on it: removed at once (no confirm), `u` restores
    press(&mut app, &mut cfg, &[ch('d')]);
    assert!(matches!(app.modal, Modal::Entry { insert: false, .. }) && field_val(&app, "New fieldpin").is_none());
    assert!(app.status.contains("Removed custom field 'New fieldpin'"), "{}", app.status);
    press(&mut app, &mut cfg, &[ch('u'), k(KeyCode::Down)]); // `u` leaves the cursor one row up
    assert_eq!(field_val(&app, "New fieldpin").as_deref(), Some("1"));
    // NORMAL `X` on a field row: asks about the first attachment, field untouched
    press(&mut app, &mut cfg, &[ch('X')]);
    assert!(matches!(app.modal, Modal::Confirm { .. }), "{}", app.status);
    press(&mut app, &mut cfg, &[ch('n')]);
    assert_eq!(field_val(&app, "New fieldpin").as_deref(), Some("1"));
    // INSERT Ctrl-D: removed at once; one typed char later Ctrl-Z x2 does not bring it back
    press(&mut app, &mut cfg, &[ch('i'), ctrl('d')]);
    assert!(field_val(&app, "New fieldpin").is_none());
    press(&mut app, &mut cfg, &[ch('z'), ctrl('z'), ctrl('z')]);
    assert!(field_val(&app, "New fieldpin").is_none() && app.status.contains("Nothing to undo"), "{}", app.status);
    // ... but the draft is still discardable: the entry in the DB keeps the field
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc), k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None) && !dirty(&app), "{}", app.status);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert_eq!(field_val(&app, "New fieldpin").as_deref(), Some("1"));
}

#[test]
fn pin_file_settings_enter_is_a_hint_and_s_writes_the_file() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    // one real save first, so the vault has its one backup
    press(&mut app, &mut cfg, &[ch('S'), ch('s')]);
    assert!(matches!(app.modal, Modal::None), "{}", app.status);
    let bak = p.with_file_name("b.kdbx.kpt.bak");
    let before = std::fs::read(&p).unwrap();
    let bak_before = std::fs::read(&bak).expect("first save left a backup");
    assert_ne!(bak_before, before);
    press(&mut app, &mut cfg, &[ch('S')]);
    assert!(matches!(app.modal, Modal::FileSettings { .. }));
    // stray Enter, nothing changed: no rewrite, the one backup is not rotated
    press(&mut app, &mut cfg, &[k(KeyCode::Enter)]);
    assert_eq!(std::fs::read(&p).unwrap(), before, "Enter wrote the file");
    assert_eq!(std::fs::read(&bak).unwrap(), bak_before, "Enter rotated the backup");
    press(&mut app, &mut cfg, &[k(KeyCode::Right), k(KeyCode::Enter)]);
    assert!(matches!(app.modal, Modal::FileSettings { .. }) && !dirty(&app));
    assert_eq!(app.status, "Press s to save now, a to apply");
    assert_eq!(std::fs::read(&p).unwrap(), before, "Enter wrote the file");
    press(&mut app, &mut cfg, &[k(KeyCode::Esc)]);
    assert!(matches!(app.modal, Modal::None) && !dirty(&app));
    assert_eq!(std::fs::read(&p).unwrap(), before);
    press(&mut app, &mut cfg, &[ch('S'), ch('s')]);
    assert!(matches!(app.modal, Modal::None), "{}", app.status);
    assert_ne!(std::fs::read(&p).unwrap(), before, "{}", app.status);
    assert_eq!(std::fs::read(&bak).unwrap(), before, "s keeps the previous file as the backup");
    // read-only vault: Enter gives the read-only warning, not the "press s" hint
    app.file.as_mut().unwrap().read_only = true;
    let saved = std::fs::read(&p).unwrap();
    press(&mut app, &mut cfg, &[ch('S'), k(KeyCode::Enter)]);
    assert!(app.status.contains("Read-only") && !app.status.contains("Press s"), "{}", app.status);
    press(&mut app, &mut cfg, &[ch('s')]);
    assert!(matches!(app.modal, Modal::FileSettings { .. }) && app.status.contains("Read-only"), "{}", app.status);
    assert_eq!(std::fs::read(&p).unwrap(), saved, "read-only s wrote the file");
}

/// Patch 01: INSERT Ctrl-D says what it removed; an immediate Ctrl-Z brings it back.
/// The help table tells Ctrl-S (disk) and F10 (memory) apart in Entry [NORMAL].
#[test]
fn insert_ctrl_d_reports_removed_field_and_help_rows_are_truthful() {
    let (_d, p) = fixture();
    let before = std::fs::read(&p).unwrap();
    let (mut app, mut cfg) = unlocked(&p);
    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('o')]);
    typ(&mut app, &mut cfg, "pin");
    press(&mut app, &mut cfg, &[k(KeyCode::Tab), ch('1'), ctrl('d')]);
    assert!(field_val(&app, "New fieldpin").is_none());
    assert_eq!(app.status, "Removed custom field 'New fieldpin' (^Z now to undo)");
    press(&mut app, &mut cfg, &[ctrl('z')]);
    assert_eq!(field_val(&app, "New fieldpin").as_deref(), Some("1"));
    press(&mut app, &mut cfg, &[k(KeyCode::Esc), k(KeyCode::Esc), k(KeyCode::Esc), k(KeyCode::Enter), ch('?')]);
    let help = draw_at(&mut app, 120, 60);
    for row in ["save to disk, same as s", "keep in memory & close", "delete field now (u undoes)", "Ctrl-L"] {
        assert!(help.contains(row), "help lacks {row:?}:\n{help}");
    }
    assert!(!help.contains("save disk / keep in memory"));
    // the help filter "Ctrl-S" must find the Entry [NORMAL] row too
    assert!(KEYMAP.iter().any(|b| b.keys.contains("Ctrl-S") && b.ctx.iter().any(|c| matches!(c, Ctx::View))));
    assert_eq!(std::fs::read(&p).unwrap(), before);
}

#[test]
fn tui_sanitizes_control_and_bidi_across_insert_status_confirm_prompt_and_settings() {
    let (_d, p) = fixture();
    let (mut app, mut cfg) = unlocked(&p);
    let ep = app.current_entry().unwrap().path.clone();
    let nasty_name = "k\u{009B}31m\u{202E}x";
    let nasty_val = "v\u{009D}52;c;YQ==\u{009C}\u{202E}end";
    app.file
        .as_mut()
        .unwrap()
        .db
        .edit_entry(&ep, |e, _| db::set_field(e, nasty_name, nasty_val, false))
        .unwrap();
    app.refresh();

    let assert_clean = |screen: &str, ctx: &str| {
        for bad in ['\x1b', '\u{009B}', '\u{009D}', '\u{009C}', '\u{202E}'] {
            assert!(!screen.contains(bad), "{ctx} leaked raw {bad:?}:\n{screen}");
        }
    };

    press(&mut app, &mut cfg, &[k(KeyCode::Enter), ch('i')]);
    let scr = draw_at(&mut app, 120, 30);
    assert_clean(&scr, "Entry [INSERT] unfocused custom");
    assert!(scr.contains("\\u{9b}"), "{scr}");
    assert!(scr.contains("\\u{202e}"), "{scr}");

    let inp = Input::new("a\u{009B}b");
    assert_eq!(inp.render(false), "a\\u{9b}b");
    assert_eq!(inp.cursor_x(false), "a\\u{9b}b".len() as u16);

    press(&mut app, &mut cfg, &[k(KeyCode::Esc), ch('G'), ch('d')]);
    assert!(app.status.contains("\\u{9b}") && !app.status.contains('\u{009B}'), "{}", app.status);
    app.clip_left = Some((nasty_name.into(), 5));
    app.say(Level::Warn, format!("raw {nasty_name} \x1b[31m"));
    assert_clean(&draw_at(&mut app, 120, 30), "Status bar & clip_left");

    app.confirm(format!("Danger {nasty_name} \x1b]0;pwn\x07"), Action::Quit, true);
    assert_clean(&draw_at(&mut app, 120, 30), "Modal::Confirm");

    app.modal = Modal::Prompt {
        title: format!("Title {nasty_name} \x1b[2J"),
        input: Input::new(nasty_val),
        action: Action::ExCommand,
    };
    assert_clean(&draw_at(&mut app, 120, 30), "Modal::Prompt");

    app.modal = Modal::Help { scroll: 0, filter: Input::new(nasty_val), under: Ctx::Entries };
    assert_clean(&draw_at(&mut app, 120, 30), "Modal::Help");

    app.modal = Modal::None;
    app.file.as_mut().unwrap().path = p.with_file_name("v\x1b]0;x\x07\u{202E}.kdbx");
    press(&mut app, &mut cfg, &[ch('S')]);
    assert_clean(&draw_at(&mut app, 120, 30), "Modal::FileSettings");
}
