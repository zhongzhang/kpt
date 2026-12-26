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
