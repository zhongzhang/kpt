//! Interactive TUI (ratatui + crossterm, alternate screen so nothing reaches
//! the terminal scrollback).
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::{execute, terminal};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use zeroize::{Zeroize, Zeroizing};

use crate::cli::KeyArgs;
use crate::clock::MonoTime;
use crate::config::{Config, DbPrefs};
use crate::db::{self, EntryRef, GroupRef};
use crate::error::{Error, Result};
use crate::keys::CompositeKey;
use crate::store::OpenFile;
use crate::yubikey::{self, KeySlot};

// ---------------------------------------------------------------------------
// small line editor
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Input {
    s: String,
    cur: usize, // char index
}
impl Drop for Input {
    fn drop(&mut self) {
        self.s.zeroize();
    }
}
impl Input {
    fn new(s: &str) -> Self {
        Input { s: s.to_string(), cur: s.chars().count() }
    }
    /// Grows the buffer ourselves so the old allocation is zeroized instead of
    /// being freed with secret bytes still in it.
    fn reserve(&mut self, extra: usize) {
        if self.s.len() + extra > self.s.capacity() {
            let mut n = String::with_capacity((self.s.capacity() * 2).max(64) + extra);
            n.push_str(&self.s);
            self.s.zeroize();
            self.s = n;
        }
    }
    fn byte(&self, ci: usize) -> usize {
        self.s.char_indices().nth(ci).map(|(b, _)| b).unwrap_or(self.s.len())
    }
    fn wipe_spare(&mut self) {
        unsafe {
            self.s.as_mut_vec().spare_capacity_mut().zeroize();
        }
    }
    fn set(&mut self, s: &str) {
        self.s.zeroize();
        self.s = s.to_string();
        self.cur = s.chars().count();
    }
    /// Inserts pasted text literally (bracketed paste): TAB, Enter and Esc are
    /// text, never keys. CR/LF become a newline in multiline fields and are
    /// dropped in single-line ones; other control characters are dropped.
    fn paste(&mut self, text: &str, multiline: bool) {
        // one zeroized chunk, one insert: linear in the paste size, no plain copies
        let mut add = Zeroizing::new(String::with_capacity(text.len()));
        let mut n = 0;
        let mut it = text.chars().peekable();
        while let Some(c) = it.next() {
            let c = match c {
                '\r' if it.peek() == Some(&'\n') => continue,
                '\r' | '\n' if multiline => '\n',
                '\t' => '\t',
                c if c.is_control() => continue,
                c => c,
            };
            add.push(c);
            n += 1;
        }
        self.reserve(add.len());
        let b = self.byte(self.cur);
        self.s.insert_str(b, &add);
        self.cur += n;
    }
    /// Returns true if the key was consumed.
    fn key(&mut self, k: &KeyEvent, multiline: bool) -> bool {
        let n = self.s.chars().count();
        match k.code {
            KeyCode::Char(c) if k.modifiers.contains(KeyModifiers::CONTROL) => match c {
                'a' => self.cur = 0,
                'e' => self.cur = n,
                'u' => {
                    let b = self.byte(self.cur);
                    self.s.replace_range(..b, "");
                    self.wipe_spare();
                    self.cur = 0;
                }
                'h' if self.cur > 0 => {
                    let b = self.byte(self.cur - 1);
                    self.s.remove(b);
                    self.wipe_spare();
                    self.cur -= 1;
                }
                'h' => {}
                'j' if multiline => {
                    self.reserve(1);
                    let b = self.byte(self.cur);
                    self.s.insert(b, '\n');
                    self.cur += 1;
                }
                'k' => {
                    let b = self.byte(self.cur);
                    self.s.truncate(b);
                    self.wipe_spare();
                }
                'w' => self.delete_ws_word_left(),
                _ => return false,
            },
            KeyCode::Char(c) if k.modifiers.contains(KeyModifiers::ALT) => match c {
                'b' | 'B' => self.move_word_left(),
                'f' | 'F' => self.move_word_right(),
                _ => return false,
            },
            KeyCode::Char(c) => {
                self.reserve(c.len_utf8());
                let b = self.byte(self.cur);
                self.s.insert(b, c);
                self.cur += 1;
            }
            KeyCode::Enter if multiline && k.modifiers.contains(KeyModifiers::ALT) => {
                self.reserve(1);
                let b = self.byte(self.cur);
                self.s.insert(b, '\n');
                self.cur += 1;
            }
            KeyCode::Backspace if k.modifiers.contains(KeyModifiers::ALT) => {
                self.delete_word_left();
            }
            KeyCode::Backspace if self.cur > 0 => {
                let b = self.byte(self.cur - 1);
                self.s.remove(b);
                self.wipe_spare();
                self.cur -= 1;
            }
            KeyCode::Delete if self.cur < n => {
                let b = self.byte(self.cur);
                self.s.remove(b);
                self.wipe_spare();
            }
            KeyCode::Left if k.modifiers.contains(KeyModifiers::ALT) => self.move_word_left(),
            KeyCode::Right if k.modifiers.contains(KeyModifiers::ALT) => self.move_word_right(),
            KeyCode::Left => self.cur = self.cur.saturating_sub(1),
            KeyCode::Right => self.cur = (self.cur + 1).min(n),
            KeyCode::Home => self.cur = 0,
            KeyCode::End => self.cur = n,
            _ => return false,
        }
        true
    }
    fn word_left_pos(&self) -> usize {
        let prefix = &self.s[..self.byte(self.cur)];
        let mut i = self.cur;
        let mut it = prefix.chars().rev().peekable();
        while it.peek().is_some_and(|c| !c.is_alphanumeric()) {
            it.next();
            i -= 1;
        }
        while it.peek().is_some_and(|c| c.is_alphanumeric()) {
            it.next();
            i -= 1;
        }
        i
    }
    fn move_word_left(&mut self) {
        self.cur = self.word_left_pos();
    }
    fn move_word_right(&mut self) {
        let suffix = &self.s[self.byte(self.cur)..];
        let mut i = self.cur;
        let mut it = suffix.chars().peekable();
        while it.peek().is_some_and(|c| c.is_alphanumeric()) {
            it.next();
            i += 1;
        }
        while it.peek().is_some_and(|c| !c.is_alphanumeric()) {
            it.next();
            i += 1;
        }
        self.cur = i;
    }
    fn delete_word_left(&mut self) {
        let i = self.word_left_pos();
        let (a, b) = (self.byte(i), self.byte(self.cur));
        self.s.replace_range(a..b, "");
        self.wipe_spare();
        self.cur = i;
    }
    fn delete_ws_word_left(&mut self) {
        let prefix = &self.s[..self.byte(self.cur)];
        let mut i = self.cur;
        let mut it = prefix.chars().rev().peekable();
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
            i -= 1;
        }
        while it.peek().is_some_and(|c| !c.is_whitespace()) {
            it.next();
            i -= 1;
        }
        let (a, b) = (self.byte(i), self.byte(self.cur));
        self.s.replace_range(a..b, "");
        self.wipe_spare();
        self.cur = i;
    }
    fn cursor_x(&self, masked: bool) -> u16 {
        let w: usize = if masked {
            self.cur
        } else {
            self.s
                .chars()
                .take(self.cur)
                .map(|c| {
                    if c == '\n' {
                        1
                    } else {
                        let mut b = [0u8; 4];
                        crate::cli::term_safe_line(c.encode_utf8(&mut b), true).width()
                    }
                })
                .sum()
        };
        u16::try_from(w).unwrap_or(u16::MAX)
    }
    fn render(&self, masked: bool) -> String {
        if masked {
            "•".repeat(self.s.chars().count())
        } else {
            let nl = Zeroizing::new(self.s.replace('\n', "⏎"));
            crate::cli::term_safe_line(&nl, true).into_owned()
        }
    }
}

// ---------------------------------------------------------------------------
// theme (works on light and dark terminals; NO_COLOR => mono)
// ---------------------------------------------------------------------------

/// Only ANSI-16 colours plus bold/reverse, so both light and dark terminal
/// palettes stay readable; `NO_COLOR` (no-color.org) drops colour entirely and
/// every state also carries a text/glyph marker, never colour alone.
#[derive(Clone, Copy, Debug)]
struct Theme {
    mono: bool,
}
impl Theme {
    fn detect() -> Self {
        Theme { mono: std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) }
    }
    fn accent(self) -> Style {
        if self.mono {
            Style::new().bold()
        } else {
            Style::new().cyan()
        }
    }
    fn warn(self) -> Style {
        if self.mono {
            Style::new().bold()
        } else {
            Style::new().yellow()
        }
    }
    fn err(self) -> Style {
        if self.mono {
            Style::new().bold().underlined()
        } else {
            Style::new().red().bold()
        }
    }
    fn ok(self) -> Style {
        if self.mono {
            Style::new()
        } else {
            Style::new().green()
        }
    }
    /// Secondary text: italic instead of `dim` (dim is unreadable on some light themes).
    fn muted(self) -> Style {
        Style::new().italic()
    }
    fn key(self) -> Style {
        if self.mono {
            Style::new().bold()
        } else {
            Style::new().bold().cyan()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Level {
    Info,
    Ok,
    Warn,
    Err,
}

// ---------------------------------------------------------------------------
// keymap: ONE table drives the footer hints and the help overlay
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Ctx {
    Unlock,
    Groups,
    Entries,
    Search,
    View,
    History,
    HistoryItem,
    Edit,
    Generator,
    FileSettings,
    Confirm,
    Prompt,
    Help,
}
impl Ctx {
    fn title(self) -> &'static str {
        match self {
            Ctx::Unlock => "Unlock",
            Ctx::Groups => "Groups pane",
            Ctx::Entries => "Entries pane",
            Ctx::Search => "Search",
            Ctx::View => "Entry [NORMAL]",
            Ctx::History => "History",
            Ctx::HistoryItem => "History version",
            Ctx::Edit => "Entry [INSERT]",
            Ctx::Generator => "Generator",
            Ctx::FileSettings => "File settings & save",
            Ctx::Confirm => "Confirm",
            Ctx::Prompt => "Prompt",
            Ctx::Help => "Help",
        }
    }
}

struct Bind {
    ctx: &'static [Ctx],
    keys: &'static str,
    label: &'static str,
    /// shown in the footer (otherwise help only)
    footer: bool,
    /// changes the database (hidden from the footer when read-only)
    mutating: bool,
}

const B: &[Ctx] = &[Ctx::Groups, Ctx::Entries];
const E: &[Ctx] = &[Ctx::Entries];
const G: &[Ctx] = &[Ctx::Groups];
const ATTACHMENT_HINT: &str = "Attachments are kept as-is on save; d deletes one; add or export files in KeePassXC";

#[rustfmt::skip]
const KEYMAP: &[Bind] = &[
    Bind { ctx: &[Ctx::Unlock], keys: "Enter", label: "unlock", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Unlock], keys: "Tab/S-Tab/↑↓", label: "field / key", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Unlock], keys: "F5/^R", label: "rescan YubiKeys", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Unlock], keys: "^V", label: "paste text", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Unlock], keys: "Esc", label: "quit", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Unlock], keys: "Ctrl-C", label: "quit (not while edits are parked: Esc Esc discards)", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Unlock], keys: "^S/F10", label: "after a conflict: save parked edits aside", footer: false, mutating: true },
    Bind { ctx: B, keys: "/", label: "search", footer: true, mutating: false },
    Bind { ctx: E, keys: "Enter", label: "view", footer: true, mutating: false },
    Bind { ctx: E, keys: "y", label: "copy pw", footer: true, mutating: false },
    Bind { ctx: E, keys: "u", label: "user", footer: true, mutating: false },
    Bind { ctx: E, keys: "U", label: "copy URL", footer: false, mutating: false },
    Bind { ctx: E, keys: "t", label: "TOTP", footer: true, mutating: false },
    Bind { ctx: E, keys: "i", label: "edit", footer: true, mutating: true },
    Bind { ctx: B, keys: "o/a", label: "add entry", footer: true, mutating: true },
    Bind { ctx: E, keys: "d", label: "delete", footer: true, mutating: true },
    Bind { ctx: E, keys: "c/e/Del", label: "aliases: copy / edit / delete", footer: false, mutating: false },
    Bind { ctx: G, keys: "A", label: "new group", footer: true, mutating: true },
    Bind { ctx: E, keys: "A", label: "new group", footer: false, mutating: true },
    Bind { ctx: G, keys: "r/R/F2", label: "rename group", footer: true, mutating: true },
    Bind { ctx: B, keys: ":", label: "vim cmd (:w :q :wq :q! :e :e! :settings :lock)", footer: false, mutating: false },
    Bind { ctx: B, keys: "^R/F5", label: "reload disk", footer: false, mutating: false },
    Bind { ctx: B, keys: "s", label: "save", footer: true, mutating: true },
    Bind { ctx: B, keys: "L", label: "lock", footer: true, mutating: false },
    Bind { ctx: B, keys: "?", label: "help", footer: true, mutating: false },
    Bind { ctx: B, keys: "q", label: "quit", footer: true, mutating: false },
    Bind { ctx: B, keys: "S", label: "settings", footer: true, mutating: false },
    Bind { ctx: B, keys: "Ctrl-C", label: "quit (asks if unsaved)", footer: false, mutating: false },
    Bind { ctx: G, keys: "Enter", label: "go to entries", footer: false, mutating: false },
    Bind { ctx: B, keys: "j/k ↑↓ ^N/^P ^D/^U PgDn/PgUp", label: "move / 10 rows", footer: false, mutating: false },
    Bind { ctx: B, keys: "h/l ←→", label: "groups / entries pane", footer: false, mutating: false },
    Bind { ctx: B, keys: "Tab/S-Tab", label: "switch pane", footer: false, mutating: false },
    Bind { ctx: B, keys: "g/G", label: "top / bottom", footer: false, mutating: false },
    Bind { ctx: B, keys: "p", label: "password generator", footer: false, mutating: false },
    Bind { ctx: B, keys: "Ctrl-S", label: "save", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Search], keys: "type", label: "filter", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Search], keys: "↑↓ ^N/^P", label: "move", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Search], keys: "^Y/^T", label: "pw/TOTP", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Search], keys: "Enter", label: "open", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Search], keys: "^V", label: "paste text", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Search], keys: "Esc", label: "close search", footer: true, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "↑↓/jk", label: "select", footer: true, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "y/c", label: "copy", footer: true, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "i", label: "insert", footer: true, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "v", label: "reveal", footer: true, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "s", label: "save", footer: true, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "Space", label: "copy highlighted item", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "Enter", label: "edit field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "a/e", label: "enter INSERT mode on field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "o/^N/F7", label: "new custom field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "r/F2", label: "rename custom field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "d/Del", label: "delete field now (u undoes); attachment asks", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "X", label: "remove attachment (asks; first one from a field row)", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "u", label: "undo draft edit", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "^V/p/P", label: "paste text", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "^P/F6", label: "toggle custom field protection", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "^O/F8", label: "add / edit TOTP", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "^G/F5", label: "generate password", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "U/t", label: "quick copy URL / TOTP", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "H", label: "history", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "^D/^U PgDn/PgUp g/G", label: "jump rows", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View, Ctx::HistoryItem], keys: "J/K ^E/^Y", label: "scroll long field", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "Ctrl-S", label: "save to disk, same as s (entry stays open)", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "F10", label: "keep in memory & close (not on disk yet)", footer: false, mutating: true },
    Bind { ctx: &[Ctx::View], keys: "S", label: "file settings & save", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: ":", label: "vim cmd (:w :wq :q :q! :e :e! :settings :lock)", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "^R", label: "reload disk", footer: false, mutating: false },
    Bind { ctx: &[Ctx::View], keys: "Esc/q", label: "close", footer: true, mutating: false },
    Bind { ctx: &[Ctx::History], keys: "j/k ↑↓ g/G", label: "pick version", footer: true, mutating: false },
    Bind { ctx: &[Ctx::History], keys: "Enter", label: "show version", footer: true, mutating: false },
    Bind { ctx: &[Ctx::History], keys: "R", label: "restore version", footer: true, mutating: true },
    Bind { ctx: &[Ctx::History], keys: "d/Del", label: "delete version", footer: true, mutating: true },
    Bind { ctx: &[Ctx::History], keys: "Esc/q", label: "back", footer: true, mutating: false },
    Bind { ctx: &[Ctx::HistoryItem], keys: "↑↓/jk", label: "select", footer: true, mutating: false },
    Bind { ctx: &[Ctx::HistoryItem], keys: "y/c/Space", label: "copy", footer: true, mutating: false },
    Bind { ctx: &[Ctx::HistoryItem], keys: "v", label: "reveal", footer: true, mutating: false },
    Bind { ctx: &[Ctx::HistoryItem], keys: "R", label: "restore", footer: true, mutating: true },
    Bind { ctx: &[Ctx::HistoryItem], keys: "^D/^U PgDn/PgUp g/G", label: "jump rows", footer: false, mutating: false },
    Bind { ctx: &[Ctx::HistoryItem], keys: "Esc/q", label: "back", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Edit], keys: "Ctrl-S/F10", label: "keep changes", footer: true, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "Tab/Enter/↑↓", label: "field", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Edit], keys: "^R/F9", label: "mask", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Edit], keys: "^G/F5", label: "generate pw", footer: true, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "^V", label: "paste text", footer: true, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "Esc", label: "normal", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Edit], keys: "^Z", label: "undo last edit burst", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "^P/F6", label: "protect custom field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "^N/F7", label: "new field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "^O/F8", label: "TOTP (otpauth URL)", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "Alt-R/F2", label: "rename custom field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "^D", label: "delete custom field", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Edit], keys: "Alt-Enter/^J", label: "newline in Notes", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Groups, Ctx::Entries, Ctx::Edit, Ctx::Search, Ctx::Prompt], keys: "F1", label: "help (returns here)", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Edit, Ctx::Search, Ctx::Prompt, Ctx::Unlock], keys: "^A/^E Opt-←/→ ^U/^K ^W", label: "home/end, word, kill", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "←→ +/-", label: "len/words", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "s", label: "symbols", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "w", label: "words", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "Space", label: "new value", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "Enter/y/c", label: "copy (Entry: use/copy)", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "?/F1", label: "help", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Generator], keys: "Esc/q", label: "close", footer: true, mutating: false },
    Bind { ctx: &[Ctx::FileSettings], keys: "↑↓/jk", label: "row", footer: true, mutating: false },
    Bind { ctx: &[Ctx::FileSettings], keys: "←→/hl", label: "change", footer: true, mutating: true },
    Bind { ctx: &[Ctx::FileSettings], keys: "s", label: "save now", footer: true, mutating: true },
    Bind { ctx: &[Ctx::FileSettings], keys: "a", label: "apply", footer: true, mutating: true },
    Bind { ctx: &[Ctx::FileSettings], keys: "r", label: "reset", footer: false, mutating: true },
    Bind { ctx: &[Ctx::FileSettings], keys: "?/F1", label: "help", footer: false, mutating: false },
    Bind { ctx: &[Ctx::FileSettings], keys: "Esc/q", label: "close", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Confirm], keys: "y/Y", label: "yes", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Confirm], keys: "Esc/other key", label: "cancel", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Confirm], keys: "s/S", label: "quit dialog: save & quit / settings first", footer: false, mutating: true },
    Bind { ctx: &[Ctx::Prompt], keys: "Enter", label: "ok", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Prompt], keys: "^V", label: "paste text", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Prompt], keys: "Esc", label: "cancel", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Help], keys: "type", label: "filter", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Help], keys: "↑↓ PgUp/PgDn", label: "scroll", footer: true, mutating: false },
    Bind { ctx: &[Ctx::Help], keys: "^V", label: "paste filter", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Help], keys: "Esc/?/F1", label: "close (? if no filter)", footer: true, mutating: false },
    Bind { ctx: &[Ctx::View, Ctx::History, Ctx::HistoryItem, Ctx::Edit, Ctx::Generator, Ctx::FileSettings, Ctx::Confirm, Ctx::Prompt, Ctx::Search, Ctx::Help], keys: "Ctrl-C", label: "back (same as Esc; never copies)", footer: false, mutating: false },
    Bind { ctx: &[Ctx::Groups, Ctx::Entries, Ctx::Search, Ctx::View, Ctx::History, Ctx::HistoryItem, Ctx::Edit, Ctx::Generator, Ctx::FileSettings, Ctx::Confirm, Ctx::Prompt, Ctx::Help], keys: "Ctrl-L", label: "lock (any screen; L too where you are not typing)", footer: false, mutating: false },
];

/// Footer hint spans for `ctx`, truncated to `width` with a trailing `?:more`.
fn footer_line(ctx: Ctx, read_only: bool, width: usize, th: Theme) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = vec![];
    let mut used = 0usize;
    // `?` is a typed character in text-entry contexts, so it can't be the hint there
    let more = match ctx {
        Ctx::Edit | Ctx::Prompt | Ctx::Search => " F1:more",
        Ctx::Help | Ctx::Unlock => " …",
        _ => " ?:more",
    };
    let binds: Vec<&Bind> =
        KEYMAP.iter().filter(|b| b.footer && b.ctx.contains(&ctx) && !(read_only && b.mutating)).collect();
    // save / lock / help (browse) or the Esc way out (other screens) stay visible, pinned right;
    // the context keys fill the space before them.
    let browse = matches!(ctx, Ctx::Entries | Ctx::Groups);
    let pinned = |b: &Bind| if browse { matches!(b.keys, "s" | "L" | "?") } else { b.keys.starts_with("Esc") };
    let item_w = |b: &Bind| b.keys.width() + 1 + b.label.width() + 2;
    let pins: Vec<&&Bind> = binds.iter().filter(|b| pinned(b)).collect();
    let pin_w: usize = pins.iter().map(|b| item_w(b)).sum();
    let rest: Vec<&&Bind> = binds.iter().filter(|b| !pinned(b)).collect();
    let push = |spans: &mut Vec<Span<'static>>, b: &Bind| {
        spans.push(Span::styled(b.keys, th.key()));
        spans.push(Span::raw(format!(" {}  ", b.label)));
    };
    // with `? help` pinned on screen, the overflow marker is just an ellipsis
    let more = if browse { "…  " } else { more };
    let budget = width.saturating_sub(if pin_w + more.width() <= width { pin_w } else { 0 });
    for (i, b) in rest.iter().enumerate() {
        let reserve = if i + 1 < rest.len() { more.width() } else { 0 };
        if used + item_w(b) + reserve > budget {
            spans.push(Span::styled(more, th.muted()));
            used += more.width();
            break;
        }
        push(&mut spans, b);
        used += item_w(b);
    }
    for b in pins {
        if used + item_w(b) > width {
            break;
        }
        push(&mut spans, b);
        used += item_w(b);
    }
    Line::from(spans)
}

/// Help text: the current context; with a `filter` (case-insensitive), the
/// matching keys/labels of every context, current first.
fn help_lines(cur: Ctx, filter: &str, th: Theme) -> Vec<Line<'static>> {
    let order = [
        Ctx::Entries,
        Ctx::Groups,
        Ctx::Search,
        Ctx::View,
        Ctx::Edit,
        Ctx::History,
        Ctx::HistoryItem,
        Ctx::Generator,
        Ctx::FileSettings,
        Ctx::Confirm,
        Ctx::Prompt,
        Ctx::Unlock,
    ];
    let f = filter.to_lowercase();
    let mut out = vec![];
    let others = order.into_iter().filter(|&c| c != cur && !f.is_empty());
    for c in std::iter::once(cur).chain(others) {
        let rows: Vec<&Bind> = KEYMAP
            .iter()
            .filter(|b| b.ctx.contains(&c))
            .filter(|b| {
                f.is_empty()
                    || b.keys.to_lowercase().contains(&f)
                    || b.label.to_lowercase().contains(&f)
                    || c.title().to_lowercase().contains(&f)
            })
            .collect();
        if rows.is_empty() {
            continue;
        }
        let head = if c == cur { format!("{} (here)", c.title()) } else { c.title().to_string() };
        out.push(Line::from(Span::styled(head, th.accent().bold())));
        for b in rows {
            out.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(format!("{:<16}", b.keys), th.key()),
                Span::raw(b.label),
                Span::styled(if b.mutating { "  (changes db)" } else { "" }, th.muted()),
            ]));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------

#[derive(PartialEq, Clone, Copy)]
enum Pane {
    Groups,
    Entries,
}

#[derive(Clone)]
struct EditField {
    name: Input,
    value: Input,
    protected: bool,
    std: bool,
    /// Session-key-encrypted value kept whenever this protected field is NOT
    /// actively focused in `[INSERT]` mode (in `[NORMAL]`, on non-focused
    /// rows in `[INSERT]`, in undo snapshots, and across `lock_now()`).
    sealed: Option<crate::secret::Protected>,
}

impl EditField {
    fn new_sealed(name: &str, val: &str, protected: bool, std: bool) -> Self {
        if protected && !val.is_empty() {
            EditField {
                name: Input::new(name),
                value: Input::default(),
                protected,
                std,
                sealed: Some(crate::secret::Protected::from_str(val)),
            }
        } else {
            EditField { name: Input::new(name), value: Input::new(val), protected, std, sealed: None }
        }
    }

    fn seal(&mut self) {
        if self.protected && !self.value.s.is_empty() {
            self.sealed = Some(crate::secret::Protected::from_str(&self.value.s));
            self.value.set("");
        }
    }

    fn unseal(&mut self) {
        if let Some(p) = self.sealed.take() {
            let s = p.reveal_string();
            self.value.set(&s);
        }
    }

    fn set_value(&mut self, val: &str, keep_unsealed: bool) {
        self.sealed = None;
        if self.protected && !keep_unsealed && !val.is_empty() {
            self.value.set("");
            self.sealed = Some(crate::secret::Protected::from_str(val));
        } else {
            self.value.set(val);
        }
    }

    fn toggle_protected(&mut self, keep_unsealed: bool) {
        self.protected = !self.protected;
        if self.protected {
            if !keep_unsealed {
                self.seal();
            }
        } else {
            self.unseal();
        }
    }

    fn effective_value(&self) -> Zeroizing<String> {
        if let Some(p) = &self.sealed {
            p.reveal_string()
        } else {
            Zeroizing::new(self.value.s.clone())
        }
    }

    fn is_empty_value(&self) -> bool {
        self.sealed.as_ref().map_or(self.value.s.is_empty(), |p| p.is_empty())
    }

    fn same_as(&self, other: &EditField) -> bool {
        if self.name.s != other.name.s || self.protected != other.protected {
            return false;
        }
        match (&self.sealed, &other.sealed) {
            (Some(a), Some(b)) => a.ct_eq(b),
            _ => {
                let a = self.effective_value();
                let b = other.effective_value();
                a.len() == b.len() && bool::from(subtle::ConstantTimeEq::ct_eq(a.as_bytes(), b.as_bytes()))
            }
        }
    }

    fn clone_sealed(&self) -> Self {
        let mut c = self.clone();
        c.seal();
        c
    }
}

fn totp_from_fields(fields: &[EditField]) -> Option<crate::totp::Totp> {
    let has_candidate = fields.iter().any(|f| {
        matches!(
            f.name.s.as_str(),
            "otp"
                | "TOTP Seed"
                | "TimeOtp-Secret-Base32"
                | "TimeOtp-Secret-Hex"
                | "TimeOtp-Secret-Base64"
                | "TimeOtp-Secret-Utf8"
        ) && !f.is_empty_value()
    });
    if !has_candidate {
        return None;
    }
    crate::totp::Totp::from_lookup(|k| {
        fields.iter().find(|f| f.name.s == k).map(EditField::effective_value).filter(|v| !v.is_empty())
    })
}

enum EntryRow {
    Field(usize),
    Totp,
    DbAttachment(String, usize, usize),
}

enum ViewItem {
    Field(String),
    Totp,
    Attachment(String, usize, usize),
}

fn view_items(db: &crate::format::Database, ent: &crate::xml::Element) -> Vec<ViewItem> {
    // standard fields first, in Edit order (KeePassXC writes fields alphabetically), then custom ones
    let mut names = db::field_names(ent);
    names.sort_by_key(|n| db::STD_FIELDS.iter().position(|s| s == n).unwrap_or(db::STD_FIELDS.len()));
    let mut out: Vec<ViewItem> = names.into_iter().map(ViewItem::Field).collect();
    if crate::totp::Totp::from_entry(ent).is_some() {
        out.push(ViewItem::Totp);
    }
    for (name, r, size) in db.attachments(ent) {
        out.push(ViewItem::Attachment(name, r, size));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileSettingsDraft {
    cipher: crate::crypto::OuterCipher,
    kdf: crate::kdf::Kdf,
    compressed: bool,
}

impl FileSettingsDraft {
    fn from_header(h: &crate::format::Header) -> Self {
        FileSettingsDraft { cipher: h.cipher, kdf: h.kdf.clone(), compressed: h.compressed }
    }

    fn apply_to(&self, db: &mut crate::format::Database) {
        db.set_cipher(self.cipher);
        db.header.compressed = self.compressed;
        if db.header.kdf != self.kdf {
            db.set_kdf(self.kdf.clone());
        }
    }

    fn row_count(&self) -> usize {
        match self.kdf {
            crate::kdf::Kdf::Argon2 { .. } => 7,
            crate::kdf::Kdf::Aes { .. } => 4,
        }
    }

    fn preset_index(&self) -> Option<usize> {
        match self.kdf {
            crate::kdf::Kdf::Argon2 { id: true, memory, iterations, parallelism, .. } => {
                let cur = (memory >> 20, iterations, parallelism);
                if cur == crate::cli::KdfProfile::Desktop.params() {
                    Some(0)
                } else if cur == crate::cli::KdfProfile::Mobile.params() {
                    Some(1)
                } else if cur == crate::cli::KdfProfile::Legacy.params() {
                    Some(2)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn preset_label(&self) -> &'static str {
        match self.preset_index() {
            Some(0) => "Desktop (1024 MiB · 8×8)",
            Some(1) => "Mobile (256 MiB · 8×2)",
            Some(2) => "Legacy (64 MiB · 10×2)",
            _ => match self.kdf {
                crate::kdf::Kdf::Aes { .. } => "Custom (AES-KDF)",
                crate::kdf::Kdf::Argon2 { .. } => "Custom",
            },
        }
    }

    fn apply_preset(&mut self, idx: usize) {
        let prof = match idx % 3 {
            0 => crate::cli::KdfProfile::Desktop,
            1 => crate::cli::KdfProfile::Mobile,
            _ => crate::cli::KdfProfile::Legacy,
        };
        let (mib, iterations, parallelism) = prof.params();
        self.kdf = crate::kdf::Kdf::Argon2 { id: true, memory: mib << 20, iterations, parallelism, version: 0x13 };
    }

    /// Returns `(is_strong, strength_line, compat_line)` for live guidance inside the modal.
    fn assessment(&self, major: u16) -> (bool, String, String) {
        use crate::crypto::OuterCipher;
        if major < 4 {
            return (
                false,
                "Legacy KDBX 3.1 (read-only in kpt)".into(),
                "Upgrade to KDBX 4 in KeePassXC to edit encryption settings".into(),
            );
        }
        let mut compat = match self.kdf {
            crate::kdf::Kdf::Argon2 { memory, .. } if (memory >> 20) > 64 => {
                "KeePassXC desktop OK; >64 MiB may fail in iOS AutoFill (Strongbox <32 MiB)".to_string()
            }
            crate::kdf::Kdf::Argon2 { .. } => "Compatible with KeePassXC desktop & mobile apps".to_string(),
            crate::kdf::Kdf::Aes { .. } => "Legacy AES-KDF; switch to Argon2id for AI-GPU & quantum defense".into(),
        };
        if self.cipher == OuterCipher::TwofishCbc {
            compat = "KeePassXC compatible (ChaCha20 or AES-256 preferred for timing resistance)".into();
        } else if !self.compressed {
            compat.push_str(" · uncompressed (larger, no gzip window)");
        }
        match self.kdf {
            crate::kdf::Kdf::Aes { rounds } => {
                (false, format!("Legacy · AES-KDF ({rounds} rounds, not memory-hard)"), compat)
            }
            crate::kdf::Kdf::Argon2 { memory, iterations, parallelism, .. } => {
                let mib = memory >> 20;
                let seq_blocks = (memory / 1024).saturating_mul(iterations) / u64::from(parallelism.max(1));
                let seq_str = if seq_blocks >= 1_000_000 {
                    format!("{:.1}M seq blocks/lane", (seq_blocks as f64) / 1_000_000.0)
                } else {
                    format!("{}k seq blocks/lane", seq_blocks / 1000)
                };
                if mib >= 512 && seq_blocks >= 500_000 && self.cipher != OuterCipher::TwofishCbc {
                    (true, format!("Strong · Desktop PQ/AI-hardened ({seq_str})"), compat)
                } else if mib >= 256 && seq_blocks >= 500_000 {
                    (true, format!("Strong · mobile main app; not iOS AutoFill ({seq_str})"), compat)
                } else if mib >= 256 {
                    (true, format!("Moderate · raise iterations for deeper depth ({seq_str})"), compat)
                } else {
                    (false, format!("Legacy · <256 MiB is weak vs AI GPUs ({seq_str})"), compat)
                }
            }
        }
    }

    /// Steps the highlighted row by `dir` (`-1` left / `+1` right), keeping all
    /// KDF values inside `limits` and valid RFC 9106 Argon2 bounds.
    fn step(&mut self, sel: usize, dir: i32, limits: &crate::kdf::KdfLimits) {
        use crate::crypto::OuterCipher;
        use crate::kdf::Kdf;
        let step_idx = |cur: usize, len: usize| -> usize {
            if dir >= 0 {
                (cur + 1) % len
            } else {
                (cur + len - 1) % len
            }
        };
        let is_argon = matches!(self.kdf, Kdf::Argon2 { .. });
        let comp_row = if is_argon { 6 } else { 3 };
        if sel == 0 {
            let all = [OuterCipher::ChaCha20, OuterCipher::Aes256Cbc, OuterCipher::TwofishCbc];
            let i = all.iter().position(|&c| c == self.cipher).unwrap_or(0);
            self.cipher = all[step_idx(i, all.len())];
            return;
        }
        if sel == 1 {
            let next = match self.preset_index() {
                Some(i) => step_idx(i, 3),
                None => {
                    if dir >= 0 {
                        0
                    } else {
                        2
                    }
                }
            };
            self.apply_preset(next);
            return;
        }
        if sel == comp_row {
            self.compressed = !self.compressed;
            return;
        }
        if sel == 2 {
            match self.kdf {
                Kdf::Argon2 { ref mut id, .. } => *id = !*id,
                Kdf::Aes { .. } => {
                    self.apply_preset(0);
                    if dir < 0 {
                        if let Kdf::Argon2 { ref mut id, .. } = self.kdf {
                            *id = false;
                        }
                    }
                }
            }
            return;
        }
        let Kdf::Argon2 { ref mut memory, ref mut iterations, ref mut parallelism, .. } = self.kdf else { return };
        match sel {
            3 => {
                // Memory steps (MiB), dynamically extending when --allow-huge-kdf is active.
                let mut steps: Vec<u64> = vec![16, 32, 64, 128, 256, 512, 768, 1024];
                let max_mib = limits.max_argon2_memory >> 20;
                for extra in [1536, 2048, 3072, 4096] {
                    if extra <= max_mib {
                        steps.push(extra);
                    }
                }
                steps.retain(|&m| m <= max_mib && m.saturating_mul(*iterations) <= limits.max_argon2_cost_mib_iters);
                if steps.is_empty() {
                    return;
                }
                let cur_mib = (*memory >> 20).max(1);
                let next_mib = if dir >= 0 {
                    steps.iter().copied().find(|&m| m > cur_mib).unwrap_or(steps[0])
                } else {
                    steps.iter().rev().copied().find(|&m| m < cur_mib).unwrap_or(*steps.last().unwrap())
                };
                *memory = next_mib << 20;
                let max_par = ((next_mib << 10) / 8).min(u64::from(limits.max_parallelism)) as u32;
                *parallelism = (*parallelism).min(max_par.max(1));
            }
            4 => {
                let mib = (*memory >> 20).max(1);
                let max_it = (limits.max_argon2_cost_mib_iters / mib).min(limits.max_iterations).clamp(1, 64);
                if dir >= 0 {
                    *iterations = if *iterations >= max_it { 1 } else { *iterations + 1 };
                } else {
                    *iterations = if *iterations <= 1 { max_it } else { *iterations - 1 };
                }
            }
            5 => {
                let max_par = ((*memory / 1024) / 8).min(u64::from(limits.max_parallelism)) as u32;
                let steps: Vec<u32> = [1, 2, 4, 8, 16].into_iter().filter(|&p| p <= max_par).collect();
                if steps.is_empty() {
                    return;
                }
                let cur = *parallelism;
                *parallelism = if dir >= 0 {
                    steps.iter().copied().find(|&p| p > cur).unwrap_or(steps[0])
                } else {
                    steps.iter().rev().copied().find(|&p| p < cur).unwrap_or(*steps.last().unwrap())
                };
            }
            _ => {}
        }
    }
}

fn is_legacy_settings(major: u16, kdf: &crate::kdf::Kdf) -> bool {
    if major < 4 {
        return true;
    }
    match *kdf {
        crate::kdf::Kdf::Aes { .. } => true,
        crate::kdf::Kdf::Argon2 { memory, .. } => memory < (256 << 20),
    }
}

fn compact_mem(memory: u64) -> String {
    let mib = memory >> 20;
    if mib >= 1024 && mib % 1024 == 0 {
        format!("{}GiB", mib / 1024)
    } else if mib > 0 {
        format!("{mib}MiB")
    } else {
        format!("{}KiB", memory >> 10)
    }
}

fn compact_kdf(kdf: &crate::kdf::Kdf) -> String {
    match *kdf {
        crate::kdf::Kdf::Aes { rounds } => format!("AES-KDF {rounds}r"),
        crate::kdf::Kdf::Argon2 { id, memory, iterations, parallelism, .. } => {
            format!(
                "{} {}×{}×{}",
                if id { "Argon2id" } else { "Argon2d" },
                compact_mem(memory),
                iterations,
                parallelism
            )
        }
    }
}

fn short_cipher(c: crate::crypto::OuterCipher) -> &'static str {
    match c {
        crate::crypto::OuterCipher::Aes256Cbc => "AES-256",
        crate::crypto::OuterCipher::ChaCha20 => "ChaCha20",
        crate::crypto::OuterCipher::TwofishCbc => "Twofish",
    }
}

fn format_header_badge(
    major: u16,
    minor: u16,
    cipher: crate::crypto::OuterCipher,
    kdf: &crate::kdf::Kdf,
    staged: bool,
    max_w: usize,
) -> String {
    let star = if staged { "*" } else { "" };
    let warn = if is_legacy_settings(major, kdf) { " ⚠" } else { "" };
    let full = format!("{star}KDBX{major}.{minor} · {} · {}{warn}", short_cipher(cipher), compact_kdf(kdf));
    if full.width() <= max_w {
        return full;
    }
    let med = format!("{star}{} · {}{warn}", short_cipher(cipher), compact_kdf(kdf));
    if med.width() <= max_w {
        return med;
    }
    let short_kdf = match *kdf {
        crate::kdf::Kdf::Aes { .. } => "AES-KDF".to_string(),
        crate::kdf::Kdf::Argon2 { id, memory, .. } => {
            format!("{} {}", if id { "A2id" } else { "A2d" }, compact_mem(memory))
        }
    };
    let short = format!("{star}{} · {short_kdf}{warn}", short_cipher(cipher));
    if short.width() <= max_w {
        return short;
    }
    String::new()
}

fn probe_file_summary(path: &Path) -> Option<String> {
    use std::io::Read;
    let f = crate::fsio::open_read_nonblocking(path).ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let limit = crate::format::MAX_HEADER_TOTAL + 64;
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(limit).min(limit));
    f.take(limit as u64).read_to_end(&mut buf).ok()?;
    let (maj, min, cipher, kdf) = crate::format::probe(&buf).ok()?;
    let ro = if maj < 4 { " [read-only]" } else { "" };
    let warn = if is_legacy_settings(maj, &kdf) { " ⚠" } else { "" };
    Some(format!("KDBX {maj}.{min}{ro} · {} · {}{warn}", cipher.name(), compact_kdf(&kdf)))
}

enum Modal {
    None,
    /// Unified Vim-style Entry screen: `[NORMAL]` (`insert == false`) for
    /// viewing, arrow-selecting, single-key copying, saving, and field
    /// commands; `[INSERT]` (`insert == true`) for typing directly into the
    /// highlighted field.
    Entry {
        path: Option<Vec<usize>>,
        group: Vec<usize>,
        fields: Vec<EditField>,
        sel: usize,
        insert: bool,
        editing_name: bool,
        reveal: bool,
        /// One-level Vim `u` undo snapshot (protected fields always sealed).
        undo: Option<Vec<EditField>>,
        /// Tracks whether the current `[INSERT]` burst already captured an undo snapshot.
        dirty_burst: bool,
        /// Cached `!entry_modal_pristine` (recomputed only on open/mutation, never on 500 ms idle ticks).
        dirty_draft: bool,
        /// Cached TOTP period when the draft has valid TOTP (avoids decrypting on 500 ms masked ticks).
        totp_period: Option<u64>,
    },
    /// `sel` is in DISPLAY order (0 = newest version).
    History {
        entry_path: Vec<usize>,
        sel: usize,
    },
    /// Read-only view of one history version (`idx` = storage order).
    HistoryItem {
        entry_path: Vec<usize>,
        idx: usize,
        reveal: bool,
        sel: usize,
    },
    Confirm {
        msg: String,
        action: Action,
        danger: bool,
        /// Opening timestamp so a Vim user typing `dd` doesn't cancel Delete Confirm on the 2nd `d`.
        opened_at: Instant,
    },
    Prompt {
        title: String,
        input: Input,
        action: Action,
    },
    Generator {
        len: usize,
        symbols: bool,
        words: Option<usize>,
        value: Zeroizing<String>,
        /// opened from Entry (the form waits on `help_return`): Enter sets Password, y/c sets & copies
        into_edit: bool,
    },
    /// Inspect and optionally change KDBX 4 outer cipher, KDF, and compression at save.
    FileSettings {
        orig: FileSettingsDraft,
        draft: FileSettingsDraft,
        sel: usize,
        quit_after_save: bool,
    },
    Help {
        scroll: u16,
        filter: Input,
        under: Ctx,
    },
}

#[derive(Clone)]
enum Action {
    DeleteEntry(Vec<usize>),
    RestoreHistory(Vec<usize>, usize),
    DeleteHistory(Vec<usize>, usize),
    Quit,
    AddGroup(Vec<usize>),
    RenameGroup(Vec<usize>),
    RemoveAttachment(Vec<usize>, String),
    ExCommand,
    ReloadDiscard,
}

struct Unlock {
    pw: Input,
    keyfile: Input,
    slots: Vec<KeySlot>,
    notes: Vec<String>,
    sel: usize,   // 0 = none, i+1 = slots[i]
    field: usize, // 0 pw, 1 keyfile, 2 yubikey list
    error: Option<String>,
    busy: bool,
    esc_armed: bool,
    /// Remembered or CLI-requested `(serial, slot)` so hot-plug F5/^R auto-selects it.
    want_yk: Option<(u32, u8)>,
    user_cleared_yk: bool,
    /// Freshly opened disk file when disk changed while locked with parked edits
    /// (held only after verifying matching credentials so Ctrl-S can rescue-export).
    conflict_fresh: Option<OpenFile>,
    /// Pre-auth header summary probed from the KDBX file on disk (`KDBX 4.0 · ChaCha20 · ...`).
    file_info: Option<String>,
}

const CFG_BROKEN: &str = "config.toml did not parse: using defaults (backups = 0), file left untouched";

struct App {
    path: PathBuf,
    args: KeyArgs,
    file: Option<OpenFile>,
    unlock: Unlock,
    groups: Vec<GroupRef>,
    gsel: usize,
    entries: Vec<EntryRef>,
    filtered: Vec<usize>,
    esel: ListState,
    pane: Pane,
    search: Option<Input>,
    modal: Modal,
    status: String,
    status_at: Instant,
    last_input: MonoTime,
    quit: bool,
    save_pending: bool,
    conflict_rescue_pending: bool,
    quit_after_save: bool,
    reload_pending: bool,
    reload_discarded: bool,
    /// Unsaved session kept across a lock; resumed only after re-authenticating.
    parked: Option<OpenFile>,
    /// Terminal buffers must be wiped (after lock).
    wipe: bool,
    /// Esc pressed once on a dirty Entry draft (second Esc discards).
    esc_armed: bool,
    /// Open form parked by a lock; restored on resume (never discarded silently).
    parked_modal: Option<Modal>,
    /// Stack of modals to return to (e.g. Entry -> Generator -> Help, Entry -> Prompt).
    help_return: Vec<Modal>,
    status_level: Level,
    theme: Theme,
    clip_secs: u64,
    idle: Duration,
    cfg_broken: Option<String>,
    exit_notice: Option<String>,
    backups: usize,
    /// (what, seconds left) while a copied value is held in the clipboard
    clip_left: Option<(String, u64)>,
    clip_what: String,
    /// Passive disk-change polling state for KeePassXC co-editing.
    disk_poll_at: Instant,
    disk_stat: Option<(u64, Option<std::time::SystemTime>)>,
    disk_changed: bool,
    /// Cached database title so `draw()` can still render the status bar during async YubiKey save.
    db_name: String,
    /// Cached top-bar crypto badge during async YubiKey save.
    db_badge: String,
    disk_settings: Option<FileSettingsDraft>,
    settings_staged: bool,
    pending_save_settings: Option<FileSettingsDraft>,
    detail_scroll: usize,
    detail_max_scroll: std::cell::Cell<usize>,
    /// Wall-clock & KDF timings (ms) from the most recent open and save.
    last_open_ms: Option<u128>,
    last_open_kdf_ms: Option<u128>,
    last_save_ms: Option<u128>,
    last_save_kdf_ms: Option<u128>,
    saving: bool,
    /// Active channel for live YubiKey touch progress (`true` = waiting, `false` = touched).
    touch_tx: Arc<Mutex<Option<mpsc::Sender<bool>>>>,
}

impl Unlock {
    fn new(keyfile: &str, slots: Vec<KeySlot>, notes: Vec<String>, sel: usize) -> Self {
        Unlock {
            pw: Input::default(),
            keyfile: Input::new(keyfile),
            slots,
            notes,
            sel,
            field: 0,
            error: None,
            busy: false,
            esc_armed: false,
            want_yk: None,
            user_cleared_yk: false,
            conflict_fresh: None,
            file_info: None,
        }
    }
}

struct PreparedUnlock {
    path: PathBuf,
    key: CompositeKey,
    limits: crate::kdf::KdfLimits,
    slot_choice: Option<(u32, u8)>,
    kf: String,
}

impl App {
    fn new(path: &Path, args: &KeyArgs, cfg: &Config, mut unlock: Unlock) -> App {
        if unlock.file_info.is_none() {
            unlock.file_info = probe_file_summary(path);
        }
        App {
            path: path.to_path_buf(),
            args: args.clone(),
            file: None,
            unlock,
            groups: vec![],
            gsel: 0,
            entries: vec![],
            filtered: vec![],
            esel: ListState::default(),
            pane: Pane::Entries,
            search: None,
            modal: Modal::None,
            status: String::new(),
            status_at: Instant::now(),
            last_input: MonoTime::now(),
            quit: false,
            save_pending: false,
            conflict_rescue_pending: false,
            quit_after_save: false,
            reload_pending: false,
            reload_discarded: false,
            parked: None,
            wipe: false,
            esc_armed: false,
            parked_modal: None,
            help_return: vec![],
            status_level: Level::Info,
            theme: Theme::detect(),
            clip_secs: cfg.clipboard_seconds,
            idle: Duration::from_secs(cfg.idle_lock_seconds.max(15)),
            backups: cfg.backups,
            cfg_broken: cfg.broken.then(|| {
                cfg.broken_detail().map_or_else(
                    || CFG_BROKEN.to_string(),
                    |d| {
                        let safe = crate::cli::term_safe_line(d, true);
                        format!("config.toml did not parse ({safe}): using defaults (backups = 0), file left untouched")
                    },
                )
            }),
            exit_notice: None,
            clip_left: None,
            clip_what: String::new(),
            disk_poll_at: Instant::now(),
            disk_stat: None,
            disk_changed: false,
            db_name: String::new(),
            db_badge: String::new(),
            disk_settings: None,
            settings_staged: false,
            pending_save_settings: None,
            detail_scroll: 0,
            detail_max_scroll: std::cell::Cell::new(0),
            last_open_ms: None,
            last_open_kdf_ms: None,
            last_save_ms: None,
            last_save_kdf_ms: None,
            saving: false,
            touch_tx: Arc::new(Mutex::new(None)),
        }
    }

    fn db(&self) -> &crate::format::Database {
        &self.file.as_ref().unwrap().db
    }

    fn refresh_search_filter(&mut self) {
        self.filtered = match &self.search {
            Some(s) => crate::search::rank(&self.entries, &s.s),
            None => (0..self.entries.len()).collect(),
        };
        let n = self.filtered.len();
        let i = self.esel.selected().unwrap_or(0);
        self.esel.select(if n == 0 { None } else { Some(i.min(n - 1)) });
    }

    fn refresh(&mut self) {
        let Some(f) = &self.file else { return };
        self.db_name = f.db.db_name();
        self.db_badge = format_header_badge(
            f.db.header.major,
            f.db.header.minor,
            f.db.header.cipher,
            &f.db.header.kdf,
            self.settings_staged,
            usize::MAX,
        );
        self.groups = f.db.groups();
        if self.gsel >= self.groups.len() {
            self.gsel = self.groups.len().saturating_sub(1);
        }
        self.entries = if self.search.is_some() {
            f.db.entries(None, false)
        } else if let Some(g) = self.groups.get(self.gsel) {
            f.db.entries(Some(&g.path), true)
        } else {
            vec![]
        };
        self.refresh_search_filter();
    }

    fn current_entry(&self) -> Option<&EntryRef> {
        self.esel.selected().and_then(|i| self.filtered.get(i)).and_then(|&j| self.entries.get(j))
    }

    fn msg(&mut self, s: impl Into<String>) {
        self.say(Level::Info, s);
    }
    fn ok(&mut self, s: impl Into<String>) {
        self.say(Level::Ok, s);
    }
    fn warn(&mut self, s: impl Into<String>) {
        self.say(Level::Warn, s);
    }
    fn err(&mut self, s: impl Into<String>) {
        self.say(Level::Err, s);
    }
    fn say(&mut self, l: Level, s: impl Into<String>) {
        self.status = s.into();
        self.status_level = l;
        self.status_at = Instant::now();
    }
    /// Info/Ok messages fade after 5 s; warnings and errors stay until the next key.
    fn status_visible(&self) -> bool {
        !self.status.is_empty()
            && (matches!(self.status_level, Level::Warn | Level::Err)
                || self.status_at.elapsed() < Duration::from_secs(5))
    }
    /// One guard for every action that changes the database.
    fn writable(&mut self) -> bool {
        match &self.file {
            Some(f) if f.read_only => {
                if f.db.legacy_kdbx3 {
                    self.warn("KDBX 3.1 read-only; KeePassXC: DB Settings > Security > KDBX 4");
                } else {
                    self.warn("Read-only: no write permission or file is locked");
                }
                false
            }
            Some(_) => true,
            None => false,
        }
    }
    fn ctx(&self) -> Ctx {
        if self.file.is_none() && !self.saving {
            return Ctx::Unlock;
        }
        match &self.modal {
            Modal::None if self.search.is_some() => Ctx::Search,
            Modal::None if self.pane == Pane::Groups => Ctx::Groups,
            Modal::None => Ctx::Entries,
            Modal::Entry { insert: false, .. } => Ctx::View,
            Modal::Entry { insert: true, .. } => Ctx::Edit,
            Modal::History { .. } => Ctx::History,
            Modal::HistoryItem { .. } => Ctx::HistoryItem,
            Modal::Generator { .. } => Ctx::Generator,
            Modal::FileSettings { .. } => Ctx::FileSettings,
            Modal::Confirm { .. } => Ctx::Confirm,
            Modal::Prompt { .. } => Ctx::Prompt,
            Modal::Help { .. } => Ctx::Help,
        }
    }

    fn mark_dirty(&mut self) {
        if let Some(f) = &mut self.file {
            f.dirty = true;
        }
    }

    fn clip_value(&mut self, what: &str, v: Option<Zeroizing<String>>, suffix: &str) {
        let secs = self.clip_secs;
        match v {
            Some(v) if !v.is_empty() => match crate::clipboard::copy(v, secs) {
                Ok(()) => {
                    self.clip_what = what.to_string();
                    self.clip_left = Some((what.to_string(), secs));
                    self.ok(format!("{what} copied{suffix}"));
                }
                Err(e) => {
                    self.clip_left = None; // the old value is gone: don't let the tick say "cleared" over the error
                    self.err(format!("clipboard: {e}"));
                }
            },
            _ => self.warn(format!("entry has no {what}")),
        }
    }

    fn clip_totp(&mut self, totp: Option<crate::totp::Totp>) {
        let mut left = String::new();
        let v = totp.map(|t| t.now()).map(|(c, s)| {
            left = format!(" · {s} s left");
            c
        });
        self.clip_value("TOTP", v, &left);
    }

    fn clip(&mut self, what: &str) {
        let Some(e) = self.current_entry().cloned() else { return };
        let Some(ent) = self.db().entry(&e.path).cloned() else { return };
        if what == "TOTP" {
            self.clip_totp(crate::totp::Totp::from_entry(&ent));
        } else {
            let v = db::field(&ent, what).map(|raw| self.db().resolve_field_ref(&ent, &raw));
            self.clip_value(what, v, "");
        }
    }

    fn entry_rows(&self) -> Vec<EntryRow> {
        let Modal::Entry { path, fields, totp_period, .. } = &self.modal else { return vec![] };
        let mut out: Vec<EntryRow> = (0..fields.len()).map(EntryRow::Field).collect();
        if totp_period.is_some() {
            out.push(EntryRow::Totp);
        }
        if let Some(p) = path {
            if let Some(ent) = self.db().entry(p) {
                for (name, r, size) in self.db().attachments(ent) {
                    out.push(EntryRow::DbAttachment(name, r, size));
                }
            }
        }
        out
    }

    fn open_entry(&mut self, insert: bool) {
        if insert && !self.writable() {
            return;
        }
        let Some(path) = self.current_entry().map(|e| e.path.clone()) else { return };
        self.open_entry_at(path, insert);
    }

    fn open_entry_at(&mut self, path: Vec<usize>, insert: bool) {
        if insert && !self.writable() {
            return;
        }
        let Some(ent) = self.db().entry(&path).cloned() else {
            self.modal = Modal::None;
            return;
        };
        self.detail_scroll = 0;
        let mut fields = entry_fields(&ent, self.db());
        let totp_period = totp_from_fields(&fields).map(|t| t.period);
        let sel = if insert {
            if let Some(f) = fields.get_mut(0) {
                f.unseal();
            }
            0
        } else {
            fields.iter().position(|f| f.name.s == "Password").unwrap_or(0)
        };
        self.esc_armed = false;
        self.modal = Modal::Entry {
            path: Some(path),
            group: vec![],
            fields,
            sel,
            insert,
            editing_name: false,
            reveal: insert,
            undo: None,
            dirty_burst: false,
            dirty_draft: false,
            totp_period,
        };
    }

    /// Paste clipboard text into the highlighted field of `Modal::Entry`
    /// (`[NORMAL]` `p`/`^V`, `[INSERT]` `^V`).
    fn smart_entry_paste(&mut self) {
        if !self.writable() {
            return;
        }
        let can_text = match &self.modal {
            Modal::Entry { insert: true, .. } => true,
            Modal::Entry { insert: false, sel, fields, .. } => *sel < fields.len(),
            _ => false,
        };
        if can_text {
            match crate::clipboard::paste_text() {
                Ok(text) => {
                    let mut pasted_name = String::new();
                    let mut was_insert = false;
                    let mut blocked_masked = false;
                    if let Modal::Entry { fields, sel, insert, editing_name, reveal, undo, dirty_burst, .. } =
                        &mut self.modal
                    {
                        was_insert = *insert;
                        let f = &mut fields[*sel];
                        pasted_name = f.name.s.clone();
                        if !*insert && f.protected && !*reveal && !f.is_empty_value() {
                            blocked_masked = true;
                        } else {
                            snapshot_undo(fields, undo, dirty_burst, *insert);
                            let f = &mut fields[*sel];
                            if *insert {
                                if *editing_name {
                                    f.name.paste(&text, false);
                                } else {
                                    f.unseal();
                                    paste_into_edit_field(f, &text);
                                }
                            } else {
                                f.unseal();
                                paste_into_edit_field(f, &text);
                                f.seal();
                            }
                        }
                    }
                    if blocked_masked {
                        self.warn(format!("{pasted_name} is masked & non-empty — press i to edit or clear first"));
                        return;
                    }
                    sync_entry_meta(self);
                    self.esc_armed = false;
                    if was_insert {
                        self.ok("Pasted text");
                    } else {
                        self.ok(format!("Pasted into {pasted_name} (u to undo, s to save)"));
                    }
                    return;
                }
                Err(e) if e.contains("exceeds") || e.contains("unavailable") => {
                    self.err(e);
                    return;
                }
                Err(_) => {}
            }
        }
        self.err("clipboard has no text");
    }

    fn confirm_remove_attachment(&mut self, entry_path: Vec<usize>, name: String, total: usize) {
        if !self.writable() {
            return;
        }
        let safe_name = crate::cli::term_safe_line(&name, true);
        let msg = if total > 1 {
            format!("Remove attachment '{safe_name}' (1 of {total}; select a row + d for others)? (y/N)")
        } else {
            format!("Remove attachment '{safe_name}' from this entry? (y/N)")
        };
        let mut prev = std::mem::replace(
            &mut self.modal,
            Modal::Confirm {
                msg,
                action: Action::RemoveAttachment(entry_path, name),
                danger: true,
                opened_at: Instant::now(),
            },
        );
        if matches!(prev, Modal::Entry { .. }) {
            seal_entry_modal(&mut prev);
            self.help_return.push(prev);
        }
    }

    /// Makes `f` the open database and resets the unlock screen.
    fn adopt(&mut self, f: OpenFile) {
        self.disk_stat = file_stat(&f.path);
        self.disk_changed = false;
        self.disk_settings = Some(FileSettingsDraft::from_header(&f.db.header));
        self.file = Some(f);
        self.unlock.pw.set("");
        self.unlock.error = None;
        self.unlock.esc_armed = false;
        self.unlock.conflict_fresh = None;
    }

    fn confirm(&mut self, msg: impl Into<String>, action: Action, danger: bool) {
        self.modal = Modal::Confirm { msg: msg.into(), action, danger, opened_at: Instant::now() };
    }

    fn open_ex_prompt(&mut self) {
        let mut prev = std::mem::replace(
            &mut self.modal,
            Modal::Prompt {
                title: "Vim command (:w :q :wq :q! :e :e! :settings :lock)".into(),
                input: Input::default(),
                action: Action::ExCommand,
            },
        );
        if matches!(prev, Modal::Entry { .. }) {
            seal_entry_modal(&mut prev);
            self.help_return.push(prev);
        }
    }

    fn open_file_settings(&mut self, quit_after_save: bool) {
        let Some(f) = self.file.as_ref() else { return };
        let cur = FileSettingsDraft::from_header(&f.db.header);
        let orig = self.disk_settings.clone().unwrap_or_else(|| cur.clone());
        let mut prev = std::mem::replace(
            &mut self.modal,
            Modal::FileSettings { orig, draft: cur, sel: 0, quit_after_save },
        );
        if matches!(prev, Modal::Entry { .. }) {
            seal_entry_modal(&mut prev);
            self.help_return.push(prev);
        }
    }

    fn hide_revealed(&mut self) {
        match &mut self.modal {
            Modal::Entry { reveal, .. } | Modal::HistoryItem { reveal, .. } => *reveal = false,
            _ => {}
        }
    }

    fn reload_from_disk(&mut self, force: bool) {
        let Some(cur) = self.file.as_ref() else { return };
        if cur.dirty && !force {
            self.confirm("Discard unsaved edits and reload database from disk? (y/N)", Action::ReloadDiscard, true);
            return;
        }
        let yk = cur.db.key.responder.is_some();
        self.hide_revealed();
        if yk {
            self.warn("Reloading… TOUCH YOUR YUBIKEY if it blinks");
        } else {
            self.msg("Reloading… (keys ignored)");
        }
        self.reload_pending = true;
    }

    #[cfg(test)]
    fn do_reload(&mut self) {
        let Some(mut f) = self.file.take() else { return };
        let limits = crate::cli::limits(&self.args);
        let t0 = Instant::now();
        let res = f.reload(&limits);
        self.file = Some(f);
        self.finish_reload(res, t0.elapsed().as_millis());
    }

    #[cfg(test)]
    fn do_conflict_rescue(&mut self) {
        if let (Some(mut parked), Some(mut fresh)) = (self.parked.take(), self.unlock.conflict_fresh.take()) {
            std::mem::swap(&mut parked.db.key, &mut fresh.db.key);
            let res = parked.save_conflict_copy();
            finish_conflict_rescue(self, parked, fresh, res);
        }
    }

    fn finish_reload(&mut self, res: Result<bool>, reload_ms: u128) {
        let discarded = std::mem::take(&mut self.reload_discarded);
        if self.last_input.elapsed() <= self.idle {
            self.last_input = MonoTime::now();
        }
        match res {
            Ok(reloaded) => {
                self.disk_stat = self.file.as_ref().and_then(|f| file_stat(&f.path));
                self.disk_changed = false;
                if reloaded {
                    let kdf_ms = self.file.as_ref().map_or(0, |f| f.db.last_kdf_ms);
                    self.last_open_ms = Some(reload_ms);
                    self.last_open_kdf_ms = Some(kdf_ms);
                    self.modal = Modal::None;
                    self.help_return.clear();
                    self.disk_settings = self.file.as_ref().map(|f| FileSettingsDraft::from_header(&f.db.header));
                    self.settings_staged = false;
                    self.pending_save_settings = None;
                    self.detail_scroll = 0;
                    self.unlock.file_info = probe_file_summary(&self.path);
                    self.refresh();
                    self.ok(format!("Reloaded latest database from disk in {reload_ms} ms (KDF {kdf_ms} ms)"));
                } else if discarded {
                    self.msg("Draft discarded; database on disk is up to date");
                } else {
                    self.msg("Database on disk is already up to date");
                }
            }
            Err(e) => {
                self.err(format!("Reload failed: {e}"));
            }
        }
    }

    fn poll_disk_change(&mut self) {
        if self.disk_poll_at.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.disk_poll_at = Instant::now();
        let Some(f) = &self.file else { return };
        let st = file_stat(&f.path);
        if st != self.disk_stat {
            self.disk_stat = st;
            self.disk_changed = f.changed_on_disk();
        }
    }

    /// Schedules a save: the main loop draws the "touch your YubiKey" status
    /// first, then calls `do_save` (the save blocks during the KDF / touch).
    fn save(&mut self) {
        self.save_opts(false);
    }

    fn save_opts(&mut self, force: bool) {
        if !self.writable() {
            self.pending_save_settings = None;
            return;
        }
        if !force && !self.file.as_ref().is_some_and(|f| f.dirty) {
            self.msg("Nothing to save (press S to inspect / change file settings & save)");
            return;
        }
        let yk = self.file.as_ref().is_some_and(|f| f.db.key.responder.is_some());
        self.hide_revealed();
        if yk {
            self.warn("Saving… TOUCH YOUR YUBIKEY if it blinks (keys ignored)");
        } else {
            let crypto = if let Some(d) = &self.pending_save_settings {
                format!(" [{} · {}]", short_cipher(d.cipher), compact_kdf(&d.kdf))
            } else if let Some(f) = &self.file {
                format!(" [{} · {}]", short_cipher(f.db.header.cipher), compact_kdf(&f.db.header.kdf))
            } else {
                String::new()
            };
            self.msg(format!("Saving{crypto}… (keys ignored)"));
        }
        self.save_pending = true;
    }

    #[cfg(test)]
    fn do_save(&mut self) {
        let pending = self.pending_save_settings.take();
        let backups = self.backups;
        let Some(f) = &mut self.file else { return };
        let t0 = Instant::now();
        let r = save_with_rollback(f, pending.as_ref(), backups);
        self.finish_save_timed(r, Some(t0.elapsed().as_millis()));
    }

    #[cfg(test)]
    fn finish_save(&mut self, r: Result<()>) {
        self.finish_save_timed(r, None);
    }

    fn finish_save_timed(&mut self, r: Result<()>, save_ms: Option<u128>) {
        let Some(f) = &self.file else { return };
        let raw_name =
            f.path.file_name().map_or_else(|| f.path.display().to_string(), |n| n.to_string_lossy().into_owned());
        let name = crate::cli::term_safe_line(&raw_name, true).into_owned();
        let bak_note = if self.backups > 0
            && f.kept_copy.is_none()
            && std::fs::symlink_metadata(f.backup_path()).is_ok_and(|m| m.is_file())
        {
            let raw_bak = f
                .backup_path()
                .file_name()
                .map_or_else(|| f.backup_path().display().to_string(), |n| n.to_string_lossy().into_owned());
            let bak = crate::cli::term_safe_line(&raw_bak, true);
            format!(" (backup: {bak})")
        } else {
            String::new()
        };
        let crypto = format!("{} · {}", f.db.header.cipher.name(), compact_kdf(&f.db.header.kdf));
        let kdf_ms = f.db.last_kdf_ms;
        let timing = match save_ms {
            Some(total) => format!(" in {total} ms (KDF {kdf_ms} ms)"),
            None => String::new(),
        };
        let mut note = crate::cli::term_safe_line(&f.save_note(self.backups), true).into_owned();
        if self.cfg_broken.is_some() {
            note.insert_str(0, if note.is_empty() { CFG_BROKEN } else { "config.toml did not parse (backups = 0); " });
        }
        let info = if note.is_empty() {
            format!("Saved {name}{timing} [{crypto}]{bak_note}")
        } else {
            format!("Saved {name} — {note} [{crypto}]{timing}{bak_note}")
        };
        let saved_stat = file_stat(&f.path);
        match r {
            Ok(()) => {
                self.disk_stat = saved_stat;
                self.disk_changed = false;
                self.disk_settings = self.file.as_ref().map(|f| FileSettingsDraft::from_header(&f.db.header));
                self.settings_staged = false;
                if let Some(ms) = save_ms {
                    self.last_save_ms = Some(ms);
                    self.last_save_kdf_ms = Some(kdf_ms);
                }
                self.unlock.file_info = probe_file_summary(&self.path);
                self.refresh();
                if note.is_empty() {
                    self.ok(info);
                } else {
                    self.warn(info);
                }
            }
            Err(Error::ConflictKept(side)) => {
                self.disk_changed = true;
                let raw = Path::new(&side).file_name().map_or(side.clone(), |n| n.to_string_lossy().into_owned());
                let safe = crate::cli::term_safe_line(&raw, true);
                self.err(format!("Yours: {safe} — not saved, disk changed (merge in KeePassXC)"));
            }
            Err(e) => self.err(format!("NOT saved: {e}")),
        }
        let saved = self.file.as_ref().is_some_and(|f| !f.dirty);
        if std::mem::take(&mut self.quit_after_save) && saved {
            if !note.is_empty() {
                self.exit_notice = Some(note);
            }
            self.quit = true;
        }
    }

    /// Locks now. Unsaved changes and active forms are parked (never auto-saved,
    /// never silently discarded); the screen and clipboard are cleared either way.
    fn lock_now(&mut self) {
        let mut stack = std::mem::take(&mut self.help_return);
        stack.push(std::mem::replace(&mut self.modal, Modal::None));
        let had_entry = stack.iter().any(|m| matches!(m, Modal::Entry { .. }));
        let db_dirty = self.file.as_ref().is_some_and(|f| f.dirty);
        // Walk stacked modals (e.g. Entry -> Generator -> Help) and park an active
        // Entry draft (in [INSERT] or modified) if present, else a standalone Prompt
        // (never orphan a child Prompt over a pristine Entry, nor park an empty Ex prompt on a clean DB).
        let mut parked_entry: Option<Modal> = None;
        let mut parked_prompt: Option<Modal> = None;
        for mut m in stack {
            let park_entry = matches!(&m, Modal::Entry { .. }) && !entry_modal_pristine(self, &m);
            if park_entry {
                if let Modal::Entry { fields, reveal, .. } = &mut m {
                    for f in fields.iter_mut() {
                        f.seal();
                    }
                    // Never shoulder-surf revealed secrets automatically on unlock.
                    *reveal = false;
                }
                parked_entry = Some(m);
            } else if !had_entry {
                if let Modal::Prompt { input, .. } = &m {
                    if !input.s.trim().is_empty() || db_dirty {
                        parked_prompt = Some(m);
                    }
                }
            }
        }
        let form = parked_entry.or(parked_prompt);
        let editing = form.is_some();
        if let Some(m) = form {
            self.parked_modal = Some(m);
        }
        if editing || db_dirty {
            self.parked = self.file.take();
        }
        self.lock();
        if self.parked_modal.is_some() {
            self.warn("Locked — your open form and unsaved changes are kept; unlock to resume");
        } else if self.parked.is_some() {
            self.warn("Locked — unsaved changes kept; unlock to resume");
        }
    }

    fn lock(&mut self) {
        crate::clipboard::clear_now();
        self.esc_armed = false;
        self.help_return.clear();
        self.wipe = true;
        self.disk_changed = false;
        self.disk_stat = None;
        self.file = None;
        self.groups.clear();
        self.entries.clear();
        self.filtered.clear();
        self.search = None;
        self.modal = Modal::None;
        self.clip_left = None;
        self.clip_what.clear();
        self.db_name.clear();
        self.db_badge.clear();
        self.disk_settings = None;
        self.settings_staged = false;
        self.pending_save_settings = None;
        self.detail_scroll = 0;
        self.detail_max_scroll.set(0);
        self.save_pending = false;
        self.conflict_rescue_pending = false;
        self.quit_after_save = false;
        self.reload_pending = false;
        self.reload_discarded = false;
        self.saving = false;
        self.unlock.pw.set("");
        self.unlock.error = None;
        self.unlock.conflict_fresh = None;
        self.unlock.field = 0;
        self.unlock.user_cleared_yk = false;
        #[cfg(not(test))]
        self.rescan_unlock_yubikeys(false);
        self.msg("Locked");
    }

    fn rescan_unlock_yubikeys(&mut self, explicit_rescan: bool) {
        let u = &mut self.unlock;
        let had_slots = !u.slots.is_empty();
        let prev = if u.sel > 0 { u.slots.get(u.sel - 1).map(|k| (k.serial, k.slot)) } else { u.want_yk };
        let (s, mut n) = yubikey::enumerate();
        let (sel, note) = resolve_yk_selection(&s, prev, explicit_rescan && !had_slots, self.args.yubikey.is_some());
        if let Some(msg) = note {
            n.insert(0, msg);
        }
        u.slots = s;
        u.notes = n;
        u.sel = sel;
        if explicit_rescan {
            u.user_cleared_yk = false;
            u.error = None;
        }
    }

    fn prepare_unlock(&mut self) -> Option<PreparedUnlock> {
        #[cfg(not(test))]
        if self.unlock.sel == 0 && !self.unlock.user_cleared_yk && self.unlock.want_yk.is_some() {
            self.rescan_unlock_yubikeys(false);
        }
        let pw = Zeroizing::new(self.unlock.pw.s.clone());
        self.unlock.pw.set("");
        let kf = expand_tilde(self.unlock.keyfile.s.trim());
        let mut k = CompositeKey::new();
        if !pw.is_empty() || (!self.args.no_password && kf.is_empty() && self.unlock.sel == 0) {
            k = k.with_password(pw.as_bytes());
        }
        drop(pw);
        if !kf.is_empty() {
            match k.with_keyfile(Path::new(&kf)) {
                Ok(k2) => k = k2,
                Err(e) => {
                    self.unlock.error = Some(e.to_string());
                    return None;
                }
            }
        }
        let mut slot_choice = None;
        if self.unlock.sel > 0 {
            if let Some(s) = self.unlock.slots.get(self.unlock.sel - 1) {
                slot_choice = Some((s.serial, s.slot));
                let tx_slot = self.touch_tx.clone();
                let hook: yubikey::TouchPrompt = Box::new(move |waiting| {
                    if let Some(tx) = tx_slot.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                        let _ = tx.send(waiting);
                    }
                });
                k = k.with_responder(Box::new(yubikey::HardwareKey::new(s.serial, s.slot, s.touch, Some(hook))));
            }
        }
        #[cfg(debug_assertions)]
        if let Some(m) = &self.args.yubikey_mock {
            if let Ok(h) = std::fs::read_to_string(m) {
                if let Ok(sec) = hex::decode(h.trim()) {
                    k = k.with_responder(Box::new(yubikey::MockYubiKey::new(&sec, true)));
                }
            }
        }
        Some(PreparedUnlock {
            path: self.path.clone(),
            key: k,
            limits: crate::cli::limits(&self.args),
            slot_choice,
            kf,
        })
    }

    #[cfg(test)]
    fn try_unlock(&mut self, cfg: &mut Config) {
        let Some(p) = self.prepare_unlock() else { return };
        let t0 = Instant::now();
        let opened = OpenFile::open(&p.path, p.key, &p.limits);
        self.finish_unlock(cfg, opened, p.slot_choice, p.kf, t0.elapsed().as_millis());
    }

    fn finish_unlock(
        &mut self,
        cfg: &mut Config,
        opened: Result<OpenFile>,
        slot_choice: Option<(u32, u8)>,
        kf: String,
        open_ms: u128,
    ) {
        if self.parked.is_some() {
            // Resume a parked session: the credentials must open the file on disk.
            match opened {
                // The credentials must open the SAME file the parked session
                // belongs to (hash match): opening a swapped-in file with an
                // attacker's password must not hand back the parked session.
                Ok(mut fresh) if self.parked.as_ref().is_some_and(|p| p.disk_hash() == fresh.disk_hash()) => {
                    let mut parked = self.parked.take().unwrap();
                    let kdf_ms = fresh.db.last_kdf_ms;
                    self.last_open_ms = Some(open_ms);
                    self.last_open_kdf_ms = Some(kdf_ms);
                    // Adopt the freshly verified CompositeKey (un-poisons after a
                    // YubiKey check failure and supports swapping to a backup YubiKey).
                    std::mem::swap(&mut parked.db.key, &mut fresh.db.key);
                    let used = DbPrefs {
                        yubikey_serial: parked
                            .db
                            .key
                            .pinned_yubikey_serial()
                            .or_else(|| slot_choice.map(|s| s.0).filter(|&s| s != 0)),
                        yubikey_slot: slot_choice.map(|s| s.1),
                        keyfile: if kf.is_empty() { None } else { std::fs::canonicalize(&kf).ok() },
                    };
                    crate::cli::remember_unlock(&self.path, &self.args, cfg, used.clone());
                    self.unlock.want_yk = used.yubikey_slot.map(|sl| (used.yubikey_serial.unwrap_or(0), sl));
                    self.unlock.user_cleared_yk = false;
                    let fresh_settings = FileSettingsDraft::from_header(&fresh.db.header);
                    self.adopt(parked);
                    self.disk_settings = Some(fresh_settings);
                    self.settings_staged = self.file.as_ref().zip(self.disk_settings.as_ref()).is_some_and(|(f, ds)| {
                        FileSettingsDraft::from_header(&f.db.header) != *ds
                    });
                    self.refresh();
                    if let Some(mut m) = self.parked_modal.take() {
                        unseal_active_entry_field(&mut m);
                        self.modal = m;
                        self.warn(format!("Unlocked in {open_ms} ms (KDF {kdf_ms} ms) — resumed your open form"));
                    } else {
                        self.warn(format!(
                            "Unlocked in {open_ms} ms (KDF {kdf_ms} ms) — resumed with your unsaved changes (press s to save)"
                        ));
                    }
                }
                Ok(fresh) => {
                    // Only offer Ctrl-S conflict rescue if the entered credentials
                    // match the parked session's own credentials (blocks swapped-file attacks).
                    let same_creds = self.parked.as_ref().is_some_and(|p| p.db.key.same_credentials_as(&fresh.db.key));
                    if same_creds && matches!(self.parked_modal, Some(Modal::Entry { .. })) {
                        self.unlock.conflict_fresh = None;
                        self.unlock.error = Some(
                            "The database file changed while locked; an open edit form can't be exported. \
                             Restore the original file and unlock to resume it, or press Esc twice to discard."
                                .into(),
                        );
                    } else if same_creds {
                        self.unlock.conflict_fresh = Some(fresh);
                        self.unlock.error = Some(
                            "The database file changed while locked; unsaved changes stay parked. \
                             Press Ctrl-S or F10 to export parked edits to a .kpt-conflict file & open latest, \
                             restore the original file, or press Esc twice to discard."
                                .into(),
                        );
                    } else {
                        self.unlock.conflict_fresh = None;
                        self.unlock.error = Some(
                            "The database file changed while locked; unsaved changes stay parked and are NOT resumed. \
                             Restore the original file, or press Esc twice to discard them."
                                .into(),
                        );
                    }
                    self.unlock.pw.set("");
                }
                Err(e) => {
                    self.unlock.conflict_fresh = None;
                    self.unlock.error = Some(e.to_string());
                    self.unlock.pw.set("");
                }
            }
            return;
        }
        match opened {
            Ok(f) => {
                let kdf_ms = f.db.last_kdf_ms;
                let dec_ms = open_ms.saturating_sub(kdf_ms);
                let entries_n = f.db.entries(None, false).len();
                let bins_n = f.db.binaries.len();
                let size_str = std::fs::metadata(&f.path).ok().map(|m| fmt_bytes(m.len()));
                self.last_open_ms = Some(open_ms);
                self.last_open_kdf_ms = Some(kdf_ms);
                if f.read_only {
                    if f.db.legacy_kdbx3 {
                        self.warn("KDBX 3.1 read-only; KeePassXC: DB Settings > Security > KDBX 4");
                    } else {
                        self.warn(format!("Opened READ-ONLY in {open_ms} ms (KDF {kdf_ms} ms · decrypt {dec_ms} ms)"));
                    }
                } else {
                    let mut extra = format!("{entries_n} {}", if entries_n == 1 { "entry" } else { "entries" });
                    if bins_n > 0 {
                        extra.push_str(&format!(" · {bins_n} {}", if bins_n == 1 { "file" } else { "files" }));
                    }
                    if let Some(sz) = size_str {
                        extra.push_str(&format!(" · {sz}"));
                    }
                    self.ok(format!("Unlocked in {open_ms} ms (KDF {kdf_ms} ms · decrypt {dec_ms} ms · {extra})"));
                }
                let pinned_serial = f.db.key.pinned_yubikey_serial();
                self.adopt(f);
                // Same rule as the CLI: remember exactly what unlocked the database.
                let used = DbPrefs {
                    yubikey_serial: pinned_serial.or_else(|| slot_choice.map(|s| s.0).filter(|&s| s != 0)),
                    yubikey_slot: slot_choice.map(|s| s.1),
                    keyfile: if kf.is_empty() { None } else { std::fs::canonicalize(&kf).ok() },
                };
                crate::cli::remember_unlock(&self.path, &self.args, cfg, used.clone());
                self.unlock.want_yk = used.yubikey_slot.map(|sl| (used.yubikey_serial.unwrap_or(0), sl));
                self.unlock.user_cleared_yk = false;
                self.gsel = 0;
                self.refresh();
            }
            Err(e) => {
                let mut msg = e.to_string();
                if matches!(e, Error::BadKey) && slot_choice.is_none() && self.unlock.want_yk.is_some() {
                    msg.push_str(" (note: remembered YubiKey was not selected/connected)");
                }
                self.unlock.error = Some(msg);
                self.unlock.pw.set("");
            }
        }
    }
}

fn file_stat(path: &Path) -> Option<(u64, Option<std::time::SystemTime>)> {
    std::fs::metadata(path).ok().map(|m| (m.len(), m.modified().ok()))
}

fn fmt_bytes(n: u64) -> String {
    if n >= (1 << 20) {
        format!("{:.1} MiB", (n as f64) / ((1u64 << 20) as f64))
    } else if n >= 1024 {
        format!("{:.1} KiB", (n as f64) / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn expand_tilde(s: &str) -> String {
    if s == "~" {
        return dirs::home_dir().map(|h| h.to_string_lossy().into_owned()).unwrap_or_else(|| s.to_string());
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest).to_string_lossy().into_owned();
        }
    }
    s.to_string()
}

/// Drains any keystrokes buffered during a blocking YubiKey touch or KDF wait
/// so accidental Yubico OTP keystrokes or impatient keypresses cannot fire TUI actions.
fn drain_pending_events() {
    for _ in 0..1024 {
        if !event::poll(Duration::ZERO).unwrap_or(false) {
            break;
        }
        match event::read() {
            Ok(Event::Paste(mut text)) => text.zeroize(),
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// run loop
// ---------------------------------------------------------------------------

fn preflight_tui_path(path: &Path) -> Result<()> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Other(format!("{} does not exist (create one with `kpt create`)", path.display())));
        }
        Err(e) => return Err(crate::error::io_at(path)(e)),
    };
    if !meta.is_file() {
        return Err(Error::Other(format!("{} is not a regular file", path.display())));
    }
    Ok(())
}

fn resolve_unlock_prefs(path: &Path, args: &KeyArgs, cfg: &Config) -> DbPrefs {
    let mut prefs = if args.no_remember { DbPrefs::default() } else { cfg.prefs(path) };
    if args.no_keyfile {
        prefs.keyfile = None;
    }
    if args.no_yubikey {
        prefs.yubikey_slot = None;
        prefs.yubikey_serial = None;
    }
    prefs
}

fn resolve_yk_selection(
    slots: &[KeySlot],
    want: Option<(u32, u8)>,
    auto_pick_single: bool,
    requested: bool,
) -> (usize, Option<String>) {
    let who = if requested { "Requested" } else { "Remembered" };
    match want {
        Some((se, sl)) if se != 0 => {
            if let Some(i) = slots.iter().position(|k| k.slot == sl && k.serial == se) {
                (i + 1, None)
            } else {
                let alt: Vec<u32> = slots.iter().filter(|k| k.slot == sl).map(|k| k.serial).collect();
                let msg = if let [other] = alt.as_slice() {
                    format!(
                        "{who} YubiKey {se} slot {sl} is not connected — found YubiKey {other} slot {sl}; select it below if it is a backup, or plug in {se} and press F5/^R"
                    )
                } else {
                    format!("{who} YubiKey {se} slot {sl} is not connected — plug it in and press F5/^R")
                };
                (0, Some(msg))
            }
        }
        Some((0, sl)) => {
            let matches: Vec<usize> = slots.iter().enumerate().filter(|(_, k)| k.slot == sl).map(|(i, _)| i).collect();
            if matches.len() == 1 {
                (matches[0] + 1, None)
            } else {
                (0, Some(format!("{who} YubiKey slot {sl}: select your key below or plug it in and press F5/^R")))
            }
        }
        _ => {
            if auto_pick_single && slots.len() == 1 {
                (1, None)
            } else {
                (0, None)
            }
        }
    }
}

pub fn run(path: &Path, args: &KeyArgs, cfg: &mut Config) -> Result<()> {
    preflight_tui_path(path)?;
    let prefs = resolve_unlock_prefs(path, args, cfg);
    let (slots, mut notes) = yubikey::enumerate();
    let want = match &args.yubikey {
        Some(s) => {
            let (sl, se) = crate::cli::parse_yk(s)?;
            Some((se, sl))
        }
        None => prefs.yubikey_slot.map(|sl| (prefs.yubikey_serial.unwrap_or(0), sl)),
    };
    let (sel, sel_note) = resolve_yk_selection(&slots, want, false, args.yubikey.is_some());
    if let Some(msg) = sel_note {
        notes.insert(0, msg);
    }
    let keyfile = args.keyfile.clone().or(prefs.keyfile).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let mut unlock = Unlock::new(&keyfile, slots, notes, sel);
    unlock.want_yk = want;
    let mut app = App::new(path, args, cfg, unlock);
    let prev = std::sync::Arc::new(std::panic::take_hook());
    let prev_restore = std::sync::Arc::clone(&prev);
    std::panic::set_hook(Box::new(move |i| {
        crate::clipboard::clear_now_nonblocking();
        let mut out = std::io::stdout();
        let _ = execute!(
            out,
            crossterm::cursor::Show,
            event::DisableBracketedPaste,
            terminal::Clear(terminal::ClearType::All),
            terminal::LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
        prev(i);
    }));
    struct HookGuard(Option<Box<dyn FnOnce()>>);
    impl Drop for HookGuard {
        fn drop(&mut self) {
            if let Some(restore) = self.0.take() {
                restore();
            }
        }
    }
    let _hook_guard = HookGuard(Some(Box::new(move || {
        std::panic::set_hook(Box::new(move |i| prev_restore(i)));
    })));
    let res = {
        crate::clipboard::install_signal_handlers();
        terminal::enable_raw_mode()?;
        let _guard = TermGuard;
        let mut stdout = std::io::stdout();
        execute!(stdout, terminal::EnterAlternateScreen, event::EnableBracketedPaste)?;
        let mut term = Terminal::new(CrosstermBackend::new(stdout))?;
        let r = main_loop(&mut term, &mut app, cfg);
        crate::clipboard::clear_now();
        r
    };
    if let Some(notice) = app.exit_notice {
        use std::io::IsTerminal;
        eprintln!("kpt: {}", crate::cli::term_safe_line(&notice, std::io::stderr().is_terminal()));
    }
    res
}

struct TermGuard;
impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = execute!(
            out,
            crossterm::cursor::Show,
            event::DisableBracketedPaste,
            terminal::Clear(terminal::ClearType::All),
            terminal::LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

fn run_blocking<B: Backend, T: Send>(
    term: &mut Terminal<B>,
    app: &mut App,
    work: impl FnOnce() -> T + Send,
    mut on_touch: impl FnMut(&mut App, bool),
) -> T {
    struct ClearOnDrop(Arc<Mutex<Option<mpsc::Sender<bool>>>>);
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
    let (tx, rx) = mpsc::channel();
    *app.touch_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    let tx_slot = app.touch_tx.clone();
    std::thread::scope(|s| {
        let handle = s.spawn(move || {
            let _clear = ClearOnDrop(tx_slot);
            work()
        });
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(waiting) => {
                    if !waiting {
                        app.last_input = MonoTime::now();
                    }
                    on_touch(app, waiting);
                    let _ = term.draw(|f| draw(f, app));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let prev_clip = app.clip_left.clone();
                    app.clip_tick(crate::clipboard::tick());
                    if app.clip_left != prev_clip {
                        let _ = term.draw(|f| draw(f, app));
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        handle.join().unwrap()
    })
}

fn check_idle_expiry(app: &mut App, idle: Duration) -> bool {
    if app.last_input.elapsed() <= idle {
        return false;
    }
    if app.file.is_some() {
        app.lock_now();
        if app.parked.is_none() {
            app.msg("Locked after inactivity");
        }
        return true;
    }
    let mut cleared = false;
    if app.unlock.busy {
        app.unlock.busy = false;
        app.unlock.error = None;
        cleared = true;
    }
    if app.conflict_rescue_pending {
        app.conflict_rescue_pending = false;
        cleared = true;
    }
    if app.unlock.conflict_fresh.is_some() {
        app.unlock.conflict_fresh = None;
        app.unlock.error = Some("Conflict rescue timed out; unlock again.".into());
        cleared = true;
    }
    if !app.unlock.pw.s.is_empty() {
        app.unlock.pw.set("");
        cleared = true;
    }
    cleared
}

fn finish_conflict_rescue(app: &mut App, parked: OpenFile, mut fresh: OpenFile, res: Result<PathBuf>) {
    let mut parked = parked;
    std::mem::swap(&mut parked.db.key, &mut fresh.db.key);
    if app.last_input.elapsed() <= app.idle {
        app.last_input = MonoTime::now();
    }
    match res {
        Ok(side) => {
            let dropped = if app.parked_modal.take().is_some() { " (open prompt discarded)" } else { "" };
            let safe_side = crate::cli::term_safe_line(&side.display().to_string(), true).into_owned();
            app.adopt(fresh);
            app.refresh();
            app.warn(format!(
                "Saved parked edits to {safe_side} and opened latest disk file — merge in KeePassXC{dropped}"
            ));
        }
        Err(e) => {
            app.parked = Some(parked);
            app.unlock.conflict_fresh = Some(fresh);
            app.unlock.error = Some(format!("Conflict export failed: {e}"));
        }
    }
}

fn main_loop<B: Backend>(term: &mut Terminal<B>, app: &mut App, cfg: &mut Config) -> Result<()> {
    let idle = app.idle;
    while !app.quit {
        check_idle_expiry(app, idle);
        if app.wipe {
            app.wipe = false;
            term.clear().map_err(|e| Error::Other(e.to_string()))?;
        }
        if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
            let has_unsaved = app.file.as_ref().is_some_and(|f| f.dirty)
                || app.parked.is_some()
                || std::iter::once(&app.modal)
                    .chain(&app.help_return)
                    .any(|m| matches!(m, Modal::Entry { .. }) && !entry_modal_pristine(app, m));
            if has_unsaved {
                app.exit_notice = Some("interrupted by signal — unsaved changes were NOT saved".into());
            }
            app.quit = true;
            break;
        }
        app.clip_tick(crate::clipboard::tick());
        term.draw(|f| draw(f, app)).map_err(|e| Error::Other(e.to_string()))?;
        if app.unlock.busy {
            app.unlock.busy = false;
            if let Some(p) = app.prepare_unlock() {
                let (path, key, limits, slot_choice, kf) = (p.path, p.key, p.limits, p.slot_choice, p.kf);
                let t0 = Instant::now();
                let opened = run_blocking(
                    term,
                    app,
                    move || OpenFile::open(&path, key, &limits),
                    |app, waiting| {
                        app.unlock.error = Some(if waiting {
                            "Unlocking… TOUCH YOUR YUBIKEY now (times out in ~15 s)".into()
                        } else {
                            "✓ YubiKey touched — decrypting…".into()
                        });
                    },
                );
                let ok = opened.is_ok();
                app.finish_unlock(cfg, opened, slot_choice, kf, t0.elapsed().as_millis());
                if ok && app.last_input.elapsed() <= idle {
                    app.last_input = MonoTime::now();
                }
            }
            drain_pending_events();
            continue;
        }
        if app.conflict_rescue_pending {
            app.conflict_rescue_pending = false;
            if let (Some(mut parked), Some(mut fresh)) = (app.parked.take(), app.unlock.conflict_fresh.take()) {
                std::mem::swap(&mut parked.db.key, &mut fresh.db.key);
                let (parked, res) = run_blocking(
                    term,
                    app,
                    move || {
                        let res = parked.save_conflict_copy();
                        (parked, res)
                    },
                    |app, waiting| {
                        app.unlock.error = Some(if waiting {
                            "Exporting conflict copy… TOUCH YOUR YUBIKEY now (times out in ~15 s)".into()
                        } else {
                            "✓ YubiKey touched — encrypting conflict copy…".into()
                        });
                    },
                );
                finish_conflict_rescue(app, parked, fresh, res);
            }
            drain_pending_events();
            continue;
        }
        if app.save_pending {
            app.save_pending = false;
            if let Some(mut f) = app.file.take() {
                let pending = app.pending_save_settings.take();
                let backups = app.backups;
                app.saving = true;
                let t0 = Instant::now();
                let (f, r) = run_blocking(
                    term,
                    app,
                    move || {
                        let r = save_with_rollback(&mut f, pending.as_ref(), backups);
                        (f, r)
                    },
                    |app, waiting| {
                        if waiting {
                            app.warn("Saving… TOUCH YOUR YUBIKEY now (times out in ~15 s)");
                        } else {
                            app.ok("YubiKey touched — encrypting & saving…");
                        }
                    },
                );
                app.saving = false;
                app.file = Some(f);
                app.finish_save_timed(r, Some(t0.elapsed().as_millis()));
                if app.last_input.elapsed() <= idle {
                    app.last_input = MonoTime::now();
                }
            }
            drain_pending_events();
            continue;
        }
        if app.reload_pending {
            app.reload_pending = false;
            if let Some(mut f) = app.file.take() {
                let limits = crate::cli::limits(&app.args);
                app.saving = true;
                let t0 = Instant::now();
                let (f, r) = run_blocking(
                    term,
                    app,
                    move || {
                        let r = f.reload(&limits);
                        (f, r)
                    },
                    |app, waiting| {
                        if waiting {
                            app.warn("Reloading… TOUCH YOUR YUBIKEY now (times out in ~15 s)");
                        } else {
                            app.ok("YubiKey touched — decrypting…");
                        }
                    },
                );
                app.saving = false;
                app.file = Some(f);
                app.finish_reload(r, t0.elapsed().as_millis());
            }
            drain_pending_events();
            continue;
        }
        if app.file.is_some() {
            app.poll_disk_change();
        }
        let ready = match event::poll(Duration::from_millis(500)) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if ready {
            let mut ev = match event::read() {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            if check_idle_expiry(app, idle) {
                if let Event::Paste(text) = &mut ev {
                    text.zeroize();
                }
                continue;
            }
            if let Event::Paste(text) = &mut ev {
                app.last_input = MonoTime::now();
                paste(app, text);
                text.zeroize();
            }
            if let Event::Key(k) = ev {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                app.last_input = MonoTime::now();
                if matches!(app.status_level, Level::Warn | Level::Err)
                    && app.status_at.elapsed() > Duration::from_millis(300)
                {
                    app.status.clear();
                }
                if app.file.is_none() {
                    unlock_key(app, k);
                } else {
                    key(app, k);
                }
            }
        }
        check_idle_expiry(app, idle);
    }
    crate::clipboard::clear_now();
    Ok(())
}

impl App {
    fn clip_tick(&mut self, left: Option<u64>) {
        match (left, self.clip_left.is_some()) {
            (Some(n), _) => self.clip_left = Some((self.clip_what.clone(), n)),
            (None, true) => {
                self.clip_left = None;
                if self.file.is_some() {
                    self.msg("Clipboard cleared");
                }
            }
            (None, false) => {}
        }
    }
}

fn save_with_rollback(f: &mut OpenFile, pending: Option<&FileSettingsDraft>, backups: usize) -> Result<()> {
    let saved_cipher = f.db.header.cipher;
    let saved_compressed = f.db.header.compressed;
    let saved_kdf = f.db.header.kdf.clone();
    let saved_dict = f.db.header.kdf_dict.clone();
    if let Some(d) = pending {
        d.apply_to(&mut f.db);
    }
    let r = f.save_with_backups(backups);
    if r.is_err() {
        f.db.header.cipher = saved_cipher;
        f.db.header.compressed = saved_compressed;
        f.db.header.kdf = saved_kdf;
        f.db.header.kdf_dict = saved_dict;
    }
    r
}

fn unlock_key(app: &mut App, k: KeyEvent) {
    let u = &mut app.unlock;
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    if k.code != KeyCode::Esc {
        u.esc_armed = false;
    }
    let rescue = (k.code == KeyCode::Char('s') && ctrl) || k.code == KeyCode::F(10);
    if !rescue && u.conflict_fresh.take().is_some() {
        u.error = None;
    }
    if ctrl && k.code == KeyCode::Char('v') && u.field <= 1 {
        if let Ok(text) = crate::clipboard::paste_text() {
            match u.field {
                0 => u.pw.paste(&text, false),
                1 => u.keyfile.paste(&text, false),
                _ => {}
            }
        }
        return;
    }
    match k.code {
        KeyCode::Char('c') if ctrl => {
            if app.parked.is_some() {
                u.error = Some(
                    "Unsaved changes are kept while locked. Press Esc twice to DISCARD them and quit (Ctrl-C never discards)."
                        .into(),
                );
            } else {
                app.quit = true;
            }
        }
        KeyCode::Esc => {
            if app.parked.is_some() && !u.esc_armed {
                u.esc_armed = true;
                u.error =
                    Some("Unsaved changes are kept while locked. Press Esc again to DISCARD them and quit.".into());
            } else {
                app.parked = None;
                app.parked_modal = None;
                app.quit = true;
            }
        }
        KeyCode::Tab | KeyCode::Down if u.field < 2 => u.field += 1,
        KeyCode::BackTab if u.field == 0 => u.field = 2,
        KeyCode::BackTab | KeyCode::Up if u.field > 0 && !(u.field == 2 && u.sel > 0 && k.code == KeyCode::Up) => {
            u.field -= 1
        }
        KeyCode::Up if u.field == 2 => {
            u.sel = u.sel.saturating_sub(1);
            u.user_cleared_yk = u.sel == 0;
        }
        KeyCode::Down if u.field == 2 => {
            u.sel = (u.sel + 1).min(u.slots.len());
            u.user_cleared_yk = u.sel == 0;
        }
        KeyCode::Tab if u.field == 2 => u.field = 0,
        KeyCode::Char('s') | KeyCode::F(10) if rescue && u.conflict_fresh.is_some() => {
            let yk = u.conflict_fresh.as_ref().is_some_and(|f| f.db.key.responder.is_some());
            u.error = Some(if yk {
                "Exporting conflict copy… TOUCH YOUR YUBIKEY if it blinks".into()
            } else {
                "Exporting conflict copy…".into()
            });
            app.conflict_rescue_pending = true;
        }
        KeyCode::F(5) | KeyCode::Char('r') if k.code == KeyCode::F(5) || ctrl => {
            app.rescan_unlock_yubikeys(true);
        }
        KeyCode::Enter => {
            u.busy = true;
            // drawn before the blocking unlock: say exactly what the wait needs
            let touch = u.sel > 0 && u.slots.get(u.sel - 1).is_some_and(|s| s.touch != Some(false));
            u.error = Some(if touch {
                "Unlocking… TOUCH YOUR YUBIKEY when it blinks (times out in ~15 s)".into()
            } else if let Some(info) = &u.file_info {
                format!("Unlocking… ({info})")
            } else {
                "Unlocking… (key derivation can take a few seconds)".into()
            });
        }
        _ => match u.field {
            0 => {
                u.pw.key(&k, false);
            }
            1 => {
                u.keyfile.key(&k, false);
            }
            _ => {}
        },
    }
}

/// Inserts text into an unsealed `EditField`, replacing the default
/// `otpauth://totp/?secret=` template when pasting a full `otpauth://` URI.
fn paste_into_edit_field(f: &mut EditField, text: &str) {
    let trimmed = text.trim();
    if f.name.s == "otp"
        && f.value.s == "otpauth://totp/?secret="
        && trimmed.as_bytes().get(..10).is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth://"))
    {
        f.value.set("");
        f.value.paste(trimmed, false);
        return;
    }
    let ml = f.name.s == "Notes";
    f.value.paste(text, ml);
}

/// Bracketed paste goes as text into the focused text field only; with no
/// text field focused it is ignored (never replayed as commands).
const MAX_PASTE_BYTES: usize = 1 << 20;

fn paste(app: &mut App, text: &str) {
    if text.len() > MAX_PASTE_BYTES {
        if app.file.is_none() {
            app.unlock.error = Some("Pasted text exceeds 1 MiB limit".into());
        } else {
            app.err("Pasted text exceeds 1 MiB limit");
        }
        return;
    }
    if app.file.is_none() {
        let u = &mut app.unlock;
        u.esc_armed = false;
        if u.conflict_fresh.take().is_some() {
            u.error = None;
        }
        match u.field {
            0 => u.pw.paste(text, false),
            1 => u.keyfile.paste(text, false),
            _ => {}
        }
        return;
    }
    match &mut app.modal {
        Modal::Help { scroll, filter, .. } => {
            filter.paste(text, false);
            *scroll = 0;
        }
        Modal::Prompt { input, .. } => input.paste(text, false),
        Modal::Entry { fields, sel, insert: true, editing_name, undo, dirty_burst, .. } => {
            if !text.is_empty() {
                snapshot_undo(fields, undo, dirty_burst, true);
                let f = &mut fields[*sel];
                if *editing_name {
                    f.name.paste(text, false);
                } else {
                    f.unseal();
                    paste_into_edit_field(f, text);
                }
                sync_entry_meta(app);
            }
            app.esc_armed = false;
        }
        Modal::None if app.search.is_some() => {
            if let Some(s) = app.search.as_mut() {
                s.paste(text, false);
            }
            app.esel.select(Some(0));
            app.refresh();
        }
        _ => {}
    }
}

fn key(app: &mut App, k: KeyEvent) {
    // Ctrl-C means "back" everywhere except the browse screen (where it quits):
    // it never copies a secret, whatever screen is open — and never discards a
    // changed Entry draft (that takes a deliberate second Esc).
    if k.modifiers.contains(KeyModifiers::CONTROL)
        && k.code == KeyCode::Char('c')
        && app.esc_armed
        && matches!(app.modal, Modal::Entry { insert: false, .. })
    {
        app.msg("Press Esc to DISCARD this draft — s saves it (Ctrl-C never discards)");
        return;
    }
    let k = if k.modifiers.contains(KeyModifiers::CONTROL)
        && k.code == KeyCode::Char('c')
        && (!matches!(app.modal, Modal::None) || app.search.is_some())
    {
        KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)
    } else {
        k
    };
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    // Alt/Meta+char outside text fields must not act as the bare letter (Alt-d is not `d`);
    // Entry [INSERT] handles its own Alt-r and text fields drop/map the rest.
    let in_search = matches!(app.modal, Modal::None) && app.search.is_some();
    if !ctrl
        && k.modifiers.contains(KeyModifiers::ALT)
        && matches!(k.code, KeyCode::Char(_))
        && !matches!(app.modal, Modal::Entry { insert: true, .. } | Modal::Prompt { .. } | Modal::Help { .. })
        && !in_search
    {
        return;
    }
    let typing =
        matches!(app.modal, Modal::Entry { insert: true, .. } | Modal::Prompt { .. } | Modal::Help { .. }) || in_search;
    if (ctrl && k.code == KeyCode::Char('l')) || (!typing && k.code == KeyCode::Char('L')) {
        app.lock_now();
        return;
    }
    let hist_n = match &app.modal {
        Modal::History { entry_path, .. } | Modal::HistoryItem { entry_path, .. } => app.history_len(entry_path),
        _ => 0,
    };
    let hitems = match &app.modal {
        Modal::HistoryItem { entry_path, idx, .. } => app.history_view_items(entry_path, *idx),
        _ => vec![],
    };
    // ---- modals
    match &mut app.modal {
        Modal::None => {}
        Modal::Help { scroll, filter, .. } => {
            if ctrl && k.code == KeyCode::Char('v') {
                if let Ok(text) = crate::clipboard::paste_text() {
                    filter.paste(&text, false);
                    *scroll = 0;
                }
                return;
            }
            match k.code {
                KeyCode::Esc if !filter.s.is_empty() => {
                    filter.set("");
                    *scroll = 0;
                }
                KeyCode::Esc | KeyCode::F(1) => close_help(app),
                KeyCode::Char('?') if filter.s.is_empty() => close_help(app),
                KeyCode::Down => *scroll = scroll.saturating_add(1),
                KeyCode::Up => *scroll = scroll.saturating_sub(1),
                KeyCode::PageDown => *scroll = scroll.saturating_add(10),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                _ => {
                    if filter.key(&k, false) {
                        *scroll = 0;
                    }
                }
            }
            return;
        }
        Modal::Entry { .. } => {
            entry_key(app, k);
            return;
        }
        Modal::History { entry_path, sel } => {
            let ep = entry_path.clone();
            let n = hist_n;
            let storage = |sel: usize| n.saturating_sub(1).saturating_sub(sel);
            match k.code {
                KeyCode::Esc | KeyCode::Char('q') if k.code == KeyCode::Esc || !ctrl => {
                    app.open_entry_at(ep, false);
                }
                KeyCode::Down | KeyCode::Char('j') if !ctrl => *sel = (*sel + 1).min(n.saturating_sub(1)),
                KeyCode::Up | KeyCode::Char('k') if !ctrl => *sel = sel.saturating_sub(1),
                KeyCode::Char('g') if !ctrl => *sel = 0,
                KeyCode::Char('G') if !ctrl => *sel = n.saturating_sub(1),
                KeyCode::Enter if n > 0 => {
                    let idx = storage(*sel);
                    let items = app.history_view_items(&ep, idx);
                    let psel = items
                        .iter()
                        .position(|it| matches!(it, ViewItem::Field(name) if name == "Password"))
                        .unwrap_or(0);
                    app.detail_scroll = 0;
                    app.modal = Modal::HistoryItem { entry_path: ep, idx, reveal: false, sel: psel };
                }
                KeyCode::Char('R') if !ctrl && n > 0 => {
                    let idx = storage(*sel);
                    app.confirm_restore(&ep, idx);
                }
                KeyCode::Char('d') | KeyCode::Delete if !ctrl && n > 0 => {
                    let idx = storage(*sel);
                    if app.writable() {
                        app.confirm(
                            "Permanently delete this history version and any unreferenced attachments? (y/N)",
                            Action::DeleteHistory(ep, idx),
                            true,
                        );
                    }
                }
                KeyCode::Char('?') | KeyCode::F(1) if !ctrl => open_help(app),
                _ => {}
            }
            return;
        }
        Modal::HistoryItem { entry_path, idx, reveal, sel } => {
            let ep = entry_path.clone();
            let idx = *idx;
            let max_i = hitems.len().saturating_sub(1);
            *sel = (*sel).min(max_i);
            let cur_sel = *sel;
            match k.code {
                KeyCode::Char('v') if !ctrl => *reveal = !*reveal,
                KeyCode::Down | KeyCode::Char('j') if !ctrl => {
                    let prev = *sel;
                    *sel = (*sel + 1).min(max_i);
                    if *sel != prev {
                        app.detail_scroll = 0;
                    }
                }
                KeyCode::Up | KeyCode::Char('k') if !ctrl => {
                    let prev = *sel;
                    *sel = sel.saturating_sub(1);
                    if *sel != prev {
                        app.detail_scroll = 0;
                    }
                }
                KeyCode::Char('J') if !ctrl => {
                    app.detail_scroll = (app.detail_scroll + 1).min(app.detail_max_scroll.get());
                }
                KeyCode::Char('K') if !ctrl => {
                    app.detail_scroll = app.detail_scroll.saturating_sub(1);
                }
                KeyCode::Char('e') if ctrl => {
                    app.detail_scroll = (app.detail_scroll + 1).min(app.detail_max_scroll.get());
                }
                KeyCode::Char('y') if ctrl => {
                    app.detail_scroll = app.detail_scroll.saturating_sub(1);
                }
                KeyCode::Char('d') | KeyCode::PageDown if ctrl || k.code == KeyCode::PageDown => {
                    let max_sub = app.detail_max_scroll.get();
                    if app.detail_scroll < max_sub {
                        app.detail_scroll = (app.detail_scroll + 5).min(max_sub);
                    } else {
                        let prev = *sel;
                        *sel = sel.saturating_add(5).min(max_i);
                        if *sel != prev {
                            app.detail_scroll = 0;
                        }
                    }
                }
                KeyCode::Char('u') | KeyCode::PageUp if ctrl || k.code == KeyCode::PageUp => {
                    if app.detail_scroll > 0 {
                        app.detail_scroll = app.detail_scroll.saturating_sub(5);
                    } else {
                        let prev = *sel;
                        *sel = sel.saturating_sub(5);
                        if *sel != prev {
                            app.detail_scroll = 0;
                        }
                    }
                }
                KeyCode::Char('g') if !ctrl => {
                    *sel = 0;
                    app.detail_scroll = 0;
                }
                KeyCode::Char('G') if !ctrl => {
                    let prev = *sel;
                    *sel = max_i;
                    if *sel != prev {
                        app.detail_scroll = 0;
                    }
                }
                KeyCode::Char('y' | 'c' | ' ') if !ctrl => {
                    let h =
                        app.db().entry(&ep).and_then(|x| x.child("History")).and_then(|h| h.elems().nth(idx)).cloned();
                    if let Some(h) = h {
                        match hitems.get(cur_sel) {
                            Some(ViewItem::Field(name)) => {
                                let v = db::field(&h, name).map(|raw| app.db().resolve_field_ref(&h, &raw));
                                app.clip_value(name, v, "");
                            }
                            Some(ViewItem::Totp) => app.clip_totp(crate::totp::Totp::from_entry(&h)),
                            Some(ViewItem::Attachment(..)) => app.msg(ATTACHMENT_HINT),
                            None => {}
                        }
                    }
                }
                KeyCode::Char('R') if !ctrl => app.confirm_restore(&ep, idx),
                KeyCode::Char('?') | KeyCode::F(1) if !ctrl => open_help(app),
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') if k.code != KeyCode::Char('q') || !ctrl => {
                    let n = hist_n;
                    app.detail_scroll = 0;
                    app.modal = Modal::History { entry_path: ep, sel: n.saturating_sub(1).saturating_sub(idx) };
                }
                _ => {}
            }
            return;
        }
        Modal::Confirm { action, opened_at, .. } => {
            // Vim `dd` ergonomics: if DeleteEntry confirm just opened (<300 ms),
            // ignore a second `d` so `dd` keeps the confirm open (still requires `y`!).
            if matches!(action, Action::DeleteEntry(_))
                && !ctrl
                && k.code == KeyCode::Char('d')
                && opened_at.elapsed() < Duration::from_millis(300)
            {
                return;
            }
            let a = action.clone();
            app.modal = Modal::None;
            // Dirty-quit confirm: `s` saves & quits immediately; `S` opens Save & File Settings first.
            if matches!(a, Action::Quit) && !ctrl && !k.modifiers.contains(KeyModifiers::ALT) {
                if k.code == KeyCode::Char('s') {
                    app.save();
                    app.quit_after_save = app.save_pending;
                    return;
                }
                if k.code == KeyCode::Char('S') {
                    app.open_file_settings(true);
                    return;
                }
            }
            if ctrl || k.modifiers.contains(KeyModifiers::ALT) || !matches!(k.code, KeyCode::Char('y' | 'Y')) {
                if let Action::RemoveAttachment(..) = a {
                    if matches!(app.help_return.last(), Some(Modal::Entry { .. })) {
                        pop_return_modal(app);
                    }
                }
                if !matches!(a, Action::Quit) {
                    app.msg("Cancelled");
                }
                return;
            }
            match a {
                Action::DeleteEntry(p) => {
                    let Some(f) = app.file.as_mut() else { return };
                    match f.db.delete_entry(&p) {
                        Ok(perm) => {
                            f.db.compact_binaries();
                            app.mark_dirty();
                            app.ok(if perm {
                                "Deleted permanently (unsaved — press s)"
                            } else {
                                "Moved to Recycle Bin (unsaved — press s)"
                            });
                        }
                        Err(e) => app.err(e.to_string()),
                    }
                    app.refresh();
                }
                Action::DeleteHistory(p, idx) => {
                    let Some(f) = app.file.as_mut() else { return };
                    match f.db.delete_history_item(&p, idx) {
                        Ok(true) => {
                            app.mark_dirty();
                            app.ok("History version deleted (unsaved — press s)");
                        }
                        Ok(false) => app.warn("History version no longer exists"),
                        Err(e) => app.err(e.to_string()),
                    }
                    app.refresh();
                    let n = app.history_len(&p);
                    if n > 0 {
                        app.modal = Modal::History { entry_path: p, sel: 0 };
                    } else {
                        app.open_entry_at(p, false);
                    }
                }
                Action::RestoreHistory(p, idx) => {
                    let Some(f) = app.file.as_mut() else { return };
                    match f.db.restore_history(&p, idx) {
                        Ok(true) => {
                            app.mark_dirty();
                            app.ok("Version restored; the previous one is now in history (unsaved — press s)");
                        }
                        Ok(false) => app.msg("That version is identical to the current one"),
                        Err(e) => app.err(e.to_string()),
                    }
                    app.refresh();
                    app.open_entry_at(p, false);
                }
                Action::RemoveAttachment(p, name) => {
                    let Some(f) = app.file.as_mut() else { return };
                    match f.db.remove_attachment(&p, &name) {
                        Ok(true) => {
                            let safe = crate::cli::term_safe_line(&name, true);
                            app.mark_dirty();
                            app.ok(format!("Removed attachment '{safe}' (unsaved — press s)"));
                        }
                        Ok(false) => app.warn("Attachment no longer exists"),
                        Err(e) => app.err(e.to_string()),
                    }
                    app.refresh();
                    if matches!(app.help_return.last(), Some(Modal::Entry { .. })) {
                        pop_return_modal(app);
                    } else {
                        app.open_entry_at(p, false);
                    }
                }
                Action::ReloadDiscard => app.reload_from_disk(true),
                Action::Quit => app.quit = true,
                _ => {}
            }
            return;
        }
        Modal::Prompt { input, action, .. } => {
            if ctrl && k.code == KeyCode::Char('v') {
                if let Ok(text) = crate::clipboard::paste_text() {
                    input.paste(&text, false);
                }
                return;
            }
            match k.code {
                KeyCode::F(1) => open_help(app),
                KeyCode::Esc => {
                    if matches!(app.help_return.last(), Some(Modal::Entry { .. })) {
                        pop_return_modal(app);
                    } else {
                        app.modal = Modal::None;
                    }
                }
                KeyCode::Enter => {
                    let name = input.s.trim().to_string();
                    let a = action.clone();
                    if matches!(app.help_return.last(), Some(Modal::Entry { .. })) {
                        pop_return_modal(app);
                    } else {
                        app.modal = Modal::None;
                    }
                    if name.is_empty() {
                        app.warn(match a {
                            Action::AddGroup(_) | Action::RenameGroup(_) => "Name must not be empty — nothing changed",
                            _ => "Input must not be empty — nothing changed",
                        });
                        return;
                    }
                    if let Action::ExCommand = a {
                        let cmd = name.trim_start_matches(':').trim();
                        match cmd {
                            "w" | "write" => {
                                if matches!(app.modal, Modal::Entry { .. })
                                    && !entry_modal_pristine(app, &app.modal)
                                    && !commit_entry(app, true)
                                {
                                    return;
                                }
                                app.save();
                            }
                            "q" | "quit" => {
                                if matches!(app.modal, Modal::Entry { .. }) {
                                    if !entry_modal_pristine(app, &app.modal) {
                                        app.warn("Unsaved entry draft — use :w to save, or :q! to discard");
                                    } else {
                                        app.modal = Modal::None;
                                    }
                                    return;
                                }
                                let dirty = app.file.as_ref().is_some_and(|f| f.dirty);
                                if dirty {
                                    app.warn("Unsaved changes — use :wq to save & quit, or :q! to discard");
                                } else {
                                    app.quit = true;
                                }
                            }
                            "q!" | "quit!" => {
                                if matches!(app.modal, Modal::Entry { .. }) {
                                    let was_dirty = !entry_modal_pristine(app, &app.modal);
                                    app.modal = Modal::None;
                                    app.esc_armed = false;
                                    if was_dirty {
                                        app.msg("Draft discarded");
                                    }
                                } else {
                                    app.quit = true;
                                }
                            }
                            "wq" | "x" => {
                                if matches!(app.modal, Modal::Entry { .. }) {
                                    if !entry_modal_pristine(app, &app.modal) && !commit_entry(app, false) {
                                        return;
                                    }
                                    app.modal = Modal::None;
                                    if app.file.as_ref().is_some_and(|f| f.dirty) {
                                        app.save();
                                    }
                                    return;
                                }
                                if app.file.as_ref().is_some_and(|f| f.dirty) {
                                    // same path as `s`: the TOUCH prompt is drawn before the save blocks
                                    app.save();
                                    app.quit_after_save = app.save_pending;
                                } else {
                                    app.quit = true;
                                }
                            }
                            "e" | "edit" | "reload" => {
                                if matches!(app.modal, Modal::Entry { .. }) && !entry_modal_pristine(app, &app.modal) {
                                    app.warn("Save (:w) or discard (:q!) entry draft before reloading");
                                } else {
                                    app.reload_from_disk(false);
                                }
                            }
                            "e!" | "edit!" => {
                                let discarded =
                                    matches!(app.modal, Modal::Entry { .. }) && !entry_modal_pristine(app, &app.modal);
                                if matches!(app.modal, Modal::Entry { .. }) {
                                    app.modal = Modal::None;
                                    app.esc_armed = false;
                                }
                                app.reload_discarded = discarded;
                                app.reload_from_disk(true);
                            }
                            "lock" | "L" => app.lock_now(),
                            "settings" | "crypto" | "saveas" | "info" => app.open_file_settings(false),
                            other => app
                                .warn(format!("Unknown command ':{other}' (try :w :q :wq :q! :e :e! :settings :lock)")),
                        }
                        return;
                    }
                    let Some(f) = app.file.as_mut() else { return };
                    let r = match a {
                        Action::AddGroup(p) => f.db.add_group(&p, &name).map(|_| ()),
                        Action::RenameGroup(p) => f.db.rename_group(&p, &name),
                        _ => Ok(()),
                    };
                    match r {
                        Ok(()) => {
                            app.mark_dirty();
                            app.ok("Group updated (unsaved — press s)");
                        }
                        Err(e) => app.err(e.to_string()),
                    }
                    app.refresh();
                }
                _ => {
                    input.key(&k, false);
                }
            }
            return;
        }
        Modal::Generator { len, symbols, words, value, into_edit } => {
            let into = *into_edit;
            match k.code {
                KeyCode::Esc | KeyCode::Char('q') if k.code == KeyCode::Esc || !ctrl => {
                    // from Entry: back to the form, Password unchanged
                    if into {
                        pop_return_modal(app);
                    } else {
                        app.modal = Modal::None;
                    }
                    return;
                }
                KeyCode::Char('?') | KeyCode::F(1) if !ctrl => {
                    open_help(app);
                    return;
                }
                KeyCode::Enter | KeyCode::Char('y' | 'c') if into && (k.code == KeyCode::Enter || !ctrl) => {
                    let copy_too = matches!(k.code, KeyCode::Char('y' | 'c'));
                    let v = value.clone();
                    let secs = app.clip_secs;
                    pop_return_modal(app);
                    let mut in_insert = false;
                    if let Modal::Entry { fields, sel, insert, editing_name, undo, dirty_burst, .. } = &mut app.modal {
                        in_insert = *insert;
                        *undo = Some(fields.iter().map(EditField::clone_sealed).collect());
                        if *insert {
                            *dirty_burst = true;
                        }
                        if let Some((pi, f)) = fields.iter_mut().enumerate().find(|(_, f)| f.name.s == "Password") {
                            f.set_value(&v, *insert && !*editing_name && *sel == pi);
                        }
                        app.esc_armed = false;
                    }
                    sync_entry_meta(app);
                    if copy_too {
                        app.clip_left = None;
                        match crate::clipboard::copy(v, secs) {
                            Ok(()) => {
                                app.clip_what = "Generated password".into();
                                app.clip_left = Some((app.clip_what.clone(), secs));
                                app.ok("Generated password set & copied");
                            }
                            Err(e) => app.err(format!("Password set; clipboard: {e}")),
                        }
                    } else {
                        let hint = if in_insert { "Ctrl-S keeps" } else { "s saves" };
                        app.ok(format!("Generated password put into Password ({hint})"));
                    }
                    return;
                }
                KeyCode::Char('+') | KeyCode::Right => match words {
                    Some(w) => *w = (*w + 1).min(40),
                    None => *len = (*len + 1).min(128),
                },
                KeyCode::Char('-') | KeyCode::Left => match words {
                    Some(w) => *w = w.saturating_sub(1).max(3),
                    None => *len = len.saturating_sub(1).max(8),
                },
                KeyCode::Char('s') if !ctrl => *symbols = !*symbols,
                KeyCode::Char('w') if !ctrl => {
                    *words = if words.is_some() { None } else { Some(crate::gen::DEFAULT_PASSPHRASE_WORDS) }
                }
                KeyCode::Char('y' | 'c') | KeyCode::Enter if !ctrl && !into => {
                    let v = value.clone();
                    let secs = app.clip_secs;
                    let r = crate::clipboard::copy(v, secs);
                    (app.modal, app.clip_left) = (Modal::None, None);
                    match r {
                        Ok(()) => {
                            app.clip_what = "Generated password".into();
                            app.clip_left = Some((app.clip_what.clone(), secs));
                            app.ok("Generated password copied");
                        }
                        Err(e) => app.err(e),
                    }
                    return;
                }
                KeyCode::Char(' ') => {} // new value, same options
                _ => return,             // other keys do nothing (no silent regenerate)
            }
            if let Modal::Generator { len, symbols, words, value, .. } = &mut app.modal {
                *value = match words {
                    Some(w) => crate::gen::passphrase(*w, " "),
                    None => {
                        crate::gen::password(&crate::gen::Opts { len: *len, symbols: *symbols, ..Default::default() })
                    }
                };
            }
            return;
        }
        Modal::FileSettings { orig, draft, sel, quit_after_save } => {
            let ro = app.file.as_ref().is_some_and(|f| f.read_only);
            let rows = draft.row_count();
            let cur_sel = (*sel).min(rows.saturating_sub(1));
            let orig_c = orig.clone();
            let draft_c = draft.clone();
            let qas = *quit_after_save;
            match k.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    pop_return_modal(app);
                    return;
                }
                KeyCode::Char('?') | KeyCode::F(1) if !ctrl => {
                    open_help(app);
                    return;
                }
                KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab if !ctrl => {
                    if let Modal::FileSettings { sel, .. } = &mut app.modal {
                        *sel = if cur_sel == 0 { rows.saturating_sub(1) } else { cur_sel - 1 };
                    }
                    return;
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab if !ctrl => {
                    if let Modal::FileSettings { sel, .. } = &mut app.modal {
                        *sel = (cur_sel + 1) % rows.max(1);
                    }
                    return;
                }
                KeyCode::Left | KeyCode::Char('h' | '-') if !ctrl => {
                    if ro {
                        app.writable();
                        return;
                    }
                    let lim = crate::cli::limits(&app.args);
                    if let Modal::FileSettings { draft, sel, .. } = &mut app.modal {
                        draft.step(cur_sel, -1, &lim);
                        *sel = (*sel).min(draft.row_count().saturating_sub(1));
                    }
                    return;
                }
                KeyCode::Right | KeyCode::Char('l' | '+' | ' ') if !ctrl => {
                    if ro {
                        app.writable();
                        return;
                    }
                    let lim = crate::cli::limits(&app.args);
                    if let Modal::FileSettings { draft, sel, .. } = &mut app.modal {
                        draft.step(cur_sel, 1, &lim);
                        *sel = (*sel).min(draft.row_count().saturating_sub(1));
                    }
                    return;
                }
                KeyCode::Char('r') if !ctrl => {
                    if ro {
                        app.writable();
                        return;
                    }
                    if let Modal::FileSettings { draft, sel, .. } = &mut app.modal {
                        *draft = orig_c;
                        *sel = (*sel).min(draft.row_count().saturating_sub(1));
                    }
                    app.msg("Reset settings to current database header");
                    return;
                }
                KeyCode::Char('a') if !ctrl => {
                    if !app.writable() {
                        return;
                    }
                    pop_return_modal(app);
                    if draft_c == orig_c {
                        if app.settings_staged {
                            if let Some(f) = app.file.as_mut() {
                                orig_c.apply_to(&mut f.db);
                            }
                            app.settings_staged = false;
                            app.refresh();
                            app.msg("File settings restored to database header");
                        } else {
                            app.msg("File settings unchanged");
                        }
                        return;
                    }
                    if app.disk_settings.is_none() {
                        app.disk_settings = Some(orig_c);
                    }
                    let summary = format!("{} · {}", draft_c.cipher.name(), compact_kdf(&draft_c.kdf));
                    if let Some(f) = app.file.as_mut() {
                        draft_c.apply_to(&mut f.db);
                    }
                    app.settings_staged = true;
                    app.mark_dirty();
                    app.refresh();
                    app.ok(format!("Staged file settings [{summary}] — press s to save"));
                    return;
                }
                KeyCode::Enter => {
                    if !app.writable() {
                        return;
                    }
                    app.msg(if qas {
                        "Press s to save & quit, Esc to cancel"
                    } else {
                        "Press s to save now, a to apply"
                    });
                    return;
                }
                KeyCode::Char('s') => {
                    if !app.writable() {
                        return;
                    }
                    pop_return_modal(app);
                    // If opened from a dirty Entry draft, commit the draft first so entry edits
                    // and new encryption settings land together in one atomic save.
                    if matches!(app.modal, Modal::Entry { .. })
                        && !entry_modal_pristine(app, &app.modal)
                        && !commit_entry(app, true)
                    {
                        return;
                    }
                    app.pending_save_settings = Some(draft_c);
                    app.save_opts(true);
                    if qas && app.save_pending {
                        app.quit_after_save = true;
                    }
                    return;
                }
                _ => return,
            }
        }
    }

    if let Some(s) = &mut app.search {
        if ctrl && k.code == KeyCode::Char('v') {
            if let Ok(text) = crate::clipboard::paste_text() {
                s.paste(&text, false);
                app.esel.select(Some(0));
                app.refresh_search_filter();
            }
            return;
        }
        if ctrl && k.code == KeyCode::Char('y') {
            app.clip("Password");
            return;
        }
        if ctrl && k.code == KeyCode::Char('t') {
            app.clip("TOTP");
            return;
        }
        match k.code {
            KeyCode::F(1) => {
                open_help(app);
                return;
            }
            KeyCode::Esc => {
                app.search = None;
                app.refresh();
                return;
            }
            KeyCode::Enter => {
                app.pane = Pane::Entries;
                if app.current_entry().is_some() {
                    app.open_entry(false);
                } else {
                    app.modal = Modal::None;
                }
                return;
            }
            KeyCode::Down | KeyCode::Up => {}
            _ if ctrl && matches!(k.code, KeyCode::Char('n' | 'p')) => {}
            _ => {
                if s.key(&k, false) {
                    app.esel.select(Some(0));
                    app.refresh_search_filter();
                }
                return;
            }
        }
    }

    let entry_key_hit =
        !ctrl && matches!(k.code, KeyCode::Char('y' | 'c' | 'u' | 'U' | 't' | 'i' | 'e' | 'd') | KeyCode::Delete);
    if entry_key_hit && app.pane == Pane::Groups && app.search.is_none() {
        app.msg("Entry keys work in the Entries pane — press l or Enter first");
        return;
    }
    let n = app.filtered.len();
    let dirty = app.file.as_ref().is_some_and(|f| f.dirty);
    match k.code {
        KeyCode::Char('q') if !ctrl => {
            if dirty {
                let crypto = app.file.as_ref().map_or_else(String::new, |f| {
                    format!(" [{} · {}]", short_cipher(f.db.header.cipher), compact_kdf(&f.db.header.kdf))
                });
                app.confirm(
                    format!(
                        "Unsaved changes{crypto}. Press s save & quit, S change save settings, y DISCARD & quit, or Esc cancel"
                    ),
                    Action::Quit,
                    true,
                );
            } else {
                app.quit = true;
            }
        }
        KeyCode::Char('c') if ctrl => {
            if dirty {
                let crypto = app.file.as_ref().map_or_else(String::new, |f| {
                    format!(" [{} · {}]", short_cipher(f.db.header.cipher), compact_kdf(&f.db.header.kdf))
                });
                app.confirm(
                    format!(
                        "Unsaved changes{crypto}. Press s save & quit, S change save settings, y DISCARD & quit, or Esc cancel"
                    ),
                    Action::Quit,
                    true,
                );
            } else {
                app.quit = true;
            }
        }
        KeyCode::Char('?') | KeyCode::F(1) if !ctrl => open_help(app),
        KeyCode::Char('/') if !ctrl => {
            app.search = Some(Input::default());
            app.refresh();
        }
        KeyCode::Char(':') if !ctrl => app.open_ex_prompt(),
        KeyCode::F(5) => app.reload_from_disk(false),
        KeyCode::Char('r') if ctrl => app.reload_from_disk(false),
        KeyCode::Char('s') if ctrl => app.save(),
        KeyCode::Tab | KeyCode::BackTab => {
            app.pane = if app.pane == Pane::Groups { Pane::Entries } else { Pane::Groups };
        }
        KeyCode::Char('h') | KeyCode::Left if !ctrl => app.pane = Pane::Groups,
        KeyCode::Char('l') | KeyCode::Right if !ctrl => app.pane = Pane::Entries,
        KeyCode::Down | KeyCode::Char('j') if !ctrl => browse_step(app, n, 1),
        KeyCode::Char('d') | KeyCode::PageDown if ctrl || k.code == KeyCode::PageDown => browse_step(app, n, 10),
        KeyCode::Char('u') | KeyCode::PageUp if ctrl || k.code == KeyCode::PageUp => browse_step(app, n, -10),
        KeyCode::Char('n') if ctrl => browse_step(app, n, 1),
        KeyCode::Up | KeyCode::Char('k') if !ctrl => browse_step(app, n, -1),
        KeyCode::Char('p') if ctrl => browse_step(app, n, -1),
        KeyCode::Char('g') if !ctrl => {
            if app.pane == Pane::Groups {
                app.gsel = 0;
                app.refresh();
            } else {
                app.esel.select(Some(0));
            }
        }
        KeyCode::Char('G') if !ctrl => {
            if app.pane == Pane::Groups {
                app.gsel = app.groups.len().saturating_sub(1);
                app.refresh();
            } else if n > 0 {
                app.esel.select(Some(n - 1));
            }
        }
        KeyCode::Enter if app.pane == Pane::Groups => app.pane = Pane::Entries,
        KeyCode::Enter if app.current_entry().is_some() => app.open_entry(false),
        KeyCode::Char('y' | 'c') if !ctrl => app.clip("Password"),
        KeyCode::Char('u') if !ctrl => app.clip("UserName"),
        KeyCode::Char('U') if !ctrl => app.clip("URL"),
        KeyCode::Char('t') if !ctrl => app.clip("TOTP"),
        KeyCode::Char('i' | 'e') if !ctrl => app.open_entry(true),
        KeyCode::Char('o' | 'a') if !ctrl => start_add(app),
        KeyCode::Char('A') if !ctrl => {
            if !app.writable() {
                return;
            }
            if let Some(g) = app.groups.get(app.gsel) {
                let safe_g = crate::cli::term_safe_line(&g.name, true);
                app.modal = Modal::Prompt {
                    title: format!("New group under '{safe_g}'"),
                    input: Input::default(),
                    action: Action::AddGroup(g.path.clone()),
                };
            }
        }
        KeyCode::Char('r' | 'R') | KeyCode::F(2) if !ctrl && app.pane == Pane::Groups => {
            if !app.writable() {
                return;
            }
            match app.groups.get(app.gsel) {
                Some(g) if g.depth > 0 => {
                    app.modal = Modal::Prompt {
                        title: "Rename group".into(),
                        input: Input::new(&g.name),
                        action: Action::RenameGroup(g.path.clone()),
                    };
                }
                Some(_) => app.warn("The root group is renamed via the database name in KeePassXC"),
                None => {}
            }
        }
        KeyCode::Char('d') | KeyCode::Delete if !ctrl => {
            if !app.writable() {
                return;
            }
            if let Some(e) = app.current_entry().cloned() {
                let perm = app.db().would_delete_permanently(&e.path);
                let safe_t = if e.title_protected {
                    std::borrow::Cow::Borrowed("••••••••")
                } else {
                    crate::cli::term_safe_line(&e.title, true)
                };
                let msg = if perm {
                    format!(
                        "Delete '{safe_t}' PERMANENTLY? It is already in the Recycle Bin (or the bin is off). (y/N)"
                    )
                } else {
                    format!("Move '{safe_t}' to the Recycle Bin? (y/N)")
                };
                app.confirm(msg, Action::DeleteEntry(e.path.clone()), perm);
            }
        }
        KeyCode::Char('s') if !ctrl => app.save(),
        KeyCode::Char('S') if !ctrl => app.open_file_settings(false),
        KeyCode::Char('p') if !ctrl => {
            app.modal = Modal::Generator {
                len: 24,
                symbols: true,
                words: None,
                value: crate::gen::password(&Default::default()),
                into_edit: false,
            };
        }
        _ => {}
    }
}

fn seal_entry_modal(modal: &mut Modal) {
    if let Modal::Entry { fields, .. } = modal {
        for f in fields.iter_mut() {
            f.seal();
        }
    }
}

fn unseal_active_entry_field(modal: &mut Modal) {
    if let Modal::Entry { fields, sel, insert: true, editing_name: false, .. } = modal {
        if let Some(f) = fields.get_mut(*sel) {
            f.unseal();
        }
    }
}

fn pop_return_modal(app: &mut App) {
    let mut m = app.help_return.pop().unwrap_or(Modal::None);
    unseal_active_entry_field(&mut m);
    app.modal = m;
}

fn snapshot_undo(fields: &[EditField], undo: &mut Option<Vec<EditField>>, dirty_burst: &mut bool, in_insert: bool) {
    if !in_insert || !*dirty_burst {
        *undo = Some(fields.iter().map(EditField::clone_sealed).collect());
        if in_insert {
            *dirty_burst = true;
        }
    }
}

fn sync_entry_meta(app: &mut App) {
    if !matches!(app.modal, Modal::Entry { .. }) {
        return;
    }
    let dirty = !entry_modal_pristine(app, &app.modal);
    if let Modal::Entry { fields, dirty_draft, totp_period, .. } = &mut app.modal {
        *dirty_draft = dirty;
        *totp_period = totp_from_fields(fields).map(|t| t.period);
    }
}

fn open_help(app: &mut App) {
    let under = app.ctx();
    let mut prev = std::mem::replace(&mut app.modal, Modal::Help { scroll: 0, filter: Input::default(), under });
    // help over any interactive modal returns right back to it on close
    if matches!(
        prev,
        Modal::Entry { .. }
            | Modal::Prompt { .. }
            | Modal::History { .. }
            | Modal::HistoryItem { .. }
            | Modal::Generator { .. }
            | Modal::FileSettings { .. }
    ) {
        seal_entry_modal(&mut prev);
        app.help_return.push(prev);
    }
}

fn close_help(app: &mut App) {
    pop_return_modal(app);
}

impl App {
    fn history_len(&self, entry_path: &[usize]) -> usize {
        self.db().entry(entry_path).and_then(|x| x.child("History")).map_or(0, |h| h.elems().count())
    }
    fn history_view_items(&self, entry_path: &[usize], idx: usize) -> Vec<ViewItem> {
        self.db()
            .entry(entry_path)
            .and_then(|x| x.child("History"))
            .and_then(|h| h.elems().nth(idx))
            .map(|h| view_items(self.db(), h))
            .unwrap_or_default()
    }
    fn confirm_restore(&mut self, entry_path: &[usize], idx: usize) {
        if !self.writable() {
            return;
        }
        let when = self
            .db()
            .entry(entry_path)
            .and_then(|x| x.child("History"))
            .and_then(|h| h.elems().nth(idx))
            .and_then(|h| h.child("Times"))
            .and_then(|t| t.child_text("LastModificationTime"))
            .and_then(|s| db::parse_time(&s))
            .map(db::format_utc)
            .unwrap_or_else(|| "?".into());
        self.confirm(
            format!("Restore the version from {when}? The current version is kept in history. (y/N)"),
            Action::RestoreHistory(entry_path.to_vec(), idx),
            false,
        );
    }
}

/// Moves the browse selection by `d` rows: groups (outside a search) or the `n` entries.
fn browse_step(app: &mut App, n: usize, d: isize) {
    if app.pane == Pane::Groups && app.search.is_none() {
        app.gsel = app.gsel.saturating_add_signed(d).min(app.groups.len().saturating_sub(1));
        app.esel.select(Some(0));
        app.refresh();
    } else if n > 0 || d < 0 {
        let i = app.esel.selected().unwrap_or(0).saturating_add_signed(d);
        app.esel.select(Some(if d > 0 { i.min(n - 1) } else { i }));
    }
}

fn entry_fields(e: &crate::xml::Element, db: &crate::format::Database) -> Vec<EditField> {
    let make = |k: &str, std: bool| -> EditField {
        if let Some(sec) = db::field_secret(e, k) {
            EditField {
                name: Input::new(k),
                value: Input::default(),
                protected: true,
                std,
                sealed: if sec.is_empty() { None } else { Some(sec.clone()) },
            }
        } else {
            let v = db::field(e, k).unwrap_or_default();
            let prot = std && db.protect_default(k);
            EditField::new_sealed(k, &v, prot, std)
        }
    };
    let mut out = Vec::new();
    let names = db::field_names(e);
    for k in db::STD_FIELDS {
        out.push(make(k, true));
    }
    for k in names.iter().filter(|n| !db::STD_FIELDS.contains(&n.as_str())) {
        out.push(make(k, false));
    }
    out
}

fn start_add(app: &mut App) {
    if !app.writable() {
        return;
    }
    let Some(g) = app.groups.get(app.gsel).cloned() else { return };
    if g.is_recycle_bin || app.db().in_recycle_bin(&g.path) {
        app.warn("Cannot add entries inside Recycle Bin — select another group");
        return;
    }
    let mut fields = Vec::new();
    for k in db::STD_FIELDS {
        fields.push(EditField::new_sealed(k, "", app.db().protect_default(k), true));
    }
    app.esc_armed = false;
    app.modal = Modal::Entry {
        path: None,
        group: g.path,
        fields,
        sel: 0,
        insert: true,
        editing_name: false,
        reveal: true,
        undo: None,
        dirty_burst: false,
        dirty_draft: false,
        totp_period: None,
    };
}

/// True when `modal` (a `Modal::Entry`) equals its initial DB state (or blank new entry).
fn entry_modal_pristine(app: &App, modal: &Modal) -> bool {
    let Modal::Entry { path, fields, .. } = modal else { return false };
    let orig: Vec<EditField> = match path {
        Some(p) => match app.file.as_ref().and_then(|f| f.db.entry(p)) {
            Some(e) => entry_fields(e, app.db()),
            None => return false,
        },
        None => return fields.iter().all(|f| f.std && f.is_empty_value()),
    };
    orig.len() == fields.len() && orig.iter().zip(fields).all(|(a, b)| a.same_as(b))
}

fn open_entry_generator(app: &mut App) {
    if !app.writable() {
        return;
    }
    let mut form = std::mem::replace(
        &mut app.modal,
        Modal::Generator {
            len: 24,
            symbols: true,
            words: None,
            value: crate::gen::password(&Default::default()),
            into_edit: true,
        },
    );
    seal_entry_modal(&mut form);
    app.help_return.push(form);
}

/// Jumps to the active TOTP field (following KeePassXC precedence:
/// `TOTP Settings`+`TOTP Seed` > `otp` > `TimeOtp-Secret-Base32`) or appends a
/// new protected `otp` field. Returns `true` only when a new field was added.
fn jump_or_add_totp(
    fields: &mut Vec<EditField>,
    sel: &mut usize,
    editing_name: &mut bool,
    unseal_target: bool,
) -> bool {
    if let Some(old) = fields.get_mut(*sel) {
        old.seal();
    }
    let has = |n: &str| fields.iter().position(|f| f.name.s == n);
    let mut added = false;
    if let (Some(_), Some(i)) = (has("TOTP Settings"), has("TOTP Seed")) {
        *sel = i;
    } else if let Some(i) = has("otp") {
        *sel = i;
    } else if let Some(i) = has("TimeOtp-Secret-Base32")
        .or_else(|| has("TimeOtp-Secret-Hex"))
        .or_else(|| has("TimeOtp-Secret-Base64"))
        .or_else(|| has("TimeOtp-Secret-Utf8"))
    {
        *sel = i;
    } else {
        fields.push(EditField::new_sealed("otp", "otpauth://totp/?secret=", true, false));
        *sel = fields.len() - 1;
        added = true;
    }
    if unseal_target {
        if let Some(f) = fields.get_mut(*sel) {
            f.unseal();
        }
    }
    *editing_name = false;
    added
}

fn add_custom_field(app: &mut App) {
    if !app.writable() {
        return;
    }
    if let Modal::Entry { fields, sel, insert, editing_name, undo, dirty_burst, .. } = &mut app.modal {
        let was_insert = *insert;
        snapshot_undo(fields, undo, dirty_burst, false);
        if was_insert {
            if let Some(f) = fields.get_mut(*sel) {
                f.seal();
            }
        }
        fields.push(EditField::new_sealed("New field", "", false, false));
        *sel = fields.len() - 1;
        *insert = true;
        *editing_name = true;
        *dirty_burst = false;
    }
    sync_entry_meta(app);
}

fn focus_or_add_totp(app: &mut App) {
    if !app.writable() {
        return;
    }
    let prev = match &app.modal {
        Modal::Entry { fields, .. } => Some(fields.iter().map(EditField::clone_sealed).collect::<Vec<_>>()),
        _ => None,
    };
    let mut added = false;
    if let Modal::Entry { fields, sel, insert, editing_name, reveal, undo, dirty_burst, .. } = &mut app.modal {
        let was_insert = *insert;
        added = jump_or_add_totp(fields, sel, editing_name, true);
        *insert = true;
        *reveal = true;
        if added {
            if !was_insert || !*dirty_burst {
                *undo = prev;
            }
            *dirty_burst = true;
        } else if !was_insert {
            *dirty_burst = false;
        }
    }
    if added {
        sync_entry_meta(app);
    }
}

fn entry_key(app: &mut App, k: KeyEvent) {
    let in_insert = matches!(app.modal, Modal::Entry { insert: true, .. });
    if in_insert {
        entry_insert_key(app, k);
    } else {
        entry_normal_key(app, k);
    }
}

fn entry_normal_key(app: &mut App, k: KeyEvent) {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    if k.code != KeyCode::Esc {
        app.esc_armed = false;
    }
    let pristine = entry_modal_pristine(app, &app.modal);
    let rows = app.entry_rows();
    let max_i = rows.len().saturating_sub(1);
    let (cur_sel, path_opt) = match &mut app.modal {
        Modal::Entry { sel, path, .. } => {
            *sel = (*sel).min(max_i);
            (*sel, path.clone())
        }
        _ => return,
    };

    match k.code {
        KeyCode::Esc => {
            if pristine {
                app.esc_armed = false;
                app.modal = Modal::None;
                return;
            }
            if app.esc_armed {
                app.esc_armed = false;
                app.modal = Modal::None;
                app.msg("Draft discarded");
            } else {
                app.esc_armed = true;
                app.msg("Unsaved entry draft — press Esc again to DISCARD, s to save, or i to edit");
            }
        }
        KeyCode::Char('q') if !ctrl => {
            if pristine {
                app.modal = Modal::None;
            } else {
                app.msg("Unsaved entry draft — press Esc twice to DISCARD, s to save, or i to edit");
            }
        }
        KeyCode::Char('?') | KeyCode::F(1) if !ctrl => open_help(app),
        KeyCode::Char('v') if !ctrl => {
            if let Modal::Entry { reveal, .. } = &mut app.modal {
                *reveal = !*reveal;
            }
        }
        KeyCode::Char('v') if ctrl => app.smart_entry_paste(),
        KeyCode::Char('p' | 'P') if !ctrl => app.smart_entry_paste(),
        KeyCode::Down | KeyCode::Char('j') if !ctrl => {
            if let Modal::Entry { sel, .. } = &mut app.modal {
                let prev = *sel;
                *sel = (*sel + 1).min(max_i);
                if *sel != prev {
                    app.detail_scroll = 0;
                }
            }
        }
        KeyCode::Up | KeyCode::Char('k') if !ctrl => {
            if let Modal::Entry { sel, .. } = &mut app.modal {
                let prev = *sel;
                *sel = sel.saturating_sub(1);
                if *sel != prev {
                    app.detail_scroll = 0;
                }
            }
        }
        KeyCode::Char('J') if !ctrl => {
            app.detail_scroll = (app.detail_scroll + 1).min(app.detail_max_scroll.get());
        }
        KeyCode::Char('K') if !ctrl => {
            app.detail_scroll = app.detail_scroll.saturating_sub(1);
        }
        KeyCode::Char('e') if ctrl => {
            app.detail_scroll = (app.detail_scroll + 1).min(app.detail_max_scroll.get());
        }
        KeyCode::Char('y') if ctrl => {
            app.detail_scroll = app.detail_scroll.saturating_sub(1);
        }
        KeyCode::Char('d') | KeyCode::PageDown if ctrl || k.code == KeyCode::PageDown => {
            let max_sub = app.detail_max_scroll.get();
            if app.detail_scroll < max_sub {
                app.detail_scroll = (app.detail_scroll + 5).min(max_sub);
            } else if let Modal::Entry { sel, .. } = &mut app.modal {
                let prev = *sel;
                *sel = sel.saturating_add(5).min(max_i);
                if *sel != prev {
                    app.detail_scroll = 0;
                }
            }
        }
        KeyCode::Char('u') | KeyCode::PageUp if ctrl || k.code == KeyCode::PageUp => {
            if app.detail_scroll > 0 {
                app.detail_scroll = app.detail_scroll.saturating_sub(5);
            } else if let Modal::Entry { sel, .. } = &mut app.modal {
                let prev = *sel;
                *sel = sel.saturating_sub(5);
                if *sel != prev {
                    app.detail_scroll = 0;
                }
            }
        }
        KeyCode::Char('g') if !ctrl => {
            if let Modal::Entry { sel, .. } = &mut app.modal {
                *sel = 0;
            }
            app.detail_scroll = 0;
        }
        KeyCode::Char('G') if !ctrl => {
            if let Modal::Entry { sel, .. } = &mut app.modal {
                let prev = *sel;
                *sel = max_i;
                if *sel != prev {
                    app.detail_scroll = 0;
                }
            }
        }
        KeyCode::Char('y' | 'c' | ' ') if !ctrl => match rows.get(cur_sel) {
            Some(EntryRow::Field(fi)) => {
                let (name, val) = match &app.modal {
                    Modal::Entry { fields, .. } => {
                        let f = &fields[*fi];
                        (f.name.s.clone(), f.effective_value())
                    }
                    _ => return,
                };
                let resolved = {
                    let ent = path_opt.as_deref().and_then(|p| app.db().entry(p));
                    app.db().resolve_field_ref_checked(ent, &val).0
                };
                app.clip_value(&name, Some(resolved), "");
            }
            Some(EntryRow::Totp) => {
                let totp = match &app.modal {
                    Modal::Entry { fields, .. } => totp_from_fields(fields),
                    _ => None,
                };
                app.clip_totp(totp);
            }
            Some(EntryRow::DbAttachment(..)) => app.msg(ATTACHMENT_HINT),
            None => {}
        },
        KeyCode::Char('U') if !ctrl => {
            let val = match &app.modal {
                Modal::Entry { fields, .. } => {
                    fields.iter().find(|f| f.name.s == "URL").map(EditField::effective_value)
                }
                _ => None,
            };
            let resolved = val.map(|v| {
                let ent = path_opt.as_deref().and_then(|p| app.db().entry(p));
                app.db().resolve_field_ref_checked(ent, &v).0
            });
            app.clip_value("URL", resolved, "");
        }
        KeyCode::Char('t') if !ctrl => {
            let totp = match &app.modal {
                Modal::Entry { fields, .. } => totp_from_fields(fields),
                _ => None,
            };
            app.clip_totp(totp);
        }
        KeyCode::Enter => match rows.get(cur_sel) {
            Some(EntryRow::DbAttachment(..)) => app.msg(ATTACHMENT_HINT),
            row => {
                if !app.writable() {
                    return;
                }
                enter_insert_from_normal(app, row);
            }
        },
        KeyCode::Char('i' | 'a' | 'e') if !ctrl => {
            if !app.writable() {
                return;
            }
            enter_insert_from_normal(app, rows.get(cur_sel));
        }
        KeyCode::Char('o') if !ctrl => add_custom_field(app),
        KeyCode::Char('n') | KeyCode::F(7) if ctrl || k.code == KeyCode::F(7) => add_custom_field(app),
        KeyCode::Char('r') | KeyCode::F(2) if !ctrl => {
            if let Some(EntryRow::Field(fi)) = rows.get(cur_sel) {
                let is_custom = matches!(&app.modal, Modal::Entry { fields, .. } if !fields[*fi].std);
                if is_custom {
                    if !app.writable() {
                        return;
                    }
                    if let Modal::Entry { sel, insert, editing_name, dirty_burst, .. } = &mut app.modal {
                        *sel = *fi;
                        *insert = true;
                        *editing_name = true;
                        *dirty_burst = false;
                    }
                }
            }
        }
        KeyCode::Char('p') | KeyCode::F(6) if ctrl || k.code == KeyCode::F(6) => {
            if !app.writable() {
                return;
            }
            if let Some(EntryRow::Field(fi)) = rows.get(cur_sel) {
                let is_std = matches!(&app.modal, Modal::Entry { fields, .. } if fields[*fi].std);
                if is_std {
                    app.msg("Standard field protection follows DB settings; ^P is for custom fields");
                    return;
                }
                let mut msg = None;
                if let Modal::Entry { fields, undo, dirty_burst, .. } = &mut app.modal {
                    snapshot_undo(fields, undo, dirty_burst, false);
                    fields[*fi].toggle_protected(false);
                    let state = if fields[*fi].protected { "protected" } else { "unprotected" };
                    let fname = crate::cli::term_safe_line(&fields[*fi].name.s, true);
                    msg = Some(format!("Field '{fname}' marked {state} (u to undo, s to save)"));
                }
                sync_entry_meta(app);
                if let Some(m) = msg {
                    app.msg(m);
                }
            }
        }
        KeyCode::Char('o') | KeyCode::F(8) if ctrl || k.code == KeyCode::F(8) => focus_or_add_totp(app),
        KeyCode::Char('g') | KeyCode::F(5) if ctrl || k.code == KeyCode::F(5) => open_entry_generator(app),
        KeyCode::Char('d' | 'X') | KeyCode::Delete if !ctrl => {
            if !app.writable() {
                return;
            }
            match rows.get(cur_sel) {
                Some(EntryRow::Field(fi)) => {
                    let is_custom = matches!(&app.modal, Modal::Entry { fields, .. } if !fields[*fi].std);
                    if is_custom && k.code != KeyCode::Char('X') {
                        let mut removed = None;
                        if let Modal::Entry { fields, sel, undo, dirty_burst, .. } = &mut app.modal {
                            snapshot_undo(fields, undo, dirty_burst, false);
                            removed = Some(fields.remove(*fi).name.s.clone());
                            *sel = (*sel).min(fields.len().saturating_sub(1));
                        }
                        sync_entry_meta(app);
                        if let Some(name) = removed {
                            let name = crate::cli::term_safe_line(&name, true);
                            app.msg(format!("Removed custom field '{name}' (u to undo, s to save)"));
                        }
                    } else if k.code == KeyCode::Char('X') {
                        // Legacy View `X`: target the first DB attachment from any row.
                        remove_first_attachment(app, path_opt);
                    } else {
                        app.msg("Standard fields cannot be deleted (press i then Ctrl-U to clear)");
                    }
                }
                Some(EntryRow::DbAttachment(name, _, _)) => {
                    if let Some(ep) = path_opt {
                        app.confirm_remove_attachment(ep, name.clone(), 1);
                    }
                }
                Some(EntryRow::Totp) => {
                    if k.code == KeyCode::Char('X') {
                        remove_first_attachment(app, path_opt);
                    } else {
                        app.msg("Select the otp / TOTP Seed field and press d to remove TOTP");
                    }
                }
                None => {}
            }
        }
        KeyCode::Char('u') if !ctrl => {
            let had_undo = matches!(&app.modal, Modal::Entry { undo: Some(_), .. });
            if had_undo {
                if let Modal::Entry { fields, sel, undo, .. } = &mut app.modal {
                    if let Some(prev) = undo.take() {
                        *fields = prev;
                        *sel = (*sel).min(fields.len().saturating_sub(1));
                    }
                }
                sync_entry_meta(app);
                app.msg("Undid last draft change");
            } else if !pristine {
                app.msg("Nothing more to undo — Esc Esc discards the whole draft, s saves it");
            } else {
                app.msg("Nothing to undo (use ↑↓ + y to copy any field)");
            }
        }
        KeyCode::Char('s') => {
            // Both `s` and `Ctrl-S` in [NORMAL]: commit any open draft atomically, then write disk!
            if !pristine && !commit_entry(app, true) {
                return;
            }
            app.save();
        }
        KeyCode::Char('S') if !ctrl => app.open_file_settings(false),
        KeyCode::F(10) => {
            if !pristine {
                commit_entry(app, false);
            } else {
                app.modal = Modal::None;
                app.msg("No changes");
            }
        }
        KeyCode::Char('H') if !ctrl => {
            if let Some(ep) = path_opt {
                if !pristine {
                    app.warn("Save (s) or discard (Esc Esc) draft before viewing History");
                } else {
                    app.modal = Modal::History { entry_path: ep, sel: 0 };
                }
            } else {
                app.msg("New entry has no history yet");
            }
        }
        KeyCode::Char('r') if ctrl => {
            if !pristine {
                app.warn("Save (s) or discard (Esc Esc) draft before reloading from disk");
            } else {
                app.reload_from_disk(false);
            }
        }
        KeyCode::Char(':') if !ctrl => app.open_ex_prompt(),
        _ => {}
    }
}

fn enter_insert_from_normal(app: &mut App, row: Option<&EntryRow>) {
    match row {
        Some(EntryRow::Field(fi)) => {
            if let Modal::Entry { fields, sel, insert, editing_name, reveal, dirty_burst, .. } = &mut app.modal {
                *sel = *fi;
                fields[*fi].unseal();
                *insert = true;
                *editing_name = false;
                *reveal = true;
                *dirty_burst = false;
            }
        }
        Some(EntryRow::Totp) => focus_or_add_totp(app),
        Some(EntryRow::DbAttachment(..)) => app.msg(ATTACHMENT_HINT),
        None => {}
    }
}

fn remove_first_attachment(app: &mut App, path_opt: Option<Vec<usize>>) {
    if let Some(ep) = path_opt {
        let atts = app.db().entry(&ep).map(|ent| app.db().attachments(ent)).unwrap_or_default();
        if let Some((name, _, _)) = atts.first() {
            app.confirm_remove_attachment(ep, name.clone(), atts.len());
            return;
        }
    }
    app.warn("Entry has no attachments");
}

fn entry_insert_key(app: &mut App, k: KeyEvent) {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    app.esc_armed = false;
    if k.code == KeyCode::F(1) {
        open_help(app);
        return;
    }
    if ctrl && k.code == KeyCode::Char('v') {
        app.smart_entry_paste();
        return;
    }
    match k.code {
        KeyCode::Esc => {
            // Pure Vim: Esc leaves [INSERT] and returns to [NORMAL], keeping all draft edits
            // while automatically re-masking protected fields against shoulder-surfing.
            if let Modal::Entry { fields, sel, insert, editing_name, reveal, dirty_burst, .. } = &mut app.modal {
                if let Some(f) = fields.get_mut(*sel) {
                    f.seal();
                }
                *insert = false;
                *editing_name = false;
                *reveal = false;
                *dirty_burst = false;
            }
            return;
        }
        KeyCode::Char('z') if ctrl => {
            let mut undone = false;
            if let Modal::Entry { fields, sel, editing_name, undo, dirty_burst, .. } = &mut app.modal {
                if let Some(prev) = undo.take() {
                    *fields = prev;
                    *sel = (*sel).min(fields.len().saturating_sub(1));
                    *editing_name = false;
                    *dirty_burst = false;
                    if let Some(f) = fields.get_mut(*sel) {
                        f.unseal();
                    }
                    undone = true;
                }
            }
            if undone {
                sync_entry_meta(app);
                app.msg("Undid last edit burst");
            } else {
                app.msg("Nothing to undo");
            }
            return;
        }
        KeyCode::Char('s') | KeyCode::F(10) if ctrl || k.code == KeyCode::F(10) => {
            commit_entry(app, false);
            return;
        }
        KeyCode::F(5) | KeyCode::Char('g') if ctrl || k.code == KeyCode::F(5) => {
            open_entry_generator(app);
            return;
        }
        KeyCode::Char('p') | KeyCode::F(6) if ctrl || k.code == KeyCode::F(6) => {
            let is_std =
                matches!(&app.modal, Modal::Entry { fields, sel, .. } if fields.get(*sel).is_some_and(|f| f.std));
            if is_std {
                app.msg("Standard field protection follows DB settings; ^P is for custom fields");
                return;
            }
            if let Modal::Entry { fields, sel, editing_name, undo, dirty_burst, .. } = &mut app.modal {
                snapshot_undo(fields, undo, dirty_burst, false);
                if let Some(f) = fields.get_mut(*sel) {
                    f.toggle_protected(!*editing_name);
                }
                *dirty_burst = false;
            }
            sync_entry_meta(app);
            return;
        }
        KeyCode::Char('n') | KeyCode::F(7) if ctrl || k.code == KeyCode::F(7) => {
            add_custom_field(app);
            return;
        }
        KeyCode::Char('o') | KeyCode::F(8) if ctrl || k.code == KeyCode::F(8) => {
            focus_or_add_totp(app);
            return;
        }
        KeyCode::Char('d') if ctrl => {
            let mut deleted = None;
            if let Modal::Entry { fields, sel, editing_name, undo, dirty_burst, .. } = &mut app.modal {
                if fields.get(*sel).is_some_and(|f| !f.std) {
                    snapshot_undo(fields, undo, dirty_burst, false);
                    deleted = Some(fields.remove(*sel).name.s.clone());
                    *sel = sel.saturating_sub(1);
                    fields[*sel].unseal();
                    *editing_name = false;
                    *dirty_burst = false;
                }
            }
            if let Some(name) = deleted {
                sync_entry_meta(app);
                let name = crate::cli::term_safe_line(&name, true);
                app.msg(format!("Removed custom field '{name}' (^Z now to undo)"));
            }
            return;
        }
        _ => {}
    }
    let mut mutated = false;
    if let Modal::Entry { fields, sel, reveal, editing_name, undo, dirty_burst, .. } = &mut app.modal {
        if *sel >= fields.len() {
            *sel = fields.len().saturating_sub(1);
        }
        match k.code {
            KeyCode::Tab => {
                *dirty_burst = false;
                if *editing_name {
                    // Finishing a custom field's name moves right into its value!
                    *editing_name = false;
                    fields[*sel].unseal();
                } else {
                    fields[*sel].seal();
                    *sel = (*sel + 1) % fields.len();
                    fields[*sel].unseal();
                }
            }
            KeyCode::Down => {
                *dirty_burst = false;
                fields[*sel].seal();
                *editing_name = false;
                *sel = (*sel + 1) % fields.len();
                fields[*sel].unseal();
            }
            KeyCode::BackTab | KeyCode::Up => {
                *dirty_burst = false;
                fields[*sel].seal();
                *editing_name = false;
                *sel = (*sel + fields.len() - 1) % fields.len();
                fields[*sel].unseal();
            }
            KeyCode::Enter if !k.modifiers.contains(KeyModifiers::ALT) => {
                *dirty_burst = false;
                // While editing a custom field's name, Enter moves into its value;
                // otherwise Enter moves to the next field (Ctrl-S keeps, Esc -> [NORMAL]).
                if *editing_name {
                    *editing_name = false;
                    fields[*sel].unseal();
                } else {
                    fields[*sel].seal();
                    *sel = (*sel + 1) % fields.len();
                    fields[*sel].unseal();
                }
            }
            KeyCode::Char('r') if ctrl => *reveal = !*reveal,
            KeyCode::F(9) => *reveal = !*reveal,
            KeyCode::F(2) => {
                if !fields[*sel].std {
                    *editing_name = !*editing_name;
                    if *editing_name {
                        fields[*sel].seal();
                    } else {
                        fields[*sel].unseal();
                    }
                }
            }
            KeyCode::Char('r') if !ctrl && k.modifiers.contains(KeyModifiers::ALT) => {
                if !fields[*sel].std {
                    *editing_name = !*editing_name;
                    if *editing_name {
                        fields[*sel].seal();
                    } else {
                        fields[*sel].unseal();
                    }
                }
            }
            _ => {
                // Capture undo snapshot lazily only when this keystroke actually modifies text
                // (never clobber undo on Ctrl-A/Ctrl-E, unbound Ctrl-*, or no-op Backspace).
                let can_mutate = match k.code {
                    KeyCode::Char(c) if ctrl => matches!(c, 'u' | 'h' | 'j' | 'k' | 'w'),
                    KeyCode::Char(_) => !k.modifiers.contains(KeyModifiers::ALT),
                    KeyCode::Enter => k.modifiers.contains(KeyModifiers::ALT),
                    KeyCode::Backspace | KeyCode::Delete => true,
                    _ => false,
                };
                let pre = if can_mutate && !*dirty_burst {
                    Some(fields.iter().map(EditField::clone_sealed).collect::<Vec<_>>())
                } else {
                    None
                };
                let f = &mut fields[*sel];
                if *editing_name {
                    let before = f.name.s.len();
                    f.name.key(&k, false);
                    mutated = f.name.s.len() != before;
                } else {
                    f.unseal();
                    let ml = f.name.s == "Notes";
                    let before = f.value.s.len();
                    f.value.key(&k, ml);
                    mutated = f.value.s.len() != before;
                }
                if mutated && pre.is_some() {
                    *undo = pre;
                    *dirty_burst = true;
                }
            }
        }
    }
    if mutated {
        sync_entry_meta(app);
    }
}

/// Commits the open `Modal::Entry` draft to the in-memory database.
/// Returns `true` on success (or no-op), `false` if validation or binary storage failed.
/// When `stay_open` is `true`, keeps the entry open in `[NORMAL]` mode (refreshed & clean).
fn commit_entry(app: &mut App, stay_open: bool) -> bool {
    if !app.writable() {
        return false;
    }
    let invalid_name = match &app.modal {
        Modal::Entry { fields, .. } => {
            let mut seen = std::collections::HashSet::new();
            fields
                .iter()
                .find(|f| {
                    let clean = crate::xml::strip_invalid_xml(&f.name.s);
                    clean.trim().is_empty() || !seen.insert(clean.into_owned())
                })
                .map(|f| f.name.s.clone())
        }
        _ => return false,
    };
    if let Some(bad) = invalid_name {
        let safe = crate::cli::term_safe_line(&bad, true);
        app.warn(format!("field name '{safe}' is empty or duplicated"));
        return false;
    }
    let Modal::Entry {
        path,
        group,
        fields,
        sel,
        insert,
        editing_name,
        reveal,
        undo,
        dirty_burst,
        dirty_draft,
        totp_period,
    } = std::mem::replace(&mut app.modal, Modal::None)
    else {
        return false;
    };
    let db = &mut app.file.as_mut().unwrap().db;
    let mut added_path: Option<Vec<usize>> = None;
    let res = match &path {
        Some(p) => {
            let r = db.edit_entry(p, |e, _d| {
                let keep: Vec<String> =
                    fields.iter().map(|f| crate::xml::strip_invalid_xml(&f.name.s).into_owned()).collect();
                for old in db::field_names(e) {
                    if !keep.contains(&old) {
                        db::remove_field(e, &old);
                    }
                }
                for f in &fields {
                    let fname = crate::xml::strip_invalid_xml(&f.name.s);
                    let val = f.effective_value();
                    let cur = db::field(e, &fname);
                    if cur.is_none() && val.is_empty() {
                        continue;
                    }
                    let same = cur.as_ref().is_some_and(|c| c.as_str() == val.as_str())
                        && db::field_is_protected(e, &fname) == f.protected;
                    if !same {
                        db::set_field(e, &fname, &val, f.protected);
                    }
                }
            });
            db.compact_binaries();
            r
        }
        None => {
            // Preserve each field's `protected` flag (e.g. TOTP `otp` and Ctrl-P custom secrets).
            let vals: Vec<Zeroizing<String>> = fields.iter().map(EditField::effective_value).collect();
            let refs: Vec<(&str, &str, bool)> =
                fields.iter().zip(&vals).map(|(f, v)| (f.name.s.as_str(), v.as_str(), f.protected)).collect();
            let r = db.add_entry_with_protection(&group, &refs).map(|new_p| {
                added_path = Some(new_p);
                true
            });
            db.compact_binaries();
            r
        }
    };
    let ok = match res {
        Ok(true) => {
            app.mark_dirty();
            app.msg("Entry updated (unsaved — press s to save)");
            true
        }
        Ok(false) => {
            app.msg("No changes");
            true
        }
        Err(e) => {
            app.err(e.to_string());
            app.modal = Modal::Entry {
                path,
                group,
                fields,
                sel,
                insert,
                editing_name,
                reveal,
                undo,
                dirty_burst,
                dirty_draft,
                totp_period,
            };
            return false;
        }
    };
    app.refresh();
    let final_path = added_path.or(path);
    if let Some(ref np) = final_path {
        if let Some(pos) = app.filtered.iter().position(|&i| app.entries.get(i).is_some_and(|e| e.path == *np)) {
            app.esel.select(Some(pos));
        }
    }
    if stay_open && ok {
        if let Some(np) = final_path {
            if let Some(ent) = app.db().entry(&np).cloned() {
                let fresh_fields = entry_fields(&ent, app.db());
                let new_totp = totp_from_fields(&fresh_fields).map(|t| t.period);
                let row_count = fresh_fields.len() + usize::from(new_totp.is_some()) + app.db().attachments(&ent).len();
                app.esc_armed = false;
                app.modal = Modal::Entry {
                    path: Some(np),
                    group,
                    fields: fresh_fields,
                    sel: sel.min(row_count.saturating_sub(1)),
                    insert: false,
                    editing_name: false,
                    reveal,
                    undo: None,
                    dirty_burst: false,
                    dirty_draft: false,
                    totp_period: new_totp,
                };
            }
        }
    }
    ok
}

// ---------------------------------------------------------------------------
// drawing
// ---------------------------------------------------------------------------

fn centered(r: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(r.width);
    let h = h.min(r.height);
    Rect { x: r.x + (r.width - w) / 2, y: r.y + (r.height - h) / 2, width: w, height: h }
}

/// A cleared, centered popup area.
fn popup(f: &mut Frame, area: Rect, w: u16, h: u16) -> Rect {
    let r = centered(area, w, h);
    f.render_widget(Clear, r);
    r
}

/// Truncates to `n` display COLUMNS (CJK/emoji count 2), adding `…`.
fn trunc(s: &str, n: usize) -> String {
    if s.width() <= n {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0;
    for c in s.chars() {
        let cw = c.width().unwrap_or(0);
        if w + cw + 1 > n {
            break;
        }
        out.push(c);
        w += cw;
    }
    if n > 0 {
        out.push('…');
    }
    out
}

/// `trunc` then pad with spaces to exactly `n` columns.
fn pad(s: &str, n: usize) -> String {
    let t = trunc(s, n);
    let w = t.width();
    t + &" ".repeat(n.saturating_sub(w))
}

/// Horizontal window of `text` (already rendered) that keeps the cursor
/// column `cur_x` visible within `avail` columns. Returns (visible, cursor offset).
fn window(text: &str, cur_x: u16, avail: usize) -> (String, u16) {
    let cur_x = cur_x as usize;
    if avail == 0 {
        return (String::new(), 0);
    }
    if text.width() < avail && cur_x < avail {
        return (text.to_string(), cur_x as u16);
    }
    let start_col = (cur_x + 1).saturating_sub(avail);
    let mut col = 0;
    let mut out = String::new();
    let mut out_w = 0;
    let mut shift = 0;
    for c in text.chars() {
        let cw = c.width().unwrap_or(0);
        if col < start_col {
            col += cw;
            shift = col;
            continue;
        }
        if out_w + cw > avail {
            break;
        }
        out.push(c);
        out_w += cw;
        col += cw;
    }
    (out, u16::try_from(cur_x.saturating_sub(shift)).unwrap_or(0))
}

const MIN_W: u16 = 40;
const MIN_H: u16 = 10;
const NARROW: u16 = 70;

fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let th = app.theme;
    if area.width < MIN_W || area.height < MIN_H {
        f.render_widget(
            Paragraph::new(format!("Terminal too small ({}×{}); need {MIN_W}×{MIN_H}", area.width, area.height))
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    if app.file.is_none() && !app.saving {
        draw_unlock(f, app, area);
        return;
    }
    let rows =
        Layout::vertical([Constraint::Length(1), Constraint::Min(3), Constraint::Length(1), Constraint::Length(1)])
            .split(area);
    let dirty = app.file.as_ref().map_or(app.saving, |f| f.dirty);
    let ro = app.file.as_ref().is_some_and(|f| f.read_only);
    let db_name = app.file.as_ref().map(|f| f.db.db_name()).unwrap_or_else(|| app.db_name.clone());
    let total_w = area.width as usize;
    let badge = if let Some(fl) = app.file.as_ref() {
        let max_badge = total_w.saturating_sub(24);
        if max_badge >= 18 {
            format_header_badge(
                fl.db.header.major,
                fl.db.header.minor,
                fl.db.header.cipher,
                &fl.db.header.kdf,
                app.settings_staged,
                max_badge,
            )
        } else {
            String::new()
        }
    } else if !app.db_badge.is_empty() && total_w >= 60 {
        trunc(&app.db_badge, total_w / 2)
    } else {
        String::new()
    };
    let safe_db_name = crate::cli::term_safe_line(&db_name, true);
    let path_disp = app.path.display().to_string();
    let safe_path = crate::cli::term_safe_line(&path_disp, true);
    let left_raw = format!(" kpt — {safe_db_name}  [{safe_path}] ");
    let bar = if badge.is_empty() {
        pad(&left_raw, total_w)
    } else {
        let right = format!(" {badge} ");
        let rw = right.width();
        let lw = total_w.saturating_sub(rw);
        format!("{}{right}", pad(&left_raw, lw))
    };
    f.render_widget(Paragraph::new(bar).style(Style::new().reversed()), rows[0]);

    // Narrow terminals show one pane at a time (Tab / h / l switch).
    let narrow = area.width < NARROW;
    let (gl, el) = if narrow {
        if app.pane == Pane::Groups && app.search.is_none() {
            (Some(rows[1]), None)
        } else {
            (None, Some(rows[1]))
        }
    } else {
        let c = Layout::horizontal([Constraint::Percentage(28), Constraint::Percentage(72)]).split(rows[1]);
        (Some(c[0]), Some(c[1]))
    };
    let focus_g = app.pane == Pane::Groups && app.search.is_none();
    if let Some(gr) = gl {
        let gitems: Vec<ListItem> = app
            .groups
            .iter()
            .map(|g| {
                let bin = if g.is_recycle_bin { " [bin]" } else { "" };
                let safe_name = crate::cli::term_safe_line(&g.name, true);
                ListItem::new(format!("{}{safe_name}{bin} ({})", "  ".repeat(g.depth), g.entry_count))
                    .style(if g.is_recycle_bin { th.muted() } else { Style::new() })
            })
            .collect();
        let mut gs = ListState::default();
        gs.select(Some(app.gsel));
        let gb = Block::default()
            .borders(Borders::ALL)
            .title(if focus_g { " Groups ● " } else { " Groups " })
            .border_style(if focus_g { th.accent() } else { Style::new() });
        f.render_stateful_widget(List::new(gitems).block(gb).highlight_style(Style::new().reversed()), gr, &mut gs);
    }

    if let Some(er) = el {
        let right = if let Some(s) = app.search.as_ref() {
            let r = Layout::vertical([Constraint::Length(3), Constraint::Min(1)]).split(er);
            let avail = r[0].width.saturating_sub(3) as usize;
            let (vis, cx) = window(&s.render(false), s.cursor_x(false), avail);
            f.render_widget(
                Paragraph::new(format!("/{vis}")).block(
                    Block::default().borders(Borders::ALL).title(" Search (Esc closes) ").border_style(th.warn()),
                ),
                r[0],
            );
            f.set_cursor_position(Position { x: r[0].x + 2 + cx, y: r[0].y + 1 });
            r[1]
        } else {
            er
        };
        let w = right.width.saturating_sub(4) as usize;
        let lw = w * 5 / 9;
        let eitems: Vec<ListItem> = app
            .filtered
            .iter()
            .filter_map(|&i| app.entries.get(i))
            .map(|e| {
                let raw_title = if e.title.is_empty() {
                    "(untitled)"
                } else if e.title_protected {
                    "••••••••"
                } else {
                    e.title.as_str()
                };
                let safe_title = crate::cli::term_safe_line(raw_title, true);
                let mut left = if app.search.is_some() && !e.group_path.is_empty() {
                    format!("{}/{}", crate::cli::term_safe_line(&e.group_path, true), safe_title)
                } else {
                    safe_title.into_owned()
                };
                if e.has_totp {
                    left.push_str(" [2FA]");
                }
                if e.has_attachments {
                    left.push_str(" [att]");
                }
                if e.expired {
                    left.push_str(" (expired)");
                }
                let uname = if e.username_protected && !e.username.is_empty() {
                    std::borrow::Cow::Borrowed("••••••••")
                } else {
                    crate::cli::term_safe_line(&e.username, true)
                };
                let line = format!("{} {}", pad(&left, lw), trunc(&uname, w.saturating_sub(lw + 1)));
                ListItem::new(line).style(if e.expired { th.err() } else { Style::new() })
            })
            .collect();
        let count = if app.search.is_some() {
            format!(" Entries ({}/{}) ", app.filtered.len(), app.entries.len())
        } else {
            format!(" Entries ({}) ", app.filtered.len())
        };
        let focus_e = !focus_g;
        let eb = Block::default()
            .borders(Borders::ALL)
            .title(if focus_e { format!("{count}● ") } else { count })
            .border_style(if focus_e { th.accent() } else { Style::new() });
        if eitems.is_empty() {
            let hint = if app.search.as_ref().is_some_and(|s| !s.s.is_empty()) {
                "No matches — Esc closes the search"
            } else if ro {
                "No entries in this group"
            } else {
                "No entries — o: add one here · /: search all groups"
            };
            f.render_widget(Paragraph::new(hint).style(th.muted()).wrap(Wrap { trim: true }).block(eb), right);
        } else {
            f.render_stateful_widget(
                List::new(eitems).block(eb).highlight_style(Style::new().reversed()),
                right,
                &mut app.esel,
            );
        }
    }

    // status line: message (left) + state indicators (right)
    let mut right_spans: Vec<Span> = vec![];
    if let Some((what, n)) = &app.clip_left {
        let safe_what = crate::cli::term_safe_line(what, true);
        right_spans.push(Span::styled(format!(" ⎘ {safe_what} {n}s "), th.warn()));
    }
    let left_idle = app.idle.saturating_sub(app.last_input.elapsed()).as_secs();
    if left_idle <= 60 {
        right_spans.push(Span::styled(format!(" lock in {left_idle}s "), th.warn()));
    }
    if app.disk_changed {
        right_spans.push(Span::styled(" [disk changed — ^R reload] ", th.err()));
    }
    if dirty {
        right_spans.push(Span::styled(" [+] unsaved ", th.warn()));
    }
    if ro {
        right_spans.push(Span::styled(" [read-only] ", th.muted()));
    }
    if app.status_level == Level::Err && app.status_visible() {
        right_spans.clear(); // an error (e.g. the conflict file name) gets the whole line
    }
    let rw: u16 = right_spans.iter().map(|s| u16::try_from(s.content.width()).unwrap_or(0)).sum();
    let sc = Layout::horizontal([Constraint::Min(1), Constraint::Length(rw)]).split(rows[2]);
    if app.status_visible() {
        let (glyph, st) = match app.status_level {
            Level::Info => ("", Style::new()),
            Level::Ok => ("✓ ", th.ok()),
            Level::Warn => ("! ", th.warn()),
            Level::Err => ("✗ ", th.err()),
        };
        let safe_status = crate::cli::term_safe_line(&app.status, true);
        f.render_widget(
            Paragraph::new(trunc(&format!("{glyph}{safe_status}"), sc[0].width as usize)).style(st),
            sc[0],
        );
    }
    f.render_widget(Paragraph::new(Line::from(right_spans)), sc[1]);
    let ctx = app.ctx();
    f.render_widget(Paragraph::new(footer_line(ctx, ro, area.width as usize, th)), rows[3]);

    // modals sit above the footer, which always shows the keys of the open screen
    if app.file.is_none() {
        return;
    }
    let area = Rect { height: area.height - 1, ..area };
    match &app.modal {
        Modal::None => {}
        Modal::Help { scroll, filter, under } => draw_help(f, area, *under, filter, *scroll, th),
        Modal::Entry { .. } => draw_entry(f, app, area),
        Modal::History { entry_path, sel } => draw_history(f, app, area, entry_path, *sel),
        Modal::HistoryItem { entry_path, idx, reveal, sel } => {
            draw_history_item(f, app, area, entry_path, *idx, *reveal, *sel)
        }
        Modal::Confirm { msg, danger, .. } => {
            let r = popup(f, area, 76, 6);
            let safe_msg = crate::cli::term_safe_line(msg, true);
            f.render_widget(
                Paragraph::new(safe_msg.as_ref()).wrap(Wrap { trim: true }).block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(if *danger { " Confirm — cannot be undone " } else { " Confirm " })
                        .border_style(if *danger { th.err() } else { th.warn() }),
                ),
                r,
            );
        }
        Modal::Prompt { title, input, .. } => {
            let r = popup(f, area, 60, 3);
            let (vis, cx) = window(&input.render(false), input.cursor_x(false), r.width.saturating_sub(2) as usize);
            let safe_title = crate::cli::term_safe_line(title, true);
            f.render_widget(
                Paragraph::new(vis).block(Block::default().borders(Borders::ALL).title(format!(" {safe_title} "))),
                r,
            );
            f.set_cursor_position(Position { x: r.x + 1 + cx, y: r.y + 1 });
        }
        Modal::Generator { len, symbols, words, value, .. } => {
            let r = popup(f, area, 76, 7);
            let bits = match words {
                Some(w) => crate::gen::passphrase_entropy_bits(*w),
                None => {
                    crate::gen::entropy_bits(&crate::gen::Opts { len: *len, symbols: *symbols, ..Default::default() })
                }
            };
            let meta = match words {
                Some(w) => format!("{w} words  ~{bits:.0} bits"),
                None => format!("length {len}, symbols {}  ~{bits:.0} bits", if *symbols { "on" } else { "off" }),
            };
            let lines = vec![Line::from(value.as_str()), Line::from(""), Line::from(meta)];
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::default().borders(Borders::ALL).title(" Password generator ")),
                r,
            );
        }
        Modal::FileSettings { orig, draft, sel, quit_after_save } => {
            draw_file_settings(f, app, area, orig, draft, *sel, *quit_after_save);
        }
    }
}

fn draw_file_settings(
    f: &mut Frame,
    app: &App,
    area: Rect,
    orig: &FileSettingsDraft,
    draft: &FileSettingsDraft,
    sel: usize,
    quit_after_save: bool,
) {
    let Some(fl) = app.file.as_ref() else { return };
    let th = app.theme;
    let ro = fl.read_only;
    let hdr = &fl.db.header;
    let inner_name = match fl.db.inner_stream_id {
        crate::crypto::INNER_CHACHA20 => "ChaCha20",
        crate::crypto::INNER_SALSA20 => "Salsa20",
        _ => "other",
    };
    let file_base =
        fl.path.file_name().map_or_else(|| fl.path.display().to_string(), |n| n.to_string_lossy().into_owned());
    let key_desc = if let Some(r) = &fl.db.key.responder {
        format!("Passphrase / key + {}", r.describe())
    } else {
        "Passphrase / keyfile (no hardware key)".to_string()
    };
    let total_entries = fl.db.entries(None, false).len();
    let total_groups = fl.db.groups().len();
    let total_bins = fl.db.binaries.len();
    let file_size = std::fs::metadata(&fl.path).ok().map(|m| format!(" · {}", fmt_bytes(m.len()))).unwrap_or_default();
    let stats_line = format!(
        "{total_entries} {} · {total_groups} {} · {total_bins} {}{file_size}",
        if total_entries == 1 { "entry" } else { "entries" },
        if total_groups == 1 { "group" } else { "groups" },
        if total_bins == 1 { "attachment" } else { "attachments" },
    );
    let timing_line = {
        let mut parts: Vec<String> = Vec::new();
        if let Some(om) = app.last_open_ms {
            let km = app.last_open_kdf_ms.unwrap_or(0);
            parts.push(format!("open {om} ms (KDF {km} ms · decrypt {} ms)", om.saturating_sub(km)));
        } else if fl.db.last_kdf_ms > 0 {
            parts.push(format!("last KDF {} ms", fl.db.last_kdf_ms));
        }
        if let Some(sm) = app.last_save_ms {
            let sk = app.last_save_kdf_ms.unwrap_or(0);
            parts.push(format!("save {sm} ms (KDF {sk} ms)"));
        }
        parts.join(" · ")
    };
    let changed = draft != orig;
    let state_txt = if ro {
        "read-only (inspection only)"
    } else if changed && fl.dirty {
        "[+] unsaved edits + encryption settings changed"
    } else if changed {
        "[*] encryption settings changed (will re-encrypt on save)"
    } else if fl.dirty {
        "[+] unsaved edits (current encryption settings)"
    } else {
        "clean (s re-saves with fresh seeds)"
    };

    let mut rows_data: Vec<(&'static str, String, Option<String>)> = vec![
        (
            "Outer cipher",
            draft.cipher.name().to_string(),
            (draft.cipher != orig.cipher).then(|| format!("was: {}", orig.cipher.name())),
        ),
        (
            "KDF preset",
            draft.preset_label().to_string(),
            (draft.preset_label() != orig.preset_label()).then(|| format!("was: {}", orig.preset_label())),
        ),
    ];
    match (&draft.kdf, &orig.kdf) {
        (crate::kdf::Kdf::Argon2 { id, memory, iterations, parallelism, .. }, orig_kdf) => {
            let alg_str = if *id { "Argon2id" } else { "Argon2d" };
            let orig_alg = match orig_kdf {
                crate::kdf::Kdf::Argon2 { id: oid, .. } => {
                    if *oid {
                        "Argon2id"
                    } else {
                        "Argon2d"
                    }
                }
                crate::kdf::Kdf::Aes { .. } => "AES-KDF",
            };
            let orig_mib = match orig_kdf {
                crate::kdf::Kdf::Argon2 { memory: om, .. } => Some(*om >> 20),
                _ => None,
            };
            let orig_it = match orig_kdf {
                crate::kdf::Kdf::Argon2 { iterations: oi, .. } => Some(*oi),
                _ => None,
            };
            let orig_par = match orig_kdf {
                crate::kdf::Kdf::Argon2 { parallelism: op, .. } => Some(*op),
                _ => None,
            };
            let mib = *memory >> 20;
            rows_data.push((
                "KDF algorithm",
                alg_str.to_string(),
                (alg_str != orig_alg).then(|| format!("was: {orig_alg}")),
            ));
            rows_data.push((
                "Memory (MiB)",
                format!("{mib} MiB"),
                orig_mib.filter(|&om| om != mib).map(|om| format!("was: {om} MiB")),
            ));
            rows_data.push((
                "Iterations",
                iterations.to_string(),
                orig_it.filter(|&oi| oi != *iterations).map(|oi| format!("was: {oi}")),
            ));
            rows_data.push((
                "Parallelism",
                if *parallelism == 1 { "1 thread".into() } else { format!("{parallelism} threads") },
                orig_par.filter(|&op| op != *parallelism).map(|op| format!("was: {op}")),
            ));
        }
        (crate::kdf::Kdf::Aes { rounds }, _) => {
            rows_data.push(("KDF algorithm", format!("AES-KDF ({rounds} rounds)"), None));
        }
    }
    rows_data.push((
        "Compression",
        if draft.compressed { "gzip" } else { "none" }.to_string(),
        (draft.compressed != orig.compressed)
            .then(|| format!("was: {}", if orig.compressed { "gzip" } else { "none" })),
    ));

    let (strong, strength_line, compat_line) = draft.assessment(hdr.major);
    let extra_meta = 1 + usize::from(!timing_line.is_empty());
    let want_h = u16::try_from(rows_data.len() + 9 + extra_meta).unwrap_or(19);
    let r = popup(f, area, 78u16.min(area.width), want_h.min(area.height));
    let inner_w = r.width.saturating_sub(2) as usize;
    let cur_sel = sel.min(rows_data.len().saturating_sub(1));

    let safe_file_base = crate::cli::term_safe_line(&file_base, true);
    let safe_key_desc = crate::cli::term_safe_line(&key_desc, true);
    let mut lines: Vec<Line> = vec![
        Line::from(trunc(
            &format!(" File:    {safe_file_base}  (KDBX {}.{} · inner: {inner_name})", hdr.major, hdr.minor),
            inner_w,
        )),
        Line::from(trunc(&format!(" Key:     {safe_key_desc}"), inner_w)).style(th.muted()),
        Line::from(trunc(&format!(" Stats:   {stats_line}"), inner_w)).style(th.muted()),
    ];
    if !timing_line.is_empty() {
        lines.push(Line::from(trunc(&format!(" Timing:  {timing_line}"), inner_w)).style(th.muted()));
    }
    lines.push(Line::from(trunc(&format!(" Status:  {state_txt}"), inner_w)).style(if changed || fl.dirty {
        th.warn()
    } else {
        th.muted()
    }));
    lines.push(Line::from(""));

    for (idx, (label, val, diff)) in rows_data.iter().enumerate() {
        let is_sel = idx == cur_sel;
        let mark = if is_sel { "▶ " } else { "  " };
        let val_disp = if ro { format!(" {val} ") } else { format!("◀ {val} ▶") };
        let mut spans = vec![
            Span::styled(format!("{mark}{label:<15}"), if is_sel { th.accent().bold() } else { Style::new() }),
            Span::styled(
                format!("{val_disp:<28}"),
                if is_sel {
                    Style::new().reversed().bold()
                } else if diff.is_some() {
                    th.warn().bold()
                } else {
                    Style::new()
                },
            ),
        ];
        if let Some(d) = diff {
            spans.push(Span::styled(format!(" ({d})"), th.muted()));
        }
        lines.push(Line::from(spans));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(trunc(&format!(" Strength: {strength_line}"), inner_w)).style(if strong {
        th.ok().bold()
    } else {
        th.warn().bold()
    }));
    lines.push(Line::from(trunc(&format!(" Compat:   {compat_line}"), inner_w)).style(th.muted()));

    let title = if ro {
        " File Security Settings [read-only] "
    } else if quit_after_save {
        " Save Settings & Quit (s: save & quit · Esc: cancel) "
    } else {
        " File Security & Save Settings (s: save now · a: apply) "
    };
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default().borders(Borders::ALL).title(title).border_style(if changed {
                th.warn()
            } else {
                th.accent()
            }),
        ),
        r,
    );
}

fn draw_unlock(f: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let u = &app.unlock;
    let box_w = 78u16.min(area.width);
    let inner_w = box_w.saturating_sub(2).max(1) as usize;
    let wrapped_rows = |s: &str| -> u16 { u16::try_from(s.width().div_ceil(inner_w).max(1)).unwrap_or(4) };
    let note_rows: u16 = u.notes.iter().take(4).map(|n| wrapped_rows(&format!("   note: {n}"))).sum();
    let cfg_line = app.cfg_broken.as_deref().map(|m| format!("  ! {m}"));
    let cfg_rows: u16 = cfg_line.as_deref().map(wrapped_rows).unwrap_or(0);
    let info_rows: u16 = u.file_info.as_deref().map(|s| wrapped_rows(&format!("  File: {s}"))).unwrap_or(0);
    let err_rows: u16 = u.error.as_deref().map(wrapped_rows).unwrap_or(0);
    let park_rows: u16 = if app.parked.is_some() { 2 } else { 0 };
    let h = (10u16)
        .saturating_add(u16::try_from(u.slots.len()).unwrap_or(20))
        .saturating_add(note_rows)
        .saturating_add(cfg_rows)
        .saturating_add(info_rows)
        .saturating_add(err_rows)
        .saturating_add(park_rows);
    let r = popup(f, area, box_w, h);
    let inner_w = r.width.saturating_sub(2) as usize;
    let mut lines: Vec<Line> = vec![];
    let mark = |i: usize| if u.field == i { "▶ " } else { "  " };
    let pw_prefix = format!("{}Password: ", mark(0));
    let kf_prefix = format!("{}Key file: ", mark(1));
    // Constant-width unlock mask: shows whether input is present without leaking
    // passphrase length on screen or emitting per-keystroke PTY diffs after char 1.
    const UNLOCK_MASK: &str = "••••••••";
    let (pw_vis, pw_cx) = if u.pw.s.is_empty() {
        (String::new(), 0)
    } else {
        let vis = trunc(UNLOCK_MASK, inner_w.saturating_sub(pw_prefix.width()));
        let cx = u16::try_from(vis.width()).unwrap_or(0);
        (vis, cx)
    };
    let (kf_vis, kf_cx) =
        window(&u.keyfile.render(false), u.keyfile.cursor_x(false), inner_w.saturating_sub(kf_prefix.width()));
    lines.push(Line::from(format!("{pw_prefix}{pw_vis}")));
    lines.push(Line::from(if u.keyfile.s.is_empty() && u.field != 1 {
        format!("{kf_prefix}(none)")
    } else {
        format!("{kf_prefix}{kf_vis}")
    }));
    lines.push(Line::from(format!("{}YubiKey (↑/↓ to pick, F5/^R rescan):", mark(2))));
    let opt = |i: usize, s: String| {
        let sel = u.sel == i;
        Line::from(format!("     {} {s}", if sel { "(•)" } else { "( )" })).style(if sel && u.field == 2 {
            th.accent().bold()
        } else if sel {
            Style::new().bold()
        } else {
            Style::new()
        })
    };
    let safe = |s: &str| crate::cli::term_safe_line(s, true).into_owned();
    lines.push(opt(0, "No hardware key".into()));
    for (i, s) in u.slots.iter().enumerate() {
        lines.push(opt(i + 1, safe(&s.label())));
    }
    if let Some(c) = cfg_line {
        lines.push(Line::from(c).style(th.warn().bold()));
    }
    for n in u.notes.iter().take(4) {
        lines.push(Line::from(format!("   note: {}", safe(n))).style(th.muted()));
    }
    lines.push(Line::from(""));
    if let Some(info) = &u.file_info {
        lines.push(Line::from(format!("  File: {}", safe(info))).style(th.muted()));
    }
    if let Some(e) = &u.error {
        let st = if e.starts_with("✓ ") { th.ok().bold() } else { th.warn() };
        lines.push(Line::from(safe(e)).style(st));
    }
    if app.parked.is_some() {
        lines.push(
            Line::from(if app.parked_modal.is_some() {
                "LOCKED with an open edit and unsaved changes — unlock with the same key to resume"
            } else {
                "LOCKED with unsaved changes — unlock with the same key to resume them"
            })
            .style(th.warn().bold()),
        );
    }
    lines.push(footer_line(Ctx::Unlock, false, inner_w, th));
    let b = Block::default().borders(Borders::ALL).title(format!(" Unlock {} ", safe(&app.path.display().to_string())));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(b), r);
    let pos = match u.field {
        0 => Some(Position { x: r.x + 1 + u16::try_from(pw_prefix.width()).unwrap_or(0) + pw_cx, y: r.y + 1 }),
        1 => Some(Position { x: r.x + 1 + u16::try_from(kf_prefix.width()).unwrap_or(0) + kf_cx, y: r.y + 2 }),
        _ => None,
    };
    if let Some(p) = pos {
        if p.x < r.x + r.width.saturating_sub(1) && p.y < r.y + r.height.saturating_sub(1) {
            f.set_cursor_position(p);
        }
    }
}

fn draw_help(f: &mut Frame, area: Rect, under: Ctx, filter: &Input, scroll: u16, th: Theme) {
    let r = popup(f, area, 80, area.height.saturating_sub(2));
    // the filter scrolls like every other input, so the cursor never leaves the frame
    let (fvis, fcx) = window(&filter.render(false), filter.cursor_x(false), r.width.saturating_sub(10) as usize);
    let mut lines = vec![Line::from(vec![
        Span::styled("Filter: ", th.muted()),
        Span::raw(if filter.s.is_empty() { "(type to filter)".to_string() } else { fvis }),
    ])];
    lines.push(Line::from(""));
    let body = help_lines(under, &filter.s, th);
    let body_h = r.height.saturating_sub(4) as usize;
    let max_scroll = body.len().saturating_sub(body_h);
    let sc = (scroll as usize).min(max_scroll);
    lines.extend(body.into_iter().skip(sc).take(body_h));
    let more = if max_scroll > sc { " ↓ more " } else { "" };
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(if filter.s.is_empty() {
            format!(" Help — Esc closes · type to search all screens {more}")
        } else {
            format!(" Help — Esc clears filter {more}")
        })),
        r,
    );
    if !filter.s.is_empty() {
        f.set_cursor_position(Position { x: r.x + 1 + 8 + fcx, y: r.y + 1 });
    }
}

fn fmt_time(t: Option<&crate::xml::Element>, k: &str) -> String {
    t.and_then(|t| t.child_text(k)).and_then(|s| db::parse_time(&s)).map(db::format_utc).unwrap_or_default()
}

/// Visual row count for a single line wrapped at word boundaries within `max_w`
/// display columns (matching `Paragraph::wrap(Wrap { trim: false })`).
fn wrapped_line_count(text: &str, max_w: usize) -> usize {
    if text.is_empty() || max_w == 0 {
        return 1;
    }
    let mut rows = 1usize;
    let mut col = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            let cw = ch.width().unwrap_or(0);
            chars.next();
            if col + cw > max_w {
                rows += 1;
                col = cw.min(max_w);
            } else {
                col += cw;
            }
        } else {
            let mut word_w = 0usize;
            let mut word_chars = Vec::new();
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                let cw = c.width().unwrap_or(0);
                word_w += cw;
                word_chars.push(cw);
                chars.next();
            }
            if col > 0 && col + word_w > max_w {
                rows += 1;
                col = 0;
            }
            if word_w <= max_w {
                col += word_w;
            } else {
                for cw in word_chars {
                    if col > 0 && col + cw > max_w {
                        rows += 1;
                        col = 0;
                    }
                    col += cw;
                }
            }
        }
    }
    rows
}

fn safe_zeroizing_line(s: &str) -> Zeroizing<String> {
    match crate::cli::term_safe_line(s, true) {
        std::borrow::Cow::Borrowed(b) => Zeroizing::new(b.to_string()),
        std::borrow::Cow::Owned(o) => Zeroizing::new(o),
    }
}

/// Shared word-wrap-aware, zeroized line buffer for `draw_entry` `[NORMAL]`
/// and `draw_history_item`. Every rendered line lives in `Zeroizing<String>` so
/// revealed secrets are scrubbed as soon as the frame finishes drawing.
struct DetailBuf {
    rows: Vec<(Zeroizing<String>, Style)>,
    inner_w: usize,
    vrow: usize,
}

impl DetailBuf {
    fn new(inner_w: u16) -> Self {
        Self { rows: Vec::new(), inner_w: inner_w.max(1) as usize, vrow: 0 }
    }
    fn push(&mut self, text: Zeroizing<String>, style: Style) {
        let count = wrapped_line_count(text.as_str(), self.inner_w);
        self.rows.push((text, style));
        self.vrow += count;
    }
    fn push_field(&mut self, mark: &str, name: &str, shown: &str, style: Style) {
        let safe_name = crate::cli::term_safe_line(name, true);
        for (i, l) in shown.split('\n').enumerate() {
            let safe_l = safe_zeroizing_line(l);
            let txt = if i == 0 {
                Zeroizing::new(format!("{mark}{:<10} {}", format!("{safe_name}:"), safe_l.as_str()))
            } else {
                Zeroizing::new(format!("  {:<10} {}", "", safe_l.as_str()))
            };
            self.push(txt, style);
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn render(
        &self,
        f: &mut Frame,
        r: Rect,
        sel_start: usize,
        sel_end: usize,
        sub_scroll: usize,
        max_scroll_out: &std::cell::Cell<usize>,
        title: &str,
        border: Style,
    ) {
        let inner_h = r.height.saturating_sub(2).max(1) as usize;
        let max_sub = (sel_end + 1).saturating_sub(sel_start).saturating_sub(inner_h);
        max_scroll_out.set(max_sub);
        let sub = sub_scroll.min(max_sub);
        let base = if sel_end >= inner_h { (sel_end + 1 - inner_h).min(sel_start) } else { 0 };
        let scroll = base + sub;
        let full_title = Zeroizing::new(if max_sub > 0 {
            let rem = max_sub.saturating_sub(sub);
            if sub > 0 && rem > 0 {
                format!("{title}[+{sub}/-{rem} J/K] ")
            } else if rem > 0 {
                format!("{title}[+{rem} lines · J/K] ")
            } else {
                format!("{title}[end · J/K] ")
            }
        } else {
            title.to_string()
        });
        let lines: Vec<Line<'_>> = self.rows.iter().map(|(s, st)| Line::from(s.as_str()).style(*st)).collect();
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((u16::try_from(scroll).unwrap_or(u16::MAX), 0))
                .block(Block::default().borders(Borders::ALL).title(full_title.as_str()).border_style(border)),
            r,
        );
    }
}

fn draw_entry(f: &mut Frame, app: &App, area: Rect) {
    let th = app.theme;
    let Modal::Entry { path, fields, sel, insert, editing_name, reveal, dirty_draft, totp_period, .. } = &app.modal
    else {
        return;
    };
    let dirty_draft = *dirty_draft;
    let dirty_tag = if dirty_draft { " [+]" } else { "" };
    // Never leak a protected Title into the popup border while masked, and zeroize if revealed.
    let title_holder: Option<Zeroizing<String>> = fields.first().and_then(|fl| {
        if fl.is_empty_value() {
            None
        } else if fl.protected && (!*reveal || (*insert && *sel != 0)) {
            Some(Zeroizing::new("••••••••".to_string()))
        } else {
            let v = fl.effective_value();
            let t = v.trim();
            if t.is_empty() {
                None
            } else {
                Some(safe_zeroizing_line(t))
            }
        }
    });
    let title_str =
        title_holder.as_deref().map(String::as_str).unwrap_or(if path.is_none() { "New entry" } else { "(untitled)" });

    if *insert {
        let want_h = u16::try_from(fields.len()).unwrap_or(u16::MAX).saturating_add(3);
        let r = popup(f, area, area.width.saturating_sub(6).max(50), want_h.min(area.height));
        let inner = Block::default().borders(Borders::ALL).inner(r);
        let parts = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
        let vis = parts[0].height.max(1) as usize;
        let sel = (*sel).min(fields.len().saturating_sub(1));
        let off = sel.saturating_sub(vis - 1);
        const NAME_W: usize = 14;
        let val_w = (inner.width as usize).saturating_sub(2 + NAME_W + 2);
        let mut row_bufs: Vec<(Zeroizing<String>, Style)> = Vec::with_capacity(vis);
        let mut cursor = None;
        for (i, fl) in fields.iter().enumerate().skip(off).take(vis) {
            let is_sel = i == sel;
            let sensitive = fl.protected || db::is_sensitive_field(&fl.name.s);
            let masked = sensitive && (!*reveal || !is_sel);
            let (val, vcx) = if is_sel && !*editing_name {
                let rendered = Zeroizing::new(fl.value.render(masked));
                let (w_vis, cx) = window(&rendered, fl.value.cursor_x(masked), val_w);
                (Zeroizing::new(w_vis), cx)
            } else if masked {
                let s = if fl.is_empty_value() { String::new() } else { "••••••••".to_string() };
                (Zeroizing::new(trunc(&s, val_w)), 0)
            } else {
                let v = fl.effective_value();
                let single = Zeroizing::new(v.replace('\n', "⏎"));
                let safe = safe_zeroizing_line(&single);
                (Zeroizing::new(trunc(&safe, val_w)), 0)
            };
            let (name, ncx) = if is_sel && *editing_name {
                let (v, cx) = window(&fl.name.render(false), fl.name.cursor_x(false), NAME_W - 2);
                (format!("[{v}]"), cx)
            } else {
                (crate::cli::term_safe_line(&fl.name.s, true).into_owned(), 0)
            };
            let row_y = parts[0].y + u16::try_from(i - off).unwrap_or(0);
            if is_sel {
                cursor = Some(if *editing_name {
                    Position { x: inner.x + 3 + ncx, y: row_y }
                } else {
                    Position { x: inner.x + u16::try_from(2 + NAME_W + 2).unwrap_or(0) + vcx, y: row_y }
                });
            }
            let row_text = Zeroizing::new(format!(
                "{} {}{} {}",
                if is_sel { "▶" } else { " " },
                pad(&name, NAME_W),
                if fl.protected { "*" } else { " " },
                val.as_str(),
            ));
            row_bufs.push((row_text, if is_sel { th.accent().bold() } else { Style::new() }));
        }
        let lines: Vec<Line<'_>> = row_bufs.iter().map(|(s, st)| Line::from(s.as_str()).style(*st)).collect();
        f.render_widget(Paragraph::new(lines), parts[0]);
        let rev_hint = if *reveal { "^R hide" } else { "^R reveal" };
        let (pos_txt, pos_style): (Zeroizing<String>, Style) = match fields.get(sel) {
            Some(fl) if fl.name.s == "Password" && !*editing_name => {
                let len = fl.value.s.chars().count();
                if len == 0 {
                    (
                        Zeroizing::new(format!(" Password: empty · ^G generate · {rev_hint} · Esc → [NORMAL]")),
                        th.muted(),
                    )
                } else {
                    let bits = crate::gen::estimate_passphrase_bits(&fl.value.s);
                    let (rating, st) = if bits >= 100.0 {
                        ("Strong", th.ok())
                    } else if bits >= 60.0 {
                        ("Fair", th.warn())
                    } else {
                        ("Weak — try ^G", th.err())
                    };
                    (
                        Zeroizing::new(format!(
                            " Password: {len} chars · ~{bits:.0} bits ({rating}) · ^G generate · {rev_hint}"
                        )),
                        st,
                    )
                }
            }
            Some(fl)
                if !*editing_name
                    && matches!(
                        fl.name.s.as_str(),
                        "otp"
                            | "TOTP Seed"
                            | "TOTP Settings"
                            | "TimeOtp-Secret-Base32"
                            | "TimeOtp-Secret-Hex"
                            | "TimeOtp-Secret-Base64"
                            | "TimeOtp-Secret-Utf8"
                    ) =>
            {
                if let Some(t) = totp_from_fields(fields) {
                    if *reveal {
                        let (code, left) = t.now();
                        (
                            Zeroizing::new(format!(
                                " ✓ TOTP valid: {} ({left}s) · ^Z undo · {rev_hint} · Esc → [NORMAL]",
                                code.as_str()
                            )),
                            th.ok(),
                        )
                    } else {
                        let left = crate::totp::Totp::remaining_secs(t.period);
                        (
                            Zeroizing::new(format!(
                                " ✓ TOTP valid: •••••• ({left}s) · ^Z undo · {rev_hint} · Esc → [NORMAL]"
                            )),
                            th.ok(),
                        )
                    }
                } else {
                    (
                        Zeroizing::new(
                            " TOTP: paste otpauth:// URI or Base32 secret · ^Z undo · Esc → [NORMAL]".into(),
                        ),
                        th.warn(),
                    )
                }
            }
            Some(fl) if fl.name.s == "Notes" && !*editing_name => (
                Zeroizing::new(" Notes: Alt-Enter / ^J newline · Opt-←/→ word · ^Z undo · Esc → [NORMAL]".into()),
                th.muted(),
            ),
            Some(fl) if !fl.std => (
                Zeroizing::new(format!(" Custom: Alt-R/F2 rename · ^P/F6 protect · ^D delete · ^Z undo · {rev_hint}")),
                th.muted(),
            ),
            _ if fields.len() > vis => (
                Zeroizing::new(format!(
                    " field {}/{} · * = protected · ^Z undo · {rev_hint} · Esc → [NORMAL]",
                    sel + 1,
                    fields.len()
                )),
                th.muted(),
            ),
            _ => (
                Zeroizing::new(format!(" * = protected · Opt-←/→ word · ^Z undo · {rev_hint} · Esc → [NORMAL]")),
                th.muted(),
            ),
        };
        let pos_trunc = Zeroizing::new(trunc(&pos_txt, inner.width as usize));
        f.render_widget(Paragraph::new(pos_trunc.as_str()).style(pos_style), parts[1]);
        let title_prefix = Zeroizing::new(if path.is_none() {
            format!(" New entry [INSERT]{dirty_tag} ")
        } else {
            let t_trunc = Zeroizing::new(trunc(title_str, (r.width as usize).saturating_sub(16 + dirty_tag.len())));
            format!(" {} [INSERT]{dirty_tag} ", t_trunc.as_str())
        });
        f.render_widget(
            Block::default().borders(Borders::ALL).title(title_prefix.as_str()).border_style(th.accent()),
            r,
        );
        if let Some(p) = cursor {
            if p.x < inner.x + inner.width && p.y < inner.y + inner.height {
                f.set_cursor_position(p);
            }
        }
        return;
    }

    // [NORMAL] mode: selectable rows for fields, live TOTP and DB attachments (name + size)
    let r = popup(f, area, area.width.saturating_sub(6).max(40), area.height.saturating_sub(4).max(10));
    let mut buf = DetailBuf::new(r.width.saturating_sub(2));
    let rows = app.entry_rows();
    let sel = (*sel).min(rows.len().saturating_sub(1));
    if let Some(p) = path {
        if let Some(er) = app.entries.iter().find(|e| e.path == *p) {
            if !er.group_path.is_empty() {
                let safe_gp = crate::cli::term_safe_line(&er.group_path, true);
                buf.push(Zeroizing::new(format!("  Group:     {safe_gp}")), th.muted());
            }
        }
    }
    let mut sel_start = 0usize;
    let mut sel_end = 0usize;
    let mut att_n = 0usize;
    for (idx, item) in rows.iter().enumerate() {
        let is_sel = idx == sel;
        let mark = if is_sel { "▶ " } else { "  " };
        if is_sel {
            sel_start = buf.vrow;
        }
        match item {
            EntryRow::Field(fi) => {
                let fl = &fields[*fi];
                let empty = fl.is_empty_value();
                let sensitive = fl.protected || db::is_sensitive_field(&fl.name.s);
                let shown = if empty {
                    Zeroizing::new(String::new())
                } else if sensitive && !*reveal {
                    Zeroizing::new("••••••••".to_string())
                } else {
                    fl.effective_value()
                };
                let style = if is_sel {
                    th.accent().bold()
                } else if empty {
                    th.muted()
                } else {
                    Style::new()
                };
                buf.push_field(mark, &fl.name.s, &shown, style);
            }
            EntryRow::Totp => {
                let style = if is_sel { th.accent().bold() } else { th.ok() };
                if !*reveal {
                    // Masked idle tick: compute countdown from cached period with ZERO decryption.
                    let left = crate::totp::Totp::remaining_secs(totp_period.unwrap_or(30));
                    buf.push(Zeroizing::new(format!("{mark}TOTP:      ••••••  ({left}s)")), style);
                } else if let Some(t) = totp_from_fields(fields) {
                    let (code, left) = t.now();
                    buf.push(Zeroizing::new(format!("{mark}TOTP:      {}  ({left}s)", code.as_str())), style);
                }
            }
            EntryRow::DbAttachment(name, _r, size) => {
                att_n += 1;
                let safe = crate::cli::term_safe_line(name, true);
                let style = if is_sel { th.accent().bold() } else { th.muted() };
                buf.push(Zeroizing::new(format!("{mark}Attachment [{att_n}]: {safe} ({size} bytes)")), style);
            }
        }
        if is_sel {
            sel_end = buf.vrow.saturating_sub(1);
        }
    }
    if let Some(p) = path {
        if let Some(ent) = app.db().entry(p) {
            let hist = ent.child("History").map_or(0, |h| h.elems().count());
            let t = ent.child("Times");
            buf.push(
                Zeroizing::new(format!(
                    "  Modified:  {}   Created: {}   History: {hist}",
                    fmt_time(t, "LastModificationTime"),
                    fmt_time(t, "CreationTime")
                )),
                th.muted(),
            );
            if db::entry_is_expired(ent, db::now_unix()) {
                buf.push(Zeroizing::new(format!("  Expired:   {}", fmt_time(t, "ExpiryTime"))), th.err());
            }
        }
    }
    let t_trunc = Zeroizing::new(trunc(title_str, (r.width as usize).saturating_sub(16 + dirty_tag.len())));
    let title = Zeroizing::new(format!(" {} [NORMAL]{dirty_tag} ", t_trunc.as_str()));
    let border = if dirty_draft { th.warn() } else { Style::new() };
    buf.render(f, r, sel_start, sel_end, app.detail_scroll, &app.detail_max_scroll, title.as_str(), border);
}

fn draw_history(f: &mut Frame, app: &App, area: Rect, entry_path: &[usize], sel: usize) {
    let th = app.theme;
    let Some(ent) = app.db().entry(entry_path) else { return };
    let r = popup(f, area, area.width.saturating_sub(8).max(40), area.height.saturating_sub(6).max(8));
    let items: Vec<&crate::xml::Element> = ent.child("History").map(|h| h.elems().collect()).unwrap_or_default();
    let sel = sel.min(items.len().saturating_sub(1));
    let mut rows: Vec<ListItem> = vec![];
    // display order: newest first; `sel` indexes this order
    for h in items.iter().rev() {
        let t = fmt_time(h.child("Times"), "LastModificationTime");
        // names of fields whose value differs from the current entry (names only, never values)
        let changed: Vec<String> = db::field_names(h)
            .into_iter()
            .chain(db::field_names(ent))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter(|n| match (db::field_secret(h, n), db::field_secret(ent, n)) {
                (Some(a), Some(b)) => !a.ct_eq(b),
                _ => {
                    let a = db::field(h, n);
                    let b = db::field(ent, n);
                    a.as_deref().map(|s| s.as_str()) != b.as_deref().map(|s| s.as_str())
                }
            })
            .collect();
        let what = if changed.is_empty() {
            "(same fields)".to_string()
        } else {
            let safe_changed: Vec<String> =
                changed.iter().map(|n| crate::cli::term_safe_line(n, true).into_owned()).collect();
            format!("differs: {}", safe_changed.join(", "))
        };
        let h_title = if db::field_is_protected(h, "Title") {
            "••••••••".to_string()
        } else {
            crate::cli::term_safe_line(&db::plain_field(h, "Title"), true).into_owned()
        };
        rows.push(ListItem::new(format!("{t}  {h_title}  {what}")));
    }
    let list_r = Block::default().borders(Borders::ALL).inner(r);
    let ent_title = if db::field_is_protected(ent, "Title") {
        "••••••••".to_string()
    } else {
        crate::cli::term_safe_line(&db::plain_field(ent, "Title"), true).into_owned()
    };
    f.render_widget(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" History of '{}' (newest first) ", trunc(&ent_title, 30))),
        r,
    );
    if rows.is_empty() {
        f.render_widget(
            Paragraph::new("(no history yet — every saved edit keeps the previous version here)").style(th.muted()),
            list_r,
        );
    } else {
        let mut st = ListState::default();
        st.select(Some(sel));
        f.render_stateful_widget(List::new(rows).highlight_style(Style::new().reversed()), list_r, &mut st);
    }
}

fn draw_history_item(f: &mut Frame, app: &App, area: Rect, entry_path: &[usize], idx: usize, reveal: bool, sel: usize) {
    let th = app.theme;
    let Some(h) = app.db().entry(entry_path).and_then(|x| x.child("History")).and_then(|h| h.elems().nth(idx)) else {
        return;
    };
    let r = popup(f, area, area.width.saturating_sub(6).max(40), area.height.saturating_sub(4).max(10));
    let mut buf = DetailBuf::new(r.width.saturating_sub(2));
    let items = view_items(app.db(), h);
    let sel = sel.min(items.len().saturating_sub(1));
    let mut sel_start = 0usize;
    let mut sel_end = 0usize;
    let mut att_n = 0usize;
    for (i, item) in items.iter().enumerate() {
        let is_sel = i == sel;
        let mark = if is_sel { "▶ " } else { "  " };
        if is_sel {
            sel_start = buf.vrow;
        }
        match item {
            ViewItem::Field(n) => {
                let prot = db::field_is_protected(h, n) || db::is_sensitive_field(n);
                let shown = if prot && !reveal {
                    Zeroizing::new("••••••••".to_string())
                } else {
                    db::field(h, n).unwrap_or_default()
                };
                let style = if is_sel { th.accent().bold() } else { Style::new() };
                buf.push_field(mark, n, &shown, style);
            }
            ViewItem::Totp => {
                if let Some(t) = crate::totp::Totp::from_entry(h) {
                    let style = if is_sel { th.accent().bold() } else { th.ok() };
                    if reveal {
                        let (code, left) = t.now();
                        buf.push(Zeroizing::new(format!("{mark}TOTP:      {}  ({left}s)", code.as_str())), style);
                    } else {
                        let left = crate::totp::Totp::remaining_secs(t.period);
                        buf.push(Zeroizing::new(format!("{mark}TOTP:      ••••••  ({left}s)")), style);
                    }
                }
            }
            ViewItem::Attachment(name, _r, size) => {
                att_n += 1;
                let safe = crate::cli::term_safe_line(name, true);
                let style = if is_sel { th.accent().bold() } else { th.muted() };
                buf.push(Zeroizing::new(format!("{mark}Attachment [{att_n}]: {safe} ({size} bytes)")), style);
            }
        }
        if is_sel {
            sel_end = buf.vrow.saturating_sub(1);
        }
    }
    buf.push(
        Zeroizing::new(format!("  Version:   {}", fmt_time(h.child("Times"), "LastModificationTime"))),
        th.muted(),
    );
    buf.render(
        f,
        r,
        sel_start,
        sel_end,
        app.detail_scroll,
        &app.detail_max_scroll,
        " Old version (read-only) ",
        th.warn(),
    );
}

// ---------------------------------------------------------------------------
// TUI interaction + snapshot tests (ratatui TestBackend; no terminal needed).
// Set KPT_SNAP_DIR=dir to also write the rendered screens as text files.
// ---------------------------------------------------------------------------
#[cfg(test)]
#[path = "tui_tests_leg.rs"]
mod tests_leg;

#[cfg(test)]
#[path = "tui_tests_legb.rs"]
mod tests_legb;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{Kdf, KdfLimits};
    use ratatui::backend::TestBackend;

    fn pwkey() -> CompositeKey {
        CompositeKey::new().with_password(b"pw")
    }
    fn fast() -> Kdf {
        Kdf::Argon2 { id: true, memory: 1 << 20, iterations: 1, parallelism: 1, version: 0x13 }
    }

    struct Fx {
        _dir: tempfile::TempDir,
        app: App,
    }

    fn sample(d: &mut crate::format::Database) {
        let root = d.root_group_path().unwrap();
        let g = d.add_group(&root, "Banking").unwrap();
        d.add_entry(&g, &[("Title", "示例银行"), ("UserName", "alice"), ("Password", "s3cret")]).unwrap();
        let p = d
            .add_entry(
                &g,
                &[("Title", "GitHub"), ("UserName", "octo"), ("Password", "pw1"), ("URL", "https://github.com")],
            )
            .unwrap();
        d.edit_entry(&p, |e, _| db::set_field(e, "Password", "pw2", true)).unwrap();
        d.edit_entry(&p, |e, _| db::set_field(e, "Password", "pw3", true)).unwrap();
    }

    fn fixture() -> Fx {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.kdbx");
        crate::store::create_new(&path, "Test DB", pwkey(), fast()).unwrap();
        let mut f = OpenFile::open(&path, pwkey(), &KdfLimits::default()).unwrap();
        sample(&mut f.db);
        f.dirty = true;
        f.save().unwrap();
        let f = OpenFile::open(&path, pwkey(), &KdfLimits::default()).unwrap();
        let args = KeyArgs { no_remember: true, ..Default::default() };
        let mut app = App::new(&path, &args, &Config::default(), Unlock::new("", vec![], vec![], 0));
        app.theme = Theme { mono: true };
        app.file = Some(f);
        app.refresh();
        app.gsel = app.groups.iter().position(|g| g.name == "Banking").unwrap();
        app.pane = Pane::Entries;
        app.refresh();
        let gh = app.filtered.iter().position(|&i| app.entries[i].title == "GitHub").unwrap();
        app.esel.select(Some(gh));
        Fx { _dir: dir, app }
    }

    #[test]
    fn broken_config_is_shown_after_tui_save() {
        let mut fx = fixture();
        fx.app.cfg_broken = Some(CFG_BROKEN.into());
        fx.app.finish_save_timed(Ok(()), Some(250));
        assert!(fx.app.status.contains("config.toml did not parse"), "{}", fx.app.status);
        assert!(fx.app.status_level == Level::Warn);
        let (scr, _) = render(&mut fx.app, 80, 24, None);
        assert!(
            scr[22].contains("config.toml did not parse"),
            "broken config notice truncated at 80 cols: {:?}",
            scr[22]
        );
    }

    #[test]
    fn broken_config_warning_survives_unlock_yubikey_rescan_and_wq_sets_exit_notice() {
        let mut fx = fixture();
        fx.app.cfg_broken = Some("config.toml did not parse (unknown field `backup`): using defaults".into());
        fx.app.file = None;
        press(&mut fx.app, KeyCode::F(5));
        let (scr, _) = render(&mut fx.app, 80, 24, None);
        let text = scr.join("\n");
        assert!(text.contains("unknown field `backup`"), "broken config lost on F5 rescan:\n{text}");

        let mut fx2 = fixture();
        fx2.app.cfg_broken = Some(CFG_BROKEN.into());
        fx2.app.mark_dirty();
        fx2.app.quit_after_save = true;
        fx2.app.do_save();
        assert!(fx2.app.quit);
        assert!(
            fx2.app.exit_notice.as_deref().is_some_and(|n| n.contains("config.toml did not parse")),
            "{:?}",
            fx2.app.exit_notice
        );
    }

    #[test]
    fn unprotected_secrets_and_protected_title_stay_masked_and_prepare_unlock_wipes_pw() {
        let mut fx = fixture();
        let ep = fx.app.current_entry().unwrap().path.clone();
        fx.app
            .file
            .as_mut()
            .unwrap()
            .db
            .edit_entry(&ep, |e, _| {
                db::set_field(e, "Title", "HiddenBankTitle", true);
                db::set_field(e, "Password", "UnprotectedSecretPw!", false);
                db::set_field(e, "otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", false);
            })
            .unwrap();
        fx.app.refresh();

        press(&mut fx.app, KeyCode::Char('d'));
        match &fx.app.modal {
            Modal::Confirm { msg, .. } => {
                assert!(!msg.contains("HiddenBankTitle") && msg.contains("••••••••"), "{msg}");
            }
            _ => panic!("expected delete confirm"),
        }
        press(&mut fx.app, KeyCode::Esc);

        press(&mut fx.app, KeyCode::Enter);
        let (scr_norm, _) = render(&mut fx.app, 100, 24, None);
        let t_norm = scr_norm.join("\n");
        assert!(!t_norm.contains("UnprotectedSecretPw!"), "unprotected password shown in NORMAL:\n{t_norm}");
        assert!(!t_norm.contains("JBSWY3DPEHPK3PXP"), "unprotected otp shown in NORMAL:\n{t_norm}");
        assert!(!t_norm.contains("HiddenBankTitle"), "protected title shown in NORMAL:\n{t_norm}");

        press(&mut fx.app, KeyCode::Char('i'));
        let (scr_ins, _) = render(&mut fx.app, 100, 24, None);
        let t_ins = scr_ins.join("\n");
        assert!(!t_ins.contains("HiddenBankTitle"), "protected title leaked into INSERT border:\n{t_ins}");
        assert!(!t_ins.contains("JBSWY3DPEHPK3PXP"), "unfocused unprotected otp shown in INSERT:\n{t_ins}");
        press(&mut fx.app, KeyCode::Esc);
        press(&mut fx.app, KeyCode::Esc);

        fx.app.idle = Duration::from_millis(1);
        fx.app.last_input = MonoTime::now();
        std::thread::sleep(Duration::from_millis(5));
        fx.app.finish_reload(Ok(false), 10);
        assert!(check_idle_expiry(&mut fx.app, Duration::from_millis(1)), "reload after idle bypassed lock");
        assert!(fx.app.file.is_none());

        fx.app.unlock.pw.set("ephemeral-master-pw");
        let prep = fx.app.prepare_unlock();
        assert!(prep.is_some());
        assert!(fx.app.unlock.pw.s.is_empty(), "prepare_unlock left plaintext master password in Unlock.pw");
    }

    fn press(app: &mut App, code: KeyCode) {
        press_mod(app, code, KeyModifiers::NONE);
    }
    fn press_mod(app: &mut App, code: KeyCode, m: KeyModifiers) {
        let k = KeyEvent::new(code, m);
        if app.file.is_none() {
            unlock_key(app, k);
        } else {
            super::key(app, k);
        }
    }
    fn typ(app: &mut App, s: &str) {
        for c in s.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    /// Renders to text (wide chars occupy their columns once) + cursor position.
    fn render(app: &mut App, w: u16, h: u16, snap: Option<&str>) -> (Vec<String>, (u16, u16)) {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| draw(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut lines = vec![];
        for y in 0..h {
            let mut s = String::new();
            let mut skip = 0;
            for x in 0..w {
                if skip > 0 {
                    skip -= 1;
                    continue;
                }
                let sym = buf[(x, y)].symbol();
                skip = sym.width().saturating_sub(1);
                s.push_str(sym);
            }
            lines.push(s.trim_end().to_string());
        }
        if let (Some(name), Some(dir)) = (snap, std::env::var_os("KPT_SNAP_DIR")) {
            let _ = std::fs::write(std::path::Path::new(&dir).join(format!("{name}.txt")), lines.join("\n") + "\n");
        }
        let c = t.get_cursor_position().unwrap();
        (lines, (c.x, c.y))
    }

    #[test]
    fn footer_is_contextual_and_keeps_help_reachable() {
        let mut fx = fixture();
        let (wide, _) = render(&mut fx.app, 120, 24, Some("01-browse-120x24"));
        let foot = wide.last().unwrap();
        for k in ["view", "copy pw", "save", "lock", "help", "quit"] {
            assert!(foot.contains(k), "footer at 120 cols lacks '{k}': {foot}");
        }
        let (narrow, _) = render(&mut fx.app, 60, 20, Some("02-browse-60x20"));
        let foot = narrow.last().unwrap();
        assert!(foot.contains("?:more") || foot.contains("help"), "narrow footer loses help: {foot}");
        assert!(foot.contains("s save") && foot.contains("L lock"), "narrow footer loses save/lock: {foot}");
        press(&mut fx.app, KeyCode::Enter);
        let (view, _) = render(&mut fx.app, 100, 24, Some("03-view"));
        let foot = view.last().unwrap();
        assert!(foot.contains("reveal") && !foot.contains("add entry"), "footer not contextual: {foot}");
    }

    #[test]
    fn read_only_blocks_every_mutation_and_hides_keys() {
        let mut fx = fixture();
        fx.app.file.as_mut().unwrap().read_only = true;
        for c in ['d', 'a', 'e', 's'] {
            press(&mut fx.app, KeyCode::Char(c));
            assert!(matches!(fx.app.modal, Modal::None), "'{c}' opened a modal on a read-only db");
            assert!(fx.app.status.contains("Read-only"), "'{c}': {}", fx.app.status);
        }
        assert!(!fx.app.file.as_ref().unwrap().dirty);
        let (scr, _) = render(&mut fx.app, 120, 24, None);
        let foot = scr.last().unwrap();
        assert!(!foot.contains("delete") && !foot.contains("save"), "mutating keys shown when RO: {foot}");
    }

    #[test]
    fn lock_parks_open_edit_and_resume_restores_it() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('e'));
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, .. }));
        typ(&mut fx.app, "XYZ"); // into Title (field 0)
        fx.app.lock_now();
        assert!(fx.app.file.is_none() && fx.app.parked.is_some() && fx.app.parked_modal.is_some());
        let (scr, _) = render(&mut fx.app, 100, 30, Some("04-locked-with-edit"));
        assert!(scr.iter().any(|l| l.contains("open edit")), "unlock screen does not mention the parked edit");
        fx.app.unlock.pw.set("pw");
        fx.app.try_unlock(&mut Config::default());
        match &fx.app.modal {
            Modal::Entry { fields, insert: true, .. } => assert_eq!(fields[0].value.s, "GitHubXYZ"),
            _ => panic!("edit form not restored after unlock"),
        }
    }

    #[test]
    fn help_is_generated_scrollable_filterable_and_closes_only_on_esc() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('?'));
        let (scr, _) = render(&mut fx.app, 100, 30, Some("05-help"));
        assert!(scr.iter().any(|l| l.contains("Entries pane (here)")));
        typ(&mut fx.app, "hist");
        assert!(matches!(fx.app.modal, Modal::Help { .. }), "typing closed help");
        let (scr, _) = render(&mut fx.app, 100, 30, Some("06-help-filter-hist"));
        assert!(scr.iter().any(|l| l.contains("restore version")));
        assert!(!scr.iter().any(|l| l.contains("copy pw")), "filter not applied");
        press(&mut fx.app, KeyCode::Esc); // clears filter
        assert!(matches!(fx.app.modal, Modal::Help { .. }));
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::None));
    }

    #[test]
    fn edit_help_matches_behaviour_enter_is_next_field() {
        // the old help said "⏎ done"; Enter actually moves to the next field
        let help: Vec<String> = help_lines(Ctx::Edit, "", Theme { mono: true })
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect();
        assert!(help.iter().any(|l| l.contains("Tab/Enter/↑↓") && l.contains("field")));
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('e'));
        press(&mut fx.app, KeyCode::Enter);
        match &fx.app.modal {
            Modal::Entry { sel, insert: true, .. } => assert_eq!(*sel, 1),
            _ => panic!("Enter committed the edit"),
        }
    }

    #[test]
    fn history_navigation_is_clamped_and_restore_keeps_current() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Char('H'));
        let ep = fx.app.current_entry().unwrap().path.clone();
        let n = fx.app.history_len(&ep);
        assert_eq!(n, 2);
        for _ in 0..10 {
            press(&mut fx.app, KeyCode::Down);
        }
        assert!(matches!(fx.app.modal, Modal::History { sel, .. } if sel == n - 1), "selection not clamped");
        let (scr, _) = render(&mut fx.app, 100, 24, Some("07-history"));
        assert!(scr.iter().any(|l| l.contains("differs: Password")));
        press(&mut fx.app, KeyCode::Up); // newest-first: Up goes towards newer
        assert!(matches!(fx.app.modal, Modal::History { sel, .. } if sel == n - 2));
        press(&mut fx.app, KeyCode::Down); // oldest (pw1)
        press(&mut fx.app, KeyCode::Char('R'));
        assert!(matches!(fx.app.modal, Modal::Confirm { .. }));
        press(&mut fx.app, KeyCode::Char('y'));
        let e = fx.app.current_entry().unwrap().path.clone();
        let ent = fx.app.db().entry(&e).unwrap();
        assert_eq!(db::field(ent, "Password").unwrap().as_str(), "pw1");
        assert_eq!(ent.child("History").unwrap().elems().count(), 3, "current version not kept in history");
        assert!(fx.app.file.as_ref().unwrap().dirty);
    }

    #[test]
    fn delete_confirm_states_bin_vs_permanent() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('d'));
        match &fx.app.modal {
            Modal::Confirm { msg, danger, .. } => assert!(msg.contains("Recycle Bin?") && !danger, "{msg}"),
            _ => panic!("no confirm"),
        }
        press(&mut fx.app, KeyCode::Char('y'));
        fx.app.gsel = fx.app.groups.iter().position(|g| g.is_recycle_bin).unwrap();
        fx.app.refresh();
        fx.app.esel.select(Some(0));
        press(&mut fx.app, KeyCode::Char('d'));
        match &fx.app.modal {
            Modal::Confirm { msg, danger, .. } => assert!(msg.contains("PERMANENTLY") && *danger, "{msg}"),
            _ => panic!("no confirm"),
        }
        let (_s, _) = render(&mut fx.app, 100, 24, Some("08-confirm-permanent"));
        press(&mut fx.app, KeyCode::Char('n'));
        assert_eq!(fx.app.status, "Cancelled");
    }

    #[test]
    fn ctrl_c_quits_clean_db_without_confirm_but_asks_when_dirty() {
        let mut fx = fixture();
        press_mod(&mut fx.app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(fx.app.quit);
        let mut fx = fixture();
        fx.app.mark_dirty();
        press_mod(&mut fx.app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(!fx.app.quit && matches!(fx.app.modal, Modal::Confirm { .. }));
    }

    #[test]
    fn pristine_entry_esc_semantics_and_noop_commit_is_not_dirty() {
        let mut fx = fixture();
        // In Vim mode: [INSERT] -> Esc -> [NORMAL]; pristine [NORMAL] -> Esc -> Browse.
        press(&mut fx.app, KeyCode::Char('e'));
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, .. }));
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }), "Esc in INSERT must return to NORMAL");
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::None), "pristine NORMAL should close on one Esc");
        press(&mut fx.app, KeyCode::Char('e'));
        press_mod(&mut fx.app, KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert_eq!(fx.app.status, "No changes");
        assert!(!fx.app.file.as_ref().unwrap().dirty, "no-op edit marked the db dirty");
        // A changed draft: 1st Esc returns to [NORMAL], 2nd Esc arms discard, 3rd Esc discards.
        press(&mut fx.app, KeyCode::Char('e'));
        typ(&mut fx.app, "x");
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }) && !fx.app.esc_armed);
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }) && fx.app.esc_armed);
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::None));
    }

    #[test]
    fn f_key_alternates_work_in_edit_for_zellij_users() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('e'));
        typ(&mut fx.app, "!");
        press(&mut fx.app, KeyCode::F(10));
        assert!(matches!(fx.app.modal, Modal::None));
        assert!(fx.app.file.as_ref().unwrap().dirty);
        assert!(fx.app.entries.iter().any(|e| e.title == "GitHub!"));
    }

    #[test]
    fn cursor_is_drawn_in_inputs() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('/'));
        typ(&mut fx.app, "gi");
        let (scr, (x, y)) = render(&mut fx.app, 100, 24, Some("09-search"));
        let row = &scr[y as usize];
        assert!(row.contains("/gi"), "cursor row is not the search line: {row}");
        let col = row.find("/gi").map(|b| row[..b].width()).unwrap();
        assert_eq!(x as usize, col + 3, "cursor not after the typed text");
        // edit field: cursor follows Left
        press(&mut fx.app, KeyCode::Esc);
        press(&mut fx.app, KeyCode::Char('e'));
        let (_, (x1, _)) = render(&mut fx.app, 100, 24, Some("10-edit"));
        press(&mut fx.app, KeyCode::Left);
        let (_, (x2, _)) = render(&mut fx.app, 100, 24, None);
        // the selected entry here is 示例银行: one Left = one double-width char
        assert_eq!(x2 + 2, x1, "cursor must move by display width");
    }

    #[test]
    fn cjk_titles_keep_columns_aligned() {
        let mut fx = fixture();
        let (scr, _) = render(&mut fx.app, 100, 24, None);
        let col = |needle: &str| {
            let l = scr.iter().find(|l| l.contains(needle)).unwrap();
            l[..l.find(needle).unwrap()].width()
        };
        assert_eq!(col("alice"), col("octo"), "username column misaligned by a CJK title");
    }

    #[test]
    fn unlock_screen_shows_cursor_and_hints() {
        let mut fx = fixture();
        fx.app.lock_now();
        let (_, (x0, y0)) = render(&mut fx.app, 100, 30, None);
        typ(&mut fx.app, "ab");
        let (scr, (x, y)) = render(&mut fx.app, 100, 30, Some("11-unlock"));
        let row = &scr[y as usize];
        assert_eq!(y, y0);
        assert!(row.contains("Password: ••••••••"), "{row}");
        assert_eq!(x as usize, x0 as usize + 8);
        assert_eq!(x as usize, row.find("••••••••").map(|b| row[..b].width()).unwrap() + 8);
        assert!(scr.iter().any(|l| l.contains("Enter unlock")));
        // Longer passphrases (e.g. 10-word ~65-char passphrase) must render the exact
        // same frame and cursor position so character count is never leaked.
        typ(&mut fx.app, "correct horse battery staple solar anchor velvet timber");
        let (scr_long, (x_long, y_long)) = render(&mut fx.app, 100, 30, None);
        assert_eq!((scr_long, x_long, y_long), (scr, x, y), "unlock screen leaked passphrase length");
    }

    #[test]
    fn copy_status_has_level_and_clipboard_countdown_renders() {
        let mut fx = fixture();
        fx.app.clip_what = "Password".into();
        fx.app.clip_tick(Some(7));
        let (scr, _) = render(&mut fx.app, 100, 24, Some("12-clip-countdown"));
        assert!(scr[scr.len() - 2].contains("⎘ Password 7s"));
        fx.app.clip_tick(None);
        assert_eq!(fx.app.status, "Clipboard cleared");
    }

    #[test]
    fn narrow_and_tiny_terminals_never_panic() {
        let mut fx = fixture();
        #[allow(clippy::type_complexity)]
        let scenes: Vec<Box<dyn Fn(&mut App)>> = vec![
            Box::new(|_a| {}),
            Box::new(|a| press(a, KeyCode::Enter)),
            Box::new(|a| press(a, KeyCode::Char('e'))),
            Box::new(|a| press(a, KeyCode::Char('?'))),
            Box::new(|a| {
                press(a, KeyCode::Enter);
                press(a, KeyCode::Char('H'));
            }),
            Box::new(|a| press(a, KeyCode::Char('p'))),
            Box::new(|a| press(a, KeyCode::Char('S'))),
            Box::new(|a| press(a, KeyCode::Char('d'))),
            Box::new(|a| press(a, KeyCode::Char('/'))),
            Box::new(|a| a.lock_now()),
        ];
        for sc in &scenes {
            let mut f2 = fixture();
            sc(&mut f2.app);
            for (w, h) in [(1, 1), (10, 3), (39, 9), (40, 10), (55, 12), (69, 20), (70, 20), (200, 60)] {
                render(&mut f2.app, w, h, None);
            }
        }
        let (scr, _) = render(&mut fx.app, 30, 8, None);
        assert!(scr[0].contains("too small"));
        let (n, _) = render(&mut fx.app, 60, 20, Some("13-narrow-60"));
        assert!(!n.iter().any(|l| l.contains("Groups")), "narrow layout still shows both panes");
    }

    #[test]
    fn no_color_theme_uses_no_colours() {
        let mut fx = fixture();
        let mut t = Terminal::new(TestBackend::new(100, 24)).unwrap();
        t.draw(|f| draw(f, &mut fx.app)).unwrap();
        let buf = t.backend().buffer();
        for c in buf.content() {
            assert!(matches!(c.fg, Color::Reset) && matches!(c.bg, Color::Reset), "colour used in mono theme: {:?}", c);
        }
    }

    #[test]
    fn ctrl_j_inserts_newline_in_multiline_only() {
        let mut i = Input::new("ab");
        i.cur = 1;
        let cj = KeyEvent::new(KeyCode::Char('j'), KeyModifiers::CONTROL);
        assert!(!i.key(&cj, false), "Ctrl-J should not insert newline in single-line input");
        assert_eq!(i.s, "ab");
        assert!(i.key(&cj, true), "Ctrl-J should insert newline in multiline input");
        assert_eq!(i.s, "a\nb");
        assert_eq!(i.cur, 2);
        // Also drive through the real Edit modal: Title (single-line) ignores Ctrl-J,
        // Notes (multiline) inserts a newline.
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('e'));
        let title_before = match &fx.app.modal {
            Modal::Entry { fields, insert: true, .. } => fields[0].value.s.clone(),
            _ => panic!("expected Entry [INSERT] modal"),
        };
        press_mod(&mut fx.app, KeyCode::Char('j'), KeyModifiers::CONTROL);
        // Move to Notes (field 4: Title, UserName, Password, URL, Notes)
        for _ in 0..4 {
            press(&mut fx.app, KeyCode::Tab);
        }
        press_mod(&mut fx.app, KeyCode::Char('j'), KeyModifiers::CONTROL);
        match &fx.app.modal {
            Modal::Entry { fields, insert: true, .. } => {
                assert_eq!(fields[0].value.s, title_before, "Ctrl-J modified single-line Title");
                assert!(fields[4].value.s.contains('\n'), "Ctrl-J did not insert newline in Notes");
            }
            _ => panic!("expected Entry [INSERT] modal"),
        }
    }

    #[test]
    fn ctrl_r_rescans_on_unlock_without_typing_into_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("u.kdbx");
        crate::store::create_new(&path, "U", pwkey(), fast()).unwrap();
        let args = KeyArgs { no_remember: true, ..Default::default() };
        let cfg = Config::default();
        let fake_slot = KeySlot {
            serial: 12345678,
            slot: 2,
            name: "Fake".into(),
            transport: yubikey::Transport::Mock,
            touch: Some(true),
            path: String::new(),
        };
        let mut app = App::new(&path, &args, &cfg, Unlock::new("", vec![fake_slot], vec![], 1));
        // Plain 'r' types into password field; Ctrl-R triggers rescan instead.
        unlock_key(&mut app, KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));
        assert_eq!(app.unlock.pw.s, "r");
        unlock_key(&mut app, KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL));
        assert_eq!(app.unlock.pw.s, "r", "Ctrl-R must not insert 'r' into password");
        // Fake mock slot is gone after real rescan (enumerate() replaced slots).
        assert!(!app.unlock.slots.iter().any(|s| s.serial == 12345678), "Ctrl-R did not rescan");
    }

    #[test]
    fn unwritable_kdbx4_unlock_warning_does_not_claim_kdbx31() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ro.kdbx");
        crate::store::create_new(&path, "RO", pwkey(), fast()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let args = KeyArgs { no_remember: true, ..Default::default() };
        let mut cfg = Config::default();
        let mut app = App::new(&path, &args, &cfg, Unlock::new("", vec![], vec![], 0));
        app.unlock.pw.set("pw");
        app.try_unlock(&mut cfg);
        assert!(app.file.as_ref().unwrap().read_only);
        assert!(app.status.contains("READ-ONLY"), "status={}", app.status);
        assert!(!app.status.contains("KDBX 3.1"), "wrong KDBX 3.1 banner: {}", app.status);
        // Pressing mutating keys must also warn read-only WITHOUT blaming KDBX 3.1.
        for c in ['e', 'a', 'd', 's'] {
            press(&mut app, KeyCode::Char(c));
            assert!(app.status.contains("Read-only"), "key {c}: status={}", app.status);
            assert!(!app.status.contains("KDBX 3.1"), "key {c}: wrong KDBX 3.1 banner: {}", app.status);
        }
    }

    #[test]
    fn tui_lists_attachment_read_only_and_d_removes_it() {
        let mut fx = fixture();
        let ep = fx.app.current_entry().unwrap().path.clone();
        fx.app.file.as_mut().unwrap().db.add_attachment(&ep, "note.txt", b"hello", false).unwrap();
        fx.app.refresh();
        let (scr, _) = render(&mut fx.app, 100, 24, None);
        assert!(scr.iter().any(|l| l.contains("[att]")), "scr={scr:?}");

        // Entry [NORMAL]: the attachment row shows name + size; Enter/y only explain.
        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Char('G'));
        let (scr, _) = render(&mut fx.app, 100, 30, None);
        assert!(scr.iter().any(|l| l.contains("Attachment [1]: note.txt (5 bytes)")), "scr={scr:?}");
        press(&mut fx.app, KeyCode::Enter);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }));
        assert_eq!(fx.app.status, ATTACHMENT_HINT);
        press(&mut fx.app, KeyCode::Char('y'));
        assert_eq!(fx.app.status, ATTACHMENT_HINT);

        // d -> confirm y removes the attachment and returns to the entry.
        press(&mut fx.app, KeyCode::Char('d'));
        assert!(matches!(fx.app.modal, Modal::Confirm { .. }));
        press(&mut fx.app, KeyCode::Char('y'));
        assert!(fx.app.status.contains("Removed attachment"), "status={}", fx.app.status);
        assert!(matches!(fx.app.modal, Modal::Entry { .. }));
        let ent = fx.app.db().entry(&ep).unwrap();
        assert!(fx.app.db().attachments(ent).is_empty());
    }

    #[test]
    fn vim_keymap_guards_and_new_entry_totp_protection() {
        let mut fx = fixture();
        // 1. Ctrl-D in Groups pane must NOT trigger Delete Entry (was bypassing !ctrl guard).
        press(&mut fx.app, KeyCode::Char('h'));
        press_mod(&mut fx.app, KeyCode::Char('d'), KeyModifiers::CONTROL);
        assert!(matches!(fx.app.modal, Modal::None), "Ctrl-D in Groups pane opened modal");

        // 2. Ctrl-D while typing Search must NOT fall through to Delete Entry.
        press(&mut fx.app, KeyCode::Char('/'));
        press_mod(&mut fx.app, KeyCode::Char('d'), KeyModifiers::CONTROL);
        assert!(matches!(fx.app.modal, Modal::None), "Ctrl-D in Search fell through to Delete");
        press(&mut fx.app, KeyCode::Esc);

        // 3. Entry [NORMAL]: plain `i` switches to [INSERT] mode; Ctrl-V does NOT toggle reveal.
        press(&mut fx.app, KeyCode::Char('l'));
        press(&mut fx.app, KeyCode::Enter);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, reveal: false, .. }));
        #[cfg(not(target_os = "macos"))]
        press_mod(&mut fx.app, KeyCode::Char('v'), KeyModifiers::CONTROL);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, reveal: false, .. }), "Ctrl-V toggled reveal");
        press(&mut fx.app, KeyCode::Char('i'));
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, .. }), "Vim `i` in NORMAL did not enter INSERT");
        press(&mut fx.app, KeyCode::Esc); // back to [NORMAL]
        press(&mut fx.app, KeyCode::Esc); // close pristine Entry to Browse

        // 4. New entry via Vim `o` with Ctrl-O TOTP keeps `otp` Protected="True" (P0 fix).
        press(&mut fx.app, KeyCode::Char('o'));
        assert!(matches!(fx.app.modal, Modal::Entry { path: None, insert: true, .. }));
        if let Modal::Entry { fields, .. } = &mut fx.app.modal {
            fields[0].value.set("TotpNew");
        }
        press_mod(&mut fx.app, KeyCode::Char('o'), KeyModifiers::CONTROL);
        if let Modal::Entry { fields, sel, .. } = &mut fx.app.modal {
            fields[*sel].value.set("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP");
        }
        // Locking seals the protected field out of plaintext Input.s and restores it on unlock.
        fx.app.lock_now();
        if let Some(Modal::Entry { fields, .. }) = &fx.app.parked_modal {
            let otp_f = fields.iter().find(|f| f.name.s == "otp").unwrap();
            assert!(otp_f.value.s.is_empty() && otp_f.sealed.is_some(), "otp not sealed across lock");
        } else {
            panic!("expected parked Entry modal");
        }
        let mut cfg = Config::default();
        fx.app.unlock.pw.set("pw");
        fx.app.try_unlock(&mut cfg);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, .. }));
        press_mod(&mut fx.app, KeyCode::Char('s'), KeyModifiers::CONTROL);
        let p = fx.app.db().resolve_entry("TotpNew").unwrap();
        let ent = fx.app.db().entry(&p).unwrap();
        assert!(db::field_is_protected(ent, "otp"), "new entry otp was saved UNPROTECTED!");

        // 5. Vim Ex command `:w` schedules save cleanly.
        press(&mut fx.app, KeyCode::Char(':'));
        assert!(matches!(fx.app.modal, Modal::Prompt { action: Action::ExCommand, .. }));
        if let Modal::Prompt { input, .. } = &mut fx.app.modal {
            input.set("w");
        }
        press(&mut fx.app, KeyCode::Enter);
        assert!(fx.app.save_pending, "Ex :w did not trigger save");
    }
    #[test]
    fn ctrl_o_on_legacy_totp_entry_edits_the_seed_not_a_shadowed_otp() {
        let mut fx = fixture();
        let p = fx.app.db().resolve_entry("Banking/GitHub").unwrap();
        fx.app
            .file
            .as_mut()
            .unwrap()
            .db
            .edit_entry(&p, |e, _| {
                db::set_field(e, "TOTP Seed", "MFRGGZDFMZTWQ2LK", true);
                db::set_field(e, "TOTP Settings", "30;6", false);
            })
            .unwrap();
        fx.app.refresh();
        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Char('i'));
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, .. }));
        press_mod(&mut fx.app, KeyCode::Char('o'), KeyModifiers::CONTROL);
        if let Modal::Entry { fields, sel, .. } = &fx.app.modal {
            assert_eq!(fields[*sel].name.s, "TOTP Seed", "Ctrl-O must edit the source kpt/KeePassXC use");
            assert!(!fields.iter().any(|f| f.name.s == "otp"), "an added otp would be shadowed by Settings+Seed");
        } else {
            panic!("expected Entry [INSERT] modal");
        }
    }

    #[test]
    fn conflict_error_keeps_the_side_file_name_visible_at_80_cols() {
        let mut fx = fixture();
        fx.app.mark_dirty();
        let side = "/home/u/Vaults/Personal.kdbx.kpt-conflict-1796760000-a1b2c3.kdbx";
        fx.app.finish_save(Err(Error::ConflictKept(side.into())));
        assert!(fx.app.disk_changed);
        let (lines, _) = render(&mut fx.app, 80, 24, None);
        let status = &lines[lines.len() - 2];
        assert!(status.contains("Personal.kdbx.kpt-conflict-1796760000-a1b2c3.kdbx"), "{status}");
    }
    #[test]
    fn kdbx3_read_only_hint_fits_80_cols_next_to_the_badge() {
        let mut fx = fixture();
        let f = fx.app.file.as_mut().unwrap();
        (f.read_only, f.db.legacy_kdbx3) = (true, true);
        assert!(!fx.app.writable());
        let (lines, _) = render(&mut fx.app, 80, 24, None);
        let status = &lines[lines.len() - 2];
        assert!(status.contains("Security > KDBX 4") && status.contains("[read-only]"), "{status}");
    }

    #[test]
    fn copy_error_is_not_overwritten_by_clipboard_cleared() {
        let mut fx = fixture();
        fx.app.clip_left = Some(("Password".into(), 5)); // an earlier copy was counting down
        fx.app.clip_what = "Password".into();
        press(&mut fx.app, KeyCode::Char('u'));
        if fx.app.status_level != Level::Err {
            return; // a working clipboard here (e.g. a desktop session): nothing to check
        }
        assert!(fx.app.clip_left.is_none(), "stale countdown survives a failed copy");
        fx.app.clip_tick(None);
        assert!(fx.app.status.starts_with("clipboard:"), "error masked: {}", fx.app.status);
    }

    #[test]
    fn wq_schedules_the_save_with_its_prompt_and_quits_only_after_success() {
        let mut fx = fixture();
        fx.app.mark_dirty();
        let ex = |app: &mut App, cmd: &str| {
            press(app, KeyCode::Char(':'));
            if let Modal::Prompt { input, .. } = &mut app.modal {
                input.set(cmd);
            }
            press(app, KeyCode::Enter);
        };
        ex(&mut fx.app, "wq");
        assert!(fx.app.save_pending && !fx.app.quit, ":wq must not block inside the key handler");
        assert!(fx.app.status.starts_with("Saving"), "{}", fx.app.status);
        fx.app.save_pending = false;
        fx.app.finish_save(Err(Error::Other("disk full".into())));
        assert!(!fx.app.quit && !fx.app.quit_after_save, "failed save must not quit (nor arm a later s)");
        ex(&mut fx.app, "x");
        fx.app.save_pending = false;
        fx.app.do_save();
        assert!(fx.app.quit, "successful :x save quits");
    }

    #[test]
    fn view_lists_standard_fields_in_edit_order_then_custom_in_file_order() {
        let mut fx = fixture();
        let p = fx.app.db().resolve_entry("Banking/GitHub").unwrap();
        fx.app
            .file
            .as_mut()
            .unwrap()
            .db
            .edit_entry(&p, |e, _| {
                // KeePassXC order: alphabetical (Notes, Password, Title, URL, UserName), customs interleaved
                let keep: Vec<_> = db::field_names(e);
                let vals: Vec<(String, String)> = keep.iter().map(|k| (k.clone(), db::plain_field(e, k))).collect();
                e.children.retain(|c| !matches!(c, crate::xml::Node::Elem(x) if x.name == "String"));
                let mut all = vals;
                all.push(("Notes".into(), "n".into()));
                all.push(("API key".into(), "k".into()));
                all.sort();
                for (k, v) in all {
                    db::set_field(e, &k, &v, k == "Password");
                }
            })
            .unwrap();
        let ent = fx.app.db().entry(&p).unwrap().clone();
        let fields = entry_fields(&ent, fx.app.db());
        let order: Vec<&str> = fields.iter().map(|f| f.name.s.as_str()).collect();
        assert_eq!(order, ["Title", "UserName", "Password", "URL", "Notes", "API key"]);
        // Also verify the real rendered Entry [NORMAL] modal displays them in that order.
        fx.app.refresh();
        press(&mut fx.app, KeyCode::Enter);
        let (scr, _) = render(&mut fx.app, 100, 24, None);
        let pos = |label: &str| scr.iter().position(|l| l.contains(label)).unwrap();
        let idxs: Vec<usize> =
            ["Title:", "UserName:", "Password:", "URL:", "Notes:", "API key:"].into_iter().map(pos).collect();
        assert!(idxs.windows(2).all(|w| w[0] < w[1]), "rendered order wrong: {idxs:?}\n{scr:#?}");
    }

    #[test]
    fn footers_at_80_cols_keep_search_and_the_way_out() {
        let mut fx = fixture();
        let foot = |app: &mut App| render(app, 80, 24, None).0.last().unwrap().clone();
        assert!(foot(&mut fx.app).contains("/ search"), "Entries");
        press(&mut fx.app, KeyCode::Enter);
        assert!(foot(&mut fx.app).contains("Esc/q close"), "Entry [NORMAL]");
        press(&mut fx.app, KeyCode::Char('i'));
        assert!(foot(&mut fx.app).contains("Esc normal"), "Entry [INSERT]");
        press_mod(&mut fx.app, KeyCode::Char('g'), KeyModifiers::CONTROL);
        assert!(foot(&mut fx.app).contains("Esc/q close"), "Generator");
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('/'));
        assert!(foot(&mut fx.app).contains("Esc close search"), "Search");
    }
    #[test]
    fn help_opens_on_the_current_screen_and_typing_searches_all() {
        let line = |l: &Line| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>();
        let here: Vec<String> = help_lines(Ctx::Entries, "", Theme { mono: true }).iter().map(line).collect();
        assert!(here.iter().any(|l| l.contains("copy pw")) && !here.iter().any(|l| l == "Generator"), "{here:?}");
        let all: Vec<String> = help_lines(Ctx::Entries, "close", Theme { mono: true }).iter().map(line).collect();
        assert!(all.iter().any(|l| l == "Generator"), "{all:?}");
        assert!(all.iter().any(|l| l == "File settings & save"), "{all:?}");
    }

    #[test]
    fn browse_movement_and_confirm_prompts_are_pinned() {
        let mut fx = fixture();
        let a = &mut fx.app;
        let ctrl = KeyModifiers::CONTROL;
        a.esel.select(Some(0));
        let mut trace = vec![];
        for (c, m) in [
            (KeyCode::Char('j'), KeyModifiers::NONE),
            (KeyCode::Char('j'), KeyModifiers::NONE),
            (KeyCode::Char('k'), KeyModifiers::NONE),
            (KeyCode::Up, KeyModifiers::NONE),
            (KeyCode::Char('d'), ctrl),
            (KeyCode::Char('u'), ctrl),
            (KeyCode::PageDown, KeyModifiers::NONE),
            (KeyCode::PageUp, KeyModifiers::NONE),
        ] {
            press_mod(a, c, m);
            trace.push(a.esel.selected());
        }
        assert_eq!(trace, [1, 1, 0, 0, 1, 0, 1, 0].map(Some));
        a.pane = Pane::Groups;
        let last = a.groups.len() - 1;
        a.gsel = 0;
        a.refresh();
        let mut g = vec![];
        for (c, m) in [
            (KeyCode::Down, KeyModifiers::NONE),
            (KeyCode::Char('d'), ctrl),
            (KeyCode::Char('k'), KeyModifiers::NONE),
            (KeyCode::PageUp, KeyModifiers::NONE),
        ] {
            press_mod(a, c, m);
            g.push((a.gsel, a.esel.selected()));
        }
        assert_eq!(last, 1); // root (no entries) + Banking
        assert_eq!(g, [(1, Some(0)), (1, Some(0)), (0, None), (0, None)]);
        a.pane = Pane::Entries;
        a.esel.select(None);
        a.filtered.clear();
        press(a, KeyCode::Char('j'));
        assert_eq!(a.esel.selected(), None, "j on an empty list selects nothing");
        press(a, KeyCode::Char('k'));
        assert_eq!(a.esel.selected(), Some(0));
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('d'));
        match &fx.app.modal {
            Modal::Confirm { msg, action: Action::DeleteEntry(_), danger, .. } => {
                assert!(msg.contains("GitHub") && !danger, "{msg} {danger}")
            }
            _ => panic!("d did not open the delete confirm"),
        }
    }

    #[test]
    fn top_bar_and_unlock_display_file_settings_badge() {
        let mut fx = fixture();
        let (scr, _) = render(&mut fx.app, 120, 24, None);
        assert!(
            scr[0].contains("ChaCha20") && scr[0].contains("Argon2id 1MiB×1×1"),
            "top bar missing file settings:\n{}",
            scr[0]
        );
        assert!(scr[0].contains("⚠"), "legacy <256 MiB Argon2 should show warning indicator:\n{}", scr[0]);
        // Unlock screen shows pre-auth probed file settings line.
        fx.app.lock_now();
        let (unlock_scr, _) = render(&mut fx.app, 100, 30, None);
        assert!(
            unlock_scr.iter().any(|l| l.contains("File: KDBX 4.0") && l.contains("ChaCha20")),
            "unlock screen missing probed file settings:\n{}",
            unlock_scr.join("\n")
        );
    }

    #[test]
    fn file_settings_modal_changes_cipher_kdf_at_save_and_updates_disk() {
        let mut fx = fixture();
        // Fixture starts on ChaCha20 + Argon2id (1 MiB × 1 × 1). Press `S` to inspect/change.
        press(&mut fx.app, KeyCode::Char('S'));
        assert!(matches!(fx.app.modal, Modal::FileSettings { .. }));
        let (scr0, _) = render(&mut fx.app, 100, 28, None);
        let text0 = scr0.join("\n");
        assert!(text0.contains("Outer cipher") && text0.contains("ChaCha20") && text0.contains("Argon2id"), "{text0}");

        // Step Outer cipher -> AES-256-CBC, KDF alg -> Argon2d, Memory 1 -> 16 MiB, Parallelism 1 -> 2.
        press(&mut fx.app, KeyCode::Right); // row 0: ChaCha20 -> AES-256-CBC
        press(&mut fx.app, KeyCode::Down); // row 1: KDF preset
        press(&mut fx.app, KeyCode::Down); // row 2: KDF algorithm
        press(&mut fx.app, KeyCode::Right); // Argon2id -> Argon2d
        press(&mut fx.app, KeyCode::Down); // row 3: Memory
        press(&mut fx.app, KeyCode::Right); // 1 MiB -> 16 MiB
        press(&mut fx.app, KeyCode::Down); // row 4: Iterations
        press(&mut fx.app, KeyCode::Down); // row 5: Parallelism
        press(&mut fx.app, KeyCode::Right); // 1 -> 2 threads
        let (scr1, _) = render(&mut fx.app, 100, 28, None);
        let text1 = scr1.join("\n");
        assert!(
            text1.contains("was: ChaCha20") && text1.contains("was: Argon2id") && text1.contains("was: 1 MiB"),
            "missing diff badges:\n{text1}"
        );

        // Press `a` (Apply for next save): marks dirty & staged `*` badge without writing disk yet.
        press(&mut fx.app, KeyCode::Char('a'));
        assert!(matches!(fx.app.modal, Modal::None));
        assert!(fx.app.file.as_ref().unwrap().dirty && fx.app.settings_staged);
        let (scr_staged, _) = render(&mut fx.app, 120, 24, None);
        assert!(scr_staged[0].contains("*KDBX4.0 · AES-256 · Argon2d 16MiB×1×2"), "{}", scr_staged[0]);

        // Re-open via Ex `:settings`, flip cipher back to ChaCha20, Argon2d -> Argon2id, compression off, s to Save now.
        press(&mut fx.app, KeyCode::Char(':'));
        if let Modal::Prompt { input, .. } = &mut fx.app.modal {
            input.set("settings");
        }
        press(&mut fx.app, KeyCode::Enter);
        assert!(matches!(fx.app.modal, Modal::FileSettings { .. }));
        press(&mut fx.app, KeyCode::Left); // row 0: AES-256-CBC -> ChaCha20
        press(&mut fx.app, KeyCode::Down); // row 1: preset
        press(&mut fx.app, KeyCode::Down); // row 2: Argon2d -> Argon2id
        press(&mut fx.app, KeyCode::Right);
        for _ in 0..4 {
            press(&mut fx.app, KeyCode::Down); // row 6: Compression
        }
        press(&mut fx.app, KeyCode::Right); // gzip -> none
        press(&mut fx.app, KeyCode::Char('s')); // save now
        assert!(fx.app.save_pending, "s in FileSettings did not schedule save");
        fx.app.save_pending = false;
        fx.app.do_save();
        assert!(!fx.app.file.as_ref().unwrap().dirty && !fx.app.settings_staged, "{}", fx.app.status);
        assert!(
            fx.app.status.contains("ChaCha20") && fx.app.status.contains("Argon2id 16MiB×1×2"),
            "{}",
            fx.app.status
        );

        // Verify disk bytes reflect the exact upgraded cipher, Argon2id KDF, and uncompressed flag.
        let disk = std::fs::read(&fx.app.path).unwrap();
        let (maj, min, cipher, kdf) = crate::format::probe(&disk).unwrap();
        assert_eq!((maj, min, cipher), (4, 0, crate::crypto::OuterCipher::ChaCha20));
        assert_eq!(
            kdf,
            crate::kdf::Kdf::Argon2 { id: true, memory: 16 << 20, iterations: 1, parallelism: 2, version: 0x13 }
        );
        let reopened = OpenFile::open(&fx.app.path, pwkey(), &KdfLimits::default()).unwrap();
        assert!(!reopened.db.header.compressed);
        assert!(reopened.db.entries(None, true).iter().any(|e| e.title == "GitHub"));
    }

    #[test]
    fn dirty_quit_shift_s_opens_save_settings_and_quits_after_save() {
        let mut fx = fixture();
        fx.app.mark_dirty();
        press(&mut fx.app, KeyCode::Char('q'));
        match &fx.app.modal {
            Modal::Confirm { msg, action: Action::Quit, .. } => {
                assert!(msg.contains("ChaCha20") && msg.contains("S change save settings"), "{msg}");
            }
            _ => panic!("expected dirty Quit confirm"),
        }
        press(&mut fx.app, KeyCode::Char('S'));
        assert!(matches!(fx.app.modal, Modal::FileSettings { quit_after_save: true, .. }));
        press(&mut fx.app, KeyCode::Right); // ChaCha20 -> AES-256-CBC
        press(&mut fx.app, KeyCode::Enter); // hint only: Enter never writes
        assert!(!fx.app.save_pending && !fx.app.quit && matches!(fx.app.modal, Modal::FileSettings { .. }));
        assert_eq!(fx.app.status, "Press s to save & quit, Esc to cancel");
        press(&mut fx.app, KeyCode::Char('s'));
        assert!(fx.app.save_pending && fx.app.quit_after_save && !fx.app.quit);
        fx.app.save_pending = false;
        fx.app.do_save();
        assert!(fx.app.quit, "did not quit after FileSettings save");
        let (_, _, cipher, _) = crate::format::probe(&std::fs::read(&fx.app.path).unwrap()).unwrap();
        assert_eq!(cipher, crate::crypto::OuterCipher::Aes256Cbc);
    }

    #[test]
    fn file_settings_modal_is_read_only_on_ro_vault() {
        let mut fx = fixture();
        fx.app.file.as_mut().unwrap().read_only = true;
        press(&mut fx.app, KeyCode::Char('S'));
        let (scr, _) = render(&mut fx.app, 100, 28, None);
        assert!(scr.iter().any(|l| l.contains("[read-only]")), "{}", scr.join("\n"));
        press(&mut fx.app, KeyCode::Right);
        press(&mut fx.app, KeyCode::Enter);
        assert!(!fx.app.save_pending, "read-only FileSettings must not schedule save");
        if let Modal::FileSettings { orig, draft, .. } = &fx.app.modal {
            assert_eq!(orig, draft, "read-only FileSettings mutated draft");
        } else {
            panic!("modal closed unexpectedly on read-only Enter");
        }
        press(&mut fx.app, KeyCode::Char('s'));
        assert!(!fx.app.save_pending, "read-only FileSettings must not schedule save on s");
    }

    #[test]
    fn enter_in_pristine_entry_normal_edits_highlighted_field_instead_of_closing() {
        let mut fx = fixture();
        // Enter from Browse opens Entry [NORMAL] (pristine).
        press(&mut fx.app, KeyCode::Enter);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }));
        // Move to UserName (up from Password) and press Enter -> must enter [INSERT] on UserName, not close.
        press(&mut fx.app, KeyCode::Up);
        press(&mut fx.app, KeyCode::Enter);
        match &fx.app.modal {
            Modal::Entry { fields, sel, insert: true, .. } => {
                assert_eq!(fields[*sel].name.s, "UserName");
            }
            Modal::None => panic!("Enter in pristine Entry [NORMAL] closed back to Browse"),
            _ => panic!("expected Entry [INSERT]"),
        }
        // Esc returns to [NORMAL] on UserName; Esc again closes to Browse.
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }));
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::None));
    }

    #[test]
    fn edit_mode_reveals_by_default_remasks_on_esc_and_shows_strength_and_ctrl_z_undo() {
        let mut fx = fixture();
        // Enter from Browse -> Entry [NORMAL] stays masked.
        press(&mut fx.app, KeyCode::Enter);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, reveal: false, .. }));
        // Enter on Password -> [INSERT] reveals secret by default and shows live Password strength bar.
        press(&mut fx.app, KeyCode::Enter);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, reveal: true, .. }));
        let (scr, _) = render(&mut fx.app, 100, 24, None);
        let text = scr.join("\n");
        assert!(text.contains("pw3"), "secret should be revealed by default in [INSERT]:\n{text}");
        assert!(text.contains("Password:") && text.contains("bits ("), "missing live strength bar:\n{text}");

        // Edit password (Ctrl-U clears) -> Ctrl-Z undoes in place inside [INSERT]!
        press_mod(&mut fx.app, KeyCode::Char('u'), KeyModifiers::CONTROL);
        if let Modal::Entry { fields, sel, .. } = &fx.app.modal {
            assert!(fields[*sel].value.s.is_empty());
        }
        press_mod(&mut fx.app, KeyCode::Char('z'), KeyModifiers::CONTROL);
        if let Modal::Entry { fields, sel, insert, .. } = &fx.app.modal {
            assert!(*insert, "Ctrl-Z must stay in [INSERT]");
            assert_eq!(fields[*sel].value.s, "pw3");
        }

        // Esc returns to [NORMAL] and automatically re-masks protected fields.
        press(&mut fx.app, KeyCode::Esc);
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, reveal: false, .. }));
        let (scr_norm, _) = render(&mut fx.app, 100, 24, None);
        assert!(!scr_norm.join("\n").contains("pw3"), "Esc to [NORMAL] failed to re-mask secret");
    }

    #[test]
    fn open_and_save_latency_stats_appear_in_status_and_file_settings() {
        let mut fx = fixture();
        fx.app.lock_now();
        let mut cfg = Config::default();
        fx.app.unlock.pw.set("pw");
        fx.app.try_unlock(&mut cfg);
        assert!(
            fx.app.status.contains("Unlocked in ")
                && fx.app.status.contains("KDF ")
                && fx.app.status.contains("decrypt "),
            "missing open latency stats: {}",
            fx.app.status
        );
        assert!(fx.app.last_open_ms.is_some());
        press(&mut fx.app, KeyCode::Char('S'));
        let (scr, _) = render(&mut fx.app, 100, 28, None);
        let text = scr.join("\n");
        assert!(text.contains("Stats:") && text.contains("Timing:") && text.contains("open "), "{text}");
    }

    #[test]
    fn input_alt_word_jump_and_delete_work() {
        let mut inp = Input::new("alpha beta gamma");
        let alt_l = KeyEvent::new(KeyCode::Left, KeyModifiers::ALT);
        let alt_r = KeyEvent::new(KeyCode::Right, KeyModifiers::ALT);
        let alt_bs = KeyEvent::new(KeyCode::Backspace, KeyModifiers::ALT);
        let ctrl_w = KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert!(inp.key(&alt_l, false));
        assert_eq!(inp.cur, 11); // before "gamma"
        assert!(inp.key(&alt_l, false));
        assert_eq!(inp.cur, 6); // before "beta"
        assert!(inp.key(&alt_r, false));
        assert_eq!(inp.cur, 11); // before "gamma"
        assert!(inp.key(&alt_bs, false));
        assert_eq!(inp.s, "alpha gamma");

        // Opt-Backspace respects punctuation boundaries (URLs, hyphenated phrases).
        let mut url = Input::new("https://github.com/org/repo");
        assert!(url.key(&alt_bs, false));
        assert_eq!(url.s, "https://github.com/org/");

        // Ctrl-W deletes back to whitespace including newlines in multiline Notes.
        let mut ml = Input::new("line1\ntoken");
        assert!(ml.key(&ctrl_w, true));
        assert_eq!(ml.s, "line1\n");
    }

    #[test]
    fn desktop_preset_is_chacha20_argon2id_1gib_8_rounds_8_threads_and_insert_undo_is_per_field() {
        assert_eq!(crate::cli::KdfProfile::Desktop.params(), (1024, 8, 8));
        assert_eq!(
            crate::kdf::Kdf::default_desktop(),
            crate::kdf::Kdf::Argon2 { id: true, memory: 1024 << 20, iterations: 8, parallelism: 8, version: 0x13 }
        );
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('S'));
        press(&mut fx.app, KeyCode::Down); // row 1: KDF preset (currently Custom 1 MiB × 1 × 1)
        press(&mut fx.app, KeyCode::Right); // step to Desktop (1024 MiB · 8×8)
        let (scr, _) = render(&mut fx.app, 100, 28, None);
        let txt = scr.join("\n");
        assert!(
            txt.contains("Desktop (1024 MiB · 8×8)") && txt.contains("8 threads"),
            "Desktop preset should be 1024 MiB · 8×8:\n{txt}"
        );
        press(&mut fx.app, KeyCode::Esc);

        // Per-field Ctrl-Z undo burst + live TOTP validation hint in [INSERT].
        press(&mut fx.app, KeyCode::Char('e')); // [INSERT] on Title
        typ(&mut fx.app, "-v2");
        press(&mut fx.app, KeyCode::Tab); // move to UserName (resets dirty_burst)
        typ(&mut fx.app, "-typo");
        press_mod(&mut fx.app, KeyCode::Char('z'), KeyModifiers::CONTROL); // undoes UserName only!
        if let Modal::Entry { fields, .. } = &fx.app.modal {
            assert_eq!(fields[0].value.s, "GitHub-v2", "Ctrl-Z wiped earlier field edit");
            assert_eq!(fields[1].value.s, "octo", "Ctrl-Z did not undo active field burst");
        } else {
            panic!("expected Entry modal");
        }
        press_mod(&mut fx.app, KeyCode::Char('o'), KeyModifiers::CONTROL); // add/focus otp
        let (scr_inv, _) = render(&mut fx.app, 100, 24, None);
        assert!(scr_inv.join("\n").contains("paste otpauth://"), "missing TOTP setup hint");
        if let Modal::Entry { fields, sel, .. } = &mut fx.app.modal {
            fields[*sel].value.set("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP");
        }
        sync_entry_meta(&mut fx.app);
        let (scr_ok, _) = render(&mut fx.app, 100, 24, None);
        assert!(scr_ok.join("\n").contains("TOTP valid:"), "missing live TOTP valid preview");
    }

    #[test]
    fn idle_expiry_locks_and_clears_unlock_pw_and_pristine_insert_not_parked() {
        let mut fx = fixture();
        press(&mut fx.app, KeyCode::Char('e'));
        assert!(matches!(fx.app.modal, Modal::Entry { insert: true, .. }));
        fx.app.lock_now();
        assert!(fx.app.parked.is_none() && fx.app.parked_modal.is_none());

        fx.app.unlock.pw.set("half-typed-secret");
        fx.app.last_input = MonoTime::now();
        std::thread::sleep(Duration::from_millis(5));
        assert!(check_idle_expiry(&mut fx.app, Duration::from_millis(1)));
        assert!(fx.app.unlock.pw.s.is_empty());

        let mut cfg = Config::default();
        fx.app.unlock.pw.set("pw");
        fx.app.try_unlock(&mut cfg);
        assert!(fx.app.file.is_some());
        fx.app.last_input = MonoTime::now();
        std::thread::sleep(Duration::from_millis(5));
        assert!(check_idle_expiry(&mut fx.app, Duration::from_millis(1)));
        assert!(fx.app.file.is_none());
    }

    #[test]
    fn insert_unmasks_only_focused_field_browse_masks_protected_and_history_delete_compacts() {
        let mut fx = fixture();
        let ep = fx.app.current_entry().unwrap().path.clone();
        fx.app
            .file
            .as_mut()
            .unwrap()
            .db
            .edit_entry(&ep, |e, _| {
                db::set_field(e, "Title", "SECRET-TITLE", true);
                db::set_field(e, "UserName", "SECRET-USER", true);
                db::set_field(e, "API_Secret", "TOP-API-TOKEN", true);
            })
            .unwrap();
        let bin_data = vec![0xABu8; 64];
        fx.app.file.as_mut().unwrap().db.add_attachment(&ep, "id.bin", &bin_data, true).unwrap();
        fx.app.file.as_mut().unwrap().db.remove_attachment(&ep, "id.bin").unwrap();
        assert_eq!(fx.app.db().binaries.len(), 1);
        fx.app.refresh();

        let (browse_scr, _) = render(&mut fx.app, 100, 24, None);
        let browse_txt = browse_scr.join("\n");
        assert!(!browse_txt.contains("SECRET-TITLE") && !browse_txt.contains("SECRET-USER"));

        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Char('i'));
        let (ins_scr, _) = render(&mut fx.app, 100, 24, None);
        let ins_txt = ins_scr.join("\n");
        assert!(ins_txt.contains("pw3"));
        assert!(!ins_txt.contains("TOP-API-TOKEN"));
        press(&mut fx.app, KeyCode::Esc);

        press(&mut fx.app, KeyCode::Char('H'));
        press(&mut fx.app, KeyCode::Char('d'));
        press(&mut fx.app, KeyCode::Char('y'));
        assert_eq!(fx.app.db().binaries.len(), 0);

        fx.app.modal = Modal::None;
        let ep2 = fx.app.current_entry().unwrap().path.clone();
        assert!(!fx.app.file.as_mut().unwrap().db.delete_entry(&ep2).unwrap());
        fx.app.refresh();
        let bin_idx = fx.app.groups.iter().position(|g| g.is_recycle_bin).unwrap();
        fx.app.gsel = bin_idx;
        start_add(&mut fx.app);
        assert!(matches!(fx.app.modal, Modal::None));
    }

    #[test]
    fn detail_scroll_reaches_bottom_of_long_notes_and_file_settings_reset_uses_disk_header() {
        let mut fx = fixture();
        let ep = fx.app.current_entry().unwrap().path.clone();
        let long_notes: String = (1..=32).map(|i| format!("note-line-{i:02}")).collect::<Vec<_>>().join("\n");
        fx.app
            .file
            .as_mut()
            .unwrap()
            .db
            .edit_entry(&ep, |e, _| db::set_field(e, "Notes", &long_notes, false))
            .unwrap();
        fx.app.refresh();

        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Down); // URL
        press(&mut fx.app, KeyCode::Down); // Notes
        let (scr0, _) = render(&mut fx.app, 80, 24, None);
        let t0 = scr0.join("\n");
        assert!(t0.contains("note-line-01") && !t0.contains("note-line-32"), "{t0}");
        assert!(fx.app.detail_max_scroll.get() > 0);
        for _ in 0..8 {
            press(&mut fx.app, KeyCode::PageDown);
        }
        let (scr1, _) = render(&mut fx.app, 80, 24, None);
        assert!(scr1.join("\n").contains("note-line-32"), "{}", scr1.join("\n"));
        press(&mut fx.app, KeyCode::Char('K'));
        assert!(fx.app.detail_scroll < fx.app.detail_max_scroll.get());
        press(&mut fx.app, KeyCode::Esc);

        press(&mut fx.app, KeyCode::Char('S'));
        press(&mut fx.app, KeyCode::Right); // ChaCha20 -> AES-256-CBC
        press(&mut fx.app, KeyCode::Char('a')); // stage
        assert!(fx.app.settings_staged);
        press(&mut fx.app, KeyCode::Char('S')); // reopen: orig must remain on-disk ChaCha20
        press(&mut fx.app, KeyCode::Char('r')); // reset back to on-disk ChaCha20
        press(&mut fx.app, KeyCode::Char('a')); // un-stages because draft == orig
        assert!(!fx.app.settings_staged);
        assert_eq!(fx.app.db().header.cipher, crate::crypto::OuterCipher::ChaCha20);
    }

    #[test]
    fn double_undo_in_entry_normal_keeps_draft_and_history_binds_delete() {
        let mut fx = fixture();
        assert!(KEYMAP.iter().any(|b| b.ctx.contains(&Ctx::History) && b.keys.contains('d')));
        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Char('i'));
        typ(&mut fx.app, "x");
        press(&mut fx.app, KeyCode::Esc);
        press(&mut fx.app, KeyCode::Char('u'));
        press(&mut fx.app, KeyCode::Char('u'));
        assert!(matches!(fx.app.modal, Modal::Entry { insert: false, .. }), "2nd u closed the entry");
    }

    #[test]
    fn ctrl_c_on_unlock_never_discards_parked_and_f10_rescues_conflict() {
        let mut fx = fixture();
        fx.app.mark_dirty();
        fx.app.lock_now();
        assert!(fx.app.file.is_none() && fx.app.parked.is_some());

        press_mod(&mut fx.app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        press_mod(&mut fx.app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(!fx.app.quit && fx.app.parked.is_some() && !fx.app.unlock.esc_armed);

        let mut ext = OpenFile::open(&fx.app.path, pwkey(), &KdfLimits::default()).unwrap();
        let root = ext.db.root_group_path().unwrap();
        ext.db.add_entry(&root, &[("Title", "External")]).unwrap();
        ext.save().unwrap();

        let mut cfg = Config::default();
        typ(&mut fx.app, "pw");
        press(&mut fx.app, KeyCode::Enter);
        assert!(fx.app.unlock.busy);
        fx.app.unlock.busy = false;
        fx.app.try_unlock(&mut cfg);
        assert!(fx.app.unlock.conflict_fresh.is_some());

        press(&mut fx.app, KeyCode::F(10));
        assert!(fx.app.conflict_rescue_pending);
        fx.app.conflict_rescue_pending = false;
        fx.app.do_conflict_rescue();
        assert!(fx.app.file.is_some() && fx.app.parked.is_none());

        fx.app.lock_now();
        fx.app.unlock.pw.set("pw");
        fx.app.unlock.busy = true;
        fx.app.conflict_rescue_pending = true;
        fx.app.last_input = MonoTime::now();
        std::thread::sleep(Duration::from_millis(5));
        assert!(check_idle_expiry(&mut fx.app, Duration::from_millis(1)));
        assert!(!fx.app.unlock.busy && !fx.app.conflict_rescue_pending && fx.app.unlock.pw.s.is_empty());
    }

    #[test]
    fn save_and_reload_hide_revealed_password_and_defer_password_only_reload() {
        let mut fx = fixture();
        fx.app.mark_dirty();
        press(&mut fx.app, KeyCode::Enter);
        press(&mut fx.app, KeyCode::Char('v'));
        assert!(matches!(fx.app.modal, Modal::Entry { reveal: true, .. }));
        press(&mut fx.app, KeyCode::Char('s'));
        assert!(fx.app.save_pending);
        assert!(matches!(fx.app.modal, Modal::Entry { reveal: false, .. }));
        fx.app.save_pending = false;
        fx.app.do_save();

        press(&mut fx.app, KeyCode::Char('v'));
        assert!(matches!(fx.app.modal, Modal::Entry { reveal: true, .. }));
        fx.app.reload_from_disk(false);
        assert!(fx.app.reload_pending);
        assert!(matches!(fx.app.modal, Modal::Entry { reveal: false, .. }));
    }

    #[test]
    fn input_wipe_spare_and_set_clear_deleted_bytes() {
        let mut inp = Input::default();
        for ch in "alpha beta gamma".chars() {
            assert!(inp.key(&KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), false));
        }
        assert!(inp.key(&KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE), false));
        assert!(inp.key(&KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL), false));
        assert!(inp.key(&KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL), false));
        assert!(inp.key(&KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE), false));
        assert!(inp.key(&KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL), false));
        assert_eq!(inp.s, "");
        assert!(inp.s.capacity() >= 64);
        assert!(
            unsafe { inp.s.as_mut_vec().spare_capacity_mut().iter().all(|b| b.assume_init() == 0) },
            "deleted bytes remained in Input spare capacity"
        );
        inp.set("fresh");
        assert_eq!(inp.s, "fresh");
        assert_eq!(inp.cur, 5);
        inp.set("");
        assert_eq!(inp.s, "");
        assert_eq!(inp.cur, 0);
        assert!(
            unsafe { inp.s.as_mut_vec().spare_capacity_mut().iter().all(|b| b.assume_init() == 0) },
            "Input::set left non-zero bytes in spare capacity"
        );
    }

    #[test]
    fn tui_unlock_prefs_honor_no_keyfile_no_yubikey_and_preflight_rejects_non_regular() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("v.kdbx");
        std::fs::write(&db, b"stub").unwrap();
        let kf = dir.path().join("k.key");
        std::fs::write(&kf, b"key").unwrap();

        let mut cfg = Config::default();
        cfg.set_prefs(&db, DbPrefs { yubikey_serial: Some(123456), yubikey_slot: Some(2), keyfile: Some(kf.clone()) });

        let p_all = resolve_unlock_prefs(&db, &KeyArgs::default(), &cfg);
        assert_eq!(p_all.keyfile.as_deref(), Some(kf.as_path()));
        assert_eq!(p_all.yubikey_slot, Some(2));
        assert_eq!(p_all.yubikey_serial, Some(123456));

        let p_no_kf = resolve_unlock_prefs(&db, &KeyArgs { no_keyfile: true, ..Default::default() }, &cfg);
        assert!(p_no_kf.keyfile.is_none());
        assert_eq!(p_no_kf.yubikey_slot, Some(2));

        let p_no_yk = resolve_unlock_prefs(&db, &KeyArgs { no_yubikey: true, ..Default::default() }, &cfg);
        assert_eq!(p_no_yk.keyfile.as_deref(), Some(kf.as_path()));
        assert!(p_no_yk.yubikey_slot.is_none() && p_no_yk.yubikey_serial.is_none());

        assert!(preflight_tui_path(&db).is_ok());
        assert!(preflight_tui_path(dir.path()).is_err());
        assert!(preflight_tui_path(&dir.path().join("missing.kdbx")).is_err());

        #[cfg(unix)]
        {
            let fifo = dir.path().join("pipe.kdbx");
            let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(preflight_tui_path(&fifo).is_err());
            });
            assert!(rx.recv_timeout(Duration::from_secs(5)).expect("preflight_tui_path blocked on FIFO"));
        }
    }

    #[test]
    fn paste_over_1mib_is_rejected_and_bidi_is_escaped_in_tui_views() {
        let mut fx = fixture();
        let big = "a".repeat(MAX_PASTE_BYTES + 1);
        paste(&mut fx.app, &big);
        assert!(fx.app.status.contains("1 MiB"), "expected 1 MiB paste limit error, got {:?}", fx.app.status);

        fx.app.file.as_mut().unwrap().db.root.child_or_insert("Meta").set_child_text("DatabaseName", "Vault\u{202E}X");
        let root = fx.app.db().root_group_path().unwrap();
        let g = fx.app.file.as_mut().unwrap().db.add_group(&root, "Grp\u{202E}Spoof").unwrap();
        fx.app
            .file
            .as_mut()
            .unwrap()
            .db
            .add_entry(&g, &[("Title", "BidiEntry"), ("UserName", "u\u{202E}ser"), ("Notes", "note\u{202E}val")])
            .unwrap();
        fx.app.refresh();
        fx.app.gsel = fx.app.groups.iter().position(|gr| gr.name.contains("Spoof")).unwrap();
        fx.app.refresh();

        let (scr, _) = render(&mut fx.app, 100, 24, None);
        let joined = scr.join("\n");
        assert!(!joined.contains('\u{202E}'), "raw RLO leaked to browse screen:\n{joined}");
        assert!(joined.contains("\\u{202e}"), "escaped RLO missing on browse screen:\n{joined}");

        press(&mut fx.app, KeyCode::Enter);
        let (scr2, _) = render(&mut fx.app, 100, 24, None);
        let joined2 = scr2.join("\n");
        assert!(!joined2.contains('\u{202E}'), "raw RLO leaked to entry view:\n{joined2}");
        assert!(joined2.contains("note\\u{202e}val"), "escaped RLO missing in entry view:\n{joined2}");
    }

    #[test]
    fn resolve_yk_selection_handles_remembered_backup_and_hotplug() {
        let mk = |serial: u32, slot: u8| KeySlot {
            serial,
            slot,
            name: "YubiKey".into(),
            transport: yubikey::Transport::Usb,
            touch: Some(true),
            path: String::new(),
        };
        let one = vec![mk(1111, 2)];
        let two = vec![mk(1111, 2), mk(2222, 2)];

        assert_eq!(resolve_yk_selection(&two, Some((2222, 2)), false, false), (2, None));

        let (sel, note) = resolve_yk_selection(&one, Some((9999, 2)), false, false);
        assert_eq!(sel, 0);
        let msg = note.expect("expected backup guidance note");
        assert!(msg.starts_with("Remembered ") && msg.contains("9999") && msg.contains("1111"), "{msg}");

        let (sel, note) = resolve_yk_selection(&[], Some((9999, 2)), true, true);
        assert_eq!(sel, 0);
        let msg = note.unwrap();
        assert!(msg.starts_with("Requested ") && msg.contains("9999"), "{msg}");

        assert_eq!(resolve_yk_selection(&one, Some((0, 2)), false, false), (1, None));
        let (sel, note) = resolve_yk_selection(&two, Some((0, 2)), false, false);
        assert_eq!(sel, 0);
        assert!(note.unwrap().contains("slot 2"));

        assert_eq!(resolve_yk_selection(&one, None, false, false), (0, None));
        assert_eq!(resolve_yk_selection(&one, None, true, false), (1, None));
        assert_eq!(resolve_yk_selection(&two, None, true, false), (0, None));
    }

    #[test]
    fn unlock_key_tracks_user_cleared_yk_flag() {
        let mut fx = fixture();
        fx.app.lock_now();
        fx.app.unlock.slots = vec![KeySlot {
            serial: 12345678,
            slot: 2,
            name: "YubiKey".into(),
            transport: yubikey::Transport::Usb,
            touch: Some(true),
            path: String::new(),
        }];
        fx.app.unlock.want_yk = Some((12345678, 2));
        fx.app.unlock.sel = 1;
        fx.app.unlock.field = 2;
        assert!(!fx.app.unlock.user_cleared_yk);

        press(&mut fx.app, KeyCode::Up);
        assert_eq!(fx.app.unlock.sel, 0);
        assert!(fx.app.unlock.user_cleared_yk);

        press(&mut fx.app, KeyCode::Down);
        assert_eq!(fx.app.unlock.sel, 1);
        assert!(!fx.app.unlock.user_cleared_yk);
    }

    #[test]
    fn draw_unlock_escapes_control_and_bidi_and_bad_key_notes_missing_yubikey() {
        let mut fx = fixture();
        fx.app.lock_now();
        fx.app.unlock.slots = vec![KeySlot {
            serial: 12345678,
            slot: 2,
            name: "Yubi\x1b[31m\u{202E}Key".into(),
            transport: yubikey::Transport::Usb,
            touch: Some(true),
            path: String::new(),
        }];
        fx.app.unlock.notes = vec!["note\x1b]52;c;xx\x07\u{202E}bad".into()];
        fx.app.unlock.want_yk = Some((99999999, 2));
        fx.app.unlock.sel = 0;

        let mut cfg = Config::default();
        fx.app.unlock.pw.set("wrong-pw");
        fx.app.try_unlock(&mut cfg);
        let err = fx.app.unlock.error.as_deref().unwrap_or("");
        assert!(err.contains("remembered YubiKey was not selected/connected"), "{err}");

        let (scr, _) = render(&mut fx.app, 100, 24, None);
        let joined = scr.join("\n");
        assert!(!joined.contains('\x1b') && !joined.contains('\u{202E}'), "raw escape/bidi leaked:\n{joined}");
        assert!(joined.contains("\\u{202e}"), "escaped bidi missing:\n{joined}");
    }
}
