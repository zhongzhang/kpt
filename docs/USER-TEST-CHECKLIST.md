# Hands-on checklist (needs your hardware; never run against the only copy of your vault)

Build the branch under test (`cargo build --release --locked`; record `git rev-parse --short HEAD`).

> **Never run `ykman otp chalresp`, `ykman otp delete`, `ykman otp swap` or any `--generate` on the YubiKey that
> protects your vault** — it replaces the HMAC secret and locks you out of the vault for good. If kpt shows no slots,
> a timeout, or "wrong credentials", the key is not the problem to fix: check with the read-only commands below.

Setup: `cp ~/path/vault.kdbx ~/kpt-test/vault-copy.kdbx` and work only in `~/kpt-test/`.
Record `kpt --version`, KeePassXC version (Help → About), OS, YubiKey models + firmware (`ykman info`).

## A. YubiKey (Linux and Mac)
A slot that is programmed but not for HMAC-SHA1 challenge-response is not listed (or refused with "slot is not configured for HMAC-SHA1"); a failed slot-status read is shown as an error with "press F5". Both mean "check with `ykman otp info`", never "reprogram".
1. `kpt yubikeys` — every key/slot matches `ykman list --serials` and `ykman otp info` (slot type, touch). Two keys plugged in → both listed.
2. `kpt info vault-copy.kdbx` — note format. STOP if KDBX 3.1 (kpt is read-only there: on the copy, set KeePassXC Database Settings > Security > Encryption to KDBX 4, then save).
3. `kpt verify -y <slot>:<serial> vault-copy.kdbx` → "lossless". Touch slot: kpt shows the touch prompt; let one attempt time out → clean error, retry works.
4. `keepassxc-cli export -y <slot>:<serial> vault-copy.kdbx > before.xml`; `kpt -y … resave vault-copy.kdbx` (touch); export again → `diff before.xml after.xml` shows only `_LAST_MODIFIED` / CustomData ordering. Open the copy in the KeePassXC GUI with the YubiKey → opens.
5. Repeat step 4 ten times (each save uses a new random challenge; ~1 in 256 seeds ends in 0x20, the padding edge case).
6. Create: `kpt -y <slot>:<serial> create new.kdbx` → open in KeePassXC GUI with the same key.
7. Picker: TUI with both keys plugged in, pick the WRONG key → "wrong credentials" (CLI exit code 4), no file change; pick the right one → opens; quit, reopen → the right key is preselected; unplug it → kpt says it is not connected (does not use the other key).
8. Save requiring touch: edit an entry, `s`, do not touch → "NOT saved", file + `.kpt.bak` unchanged (`sha256sum` before/after); `s` again + touch → saved.
9. NFC (if you use it): YubiKey 5 NFC on a USB reader → listed via PC/SC; unlock works.
10. Key file + YubiKey + password combo (if you use a key file): unlock and resave, then open in KeePassXC.

## B. macOS specifics (password + YubiKey)
1. `cargo build --release --locked` and `cargo test --release --locked` succeed (hardware feature: hidapi IOKit +
   PCSC.framework + AppKit pasteboard).
2. Password only: `kpt ls vault-copy.kdbx` in Terminal.app and in iTerm2 — prompt hides input; a long passphrase
   (> 1024 chars, if you use one) works; Ctrl-C at the prompt leaves the terminal usable (`stty -a` shows `echo`).
3. YubiKey, **first run, before granting anything**: `kpt yubikeys` lists serial + slot with **no** macOS
   permission dialog and no "Input Monitoring" error. Record what happened (dialog? error text?). If kpt reports
   "macOS blocked the YubiKey's keyboard interface": run `ykman info` (read-only) and note whether FIDO2/U2F is
   enabled over USB. Do not grant Input Monitoring just to make this pass — report it.
4. System Settings > Privacy & Security > Input Monitoring: your terminal app is NOT listed after step 3.
5. Run checklist A.3, A.4 and A.8 with the YubiKey on the Mac (unlock, resave → opens in KeePassXC, touch timeout).
6. Coexistence: KeePassXC GUI open with the same YubiKey plugged in → `kpt yubikeys` still lists it and KeePassXC
   can still unlock afterwards (shared open). Then unplug + replug → F5 in kpt's unlock screen finds it again.
7. `lldb -p $(pgrep kpt)` on a release build → attach fails (PT_DENY_ATTACH).
8. Copy a password (`c`): it pastes in this Mac; it does NOT appear on your iPhone/iPad (Universal Clipboard, same
   Apple ID, Handoff on); clipboard-history apps (Maccy/Raycast/Alfred) don't record it; after 10 s it is gone; copy
   something else within the 10 s → that is NOT wiped; `q` or `L` clears kpt's value immediately. No "kpt/Terminal
   would like to paste" dialog appears at any point.
9. Terminal.app / iTerm2: after quit, scrollback contains no entry data.

## C. Coexistence
1. Open the copy in the KeePassXC GUI and in kpt; save in the GUI; then save in kpt → kpt refuses ("file changed on disk"), nothing overwritten.
2. If the vault lives in a sync folder (iCloud/Dropbox/Syncthing): resave in kpt, confirm the other device opens it.
3. In kpt delete and edit an entry; in KeePassXC use Database → Merge from the kpt-saved copy into an older copy → deletion and edits merge correctly (DeletedObjects/history).

## D. TUI navigation, editing, and terminal hygiene (any terminal; on the copy)
1. Footer: at 60 and 120 columns the footer shows save/lock/help; open View, Edit, History, generator → footer changes with the screen.
2. `?` → type `hist` → only history keys remain; `↑/↓` scroll; `Esc` clears the filter, `Esc` again closes. In Edit press `F1` → help → `Esc` returns to the same form.
3. Cursor: in search, unlock and Edit the terminal cursor sits where you type; `←/→` move it; long text scrolls sideways.
4. View → `v` reveals, `v` hides. `H` → history list shows "differs: …"; `Enter` shows that version; `R` → confirm → current version is pushed to history, the old one is now current; `s` saves; KeePassXC shows both in History.
5. Edit an entry, change a field, press `Ctrl-L` (or `Esc`, then `L`) to lock → unlock → the form is back with your change; `F10` keeps it.
6. Inside zellij (or tmux): `F10` / `F9` / `F5` work in Edit where `Ctrl-S` / `Ctrl-G` are intercepted.
7. `d` on an entry → confirm says "Recycle Bin"; `d` on an entry inside the Recycle Bin (or a subgroup of it) → confirm says "PERMANENTLY".
8. Open a KDBX 3.1 copy or a `chmod 444` copy → `[read-only]` shown in the status line, `e/a/d/A` hidden from the footer and refused.
9. `NO_COLOR=1 kpt vault-copy.kdbx` → readable, no dim text; expired entries carry "(expired)". Resize to 39 columns → "Terminal too small", resize back → normal.
10. Copy a password → the status line counts down "⎘ Password Ns" → "Clipboard cleared".
11. CLI: `kpt ls vault-copy.kdbx | head -1` exits 0 with no "Broken pipe" message; `kpt edit … ` with no changes prints "No changes" and adds no history entry.

## E. TUI modal and keybinding safety (any terminal; on the copy)
1. `Ctrl-C` in View / Edit / search / generator / a confirm → goes back like `Esc`, copies nothing; in Browse it quits. In a changed Edit form it only warns — a second `Ctrl-C` never discards (press `Esc`).
2. View: `r` and `h` do nothing any more (use `v` reveal, `H` history).
3. Edit → `F5` (or `Ctrl-G`) opens the generator: `Space` = new value, `Enter` puts it in Password, `Esc` returns with the password unchanged.
4. Groups pane → press `c` → message "Entry keys work in the Entries pane"; nothing is copied.
5. `A` (new group) → type a name → `Ctrl-L` lock → unlock → the name prompt is back with your text.
6. In a dialog the bottom footer line is the only key hint (no second hint row inside the box); unsaved changes show `[+] unsaved`.

## F. Before the first write to the real vault
Make a manual backup (kpt keeps one `.kpt.bak` by default — check your config.toml says `backups = 1`, an older kpt may have written `backups = 0`; it never deletes old `vault.kdbx.kpt.orig` / `.kpt.bak*`, it lists them after a save); run A.3 on the real file (read-only); only then edit. Keep the manual backup until you are confident.
