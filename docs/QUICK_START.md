# kpt Quick Start Guide

`kpt` is a keyboard-first terminal (TUI + CLI) client for KeePassXC databases (`.kdbx`), with Vim-style default keybindings, and YubiKey HMAC-SHA1 challenge-response. It is text-only: attachments already in a vault are kept on save, listed (name, size) and can be deleted, but adding or exporting files is done in KeePassXC.

---

## 1. Install

Requires **Rust >= 1.80** and a C compiler.

### macOS (Apple Silicon / Intel)

```sh
# 1. Prerequisites
xcode-select --install            # Apple SDK (IOKit, PCSC, AppKit)
curl -sSf https://sh.rustup.rs | sh   # Rust >= 1.80 via rustup (no Homebrew)

# 2. Clone and install onto PATH
git clone https://github.com/zhongzhang/kpt.git
cd kpt
cargo install --path . --locked --root ~/.local   # installs ~/.local/bin/kpt (or omit --root for ~/.cargo/bin/kpt)
```

Or build and copy the binary manually:

```sh
cargo build --release --locked
mkdir -p ~/.local/bin
cp target/release/kpt ~/.local/bin/kpt
```

> **Note (macOS Apple Silicon):** Release builds automatically enable ARMv8 hardware AES (via `.cargo/config.toml`) and M2+ hardening (`FEAT_DIT`, `NSPasteboard` `CurrentHostOnly` + `ConcealedType`, `F_FULLFSYNC`). YubiKeys with FIDO enabled (factory default) need **no** Input Monitoring permission.

### Linux (Debian / Ubuntu)

```sh
# 1. Prerequisites (hidapi + PC/SC for YubiKey USB & NFC)
sudo apt install build-essential pkg-config libpcsclite-dev libudev-dev

# 2. Clone and install (~/.cargo/bin/kpt)
git clone https://github.com/zhongzhang/kpt.git
cd kpt
cargo install --path . --locked
```

For non-root USB YubiKey access on Linux (`hidraw`), add a udev rule once:

```sh
echo 'KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", TAG+="uaccess"' \
  | sudo tee /etc/udev/rules.d/70-yubikey.rules
sudo udevadm control --reload && sudo udevadm trigger
```

For NFC readers on Linux: `sudo apt install pcscd && sudo systemctl enable --now pcscd.socket`.

### Software-Only Build (No YubiKey / No C Dependencies)

```sh
cargo install --path . --locked --no-default-features
```

### Verify the Install

```sh
kpt --version
kpt yubikeys          # read-only: lists connected YubiKeys (serial, slot, Press/Passive)
```

### Enable Tab Completion (Typeahead)

`kpt` generates native completions for **zsh**, **bash**, and **fish** so typing `kpt -<Tab>`, `kpt <Tab>`, or `kpt clip -<Tab>` lists every flag/subcommand and what it means:

```sh
# zsh (macOS default) — add to ~/.zshrc (after `compinit`):
eval "$(kpt completions zsh)"

# bash — add to ~/.bashrc:
eval "$(kpt completions bash)"

# fish — run once:
kpt completions fish > ~/.config/fish/completions/kpt.fish
```

*(For zsh `$fpath` autoloading instead of `eval`: `mkdir -p ~/.zfunc && kpt completions zsh > ~/.zfunc/_kpt` and add `fpath=(~/.zfunc $fpath)` before `compinit`.)*

---

## 2. First Run (Safe Check on a Copy)

Before opening your daily vault for the first time, test on a **copy**:

```sh
cp "$HOME/Passwords.kdbx" "$HOME/Passwords-test.kdbx"

kpt info "$HOME/Passwords-test.kdbx"    # inspect format / cipher / KDF (no credentials needed)
kpt verify "$HOME/Passwords-test.kdbx"  # open -> re-save in memory -> compare (writes nothing)
kpt "$HOME/Passwords-test.kdbx"         # open interactive TUI
```

Or create a brand-new KDBX 4 (`ChaCha20` + hardened `Argon2id`) vault:

```sh
kpt generate -w                         # generate a 10-word (~129-bit) CSPRNG passphrase
kpt create "$HOME/Passwords.kdbx"       # desktop default: ChaCha20 + Argon2id 1024 MiB (1 GiB) / 8x8
kpt create --kdf-profile mobile "$HOME/Passwords.kdbx"  # iOS AutoFill-friendly: 256 MiB / 8x2
kpt resave --cipher chacha20 --kdf-profile desktop "$HOME/Old.kdbx"  # upgrade an existing vault in place
kpt create -y 2 "$HOME/Passwords.kdbx"  # password + YubiKey slot 2
```

Once opened, `kpt` remembers the last database path (and its keyfile path + YubiKey serial/slot — **never** passwords or secrets), so next time you can just run:

```sh
kpt
```

---

## 3. TUI Essentials (Vim Default)

Press **`?`** on any screen except Unlock (or **`F1`** inside Edit, Search, and prompts) for a live, filterable keybinding sheet.

### Unlock Screen
| Key | Action |
|---|---|
| `Tab` / `Shift-Tab` (`↑`/`↓`) | Move between Password, Key file, and YubiKey list |
| `Ctrl-R` or `F5` | Rescan hot-plugged YubiKeys |
| `Enter` | Unlock |
| `Esc` / `Ctrl-C` | Quit (while unsaved edits are parked `Ctrl-C` does not quit; `Esc` `Esc` discards them and quits) |

### Browse (Normal Mode)
| Key | Action |
|---|---|
| `/` | Fuzzy search (`Ctrl-Y` copy Password, `Ctrl-T` copy TOTP, `Ctrl-V` macOS paste text, `Enter` open) |
| `j` / `k` (`↑`/`↓`), `g` / `G` | Move down/up, top/bottom (`Ctrl-D`/`Ctrl-U` 10 rows) |
| `h` / `l` (`←`/`→`), `Tab` | Switch between Groups and Entries panes |
| `Enter` | Open unified Entry screen in `[NORMAL]` mode (`[2FA]` / `[att]` tags shown inline) |
| `y` / `c` | Copy Password (auto-clears after 10 s) |
| `u` / `U` / `t` | Copy Username / URL / live TOTP code |
| `i` / `e` | Open Entry directly in `[INSERT]` mode |
| `o` / `a` | Add new entry (`A` adds a group, `r` renames group) |
| `d` / `Del` | Delete entry (Recycle Bin, or permanent if already in Bin) |
| `p` | Open password / passphrase generator (`y`/`c`/`Enter` copy, `?` help) |
| `s` or `Ctrl-S` or `:w` | Save vault to disk (atomic write + backups) |
| `Ctrl-R` or `F5` or `:e` | Reload latest database from disk (for KeePassXC co-editing) |
| `:` | Vim Ex prompt (`:w`, `:q`, `:wq`, `:q!`, `:e`, `:e!`, `:settings`, `:lock`) |
| `L` or `Ctrl-L` | Lock immediately (unsaved edits & open Entry draft stay parked safely) |
| `q` | Quit (if unsaved: `s` save & quit, `S` file settings first, `y` discard & quit, other key cancel) |

### Unified Entry Screen (`[NORMAL]` ↔ `[INSERT]`)
One Vim-style screen handles viewing, copying, editing, TOTP, and attachments — protected secrets stay ChaCha20-sealed in memory except for the single field you are typing into.

| Mode | Key | Action |
|---|---|---|
| `[NORMAL]` | `↑` `↓` / `j` `k` (`g`/`G`, `^D`/`^U`) | Highlight any field, live TOTP, or attachment row (name, size) |
| `[NORMAL]` | `y` / `c` / `Space` | Copy highlighted field or TOTP code to system clipboard (concealed, auto-cleared) |
| `[NORMAL]` | `i` / `a` / `e` | Enter `[INSERT]` mode directly on the highlighted field |
| `[NORMAL]` | `o` / `^N` | Add custom field (`Tab`/`Enter` moves from `[name]` to value) |
| `[NORMAL]` | `r` / `F2` | Rename highlighted custom field |
| `[NORMAL]` | `d` / `Del` / `X` | `d`/`Del`: delete highlighted custom field at once (no confirm; `u` undoes) or attachment row (confirm) · `X`: remove an attachment (confirm; the first one when a field row is highlighted) |
| `[NORMAL]` | `u` | Undo last draft edit |
| `[NORMAL]` | `p` / `Ctrl-V` *(macOS)* | Paste clipboard text into highlighted field |
| `[NORMAL]` | `v` | Toggle password / TOTP / protected-field reveal |
| `[NORMAL]` | `H` | Entry History (`Enter` opens a version; there `↑`/`↓` + `y`/`c`/`Space` copy old fields; `R` restore) |
| `[NORMAL]` | `^G`/`F5` · `^O`/`F8` · `^P`/`F6` | Password generator (`Enter` set, `y`/`c` set & copy) · Add/edit TOTP · Toggle protect (custom) |
| `[NORMAL]` | `s` / `Ctrl-S` / `:w` | Commit draft atomically and save straight to disk (stays in `[NORMAL]`); `F10` instead keeps the draft in memory and closes |
| `[NORMAL]` | `Esc` / `q` | Close (`Esc Esc` if draft has unsaved changes; `:q!` discards draft) |
| `[INSERT]` | `Esc` | Return to `[NORMAL]` (keeps all draft edits and auto-remasks secrets!) |
| `[INSERT]` | `Tab` / `Enter` / `↑` `↓` | Move between fields (or from `[name]` to value on custom fields) |
| `[INSERT]` | `Opt-←`/`→` · `Opt-Backspace`/`^W` · `^Z` | Jump word · Delete word / whitespace token · Undo active field edit burst |
| `[INSERT]` | `Ctrl-S` / `F10` | Keep changes in memory & close to Browse (batch edits without touching YubiKey yet); nothing is written until `s` — note `Ctrl-S` writes the disk in `[NORMAL]` and Browse |
| `[INSERT]` | `Ctrl-V` *(macOS)* · `Cmd+V` | `Ctrl-V`: paste text (auto-replaces `otpauth://` template) · `Cmd+V`: terminal text paste |
| `[INSERT]` | `^R`/`F9` · `^G`/`F5` · `^O`/`F8` · `^N`/`F7` · `^P`/`F6` · `^D` · `Alt-R`/`F2` · `Alt-Enter`/`^J` | Mask/reveal (secrets revealed by default in `[INSERT]`) · Generator · TOTP (with live code validation) · New field · Protect · Delete custom field (no confirm; `^Z` right away undoes) · Rename · Newline in Notes |

*(F-key aliases are provided for `tmux`/`zellij` setups that intercept Ctrl shortcuts.)*
*(zellij's default mode takes `Ctrl-S`/`G`/`P`/`N`/`O`/`T`: lock zellij with `Ctrl-G` first, or use the F-keys in `[INSERT]`; in `[NORMAL]` and Browse `s` writes to disk, `F10` only keeps in memory.)*
*(Mac laptops: F-keys need `fn`; `Alt` chords need the terminal's "Option as Meta" setting.)*

---

## 4. Attachments (Text-Only Client)

`kpt` is text-only. Attachments that KeePassXC (or another client) stored in the vault are preserved byte-for-byte on every `kpt` save. The Entry screen lists them (name, size); `d` on an attachment row deletes it after a confirm. To add or export a file, use KeePassXC.

---

## 5. Common CLI Commands

Same `-y SLOT[:SERIAL]` and `-k KEYFILE` conventions as `keepassxc-cli`:

```sh
kpt ls "$HOME/Passwords.kdbx"                              # list root groups & entries
kpt ls -R "$HOME/Passwords.kdbx"                           # list recursively
kpt search "$HOME/Passwords.kdbx" github                   # fuzzy search
kpt clip "$HOME/Passwords.kdbx" "GitHub"                   # copy password (auto-clears)
kpt clip -a UserName "$HOME/Passwords.kdbx" "GitHub"       # copy any field (-a ATTR)
kpt clip -t "$HOME/Passwords.kdbx" "GitHub"                # copy TOTP code
kpt totp "$HOME/Passwords.kdbx" "GitHub"                   # print current TOTP code
kpt add "$HOME/Passwords.kdbx" "New Site" -u alice -g      # add entry with generated password
kpt generate -w 6                                          # standalone 6-word passphrase
kpt ssss split -t 2 -n 3 -w vault                          # split a secret into 1024-bit ssss 0.5 shares
kpt ssss combine -t 2 --clip                               # reconstruct shares directly to clipboard
```

### Scripting (No Passwords in `argv` or Env)

```sh
# Pipe password on stdin (refuses a TTY)
printf '%s\n' "$PW" | kpt --pw-stdin ls "$HOME/Passwords.kdbx"

# Or pass via file descriptor (N >= 3)
kpt --pw-fd 3 -y 2:12345678 totp "$HOME/Passwords.kdbx" "GitHub" 3<<<"$PW"
```

Exit codes: `0` ok · `1` error · `2` usage · `3` file changed on disk (conflict) · `4` wrong credentials · `5` YubiKey error · `6` entry/group not found.

---

## 6. Co-Editing with KeePassXC & Backups

- `kpt` detects external changes (KeePassXC, iCloud, Syncthing, Dropbox) every 2 seconds and shows a banner — press **`Ctrl-R`** / **`F5`** / **`:e`** to reload cleanly.
- `kpt` **never overwrites** an externally modified vault: if disk changed during a save, your edits are saved safely to a `0600` Time-Machine-excluded `<vault>.kpt-conflict-<ts>-<id>.kdbx` so you can merge via KeePassXC (*Database > Merge*).
- By default, `kpt` performs safe atomic verified saves and keeps one `0600` Time-Machine-excluded `<vault>.kpt.bak` (the previous file, replaced on every save). Set `backups = 0` in `config.toml` for no backup (no old-password copy next to the vault) or up to `10` for more rotating copies; a config written by older kpt may already say `backups = 0`; a cipher/KDF change always keeps the previous file as `<vault>.kpt-prev-<time>-<id>.kdbx`. kpt never deletes files next to the vault (rotation only overwrites its own oldest `.kpt.bak.N`); old copies are listed after each save so you can delete them yourself (they keep old passwords/KDF settings).
- Note: KDBX 3.1 files open **read-only** — a plain save in KeePassXC keeps 3.1; switch the format to KDBX 4 in KeePassXC (*Database Settings > Security > Encryption*), then save.

---

## 7. Configuration

Non-secret preferences live in `~/.config/kpt/config.toml` (override with `KPT_CONFIG` or absolute `XDG_CONFIG_HOME`):

```toml
clipboard_seconds = 10     # auto-clear copied secrets (default: 10)
idle_lock_seconds = 300    # auto-lock TUI on inactivity, sleep-aware (default: 300)
backups = 1                # rotating 0600 .kpt.bak* copies next to vault (default: 1, 0 = none, max: 10)
```

Environment variables:
- `NO_COLOR=1` — monochrome TUI theme.
- `KPT_CONFIG=/path/to/config.toml` — custom config path.

---

## 8. Troubleshooting

- **`kpt yubikeys` says `permission denied` (Linux):** install the `70-yubikey.rules` udev rule above and replug the key.
- **macOS `Input Monitoring` error on YubiKey:** only happens if FIDO/U2F is disabled over USB (OTP-only key). Either re-enable FIDO over USB or allow your terminal under *System Settings > Privacy & Security > Input Monitoring*.
- **YubiKey touch required on every save:** expected — KeePassXC and `kpt` re-randomize the KDF seed on every save, which requires a fresh challenge-response.
- **Never reprogram your vault's YubiKey slot** (`ykman otp chalresp` / `delete` / `swap` replaces the HMAC secret and permanently locks out the vault). See [docs/YUBIKEY.md](YUBIKEY.md) for safe read-only checks.

---

## Further Reading

- [docs/YUBIKEY.md](YUBIKEY.md) — YubiKey USB/NFC details, multi-key behavior, safe diagnostics
- [docs/DESIGN.md](DESIGN.md) — Architecture, save safety, KDBX compatibility
- [docs/THREAT-MODEL.md](THREAT-MODEL.md) — Memory hygiene, KDF limits, clipboard & terminal security
- [docs/USER-TEST-CHECKLIST.md](USER-TEST-CHECKLIST.md) — End-to-end hardware verification checklist
