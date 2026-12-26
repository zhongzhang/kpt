# kpt

[![CI](https://github.com/zhongzhang/kpt/actions/workflows/ci.yml/badge.svg)](https://github.com/zhongzhang/kpt/actions/workflows/ci.yml)
![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange)
![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)

**A fast, memory-hardened, keyboard-first terminal client (TUI + CLI) for KeePassXC (`.kdbx`) databases** — with native YubiKey HMAC-SHA1 challenge-response and built-in `ssss` 0.5-compatible Shamir's Secret Sharing.

---

## Highlights

- **Lossless KeePassXC Compatibility** — Full KDBX 4 read/write (KDBX 3.1 / 2.x read-only). Preserves unknown XML elements, `CustomData`, history, TOTP, and existing binary attachments byte-for-byte on every save.
- **Hardened Cryptography & Native Speed** — New vaults default to **ChaCha20 (256-bit) + Argon2id (1 GiB RAM, 8 iterations, 8 threads)** using multi-threaded ARM64 NEON Argon2 over a locked `mmap` arena and ARMv8 hardware AES (`~670 ms` 1 GiB unlock on Apple M4).
- **Defense-in-Depth Memory & Host Hygiene** — `RLIMIT_CORE=0`, `PT_DENY_ATTACH` / `PR_SET_DUMPABLE=0`, ARMv8.4 `FEAT_DIT` (GoFetch/DMP mitigation), page-isolated read-only `mlock`ed `SESSION_KEY`, ChaCha20-sealed in-memory fields, zeroize-on-drop buffers verified by heap-residue canary tests, and sleep-aware idle locking.
- **Zero-Friction YubiKey Support** — Native USB HID & PC/SC NFC HMAC-SHA1 challenge-response (`-y SLOT[:SERIAL]`), interactive YubiKey picker, and shared FIDO HID transport on macOS (**no Input Monitoring permission required**; coexists with KeePassXC).
- **Safe Atomic Saves** — Detects external changes (KeePassXC, iCloud, Syncthing, Dropbox) before writing, completes all crypto and YubiKey challenges in memory, decrypt-verifies the output, writes `0600` temp + `fsync`/`F_FULLFSYNC` + atomic rename, and keeps rotating `0600` Time-Machine-excluded backups without ever deleting sibling files.
- **Concealed Clipboard** — On macOS uses `NSPasteboard` directly with `CurrentHostOnly` (blocked from Universal Clipboard), `ConcealedType` + `TransientType` (skipped by clipboard managers), and change-count auto-clear without reading back clipboard contents.
- **Built-in `ssss` 0.5-Compatible Shamir Secret Sharing (`kpt ssss`)** — Pure-Rust, constant-time `GF(2^d)` + 40-round XTEA diffusion, defaults to 1024-bit max `ssss` security, verifies every generated share in memory, catches mismatched tokens and corrupted extra shares, supports `--clip`, and pipes straight into `kpt --pw-stdin`.
- **Vim-First TUI & Scriptable CLI** — Fuzzy search, unified `[NORMAL]`/`[INSERT]` entry editing, live TOTP, entry history restore, CSPRNG password/passphrase generator, zero secrets in `argv`/env, deterministic exit codes, and native `zsh`/`bash`/`fish` completions.

> **Status:** Release candidate. `kpt` has **not** undergone an independent third-party security audit — always maintain offline backups of your vaults. macOS arm64 builds, unit/integration/fault-injection suites, KeePassXC interop, `NSPasteboard`, `ssss` 0.5 cross-interop, and read-only YubiKey 5C NFC enumeration are verified; run [docs/USER-TEST-CHECKLIST.md](docs/USER-TEST-CHECKLIST.md) on a **copy** of your vault first.

---

## Install

Requires **Rust ≥ 1.80** and a C compiler (plus `pkg-config` on Linux).

### macOS (Apple Silicon / Intel)

```sh
xcode-select --install                    # Apple SDK (IOKit, PCSC, AppKit)
curl -sSf https://sh.rustup.rs | sh       # Rust >= 1.80
git clone https://github.com/zhongzhang/kpt.git
cd kpt
cargo build --release --locked            # enables ARMv8 AES via .cargo/config.toml
install -m 0755 target/release/kpt ~/.local/bin/kpt
```

### Linux (Debian / Ubuntu)

```sh
sudo apt install build-essential pkg-config libpcsclite-dev libudev-dev
git clone https://github.com/zhongzhang/kpt.git
cd kpt
cargo install --path . --locked
```

*(For non-root USB YubiKey access on Linux via `hidraw`, add the one-line udev rule in [docs/YUBIKEY.md](docs/YUBIKEY.md).)*

### Software-Only Build (No YubiKey / No C Dependencies)

```sh
cargo build --release --locked --no-default-features
```

### Shell Completions (`zsh` / `bash` / `fish`)

```sh
eval "$(kpt completions zsh)"     # add to ~/.zshrc (after compinit)
eval "$(kpt completions bash)"    # add to ~/.bashrc
kpt completions fish > ~/.config/fish/completions/kpt.fish
```

---

## Quick Start

### TUI & Daily CLI

```sh
kpt ~/vault.kdbx                                 # launch interactive TUI (remembers last vault)
kpt yubikeys                                     # list connected YubiKeys (serial, slot, touch/passive)
kpt info ~/vault.kdbx                            # inspect format / cipher / KDF (no credentials)
kpt verify ~/vault.kdbx                          # in-memory save + reopen + compare (writes nothing)
kpt -y 2:12345678 ls ~/vault.kdbx                # list entries (same -y syntax as keepassxc-cli)
kpt clip ~/vault.kdbx "GitHub"                   # copy Password to clipboard (concealed, auto-cleared)
kpt clip -t ~/vault.kdbx "GitHub"                # copy live TOTP code
kpt generate -w                                  # 10-word (~129-bit) CSPRNG passphrase
kpt create ~/new.kdbx                            # new KDBX 4 vault (ChaCha20 + Argon2id 1 GiB / 8×8)
kpt create --kdf-profile mobile ~/mobile.kdbx    # mobile-friendly KDBX 4 vault (256 MiB / 8×2)
kpt resave --cipher chacha20 --kdf-profile desktop ~/old.kdbx   # upgrade cipher/KDF in place
```

### Built-in `ssss` 0.5-Compatible Shamir Secret Sharing

Split master passphrases or hex secrets (up to 128 bytes) into `ssss` 0.5 wire-compatible shares — hardened with constant-time arithmetic, locked/zeroized memory, hidden double-entry prompts, and automatic share self-checking:

```sh
# Split an arbitrary passphrase (< 128 bytes) using max 1024-bit ssss security + XTEA diffusion
kpt ssss split -t 2 -n 3 -w partC

# Split a 20-byte YubiKey HMAC-SHA1 hex secret (exact 160-bit width)
kpt ssss split -t 2 -n 3 -s 160 -x -w yk2

# Reconstruct directly to clipboard (never hits terminal scrollback)
kpt ssss combine -t 2 --clip

# Reconstruct and pipe straight into kpt (or interoperate directly with upstream ssss-combine)
kpt ssss combine -t 2 | kpt --pw-stdin ls ~/vault.kdbx
```

### Scripting & Automation

Passwords are **never** accepted in `argv` or environment variables; pass them via `--pw-stdin` (refuses a TTY) or `--pw-fd N` (`N ≥ 3`). Notes are read from `--notes-file`. There is intentionally no `show` command — use `kpt clip -a ATTR` or the TUI.

```sh
printf '%s\n' "$PW" | kpt --pw-stdin ls ~/vault.kdbx
kpt --pw-fd 3 -y 2:12345678 totp ~/vault.kdbx "GitHub" 3<<<"$PW"
```

| Exit Code | Meaning |
|---:|---|
| `0` | Success (or clean closed pipe like `kpt ls … \| head`) |
| `1` | General error |
| `2` | CLI usage error |
| `3` | Vault changed on disk (not overwritten; conflict rescue copy kept) |
| `4` | Wrong credentials |
| `5` | Hardware key error (YubiKey missing / touch timeout) |
| `6` | Entry or group not found |

All CLI subcommands: `open` · `ls` · `search` · `clip` · `totp` · `add` · `edit` · `rm` · `mkdir` · `generate` · `info` · `yubikeys` · `create` · `verify` · `resave` · `bench` · `ssss` (`sss`) · `completions`.

---

## Performance (Apple M4, Release Build)

| Operation | Parameters | Latency |
|---|---|---|
| **Argon2id Desktop** (`kpt create` default) | `1024 MiB`, 8 iter, 8 threads, `ChaCha20` | **673 ms** open · **725 ms** save |
| **Argon2id Mobile** (`--kdf-profile mobile`) | `256 MiB`, 8 iter, 2 threads, `ChaCha20` | **347 ms** open · **367 ms** save |
| **Argon2id Legacy** (KeePassXC default) | `64 MiB`, 10 iter, 2 threads | **101 ms** open · **121 ms** save |
| **AES-KDF** (ARMv8 hardware AES + 2-block pipeline) | `tests/torture_roundtrip.rs` (2 full transforms) | **0.04 s** (~60× faster than software) |
| **List / Fuzzy Search** | In-memory vault | **< 0.1 ms** |
| **YubiKey 5C NFC** (FW 5.8.0) | Touch-slot probe / non-HMAC reject | **~2 ms** / **~76 ms** |

---

## Security & Save Guarantees

- **Text-only scope:** `kpt` reads and edits text fields only. Existing attachments added by KeePassXC are preserved byte-for-byte on every save, listed in the Entry screen (name, size), and can be deleted there; use KeePassXC to add or export files.
- **No silent overwrites or deletions:** Every save checks for external disk changes, performs all crypto (including YubiKey challenge-response) in memory, decrypt-verifies the resulting bytes, and replaces the vault atomically (`0600` temp + `fsync`/`F_FULLFSYNC` + rename + directory `fsync`). By default, one `0600` Time-Machine-excluded `<vault>.kpt.bak` is kept (`backups = 0..=10` in `~/.config/kpt/config.toml`), and cipher/KDF upgrades always keep a `<vault>.kpt-prev-*` fallback copy. `kpt` never deletes sibling files and lists old copies after each save.
- **Terminal safety:** Control sequences, newlines, and Unicode bidi/invisible format characters from untrusted database text or errors are escaped on TTY output (`\u{1b}`); pipes receive raw bytes. Pre-auth Argon2 memory is capped at `1 GiB` by default (`--allow-huge-kdf` to override).
- **Idle lock & sleep awareness:** Uses `CLOCK_MONOTONIC_RAW` (macOS) / `CLOCK_BOOTTIME` (Linux) so lid-close/sleep time counts toward idle lock and clipboard expiry. Unsaved edits and open entry drafts stay ChaCha20-sealed in memory and resume after re-unlocking.

---

## TUI Keybindings (Vim Default)

Press **`?`** on any screen (or **`F1`** inside `[INSERT]`, search, and prompts) for a live, filterable keybinding sheet. `NO_COLOR=1` switches to a monochrome theme.

<details>
<summary><strong>Expand full TUI shortcut reference</strong></summary>

### Browse (`[NORMAL]`)
- **Navigate:** `j`/`k` (`↑`/`↓`), `Ctrl-D`/`Ctrl-U` (`PgDn`/`PgUp`), `g`/`G` top/bottom, `h`/`l` (`←`/`→`) or `Tab` switch Groups/Entries pane
- **Search:** `/` fuzzy search (`Ctrl-Y` copy Password, `Ctrl-T` copy TOTP, `Ctrl-V` macOS paste)
- **Quick Copy:** `y`/`c` Password · `u` Username · `U` URL · `t` TOTP
- **Edit & Manage:** `Enter` open Entry (`[NORMAL]`) · `i`/`e` open Entry in `[INSERT]` · `o`/`a` add entry · `d`/`Del` delete (Recycle Bin or permanent) · `A` new group · `r`/`F2` rename group · `p` password/passphrase generator
- **Vault Actions:** `s`/`Ctrl-S`/`:w` save · `S`/`:settings` cipher/KDF/compression settings · `Ctrl-R`/`F5`/`:e` reload from disk · `L`/`Ctrl-L`/`:lock` lock · `q`/`:q` quit (`:` supports `:w`, `:q`, `:wq`, `:q!`, `:e`, `:e!`, `:settings`, `:lock`)

### Unified Entry Screen (`[NORMAL]` ↔ `[INSERT]`)
- **`[NORMAL]`:** `j`/`k` select field/TOTP/attachment · `y`/`c`/`Space` copy highlighted item · `Enter`/`i`/`a`/`e` edit field · `o`/`^N` add custom field · `r`/`F2` rename custom field · `d`/`Del`/`X` delete custom field or attachment · `u` undo · `p`/`Ctrl-V` *(macOS)* paste · `v` reveal/mask · `H` history (`R` restore) · `^G`/`F5` generator · `^O`/`F8` TOTP · `^P`/`F6` protect custom field · `s`/`Ctrl-S`/`:w` save to disk · `Esc`/`q` close (`Esc Esc` discards dirty draft)
- **`[INSERT]`:** `Esc` return to `[NORMAL]` (keeps draft & auto-remasks) · `Tab`/`Enter`/`↑`/`↓` move fields · `Opt-←`/`→` word jump · `Opt-Backspace`/`^W` delete word · `^Z` undo · `Ctrl-S`/`F10` keep in memory & close · `^R`/`F9` mask/reveal · `^G`/`F5` generator · `^O`/`F8` TOTP · `^N`/`F7` new field · `^P`/`F6` protect · `Alt-R`/`F2` rename · `^D` delete custom field · `Alt-Enter`/`^J` newline in Notes

*(F-key aliases are provided for `tmux`/`zellij` setups that intercept Ctrl chords. `Ctrl-C` inside dialogs/forms behaves like `Esc` and never copies or discards.)*

</details>

---

## Documentation

- [docs/QUICK_START.md](docs/QUICK_START.md) — Install, first-run walkthrough, TUI/CLI workflows, configuration & troubleshooting
- [docs/YUBIKEY.md](docs/YUBIKEY.md) — USB HID & NFC challenge-response, macOS shared FIDO transport, Linux udev rule, safe diagnostics
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — Assets, mitigations, memory hygiene, and stated scope limits
- [docs/DESIGN.md](docs/DESIGN.md) — Architecture, save state machine, and invariants
- [docs/USER-TEST-CHECKLIST.md](docs/USER-TEST-CHECKLIST.md) — Hardware & coexistence verification checklist
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting
- [docs/LICENSES.md](docs/LICENSES.md) — Licensing & third-party notices

## License

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE) and [docs/LICENSES.md](docs/LICENSES.md).
