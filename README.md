# kpt

[![CI](https://github.com/zhongzhang/kpt/actions/workflows/ci.yml/badge.svg)](https://github.com/zhongzhang/kpt/actions/workflows/ci.yml)
![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange)
![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)

**A fast, memory-hardened, Vim-first terminal client (TUI + CLI) for KeePassXC (`.kdbx`) vaults** — with zero-permission macOS YubiKey challenge-response and built-in `ssss` 0.5-compatible Shamir Secret Sharing.

```text
┌─ vault.kdbx ───────────────────────────── KDBX4.0 · ChaCha20 · Argon2id 1GiB×8×8 ─┐
│ Groups              │ Entries (3)                                                 │
│ ▸ Root              │ ▸ GitHub         user@example.com       https://github.com  │
│   Banking           │   Cloudflare     ops@example.com        https://dash.cf.com │
│   Servers           │   AWS Prod       admin                  https://console.aws │
├─ [NORMAL] / search · Enter open · y copy pw · t TOTP · s save · L lock · ? help ──┤
│ ✓ Copied Password (concealed, clears in 10s)                                      │
└───────────────────────────────────────────────────────────────────────────────────┘
```

---

## Why `kpt`?

- **100% KeePassXC compatible** — Lossless KDBX 4 read/write (KDBX 3.1 read-only). Unknown XML, history, TOTP, and attachments survive every save byte-for-byte.
- **1 GiB Argon2id in 0.67 s** — New vaults default to `ChaCha20` + `Argon2id` (`1 GiB · 8 iter · 8 threads`) using custom multi-lane ARM64 NEON Argon2 and hardware AES-KDF.
- **YubiKey without macOS Input Monitoring** — Native USB HID (shared FIDO transport), automatic USB CCID fallback, and PC/SC NFC (`-y SLOT[:SERIAL]`). Coexists with KeePassXC and enforces a compile-time + wire-level read-only command allowlist.
- **Memory & clipboard hardened** — `mlock`ed page-isolated session key, ChaCha20-sealed fields, zeroize-on-drop (heap-canary tested), `PT_DENY_ATTACH` / `PR_SET_DUMPABLE=0`, ARMv8.4 `FEAT_DIT`, sleep-aware idle lock, and macOS `CurrentHostOnly` + `ConcealedType` auto-clearing clipboard.
- **Crash-safe atomic saves** — Encrypts and decrypt-verifies in memory, detects external edits (KeePassXC / iCloud / Dropbox / Syncthing), writes `0600` temp + `F_FULLFSYNC` + atomic rename, and keeps rotating backups without deleting sibling files.
- **Built-in `ssss` 0.5 secret splitting** — Constant-time `kpt ssss split` / `combine` (`1024-bit` + XTEA diffusion default), share self-check, `--clip`, and `--pw-stdin` piping.

---

## Install

Requires **Rust ≥ 1.80** and a C compiler (Xcode CLT on macOS; `build-essential pkg-config libpcsclite-dev libudev-dev` on Debian/Ubuntu).

```sh
git clone https://github.com/zhongzhang/kpt.git && cd kpt
cargo build --release --locked
install -m 0755 target/release/kpt ~/.local/bin/kpt
```

<details>
<summary>Linux udev rule, software-only build, and shell completions</summary>

- **Software-only (no YubiKey / no C deps):** `cargo build --release --locked --no-default-features`
- **Linux non-root USB YubiKey (`hidraw`):** see the one-line udev rule in [docs/YUBIKEY.md](docs/YUBIKEY.md)
- **Tab completions:**
  ```sh
  eval "$(kpt completions zsh)"     # add to ~/.zshrc (after compinit)
  eval "$(kpt completions bash)"    # add to ~/.bashrc
  kpt completions fish > ~/.config/fish/completions/kpt.fish
  ```

</details>

---

## Try It in 30 Seconds

### Interactive TUI & Daily CLI

```sh
kpt ~/vault.kdbx                     # open interactive TUI (remembers last vault)
kpt verify ~/vault.kdbx              # lossless in-memory round-trip check (writes nothing)
kpt yubikeys                         # list connected YubiKeys (read-only)
kpt clip ~/vault.kdbx "GitHub"       # copy password (concealed, auto-clears in 10s)
kpt clip -t ~/vault.kdbx "GitHub"    # copy live TOTP code
kpt create ~/new.kdbx                # new vault: ChaCha20 + Argon2id (1 GiB / 8×8)
kpt resave --kdf-profile desktop ~/old.kdbx   # upgrade cipher/KDF in place
```

### Split & Recover Master Passphrases (`ssss` 0.5 compatible)

```sh
kpt ssss split -t 2 -n 3 -w vault              # split passphrase (1024-bit + XTEA diffusion)
kpt ssss split -t 2 -n 3 -s 160 -x -w yk2      # split a 20-byte YubiKey HMAC hex secret
kpt ssss combine -t 2 --clip                   # recover straight to concealed clipboard
kpt ssss combine -t 2 | kpt --pw-stdin ls ~/vault.kdbx   # pipe directly into kpt
```

### Scriptable CLI (Zero Secrets in `argv` or Env)

Pass credentials via `--pw-stdin` (refuses a TTY) or `--pw-fd N` (`N ≥ 3`). There is intentionally no `show` command — use `kpt clip` or the TUI.

```sh
printf '%s\n' "$PW" | kpt --pw-stdin ls ~/vault.kdbx
kpt --pw-fd 3 -y 2:12345678 totp ~/vault.kdbx "GitHub" 3<<<"$PW"
```

<details>
<summary>TUI keybindings (Vim default) &amp; CLI exit codes</summary>

Press **`?`** anywhere (or **`F1`** while typing) for a live, filterable help overlay. `NO_COLOR=1` enables monochrome mode.

- **Browse (`[NORMAL]`):** `j`/`k` navigate · `h`/`l`/`Tab` switch panes · `/` fuzzy search · `y`/`c` password · `u` user · `U` URL · `t` TOTP · `Enter` open · `o`/`a` add · `d` delete · `s` save · `S` cipher/KDF settings · `Ctrl-R`/`F5` reload · `L`/`Ctrl-L` lock · `q`/`:wq` quit
- **Entry (`[NORMAL]` ↔ `[INSERT]`):** `Enter`/`i` edit · `Esc` back to `[NORMAL]` (auto-remasks) · `y`/`c`/`Space` copy · `v` reveal · `H` history (`R` restore) · `u` undo · `^G`/`F5` password generator · `^O`/`F8` TOTP · `^N`/`F7` custom field · `^P`/`F6` protect · `s` save
- **Exit codes:** `0` ok · `1` error · `2` usage · `3` disk conflict (rescue copy kept) · `4` wrong key · `5` YubiKey error · `6` not found
- **Subcommands:** `open` · `ls` · `search` · `clip` · `totp` · `add` · `edit` · `rm` · `mkdir` · `generate` · `info` · `yubikeys` · `create` · `verify` · `resave` · `bench` · `ssss` (`sss`) · `completions`

</details>

---

## Performance (Apple M4, Release Build)

| Operation | Parameters | Latency |
|---|---|---|
| **Argon2id Desktop** (`kpt create` default) | `1024 MiB`, 8 iter, 8 threads, `ChaCha20` | **673 ms** open · **725 ms** save |
| **Argon2id Mobile** (`--kdf-profile mobile`) | `256 MiB`, 8 iter, 2 threads, `ChaCha20` | **347 ms** open · **367 ms** save |
| **Argon2id Legacy** (KeePassXC default) | `64 MiB`, 10 iter, 2 threads | **101 ms** open · **121 ms** save |
| **List / Fuzzy Search** | In-memory vault | **< 0.1 ms** |
| **YubiKey 5C NFC** (FW 5.8.0) | Touch-slot probe / non-HMAC reject | **~2 ms** / **~76 ms** |

---

## Status & Docs

> **Release candidate:** `kpt` has **not** undergone an independent third-party security audit — always keep offline backups and test on a copy of your vault first ([docs/USER-TEST-CHECKLIST.md](docs/USER-TEST-CHECKLIST.md)). Text-only scope: existing binary attachments are preserved byte-for-byte on save and can be viewed/deleted; add or export files in KeePassXC.

[Quick Start](docs/QUICK_START.md) · [YubiKey Guide](docs/YUBIKEY.md) · [Threat Model](docs/THREAT-MODEL.md) · [Architecture](docs/DESIGN.md) · [Security Policy](SECURITY.md) · [Licenses (GPL-3.0-or-later)](docs/LICENSES.md)
