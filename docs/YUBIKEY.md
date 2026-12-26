# YubiKey challenge-response (KeePassXC-compatible)

Scope: kpt uses a YubiKey (or OnlyKey in its YubiKey-compatible mode) **only** for HMAC-SHA1 challenge-response, as KeePassXC does. It never reads or uses Yubico OTP, HOTP, static passwords, FIDO2/U2F, PIV or OpenPGP, and never programs or writes a slot (enforced at both the Rust type layer and wire-level HID/PC-SC allowlists covering only `SELECT`, `GET SERIAL`, and HMAC slots 1/2); only slots that answer an HMAC-SHA1 challenge are listed. On macOS the FIDO HID interface is used purely as the transport for the same 8-byte feature-report CR frames — Yubico's own `ykcore_osx.c` (libykpers, which KeePassXC links) opens the FIDO interface first and sends feature reports over it.

> **Never run `ykman otp chalresp`, `ykman otp delete`, `ykman otp swap` or any `--generate` on the YubiKey that
> protects your vault** — it replaces the HMAC secret and locks you out of the vault for good. If kpt shows no slots,
> a timeout, or "wrong credentials", the key is not the problem to fix: check with the read-only commands below.

## What kpt sends (matches KeePassXC 2.7.x, verified against its source + test vectors)
- Composite key: `SHA256( SHA256(password) ‖ keyfile32 ‖ SHA256(HMAC-SHA1 response) )`, absent parts omitted.
- Challenge: KDBX 4 → the KDF seed (Argon2 salt / AES-KDF seed); KDBX 3.1 → the 32-byte master seed.
- Padding: always 64 bytes, PKCS#7-style (`n` bytes of value `n`); the key is configured "variable length"
  (HMAC_LT64), so it strips the trailing run of bytes equal to the last byte — reproduced exactly.
- Slot 1 → command 0x30, slot 2 → 0x38. Programmed slots are listed; a slot programmed for something else
  (Yubico OTP, static password, HOTP) is refused at once with "slot is not configured for HMAC-SHA1 challenge-response".
- **Every save re-randomizes the seed → new challenge → touch again if the slot requires touch.**

## Transports
- USB: own implementation of the ykcore 8-byte feature-report frame protocol over hidapi. Linux: OTP keyboard
  interface (usage page 0x01 / usage 0x06) via hidraw. macOS: the FIDO interface (0xF1D0/0x01) first, as Yubico's
  ykcore_osx.c and KeePassXC do, falling back to the keyboard interface if FIDO fails or is absent.
  Serial read = command 0x10 (big-endian). Touch slots: kpt waits for the key's own touch window (≈15 s, set by the YubiKey)
  with "touch your YubiKey" on screen; timeout aborts the unlock/save — **the database file is not touched**.
- NFC / PC/SC: Yubico OTP applet `A0 00 00 05 27 20 01` (then the two alternates KeePassXC tries). External NFC
  readers are always probed. A YubiKey's own USB CCID interface is also probed as a fallback when USB HID did not
  reach that key (e.g., OTP+CCID keys blocked by macOS Input Monitoring or Linux systems without hidraw udev rules).
- Up to 4 keys enumerated; keys whose serial reads 0 are skipped (as KeePassXC). If a connected YubiKey has no
  HMAC-SHA1 slot configured, `kpt yubikeys` reports the detected serial and per-slot status explicitly.

## Picking a key
`kpt yubikeys` lists `serial slot (touch|passive)`. In the TUI, pick on the unlock screen (↑/↓, F5 rescans).
CLI: `-y SLOT[:SERIAL]` (serial omitted = the only connected key; refused when several keys are plugged in). The choice (serial + slot only —
never a response or secret) is remembered per database in `~/.config/kpt/config.toml`; `--no-remember` ignores it.
If the remembered key is not connected, kpt says so and does NOT silently use another key.

## Save safety
- The session is pinned to the serial that answered at unlock; a save answered by any other serial is refused.
- Passive (no-touch) slots: before writing, kpt re-asks the key for the new seed AND for the unlock seed and
  requires identical answers — a stale/wrong response or a swapped key cannot re-key the vault.
- Touch slots: one touch per save (no second touch); protection is the serial pin plus the stale-response check
  (the same answer to a different challenge is refused). One rotating `.kpt.bak` is kept by default (`backups = N` in `config.toml`,
  `0` = none).

## Linux setup
- KeePassXC uses libusb; kpt uses hidraw, so a machine where KeePassXC works may still need this rule.
  HID access as a normal user needs a udev rule, e.g. `/etc/udev/rules.d/70-yubikey.rules`:
  `KERNEL=="hidraw*", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", TAG+="uaccess"`
  then `sudo udevadm control --reload && sudo udevadm trigger`. (Distros with `libu2f-udev`/`yubikey-manager`
  packages often ship an equivalent rule.) Symptom without it: `kpt yubikeys` prints "permission denied".
- NFC: `sudo apt install pcscd && sudo systemctl enable --now pcscd.socket`.
- Binary built with `linux-static-hidraw` (no libusb; does not detach the kernel driver).

## macOS (password + YubiKey)
- No Homebrew, Touch ID or Keychain involved. USB goes through IOKit (hidapi's `mac/hid.c`), NFC through the built-in
  PC/SC framework (CryptoTokenKit; no pcscd to install).
- Input Monitoring: macOS gates opening a *keyboard* HID interface behind Privacy & Security > Input Monitoring
  (the open fails with `0xE00002E2 not permitted`); FIDO and CCID interfaces are not gated. A YubiKey with FIDO/U2F
  enabled over USB (the factory default) is opened via its FIDO interface and **needs no permission** — the same
  route Yubico's ykcore and KeePassXC use. If FIDO is off but CCID is enabled (e.g., `0x0405` OTP+CCID), kpt falls
  back to the YubiKey's USB CCID reader via PC/SC (also no permission needed). Only an OTP-only key (`0x0401`) needs
  the keyboard interface; kpt then says "macOS blocked the YubiKey's keyboard interface (Input Monitoring)". The fix
  is either to allow your terminal app under System Settings > Privacy & Security > Input Monitoring (then quit and
  reopen the terminal) — which lets every program run in that terminal read keystrokes — or to enable FIDO or CCID.
- `macos-shared-device`: kpt opens the key shared (`kIOHIDOptionsTypeNone`, as KeePassXC), so KeePassXC and a
  browser can keep using it. Don't run an unlock in KeePassXC and kpt at the same instant (frames can interleave).
- NFC / CCID: a YubiKey on an external CCID reader works through the system PC/SC; a USB YubiKey's own CCID reader
  is used automatically as a fallback if USB HID could not reach the key. Readers needing vendor drivers are untested.
- Keys: the TUI's `F5` (rescan, alias `Ctrl-R`) and `F1` (help) need `fn` on Mac laptop keyboards unless "Use F1, F2, etc. keys as
  standard function keys" is on; in Edit Notes, `Ctrl-J` inserts a newline even when Option-as-Meta is off.
- Clipboard: copied secrets stay on this Mac (not sent to iPhone/iPad via Universal Clipboard), are marked so
  clipboard managers skip them, and are cleared without kpt ever reading the clipboard.
- Config: stored at `~/.config/kpt/config.toml` (0600, Time-Machine-excluded; respecting `$XDG_CONFIG_HOME` / `$KPT_CONFIG`, or preserving an
  existing `~/Library/Application Support/kpt/config.toml`). One `.kpt.bak` (the previous file) is kept by default (`backups = 0` turns it off); kpt never deletes
  sibling files and lists any old copies after a save, so you can keep synced folders (iCloud Drive / Dropbox) clean yourself.

## Other KeePass YubiKey schemes
Yubico's KeePass catalogue entry lists two protocols, HMAC-SHA1 challenge-response and OATH-HOTP. They are different
schemes in different clients:

| Scheme | Used by | kpt |
|---|---|---|
| KeePassXC challenge-response (HMAC-SHA1, challenge = KDF seed) | KeePassXC, KeePassium, Strongbox, KeePassDX, Keepass2Android | **supported** |
| Static-password slot (key types a password) | any client | works: it is just typing into the password field |
| KeeChallenge (KeePass 2 plugin; secret kept encrypted in `<db>.xml`, random challenge) | KeePass 2 + plugin | **not supported**; the mobile clients above don't support it either. A database protected this way cannot be opened by kpt or KeePassXC |
| OtpKeyProv (KeePass 2 plugin, OATH-HOTP codes + `<db>.otp.xml` counter state) | KeePass 2 + plugin | **out of scope**: needs a second state file kept in sync and risks lock-out |

## Checking your key without changing it (read-only)
Use only these; none of them writes to the key:
- `ykman list --serials` — which keys are connected.
- `ykman info` — model, firmware, enabled applications (OTP must be enabled over USB, and over NFC if you use NFC).
- `ykman otp info` — what each slot holds. The slot you use with KeePassXC must say "programmed"; kpt lists only
  slots that answer an HMAC-SHA1 probe, so a Yubico-OTP slot does not appear.
- `kpt yubikeys` — must list the same serial and slot.
**Never run `ykman otp chalresp`, `ykman otp delete` or `ykman otp swap` on the key that protects your vault** — that
replaces the secret and locks you out. Practise any slot programming on a spare key only.
