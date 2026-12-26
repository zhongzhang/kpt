# kpt — Design

Sections are marked **[now]** (implemented behavior) or **[target]** (planned or deferred, with rationale).

## Layers [now]

```
 main.rs ── Error::exit_code()  (0 ok, 1 generic, 2 usage, 3 conflict, 4 bad key, 5 hardware, 6 not found)
   │
 cli.rs (clap, scripting)        tui.rs (ratatui)
   │   remember_unlock ◀── shared; key assembly: cli::build_key (flags+config) | tui::try_unlock (form fields)
   │
 store.rs (open, atomic save, backups, conflict side file)   db.rs (model ops)   yubikey.rs (HID / PC-SC / mock)
   │
 format ── kdf ── crypto ── keys ── secret ── ssss ── xml
```

Rules (kept by the code today):
1. Arrows point down, except `tui` → `cli` (`KeyArgs`, `parse_yk`, `remember_unlock`, `limits`). The remember policy is shared: *remember exactly the key components that unlocked successfully, unless `--no-remember`*. Key assembly is NOT shared (review-3 correction): the CLI builds the key from flags + remembered config, the TUI from its unlock form; both feed the same `CompositeKey` builder. Unifying them would need a new `unlock.rs` layer — not done (KISS: two ~30-line call sites, no bug).
2. `keys` only knows the `ChallengeResponder` trait; only `yubikey.rs` and the front ends know a device exists.
3. Mutations go through `db` operations that keep KeePass invariants: `edit_entry` (history snapshot only when something changed — `Element::same_as`, constant-time for protected values), `delete_entry` (Recycle Bin vs permanent, ancestor-aware via `in_recycle_bin`), `rename_group` (bumps LastModificationTime), `restore_history` (pushes the current version to history first, keeps the UUID).
4. Errors are one `Error` enum; `Error::exit_code()` is the single CLI mapping and `Error::NotFound` / `BadKey` / `Conflict` / hardware variants are distinct.

## TUI structure [now]

- One `KEYMAP` table (`Ctx` × key → label/description) drives the context footer **and** the `?` help overlay (filterable, scrollable). Help can no longer disagree with the footer.
- `Theme` (NO_COLOR → mono, no dim), status `Level` (info 5 s; warn/err persist until a key).
- `TermGuard` RAII restores the terminal on every exit path; the panic hook is installed before raw mode and clears the clipboard non-blockingly.
- `App::new` / `Unlock::new` construct state without a terminal, so tests drive the real key handlers against a ratatui `TestBackend` (`tui::tests`, `tui::tests_leg`).
- Lock with an open Edit form parks the form and restores it after unlock (invariant I6 below).
- `App::writable()` guards every mutating key; read-only databases hide mutating hints.

## Session state machine [target, partly now]

```
 Locked{parked:None} ──open ok──▶ Unlocked{dirty:false} ──edit──▶ dirty:true
   ▲   ▲ resume ok && same disk bytes        │ save
   │   └──── Locked{parked:Some} ◀── lock/idle while dirty
   │                                           ▼
   │                               Saving ──ok──▶ Unlocked{dirty:false}
   │                                  └─ conflict ─▶ Conflict{side_file}
 ReadOnly{reason} (KDBX 3.1, read-only file) — never enters Saving
```

Invariants: I1 leaving Unlocked drops decrypted buffers except an explicitly parked file; I2 parked state resumes only for the same file bytes **[now]**; I3 only Saving writes the DB, a failed save restores prior state **[now]**; I4 ReadOnly cannot save **[now, `writable()`]**; I5 a second save in Conflict needs an explicit choice **[target]**; I6 an open edit is never silently dropped at lock **[now]**.

Today the states are implicit fields on `App` (`file`, `parked`, `parked_modal`, `save_pending`). Extracting them into a `Session` type with these as unit tests is **deferred**: the gain is testability of the CLI+TUI shared path, but it is a 1–2 kLOC move with no user-visible change, and the TUI was rewritten in this round — doing both in one review would make the diff unreviewable.

## Review-3 additions [now]

- **Save** (`store.rs`): stage the new file (written + fsynced, invisible) → re-hash the file on disk → rename over it only if unchanged, otherwise the staged file becomes the conflict side file. The race window is one read + hash.
- **Plaintext buffers (kpt-owned)**: `secret::WipeVec` wipes every outgrown allocation (gunzip output, XML writer, save payload, gzip); XML readers borrow from the input; `Database::drop` and DOM field edits/deletions recursively zeroize all XML tag/attribute/text nodes (`Element::wipe`). `tests/residue_canary.rs` (scanning allocator) guards both active operations and `drop(db)`. The flate2 internal window (~32 KiB) is outside kpt's control (THREAT-MODEL residual).
- **Pre-auth KDF cap & multi-threaded SIMD Argon2**: Argon2 memory ≤ 1 GiB by default (`--allow-huge-kdf` to exceed); allocation failure is an error, not an abort. Multi-lane Argon2 (`Argon2id` / `Argon2d`, ARM64 NEON `uint64x2_t` accelerated on Apple Silicon / `aarch64`) runs across deadlock-free scoped worker threads (with `FEAT_DIT` + `QOS_CLASS_USER_INTERACTIVE` enabled per worker on macOS) over a page-aligned `mmap` arena (`MADV_DONTDUMP`/`MADV_WIPEONFORK` on Linux) wiped in parallel across 64-bit words before `munmap`. New vaults default to `ChaCha20` (256-bit) + `Argon2id` (`desktop` profile: `1024 MiB, 8 iter, 8 threads`; `mobile` profile: `256 MiB, 8 iter, 2 threads`), and `kpt resave` or TUI `S` / `:settings` can upgrade cipher or KDF parameters in place.
- **macOS**: HID interface choice is a pure function (`yubikey::select_ifaces`, unit-tested): FIDO interface only, keyboard interface only for a model with no FIDO interface (avoids Input Monitoring). Clipboard uses NSPasteboard directly: current-host-only, concealed + transient, cleared by change count (never read back).
- **Config**: read-only commands no longer rewrite the config (B19).

## Deferred, with reasons

| Item | Why deferred |
|---|---|
| Split `tui.rs` (~2.7 kLOC) into `app/keymap/update/view/runtime` | Pure move along the existing section markers; still deferred in review-3 so this round's UX/security diffs stay reviewable. Gate it on identical tests + TestBackend snapshots. |
| Worker thread for unlock/save (spinner, touch countdown while KDF/YubiKey blocks) | **Won't do (review-3, KISS)**: the pre-draw text now says whether to touch the key and how long it waits; a thread adds state for little gain. |
| UUID-addressed vault API (index paths are re-resolved today) | Prerequisite for merge/undo; no current bug because paths are re-read after every mutation. |
| Per-layer typed errors, retire `Error::Other(String)` | Exit codes are already distinct. Review-3 count: 42 `Other` sites; 5 (missing attribute / TOTP) could become `NotFound` (exit 6 instead of 1) — an exit-code change, left for the owner. |
| `--debug` logging | **Dropped (review-3, KISS)**: I/O errors now name the path (`error::io_at`), which was its only concrete use; a log facility adds a dependency and a secret-leak surface. |
| Merge (KeePassXC-style, UUID + LastModificationTime, against the conflict side file) | Scope cut for this run; design only. Needs UUID identity and the Conflict state. |
| Undo | Same `Op` seam as merge. |
| Command palette, mouse, remapping, themes | **Declined (review-3, KISS)**: footer + filterable help cover discoverability; fewer interactions beat more. |

Licences: patterns (context footer from one keymap, which-key style help, status levels) are behaviour borrowed from lazygit (MIT), helix (MPL-2.0), k9s (Apache-2.0), zellij (MIT), KeePassXC (GPL-2/3); no code copied.
