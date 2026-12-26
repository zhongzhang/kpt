# Licensing

kpt is licensed **GPL-3.0-or-later**.

Why GPL: kpt re-implements behaviour documented by reading KeePassXC (GPL-2/3) sources — the composite-key
construction, YubiKey challenge padding, ykcore frame protocol, keyfile detection order, TOTP storage formats —
and `ssss` 0.5 (GPL-2+) wire-format compatibility (the 128 $\text{GF}(2^d)$ irreducible pentanomials, monic
polynomial layout, and XTEA diffusion layer in `src/ssss.rs`).
No KeePassXC or `ssss` code was copied; every module was written from scratch and validated against KeePassXC's
test databases/vectors and upstream `ssss` 0.5 vectors. Choosing GPL-3.0-or-later removes any doubt about
derivative-work status and matches the ecosystem (KeePassXC GPL, keepassxcr GPL-3, ssss GPL-2+).

Third-party material bundled:
- `src/words.txt` — EFF Large Wordlist for passphrases, © Electronic Frontier Foundation, licensed under
  CC BY 3.0 US (<https://creativecommons.org/licenses/by/3.0/us/>; source: <https://www.eff.org/dice>).
  Derived from KeePassXC's `share/wordlists/eff_large.wordlist` with the leading dice-roll index column stripped.
- `tests/data/*.kdbx|*.key|*.keyx`, `tests/data-xml/NewDatabase.xml` — KeePassXC test fixtures, © KeePassXC Team,
  licensed under `GPL-2.0-only OR GPL-3.0-only` (test-only; not compiled into the `kpt` binary).

Dependencies (`cargo-deny` CI `licenses ok`): MIT / Apache-2.0 / BSD-2-Clause / BSD-3-Clause / ISC / Zlib /
Unicode-3.0 / MPL-2.0 (`nucleo-matcher`). All compatible with GPL-3.0-or-later.
