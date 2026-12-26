//! Command-line interface. Secrets are never accepted in argv or the
//! environment: passwords come from the terminal, `--pw-stdin`, or `--pw-fd N`.
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{ArgAction, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use crate::config::{Config, DbPrefs};
use crate::db::{self, field, set_field};
use crate::error::{io_at, Error, Result};
use crate::kdf::{Kdf, KdfLimits};
use crate::keys::CompositeKey;
use crate::ssss;
use crate::store::OpenFile;
use crate::yubikey;
use subtle::ConstantTimeEq;

pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), env!("KPT_BUILD_META"));

#[derive(Parser, Debug)]
#[command(
    name = "kpt",
    version = VERSION,
    about = "Keyboard-first terminal client for KeePassXC databases (KDBX 4 / 3.1, YubiKey challenge-response)"
)]
pub struct Cli {
    #[command(flatten)]
    pub key: KeyArgs,
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
    /// Database to open in the TUI (default: last used)
    pub database: Option<PathBuf>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct KeyArgs {
    /// Key file
    #[arg(short = 'k', long, global = true, conflicts_with = "no_keyfile")]
    pub keyfile: Option<PathBuf>,
    /// Ignore any remembered key file for this database
    #[arg(long, global = true)]
    pub no_keyfile: bool,
    /// Do not use a password (key file / YubiKey only)
    #[arg(long, global = true, conflicts_with_all = ["pw_stdin", "pw_fd"])]
    pub no_password: bool,
    /// YubiKey challenge-response: SLOT[:SERIAL] (same syntax as keepassxc-cli -y)
    #[arg(short = 'y', long, global = true, value_name = "SLOT[:SERIAL]", conflicts_with = "no_yubikey")]
    pub yubikey: Option<String>,
    /// Ignore any remembered YubiKey for this database
    #[arg(long, global = true)]
    pub no_yubikey: bool,
    /// Ignore the remembered YubiKey / key file for this database
    #[arg(long, global = true)]
    pub no_remember: bool,
    /// Read the password from the first line of stdin
    #[arg(long, global = true, conflicts_with = "pw_fd")]
    pub pw_stdin: bool,
    /// Read the password from file descriptor N
    #[arg(long, global = true, value_name = "N")]
    pub pw_fd: Option<i32>,
    /// Raise KDF safety limits (for databases with extreme Argon2 settings)
    #[arg(long, global = true)]
    pub allow_huge_kdf: bool,
    /// TESTING ONLY: software YubiKey with this hex HMAC secret file (debug builds)
    #[cfg(debug_assertions)]
    #[arg(long, global = true, hide = true)]
    pub yubikey_mock: Option<PathBuf>,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum Shell {
    Zsh,
    Bash,
    Fish,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherArg {
    /// ChaCha20 (256-bit, constant-time software ARX; KDBX 4)
    #[value(name = "chacha20")]
    Chacha20,
    /// AES-256-CBC (hardware-accelerated on ARMv8 / AES-NI)
    #[value(name = "aes256", alias = "aes", alias = "aes-256-cbc")]
    Aes256,
    /// Twofish-256-CBC (KeePassXC compatible)
    #[value(name = "twofish", alias = "twofish-cbc")]
    Twofish,
}

impl CipherArg {
    pub fn into_outer(self) -> crate::crypto::OuterCipher {
        match self {
            CipherArg::Chacha20 => crate::crypto::OuterCipher::ChaCha20,
            CipherArg::Aes256 => crate::crypto::OuterCipher::Aes256Cbc,
            CipherArg::Twofish => crate::crypto::OuterCipher::TwofishCbc,
        }
    }
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfProfile {
    /// Hardened desktop default: 1024 MiB (1 GiB) RAM, 8 iterations, 8 threads
    Desktop,
    /// Mobile-compatible hardened preset: 256 MiB RAM, 8 iterations, 2 threads
    Mobile,
    /// Legacy KeePassXC 2.7 preset: 64 MiB RAM, 10 iterations, 2 threads
    Legacy,
}

impl KdfProfile {
    pub const fn params(self) -> (u64, u64, u32) {
        match self {
            KdfProfile::Desktop => (
                crate::kdf::DEFAULT_ARGON2_MIB,
                crate::kdf::DEFAULT_ARGON2_ITERATIONS,
                crate::kdf::DEFAULT_ARGON2_PARALLELISM,
            ),
            KdfProfile::Mobile => (256, 8, 2),
            KdfProfile::Legacy => (64, 10, 2),
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Open the interactive TUI
    Open { database: PathBuf },
    /// List entries (optionally under GROUP)
    Ls {
        database: PathBuf,
        group: Option<String>,
        /// List entries in subgroups recursively
        #[arg(short = 'R', long)]
        recursive: bool,
    },
    /// Fuzzy-search titles, usernames, URLs, tags
    Search { database: PathBuf, term: String },
    /// Copy a field to the clipboard and clear it after a timeout
    Clip {
        database: PathBuf,
        entry: String,
        /// Attribute to copy (default: Password)
        #[arg(short = 'a', long, default_value = "Password")]
        attribute: String,
        /// Copy the current TOTP code instead
        #[arg(short = 't', long)]
        totp: bool,
        timeout: Option<u64>,
    },
    /// Print the current TOTP code
    Totp { database: PathBuf, entry: String },
    /// Add an entry; password from --generate or prompted
    Add {
        database: PathBuf,
        entry: String,
        /// Entry username
        #[arg(short = 'u', long)]
        username: Option<String>,
        /// Entry URL
        #[arg(long)]
        url: Option<String>,
        /// Read notes from this file (argv is visible to other local users)
        #[arg(long = "notes-file")]
        notes_file: Option<PathBuf>,
        /// Generate a random password
        #[arg(short = 'g', long, conflicts_with = "password_prompt")]
        generate: bool,
        /// Prompt interactively for the entry password
        #[arg(short = 'p', long)]
        password_prompt: bool,
        /// Print the generated password to stdout
        #[arg(long, requires = "generate", conflicts_with = "clip")]
        print: bool,
        /// Copy the generated password to clipboard with auto-clear
        #[arg(short = 'c', long, requires = "generate")]
        clip: bool,
        /// Generated password length (4–512)
        #[arg(short = 'L', long, default_value_t = 24, value_parser = clap::value_parser!(u16).range(4..=512))]
        length: u16,
    },
    /// Edit an entry
    Edit {
        database: PathBuf,
        entry: String,
        /// New entry title
        #[arg(short = 't', long)]
        title: Option<String>,
        /// Entry username
        #[arg(short = 'u', long)]
        username: Option<String>,
        /// Entry URL
        #[arg(long)]
        url: Option<String>,
        /// Read notes from this file (argv is visible to other local users)
        #[arg(long = "notes-file")]
        notes_file: Option<PathBuf>,
        /// Generate a random password
        #[arg(short = 'g', long, conflicts_with = "password_prompt")]
        generate: bool,
        /// Prompt interactively for the entry password
        #[arg(short = 'p', long)]
        password_prompt: bool,
        /// Generated password length (4–512)
        #[arg(short = 'L', long, default_value_t = 24, value_parser = clap::value_parser!(u16).range(4..=512))]
        length: u16,
    },
    /// Delete an entry (to the recycle bin if enabled)
    Rm { database: PathBuf, entry: String },
    /// Create a group
    Mkdir { database: PathBuf, group: String },
    /// Generate a password or passphrase (no database needed)
    Generate {
        /// Length in characters (4–512; values outside are refused, not clamped)
        #[arg(short = 'L', long, default_value_t = 24, value_parser = clap::value_parser!(u16).range(4..=512))]
        length: u16,
        /// Omit punctuation symbols
        #[arg(long)]
        no_symbols: bool,
        /// Exclude visually ambiguous characters (0/O, 1/l/I)
        #[arg(long)]
        exclude_ambiguous: bool,
        /// Passphrase word count (3–40; omit count for default 10 words, ~129 bits)
        #[arg(
            short = 'w',
            long,
            num_args = 0..=1,
            default_missing_value = "10",
            value_parser = clap::value_parser!(u8).range(3..=40)
        )]
        words: Option<u8>,
        /// Copy to clipboard with auto-clear instead of printing to stdout
        #[arg(short = 'c', long)]
        clip: bool,
    },
    /// Show database format / cipher / KDF (no credentials needed)
    Info { database: PathBuf },
    /// List connected YubiKeys and HMAC-SHA1 slots
    Yubikeys,
    /// Create a new empty KDBX 4 database (defaults: ChaCha20 + hardened Argon2id)
    Create {
        database: PathBuf,
        /// Database display name
        #[arg(long, default_value = "Passwords")]
        name: String,
        /// Outer encryption cipher
        #[arg(long, value_enum, default_value_t = CipherArg::Chacha20)]
        cipher: CipherArg,
        /// Argon2id hardness preset (desktop: 1024 MiB/8x8, mobile: 256 MiB/8x2, legacy: 64 MiB/10x2)
        #[arg(long, value_enum, default_value_t = KdfProfile::Desktop)]
        kdf_profile: KdfProfile,
        /// Override Argon2id memory cost in MiB
        #[arg(long)]
        argon2_mib: Option<u64>,
        /// Override Argon2id iterations
        #[arg(long)]
        argon2_iter: Option<u64>,
        /// Override Argon2id parallelism (lanes/threads)
        #[arg(long)]
        argon2_par: Option<u32>,
    },
    /// Open, re-save to memory, re-open and compare (no write); proves round-trip fidelity
    Verify { database: PathBuf },
    /// Open and re-save (re-encrypts with fresh seeds; optionally upgrades cipher or Argon2id parameters)
    Resave {
        database: PathBuf,
        /// Switch outer encryption cipher on save
        #[arg(long, value_enum)]
        cipher: Option<CipherArg>,
        /// Upgrade KDF to an Argon2id hardness preset (desktop, mobile, legacy)
        #[arg(long, value_enum)]
        kdf_profile: Option<KdfProfile>,
        /// Override Argon2id memory cost in MiB
        #[arg(long)]
        argon2_mib: Option<u64>,
        /// Override Argon2id iterations
        #[arg(long)]
        argon2_iter: Option<u64>,
        /// Override Argon2id parallelism (lanes/threads)
        #[arg(long)]
        argon2_par: Option<u32>,
    },
    /// Benchmark open/search/save on DATABASE (writes to a temp copy only)
    Bench { database: PathBuf },
    /// Split or combine secrets using ssss 0.5-compatible Shamir's Secret Sharing
    #[command(visible_alias = "sss")]
    Ssss {
        #[command(subcommand)]
        action: SsssCmd,
    },
    /// Print shell tab-completion script (zsh, bash, fish)
    Completions {
        /// Target shell
        shell: Shell,
    },
}

fn parse_ssss_security(s: &str) -> std::result::Result<u16, String> {
    let v: u16 = s.parse().map_err(|_| format!("invalid security level '{s}'"))?;
    if !ssss::degree_valid(usize::from(v)) {
        return Err(format!(
            "security level must be a multiple of 8 in {}..={}",
            ssss::MIN_DEGREE,
            ssss::MAX_DEGREE
        ));
    }
    Ok(v)
}

#[derive(Subcommand, Debug)]
pub enum SsssCmd {
    /// Split a secret into ssss 0.5-compatible shares (defaults to 1024-bit max ssss security)
    Split {
        /// Minimum number of shares required to reconstruct (2–255)
        #[arg(short = 't', long, value_parser = clap::value_parser!(u16).range(2..=255))]
        threshold: u16,
        /// Total number of shares to generate (threshold–1024)
        #[arg(short = 'n', long, value_parser = clap::value_parser!(u16).range(2..=1024))]
        shares: u16,
        /// Security level in bits (multiple of 8 in 8..=1024; default: 1024, max ssss 0.5 compatible)
        #[arg(short = 's', long, default_value_t = 1024, value_parser = parse_ssss_security)]
        security: u16,
        /// Optional label prefix prepended to each share (no hyphens or whitespace)
        #[arg(short = 'w', long)]
        token: Option<String>,
        /// Treat input secret as hexadecimal instead of text
        #[arg(short = 'x', long)]
        hex: bool,
        /// Disable the XTEA diffusion layer (must match on combine)
        #[arg(short = 'D', long)]
        no_diffusion: bool,
        /// Suppress informational notes on stderr
        #[arg(short = 'q', long)]
        quiet: bool,
    },
    /// Combine ssss 0.5-compatible shares to recover a secret
    Combine {
        /// Threshold number of shares required (2–255)
        #[arg(short = 't', long, value_parser = clap::value_parser!(u16).range(2..=255))]
        threshold: u16,
        /// Output reconstructed secret as lowercase hexadecimal
        #[arg(short = 'x', long)]
        hex: bool,
        /// Disable the XTEA diffusion layer (must match split)
        #[arg(short = 'D', long)]
        no_diffusion: bool,
        /// Copy reconstructed secret to clipboard with auto-clear instead of printing to stdout
        #[arg(short = 'c', long)]
        clip: bool,
        /// Suppress informational prompts/notes on stderr
        #[arg(short = 'q', long)]
        quiet: bool,
    },
}

pub fn read_password(args: &KeyArgs, prompt: &str) -> Result<Option<Zeroizing<String>>> {
    if args.no_password {
        return Ok(None);
    }
    if args.pw_stdin {
        if std::io::stdin().is_terminal() {
            return Err(Error::Other(
                "--pw-stdin refuses to read from a terminal (it would echo); omit it to get a hidden prompt".into(),
            ));
        }
        return read_line_fd(0).map(Some);
    }
    if let Some(fd) = args.pw_fd {
        if fd < 3 {
            return Err(Error::Other("--pw-fd must be >= 3".into()));
        }
        if unsafe { libc::isatty(fd) } == 1 {
            return Err(Error::Other(
                "--pw-fd refuses a terminal (it would echo); omit it to get a hidden prompt".into(),
            ));
        }
        return read_line_fd(fd).map(Some);
    }
    prompt_password_tty(prompt).map(Some)
}

#[cfg(unix)]
fn prompt_password_tty(prompt: &str) -> Result<Zeroizing<String>> {
    use std::os::unix::io::AsRawFd;
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| Error::Other(format!("cannot read password: {e}")))?;
    let fd = tty.as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(Error::Other(format!("cannot read password: {}", std::io::Error::last_os_error())));
    }
    struct TermiosGuard {
        fd: i32,
        orig: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }
    crate::clipboard::install_signal_handlers();
    let mut hidden = orig;
    hidden.c_lflag &= !libc::ECHO;
    hidden.c_lflag |= libc::ECHONL;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
        return Err(Error::Other(format!("cannot read password: {}", std::io::Error::last_os_error())));
    }
    let _guard = TermiosGuard { fd, orig };
    let safe_prompt = term_safe_line(prompt, true);
    tty.write_all(safe_prompt.as_bytes()).map_err(|e| Error::Other(format!("cannot read password: {e}")))?;
    tty.flush().map_err(|e| Error::Other(format!("cannot read password: {e}")))?;
    let res = read_line_fd(fd);
    if res.is_err() && crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
        let _ = tty.write_all(b"\n");
        let _ = tty.flush();
    }
    res
}

#[cfg(not(unix))]
fn prompt_password_tty(_prompt: &str) -> Result<Zeroizing<String>> {
    Err(Error::Other("interactive password prompt requires Unix; use --pw-stdin or --pw-fd".into()))
}

fn read_line_fd(fd: i32) -> Result<Zeroizing<String>> {
    Ok(read_line_fd_opt(fd)?.unwrap_or_else(|| Zeroizing::new(String::new())))
}

fn read_line_fd_opt(fd: i32) -> Result<Option<Zeroizing<String>>> {
    let mut v = crate::secret::WipeVec::with_capacity(1024);
    let mut saw_byte = false;
    loop {
        if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::Other("interrupted".into()));
        }
        let mut b = 0u8;
        let n = unsafe { libc::read(fd, &mut b as *mut u8 as *mut libc::c_void, 1) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                if crate::clipboard::STOP.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(Error::Other("interrupted".into()));
                }
                continue;
            }
            return Err(e.into());
        }
        if n == 0 {
            if !saw_byte {
                return Ok(None);
            }
            break;
        }
        saw_byte = true;
        if b == b'\n' {
            break;
        }
        if v.len() >= 64 * 1024 {
            return Err(Error::Limit("input line longer than 64 KiB".into()));
        }
        v.push(b);
    }
    while v.last() == Some(&b'\r') {
        let new_len = v.len() - 1;
        v.truncate(new_len);
    }
    let mut raw = v.into_zeroizing();
    let s = String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
        let mut b = e.into_bytes();
        zeroize::Zeroize::zeroize(&mut b);
        Error::Other("input is not valid UTF-8".into())
    })?;
    Ok(Some(Zeroizing::new(s)))
}

fn prompt_secret_confirm(prompt: &str) -> Result<Zeroizing<String>> {
    let a = prompt_password_tty(prompt)?;
    let b = prompt_password_tty("Repeat: ")?;
    if a.len() != b.len() || !bool::from(a.as_bytes().ct_eq(b.as_bytes())) {
        return Err(Error::Other("secrets do not match".into()));
    }
    Ok(a)
}

#[cfg(unix)]
fn read_shares_interactive(threshold: usize, quiet: bool) -> Result<Vec<Zeroizing<String>>> {
    use std::os::unix::io::AsRawFd;
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| Error::Other(format!("cannot open terminal for share input: {e}")))?;
    let fd = tty.as_raw_fd();
    crate::clipboard::install_signal_handlers();
    let mut lines = Vec::with_capacity(threshold);
    while lines.len() < threshold {
        if !quiet {
            let prompt = format!("Share [{}/{}]: ", lines.len() + 1, threshold);
            tty.write_all(prompt.as_bytes()).map_err(|e| Error::Other(format!("terminal write failed: {e}")))?;
            tty.flush().map_err(|e| Error::Other(format!("terminal flush failed: {e}")))?;
        }
        let Some(line) = read_line_fd_opt(fd)? else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        lines.push(line);
    }
    Ok(lines)
}

#[cfg(not(unix))]
fn read_shares_interactive(_threshold: usize, _quiet: bool) -> Result<Vec<Zeroizing<String>>> {
    Err(Error::Other("interactive share input requires Unix; pipe shares via stdin".into()))
}

fn read_shares_stdin() -> Result<Vec<Zeroizing<String>>> {
    let mut lines = Vec::new();
    while let Some(line) = read_line_fd_opt(0)? {
        if line.trim().is_empty() {
            continue;
        }
        if lines.len() >= ssss::MAX_SHARES {
            return Err(Error::Limit(format!("too many shares on stdin (max {})", ssss::MAX_SHARES)));
        }
        lines.push(line);
    }
    Ok(lines)
}

pub fn parse_yk(spec: &str) -> Result<(u8, u32)> {
    let (s, ser) = spec.split_once(':').unwrap_or((spec, "0"));
    let slot: u8 = s.trim().parse().map_err(|_| Error::Other("Invalid YubiKey slot".into()))?;
    if slot != 1 && slot != 2 {
        return Err(Error::Other("Invalid YubiKey slot".into()));
    }
    let serial: u32 = ser.trim().parse().map_err(|_| Error::Other("Invalid YubiKey serial".into()))?;
    Ok((slot, serial))
}

/// Touch requirement (and unique discovered serial when `serial == 0`) of the
/// chosen slot as enumerated, so passive slots get the save-time re-check and
/// `-y <slot>` remembers the real serial instead of `0`.
fn cli_touch_and_serial(serial: u32, slot: u8) -> (Option<bool>, Option<u32>) {
    let (slots, _) = yubikey::enumerate();
    let m: Vec<_> = slots.iter().filter(|k| k.slot == slot && (serial == 0 || k.serial == serial)).collect();
    if m.len() == 1 {
        (m[0].touch, (m[0].serial != 0).then_some(m[0].serial))
    } else {
        (None, None)
    }
}

fn read_header_prefix(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = crate::fsio::open_read_nonblocking(path).map_err(io_at(path))?;
    let meta = f.metadata().map_err(io_at(path))?;
    if !meta.is_file() {
        return Err(Error::Other(format!("{} is not a regular file", path.display())));
    }
    let cap = usize::try_from(meta.len()).unwrap_or(limit).min(limit);
    let mut buf = Vec::with_capacity(cap);
    f.take(limit as u64).read_to_end(&mut buf).map_err(io_at(path))?;
    Ok(buf)
}

fn read_notes_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut raw = crate::fsio::read_bounded_file(path, db::MAX_ATTACHMENT_BYTES)?;
    let s = String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
        let mut b = e.into_bytes();
        zeroize::Zeroize::zeroize(&mut b);
        Error::Other(format!("{} is not valid UTF-8", path.display()))
    })?;
    Ok(Zeroizing::new(s))
}

fn touch_prompt() -> yubikey::TouchPrompt {
    Box::new(|waiting| {
        if waiting {
            eprintln!("Please present or touch your YubiKey to continue.");
        } else {
            eprintln!("YubiKey touched — working…");
        }
    })
}

pub fn build_key(
    db: &Path,
    args: &KeyArgs,
    cfg: &Config,
    password: Option<&str>,
    used: &mut DbPrefs,
    probe_touch: bool,
) -> Result<CompositeKey> {
    let mut prefs = if args.no_remember { DbPrefs::default() } else { cfg.prefs(db) };
    if args.no_keyfile {
        prefs.keyfile = None;
    }
    if args.no_yubikey {
        prefs.yubikey_slot = None;
        prefs.yubikey_serial = None;
    }
    let keyfile = args.keyfile.clone().or(prefs.keyfile.clone());
    let yk = match &args.yubikey {
        Some(s) => Some(parse_yk(s)?),
        None => prefs.yubikey_slot.map(|s| (s, prefs.yubikey_serial.unwrap_or(0))),
    };
    #[cfg(debug_assertions)]
    let has_mock = args.yubikey_mock.is_some();
    #[cfg(not(debug_assertions))]
    let has_mock = false;
    let has_other_factor = keyfile.is_some() || yk.is_some() || has_mock;
    let mut k = CompositeKey::new();
    if let Some(p) = password {
        if !p.is_empty() || !has_other_factor {
            k = k.with_password(p.as_bytes());
        }
    }
    if let Some(kf) = &keyfile {
        k = k.with_keyfile(kf)?;
    }
    #[cfg(debug_assertions)]
    if let Some(m) = &args.yubikey_mock {
        let hexs = std::fs::read_to_string(m).map_err(io_at(m))?;
        let secret = hex::decode(hexs.trim()).map_err(|_| Error::Other("mock secret not hex".into()))?;
        return Ok(k.with_responder(Box::new(yubikey::MockYubiKey::new(&secret, true))));
    }
    let mut resolved_serial = yk.map(|(_, serial)| serial).filter(|&s| s != 0);
    if let Some((slot, serial)) = yk {
        let touch = if probe_touch {
            let (t, found_s) = cli_touch_and_serial(serial, slot);
            if resolved_serial.is_none() {
                resolved_serial = found_s;
            }
            t
        } else {
            None
        };
        k = k.with_responder(Box::new(yubikey::HardwareKey::new(
            resolved_serial.unwrap_or(serial),
            slot,
            touch,
            Some(touch_prompt()),
        )));
    }
    prefs.keyfile = keyfile.as_ref().and_then(|p| std::fs::canonicalize(p).ok());
    prefs.yubikey_slot = yk.map(|(slot, _)| slot);
    prefs.yubikey_serial = resolved_serial;
    *used = prefs;
    Ok(k)
}

pub fn remember_unlock(db: &Path, args: &KeyArgs, cfg: &mut Config, used: DbPrefs) {
    remember_unlock_opts(db, args, cfg, used, true);
}

fn remember_unlock_opts(db: &Path, args: &KeyArgs, cfg: &mut Config, mut used: DbPrefs, update_last_db: bool) {
    if args.no_remember {
        return;
    }
    if used.yubikey_slot.is_some() && used.yubikey_serial.is_none() {
        let prev = cfg.prefs(db);
        if prev.yubikey_slot == used.yubikey_slot && prev.yubikey_serial.is_some() {
            used.yubikey_serial = prev.yubikey_serial;
        } else {
            used.yubikey_slot = None;
        }
    }
    let last = if update_last_db || cfg.last_db.is_none() {
        std::fs::canonicalize(db).ok()
    } else {
        cfg.last_db.clone()
    };
    if cfg.prefs(db) == used && cfg.last_db == last {
        return;
    }
    cfg.set_prefs(db, used);
    cfg.last_db = last;
    cfg.save();
}

fn save(f: &mut OpenFile, cfg: &Config) -> Result<()> {
    f.save_with_backups(cfg.backups)?;
    let err_tty = std::io::stderr().is_terminal();
    let note = f.save_note(cfg.backups);
    if !note.is_empty() {
        eprintln!("kpt: {}", term_safe_line(&note, err_tty));
        let stale = f.stale_copies(cfg.backups);
        if stale.len() > 1 {
            let names: Vec<String> = stale
                .iter()
                .take(10)
                .map(|p| {
                    let n = p.file_name().map_or_else(|| p.display().to_string(), |s| s.to_string_lossy().into_owned());
                    term_safe_line(&n, err_tty).into_owned()
                })
                .collect();
            let extra = if stale.len() > 10 { format!(" (+{} more)", stale.len() - 10) } else { String::new() };
            eprintln!("kpt:   untouched files: {}{extra}", names.join(", "));
        }
        if stale.iter().any(|p| {
            let n = p.file_name().unwrap_or_default().to_string_lossy();
            n.ends_with(".tmp") || n.contains(".kpt-conflict-")
        }) {
            eprintln!("kpt:   note: .tmp / .kpt-conflict-* files may hold unsaved edits — inspect before deleting");
        }
    }
    Ok(())
}

pub fn limits(args: &KeyArgs) -> KdfLimits {
    let mut l = KdfLimits::default();
    if args.allow_huge_kdf {
        l.max_argon2_memory = 64 << 30;
        l.max_iterations = 1 << 32;
        l.max_aes_rounds = 1 << 40;
        l.max_argon2_cost_mib_iters = u64::MAX;
    }
    l
}

fn build_argon2_kdf(
    mib: u64,
    iterations: u64,
    parallelism: u32,
    id: bool,
    version: u32,
    lim: &KdfLimits,
) -> Result<Kdf> {
    if mib == 0 {
        return Err(Error::Other("--argon2-mib must be >= 1".into()));
    }
    let memory = mib.checked_mul(1 << 20).ok_or_else(|| Error::Other("--argon2-mib too large".into()))?;
    let kdf = Kdf::Argon2 { id, memory, iterations, parallelism, version };
    kdf.check_limits(lim)?;
    Ok(kdf)
}

pub(crate) fn preflight_key_args(args: &KeyArgs) -> Result<()> {
    if let Some(s) = &args.yubikey {
        parse_yk(s)?;
    }
    if let Some(kf) = &args.keyfile {
        let meta = std::fs::metadata(kf).map_err(io_at(kf))?;
        if !meta.is_file() {
            return Err(Error::Other(format!("{} is not a regular file", kf.display())));
        }
        if meta.len() == 0 {
            return Err(Error::KeyFile("key file is empty".into()));
        }
    }
    if let Some(fd) = args.pw_fd {
        if fd < 3 {
            return Err(Error::Other("--pw-fd must be >= 3".into()));
        }
    }
    Ok(())
}

fn preflight_db_readable(db: &Path) -> Result<()> {
    let meta = std::fs::metadata(db).map_err(io_at(db))?;
    if !meta.is_file() {
        return Err(Error::Other(format!("{} is not a regular file", db.display())));
    }
    Ok(())
}

pub fn unlock(db: &Path, args: &KeyArgs, cfg: &mut Config) -> Result<OpenFile> {
    unlock_opts(db, args, cfg, false, false)
}

fn unlock_rw(db: &Path, args: &KeyArgs, cfg: &mut Config) -> Result<OpenFile> {
    unlock_opts(db, args, cfg, true, true)
}

fn unlock_opts(
    db: &Path,
    args: &KeyArgs,
    cfg: &mut Config,
    probe_touch: bool,
    update_last_db: bool,
) -> Result<OpenFile> {
    let (f, used) = unlock_as_opts(db, db, args, cfg, probe_touch)?;
    remember_unlock_opts(db, args, cfg, used, update_last_db);
    Ok(f)
}

fn unlock_as_opts(
    file: &Path,
    prefs_for: &Path,
    args: &KeyArgs,
    cfg: &Config,
    probe_touch: bool,
) -> Result<(OpenFile, DbPrefs)> {
    preflight_key_args(args)?;
    preflight_db_readable(file)?;
    let pw = read_password(args, &format!("Password for {}: ", prefs_for.display()))?;
    let mut used = DbPrefs::default();
    let key = build_key(prefs_for, args, cfg, pw.as_deref().map(|s| s.as_str()), &mut used, probe_touch)?;
    drop(pw);
    let f = OpenFile::open(file, key, &limits(args))?;
    if used.yubikey_slot.is_some() {
        if let Some(serial) = f.db.key.pinned_yubikey_serial() {
            used.yubikey_serial = Some(serial);
        }
    }
    Ok((f, used))
}

fn prompt_new_password() -> Result<Zeroizing<String>> {
    let a = prompt_password_tty("New password: ")?;
    let b = prompt_password_tty("Repeat: ")?;
    if *a != *b {
        return Err(Error::Other("passwords do not match".into()));
    }
    Ok(a)
}

/// Escapes C0/C1 control characters (ESC, OSC 52, CSI ...), newlines and bidi
/// overrides so database text printed to a terminal (ls/search rows, messages)
/// cannot drive the terminal (set the clipboard, retitle, spoof output) or forge
/// an extra output line. Used only when stdout is a TTY; pipes get raw bytes,
/// like keepassxc-cli.
pub fn term_safe_line(s: &str, tty: bool) -> std::borrow::Cow<'_, str> {
    let bad = |c: char| {
        (c.is_control() && c != '\t')
            || matches!(c,
                '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
    };
    if !tty || !s.chars().any(bad) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if bad(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

fn require_name(kind: &str, name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(Error::Other(format!("{kind} name must not be empty")));
    }
    Ok(())
}

fn split_entry_path(spec: &str) -> (String, String) {
    let t = spec.trim_matches('/');
    match t.rsplit_once('/') {
        Some((g, e)) => (g.to_string(), e.to_string()),
        None => (String::new(), t.to_string()),
    }
}

pub fn run(cli: Cli) -> Result<i32> {
    let mut cfg = Config::load();
    if cfg.broken {
        let detail = cfg
            .broken_detail()
            .map(|d| format!(" ({})", term_safe_line(d, std::io::stderr().is_terminal())))
            .unwrap_or_default();
        eprintln!("kpt: warning: config file did not parse{detail}; using defaults with backups = 0 and leaving it untouched");
    }
    let tty = std::io::stdout().is_terminal();
    let t = |x: &str| term_safe_line(x, tty).into_owned();
    let Some(cmd) = cli.cmd else {
        let db = cli
            .database
            .or(cfg.last_db.clone())
            .ok_or_else(|| Error::Other("usage: kpt <database.kdbx>  (see kpt --help)".into()))?;
        return crate::tui::run(&db, &cli.key, &mut cfg).map(|_| 0);
    };
    match cmd {
        Cmd::Open { database } => return crate::tui::run(&database, &cli.key, &mut cfg).map(|_| 0),
        Cmd::Bench { database } => return crate::bench::run(&database, &cli.key, &cfg),
        _ => {}
    }
    let out = std::io::stdout();
    let mut out = out.lock();
    match cmd {
        Cmd::Open { .. } | Cmd::Bench { .. } => unreachable!(),
        Cmd::Generate { length, no_symbols, exclude_ambiguous, words, clip } => {
            let p = match words {
                Some(w) => crate::gen::passphrase(usize::from(w), " "),
                None => crate::gen::password(&crate::gen::Opts {
                    len: usize::from(length),
                    symbols: !no_symbols,
                    exclude_ambiguous,
                    ..Default::default()
                }),
            };
            if clip {
                drop(out);
                let secs = cfg.clipboard_seconds.clamp(1, 3600);
                crate::clipboard::copy_and_wait_with(p, secs, || {
                    eprintln!("Copied generated secret to clipboard; clearing in {secs}s. Keep kpt running until then.");
                })
                .map_err(Error::Other)?;
                eprintln!("Clipboard cleared.");
            } else {
                writeln!(out, "{}", *p)?;
            }
            Ok(0)
        }
        Cmd::Yubikeys => {
            let (keys, errs) = yubikey::enumerate();
            for k in &keys {
                writeln!(out, "{}   (use: -y {}:{})", t(&k.label()), k.slot, k.serial)?;
            }
            for e in errs {
                eprintln!("note: {}", term_safe_line(&e, std::io::stderr().is_terminal()));
            }
            if keys.is_empty() {
                eprintln!("No YubiKey with an HMAC-SHA1 slot found.");
                return Ok(1);
            }
            Ok(0)
        }
        Cmd::Info { database } => {
            let data = read_header_prefix(&database, crate::format::MAX_HEADER_TOTAL + 64)?;
            let (maj, min, c, k) = crate::format::probe(&data)?;
            writeln!(
                out,
                "Format: KDBX {maj}.{min}{}\nCipher: {}\nKDF:    {}",
                if maj < 4 { " (read-only in kpt)" } else { "" },
                c.name(),
                k.describe()
            )?;
            Ok(0)
        }
        Cmd::Create { database, name, cipher, kdf_profile, argon2_mib, argon2_iter, argon2_par } => {
            preflight_key_args(&cli.key)?;
            if std::fs::symlink_metadata(&database).is_ok() {
                return Err(Error::Other(format!("{} already exists", database.display())));
            }
            let (def_mib, def_iter, def_par) = kdf_profile.params();
            let mib = argon2_mib.unwrap_or(def_mib);
            let iter = argon2_iter.unwrap_or(def_iter);
            let par = argon2_par.unwrap_or(def_par);
            let kdf = build_argon2_kdf(mib, iter, par, true, 0x13, &limits(&cli.key))?;
            let interactive_pw = !cli.key.no_password && !cli.key.pw_stdin && cli.key.pw_fd.is_none();
            let pw = if cli.key.no_password {
                None
            } else if !interactive_pw {
                read_password(&cli.key, "")?
            } else {
                Some(prompt_new_password()?)
            };
            if let Some(p) = &pw {
                if p.is_empty() {
                    return Err(Error::Other(
                        "refusing to create a database with an empty password (pass --no-password for keyfile/YubiKey-only)"
                            .into(),
                    ));
                }
            }
            if interactive_pw {
                if let Some(p) = &pw {
                    let est = crate::gen::estimate_passphrase_bits(p);
                    if est < crate::gen::RECOMMENDED_MIN_BITS {
                        eprintln!(
                            "note: passphrase looks under ~{:.0} bits (~{est:.0} bits est.); consider `kpt generate -w {}` (~{:.0} bits) for quantum/AI margin",
                            crate::gen::RECOMMENDED_MIN_BITS,
                            crate::gen::DEFAULT_PASSPHRASE_WORDS,
                            crate::gen::passphrase_entropy_bits(crate::gen::DEFAULT_PASSPHRASE_WORDS),
                        );
                    }
                }
            }
            let mut used = DbPrefs::default();
            let mut create_args = cli.key.clone();
            create_args.no_remember = true;
            let key = build_key(&database, &create_args, &cfg, pw.as_deref().map(|s| s.as_str()), &mut used, true)?;
            drop(pw);
            if key.is_empty() {
                return Err(Error::Other("refusing to create a database with no key".into()));
            }
            let pinned_serial = crate::store::create_new_with_cipher(&database, &name, key, cipher.into_outer(), kdf)?;
            if used.yubikey_slot.is_some() {
                if let Some(s) = pinned_serial {
                    used.yubikey_serial = Some(s);
                }
            }
            remember_unlock(&database, &cli.key, &mut cfg, used);
            writeln!(out, "Created {}", t(&database.display().to_string()))?;
            Ok(0)
        }
        Cmd::Ls { database, group, recursive } => {
            let f = unlock(&database, &cli.key, &mut cfg)?;
            let g = f.db.resolve_group(group.as_deref().unwrap_or(""))?;
            for gr in f.db.groups() {
                if gr.path.len() == g.len() + 1 && gr.path.starts_with(&g) {
                    writeln!(out, "{}/", t(&gr.name))?;
                }
            }
            let es = if recursive { f.db.entries_recursive(&g, false) } else { f.db.entries(Some(&g), false) };
            for e in es {
                let title = if e.title_protected { "••••••••" } else { e.title.as_str() };
                if recursive && !e.group_path.is_empty() {
                    writeln!(out, "{}/{}", t(&e.group_path), t(title))?;
                } else {
                    writeln!(out, "{}", t(title))?;
                }
            }
            Ok(0)
        }
        Cmd::Search { database, term } => {
            let f = unlock(&database, &cli.key, &mut cfg)?;
            let es = f.db.entries(None, false);
            for i in crate::search::rank(&es, &term) {
                let e = &es[i];
                let title = if e.title_protected { "••••••••" } else { e.title.as_str() };
                writeln!(
                    out,
                    "{}",
                    t(&if e.group_path.is_empty() { title.to_string() } else { format!("{}/{title}", e.group_path) })
                )?;
            }
            Ok(0)
        }
        Cmd::Totp { database, entry } => {
            let f = unlock(&database, &cli.key, &mut cfg)?;
            let p = f.db.resolve_entry(&entry)?;
            let t = crate::totp::Totp::from_entry(f.db.entry(&p).unwrap())
                .ok_or_else(|| Error::Other("entry has no TOTP".into()))?;
            writeln!(out, "{}", t.now().0.as_str())?;
            Ok(0)
        }
        Cmd::Clip { database, entry, attribute, totp, timeout } => {
            let f = unlock(&database, &cli.key, &mut cfg)?;
            let p = f.db.resolve_entry(&entry)?;
            let e = f.db.entry(&p).unwrap();
            let v: Zeroizing<String> = if totp {
                crate::totp::Totp::from_entry(e).ok_or_else(|| Error::Other("entry has no TOTP".into()))?.now().0
            } else {
                let raw_v = field(e, &attribute).ok_or_else(|| Error::Other(format!("no attribute '{attribute}'")))?;
                f.db.resolve_field_ref(e, &raw_v)
            };
            drop(f);
            if v.is_empty() {
                return Err(Error::Other(format!("attribute '{attribute}' is empty")));
            }
            let secs = timeout.unwrap_or(cfg.clipboard_seconds).clamp(1, 3600);
            drop(out);
            crate::clipboard::copy_and_wait_with(v, secs, || {
                eprintln!("Copied to clipboard; clearing in {secs}s. Keep kpt running until then.");
            })
            .map_err(Error::Other)?;
            eprintln!("Clipboard cleared.");
            Ok(0)
        }
        Cmd::Add { database, entry, username, url, notes_file, generate, password_prompt, print, clip, length } => {
            let (gpath, title) = split_entry_path(&entry);
            require_name("entry", &title)?;
            let notes: Option<Zeroizing<String>> = match notes_file {
                Some(p) => Some(read_notes_file(&p)?),
                None => None,
            };
            let mut f = unlock_rw(&database, &cli.key, &mut cfg)?;
            let g = f.db.resolve_group(&gpath)?;
            let pw: Zeroizing<String> = if generate {
                crate::gen::password(&crate::gen::Opts { len: usize::from(length), ..Default::default() })
            } else if password_prompt {
                prompt_new_password()?
            } else {
                Zeroizing::new(String::new())
            };
            let fields = vec![
                ("Title", title.as_str()),
                ("UserName", username.as_deref().unwrap_or("")),
                ("Password", pw.as_str()),
                ("URL", url.as_deref().unwrap_or("")),
                ("Notes", notes.as_deref().map(|s| s.as_str()).unwrap_or("")),
            ];
            f.db.add_entry(&g, &fields)?;
            save(&mut f, &cfg)?;
            if print {
                writeln!(out, "{}", pw.as_str())?;
            } else {
                writeln!(out, "Added entry {}", t(&entry))?;
            }
            if clip {
                drop(f);
                drop(out);
                let secs = cfg.clipboard_seconds.clamp(1, 3600);
                crate::clipboard::copy_and_wait_with(pw, secs, || {
                    eprintln!("Copied generated password to clipboard; clearing in {secs}s. Keep kpt running until then.");
                })
                .map_err(Error::Other)?;
                eprintln!("Clipboard cleared.");
            }
            Ok(0)
        }
        Cmd::Edit { database, entry, title, username, url, notes_file, generate, password_prompt, length } => {
            let notes: Option<Zeroizing<String>> = match notes_file {
                Some(p) => Some(read_notes_file(&p)?),
                None => None,
            };
            let mut f = unlock_rw(&database, &cli.key, &mut cfg)?;
            let p = f.db.resolve_entry(&entry)?;
            let pw: Option<Zeroizing<String>> = if generate {
                Some(crate::gen::password(&crate::gen::Opts { len: usize::from(length), ..Default::default() }))
            } else if password_prompt {
                Some(prompt_new_password()?)
            } else {
                None
            };
            let changed = f.db.edit_entry(&p, |e, d| {
                let mut put = |k: &str, v: &Option<String>| {
                    if let Some(v) = v {
                        set_field(e, k, v, db::field_is_protected(e, k) || d.protect_default(k))
                    }
                };
                put("Title", &title);
                put("UserName", &username);
                put("URL", &url);
                if let Some(n) = &notes {
                    set_field(e, "Notes", n, db::field_is_protected(e, "Notes") || d.protect_default("Notes"));
                }
                if let Some(pw) = &pw {
                    set_field(
                        e,
                        "Password",
                        pw,
                        db::field_is_protected(e, "Password") || d.protect_default("Password"),
                    );
                }
            })?;
            if !changed {
                writeln!(out, "No changes to {}", t(&entry))?;
                return Ok(0);
            }
            save(&mut f, &cfg)?;
            writeln!(out, "Edited entry {}", t(&entry))?;
            Ok(0)
        }
        Cmd::Rm { database, entry } => {
            let mut f = unlock_rw(&database, &cli.key, &mut cfg)?;
            let p = f.db.resolve_entry(&entry)?;
            let perm = f.db.delete_entry(&p)?;
            f.db.compact_binaries();
            save(&mut f, &cfg)?;
            writeln!(out, "{} {}", if perm { "Deleted" } else { "Recycled" }, t(&entry))?;
            Ok(0)
        }
        Cmd::Mkdir { database, group } => {
            let (parent, name) = split_entry_path(&group);
            require_name("group", &name)?;
            let mut f = unlock_rw(&database, &cli.key, &mut cfg)?;
            let pg = f.db.resolve_group(&parent)?;
            f.db.add_group(&pg, &name)?;
            save(&mut f, &cfg)?;
            writeln!(out, "Added group {}", t(&group))?;
            Ok(0)
        }
        Cmd::Verify { database } => {
            let mut f = unlock(&database, &cli.key, &mut cfg)?;
            let (bytes, tr) = f.db.save_kdbx4_verified()?;
            f.db.verify_bytes(&bytes, &tr)?;
            writeln!(
                out,
                "OK: round-trip of {} is lossless ({} entries, {} attachments)",
                t(&database.display().to_string()),
                f.db.entries(None, true).len(),
                f.db.binaries.len()
            )?;
            Ok(0)
        }
        Cmd::Resave { database, cipher, kdf_profile, argon2_mib, argon2_iter, argon2_par } => {
            let mut f = unlock_rw(&database, &cli.key, &mut cfg)?;
            if let Some(c) = cipher {
                f.db.set_cipher(c.into_outer());
            }
            if kdf_profile.is_some() || argon2_mib.is_some() || argon2_iter.is_some() || argon2_par.is_some() {
                let (base_mib, base_iter, base_par, id, ver) = match kdf_profile {
                    Some(p) => {
                        let (m, i, par) = p.params();
                        (m, i, par, true, 0x13)
                    }
                    None => match f.db.header.kdf {
                        Kdf::Argon2 { id, memory, iterations, parallelism, version } => {
                            (memory.div_ceil(1 << 20).max(1), iterations, parallelism, id, version)
                        }
                        Kdf::Aes { .. } => {
                            let (m, i, par) = KdfProfile::Desktop.params();
                            (m, i, par, true, 0x13)
                        }
                    },
                };
                let new_kdf = build_argon2_kdf(
                    argon2_mib.unwrap_or(base_mib),
                    argon2_iter.unwrap_or(base_iter),
                    argon2_par.unwrap_or(base_par),
                    id,
                    ver,
                    &limits(&cli.key),
                )?;
                f.db.set_kdf(new_kdf);
            }
            save(&mut f, &cfg)?;
            let bak_note = if cfg.backups > 0
                && f.kept_copy.is_none()
                && std::fs::symlink_metadata(f.backup_path()).is_ok_and(|m| m.is_file())
            {
                format!(" (backup {})", t(&f.backup_path().display().to_string()))
            } else {
                String::new()
            };
            writeln!(
                out,
                "Saved {} [{} · {}]{bak_note}",
                t(&database.display().to_string()),
                f.db.header.cipher.name(),
                f.db.header.kdf.describe(),
            )?;
            Ok(0)
        }
        Cmd::Ssss { action } => match action {
            SsssCmd::Split { threshold, shares, security, token, hex, no_diffusion, quiet } => {
                if cli.key.no_password {
                    return Err(Error::Other("--no-password cannot be used with ssss split".into()));
                }
                if let Some(fd) = cli.key.pw_fd {
                    if fd < 3 {
                        return Err(Error::Other("--pw-fd must be >= 3".into()));
                    }
                }
                let t_num = usize::from(threshold);
                let n_num = usize::from(shares);
                let deg = usize::from(security);
                if n_num < t_num {
                    return Err(Error::Other(format!(
                        "share count (-n {n_num}) must be >= threshold (-t {t_num})"
                    )));
                }
                let field = ssss::GfField::new(deg)?;
                let max_n = usize::try_from(field.max_share_index()).unwrap_or(usize::MAX).min(ssss::MAX_SHARES);
                if n_num > max_n {
                    return Err(Error::Other(format!(
                        "share count (-n {n_num}) exceeds safe maximum ({max_n}) for {deg}-bit field"
                    )));
                }
                if let Some(tok) = &token {
                    ssss::validate_split_token(tok)?;
                }

                let secret_str = if cli.key.pw_stdin || cli.key.pw_fd.is_some() {
                    read_password(&cli.key, "")?
                        .ok_or_else(|| Error::Other("secret input required".into()))?
                } else {
                    let prompt = if hex {
                        format!("Secret (hex, up to {} hex digits): ", deg / 4)
                    } else {
                        format!("Secret (up to {} bytes): ", deg / 8)
                    };
                    prompt_secret_confirm(&prompt)?
                };

                let sec_bytes = if hex {
                    let trimmed_len = secret_str.trim().len();
                    let parsed = ssss::parse_hex_secret(&secret_str, deg)?;
                    if !quiet && trimmed_len < deg / 4 {
                        let exact_bits = trimmed_len.div_ceil(2) * 8;
                        eprintln!(
                            "kpt: note: hex secret ({trimmed_len} hex digits) left-padded to {} hex digits ({deg}-bit); pass -s {exact_bits} to preserve exact width",
                            deg / 4
                        );
                    }
                    parsed
                } else {
                    let (parsed, non_ascii) = ssss::parse_text_secret(&secret_str, deg)?;
                    if !quiet && non_ascii {
                        eprintln!(
                            "kpt: warning: non-ASCII bytes detected; kpt recovers UTF-8 losslessly, but upstream ssss-combine requires -x"
                        );
                    }
                    parsed
                };
                drop(secret_str);

                if !quiet {
                    if deg < ssss::RECOMMENDED_MIN_BITS {
                        eprintln!(
                            "kpt: warning: security level {deg} bits is below the recommended {}-bit minimum",
                            ssss::RECOMMENDED_MIN_BITS
                        );
                    }
                    if !no_diffusion && deg < ssss::DIFFUSION_MIN_DEGREE {
                        eprintln!(
                            "kpt: warning: security level {deg} bits is too small for the XTEA diffusion layer (requires >= {} bits)",
                            ssss::DIFFUSION_MIN_DEGREE
                        );
                    }
                }

                let opts = ssss::SplitOpts {
                    threshold: t_num,
                    shares: n_num,
                    security_bits: deg,
                    token,
                    diffusion: !no_diffusion,
                };
                let generated = ssss::split_secret(sec_bytes.expose(), &opts)?;
                drop(sec_bytes);

                for share in &generated {
                    writeln!(out, "{}", share.as_str())?;
                }
                if !quiet {
                    let diff_note = if !no_diffusion && deg >= ssss::DIFFUSION_MIN_DEGREE {
                        "XTEA diffusion"
                    } else {
                        "no diffusion"
                    };
                    eprintln!(
                        "kpt: generated {n_num} shares (threshold {t_num}, {deg}-bit, {diff_note}; self-checked)."
                    );
                }
                Ok(0)
            }
            SsssCmd::Combine { threshold, hex, no_diffusion, clip, quiet } => {
                let t_num = usize::from(threshold);
                let lines = if std::io::stdin().is_terminal() {
                    read_shares_interactive(t_num, quiet)?
                } else {
                    read_shares_stdin()?
                };
                let opts = ssss::CombineOpts { threshold: t_num, diffusion: !no_diffusion };
                let (secret, deg) = ssss::combine_shares(&lines, &opts)?;
                drop(lines);

                if !quiet && !no_diffusion && deg < ssss::DIFFUSION_MIN_DEGREE {
                    eprintln!(
                        "kpt: warning: security level {deg} bits is too small for the XTEA diffusion layer (requires >= {} bits)",
                        ssss::DIFFUSION_MIN_DEGREE
                    );
                }

                let rendered = if hex {
                    ssss::format_hex_secret(secret.expose())
                } else {
                    ssss::decode_text_secret(secret.expose())?
                };
                drop(secret);

                if clip {
                    drop(out);
                    let secs = cfg.clipboard_seconds.clamp(1, 3600);
                    crate::clipboard::copy_and_wait_with(rendered, secs, || {
                        eprintln!(
                            "Copied reconstructed secret to clipboard; clearing in {secs}s. Keep kpt running until then."
                        );
                    })
                    .map_err(Error::Other)?;
                    eprintln!("Clipboard cleared.");
                } else {
                    writeln!(out, "{}", rendered.as_str())?;
                }
                Ok(0)
            }
        },
        Cmd::Completions { shell } => {
            write_completions(shell, &mut out)?;
            Ok(0)
        }
    }
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("").trim()
}

fn zsh_sq(s: &str) -> String {
    s.replace('\'', "'\\''")
}

fn zsh_desc(s: &str) -> String {
    zsh_sq(&first_line(s).replace('\\', "\\\\").replace('[', "\\[").replace(']', "\\]"))
}

fn zsh_opt_specs(cmd: &clap::Command) -> Vec<String> {
    let mut specs = Vec::new();
    for a in cmd.get_arguments().filter(|a| !a.is_positional() && !a.is_hide_set()) {
        let short = a.get_short();
        let long = a.get_long();
        let desc = zsh_desc(&a.get_help().map(|h| h.to_string()).unwrap_or_default());
        let repeat = matches!(a.get_action(), ArgAction::Append);
        let prefix = if repeat {
            "*".to_string()
        } else if let (Some(s), Some(l)) = (short, long) {
            format!("(-{s} --{l})")
        } else {
            String::new()
        };
        let takes_val = a.get_action().takes_values();
        let optional_val = takes_val && a.get_num_args().is_some_and(|r| r.min_values() == 0);
        let val = if takes_val {
            let id = a.get_id().as_str();
            let vname = a.get_value_names().and_then(|v| v.first()).map(|s| s.as_str()).unwrap_or("VALUE");
            let vesc = zsh_sq(&vname.replace('\\', "\\\\").replace(':', "\\:"));
            let colon = if optional_val { "::" } else { ":" };
            let pvs: Vec<String> = a.get_possible_values().into_iter().map(|v| v.get_name().to_string()).collect();
            if !pvs.is_empty() {
                format!("{colon}{vesc}:({})", pvs.join(" "))
            } else if matches!(id, "keyfile" | "notes_file") {
                format!("{colon}{vesc}:_files")
            } else {
                format!("{colon}{vesc}:")
            }
        } else {
            String::new()
        };
        if let Some(s) = short {
            let plus = if takes_val && !optional_val { "+" } else { "" };
            specs.push(format!("'{prefix}-{s}{plus}[{desc}]{val}'"));
        }
        if let Some(l) = long {
            let eq = if takes_val && !optional_val { "=" } else { "" };
            specs.push(format!("'{prefix}--{l}{eq}[{desc}]{val}'"));
        }
    }
    specs
}

fn write_completions(shell: Shell, out: &mut dyn Write) -> Result<()> {
    let mut cmd = Cli::command();
    cmd.build();
    let subs: Vec<&clap::Command> =
        cmd.get_subcommands().filter(|s| !s.is_hide_set() && s.get_name() != "help").collect();
    match shell {
        Shell::Zsh => {
            writeln!(out, "#compdef kpt\n")?;
            writeln!(out, "_kpt() {{")?;
            writeln!(out, "    local context state state_descr line")?;
            writeln!(out, "    typeset -A opt_args\n")?;
            writeln!(out, "    _arguments -C -S \\")?;
            for sp in zsh_opt_specs(&cmd) {
                writeln!(out, "        {sp} \\")?;
            }
            writeln!(out, "        '1:command:->cmd' \\")?;
            writeln!(out, "        '*::arg:->args'\n")?;
            writeln!(out, "    case \"$state\" in")?;
            writeln!(out, "        cmd)")?;
            writeln!(out, "            local -a commands")?;
            writeln!(out, "            commands=(")?;
            for s in &subs {
                let about = zsh_sq(first_line(&s.get_about().map(|a| a.to_string()).unwrap_or_default()));
                writeln!(out, "                '{}:{about}'", s.get_name())?;
            }
            writeln!(out, "            )")?;
            writeln!(out, "            _describe -t commands 'kpt command' commands")?;
            writeln!(out, "            _files -g '*.kdbx'")?;
            writeln!(out, "            ;;")?;
            writeln!(out, "        args)")?;
            writeln!(out, "            case \"${{line[1]}}\" in")?;
            for s in &subs {
                let nested: Vec<&clap::Command> =
                    s.get_subcommands().filter(|c| !c.is_hide_set() && c.get_name() != "help").collect();
                let aliases: Vec<&str> = s.get_visible_aliases().collect();
                let pat = if aliases.is_empty() {
                    s.get_name().to_string()
                } else {
                    format!("{}|{}", s.get_name(), aliases.join("|"))
                };
                writeln!(out, "                {pat})")?;
                if !nested.is_empty() {
                    writeln!(out, "                    local state")?;
                    writeln!(out, "                    local -a line subcmds")?;
                    writeln!(out, "                    _arguments -C -S \\")?;
                    writeln!(out, "                        '1:action:->subcmd' \\")?;
                    writeln!(out, "                        '*::subarg:->subargs'")?;
                    writeln!(out, "                    case \"$state\" in")?;
                    writeln!(out, "                        subcmd)")?;
                    writeln!(out, "                            subcmds=(")?;
                    for n in &nested {
                        let about = zsh_sq(first_line(&n.get_about().map(|a| a.to_string()).unwrap_or_default()));
                        writeln!(out, "                                '{}:{about}'", n.get_name())?;
                    }
                    writeln!(out, "                            )")?;
                    writeln!(out, "                            _describe -t subcmds '{} action' subcmds", s.get_name())?;
                    writeln!(out, "                            ;;")?;
                    writeln!(out, "                        subargs)")?;
                    writeln!(out, "                            case \"${{line[1]}}\" in")?;
                    for n in &nested {
                        writeln!(out, "                                {})", n.get_name())?;
                        writeln!(out, "                                    _arguments -S \\")?;
                        let lines = zsh_opt_specs(n);
                        for (i, l) in lines.iter().enumerate() {
                            let cont = if i + 1 < lines.len() { " \\" } else { "" };
                            writeln!(out, "                                        {l}{cont}")?;
                        }
                        writeln!(out, "                                    ;;")?;
                    }
                    writeln!(out, "                            esac")?;
                    writeln!(out, "                            ;;")?;
                    writeln!(out, "                    esac")?;
                    writeln!(out, "                    ;;")?;
                    continue;
                }
                writeln!(out, "                    _arguments -S \\")?;
                let mut lines = zsh_opt_specs(s);
                for (idx, p) in s.get_positionals().filter(|a| !a.is_hide_set()).enumerate() {
                    let pos = idx + 1;
                    let id = p.get_id().as_str();
                    let pvs: Vec<String> =
                        p.get_possible_values().into_iter().map(|v| v.get_name().to_string()).collect();
                    let action = if !pvs.is_empty() {
                        format!("({})", pvs.join(" "))
                    } else if id == "database" {
                        "_files -g \"*.kdbx\"".to_string()
                    } else if matches!(id, "file" | "output") {
                        "_files".to_string()
                    } else {
                        String::new()
                    };
                    lines.push(format!("'{pos}:{id}:{action}'"));
                }
                for (i, l) in lines.iter().enumerate() {
                    let cont = if i + 1 < lines.len() { " \\" } else { "" };
                    writeln!(out, "                        {l}{cont}")?;
                }
                writeln!(out, "                    ;;")?;
            }
            writeln!(out, "            esac")?;
            writeln!(out, "            ;;")?;
            writeln!(out, "    esac")?;
            writeln!(out, "}}\n")?;
            writeln!(out, "if [ \"$funcstack[1]\" = \"_kpt\" ]; then")?;
            writeln!(out, "    _kpt \"$@\"")?;
            writeln!(out, "elif (( $+functions[compdef] )); then")?;
            writeln!(out, "    compdef _kpt kpt")?;
            writeln!(out, "fi")?;
        }
        Shell::Bash => {
            let sub_names: Vec<&str> = subs.iter().map(|s| s.get_name()).collect();
            let flag_list = |c: &clap::Command| -> String {
                let mut v = Vec::new();
                for a in c.get_arguments().filter(|a| !a.is_positional() && !a.is_hide_set()) {
                    if let Some(s) = a.get_short() {
                        v.push(format!("-{s}"));
                    }
                    if let Some(l) = a.get_long() {
                        v.push(format!("--{l}"));
                    }
                }
                v.join(" ")
            };
            let val_flags: Vec<String> = cmd
                .get_arguments()
                .filter(|a| !a.is_positional() && !a.is_hide_set() && a.get_action().takes_values())
                .flat_map(|a| {
                    a.get_short().map(|s| format!("-{s}")).into_iter().chain(a.get_long().map(|l| format!("--{l}")))
                })
                .collect();
            let mut enum_cases: Vec<(String, String)> = Vec::new();
            for c in std::iter::once(&cmd).chain(subs.iter().copied()) {
                for a in c.get_arguments().filter(|a| !a.is_positional() && !a.is_hide_set()) {
                    let pvs: Vec<String> =
                        a.get_possible_values().into_iter().map(|v| v.get_name().to_string()).collect();
                    if pvs.is_empty() {
                        continue;
                    }
                    let pat: Vec<String> = a
                        .get_short()
                        .map(|s| format!("-{s}"))
                        .into_iter()
                        .chain(a.get_long().map(|l| format!("--{l}")))
                        .collect();
                    let pat_str = pat.join("|");
                    if !pat_str.is_empty() && !enum_cases.iter().any(|(p, _)| p == &pat_str) {
                        enum_cases.push((pat_str, pvs.join(" ")));
                    }
                }
            }
            writeln!(out, "_kpt() {{")?;
            writeln!(out, "    local cur prev cmd=\"\" subcmd=\"\" i")?;
            writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"")?;
            writeln!(out, "    prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"")?;
            writeln!(out, "    case \"$prev\" in")?;
            // no COMPREPLY => `complete -o default` completes paths (quotes spaces, adds `/`)
            writeln!(out, "        -k|--keyfile|--notes-file) return ;;")?;
            for (pat, vals) in &enum_cases {
                writeln!(out, "        {pat}) COMPREPLY=( $(compgen -W \"{vals}\" -- \"$cur\") ); return ;;")?;
            }
            writeln!(out, "    esac")?;
            writeln!(out, "    for ((i=1; i<COMP_CWORD; i++)); do")?;
            writeln!(out, "        case \"${{COMP_WORDS[i]}}\" in")?;
            if !val_flags.is_empty() {
                writeln!(out, "            {}) ((i++)) ;;", val_flags.join("|"))?;
            }
            writeln!(out, "            -*) ;;")?;
            writeln!(out, "            *) if [[ -z \"$cmd\" ]]; then cmd=\"${{COMP_WORDS[i]}}\"; elif [[ -z \"$subcmd\" ]]; then subcmd=\"${{COMP_WORDS[i]}}\"; break; fi ;;")?;
            writeln!(out, "        esac")?;
            writeln!(out, "    done")?;
            writeln!(out, "    if [[ \"$cur\" == -* ]]; then")?;
            writeln!(out, "        local opts")?;
            writeln!(out, "        case \"$cmd:$subcmd\" in")?;
            for s in &subs {
                let nested: Vec<&clap::Command> =
                    s.get_subcommands().filter(|c| !c.is_hide_set() && c.get_name() != "help").collect();
                let names: Vec<&str> = std::iter::once(s.get_name()).chain(s.get_visible_aliases()).collect();
                for n in &nested {
                    let pats: Vec<String> = names.iter().map(|nm| format!("{nm}:{}", n.get_name())).collect();
                    writeln!(out, "            {}) opts=\"{}\" ;;", pats.join("|"), flag_list(n))?;
                }
                let base_pats: Vec<String> = names.iter().map(|nm| format!("{nm}:*")).collect();
                writeln!(out, "            {}) opts=\"{}\" ;;", base_pats.join("|"), flag_list(s))?;
            }
            writeln!(out, "            *) opts=\"{}\" ;;", flag_list(&cmd))?;
            writeln!(out, "        esac")?;
            writeln!(out, "        COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )")?;
            writeln!(out, "        return")?;
            writeln!(out, "    fi")?;
            writeln!(out, "    if [[ -z \"$cmd\" ]]; then")?;
            writeln!(out, "        COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )", sub_names.join(" "))?;
            writeln!(out, "    elif [[ \"$cmd\" == \"completions\" ]]; then")?;
            writeln!(out, "        COMPREPLY=( $(compgen -W \"zsh bash fish\" -- \"$cur\") )")?;
            for s in &subs {
                let nested: Vec<&str> = s
                    .get_subcommands()
                    .filter(|c| !c.is_hide_set() && c.get_name() != "help")
                    .map(|c| c.get_name())
                    .collect();
                if !nested.is_empty() {
                    let cond = std::iter::once(s.get_name())
                        .chain(s.get_visible_aliases())
                        .map(|nm| format!("[[ \"$cmd\" == \"{nm}\" ]]"))
                        .collect::<Vec<_>>()
                        .join(" || ");
                    writeln!(out, "    elif ( {cond} ) && [[ -z \"$subcmd\" ]]; then")?;
                    writeln!(out, "        COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )", nested.join(" "))?;
                }
            }
            writeln!(out, "    fi")?;
            writeln!(out, "}}")?;
            writeln!(out, "complete -o default -F _kpt kpt")?;
        }
        Shell::Fish => {
            let fish_sq = |s: &str| first_line(s).replace('\\', "\\\\").replace('\'', "\\'");
            let write_opt = |out: &mut dyn Write, cond: Option<&str>, a: &clap::Arg| -> Result<()> {
                let (short, long) = (a.get_short(), a.get_long());
                write!(out, "complete -c kpt")?;
                if let Some(c) = cond {
                    write!(out, " -n '{c}'")?;
                }
                if let Some(s) = short {
                    write!(out, " -s {s}")?;
                }
                if let Some(l) = long {
                    write!(out, " -l {l}")?;
                }
                if a.get_action().takes_values() {
                    if a.get_num_args().map_or(true, |r| r.min_values() > 0) {
                        write!(out, " -r")?;
                    }
                    let pvs: Vec<String> =
                        a.get_possible_values().into_iter().map(|v| v.get_name().to_string()).collect();
                    if !pvs.is_empty() {
                        write!(out, " -f -a '{}'", pvs.join(" "))?;
                    } else if matches!(a.get_id().as_str(), "keyfile" | "notes_file") {
                        write!(out, " -F")?;
                    }
                }
                let desc = fish_sq(&a.get_help().map(|h| h.to_string()).unwrap_or_default());
                writeln!(out, " -d '{desc}'")?;
                Ok(())
            };
            for a in cmd.get_arguments().filter(|a| !a.is_positional() && !a.is_hide_set()) {
                let cond = if a.is_global_set() || a.get_long() == Some("help") {
                    None
                } else {
                    Some("__fish_use_subcommand")
                };
                write_opt(out, cond, a)?;
            }
            for s in &subs {
                let about = fish_sq(&s.get_about().map(|a| a.to_string()).unwrap_or_default());
                writeln!(out, "complete -c kpt -n '__fish_use_subcommand' -a '{}' -d '{about}'", s.get_name())?;
                let nested: Vec<&clap::Command> =
                    s.get_subcommands().filter(|c| !c.is_hide_set() && c.get_name() != "help").collect();
                if !nested.is_empty() {
                    let nested_names: Vec<&str> = nested.iter().map(|c| c.get_name()).collect();
                    let sub_cond = format!(
                        "__fish_seen_subcommand_from {}; and not __fish_seen_subcommand_from {}",
                        s.get_name(),
                        nested_names.join(" ")
                    );
                    for n in &nested {
                        let n_about = fish_sq(&n.get_about().map(|a| a.to_string()).unwrap_or_default());
                        writeln!(out, "complete -c kpt -n '{sub_cond}' -a '{}' -d '{n_about}'", n.get_name())?;
                        let leaf_cond = format!(
                            "__fish_seen_subcommand_from {}; and __fish_seen_subcommand_from {}",
                            s.get_name(),
                            n.get_name()
                        );
                        for a in n.get_arguments().filter(|a| {
                            !a.is_positional()
                                && !a.is_hide_set()
                                && !a.is_global_set()
                                && a.get_long() != Some("help")
                        }) {
                            write_opt(out, Some(&leaf_cond), a)?;
                        }
                    }
                    continue;
                }
                let cond = format!("__fish_seen_subcommand_from {}", s.get_name());
                for a in s.get_arguments().filter(|a| {
                    !a.is_positional() && !a.is_hide_set() && !a.is_global_set() && a.get_long() != Some("help")
                }) {
                    write_opt(out, Some(&cond), a)?;
                }
            }
            writeln!(out, "complete -c kpt -n '__fish_seen_subcommand_from completions' -f -a 'zsh bash fish'")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn read_header_prefix_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("vault.kdbx");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated path; mkfifo has no other preconditions.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(super::read_header_prefix(&fifo, 1024).is_err());
        });
        let rejected =
            rx.recv_timeout(std::time::Duration::from_secs(5)).expect("read_header_prefix blocked on a FIFO");
        assert!(rejected, "FIFO must be rejected as not a regular file");
    }

    #[test]
    fn completions_emit_valid_scripts_without_hidden_flags() {
        for sh in [super::Shell::Zsh, super::Shell::Bash, super::Shell::Fish] {
            let mut buf = Vec::new();
            super::write_completions(sh, &mut buf).unwrap();
            let s = String::from_utf8(buf).unwrap();
            let (yk, sp) = match sh {
                super::Shell::Fish => ("-l yubikey", "-l recursive"),
                _ => ("--yubikey", "--recursive"),
            };
            assert!(s.contains(yk), "{sh:?} missing {yk}");
            assert!(s.contains(sp), "{sh:?} missing {sp}");
            assert!(s.contains("completions"), "{sh:?} missing completions subcommand");
            assert!(s.contains("ssss") && s.contains("split") && s.contains("combine"), "{sh:?} missing ssss subcommands");
            assert!(s.contains("no-diffusion"), "{sh:?} missing --no-diffusion flag");
            assert!(s.contains("chacha20") && s.contains("desktop"), "{sh:?} missing cipher/profile enum values");
            assert!(!s.contains("yubikey-mock"), "{sh:?} leaked hidden debug flag");
        }
        let mut zsh = Vec::new();
        super::write_completions(super::Shell::Zsh, &mut zsh).unwrap();
        let zsh = String::from_utf8(zsh).unwrap();
        assert!(zsh.contains("SLOT[\\:SERIAL]"), "unescaped colon in zsh value spec:\n{zsh}");
        assert!(zsh.contains("-w[") && zsh.contains("::WORDS:"), "optional -w must use :: in zsh:\n{zsh}");
        let mut fish = Vec::new();
        super::write_completions(super::Shell::Fish, &mut fish).unwrap();
        let fish = String::from_utf8(fish).unwrap();
        let w_line = fish.lines().find(|l| l.contains("-s w -l words")).unwrap();
        assert!(!w_line.contains(" -r"), "optional -w must not require an argument in fish: {w_line}");
    }

    /// bash: paths come from `complete -o default` (empty COMPREPLY), so a vault
    /// path with a space ("Mobile Documents") is not split into two words.
    #[cfg(unix)]
    #[test]
    fn bash_completion_leaves_paths_to_readline() {
        let mut buf = Vec::new();
        super::write_completions(super::Shell::Bash, &mut buf).unwrap();
        let script = String::from_utf8(buf).unwrap();
        let dir = std::env::temp_dir().join(format!("kpt-comp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("my vault.kdbx"), b"").unwrap();
        let t = "t() { COMP_WORDS=(\"$@\"); COMP_CWORD=$((${#COMP_WORDS[@]}-1)); COMPREPLY=(); _kpt; \
                 echo \"${#COMPREPLY[@]}:${COMPREPLY[*]}\"; }\n\
                 t kpt clip my; t kpt -k my; t kpt to; t kpt completions z; t kpt ssss sp; t kpt ssss split --no-d\n";
        let Ok(o) =
            std::process::Command::new("bash").arg("-c").arg(format!("{script}\n{t}")).current_dir(&dir).output()
        else {
            return; // no bash on this machine
        };
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            "0:\n0:\n1:totp\n1:zsh\n1:split\n1:--no-diffusion\n",
            "{o:?}"
        );
    }
}
