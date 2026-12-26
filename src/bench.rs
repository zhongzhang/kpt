use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Instant;

use crate::cli::KeyArgs;
use crate::config::Config;
use crate::error::{Error, Result};

struct CleanDir(std::path::PathBuf);
impl Drop for CleanDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn run(db: &Path, args: &KeyArgs, cfg: &Config) -> Result<i32> {
    use std::io::Write;
    crate::cli::preflight_key_args(args)?;
    let raw = crate::store::read_bounded(db)?;
    crate::clipboard::install_signal_handlers();
    let pw = crate::cli::read_password(args, &format!("Password for {}: ", db.display()))?;
    let mut used = crate::config::DbPrefs::default();
    let key = crate::cli::build_key(db, args, cfg, pw.as_deref().map(|s| s.as_str()), &mut used, true)?;
    drop(pw);
    let lim = crate::cli::limits(args);
    let t = Instant::now();
    let mut database = crate::format::Database::open(&raw, key, &lim)?;
    let open_ms = t.elapsed().as_secs_f64() * 1e3;
    let kdf_open = database.last_kdf_ms as f64;
    if crate::clipboard::STOP.load(Ordering::SeqCst) {
        return Err(Error::Other("interrupted".into()));
    }
    let t = Instant::now();
    let es = database.entries(None, true);
    let list_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let mut n = 0;
    for q in ["git", "bank", "mail", "xq", "server 12"] {
        n += crate::search::rank(&es, q).len();
    }
    let search_ms = t.elapsed().as_secs_f64() * 1e3 / 5.0;
    let dir = CleanDir(tempfile_dir()?);
    let out_file = dir.0.join("bench.kdbx");
    let t = Instant::now();
    let (bytes, tr) = database.save_kdbx4_verified()?;
    database.verify_bytes(&bytes, &tr)?;
    drop(tr);
    database.reconfirm_written(&bytes)?;
    if crate::clipboard::STOP.load(Ordering::SeqCst) {
        return Err(Error::Other("interrupted".into()));
    }
    crate::store::write_atomic_excluded(&out_file, &bytes)?;
    let save_ms = t.elapsed().as_secs_f64() * 1e3;
    let kdf_save = database.last_kdf_ms as f64;
    let out_len = bytes.len();
    drop(dir);
    let mut out = std::io::stdout().lock();
    writeln!(out, "entries={} attachments={} file_bytes={out_len}", es.len(), database.binaries.len())?;
    writeln!(out, "kdf={}", database.header.kdf.describe())?;
    writeln!(out, "open_total_ms={open_ms:.1} open_kdf_ms={kdf_open:.1} open_excl_kdf_ms={:.1}", open_ms - kdf_open)?;
    writeln!(out, "list_all_ms={list_ms:.2} search_avg_ms={search_ms:.2} (hits={n})")?;
    writeln!(
        out,
        "save_total_ms={save_ms:.1} save_kdf_ms={kdf_save:.1} save_excl_kdf_ms={:.1} (includes decrypt-verify + fsync)",
        save_ms - kdf_save
    )?;
    Ok(0)
}

fn tempfile_dir() -> Result<std::path::PathBuf> {
    let d = std::env::temp_dir().join(format!("kpt-bench-{}", hex::encode(crate::rng::bytes::<6>())));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&d)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&d)?;
    Ok(d)
}
