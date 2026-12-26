use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a KeePass database (bad signature)")]
    BadSignature,
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("corrupt or invalid database: {0}")]
    Format(String),
    #[error("wrong credentials (password, key file or hardware key) — or the file is corrupt")]
    BadKey,
    #[error("database integrity check failed (HMAC mismatch): file tampered or corrupt")]
    Integrity,
    #[error("resource limit exceeded: {0}")]
    Limit(String),
    #[error("key file: {0}")]
    KeyFile(String),
    #[error("hardware key: {0}")]
    Hardware(String),
    #[error("hardware key needs a touch (would block)")]
    WouldBlock,
    #[error("database changed on disk during save; NOT overwritten — your version was written to {0}")]
    ConflictKept(String),
    #[error("XML: {0}")]
    Xml(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Process exit code (documented in README): 0 ok, 1 generic error, 2 usage (clap),
    /// 3 file changed on disk, 4 wrong credentials, 5 hardware key, 6 not found.
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::ConflictKept(_) => 3,
            Error::BadKey => 4,
            Error::Hardware(_) | Error::WouldBlock => 5,
            Error::NotFound(_) => 6,
            Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe => 0,
            _ => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// `.map_err(io_at(path))`: names the file in an I/O error
/// ("I/O error: /x/db.kdbx: No such file or directory"); keeps the kind, so
/// exit codes (BrokenPipe -> 0) are unchanged.
pub fn io_at(p: &std::path::Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |e| Error::Io(std::io::Error::new(e.kind(), format!("{}: {e}", p.display())))
}
