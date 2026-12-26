//! Composite key, exactly as KeePassXC builds it (behaviour re-implemented
//! from reading src/keys/CompositeKey.cpp, PasswordKey.cpp, FileKey.cpp,
//! ChallengeResponseKey.cpp and src/core/Database.cpp of KeePassXC 2.7.x;
//! no code copied):
//!
//!   raw_i       = SHA-256(password UTF-8)           (only if a password is used)
//!               | 32-byte key-file key               (only if a key file is used)
//!   cr          = SHA-256(HMAC-SHA1 response(s))     (only if a hardware key is used)
//!
//!   KDBX 4:   composite = SHA-256(raw_1 || raw_2 || ... || cr)
//!             cr challenge = the KDF seed ("S" in KdfParameters)
//!             transformed = KDF(composite)
//!             final       = SHA-256(master_seed || transformed)
//!
//!   KDBX 3.1: composite = SHA-256(raw_1 || raw_2 || ...)       (no cr inside)
//!             transformed = AES-KDF(composite)
//!             cr challenge = the master seed (32 bytes)
//!             final       = SHA-256(master_seed || cr || transformed)
//!
//! The challenge is PKCS#7-padded to 64 bytes before it is sent to the key
//! (KeePassXC YubiKeyInterfaceUSB::performChallenge / PCSC getHMAC).

use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::sha256;
use crate::error::{Error, Result};
use crate::secret::SecretBytes;

/// Anything that can answer an HMAC-SHA1 challenge (real YubiKey or mock).
pub trait ChallengeResponder: Send + Sync {
    /// `challenge` is the raw seed; implementations pad it via `pad_challenge`.
    /// Returns the 20-byte HMAC-SHA1 response.
    fn respond(&self, challenge: &[u8]) -> Result<SecretBytes>;
    fn describe(&self) -> String;
    /// True when a second challenge costs no user action (passive slot or
    /// mock): saves then re-challenge the new seed and require the same answer
    /// before anything is written.
    fn reconfirm_cheap(&self) -> bool {
        false
    }
    fn pinned_serial(&self) -> Option<u32> {
        None
    }
    fn slot(&self) -> Option<u8> {
        None
    }
}

/// One-way fingerprint of a CR component, kept for the stale/same-key checks
/// so the session never stores the value that goes into the composite key
/// (with a password residue it would make the YubiKey unnecessary).
fn cr_fp(h: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"kpt cr fingerprint v1", h])
}

/// PKCS#7 padding to 64 bytes, as KeePassXC does. A 64-byte or longer
/// challenge is sent unchanged (KeePassXC never pads when padLen <= 0).
pub fn pad_challenge(challenge: &[u8]) -> Result<[u8; 64]> {
    if challenge.len() > 64 {
        return Err(Error::Hardware("challenge longer than 64 bytes".into()));
    }
    let mut out = [0u8; 64];
    out[..challenge.len()].copy_from_slice(challenge);
    let pad = 64 - challenge.len();
    for b in &mut out[challenge.len()..] {
        *b = pad as u8;
    }
    Ok(out)
}

pub struct CompositeKey {
    /// SHA-256(password) and/or key-file keys, in KeePassXC's order
    /// (password first, then key file).
    parts: Vec<SecretBytes>,
    pub responder: Option<Box<dyn ChallengeResponder>>,
    /// Fingerprint (`cr_fp`) of the last challenge response, for save-time
    /// reconfirmation. Never the composite-key component itself.
    last_cr: std::sync::Mutex<Option<[u8; 32]>>,
    /// SHA-256 of the last challenge, to detect a stale response (the same
    /// answer to a different challenge is impossible for a real HMAC key).
    last_seed: std::sync::Mutex<Option<[u8; 32]>>,
    /// The first challenge of the session (the KDF seed of the file that was
    /// unlocked, public) and the hash of its response: a passive key is
    /// re-asked for it at save time to prove it is still the same key.
    first: std::sync::Mutex<Option<(Vec<u8>, [u8; 32])>>,
    /// Set once any response check fails; every later challenge (save) is
    /// refused until a fresh unlock builds a new key.
    poisoned: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CompositeKey(parts={}, cr={})", self.parts.len(), self.responder.is_some())
    }
}

impl CompositeKey {
    pub fn new() -> Self {
        CompositeKey {
            parts: Vec::new(),
            responder: None,
            last_cr: std::sync::Mutex::new(None),
            last_seed: std::sync::Mutex::new(None),
            first: std::sync::Mutex::new(None),
            poisoned: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[must_use = "dropping the returned key loses this key component"]
    pub fn with_password(mut self, password: &[u8]) -> Self {
        let d = Zeroizing::new(sha256(&[password]));
        self.parts.push(SecretBytes::from_slice(&*d));
        self
    }

    pub fn with_keyfile_bytes(mut self, data: &[u8]) -> Result<Self> {
        self.parts.push(keyfile_key(data)?);
        Ok(self)
    }

    pub fn with_keyfile(self, path: &Path) -> Result<Self> {
        let mut f = crate::fsio::open_read_nonblocking(path).map_err(crate::error::io_at(path))?;
        let meta = f.metadata().map_err(crate::error::io_at(path))?;
        if !meta.is_file() {
            return Err(Error::KeyFile(format!("{} is not a regular file", path.display())));
        }
        if meta.len() == 0 {
            return Err(Error::KeyFile("key file is empty".into()));
        }
        if meta.len() > 64 << 20 {
            use sha2::Digest;
            use std::io::Read;
            let mut h = sha2::Sha256::new();
            let mut buf = Zeroizing::new(vec![0u8; 1 << 20]);
            loop {
                let n = f.read(&mut buf).map_err(crate::error::io_at(path))?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            let d = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
            let mut s = self;
            s.parts.push(SecretBytes::from_slice(&*d));
            return Ok(s);
        }
        drop(f);
        let data = crate::fsio::read_bounded_file(path, 64 << 20)?;
        self.with_keyfile_bytes(&data)
    }

    #[must_use = "dropping the returned key loses this key component"]
    pub fn with_responder(mut self, r: Box<dyn ChallengeResponder>) -> Self {
        self.responder = Some(r);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty() && self.responder.is_none()
    }

    pub fn pinned_yubikey_serial(&self) -> Option<u32> {
        self.responder.as_ref().and_then(|r| r.pinned_serial())
    }

    pub fn yubikey_slot(&self) -> Option<u8> {
        self.responder.as_ref().and_then(|r| r.slot())
    }

    pub fn same_credentials_as(&self, other: &Self) -> bool {
        if self.parts.len() != other.parts.len()
            || self.responder.is_some() != other.responder.is_some()
            || self.yubikey_slot() != other.yubikey_slot()
            || self.pinned_yubikey_serial() != other.pinned_yubikey_serial()
        {
            return false;
        }
        if self.responder.is_some() && self.pinned_yubikey_serial().is_none() {
            return false;
        }
        let mut eq = true;
        for (a, b) in self.parts.iter().zip(&other.parts) {
            eq &= a.ct_eq(b.expose());
        }
        eq
    }

    fn challenge_part(&self, seed: &[u8]) -> Result<Option<Zeroizing<[u8; 32]>>> {
        match &self.responder {
            None => Ok(None),
            Some(r) => {
                if self.is_poisoned() {
                    return Err(Error::Hardware(
                        "an earlier YubiKey answer failed verification; saving is disabled for this session — lock (L) and unlock again".into(),
                    ));
                }
                let resp = r.respond(seed)?;
                if resp.len() != 20 {
                    return Err(Error::Hardware("HMAC-SHA1 response must be 20 bytes".into()));
                }
                let h = Zeroizing::new(sha256(&[resp.expose()]));
                let fp = cr_fp(&h);
                let sh = sha256(&[seed]);
                let mut lc = self.last_cr.lock().unwrap_or_else(|e| e.into_inner());
                let mut ls = self.last_seed.lock().unwrap_or_else(|e| e.into_inner());
                if let (Some(pc), Some(ps)) = (*lc, *ls) {
                    if ps != sh && bool::from(subtle::ConstantTimeEq::ct_eq(&pc[..], &fp[..])) {
                        self.poison();
                        return Err(Error::Hardware(
                            "YubiKey returned the previous answer to a new challenge (stale response); NOT saving"
                                .into(),
                        ));
                    }
                }
                *lc = Some(fp);
                *ls = Some(sh);
                let mut f = self.first.lock().unwrap_or_else(|e| e.into_inner());
                if f.is_none() {
                    *f = Some((seed.to_vec(), fp));
                }
                Ok(Some(h))
            }
        }
    }

    pub fn raw_kdbx4(&self, kdf_seed: &[u8]) -> Result<SecretBytes> {
        if self.is_empty() {
            return Err(Error::BadKey);
        }
        let cr = self.challenge_part(kdf_seed)?;
        let mut parts: Vec<&[u8]> = self.parts.iter().map(|p| p.expose()).collect();
        if let Some(c) = &cr {
            parts.push(&**c);
        }
        let digest = Zeroizing::new(sha256(&parts));
        Ok(SecretBytes::from_slice(&*digest))
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn poison(&self) {
        self.poisoned.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Re-asks the hardware key for `seed` and checks it gives the same answer
    /// as the challenge just used (catches a stale/wrong response before a
    /// save makes the vault unopenable). Only when it needs no touch.
    pub fn reconfirm(&self, seed: &[u8]) -> Result<()> {
        let Some(r) = &self.responder else { return Ok(()) };
        if !r.reconfirm_cheap() {
            return Ok(());
        }
        let prev = *self.last_cr.lock().unwrap_or_else(|e| e.into_inner());
        let resp = r.respond(seed)?;
        let rh = Zeroizing::new(sha256(&[resp.expose()]));
        let h = cr_fp(&rh);
        match prev {
            Some(p) if bool::from(subtle::ConstantTimeEq::ct_eq(&p[..], &h[..])) => {}
            _ => {
                self.poison();
                return Err(Error::Hardware("YubiKey gave a different answer on re-check; NOT saving".into()));
            }
        }
        let first = self.first.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some((s0, h0)) = first {
            if s0.as_slice() != seed {
                let r0 = r.respond(&s0)?;
                let rh0 = Zeroizing::new(sha256(&[r0.expose()]));
                let h1 = cr_fp(&rh0);
                if !bool::from(subtle::ConstantTimeEq::ct_eq(&h0[..], &h1[..])) {
                    self.poison();
                    return Err(Error::Hardware(
                        "the YubiKey answering now is not the one that unlocked this database; NOT saving".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// KDBX 3.1 composite raw key (challenge-response is applied separately).
    pub fn raw_kdbx3(&self) -> Result<SecretBytes> {
        if self.is_empty() {
            return Err(Error::BadKey);
        }
        let parts: Vec<&[u8]> = self.parts.iter().map(|p| p.expose()).collect();
        let digest = Zeroizing::new(sha256(&parts));
        Ok(SecretBytes::from_slice(&*digest))
    }

    pub fn cr_kdbx3(&self, master_seed: &[u8]) -> Result<Option<SecretBytes>> {
        Ok(self.challenge_part(master_seed)?.map(|c| SecretBytes::from_slice(&*c)))
    }
}

impl Default for CompositeKey {
    fn default() -> Self {
        Self::new()
    }
}

/// Key-file detection, same order and rules as KeePassXC FileKey::load:
/// 1. KeePass XML key file (v1.0 base64 / v2.0 hex with 4-byte SHA-256 check);
///    an XML key file that is recognised but malformed is an ERROR, not a
///    fall-through.
/// 2. exactly 32 bytes -> used raw
/// 3. exactly 64 bytes of hex -> decoded
/// 4. anything else -> SHA-256 of the whole file
pub fn keyfile_key(data: &[u8]) -> Result<SecretBytes> {
    if let Some(k) = parse_xml_keyfile(data)? {
        return Ok(k);
    }
    if data.len() == 32 {
        return Ok(SecretBytes::from_slice(data));
    }
    if data.len() == 64 && data.iter().all(|c| c.is_ascii_hexdigit()) {
        let mut v = hex::decode(data).map_err(|_| Error::KeyFile("bad hex".into()))?;
        let k = SecretBytes::from_slice(&v);
        v.zeroize();
        return Ok(k);
    }
    let digest = Zeroizing::new(sha256(&[data]));
    Ok(SecretBytes::from_slice(&*digest))
}

/// Returns Ok(None) when the file is not a KeePass XML key file at all.
fn parse_xml_keyfile(data: &[u8]) -> Result<Option<SecretBytes>> {
    use quick_xml::events::Event;
    use quick_xml::Reader;
    // Cheap pre-check: must look like XML whose first element is <KeyFile>.
    let mut r = Reader::from_reader(data);
    r.config_mut().trim_text(true);
    let mut path: Vec<String> = Vec::new();
    let mut version = String::new();
    let mut hash_attr: Option<String> = None;
    let mut data_text: Option<Zeroizing<String>> = None;
    let mut seen_root = false;
    loop {
        // Slice reader: events borrow from `data` (no copy of key material).
        let ev = match r.read_event() {
            Ok(e) => e,
            Err(_) => {
                // Not XML (or broken XML before the root): treat as not-XML,
                // like KeePassXC (xmlError stays empty -> legacy formats).
                // KeePassXC: an XML error (even after <KeyFile>) leaves an
                // empty error message, so FileKey::load falls through to the
                // legacy formats; never use partially parsed <Data>.
                return Ok(None);
            }
        };
        match ev {
            Event::Start(e) => {
                let name = e.local_name().as_ref().to_string();
                if !seen_root {
                    if name != "KeyFile" {
                        return Ok(None);
                    }
                    seen_root = true;
                }
                if path.len() == 2 && path[1] == "Key" && name == "Data" {
                    for a in e.attributes().flatten() {
                        if a.key.local_name().as_ref() == "Hash" {
                            hash_attr = Some(a.value.to_string());
                        }
                    }
                }
                path.push(name);
                if path.len() > 16 {
                    return Err(Error::KeyFile("key file XML nested too deeply".into()));
                }
            }
            Event::Empty(e) => {
                if !seen_root {
                    return Ok(None);
                }
                let _ = e;
            }
            Event::Text(t) => {
                let txt = Zeroizing::new(t.xml10_content().into_owned());
                if path.len() == 3 && path[1] == "Meta" && path[2] == "Version" {
                    version.push_str(txt.trim());
                } else if path.len() == 3 && path[1] == "Key" && path[2] == "Data" {
                    let d = data_text.get_or_insert_with(|| Zeroizing::new(String::new()));
                    d.extend(txt.split_whitespace());
                }
            }
            Event::CData(t) => {
                let txt = Zeroizing::new(t.xml10_content().into_owned());
                if path.len() == 3 && path[1] == "Meta" && path[2] == "Version" {
                    version.push_str(txt.trim());
                } else if path.len() == 3 && path[1] == "Key" && path[2] == "Data" {
                    let d = data_text.get_or_insert_with(|| Zeroizing::new(String::new()));
                    d.extend(txt.split_whitespace());
                }
            }
            Event::GeneralRef(g) => {
                if let Ok(Some(ch)) = g.resolve_char_ref() {
                    if path.len() == 3 && path[1] == "Meta" && path[2] == "Version" {
                        if !ch.is_whitespace() {
                            version.push(ch);
                        }
                    } else if path.len() == 3 && path[1] == "Key" && path[2] == "Data" && !ch.is_whitespace() {
                        let d = data_text.get_or_insert_with(|| Zeroizing::new(String::new()));
                        d.push(ch);
                    }
                }
            }
            Event::End(_) => {
                path.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !seen_root {
        return Ok(None);
    }
    let v1 = version.starts_with("1.0");
    let v2 = version == "2.0" || version == "2.00";
    if !version.is_empty() && !v1 && !v2 {
        return Err(Error::KeyFile(format!("unsupported key file version {version}")));
    }
    let Some(text) = data_text else {
        // KeePassXC: recognised KeyFile root but no data -> falls through to
        // legacy formats with no error.
        return Ok(None);
    };
    let decoded: Zeroizing<Vec<u8>> = if v1 {
        use base64::Engine;
        Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(text.as_bytes())
                .map_err(|_| Error::KeyFile("unexpected key file data".into()))?,
        )
    } else if v2 {
        let d = Zeroizing::new(
            hex::decode(text.as_bytes()).map_err(|_| Error::KeyFile("unexpected key file data".into()))?,
        );
        let h = sha256(&[&d]);
        let want = hash_attr.as_deref().and_then(|s| hex::decode(s.trim()).ok()).unwrap_or_default();
        if want.as_slice() != &h[..4] {
            return Err(Error::KeyFile("checksum mismatch — key file may be corrupt".into()));
        }
        d
    } else {
        return Err(Error::KeyFile("unexpected key file data".into()));
    };
    if decoded.is_empty() {
        return Ok(None);
    }
    // KeePassXC copies min(32, len) bytes into a zeroed 32-byte key.
    let mut k = SecretBytes::new(32);
    let n = decoded.len().min(32);
    k.expose_mut()[..n].copy_from_slice(&decoded[..n]);
    Ok(Some(k))
}

/// A new KeePass XML v2.0 key file body (32 random bytes). Test fixture only:
/// kpt has no command that creates key files.
#[cfg(test)]
fn generate_keyfile_v2() -> Zeroizing<String> {
    let key = crate::rng::bytes::<32>();
    let h = sha256(&[&key]);
    let hx = hex::encode_upper(key);
    let groups: Vec<&str> = (0..8).map(|i| &hx[i * 8..i * 8 + 8]).collect();
    Zeroizing::new(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n\t<Key>\n\t\t<Data Hash=\"{}\">\n\t\t\t{} {} {} {}\n\t\t\t{} {} {} {}\n\t\t</Data>\n\t</Key>\n</KeyFile>\n",
        hex::encode_upper(&h[..4]),
        groups[0], groups[1], groups[2], groups[3], groups[4], groups[5], groups[6], groups[7]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs7_padding_matches_keepassxc() {
        let c = [0xAAu8; 32];
        let p = pad_challenge(&c).unwrap();
        assert_eq!(&p[..32], &c);
        assert!(p[32..].iter().all(|&b| b == 32));
        let p = pad_challenge(&[1u8; 64]).unwrap();
        assert_eq!(p, [1u8; 64]);
        assert!(pad_challenge(&[0u8; 65]).is_err());
    }

    #[test]
    fn keyfile_formats() {
        let raw = [9u8; 32];
        assert_eq!(keyfile_key(&raw).unwrap().expose(), &raw);
        let hx = hex::encode([0xabu8; 32]);
        assert_eq!(keyfile_key(hx.as_bytes()).unwrap().expose(), &[0xab; 32]);
        let other = b"just some file contents";
        assert_eq!(keyfile_key(other).unwrap().expose(), &sha256(&[other]));
        let v2 = generate_keyfile_v2();
        let k = keyfile_key(v2.as_bytes()).unwrap();
        assert_eq!(k.len(), 32);
        // corrupt the checksum -> error, never a silent fallback to hashing
        let bad = v2.replacen("Hash=\"", "Hash=\"00", 1);
        assert!(keyfile_key(bad.as_bytes()).is_err());
        // v1 base64
        let v1 = "<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=</Data></Key></KeyFile>";
        let k = keyfile_key(v1.as_bytes()).unwrap();
        assert_eq!(k.expose(), &(1u8..=32).collect::<Vec<_>>()[..]);
        // XML that isn't a KeyFile is hashed like any other file
        let x = b"<?xml version=\"1.0\"?><Other/>";
        assert_eq!(keyfile_key(x).unwrap().expose(), &sha256(&[x]));
    }

    #[test]
    fn composite_password_only_matches_kdbx_spec() {
        // KDBX: composite = SHA256(SHA256(pw))
        let ck = CompositeKey::new().with_password(b"test");
        let raw = ck.raw_kdbx4(&[0u8; 32]).unwrap();
        let expect = sha256(&[&sha256(&[b"test"])]);
        assert_eq!(raw.expose(), &expect);
    }

    #[test]
    fn same_credentials_checks_pinned_yubikey_serial() {
        struct StubKey(u32);
        impl ChallengeResponder for StubKey {
            fn respond(&self, _: &[u8]) -> Result<SecretBytes> {
                Ok(SecretBytes::from_slice(&[0u8; 20]))
            }
            fn describe(&self) -> String {
                format!("Stub {}", self.0)
            }
            fn pinned_serial(&self) -> Option<u32> {
                Some(self.0)
            }
        }
        let a = CompositeKey::new().with_password(b"pw").with_responder(Box::new(StubKey(111)));
        let b = CompositeKey::new().with_password(b"pw").with_responder(Box::new(StubKey(222)));
        let a2 = CompositeKey::new().with_password(b"pw").with_responder(Box::new(StubKey(111)));
        assert!(!a.same_credentials_as(&b));
        assert!(a.same_credentials_as(&a2));

        struct SlotKey(Option<u32>, u8);
        impl ChallengeResponder for SlotKey {
            fn respond(&self, _: &[u8]) -> Result<SecretBytes> {
                Ok(SecretBytes::from_slice(&[0u8; 20]))
            }
            fn describe(&self) -> String {
                "slot".into()
            }
            fn pinned_serial(&self) -> Option<u32> {
                self.0
            }
            fn slot(&self) -> Option<u8> {
                Some(self.1)
            }
        }
        let s1 = CompositeKey::new().with_password(b"pw").with_responder(Box::new(SlotKey(Some(111), 1)));
        let s2 = CompositeKey::new().with_password(b"pw").with_responder(Box::new(SlotKey(Some(111), 2)));
        let unpinned_a = CompositeKey::new().with_password(b"pw").with_responder(Box::new(SlotKey(None, 2)));
        let unpinned_b = CompositeKey::new().with_password(b"pw").with_responder(Box::new(SlotKey(None, 2)));
        assert!(!s1.same_credentials_as(&s2));
        assert!(!unpinned_a.same_credentials_as(&unpinned_b));
    }

    #[test]
    fn xml_keyfile_accepts_v200_and_cdata() {
        let key = [0x5Au8; 32];
        let h = sha256(&[&key]);
        let xml = format!(
            "<?xml version=\"1.0\"?><KeyFile><Meta><Version>2.00</Version></Meta><Key><Data Hash=\"{}\"><![CDATA[{}]]></Data></Key></KeyFile>",
            hex::encode_upper(&h[..4]),
            hex::encode_upper(key)
        );
        assert_eq!(keyfile_key(xml.as_bytes()).unwrap().expose(), &key);
    }

    #[cfg(unix)]
    #[test]
    fn with_keyfile_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("key.fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(CompositeKey::new().with_keyfile(&fifo).is_err());
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).expect("with_keyfile blocked on FIFO"));
    }
}
