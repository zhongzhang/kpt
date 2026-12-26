//! KDBX container: KDBX 3.1 (read-only) and KDBX 4.0 / 4.1 (read + write).
//!
//! Implemented from the public KDBX specification (keepass.info) and checked
//! against KeePassXC's observable behaviour. Every length read from the file is
//! bounds-checked before allocation.

use std::io::{Read, Write};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use zeroize::Zeroizing;

use crate::crypto::{hmac_sha256, hmac_sha256_verify, sha256, sha512, InnerStream, OuterCipher, INNER_CHACHA20};
use crate::error::{Error, Result};
use crate::kdf::{Kdf, KdfLimits, VariantDict, VT_BYTES};
use crate::keys::CompositeKey;
use crate::secret::{Protected, SecretBytes, WipeVec};
use crate::xml::{self, Element};

pub const SIG1: u32 = 0x9AA2_D903;
pub const SIG2_KDBX: u32 = 0xB54B_FB67;
pub const SIG2_KDB1: u32 = 0xB54B_FB65;

const MAX_HEADER_FIELD: usize = 1 << 20; // 1 MiB per header field
pub(crate) const MAX_HEADER_TOTAL: usize = 16 << 20;
const MAX_BLOCK: usize = 256 << 20;
pub(crate) const MAX_DECOMPRESSED: u64 = 1 << 30; // 1 GiB (bomb guard)
const MAX_BINARY: usize = 256 << 20;
pub(crate) const MAX_BINARIES: usize = 100_000;

#[derive(Clone, Debug)]
pub struct Binary {
    pub protect: bool,
    pub data: Protected,
}

#[derive(Clone, Debug)]
pub struct Header {
    pub major: u16,
    pub minor: u16,
    pub cipher: OuterCipher,
    pub compressed: bool,
    pub kdf: Kdf,
    /// Raw KDF dictionary (kept to preserve unknown parameters on save).
    pub kdf_dict: VariantDict,
    /// Raw public custom data (KDBX 4), preserved verbatim.
    pub public_custom_data: Option<Vec<u8>>,
    /// Header fields with ids we do not know (preserved, KDBX 4 only).
    pub unknown_fields: Vec<(u8, Vec<u8>)>,
}

pub struct Database {
    pub header: Header,
    pub root: Element,
    pub binaries: Vec<Binary>,
    pub inner_stream_id: u32,
    pub unknown_inner_fields: Vec<(u8, Zeroizing<Vec<u8>>)>,
    pub key: CompositeKey,
    pub legacy_kdbx3: bool,
    pub last_kdf_ms: u128,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Database(kdbx {}.{}, {} binaries)", self.header.major, self.header.minor, self.binaries.len())
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        self.root.wipe();
    }
}

struct Cursor<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or_else(|| Error::Format("length overflow".into()))?;
        if end > self.d.len() {
            return Err(Error::Format("unexpected end of file".into()));
        }
        let s = &self.d[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

struct RawHeader {
    major: u16,
    minor: u16,
    fields: Vec<(u8, Vec<u8>)>,
    end: usize,
}

fn read_raw_header(data: &[u8]) -> Result<RawHeader> {
    let mut c = Cursor { d: data, p: 0 };
    let s1 = c.u32().map_err(|_| Error::BadSignature)?;
    let s2 = c.u32().map_err(|_| Error::BadSignature)?;
    if s1 != SIG1 {
        return Err(Error::BadSignature);
    }
    if s2 == SIG2_KDB1 {
        return Err(Error::Unsupported("KeePass 1.x (.kdb) databases".into()));
    }
    if s2 != SIG2_KDBX {
        return Err(Error::BadSignature);
    }
    let minor = c.u16()?;
    let major = c.u16()?;
    if !(2..=4).contains(&major) {
        return Err(Error::Unsupported(format!("KDBX version {major}.{minor}")));
    }
    let mut fields = Vec::new();
    let mut total = 0usize;
    loop {
        let id = c.u8()?;
        let len = if major >= 4 { c.u32()? as usize } else { c.u16()? as usize };
        if len > MAX_HEADER_FIELD {
            return Err(Error::Limit(format!("header field {id} is {len} bytes")));
        }
        total += len;
        if total > MAX_HEADER_TOTAL {
            return Err(Error::Limit("header too large".into()));
        }
        let v = c.take(len)?.to_vec();
        if id == 0 {
            break;
        }
        if fields.iter().any(|(i, _)| *i == id) {
            return Err(Error::Format(format!("duplicate header field {id}")));
        }
        fields.push((id, v));
    }
    Ok(RawHeader { major, minor, fields, end: c.p })
}

fn field(h: &RawHeader, id: u8) -> Option<&[u8]> {
    h.fields.iter().find(|(i, _)| *i == id).map(|(_, v)| v.as_slice())
}

fn req<'a>(h: &'a RawHeader, id: u8, name: &str) -> Result<&'a [u8]> {
    field(h, id).ok_or_else(|| Error::Format(format!("missing header field {name}")))
}

fn u32_field(v: &[u8], name: &str) -> Result<u32> {
    Ok(u32::from_le_bytes(v.try_into().map_err(|_| Error::Format(format!("{name} must be 4 bytes")))?))
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    gunzip_bounded(data, MAX_DECOMPRESSED)
}

fn gunzip_bounded(data: &[u8], limit: u64) -> Result<Zeroizing<Vec<u8>>> {
    let isize_hint = data
        .len()
        .checked_sub(4)
        .map_or(0, |i| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize);
    let cap = isize_hint.min(data.len().saturating_mul(1032)).min(limit as usize).min(64 << 20);
    let mut out = WipeVec::try_with_capacity(cap)
        .ok_or_else(|| Error::Limit(format!("cannot allocate {} MiB to decompress", cap >> 20)))?;
    std::io::copy(&mut GzDecoder::new(data).take(limit.saturating_add(1)), &mut out)
        .map_err(|e| Error::Format(format!("gzip: {e}")))?;
    if out.len() as u64 > limit {
        return Err(Error::Limit("decompressed payload exceeds size budget".into()));
    }
    Ok(out.into_zeroizing())
}

/// Inspect a file's header without decrypting (used by `kpt info`).
pub fn probe(data: &[u8]) -> Result<(u16, u16, OuterCipher, Kdf)> {
    let h = read_raw_header(data)?;
    let cipher = OuterCipher::from_uuid(req(&h, 2, "CipherID")?)?;
    let kdf = if h.major >= 4 {
        Kdf::from_dict(&VariantDict::parse(req(&h, 11, "KdfParameters")?)?)?.0
    } else {
        let r =
            u64::from_le_bytes(req(&h, 6, "TransformRounds")?.try_into().map_err(|_| Error::Format("rounds".into()))?);
        Kdf::Aes { rounds: r }
    };
    Ok((h.major, h.minor, cipher, kdf))
}

impl Database {
    pub fn open(data: &[u8], key: CompositeKey, limits: &KdfLimits) -> Result<Database> {
        let mut db = open_with_ref(data, &key, limits)?;
        db.key = key;
        Ok(db)
    }

    /// Re-opens `data` using the existing `CompositeKey`, swapping state only on
    /// success so a failed reload leaves the open session and edits untouched.
    pub fn reload(&mut self, data: &[u8], limits: &KdfLimits) -> Result<()> {
        let mut fresh = open_with_ref(data, &self.key, limits)?;
        std::mem::swap(&mut fresh.key, &mut self.key);
        *self = fresh;
        Ok(())
    }

    /// Serialises to KDBX 4.x bytes. Regenerates master seed, KDF seed, IV and
    /// inner stream key (as KeePassXC does on every save), which re-runs the
    /// KDF and, for hardware-key databases, the challenge-response.
    pub fn save_kdbx4(&mut self) -> Result<Vec<u8>> {
        self.save_kdbx4_verified().map(|(b, _)| b)
    }

    /// Like `save_kdbx4`, also returning the transformed key so the caller can
    /// decrypt-verify the produced bytes without a second KDF run or a second
    /// YubiKey touch (`verify_bytes`).
    pub fn save_kdbx4_verified(&mut self) -> Result<(Vec<u8>, SecretBytes)> {
        if self.legacy_kdbx3 {
            return Err(Error::Unsupported(
                "this is a KDBX 3.1 file; in KeePassXC set Database Settings > Security > Encryption to \
                 KDBX 4, then save (kpt writes KDBX 4 only, never downgrades)"
                    .into(),
            ));
        }
        // Debug builds only: inject a self-consistent model bug (an entry lost
        // in memory) so tests can prove a "verified" bad save keeps the old copy.
        #[cfg(debug_assertions)]
        if std::env::var("KPT_FAULT").is_ok_and(|v| v == "model-drop-entry") {
            fn drop_first_entry(e: &mut crate::xml::Element) -> bool {
                use crate::xml::Node;
                if let Some(i) = e.children.iter().position(|n| matches!(n, Node::Elem(c) if c.name == "Entry")) {
                    e.children.remove(i);
                    return true;
                }
                e.elems_mut().any(drop_first_entry)
            }
            drop_first_entry(&mut self.root);
        }
        let h = &self.header;
        // Fresh randomness for every save.
        let master_seed = crate::rng::bytes::<32>();
        let mut iv = vec![0u8; h.cipher.iv_len()];
        crate::rng::fill(&mut iv);
        // KeePassXC's randomizeSeed() keeps the current seed length (8..=32).
        let seed_len = h.kdf_dict.get_bytes("S").map_or(32, |s| s.len()).clamp(8, 32);
        let mut kdf_seed = vec![0u8; seed_len];
        crate::rng::fill(&mut kdf_seed);
        // New dictionary built locally; committed to the header only after
        // the bytes are produced (a failed save leaves `self` unchanged).
        let mut new_dict = h.kdf_dict.clone();
        new_dict.set("S", VT_BYTES, kdf_seed.clone());
        // One source of truth: the KDF actually run is parsed from the
        // dictionary that is written (struct/dict divergence = lockout).
        let (dict_kdf, dict_seed) = Kdf::from_dict(&new_dict)?;
        if dict_kdf != h.kdf || dict_seed != kdf_seed {
            return Err(Error::Format("internal: KDF parameters disagree with header dictionary; not saving".into()));
        }

        let raw = self.key.raw_kdbx4(&kdf_seed)?;
        let raw32: &[u8; 32] = raw.expose().try_into().unwrap();
        let t0 = std::time::Instant::now();
        let transformed = h.kdf.transform(raw32, &kdf_seed)?;
        self.last_kdf_ms = t0.elapsed().as_millis();
        drop(raw);
        let fk = Zeroizing::new(sha256(&[&master_seed, transformed.expose()]));
        let hb = Zeroizing::new(sha512(&[&master_seed, transformed.expose(), &[1u8]]));
        let final_key = SecretBytes::from_slice(&*fk);
        let hmac_base = SecretBytes::from_slice(&*hb);

        // ---- outer header
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&SIG1.to_le_bytes());
        hdr.extend_from_slice(&SIG2_KDBX.to_le_bytes());
        hdr.extend_from_slice(&h.minor.to_le_bytes());
        hdr.extend_from_slice(&h.major.to_le_bytes());
        let mut put = |id: u8, v: &[u8]| {
            hdr.push(id);
            hdr.extend_from_slice(&(v.len() as u32).to_le_bytes());
            hdr.extend_from_slice(v);
        };
        put(2, &h.cipher.uuid());
        put(3, &(h.compressed as u32).to_le_bytes());
        put(4, &master_seed);
        put(7, &iv);
        put(11, &new_dict.serialize());
        if let Some(pcd) = &h.public_custom_data {
            put(12, pcd);
        }
        for (id, v) in &h.unknown_fields {
            put(*id, v);
        }
        put(0, b"\r\n\r\n");
        let hdr_hash = sha256(&[&hdr]);
        let hdr_hmac = hmac_sha256(&*block_key(hmac_base.expose(), u64::MAX), &[&hdr]);

        // ---- inner header + XML
        let inner_id = if self.inner_stream_id == crate::crypto::INNER_SALSA20 {
            crate::crypto::INNER_SALSA20
        } else {
            INNER_CHACHA20
        };
        let inner_key = Zeroizing::new(crate::rng::bytes::<64>().to_vec());
        let mut stream = InnerStream::new(inner_id, &inner_key)?;
        let mut payload = WipeVec::default();
        let iput = |p: &mut WipeVec, id: u8, v: &[u8]| {
            p.push(id);
            p.extend_from_slice(&(v.len() as u32).to_le_bytes());
            p.extend_from_slice(v);
        };
        iput(&mut payload, 1, &inner_id.to_le_bytes());
        iput(&mut payload, 2, &inner_key);
        for b in &self.binaries {
            let d = b.data.reveal();
            let mut v = Zeroizing::new(Vec::with_capacity(d.len() + 1));
            v.push(b.protect as u8);
            v.extend_from_slice(&d);
            iput(&mut payload, 3, &v);
        }
        for (id, v) in &self.unknown_inner_fields {
            iput(&mut payload, *id, v);
        }
        iput(&mut payload, 0, &[]);
        // Binary payloads are not stream-encrypted in KDBX 4; only XML values are.
        let x = xml::write(&self.root, &mut stream)?;
        payload.extend_from_slice(&x);
        drop(x);

        let compressed: WipeVec = if h.compressed {
            let mut e = GzEncoder::new(WipeVec::with_capacity(payload.len() / 4), Compression::default());
            e.write_all(&payload)?;
            e.finish()?
        } else {
            payload
        };
        let ct = h.cipher.encrypt(final_key.expose().try_into().unwrap(), &iv, &compressed)?;

        let mut out = hdr;
        out.extend_from_slice(&hdr_hash);
        out.extend_from_slice(&hdr_hmac);
        // HMAC block stream, 1 MiB blocks.
        let mut idx: u64 = 0;
        for chunk in ct.chunks(1 << 20) {
            write_block(&mut out, hmac_base.expose(), idx, chunk);
            idx += 1;
        }
        write_block(&mut out, hmac_base.expose(), idx, &[]);
        self.header.kdf_dict = new_dict;
        Ok((out, transformed))
    }

    /// For a passive hardware key: re-challenge with the KDF seed that was
    /// written into `bytes` and require the identical response.
    pub fn reconfirm_written(&self, bytes: &[u8]) -> Result<()> {
        if self.key.responder.is_none() {
            return Ok(());
        }
        let h = read_raw_header(bytes)?;
        let dict = VariantDict::parse(req(&h, 11, "KdfParameters")?)?;
        let (_, seed) = Kdf::from_dict(&dict)?;
        self.key.reconfirm(&seed)
    }

    pub fn verify_bytes(&self, bytes: &[u8], transformed: &SecretBytes) -> Result<()> {
        let h = read_raw_header(bytes)?;
        let other = open_kdbx4_inner(bytes, h, &CompositeKey::new(), Some(transformed), &KdfLimits::unlimited())?;
        if !self.root.same_canonical_as(&other.root) || self.binaries.len() != other.binaries.len() {
            return Err(Error::Format("post-save verification failed: written file differs".into()));
        }
        for (x, y) in self.binaries.iter().zip(other.binaries.iter()) {
            if x.protect != y.protect || !x.data.ct_eq(&y.data) {
                return Err(Error::Format("post-save verification failed: attachment differs".into()));
            }
        }
        Ok(())
    }
}

/// Rewrites every Binary/Value Ref="<KDBX3 id>" to its pool index.
fn remap_binary_refs(e: &mut Element, map: &[(String, usize)]) {
    if e.name == "Value" {
        if let Some(r) = e.attr("Ref").map(|s| s.to_string()) {
            match map.iter().find(|(i, _)| *i == r) {
                Some((_, n)) => e.set_attr("Ref", &n.to_string()),
                // dangling: point past the pool (shown empty, as KeePassXC does)
                None => e.set_attr("Ref", &u32::MAX.to_string()),
            }
        }
    }
    for c in e.elems_mut() {
        remap_binary_refs(c, map);
    }
}

fn block_key(base: &[u8], idx: u64) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(sha512(&[&idx.to_le_bytes(), base]))
}

fn write_block(out: &mut Vec<u8>, base: &[u8], idx: u64, data: &[u8]) {
    let k = block_key(base, idx);
    let len = (data.len() as u32).to_le_bytes();
    let mac = hmac_sha256(&*k, &[&idx.to_le_bytes(), &len, data]);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&len);
    out.extend_from_slice(data);
}

fn open_with_ref(data: &[u8], key: &CompositeKey, limits: &KdfLimits) -> Result<Database> {
    let h = read_raw_header(data)?;
    if h.major >= 4 {
        open_kdbx4_inner(data, h, key, None, limits)
    } else {
        open_kdbx3(data, h, key, limits)
    }
}

fn open_kdbx4_inner(
    data: &[u8],
    h: RawHeader,
    key: &CompositeKey,
    pre: Option<&SecretBytes>,
    limits: &KdfLimits,
) -> Result<Database> {
    let cipher = OuterCipher::from_uuid(req(&h, 2, "CipherID")?)?;
    let comp = u32_field(req(&h, 3, "CompressionFlags")?, "CompressionFlags")?;
    if comp > 1 {
        return Err(Error::Unsupported(format!("compression {comp}")));
    }
    let master_seed = req(&h, 4, "MasterSeed")?;
    if master_seed.len() != 32 {
        return Err(Error::Format("master seed must be 32 bytes".into()));
    }
    let iv = req(&h, 7, "EncryptionIV")?;
    let kdf_dict = VariantDict::parse(req(&h, 11, "KdfParameters")?)?;
    let (kdf, kdf_seed) = Kdf::from_dict(&kdf_dict)?;
    if kdf_seed.len() < 8 || kdf_seed.len() > 64 {
        return Err(Error::Format("KDF seed length out of range".into()));
    }
    kdf.check_limits(limits)?;
    let known = [2u8, 3, 4, 7, 11, 12];
    let unknown_fields: Vec<(u8, Vec<u8>)> = h.fields.iter().filter(|(i, _)| !known.contains(i)).cloned().collect();
    // KDBX3-only fields in a KDBX4 header are dropped (KeePassXC ignores them too).
    let unknown_fields: Vec<(u8, Vec<u8>)> =
        unknown_fields.into_iter().filter(|(i, _)| ![5u8, 6, 8, 9, 10].contains(i)).collect();

    let hdr_bytes = &data[..h.end];
    let mut c = Cursor { d: data, p: h.end };
    let stored_hash = c.take(32)?;
    let stored_hmac = c.take(32)?;
    if !bool::from(subtle::ConstantTimeEq::ct_eq(&sha256(&[hdr_bytes])[..], stored_hash)) {
        return Err(Error::Integrity);
    }

    let (transformed, kdf_ms) = match pre {
        Some(t) => (t.clone(), 0),
        None => {
            let raw = key.raw_kdbx4(&kdf_seed)?;
            let t0 = std::time::Instant::now();
            let tr = kdf.transform(raw.expose().try_into().unwrap(), &kdf_seed)?;
            (tr, t0.elapsed().as_millis())
        }
    };
    let hb = Zeroizing::new(sha512(&[master_seed, transformed.expose(), &[1u8]]));
    let hmac_base = SecretBytes::from_slice(&*hb);
    if !hmac_sha256_verify(&*block_key(hmac_base.expose(), u64::MAX), &[hdr_bytes], stored_hmac) {
        return Err(Error::BadKey);
    }
    let fk = Zeroizing::new(sha256(&[master_seed, transformed.expose()]));
    let final_key = SecretBytes::from_slice(&*fk);

    let mut ct = Zeroizing::new(Vec::new());
    let mut idx: u64 = 0;
    loop {
        let mac = c.take(32)?;
        let len_b = c.take(4)?;
        let len = u32::from_le_bytes(len_b.try_into().unwrap()) as usize;
        if len > MAX_BLOCK {
            return Err(Error::Limit("HMAC block too large".into()));
        }
        let d = c.take(len)?;
        let k = block_key(hmac_base.expose(), idx);
        if !hmac_sha256_verify(&*k, &[&idx.to_le_bytes(), len_b, d], mac) {
            return Err(Error::Integrity);
        }
        if len == 0 {
            break;
        }
        if ct.len().saturating_add(len) > MAX_DECOMPRESSED as usize {
            return Err(Error::Limit("payload too large".into()));
        }
        ct.extend_from_slice(d);
        idx += 1;
    }
    let plain = cipher.decrypt(final_key.expose().try_into().unwrap(), iv, &ct).map_err(|e| match e {
        Error::BadKey => Error::Integrity,
        other => other,
    })?;
    let payload = if comp == 1 { gunzip(&plain)? } else { plain };

    let mut ic = Cursor { d: &payload, p: 0 };
    let mut inner_id = None;
    let mut inner_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut binaries = Vec::new();
    let mut unknown_inner_fields = Vec::new();
    let mut unknown_inner_bytes = 0usize;
    loop {
        let id = ic.u8()?;
        let len = ic.u32()? as usize;
        if len > MAX_BINARY + 1 {
            return Err(Error::Limit("inner header field too large".into()));
        }
        let v = ic.take(len)?;
        match id {
            0 => break,
            1 => inner_id = Some(u32_field(v, "InnerRandomStreamID")?),
            2 => inner_key = Some(Zeroizing::new(v.to_vec())),
            3 => {
                if v.is_empty() {
                    return Err(Error::Format("empty binary".into()));
                }
                if binaries.len() >= MAX_BINARIES {
                    return Err(Error::Limit("too many binaries".into()));
                }
                binaries.push(Binary { protect: v[0] & 1 == 1, data: Protected::new(&v[1..]) });
            }
            _ => {
                unknown_inner_bytes = unknown_inner_bytes.saturating_add(len);
                if unknown_inner_bytes > MAX_HEADER_TOTAL {
                    return Err(Error::Limit("unknown inner header fields too large".into()));
                }
                unknown_inner_fields.push((id, Zeroizing::new(v.to_vec())));
            }
        }
    }
    let inner_id = inner_id.ok_or_else(|| Error::Format("missing inner stream id".into()))?;
    let inner_key = inner_key.ok_or_else(|| Error::Format("missing inner stream key".into()))?;
    let mut stream = InnerStream::new(inner_id, &inner_key)?;
    let root = xml::parse(&payload[ic.p..], &mut stream)?;

    Ok(Database {
        header: Header {
            major: h.major,
            minor: h.minor,
            cipher,
            compressed: comp == 1,
            kdf,
            kdf_dict,
            public_custom_data: field(&h, 12).map(|v| v.to_vec()),
            unknown_fields,
        },
        root,
        binaries,
        inner_stream_id: inner_id,
        unknown_inner_fields,
        key: CompositeKey::new(),
        legacy_kdbx3: false,
        last_kdf_ms: kdf_ms,
    })
}

fn open_kdbx3(data: &[u8], h: RawHeader, key: &CompositeKey, limits: &KdfLimits) -> Result<Database> {
    let cipher = OuterCipher::from_uuid(req(&h, 2, "CipherID")?)?;
    let comp = u32_field(req(&h, 3, "CompressionFlags")?, "CompressionFlags")?;
    if comp > 1 {
        return Err(Error::Unsupported(format!("compression {comp}")));
    }
    let master_seed = req(&h, 4, "MasterSeed")?;
    if master_seed.len() != 32 {
        return Err(Error::Format("master seed must be 32 bytes".into()));
    }
    let tseed = req(&h, 5, "TransformSeed")?;
    let rounds = u64::from_le_bytes(
        req(&h, 6, "TransformRounds")?
            .try_into()
            .map_err(|_| Error::Format("TransformRounds must be 8 bytes".into()))?,
    );
    let iv = req(&h, 7, "EncryptionIV")?;
    let psk = req(&h, 8, "ProtectedStreamKey")?;
    let ssb = req(&h, 9, "StreamStartBytes")?;
    let inner_id = u32_field(req(&h, 10, "InnerRandomStreamID")?, "InnerRandomStreamID")?;
    let kdf = Kdf::Aes { rounds };
    kdf.check_limits(limits)?;

    let t0 = std::time::Instant::now();
    let raw = key.raw_kdbx3()?;
    let transformed = kdf.transform(raw.expose().try_into().unwrap(), tseed)?;
    let kdf_ms = t0.elapsed().as_millis();
    let cr = key.cr_kdbx3(master_seed)?;
    let fk = Zeroizing::new(match &cr {
        Some(c) => sha256(&[master_seed, c.expose(), transformed.expose()]),
        None => sha256(&[master_seed, transformed.expose()]),
    });
    let final_key = SecretBytes::from_slice(&*fk);
    let plain = cipher.decrypt(final_key.expose().try_into().unwrap(), iv, &data[h.end..])?;
    if plain.len() < 32 || !bool::from(subtle::ConstantTimeEq::ct_eq(&plain[..32], ssb)) {
        return Err(Error::BadKey);
    }
    // Hashed block stream
    let mut c = Cursor { d: &plain[32..], p: 0 };
    let mut body = WipeVec::default();
    let mut expect_idx = 0u32;
    loop {
        let idx = c.u32()?;
        if idx != expect_idx {
            return Err(Error::Integrity);
        }
        let hash = c.take(32)?;
        let len = c.u32()? as usize;
        if len > MAX_BLOCK {
            return Err(Error::Limit("block too large".into()));
        }
        if len == 0 {
            if hash.iter().any(|&b| b != 0) {
                return Err(Error::Integrity);
            }
            break;
        }
        let d = c.take(len)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&sha256(&[d])[..], hash)) {
            return Err(Error::Integrity);
        }
        if body.len().saturating_add(len) > MAX_DECOMPRESSED as usize {
            return Err(Error::Limit("payload too large".into()));
        }
        body.extend_from_slice(d);
        expect_idx = expect_idx.checked_add(1).ok_or(Error::Integrity)?;
    }
    let xml_bytes = if comp == 1 { gunzip(&body)? } else { body.into_zeroizing() };
    let mut stream = InnerStream::new(inner_id, psk)?;
    let mut root = xml::parse(&xml_bytes, &mut stream)?;
    // KDBX 3.x stores SHA-256(header) in Meta/HeaderHash; verify when present.
    if let Some(hh) = root.child("Meta").and_then(|m| m.child_text("HeaderHash")).filter(|t| !t.trim().is_empty()) {
        use base64::Engine;
        let want = base64::engine::general_purpose::STANDARD
            .decode(hh.trim())
            .map_err(|_| Error::Format("HeaderHash not base64".into()))?;
        let got = sha256(&[&data[..h.end]]);
        if !bool::from(subtle::ConstantTimeEq::ct_eq(&got[..], &want[..])) {
            return Err(Error::Integrity);
        }
    }

    // KDBX3 keeps attachments in Meta/Binaries; move them into the pool so the
    // in-memory model is the same as for KDBX 4.
    let mut binaries = Vec::new();
    let mut id_map: Vec<(String, usize)> = Vec::new();
    if let Some(meta) = root.child_mut("Meta") {
        if let Some(bins) = meta.child("Binaries") {
            // KeePassXC keys the KDBX3 pool by the ID string; entries refer to
            // it with <Value Ref="id"/>. Map each ID to its new pool index and
            // rewrite the refs (duplicate IDs: last wins, as in KeePassXC).
            let mut by_id: Vec<(String, Binary)> = Vec::new();
            let mut total_bin_bytes: u64 = 0;
            for b in bins.children_named("Binary") {
                if by_id.len() >= MAX_BINARIES {
                    return Err(Error::Limit("too many binaries".into()));
                }
                let id: String = b.attr("ID").unwrap_or("").to_string();
                let raw: Zeroizing<Vec<u8>> = if let Some(s) = &b.secret {
                    s.reveal()
                } else {
                    use base64::Engine;
                    Zeroizing::new(
                        base64::engine::general_purpose::STANDARD
                            .decode(b.text().trim())
                            .map_err(|_| Error::Format("binary not base64".into()))?,
                    )
                };
                let remaining = MAX_DECOMPRESSED.saturating_sub(total_bin_bytes).min(MAX_BINARY as u64);
                let raw = if b.attr("Compressed").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
                    gunzip_bounded(&raw, remaining)?
                } else {
                    if raw.len() as u64 > remaining {
                        return Err(Error::Limit("binary exceeds size budget".into()));
                    }
                    raw
                };
                total_bin_bytes = total_bin_bytes.saturating_add(raw.len() as u64);
                let bin = Binary { protect: b.secret.is_some(), data: Protected::new(&raw) };
                if let Some(slot) = by_id.iter_mut().find(|(i, _)| *i == id) {
                    slot.1 = bin;
                } else {
                    by_id.push((id, bin));
                }
            }
            id_map = by_id.iter().enumerate().map(|(n, (i, _))| (i.clone(), n)).collect();
            binaries = by_id.into_iter().map(|(_, b)| b).collect();
        }
        meta.remove_children_named("Binaries");
        meta.remove_children_named("HeaderHash");
    }
    if !id_map.is_empty() {
        remap_binary_refs(&mut root, &id_map);
    }
    Ok(Database {
        header: Header {
            major: h.major,
            minor: h.minor,
            cipher,
            compressed: comp == 1,
            kdf,
            kdf_dict: VariantDict::default(),
            public_custom_data: None,
            unknown_fields: Vec::new(),
        },
        root,
        binaries,
        inner_stream_id: inner_id,
        unknown_inner_fields: Vec::new(),
        key: CompositeKey::new(),
        legacy_kdbx3: true,
        last_kdf_ms: kdf_ms,
    })
}

impl Database {
    pub fn kdf_to_dict(kdf: &Kdf, seed_len: usize) -> VariantDict {
        use crate::kdf::{KDF_AES_KDBX3, KDF_ARGON2D, KDF_ARGON2ID, VT_U32, VT_U64};
        let seed_len = seed_len.clamp(8, 32);
        let mut d = VariantDict { version: 0x0100, ..Default::default() };
        match kdf {
            Kdf::Aes { rounds } => {
                d.set("$UUID", VT_BYTES, KDF_AES_KDBX3.to_vec());
                d.set("R", VT_U64, rounds.to_le_bytes().to_vec());
                d.set("S", VT_BYTES, vec![0u8; 32]);
            }
            Kdf::Argon2 { id, memory, iterations, parallelism, version } => {
                d.set("$UUID", VT_BYTES, if *id { KDF_ARGON2ID.to_vec() } else { KDF_ARGON2D.to_vec() });
                d.set("S", VT_BYTES, vec![0u8; seed_len]);
                d.set("P", VT_U32, parallelism.to_le_bytes().to_vec());
                d.set("M", VT_U64, memory.to_le_bytes().to_vec());
                d.set("I", VT_U64, iterations.to_le_bytes().to_vec());
                d.set("V", VT_U32, version.to_le_bytes().to_vec());
            }
        }
        d
    }

    /// Updates the outer encryption cipher used on subsequent saves.
    pub fn set_cipher(&mut self, cipher: OuterCipher) {
        self.header.cipher = cipher;
    }

    /// Updates both `header.kdf` and `header.kdf_dict` consistently for subsequent saves.
    pub fn set_kdf(&mut self, kdf: Kdf) {
        let seed_len = match &kdf {
            Kdf::Aes { .. } => 32,
            Kdf::Argon2 { .. } => self.header.kdf_dict.get_bytes("S").map_or(32, |s| s.len()).clamp(8, 32),
        };
        self.header.kdf_dict = Self::kdf_to_dict(&kdf, seed_len);
        self.header.kdf = kdf;
    }

    /// A new empty KDBX 4.0 database (ChaCha20 outer cipher, gzip, ChaCha20 inner stream),
    /// with the Meta/Root skeleton KeePassXC writes for a new database.
    pub fn new_empty(name: &str, key: CompositeKey, kdf: Kdf) -> Result<Database> {
        Self::new_empty_with_cipher(name, key, OuterCipher::ChaCha20, kdf)
    }

    /// Like [`Database::new_empty`] with an explicit outer cipher choice.
    pub fn new_empty_with_cipher(name: &str, key: CompositeKey, cipher: OuterCipher, kdf: Kdf) -> Result<Database> {
        use crate::db::{new_uuid, now_kdbx4};
        let d = Self::kdf_to_dict(&kdf, 32);
        let now = now_kdbx4();
        let zero = "AAAAAAAAAAAAAAAAAAAAAA==";
        let xml_src = format!(
            r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile><Meta><Generator>kpt</Generator><DatabaseName>{name}</DatabaseName><DatabaseNameChanged>{now}</DatabaseNameChanged><DatabaseDescription/><DatabaseDescriptionChanged>{now}</DatabaseDescriptionChanged><DefaultUserName/><DefaultUserNameChanged>{now}</DefaultUserNameChanged><MaintenanceHistoryDays>365</MaintenanceHistoryDays><Color/><MasterKeyChanged>{now}</MasterKeyChanged><MasterKeyChangeRec>-1</MasterKeyChangeRec><MasterKeyChangeForce>-1</MasterKeyChangeForce><MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection><CustomIcons/><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>{zero}</RecycleBinUUID><RecycleBinChanged>{now}</RecycleBinChanged><EntryTemplatesGroup>{zero}</EntryTemplatesGroup><EntryTemplatesGroupChanged>{now}</EntryTemplatesGroupChanged><LastSelectedGroup>{zero}</LastSelectedGroup><LastTopVisibleGroup>{zero}</LastTopVisibleGroup><HistoryMaxItems>10</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize><SettingsChanged>{now}</SettingsChanged><CustomData/></Meta><Root><Group><UUID>{gid}</UUID><Name>Root</Name><Notes/><IconID>48</IconID><Times><LastModificationTime>{now}</LastModificationTime><CreationTime>{now}</CreationTime><LastAccessTime>{now}</LastAccessTime><ExpiryTime>{now}</ExpiryTime><Expires>False</Expires><UsageCount>0</UsageCount><LocationChanged>{now}</LocationChanged></Times><IsExpanded>True</IsExpanded><DefaultAutoTypeSequence/><EnableAutoType>null</EnableAutoType><EnableSearching>null</EnableSearching><LastTopVisibleEntry>{zero}</LastTopVisibleEntry></Group><DeletedObjects/></Root></KeePassFile>"#,
            name = xml_escape(name),
            gid = new_uuid()
        );
        let mut dummy = InnerStream::new(INNER_CHACHA20, &[0u8; 64])?;
        let root = xml::parse(xml_src.as_bytes(), &mut dummy)?;
        Ok(Database {
            header: Header {
                major: 4,
                minor: 0,
                cipher,
                compressed: true,
                kdf,
                kdf_dict: d,
                public_custom_data: None,
                unknown_fields: Vec::new(),
            },
            root,
            binaries: Vec::new(),
            inner_stream_id: INNER_CHACHA20,
            unknown_inner_fields: Vec::new(),
            key,
            legacy_kdbx3: false,
            last_kdf_ms: 0,
        })
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}
