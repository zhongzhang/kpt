//! Cryptographic primitives used by the KDBX format.
//! All primitives come from the RustCrypto project; nothing here is home-grown
//! except the composition rules the KDBX format itself defines.

use aes::Aes256;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use cipher::{BlockEncrypt, KeyInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::SecretBytes;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Constant-time verification of an HMAC-SHA256 tag.
pub fn hmac_sha256_verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.verify_slice(tag).is_ok()
}

// ---------------------------------------------------------------------------
// Outer ciphers
// ---------------------------------------------------------------------------

pub const CIPHER_AES256: [u8; 16] = hex_literal(*b"31c1f2e6bf714350be5805216afc5aff");
pub const CIPHER_CHACHA20: [u8; 16] = hex_literal(*b"d6038a2b8b6f4cb5a524339a31dbb59a");
pub const CIPHER_TWOFISH: [u8; 16] = hex_literal(*b"ad68f29f576f4bb9a36ad47af965346c");
/// AES-128 is accepted by some readers but no KeePass/KeePassXC version writes it; rejected.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuterCipher {
    Aes256Cbc,
    ChaCha20,
    TwofishCbc,
}

impl OuterCipher {
    pub fn from_uuid(u: &[u8]) -> Result<Self> {
        if u == CIPHER_AES256 {
            Ok(Self::Aes256Cbc)
        } else if u == CIPHER_CHACHA20 {
            Ok(Self::ChaCha20)
        } else if u == CIPHER_TWOFISH {
            Ok(Self::TwofishCbc)
        } else {
            Err(Error::Unsupported(format!("outer cipher {}", hex::encode(u))))
        }
    }
    pub fn uuid(self) -> [u8; 16] {
        match self {
            Self::Aes256Cbc => CIPHER_AES256,
            Self::ChaCha20 => CIPHER_CHACHA20,
            Self::TwofishCbc => CIPHER_TWOFISH,
        }
    }
    pub fn iv_len(self) -> usize {
        match self {
            Self::ChaCha20 => 12,
            _ => 16,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes256Cbc => "AES-256-CBC",
            Self::ChaCha20 => "ChaCha20",
            Self::TwofishCbc => "Twofish-CBC",
        }
    }

    pub fn decrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if iv.len() != self.iv_len() {
            return Err(Error::Format("bad encryption IV length".into()));
        }
        match self {
            Self::Aes256Cbc => {
                let mut buf = Zeroizing::new(data.to_vec());
                let d = cbc::Decryptor::<Aes256>::new(key.into(), iv.into());
                let len = d.decrypt_padded_mut::<Pkcs7>(&mut buf).map_err(|_| Error::BadKey)?.len();
                zeroize::Zeroize::zeroize(&mut buf[len..]);
                buf.truncate(len);
                Ok(buf)
            }
            Self::TwofishCbc => {
                let mut buf = Zeroizing::new(data.to_vec());
                let d = cbc::Decryptor::<twofish::Twofish>::new(key.into(), iv.into());
                let len = d.decrypt_padded_mut::<Pkcs7>(&mut buf).map_err(|_| Error::BadKey)?.len();
                zeroize::Zeroize::zeroize(&mut buf[len..]);
                buf.truncate(len);
                Ok(buf)
            }
            Self::ChaCha20 => {
                let mut out = Zeroizing::new(data.to_vec());
                let mut c = chacha20::ChaCha20::new(key.into(), iv.into());
                c.apply_keystream(&mut out);
                Ok(out)
            }
        }
    }

    pub fn encrypt(self, key: &[u8; 32], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if iv.len() != self.iv_len() {
            return Err(Error::Format("bad encryption IV length".into()));
        }
        Ok(match self {
            Self::Aes256Cbc => {
                cbc::Encryptor::<Aes256>::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
            }
            Self::TwofishCbc => {
                cbc::Encryptor::<twofish::Twofish>::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
            }
            Self::ChaCha20 => {
                let mut out = data.to_vec();
                let mut c = chacha20::ChaCha20::new(key.into(), iv.into());
                c.apply_keystream(&mut out);
                out
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Inner (protected value) stream
// ---------------------------------------------------------------------------

pub const INNER_NONE: u32 = 0;
pub const INNER_SALSA20: u32 = 2;
pub const INNER_CHACHA20: u32 = 3;

pub enum InnerStream {
    None,
    Salsa20(salsa20::Salsa20),
    ChaCha20(chacha20::ChaCha20),
}

impl InnerStream {
    pub fn new(id: u32, key: &[u8]) -> Result<Self> {
        match id {
            INNER_NONE => Ok(Self::None),
            INNER_SALSA20 => {
                let k = Zeroizing::new(sha256(&[key]));
                const IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
                Ok(Self::Salsa20(salsa20::Salsa20::new((&*k).into(), (&IV).into())))
            }
            INNER_CHACHA20 => {
                let h = Zeroizing::new(sha512(&[key]));
                Ok(Self::ChaCha20(chacha20::ChaCha20::new((&h[..32]).into(), (&h[32..44]).into())))
            }
            1 => Err(Error::Unsupported("inner stream ArcFour (obsolete)".into())),
            n => Err(Error::Unsupported(format!("inner stream id {n}"))),
        }
    }
    pub fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::None => {}
            Self::Salsa20(c) => c.apply_keystream(buf),
            Self::ChaCha20(c) => c.apply_keystream(buf),
        }
    }
}

// ---------------------------------------------------------------------------
// AES-KDF (KDBX 3.1 and KDBX 4 "AES-KDF")
// ---------------------------------------------------------------------------

pub fn aes_kdf(raw: &[u8; 32], seed: &[u8], rounds: u64) -> Result<SecretBytes> {
    if seed.len() != 32 {
        return Err(Error::Format("AES-KDF seed must be 32 bytes".into()));
    }
    let cipher = Aes256::new(seed.into());
    let mut block = SecretBytes::from_slice(raw);
    {
        let b = block.expose_mut();
        // Encrypt both independent 16-byte halves in parallel via `encrypt_blocks`
        // to pipeline across ARMv8 AES / x86 AES-NI execution units (bit-exact
        // with KeePassXC's serial two-half AES-KDF).
        let mut blocks =
            [*cipher::Block::<Aes256>::from_slice(&b[..16]), *cipher::Block::<Aes256>::from_slice(&b[16..])];
        for i in 0..rounds {
            if (i & 0xFFFF) == 0 && crate::clipboard::STOP.load(std::sync::atomic::Ordering::Relaxed) {
                zeroize::Zeroize::zeroize(blocks[0].as_mut_slice());
                zeroize::Zeroize::zeroize(blocks[1].as_mut_slice());
                return Err(Error::Other("interrupted".into()));
            }
            cipher.encrypt_blocks(&mut blocks);
        }
        b[..16].copy_from_slice(&blocks[0]);
        b[16..].copy_from_slice(&blocks[1]);
        zeroize::Zeroize::zeroize(blocks[0].as_mut_slice());
        zeroize::Zeroize::zeroize(blocks[1].as_mut_slice());
    }
    let digest = Zeroizing::new(sha256(&[block.expose()]));
    let out = SecretBytes::from_slice(&*digest);
    Ok(out)
}

// ---------------------------------------------------------------------------

/// const-fn hex decoding for UUID constants.
const fn hex_literal(s: [u8; 32]) -> [u8; 16] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = (nib(s[2 * i]) << 4) | nib(s[2 * i + 1]);
        i += 1;
    }
    out
}

pub(crate) const fn uuid_const(s: [u8; 32]) -> [u8; 16] {
    hex_literal(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cbc_roundtrip_all() {
        let key = [7u8; 32];
        for c in [OuterCipher::Aes256Cbc, OuterCipher::TwofishCbc, OuterCipher::ChaCha20] {
            let iv = vec![3u8; c.iv_len()];
            let ct = c.encrypt(&key, &iv, b"hello kdbx world, more than one block").unwrap();
            let pt = c.decrypt(&key, &iv, &ct).unwrap();
            assert_eq!(&pt[..], b"hello kdbx world, more than one block");
        }
    }
    #[test]
    fn hmac_verify_rejects_tamper() {
        let t = hmac_sha256(b"k", &[b"abc"]);
        assert!(hmac_sha256_verify(b"k", &[b"abc"], &t));
        let mut bad = t;
        bad[0] ^= 1;
        assert!(!hmac_sha256_verify(b"k", &[b"abc"], &bad));
    }
    #[test]
    fn aes_kdf_pipelined_matches_serial() {
        let raw = [0x42u8; 32];
        let seed = [0x19u8; 32];
        let got = aes_kdf(&raw, &seed, 250).unwrap();
        let cipher = Aes256::new((&seed).into());
        let mut b = raw;
        let (l, r) = b.split_at_mut(16);
        let l: &mut [u8; 16] = l.try_into().unwrap();
        let r: &mut [u8; 16] = r.try_into().unwrap();
        for _ in 0..250 {
            cipher.encrypt_block(l.into());
            cipher.encrypt_block(r.into());
        }
        assert_eq!(got.expose(), &sha256(&[&b]));
    }
}
