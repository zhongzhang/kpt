use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::secret::SecretBytes;

pub const MIN_DEGREE: usize = 8;
pub const MAX_DEGREE: usize = 1024;
pub const DEFAULT_SECURITY_BITS: usize = MAX_DEGREE;
pub const RECOMMENDED_MIN_BITS: usize = 128;
pub const DIFFUSION_MIN_DEGREE: usize = 64;
pub const MAX_THRESHOLD: usize = 255;
pub const MAX_SHARES: usize = 1024;
pub const MAX_TOKEN_LEN: usize = 128;

const XTEA_DELTA: u32 = 0x9E37_79B9;
const XTEA_DECODE_SUM: u32 = 0xC6EF_3720;

const IRRED_COEFF: [[u8; 3]; 128] = [
    [4, 3, 1],
    [5, 3, 1],
    [4, 3, 1],
    [7, 3, 2],
    [5, 4, 3],
    [5, 3, 2],
    [7, 4, 2],
    [4, 3, 1],
    [10, 9, 3],
    [9, 4, 2],
    [7, 6, 2],
    [10, 9, 6],
    [4, 3, 1],
    [5, 4, 3],
    [4, 3, 1],
    [7, 2, 1],
    [5, 3, 2],
    [7, 4, 2],
    [6, 3, 2],
    [5, 3, 2],
    [15, 3, 2],
    [11, 3, 2],
    [9, 8, 7],
    [7, 2, 1],
    [5, 3, 2],
    [9, 3, 1],
    [7, 3, 1],
    [9, 8, 3],
    [9, 4, 2],
    [8, 5, 3],
    [15, 14, 10],
    [10, 5, 2],
    [9, 6, 2],
    [9, 3, 2],
    [9, 5, 2],
    [11, 10, 1],
    [7, 3, 2],
    [11, 2, 1],
    [9, 7, 4],
    [4, 3, 1],
    [8, 3, 1],
    [7, 4, 1],
    [7, 2, 1],
    [13, 11, 6],
    [5, 3, 2],
    [7, 3, 2],
    [8, 7, 5],
    [12, 3, 2],
    [13, 10, 6],
    [5, 3, 2],
    [5, 3, 2],
    [9, 5, 2],
    [9, 7, 2],
    [13, 4, 3],
    [4, 3, 1],
    [11, 6, 4],
    [18, 9, 6],
    [19, 18, 13],
    [11, 3, 2],
    [15, 9, 6],
    [4, 3, 1],
    [16, 5, 2],
    [15, 14, 6],
    [8, 5, 2],
    [15, 11, 2],
    [11, 6, 2],
    [7, 5, 3],
    [8, 3, 1],
    [19, 16, 9],
    [11, 9, 6],
    [15, 7, 6],
    [13, 4, 3],
    [14, 13, 3],
    [13, 6, 3],
    [9, 5, 2],
    [19, 13, 6],
    [19, 10, 3],
    [11, 6, 5],
    [9, 2, 1],
    [14, 3, 2],
    [13, 3, 1],
    [7, 5, 4],
    [11, 9, 8],
    [11, 6, 5],
    [23, 16, 9],
    [19, 14, 6],
    [23, 10, 2],
    [8, 3, 2],
    [5, 4, 3],
    [9, 6, 4],
    [4, 3, 2],
    [13, 8, 6],
    [13, 11, 1],
    [13, 10, 3],
    [11, 6, 5],
    [19, 17, 4],
    [15, 14, 7],
    [13, 9, 6],
    [9, 7, 3],
    [9, 7, 1],
    [14, 3, 2],
    [11, 8, 2],
    [11, 6, 4],
    [13, 5, 2],
    [11, 5, 1],
    [11, 4, 1],
    [19, 10, 3],
    [21, 10, 6],
    [13, 3, 1],
    [15, 7, 5],
    [19, 18, 10],
    [7, 5, 3],
    [12, 7, 2],
    [7, 5, 1],
    [14, 9, 6],
    [10, 3, 2],
    [15, 13, 12],
    [12, 11, 9],
    [16, 9, 7],
    [12, 9, 3],
    [9, 5, 2],
    [17, 10, 6],
    [24, 9, 3],
    [17, 15, 13],
    [5, 4, 3],
    [19, 17, 8],
    [15, 6, 3],
    [19, 6, 1],
];

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GfElem([u64; 16]);

impl GfElem {
    pub fn zero() -> Self {
        Self([0u64; 16])
    }

    pub fn one() -> Self {
        let mut limbs = [0u64; 16];
        limbs[0] = 1;
        Self(limbs)
    }

    pub fn from_u32(v: u32) -> Self {
        let mut limbs = [0u64; 16];
        limbs[0] = u64::from(v);
        Self(limbs)
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut acc = 0u64;
        for i in 0..16 {
            acc |= self.0[i] ^ other.0[i];
        }
        bool::from(acc.ct_eq(&0u64))
    }

    pub fn is_zero(&self) -> bool {
        let mut acc = 0u64;
        for limb in &self.0 {
            acc |= *limb;
        }
        bool::from(acc.ct_eq(&0u64))
    }

    pub fn from_be_bytes(bytes: &[u8], byte_len: usize) -> Result<Self> {
        if bytes.len() > byte_len || byte_len > MAX_DEGREE / 8 {
            return Err(Error::Other(format!(
                "secret exceeds security level ({} bytes > {byte_len} bytes)",
                bytes.len()
            )));
        }
        let mut limbs = [0u64; 16];
        for (k, &b) in bytes.iter().rev().enumerate() {
            limbs[k / 8] |= u64::from(b) << ((k % 8) * 8);
        }
        Ok(Self(limbs))
    }

    pub fn to_be_bytes(&self, byte_len: usize) -> SecretBytes {
        debug_assert!(byte_len <= MAX_DEGREE / 8);
        let mut out = SecretBytes::new(byte_len);
        let dst = out.expose_mut();
        for k in 0..byte_len {
            dst[byte_len - 1 - k] = ((self.0[k / 8] >> ((k % 8) * 8)) & 0xFF) as u8;
        }
        out
    }

    fn to_le_buf(&self, byte_len: usize) -> Zeroizing<[u8; MAX_DEGREE / 8]> {
        let mut out = Zeroizing::new([0u8; MAX_DEGREE / 8]);
        for k in 0..byte_len {
            out[k] = ((self.0[k / 8] >> ((k % 8) * 8)) & 0xFF) as u8;
        }
        out
    }

    fn from_le_buf(buf: &[u8], byte_len: usize) -> Self {
        let mut limbs = [0u64; 16];
        for (k, &b) in buf.iter().take(byte_len).enumerate() {
            limbs[k / 8] |= u64::from(b) << ((k % 8) * 8);
        }
        Self(limbs)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct GfField {
    degree: usize,
    n_limbs: usize,
    top_limb_mask: u64,
    taps: [u8; 3],
    red_low: u64,
}

impl GfField {
    pub fn new(degree: usize) -> Result<Self> {
        if !degree_valid(degree) {
            return Err(Error::Other(format!(
                "invalid security level {degree}: must be a multiple of 8 in {MIN_DEGREE}..={MAX_DEGREE}"
            )));
        }
        let taps = IRRED_COEFF[degree / 8 - 1];
        debug_assert!(usize::from(taps[0]) < degree && taps[0] <= 24);
        debug_assert!(taps[2] < taps[1] && taps[1] < taps[0]);
        let red_low = (1u64 << taps[0]) | (1u64 << taps[1]) | (1u64 << taps[2]) | 1u64;
        let n_limbs = degree.div_ceil(64);
        let rem = degree % 64;
        let top_limb_mask = if rem == 0 { u64::MAX } else { (1u64 << rem) - 1 };
        Ok(Self { degree, n_limbs, top_limb_mask, taps, red_low })
    }

    pub fn degree(&self) -> usize {
        self.degree
    }

    pub fn byte_len(&self) -> usize {
        self.degree / 8
    }

    pub fn max_share_index(&self) -> u32 {
        if self.degree >= 32 {
            u32::MAX
        } else {
            ((1u64 << self.degree) - 1) as u32
        }
    }

    pub fn add(&self, x: &GfElem, y: &GfElem) -> GfElem {
        let mut z = GfElem::zero();
        for w in 0..self.n_limbs {
            z.0[w] = x.0[w] ^ y.0[w];
        }
        z
    }

    pub fn mul(&self, x: &GfElem, y: &GfElem) -> GfElem {
        let mut z = GfElem::zero();
        let mut b = x.clone();
        let top_limb = (self.degree - 1) / 64;
        let top_bit_shift = (self.degree - 1) % 64;
        for bit in 0..self.degree {
            let y_bit = ((y.0[bit / 64] >> (bit % 64)) & 1) as u8;
            let mask = u64::conditional_select(&0u64, &u64::MAX, Choice::from(y_bit));
            for w in 0..self.n_limbs {
                z.0[w] ^= b.0[w] & mask;
            }
            let carry_out = ((b.0[top_limb] >> top_bit_shift) & 1) as u8;
            let mut carry = 0u64;
            for limb in b.0.iter_mut().take(self.n_limbs) {
                let next_carry = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next_carry;
            }
            b.0[self.n_limbs - 1] &= self.top_limb_mask;
            let red = u64::conditional_select(&0u64, &self.red_low, Choice::from(carry_out));
            b.0[0] ^= red;
        }
        z
    }

    pub fn square(&self, x: &GfElem) -> GfElem {
        let mut wide = Zeroizing::new([0u64; 32]);
        for w in 0..self.n_limbs {
            let limb = x.0[w];
            wide[2 * w] = spread_u32(limb as u32);
            wide[2 * w + 1] = spread_u32((limb >> 32) as u32);
        }
        let w_shift = self.degree / 64;
        let b_shift = self.degree % 64;
        let mut high = Zeroizing::new([0u64; 16]);
        for _ in 0..3 {
            for i in 0..self.n_limbs {
                let lo = if i + w_shift < 32 { wide[i + w_shift] >> b_shift } else { 0 };
                let hi = if b_shift != 0 && i + w_shift + 1 < 32 {
                    wide[i + w_shift + 1] << (64 - b_shift)
                } else {
                    0
                };
                high[i] = lo | hi;
            }
            for slot in &mut wide[self.n_limbs..] {
                *slot = 0;
            }
            wide[self.n_limbs - 1] &= self.top_limb_mask;
            for i in 0..self.n_limbs {
                wide[i] ^= high[i];
            }
            for &tap_u8 in &self.taps {
                let tap = usize::from(tap_u8);
                let mut carry = 0u64;
                for i in 0..self.n_limbs {
                    wide[i] ^= (high[i] << tap) | carry;
                    carry = high[i] >> (64 - tap);
                }
                wide[self.n_limbs] ^= carry;
            }
        }
        debug_assert!(wide[self.n_limbs..].iter().all(|&v| v == 0));
        debug_assert_eq!(wide[self.n_limbs - 1] & !self.top_limb_mask, 0);
        let mut out = GfElem::zero();
        out.0[..self.n_limbs].copy_from_slice(&wide[..self.n_limbs]);
        out
    }

    fn square_n(&self, x: &GfElem, n: usize) -> GfElem {
        let mut acc = x.clone();
        for _ in 0..n {
            acc = self.square(&acc);
        }
        acc
    }

    fn pow_2k_minus_1(&self, x: &GfElem, k: usize) -> GfElem {
        debug_assert!(k >= 1);
        if k == 1 {
            return x.clone();
        }
        let half = k / 2;
        let t = self.pow_2k_minus_1(x, half);
        let t_shifted = self.square_n(&t, half);
        let mut res = self.mul(&t_shifted, &t);
        if k % 2 == 1 {
            let sq = self.square(&res);
            res = self.mul(&sq, x);
        }
        res
    }

    pub fn inv(&self, x: &GfElem) -> Result<GfElem> {
        if x.is_zero() {
            return Err(Error::Other("cannot invert zero in GF(2^d)".into()));
        }
        let p = self.pow_2k_minus_1(x, self.degree - 1);
        Ok(self.square(&p))
    }

    pub fn pow_u32(&self, base: &GfElem, exp: u32) -> GfElem {
        let mut result = GfElem::one();
        let mut cur = base.clone();
        let mut e = exp;
        while e > 0 {
            if e & 1 == 1 {
                result = self.mul(&result, &cur);
            }
            e >>= 1;
            if e > 0 {
                cur = self.square(&cur);
            }
        }
        result
    }

    pub fn random_elem(&self) -> GfElem {
        let mut buf = Zeroizing::new([0u8; MAX_DEGREE / 8]);
        crate::rng::fill(&mut buf[..self.byte_len()]);
        GfElem::from_le_buf(&buf[..], self.byte_len())
    }
}

fn spread_u32(x: u32) -> u64 {
    let mut v = u64::from(x);
    v = (v | (v << 16)) & 0x0000_FFFF_0000_FFFF;
    v = (v | (v << 8)) & 0x00FF_00FF_00FF_00FF;
    v = (v | (v << 4)) & 0x0F0F_0F0F_0F0F_0F0F;
    v = (v | (v << 2)) & 0x3333_3333_3333_3333;
    v = (v | (v << 1)) & 0x5555_5555_5555_5555;
    v
}

pub fn degree_valid(degree: usize) -> bool {
    (MIN_DEGREE..=MAX_DEGREE).contains(&degree) && degree % 8 == 0
}

fn xtea_encipher_block(v: &mut [u32; 2]) {
    let mut sum = 0u32;
    for _ in 0..32 {
        v[0] = v[0].wrapping_add((((v[1] << 4) ^ (v[1] >> 5)).wrapping_add(v[1])) ^ sum);
        sum = sum.wrapping_add(XTEA_DELTA);
        v[1] = v[1].wrapping_add((((v[0] << 4) ^ (v[0] >> 5)).wrapping_add(v[0])) ^ sum);
    }
}

fn xtea_decipher_block(v: &mut [u32; 2]) {
    let mut sum = XTEA_DECODE_SUM;
    for _ in 0..32 {
        v[1] = v[1].wrapping_sub((((v[0] << 4) ^ (v[0] >> 5)).wrapping_add(v[0])) ^ sum);
        sum = sum.wrapping_sub(XTEA_DELTA);
        v[0] = v[0].wrapping_sub((((v[1] << 4) ^ (v[1] >> 5)).wrapping_add(v[1])) ^ sum);
    }
}

fn xtea_slice(data: &mut [u8], idx: usize, encode: bool) {
    let len = data.len();
    let mut v = [0u32; 2];
    for (i, word) in v.iter_mut().enumerate() {
        let base = idx + 4 * i;
        *word = u32::from_be_bytes([
            data[base % len],
            data[(base + 1) % len],
            data[(base + 2) % len],
            data[(base + 3) % len],
        ]);
    }
    if encode {
        xtea_encipher_block(&mut v);
    } else {
        xtea_decipher_block(&mut v);
    }
    for (i, word) in v.iter().enumerate() {
        let bytes = word.to_be_bytes();
        let base = idx + 4 * i;
        data[base % len] = bytes[0];
        data[(base + 1) % len] = bytes[1];
        data[(base + 2) % len] = bytes[2];
        data[(base + 3) % len] = bytes[3];
    }
    v.zeroize();
}

pub fn diffuse(elem: &GfElem, degree: usize, encode: bool) -> GfElem {
    if degree < DIFFUSION_MIN_DEGREE {
        return elem.clone();
    }
    let len = degree / 8;
    let mut le = elem.to_le_buf(len);
    let mut v = Zeroizing::new([0u8; MAX_DEGREE / 8]);
    let mut w = 0;
    while w + 1 < len {
        v[w] = le[w + 1];
        v[w + 1] = le[w];
        w += 2;
    }
    if len % 2 == 1 {
        v[len - 1] = le[len - 1];
    }
    if encode {
        let mut i = 0;
        while i < 40 * len {
            xtea_slice(&mut v[..len], i, true);
            i += 2;
        }
    } else {
        let mut i = 40 * len;
        while i >= 2 {
            i -= 2;
            xtea_slice(&mut v[..len], i, false);
        }
    }
    w = 0;
    while w + 1 < len {
        le[w] = v[w + 1];
        le[w + 1] = v[w];
        w += 2;
    }
    if len % 2 == 1 {
        le[len - 1] = v[len - 1];
    }
    GfElem::from_le_buf(&le[..], len)
}

#[derive(Clone, Debug)]
pub struct SplitOpts {
    pub threshold: usize,
    pub shares: usize,
    pub security_bits: usize,
    pub token: Option<String>,
    pub diffusion: bool,
}

#[derive(Clone, Debug)]
pub struct CombineOpts {
    pub threshold: usize,
    pub diffusion: bool,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ParsedShare {
    #[zeroize(skip)]
    pub token: Option<String>,
    #[zeroize(skip)]
    pub index: u32,
    #[zeroize(skip)]
    pub degree: usize,
    pub value: GfElem,
}

pub fn validate_split_token(token: &str) -> Result<()> {
    if token.is_empty() {
        return Err(Error::Other("token (-w) must not be empty".into()));
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err(Error::Other(format!("token (-w) too long (max {MAX_TOKEN_LEN} bytes)")));
    }
    if token.contains('-') {
        return Err(Error::Other(
            "token (-w) must not contain '-' (breaks upstream ssss-combine parsing)".into(),
        ));
    }
    if !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(Error::Other(
            "token (-w) must contain only printable non-whitespace ASCII characters".into(),
        ));
    }
    Ok(())
}

pub fn parse_hex_secret(hex_str: &str, degree: usize) -> Result<SecretBytes> {
    if !degree_valid(degree) {
        return Err(Error::Other(format!(
            "invalid security level {degree}: must be a multiple of 8 in {MIN_DEGREE}..={MAX_DEGREE}"
        )));
    }
    let trimmed = hex_str.trim();
    if trimmed.is_empty() {
        return Err(Error::Other("secret must not be empty".into()));
    }
    let max_hex = degree / 4;
    if trimmed.len() > max_hex {
        return Err(Error::Other(format!(
            "hex secret too long ({} hex digits > {max_hex} for {degree}-bit security level)",
            trimmed.len()
        )));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Other("invalid hex secret: expected hexadecimal digits 0-9, a-f, A-F".into()));
    }
    let byte_len = degree / 8;
    let mut out = SecretBytes::new(byte_len);
    let dst = out.expose_mut();
    let hex_bytes = trimmed.as_bytes();
    let mut dst_pos = byte_len;
    let mut i = hex_bytes.len();
    while i > 0 {
        let lo = hex_val(hex_bytes[i - 1])?;
        let hi = if i >= 2 { hex_val(hex_bytes[i - 2])? } else { 0 };
        dst_pos -= 1;
        dst[dst_pos] = (hi << 4) | lo;
        i = i.saturating_sub(2);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    let digit = b.wrapping_sub(b'0');
    let lower = b.wrapping_sub(b'a');
    let upper = b.wrapping_sub(b'A');
    let is_digit = u8::from(digit < 10);
    let is_lower = u8::from(lower < 6);
    let is_upper = u8::from(upper < 6);
    let valid = is_digit | is_lower | is_upper;
    if valid == 0 {
        return Err(Error::Other("invalid hexadecimal digit".into()));
    }
    let m_d = 0u8.wrapping_sub(is_digit);
    let m_l = 0u8.wrapping_sub(is_lower);
    let m_u = 0u8.wrapping_sub(is_upper);
    Ok((digit & m_d) | (lower.wrapping_add(10) & m_l) | (upper.wrapping_add(10) & m_u))
}

pub fn parse_text_secret(text: &str, degree: usize) -> Result<(SecretBytes, bool)> {
    if !degree_valid(degree) {
        return Err(Error::Other(format!(
            "invalid security level {degree}: must be a multiple of 8 in {MIN_DEGREE}..={MAX_DEGREE}"
        )));
    }
    if text.is_empty() {
        return Err(Error::Other("secret must not be empty".into()));
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(Error::Other(
            "text secret contains non-printable control characters (use --hex for binary secrets)".into(),
        ));
    }
    let raw = text.as_bytes();
    let byte_len = degree / 8;
    if raw.len() > byte_len {
        return Err(Error::Other(format!(
            "secret too long ({} bytes > {byte_len} bytes for {degree}-bit security level)",
            raw.len()
        )));
    }
    let non_ascii = raw.iter().any(|&b| !(0x20..=0x7E).contains(&b));
    let mut out = SecretBytes::new(byte_len);
    out.expose_mut()[byte_len - raw.len()..].copy_from_slice(raw);
    Ok((out, non_ascii))
}

pub fn decode_text_secret(raw_be: &[u8]) -> Result<Zeroizing<String>> {
    let first_nonzero = raw_be.iter().position(|&b| b != 0).ok_or_else(|| {
        Error::Other(
            "reconstructed secret is all zero bytes — wrong threshold, corrupted share, or binary secret (retry with --hex)"
                .into(),
        )
    })?;
    let trimmed = &raw_be[first_nonzero..];
    let s = std::str::from_utf8(trimmed).map_err(|_| {
        Error::Other(
            "reconstructed bytes are not valid UTF-8 — wrong threshold, corrupted/mismatched share, or binary secret (retry with --hex)"
                .into(),
        )
    })?;
    if s.chars().any(|c| c.is_control()) {
        return Err(Error::Other(
            "reconstructed bytes contain non-printable control characters — wrong threshold, corrupted/mismatched share, or binary secret (retry with --hex)"
                .into(),
        ));
    }
    Ok(Zeroizing::new(s.to_string()))
}

fn horner(field: &GfField, x: &GfElem, coeff: &[GfElem]) -> GfElem {
    let mut y = x.clone();
    for i in (1..coeff.len()).rev() {
        y = field.add(&y, &coeff[i]);
        y = field.mul(&y, x);
    }
    field.add(&y, &coeff[0])
}

fn hex_nibble_lower(n: u8) -> u8 {
    let lt10 = u8::from(n < 10);
    let mask_alpha = 0u8.wrapping_sub(1u8.wrapping_sub(lt10));
    b'0'.wrapping_add(n).wrapping_add(mask_alpha & (b'a' - b'0' - 10))
}

fn format_hex_fixed(bytes: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        s.push(hex_nibble_lower(b >> 4) as char);
        s.push(hex_nibble_lower(b & 0x0F) as char);
    }
    s
}

pub fn format_hex_secret(bytes: &[u8]) -> Zeroizing<String> {
    format_hex_fixed(bytes)
}

fn format_share(token: Option<&str>, index: u32, width: usize, hex_val: &str) -> Zeroizing<String> {
    let token_len = token.map_or(0, |t| t.len() + 1);
    let mut out = Zeroizing::new(String::with_capacity(token_len + width + 1 + hex_val.len()));
    use std::fmt::Write;
    if let Some(t) = token {
        let _ = write!(out, "{t}-");
    }
    let _ = write!(out, "{index:0width$}-{hex_val}");
    out
}

pub fn split_secret(secret_be: &[u8], opts: &SplitOpts) -> Result<Vec<Zeroizing<String>>> {
    if opts.threshold < 2 {
        return Err(Error::Other("threshold (-t) must be at least 2".into()));
    }
    if opts.threshold > MAX_THRESHOLD {
        return Err(Error::Other(format!("threshold (-t) exceeds maximum ({MAX_THRESHOLD})")));
    }
    if opts.shares < opts.threshold {
        return Err(Error::Other(format!(
            "share count (-n {}) must be >= threshold (-t {})",
            opts.shares, opts.threshold
        )));
    }
    let field = GfField::new(opts.security_bits)?;
    let max_n = usize::try_from(field.max_share_index()).unwrap_or(usize::MAX).min(MAX_SHARES);
    if opts.shares > max_n {
        return Err(Error::Other(format!(
            "share count (-n {}) exceeds safe maximum ({max_n}) for {}-bit field",
            opts.shares, opts.security_bits
        )));
    }
    if let Some(tok) = &opts.token {
        validate_split_token(tok)?;
    }

    let secret_elem = GfElem::from_be_bytes(secret_be, field.byte_len())?;
    let c0 = if opts.diffusion && field.degree() >= DIFFUSION_MIN_DEGREE {
        diffuse(&secret_elem, field.degree(), true)
    } else {
        secret_elem.clone()
    };

    let mut coeff = Vec::with_capacity(opts.threshold);
    coeff.push(c0);
    for _ in 1..opts.threshold {
        coeff.push(field.random_elem());
    }

    let width = decimal_width(opts.shares);
    let mut parsed_for_check = Vec::with_capacity(opts.shares);
    let mut formatted = Vec::with_capacity(opts.shares);

    for i in 1..=opts.shares {
        let idx = u32::try_from(i).expect("share index fits u32");
        let x = GfElem::from_u32(idx);
        let y = horner(&field, &x, &coeff);
        let y_bytes = y.to_be_bytes(field.byte_len());
        let y_hex = format_hex_fixed(y_bytes.expose());
        formatted.push(format_share(opts.token.as_deref(), idx, width, &y_hex));
        parsed_for_check.push(ParsedShare {
            token: opts.token.clone(),
            index: idx,
            degree: field.degree(),
            value: y,
        });
    }

    let check_all = combine_parsed(&parsed_for_check, &CombineOpts {
        threshold: opts.threshold,
        diffusion: opts.diffusion,
    })?;
    let expected = secret_elem.to_be_bytes(field.byte_len());
    if !check_all.ct_eq(expected.expose()) {
        return Err(Error::Other("internal self-check failed on generated shares".into()));
    }

    Ok(formatted)
}

fn decimal_width(n: usize) -> usize {
    let mut w = 1;
    let mut v = n;
    while v >= 10 {
        v /= 10;
        w += 1;
    }
    w
}

pub fn parse_share(line: &str) -> Result<ParsedShare> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(Error::Other("empty share".into()));
    }
    let (prefix, hex_part) = trimmed
        .rsplit_once('-')
        .ok_or_else(|| Error::Other("invalid share syntax: expected [token-]<index>-<hex>".into()))?;
    if hex_part.is_empty() || hex_part.len() % 2 != 0 {
        return Err(Error::Other(format!(
            "invalid share hex length ({} chars): must be an even number in 2..={}",
            hex_part.len(),
            MAX_DEGREE / 4
        )));
    }
    let degree = hex_part.len() * 4;
    let field = GfField::new(degree)?;
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Other("invalid share payload: non-hexadecimal character".into()));
    }

    let (token, index_str) = match prefix.rsplit_once('-') {
        Some((tok, idx)) => {
            if tok.is_empty() {
                return Err(Error::Other("invalid share syntax: empty token before '-'".into()));
            }
            (Some(tok.to_string()), idx)
        }
        None => (None, prefix),
    };

    if index_str.is_empty() || !index_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Other("invalid share index: expected positive decimal integer".into()));
    }
    let index: u32 = index_str
        .parse()
        .map_err(|_| Error::Other("invalid share index: integer out of range".into()))?;
    if index == 0 || index > field.max_share_index() {
        return Err(Error::Other(format!(
            "invalid share index {index}: must be in 1..={} for {degree}-bit field",
            field.max_share_index()
        )));
    }

    let raw = parse_hex_secret(hex_part, degree)?;
    let value = GfElem::from_be_bytes(raw.expose(), field.byte_len())?;
    Ok(ParsedShare { token, index, degree, value })
}

fn lagrange_at_zero(field: &GfField, shares: &[&ParsedShare]) -> Result<GfElem> {
    let t = shares.len();
    let t_u32 = u32::try_from(t).map_err(|_| Error::Other("threshold too large".into()))?;
    let mut xs = Vec::with_capacity(t);
    let mut y_primes = Vec::with_capacity(t);
    for s in shares {
        let x = GfElem::from_u32(s.index);
        let x_pow_t = field.pow_u32(&x, t_u32);
        let y_prime = field.add(&s.value, &x_pow_t);
        xs.push(x);
        y_primes.push(y_prime);
    }

    let mut secret = GfElem::zero();
    for i in 0..t {
        let mut num = GfElem::one();
        let mut den = GfElem::one();
        for j in 0..t {
            if i == j {
                continue;
            }
            num = field.mul(&num, &xs[j]);
            let diff = field.add(&xs[j], &xs[i]);
            den = field.mul(&den, &diff);
        }
        let inv_den = field.inv(&den)?;
        let basis = field.mul(&num, &inv_den);
        let term = field.mul(&y_primes[i], &basis);
        secret = field.add(&secret, &term);
    }
    Ok(secret)
}

pub fn combine_parsed(shares: &[ParsedShare], opts: &CombineOpts) -> Result<SecretBytes> {
    if opts.threshold < 2 {
        return Err(Error::Other("threshold (-t) must be at least 2".into()));
    }
    if opts.threshold > MAX_THRESHOLD {
        return Err(Error::Other(format!("threshold (-t) exceeds maximum ({MAX_THRESHOLD})")));
    }
    if shares.len() < opts.threshold {
        return Err(Error::Other(format!(
            "not enough shares: got {}, need at least {}",
            shares.len(),
            opts.threshold
        )));
    }
    if shares.len() > MAX_SHARES {
        return Err(Error::Limit(format!("too many shares ({} > max {MAX_SHARES})", shares.len())));
    }
    let degree = shares[0].degree;
    let field = GfField::new(degree)?;
    let expected_token = shares[0].token.as_deref();
    let mut seen = Vec::with_capacity(shares.len());
    for s in shares {
        if s.degree != degree {
            return Err(Error::Other(format!(
                "shares have different security levels ({}-bit vs {}-bit)",
                degree, s.degree
            )));
        }
        if s.token.as_deref() != expected_token {
            return Err(Error::Other(format!(
                "shares have mismatched tokens ({:?} vs {:?})",
                expected_token.unwrap_or("<none>"),
                s.token.as_deref().unwrap_or("<none>")
            )));
        }
        if s.index == 0 || s.index > field.max_share_index() {
            return Err(Error::Other(format!(
                "share index {} out of valid range 1..={}",
                s.index,
                field.max_share_index()
            )));
        }
        if seen.contains(&s.index) {
            return Err(Error::Other(format!("duplicate share index {}", s.index)));
        }
        seen.push(s.index);
    }

    let base_refs: Vec<&ParsedShare> = shares[..opts.threshold].iter().collect();
    let c0 = lagrange_at_zero(&field, &base_refs)?;

    if shares.len() > opts.threshold {
        let mut check_refs: Vec<&ParsedShare> = shares[..opts.threshold - 1].iter().collect();
        for extra in &shares[opts.threshold..] {
            check_refs.push(extra);
            let c0_check = lagrange_at_zero(&field, &check_refs)?;
            check_refs.pop();
            if !c0.ct_eq(&c0_check) {
                return Err(Error::Other(format!(
                    "inconsistent shares: share {} disagrees with the threshold-{} polynomial (corrupted share or wrong threshold)",
                    extra.index, opts.threshold
                )));
            }
        }
    }

    let decoded = if opts.diffusion && degree >= DIFFUSION_MIN_DEGREE {
        diffuse(&c0, degree, false)
    } else {
        c0
    };
    Ok(decoded.to_be_bytes(field.byte_len()))
}

pub fn combine_shares<S: AsRef<str>>(share_lines: &[S], opts: &CombineOpts) -> Result<(SecretBytes, usize)> {
    let mut parsed = Vec::with_capacity(share_lines.len());
    for line in share_lines {
        parsed.push(parse_share(line.as_ref())?);
    }
    let degree = parsed.first().map_or(0, |s| s.degree);
    let secret = combine_parsed(&parsed, opts)?;
    Ok((secret, degree))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poly_mul_mod_gf2(a: &[u64; 16], b: &[u64; 16], field: &GfField) -> [u64; 16] {
        let ea = GfElem(*a);
        let eb = GfElem(*b);
        field.mul(&ea, &eb).0
    }

    fn poly_gcd_degree_gf2(mut u: Vec<u8>, mut v: Vec<u8>) -> usize {
        fn trim(p: &mut Vec<u8>) {
            while p.last() == Some(&0) {
                p.pop();
            }
        }
        trim(&mut u);
        trim(&mut v);
        while !v.is_empty() {
            if u.len() < v.len() {
                std::mem::swap(&mut u, &mut v);
            }
            let shift = u.len() - v.len();
            for i in 0..v.len() {
                u[i + shift] ^= v[i];
            }
            trim(&mut u);
        }
        u.len().saturating_sub(1)
    }

    fn elem_to_bits(e: &GfElem, deg: usize) -> Vec<u8> {
        let mut bits = vec![0u8; deg];
        for (i, b) in bits.iter_mut().enumerate() {
            *b = ((e.0[i / 64] >> (i % 64)) & 1) as u8;
        }
        bits
    }

    fn prime_factors(mut n: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut d = 2;
        while d * d <= n {
            if n % d == 0 {
                out.push(d);
                while n % d == 0 {
                    n /= d;
                }
            }
            d += 1;
        }
        if n > 1 {
            out.push(n);
        }
        out
    }

    #[test]
    fn all_128_polynomials_are_valid_and_irreducible() {
        for (idx, &[a, b, c]) in IRRED_COEFF.iter().enumerate() {
            let deg = (idx + 1) * 8;
            assert!(a > b && b > c && c >= 1, "deg {deg}: taps not strictly decreasing");
            assert!(usize::from(a) < deg && a <= 24, "deg {deg}: tap {a} out of bounds");
            assert!(deg - usize::from(a) >= 4, "deg {deg}: gap too small");

            let field = GfField::new(deg).unwrap();
            let mut mod_poly = vec![0u8; deg + 1];
            mod_poly[deg] = 1;
            mod_poly[usize::from(a)] = 1;
            mod_poly[usize::from(b)] = 1;
            mod_poly[usize::from(c)] = 1;
            mod_poly[0] = 1;

            let mut x_elem = GfElem::zero();
            x_elem.0[0] = 2;

            let factors = prime_factors(deg);
            let mut cur = x_elem.clone();
            let mut checkpoints = vec![0usize; factors.len()];
            for (fi, &p) in factors.iter().enumerate() {
                checkpoints[fi] = deg / p;
            }
            for step in 1..=deg {
                cur = field.square(&cur);
                for &cp in &checkpoints {
                    if step == cp {
                        let diff = field.add(&cur, &x_elem);
                        let g = poly_gcd_degree_gf2(mod_poly.clone(), elem_to_bits(&diff, deg));
                        assert_eq!(g, 0, "deg {deg}: reducible at factor exponent {cp}");
                    }
                }
            }
            assert!(cur.ct_eq(&x_elem), "deg {deg}: x^(2^d) != x mod P(x)");
        }
    }

    #[test]
    fn field_algebra_and_square_and_inv_all_128_degrees() {
        for k in 1..=128 {
            let deg = k * 8;
            let field = GfField::new(deg).unwrap();
            let mut a_bytes = vec![0u8; deg / 8];
            let mut b_bytes = vec![0u8; deg / 8];
            let mut c_bytes = vec![0u8; deg / 8];
            for i in 0..deg / 8 {
                a_bytes[i] = ((i * 37 + k * 13 + 7) & 0xFF) as u8;
                b_bytes[i] = ((i * 53 + k * 29 + 11) & 0xFF) as u8;
                c_bytes[i] = ((i * 19 + k * 7 + 3) & 0xFF) as u8;
            }
            a_bytes[deg / 8 - 1] |= 1;
            let a = GfElem::from_be_bytes(&a_bytes, deg / 8).unwrap();
            let b = GfElem::from_be_bytes(&b_bytes, deg / 8).unwrap();
            let c = GfElem::from_be_bytes(&c_bytes, deg / 8).unwrap();

            assert!(field.add(&a, &a).is_zero());
            assert!(field.mul(&a, &b).ct_eq(&field.mul(&b, &a)));
            let lhs = field.mul(&a, &field.add(&b, &c));
            let rhs = field.add(&field.mul(&a, &b), &field.mul(&a, &c));
            assert!(lhs.ct_eq(&rhs), "distributivity failed at deg {deg}");

            let sq = field.square(&a);
            let mm = field.mul(&a, &a);
            assert!(sq.ct_eq(&mm), "square != mul(a, a) at deg {deg}");

            let inv_a = field.inv(&a).unwrap();
            let prod = field.mul(&a, &inv_a);
            assert!(prod.ct_eq(&GfElem::one()), "a * inv(a) != 1 at deg {deg}");
            let _ = poly_mul_mod_gf2(&a.0, &inv_a.0, &field);
        }
    }

    #[test]
    fn xtea_diffusion_roundtrip_all_valid_degrees() {
        for deg in (64..=1024).step_by(8) {
            let len = deg / 8;
            let mut raw = vec![0u8; len];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = ((i * 41 + deg / 8 + 1) & 0xFF) as u8;
            }
            let e = GfElem::from_be_bytes(&raw, len).unwrap();
            let enc = diffuse(&e, deg, true);
            assert!(!enc.ct_eq(&e), "diffusion was identity at deg {deg}");
            let dec = diffuse(&enc, deg, false);
            assert!(dec.ct_eq(&e), "diffusion round-trip failed at deg {deg}");
        }
    }

    #[test]
    fn split_and_combine_reject_invalid_parameters_and_corruptions() {
        let secret = SecretBytes::from_slice(&[0x42u8; 1]);
        assert!(
            split_secret(secret.expose(), &SplitOpts {
                threshold: 2,
                shares: 256,
                security_bits: 8,
                token: None,
                diffusion: false,
            })
            .is_err(),
            "must reject n >= 2^degree (ssss 0.5 plaintext leak bug)"
        );

        assert!(validate_split_token("bad-token").is_err());
        assert!(validate_split_token("").is_err());
        assert!(validate_split_token("has space").is_err());
        assert!(validate_split_token("ok_token.1").is_ok());

        let (sec_bytes, _) = parse_text_secret("my-secret-password", 256).unwrap();
        let shares = split_secret(sec_bytes.expose(), &SplitOpts {
            threshold: 2,
            shares: 4,
            security_bits: 256,
            token: Some("vault".into()),
            diffusion: true,
        })
        .unwrap();
        assert_eq!(shares.len(), 4);

        let opts = CombineOpts { threshold: 2, diffusion: true };
        let (rec, deg) = combine_shares(&shares[0..2], &opts).unwrap();
        assert_eq!(deg, 256);
        assert_eq!(decode_text_secret(rec.expose()).unwrap().as_str(), "my-secret-password");

        let (rec_all, _) = combine_shares(&shares, &opts).unwrap();
        assert_eq!(decode_text_secret(rec_all.expose()).unwrap().as_str(), "my-secret-password");

        let dup = [&shares[0], &shares[0]];
        assert!(combine_shares(&dup, &opts).is_err());

        let mut bad_extra = shares.clone();
        let last_mut = bad_extra.last_mut().unwrap();
        let flipped = if last_mut.ends_with('0') { '1' } else { '0' };
        last_mut.pop();
        last_mut.push(flipped);
        assert!(combine_shares(&bad_extra, &opts).is_err(), "corrupted extra share must fail consistency check");

        let other = split_secret(sec_bytes.expose(), &SplitOpts {
            threshold: 2,
            shares: 2,
            security_bits: 256,
            token: Some("other".into()),
            diffusion: true,
        })
        .unwrap();
        let mixed = [&shares[0], &other[1]];
        assert!(combine_shares(&mixed, &opts).is_err(), "mismatched tokens must fail");

        let mut legacy_hyphen = parse_share("my-hyphen-token-1-0011223344556677").unwrap();
        assert_eq!(legacy_hyphen.token.as_deref(), Some("my-hyphen-token"));
        assert_eq!(legacy_hyphen.index, 1);
        assert_eq!(legacy_hyphen.degree, 64);
        legacy_hyphen.value.zeroize();

        assert!(parse_share("0-0011223344556677").is_err());
        assert!(parse_share("256-ab").is_err());
        assert!(parse_share("1-abc").is_err());
        assert!(parse_share("1-zzzz").is_err());
        assert!(parse_share("1abc-0011").is_err());
    }

    #[test]
    fn text_decode_rejects_control_chars_and_preserves_utf8() {
        let (raw, non_ascii) = parse_text_secret("correct horse ⚡ battery", 1024).unwrap();
        assert!(non_ascii);
        let recovered = decode_text_secret(raw.expose()).unwrap();
        assert_eq!(recovered.as_str(), "correct horse ⚡ battery");

        assert!(parse_text_secret("bad\x1bctrl", 1024).is_err());
        assert!(parse_text_secret("bad\0nul", 1024).is_err());
        assert!(parse_text_secret(&"x".repeat(128), 1024).is_ok());
        assert!(parse_text_secret(&"x".repeat(129), 1024).is_err());

        for sample in ["a", "  spaced pass  ", &"P".repeat(127), &"Q".repeat(128)] {
            let (sbytes, _) = parse_text_secret(sample, 1024).unwrap();
            let shares = split_secret(sbytes.expose(), &SplitOpts {
                threshold: 2,
                shares: 3,
                security_bits: 1024,
                token: Some("partC".into()),
                diffusion: true,
            })
            .unwrap();
            let (rec, deg) = combine_shares(&shares[1..3], &CombineOpts { threshold: 2, diffusion: true }).unwrap();
            assert_eq!(deg, 1024);
            assert_eq!(decode_text_secret(rec.expose()).unwrap().as_str(), sample);
        }

        let mut with_esc = vec![0u8; 16];
        with_esc[14] = 0x1b;
        with_esc[15] = b'X';
        assert!(decode_text_secret(&with_esc).is_err());
        assert!(decode_text_secret(&[0u8; 16]).is_err());

        for b in 0u8..=255 {
            let expected = match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            assert_eq!(hex_val(b).ok(), expected, "hex_val({b:#x}) mismatch");
        }
        for n in 0u8..16 {
            let expected = b"0123456789abcdef"[usize::from(n)];
            assert_eq!(hex_nibble_lower(n), expected, "hex_nibble_lower({n}) mismatch");
        }
    }
}
