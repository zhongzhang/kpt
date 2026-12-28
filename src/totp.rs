//! TOTP as stored by KeePassXC: `otp` (otpauth:// URL or KeeOtp query),
//! legacy `TOTP Seed` + `TOTP Settings`, or KeePass `TimeOtp-*` fields.
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::db::field;
use crate::xml::Element;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    pub secret: Zeroizing<Vec<u8>>,
    pub period: u64,
    pub digits: u32,
    pub algo: Algo,
    pub steam: bool,
}

const STEAM: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

pub fn base32_decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    // sized up front and wiped on every exit: the decoded seed never leaves a stale copy
    let mut out = Zeroizing::new(Vec::with_capacity(s.len().saturating_mul(5) / 8 + 1));
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in s.chars() {
        if c == '=' || c == ' ' || c == '-' {
            continue;
        }
        let v = match c.to_ascii_uppercase() {
            'A'..='Z' => c.to_ascii_uppercase() as u64 - 'A' as u64,
            '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// URI query pairs; values are wiped on drop (the `secret` is the TOTP seed).
fn query(url: &str) -> Vec<(String, Zeroizing<String>)> {
    let url = url.split_once('#').map_or(url, |(u, _)| u);
    let q = url.split_once('?').map(|(_, q)| q).unwrap_or(url);
    q.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_ascii_lowercase(), pct(v))).collect()
}

fn pct(s: &str) -> Zeroizing<String> {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            // byte-level hex decode: never slices the str (multibyte-safe)
            let hx = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hx(b[i + 1]), hx(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

fn algo(s: &str) -> Option<Algo> {
    let u = s.trim().to_ascii_uppercase().replace(['-', '_'], "").replace("HMAC", "");
    match u.as_str() {
        "" | "SHA1" => Some(Algo::Sha1),
        "SHA256" => Some(Algo::Sha256),
        "SHA512" => Some(Algo::Sha512),
        _ => None,
    }
}

impl Totp {
    pub fn from_entry(e: &Element) -> Option<Totp> {
        Self::from_lookup(|k| field(e, k))
    }

    /// Parses TOTP configuration from an arbitrary field lookup closure
    /// (used for both DB `<Entry>` elements and in-memory TUI entry drafts).
    pub fn from_lookup(get: impl Fn(&str) -> Option<Zeroizing<String>>) -> Option<Totp> {
        // KeePassXC Entry::updateTotp: `TOTP Settings` (+ Seed) wins over `otp`;
        // a broken source falls through to the next; KeePass 2.47+ TimeOtp-* last.
        Self::from_legacy(&get).or_else(|| Self::from_otp(&get)).or_else(|| Self::from_timeotp(&get))
    }

    /// KeePassXC <2.6 / KeeTrayTOTP fields; needs both Seed and Settings.
    fn from_legacy(get: &impl Fn(&str) -> Option<Zeroizing<String>>) -> Option<Totp> {
        {
            let settings = get("TOTP Settings")?;
            let seed = get("TOTP Seed")?;
            let mut t = Totp { secret: base32_decode(&seed)?, period: 30, digits: 6, algo: Algo::Sha1, steam: false };
            let parts: Vec<&str> = settings.split(';').collect();
            if let Some(p) = parts.first().and_then(|p| p.parse().ok()) {
                t.period = p;
            }
            match parts.get(1) {
                Some(&"S") => {
                    // KeePassXC ignores the step for Steam: always 30s, 5 chars
                    t.steam = true;
                    t.digits = 5;
                    t.period = 30
                }
                Some(d) => {
                    if let Ok(d) = d.parse() {
                        t.digits = d
                    }
                }
                None => {}
            }
            t.valid()
        }
    }

    fn from_otp(get: &impl Fn(&str) -> Option<Zeroizing<String>>) -> Option<Totp> {
        {
            let otp = get("otp")?;
            // Reject counter-based HOTP URIs without allocating an unzeroized lowercase copy.
            if otp.trim_start().as_bytes().get(..15).is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth://hotp/")) {
                return None;
            }
            let q = query(&otp);
            let qget = |k: &str| q.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
            let mut t =
                Totp { secret: Zeroizing::new(Vec::new()), period: 30, digits: 6, algo: Algo::Sha1, steam: false };
            if let Some(key) = qget("key") {
                t.secret = base32_decode(&key)?;
                if let Some(v) = qget("size").and_then(|v| v.parse().ok()) {
                    t.digits = v
                }
                if let Some(v) = qget("step").and_then(|v| v.parse().ok()) {
                    t.period = v
                }
                if let Some(v) = qget("otphashmode") {
                    t.algo = algo(&v)?;
                }
            } else {
                t.secret = base32_decode(&qget("secret")?)?;
                if let Some(v) = qget("digits").and_then(|v| v.parse().ok()) {
                    t.digits = v
                }
                if let Some(v) = qget("period").and_then(|v| v.parse().ok()) {
                    t.period = v
                }
                if let Some(v) = qget("algorithm") {
                    t.algo = algo(&v)?;
                }
                if qget("encoder").is_some_and(|e| e.trim().eq_ignore_ascii_case("steam")) {
                    t.steam = true;
                    t.digits = 5
                }
            }
            t.valid()
        }
    }

    fn from_timeotp(get: &impl Fn(&str) -> Option<Zeroizing<String>>) -> Option<Totp> {
        let secret = if let Some(sec) = get("TimeOtp-Secret-Base32") {
            base32_decode(&sec)?
        } else if let Some(sec) = get("TimeOtp-Secret-Hex") {
            let cleaned: Zeroizing<String> = Zeroizing::new(sec.chars().filter(|c| !c.is_whitespace()).collect());
            Zeroizing::new(hex::decode(cleaned.as_bytes()).ok()?)
        } else if let Some(sec) = get("TimeOtp-Secret-Base64") {
            use base64::Engine;
            let cleaned: Zeroizing<String> = Zeroizing::new(sec.chars().filter(|c| !c.is_whitespace()).collect());
            Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(cleaned.as_bytes()).ok()?)
        } else {
            let sec = get("TimeOtp-Secret-Utf8")?;
            Zeroizing::new(sec.as_bytes().to_vec())
        };
        let mut t = Totp { secret, period: 30, digits: 6, algo: Algo::Sha1, steam: false };
        if let Some(v) = get("TimeOtp-Length").and_then(|v| v.trim().parse().ok()) {
            t.digits = v
        }
        if let Some(v) = get("TimeOtp-Period").and_then(|v| v.trim().parse().ok()) {
            t.period = v
        }
        if let Some(v) = get("TimeOtp-Algorithm") {
            t.algo = algo(&v)?;
        }
        t.valid()
    }

    fn valid(self) -> Option<Totp> {
        if self.secret.is_empty() || !(1..=10).contains(&self.digits) || !(1..=86400).contains(&self.period) {
            return None;
        }
        Some(self)
    }

    pub fn code_at(&self, unix: u64) -> Zeroizing<String> {
        let ctr = (unix / self.period).to_be_bytes();
        let h: Zeroizing<Vec<u8>> = Zeroizing::new(match self.algo {
            Algo::Sha1 => {
                let mut m = <Hmac<sha1::Sha1>>::new_from_slice(&self.secret).unwrap();
                m.update(&ctr);
                m.finalize().into_bytes().to_vec()
            }
            Algo::Sha256 => {
                let mut m = <Hmac<sha2::Sha256>>::new_from_slice(&self.secret).unwrap();
                m.update(&ctr);
                m.finalize().into_bytes().to_vec()
            }
            Algo::Sha512 => {
                let mut m = <Hmac<sha2::Sha512>>::new_from_slice(&self.secret).unwrap();
                m.update(&ctr);
                m.finalize().into_bytes().to_vec()
            }
        });
        let o = (h[h.len() - 1] & 0xf) as usize;
        let bin = (u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]) & 0x7fff_ffff) as u64;
        Zeroizing::new(if self.steam {
            let mut v = bin;
            (0..5)
                .map(|_| {
                    let c = STEAM[(v % 26) as usize] as char;
                    v /= 26;
                    c
                })
                .collect()
        } else {
            format!("{:0w$}", bin % 10u64.pow(self.digits), w = self.digits as usize)
        })
    }

    pub fn remaining_secs(period: u64) -> u64 {
        let period = period.max(1);
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        period - t % period
    }

    pub fn now(&self) -> (Zeroizing<String>, u64) {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        (self.code_at(t), self.period - t % self.period)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn pct_multibyte_no_panic() {
        assert_eq!(super::pct("%aé").as_str(), "%aé");
        assert_eq!(super::pct("%41%").as_str(), "A%");
    }

    use super::*;
    #[test]
    fn rfc6238_sha1() {
        let t = Totp {
            secret: Zeroizing::new(b"12345678901234567890".to_vec()),
            period: 30,
            digits: 8,
            algo: Algo::Sha1,
            steam: false,
        };
        assert_eq!(t.code_at(59).as_str(), "94287082");
        assert_eq!(t.code_at(1111111109).as_str(), "07081804");
        let t = Totp {
            secret: Zeroizing::new(b"12345678901234567890123456789012".to_vec()),
            period: 30,
            digits: 8,
            algo: Algo::Sha256,
            steam: false,
        };
        assert_eq!(t.code_at(59).as_str(), "46119246");
    }
    #[test]
    fn legacy_settings_win_over_otp_and_seed_alone_is_none() {
        let mut e = Element::new("Entry");
        crate::db::set_field(&mut e, "otp", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=6", true);
        crate::db::set_field(&mut e, "TOTP Seed", "MFRGGZDFMZTWQ2LK", true);
        crate::db::set_field(&mut e, "TOTP Settings", "30;8", false);
        let t = Totp::from_entry(&e).unwrap();
        assert_eq!(t.secret.as_slice(), b"abcdefghij", "TOTP Settings/Seed must win over otp");
        assert_eq!(t.digits, 8);
        let mut s = Element::new("Entry");
        crate::db::set_field(&mut s, "TOTP Seed", "MFRGGZDFMZTWQ2LK", true);
        assert!(Totp::from_entry(&s).is_none(), "Seed without Settings is not a TOTP in KeePassXC");
        crate::db::set_field(&mut s, "TOTP Settings", "60;S", false);
        let t = Totp::from_entry(&s).unwrap();
        assert!(t.steam && t.digits == 5 && t.period == 30, "Steam always uses 30s");
    }
    #[test]
    fn b32() {
        assert_eq!(base32_decode("GEZDGNBVGY3TQOJQ").unwrap().as_slice(), b"1234567890");
    }

    #[test]
    fn totp_compat_fragment_steam_case_unknown_algo_and_timeotp_encodings() {
        let mut e = Element::new("Entry");
        crate::db::set_field(
            &mut e,
            "otp",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30#frag",
            true,
        );
        let t = Totp::from_entry(&e).unwrap();
        assert_eq!(t.period, 30);
        assert_eq!(t.code_at(59).as_str(), "287082");

        let mut steam = Element::new("Entry");
        crate::db::set_field(&mut steam, "otp", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&encoder=Steam", true);
        let st = Totp::from_entry(&steam).unwrap();
        assert!(st.steam && st.digits == 5);

        let mut bad_algo = Element::new("Entry");
        crate::db::set_field(&mut bad_algo, "otp", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5", true);
        assert!(Totp::from_entry(&bad_algo).is_none());

        for (k, v) in [
            ("TimeOtp-Secret-Hex", "3132333435363738393031323334353637383930"),
            ("TimeOtp-Secret-Base64", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),
            ("TimeOtp-Secret-Utf8", "12345678901234567890"),
        ] {
            let mut te = Element::new("Entry");
            crate::db::set_field(&mut te, k, v, true);
            crate::db::set_field(&mut te, "TimeOtp-Length", "8", false);
            assert!(crate::db::entry_has_totp(&te), "entry_has_totp missed {k}");
            let tt = Totp::from_entry(&te).expect(k);
            assert_eq!(tt.code_at(59).as_str(), "94287082", "{k}");
        }
    }
}
