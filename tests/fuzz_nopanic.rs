//! Mutation fuzzing (stable-toolchain substitute for cargo-fuzz): every parser
//! that sees attacker-controlled bytes must return Ok/Err, never panic or hang.
//! Iteration count: KPT_FUZZ_ITERS (default 3000 per target).
use kpt::crypto::InnerStream;
use kpt::format::Database;
use kpt::kdf::{Kdf, KdfLimits, VariantDict};
use kpt::keys::CompositeKey;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn iters() -> usize {
    std::env::var("KPT_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000)
}

fn mutate(r: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut d = src.to_vec();
    for _ in 0..1 + r.below(8) {
        if d.is_empty() {
            d.push(r.next() as u8);
            continue;
        }
        let i = r.below(d.len());
        match r.below(7) {
            0 => d[i] ^= 1 << r.below(8),
            1 => d[i] = r.next() as u8,
            2 => {
                d.remove(i);
            }
            3 => d.insert(i, r.next() as u8),
            4 => d.truncate(i),
            5 => {
                // interesting values for length fields
                let v: [u8; 4] = [[0xff; 4], [0; 4], [0xff, 0xff, 0xff, 0x7f], [1, 0, 0, 0]][r.below(4)];
                for (k, b) in v.iter().enumerate() {
                    if i + k < d.len() {
                        d[i + k] = *b;
                    }
                }
            }
            _ => {
                let j = r.below(d.len());
                let len = r.below(64).min(d.len() - j);
                let chunk = d[j..j + len].to_vec();
                let at = r.below(d.len());
                d.splice(at..at, chunk);
            }
        }
    }
    d
}

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn fuzz_container_header_and_blocks() {
    // A tiny-KDF database so each open attempt is cheap; mutations hit the
    // header parser, VariantDict, HMAC stream, and (when HMAC-valid) nothing else.
    let key = || CompositeKey::new().with_password(b"fuzz");
    let mut db = Database::new_empty("fuzz", key(), Kdf::Aes { rounds: 1 }).unwrap();
    let good = db.save_kdbx4().unwrap();
    let lim = KdfLimits {
        max_aes_rounds: 10,
        max_argon2_memory: 1 << 20,
        max_iterations: 10,
        max_parallelism: 2,
        max_argon2_cost_mib_iters: 10,
    };
    let mut r = Rng(0x9e3779b97f4a7c15);
    let seeds = [good, data("Format300.kdbx"), data("Format200.kdbx")];
    for _ in 0..iters() {
        let s = &seeds[r.below(seeds.len())];
        let m = mutate(&mut r, s);
        let _ = kpt::format::probe(&m);
        let _ = Database::open(&m, key(), &lim);
    }
}

#[test]
fn fuzz_variant_dict() {
    let mut d = VariantDict { version: 0x0100, ..Default::default() };
    d.set("$UUID", 0x42, vec![7u8; 16]);
    d.set("R", 0x05, 6000u64.to_le_bytes().to_vec());
    d.set("S", 0x42, vec![1u8; 32]);
    d.set("B", 0x08, vec![1]);
    let seed = d.serialize();
    let mut r = Rng(42);
    for _ in 0..iters() * 10 {
        let m = mutate(&mut r, &seed);
        if let Ok(v) = VariantDict::parse(&m) {
            let _ = Kdf::from_dict(&v);
            let _ = v.serialize();
        }
    }
}

#[test]
fn fuzz_inner_xml() {
    let src = std::fs::read(format!("{}/tests/data-xml/NewDatabase.xml", env!("CARGO_MANIFEST_DIR")));
    let src = match src {
        Ok(s) => s,
        Err(_) => br#"<?xml version="1.0"?><KeePassFile><Meta><Generator>x</Generator></Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name><Entry><UUID>AQEBAQEBAQEBAQEBAQEBAQ==</UUID><String><Key>Password</Key><Value Protected="True">AAAA</Value></String><String><Key>otp</Key><Value>otpauth://totp/x?secret=JBSWY3DP&amp;digits=8</Value></String><History/></Entry></Group></Root></KeePassFile>"#.to_vec(),
    };
    let mut r = Rng(7);
    for _ in 0..iters() {
        let m = mutate(&mut r, &src);
        let mut st = InnerStream::new(3, &[0u8; 64]).unwrap();
        if let Ok(root) = kpt::xml::parse(&m, &mut st) {
            let mut st2 = InnerStream::new(3, &[0u8; 64]).unwrap();
            let _ = kpt::xml::write(&root, &mut st2);
            for e in root.elems() {
                let _ = kpt::totp::Totp::from_entry(e);
            }
        }
    }
}

#[test]
fn fuzz_keyfile_and_totp_strings() {
    let seeds: Vec<Vec<u8>> = ["FileKeyXml.key", "FileKeyXmlV2.keyx", "FileKeyHex.key", "FileKeyHashed.key"]
        .iter()
        .map(|n| data(n))
        .collect();
    let mut r = Rng(1234);
    for _ in 0..iters() {
        let s = &seeds[r.below(seeds.len())];
        let _ = kpt::keys::keyfile_key(&mutate(&mut r, s));
        let t = mutate(&mut r, b"JBSWY3DPEHPK3PXP====");
        let _ = kpt::totp::base32_decode(&String::from_utf8_lossy(&t));
    }
}
