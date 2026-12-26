//! Password / passphrase generator using the OS CSPRNG with unbiased sampling.
use zeroize::Zeroizing;

pub struct Opts {
    pub len: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}
impl Default for Opts {
    fn default() -> Self {
        Opts { len: 24, lower: true, upper: true, digits: true, symbols: true, exclude_ambiguous: false }
    }
}

pub fn password(o: &Opts) -> Zeroizing<String> {
    let mut classes: Vec<Vec<u8>> = Vec::new();
    let amb = b"Il1O0|`'\"";
    let f = |s: &[u8]| -> Vec<u8> { s.iter().copied().filter(|c| !o.exclude_ambiguous || !amb.contains(c)).collect() };
    if o.lower {
        classes.push(f(b"abcdefghijklmnopqrstuvwxyz"))
    }
    if o.upper {
        classes.push(f(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
    }
    if o.digits {
        classes.push(f(b"0123456789"))
    }
    if o.symbols {
        classes.push(f(b"!#$%&()*+,-./:;<=>?@[]^_{}~"))
    }
    if classes.is_empty() {
        classes.push(f(b"abcdefghijklmnopqrstuvwxyz"))
    }
    let all: Vec<u8> = classes.concat();
    let len = o.len.max(classes.len()).min(512);
    loop {
        let mut v = Zeroizing::new(Vec::with_capacity(len));
        for _ in 0..len {
            v.push(all[crate::rng::below(all.len() as u32) as usize]);
        }
        if classes.iter().all(|c| v.iter().any(|b| c.contains(b))) {
            let bytes = std::mem::take(&mut *v);
            return Zeroizing::new(String::from_utf8(bytes).unwrap());
        }
    }
}

/// Entropy estimate in bits for a generated password with these options.
pub fn entropy_bits(o: &Opts) -> f64 {
    let mut n = 0usize;
    if o.lower {
        n += 26
    }
    if o.upper {
        n += 26
    }
    if o.digits {
        n += 10
    }
    if o.symbols {
        n += 27
    }
    (o.len as f64) * (n.max(1) as f64).log2()
}

const WORDS: &str = include_str!("words.txt");

/// Default word count for generated passphrases (10 EFF words ≈ 129.2 bits,
/// providing >= 64 bits of post-quantum Grover search factor on top of Argon2id).
pub const DEFAULT_PASSPHRASE_WORDS: usize = 10;

/// Minimum estimated entropy threshold (in bits) below which interactive `kpt create`
/// suggests a stronger CSPRNG passphrase (~8 EFF words = 103.4 bits).
pub const RECOMMENDED_MIN_BITS: f64 = 100.0;

/// Exact entropy in bits for `words` uniformly sampled EFF long-list words (7,776 words).
pub fn passphrase_entropy_bits(words: usize) -> f64 {
    const EFF_BITS_PER_WORD: f64 = 12.924_812_503_605_78; // log2(7776)
    (words as f64) * EFF_BITS_PER_WORD
}

/// Zero-allocation heuristic upper-bound estimate of passphrase entropy (in bits),
/// used only to print a non-blocking hint during interactive `kpt create`.
pub fn estimate_passphrase_bits(pw: &str) -> f64 {
    if pw.is_empty() {
        return 0.0;
    }
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    let mut non_ascii = false;
    let mut sep_words = 0usize;
    let mut in_word = false;
    let mut effective_chars = 0usize;
    let mut prev = '\0';
    let mut prev2 = '\0';

    for c in pw.chars() {
        let is_sep = c.is_whitespace() || matches!(c, '-' | '_' | '.');
        if is_sep {
            in_word = false;
        } else if !in_word {
            in_word = true;
            sep_words += 1;
        }
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if c.is_ascii() && !is_sep {
            symbol = true;
        } else if !c.is_ascii() {
            non_ascii = true;
        }
        // Discount runs of identical characters ("aaaaaa") or trivial 2-char repeats.
        if c != prev && c != prev2 {
            effective_chars += 1;
        }
        prev2 = prev;
        prev = c;
    }

    let mut pool = 0usize;
    if lower {
        pool += 26;
    }
    if upper {
        pool += 26;
    }
    if digit {
        pool += 10;
    }
    if symbol {
        pool += 27;
    }
    if non_ascii {
        pool += 64;
    }
    let char_bits = (effective_chars as f64) * (pool.max(2) as f64).log2();

    // Multi-word lowercase/separator phrases (e.g. Diceware or English sentences)
    // carry at most ~12.925 bits/word when CSPRNG-chosen (and far less if human-chosen),
    // never 4.7 bits/char across 60 letters.
    if sep_words >= 3 && !upper && !digit && !symbol && !non_ascii {
        char_bits.min(passphrase_entropy_bits(sep_words))
    } else {
        char_bits
    }
}

pub fn passphrase(words: usize, sep: &str) -> Zeroizing<String> {
    let list: Vec<&str> = WORDS.lines().filter(|l| !l.is_empty()).collect();
    let count = words.clamp(3, 40);
    let chosen: Vec<&str> = (0..count).map(|_| list[crate::rng::below(list.len() as u32) as usize]).collect();
    let cap = chosen.iter().map(|w| w.len()).sum::<usize>() + sep.len() * count.saturating_sub(1);
    let mut out = Zeroizing::new(String::with_capacity(cap));
    for (i, w) in chosen.iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        out.push_str(w);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_default_and_entropy_estimates() {
        let p10 = passphrase(DEFAULT_PASSPHRASE_WORDS, " ");
        assert_eq!(p10.split_whitespace().count(), 10);
        assert!((passphrase_entropy_bits(10) - 129.248).abs() < 0.01);
        assert!(estimate_passphrase_bits(&p10) >= RECOMMENDED_MIN_BITS);
        let p6 = passphrase(6, " ");
        assert!(estimate_passphrase_bits(&p6) < RECOMMENDED_MIN_BITS);
        assert!(estimate_passphrase_bits("aaaaaaaaaaaa") < 20.0);
        assert!(estimate_passphrase_bits("apple-banana-cherry-date") < 60.0);
        assert!(estimate_passphrase_bits("apple_banana.cherry-date") < 60.0);
    }
}
