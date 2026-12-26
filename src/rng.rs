//! OS random number generator. Every random value in this program comes from here.

pub fn fill(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("OS RNG failure");
}

pub fn bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill(&mut b);
    b
}

/// Uniform integer in [0, n) by rejection sampling (no modulo bias).
pub fn below(n: u32) -> u32 {
    assert!(n > 0);
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = u32::from_le_bytes(bytes::<4>());
        if v < zone {
            return v % n;
        }
    }
}
