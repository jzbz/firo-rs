//! Pure-Rust `#![forbid(unsafe_code)]` `Keccak-f[1600]` permutation and direct
//! native-word `keccak512_words16` / `keccak512_words16_x4` helpers for Ethash /
//! FiroPoW light-cache and dataset item computation.
//!
//! Dispatches to the pure-Rust `keccak` crate's runtime-detected SIMD backends
//! (AVX-512VL / AVX2 4-way `times4` + BMI1/BMI2 / ARMv8-SHA3 / portable software).

use keccak::{Backend, BackendClosure, Keccak, ParState1600};

/// In-place 24-round `Keccak-f[1600]` permutation on 25 `u64` lanes using runtime-detected
/// pure-Rust SIMD intrinsics (`keccak`).
#[inline]
pub fn keccakf1600(st: &mut [u64; 25]) {
    Keccak::new().with_f1600(|f| f(st));
}

#[inline]
fn run_keccakf1600_x4_on_backend<B: Backend>(states: &mut [[u64; 25]; 4]) {
    let par_fn = B::get_par_f1600();
    let mut par_buf = ParState1600::<B>::default();
    let width = par_buf.len();
    if width == 4 {
        par_buf.copy_from_slice(states);
        par_fn(&mut par_buf);
        states.copy_from_slice(par_buf.as_slice());
    } else if width > 1 && width < 4 {
        let mut offset = 0usize;
        while offset + width <= 4 {
            par_buf.copy_from_slice(&states[offset..offset + width]);
            par_fn(&mut par_buf);
            states[offset..offset + width].copy_from_slice(par_buf.as_slice());
            offset += width;
        }
        let f1 = B::get_f1600();
        for st in &mut states[offset..] {
            f1(st);
        }
    } else {
        let f1 = B::get_f1600();
        for st in states.iter_mut() {
            f1(st);
        }
    }
}

/// Resolves the fastest runtime-detected 4-way parallel `Keccak-f[1600]` backend function
/// pointer once so hot loops (`EpochContext::calculate_dataset_item_2048`) avoid repeated
/// per-call CPUID feature dispatch.
#[inline]
pub fn resolve_keccakf1600_x4() -> fn(&mut [[u64; 25]; 4]) {
    struct Resolver<'a>(&'a mut Option<fn(&mut [[u64; 25]; 4])>);

    impl BackendClosure for Resolver<'_> {
        #[inline]
        fn call_once<B: Backend>(self) {
            *self.0 = Some(run_keccakf1600_x4_on_backend::<B>);
        }
    }

    let mut out = None;
    Keccak::new().with_backend(Resolver(&mut out));
    out.expect("Keccak::with_backend invokes closure")
}

/// In-place 4-way parallel 24-round `Keccak-f[1600]` permutation across 4 independent
/// 25-lane states (uses AVX2/AVX-512 4-way `times4` when available on `x86_64`).
#[inline]
pub fn keccakf1600_x4(states: &mut [[u64; 25]; 4]) {
    (resolve_keccakf1600_x4())(states);
}

/// Dispatches the single-lane `Keccak-f[1600]` backend once and invokes `body` with
/// the resolved permutation function pointer, avoiding repeated CPUID dispatch inside
/// million-iteration Ethash light-cache loops.
#[inline]
pub fn with_keccakf1600<R>(body: impl FnOnce(fn(&mut [u64; 25])) -> R) -> R {
    let mut out = None;
    Keccak::new().with_f1600(|f| {
        out = Some(body(f));
    });
    out.expect("Keccak::with_f1600 invokes closure")
}

/// Computes `Keccak-512` on a 64-byte (`16 x u32` little-endian) Ethash item using a
/// caller-resolved `f1600` permutation function.
#[inline]
pub fn keccak512_words16_with(words: &[u32; 16], f1600: fn(&mut [u64; 25])) -> [u32; 16] {
    let mut st = [0u64; 25];
    for i in 0..8 {
        st[i] = u64::from(words[i * 2]) | (u64::from(words[i * 2 + 1]) << 32);
    }
    st[8] = 0x8000_0000_0000_0001;
    f1600(&mut st);
    let mut out = [0u32; 16];
    for i in 0..8 {
        let w = st[i];
        out[i * 2] = w as u32;
        out[i * 2 + 1] = (w >> 32) as u32;
    }
    out
}

/// Computes `Keccak-512` directly on a 64-byte (`16 x u32` little-endian) Ethash item
/// without intermediate `[u8; 64]` conversions (rate = 72 bytes = 9 `u64` lanes; padding
/// is `0x01` at byte 64 and `0x80` at byte 71, i.e. `state[8] = 0x8000_0000_0000_0001`).
#[inline]
pub fn keccak512_words16(words: &[u32; 16]) -> [u32; 16] {
    with_keccakf1600(|f| keccak512_words16_with(words, f))
}

/// Computes `Keccak-512` in parallel across 4 independent 64-byte (`16 x u32`) Ethash items
/// in place using a caller-resolved 4-way `f1600_x4` permutation function pointer.
#[inline]
pub fn keccak512_words16_x4_with(items: &mut [[u32; 16]; 4], f1600_x4: fn(&mut [[u64; 25]; 4])) {
    let mut sts = [[0u64; 25]; 4];
    for (st, words) in sts.iter_mut().zip(items.iter()) {
        for i in 0..8 {
            st[i] = u64::from(words[i * 2]) | (u64::from(words[i * 2 + 1]) << 32);
        }
        st[8] = 0x8000_0000_0000_0001;
    }
    f1600_x4(&mut sts);
    for (words, st) in items.iter_mut().zip(sts.iter()) {
        for i in 0..8 {
            let w = st[i];
            words[i * 2] = w as u32;
            words[i * 2 + 1] = (w >> 32) as u32;
        }
    }
}

/// Computes `Keccak-512` in parallel across 4 independent 64-byte (`16 x u32`) Ethash items
/// in place, leveraging 4-way AVX2/AVX-512 `times4` permutations when available.
#[inline]
pub fn keccak512_words16_x4(items: &mut [[u32; 16]; 4]) {
    keccak512_words16_x4_with(items, resolve_keccakf1600_x4());
}

#[cfg(test)]
mod tests {
    use sha3::{Digest, Keccak512};

    use super::*;

    #[test]
    fn keccak512_words16_and_x4_match_sha3_keccak512() {
        let mut batch = [[0u32; 16]; 4];
        let mut expected_batch = [[0u32; 16]; 4];
        let mut raw_sts = [[0u64; 25]; 4];
        for seed in 0u32..16 {
            let mut words = [0u32; 16];
            let mut bytes = [0u8; 64];
            for (i, w) in words.iter_mut().enumerate() {
                *w = seed
                    .wrapping_mul(0x9e37_79b9)
                    .wrapping_add((i as u32).wrapping_mul(0x0100_0193));
                bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
            let got = keccak512_words16(&words);
            let exp_bytes: [u8; 64] = Keccak512::digest(bytes).into();
            let mut exp = [0u32; 16];
            for (i, w) in exp.iter_mut().enumerate() {
                *w = u32::from_le_bytes([
                    exp_bytes[i * 4],
                    exp_bytes[i * 4 + 1],
                    exp_bytes[i * 4 + 2],
                    exp_bytes[i * 4 + 3],
                ]);
            }
            assert_eq!(got, exp);

            let mut st = [0u64; 25];
            for i in 0..8 {
                st[i] = u64::from(words[i * 2]) | (u64::from(words[i * 2 + 1]) << 32);
            }
            st[8] = 0x8000_0000_0000_0001;
            let lane = (seed as usize) % 4;
            raw_sts[lane] = st;
            keccakf1600(&mut st);
            for i in 0..8 {
                assert_eq!(st[i] as u32, exp[i * 2]);
                assert_eq!((st[i] >> 32) as u32, exp[i * 2 + 1]);
            }

            batch[lane] = words;
            expected_batch[lane] = exp;
            if lane == 3 {
                keccak512_words16_x4(&mut batch);
                assert_eq!(batch, expected_batch);
                keccakf1600_x4(&mut raw_sts);
                for l in 0..4 {
                    for i in 0..8 {
                        assert_eq!(raw_sts[l][i] as u32, expected_batch[l][i * 2]);
                        assert_eq!((raw_sts[l][i] >> 32) as u32, expected_batch[l][i * 2 + 1]);
                    }
                }
            }
        }
    }
}
