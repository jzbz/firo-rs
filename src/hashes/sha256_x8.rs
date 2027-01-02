//! Pure-Rust `#![forbid(unsafe_code)]` direct-block SHA-256 / double-SHA-256
//! (`SHA256d`) and 8-lane transposed SIMD kernels for Merkle tree nodes and
//! batched transaction hashing.
//!
//! When hardware SHA-256 instructions (`SHA-NI` + `SSE4.1` on `x86_64`, or
//! `ARMv8-SHA2` on `aarch64`) are available, 64-byte Merkle pairs dispatch
//! directly to `sha2::block_api::compress256` without streaming wrapper
//! overhead. Otherwise, operating on `[u32; 8]` transposed state words enables
//! LLVM auto-vectorization into 256-bit AVX2 / 512-bit AVX-512 / NEON lanes
//! with zero `unsafe` code.

/// SHA-256 initial hash values (`H0..H7`).
const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (`K0..K63`).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[allow(clippy::inline_always)]
#[inline(always)]
fn add8(a: [u32; 8], b: [u32; 8]) -> [u32; 8] {
    [
        a[0].wrapping_add(b[0]),
        a[1].wrapping_add(b[1]),
        a[2].wrapping_add(b[2]),
        a[3].wrapping_add(b[3]),
        a[4].wrapping_add(b[4]),
        a[5].wrapping_add(b[5]),
        a[6].wrapping_add(b[6]),
        a[7].wrapping_add(b[7]),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn add_k8(a: [u32; 8], k: u32) -> [u32; 8] {
    [
        a[0].wrapping_add(k),
        a[1].wrapping_add(k),
        a[2].wrapping_add(k),
        a[3].wrapping_add(k),
        a[4].wrapping_add(k),
        a[5].wrapping_add(k),
        a[6].wrapping_add(k),
        a[7].wrapping_add(k),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn ch8(e: [u32; 8], f: [u32; 8], g: [u32; 8]) -> [u32; 8] {
    [
        (e[0] & f[0]) ^ (!e[0] & g[0]),
        (e[1] & f[1]) ^ (!e[1] & g[1]),
        (e[2] & f[2]) ^ (!e[2] & g[2]),
        (e[3] & f[3]) ^ (!e[3] & g[3]),
        (e[4] & f[4]) ^ (!e[4] & g[4]),
        (e[5] & f[5]) ^ (!e[5] & g[5]),
        (e[6] & f[6]) ^ (!e[6] & g[6]),
        (e[7] & f[7]) ^ (!e[7] & g[7]),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn maj8(a: [u32; 8], b: [u32; 8], c: [u32; 8]) -> [u32; 8] {
    [
        (a[0] & b[0]) ^ (a[0] & c[0]) ^ (b[0] & c[0]),
        (a[1] & b[1]) ^ (a[1] & c[1]) ^ (b[1] & c[1]),
        (a[2] & b[2]) ^ (a[2] & c[2]) ^ (b[2] & c[2]),
        (a[3] & b[3]) ^ (a[3] & c[3]) ^ (b[3] & c[3]),
        (a[4] & b[4]) ^ (a[4] & c[4]) ^ (b[4] & c[4]),
        (a[5] & b[5]) ^ (a[5] & c[5]) ^ (b[5] & c[5]),
        (a[6] & b[6]) ^ (a[6] & c[6]) ^ (b[6] & c[6]),
        (a[7] & b[7]) ^ (a[7] & c[7]) ^ (b[7] & c[7]),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn big_sigma0(x: [u32; 8]) -> [u32; 8] {
    [
        x[0].rotate_right(2) ^ x[0].rotate_right(13) ^ x[0].rotate_right(22),
        x[1].rotate_right(2) ^ x[1].rotate_right(13) ^ x[1].rotate_right(22),
        x[2].rotate_right(2) ^ x[2].rotate_right(13) ^ x[2].rotate_right(22),
        x[3].rotate_right(2) ^ x[3].rotate_right(13) ^ x[3].rotate_right(22),
        x[4].rotate_right(2) ^ x[4].rotate_right(13) ^ x[4].rotate_right(22),
        x[5].rotate_right(2) ^ x[5].rotate_right(13) ^ x[5].rotate_right(22),
        x[6].rotate_right(2) ^ x[6].rotate_right(13) ^ x[6].rotate_right(22),
        x[7].rotate_right(2) ^ x[7].rotate_right(13) ^ x[7].rotate_right(22),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn big_sigma1(x: [u32; 8]) -> [u32; 8] {
    [
        x[0].rotate_right(6) ^ x[0].rotate_right(11) ^ x[0].rotate_right(25),
        x[1].rotate_right(6) ^ x[1].rotate_right(11) ^ x[1].rotate_right(25),
        x[2].rotate_right(6) ^ x[2].rotate_right(11) ^ x[2].rotate_right(25),
        x[3].rotate_right(6) ^ x[3].rotate_right(11) ^ x[3].rotate_right(25),
        x[4].rotate_right(6) ^ x[4].rotate_right(11) ^ x[4].rotate_right(25),
        x[5].rotate_right(6) ^ x[5].rotate_right(11) ^ x[5].rotate_right(25),
        x[6].rotate_right(6) ^ x[6].rotate_right(11) ^ x[6].rotate_right(25),
        x[7].rotate_right(6) ^ x[7].rotate_right(11) ^ x[7].rotate_right(25),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn small_sigma0(x: [u32; 8]) -> [u32; 8] {
    [
        x[0].rotate_right(7) ^ x[0].rotate_right(18) ^ (x[0] >> 3),
        x[1].rotate_right(7) ^ x[1].rotate_right(18) ^ (x[1] >> 3),
        x[2].rotate_right(7) ^ x[2].rotate_right(18) ^ (x[2] >> 3),
        x[3].rotate_right(7) ^ x[3].rotate_right(18) ^ (x[3] >> 3),
        x[4].rotate_right(7) ^ x[4].rotate_right(18) ^ (x[4] >> 3),
        x[5].rotate_right(7) ^ x[5].rotate_right(18) ^ (x[5] >> 3),
        x[6].rotate_right(7) ^ x[6].rotate_right(18) ^ (x[6] >> 3),
        x[7].rotate_right(7) ^ x[7].rotate_right(18) ^ (x[7] >> 3),
    ]
}

#[allow(clippy::inline_always)]
#[inline(always)]
fn small_sigma1(x: [u32; 8]) -> [u32; 8] {
    [
        x[0].rotate_right(17) ^ x[0].rotate_right(19) ^ (x[0] >> 10),
        x[1].rotate_right(17) ^ x[1].rotate_right(19) ^ (x[1] >> 10),
        x[2].rotate_right(17) ^ x[2].rotate_right(19) ^ (x[2] >> 10),
        x[3].rotate_right(17) ^ x[3].rotate_right(19) ^ (x[3] >> 10),
        x[4].rotate_right(17) ^ x[4].rotate_right(19) ^ (x[4] >> 10),
        x[5].rotate_right(17) ^ x[5].rotate_right(19) ^ (x[5] >> 10),
        x[6].rotate_right(17) ^ x[6].rotate_right(19) ^ (x[6] >> 10),
        x[7].rotate_right(17) ^ x[7].rotate_right(19) ^ (x[7] >> 10),
    ]
}

/// One 8-lane transposed SHA-256 block compression (`state += compress(state, w[0..16])`).
fn compress_x8(state: &mut [[u32; 8]; 8], mut w: [[u32; 8]; 16]) {
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for (r, &kr) in K.iter().enumerate() {
        let wi = if r < 16 {
            w[r]
        } else {
            let s0 = small_sigma0(w[(r + 1) & 15]);
            let s1 = small_sigma1(w[(r + 14) & 15]);
            let nw = add8(add8(w[r & 15], s0), add8(w[(r + 9) & 15], s1));
            w[r & 15] = nw;
            nw
        };
        let t1 = add8(add8(add8(h, big_sigma1(e)), ch8(e, f, g)), add_k8(wi, kr));
        let t2 = add8(big_sigma0(a), maj8(a, b, c));
        h = g;
        g = f;
        f = e;
        e = add8(d, t1);
        d = c;
        c = b;
        b = a;
        a = add8(t1, t2);
    }

    state[0] = add8(state[0], a);
    state[1] = add8(state[1], b);
    state[2] = add8(state[2], c);
    state[3] = add8(state[3], d);
    state[4] = add8(state[4], e);
    state[5] = add8(state[5], f);
    state[6] = add8(state[6], g);
    state[7] = add8(state[7], h);
}

#[inline]
fn init_state_x8() -> [[u32; 8]; 8] {
    [
        [IV[0]; 8], [IV[1]; 8], [IV[2]; 8], [IV[3]; 8], [IV[4]; 8], [IV[5]; 8], [IV[6]; 8],
        [IV[7]; 8],
    ]
}

#[inline]
fn load_block64_x8(blocks: &[[u8; 64]; 8]) -> [[u32; 8]; 16] {
    let mut w = [[0u32; 8]; 16];
    for (word, w_word) in w.iter_mut().enumerate() {
        let off = word * 4;
        for (lane, b) in blocks.iter().enumerate() {
            w_word[lane] = u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        }
    }
    w
}

#[inline]
fn store_digests_x8(state: &[[u32; 8]; 8]) -> [[u8; 32]; 8] {
    let mut out = [[0u8; 32]; 8];
    for (word, st_word) in state.iter().enumerate() {
        let off = word * 4;
        for (lane, dst) in out.iter_mut().enumerate() {
            let bytes = st_word[lane].to_be_bytes();
            dst[off] = bytes[0];
            dst[off + 1] = bytes[1];
            dst[off + 2] = bytes[2];
            dst[off + 3] = bytes[3];
        }
    }
    out
}

#[inline]
fn second_pass_x8(first: &[[u32; 8]; 8]) -> [[u8; 32]; 8] {
    let mut w2 = [[0u32; 8]; 16];
    w2[..8].copy_from_slice(first);
    w2[8] = [0x8000_0000; 8];
    w2[15] = [256; 8];
    let mut st2 = init_state_x8();
    compress_x8(&mut st2, w2);
    store_digests_x8(&st2)
}

/// Returns `true` when hardware SHA-256 instructions (`SHA-NI` + `SSE4.1` on `x86_64`,
/// `ARMv8-SHA2` on `aarch64`) are available so `sha2::block_api::compress256` runs in hardware.
#[inline]
pub(crate) fn has_hw_sha256() -> bool {
    #[cfg(all(feature = "std", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("sha") && std::arch::is_x86_feature_detected!("sse4.1")
    }
    #[cfg(all(not(feature = "std"), target_arch = "x86_64"))]
    {
        cfg!(all(target_feature = "sha", target_feature = "sse4.1"))
    }
    #[cfg(all(feature = "std", target_arch = "aarch64"))]
    {
        std::arch::is_aarch64_feature_detected!("sha2")
    }
    #[cfg(all(not(feature = "std"), target_arch = "aarch64"))]
    {
        cfg!(target_feature = "sha2")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Fast direct-block single `SHA-256` over a fixed 64-byte input using
/// `sha2::block_api::compress256` (hardware `SHA-NI` / `ARMv8-SHA2` when
/// available, with zero streaming wrapper overhead).
#[inline]
pub fn sha256_64(data: &[u8; 64]) -> [u8; 32] {
    const PAD_64: [u8; 64] = {
        let mut b = [0u8; 64];
        b[0] = 0x80;
        b[62] = 0x02; // 512 bits = 0x0200
        b
    };
    let mut st = IV;
    sha2::block_api::compress256(&mut st, &[*data, PAD_64]);
    let mut out = [0u8; 32];
    for (dst, &w) in out.as_chunks_mut::<4>().0.iter_mut().zip(st.iter()) {
        *dst = w.to_be_bytes();
    }
    out
}

/// Fast direct-block `SHA256d` over a fixed 64-byte input (such as a Merkle
/// node pair `left || right`) using `sha2::block_api::compress256`.
#[inline]
pub fn sha256d_64(pair: &[u8; 64]) -> [u8; 32] {
    const PAD_64: [u8; 64] = {
        let mut b = [0u8; 64];
        b[0] = 0x80;
        b[62] = 0x02; // 512 bits = 0x0200
        b
    };
    let mut st = IV;
    sha2::block_api::compress256(&mut st, &[*pair, PAD_64]);

    let mut b2 = [0u8; 64];
    for (dst, &w) in b2.as_chunks_mut::<4>().0.iter_mut().zip(st.iter()) {
        *dst = w.to_be_bytes();
    }
    b2[32] = 0x80;
    b2[62] = 0x01; // 256 bits = 0x0100
    let mut st2 = IV;
    sha2::block_api::compress256(&mut st2, &[b2]);

    let mut out = [0u8; 32];
    for (dst, &w) in out.as_chunks_mut::<4>().0.iter_mut().zip(st2.iter()) {
        *dst = w.to_be_bytes();
    }
    out
}

/// Computes `SHA256d` over 8 fixed 64-byte Merkle node pairs (`left || right`) in parallel.
///
/// Uses hardware `SHA-NI` / `ARMv8-SHA2` via [`sha256d_64`] when available,
/// falling back to the 8-lane transposed SIMD kernel otherwise.
pub fn sha256d_64_x8(pairs: &[[u8; 64]; 8]) -> [[u8; 32]; 8] {
    if has_hw_sha256() {
        let mut out = [[0u8; 32]; 8];
        for (dst, pair) in out.iter_mut().zip(pairs.iter()) {
            *dst = sha256d_64(pair);
        }
        return out;
    }

    let mut st = init_state_x8();
    let w0 = load_block64_x8(pairs);
    compress_x8(&mut st, w0);

    let mut w1 = [[0u32; 8]; 16];
    w1[0] = [0x8000_0000; 8];
    w1[15] = [512; 8];
    compress_x8(&mut st, w1);

    second_pass_x8(&st)
}

/// Computes `SHA256d` over 8 arbitrary-length byte slices in parallel (for batched
/// transaction hashing).
///
/// Uses hardware `SHA-NI` / `ARMv8-SHA2` directly when available. On software-SIMD
/// CPUs, runs 8-lane transposed compression only up to the second-longest message
/// length and finishes any single straggler lane with scalar `compress256` so 7
/// idle lanes never spin.
pub fn sha256d_slices_x8(msgs: &[&[u8]; 8]) -> [[u8; 32]; 8] {
    if has_hw_sha256() {
        let mut out = [[0u8; 32]; 8];
        for (dst, msg) in out.iter_mut().zip(msgs.iter()) {
            *dst = crate::hashes::sha256d(msg).to_bytes();
        }
        return out;
    }

    sha256d_slices_x8_sw(msgs)
}

fn sha256d_slices_x8_sw(msgs: &[&[u8]; 8]) -> [[u8; 32]; 8] {
    let mut total_blocks = [0usize; 8];
    let mut max_blocks = 0usize;
    let mut second_max_blocks = 0usize;
    let mut longest_lane = 0usize;
    for (lane, msg) in msgs.iter().enumerate() {
        let tb = (msg.len() / 64) + 1 + usize::from((msg.len() & 63) >= 56);
        total_blocks[lane] = tb;
        if tb > max_blocks {
            second_max_blocks = max_blocks;
            max_blocks = tb;
            longest_lane = lane;
        } else if tb > second_max_blocks {
            second_max_blocks = tb;
        }
    }

    let mut st = init_state_x8();
    let mut finished = [[0u32; 8]; 8];
    let mut done_mask = [false; 8];

    for blk_idx in 0..second_max_blocks {
        let mut raw_blks = [[0u8; 64]; 8];
        for lane in 0..8 {
            if blk_idx >= total_blocks[lane] {
                continue;
            }
            fill_padded_block(msgs[lane], blk_idx, total_blocks[lane], &mut raw_blks[lane]);
        }

        let w = load_block64_x8(&raw_blks);
        compress_x8(&mut st, w);

        for lane in 0..8 {
            if !done_mask[lane] && blk_idx + 1 == total_blocks[lane] {
                for word in 0..8 {
                    finished[word][lane] = st[word][lane];
                }
                done_mask[lane] = true;
            }
        }
    }

    if max_blocks > second_max_blocks {
        let mut lane_st = [0u32; 8];
        for word in 0..8 {
            lane_st[word] = st[word][longest_lane];
        }
        let msg = msgs[longest_lane];
        let tb = total_blocks[longest_lane];
        for blk_idx in second_max_blocks..tb {
            let mut blk = [0u8; 64];
            fill_padded_block(msg, blk_idx, tb, &mut blk);
            sha2::block_api::compress256(&mut lane_st, &[blk]);
        }
        for word in 0..8 {
            finished[word][longest_lane] = lane_st[word];
        }
    }

    second_pass_x8(&finished)
}

#[inline]
fn fill_padded_block(msg: &[u8], blk_idx: usize, total_blocks: usize, dst: &mut [u8; 64]) {
    let start = blk_idx.saturating_mul(64);
    if msg.len().saturating_sub(start) >= 64 {
        dst.copy_from_slice(&msg[start..start + 64]);
    } else {
        let rem = msg.len().saturating_sub(start);
        if rem > 0 {
            dst[..rem].copy_from_slice(&msg[start..]);
        }
        if start <= msg.len() {
            dst[rem] = 0x80;
        }
        if blk_idx + 1 == total_blocks {
            let bit_len = (msg.len() as u64).wrapping_mul(8);
            dst[56..64].copy_from_slice(&bit_len.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;
    use crate::hashes::{sha256, sha256d};

    #[test]
    fn sha256_64_and_x8_match_scalar() {
        let mut pairs = [[0u8; 64]; 8];
        for (i, p) in pairs.iter_mut().enumerate() {
            for (j, b) in p.iter_mut().enumerate() {
                *b = ((i * 37 + j * 13 + 7) & 0xff) as u8;
            }
            assert_eq!(sha256_64(p), sha256(p).to_bytes());
            assert_eq!(sha256d_64(p), sha256d(p).to_bytes());
        }
        let got64 = sha256d_64_x8(&pairs);
        for i in 0..8 {
            assert_eq!(got64[i], sha256d(&pairs[i]).to_bytes());
        }

        let lens = [0usize, 55, 56, 63, 64, 119, 128, 2_050];
        let bufs: Vec<Vec<u8>> = lens
            .iter()
            .enumerate()
            .map(|(i, &l)| {
                (0..l)
                    .map(|j| ((i * 29 + j * 7 + 1) & 0xff) as u8)
                    .collect()
            })
            .collect();
        let slices: [&[u8]; 8] = [
            &bufs[0], &bufs[1], &bufs[2], &bufs[3], &bufs[4], &bufs[5], &bufs[6], &bufs[7],
        ];
        let got_var = sha256d_slices_x8(&slices);
        let got_sw = sha256d_slices_x8_sw(&slices);
        for i in 0..8 {
            let exp = sha256d(slices[i]).to_bytes();
            assert_eq!(got_var[i], exp);
            assert_eq!(got_sw[i], exp);
        }

        let tied = [
            bufs[7].as_slice(),
            bufs[7].as_slice(),
            bufs[0].as_slice(),
            bufs[1].as_slice(),
            bufs[2].as_slice(),
            bufs[3].as_slice(),
            bufs[4].as_slice(),
            bufs[5].as_slice(),
        ];
        let got_tied = sha256d_slices_x8_sw(&tied);
        for i in 0..8 {
            assert_eq!(got_tied[i], sha256d(tied[i]).to_bytes());
        }
    }
}
