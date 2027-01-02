//! FiroPoW (ProgPoW 0.9.4) hashing, verification, and compact target conversion.
//!
//! Matches `src/crypto/progpow.cpp` and `src/crypto/progpow/lib/ethash/progpow.cpp`
//! in `firoorg/firo`.

use crate::hashes::Uint256;
use crate::primitives::{BlockHeader, HeaderPow, Network};

use crate::pow::ethash::{
    EPOCH_LENGTH, EpochContext, FNV_OFFSET_BASIS, L1_CACHE_NUM_ITEMS, clamped_epoch_number,
    fastmod_u32, fnv1a,
};
use crate::pow::keccakf800::keccakf800;

/// FiroPoW random program period length in blocks (`progpow::period_length = 1`).
pub const PERIOD_LENGTH: u32 = 1;

/// Number of 32-bit mix registers per lane (`progpow::num_regs = 32`).
pub const NUM_REGS: usize = 32;

/// Number of parallel lanes (`progpow::num_lanes = 16`).
pub const NUM_LANES: usize = 16;

/// Number of ProgPoW mix rounds (`progpow::num_rounds = 64`).
pub const NUM_ROUNDS: u32 = 64;

/// Number of L1 cache accesses per round (`progpow::num_cache_accesses = 11`).
pub const NUM_CACHE_ACCESSES: usize = 11;

/// Number of random math operations per round (`progpow::num_math_operations = 18`).
pub const NUM_MATH_OPERATIONS: usize = 18;

/// KISS99 pseudo-random number generator used by ProgPoW 0.9.4.
#[derive(Debug, Clone, Copy)]
struct Kiss99 {
    z: u32,
    w: u32,
    jsr: u32,
    jcong: u32,
}

impl Kiss99 {
    #[inline]
    fn next(&mut self) -> u32 {
        self.z = 36969u32
            .wrapping_mul(self.z & 0xffff)
            .wrapping_add(self.z >> 16);
        self.w = 18000u32
            .wrapping_mul(self.w & 0xffff)
            .wrapping_add(self.w >> 16);
        self.jcong = 69069u32.wrapping_mul(self.jcong).wrapping_add(1_234_567);

        self.jsr ^= self.jsr << 17;
        self.jsr ^= self.jsr >> 13;
        self.jsr ^= self.jsr << 5;

        ((self.z << 16).wrapping_add(self.w) ^ self.jcong).wrapping_add(self.jsr)
    }
}

#[derive(Clone)]
struct MixRngState {
    rng: Kiss99,
    dst_counter: usize,
    dst_seq: [usize; NUM_REGS],
    src_counter: usize,
    src_seq: [usize; NUM_REGS],
}

impl MixRngState {
    fn new(seed: u64) -> Self {
        let seed_lo = seed as u32;
        let seed_hi = (seed >> 32) as u32;

        let z = fnv1a(FNV_OFFSET_BASIS, seed_lo);
        let w = fnv1a(z, seed_hi);
        let jsr = fnv1a(w, seed_lo);
        let jcong = fnv1a(jsr, seed_hi);

        let mut rng = Kiss99 { z, w, jsr, jcong };
        let mut dst_seq = [0usize; NUM_REGS];
        let mut src_seq = [0usize; NUM_REGS];
        for i in 0..NUM_REGS {
            dst_seq[i] = i;
            src_seq[i] = i;
        }
        for i in (2..=NUM_REGS).rev() {
            let d = (rng.next() as usize) % i;
            dst_seq.swap(i - 1, d);
            let s = (rng.next() as usize) % i;
            src_seq.swap(i - 1, s);
        }

        Self {
            rng,
            dst_counter: 0,
            dst_seq,
            src_counter: 0,
            src_seq,
        }
    }

    #[inline]
    fn next_dst(&mut self) -> usize {
        let idx = self.dst_seq[self.dst_counter & (NUM_REGS - 1)];
        self.dst_counter += 1;
        idx
    }

    #[inline]
    fn next_src(&mut self) -> usize {
        let idx = self.src_seq[self.src_counter & (NUM_REGS - 1)];
        self.src_counter += 1;
        idx
    }
}

/// Maximum ProgPoW block height permitted by Firo Core `ConnectBlock`
/// (`progpow::epoch_length * 2000 = 2_600_000` in `src/validation.cpp:2652`).
pub const MAX_PROGPOW_HEIGHT: u32 = EPOCH_LENGTH * 2000;

/// Pre-decoded merge operation for ProgPoW 0.9.4.
#[derive(Clone, Copy)]
struct MergeOp {
    kind: u8,
    rot: u32,
}

impl MergeOp {
    #[inline]
    const fn from_selector(selector: u32) -> Self {
        Self {
            kind: (selector & 3) as u8,
            rot: ((selector >> 16) % 31) + 1,
        }
    }
}

#[inline]
fn apply_random_math_lanes(
    dst: &mut [u32; NUM_LANES],
    src1: &[u32; NUM_LANES],
    src2: &[u32; NUM_LANES],
    op: u8,
) {
    match op {
        0 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].wrapping_add(src2[l]);
            }
        }
        1 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].wrapping_mul(src2[l]);
            }
        }
        2 => {
            for l in 0..NUM_LANES {
                dst[l] = ((u64::from(src1[l]) * u64::from(src2[l])) >> 32) as u32;
            }
        }
        3 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].min(src2[l]);
            }
        }
        4 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].rotate_left(src2[l] & 31);
            }
        }
        5 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].rotate_right(src2[l] & 31);
            }
        }
        6 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l] & src2[l];
            }
        }
        7 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l] | src2[l];
            }
        }
        8 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l] ^ src2[l];
            }
        }
        9 => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].leading_zeros() + src2[l].leading_zeros();
            }
        }
        _ => {
            for l in 0..NUM_LANES {
                dst[l] = src1[l].count_ones() + src2[l].count_ones();
            }
        }
    }
}

#[inline]
fn apply_random_merge_lanes(dst: &mut [u32; NUM_LANES], rhs: &[u32; NUM_LANES], op: MergeOp) {
    match op.kind {
        0 => {
            for l in 0..NUM_LANES {
                dst[l] = dst[l].wrapping_mul(33).wrapping_add(rhs[l]);
            }
        }
        1 => {
            for l in 0..NUM_LANES {
                dst[l] = (dst[l] ^ rhs[l]).wrapping_mul(33);
            }
        }
        2 => {
            let x = op.rot;
            for l in 0..NUM_LANES {
                dst[l] = dst[l].rotate_left(x) ^ rhs[l];
            }
        }
        _ => {
            let x = op.rot;
            for l in 0..NUM_LANES {
                dst[l] = dst[l].rotate_right(x) ^ rhs[l];
            }
        }
    }
}

/// Initializes ProgPoW mix state in Structure-of-Arrays layout `mix[reg][lane]`
/// so inner 16-lane operations operate on contiguous 64-byte arrays.
fn init_mix(seed: u64) -> [[u32; NUM_LANES]; NUM_REGS] {
    let z = fnv1a(FNV_OFFSET_BASIS, seed as u32);
    let w = fnv1a(z, (seed >> 32) as u32);

    let mut mix = [[0u32; NUM_LANES]; NUM_REGS];
    for l in 0..NUM_LANES {
        let jsr = fnv1a(w, l as u32);
        let jcong = fnv1a(jsr, l as u32);
        let mut rng = Kiss99 { z, w, jsr, jcong };
        for reg in &mut mix {
            reg[l] = rng.next();
        }
    }
    mix
}

const NUM_WORDS_PER_LANE: usize = 64 / NUM_LANES; // 4
const MAX_OPS: usize = if NUM_CACHE_ACCESSES > NUM_MATH_OPERATIONS {
    NUM_CACHE_ACCESSES
} else {
    NUM_MATH_OPERATIONS
};

/// Pre-decoded per-period ProgPoW 0.9.4 instruction schedule (hoisted once per
/// `hash_mix` instead of re-running Kiss99 or re-decoding op selectors per lane).
struct ProgPowSchedule {
    cache_ops: [(usize, usize, MergeOp); NUM_CACHE_ACCESSES],
    math_ops: [(usize, usize, usize, u8, MergeOp); NUM_MATH_OPERATIONS],
    dsts: [usize; NUM_WORDS_PER_LANE],
    merge_ops: [MergeOp; NUM_WORDS_PER_LANE],
}

impl ProgPowSchedule {
    fn build(mut state: MixRngState) -> Self {
        let default_merge = MergeOp { kind: 0, rot: 1 };
        let mut cache_ops = [(0usize, 0usize, default_merge); NUM_CACHE_ACCESSES];
        let mut math_ops = [(0usize, 0usize, 0usize, 0u8, default_merge); NUM_MATH_OPERATIONS];
        for i in 0..MAX_OPS {
            if i < NUM_CACHE_ACCESSES {
                let src = state.next_src();
                let dst = state.next_dst();
                let sel = state.rng.next();
                cache_ops[i] = (src, dst, MergeOp::from_selector(sel));
            }
            if i < NUM_MATH_OPERATIONS {
                let src_rnd = (state.rng.next() as usize) % (NUM_REGS * (NUM_REGS - 1));
                let src1 = src_rnd % NUM_REGS;
                let mut src2 = src_rnd / NUM_REGS;
                if src2 >= src1 {
                    src2 += 1;
                }
                let sel1 = state.rng.next();
                let dst = state.next_dst();
                let sel2 = state.rng.next();
                math_ops[i] = (
                    src1,
                    src2,
                    dst,
                    (sel1 % 11) as u8,
                    MergeOp::from_selector(sel2),
                );
            }
        }

        let mut dsts = [0usize; NUM_WORDS_PER_LANE];
        let mut merge_ops = [default_merge; NUM_WORDS_PER_LANE];
        for i in 0..NUM_WORDS_PER_LANE {
            dsts[i] = if i == 0 { 0 } else { state.next_dst() };
            merge_ops[i] = MergeOp::from_selector(state.rng.next());
        }
        Self {
            cache_ops,
            math_ops,
            dsts,
            merge_ops,
        }
    }
}

fn round(
    context: &EpochContext,
    r: u32,
    mix: &mut [[u32; NUM_LANES]; NUM_REGS],
    sched: &ProgPowSchedule,
) {
    let item_index = fastmod_u32(
        mix[0][(r as usize) & (NUM_LANES - 1)],
        context.dataset_2048_fastmod_m,
        context.dataset_2048_num_items,
    );
    let item = context.calculate_dataset_item_2048(item_index);
    let l1 = context.l1_cache();

    let mut tmp = [0u32; NUM_LANES];
    for i in 0..MAX_OPS {
        if i < NUM_CACHE_ACCESSES {
            let (src, dst, merge_op) = sched.cache_ops[i];
            let src_lanes = &mix[src];
            for l in 0..NUM_LANES {
                let offset = (src_lanes[l] as usize) & (L1_CACHE_NUM_ITEMS - 1);
                tmp[l] = l1[offset];
            }
            apply_random_merge_lanes(&mut mix[dst], &tmp, merge_op);
        }
        if i < NUM_MATH_OPERATIONS {
            let (src1, src2, dst, math_op, merge_op) = sched.math_ops[i];
            apply_random_math_lanes(&mut tmp, &mix[src1], &mix[src2], math_op);
            apply_random_merge_lanes(&mut mix[dst], &tmp, merge_op);
        }
    }

    for i in 0..NUM_WORDS_PER_LANE {
        for (l, slot) in tmp.iter_mut().enumerate() {
            let offset = ((l ^ (r as usize)) & (NUM_LANES - 1)) * NUM_WORDS_PER_LANE;
            *slot = item[offset + i];
        }
        apply_random_merge_lanes(&mut mix[sched.dsts[i]], &tmp, sched.merge_ops[i]);
    }
}

fn hash_mix(context: &EpochContext, block_number: u32, seed: u64) -> [u8; 32] {
    let mut mix = init_mix(seed);
    let sched = ProgPowSchedule::build(MixRngState::new(u64::from(block_number / PERIOD_LENGTH)));

    for r in 0..NUM_ROUNDS {
        round(context, r, &mut mix, &sched);
    }

    let mut lane_hash = [FNV_OFFSET_BASIS; NUM_LANES];
    for reg in &mix {
        for l in 0..NUM_LANES {
            lane_hash[l] = fnv1a(lane_hash[l], reg[l]);
        }
    }

    let mut mix_words = [FNV_OFFSET_BASIS; 8];
    for (l, &lh) in lane_hash.iter().enumerate() {
        mix_words[l & 7] = fnv1a(mix_words[l & 7], lh);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&mix_words[i].to_le_bytes());
    }
    out
}

/// Computes the 32-byte ProgPoW seed hash (`progpow::hash_seed`) from big-endian
/// Ethash `header_hash` and 64-bit `nonce`.
pub fn hash_seed(header_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    let mut state = [0u32; 25];
    for i in 0..8 {
        state[i] = u32::from_le_bytes([
            header_hash[i * 4],
            header_hash[i * 4 + 1],
            header_hash[i * 4 + 2],
            header_hash[i * 4 + 3],
        ]);
    }
    state[8] = nonce as u32;
    state[9] = (nonce >> 32) as u32;
    state[10] = 0x0000_0001;
    state[18] = 0x8000_8081;

    keccakf800(&mut state);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Computes the 32-byte FiroPoW final hash (`progpow::hash_final`) from
/// `seed_hash` and `mix_hash`.
pub fn hash_final(seed_hash: &[u8; 32], mix_hash: &[u8; 32]) -> [u8; 32] {
    let mut state = [0u32; 25];
    for i in 0..8 {
        state[i] = u32::from_le_bytes([
            seed_hash[i * 4],
            seed_hash[i * 4 + 1],
            seed_hash[i * 4 + 2],
            seed_hash[i * 4 + 3],
        ]);
        state[8 + i] = u32::from_le_bytes([
            mix_hash[i * 4],
            mix_hash[i * 4 + 1],
            mix_hash[i * 4 + 2],
            mix_hash[i * 4 + 3],
        ]);
    }
    state[17] = 0x0000_0001;
    state[24] = 0x8000_8081;

    keccakf800(&mut state);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Output of full FiroPoW hashing (`final_hash` and `mix_hash` in Ethash big-endian byte order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FiroPowResult {
    /// Final 256-bit PoW hash compared against target boundary.
    pub final_hash: [u8; 32],
    /// 256-bit mix hash committed in the block header.
    pub mix_hash: [u8; 32],
}

/// Computes both `mix_hash` and `final_hash` using the light-cache [`EpochContext`].
pub fn firopow_hash(
    context: &EpochContext,
    block_number: u32,
    header_hash: &[u8; 32],
    nonce: u64,
) -> FiroPowResult {
    let seed_hash = hash_seed(header_hash, nonce);
    let seed = u64::from_le_bytes(seed_hash[0..8].try_into().unwrap());
    let mix_hash = hash_mix(context, block_number, seed);
    let final_hash = hash_final(&seed_hash, &mix_hash);
    FiroPowResult {
        final_hash,
        mix_hash,
    }
}

/// Fast light check (no DAG/cache lookup): computes `final_hash` from a claimed `mix_hash`.
pub fn firopow_hash_light(header_hash: &[u8; 32], mix_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    let seed_hash = hash_seed(header_hash, nonce);
    hash_final(&seed_hash, mix_hash)
}

/// Verifies a FiroPoW proof against `boundary` (big-endian target) and recomputes
/// `mix_hash` from `context`.
pub fn verify(
    context: &EpochContext,
    block_number: u32,
    header_hash: &[u8; 32],
    mix_hash: &[u8; 32],
    nonce: u64,
    boundary: &[u8; 32],
) -> bool {
    let seed_hash = hash_seed(header_hash, nonce);
    let final_hash = hash_final(&seed_hash, mix_hash);
    if final_hash > *boundary {
        return false;
    }
    let seed = u64::from_le_bytes(seed_hash[0..8].try_into().unwrap());
    let expected_mix = hash_mix(context, block_number, seed);
    expected_mix == *mix_hash
}

/// Reverses a 32-byte array (matches `U256ToH256` / `H256ToU256` in `src/crypto/progpow.cpp`).
#[inline]
pub const fn reverse_32(bytes: [u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = bytes[31 - i];
        i += 1;
    }
    out
}

/// Converts Bitcoin/Firo compact `nBits` into a 32-byte big-endian target boundary,
/// returning `None` if `bits` encodes a negative or overflowing target.
pub const fn compact_bits_to_boundary(bits: u32) -> Option<[u8; 32]> {
    let size = (bits >> 24) as usize;
    let mut word = bits & 0x007f_ffff;
    let mut target_le = [0u8; 32];
    if size <= 3 {
        word >>= 8 * (3 - size);
        target_le[0] = (word & 0xff) as u8;
        target_le[1] = ((word >> 8) & 0xff) as u8;
        target_le[2] = ((word >> 16) & 0xff) as u8;
    }
    if word == 0 {
        return Some([0u8; 32]);
    }
    if (bits & 0x0080_0000) != 0 {
        return None; // negative
    }
    if size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32) {
        return None; // overflow
    }
    if size > 3 {
        let offset = size - 3;
        let b0 = (word & 0xff) as u8;
        let b1 = ((word >> 8) & 0xff) as u8;
        let b2 = ((word >> 16) & 0xff) as u8;
        if offset < 32 {
            target_le[offset] = b0;
        }
        if offset + 1 < 32 {
            target_le[offset + 1] = b1;
        }
        if offset + 2 < 32 {
            target_le[offset + 2] = b2;
        }
    }
    Some(reverse_32(target_le))
}

/// Error returned when FiroPoW block header verification fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PowError {
    /// Header does not use [`HeaderPow::ProgPow`] or predates the network's ProgPoW switch time.
    NotProgPowHeader,
    /// Provided [`EpochContext`] epoch did not match the clamped epoch for the header's height/network.
    EpochMismatch {
        /// Expected clamped epoch number.
        expected: u32,
        /// Epoch number carried by the supplied [`EpochContext`].
        got: u32,
    },
    /// Header compact `nBits` target is negative, zero, or overflows 256 bits.
    InvalidCompactBits(u32),
    /// Header compact `nBits` target exceeds the network's consensus `powLimit`.
    TargetAbovePowLimit,
    /// Requested epoch exceeds [`MAX_SUPPORTED_EPOCH`](crate::pow::MAX_SUPPORTED_EPOCH).
    EpochOutOfRange(u32),
    /// Block height reaches or exceeds Firo Core's `MAX_PROGPOW_HEIGHT` (`2_600_000`).
    HeightOutOfRange(u32),
    /// Header commits an all-zero `mix_hash` (`CheckBlockHeader` `invalid-mixhash`).
    NullMixHash,
    /// Recomputed FiroPoW final hash exceeded the target boundary.
    TargetExceeded,
    /// Recomputed `mix_hash` did not match the `mix_hash` committed in the header.
    MixHashMismatch,
}

impl core::fmt::Display for PowError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::NotProgPowHeader => write!(f, "header is not a FiroPoW header"),
            Self::EpochMismatch { expected, got } => {
                write!(
                    f,
                    "EpochContext epoch {got} does not match expected epoch {expected}"
                )
            }
            Self::InvalidCompactBits(bits) => write!(f, "invalid compact nBits: 0x{bits:08x}"),
            Self::TargetAbovePowLimit => {
                write!(f, "compact nBits target exceeds network powLimit")
            }
            Self::EpochOutOfRange(epoch) => {
                write!(f, "FiroPoW epoch {epoch} exceeds maximum supported epoch")
            }
            Self::HeightOutOfRange(height) => {
                write!(
                    f,
                    "FiroPoW height {height} exceeds maximum height {}",
                    MAX_PROGPOW_HEIGHT - 1
                )
            }
            Self::NullMixHash => write!(f, "FiroPoW mix_hash cannot be all-zero"),
            Self::TargetExceeded => write!(f, "FiroPoW final hash exceeds target boundary"),
            Self::MixHashMismatch => write!(f, "FiroPoW mix_hash mismatch"),
        }
    }
}

impl core::error::Error for PowError {}

/// Verifies a FiroPoW [`BlockHeader`] against its compact `bits` target using `context`.
///
/// Returns `Ok(pow_hash)` (as Firo `Uint256`, matching `CBlockHeader::GetPoWHash`)
/// if valid, or a typed [`PowError`] otherwise.
pub fn verify_header(
    header: &BlockHeader,
    network: Network,
    context: &EpochContext,
) -> Result<Uint256, PowError> {
    if !network.is_progpow_time(header.time) {
        return Err(PowError::NotProgPowHeader);
    }
    let HeaderPow::ProgPow {
        height,
        nonce64,
        mix_hash,
    } = header.pow
    else {
        return Err(PowError::NotProgPowHeader);
    };
    if height >= MAX_PROGPOW_HEIGHT {
        return Err(PowError::HeightOutOfRange(height));
    }
    if mix_hash.is_zero() {
        return Err(PowError::NullMixHash);
    }

    let expected_epoch = clamped_epoch_number(height, network);
    if context.epoch != expected_epoch {
        return Err(PowError::EpochMismatch {
            expected: expected_epoch,
            got: context.epoch,
        });
    }

    let header_hash_u256 = header
        .progpow_header_hash()
        .ok_or(PowError::NotProgPowHeader)?;
    let header_h256 = reverse_32(*header_hash_u256.as_bytes());
    let mix_h256 = reverse_32(*mix_hash.as_bytes());
    let boundary =
        compact_bits_to_boundary(header.bits).ok_or(PowError::InvalidCompactBits(header.bits))?;
    if boundary == [0u8; 32] {
        return Err(PowError::InvalidCompactBits(header.bits));
    }
    if boundary > network.pow_limit() {
        return Err(PowError::TargetAbovePowLimit);
    }

    let seed_hash = hash_seed(&header_h256, nonce64);
    let final_h256 = hash_final(&seed_hash, &mix_h256);
    if final_h256 > boundary {
        return Err(PowError::TargetExceeded);
    }

    let seed = u64::from_le_bytes(seed_hash[0..8].try_into().unwrap());
    let expected_mix = hash_mix(context, height, seed);
    if expected_mix != mix_h256 {
        return Err(PowError::MixHashMismatch);
    }

    Ok(Uint256::from_bytes(reverse_32(final_h256)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        assert_eq!(s.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn official_firopow_light_vectors() {
        // From src/crypto/progpow/firopow_test_vectors.hpp in firoorg/firo
        let cases = [
            (
                "2d794e900dcad779e658de9078d9a88eee87d75f7b09a8fdd270d3a8e76650c7",
                "0001869e7a058e2aaf266cd2f166fb85c98d651e60eadbbe72bb0a36f8802805",
                0x85f2_2c9b_3cd2_f123_u64,
                "cfab3766331d6c4e6913e6688a71e4c26b7f36c1581cdbec0f5b19db8956eb50",
                "00017c7de1fa499314f9e3dd3537546982073624f7d478592cf28a6d13929f2d",
            ),
            (
                "4741563174fb16f3abf2ca9b593e7f2cca7d5363cce3cb6b1792a9fc97b6848a",
                "00004e1fb2011c6ef320e5a5fc1b76807358965ce1ccf5fcc5dda026cd038963",
                0x844c_83fe_15de_8d05_u64,
                "a0fee97a41a7bd84a7e2d75a9cac1dd66f0b3ace888f029e2102d14d5f64b09d",
                "0000305bf56700d0c304b91a57b6564eaa7815926fdaf89e5133fa29e4300ab0",
            ),
        ];

        for (hdr, boundary, nonce, mix, expected_final) in cases {
            let final_hash = firopow_hash_light(&hex32(hdr), &hex32(mix), nonce);
            assert_eq!(final_hash, hex32(expected_final));
            assert!(final_hash <= hex32(boundary));
        }
    }

    #[test]
    fn official_firopow_full_epoch0_vectors() {
        // Builds epoch 0 light cache (~16 MB) and verifies blocks 1 & 2 from
        // src/crypto/progpow/firopow_test_vectors.hpp in firoorg/firo!
        let ctx = EpochContext::new(0);

        let vectors = [
            (
                1u32,
                "2d794e900dcad779e658de9078d9a88eee87d75f7b09a8fdd270d3a8e76650c7",
                "0001869e7a058e2aaf266cd2f166fb85c98d651e60eadbbe72bb0a36f8802805",
                0x85f2_2c9b_3cd2_f123_u64,
                "cfab3766331d6c4e6913e6688a71e4c26b7f36c1581cdbec0f5b19db8956eb50",
                "00017c7de1fa499314f9e3dd3537546982073624f7d478592cf28a6d13929f2d",
            ),
            (
                2u32,
                "312d5670db5cb352e232d372df400c050b4966f0f75a358422cd66d49ddac706",
                "0001869e7a058e2aaf266cd2f166fb85c98d651e60eadbbe72bb0a36f8802805",
                0x85f2_2c9d_3cd3_018d_u64,
                "43c12507b86cbf4530217c9d2552b476d02e813d939c0af415f4deb6442c9880",
                "0000b9689069f0b245f795683b3dd8c7ac6db3042aaa7c4f41c9d9aa457ce38f",
            ),
        ];

        for (height, hdr_hex, boundary_hex, nonce, mix_hex, final_hex) in vectors {
            let hdr = hex32(hdr_hex);
            let boundary = hex32(boundary_hex);
            let expected_mix = hex32(mix_hex);
            let expected_final = hex32(final_hex);

            let res = firopow_hash(&ctx, height, &hdr, nonce);
            assert_eq!(
                res.mix_hash, expected_mix,
                "block {height} mix_hash mismatch"
            );
            assert_eq!(
                res.final_hash, expected_final,
                "block {height} final_hash mismatch"
            );
            assert!(verify(&ctx, height, &hdr, &expected_mix, nonce, &boundary));
        }
    }

    #[test]
    fn compact_bits_conversion() {
        // 0x1e0ffff0 -> 0x00000ffff000...00
        let b = compact_bits_to_boundary(0x1e0f_fff0).unwrap();
        assert_eq!(&b[..5], &[0x00, 0x00, 0x0f, 0xff, 0xf0]);
        assert!(b[5..].iter().all(|&x| x == 0));
    }

    #[test]
    fn mainnet_epoch_clamping() {
        assert_eq!(clamped_epoch_number(1_205_099, Network::Mainnet), 926);
        assert_eq!(clamped_epoch_number(1_205_100, Network::Mainnet), 650);
    }

    #[test]
    fn verify_header_enforces_pow_limit_and_nonzero_bits() {
        use crate::hashes::{BlockHash, MerkleRoot, MixHash};

        let ctx = EpochContext::new(0);
        let mk_header = |bits: u32, time: u32, height: u32, mix_hash: MixHash| BlockHeader {
            version: 0x2000_0000,
            prev_blockhash: BlockHash::ZERO,
            merkle_root: MerkleRoot::ZERO,
            time,
            bits,
            pow: HeaderPow::ProgPow {
                height,
                nonce64: 0,
                mix_hash,
            },
        };
        let nz_mix = MixHash::from_bytes([1u8; 32]);

        // Pre-ProgPoW timestamp, null mix_hash, and height >= MAX_PROGPOW_HEIGHT are rejected.
        assert_eq!(
            verify_header(
                &mk_header(0x1e0f_fff0, 1_500_000_000, 1, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::NotProgPowHeader)
        );
        assert_eq!(
            verify_header(
                &mk_header(0x1e0f_fff0, 1_700_000_000, 1, MixHash::ZERO),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::NullMixHash)
        );
        assert_eq!(
            verify_header(
                &mk_header(0x1e0f_fff0, 1_700_000_000, MAX_PROGPOW_HEIGHT, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::HeightOutOfRange(MAX_PROGPOW_HEIGHT))
        );

        // Mainnet rejects regtest-easy target (0x207fffff > 00ff...ff) before hashing.
        assert_eq!(
            verify_header(
                &mk_header(0x207f_ffff, 1_700_000_000, 1, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::TargetAbovePowLimit)
        );
        // Zero compact target (0x00000000) and zero-mantissa with sign bit (0x1d800000) are rejected.
        assert_eq!(
            verify_header(
                &mk_header(0, 1_700_000_000, 1, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::InvalidCompactBits(0))
        );
        assert_eq!(
            verify_header(
                &mk_header(0x1d80_0000, 1_700_000_000, 1, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::InvalidCompactBits(0x1d80_0000))
        );
        // Zero-shifted negative compact target matches arith_uint256::SetCompact -> 0, still rejected by verify_header.
        assert_eq!(compact_bits_to_boundary(0x0180_0001), Some([0u8; 32]));
        assert_eq!(
            verify_header(
                &mk_header(0x0180_0001, 1_700_000_000, 1, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::InvalidCompactBits(0x0180_0001))
        );
        // Negative non-zero target is also rejected as InvalidCompactBits.
        assert_eq!(
            verify_header(
                &mk_header(0x1d80_0001, 1_700_000_000, 1, nz_mix),
                Network::Mainnet,
                &ctx
            ),
            Err(PowError::InvalidCompactBits(0x1d80_0001))
        );

        // Regtest accepts 0x207fffff against its 7fff...ff powLimit (fails on mix_hash or target instead).
        let regtest_res = verify_header(
            &mk_header(
                0x207f_ffff,
                Network::Regtest.params().progpow_switch_time,
                1,
                nz_mix,
            ),
            Network::Regtest,
            &ctx,
        );
        assert!(
            matches!(
                regtest_res,
                Err(PowError::MixHashMismatch | PowError::TargetExceeded)
            ),
            "regtest 0x207fffff must pass powLimit check, got {regtest_res:?}"
        );

        // EpochContext::try_new rejects epochs above MAX_SUPPORTED_EPOCH without allocating.
        assert_eq!(
            EpochContext::try_new(crate::pow::ethash::MAX_SUPPORTED_EPOCH + 1).err(),
            Some(PowError::EpochOutOfRange(
                crate::pow::ethash::MAX_SUPPORTED_EPOCH + 1
            ))
        );
    }
}
