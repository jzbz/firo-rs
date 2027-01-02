//! Ethash light-cache and dataset item generation tuned for FiroPoW (ProgPoW 0.9.4).
//!
//! Parameters match `src/crypto/progpow/lib/ethash/ethash.cpp` in `firoorg/firo`:
//! - `EPOCH_LENGTH = 1300` blocks
//! - `LIGHT_CACHE_INIT_SIZE = 16 MiB`, growth `128 KiB / epoch`, `3` RandMemoHash rounds
//! - `FULL_DATASET_INIT_SIZE = 1.5 GiB`, growth `8 MiB / epoch`, `512` item parents
//! - `L1_CACHE_SIZE = 16 KiB` (`4096` `u32` words)

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::primitives::Network;
use sha3::{Digest, Keccak256, Keccak512};

use crate::pow::firopow::PowError;
use crate::pow::keccakf1600::{
    keccak512_words16_with, keccak512_words16_x4_with, resolve_keccakf1600_x4, with_keccakf1600,
};

/// Number of blocks per FiroPoW epoch (`ETHASH_EPOCH_LENGTH = 1300`).
pub const EPOCH_LENGTH: u32 = 1300;

/// Upper bound on epoch numbers accepted by [`EpochContext::try_new`] (`4096`,
/// well above Firo mainnet's `max_pp_epoch = 926`, bounding light-cache memory
/// to ~528 MiB).
pub const MAX_SUPPORTED_EPOCH: u32 = 4_096;

/// Initial light cache size in bytes (16 MiB).
pub const LIGHT_CACHE_INIT_SIZE: usize = 1 << 24;

/// Light cache size growth per epoch in bytes (128 KiB).
pub const LIGHT_CACHE_GROWTH: usize = 1 << 17;

/// Number of RandMemoHash rounds for light cache generation.
pub const LIGHT_CACHE_ROUNDS: usize = 3;

/// Size of one light cache item in bytes (64 bytes = `hash512`).
pub const LIGHT_CACHE_ITEM_SIZE: usize = 64;

/// Initial full DAG dataset size in bytes (1.5 GiB).
pub const FULL_DATASET_INIT_SIZE: usize = (1 << 30) + (1 << 29);

/// Full DAG dataset size growth per epoch in bytes (8 MiB).
pub const FULL_DATASET_GROWTH: usize = 1 << 23;

/// Size of one full dataset item in bytes (128 bytes = `hash1024`).
pub const FULL_DATASET_ITEM_SIZE: usize = 128;

/// Number of light-cache parents mixed into each dataset item (ProgPoW 0.9.4 = 512).
pub const FULL_DATASET_ITEM_PARENTS: u32 = 512;

/// ProgPoW L1 cache size in bytes (16 KiB).
pub const L1_CACHE_SIZE: usize = 16 * 1024;

/// ProgPoW L1 cache size in `u32` words (4,096 words).
pub const L1_CACHE_NUM_ITEMS: usize = L1_CACHE_SIZE / 4;

/// FNV-1 / FNV-1a 32-bit prime.
pub const FNV_PRIME: u32 = 0x0100_0193;

/// FNV-1a 32-bit offset basis.
pub const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// 32-bit FNV-1 hash step (`(u * FNV_PRIME) ^ v`).
#[inline]
pub const fn fnv1(u: u32, v: u32) -> u32 {
    u.wrapping_mul(FNV_PRIME) ^ v
}

/// 32-bit FNV-1a hash step (`(u ^ v) * FNV_PRIME`).
#[inline]
pub const fn fnv1a(u: u32, v: u32) -> u32 {
    (u ^ v).wrapping_mul(FNV_PRIME)
}

/// Returns the unclamped FiroPoW epoch number for `block_height` (`block_height / 1300`).
#[inline]
pub const fn epoch_number(block_height: u32) -> u32 {
    block_height / EPOCH_LENGTH
}

/// Returns the FiroPoW epoch number for `block_height` on `network`, applying
/// Firo's DAG memory clamp (`nMaxPPEpoch` -> `nTerminalPPEpoch`).
#[inline]
pub const fn clamped_epoch_number(block_height: u32, network: Network) -> u32 {
    let raw = epoch_number(block_height);
    let p = network.params();
    if raw > p.max_pp_epoch {
        p.terminal_pp_epoch
    } else {
        raw
    }
}

/// Primality test used for Ethash cache/dataset item counts (`ethash_find_largest_prime`).
fn is_prime(n: u32) -> bool {
    if n < 2 {
        return false;
    }
    if n == 2 || n == 3 {
        return true;
    }
    if n.is_multiple_of(2) || n.is_multiple_of(3) {
        return false;
    }
    let mut d = 5u64;
    let n64 = u64::from(n);
    while d * d <= n64 {
        if n64 % d == 0 || n64 % (d + 2) == 0 {
            return false;
        }
        d += 6;
    }
    true
}

/// Returns the largest prime `<= upper_bound`, or `0` if `upper_bound < 2`
/// (matching Firo Core's `ethash_find_largest_prime` in `primes.c`).
pub fn find_largest_prime(mut upper_bound: u32) -> u32 {
    if upper_bound < 2 {
        return 0;
    }
    if upper_bound == 2 {
        return 2;
    }
    if upper_bound.is_multiple_of(2) {
        upper_bound -= 1;
    }
    while !is_prime(upper_bound) {
        upper_bound -= 2;
    }
    upper_bound
}

/// Computes the number of 64-byte items in the light cache for `epoch`.
pub fn light_cache_num_items(epoch: u32) -> usize {
    let init = (LIGHT_CACHE_INIT_SIZE / LIGHT_CACHE_ITEM_SIZE) as u64;
    let growth = (LIGHT_CACHE_GROWTH / LIGHT_CACHE_ITEM_SIZE) as u64;
    let upper = init
        .saturating_add(u64::from(epoch).saturating_mul(growth))
        .min(u64::from(u32::MAX)) as u32;
    find_largest_prime(upper) as usize
}

/// Computes the number of 128-byte items in the full dataset for `epoch`.
pub fn full_dataset_num_items(epoch: u32) -> usize {
    let init = (FULL_DATASET_INIT_SIZE / FULL_DATASET_ITEM_SIZE) as u64;
    let growth = (FULL_DATASET_GROWTH / FULL_DATASET_ITEM_SIZE) as u64;
    let upper = init
        .saturating_add(u64::from(epoch).saturating_mul(growth))
        .min(u64::from(u32::MAX)) as u32;
    find_largest_prime(upper) as usize
}

/// Computes the 32-byte Ethash epoch seed (`keccak256^epoch([0; 32])`).
///
/// Runs `epoch` sequential Keccak-256 iterations (`O(epoch)` time). Callers
/// handling untrusted block heights should clamp via [`clamped_epoch_number`]
/// or cap against [`MAX_SUPPORTED_EPOCH`] first.
pub fn calculate_epoch_seed(epoch: u32) -> [u8; 32] {
    let mut seed = [0u8; 32];
    for _ in 0..epoch {
        seed = Keccak256::digest(seed).into();
    }
    seed
}

#[inline]
fn words_from_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (dst, chunk) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*chunk);
    }
    words
}

/// 64-byte aligned Ethash light-cache item (`16 x u32`) so every random parent lookup
/// hits a single hardware cache line instead of splitting across two lines under `mmap`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
struct CacheItem([u32; 16]);

/// Precomputed Lemire fastmod reciprocal `ceil(2^64 / d)` for `d >= 2`.
#[inline]
const fn fastmod_compute_m(d: u32) -> u64 {
    (u64::MAX / (d as u64)).wrapping_add(1)
}

/// Computes `n % d` for any `n: u32` and `d >= 2` using Lemire's fastmod algorithm.
#[inline]
pub(crate) const fn fastmod_u32(n: u32, m: u64, d: u32) -> u32 {
    let lowbits = m.wrapping_mul(n as u64);
    (((lowbits as u128) * (d as u128)) >> 64) as u32
}

/// Light-verification epoch context holding the Ethash light cache (~16+ MiB)
/// and the precomputed 16 KiB ProgPoW L1 cache.
#[derive(Clone)]
pub struct EpochContext {
    /// Epoch number this context was generated for.
    pub(crate) epoch: u32,
    /// Number of 128-byte items in the full DAG dataset.
    pub(crate) full_dataset_num_items: usize,
    /// Number of 256-byte (`hash2048`) items in the ProgPoW DAG (`full_dataset_num_items / 2`).
    pub(crate) dataset_2048_num_items: u32,
    /// Precomputed Lemire fastmod reciprocal for `dataset_2048_num_items`.
    pub(crate) dataset_2048_fastmod_m: u64,
    /// 64-byte aligned light cache stored as `[u32; 16]` little-endian words per 64-byte item.
    light_cache: Vec<CacheItem>,
    /// Cached `light_cache.len() as u32` for fastmod indexing.
    num_cache_u32: u32,
    /// Precomputed Lemire fastmod reciprocal for `num_cache_u32`.
    fastmod_m: u64,
    /// Cached runtime-resolved 4-way `Keccak-f[1600]` backend function pointer.
    f1600_x4: fn(&mut [[u64; 25]; 4]),
    /// Precomputed 16 KiB L1 cache (`4096` `u32` words = first 64 `hash2048` dataset items).
    pub(crate) l1_cache: Box<[u32; L1_CACHE_NUM_ITEMS]>,
}

impl EpochContext {
    /// Generates the light verification context (light cache + L1 cache) for `epoch`.
    ///
    /// Both allocation size (`16 MiB + 128 KiB * epoch`) and CPU cost scale linearly
    /// with `epoch`. For untrusted epoch numbers prefer [`Self::try_new`] or
    /// [`Self::for_height`].
    pub fn new(epoch: u32) -> Self {
        let num_cache = light_cache_num_items(epoch);
        let num_dataset = full_dataset_num_items(epoch);
        let seed = calculate_epoch_seed(epoch);
        let num_cache_u32 = num_cache as u32;
        let fastmod_m = fastmod_compute_m(num_cache_u32);

        let mut light_cache = Vec::with_capacity(num_cache);
        let init_bytes: [u8; 64] = Keccak512::digest(seed).into();
        let mut item = words_from_64(&init_bytes);
        light_cache.push(CacheItem(item));
        with_keccakf1600(|f1600| {
            for _ in 1..num_cache {
                item = keccak512_words16_with(&item, f1600);
                light_cache.push(CacheItem(item));
            }

            for _ in 0..LIGHT_CACHE_ROUNDS {
                for i in 0..num_cache {
                    let v = fastmod_u32(light_cache[i].0[0], fastmod_m, num_cache_u32) as usize;
                    let w = if i == 0 { num_cache - 1 } else { i - 1 };
                    let mut x_words = [0u32; 16];
                    for ((dst, &lv), &lw) in x_words
                        .iter_mut()
                        .zip(light_cache[v].0.iter())
                        .zip(light_cache[w].0.iter())
                    {
                        *dst = lv ^ lw;
                    }
                    light_cache[i] = CacheItem(keccak512_words16_with(&x_words, f1600));
                }
            }
        });

        let dataset_2048_num_items = (num_dataset / 2) as u32;
        let dataset_2048_fastmod_m = fastmod_compute_m(dataset_2048_num_items);
        let l1_cache: Box<[u32; L1_CACHE_NUM_ITEMS]> = alloc::vec![0u32; L1_CACHE_NUM_ITEMS]
            .into_boxed_slice()
            .try_into()
            .expect("L1_CACHE_NUM_ITEMS length");

        let mut ctx = Self {
            epoch,
            full_dataset_num_items: num_dataset,
            dataset_2048_num_items,
            dataset_2048_fastmod_m,
            light_cache,
            num_cache_u32,
            fastmod_m,
            f1600_x4: resolve_keccakf1600_x4(),
            l1_cache,
        };

        // Precompute the 16 KiB L1 cache (64 x 256-byte hash2048 items).
        for i in 0..(L1_CACHE_SIZE / 256) {
            let item2048 = ctx.calculate_dataset_item_2048(i as u32);
            let base = i * 64;
            ctx.l1_cache[base..base + 64].copy_from_slice(&item2048);
        }

        ctx
    }

    /// Generates the light verification context for `epoch`, rejecting epochs above
    /// [`MAX_SUPPORTED_EPOCH`] before allocating or hashing.
    pub fn try_new(epoch: u32) -> Result<Self, PowError> {
        if epoch > MAX_SUPPORTED_EPOCH {
            return Err(PowError::EpochOutOfRange(epoch));
        }
        Ok(Self::new(epoch))
    }

    /// Generates the light verification context for `height` on `network` using
    /// Firo's clamped epoch schedule ([`clamped_epoch_number`]).
    pub fn for_height(height: u32, network: Network) -> Self {
        Self::new(clamped_epoch_number(height, network))
    }

    /// Returns the epoch number this context was generated for.
    #[inline]
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns the number of 128-byte items in the full DAG dataset for this epoch.
    #[inline]
    pub const fn full_dataset_num_items(&self) -> usize {
        self.full_dataset_num_items
    }

    /// Returns the precomputed 16 KiB ProgPoW L1 cache (`4096` `u32` words).
    #[inline]
    pub fn l1_cache(&self) -> &[u32; L1_CACHE_NUM_ITEMS] {
        &self.l1_cache
    }

    /// Approximate heap bytes occupied by this epoch context's light cache and L1 cache.
    #[inline]
    pub fn memory_bytes(&self) -> usize {
        self.light_cache
            .len()
            .saturating_mul(core::mem::size_of::<CacheItem>())
            .saturating_add(L1_CACHE_SIZE)
    }

    /// Computes a 256-byte (`64 x u32`, `hash2048`) dataset item used by ProgPoW rounds
    /// by interleaving all 4 independent 64-byte light-cache pointer-chasing lanes in lockstep
    /// with 4-way parallel Keccak-512 init and finalization.
    pub fn calculate_dataset_item_2048(&self, index: u32) -> [u32; 64] {
        let cache = self.light_cache.as_slice();
        let d = self.num_cache_u32;
        let m = self.fastmod_m;
        let base = u64::from(index) * 4;
        let seed0 = base as u32;
        let seed1 = (base + 1) as u32;
        let seed2 = (base + 2) as u32;
        let seed3 = (base + 3) as u32;

        let (i0, i1, i2, i3) = if u32::try_from(base + 3).is_ok() {
            let idx0 = fastmod_u32(seed0, m, d) as usize;
            let n = cache.len();
            let idx1 = if idx0 + 1 < n { idx0 + 1 } else { 0 };
            let idx2 = if idx1 + 1 < n { idx1 + 1 } else { 0 };
            let idx3 = if idx2 + 1 < n { idx2 + 1 } else { 0 };
            (idx0, idx1, idx2, idx3)
        } else {
            let num_cache_u64 = u64::from(d);
            (
                (base % num_cache_u64) as usize,
                ((base + 1) % num_cache_u64) as usize,
                ((base + 2) % num_cache_u64) as usize,
                ((base + 3) % num_cache_u64) as usize,
            )
        };

        let mut mixes = [cache[i0].0, cache[i1].0, cache[i2].0, cache[i3].0];

        mixes[0][0] ^= seed0;
        mixes[1][0] ^= seed1;
        mixes[2][0] ^= seed2;
        mixes[3][0] ^= seed3;
        keccak512_words16_x4_with(&mut mixes, self.f1600_x4);

        let [mut mix0, mut mix1, mut mix2, mut mix3] = mixes;
        for round in 0..FULL_DATASET_ITEM_PARENTS {
            let word_idx = (round as usize) & 15;
            let p0 = fastmod_u32(fnv1(seed0 ^ round, mix0[word_idx]), m, d) as usize;
            let p1 = fastmod_u32(fnv1(seed1 ^ round, mix1[word_idx]), m, d) as usize;
            let p2 = fastmod_u32(fnv1(seed2 ^ round, mix2[word_idx]), m, d) as usize;
            let p3 = fastmod_u32(fnv1(seed3 ^ round, mix3[word_idx]), m, d) as usize;
            let parent0 = &cache[p0].0;
            let parent1 = &cache[p1].0;
            let parent2 = &cache[p2].0;
            let parent3 = &cache[p3].0;
            for w in 0..16 {
                mix0[w] = fnv1(mix0[w], parent0[w]);
                mix1[w] = fnv1(mix1[w], parent1[w]);
                mix2[w] = fnv1(mix2[w], parent2[w]);
                mix3[w] = fnv1(mix3[w], parent3[w]);
            }
        }

        let mut mixes = [mix0, mix1, mix2, mix3];
        keccak512_words16_x4_with(&mut mixes, self.f1600_x4);

        let mut out = [0u32; 64];
        out[0..16].copy_from_slice(&mixes[0]);
        out[16..32].copy_from_slice(&mixes[1]);
        out[32..48].copy_from_slice(&mixes[2]);
        out[48..64].copy_from_slice(&mixes[3]);
        out
    }
}

/// 2-slot LRU cache of [`EpochContext`]s that avoids thrashing across epoch
/// boundaries and reorgs while evicting the older slot before allocating a new
/// epoch so peak memory never holds three light caches simultaneously.
#[derive(Default, Clone)]
pub struct EpochCache {
    slots: [Option<Arc<EpochContext>>; 2],
}

impl EpochCache {
    /// Creates an empty 2-slot [`EpochCache`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [None, None],
        }
    }

    /// Returns `true` if `epoch` is already present in either LRU slot.
    #[inline]
    pub fn contains(&self, epoch: u32) -> bool {
        self.slots
            .iter()
            .any(|s| s.as_ref().is_some_and(|c| c.epoch() == epoch))
    }

    /// Returns a cached [`EpochContext`] for `epoch` without building on a miss.
    pub fn get_cached(&mut self, epoch: u32) -> Option<Arc<EpochContext>> {
        if let Some(ctx) = &self.slots[0]
            && ctx.epoch() == epoch
        {
            return Some(Arc::clone(ctx));
        }
        if let Some(ctx) = &self.slots[1]
            && ctx.epoch() == epoch
        {
            self.slots.swap(0, 1);
            return self.slots[0].as_ref().map(Arc::clone);
        }
        None
    }

    /// Inserts a prebuilt [`EpochContext`] into slot 0, evicting the oldest slot first.
    pub fn insert(&mut self, ctx: Arc<EpochContext>) {
        let epoch = ctx.epoch();
        if let Some(cur) = &self.slots[0]
            && cur.epoch() == epoch
        {
            return;
        }
        if let Some(old) = &self.slots[1]
            && old.epoch() == epoch
        {
            self.slots.swap(0, 1);
            return;
        }
        self.slots[1] = None;
        self.slots[1] = self.slots[0].take();
        self.slots[0] = Some(ctx);
    }

    /// Drops the secondary LRU slot (retaining only the most recent active epoch) to
    /// reduce steady-state resident memory.
    #[inline]
    pub fn shrink_to_one(&mut self) {
        self.slots[1] = None;
    }

    /// Total approximate heap footprint in bytes of all cached [`EpochContext`] slots.
    #[inline]
    pub fn memory_bytes(&self) -> usize {
        self.slots.iter().flatten().map(|c| c.memory_bytes()).sum()
    }

    /// Returns the [`EpochContext`] for `epoch`, validating against
    /// [`MAX_SUPPORTED_EPOCH`] and building/caching on a miss.
    pub fn try_get_or_build(&mut self, epoch: u32) -> Result<Arc<EpochContext>, PowError> {
        if let Some(ctx) = self.get_cached(epoch) {
            return Ok(ctx);
        }
        if epoch > MAX_SUPPORTED_EPOCH {
            return Err(PowError::EpochOutOfRange(epoch));
        }
        // Evict the oldest slot BEFORE allocating so peak memory never holds three epochs.
        self.slots[1] = None;
        let built = Arc::new(EpochContext::new(epoch));
        self.slots[1] = self.slots[0].take();
        self.slots[0] = Some(Arc::clone(&built));
        Ok(built)
    }

    /// Returns the [`EpochContext`] for `epoch`, building and caching it on a miss.
    pub fn get_or_build(&mut self, epoch: u32) -> Arc<EpochContext> {
        if let Some(ctx) = self.get_cached(epoch) {
            return ctx;
        }
        self.slots[1] = None;
        let built = Arc::new(EpochContext::new(epoch));
        self.slots[1] = self.slots[0].take();
        self.slots[0] = Some(Arc::clone(&built));
        built
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_item_counts_do_not_wrap_to_two_on_large_epochs() {
        let epoch0_full = full_dataset_num_items(0);
        let epoch0_light = light_cache_num_items(0);
        assert!(full_dataset_num_items(65_344) >= epoch0_full);
        assert!(full_dataset_num_items(u32::MAX) >= epoch0_full);
        assert!(light_cache_num_items(2_097_024) >= epoch0_light);
        assert!(light_cache_num_items(u32::MAX) >= epoch0_light);
    }

    #[test]
    fn fastmod_u32_matches_exact_remainder() {
        for d in [
            2u32,
            3,
            light_cache_num_items(0) as u32,
            light_cache_num_items(100) as u32,
            u32::MAX,
        ] {
            let m = fastmod_compute_m(d);
            for n in [
                0u32,
                1,
                d.saturating_sub(1),
                d,
                d.saturating_add(1),
                0x7fff_ffff,
                0x8000_0000,
                u32::MAX - 1,
                u32::MAX,
            ] {
                assert_eq!(fastmod_u32(n, m, d), n % d, "mismatch for {n} % {d}");
            }
        }
    }

    #[test]
    fn epoch_cache_lru_insert_promote_and_shrink() {
        let mut cache = EpochCache::new();
        assert_eq!(cache.memory_bytes(), 0);
        assert!(!cache.contains(0));

        // Build epoch 0 once and verify cache hit, memory_bytes, and shrink_to_one.
        let ctx0 = cache.try_get_or_build(0).unwrap();
        assert!(cache.contains(0));
        assert!(ctx0.memory_bytes() > 16 * 1024 * 1024);
        assert_eq!(cache.memory_bytes(), ctx0.memory_bytes());
        assert!(Arc::ptr_eq(&ctx0, &cache.get_cached(0).unwrap()));

        // Re-inserting epoch 0 is a no-op; out-of-range epoch is rejected without evicting.
        cache.insert(Arc::clone(&ctx0));
        assert!(cache.try_get_or_build(MAX_SUPPORTED_EPOCH + 1).is_err());
        assert!(cache.contains(0));

        cache.shrink_to_one();
        assert!(cache.contains(0));
        assert_eq!(cache.memory_bytes(), ctx0.memory_bytes());
    }
}
