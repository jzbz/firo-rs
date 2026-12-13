//! Ethash light-cache and dataset item generation tuned for FiroPoW (ProgPoW 0.9.4).
//!
//! Parameters match `src/crypto/progpow/lib/ethash/ethash.cpp` in `firoorg/firo`:
//! - `EPOCH_LENGTH = 1300` blocks
//! - `LIGHT_CACHE_INIT_SIZE = 16 MiB`, growth `128 KiB / epoch`, `3` RandMemoHash rounds
//! - `FULL_DATASET_INIT_SIZE = 1.5 GiB`, growth `8 MiB / epoch`, `512` item parents
//! - `L1_CACHE_SIZE = 16 KiB` (`4096` `u32` words)

use alloc::vec;
use alloc::vec::Vec;

use firo_primitives::Network;
use sha3::{Digest, Keccak256, Keccak512};

/// Number of blocks per FiroPoW epoch (`ETHASH_EPOCH_LENGTH = 1300`).
pub const EPOCH_LENGTH: u32 = 1300;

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

/// Returns the largest prime `<= upper_bound`.
pub fn find_largest_prime(mut upper_bound: u32) -> u32 {
    if upper_bound <= 2 {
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
pub fn calculate_epoch_seed(epoch: u32) -> [u8; 32] {
    let mut seed = [0u8; 32];
    for _ in 0..epoch {
        seed = Keccak256::digest(seed).into();
    }
    seed
}

#[inline]
fn keccak512_64(input: &[u8; 64]) -> [u8; 64] {
    Keccak512::digest(input).into()
}

#[inline]
fn words_from_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for i in 0..16 {
        words[i] = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
    }
    words
}

#[inline]
fn bytes_from_16_words(words: &[u32; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
    }
    out
}

/// Light-verification epoch context holding the Ethash light cache (~16+ MiB)
/// and the precomputed 16 KiB ProgPoW L1 cache.
#[derive(Clone)]
pub struct EpochContext {
    /// Epoch number this context was generated for.
    pub epoch: u32,
    /// Number of 128-byte items in the full DAG dataset.
    pub full_dataset_num_items: usize,
    /// Light cache stored as `[u32; 16]` little-endian words per 64-byte item.
    light_cache: Vec<[u32; 16]>,
    /// Precomputed 16 KiB L1 cache (`4096` `u32` words = first 64 `hash2048` dataset items).
    pub l1_cache: [u32; L1_CACHE_NUM_ITEMS],
}

impl EpochContext {
    /// Generates the light verification context (light cache + L1 cache) for `epoch`.
    pub fn new(epoch: u32) -> Self {
        let num_cache = light_cache_num_items(epoch);
        let num_dataset = full_dataset_num_items(epoch);
        let seed = calculate_epoch_seed(epoch);

        let mut cache_bytes = vec![[0u8; 64]; num_cache];
        let mut item: [u8; 64] = Keccak512::digest(seed).into();
        cache_bytes[0] = item;
        for slot in cache_bytes.iter_mut().skip(1) {
            item = keccak512_64(&item);
            *slot = item;
        }

        for _ in 0..LIGHT_CACHE_ROUNDS {
            for i in 0..num_cache {
                let t = u32::from_le_bytes([
                    cache_bytes[i][0],
                    cache_bytes[i][1],
                    cache_bytes[i][2],
                    cache_bytes[i][3],
                ]);
                let v = (t as usize) % num_cache;
                let w = (num_cache + i - 1) % num_cache;
                let mut x = [0u8; 64];
                for b in 0..64 {
                    x[b] = cache_bytes[v][b] ^ cache_bytes[w][b];
                }
                cache_bytes[i] = keccak512_64(&x);
            }
        }

        let light_cache: Vec<[u32; 16]> = cache_bytes.iter().map(words_from_64).collect();
        drop(cache_bytes);

        let mut ctx = Self {
            epoch,
            full_dataset_num_items: num_dataset,
            light_cache,
            l1_cache: [0u32; L1_CACHE_NUM_ITEMS],
        };

        // Precompute the 16 KiB L1 cache (64 x 256-byte hash2048 items).
        for i in 0..(L1_CACHE_SIZE / 256) {
            let item2048 = ctx.calculate_dataset_item_2048(i as u32);
            let base = i * 64;
            ctx.l1_cache[base..base + 64].copy_from_slice(&item2048);
        }

        ctx
    }

    /// Computes a single 64-byte (`16 x u32`) dataset item from the light cache.
    fn calculate_dataset_item_512(&self, index: u64) -> [u32; 16] {
        let num_cache = self.light_cache.len() as u64;
        let seed = index as u32;

        let mut mix = self.light_cache[(index % num_cache) as usize];
        mix[0] ^= seed;
        let mix_bytes = keccak512_64(&bytes_from_16_words(&mix));
        mix = words_from_64(&mix_bytes);

        for round in 0..FULL_DATASET_ITEM_PARENTS {
            let t = fnv1(seed ^ round, mix[(round as usize) % 16]);
            let parent = &self.light_cache[(u64::from(t) % num_cache) as usize];
            for w in 0..16 {
                mix[w] = fnv1(mix[w], parent[w]);
            }
        }

        let final_bytes = keccak512_64(&bytes_from_16_words(&mix));
        words_from_64(&final_bytes)
    }

    /// Computes a 256-byte (`64 x u32`, `hash2048`) dataset item used by ProgPoW rounds.
    pub fn calculate_dataset_item_2048(&self, index: u32) -> [u32; 64] {
        let base = u64::from(index) * 4;
        let i0 = self.calculate_dataset_item_512(base);
        let i1 = self.calculate_dataset_item_512(base + 1);
        let i2 = self.calculate_dataset_item_512(base + 2);
        let i3 = self.calculate_dataset_item_512(base + 3);
        let mut out = [0u32; 64];
        out[0..16].copy_from_slice(&i0);
        out[16..32].copy_from_slice(&i1);
        out[32..48].copy_from_slice(&i2);
        out[48..64].copy_from_slice(&i3);
        out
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
}
