//! Pure-Rust FiroPoW (ProgPoW 0.9.4) proof-of-work hashing and block header verification.
//!
//! Matches `src/crypto/progpow.cpp` and `src/crypto/progpow/` in `firoorg/firo`.
//!
//! # Examples
//!
//! ```
//! use firo_pow::{clamped_epoch_number, compact_bits_to_boundary};
//! use firo_primitives::Network;
//!
//! assert_eq!(clamped_epoch_number(0, Network::Mainnet), 0);
//! assert!(compact_bits_to_boundary(0x1c00_9e77).is_some());
//! assert!(compact_bits_to_boundary(0x1d80_0001).is_none()); // negative compact target
//! ```

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod ethash;
pub mod firopow;
pub mod keccakf1600;
pub mod keccakf800;

pub use ethash::{
    EPOCH_LENGTH, EpochCache, EpochContext, FULL_DATASET_GROWTH, FULL_DATASET_INIT_SIZE,
    FULL_DATASET_ITEM_PARENTS, L1_CACHE_SIZE, LIGHT_CACHE_GROWTH, LIGHT_CACHE_INIT_SIZE,
    MAX_SUPPORTED_EPOCH, calculate_epoch_seed, clamped_epoch_number, epoch_number,
    full_dataset_num_items, light_cache_num_items,
};
pub use firopow::{
    FiroPowResult, NUM_CACHE_ACCESSES, NUM_LANES, NUM_MATH_OPERATIONS, NUM_REGS, NUM_ROUNDS,
    PERIOD_LENGTH, PowError, compact_bits_to_boundary, firopow_hash, firopow_hash_light,
    hash_final, hash_seed, reverse_32, verify, verify_header,
};
