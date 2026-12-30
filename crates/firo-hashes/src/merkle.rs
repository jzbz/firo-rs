//! Bitcoin/Firo Merkle root computation matching `MerkleComputation` in
//! `src/consensus/merkle.cpp`, including exact CVE-2012-2459 duplicate-tail
//! mutation detection.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::MerkleRoot;
use crate::sha256_x8::{has_hw_sha256, sha256d_64};

#[cfg(feature = "alloc")]
use crate::sha256_x8::sha256d_64_x8;

#[inline]
fn hash_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(left);
    pair[32..].copy_from_slice(right);
    sha256d_64(&pair)
}

/// Computes the Bitcoin/Firo double-SHA256 Merkle root of `leaves` and whether
/// an adjacent duplicate hash was combined at any tree level (`mutated`,
/// CVE-2012-2459).
///
/// Uses constant `O(log N)` stack space (`[[u8; 32]; 32]`) with direct
/// `sha2::block_api::compress256` when hardware SHA-256 instructions are
/// available (or for `< 16` leaves), falling back to an 8-lane transposed SIMD
/// level-by-level pass on software-SHA CPUs when `alloc` is enabled.
pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> (MerkleRoot, bool) {
    if leaves.is_empty() {
        return (MerkleRoot::ZERO, false);
    }

    #[cfg(feature = "alloc")]
    if leaves.len() >= 16 && !has_hw_sha256() {
        return compute_merkle_root_simd_iter(leaves.iter().copied());
    }

    compute_merkle_root_from_iter(leaves.iter().copied())
}

/// Streaming zero-allocation `O(log N)` Merkle root computation over an
/// iterator of 32-byte leaves, returning `(root, mutated)`.
pub fn compute_merkle_root_from_iter<I>(leaves: I) -> (MerkleRoot, bool)
where
    I: IntoIterator<Item = [u8; 32]>,
{
    let mut mutated = false;
    let mut count: u32 = 0;
    let mut inner = [[0u8; 32]; 32];

    for leaf in leaves {
        let mut h = leaf;
        count += 1;
        let mut level = 0usize;
        while (count & (1u32 << level)) == 0 {
            mutated |= inner[level] == h;
            h = hash_pair(&inner[level], &h);
            level += 1;
        }
        inner[level] = h;
    }

    if count == 0 {
        return (MerkleRoot::ZERO, false);
    }

    let mut level = 0usize;
    while (count & (1u32 << level)) == 0 {
        level += 1;
    }
    let mut h = inner[level];
    while count != (1u32 << level) {
        h = hash_pair(&h, &h);
        count += 1u32 << level;
        level += 1;
        while (count & (1u32 << level)) == 0 {
            h = hash_pair(&inner[level], &h);
            level += 1;
        }
    }

    (MerkleRoot::from_bytes(h), mutated)
}

/// Computes the Merkle root over an `ExactSizeIterator` of 32-byte leaves,
/// streaming in constant `O(log N)` stack space on hardware-SHA CPUs (or `< 16`
/// leaves) and dispatching to 8-lane software SIMD otherwise.
pub fn compute_merkle_root_exact<I>(leaves: I) -> (MerkleRoot, bool)
where
    I: ExactSizeIterator<Item = [u8; 32]>,
{
    let len = leaves.len();
    if len == 0 {
        return (MerkleRoot::ZERO, false);
    }

    #[cfg(feature = "alloc")]
    if len >= 16 && !has_hw_sha256() {
        return compute_merkle_root_simd_iter(leaves);
    }

    compute_merkle_root_from_iter(leaves)
}

/// Level-by-level 8-lane SIMD Merkle root computation for `>= 16` leaves on
/// CPUs without hardware SHA-256 instructions, streaming 8 leaf pairs directly
/// into `sha256d_64_x8` without first collecting all `N` leaves on the heap,
/// while preserving exact CVE-2012-2459 adjacent-duplicate `mutated` detection.
#[cfg(feature = "alloc")]
fn compute_merkle_root_simd_iter<I>(mut leaves: I) -> (MerkleRoot, bool)
where
    I: ExactSizeIterator<Item = [u8; 32]>,
{
    let len = leaves.len();
    let mut mutated = false;
    let first_pairs = len.div_ceil(2);
    let mut cur: Vec<[u8; 32]> = Vec::with_capacity(first_pairs);

    let full_pairs = len / 2;
    let mut i = 0usize;
    while i + 8 <= full_pairs {
        let mut batch = [[0u8; 64]; 8];
        for slot in &mut batch {
            let l = leaves.next().expect("ExactSizeIterator length invariant");
            let r = leaves.next().expect("ExactSizeIterator length invariant");
            mutated |= l == r;
            slot[..32].copy_from_slice(&l);
            slot[32..].copy_from_slice(&r);
        }
        cur.extend_from_slice(&sha256d_64_x8(&batch));
        i += 8;
    }
    while i < full_pairs {
        let l = leaves.next().expect("ExactSizeIterator length invariant");
        let r = leaves.next().expect("ExactSizeIterator length invariant");
        mutated |= l == r;
        cur.push(hash_pair(&l, &r));
        i += 1;
    }
    if let Some(last) = leaves.next() {
        cur.push(hash_pair(&last, &last));
    }

    while cur.len() > 1 {
        let n = cur.len();
        let pairs = n / 2;
        let mut out_idx = 0usize;
        let mut p = 0usize;
        while p + 8 <= pairs {
            let mut batch = [[0u8; 64]; 8];
            for (lane, slot) in batch.iter_mut().enumerate() {
                let l = &cur[(p + lane) * 2];
                let r = &cur[(p + lane) * 2 + 1];
                mutated |= l == r;
                slot[..32].copy_from_slice(l);
                slot[32..].copy_from_slice(r);
            }
            let hashes = sha256d_64_x8(&batch);
            cur[out_idx..out_idx + 8].copy_from_slice(&hashes);
            out_idx += 8;
            p += 8;
        }
        while p < pairs {
            let l = cur[p * 2];
            let r = cur[p * 2 + 1];
            mutated |= l == r;
            cur[out_idx] = hash_pair(&l, &r);
            out_idx += 1;
            p += 1;
        }
        if (n & 1) != 0 {
            let last = cur[n - 1];
            cur[out_idx] = hash_pair(&last, &last);
            out_idx += 1;
        }
        cur.truncate(out_idx);
    }

    (MerkleRoot::from_bytes(cur[0]), mutated)
}

#[cfg(all(test, feature = "alloc"))]
fn compute_merkle_root_simd(leaves: &[[u8; 32]]) -> (MerkleRoot, bool) {
    compute_merkle_root_simd_iter(leaves.iter().copied())
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;
    use crate::sha256d;

    #[test]
    fn merkle_root_scalar_and_simd_match_including_mutation() {
        assert_eq!(compute_merkle_root(&[]), (MerkleRoot::ZERO, false));

        let a = sha256d(b"tx0").to_bytes();
        let b = sha256d(b"tx1").to_bytes();
        let c = sha256d(b"tx2").to_bytes();

        assert_eq!(
            compute_merkle_root(&[a]),
            (MerkleRoot::from_bytes(a), false)
        );
        let (r3, m3) = compute_merkle_root(&[a, b, c]);
        let (r4, m4) = compute_merkle_root(&[a, b, c, c]);
        assert!(!m3);
        assert!(m4);
        assert_eq!(r3, r4);

        for n in [16usize, 17, 23, 31, 32, 33, 64, 67] {
            let mut leaves: Vec<[u8; 32]> = (0..n)
                .map(|i| sha256d(&(i as u32).to_le_bytes()).to_bytes())
                .collect();
            let scalar = compute_merkle_root_from_iter(leaves.iter().copied());
            assert_eq!(compute_merkle_root(&leaves), scalar);
            #[cfg(feature = "alloc")]
            assert_eq!(compute_merkle_root_simd(&leaves), scalar);

            leaves[n - 1] = leaves[n - 2];
            let scalar_dup = compute_merkle_root_from_iter(leaves.iter().copied());
            assert_eq!(scalar_dup.1, n.is_multiple_of(2));
            #[cfg(feature = "alloc")]
            assert_eq!(compute_merkle_root_simd(&leaves), scalar_dup);
        }
    }
}
