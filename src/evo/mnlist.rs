//! Deterministic Masternode Lists (`CSimplifiedMNList`, `CSimplifiedMNListEntry`,
//! `CSimplifiedMNListDiff`, `CGetSimplifiedMNListDiff`) and `PartialMerkleTree`.
//!
//! Matches `src/evo/simplifiedmns.h` and `src/merkleblock.h` in `firoorg/firo`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::crypto::BLS_PUBLIC_KEY_SIZE;
use crate::hashes::{
    BlockHash, MerkleRoot, PubkeyHash, Txid, Uint256, compute_merkle_root_exact, sha256d_64,
};
use crate::primitives::Transaction;
use crate::primitives::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, Read, Write, decode_bytes, decode_vec,
    encode_bytes, encode_vec, serialize_hash,
};

use crate::evo::error::EvoError;
use crate::evo::llmq::{FinalCommitment, LlmqType};
use crate::evo::service::ServiceAddr;

/// Bitcoin/Firo `CPartialMerkleTree` (used inside `CSimplifiedMNListDiff` and `merkleblock`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartialMerkleTree {
    /// Total number of transactions in the block (`nTransactions`).
    pub total_transactions: u32,
    /// Hashes included in the partial tree (`vHash`).
    pub hashes: Vec<Uint256>,
    /// Bit flags (`vBits`, serialized as `CompactSize(byte_len)` + packed bytes).
    pub flags: Vec<u8>,
}

impl PartialMerkleTree {
    /// Extracts the verified Merkle root and matched leaf hashes (with their leaf indices)
    /// from the tree.
    pub fn extract_matches_with_indices(
        &self,
    ) -> Result<(MerkleRoot, Vec<(u32, Uint256)>), EvoError> {
        // Match Firo Core `CPartialMerkleTree::ExtractMatches` (`src/merkleblock.cpp:168`):
        // `MAX_BLOCK_BASE_SIZE = 2_000_000`, `60` bytes minimum serialized tx size.
        const MAX_MERKLE_TXS: u32 = 2_000_000 / 60;
        if self.total_transactions == 0
            || self.total_transactions > MAX_MERKLE_TXS
            || self.hashes.is_empty()
            || self.flags.is_empty()
            || self.hashes.len() > self.total_transactions as usize
        {
            return Err(EvoError::InvalidMnList(
                "invalid or out-of-bounds partial merkle tree",
            ));
        }
        let max_height = calc_tree_height(self.total_transactions);
        let mut bits_used = 0usize;
        let mut hashes_used = 0usize;
        let mut matches = Vec::new();
        let root = self.traverse_and_extract(
            max_height,
            0,
            &mut bits_used,
            &mut hashes_used,
            &mut matches,
        )?;
        if hashes_used != self.hashes.len() || bits_used.div_ceil(8) != self.flags.len() {
            return Err(EvoError::InvalidMnList(
                "unconsumed hashes or flags in partial merkle tree",
            ));
        }
        Ok((MerkleRoot::from_bytes(root.to_bytes()), matches))
    }

    /// Extracts the verified Merkle root and matched transaction hashes from the tree.
    pub fn extract_matches(&self) -> Result<(MerkleRoot, Vec<Uint256>), EvoError> {
        let (root, indexed) = self.extract_matches_with_indices()?;
        Ok((root, indexed.into_iter().map(|(_, h)| h).collect()))
    }

    fn bit_at(&self, pos: usize) -> Result<bool, EvoError> {
        let byte_idx = pos / 8;
        if byte_idx >= self.flags.len() {
            return Err(EvoError::InvalidMnList("partial merkle tree bit overflow"));
        }
        Ok((self.flags[byte_idx] >> (pos % 8)) & 1 != 0)
    }

    fn traverse_and_extract(
        &self,
        height: u32,
        pos: u32,
        bits_used: &mut usize,
        hashes_used: &mut usize,
        matches: &mut Vec<(u32, Uint256)>,
    ) -> Result<Uint256, EvoError> {
        let parent_of_match = self.bit_at(*bits_used)?;
        *bits_used += 1;

        if height == 0 || !parent_of_match {
            if *hashes_used >= self.hashes.len() {
                return Err(EvoError::InvalidMnList(
                    "partial merkle tree hash underflow",
                ));
            }
            let h = self.hashes[*hashes_used];
            *hashes_used += 1;
            if height == 0 && parent_of_match {
                matches.push((pos, h));
            }
            return Ok(h);
        }

        let left =
            self.traverse_and_extract(height - 1, pos * 2, bits_used, hashes_used, matches)?;
        let width = calc_tree_width(self.total_transactions, height - 1);
        let right = if pos * 2 + 1 < width {
            let r = self.traverse_and_extract(
                height - 1,
                pos * 2 + 1,
                bits_used,
                hashes_used,
                matches,
            )?;
            if r == left {
                return Err(EvoError::InvalidMnList(
                    "duplicate sibling in partial merkle tree",
                ));
            }
            r
        } else {
            left
        };

        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(left.as_bytes());
        pair[32..].copy_from_slice(right.as_bytes());
        Ok(Uint256::from_bytes(sha256d_64(&pair)))
    }
}

#[inline]
fn calc_tree_width(ntx: u32, height: u32) -> u32 {
    ((u64::from(ntx) + (1u64 << height) - 1) >> height) as u32
}

fn calc_tree_height(ntx: u32) -> u32 {
    let mut h = 0u32;
    while calc_tree_width(ntx, h) > 1 {
        h += 1;
    }
    h
}

impl Encodable for PartialMerkleTree {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.total_transactions.consensus_encode(writer)?;
        n += encode_vec(&self.hashes, writer)?;
        n += encode_bytes(&self.flags, writer)?;
        Ok(n)
    }
}

impl Decodable for PartialMerkleTree {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            total_transactions: u32::consensus_decode(reader)?,
            hashes: decode_vec(reader)?,
            flags: decode_bytes(reader)?,
        })
    }
}

/// Simplified Deterministic Masternode List entry (`CSimplifiedMNListEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimplifiedMnListEntry {
    /// `Txid` of the masternode's `ProRegTx`.
    pub pro_reg_tx_hash: Txid,
    /// Block hash where the masternode was confirmed (`confirmedHash`).
    pub confirmed_hash: BlockHash,
    /// Masternode P2P endpoint (`CService`).
    pub service: ServiceAddr,
    /// 48-byte BLS12-381 operator public key.
    pub pub_key_operator: [u8; BLS_PUBLIC_KEY_SIZE],
    /// Voting key hash (`CKeyID`).
    pub key_id_voting: PubkeyHash,
    /// `true` if the masternode is currently active/unbanned.
    pub is_valid: bool,
}

impl SimplifiedMnListEntry {
    /// Computes the consensus leaf hash (`CSimplifiedMNListEntry::CalcHash`).
    pub fn calc_hash(&self) -> Uint256 {
        Uint256::from(serialize_hash(self))
    }
}

impl Encodable for SimplifiedMnListEntry {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.pro_reg_tx_hash.consensus_encode(writer)?;
        n += self.confirmed_hash.consensus_encode(writer)?;
        n += self.service.consensus_encode(writer)?;
        n += self.pub_key_operator.consensus_encode(writer)?;
        n += self.key_id_voting.consensus_encode(writer)?;
        n += self.is_valid.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for SimplifiedMnListEntry {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            pro_reg_tx_hash: Txid::consensus_decode(reader)?,
            confirmed_hash: BlockHash::consensus_decode(reader)?,
            service: ServiceAddr::consensus_decode(reader)?,
            pub_key_operator: <[u8; BLS_PUBLIC_KEY_SIZE]>::consensus_decode(reader)?,
            key_id_voting: PubkeyHash::consensus_decode(reader)?,
            is_valid: bool::consensus_decode(reader)?,
        })
    }
}

/// P2P `getmnlistd` request payload (`CGetSimplifiedMNListDiff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetMnListDiff {
    /// Base block hash (all zeros for full list from genesis).
    pub base_block_hash: BlockHash,
    /// Target block hash.
    pub block_hash: BlockHash,
}

impl Encodable for GetMnListDiff {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.base_block_hash.consensus_encode(writer)?;
        n += self.block_hash.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for GetMnListDiff {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            base_block_hash: BlockHash::consensus_decode(reader)?,
            block_hash: BlockHash::consensus_decode(reader)?,
        })
    }
}

/// P2P `mnlistdiff` response payload (`CSimplifiedMNListDiff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MnListDiff {
    /// Base block hash this diff applies on top of.
    pub base_block_hash: BlockHash,
    /// Target block hash after applying this diff.
    pub block_hash: BlockHash,
    /// Partial merkle tree proving `cb_tx` belongs to `block_hash`.
    pub cb_tx_merkle_tree: PartialMerkleTree,
    /// Coinbase transaction carrying the `CbTx` payload (`merkleRootMNList` / `merkleRootQuorums`).
    pub cb_tx: Transaction,
    /// Masternode `pro_reg_tx_hash`es removed since `base_block_hash`.
    pub deleted_mns: Vec<Txid>,
    /// Masternode entries added or updated since `base_block_hash`.
    pub mn_list: Vec<SimplifiedMnListEntry>,
    /// Deleted LLMQ quorums `(llmq_type, quorum_hash)`.
    pub deleted_quorums: Vec<(LlmqType, BlockHash)>,
    /// Newly activated LLMQ quorum commitments.
    pub new_quorums: Vec<FinalCommitment>,
}

impl Encodable for MnListDiff {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.base_block_hash.consensus_encode(writer)?;
        n += self.block_hash.consensus_encode(writer)?;
        n += self.cb_tx_merkle_tree.consensus_encode(writer)?;
        n += self.cb_tx.consensus_encode(writer)?;
        n += encode_vec(&self.deleted_mns, writer)?;
        n += encode_vec(&self.mn_list, writer)?;
        n += CompactSize(self.deleted_quorums.len() as u64).consensus_encode(writer)?;
        for &(qt, qh) in &self.deleted_quorums {
            n += qt.to_u8().consensus_encode(writer)?;
            n += qh.consensus_encode(writer)?;
        }
        n += encode_vec(&self.new_quorums, writer)?;
        Ok(n)
    }
}

impl Decodable for MnListDiff {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        const MAX_NEW_QUORUMS_PER_DIFF: u64 = 2_048;

        let base_block_hash = BlockHash::consensus_decode(reader)?;
        let block_hash = BlockHash::consensus_decode(reader)?;
        let cb_tx_merkle_tree = PartialMerkleTree::consensus_decode(reader)?;
        let cb_tx = Transaction::consensus_decode(reader)?;
        let deleted_mns = decode_vec(reader)?;
        let mn_list = decode_vec(reader)?;

        let raw_del_q_count = CompactSize::consensus_decode(reader)?.0;
        if raw_del_q_count > (crate::primitives::encoding::MAX_VEC_SIZE / 33) as u64 {
            return Err(EncodeError::OversizedVector {
                len: raw_del_q_count,
            });
        }
        let del_q_count = raw_del_q_count as usize;
        let mut deleted_quorums = Vec::with_capacity(del_q_count.min(256));
        for _ in 0..del_q_count {
            let qt = LlmqType::from_u8(u8::consensus_decode(reader)?);
            let qh = BlockHash::consensus_decode(reader)?;
            deleted_quorums.push((qt, qh));
        }
        let raw_new_q_count = CompactSize::consensus_decode(reader)?.0;
        if raw_new_q_count > MAX_NEW_QUORUMS_PER_DIFF {
            return Err(EncodeError::OversizedVector {
                len: raw_new_q_count,
            });
        }
        let new_q_count = raw_new_q_count as usize;
        let mut new_quorums = Vec::with_capacity(new_q_count.min(64));
        for _ in 0..new_q_count {
            new_quorums.push(FinalCommitment::consensus_decode(reader)?);
        }

        Ok(Self {
            base_block_hash,
            block_hash,
            cb_tx_merkle_tree,
            cb_tx,
            deleted_mns,
            mn_list,
            deleted_quorums,
            new_quorums,
        })
    }
}

/// In-memory Simplified Deterministic Masternode List (`CSimplifiedMNList`).
///
/// Entries are kept canonically ordered by `pro_reg_tx_hash` using raw byte-order
/// `memcmp` (`*txid.as_bytes()`), matching `base_blob::Compare` in Firo Core.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimplifiedMnList {
    /// Block hash at which this list is valid.
    pub block_hash: BlockHash,
    /// Map keyed by raw internal bytes of `pro_reg_tx_hash` so iteration order matches
    /// Firo Core's `uint256::Compare` (`memcmp(data, other.data, 32)`).
    /// Each value stores `(entry, entry.calc_hash().to_bytes())` so `calc_merkle_root`
    /// never re-hashes unchanged masternodes on every block diff.
    entries: BTreeMap<[u8; 32], (SimplifiedMnListEntry, [u8; 32])>,
}

impl SimplifiedMnList {
    /// Creates an empty masternode list at `block_hash`.
    #[inline]
    pub const fn new(block_hash: BlockHash) -> Self {
        Self {
            block_hash,
            entries: BTreeMap::new(),
        }
    }

    /// Number of masternodes in the list.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the list contains no masternodes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts or replaces an entry, caching its leaf hash for `calc_merkle_root`.
    pub fn upsert(&mut self, entry: SimplifiedMnListEntry) {
        let key = *entry.pro_reg_tx_hash.as_bytes();
        let hash = entry.calc_hash().to_bytes();
        self.entries.insert(key, (entry, hash));
    }

    /// Removes an entry by `pro_reg_tx_hash`.
    pub fn remove(&mut self, pro_reg_tx_hash: &Txid) -> Option<SimplifiedMnListEntry> {
        self.entries
            .remove(pro_reg_tx_hash.as_bytes())
            .map(|(entry, _)| entry)
    }

    /// Looks up a masternode entry by `pro_reg_tx_hash`.
    pub fn get(&self, pro_reg_tx_hash: &Txid) -> Option<&SimplifiedMnListEntry> {
        self.entries
            .get(pro_reg_tx_hash.as_bytes())
            .map(|(entry, _)| entry)
    }

    /// Iterates over all entries in canonical `pro_reg_tx_hash` order.
    pub fn iter(&self) -> impl Iterator<Item = &SimplifiedMnListEntry> {
        self.entries.values().map(|(entry, _)| entry)
    }

    /// Computes the consensus `merkleRootMNList` matching `CSimplifiedMNList::CalcMerkleRoot`
    /// using cached per-entry hashes.
    pub fn calc_merkle_root(&self) -> (MerkleRoot, bool) {
        compute_merkle_root_exact(self.entries.values().map(|(_, h)| *h))
    }

    /// Applies an [`MnListDiff`] in place without cloning the underlying masternode map.
    ///
    /// Follows the same `BlockHash::ZERO` genesis-bootstrap rule as [`Self::apply_diff`].
    pub fn apply_diff_mut(&mut self, diff: &MnListDiff) -> Result<(), EvoError> {
        if !self.block_hash.is_zero() && diff.base_block_hash != self.block_hash {
            return Err(EvoError::InvalidMnList(
                "MNListDiff base_block_hash does not match current list",
            ));
        }
        self.block_hash = diff.block_hash;
        for deleted in &diff.deleted_mns {
            self.remove(deleted);
        }
        for entry in &diff.mn_list {
            self.upsert(entry.clone());
        }
        Ok(())
    }

    /// Applies an [`MnListDiff`] to produce the updated [`SimplifiedMnList`] at `diff.block_hash`.
    ///
    /// When `self.block_hash` is [`BlockHash::ZERO`] (an uninitialized list created via
    /// [`Self::new(BlockHash::ZERO)`](Self::new)), the `diff.base_block_hash` check is skipped
    /// so callers can bootstrap from a genesis-anchored `mnlistdiff` (whose `base_block_hash` is
    /// the non-zero genesis hash) and verify the resulting root against `CbTx::merkle_root_mn_list`.
    /// Once `self.block_hash` is non-zero, `diff.base_block_hash` must match `self.block_hash`.
    pub fn apply_diff(&self, diff: &MnListDiff) -> Result<Self, EvoError> {
        if !self.block_hash.is_zero() && diff.base_block_hash != self.block_hash {
            return Err(EvoError::InvalidMnList(
                "MNListDiff base_block_hash does not match current list",
            ));
        }
        let mut next = self.clone();
        next.apply_diff_mut(diff)?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::net::Ipv4Addr;

    use crate::primitives::{deserialize, serialize};

    use super::*;

    #[test]
    fn mnlist_diff_apply_and_merkle_root() {
        let e1 = SimplifiedMnListEntry {
            pro_reg_tx_hash: Txid::from_bytes([0x01; 32]),
            confirmed_hash: BlockHash::from_bytes([0x10; 32]),
            service: ServiceAddr::from_ipv4(Ipv4Addr::new(10, 0, 0, 1), 8168),
            pub_key_operator: [0xaa; 48],
            key_id_voting: PubkeyHash::from_bytes([0x02; 20]),
            is_valid: true,
        };
        let e2 = SimplifiedMnListEntry {
            pro_reg_tx_hash: Txid::from_bytes([0x02; 32]),
            confirmed_hash: BlockHash::from_bytes([0x20; 32]),
            service: ServiceAddr::from_ipv4(Ipv4Addr::new(10, 0, 0, 2), 8168),
            pub_key_operator: [0xbb; 48],
            key_id_voting: PubkeyHash::from_bytes([0x03; 20]),
            is_valid: true,
        };

        let mut base = SimplifiedMnList::new(BlockHash::from_bytes([0x01; 32]));
        base.upsert(e1.clone());

        let diff = MnListDiff {
            base_block_hash: base.block_hash,
            block_hash: BlockHash::from_bytes([0x02; 32]),
            cb_tx_merkle_tree: PartialMerkleTree {
                total_transactions: 1,
                hashes: vec![Uint256::from_bytes([0x99; 32])],
                flags: vec![0x01],
            },
            cb_tx: Transaction::default(),
            deleted_mns: vec![e1.pro_reg_tx_hash],
            mn_list: vec![e2.clone()],
            deleted_quorums: vec![],
            new_quorums: vec![],
        };

        let raw = serialize(&diff);
        let decoded: MnListDiff = deserialize(&raw).unwrap();
        assert_eq!(decoded, diff);

        let (pmt_root, matches) = decoded.cb_tx_merkle_tree.extract_matches().unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(pmt_root.as_bytes(), matches[0].as_bytes());

        let updated = base.apply_diff(&decoded).unwrap();
        assert_eq!(updated.len(), 1);
        assert!(updated.get(&e1.pro_reg_tx_hash).is_none());
        assert_eq!(updated.get(&e2.pro_reg_tx_hash), Some(&e2));
        let (root, mutated) = updated.calc_merkle_root();
        assert!(!mutated);
        assert_eq!(root.as_bytes(), e2.calc_hash().as_bytes());

        // Ordering must match `base_blob::Compare` (`memcmp` from byte 0 to byte 31).
        let mut id_first = [0u8; 32];
        id_first[0] = 0x01;
        id_first[31] = 0xff;
        let mut id_second = [0u8; 32];
        id_second[0] = 0x02;
        id_second[31] = 0x00;

        let mut list = SimplifiedMnList::new(BlockHash::ZERO);
        let mut m1 = e1;
        m1.pro_reg_tx_hash = Txid::from_bytes(id_first);
        let mut m2 = e2;
        m2.pro_reg_tx_hash = Txid::from_bytes(id_second);
        list.upsert(m2.clone());
        list.upsert(m1.clone());
        let ordered: Vec<Txid> = list.iter().map(|e| e.pro_reg_tx_hash).collect();
        assert_eq!(ordered, vec![m1.pro_reg_tx_hash, m2.pro_reg_tx_hash]);

        // PartialMerkleTree rejects total_transactions > MAX_BLOCK_BASE_SIZE / 60 (33_333)
        // and matches Firo Core CPartialMerkleTree::ExtractMatches by ignoring unused
        // high padding bits in the final flags byte.
        let huge_pmt = PartialMerkleTree {
            total_transactions: 33_334,
            hashes: vec![Uint256::from_bytes([0x11; 32])],
            flags: vec![0x01],
        };
        assert!(huge_pmt.extract_matches().is_err());

        let padded_flags_pmt = PartialMerkleTree {
            total_transactions: 1,
            hashes: vec![Uint256::from_bytes([0x22; 32])],
            flags: vec![0x81], // bit 0 = match, bit 7 = unused byte-serialization padding
        };
        let (_, padded_indexed) = padded_flags_pmt.extract_matches_with_indices().unwrap();
        assert_eq!(padded_indexed, vec![(0, Uint256::from_bytes([0x22; 32]))]);

        let extra_byte_pmt = PartialMerkleTree {
            total_transactions: 1,
            hashes: vec![Uint256::from_bytes([0x22; 32])],
            flags: vec![0x01, 0x00],
        };
        assert!(extra_byte_pmt.extract_matches().is_err());

        let clean_pmt = PartialMerkleTree {
            total_transactions: 1,
            hashes: vec![Uint256::from_bytes([0x22; 32])],
            flags: vec![0x01],
        };
        let (_, indexed) = clean_pmt.extract_matches_with_indices().unwrap();
        assert_eq!(indexed, vec![(0, Uint256::from_bytes([0x22; 32]))]);
    }
}
