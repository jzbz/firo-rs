//! Firo block headers (`CBlockHeader`), blocks (`CBlock`), merkle root
//! computation, and verified genesis block constructors.
//!
//! Matches `src/primitives/block.h`, `src/primitives/block.cpp`, and
//! `src/chainparams.cpp` in `firoorg/firo`.

use alloc::vec;
use alloc::vec::Vec;

use firo_hashes::{BlockHash, MerkleRoot, MixHash, Sha256dEngine, Txid, Uint256};

use crate::amount::Amount;
use crate::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, Read, Write, decode_vec, encode_vec,
};
use crate::network::Network;
use crate::script::ScriptBuf;
use crate::transaction::{OutPoint, Transaction, TxIn, TxOut, TxType};

/// Number of Argon2 blocks per MTP proof (`mtp::MTP_L = 64`).
pub const MTP_L: usize = 64;

/// Number of 64-bit words in one Argon2 block (`ARGON2_QWORDS_IN_BLOCK = 128`).
pub const ARGON2_QWORDS_IN_BLOCK: usize = 128;

/// Optional MTP proof payload attached to MTP-era block headers (`CMTPHashData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtpHashData {
    /// 128-bit BLAKE2b merkle root (`hashRootMTP`). All zeros indicates stripped MTP data.
    pub hash_root_mtp: [u8; 16],
    /// `MTP_L * 2` Argon2 blocks (`128 * 128` `u64` words), empty if stripped.
    pub block_mtp: Vec<[u64; ARGON2_QWORDS_IN_BLOCK]>,
    /// `MTP_L * 3` merkle proof branches, empty if stripped.
    pub proof_mtp: Vec<Vec<[u8; 16]>>,
}

impl MtpHashData {
    /// Returns a stripped MTP payload (`hash_root_mtp == [0; 16]`).
    pub const fn stripped() -> Self {
        Self {
            hash_root_mtp: [0u8; 16],
            block_mtp: Vec::new(),
            proof_mtp: Vec::new(),
        }
    }

    /// Returns `true` if the MTP proof data has been stripped (`hash_root_mtp` is all zeros).
    #[inline]
    pub fn is_stripped(&self) -> bool {
        self.hash_root_mtp == [0u8; 16]
    }
}

impl Encodable for MtpHashData {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.hash_root_mtp.consensus_encode(writer)?;
        if self.is_stripped() {
            return Ok(n);
        }
        if self.block_mtp.len() != MTP_L * 2 || self.proof_mtp.len() != MTP_L * 3 {
            return Err(EncodeError::InvalidData(
                "invalid unstripped MTP hash data dimensions",
            ));
        }
        for block in &self.block_mtp {
            for word in block {
                n += word.consensus_encode(writer)?;
            }
        }
        for branch in &self.proof_mtp {
            if branch.len() > u8::MAX as usize {
                return Err(EncodeError::InvalidData(
                    "MTP proof branch exceeds 255 nodes",
                ));
            }
            n += (branch.len() as u8).consensus_encode(writer)?;
            for node in branch {
                n += node.consensus_encode(writer)?;
            }
        }
        Ok(n)
    }
}

impl Decodable for MtpHashData {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let hash_root_mtp = <[u8; 16]>::consensus_decode(reader)?;
        if hash_root_mtp == [0u8; 16] {
            return Ok(Self::stripped());
        }
        let mut block_mtp = Vec::with_capacity(MTP_L * 2);
        for _ in 0..(MTP_L * 2) {
            let mut blk = [0u64; ARGON2_QWORDS_IN_BLOCK];
            for word in &mut blk {
                *word = u64::consensus_decode(reader)?;
            }
            block_mtp.push(blk);
        }
        let mut proof_mtp = Vec::with_capacity(MTP_L * 3);
        for _ in 0..(MTP_L * 3) {
            let count = usize::from(u8::consensus_decode(reader)?);
            let mut branch = Vec::with_capacity(count);
            for _ in 0..count {
                branch.push(<[u8; 16]>::consensus_decode(reader)?);
            }
            proof_mtp.push(branch);
        }
        Ok(Self {
            hash_root_mtp,
            block_mtp,
            proof_mtp,
        })
    }
}

/// Era-specific PoW fields carried at the tail of a Firo [`BlockHeader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderPow {
    /// Pre-MTP 80-byte Bitcoin/Lyra2Z/Scrypt header (`nNonce`).
    Legacy {
        /// 32-bit mining nonce.
        nonce: u32,
    },
    /// MTP-era header (`nNonce`, `nVersionMTP`, `mtpHashValue`, `reserved[2]`, optional `mtpHashData`).
    Mtp {
        /// 32-bit mining nonce.
        nonce: u32,
        /// MTP algorithm version (`nVersionMTP`).
        version_mtp: i32,
        /// MTP PoW hash value (`mtpHashValue`).
        mtp_hash_value: Uint256,
        /// Two 256-bit reserved commitment fields (`reserved[2]`).
        reserved: [Uint256; 2],
        /// Optional MTP proof data (included on full wire serialization, omitted when hashing).
        mtp_hash_data: Option<MtpHashData>,
    },
    /// FiroPoW (ProgPoW 0.9.4) header (`nHeight`, `nNonce64`, `mix_hash`).
    ProgPow {
        /// Block height committed directly in the header (`nHeight`).
        height: u32,
        /// 64-bit FiroPoW nonce (`nNonce64`).
        nonce64: u64,
        /// 256-bit FiroPoW mix hash (`mix_hash`).
        mix_hash: MixHash,
    },
}

/// Firo block header (`CBlockHeader`) supporting Legacy, MTP, and FiroPoW layouts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    /// Block version (`nVersion`).
    pub version: i32,
    /// Hash of the previous block header (`hashPrevBlock`).
    pub prev_blockhash: BlockHash,
    /// Merkle root of all transactions in the block (`hashMerkleRoot`).
    pub merkle_root: MerkleRoot,
    /// Block timestamp in Unix seconds (`nTime`).
    pub time: u32,
    /// Compact difficulty target (`nBits`).
    pub bits: u32,
    /// Era-specific proof-of-work tail fields.
    pub pow: HeaderPow,
}

impl BlockHeader {
    /// Encodes the header, optionally omitting `MtpHashData` (matching `SER_GETHASH` / header-only encoding).
    pub fn encode_with_mtp_data<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        include_mtp_data: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.prev_blockhash.consensus_encode(writer)?;
        n += self.merkle_root.consensus_encode(writer)?;
        n += self.time.consensus_encode(writer)?;
        n += self.bits.consensus_encode(writer)?;

        match &self.pow {
            HeaderPow::Legacy { nonce } => {
                n += nonce.consensus_encode(writer)?;
            }
            HeaderPow::Mtp {
                nonce,
                version_mtp,
                mtp_hash_value,
                reserved,
                mtp_hash_data,
            } => {
                n += nonce.consensus_encode(writer)?;
                n += version_mtp.consensus_encode(writer)?;
                n += mtp_hash_value.consensus_encode(writer)?;
                n += reserved[0].consensus_encode(writer)?;
                n += reserved[1].consensus_encode(writer)?;
                if include_mtp_data {
                    if let Some(data) = mtp_hash_data {
                        n += data.consensus_encode(writer)?;
                    } else {
                        n += MtpHashData::stripped().consensus_encode(writer)?;
                    }
                }
            }
            HeaderPow::ProgPow {
                height,
                nonce64,
                mix_hash,
            } => {
                n += height.consensus_encode(writer)?;
                n += nonce64.consensus_encode(writer)?;
                n += mix_hash.consensus_encode(writer)?;
            }
        }
        Ok(n)
    }

    /// Decodes a block header using the era switch timestamps of `network`.
    pub fn decode_for_network<R: Read + ?Sized>(
        reader: &mut R,
        network: Network,
        include_mtp_data: bool,
    ) -> Result<Self, EncodeError> {
        let version = i32::consensus_decode(reader)?;
        let prev_blockhash = BlockHash::consensus_decode(reader)?;
        let merkle_root = MerkleRoot::consensus_decode(reader)?;
        let time = u32::consensus_decode(reader)?;
        let bits = u32::consensus_decode(reader)?;

        let pow = if network.is_progpow_time(time) {
            let height = u32::consensus_decode(reader)?;
            let nonce64 = u64::consensus_decode(reader)?;
            let mix_hash = MixHash::consensus_decode(reader)?;
            HeaderPow::ProgPow {
                height,
                nonce64,
                mix_hash,
            }
        } else {
            let nonce = u32::consensus_decode(reader)?;
            if network.is_mtp_time(time) {
                let version_mtp = i32::consensus_decode(reader)?;
                let mtp_hash_value = Uint256::consensus_decode(reader)?;
                let reserved0 = Uint256::consensus_decode(reader)?;
                let reserved1 = Uint256::consensus_decode(reader)?;
                let mtp_hash_data = if include_mtp_data {
                    Some(MtpHashData::consensus_decode(reader)?)
                } else {
                    None
                };
                HeaderPow::Mtp {
                    nonce,
                    version_mtp,
                    mtp_hash_value,
                    reserved: [reserved0, reserved1],
                    mtp_hash_data,
                }
            } else {
                HeaderPow::Legacy { nonce }
            }
        };

        Ok(Self {
            version,
            prev_blockhash,
            merkle_root,
            time,
            bits,
            pow,
        })
    }

    /// Computes the consensus block hash (`CBlockHeader::GetHash()`).
    ///
    /// For MTP headers, `mtp_hash_data` is excluded (`SER_GETHASH`), matching Firo Core.
    pub fn block_hash(&self) -> BlockHash {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_mtp_data(&mut engine, false);
        BlockHash::from(engine.finalize())
    }

    /// Computes the 80-byte ProgPoW header pre-hash (`SHA256d` of `version || prev || merkle || time || bits || height`)
    /// used as the `header_hash` input to FiroPoW mining and verification.
    ///
    /// Returns `None` if this header is not a [`HeaderPow::ProgPow`] header.
    pub fn progpow_header_hash(&self) -> Option<Uint256> {
        let HeaderPow::ProgPow { height, .. } = self.pow else {
            return None;
        };
        let mut engine = Sha256dEngine::new();
        let _ = self.version.consensus_encode(&mut engine);
        let _ = self.prev_blockhash.consensus_encode(&mut engine);
        let _ = self.merkle_root.consensus_encode(&mut engine);
        let _ = self.time.consensus_encode(&mut engine);
        let _ = self.bits.consensus_encode(&mut engine);
        let _ = height.consensus_encode(&mut engine);
        Some(Uint256::from(engine.finalize()))
    }
}

impl Encodable for BlockHeader {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_mtp_data(writer, true)
    }
}

/// A full Firo block (`CBlock`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Block header.
    pub header: BlockHeader,
    /// Transactions included in the block.
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Computes the block hash from its header.
    #[inline]
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// Computes the transaction merkle root of this block (`BlockMerkleRoot`),
    /// returning `(root, mutated)` where `mutated` is `true` if duplicate leaf/node
    /// pairs were encountered (CVE-2012-2459 check).
    pub fn compute_merkle_root(&self) -> (MerkleRoot, bool) {
        if self.transactions.is_empty() {
            return (MerkleRoot::ZERO, false);
        }
        let layer: Vec<[u8; 32]> = self
            .transactions
            .iter()
            .map(|tx| *tx.txid().as_bytes())
            .collect();
        compute_merkle_root_from_layer(layer)
    }

    /// Decodes a full block from `reader` using `network`'s header switch rules.
    pub fn decode_for_network<R: Read + ?Sized>(
        reader: &mut R,
        network: Network,
    ) -> Result<Self, EncodeError> {
        let header = BlockHeader::decode_for_network(reader, network, true)?;
        let transactions = decode_vec(reader)?;
        Ok(Self {
            header,
            transactions,
        })
    }

    /// Constructs the exact consensus genesis block for `network`, matching
    /// `CreateGenesisBlock` in `src/chainparams.cpp`.
    pub fn genesis(network: Network) -> Self {
        const TIMESTAMP_MSG: &[u8] =
            b"Times 2014/10/31 Maine Judge Says Nurse Must Follow Ebola Quarantine for Now";

        let p = network.params();
        let mut script_sig = ScriptBuf::new();
        // CScript() << 504365040 << CBigNum(4).getvch() << pszTimestamp << extraNonce
        script_sig.push_int(504_365_040);
        script_sig.push_slice(&[0x04]);
        script_sig.push_slice(TIMESTAMP_MSG);
        script_sig.push_slice(&p.genesis_extra_nonce);

        let coinbase = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(OutPoint::NULL, script_sig)],
            outputs: vec![TxOut::new(Amount::ZERO, ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };

        let (merkle_root, _) = compute_merkle_root(&[coinbase.txid()]);
        let header = BlockHeader {
            version: p.genesis_version,
            prev_blockhash: BlockHash::ZERO,
            merkle_root,
            time: p.genesis_time,
            bits: p.genesis_bits,
            pow: HeaderPow::Legacy {
                nonce: p.genesis_nonce,
            },
        };

        Self {
            header,
            transactions: vec![coinbase],
        }
    }
}

impl Encodable for Block {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.header.consensus_encode(writer)?;
        n += encode_vec(&self.transactions, writer)?;
        Ok(n)
    }
}

/// Computes the Bitcoin/Firo double-SHA256 merkle root over `txids`,
/// returning `(root, mutated)`.
pub fn compute_merkle_root(txids: &[Txid]) -> (MerkleRoot, bool) {
    if txids.is_empty() {
        return (MerkleRoot::ZERO, false);
    }
    let layer: Vec<[u8; 32]> = txids.iter().map(|t| *t.as_bytes()).collect();
    compute_merkle_root_from_layer(layer)
}

fn compute_merkle_root_from_layer(mut layer: Vec<[u8; 32]>) -> (MerkleRoot, bool) {
    let mut mutated = false;

    while layer.len() > 1 {
        let next_len = layer.len().div_ceil(2);
        for i in 0..next_len {
            let left = layer[2 * i];
            let right = if 2 * i + 1 < layer.len() {
                let r = layer[2 * i + 1];
                if left == r {
                    mutated = true;
                }
                r
            } else {
                left
            };
            let mut engine = Sha256dEngine::new();
            engine.input(&left);
            engine.input(&right);
            layer[i] = engine.finalize().to_bytes();
        }
        layer.truncate(next_len);
    }

    (MerkleRoot::from_bytes(layer[0]), mutated)
}

/// Encodes a header-only P2P `headers` vector entry (header without MTP proof + `0x00` tx count).
pub fn encode_header_entry<W: Write + ?Sized>(
    header: &BlockHeader,
    writer: &mut W,
) -> Result<usize, EncodeError> {
    let mut n = header.encode_with_mtp_data(writer, false)?;
    n += CompactSize(0).consensus_encode(writer)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::serialize;

    #[test]
    fn genesis_blocks_match_firo_core_consensus_hashes() {
        for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let block = Block::genesis(net);
            let p = net.params();
            assert_eq!(
                block.header.merkle_root, p.genesis_merkle_root,
                "{net} genesis merkle root mismatch"
            );
            assert_eq!(
                block.block_hash(),
                p.genesis_hash,
                "{net} genesis block hash mismatch"
            );

            // Round-trip full genesis block serialization.
            let raw = serialize(&block);
            let mut cursor = raw.as_slice();
            let decoded = Block::decode_for_network(&mut cursor, net).unwrap();
            assert_eq!(cursor, []);
            assert_eq!(decoded, block);
        }
    }

    #[test]
    fn regtest_genesis_roundtrip_and_matches_params() {
        let block = Block::genesis(Network::Regtest);
        let p = Network::Regtest.params();
        assert_eq!(block.header.merkle_root, p.genesis_merkle_root);
        assert_eq!(block.block_hash(), p.genesis_hash);

        let raw = serialize(&block);
        let mut cursor = raw.as_slice();
        let decoded = Block::decode_for_network(&mut cursor, Network::Regtest).unwrap();
        assert_eq!(cursor, []);
        assert_eq!(decoded, block);
    }

    #[test]
    fn progpow_header_roundtrip() {
        let header = BlockHeader {
            version: 0x2000_0000,
            prev_blockhash: Network::Mainnet.params().genesis_hash,
            merkle_root: Network::Mainnet.params().genesis_merkle_root,
            time: 1_700_000_000, // well past mainnet nPPSwitchTime
            bits: 0x1c00_ffff,
            pow: HeaderPow::ProgPow {
                height: 819_300,
                nonce64: 0x1234_5678_9abc_def0,
                mix_hash: MixHash::from_bytes([0xab; 32]),
            },
        };

        let raw = serialize(&header);
        assert_eq!(raw.len(), 120);
        let mut cursor = raw.as_slice();
        let decoded = BlockHeader::decode_for_network(&mut cursor, Network::Mainnet, true).unwrap();
        assert_eq!(cursor, []);
        assert_eq!(decoded, header);
        assert!(header.progpow_header_hash().is_some());
    }

    #[test]
    fn mtp_header_hash_excludes_mtp_data() {
        let base = BlockHeader {
            version: 0x2000_0000,
            prev_blockhash: BlockHash::ZERO,
            merkle_root: MerkleRoot::ZERO,
            time: 1_550_000_000, // mainnet MTP era
            bits: 0x1d00_ffff,
            pow: HeaderPow::Mtp {
                nonce: 7,
                version_mtp: 0x1000,
                mtp_hash_value: Uint256::from_bytes([0x11; 32]),
                reserved: [Uint256::ZERO, Uint256::ZERO],
                mtp_hash_data: None,
            },
        };
        let mut with_stripped = base.clone();
        if let HeaderPow::Mtp {
            ref mut mtp_hash_data,
            ..
        } = with_stripped.pow
        {
            *mtp_hash_data = Some(MtpHashData::stripped());
        }

        let mut with_full = base.clone();
        if let HeaderPow::Mtp {
            ref mut mtp_hash_data,
            ..
        } = with_full.pow
        {
            *mtp_hash_data = Some(MtpHashData {
                hash_root_mtp: [0x5a; 16],
                block_mtp: vec![[0x1234_5678_9abc_def0; ARGON2_QWORDS_IN_BLOCK]; MTP_L * 2],
                proof_mtp: vec![vec![[0x3c; 16], [0x7e; 16]]; MTP_L * 3],
            });
        }

        // Hash must be identical with no MTP data, stripped MTP data, or full unstripped MTP data.
        assert_eq!(base.block_hash(), with_stripped.block_hash());
        assert_eq!(base.block_hash(), with_full.block_hash());

        let raw = serialize(&with_stripped);
        let mut cursor = raw.as_slice();
        let decoded = BlockHeader::decode_for_network(&mut cursor, Network::Mainnet, true).unwrap();
        assert_eq!(cursor, []);
        assert_eq!(decoded, with_stripped);

        let full_raw = serialize(&with_full);
        let mut full_cursor = full_raw.as_slice();
        let full_decoded =
            BlockHeader::decode_for_network(&mut full_cursor, Network::Mainnet, true).unwrap();
        assert_eq!(full_cursor, []);
        assert_eq!(full_decoded, with_full);
        assert_eq!(full_decoded.block_hash(), base.block_hash());
    }

    #[test]
    fn merkle_root_detects_duplicate_mutation() {
        let a = Txid::from_bytes([1; 32]);
        let b = Txid::from_bytes([2; 32]);
        let c = Txid::from_bytes([3; 32]);
        let (root_ok, mut_ok) = compute_merkle_root(&[a, b]);
        assert!(!mut_ok);
        assert!(!root_ok.is_zero());

        // Odd leaf counts duplicate the trailing element without marking mutation.
        let (root_odd, mut_odd) = compute_merkle_root(&[a, b, c]);
        assert!(!mut_odd);
        assert!(!root_odd.is_zero());

        // Explicit duplicate pair with same merkle root as [a, b, c] IS mutated (CVE-2012-2459).
        let (root_odd_dup, mut_odd_dup) = compute_merkle_root(&[a, b, c, c]);
        assert!(mut_odd_dup);
        assert_eq!(root_odd, root_odd_dup);

        let (_, mut_dup) = compute_merkle_root(&[a, a]);
        assert!(mut_dup);
    }

    #[test]
    fn mtp_block_with_none_hash_data_encodes_stripped_marker_and_roundtrips() {
        let block = Block {
            header: BlockHeader {
                version: 0x2000_0000,
                prev_blockhash: BlockHash::ZERO,
                merkle_root: MerkleRoot::ZERO,
                time: 1_550_000_000, // mainnet MTP era
                bits: 0x1d00_ffff,
                pow: HeaderPow::Mtp {
                    nonce: 7,
                    version_mtp: 0x1000,
                    mtp_hash_value: Uint256::from_bytes([0x11; 32]),
                    reserved: [Uint256::ZERO, Uint256::ZERO],
                    mtp_hash_data: None,
                },
            },
            transactions: alloc::vec![],
        };
        let raw = serialize(&block);
        let mut cursor = raw.as_slice();
        let decoded = Block::decode_for_network(&mut cursor, Network::Mainnet).unwrap();
        assert_eq!(cursor, []);
        assert_eq!(decoded.header.block_hash(), block.header.block_hash());
        assert!(matches!(
            decoded.header.pow,
            HeaderPow::Mtp {
                mtp_hash_data: Some(ref d),
                ..
            } if d.is_stripped()
        ));
    }
}
