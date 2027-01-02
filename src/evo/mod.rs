//! Firo Evolution (DIP2/DIP3/DIP4) special transactions, Deterministic
//! Masternode Lists, LLMQ Quorum Commitments, ChainLocks (`CLSIG`), and
//! InstantSend (`ISLOCK`).
//!
//! This crate is `no_std + alloc` compatible.
//!
//! # Examples
//!
//! ```
//! use firo_rs::crypto::bls::{BlsScheme, BlsSecretKey};
//! use firo_rs::evo::{ChainLockSig, LlmqType};
//! use firo_rs::hashes::BlockHash;
//!
//! let sk = BlsSecretKey::from_bytes_mod_order([0x21; 32]).unwrap();
//! let quorum_hash = BlockHash::from_bytes([0xaa; 32]);
//! let mut cl = ChainLockSig {
//!     height: 900_000,
//!     block_hash: BlockHash::from_bytes([0xbb; 32]),
//!     sig: [0u8; 96],
//! };
//! let hash = cl.sign_hash(LlmqType::Llmq400_60, &quorum_hash);
//! cl.sig = sk.sign(hash.as_bytes(), BlsScheme::Legacy).unwrap().to_bytes(BlsScheme::Legacy);
//! assert!(cl.verify(LlmqType::Llmq400_60, &quorum_hash, &sk.public_key(), BlsScheme::Legacy).unwrap());
//! ```

pub mod error;
pub mod llmq;
pub mod mnlist;
pub mod service;
pub mod special_tx;

pub use error::EvoError;
pub use llmq::{
    ChainLockSig, FinalCommitment, InstantSendLock, LlmqType, QuorumCommitmentTx,
    adapt_spark_outpoints, build_commitment_hash, build_sign_hash, spark_ltag_hash,
};
pub use mnlist::{
    GetMnListDiff, MnListDiff, PartialMerkleTree, SimplifiedMnList, SimplifiedMnListEntry,
};
pub use service::{DynBitSet, ServiceAddr};
pub use special_tx::{
    CbTx, ProRegTx, ProUpRegTx, ProUpRevTx, ProUpServTx, RevocationReason, SporkAction,
    SporkActionType, SporkTx, calc_merkle_root_quorums, calc_tx_inputs_hash,
};
