//! Firo Evolution (DIP2/DIP3/DIP4) special transactions, Deterministic
//! Masternode Lists, LLMQ Quorum Commitments, ChainLocks (`CLSIG`), and
//! InstantSend (`ISLOCK`).
//!
//! This crate is `no_std + alloc` compatible.

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod error;
pub mod llmq;
pub mod mnlist;
pub mod service;
pub mod special_tx;

pub use error::EvoError;
pub use llmq::{
    ChainLockSig, FinalCommitment, InstantSendLock, LlmqType, QuorumCommitmentTx,
    build_commitment_hash, build_sign_hash,
};
pub use mnlist::{
    GetMnListDiff, MnListDiff, PartialMerkleTree, SimplifiedMnList, SimplifiedMnListEntry,
};
pub use service::{DynBitSet, ServiceAddr};
pub use special_tx::{
    CbTx, ProRegTx, ProUpRegTx, ProUpRevTx, ProUpServTx, RevocationReason, SporkAction,
    SporkActionType, SporkTx, calc_tx_inputs_hash,
};
