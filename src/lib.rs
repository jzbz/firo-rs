//! Pure-Rust library for the **Firo** cryptocurrency (`firo-rs`).
//!
//! Modular, `#![no_std]` + `alloc` friendly, `#![forbid(unsafe_code)]`, with optional
//! Cargo features for cryptography (`crypto`, `bls`), FiroPoW (`pow`), the Spark
//! privacy protocol (`spark`), air-gapped hardware signing (`airgap`, `ur`),
//! Evolution / LLMQ (`evo`), P2P networking (`p2p`), `firod` JSON-RPC (`rpc`,
//! `rustls-tls`), and unified transparent + Spark HD wallet support (`wallet`).
//!
//! # Examples
//!
//! ```
//! use firo_rs::{Block, Network, TransparentAddress};
//!
//! let genesis = Block::genesis(Network::Mainnet);
//! assert_eq!(genesis.block_hash(), Network::Mainnet.params().genesis_hash);
//!
//! let addr = TransparentAddress::parse_for_network(
//!     "aFrAVZFr8pva5mG8XKaUH8EXcFVVNxLiuB",
//!     Network::Mainnet,
//! )
//! .unwrap();
//! assert_eq!(addr.network(), Network::Mainnet);
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

#[cfg(all(feature = "parallel", not(any(feature = "pow", feature = "spark"))))]
use rayon as _;

#[cfg(feature = "airgap")]
pub mod airgap;
#[cfg(feature = "crypto")]
pub mod crypto;
#[cfg(feature = "evo")]
pub mod evo;
pub mod hashes;
#[cfg(feature = "p2p")]
pub mod p2p;
#[cfg(feature = "pow")]
pub mod pow;
pub mod primitives;
#[cfg(feature = "rpc")]
pub mod rpc;
#[cfg(feature = "spark")]
pub mod spark;
#[cfg(feature = "wallet")]
pub mod wallet;

pub use hashes::{
    BlockHash, Hash160, MerkleRoot, MixHash, PubkeyHash, ScriptHash, Sha256, Sha256d, Txid,
    Uint256, Wtxid,
};
pub use primitives::{
    Amount, Block, BlockHeader, ChainParams, FeeRate, HeaderPow, Network, Opcode, OutPoint,
    ScriptBuf, Transaction, TransparentAddress, TransparentAddressKind, TxIn, TxOut, TxType,
    Witness,
};
