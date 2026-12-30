//! Top-level umbrella crate for the **Firo** cryptocurrency library suite (`firo-rs`).
//!
//! Re-exports the modular workspace crates behind clean feature flags.
//!
//! # Examples
//!
//! ```
//! use firo::{Block, Network, TransparentAddress};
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

#[cfg(feature = "airgap")]
pub use firo_airgap as airgap;
#[cfg(feature = "crypto")]
pub use firo_crypto as crypto;
#[cfg(feature = "evo")]
pub use firo_evo as evo;
pub use firo_hashes as hashes;
#[cfg(feature = "p2p")]
pub use firo_p2p as p2p;
#[cfg(feature = "pow")]
pub use firo_pow as pow;
pub use firo_primitives as primitives;
#[cfg(feature = "rpc")]
pub use firo_rpc as rpc;
#[cfg(feature = "spark")]
pub use firo_spark as spark;
#[cfg(feature = "wallet")]
pub use firo_wallet as wallet;

pub use firo_hashes::{
    BlockHash, Hash160, MerkleRoot, MixHash, PubkeyHash, ScriptHash, Sha256, Sha256d, Txid,
    Uint256, Wtxid,
};
pub use firo_primitives::{
    Amount, Block, BlockHeader, ChainParams, FeeRate, HeaderPow, Network, Opcode, OutPoint,
    ScriptBuf, Transaction, TransparentAddress, TransparentAddressKind, TxIn, TxOut, TxType,
    Witness,
};
