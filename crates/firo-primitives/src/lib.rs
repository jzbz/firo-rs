//! Core Firo consensus primitives, serialization, networks, scripts, and transparent addresses.
//!
//! This crate is `no_std + alloc` compatible by default when `default-features = false`.
//!
//! # Examples
//!
//! ```
//! use firo_primitives::{Block, Network, TransparentAddress};
//!
//! let addr = TransparentAddress::parse_for_network(
//!     "aFrAVZFr8pva5mG8XKaUH8EXcFVVNxLiuB",
//!     Network::Mainnet,
//! )
//! .unwrap();
//! assert!(!addr.is_exchange());
//! assert_eq!(
//!     TransparentAddress::from_script(&addr.script_pubkey(), Network::Mainnet),
//!     Some(addr)
//! );
//!
//! let genesis = Block::genesis(Network::Mainnet);
//! assert_eq!(genesis.block_hash(), Network::Mainnet.params().genesis_hash);
//! ```

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod address;
pub mod amount;
pub mod block;
pub mod encoding;
pub mod network;
pub mod script;
pub mod transaction;

pub use address::{AddressError, TransparentAddress, TransparentAddressKind};
pub use amount::{Amount, AmountError, CENT, COIN, FeeRate, MAX_MONEY};
pub use block::{Block, BlockHeader, HeaderPow, MtpHashData, compute_merkle_root};
pub use encoding::{
    CompactSize, Decodable, Encodable, EncodeError, Read, Write, deserialize, deserialize_partial,
    serialize, serialize_hash, serialized_size, try_serialize, try_serialize_hash,
    try_serialized_size,
};
pub use network::{BIP44_COIN_TYPE, ChainParams, GENESIS_BLOCK_TIME, Network, ParseNetworkError};
pub use script::{Opcode, ScriptBuf};
pub use transaction::{OutPoint, Transaction, TxIn, TxOut, TxType, Witness};

pub use firo_hashes as hashes;
