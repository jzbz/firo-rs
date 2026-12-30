//! Error types for Firo wallet key derivation, storage, scanning, and transaction construction.

use alloc::string::String;

use std::fmt;

use crate::crypto::CryptoError;
use crate::primitives::{AddressError, Amount, EncodeError, Network, TransparentAddress};
use crate::spark::SparkError;

/// Errors returned by [`crate::wallet::Wallet`] and its underlying keyring, builder, and store components.
#[derive(Debug)]
#[non_exhaustive]
pub enum WalletError {
    /// Cryptographic / BIP32 / BIP39 / ECDSA error.
    Crypto(CryptoError),
    /// Spark proving, key derivation, or coin recovery error.
    Spark(SparkError),
    /// Transparent address parsing or encoding error.
    Address(AddressError),
    /// Consensus serialization or deserialization error.
    Encode(EncodeError),
    /// Wallet storage or persistence error.
    Storage(String),
    /// Available confirmed/spendable balance is insufficient for outputs plus fee.
    InsufficientFunds {
        /// Total amount required (outputs + fee).
        needed: Amount,
        /// Total spendable balance available.
        available: Amount,
    },
    /// Spark spends are forbidden from sending transparent outputs to Exchange addresses
    /// (`EXX`/`EXT`/`EXD`/`EXR`) to preserve exchange compliance rules.
    ExchangeAddressForbidden(TransparentAddress),
    /// Referenced Spark cover set was not present in the wallet store.
    MissingCoverSet(u64),
    /// Spark consensus requires at least 2 coins in a cover set to construct a spend.
    CoverSetTooSmall {
        /// Cover-set group identifier.
        cover_set_id: u64,
        /// Number of coins currently in the cover set.
        size: usize,
    },
    /// Selected Spark coin could not be found in its referenced cover set.
    CoinNotInCoverSet {
        /// Cover-set group identifier.
        cover_set_id: u64,
    },
    /// Recipient list, amount, or memo was invalid.
    InvalidRecipient(String),
    /// Attempted to spend a UTXO whose script type or signing key is unavailable.
    UnsupportedScript(String),
    /// Address or transaction parameter belonged to a different Firo network.
    NetworkMismatch {
        /// Expected wallet network.
        expected: Network,
        /// Network encountered on the input or address.
        got: Network,
    },
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Spark(e) => write!(f, "spark error: {e}"),
            Self::Address(e) => write!(f, "address error: {e}"),
            Self::Encode(e) => write!(f, "consensus codec error: {e}"),
            Self::Storage(msg) => write!(f, "wallet storage error: {msg}"),
            Self::InsufficientFunds { needed, available } => {
                write!(
                    f,
                    "insufficient funds: needed {} sat, available {} sat",
                    needed.to_sat(),
                    available.to_sat()
                )
            }
            Self::ExchangeAddressForbidden(addr) => {
                write!(
                    f,
                    "Spark spend cannot pay transparent output to Exchange address {addr}"
                )
            }
            Self::MissingCoverSet(id) => write!(f, "missing Spark cover set {id}"),
            Self::CoverSetTooSmall { cover_set_id, size } => {
                write!(
                    f,
                    "Spark cover set {cover_set_id} has only {size} coin(s); at least 2 required"
                )
            }
            Self::CoinNotInCoverSet { cover_set_id } => {
                write!(
                    f,
                    "selected Spark coin not found in cover set {cover_set_id}"
                )
            }
            Self::InvalidRecipient(msg) => write!(f, "invalid recipient: {msg}"),
            Self::UnsupportedScript(msg) => write!(f, "unsupported script or missing key: {msg}"),
            Self::NetworkMismatch { expected, got } => {
                write!(f, "network mismatch: expected {expected}, got {got}")
            }
        }
    }
}

impl std::error::Error for WalletError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            Self::Spark(e) => Some(e),
            Self::Address(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CryptoError> for WalletError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<SparkError> for WalletError {
    fn from(err: SparkError) -> Self {
        Self::Spark(err)
    }
}

impl From<AddressError> for WalletError {
    fn from(err: AddressError) -> Self {
        Self::Address(err)
    }
}

impl From<EncodeError> for WalletError {
    fn from(err: EncodeError) -> Self {
        Self::Encode(err)
    }
}
