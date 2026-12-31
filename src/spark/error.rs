//! Error types for [`crate::spark`].

use core::fmt;

use crate::primitives::EncodeError;

/// Unified error type for Spark protocol operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SparkError {
    /// Scalar bytes overflowed the secp256k1 order or scalar was unexpectedly zero.
    InvalidScalar,
    /// Point bytes did not encode a valid secp256k1 point (or unexpected infinity).
    InvalidPoint,
    /// Consensus wire encoding/decoding error.
    Encode(EncodeError),
    /// Invalid Spark Bech32m address, prefix, network byte, or F4Grumble length.
    InvalidAddress(&'static str),
    /// AEAD key commitment mismatch or ChaCha20-Poly1305 authentication failure.
    AeadError(&'static str),
    /// Invalid diversifier ciphertext or padding.
    InvalidDiversifier,
    /// Coin identification, validation, or memo decoding failed.
    InvalidCoin(&'static str),
    /// Invalid proof statement, challenge, or proof verification failed.
    InvalidProof(&'static str),
    /// Invalid Spark mint/spend transaction semantics.
    InvalidTransaction(&'static str),
    /// Invalid Spark Name (`TRANSACTION_ALIAS`) payload.
    InvalidSparkName(&'static str),
}

impl From<EncodeError> for SparkError {
    #[inline]
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl fmt::Display for SparkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScalar => write!(f, "invalid Spark secp256k1 scalar"),
            Self::InvalidPoint => write!(f, "invalid Spark secp256k1 group element"),
            Self::Encode(e) => write!(f, "Spark encoding error: {e}"),
            Self::InvalidAddress(msg) => write!(f, "invalid Spark address: {msg}"),
            Self::AeadError(msg) => write!(f, "Spark AEAD error: {msg}"),
            Self::InvalidDiversifier => write!(f, "invalid encrypted diversifier"),
            Self::InvalidCoin(msg) => write!(f, "invalid Spark coin: {msg}"),
            Self::InvalidProof(msg) => write!(f, "invalid Spark proof: {msg}"),
            Self::InvalidTransaction(msg) => write!(f, "invalid Spark transaction: {msg}"),
            Self::InvalidSparkName(msg) => write!(f, "invalid Spark name: {msg}"),
        }
    }
}

impl core::error::Error for SparkError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}
