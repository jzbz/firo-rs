//! Error types for [`crate::evo`].

use core::fmt;

use crate::crypto::CryptoError;
use crate::primitives::EncodeError;

/// Unified error type for Firo Evolution / LLMQ operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvoError {
    /// Wire serialization or deserialization error.
    Encode(EncodeError),
    /// Cryptographic signature or key validation error.
    Crypto(CryptoError),
    /// Invalid special transaction payload or signature.
    InvalidPayload(&'static str),
    /// Invalid Deterministic Masternode List or diff.
    InvalidMnList(&'static str),
    /// Invalid LLMQ quorum commitment, ChainLock, or InstantSend lock.
    InvalidLlmq(&'static str),
}

impl From<EncodeError> for EvoError {
    #[inline]
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<CryptoError> for EvoError {
    #[inline]
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for EvoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "Evo encoding error: {e}"),
            Self::Crypto(e) => write!(f, "Evo crypto error: {e}"),
            Self::InvalidPayload(msg) => write!(f, "invalid Evo payload: {msg}"),
            Self::InvalidMnList(msg) => write!(f, "invalid Masternode list: {msg}"),
            Self::InvalidLlmq(msg) => write!(f, "invalid LLMQ object: {msg}"),
        }
    }
}

impl core::error::Error for EvoError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Encode(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}
