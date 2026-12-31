//! Error types for [`crate::crypto`].

use core::fmt;

use crate::primitives::AddressError;

/// Unified error type for cryptographic operations in [`crate::crypto`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Secret key bytes were zero, out of range, or wrong length.
    InvalidSecretKey,
    /// Public key bytes were malformed or not on the curve.
    InvalidPublicKey,
    /// Signature bytes were malformed or failed verification.
    InvalidSignature,
    /// Invalid WIF payload length, unknown network prefix, or invalid compression flag
    /// (Base58/checksum failures are reported via [`Self::Address`]).
    InvalidWif,
    /// WIF or BIP32 extended key network prefix did not match the expected network
    /// (returned by `from_wif_for_network` and `decode_for_network`).
    NetworkMismatch,
    /// Invalid Base58Check encoding or checksum.
    Address(AddressError),
    /// Invalid BIP32 extended key, depth, fingerprint, or derivation path.
    InvalidBip32(&'static str),
    /// Invalid BIP39 mnemonic phrase or entropy length.
    InvalidMnemonic,
    /// Invalid BLS12-381 key, signature, ID, or threshold input.
    InvalidBls(&'static str),
}

impl From<AddressError> for CryptoError {
    #[inline]
    fn from(e: AddressError) -> Self {
        Self::Address(e)
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey => write!(f, "invalid secret key"),
            Self::InvalidPublicKey => write!(f, "invalid public key"),
            Self::InvalidSignature => write!(f, "invalid signature"),
            Self::InvalidWif => write!(f, "invalid WIF private key"),
            Self::NetworkMismatch => write!(f, "network prefix mismatch"),
            Self::Address(e) => write!(f, "address/Base58Check error: {e}"),
            Self::InvalidBip32(msg) => write!(f, "invalid BIP32 derivation/key: {msg}"),
            Self::InvalidMnemonic => write!(f, "invalid BIP39 mnemonic or entropy"),
            Self::InvalidBls(msg) => write!(f, "invalid BLS12-381 operation: {msg}"),
        }
    }
}

impl core::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Address(e) => Some(e),
            _ => None,
        }
    }
}
