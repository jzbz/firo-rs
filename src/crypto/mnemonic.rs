//! BIP39 mnemonic phrases and seed derivation.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::bip32::ExtendedPrivKey;
use crate::crypto::error::CryptoError;
use crate::primitives::Network;

/// A validated BIP39 mnemonic phrase (zeroized on drop).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Mnemonic(bip39::Mnemonic);

impl Mnemonic {
    /// Creates a BIP39 mnemonic from 16, 20, 24, 28, or 32 bytes of entropy
    /// (corresponding to 12, 15, 18, 21, or 24 words).
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, CryptoError> {
        bip39::Mnemonic::from_entropy(entropy)
            .map(Self)
            .map_err(|_| CryptoError::InvalidMnemonic)
    }

    /// Parses and validates an English BIP39 mnemonic phrase.
    pub fn parse(phrase: &str) -> Result<Self, CryptoError> {
        bip39::Mnemonic::parse_normalized(phrase)
            .map(Self)
            .map_err(|_| CryptoError::InvalidMnemonic)
    }

    /// Returns the number of words in this mnemonic.
    #[inline]
    pub fn word_count(&self) -> usize {
        self.0.word_count()
    }

    /// Returns the space-separated mnemonic phrase.
    pub fn phrase(&self) -> String {
        alloc::format!("{}", self.0)
    }

    /// Extracts the raw BIP-39 entropy bytes (16..=32 bytes).
    pub fn to_entropy(&self) -> alloc::vec::Vec<u8> {
        self.0.to_entropy()
    }

    /// Derives the 64-byte BIP39 seed using PBKDF2-HMAC-SHA512 with `passphrase`.
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        self.0.to_seed(passphrase)
    }

    /// Derives the BIP32 master [`ExtendedPrivKey`] directly from this mnemonic and `passphrase`.
    pub fn to_master_xprv(
        &self,
        passphrase: &str,
        network: Network,
    ) -> Result<ExtendedPrivKey, CryptoError> {
        let mut seed = self.to_seed(passphrase);
        let res = ExtendedPrivKey::from_seed(&seed, network);
        seed.zeroize();
        res
    }
}

impl FromStr for Mnemonic {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mnemonic([REDACTED; {} words])", self.word_count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip39_standard_abandon_vector() {
        let m = Mnemonic::from_entropy(&[0u8; 16]).unwrap();
        assert_eq!(m.word_count(), 12);
        assert_eq!(
            m.phrase(),
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        );
        let parsed: Mnemonic = m.phrase().parse().unwrap();
        assert_eq!(parsed, m);
        let seed = m.to_seed("TREZOR");
        assert_eq!(
            &seed[..8],
            &[0xc5, 0x52, 0x57, 0xc3, 0x60, 0xc0, 0x7c, 0x72]
        );
    }
}
