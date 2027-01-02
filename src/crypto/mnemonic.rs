//! BIP39 mnemonic phrases and seed derivation.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::bip32::ExtendedPrivKey;
use crate::crypto::error::CryptoError;
use crate::primitives::Network;

type HmacSha512 = Hmac<Sha512>;

/// A validated BIP39 mnemonic phrase (zeroized on drop).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Mnemonic(bip39::Mnemonic);

impl Mnemonic {
    /// Creates a BIP39 mnemonic from 16, 20, 24, 28, or 32 bytes of entropy
    /// (corresponding to 12, 15, 18, 21, or 24 words).
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, CryptoError> {
        bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy)
            .map(Self)
            .map_err(|_| CryptoError::InvalidMnemonic)
    }

    /// Parses and validates an English BIP39 mnemonic phrase (performing Unicode NFKD
    /// normalization and zeroizing any owned normalized buffer).
    pub fn parse(phrase: &str) -> Result<Self, CryptoError> {
        let mut cow = Cow::Borrowed(phrase);
        bip39::Mnemonic::normalize_utf8_cow(&mut cow);
        let res = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, cow.as_ref())
            .map(Self)
            .map_err(|_| CryptoError::InvalidMnemonic);
        if let Cow::Owned(mut owned) = cow {
            owned.zeroize();
        }
        res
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

    /// Extracts the raw BIP-39 entropy bytes (`16..=32` bytes), zeroizing the
    /// intermediate stack buffer before returning.
    pub fn to_entropy(&self) -> Vec<u8> {
        let mut buf = Zeroizing::new([0u8; 33]);
        let mut bit_pos = 0usize;
        let mut word_count = 0usize;
        for idx in self.0.word_indices() {
            word_count += 1;
            let val = (idx as u16) & 0x07ff;
            for b in (0..11).rev() {
                if (val >> b) & 1 != 0 {
                    buf[bit_pos / 8] |= 1u8 << (7 - (bit_pos % 8));
                }
                bit_pos += 1;
            }
        }
        let entropy_bytes = (word_count * 11) / 33 * 4;
        buf[..entropy_bytes].to_vec()
    }

    /// Derives the 64-byte BIP39 seed using 2,048-round PBKDF2-HMAC-SHA512 with
    /// Unicode NFKD-normalized `passphrase`, zeroizing all intermediate buffers.
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        let phrase = Zeroizing::new(self.phrase());

        let mut pass_cow = Cow::Borrowed(passphrase);
        bip39::Mnemonic::normalize_utf8_cow(&mut pass_cow);
        let mut salt = Zeroizing::new(Vec::with_capacity(8 + pass_cow.len() + 4));
        salt.extend_from_slice(b"mnemonic");
        salt.extend_from_slice(pass_cow.as_bytes());
        if let Cow::Owned(mut owned) = pass_cow {
            owned.zeroize();
        }

        let base_mac =
            HmacSha512::new_from_slice(phrase.as_bytes()).expect("HMAC accepts any key length");
        let mut out = [0u8; 64];

        let mut mac1 = base_mac.clone();
        mac1.update(&salt);
        mac1.update(&1u32.to_be_bytes());
        let mut u = Zeroizing::new([0u8; 64]);
        let mut raw_mac = mac1.finalize().into_bytes();
        u.copy_from_slice(&raw_mac);
        raw_mac.as_mut_slice().zeroize();
        out.copy_from_slice(&*u);

        for _ in 1..2048 {
            let mut mac = base_mac.clone();
            mac.update(&*u);
            let mut step = mac.finalize().into_bytes();
            u.copy_from_slice(&step);
            step.as_mut_slice().zeroize();
            for (dst, &b) in out.iter_mut().zip(u.iter()) {
                *dst ^= b;
            }
        }

        out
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
