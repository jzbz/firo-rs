//! Pure-Rust secp256k1 keys, WIF encoding, and low-S ECDSA signing/verification.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::hashes::PubkeyHash;
use crate::primitives::address::{base58check_decode, base58check_encode};
use crate::primitives::{Network, TransparentAddress};
use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::error::CryptoError;

/// A 32-byte secp256k1 secret key, automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    bytes: [u8; 32],
}

impl SecretKey {
    /// Creates a secret key from 32 raw big-endian scalar bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let _ = k256::SecretKey::from_bytes((&bytes).into())
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Self { bytes })
    }

    /// Creates a secret key from a byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != 32 {
            return Err(CryptoError::InvalidSecretKey);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        let res = Self::from_bytes(arr);
        arr.zeroize();
        res
    }

    /// Borrows the raw 32-byte secret scalar without copying.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Returns the raw 32-byte secret scalar.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    /// Derives the corresponding secp256k1 [`PublicKey`].
    pub fn public_key(&self) -> PublicKey {
        let sk = self.signing_key();
        PublicKey {
            key: *sk.verifying_key(),
            compressed: true,
            hybrid_prefix: None,
        }
    }

    /// Derives the corresponding [`PublicKey`] with explicit compression flag.
    pub fn public_key_with_compression(&self, compressed: bool) -> PublicKey {
        let sk = self.signing_key();
        PublicKey {
            key: *sk.verifying_key(),
            compressed,
            hybrid_prefix: None,
        }
    }

    /// Encodes this secret key in Base58Check Wallet Import Format (WIF) for `network`.
    pub fn to_wif(&self, network: Network, compressed: bool) -> String {
        let prefix = network.wif_prefix();
        if compressed {
            let mut buf = [0u8; 34];
            buf[0] = prefix;
            buf[1..33].copy_from_slice(&self.bytes);
            buf[33] = 0x01;
            let s = base58check_encode(&buf);
            buf.zeroize();
            s
        } else {
            let mut buf = [0u8; 33];
            buf[0] = prefix;
            buf[1..33].copy_from_slice(&self.bytes);
            let s = base58check_encode(&buf);
            buf.zeroize();
            s
        }
    }

    /// Decodes a Base58Check WIF private key, returning `(secret_key, network, compressed)`.
    pub fn from_wif(wif: &str) -> Result<(Self, Network, bool), CryptoError> {
        let mut payload = base58check_decode(wif)?;
        let res = (|| {
            if payload.len() != 33 && payload.len() != 34 {
                return Err(CryptoError::InvalidWif);
            }
            let compressed = if payload.len() == 34 {
                if payload[33] != 0x01 {
                    return Err(CryptoError::InvalidWif);
                }
                true
            } else {
                false
            };
            let prefix = payload[0];
            let network = Network::ALL
                .into_iter()
                .find(|n| n.wif_prefix() == prefix)
                .ok_or(CryptoError::InvalidWif)?;
            let sk = Self::from_slice(&payload[1..33])?;
            Ok((sk, network, compressed))
        })();
        payload.zeroize();
        res
    }

    /// Decodes a Base58Check WIF private key and validates that it belongs to `expected`,
    /// returning `(secret_key, compressed)` or [`CryptoError::NetworkMismatch`] if valid
    /// for another Firo network.
    pub fn from_wif_for_network(wif: &str, expected: Network) -> Result<(Self, bool), CryptoError> {
        let (sk, network, compressed) = Self::from_wif(wif)?;
        if network != expected {
            return Err(CryptoError::NetworkMismatch);
        }
        Ok((sk, compressed))
    }

    /// Signs a 32-byte pre-hashed message digest using RFC 6979 deterministic
    /// ECDSA with low-S normalization (required by Bitcoin/Firo consensus).
    pub fn sign_digest(&self, digest: &[u8; 32]) -> EcdsaSignature {
        let sk = self.signing_key();
        let sig: Signature = sk
            .sign_prehash(digest)
            .expect("32-byte prehash signing is infallible");
        let normalized = sig.normalize_s();
        EcdsaSignature(normalized)
    }

    /// Signs a 32-byte pre-hashed digest and returns both the low-S signature
    /// and its recovery ID (0..=3).
    pub fn sign_digest_recoverable(&self, digest: &[u8; 32]) -> (EcdsaSignature, u8) {
        let sk = self.signing_key();
        let (sig, recid) = sk.sign_prehash_recoverable(digest);
        // k256's sign_prehash_recoverable already normalizes S to low-S and adjusts recid.
        (EcdsaSignature(sig), recid.to_byte())
    }

    #[inline]
    pub(crate) fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes((&self.bytes).into()).expect("validated secret key")
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time comparison.
        let mut diff = 0u8;
        for (a, b) in self.bytes.iter().zip(other.bytes.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for SecretKey {}

/// A secp256k1 public key with explicit compressed/uncompressed serialization preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    key: VerifyingKey,
    compressed: bool,
    /// Preserves legacy SEC1 hybrid prefix (`0x06` / `0x07`) for exact `to_bytes` / `Hash160` parity.
    hybrid_prefix: Option<u8>,
}

impl PublicKey {
    /// Parses a SEC1 compressed (33-byte, `0x02`/`0x03`), uncompressed (65-byte, `0x04`),
    /// or legacy hybrid (65-byte, `0x06`/`0x07`) public key, matching `secp256k1_ec_pubkey_parse`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes {
            [0x02 | 0x03, ..] if bytes.len() == 33 => {
                let key = VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                Ok(Self {
                    key,
                    compressed: true,
                    hybrid_prefix: None,
                })
            }
            [0x04, ..] if bytes.len() == 65 => {
                let key = VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                Ok(Self {
                    key,
                    compressed: false,
                    hybrid_prefix: None,
                })
            }
            [prefix @ (0x06 | 0x07), ..] if bytes.len() == 65 => {
                let expected_y_odd = prefix & 1;
                if (bytes[64] & 1) != expected_y_odd {
                    return Err(CryptoError::InvalidPublicKey);
                }
                let mut uncompressed = [0u8; 65];
                uncompressed[0] = 0x04;
                uncompressed[1..].copy_from_slice(&bytes[1..]);
                let key = VerifyingKey::from_sec1_bytes(&uncompressed)
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                Ok(Self {
                    key,
                    compressed: false,
                    hybrid_prefix: Some(*prefix),
                })
            }
            _ => Err(CryptoError::InvalidPublicKey),
        }
    }

    /// Returns `true` if this key serializes in 33-byte compressed SEC1 format.
    #[inline]
    pub const fn is_compressed(&self) -> bool {
        self.compressed
    }

    /// Returns the 33-byte compressed SEC1 encoding.
    pub fn to_compressed_bytes(&self) -> [u8; 33] {
        let ep = self.key.to_sec1_point(true);
        let mut out = [0u8; 33];
        out.copy_from_slice(ep.as_bytes());
        out
    }

    /// Returns the 65-byte uncompressed SEC1 encoding.
    pub fn to_uncompressed_bytes(&self) -> [u8; 65] {
        let ep = self.key.to_sec1_point(false);
        let mut out = [0u8; 65];
        out.copy_from_slice(ep.as_bytes());
        out
    }

    /// Serializes according to [`Self::is_compressed`] (preserving hybrid prefix `0x06`/`0x07` if parsed from one).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.key.to_sec1_point(self.compressed).as_bytes().to_vec();
        if let Some(prefix) = self.hybrid_prefix
            && !bytes.is_empty()
        {
            bytes[0] = prefix;
        }
        bytes
    }

    /// Computes `Hash160(pubkey)` over the key's canonical serialization.
    pub fn pubkey_hash(&self) -> PubkeyHash {
        if self.compressed {
            PubkeyHash::hash(&self.to_compressed_bytes())
        } else {
            let mut raw = self.to_uncompressed_bytes();
            if let Some(prefix) = self.hybrid_prefix {
                raw[0] = prefix;
            }
            PubkeyHash::hash(&raw)
        }
    }

    /// Derives the standard P2PKH transparent address for `network`.
    pub fn to_p2pkh_address(&self, network: Network) -> TransparentAddress {
        TransparentAddress::p2pkh(self.pubkey_hash(), network)
    }

    /// Derives the transparent-only Exchange address (`EXX`/`EXT`/`EXD`/`EXR`) for `network`.
    pub fn to_exchange_address(&self, network: Network) -> TransparentAddress {
        TransparentAddress::exchange(self.pubkey_hash(), network)
    }

    /// Verifies an ECDSA signature against a 32-byte pre-hashed digest, normalizing
    /// high-S signatures to low-S first to match Firo Core `CPubKey::Verify`.
    pub fn verify_digest(
        &self,
        digest: &[u8; 32],
        sig: &EcdsaSignature,
    ) -> Result<(), CryptoError> {
        let normalized = sig.0.normalize_s();
        self.key
            .verify_prehash(digest, &normalized)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Verifies a strictly low-S ECDSA signature against a 32-byte pre-hashed digest
    /// (BIP62 `SCRIPT_VERIFY_LOW_S`).
    pub fn verify_digest_low_s(
        &self,
        digest: &[u8; 32],
        sig: &EcdsaSignature,
    ) -> Result<(), CryptoError> {
        self.key
            .verify_prehash(digest, &sig.0)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Recovers a public key from a 32-byte digest, compact 64-byte signature, and recovery ID (`0..=3`).
    ///
    /// Accepts both low-S and high-S compact signatures directly (matching `libsecp256k1`
    /// `secp256k1_ecdsa_recover` and Firo Core `CPubKey::RecoverCompact`), without mutating
    /// `S` independently of `recovery_id`.
    pub fn recover_from_digest(
        digest: &[u8; 32],
        sig: &EcdsaSignature,
        recovery_id: u8,
        compressed: bool,
    ) -> Result<Self, CryptoError> {
        let recid = RecoveryId::from_byte(recovery_id).ok_or(CryptoError::InvalidSignature)?;
        let key = VerifyingKey::recover_from_prehash(digest, &sig.0, recid)
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(Self {
            key,
            compressed,
            hybrid_prefix: None,
        })
    }

    #[inline]
    pub(crate) const fn from_verifying_key_compressed(key: VerifyingKey) -> Self {
        Self {
            key,
            compressed: true,
            hybrid_prefix: None,
        }
    }

    #[inline]
    pub(crate) fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }
}

/// An ECDSA secp256k1 signature (supports both 64-byte compact and ASN.1 DER formats).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSignature(pub(crate) Signature);

impl EcdsaSignature {
    /// Parses a 64-byte compact `(r || s)` signature.
    pub fn from_compact(bytes: &[u8; 64]) -> Result<Self, CryptoError> {
        Signature::from_slice(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Serializes as 64-byte compact `(r || s)`.
    pub fn to_compact(&self) -> [u8; 64] {
        self.0.to_bytes().into()
    }

    /// Parses an ASN.1 DER-encoded ECDSA signature.
    pub fn from_der(bytes: &[u8]) -> Result<Self, CryptoError> {
        Signature::from_der(bytes)
            .map(Self)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Serializes as ASN.1 DER (used inside Bitcoin/Firo transaction `scriptSig`s).
    pub fn to_der(&self) -> Vec<u8> {
        self.0.to_der().as_bytes().to_vec()
    }

    /// Returns `true` if the signature `S` component is normalized to the lower half
    /// of the curve order (`BIP62` low-S).
    #[inline]
    pub fn is_low_s(&self) -> bool {
        self.0.normalize_s() == self.0
    }

    /// Returns a copy of this signature with `S` normalized to low-S.
    #[inline]
    pub fn normalize_s(&self) -> Self {
        Self(self.0.normalize_s())
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn firo_core_chainparams_regtest_wif_vectors() {
        // From src/chainparams.cpp (CRegTestParams):
        // stage3DevelopmentFundAddress = "TGEGf26GwyUBE2P2o2beBAfE9Y438dCp5t"
        // private key cMrz8Df36VR9TvZjtvSqLPhUQR7pcpkXRXaLNYUxfkKsRuCzHpAN
        // stage3CommunityFundAddress   = "TJmPzeJF4DECrBwUftc265U7rTPxKmpa4F"
        // private key cTyPWqTMM1CgT5qy3K3LSgC1H6Q2RHvnXZHvjWtKB4vq9qXqKmMu
        let cases = [
            (
                "cMrz8Df36VR9TvZjtvSqLPhUQR7pcpkXRXaLNYUxfkKsRuCzHpAN",
                "TGEGf26GwyUBE2P2o2beBAfE9Y438dCp5t",
            ),
            (
                "cTyPWqTMM1CgT5qy3K3LSgC1H6Q2RHvnXZHvjWtKB4vq9qXqKmMu",
                "TJmPzeJF4DECrBwUftc265U7rTPxKmpa4F",
            ),
        ];

        for (wif, expected_addr) in cases {
            let (sk, net, compressed) = SecretKey::from_wif(wif).unwrap();
            assert_eq!(net, Network::Regtest);
            assert!(compressed);
            assert_eq!(sk.to_wif(net, compressed), wif);
            assert_eq!(
                SecretKey::from_wif_for_network(wif, Network::Regtest).unwrap(),
                (sk.clone(), compressed)
            );
            assert_eq!(
                SecretKey::from_wif_for_network(wif, Network::Mainnet).unwrap_err(),
                CryptoError::NetworkMismatch
            );

            let pk = sk.public_key_with_compression(compressed);
            let addr = pk.to_p2pkh_address(net);
            assert_eq!(addr.to_string(), expected_addr);
        }
    }

    #[test]
    fn ecdsa_sign_verify_der_and_recover() {
        let sk = SecretKey::from_bytes([0x11; 32]).unwrap();
        let pk = sk.public_key();
        let digest = [0x42; 32];

        let sig = sk.sign_digest(&digest);
        pk.verify_digest(&digest, &sig).unwrap();

        let der = sig.to_der();
        let sig2 = EcdsaSignature::from_der(&der).unwrap();
        assert_eq!(sig, sig2);

        let (rsig, recid) = sk.sign_digest_recoverable(&digest);
        let recovered = PublicKey::recover_from_digest(&digest, &rsig, recid, true).unwrap();
        assert_eq!(recovered, pk);

        // Non-standard SEC1 Tag::Compact (0x05) 33-byte key must be rejected.
        let mut compact = pk.to_compressed_bytes();
        compact[0] = 0x05;
        assert_eq!(
            PublicKey::from_slice(&compact),
            Err(CryptoError::InvalidPublicKey)
        );
    }
}
