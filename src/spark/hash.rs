//! Spark domain-separated SHA-512 hash functions, KDFs, generator derivation,
//! and AES-256 diversifier encryption matching `hash.cpp`, `kdf.cpp`, and `util.cpp`.

use alloc::vec::Vec;

use crate::primitives::encoding::{EncodeError, encode_bytes};
use aes::Aes256;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::spark::error::SparkError;
use crate::spark::group::{GROUP_ELEMENT_LEN, SparkPoint};
use crate::spark::scalar::SparkScalar;

/// Protocol domain separator (`LABEL_PROTOCOL = "SPARK"`).
pub const LABEL_PROTOCOL: &[u8] = b"SPARK";

/// Hash mode flag for Fiat-Shamir transcripts (`HASH_MODE_TRANSCRIPT = 0`).
pub const HASH_MODE_TRANSCRIPT: u8 = 0;

/// Hash mode flag for group generator derivation (`HASH_MODE_GROUP_GENERATOR = 1`).
pub const HASH_MODE_GROUP_GENERATOR: u8 = 1;

/// Hash mode flag for domain-separated hash functions (`HASH_MODE_FUNCTION = 2`).
pub const HASH_MODE_FUNCTION: u8 = 2;

/// Hash mode flag for key derivation functions (`HASH_MODE_KDF = 3`).
pub const HASH_MODE_KDF: u8 = 3;

/// AES block size (16 bytes, also encrypted diversifier size).
pub const AES_BLOCK_SIZE: usize = 16;

/// AES-256 key size (32 bytes).
pub const AES256_KEY_SIZE: usize = 32;

/// ChaCha20-Poly1305 AEAD key size (32 bytes).
pub const AEAD_KEY_SIZE: usize = 32;

/// ChaCha20-Poly1305 AEAD tag size (16 bytes).
pub const AEAD_TAG_SIZE: usize = 16;

/// AEAD key commitment size (32 bytes).
pub const AEAD_COMMIT_SIZE: usize = 32;

/// Domain-separated SHA-512 hash (`spark::Hash` in `hash.cpp`).
#[derive(Clone)]
pub struct SparkHash {
    state: Sha512,
}

impl SparkHash {
    /// Creates a new domain-separated hash with `label`.
    pub fn new(label: &str) -> Self {
        let mut state = Sha512::new();
        state.update(LABEL_PROTOCOL);
        state.update([HASH_MODE_FUNCTION]);
        state.update((label.len() as u64).to_le_bytes());
        state.update(label.as_bytes());
        Self { state }
    }

    /// Includes a serialized data buffer prefixed by its 8-byte little-endian length.
    pub fn include(&mut self, data: &[u8]) {
        self.state.update((data.len() as u64).to_le_bytes());
        self.state.update(data);
    }

    /// Encodes consensus data once into a zeroizing temporary buffer and hashes its length
    /// prefix followed by the encoded bytes, avoiding double-pass point inversions (`to_bytes()`).
    pub(crate) fn include_stream(
        &mut self,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<(), EncodeError>,
    ) {
        let mut buf = Zeroizing::new(Vec::with_capacity(512));
        let _ = encode(&mut buf);
        self.include(&buf);
    }

    /// Finalizes to the full 64-byte SHA-512 output.
    pub fn finalize(self) -> [u8; 64] {
        self.state.finalize().into()
    }

    /// Finalizes via counter rejection sampling into a valid secp256k1 [`SparkScalar`].
    pub fn finalize_scalar(self) -> SparkScalar {
        let mut counter = 0u8;
        loop {
            let mut h = self.state.clone();
            h.update([counter]);
            let mut digest: [u8; 64] = h.finalize().into();
            let mut candidate: [u8; 32] = digest[0..32].try_into().unwrap();
            let res = SparkScalar::from_bytes(&candidate);
            digest.zeroize();
            candidate.zeroize();
            if let Ok(scalar) = res {
                return scalar;
            }
            counter = counter.wrapping_add(1);
        }
    }

    /// Finalizes via counter rejection sampling into a valid secp256k1 [`SparkPoint`].
    pub fn finalize_group(self) -> SparkPoint {
        let mut counter = 0u8;
        loop {
            let mut h = self.state.clone();
            h.update([counter]);
            let digest: [u8; 64] = h.finalize().into();
            let mut candidate = [0u8; GROUP_ELEMENT_LEN];
            candidate[0..33].copy_from_slice(&digest[0..33]);
            candidate[33] = 0;
            if let Ok(pt) = SparkPoint::from_bytes(&candidate)
                && !pt.is_identity()
            {
                return pt;
            }
            counter = counter.wrapping_add(1);
        }
    }
}

/// Domain-separated SHA-512 KDF (`spark::KDF` in `kdf.cpp`).
#[derive(Clone)]
pub struct SparkKdf {
    state: Sha512,
    derived_len: usize,
}

impl SparkKdf {
    /// Creates a KDF with `label` producing `derived_len` bytes (`<= 64`).
    pub fn new(label: &str, derived_len: usize) -> Result<Self, SparkError> {
        if derived_len > 64 {
            return Err(SparkError::AeadError(
                "requested KDF output exceeds 64 bytes",
            ));
        }
        let mut state = Sha512::new();
        state.update(LABEL_PROTOCOL);
        state.update([HASH_MODE_KDF]);
        state.update((label.len() as u64).to_le_bytes());
        state.update(label.as_bytes());
        state.update((derived_len as u64).to_le_bytes());
        Ok(Self { state, derived_len })
    }

    /// Includes a serialized data buffer prefixed by its 8-byte little-endian length.
    pub fn include(&mut self, data: &[u8]) {
        self.state.update((data.len() as u64).to_le_bytes());
        self.state.update(data);
    }

    /// Finalizes and truncates to `derived_len` bytes.
    pub fn finalize(self) -> Vec<u8> {
        let mut digest: [u8; 64] = self.state.finalize().into();
        let out = digest[..self.derived_len].to_vec();
        digest.zeroize();
        out
    }

    /// Finalizes directly into a fixed-size stack array without heap allocation,
    /// zeroizing the full 64-byte SHA-512 digest before returning.
    ///
    /// Fails to compile if `N > 64` and panics if `N` does not match the
    /// `derived_len` passed to [`Self::new`].
    pub fn finalize_array<const N: usize>(self) -> [u8; N] {
        const {
            assert!(N <= 64, "SparkKdf output length cannot exceed 64 bytes");
        }
        assert_eq!(
            N, self.derived_len,
            "SparkKdf::finalize_array length N must equal derived_len"
        );
        let mut digest: [u8; 64] = self.state.finalize().into();
        let mut out = [0u8; N];
        out.copy_from_slice(&digest[..N]);
        digest.zeroize();
        out
    }
}

/// Derives a uniform secp256k1 generator from `label` (`SparkUtils::hash_generator`).
pub fn hash_generator(label: &str) -> SparkPoint {
    let mut base = Sha512::new();
    base.update(LABEL_PROTOCOL);
    base.update([HASH_MODE_GROUP_GENERATOR]);
    base.update(label.as_bytes());

    let mut counter = 0u8;
    loop {
        let mut h = base.clone();
        h.update([counter]);
        let digest: [u8; 64] = h.finalize().into();
        let mut candidate = [0u8; GROUP_ELEMENT_LEN];
        candidate[0..33].copy_from_slice(&digest[0..33]);
        candidate[33] = 0;
        if let Ok(pt) = SparkPoint::from_bytes(&candidate)
            && !pt.is_identity()
        {
            return pt;
        }
        counter = counter.wrapping_add(1);
    }
}

/// `H_div(d)` — hashes an encrypted diversifier `d` (16 bytes) to a curve point.
pub fn hash_div(d: &[u8]) -> SparkPoint {
    let mut h = SparkHash::new("DIV");
    if d.len() < 0xfd && d.len() <= 63 {
        let mut buf = [0u8; 64];
        buf[0] = d.len() as u8;
        buf[1..=d.len()].copy_from_slice(d);
        h.include(&buf[..=d.len()]);
    } else {
        let mut stream = Vec::with_capacity(1 + d.len());
        let _ = encode_bytes(d, &mut stream);
        h.include(&stream);
    }
    h.finalize_group()
}

/// `H_Q2(s1, i)` — hashes `(s1, i)` into a scalar.
pub fn hash_q2(s1: SparkScalar, i: SparkScalar) -> SparkScalar {
    let mut stream = [0u8; 64];
    stream[..32].copy_from_slice(&s1.to_bytes());
    stream[32..].copy_from_slice(&i.to_bytes());
    let mut h = SparkHash::new("Q2");
    h.include(&stream);
    stream.zeroize();
    h.finalize_scalar()
}

/// `H_k(k)` — hashes coin nonce `k` into a scalar.
pub fn hash_k(k: SparkScalar) -> SparkScalar {
    let mut bytes = k.to_bytes();
    let mut h = SparkHash::new("K");
    h.include(&bytes);
    bytes.zeroize();
    h.finalize_scalar()
}

/// `H_ser(k, serial_context)` — hashes nonce `k` and `serial_context` into a scalar
/// directly into SHA-512 without allocating an intermediate heap buffer.
pub fn hash_ser(k: SparkScalar, serial_context: &[u8]) -> SparkScalar {
    let mut k_bytes = k.to_bytes();
    let (cs_buf, cs_len) = encode_compact_size_stack(serial_context.len() as u64);
    let total_len = k_bytes.len() + cs_len + serial_context.len();
    let mut h = SparkHash::new("SER");
    h.state.update((total_len as u64).to_le_bytes());
    h.state.update(k_bytes);
    h.state.update(&cs_buf[..cs_len]);
    h.state.update(serial_context);
    k_bytes.zeroize();
    h.finalize_scalar()
}

#[inline]
fn encode_compact_size_stack(n: u64) -> ([u8; 9], usize) {
    let mut out = [0u8; 9];
    if n < 0xfd {
        out[0] = n as u8;
        (out, 1)
    } else if n <= 0xffff {
        out[0] = 0xfd;
        out[1..3].copy_from_slice(&(n as u16).to_le_bytes());
        (out, 3)
    } else if n <= 0xffff_ffff {
        out[0] = 0xfe;
        out[1..5].copy_from_slice(&(n as u32).to_le_bytes());
        (out, 5)
    } else {
        out[0] = 0xff;
        out[1..9].copy_from_slice(&n.to_le_bytes());
        (out, 9)
    }
}

/// `H_val(k)` — hashes nonce `k` into a value commitment blinding scalar.
pub fn hash_val(k: SparkScalar) -> SparkScalar {
    let mut bytes = k.to_bytes();
    let mut h = SparkHash::new("VAL");
    h.include(&bytes);
    bytes.zeroize();
    h.finalize_scalar()
}

/// `H_ser1(s, D)` — hashes `(s, D)` into a serial re-randomization scalar.
pub fn hash_ser1(s: SparkScalar, d_point: SparkPoint) -> SparkScalar {
    let mut stream = [0u8; 32 + GROUP_ELEMENT_LEN];
    stream[..32].copy_from_slice(&s.to_bytes());
    stream[32..].copy_from_slice(&d_point.to_bytes());
    let mut h = SparkHash::new("SER1");
    h.include(&stream);
    stream.zeroize();
    h.finalize_scalar()
}

/// `H_val1(s, D)` — hashes `(s, D)` into a value re-randomization scalar.
pub fn hash_val1(s: SparkScalar, d_point: SparkPoint) -> SparkScalar {
    let mut stream = [0u8; 32 + GROUP_ELEMENT_LEN];
    stream[..32].copy_from_slice(&s.to_bytes());
    stream[32..].copy_from_slice(&d_point.to_bytes());
    let mut h = SparkHash::new("VAL1");
    h.include(&stream);
    stream.zeroize();
    h.finalize_scalar()
}

/// Derives the 32-byte AES-256 key for diversifier encryption (`SparkUtils::kdf_diversifier`).
pub fn kdf_diversifier(s1: SparkScalar) -> [u8; AES256_KEY_SIZE] {
    let mut kdf = SparkKdf::new("DIVERSIFIER", AES256_KEY_SIZE).expect("32 <= 64");
    let mut bytes = s1.to_bytes();
    kdf.include(&bytes);
    bytes.zeroize();
    kdf.finalize_array()
}

/// Derives the 32-byte ChaCha20-Poly1305 key from pre-serialized 34-byte `prekey` bytes.
pub(crate) fn kdf_aead_bytes(prekey_bytes: &[u8; GROUP_ELEMENT_LEN]) -> [u8; AEAD_KEY_SIZE] {
    let mut kdf = SparkKdf::new("AEAD", AEAD_KEY_SIZE).expect("32 <= 64");
    kdf.include(prekey_bytes);
    kdf.finalize_array()
}

/// Derives the 32-byte ChaCha20-Poly1305 key for AEAD (`SparkUtils::kdf_aead`).
pub fn kdf_aead(prekey: SparkPoint) -> [u8; AEAD_KEY_SIZE] {
    let mut bytes = prekey.to_bytes();
    let out = kdf_aead_bytes(&bytes);
    bytes.zeroize();
    out
}

/// Pre-initialized `COMMIT_AEAD` KDF prefix so batch coin identification avoids
/// re-hashing the constant domain header on every coin.
#[derive(Clone)]
pub(crate) struct CommitAeadHasher {
    base: SparkKdf,
}

impl CommitAeadHasher {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            base: SparkKdf::new("COMMIT_AEAD", AEAD_COMMIT_SIZE).expect("32 <= 64"),
        }
    }

    #[inline]
    pub(crate) fn commit(&self, prekey_bytes: &[u8; GROUP_ELEMENT_LEN]) -> [u8; AEAD_COMMIT_SIZE] {
        let mut kdf = self.base.clone();
        kdf.include(prekey_bytes);
        kdf.finalize_array()
    }
}

/// Derives the 32-byte AEAD key commitment from pre-serialized 34-byte `prekey` bytes.
pub(crate) fn commit_aead_bytes(prekey_bytes: &[u8; GROUP_ELEMENT_LEN]) -> [u8; AEAD_COMMIT_SIZE] {
    CommitAeadHasher::new().commit(prekey_bytes)
}

/// Derives the 32-byte AEAD key commitment (`SparkUtils::commit_aead`).
pub fn commit_aead(prekey: SparkPoint) -> [u8; AEAD_COMMIT_SIZE] {
    let mut bytes = prekey.to_bytes();
    let out = commit_aead_bytes(&bytes);
    bytes.zeroize();
    out
}

/// Expands an AES-256 cipher from a diversifier key for reuse across batch coin scans.
pub(crate) fn diversifier_cipher(key: &[u8; AES256_KEY_SIZE]) -> Aes256 {
    Aes256::new(key.into())
}

/// Decrypts a 16-byte encrypted diversifier using a pre-expanded `Aes256` cipher.
pub(crate) fn diversifier_decrypt_with_cipher(
    cipher: &Aes256,
    d: &[u8; AES_BLOCK_SIZE],
) -> Result<u64, SparkError> {
    let mut block = *d;
    cipher.decrypt_block((&mut block).into());
    let res = if block[8..16] == [8u8; 8] {
        Ok(u64::from_le_bytes(block[0..8].try_into().unwrap()))
    } else {
        Err(SparkError::InvalidDiversifier)
    };
    block.zeroize();
    res
}

/// Encrypts a `u64` diversifier using AES-256-CBC with zero IV and PKCS#7 padding
/// (single 16-byte block: `i.to_le_bytes() || [8u8; 8]`), matching `SparkUtils::diversifier_encrypt`.
pub fn diversifier_encrypt(key: &[u8; AES256_KEY_SIZE], i: u64) -> [u8; AES_BLOCK_SIZE] {
    let cipher = Aes256::new(key.into());
    let mut block = [8u8; AES_BLOCK_SIZE];
    block[0..8].copy_from_slice(&i.to_le_bytes());
    cipher.encrypt_block((&mut block).into());
    block
}

/// Decrypts a 16-byte encrypted diversifier using AES-256-CBC with zero IV and
/// PKCS#7 padding check, matching `SparkUtils::diversifier_decrypt`.
pub fn diversifier_decrypt(
    key: &[u8; AES256_KEY_SIZE],
    d: &[u8; AES_BLOCK_SIZE],
) -> Result<u64, SparkError> {
    let cipher = diversifier_cipher(key);
    diversifier_decrypt_with_cipher(&cipher, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diversifier_aes_roundtrip() {
        let key = kdf_diversifier(SparkScalar::from_u64(42));
        let enc = diversifier_encrypt(&key, 12_345);
        assert_eq!(diversifier_decrypt(&key, &enc).unwrap(), 12_345);
        let mut bad = enc;
        bad[0] ^= 1;
        assert_eq!(
            diversifier_decrypt(&key, &bad),
            Err(SparkError::InvalidDiversifier)
        );
    }

    #[test]
    fn generator_derivation_is_deterministic_and_non_identity() {
        let f = hash_generator("F");
        let h = hash_generator("H");
        let u = hash_generator("U");
        assert!(!f.is_identity());
        assert!(!h.is_identity());
        assert!(!u.is_identity());
        assert_ne!(f, h);
        assert_ne!(h, u);
        assert_eq!(f, hash_generator("F"));
    }
}
