//! Key-committing ChaCha20-Poly1305 AEAD matching `src/libspark/aead.h` and `aead.cpp`.

use alloc::vec::Vec;

use crate::primitives::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, MAX_VEC_SIZE, Read, Write,
    decode_bytes_bounded, encode_bytes,
};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use zeroize::Zeroize;

use crate::spark::error::SparkError;
use crate::spark::group::{GROUP_ELEMENT_LEN, SparkPoint};
use crate::spark::hash::{AEAD_COMMIT_SIZE, AEAD_TAG_SIZE, commit_aead_bytes, kdf_aead_bytes};

/// Ciphertext, authentication tag, and key commitment (`spark::AEADEncryptedData`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AeadEncryptedData {
    /// Encrypted payload bytes.
    pub ciphertext: Vec<u8>,
    /// 16-byte Poly1305 authentication tag.
    pub tag: [u8; AEAD_TAG_SIZE],
    /// 32-byte key commitment (`commit_aead(prekey)`).
    pub key_commitment: [u8; AEAD_COMMIT_SIZE],
}

impl Encodable for AeadEncryptedData {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = encode_bytes(&self.ciphertext, writer)?;
        n += encode_bytes(&self.tag, writer)?;
        n += encode_bytes(&self.key_commitment, writer)?;
        Ok(n)
    }
}

fn decode_fixed_bytes<const N: usize, R: Read + ?Sized>(
    reader: &mut R,
    err_msg: &'static str,
) -> Result<[u8; N], EncodeError> {
    let len = CompactSize::consensus_decode(reader)?.0;
    if len > MAX_VEC_SIZE as u64 {
        return Err(EncodeError::OversizedVector { len });
    }
    if len != N as u64 {
        return Err(EncodeError::InvalidData(err_msg));
    }
    let mut out = [0u8; N];
    reader.read_exact(&mut out)?;
    Ok(out)
}

/// Maximum ciphertext size permitted when decoding standalone [`AeadEncryptedData`]
/// (Spark coin ciphertexts with `memo_bytes <= 251` are at most `311` bytes).
pub const MAX_AEAD_CIPHERTEXT_LEN: usize = 1024;

impl Decodable for AeadEncryptedData {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let ciphertext = decode_bytes_bounded(reader, MAX_AEAD_CIPHERTEXT_LEN)?;
        let tag = decode_fixed_bytes::<AEAD_TAG_SIZE, _>(reader, "bad AEAD tag size")?;
        let key_commitment =
            decode_fixed_bytes::<AEAD_COMMIT_SIZE, _>(reader, "bad AEAD key commitment size")?;
        Ok(Self {
            ciphertext,
            tag,
            key_commitment,
        })
    }
}

impl AeadEncryptedData {
    /// Decodes an [`AeadEncryptedData`] checking the exact expected `ciphertext` length
    /// before allocating or reading ciphertext bytes from `reader`.
    pub(crate) fn decode_with_exact_ciphertext_len<R: Read + ?Sized>(
        reader: &mut R,
        exact_len: usize,
    ) -> Result<Self, EncodeError> {
        let len = CompactSize::consensus_decode(reader)?.0;
        if len > MAX_VEC_SIZE as u64 {
            return Err(EncodeError::OversizedVector { len });
        }
        if len != exact_len as u64 {
            return Err(EncodeError::InvalidData("bad Spark coin ciphertext length"));
        }
        let ciphertext = reader.read_vec(exact_len)?;
        let tag = decode_fixed_bytes::<AEAD_TAG_SIZE, _>(reader, "bad AEAD tag size")?;
        let key_commitment =
            decode_fixed_bytes::<AEAD_COMMIT_SIZE, _>(reader, "bad AEAD key commitment size")?;
        Ok(Self {
            ciphertext,
            tag,
            key_commitment,
        })
    }
}

/// Encrypts `plaintext` using ChaCha20-Poly1305 with a zero nonce (safe in Spark
/// because every ephemeral `prekey` is unique) and attaches a 32-byte key commitment.
pub fn aead_encrypt(
    prekey: SparkPoint,
    associated_data: &[u8],
    plaintext: &[u8],
) -> AeadEncryptedData {
    let mut prekey_bytes = prekey.to_bytes();
    let mut key = kdf_aead_bytes(&prekey_bytes);
    let key_commitment = commit_aead_bytes(&prekey_bytes);
    prekey_bytes.zeroize();

    let cipher = ChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let nonce = Nonce::from([0u8; 12]);
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(&nonce, associated_data, (&mut buffer[..]).into())
        .expect("ChaCha20-Poly1305 encryption is infallible for valid inputs");

    AeadEncryptedData {
        ciphertext: buffer,
        tag: tag.into(),
        key_commitment,
    }
}

/// Verifies the key commitment and decrypts `data` using ChaCha20-Poly1305.
pub fn aead_decrypt_and_verify(
    prekey: SparkPoint,
    associated_data: &[u8],
    data: &AeadEncryptedData,
) -> Result<Vec<u8>, SparkError> {
    let mut prekey_bytes = prekey.to_bytes();
    let res = aead_decrypt_and_verify_bytes(&prekey_bytes, associated_data, data);
    prekey_bytes.zeroize();
    res
}

/// Verifies the key commitment and decrypts `data` from pre-serialized `prekey` bytes,
/// avoiding redundant projective-to-affine field inversions.
pub(crate) fn aead_decrypt_and_verify_bytes(
    prekey_bytes: &[u8; GROUP_ELEMENT_LEN],
    associated_data: &[u8],
    data: &AeadEncryptedData,
) -> Result<Vec<u8>, SparkError> {
    let expected_commitment = commit_aead_bytes(prekey_bytes);
    if expected_commitment != data.key_commitment {
        return Err(SparkError::AeadError("bad AEAD key commitment"));
    }

    let mut key = kdf_aead_bytes(prekey_bytes);
    let cipher = ChaCha20Poly1305::new((&key).into());
    key.zeroize();

    let nonce = Nonce::from([0u8; 12]);
    let mut buffer = data.ciphertext.clone();
    let tag = Tag::from(data.tag);
    cipher
        .decrypt_inout_detached(&nonce, associated_data, (&mut buffer[..]).into(), &tag)
        .map_err(|_| SparkError::AeadError("AEAD authentication failed"))?;

    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spark::scalar::SparkScalar;

    #[test]
    fn aead_encrypt_decrypt_roundtrip() {
        let prekey = SparkPoint::GENERATOR * SparkScalar::from_u64(99);
        let aad = b"Mint coin data";
        let pt = b"secret spark coin payload";

        let enc = aead_encrypt(prekey, aad, pt);
        let dec = aead_decrypt_and_verify(prekey, aad, &enc).unwrap();
        assert_eq!(dec, pt);

        // Wrong prekey fails key commitment check.
        let wrong = SparkPoint::GENERATOR * SparkScalar::from_u64(100);
        assert!(aead_decrypt_and_verify(wrong, aad, &enc).is_err());

        // Wrong AAD fails authentication tag check.
        assert!(aead_decrypt_and_verify(prekey, b"Wrong AAD", &enc).is_err());
    }

    #[test]
    fn aead_decode_rejects_bad_fixed_field_lengths_immediately() {
        use crate::primitives::encoding::serialize;

        // Valid empty ciphertext, then declared 17-byte tag with no tag bytes following.
        let mut bad_tag = serialize(&CompactSize(0));
        bad_tag.extend_from_slice(&serialize(&CompactSize(17)));
        let mut cur = bad_tag.as_slice();
        assert_eq!(
            AeadEncryptedData::consensus_decode(&mut cur),
            Err(EncodeError::InvalidData("bad AEAD tag size"))
        );

        // Declared tag > MAX_VEC_SIZE preserves OversizedVector error variant.
        let mut huge_tag = serialize(&CompactSize(0));
        huge_tag.extend_from_slice(&serialize(&CompactSize((MAX_VEC_SIZE + 1) as u64)));
        let mut cur = huge_tag.as_slice();
        assert_eq!(
            AeadEncryptedData::consensus_decode(&mut cur),
            Err(EncodeError::OversizedVector {
                len: (MAX_VEC_SIZE + 1) as u64
            })
        );

        // Valid empty ciphertext + 16-byte tag, then declared 33-byte key commitment with no bytes.
        let mut bad_commit = serialize(&CompactSize(0));
        bad_commit.extend_from_slice(&serialize(&CompactSize(AEAD_TAG_SIZE as u64)));
        bad_commit.extend_from_slice(&[0u8; AEAD_TAG_SIZE]);
        bad_commit.extend_from_slice(&serialize(&CompactSize(33)));
        let mut cur = bad_commit.as_slice();
        assert_eq!(
            AeadEncryptedData::consensus_decode(&mut cur),
            Err(EncodeError::InvalidData("bad AEAD key commitment size"))
        );
    }
}
