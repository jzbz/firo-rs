//! Spark coin representation, AEAD recipient encryption, identification, and
//! serial/tag recovery matching `src/libspark/coin.h` and `coin.cpp`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hashes::{Sha256dEngine, Uint256};
use crate::primitives::encoding::{
    Decodable, Encodable, EncodeError, Read, Write, decode_bytes, deserialize, encode_bytes,
    serialize,
};

use crate::spark::aead::{AeadEncryptedData, aead_decrypt_and_verify_bytes, aead_encrypt};
use crate::spark::error::SparkError;
use crate::spark::group::{GROUP_ELEMENT_LEN, SparkPoint};
use crate::spark::hash::{
    AES_BLOCK_SIZE, CommitAeadHasher, diversifier_cipher, diversifier_decrypt_with_cipher,
    hash_div, hash_k, hash_q2, hash_ser, hash_val, kdf_diversifier,
};
use crate::spark::keys::{FullViewKey, IncomingViewKey, SparkAddress};
use crate::spark::params::Params;
use crate::spark::scalar::{SCALAR_LEN, SparkScalar};

/// Coin generated in a transparent-to-Spark mint transaction (`COIN_TYPE_MINT = 0`).
pub const COIN_TYPE_MINT: u8 = 0;

/// Coin generated in a Spark spend transaction (`COIN_TYPE_SPEND = 1`).
pub const COIN_TYPE_SPEND: u8 = 1;

/// Type discriminator of a Spark [`Coin`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CoinType {
    /// Minted from transparent funds (value `v` is public).
    Mint = COIN_TYPE_MINT,
    /// Produced by a Spark spend (value `v` is confidential inside `r_`).
    Spend = COIN_TYPE_SPEND,
}

impl CoinType {
    /// Converts a wire byte to [`CoinType`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            COIN_TYPE_MINT => Some(Self::Mint),
            COIN_TYPE_SPEND => Some(Self::Spend),
            _ => None,
        }
    }
}

/// Decrypted coin fields recovered by an [`IncomingViewKey`] (`IdentifiedCoinData`).
///
/// Zeroizes the blinding scalar `k` and memo on drop, and redacts both `k` and
/// `memo` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IdentifiedCoinData {
    /// Decrypted diversifier index `i`.
    pub i: u64,
    /// 16-byte encrypted diversifier `d`.
    pub d: [u8; AES_BLOCK_SIZE],
    /// Coin value in satoshis.
    pub v: u64,
    /// Coin blinding nonce `k`.
    pub k: SparkScalar,
    /// Lossy UTF-8 rendering of the decrypted memo (for display; non-UTF-8 bytes
    /// are preserved losslessly in [`Self::memo_bytes`] without failing coin identification).
    pub memo: String,
    /// Exact raw memo bytes decrypted from the coin (up to `params.memo_bytes`),
    /// matching `DecodeMemoOrThrow` in Firo Core `src/libspark/coin.cpp`.
    pub memo_bytes: Vec<u8>,
}

impl fmt::Debug for IdentifiedCoinData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifiedCoinData")
            .field("i", &self.i)
            .field("v", &self.v)
            .field("k", &"[REDACTED]")
            .field("memo", &"[REDACTED]")
            .field("memo_bytes", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Serial number and linking tag recovered by a [`FullViewKey`] (`RecoveredCoinData`).
///
/// Zeroizes the secret serial scalar `s` on drop and redacts `s` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveredCoinData {
    /// Coin serial scalar `s`.
    pub s: SparkScalar,
    /// Linking tag point `T = (U - D) * s^-1`.
    #[zeroize(skip)]
    pub tag: SparkPoint,
}

impl fmt::Debug for RecoveredCoinData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveredCoinData")
            .field("s", &"[REDACTED]")
            .field("tag", &self.tag)
            .finish()
    }
}

/// Encrypted recipient payload for [`CoinType::Mint`].
#[derive(Zeroize, ZeroizeOnDrop)]
struct MintCoinRecipientData {
    d: [u8; AES_BLOCK_SIZE],
    k: SparkScalar,
    padded_memo: Vec<u8>,
}

impl Encodable for MintCoinRecipientData {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = encode_bytes(&self.d, writer)?;
        n += self.k.consensus_encode(writer)?;
        n += encode_bytes(&self.padded_memo, writer)?;
        Ok(n)
    }
}

impl Decodable for MintCoinRecipientData {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let d_vec = decode_bytes(reader)?;
        if d_vec.len() != AES_BLOCK_SIZE {
            return Err(EncodeError::InvalidData("bad encrypted diversifier length"));
        }
        let k = SparkScalar::consensus_decode(reader)?;
        let padded_memo = decode_bytes(reader)?;
        Ok(Self {
            d: d_vec.try_into().unwrap(),
            k,
            padded_memo,
        })
    }
}

/// Encrypted recipient payload for [`CoinType::Spend`].
#[derive(Zeroize, ZeroizeOnDrop)]
struct SpendCoinRecipientData {
    v: u64,
    d: [u8; AES_BLOCK_SIZE],
    k: SparkScalar,
    padded_memo: Vec<u8>,
}

impl Encodable for SpendCoinRecipientData {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.v.consensus_encode(writer)?;
        n += encode_bytes(&self.d, writer)?;
        n += self.k.consensus_encode(writer)?;
        n += encode_bytes(&self.padded_memo, writer)?;
        Ok(n)
    }
}

impl Decodable for SpendCoinRecipientData {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let v = u64::consensus_decode(reader)?;
        let d_vec = decode_bytes(reader)?;
        if d_vec.len() != AES_BLOCK_SIZE {
            return Err(EncodeError::InvalidData("bad encrypted diversifier length"));
        }
        let k = SparkScalar::consensus_decode(reader)?;
        let padded_memo = decode_bytes(reader)?;
        Ok(Self {
            v,
            d: d_vec.try_into().unwrap(),
            k,
            padded_memo,
        })
    }
}

fn decode_memo_bytes(padded_memo: &[u8], max_memo: usize) -> Result<Vec<u8>, SparkError> {
    if padded_memo.len() != max_memo + 1 {
        return Err(SparkError::InvalidCoin("invalid padded memo length"));
    }
    let memo_len = usize::from(padded_memo[0]);
    if memo_len > max_memo {
        return Err(SparkError::InvalidCoin("memo length exceeds maximum"));
    }
    Ok(padded_memo[1..=memo_len].to_vec())
}

/// A Spark coin (`spark::Coin` in `src/libspark/coin.h`).
#[derive(Debug, Clone)]
pub struct Coin {
    /// Coin type (`Mint` or `Spend`).
    pub coin_type: CoinType,
    /// Serial commitment `S = H_ser(k, serial_context)*F + Q2`.
    pub s: SparkPoint,
    /// Recovery key `K = H_k(k) * H_div(d)`.
    pub k: SparkPoint,
    /// Value commitment `C = v*G + H_val(k)*H`.
    pub c: SparkPoint,
    /// AEAD-encrypted recipient data (`r_`).
    pub r_encrypted: AeadEncryptedData,
    /// Public coin value (serialized only when `coin_type == CoinType::Mint`).
    pub v: u64,
    /// Serial context binding this coin to its producing transaction (not serialized).
    pub serial_context: Vec<u8>,
}

impl PartialEq for Coin {
    fn eq(&self, other: &Self) -> bool {
        // Matches `Coin::operator==` in coin.cpp (compares S, K, C, and r_).
        self.s == other.s
            && self.k == other.k
            && self.c == other.c
            && self.r_encrypted == other.r_encrypted
    }
}

impl Eq for Coin {}

impl Coin {
    /// Expected AEAD ciphertext length for a mint coin with `memo_bytes`.
    #[inline]
    pub const fn expected_mint_ciphertext_len(memo_bytes: usize) -> usize {
        (1 + AES_BLOCK_SIZE) + SCALAR_LEN + (1 + memo_bytes + 1)
    }

    /// Expected AEAD ciphertext length for a spend coin with `memo_bytes`.
    #[inline]
    pub const fn expected_spend_ciphertext_len(memo_bytes: usize) -> usize {
        8 + (1 + AES_BLOCK_SIZE) + SCALAR_LEN + (1 + memo_bytes + 1)
    }

    /// Constructs a new Spark [`Coin`] for `address` with value `v`, nonce `nonce_k`,
    /// UTF-8 `memo` (up to `params.memo_bytes`), and `serial_context`.
    pub fn new(
        params: &Params,
        coin_type: CoinType,
        nonce_k: SparkScalar,
        address: &SparkAddress,
        v: u64,
        memo: &str,
        serial_context: Vec<u8>,
    ) -> Result<Self, SparkError> {
        Self::new_with_memo_bytes(
            params,
            coin_type,
            nonce_k,
            address,
            v,
            memo.as_bytes(),
            serial_context,
        )
    }

    /// Constructs a new Spark [`Coin`] carrying arbitrary raw `memo_bytes` (up to
    /// `params.memo_bytes`), matching Firo Core `spark::Coin::Coin`.
    pub fn new_with_memo_bytes(
        params: &Params,
        coin_type: CoinType,
        nonce_k: SparkScalar,
        address: &SparkAddress,
        v: u64,
        memo_bytes: &[u8],
        serial_context: Vec<u8>,
    ) -> Result<Self, SparkError> {
        let (coin, mut hv, _) = Self::new_with_value_blind_bytes(
            params,
            coin_type,
            nonce_k,
            address,
            v,
            memo_bytes,
            serial_context,
        )?;
        hv.zeroize();
        Ok(coin)
    }

    /// Constructs a new Spark [`Coin`] and returns `(coin, hash_val(nonce_k), params.h * hash_val(nonce_k))`
    /// so callers such as [`MintTransaction`](crate::spark::MintTransaction) do not recompute `hash_val`
    /// or `params.h * hash_val(nonce_k)`.
    pub(crate) fn new_with_value_blind(
        params: &Params,
        coin_type: CoinType,
        nonce_k: SparkScalar,
        address: &SparkAddress,
        v: u64,
        memo: &str,
        serial_context: Vec<u8>,
    ) -> Result<(Self, SparkScalar, SparkPoint), SparkError> {
        Self::new_with_value_blind_bytes(
            params,
            coin_type,
            nonce_k,
            address,
            v,
            memo.as_bytes(),
            serial_context,
        )
    }

    fn new_with_value_blind_bytes(
        params: &Params,
        coin_type: CoinType,
        nonce_k: SparkScalar,
        address: &SparkAddress,
        v: u64,
        memo_bytes: &[u8],
        serial_context: Vec<u8>,
    ) -> Result<(Self, SparkScalar, SparkPoint), SparkError> {
        if address.q1.is_identity() || address.q2.is_identity() {
            return Err(SparkError::InvalidAddress(
                "Spark address contains identity point",
            ));
        }
        if params.memo_bytes > 251 {
            return Err(SparkError::InvalidCoin("memo_bytes exceeds 251"));
        }
        if memo_bytes.len() > params.memo_bytes {
            return Err(SparkError::InvalidCoin("memo exceeds maximum length"));
        }

        let mut hk = hash_k(nonce_k);
        let hv = hash_val(nonce_k);
        let h_hv = params.h * hv;
        let k_point = hash_div(&address.d) * hk;
        let mut h_ser = hash_ser(nonce_k, &serial_context);
        let s_point = params.f * h_ser + address.q2;
        h_ser.zeroize();
        let c_point = params.g * SparkScalar::from_u64(v) + h_hv;

        let mut padded_memo = Vec::with_capacity(1 + params.memo_bytes);
        padded_memo.push(memo_bytes.len() as u8);
        padded_memo.extend_from_slice(memo_bytes);
        padded_memo.resize(1 + params.memo_bytes, 0u8);

        let prekey = address.q1 * hk;
        hk.zeroize();
        let r_encrypted = match coin_type {
            CoinType::Mint => {
                let rec = MintCoinRecipientData {
                    d: address.d,
                    k: nonce_k,
                    padded_memo,
                };
                let pt = Zeroizing::new(serialize(&rec));
                aead_encrypt(prekey, b"Mint coin data", &pt)
            }
            CoinType::Spend => {
                let rec = SpendCoinRecipientData {
                    v,
                    d: address.d,
                    k: nonce_k,
                    padded_memo,
                };
                let pt = Zeroizing::new(serialize(&rec));
                aead_encrypt(prekey, b"Spend coin data", &pt)
            }
        };

        Ok((
            Self {
                coin_type,
                s: s_point,
                k: k_point,
                c: c_point,
                r_encrypted,
                v: match coin_type {
                    CoinType::Mint => v,
                    CoinType::Spend => 0,
                },
                serial_context,
            },
            hv,
            h_hv,
        ))
    }

    /// Attempts to decrypt and validate this coin using `ivk` (`Coin::identify`).
    pub fn identify(
        &self,
        params: &Params,
        ivk: &IncomingViewKey,
    ) -> Result<IdentifiedCoinData, SparkError> {
        if self.k.is_identity() {
            return Err(SparkError::AeadError("identity coin recovery key"));
        }
        let prekey = self.k * ivk.s1();
        let mut prekey_bytes = prekey.to_bytes();
        let res = self.identify_with_prekey_bytes(params, ivk, &prekey_bytes, None);
        prekey_bytes.zeroize();
        res
    }

    fn identify_with_prekey_bytes(
        &self,
        params: &Params,
        ivk: &IncomingViewKey,
        prekey_bytes: &[u8; GROUP_ELEMENT_LEN],
        div_cipher: Option<&aes::Aes256>,
    ) -> Result<IdentifiedCoinData, SparkError> {
        if params.memo_bytes > 251 {
            return Err(SparkError::InvalidCoin("memo_bytes exceeds 251"));
        }
        let (d, v, nonce_k, padded_memo) = match self.coin_type {
            CoinType::Mint => {
                let pt = Zeroizing::new(aead_decrypt_and_verify_bytes(
                    prekey_bytes,
                    b"Mint coin data",
                    &self.r_encrypted,
                )?);
                let mut rec: MintCoinRecipientData = deserialize(&pt)?;
                (
                    rec.d,
                    self.v,
                    rec.k,
                    Zeroizing::new(core::mem::take(&mut rec.padded_memo)),
                )
            }
            CoinType::Spend => {
                let pt = Zeroizing::new(aead_decrypt_and_verify_bytes(
                    prekey_bytes,
                    b"Spend coin data",
                    &self.r_encrypted,
                )?);
                let mut rec: SpendCoinRecipientData = deserialize(&pt)?;
                (
                    rec.d,
                    rec.v,
                    rec.k,
                    Zeroizing::new(core::mem::take(&mut rec.padded_memo)),
                )
            }
        };

        let memo_bytes = decode_memo_bytes(&padded_memo, params.memo_bytes)?;
        let memo = String::from_utf8_lossy(&memo_bytes).into_owned();

        // Validate recovery key K, value commitment C, and serial commitment S.
        let mut hk = hash_k(nonce_k);
        let k_ok = hash_div(&d) * hk == self.k;
        hk.zeroize();
        if !k_ok {
            return Err(SparkError::InvalidCoin("recovery key K mismatch"));
        }
        let mut hv = hash_val(nonce_k);
        let c_ok =
            SparkPoint::lincomb2_ct(params.g, SparkScalar::from_u64(v), params.h, hv) == self.c;
        hv.zeroize();
        if !c_ok {
            return Err(SparkError::InvalidCoin("value commitment C mismatch"));
        }
        let i = match div_cipher {
            Some(cipher) => diversifier_decrypt_with_cipher(cipher, &d)?,
            None => ivk.get_diversifier(&d)?,
        };
        let mut s_exp =
            hash_ser(nonce_k, &self.serial_context) + hash_q2(ivk.s1(), SparkScalar::from_u64(i));
        let expected_s = params.f * s_exp + ivk.p2();
        s_exp.zeroize();
        if expected_s != self.s {
            return Err(SparkError::InvalidCoin("serial commitment S mismatch"));
        }

        Ok(IdentifiedCoinData {
            i,
            d,
            v,
            k: nonce_k,
            memo,
            memo_bytes,
        })
    }

    /// Scans a slice of [`Coin`]s with `ivk`, returning `(index, IdentifiedCoinData)` for every
    /// coin addressed to `ivk` in ascending index order.
    ///
    /// Processes coins in 64-coin chunks using constant-time Montgomery batch normalization,
    /// hoisted `COMMIT_AEAD` KDF prefix state, and pre-expanded AES-256 diversifier cipher,
    /// distributing chunks across `rayon` workers when the `parallel` crate feature is enabled.
    pub fn identify_batch(
        coins: &[Self],
        params: &Params,
        ivk: &IncomingViewKey,
    ) -> Vec<(usize, IdentifiedCoinData)> {
        const CHUNK: usize = 64;
        if coins.is_empty() {
            return Vec::new();
        }
        let s1 = ivk.s1();
        let commit_hasher = CommitAeadHasher::new();
        let div_key = Zeroizing::new(kdf_diversifier(s1));
        let div_cipher = diversifier_cipher(&div_key);

        let identify_chunk = |(chunk_idx, chunk): (usize, &[Self])| {
            let mut prekeys = [SparkPoint::IDENTITY; CHUNK];
            for (dst, coin) in prekeys.iter_mut().zip(chunk.iter()) {
                if !coin.k.is_identity() {
                    *dst = coin.k * s1;
                }
            }
            let mut prekey_bytes = [[0u8; GROUP_ELEMENT_LEN]; CHUNK];
            SparkPoint::batch_to_bytes_ct(&prekeys[..chunk.len()], &mut prekey_bytes);

            let base_idx = chunk_idx * CHUNK;
            let mut local = Vec::new();
            for (i, coin) in chunk.iter().enumerate() {
                if !coin.k.is_identity()
                    && commit_hasher.commit(&prekey_bytes[i]) == coin.r_encrypted.key_commitment
                    && let Ok(id) = coin.identify_with_prekey_bytes(
                        params,
                        ivk,
                        &prekey_bytes[i],
                        Some(&div_cipher),
                    )
                {
                    local.push((base_idx + i, id));
                }
                prekey_bytes[i].zeroize();
            }
            local
        };

        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            let mut found: Vec<(usize, IdentifiedCoinData)> = coins
                .par_chunks(CHUNK)
                .enumerate()
                .flat_map(identify_chunk)
                .collect();
            found.sort_unstable_by_key(|(idx, _)| *idx);
            found
        }
        #[cfg(not(feature = "parallel"))]
        {
            coins
                .chunks(CHUNK)
                .enumerate()
                .flat_map(identify_chunk)
                .collect()
        }
    }

    /// Recovers the coin serial scalar `s` and linking tag `T` using `fvk` (`Coin::recover`).
    pub fn recover(
        &self,
        params: &Params,
        fvk: &FullViewKey,
        data: &IdentifiedCoinData,
    ) -> Result<RecoveredCoinData, SparkError> {
        let s = Zeroizing::new(
            hash_ser(data.k, &self.serial_context)
                + hash_q2(fvk.s1(), SparkScalar::from_u64(data.i))
                + fvk.s2(),
        );
        let mut s_inv = s.invert().ok_or(SparkError::InvalidScalar)?;
        let tag = (params.u - fvk.d_point()) * s_inv;
        s_inv.zeroize();
        Ok(RecoveredCoinData { s: *s, tag })
    }

    /// Computes `Coin::getHash()` (`SHA256d("coin_hash\0" || ser(coin))`).
    pub fn hash(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        // Matches CDataStream << "coin_hash" (const char[10] writes raw 10 bytes including NUL)
        engine.input(b"coin_hash\0");
        let _ = self.consensus_encode(&mut engine);
        Uint256::from(engine.finalize())
    }

    /// Decodes a coin enforcing ciphertext lengths for `memo_bytes` (default `31`).
    pub fn decode_with_memo_bytes<R: Read + ?Sized>(
        reader: &mut R,
        memo_bytes: usize,
    ) -> Result<Self, EncodeError> {
        Self::decode_inner(reader, memo_bytes, false)
    }

    /// Decodes a coin enforcing both exact ciphertext lengths for `memo_bytes` and
    /// canonical 34-byte `SparkPoint` encodings (`SparkPoint::decode_strict`, used for
    /// Spark V2 `OP_SPARKSMINT` outputs).
    pub fn decode_strict_with_memo_bytes<R: Read + ?Sized>(
        reader: &mut R,
        memo_bytes: usize,
    ) -> Result<Self, EncodeError> {
        Self::decode_inner(reader, memo_bytes, true)
    }

    fn decode_inner<R: Read + ?Sized>(
        reader: &mut R,
        memo_bytes: usize,
        strict_points: bool,
    ) -> Result<Self, EncodeError> {
        if memo_bytes > 251 {
            return Err(EncodeError::InvalidData("memo_bytes exceeds 251"));
        }
        let raw_type = u8::consensus_decode(reader)?;
        let coin_type = CoinType::from_u8(raw_type)
            .ok_or(EncodeError::InvalidData("invalid Spark coin type"))?;
        let (s, k, c) = if strict_points {
            (
                SparkPoint::decode_strict(reader)?,
                SparkPoint::decode_strict(reader)?,
                SparkPoint::decode_strict(reader)?,
            )
        } else {
            (
                SparkPoint::consensus_decode(reader)?,
                SparkPoint::consensus_decode(reader)?,
                SparkPoint::consensus_decode(reader)?,
            )
        };
        let expected_len = match coin_type {
            CoinType::Mint => Self::expected_mint_ciphertext_len(memo_bytes),
            CoinType::Spend => Self::expected_spend_ciphertext_len(memo_bytes),
        };
        let r_encrypted =
            AeadEncryptedData::decode_with_exact_ciphertext_len(reader, expected_len)?;

        let v = match coin_type {
            CoinType::Mint => u64::consensus_decode(reader)?,
            CoinType::Spend => 0,
        };

        Ok(Self {
            coin_type,
            s,
            k,
            c,
            r_encrypted,
            v,
            serial_context: Vec::new(),
        })
    }
}

impl Encodable for Coin {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = (self.coin_type as u8).consensus_encode(writer)?;
        n += self.s.consensus_encode(writer)?;
        n += self.k.consensus_encode(writer)?;
        n += self.c.consensus_encode(writer)?;
        n += self.r_encrypted.consensus_encode(writer)?;
        if self.coin_type == CoinType::Mint {
            n += self.v.consensus_encode(writer)?;
        }
        Ok(n)
    }
}

impl Decodable for Coin {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Self::decode_with_memo_bytes(reader, 31)
    }
}

#[cfg(test)]
mod tests {
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;
    use crate::spark::keys::SpendKey;

    #[test]
    fn mint_and_spend_coin_identify_recover_roundtrip() {
        let params = Params::test_params();
        let sk = SpendKey::random(&mut UnwrapErr(SysRng));
        let fvk = sk.full_view_key(&params);
        let ivk = fvk.incoming_view_key();
        let addr = ivk.address(7, &params);
        let ctx = b"tx-context-123".to_vec();

        for coin_type in [CoinType::Mint, CoinType::Spend] {
            let k = SparkScalar::random(&mut UnwrapErr(SysRng));
            let coin = Coin::new(
                &params,
                coin_type,
                k,
                &addr,
                500_000_000,
                "hello spark",
                ctx.clone(),
            )
            .unwrap();

            let raw = serialize(&coin);
            let mut decoded: Coin = deserialize(&raw).unwrap();
            decoded.serial_context = ctx.clone();
            assert_eq!(decoded, coin);

            let identified = decoded.identify(&params, &ivk).unwrap();
            assert_eq!(identified.i, 7);
            assert_eq!(identified.v, 500_000_000);
            assert_eq!(identified.k, k);
            assert_eq!(identified.memo, "hello spark");

            let recovered = decoded.recover(&params, &fvk, &identified).unwrap();
            // Verify linking tag relation: T * s + D == U
            assert_eq!(recovered.tag * recovered.s + fvk.d_point(), params.u);
            // Verify serial commitment relation: s*F + D == S
            assert_eq!(params.f * recovered.s + fvk.d_point(), coin.s);
        }
    }

    #[test]
    fn identify_batch_returns_matching_coins_in_order() {
        let params = Params::test_params();
        let alice_sk = SpendKey::random(&mut UnwrapErr(SysRng));
        let alice_ivk = alice_sk.incoming_view_key(&params);
        let alice_addr = SparkAddress::from_incoming_view_key(&alice_ivk, 3, &params);

        let bob_sk = SpendKey::random(&mut UnwrapErr(SysRng));
        let bob_ivk = bob_sk.incoming_view_key(&params);
        let bob_addr = SparkAddress::from_incoming_view_key(&bob_ivk, 1, &params);

        let mut coins = Vec::new();
        for idx in 0..70u64 {
            let target = if idx.is_multiple_of(10) {
                &alice_addr
            } else {
                &bob_addr
            };
            let coin = Coin::new(
                &params,
                CoinType::Mint,
                SparkScalar::random(&mut UnwrapErr(SysRng)),
                target,
                (idx + 1) * 1_000,
                &alloc::format!("c-{idx}"),
                b"batch-ctx".to_vec(),
            )
            .unwrap();
            coins.push(coin);
        }

        let found = Coin::identify_batch(&coins, &params, &alice_ivk);
        let indices: Vec<usize> = found.iter().map(|(i, _)| *i).collect();
        assert_eq!(indices, [0, 10, 20, 30, 40, 50, 60]);
        assert_eq!(found[4].1.memo, "c-40");
        assert_eq!(found[4].1.v, 41_000);
    }
}
