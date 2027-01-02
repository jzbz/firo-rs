//! Pure-Rust implementation of Firo's **Spark** privacy protocol (`libspark`)
//! and **Spark Names** (`CSparkNameTxData` appended to `TxType::Spark` / `TxType::SparkV2`).
//!
//! Covers:
//! - secp256k1 `SparkScalar` & 34-byte Firo `SparkPoint` (with Pippenger multi-scalar multiplication)
//! - Domain-separated `Transcript`, `SparkHash`, `SparkKdf`, `F4Grumble`, key-committing ChaCha20-Poly1305 `AEAD`
//! - Key hierarchy (`SpendKey`, `FullViewKey`, `IncomingViewKey`), Bech32m `SparkAddress`, `OwnershipProof`
//! - `Coin` (mint & spend encryption, identification, serial/tag recovery) and `MintTransaction`
//! - Zero-knowledge proofs: `Schnorr`, `Chaum` (v1 & v2 componentwise), `Grootle`, `BpPlus` (Bulletproofs+)
//! - `SpendTransaction` (v1 & v2 proving, serialization, and batched verification)
//! - `SparkNameTxData` (v1 & v2 payloads carried inside Spark spend `extra_payload`)
//!
//! # Examples
//!
//! ```
//! use firo_rs::primitives::Network;
//! use firo_rs::spark::{FullViewKey, IncomingViewKey, Params, SparkAddress, SparkScalar, SpendKey};
//!
//! let params = Params::test_params();
//! let r = SparkScalar::member_from_seed(&[0x42; 32]).unwrap();
//! let spend_key = SpendKey::from_r(r).unwrap();
//! let fvk = FullViewKey::from_spend_key(&spend_key, &params);
//! let ivk = IncomingViewKey::from_full_view_key(&fvk);
//! let addr = SparkAddress::from_incoming_view_key(&ivk, 0, &params);
//! let encoded = addr.encode(Network::Mainnet);
//! assert!(encoded.starts_with("sm1"));
//! assert_eq!(SparkAddress::decode_for_network(&encoded, Network::Mainnet).unwrap(), addr);
//! ```

pub mod aead;
pub mod bpplus;
pub mod chaum;
pub mod coin;
pub mod error;
pub mod f4grumble;
pub mod grootle;
pub mod group;
pub mod hash;
pub mod keys;
pub mod mint;
pub mod params;
pub mod scalar;
pub mod schnorr;
pub mod spark_name;
pub mod spend;
pub mod transcript;

pub use aead::{AeadEncryptedData, aead_decrypt_and_verify, aead_encrypt};
pub use bpplus::{BpPlus, BpPlusProof};
pub use chaum::{Chaum, ChaumProofV1, ChaumProofV2, ChaumV2Context, MAX_CHAUM_V2_INPUTS};
pub use coin::{
    COIN_TYPE_MINT, COIN_TYPE_SPEND, Coin, CoinType, IdentifiedCoinData, RecoveredCoinData,
};
pub use error::SparkError;
pub use f4grumble::{F4GRUMBLE_MAX_SIZE, F4Grumble};
pub use grootle::{Grootle, GrootleProof};
pub use group::{GROUP_ELEMENT_LEN, SparkPoint};
pub use hash::{SparkHash, SparkKdf};
pub use keys::{
    FULL_VIEW_KEY_LEN, FullViewKey, INCOMING_VIEW_KEY_LEN, IncomingViewKey, OwnershipProof,
    SPARK_ADDRESS_RAW_LEN, SparkAddress, SpendKey,
};
pub use mint::{MintTransaction, MintedCoinData};
pub use params::{MAX_SPARK_GENERATORS, Params, PreparedParams};
pub use scalar::{SCALAR_LEN, SparkScalar};
pub use schnorr::{Schnorr, SchnorrProof};
pub use spark_name::{
    MAX_ADDITIONAL_INFO_LEN, MAX_SPARK_NAME_ADDRESS_LEN, MAX_SPARK_NAME_LEN,
    MAX_SPARK_NAME_PROOF_LEN, MAX_SPARK_NAME_VALIDITY_BLOCKS,
    MAX_SPARK_NAME_VALIDITY_BLOCKS_PRE_V21, SPARK_NAME_BLOCKS_PER_YEAR,
    STANDARD_SPARK_NAMES_FEE_FIRO, SparkNameOperation, SparkNameTxData, is_spark_name_valid,
    normalize_spark_name, spark_name_commitment, spark_name_fee_sat, spark_name_ownership_message,
    spark_name_transfer_inputs_hash, spark_name_transfer_message,
};
pub use spend::{
    CoverSetData, InputCoinData, MAX_SPARK_V2_OUTPUTS, MAX_V1_SPEND_INPUTS, OutputCoinData,
    SpendTransaction, SpendTransactionVersion, UnsignedSpendV2,
};
pub use transcript::Transcript;

/// Decodes a `CompactSize`-prefixed vector of at most `max_items` consensus items
/// without upfront over-allocation.
pub(crate) fn decode_bounded_vec<T, R>(
    reader: &mut R,
    max_items: usize,
) -> Result<alloc::vec::Vec<T>, crate::primitives::encoding::EncodeError>
where
    T: crate::primitives::encoding::Decodable,
    R: crate::primitives::encoding::Read + ?Sized,
{
    use crate::primitives::encoding::{CompactSize, Decodable, EncodeError};

    const STEP: usize = 64;
    let count = CompactSize::consensus_decode(reader)?.0;
    if count > max_items as u64 {
        return Err(EncodeError::OversizedVector { len: count });
    }
    let total = count as usize;
    let mut items = alloc::vec::Vec::with_capacity(total.min(STEP));
    for _ in 0..total {
        if items.len() == items.capacity() {
            let remaining = total - items.len();
            items.reserve_exact(remaining.min(items.capacity().max(STEP)));
        }
        items.push(T::consensus_decode(reader)?);
    }
    Ok(items)
}
