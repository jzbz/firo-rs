//! Trustless air-gapped Firo transaction review and signing:
//!
//! 1. **Transparent P2PKH / Exchange & Spark Mint (`OP_SPARKMINT`)**
//!    - Verifies every input against its full consensus funding transaction
//!      (`funding_tx.txid() == prev_txid`, matching `value_sat` and `prev_script`).
//!    - Re-derives every input script and change script from device keys.
//!    - Decodes `OP_RETURN` (with native Rosen Bridge recognition), refuses `>0`
//!      coin burns, and surfaces non-standard scripts with explicit warnings.
//!    - Constructs `OP_SPARKMINT` outputs and Schnorr proof using device TRNG.
//!    - Signs all P2PKH/Exchange inputs with RFC 6979 low-S ECDSA and self-verifies.
//!
//! 2. **Split Spark V2 Spend (`TRANSACTION_SPARK_V2`)**
//!    - Companion computes Grootle, Bulletproofs+, and Schnorr proofs using only
//!      `FullViewKey` (no spend authority).
//!    - Device independently identifies & recovers every spent input `Coin` via
//!      `ivk`/`fvk` using lightweight [`Params::minimal`], recomputes every output
//!      `Coin`, verifies exact balance (`inputs == spark_outs + transparent_outs + fee`),
//!      enforces the hard Exchange-address guardrail (`EXX`/`EXT` forbidden), binds
//!      `tx_sig_hash`, `cover_set_representations`, `mu`, and `ChaumV2Context`,
//!      produces only the compact `ChaumProofV2` with `SpendKey`, and self-verifies.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::bip32::{ChildNumber, ExtendedPrivKey};
use crate::crypto::keys::{PublicKey, SecretKey};
use crate::crypto::sighash::{LegacySighashAllPrecomp, SighashType, legacy_sighash};
use crate::hashes::{Txid, Uint256};
use crate::primitives::encoding::{Decodable, Encodable, encode_vec, serialize};
use crate::primitives::{
    Amount, MAX_MONEY, Network, Opcode, OutPoint, ScriptBuf, Transaction, TransparentAddress,
    TransparentAddressKind, TxIn, TxOut, TxType, Witness,
};
use crate::spark::hash::{hash_ser1, hash_val1};
use crate::spark::{
    BpPlusProof, Chaum, ChaumProofV1, ChaumProofV2, Coin, CoinType, GrootleProof,
    MAX_ADDITIONAL_INFO_LEN, MAX_SPARK_NAME_PROOF_LEN, MAX_SPARK_NAME_VALIDITY_BLOCKS,
    MAX_SPARK_V2_OUTPUTS, MintTransaction, MintedCoinData, Params, SPARK_NAME_BLOCKS_PER_YEAR,
    Schnorr, SchnorrProof, SparkAddress, SparkNameOperation, SparkNameTxData, SparkPoint,
    SparkScalar, SpendTransaction, SpendTransactionVersion, is_spark_name_valid,
    spark_name_commitment, spark_name_fee_sat, spark_name_ownership_message,
    spark_name_transfer_inputs_hash, spark_name_transfer_message,
};
use minicbor::{Decode, Encode};
use rand_core::CryptoRng;
use zeroize::{Zeroize, Zeroizing};

use crate::airgap::keys::{
    BIP44_EXTERNAL_CHAIN, BIP44_INTERNAL_CHAIN, FiroAccountKeys, FiroAccountView,
    SPARK_CHANGE_DIVERSIFIER,
};
use crate::airgap::{
    AirgapError, encode_hex_lower, format_firo_sats, is_bidi_or_invisible_char,
    network_display_name, network_from_wire_id, network_to_wire_id, try_parse_rosen_payload,
};

/// Current CBOR wire format version for [`FiroSignRequest`] and [`FiroSignedTx`].
pub const TX_FORMAT_VERSION: u8 = 1;

/// Maximum unsigned transaction package size accepted on-device (256 KiB).
pub const MAX_FIROTX_BYTES: usize = 256 * 1024;
/// Maximum standard `OP_RETURN` data carrier payload size (`80` bytes on Firo Core;
/// display cap set to `256` bytes to surface any extended data outputs safely).
pub const MAX_OP_RETURN_BYTES: usize = 256;
/// Maximum transparent inputs accepted on Passport Prime.
pub const MAX_DEVICE_INPUTS: usize = 64;
/// Maximum transparent/mint outputs accepted on Passport Prime.
pub const MAX_DEVICE_OUTPUTS: usize = 64;
/// Maximum Spark V2 spend inputs accepted on Passport Prime (bounds Grootle proof
/// payload size and ARMv7 RAM).
pub const MAX_DEVICE_SPARK_INPUTS: usize = 16;

/// Largest legal Firo amount (`MAX_MONEY = 21,000,000 FIRO`).
const MAX_FIRO_SAT: u64 = MAX_MONEY;
/// Hardened BIP-32 boundary (`2^31`).
const HARDENED_BIT: u32 = 0x8000_0000;
/// Maximum Firo Core `coinGroupId` (`int` > 0 -> `1..=i32::MAX`).
const MAX_COVER_SET_ID: u64 = i32::MAX as u64;
/// Warning threshold for unusually high change derivation indices.
const CHANGE_INDEX_WARN_THRESHOLD: u32 = 10_000;
const SPARK_CHANGE_DIV_WARN_THRESHOLD: u64 = 10_000;

// ---------------------------------------------------------------------------
// Bounded & compact CBOR helpers (enforces MAX_DEVICE_* before allocation)
// ---------------------------------------------------------------------------

mod bounded_cbor {
    use alloc::vec::Vec;
    use minicbor::decode::{Decoder, Error as DecErr};
    use minicbor::encode::{Encoder, Error as EncErr, Write};
    use minicbor::{Decode, Encode};

    pub fn encode_vec<T, C, W>(
        v: &[T],
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), EncErr<W::Error>>
    where
        T: Encode<C>,
        W: Write,
    {
        e.array(v.len() as u64)?;
        for item in v {
            item.encode(e, ctx)?;
        }
        Ok(())
    }

    pub fn decode_bounded_vec<'b, T, C, const MAX: usize>(
        d: &mut Decoder<'b>,
        ctx: &mut C,
    ) -> Result<Vec<T>, DecErr>
    where
        T: Decode<'b, C>,
    {
        if let Some(len) = d.array()? {
            let len_usize =
                usize::try_from(len).map_err(|_| DecErr::message("CBOR array too large"))?;
            if len_usize > MAX {
                return Err(DecErr::message("CBOR array exceeds device limit"));
            }
            let mut out = Vec::with_capacity(len_usize);
            for _ in 0..len_usize {
                out.push(T::decode(d, ctx)?);
            }
            Ok(out)
        } else {
            let mut out = Vec::new();
            while d.datatype()? != minicbor::data::Type::Break {
                if out.len() >= MAX {
                    return Err(DecErr::message(
                        "indefinite CBOR array exceeds device limit",
                    ));
                }
                out.push(T::decode(d, ctx)?);
            }
            d.skip()?;
            Ok(out)
        }
    }

    pub fn encode_byte_vecs<C, W>(
        v: &[Vec<u8>],
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), EncErr<W::Error>>
    where
        W: Write,
    {
        e.array(v.len() as u64)?;
        for item in v {
            e.bytes(item)?;
        }
        Ok(())
    }

    pub fn decode_bounded_byte_vecs<C, const MAX: usize>(
        d: &mut Decoder<'_>,
        _ctx: &mut C,
    ) -> Result<Vec<Vec<u8>>, DecErr> {
        if let Some(len) = d.array()? {
            let len_usize =
                usize::try_from(len).map_err(|_| DecErr::message("CBOR array too large"))?;
            if len_usize > MAX {
                return Err(DecErr::message("CBOR byte-vec array exceeds device limit"));
            }
            let mut out = Vec::with_capacity(len_usize);
            for _ in 0..len_usize {
                out.push(d.bytes()?.to_vec());
            }
            Ok(out)
        } else {
            let mut out = Vec::new();
            while d.datatype()? != minicbor::data::Type::Break {
                if out.len() >= MAX {
                    return Err(DecErr::message(
                        "indefinite CBOR byte-vec array exceeds device limit",
                    ));
                }
                out.push(d.bytes()?.to_vec());
            }
            d.skip()?;
            Ok(out)
        }
    }
}

macro_rules! bounded_vec_mod {
    ($mod_name:ident, $limit:expr) => {
        mod $mod_name {
            use alloc::vec::Vec;
            use minicbor::decode::{Decoder, Error as DecErr};
            use minicbor::encode::{Encoder, Error as EncErr, Write};
            use minicbor::{Decode, Encode};

            pub fn encode<T: Encode<C>, C, W: Write>(
                v: &[T],
                e: &mut Encoder<W>,
                ctx: &mut C,
            ) -> Result<(), EncErr<W::Error>> {
                super::bounded_cbor::encode_vec(v, e, ctx)
            }

            pub fn decode<'b, T: Decode<'b, C>, C>(
                d: &mut Decoder<'b>,
                ctx: &mut C,
            ) -> Result<Vec<T>, DecErr> {
                super::bounded_cbor::decode_bounded_vec::<T, C, $limit>(d, ctx)
            }
        }
    };
}

bounded_vec_mod!(cbor_inputs, { super::MAX_DEVICE_INPUTS });
bounded_vec_mod!(cbor_outputs, { super::MAX_DEVICE_OUTPUTS });
bounded_vec_mod!(cbor_spark_inputs, { super::MAX_DEVICE_SPARK_INPUTS });
bounded_vec_mod!(cbor_spark_outputs, { super::MAX_SPARK_V2_OUTPUTS });

mod cbor_spark_byte_vecs {
    use alloc::vec::Vec;
    use minicbor::decode::{Decoder, Error as DecErr};
    use minicbor::encode::{Encoder, Error as EncErr, Write};

    pub fn encode<C, W: Write>(
        v: &[Vec<u8>],
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), EncErr<W::Error>> {
        super::bounded_cbor::encode_byte_vecs(v, e, ctx)
    }

    pub fn decode<C>(d: &mut Decoder<'_>, ctx: &mut C) -> Result<Vec<Vec<u8>>, DecErr> {
        super::bounded_cbor::decode_bounded_byte_vecs::<C, { super::MAX_DEVICE_SPARK_INPUTS }>(
            d, ctx,
        )
    }
}

mod cbor_opt_proof_bytes {
    use alloc::vec::Vec;
    use minicbor::data::Type;
    use minicbor::decode::{Decoder, Error as DecErr};
    use minicbor::encode::{Encoder, Error as EncErr, Write};

    #[allow(clippy::ref_option)]
    pub fn encode<C, W: Write>(
        v: &Option<Vec<u8>>,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), EncErr<W::Error>> {
        match v {
            Some(bytes) => {
                e.bytes(bytes)?;
            }
            None => {
                e.null()?;
            }
        }
        Ok(())
    }

    pub fn decode<C>(d: &mut Decoder<'_>, _ctx: &mut C) -> Result<Option<Vec<u8>>, DecErr> {
        if d.datatype()? == Type::Null {
            d.null()?;
            return Ok(None);
        }
        let b = d.bytes()?;
        if b.len() > super::MAX_SPARK_NAME_PROOF_LEN {
            return Err(DecErr::message(
                "Spark Name ownership proof exceeds maximum wire length",
            ));
        }
        Ok(Some(b.to_vec()))
    }
}

// ---------------------------------------------------------------------------
// CBOR wire types
// ---------------------------------------------------------------------------

/// One transparent input to be signed, carrying its full consensus funding
/// transaction so the device verifies `value_sat` and `prev_script` trustlessly.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct TransparentInputMeta {
    /// Prevout transaction hash (internal byte order).
    #[cbor(n(0), with = "minicbor::bytes")]
    pub prev_txid: [u8; 32],
    /// Prevout output index.
    #[n(1)]
    pub prev_vout: u32,
    /// Input sequence number (`0xffff_fffe` / `0xffff_ffff` standard).
    #[n(2)]
    pub sequence: u32,
    /// Declared value of the spent prevout in satoshis (verified against `prev_tx`).
    #[n(3)]
    pub value_sat: u64,
    /// BIP-44 branch (`0` external, `1` internal).
    #[n(4)]
    pub branch: u32,
    /// BIP-44 address index below `branch`.
    #[n(5)]
    pub index: u32,
    /// Prevout `script_pubkey` (verified against `prev_tx` AND re-derived from device keys).
    #[cbor(n(6), with = "minicbor::bytes")]
    pub prev_script: Vec<u8>,
    /// REQUIRED consensus serialization of the funding transaction whose `txid()`
    /// equals `prev_txid` and whose output `prev_vout` carries `value_sat` and `prev_script`.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub prev_tx: Vec<u8>,
}

/// One transparent output in a [`TransparentSignRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct TransparentOutputMeta {
    /// Amount in satoshis.
    #[n(0)]
    pub value_sat: u64,
    /// Consensus `script_pubkey`.
    #[cbor(n(1), with = "minicbor::bytes")]
    pub script_pubkey: Vec<u8>,
    /// True if this output returns change to our own wallet (device proves via `branch`/`index`).
    #[n(2)]
    pub is_change: bool,
    /// Required iff `is_change == true`: BIP-44 branch (`0` or `1`).
    #[n(3)]
    pub branch: Option<u32>,
    /// Required iff `is_change == true`: BIP-44 address index.
    #[n(4)]
    pub index: Option<u32>,
}

/// One Spark Mint (`OP_SPARKMINT`) output to be minted on-device inside a
/// [`TransparentSignRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SparkMintOutputMeta {
    /// Destination Bech32m Spark address (`sm1...` / `st1...`).
    #[n(0)]
    pub spark_address: String,
    /// Mint amount in satoshis (`> 0`).
    #[n(1)]
    pub value_sat: u64,
    /// Optional UTF-8 Spark memo (at most 31 bytes).
    #[n(2)]
    pub memo: String,
    /// Advisory flag indicating a self-shield mint to our own Spark wallet.
    #[n(3)]
    pub is_own_spark: bool,
    /// Required iff `is_own_spark == true`: diversifier index proven on-device via `ivk`.
    #[n(4)]
    pub own_diversifier: Option<u64>,
}

/// Unsigned transparent P2PKH / Exchange send or Spark Mint (`OP_SPARKMINT`) request.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct TransparentSignRequest {
    /// Wire format version (must equal [`TX_FORMAT_VERSION`]).
    #[n(0)]
    pub version: u8,
    /// Wire network ID (`0` Mainnet, `1` Testnet, `2` Devnet, `3` Regtest).
    #[n(1)]
    pub network: u8,
    /// BIP-44 account index (`0` = default).
    #[n(2)]
    pub account: u32,
    /// Optional 4-byte account fingerprint for early wrong-wallet detection.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub account_fp: Option<[u8; 4]>,
    /// Transaction version (`1` or `2`; `2` standard).
    #[n(4)]
    pub tx_version: i16,
    /// Transaction `nLockTime`.
    #[n(5)]
    pub lock_time: u32,
    /// Transparent inputs to verify and sign.
    #[cbor(n(6), with = "cbor_inputs")]
    pub inputs: Vec<TransparentInputMeta>,
    /// Transparent outputs (recipients, change, `OP_RETURN`, etc.).
    #[cbor(n(7), with = "cbor_outputs")]
    pub outputs: Vec<TransparentOutputMeta>,
    /// Optional Spark Mint (`OP_SPARKMINT`) outputs constructed on-device.
    #[cbor(n(8), with = "cbor_outputs")]
    pub spark_mints: Vec<SparkMintOutputMeta>,
}

/// One consumed Spark coin in a split [`SparkSpendSignRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SparkSpendInputMeta {
    /// Cover-set group identifier anchoring this coin.
    #[n(0)]
    pub cover_set_id: u64,
    /// Consensus-serialized spent [`Coin`] (~250 B), decrypted and verified on-device via `ivk`/`fvk`.
    #[cbor(n(1), with = "minicbor::bytes")]
    pub coin_bytes: Vec<u8>,
    /// Consensus `serial_context` that originally created this coin (authenticated
    /// cryptographically against `coin.s` during `Coin::identify`).
    #[cbor(n(2), with = "minicbor::bytes")]
    pub serial_context: Vec<u8>,
}

/// Consensus cover-set anchor committed by a Spark V2 spend.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct CoverSetAnchor {
    /// Cover-set group ID.
    #[n(0)]
    pub cover_set_id: u64,
    /// Consensus `setHash` of the cover set (`32` bytes).
    #[cbor(n(1), with = "minicbor::bytes")]
    pub set_hash: [u8; 32],
    /// Consensus `blockHash` anchoring the cover set (`32` bytes).
    #[cbor(n(2), with = "minicbor::bytes")]
    pub block_hash: [u8; 32],
}

/// One transparent output inside a [`SparkSpendSignRequest`] (unshield / hybrid send).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SparkTransparentOutputMeta {
    /// Output value in satoshis (`> 0`).
    #[n(0)]
    pub value_sat: u64,
    /// Consensus `script_pubkey` (Exchange scripts `OP_EXCHANGEADDR` are FORBIDDEN).
    #[cbor(n(1), with = "minicbor::bytes")]
    pub script_pubkey: Vec<u8>,
    /// True if unshielding to one of our own transparent addresses (proven via `branch`/`index`).
    #[n(2)]
    pub is_own_transparent: bool,
    /// Required iff `is_own_transparent == true`: BIP-44 branch (`0` or `1`).
    #[n(3)]
    pub branch: Option<u32>,
    /// Required iff `is_own_transparent == true`: BIP-44 address index.
    #[n(4)]
    pub index: Option<u32>,
}

/// One private Spark output inside a [`SparkSpendSignRequest`].
///
/// Redacts `nonce_k` in [`fmt::Debug`] and zeroizes `nonce_k` and `memo` on drop.
#[derive(Clone, PartialEq, Eq, Encode, Decode)]
pub struct SparkSpendOutputMeta {
    /// Destination Bech32m Spark address (`sm1...` / `st1...`).
    #[n(0)]
    pub spark_address: String,
    /// Output value in satoshis (may be `0` only for a dummy Spark change output).
    #[n(1)]
    pub value_sat: u64,
    /// UTF-8 memo (at most 31 bytes).
    #[n(2)]
    pub memo: String,
    /// 32-byte coin blinding scalar `k` used by the companion so the device can
    /// independently re-derive the exact `Coin` and verify the commitment.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub nonce_k: [u8; 32],
    /// True if this output returns private change to our own Spark wallet.
    #[n(4)]
    pub is_change: bool,
    /// Required iff `is_change == true`: Spark diversifier index (typically `0x270F = 9999`).
    #[n(5)]
    pub change_diversifier: Option<u64>,
}

impl Drop for SparkSpendOutputMeta {
    fn drop(&mut self) {
        self.nonce_k.zeroize();
        self.memo.zeroize();
    }
}

impl fmt::Debug for SparkSpendOutputMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SparkSpendOutputMeta")
            .field("spark_address", &self.spark_address)
            .field("value_sat", &self.value_sat)
            .field("memo_len", &self.memo.len())
            .field("nonce_k", &"[REDACTED]")
            .field("is_change", &self.is_change)
            .field("change_diversifier", &self.change_diversifier)
            .finish()
    }
}

/// Spark Name V2.1 operation requested in a [`SparkSpendSignRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum SparkNameAction {
    /// Register a new Spark Name or renew an existing registration (`0`).
    #[n(0)]
    Register,
    /// Transfer an owned Spark Name to another owned Spark address (`1`).
    #[n(1)]
    Transfer,
}

impl SparkNameAction {
    /// Human-readable uppercase action banner for hardware review screens.
    #[must_use]
    pub const fn label(self, is_renewal: bool) -> &'static str {
        match (self, is_renewal) {
            (Self::Register, false) => "REGISTER SPARK NAME",
            (Self::Register, true) => "RENEW SPARK NAME",
            (Self::Transfer, _) => "TRANSFER SPARK NAME",
        }
    }
}

/// Optional Spark Name V2.1 operation metadata carried inside [`SparkSpendSignRequest`].
///
/// The hardware signer independently re-derives `target_diversifier` (and `old_diversifier`
/// for transfers), computes `inputs_hash`, `spark_name_commitment`, the mandatory Community
/// Fund `OP_SPARKNAMEID` fee script and fee amount, and produces both the enclosing
/// `ChaumProofV2` and Spark Name `OwnershipProof`(s) in a single air-gap round trip.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SparkNameRequestMeta {
    /// Spark Name operation (`Register` or `Transfer`).
    #[n(0)]
    pub operation: SparkNameAction,
    /// Human-readable handle (`1..=20` ASCII `[0-9A-Za-z.-]`, without leading `@`).
    #[n(1)]
    pub name: String,
    /// Purchased validity duration in blocks (`1..=3_153_600`).
    #[n(2)]
    pub validity_blocks: u32,
    /// Target owned Spark address diversifier index (device re-derives `spark_address`).
    #[n(3)]
    pub target_diversifier: u64,
    /// Optional public metadata string (`<= 1024` bytes).
    #[n(4)]
    pub additional_info: String,
    /// Required iff `operation == Transfer`: current owner Spark diversifier index.
    #[n(5)]
    pub old_diversifier: Option<u64>,
    /// Required iff `operation == Transfer`: current on-chain expiration height
    /// (device computes `inputs_hash = SHA256d(u64_le(height))`).
    #[n(6)]
    pub existing_expiration_height: Option<u32>,
    /// Display hint when renewing an already-registered Spark Name owned by `target_diversifier`.
    #[n(7)]
    pub is_renewal: bool,
}

/// Split Spark V2 spend signing request (`TRANSACTION_SPARK_V2`).
///
/// The companion (holding only `FullViewKey`) supplies the spent coins, outputs,
/// anchors, and cover-set proofs (`grootle_proofs`, `balance_proof`, `range_proof`).
/// Passport Prime independently verifies every coin, output, fee, and commitment
/// with [`Params::minimal`] and returns only [`SparkSpendSignature`].
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SparkSpendSignRequest {
    /// Wire format version (must equal [`TX_FORMAT_VERSION`]).
    #[n(0)]
    pub version: u8,
    /// Wire network ID (`0` Mainnet, `1` Testnet, `2` Devnet, `3` Regtest).
    #[n(1)]
    pub network: u8,
    /// BIP-44 account index (`0` = default).
    #[n(2)]
    pub account: u32,
    /// Optional 4-byte account fingerprint.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub account_fp: Option<[u8; 4]>,
    /// Transaction `nLockTime`.
    #[n(4)]
    pub lock_time: u32,
    /// Transaction fee in satoshis.
    #[n(5)]
    pub fee_sat: u64,
    /// Spent Spark coins (decrypted & verified on-device via `ivk`/`fvk`).
    #[cbor(n(6), with = "cbor_spark_inputs")]
    pub inputs: Vec<SparkSpendInputMeta>,
    /// Cover-set `(set_hash, block_hash)` anchors for every referenced `cover_set_id`.
    #[cbor(n(7), with = "cbor_spark_inputs")]
    pub cover_set_anchors: Vec<CoverSetAnchor>,
    /// Optional transparent outputs (Exchange addresses strictly forbidden).
    #[cbor(n(8), with = "cbor_outputs")]
    pub transparent_outputs: Vec<SparkTransparentOutputMeta>,
    /// Private Spark outputs (`1..=16`, including Spark change).
    #[cbor(n(9), with = "cbor_spark_outputs")]
    pub spark_outputs: Vec<SparkSpendOutputMeta>,
    /// Companion-generated Grootle membership proofs (consensus-encoded byte strings, one per input).
    #[cbor(n(10), with = "cbor_spark_byte_vecs")]
    pub grootle_proofs_bytes: Vec<Vec<u8>>,
    /// Companion-generated Schnorr balance proof (consensus-encoded; verified on-device!).
    #[cbor(n(11), with = "minicbor::bytes")]
    pub balance_proof_bytes: Vec<u8>,
    /// Companion-generated Bulletproofs+ range proof (consensus-encoded).
    #[cbor(n(12), with = "minicbor::bytes")]
    pub range_proof_bytes: Vec<u8>,
    /// 32-byte extension commitment (must be all zeros unless `spark_name` is `Some`).
    #[cbor(n(13), with = "minicbor::bytes")]
    pub extension_commitment: [u8; 32],
    /// Optional Spark Name V2.1 operation metadata (`Register` / `Renew` / `Transfer`).
    #[n(14)]
    pub spark_name: Option<SparkNameRequestMeta>,
}

/// Unified unsigned Firo transaction signing request (`UR:FIRO-SIGN-REQUEST` / `*.firotx`).
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum FiroSignRequest {
    /// Transparent P2PKH/Exchange send and/or Spark Mint (`OP_SPARKMINT`).
    #[n(0)]
    TransparentOrMint(#[n(0)] TransparentSignRequest),
    /// Split Spark V2 private spend (`TRANSACTION_SPARK_V2`).
    #[n(1)]
    SparkSpendV2(#[n(0)] SparkSpendSignRequest),
}

impl FiroSignRequest {
    /// Declared wire network byte.
    #[must_use]
    pub const fn wire_network_id(&self) -> u8 {
        match self {
            Self::TransparentOrMint(r) => r.network,
            Self::SparkSpendV2(r) => r.network,
        }
    }

    /// Declared BIP-44 account index.
    #[must_use]
    pub const fn account(&self) -> u32 {
        match self {
            Self::TransparentOrMint(r) => r.account,
            Self::SparkSpendV2(r) => r.account,
        }
    }

    /// Declared optional 4-byte account fingerprint.
    #[must_use]
    pub const fn account_fp(&self) -> Option<[u8; 4]> {
        match self {
            Self::TransparentOrMint(r) => r.account_fp,
            Self::SparkSpendV2(r) => r.account_fp,
        }
    }
}

/// Compact hardware signature response for a split Spark V2 spend.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SparkSpendSignature {
    /// Wire format version (`1`).
    #[n(0)]
    pub version: u8,
    /// Wire network ID (`0..=3`).
    #[n(1)]
    pub network: u8,
    /// 4-byte account fingerprint of the signing wallet.
    #[cbor(n(2), with = "minicbor::bytes")]
    pub account_fp: [u8; 4],
    /// Consensus-encoded [`ChaumProofV2`].
    #[cbor(n(3), with = "minicbor::bytes")]
    pub chaum_proof_v2_bytes: Vec<u8>,
    /// Linking tags (`34` bytes each, CBOR byte strings) bound by `chaum_proof_v2_bytes`.
    #[cbor(n(4), with = "cbor_spark_byte_vecs")]
    pub tags_bytes: Vec<Vec<u8>>,
    /// Pre-proof transparent shell `txid` (`32` bytes) bound into `cover_set_representations`.
    #[cbor(n(5), with = "minicbor::bytes")]
    pub tx_sig_hash: [u8; 32],
    /// Optional serialized canonical Spark Name target `OwnershipProof` (`130` bytes).
    #[cbor(n(6), with = "cbor_opt_proof_bytes")]
    pub spark_name_ownership_proof: Option<Vec<u8>>,
    /// Optional serialized canonical Spark Name prior-owner `OwnershipProof` (`130` bytes, Transfer only).
    #[cbor(n(7), with = "cbor_opt_proof_bytes")]
    pub spark_name_transfer_proof: Option<Vec<u8>>,
}

/// Signed transaction response returned by Passport Prime (`UR:FIRO-SIGNED-TX` / `*-signed.firotx`).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum FiroSignedTx {
    /// Broadcast-ready consensus-encoded Firo transaction (Transparent or Spark Mint).
    #[n(0)]
    FullTransaction(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    /// Split Spark V2 spend `ChaumProofV2` response to attach in the companion wallet.
    #[n(1)]
    SparkSpendSignature(#[n(0)] SparkSpendSignature),
}

/// Encodes a [`FiroSignRequest`] to CBOR bytes.
pub fn encode_sign_request(req: &FiroSignRequest) -> Result<Vec<u8>, AirgapError> {
    let mut buf = Vec::new();
    minicbor::encode(req, &mut buf)
        .map_err(|e| AirgapError::Encode(format!("sign request CBOR: {e}")))?;
    Ok(buf)
}

/// Decodes a [`FiroSignRequest`] with size capping, trailing-byte rejection, and version check.
pub fn decode_sign_request(bytes: &[u8]) -> Result<FiroSignRequest, AirgapError> {
    if bytes.len() > MAX_FIROTX_BYTES {
        return Err(AirgapError::InvalidRequest(format!(
            "Transaction package too large ({} bytes; max {} KiB)",
            bytes.len(),
            MAX_FIROTX_BYTES / 1024
        )));
    }
    let mut d = minicbor::Decoder::new(bytes);
    let req: FiroSignRequest = d
        .decode()
        .map_err(|e| AirgapError::Decode(format!("Invalid Firo transaction CBOR: {e}")))?;
    if d.position() != bytes.len() {
        return Err(AirgapError::Decode(
            "Trailing bytes after transaction package".to_string(),
        ));
    }
    let ver = match &req {
        FiroSignRequest::TransparentOrMint(r) => r.version,
        FiroSignRequest::SparkSpendV2(r) => r.version,
    };
    if ver != TX_FORMAT_VERSION {
        return Err(AirgapError::UnsupportedVersion(ver));
    }
    Ok(req)
}

/// Encodes a [`FiroSignedTx`] to CBOR bytes.
pub fn encode_signed_tx(signed: &FiroSignedTx) -> Result<Vec<u8>, AirgapError> {
    let mut buf = Vec::new();
    minicbor::encode(signed, &mut buf)
        .map_err(|e| AirgapError::Encode(format!("signed tx CBOR: {e}")))?;
    Ok(buf)
}

/// Decodes a [`FiroSignedTx`] with size capping and trailing-byte rejection.
pub fn decode_signed_tx(bytes: &[u8]) -> Result<FiroSignedTx, AirgapError> {
    if bytes.len() > MAX_FIROTX_BYTES {
        return Err(AirgapError::InvalidRequest(
            "Signed transaction package too large".to_string(),
        ));
    }
    let mut d = minicbor::Decoder::new(bytes);
    let signed: FiroSignedTx = d
        .decode()
        .map_err(|e| AirgapError::Decode(format!("Invalid signed transaction CBOR: {e}")))?;
    if d.position() != bytes.len() {
        return Err(AirgapError::Decode(
            "Trailing bytes after signed transaction".to_string(),
        ));
    }
    if let FiroSignedTx::SparkSpendSignature(ref sig) = signed
        && sig.version != TX_FORMAT_VERSION
    {
        return Err(AirgapError::UnsupportedVersion(sig.version));
    }
    Ok(signed)
}

// ---------------------------------------------------------------------------
// On-device review summary types
// ---------------------------------------------------------------------------

/// High-level transaction kind displayed on Passport Prime's review header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKindDisplay {
    /// Standard transparent P2PKH / Exchange send.
    Transparent,
    /// Shielding transparent funds into private Spark (`OP_SPARKMINT`).
    SparkMint,
    /// Private Spark V2 spend (`TRANSACTION_SPARK_V2`), optionally unshielding to transparent.
    SparkSpendV2,
    /// Spark Name V2.1 registration, renewal, or transfer (`TRANSACTION_SPARK_V2` + `CSparkNameTxData`).
    SparkName,
}

impl TxKindDisplay {
    /// Concise badge caption for the review card.
    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::Transparent => "TRANSPARENT SEND",
            Self::SparkMint => "SHIELD TO SPARK (MINT)",
            Self::SparkSpendV2 => "PRIVATE SPARK V2 SPEND",
            Self::SparkName => "SPARK NAME V2.1",
        }
    }
}

/// Classification of one recipient card on the review screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientDisplayKind {
    /// Standard transparent P2PKH or P2SH address.
    Transparent,
    /// Firo transparent Exchange address (`EXX...` / `EXT...`).
    Exchange,
    /// Private Spark recipient (`sm1...` / `st1...`).
    Spark,
    /// Verified self-shield Spark mint (`sm1...` proven owned by this device).
    OwnSpark,
    /// Verified self-unshield transparent output (proven owned by this device).
    OwnTransparent,
    /// Verified mandatory Spark Name V2.1 Community Fund fee output (`OP_SPARKNAMEID`).
    SparkNameFee,
}

impl RecipientDisplayKind {
    /// Short caption prefix shown above the recipient card.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Transparent => "Recipient",
            Self::Exchange => "Exchange Recipient",
            Self::Spark => "Spark Recipient",
            Self::OwnSpark => "Own Spark Shield (Verified)",
            Self::OwnTransparent => "Own Transparent Unshield (Verified)",
            Self::SparkNameFee => "Community Fund (Spark Name Fee)",
        }
    }
}

/// Verified Spark Name V2.1 operation summary displayed on Passport Prime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SparkNameReview {
    /// Operation (`Register` or `Transfer`).
    pub operation: SparkNameAction,
    /// True when renewing an existing Spark Name owned by `target_diversifier`.
    pub is_renewal: bool,
    /// Canonical handle without leading `@`.
    pub name: String,
    /// Verified owned target Spark address (`sm1...` / `st1...`).
    pub target_address: String,
    /// Verified owned target Spark diversifier index.
    pub target_diversifier: u64,
    /// For `Transfer`: verified owned prior Spark address.
    pub old_address: Option<String>,
    /// For `Transfer`: verified owned prior Spark diversifier index.
    pub old_diversifier: Option<u64>,
    /// Purchased validity duration in blocks.
    pub validity_blocks: u32,
    /// Mandatory Community Fund registration/renewal fee in satoshis.
    pub name_fee_sat: u64,
    /// Sanitized public `additional_info` metadata (control/BiDi characters escaped).
    pub additional_info: String,
}

impl SparkNameReview {
    /// Purchased validity rounded up to whole nominal Spark Name years (`210,240` blocks/year).
    #[must_use]
    pub const fn validity_years(&self) -> u32 {
        self.validity_blocks.div_ceil(SPARK_NAME_BLOCKS_PER_YEAR)
    }

    /// True when `validity_blocks` is an exact whole-year multiple of [`SPARK_NAME_BLOCKS_PER_YEAR`].
    #[must_use]
    pub const fn is_whole_year_multiple(&self) -> bool {
        self.validity_blocks > 0
            && self
                .validity_blocks
                .is_multiple_of(SPARK_NAME_BLOCKS_PER_YEAR)
    }

    /// Honest human-readable validity duration for hardware review screens, never
    /// rounding sub-year or partial-year block counts up to a whole year label.
    #[must_use]
    pub fn format_validity_display(&self) -> String {
        if self.is_whole_year_multiple() {
            let yrs = self.validity_blocks / SPARK_NAME_BLOCKS_PER_YEAR;
            let word = if yrs == 1 { "year" } else { "years" };
            format!("{yrs} {word} ({} blocks)", self.validity_blocks)
        } else if self.validity_blocks < SPARK_NAME_BLOCKS_PER_YEAR {
            format!("< 1 year ({} blocks)", self.validity_blocks)
        } else {
            let whole = self.validity_blocks / SPARK_NAME_BLOCKS_PER_YEAR;
            let billed = self.validity_years();
            format!(
                "{} blocks (~{whole}+ yr, {billed}-yr fee)",
                self.validity_blocks
            )
        }
    }
}

/// One verified non-change recipient displayed on Passport Prime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientView {
    /// Classification of this destination.
    pub kind: RecipientDisplayKind,
    /// Canonical encoded address (`a...`, `EXX...`, `sm1...`, etc.).
    pub address: String,
    /// Output value in satoshis.
    pub amount_sat: u64,
    /// Optional sanitized Spark memo (empty for transparent outputs).
    pub memo: String,
}

/// Decoded `OP_RETURN`, Rosen Bridge, or non-standard script output for confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpReturnView {
    /// Card header caption.
    pub header: String,
    /// Human-readable display content (Rosen Bridge details, ASCII text, or lowercase hex).
    pub display: String,
    /// True when this output is a non-standard script (red danger warning).
    pub is_non_standard: bool,
    /// Raw payload or script length in bytes.
    pub byte_len: usize,
}

/// Complete trustless on-device review summary for any [`FiroSignRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxReviewSummary {
    /// High-level transaction class.
    pub tx_kind: TxKindDisplay,
    /// Verified target Firo network.
    pub network: Network,
    /// Signing BIP-44 account index.
    pub account: u32,
    /// Verified non-change recipients (transparent, Exchange, Spark, self-shield/unshield).
    pub recipients: Vec<RecipientView>,
    /// Canonical `OP_RETURN` / Rosen Bridge payloads and explicit non-standard script warnings.
    pub data_outputs: Vec<OpReturnView>,
    /// Total verified input value in satoshis.
    pub input_total_sat: u64,
    /// Total non-change sent/minted value in satoshis.
    pub send_total_sat: u64,
    /// Total verified change returned to our own keys in satoshis.
    pub change_total_sat: u64,
    /// True when change returns to a private Spark change address (`0x270F`).
    pub change_is_spark: bool,
    /// Exact verified network fee (`input_total_sat - output_total_sat`).
    pub fee_sat: u64,
    /// Number of verified inputs.
    pub input_count: usize,
    /// Total number of outputs (including change and data outputs).
    pub output_count: usize,
    /// Estimated serialized transaction size in bytes (accurate for Transparent and Spark Mint).
    pub estimated_tx_bytes: usize,
    /// Transaction `nLockTime`.
    pub lock_time: u32,
    /// True when any transparent input has a non-final sequence (`< u32::MAX`) or Spark spend has `lock_time != 0`.
    pub has_nonfinal_sequence: bool,
    /// Explicit security warnings (unusual change index, escaped memo control/BiDi chars, etc.).
    pub warnings: Vec<String>,
    /// Verified Spark Name V2.1 details when `tx_kind == TxKindDisplay::SparkName`.
    pub spark_name: Option<SparkNameReview>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Verifies wire network byte against the active device network.
pub fn verify_wire_network(wire_id: u8, active: Network) -> Result<Network, AirgapError> {
    let net = network_from_wire_id(wire_id).ok_or_else(|| {
        AirgapError::InvalidRequest(format!("Unsupported Firo network ID {wire_id}"))
    })?;
    if net != active {
        return Err(AirgapError::NetworkMismatch {
            expected: network_display_name(active),
            got: network_display_name(net),
        });
    }
    Ok(net)
}

/// Computes the exact Firo Core `serial_context` for `OP_SPARKMINT`:
/// concatenation of each input serialized with an empty `script_sig` (no leading CompactSize).
#[must_use]
pub fn mint_serial_context(inputs: &[TxIn]) -> Vec<u8> {
    let mut buf = Vec::new();
    for inp in inputs {
        let cleared = TxIn {
            previous_output: inp.previous_output,
            script_sig: ScriptBuf::new(),
            sequence: inp.sequence,
            witness: Witness::default(),
        };
        let _ = cleared.consensus_encode(&mut buf);
    }
    buf
}

/// Extracts the data payload of a canonical `OP_RETURN` script (`0x6a` + single canonical push).
#[must_use]
pub fn parse_op_return_script(script: &[u8]) -> Option<Vec<u8>> {
    if script.first().copied() != Some(Opcode::OP_RETURN.to_u8()) {
        return None;
    }
    let rest = &script[1..];
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let op = rest[0];
    let payload = if op == 0x00 {
        if rest.len() != 1 {
            return None;
        }
        &[][..]
    } else if op == Opcode::OP_1NEGATE.to_u8() {
        if rest.len() != 1 {
            return None;
        }
        &[0x81][..]
    } else if (Opcode::OP_1.to_u8()..=Opcode::OP_16.to_u8()).contains(&op) {
        if rest.len() != 1 {
            return None;
        }
        return Some(alloc::vec![op - Opcode::OP_1.to_u8() + 1]);
    } else if (1..=0x4b).contains(&op) {
        let n = usize::from(op);
        if rest.len() != 1 + n {
            return None;
        }
        &rest[1..]
    } else if op == 0x4c {
        if rest.len() < 2 {
            return None;
        }
        let n = usize::from(rest[1]);
        if n < 0x4c || rest.len() != 2 + n {
            return None;
        }
        &rest[2..]
    } else if op == 0x4d {
        if rest.len() < 3 {
            return None;
        }
        let n = usize::from(u16::from_le_bytes([rest[1], rest[2]]));
        if n <= 0xff || n > MAX_OP_RETURN_BYTES || rest.len() != 3 + n {
            return None;
        }
        &rest[3..]
    } else {
        return None;
    };
    if payload.len() > MAX_OP_RETURN_BYTES {
        return None;
    }
    Some(payload.to_vec())
}

fn classify_op_return_or_nonstandard(
    value_sat: u64,
    script: &[u8],
) -> Result<OpReturnView, AirgapError> {
    if script.first().copied() == Some(Opcode::OP_RETURN.to_u8()) {
        if value_sat > 0 {
            return Err(AirgapError::InvalidRequest(format!(
                "OP_RETURN output permanently burns {} — refusing to sign",
                format_firo_sats(value_sat)
            )));
        }
        if let Some(payload) = parse_op_return_script(script) {
            if let Some(rosen) = try_parse_rosen_payload(&payload) {
                return Ok(OpReturnView {
                    header: format!(
                        "ROSEN BRIDGE -> {} ({} B · 0.0000 FIRO)",
                        rosen.to_chain_name.to_ascii_uppercase(),
                        payload.len()
                    ),
                    display: format!(
                        "To: {}\nBridge Fee: {} · Net Fee: {}",
                        rosen.to_address,
                        format_firo_sats(rosen.bridge_fee_sat),
                        format_firo_sats(rosen.network_fee_sat)
                    ),
                    is_non_standard: false,
                    byte_len: payload.len(),
                });
            }
            let is_safe_ascii =
                !payload.is_empty() && payload.iter().all(|&b| (0x20..=0x7e).contains(&b));
            let (kind_label, display) = if payload.is_empty() {
                ("EMPTY", "(empty)".to_string())
            } else if is_safe_ascii {
                (
                    "ASCII",
                    String::from_utf8(payload.clone()).unwrap_or_default(),
                )
            } else {
                ("HEX", encode_hex_lower(&payload))
            };
            return Ok(OpReturnView {
                header: format!(
                    "OP_RETURN DATA ({kind_label} · {} B · 0.0000 FIRO)",
                    payload.len()
                ),
                display,
                is_non_standard: false,
                byte_len: payload.len(),
            });
        }
    }

    let shown = script.len().min(MAX_OP_RETURN_BYTES);
    let mut hex_str = encode_hex_lower(&script[..shown]);
    if script.len() > shown {
        hex_str.push('…');
    }
    Ok(OpReturnView {
        header: format!(
            "NON-STANDARD SCRIPT ({} B · {})",
            script.len(),
            format_firo_sats(value_sat)
        ),
        display: hex_str,
        is_non_standard: true,
        byte_len: script.len(),
    })
}

/// High-fee warning threshold: `> 0.1 FIRO` absolute, or `> 5%` of sent amount
/// (or any fee `> 0.01 FIRO` when `send_total_sat == 0`, e.g. self-consolidation or `OP_RETURN`-only).
#[must_use]
pub fn fee_is_worrying(fee_sat: u64, send_total_sat: u64) -> bool {
    const ABS_THRESHOLD: u64 = 10_000_000; // 0.1 FIRO
    const MIN_FOR_PCT: u64 = 1_000_000; // 0.01 FIRO
    if fee_sat > ABS_THRESHOLD {
        return true;
    }
    if fee_sat <= MIN_FOR_PCT {
        return false;
    }
    send_total_sat == 0 || u128::from(fee_sat) * 20 > u128::from(send_total_sat)
}

/// Summarizes non-default `nLockTime` for the review screen.
#[must_use]
pub fn locktime_warning(summary: &TxReviewSummary) -> Option<String> {
    if summary.lock_time != 0 && summary.has_nonfinal_sequence {
        let kind = if summary.lock_time < 500_000_000 {
            format!("block {}", summary.lock_time)
        } else {
            format!("timestamp {}", summary.lock_time)
        };
        Some(format!("Locked until {kind}"))
    } else {
        None
    }
}

/// Formats a Spark memo for safe on-screen display without silently dropping
/// control, BiDi, or invisible characters — escaping them visibly so the user
/// sees exact character anomalies before approving the encrypted memo bytes.
fn format_spark_memo_for_display(raw: &str) -> (String, bool) {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(raw.len());
    let mut flagged = false;
    for c in raw.chars() {
        if is_bidi_or_invisible_char(c) {
            flagged = true;
            let _ = write!(out, "\\u{{{:04X}}}", c as u32);
        } else if c.is_control() {
            flagged = true;
            match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => {
                    let _ = write!(out, "\\x{:02X}", c as u32);
                }
            }
        } else {
            out.push(c);
        }
    }
    (out, flagged)
}

fn check_sat_range(v: u64, label: &str) -> Result<(), AirgapError> {
    if v > MAX_FIRO_SAT {
        return Err(AirgapError::InvalidRequest(format!(
            "{label} exceeds Firo maximum supply"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Transparent / Spark Mint review & signing
// ---------------------------------------------------------------------------

fn verify_funding_txs(inputs: &[TransparentInputMeta]) -> Result<(), AirgapError> {
    let mut seen_outpoints: BTreeSet<([u8; 32], u32)> = BTreeSet::new();
    let mut inputs_by_txid: BTreeMap<[u8; 32], Vec<usize>> = BTreeMap::new();

    for (idx, inp) in inputs.iter().enumerate() {
        if !seen_outpoints.insert((inp.prev_txid, inp.prev_vout)) {
            return Err(AirgapError::InvalidRequest(format!(
                "Duplicate input outpoint at index {idx}"
            )));
        }
        inputs_by_txid.entry(inp.prev_txid).or_default().push(idx);
    }

    // Decode each unique funding transaction once, verify all inputs referencing it,
    // and drop the decoded Transaction immediately so ARMv7 RAM never retains all
    // funding transaction ASTs simultaneously.
    for (prev_txid, idxs) in inputs_by_txid {
        let primary_idx = idxs[0];
        let primary = &inputs[primary_idx];
        if primary.prev_tx.is_empty() {
            return Err(AirgapError::FundingMismatch(format!(
                "Input #{primary_idx} missing funding transaction bytes"
            )));
        }
        let mut cursor = primary.prev_tx.as_slice();
        let funding_tx = Transaction::decode_with_witness(&mut cursor, true).map_err(|e| {
            AirgapError::FundingMismatch(format!(
                "Input #{primary_idx} funding tx decode failed: {e}"
            ))
        })?;
        if !cursor.is_empty() {
            return Err(AirgapError::FundingMismatch(format!(
                "Input #{primary_idx} funding tx has trailing bytes"
            )));
        }
        let computed_txid = funding_tx.txid();
        if *computed_txid.as_bytes() != prev_txid {
            return Err(AirgapError::FundingMismatch(format!(
                "Input #{primary_idx} funding txid mismatch"
            )));
        }

        for idx in idxs {
            let inp = &inputs[idx];
            let out_idx = usize::try_from(inp.prev_vout)
                .map_err(|_| AirgapError::FundingMismatch(format!("Input #{idx} vout overflow")))?;
            let prev_out = funding_tx.outputs.get(out_idx).ok_or_else(|| {
                AirgapError::FundingMismatch(format!(
                    "Input #{idx} vout {} out of range ({} outputs)",
                    inp.prev_vout,
                    funding_tx.outputs.len()
                ))
            })?;
            if prev_out.value.to_sat() != inp.value_sat {
                return Err(AirgapError::FundingMismatch(format!(
                    "Input #{idx} value mismatch (claimed {}, funding tx has {})",
                    inp.value_sat,
                    prev_out.value.to_sat()
                )));
            }
            if prev_out.script_pubkey.as_bytes() != inp.prev_script.as_slice() {
                return Err(AirgapError::FundingMismatch(format!(
                    "Input #{idx} script_pubkey does not match funding transaction"
                )));
            }
        }
    }
    Ok(())
}

const fn is_private_mint_opcode(op: u8) -> bool {
    op == Opcode::OP_SPARKMINT.to_u8()
        || op == Opcode::OP_SPARKSMINT.to_u8()
        || op == Opcode::OP_LELANTUSMINT.to_u8()
        || op == Opcode::OP_LELANTUSJMINT.to_u8()
        || op == Opcode::OP_SIGMAMINT.to_u8()
}

fn review_transparent_or_mint(
    req: &TransparentSignRequest,
    view: &FiroAccountView,
    params: &Params,
) -> Result<TxReviewSummary, AirgapError> {
    if req.version != TX_FORMAT_VERSION {
        return Err(AirgapError::UnsupportedVersion(req.version));
    }
    let net = verify_wire_network(req.network, view.network)?;
    if req.account != view.account {
        return Err(AirgapError::InvalidRequest(format!(
            "Request account #{} does not match open account #{}",
            req.account, view.account
        )));
    }
    if let Some(fp) = req.account_fp
        && fp != view.account_fp
    {
        return Err(AirgapError::FingerprintMismatch);
    }
    if req.tx_version != 1 && req.tx_version != 2 {
        return Err(AirgapError::InvalidRequest(format!(
            "Unsupported transparent transaction version {}",
            req.tx_version
        )));
    }
    if req.inputs.is_empty() || req.inputs.len() > MAX_DEVICE_INPUTS {
        return Err(AirgapError::InvalidRequest(format!(
            "Transaction input count {} out of range (1..={MAX_DEVICE_INPUTS})",
            req.inputs.len()
        )));
    }
    let total_outs = req.outputs.len().saturating_add(req.spark_mints.len());
    if total_outs == 0 || total_outs > MAX_DEVICE_OUTPUTS {
        return Err(AirgapError::InvalidRequest(format!(
            "Transaction output count {total_outs} out of range (1..={MAX_DEVICE_OUTPUTS})"
        )));
    }

    // 1. Trustlessly verify every input against its full funding transaction.
    verify_funding_txs(&req.inputs)?;

    // 2. Re-derive every input's P2PKH or Exchange script from device keys.
    let mut input_total_sat: u64 = 0;
    let mut has_nonfinal_sequence = false;
    for (idx, inp) in req.inputs.iter().enumerate() {
        check_sat_range(inp.value_sat, "Input amount")?;
        if inp.branch != BIP44_EXTERNAL_CHAIN && inp.branch != BIP44_INTERNAL_CHAIN {
            return Err(AirgapError::InvalidRequest(format!(
                "Input #{idx} has unsupported BIP-44 branch {}",
                inp.branch
            )));
        }
        if inp.index >= HARDENED_BIT {
            return Err(AirgapError::InvalidRequest(format!(
                "Input #{idx} has hardened address index"
            )));
        }
        let (pk, p2pkh_addr) = view.derive_transparent_pubkey(inp.branch, inp.index)?;
        let expected_p2pkh = p2pkh_addr.script_pubkey();
        let expected_exchange = TransparentAddress::exchange(pk.pubkey_hash(), net).script_pubkey();
        if inp.prev_script != expected_p2pkh.as_bytes()
            && inp.prev_script != expected_exchange.as_bytes()
        {
            return Err(AirgapError::ScriptMismatch(format!(
                "Input #{idx} prev_script does not match device key at {}/{}",
                inp.branch, inp.index
            )));
        }
        if inp.sequence < u32::MAX {
            has_nonfinal_sequence = true;
        }
        input_total_sat = input_total_sat
            .checked_add(inp.value_sat)
            .ok_or_else(|| AirgapError::InvalidRequest("Input total overflow".to_string()))?;
    }
    check_sat_range(input_total_sat, "Input total")?;

    // 3. Classify every Spark Mint output and transparent output exhaustively.
    let mut recipients = Vec::new();
    let mut data_outputs = Vec::new();
    let mut warnings = Vec::new();
    let mut send_total_sat: u64 = 0;
    let mut change_total_sat: u64 = 0;
    // Base tx header (version 4 + in/out varints 2 + locktime 4) + ~148 B per P2PKH/Exchange input.
    let mut estimated_tx_bytes: usize = 10 + 148 * req.inputs.len();

    for (idx, mint) in req.spark_mints.iter().enumerate() {
        if mint.value_sat == 0 {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark mint #{idx} has zero amount"
            )));
        }
        check_sat_range(mint.value_sat, "Spark mint amount")?;
        if mint.memo.len() > params.memo_bytes {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark mint #{idx} memo exceeds {} bytes",
                params.memo_bytes
            )));
        }
        let decoded_addr = SparkAddress::decode_for_network(&mint.spark_address, net)
            .map_err(|e| AirgapError::InvalidRequest(format!("Invalid Spark mint address: {e}")))?;

        let kind = match (mint.is_own_spark, mint.own_diversifier) {
            (true, Some(d)) => {
                let derived = view.derive_spark_address(d, params);
                if derived != decoded_addr {
                    return Err(AirgapError::ScriptMismatch(format!(
                        "Spark mint #{idx} claimed own address at d={d}, but derived address differs"
                    )));
                }
                RecipientDisplayKind::OwnSpark
            }
            (true, None) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Spark mint #{idx} marked own without diversifier"
                )));
            }
            (false, Some(_)) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Spark mint #{idx} carries own_diversifier while is_own_spark is false"
                )));
            }
            (false, None) => RecipientDisplayKind::Spark,
        };

        send_total_sat = send_total_sat
            .checked_add(mint.value_sat)
            .ok_or_else(|| AirgapError::InvalidRequest("Output total overflow".to_string()))?;
        // Each OP_SPARKMINT TxOut is 8 B value + 3 B varint + 1 B opcode + ~270 B serialized Coin.
        estimated_tx_bytes = estimated_tx_bytes.saturating_add(282);
        let (memo_disp, memo_flagged) = format_spark_memo_for_display(&mint.memo);
        if memo_flagged {
            warnings.push(format!(
                "Spark mint #{idx} memo contains escaped control/BiDi characters"
            ));
        }
        recipients.push(RecipientView {
            kind,
            address: decoded_addr.encode(net),
            amount_sat: mint.value_sat,
            memo: memo_disp,
        });
    }

    for (idx, out) in req.outputs.iter().enumerate() {
        check_sat_range(out.value_sat, "Output amount")?;
        if let Some(&first_op) = out.script_pubkey.first() {
            if is_private_mint_opcode(first_op) {
                return Err(AirgapError::InvalidRequest(format!(
                    "Transparent output #{idx} cannot contain a raw privacy mint opcode (use spark_mints)"
                )));
            }
            if !req.spark_mints.is_empty() && first_op == Opcode::OP_EXCHANGEADDR.to_u8() {
                let script = ScriptBuf::from_bytes(out.script_pubkey.clone());
                let addr_s = TransparentAddress::from_script(&script, net)
                    .map_or_else(|| "EXX...".to_string(), |a| a.encode());
                return Err(AirgapError::ExchangeAddressForbidden(addr_s));
            }
        }
        estimated_tx_bytes = estimated_tx_bytes.saturating_add(9 + out.script_pubkey.len());
        match (out.is_change, out.branch, out.index) {
            (true, Some(branch), Some(index)) => {
                if out.value_sat == 0 {
                    return Err(AirgapError::InvalidRequest(format!(
                        "Change output #{idx} has zero amount"
                    )));
                }
                if branch != BIP44_INTERNAL_CHAIN {
                    return Err(AirgapError::InvalidRequest(format!(
                        "Change output #{idx} must use internal change branch 1 (got {branch})"
                    )));
                }
                if index >= HARDENED_BIT {
                    return Err(AirgapError::InvalidRequest(format!(
                        "Change output #{idx} has hardened index"
                    )));
                }
                let (_, addr) = view.derive_transparent_pubkey(branch, index)?;
                if out.script_pubkey != addr.script_pubkey().as_bytes() {
                    return Err(AirgapError::ScriptMismatch(format!(
                        "Change output #{idx} script does not match device key at {branch}/{index}"
                    )));
                }
                if index > CHANGE_INDEX_WARN_THRESHOLD {
                    warnings.push(format!(
                        "Unusually high transparent change index ({branch}/{index})"
                    ));
                }
                change_total_sat =
                    change_total_sat.checked_add(out.value_sat).ok_or_else(|| {
                        AirgapError::InvalidRequest("Change total overflow".to_string())
                    })?;
                continue;
            }
            (true, _, _) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Change output #{idx} missing branch/index derivation path"
                )));
            }
            (false, Some(_), _) | (false, _, Some(_)) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Non-change output #{idx} must not carry a change derivation path"
                )));
            }
            (false, None, None) => {}
        }

        send_total_sat = send_total_sat
            .checked_add(out.value_sat)
            .ok_or_else(|| AirgapError::InvalidRequest("Output total overflow".to_string()))?;

        let script = ScriptBuf::from_bytes(out.script_pubkey.clone());
        if let Some(addr) = TransparentAddress::from_script(&script, net) {
            if out.value_sat == 0 {
                return Err(AirgapError::InvalidRequest(format!(
                    "Transparent output #{idx} has zero amount"
                )));
            }
            let kind = if addr.is_exchange() {
                RecipientDisplayKind::Exchange
            } else {
                RecipientDisplayKind::Transparent
            };
            recipients.push(RecipientView {
                kind,
                address: addr.encode(),
                amount_sat: out.value_sat,
                memo: String::new(),
            });
        } else {
            data_outputs.push(classify_op_return_or_nonstandard(
                out.value_sat,
                &out.script_pubkey,
            )?);
        }
    }

    let output_total_sat = send_total_sat
        .checked_add(change_total_sat)
        .ok_or_else(|| AirgapError::InvalidRequest("Output total overflow".to_string()))?;
    if output_total_sat > input_total_sat {
        return Err(AirgapError::InvalidRequest(
            "Transaction outputs exceed verified input total".to_string(),
        ));
    }
    let fee_sat = input_total_sat - output_total_sat;
    check_sat_range(fee_sat, "Network fee")?;

    let tx_kind = if req.spark_mints.is_empty() {
        TxKindDisplay::Transparent
    } else {
        TxKindDisplay::SparkMint
    };

    Ok(TxReviewSummary {
        tx_kind,
        network: net,
        account: req.account,
        recipients,
        data_outputs,
        input_total_sat,
        send_total_sat,
        change_total_sat,
        change_is_spark: false,
        fee_sat,
        input_count: req.inputs.len(),
        output_count: total_outs,
        estimated_tx_bytes,
        lock_time: req.lock_time,
        has_nonfinal_sequence,
        warnings,
        spark_name: None,
    })
}

fn sign_transparent_or_mint_verified(
    req: &TransparentSignRequest,
    keys: &FiroAccountKeys,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<FiroSignedTx, AirgapError> {
    let net = keys.network();

    let inputs: Vec<TxIn> = req
        .inputs
        .iter()
        .map(|inp| TxIn {
            previous_output: OutPoint::new(Txid::from_bytes(inp.prev_txid), inp.prev_vout),
            script_sig: ScriptBuf::new(),
            sequence: inp.sequence,
            witness: Witness::default(),
        })
        .collect();

    let mut tx_outputs = Vec::with_capacity(req.spark_mints.len() + req.outputs.len());

    // Build OP_SPARKMINT outputs first (matching firo-wallet & firod layout).
    if !req.spark_mints.is_empty() {
        let mut mint_data = Vec::with_capacity(req.spark_mints.len());
        for m in &req.spark_mints {
            let addr = SparkAddress::decode_for_network(&m.spark_address, net)
                .map_err(|e| AirgapError::InvalidRequest(format!("Spark mint addr: {e}")))?;
            mint_data.push(MintedCoinData {
                address: addr,
                v: m.value_sat,
                memo: m.memo.clone(),
            });
        }
        let serial_context = mint_serial_context(&inputs);
        let mint_tx = MintTransaction::new(params, &mint_data, &serial_context, rng)
            .map_err(|e| AirgapError::Crypto(format!("Spark mint proving failed: {e}")))?;
        if !mint_tx
            .verify(params)
            .map_err(|e| AirgapError::Crypto(format!("Spark mint self-verify error: {e}")))?
        {
            return Err(AirgapError::Crypto(
                "Spark mint Schnorr self-verification failed".to_string(),
            ));
        }
        for (stream, m) in mint_tx
            .serialize_coin_streams()
            .into_iter()
            .zip(req.spark_mints.iter())
        {
            tx_outputs.push(TxOut::new(
                Amount::from_sat(m.value_sat),
                ScriptBuf::new_spark_mint(&stream),
            ));
        }
    }

    for out in &req.outputs {
        tx_outputs.push(TxOut::new(
            Amount::from_sat(out.value_sat),
            ScriptBuf::from_bytes(out.script_pubkey.clone()),
        ));
    }

    let mut tx = Transaction {
        version: req.tx_version,
        tx_type: TxType::Normal,
        inputs,
        outputs: tx_outputs,
        lock_time: req.lock_time,
        extra_payload: Vec::new(),
    };

    let mut external_branch: Option<ExtendedPrivKey> = None;
    let mut internal_branch: Option<ExtendedPrivKey> = None;
    let mut key_cache: BTreeMap<(u32, u32), (SecretKey, PublicKey)> = BTreeMap::new();
    let mut precomp = (req.inputs.len() >= 2).then(|| LegacySighashAllPrecomp::new(&tx));
    let mut script_sigs = Vec::with_capacity(req.inputs.len());

    for (idx, inp) in req.inputs.iter().enumerate() {
        let (sk, pk) = match key_cache.entry((inp.branch, inp.index)) {
            alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            alloc::collections::btree_map::Entry::Vacant(entry) => {
                let branch = match inp.branch {
                    BIP44_INTERNAL_CHAIN => match &internal_branch {
                        Some(b) => b,
                        None => internal_branch
                            .insert(keys.derive_transparent_branch_xprv(BIP44_INTERNAL_CHAIN)?),
                    },
                    BIP44_EXTERNAL_CHAIN => match &external_branch {
                        Some(b) => b,
                        None => external_branch
                            .insert(keys.derive_transparent_branch_xprv(BIP44_EXTERNAL_CHAIN)?),
                    },
                    other => {
                        return Err(AirgapError::InvalidRequest(format!(
                            "unsupported transparent branch {other}"
                        )));
                    }
                };
                let child = branch
                    .derive_child(
                        ChildNumber::normal(inp.index)
                            .map_err(|e| AirgapError::InvalidRequest(e.to_string()))?,
                    )
                    .map_err(|e| {
                        AirgapError::Crypto(format!("child key derivation failed: {e}"))
                    })?;
                let sk = child.secret_key().clone();
                let pk = sk.public_key();
                entry.insert((sk, pk))
            }
        };
        let prev_script = ScriptBuf::from_bytes(inp.prev_script.clone());
        let sighash = if let Some(ref mut p) = precomp {
            p.sighash_all(idx, &prev_script)
        } else {
            legacy_sighash(&tx, idx, &prev_script, SighashType::ALL)
        };
        let sig = sk.sign_digest(sighash.as_bytes());
        if pk.verify_digest(sighash.as_bytes(), &sig).is_err() {
            return Err(AirgapError::Crypto(format!(
                "ECDSA self-verification failed on input #{idx}"
            )));
        }
        let mut sig_bytes = sig.to_der();
        sig_bytes.push(SighashType::ALL.to_u8());
        let mut script_sig = ScriptBuf::new();
        script_sig.push_slice(&sig_bytes);
        script_sig.push_slice(&pk.to_compressed_bytes());
        script_sigs.push(script_sig);
    }
    drop(precomp);

    for (tx_in, sig_script) in tx.inputs.iter_mut().zip(script_sigs) {
        tx_in.script_sig = sig_script;
    }

    let mut raw = Vec::new();
    tx.encode_with_witness(&mut raw, true)
        .map_err(|e| AirgapError::Encode(format!("consensus tx encode failed: {e}")))?;
    Ok(FiroSignedTx::FullTransaction(raw))
}

fn sign_transparent_or_mint(
    req: &TransparentSignRequest,
    keys: &FiroAccountKeys,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<FiroSignedTx, AirgapError> {
    let view = keys.to_account_view(params)?;
    let _summary = review_transparent_or_mint(req, &view, params)?;
    sign_transparent_or_mint_verified(req, keys, params, rng)
}

// ---------------------------------------------------------------------------
// Split Spark V2 Spend review & signing
// ---------------------------------------------------------------------------

struct VerifiedSparkNameTxParts {
    pre_tx: Transaction,
    out_coins: Vec<Coin>,
    cover_set_ids: Vec<u64>,
    block_hashes: BTreeMap<u64, Uint256>,
    c1: Vec<SparkPoint>,
    grootle_proofs: Vec<GrootleProof>,
    balance_proof: SchnorrProof,
    range_proof: BpPlusProof,
    fee_sat: u64,
    transparent_total_sat: u64,
    extension_commitment: Uint256,
}

struct VerifiedSparkNameState {
    name_data: SparkNameTxData,
    ivk: crate::spark::IncomingViewKey,
    target_addr: SparkAddress,
    old_addr: Option<SparkAddress>,
    tx_parts: VerifiedSparkNameTxParts,
}

struct VerifiedSparkSpendState {
    summary: TxReviewSummary,
    tx_sig_hash: [u8; 32],
    mu: SparkScalar,
    ctx: crate::spark::ChaumV2Context,
    s1: Vec<SparkPoint>,
    tags: Vec<SparkPoint>,
    chaum_x: Zeroizing<Vec<SparkScalar>>,
    chaum_z: Zeroizing<Vec<SparkScalar>>,
    spark_name: Option<alloc::boxed::Box<VerifiedSparkNameState>>,
}

fn verify_spark_spend_v2(
    req: &SparkSpendSignRequest,
    view: &FiroAccountView,
    params: &Params,
) -> Result<VerifiedSparkSpendState, AirgapError> {
    if req.version != TX_FORMAT_VERSION {
        return Err(AirgapError::UnsupportedVersion(req.version));
    }
    let net = verify_wire_network(req.network, view.network)?;
    if req.account != view.account {
        return Err(AirgapError::InvalidRequest(format!(
            "Request account #{} does not match open account #{}",
            req.account, view.account
        )));
    }
    if let Some(fp) = req.account_fp
        && fp != view.account_fp
    {
        return Err(AirgapError::FingerprintMismatch);
    }
    let fvk = view.spark_view.full().ok_or_else(|| {
        AirgapError::InvalidRequest(
            "FullViewKey required to verify Spark V2 spend inputs".to_string(),
        )
    })?;
    let ivk = fvk.incoming_view_key();

    let mut warnings = Vec::new();

    // Validate optional Spark Name V2.1 extension metadata and enforce commitment binding.
    let (expected_ext_commitment, spark_name_ctx) = if let Some(ref sn) = req.spark_name {
        if !is_spark_name_valid(&sn.name) {
            return Err(AirgapError::InvalidRequest(
                "Invalid Spark Name: must be 1..=20 ASCII [0-9A-Za-z.-]".to_string(),
            ));
        }
        if sn.validity_blocks == 0 || sn.validity_blocks > MAX_SPARK_NAME_VALIDITY_BLOCKS {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark Name validity_blocks {} out of range (1..={MAX_SPARK_NAME_VALIDITY_BLOCKS})",
                sn.validity_blocks
            )));
        }
        if sn.additional_info.len() > MAX_ADDITIONAL_INFO_LEN {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark Name additional_info exceeds {MAX_ADDITIONAL_INFO_LEN} bytes"
            )));
        }
        if sn.target_diversifier > i32::MAX as u64 {
            return Err(AirgapError::InvalidRequest(
                "Spark Name target_diversifier exceeds i32::MAX".to_string(),
            ));
        }
        let target_addr = view.derive_spark_address(sn.target_diversifier, params);
        let target_addr_str = target_addr.encode(net);

        let (operation, inputs_hash, old_addr, old_addr_str) = match sn.operation {
            SparkNameAction::Register => {
                if sn.old_diversifier.is_some() || sn.existing_expiration_height.is_some() {
                    return Err(AirgapError::InvalidRequest(
                        "Register Spark Name request must not carry transfer fields".to_string(),
                    ));
                }
                (
                    SparkNameOperation::Register,
                    Uint256::ZERO,
                    None,
                    String::new(),
                )
            }
            SparkNameAction::Transfer => {
                let old_div = sn.old_diversifier.ok_or_else(|| {
                    AirgapError::InvalidRequest(
                        "Transfer Spark Name request missing old_diversifier".to_string(),
                    )
                })?;
                if old_div > i32::MAX as u64 {
                    return Err(AirgapError::InvalidRequest(
                        "Spark Name old_diversifier exceeds i32::MAX".to_string(),
                    ));
                }
                if old_div == sn.target_diversifier {
                    return Err(AirgapError::InvalidRequest(
                        "Spark Name transfer target_diversifier must differ from old_diversifier"
                            .to_string(),
                    ));
                }
                let exp_h = sn.existing_expiration_height.ok_or_else(|| {
                    AirgapError::InvalidRequest(
                        "Transfer Spark Name request missing existing_expiration_height"
                            .to_string(),
                    )
                })?;
                if exp_h == 0 {
                    return Err(AirgapError::InvalidRequest(
                        "Transfer Spark Name existing_expiration_height must be positive"
                            .to_string(),
                    ));
                }
                let old_a = view.derive_spark_address(old_div, params);
                let old_s = old_a.encode(net);
                (
                    SparkNameOperation::Transfer,
                    spark_name_transfer_inputs_hash(exp_h),
                    Some(old_a),
                    old_s,
                )
            }
        };

        let name_data = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash,
            name: sn.name.clone(),
            spark_address: target_addr_str.clone(),
            address_ownership_proof: Vec::new(),
            validity_blocks: sn.validity_blocks,
            additional_info: sn.additional_info.as_bytes().to_vec(),
            hash_failsafe: 0,
            operation,
            old_spark_address: old_addr_str.clone(),
            transfer_ownership_proof: Vec::new(),
        };
        let expected_comm = spark_name_commitment(&name_data);
        if req.extension_commitment != expected_comm.to_bytes() {
            return Err(AirgapError::InvalidRequest(
                "Spark Name extension_commitment does not match request metadata".to_string(),
            ));
        }

        let required_name_fee = spark_name_fee_sat(sn.name.len(), sn.validity_blocks)
            .map_err(|e| AirgapError::InvalidRequest(format!("Spark Name fee error: {e}")))?;
        let comm_fund_addr =
            TransparentAddress::parse_for_network(net.community_fund_address(), net).map_err(
                |e| AirgapError::InvalidRequest(format!("Community fund address error: {e}")),
            )?;
        let TransparentAddressKind::P2pkh(comm_fund_pkh) = comm_fund_addr.kind() else {
            return Err(AirgapError::InvalidRequest(
                "Expected P2PKH Community Fund address".to_string(),
            ));
        };

        let (info_disp, info_flagged) = format_spark_memo_for_display(&sn.additional_info);
        if info_flagged {
            warnings
                .push("Spark Name metadata contains escaped control/BiDi characters".to_string());
        }
        if sn.validity_blocks < SPARK_NAME_BLOCKS_PER_YEAR {
            warnings.push(format!(
                "Short Spark Name validity ({} blocks < 1 year) — name expires early while paying full 1-year fee",
                sn.validity_blocks
            ));
        } else if !sn
            .validity_blocks
            .is_multiple_of(SPARK_NAME_BLOCKS_PER_YEAR)
        {
            warnings.push(format!(
                "Non-standard Spark Name validity ({} blocks is not an exact year multiple)",
                sn.validity_blocks
            ));
        }

        let review = SparkNameReview {
            operation: sn.operation,
            is_renewal: sn.is_renewal,
            name: sn.name.clone(),
            target_address: target_addr_str.clone(),
            target_diversifier: sn.target_diversifier,
            old_address: if old_addr.is_some() {
                Some(old_addr_str)
            } else {
                None
            },
            old_diversifier: sn.old_diversifier,
            validity_blocks: sn.validity_blocks,
            name_fee_sat: required_name_fee,
            additional_info: info_disp,
        };
        (
            expected_comm,
            Some((
                comm_fund_pkh,
                comm_fund_addr.encode(),
                required_name_fee,
                target_addr_str,
                review,
                (name_data, target_addr, old_addr),
            )),
        )
    } else {
        // Fail closed on unknown extension commitments when no Spark Name metadata is present.
        if req.extension_commitment != [0u8; 32] {
            return Err(AirgapError::InvalidRequest(
                "Non-zero Spark extension commitment without recognized Spark Name metadata"
                    .to_string(),
            ));
        }
        (Uint256::ZERO, None)
    };

    let w = req.inputs.len();
    let t = req.spark_outputs.len();
    if w == 0 || w > MAX_DEVICE_SPARK_INPUTS {
        return Err(AirgapError::InvalidRequest(format!(
            "Spark V2 input count {w} out of range (1..={MAX_DEVICE_SPARK_INPUTS})"
        )));
    }
    if t == 0 || t > MAX_SPARK_V2_OUTPUTS {
        return Err(AirgapError::InvalidRequest(format!(
            "Spark V2 output count {t} out of range (1..={MAX_SPARK_V2_OUTPUTS})"
        )));
    }
    if req.transparent_outputs.len() > MAX_DEVICE_OUTPUTS {
        return Err(AirgapError::InvalidRequest(
            "Too many transparent outputs in Spark spend".to_string(),
        ));
    }
    if req.grootle_proofs_bytes.len() != w {
        return Err(AirgapError::InvalidRequest(format!(
            "Grootle proof count {} does not match input count {w}",
            req.grootle_proofs_bytes.len()
        )));
    }
    check_sat_range(req.fee_sat, "Spark fee")?;

    // 1. Validate transparent outputs and enforce the HARD Exchange-address guardrail!
    let mut tx_outputs = Vec::with_capacity(req.transparent_outputs.len());
    let mut recipients = Vec::new();
    let data_outputs = Vec::new();
    let mut transparent_total_sat: u64 = 0;
    let mut matched_spark_name_fee_out = false;

    for (idx, tout) in req.transparent_outputs.iter().enumerate() {
        check_sat_range(tout.value_sat, "Transparent output amount")?;
        let script = ScriptBuf::from_bytes(tout.script_pubkey.clone());
        if script.as_bytes().first() == Some(&Opcode::OP_EXCHANGEADDR.to_u8())
            || script.is_exchange_p2pkh()
        {
            let addr_s = TransparentAddress::from_script(&script, net)
                .map_or_else(|| "EXX...".to_string(), |a| a.encode());
            return Err(AirgapError::ExchangeAddressForbidden(addr_s));
        }

        let raw_s = script.as_bytes();
        let has_spark_name_fee_prefix = raw_s.len() > 25
            && raw_s[0] == Opcode::OP_DUP.to_u8()
            && raw_s[1] == Opcode::OP_HASH160.to_u8()
            && raw_s[2] == 20
            && raw_s[23] == Opcode::OP_EQUALVERIFY.to_u8()
            && raw_s[24] == Opcode::OP_CHECKSIG.to_u8()
            && raw_s[25] == Opcode::OP_SPARKNAMEID.to_u8();
        if has_spark_name_fee_prefix {
            let Some((fee_pkh, emb_name, emb_addr)) = script.extract_spark_name_fee() else {
                return Err(AirgapError::ScriptMismatch(format!(
                    "Malformed OP_SPARKNAMEID fee script on transparent output #{idx}"
                )));
            };
            let Some((
                expected_comm_pkh,
                ref comm_fund_addr_str,
                required_name_fee,
                ref expected_target_addr,
                ref sn_review,
                _,
            )) = spark_name_ctx
            else {
                return Err(AirgapError::InvalidRequest(format!(
                    "Unexpected OP_SPARKNAMEID output #{idx} without Spark Name metadata"
                )));
            };
            if matched_spark_name_fee_out {
                return Err(AirgapError::InvalidRequest(
                    "Duplicate OP_SPARKNAMEID fee outputs in Spark Name transaction".to_string(),
                ));
            }
            if tout.is_own_transparent || tout.branch.is_some() || tout.index.is_some() {
                return Err(AirgapError::InvalidRequest(
                    "Spark Name fee output must not carry own transparent derivation path"
                        .to_string(),
                ));
            }
            if fee_pkh != expected_comm_pkh {
                return Err(AirgapError::ScriptMismatch(
                    "Spark Name fee output does not pay the Firo Community Fund".to_string(),
                ));
            }
            if emb_name != sn_review.name || emb_addr != *expected_target_addr {
                return Err(AirgapError::ScriptMismatch(
                    "Spark Name fee script tag does not match requested name and derived address"
                        .to_string(),
                ));
            }
            let canonical_fee_script = ScriptBuf::new_spark_name_fee(
                &expected_comm_pkh,
                &sn_review.name,
                expected_target_addr,
            );
            if script != canonical_fee_script {
                return Err(AirgapError::ScriptMismatch(
                    "Non-canonical OP_SPARKNAMEID fee script encoding".to_string(),
                ));
            }
            if tout.value_sat != required_name_fee {
                return Err(AirgapError::InvalidRequest(format!(
                    "Spark Name fee output {} sat does not match required {} sat",
                    tout.value_sat, required_name_fee
                )));
            }
            matched_spark_name_fee_out = true;
            recipients.push(RecipientView {
                kind: RecipientDisplayKind::SparkNameFee,
                address: comm_fund_addr_str.clone(),
                amount_sat: tout.value_sat,
                memo: format!("@{}", sn_review.name),
            });
            transparent_total_sat = transparent_total_sat
                .checked_add(tout.value_sat)
                .ok_or_else(|| {
                    AirgapError::InvalidRequest("Transparent total overflow".to_string())
                })?;
            tx_outputs.push(TxOut::new(Amount::from_sat(tout.value_sat), script));
            continue;
        }

        let addr = TransparentAddress::from_script(&script, net).ok_or_else(|| {
            AirgapError::InvalidRequest(format!(
                "Spark V2 spend transparent output #{idx} must be a standard P2PKH/P2SH address (OP_RETURN/non-standard scripts are not allowed in Spark spends)"
            ))
        })?;
        if addr.is_exchange() {
            return Err(AirgapError::ExchangeAddressForbidden(addr.encode()));
        }
        let kind = match (tout.is_own_transparent, tout.branch, tout.index) {
            (true, Some(branch), Some(index)) => {
                if index >= HARDENED_BIT {
                    return Err(AirgapError::InvalidRequest(format!(
                        "Own transparent output #{idx} has hardened index"
                    )));
                }
                let (_, derived) = view.derive_transparent_pubkey(branch, index)?;
                if derived != addr {
                    return Err(AirgapError::ScriptMismatch(format!(
                        "Unshield output #{idx} does not match device transparent key at {branch}/{index}"
                    )));
                }
                if index > CHANGE_INDEX_WARN_THRESHOLD {
                    warnings.push(format!(
                        "Unusually high transparent unshield index ({branch}/{index})"
                    ));
                }
                RecipientDisplayKind::OwnTransparent
            }
            (true, _, _) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Own transparent output #{idx} missing branch/index"
                )));
            }
            (false, Some(_), _) | (false, _, Some(_)) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "External transparent output #{idx} must not carry derivation path"
                )));
            }
            (false, None, None) => RecipientDisplayKind::Transparent,
        };
        if tout.value_sat == 0 {
            return Err(AirgapError::InvalidRequest(format!(
                "Transparent output #{idx} has zero value"
            )));
        }
        recipients.push(RecipientView {
            kind,
            address: addr.encode(),
            amount_sat: tout.value_sat,
            memo: String::new(),
        });

        transparent_total_sat = transparent_total_sat
            .checked_add(tout.value_sat)
            .ok_or_else(|| AirgapError::InvalidRequest("Transparent total overflow".to_string()))?;
        tx_outputs.push(TxOut::new(Amount::from_sat(tout.value_sat), script));
    }

    if spark_name_ctx.is_some() && !matched_spark_name_fee_out {
        return Err(AirgapError::InvalidRequest(
            "Spark Name transaction is missing the required V2.1 Community Fund fee output"
                .to_string(),
        ));
    }

    // 2. Compute pre-proof consensus tx shell hash (`tx_sig_hash = tx.txid()`).
    let pre_tx = Transaction {
        version: 3,
        tx_type: TxType::SparkV2,
        inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new_spark_spend())],
        outputs: tx_outputs,
        lock_time: req.lock_time,
        extra_payload: Vec::new(),
    };
    let tx_sig_hash = *pre_tx.txid().as_bytes();

    // 3. Decrypt, identify, and recover EVERY spent input Coin using our own ivk/fvk!
    let mut cover_set_ids = Vec::with_capacity(w);
    let mut referenced_sets = BTreeSet::new();
    let mut s1 = Vec::with_capacity(w);
    let mut c1 = Vec::with_capacity(w);
    let mut tags = Vec::with_capacity(w);
    let mut seen_tags = BTreeSet::new();
    let mut chaum_x = Zeroizing::new(Vec::with_capacity(w));
    let mut chaum_z = Zeroizing::new(Vec::with_capacity(w));
    let mut input_total_sat: u64 = 0;

    for (u, inp) in req.inputs.iter().enumerate() {
        if inp.cover_set_id == 0 || inp.cover_set_id > MAX_COVER_SET_ID {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark input #{u} cover_set_id {} out of range (1..={MAX_COVER_SET_ID})",
                inp.cover_set_id
            )));
        }
        if inp.serial_context.len() > 16 * 1024 {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark input coin #{u} serial_context too large"
            )));
        }
        let mut cursor = inp.coin_bytes.as_slice();
        let mut coin =
            Coin::decode_with_memo_bytes(&mut cursor, params.memo_bytes).map_err(|e| {
                AirgapError::Decode(format!("Spark input coin #{u} decode failed: {e}"))
            })?;
        if !cursor.is_empty() {
            return Err(AirgapError::Decode(format!(
                "Spark input coin #{u} has trailing bytes"
            )));
        }
        coin.serial_context.clone_from(&inp.serial_context);
        let identified = coin.identify(params, &ivk).map_err(|_| {
            AirgapError::ScriptMismatch(format!(
                "Spark input coin #{u} does not belong to this wallet"
            ))
        })?;
        let recovered = coin.recover(params, fvk, &identified).map_err(|e| {
            AirgapError::ScriptMismatch(format!("Spark input coin #{u} recovery failed: {e}"))
        })?;
        if recovered.tag.is_identity() || !seen_tags.insert(recovered.tag.to_bytes()) {
            return Err(AirgapError::InvalidRequest(format!(
                "Duplicate or invalid linking tag at Spark input #{u}"
            )));
        }
        check_sat_range(identified.v, "Spark input coin amount")?;
        input_total_sat = input_total_sat
            .checked_add(identified.v)
            .ok_or_else(|| AirgapError::InvalidRequest("Spark input total overflow".to_string()))?;

        let ser1 = hash_ser1(recovered.s, fvk.d_point());
        let val1 = hash_val1(recovered.s, fvk.d_point());
        let s1_pt = SparkPoint::lincomb2_ct(params.f, recovered.s, -params.h, ser1) + fvk.d_point();
        let c1_pt = SparkPoint::lincomb2_ct(
            params.g,
            SparkScalar::from_u64(identified.v),
            params.h,
            val1,
        );

        cover_set_ids.push(inp.cover_set_id);
        referenced_sets.insert(inp.cover_set_id);
        s1.push(s1_pt);
        c1.push(c1_pt);
        tags.push(recovered.tag);
        chaum_x.push(recovered.s);
        chaum_z.push(-ser1);
    }
    check_sat_range(input_total_sat, "Spark input total")?;

    // 4. Verify cover-set anchors match the exact referenced cover sets.
    if req.cover_set_anchors.len() != referenced_sets.len() {
        return Err(AirgapError::InvalidRequest(
            "Cover-set anchor count does not match referenced cover sets".to_string(),
        ));
    }
    let mut cover_set_representations = BTreeMap::new();
    let mut block_hashes = BTreeMap::new();
    for anchor in &req.cover_set_anchors {
        if !referenced_sets.contains(&anchor.cover_set_id) {
            return Err(AirgapError::InvalidRequest(format!(
                "Unexpected cover-set anchor {}",
                anchor.cover_set_id
            )));
        }
        let mut rep = Vec::with_capacity(64);
        rep.extend_from_slice(&anchor.set_hash);
        rep.extend_from_slice(&tx_sig_hash);
        if cover_set_representations
            .insert(anchor.cover_set_id, rep)
            .is_some()
        {
            return Err(AirgapError::InvalidRequest(format!(
                "Duplicate cover-set anchor {}",
                anchor.cover_set_id
            )));
        }
        block_hashes.insert(anchor.cover_set_id, Uint256::from_bytes(anchor.block_hash));
    }

    // 5. Re-derive EVERY Spark output Coin deterministically from `(address, v, memo, nonce_k, tags)`.
    let mut serial_context = Vec::new();
    let _ = encode_vec(&tags, &mut serial_context);

    let mut out_coins = Vec::with_capacity(t);
    let mut seen_out_serials: BTreeSet<[u8; 34]> = BTreeSet::new();
    let mut seen_nonce_k: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut spark_send_total_sat: u64 = 0;
    let mut change_total_sat: u64 = 0;

    for (j, sout) in req.spark_outputs.iter().enumerate() {
        check_sat_range(sout.value_sat, "Spark output amount")?;
        if sout.memo.len() > params.memo_bytes {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark output #{j} memo exceeds {} bytes",
                params.memo_bytes
            )));
        }
        let addr = SparkAddress::decode_for_network(&sout.spark_address, net).map_err(|e| {
            AirgapError::InvalidRequest(format!("Spark output #{j} invalid address: {e}"))
        })?;
        let k = SparkScalar::from_bytes(&sout.nonce_k).map_err(|_| {
            AirgapError::InvalidRequest(format!("Spark output #{j} invalid blinding scalar k"))
        })?;
        if k.is_zero() {
            return Err(AirgapError::InvalidRequest(format!(
                "Spark output #{j} blinding scalar k cannot be zero"
            )));
        }
        if !seen_nonce_k.insert(sout.nonce_k) {
            return Err(AirgapError::InvalidRequest(format!(
                "Duplicate Spark output blinding scalar nonce_k at index #{j}"
            )));
        }
        let coin = Coin::new(
            params,
            CoinType::Spend,
            k,
            &addr,
            sout.value_sat,
            &sout.memo,
            serial_context.clone(),
        )
        .map_err(|e| AirgapError::Crypto(format!("Spark output #{j} coin build failed: {e}")))?;
        if coin.s.is_identity() || !seen_out_serials.insert(coin.s.to_bytes()) {
            return Err(AirgapError::InvalidRequest(format!(
                "Duplicate or invalid Spark output serial commitment at index #{j}"
            )));
        }
        out_coins.push(coin);

        match (sout.is_change, sout.change_diversifier) {
            (true, Some(d)) => {
                let derived = view.derive_spark_address(d, params);
                if derived != addr {
                    return Err(AirgapError::ScriptMismatch(format!(
                        "Spark change output #{j} does not match own Spark address at d={d}"
                    )));
                }
                if d != SPARK_CHANGE_DIVERSIFIER && d > SPARK_CHANGE_DIV_WARN_THRESHOLD {
                    warnings.push(format!("Unusually high Spark change diversifier (d={d})"));
                }
                change_total_sat =
                    change_total_sat
                        .checked_add(sout.value_sat)
                        .ok_or_else(|| {
                            AirgapError::InvalidRequest("Spark change total overflow".to_string())
                        })?;
            }
            (true, None) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Spark change output #{j} missing change_diversifier"
                )));
            }
            (false, Some(_)) => {
                return Err(AirgapError::InvalidRequest(format!(
                    "Non-change Spark output #{j} must not carry change_diversifier"
                )));
            }
            (false, None) => {
                if sout.value_sat == 0 {
                    return Err(AirgapError::InvalidRequest(format!(
                        "Spark recipient output #{j} has zero value"
                    )));
                }
                spark_send_total_sat = spark_send_total_sat
                    .checked_add(sout.value_sat)
                    .ok_or_else(|| {
                        AirgapError::InvalidRequest("Spark recipient total overflow".to_string())
                    })?;
                let (memo_disp, memo_flagged) = format_spark_memo_for_display(&sout.memo);
                if memo_flagged {
                    warnings.push(format!(
                        "Spark output #{j} memo contains escaped control/BiDi characters"
                    ));
                }
                recipients.push(RecipientView {
                    kind: RecipientDisplayKind::Spark,
                    address: addr.encode(net),
                    amount_sat: sout.value_sat,
                    memo: memo_disp,
                });
            }
        }
    }

    // 6. Exact value conservation: verified inputs == spark_outs + transparent_outs + fee!
    let send_total_sat = transparent_total_sat
        .checked_add(spark_send_total_sat)
        .ok_or_else(|| AirgapError::InvalidRequest("Send total overflow".to_string()))?;
    let expected_total = send_total_sat
        .checked_add(change_total_sat)
        .and_then(|v| v.checked_add(req.fee_sat))
        .ok_or_else(|| AirgapError::InvalidRequest("Output + fee overflow".to_string()))?;
    if expected_total != input_total_sat {
        return Err(AirgapError::InvalidRequest(format!(
            "Spark value balance mismatch (inputs {input_total_sat}, outputs + fee {expected_total})"
        )));
    }

    // 7. Decode companion proofs strictly (zero trailing bytes, non-identity points,
    //    exact Spark V2 dimensions) and verify Schnorr balance proof!
    let expected_m = params.m_grootle;
    let expected_f = expected_m.saturating_mul(params.n_grootle.saturating_sub(1));
    let mut grootle_proofs = Vec::with_capacity(w);
    for (u, raw) in req.grootle_proofs_bytes.iter().enumerate() {
        let mut cursor = raw.as_slice();
        let gp = GrootleProof::consensus_decode(&mut cursor)
            .map_err(|e| AirgapError::Decode(format!("Grootle proof #{u} decode failed: {e}")))?;
        if !cursor.is_empty() {
            return Err(AirgapError::Decode(format!(
                "Grootle proof #{u} has trailing bytes"
            )));
        }
        if gp.a.is_identity()
            || gp.b.is_identity()
            || gp.x.len() != expected_m
            || gp.x1.len() != expected_m
            || gp.f.len() != expected_f
            || gp.x.iter().any(SparkPoint::is_identity)
            || gp.x1.iter().any(SparkPoint::is_identity)
        {
            return Err(AirgapError::InvalidRequest(format!(
                "Grootle proof #{u} violates strict Spark V2 point/dimension rules"
            )));
        }
        grootle_proofs.push(gp);
    }

    let balance_proof = {
        let mut cursor = req.balance_proof_bytes.as_slice();
        let bp = SchnorrProof::consensus_decode(&mut cursor)
            .map_err(|e| AirgapError::Decode(format!("Balance proof decode failed: {e}")))?;
        if !cursor.is_empty() {
            return Err(AirgapError::Decode(
                "Balance proof has trailing bytes".to_string(),
            ));
        }
        if bp.a.is_identity() {
            return Err(AirgapError::InvalidRequest(
                "Balance proof commitment point cannot be identity".to_string(),
            ));
        }
        bp
    };

    let expected_bp_rounds =
        (64usize.saturating_mul(t.next_power_of_two())).trailing_zeros() as usize;
    let range_proof = {
        let mut cursor = req.range_proof_bytes.as_slice();
        let rp = BpPlusProof::consensus_decode(&mut cursor)
            .map_err(|e| AirgapError::Decode(format!("Range proof decode failed: {e}")))?;
        if !cursor.is_empty() {
            return Err(AirgapError::Decode(
                "Range proof has trailing bytes".to_string(),
            ));
        }
        if rp.a.is_identity()
            || rp.a1.is_identity()
            || rp.b.is_identity()
            || rp.l.len() != expected_bp_rounds
            || rp.r.len() != expected_bp_rounds
            || rp.l.iter().any(SparkPoint::is_identity)
            || rp.r.iter().any(SparkPoint::is_identity)
        {
            return Err(AirgapError::InvalidRequest(
                "Range proof violates strict Spark V2 point/round rules".to_string(),
            ));
        }
        rp
    };

    let fee_plus_vout = req
        .fee_sat
        .checked_add(transparent_total_sat)
        .ok_or_else(|| AirgapError::InvalidRequest("fee + vout overflow".to_string()))?;

    // Independently verify the companion's Schnorr value-balance proof (~2 scalar mults).
    let mut balance_stmt = SparkPoint::IDENTITY;
    for pt in &c1 {
        balance_stmt += *pt;
    }
    for coin in &out_coins {
        balance_stmt += -coin.c;
    }
    balance_stmt += -(params.g * SparkScalar::from_u64(fee_plus_vout));
    let schnorr = Schnorr::new(params.h);
    if !schnorr
        .verify(&[balance_stmt], &balance_proof)
        .map_err(|e| AirgapError::Crypto(format!("Balance proof verify error: {e}")))?
    {
        return Err(AirgapError::InvalidRequest(
            "Companion Schnorr value-balance proof is invalid".to_string(),
        ));
    }

    // 8. Recompute consensus binding hashes `inner`, `mu`, and `ChaumV2Context`.
    let inner = SpendTransaction::hash_bind_inner(
        &cover_set_representations,
        &s1,
        &c1,
        &tags,
        &grootle_proofs,
        &balance_proof,
        &range_proof,
    );
    let mu = SpendTransaction::hash_bind(&inner, &out_coins, fee_plus_vout);
    let ctx = SpendTransaction::build_chaum_v2_context(
        &out_coins,
        req.fee_sat,
        transparent_total_sat,
        expected_ext_commitment,
        &cover_set_ids,
        &block_hashes,
    );

    let (tx_kind, sn_review, sn_state) = match spark_name_ctx {
        Some((_, _, _, _, review, (name_data, target_addr, old_addr))) => (
            TxKindDisplay::SparkName,
            Some(review),
            Some(alloc::boxed::Box::new(VerifiedSparkNameState {
                name_data,
                ivk,
                target_addr,
                old_addr,
                tx_parts: VerifiedSparkNameTxParts {
                    pre_tx,
                    out_coins,
                    cover_set_ids,
                    block_hashes,
                    c1,
                    grootle_proofs,
                    balance_proof,
                    range_proof,
                    fee_sat: req.fee_sat,
                    transparent_total_sat,
                    extension_commitment: expected_ext_commitment,
                },
            })),
        ),
        None => (TxKindDisplay::SparkSpendV2, None, None),
    };

    let summary = TxReviewSummary {
        tx_kind,
        network: net,
        account: req.account,
        recipients,
        data_outputs,
        input_total_sat,
        send_total_sat,
        change_total_sat,
        change_is_spark: true,
        fee_sat: req.fee_sat,
        input_count: w,
        output_count: req.transparent_outputs.len() + t,
        estimated_tx_bytes: 0,
        lock_time: req.lock_time,
        has_nonfinal_sequence: req.lock_time != 0,
        warnings,
        spark_name: sn_review,
    };

    Ok(VerifiedSparkSpendState {
        summary,
        tx_sig_hash,
        mu,
        ctx,
        s1,
        tags,
        chaum_x,
        chaum_z,
        spark_name: sn_state,
    })
}

fn sign_spark_spend_v2_verified(
    verified: &VerifiedSparkSpendState,
    keys: &FiroAccountKeys,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<FiroSignedTx, AirgapError> {
    let w = verified.s1.len();
    let chaum_y = Zeroizing::new(vec![keys.spark_spend_key().r(); w]);
    let chaum = Chaum::new(params.f, params.g, params.h, params.u);
    let proof: ChaumProofV2 = chaum
        .prove_v2(
            verified.mu,
            &verified.ctx,
            &verified.chaum_x,
            &chaum_y,
            &verified.chaum_z,
            &verified.s1,
            &verified.tags,
            rng,
        )
        .map_err(|e| AirgapError::Crypto(format!("ChaumProofV2 proving failed: {e}")))?;

    // Self-verify before returning so a corrupted proof never leaves the device.
    if !chaum.verify_v2(
        verified.mu,
        &verified.ctx,
        &verified.s1,
        &verified.tags,
        &proof,
    ) {
        return Err(AirgapError::Crypto(
            "ChaumProofV2 self-verification failed".to_string(),
        ));
    }

    let (spark_name_ownership_proof, spark_name_transfer_proof) = if let Some(ref sn) =
        verified.spark_name
    {
        let mut name_data = sn.name_data.clone();
        let ivk = &sn.ivk;
        let parts = &sn.tx_parts;

        let transfer_proof_bytes = if let Some(ref old_addr) = sn.old_addr {
            let m_xfer = spark_name_transfer_message(&name_data).map_err(|e| {
                AirgapError::Crypto(format!("Spark Name transfer message failed: {e}"))
            })?;
            let xfer_proof = old_addr
                .prove_ownership(params, m_xfer, keys.spark_spend_key(), ivk, rng)
                .map_err(|e| {
                    AirgapError::Crypto(format!("Spark Name transfer proof failed: {e}"))
                })?;
            if !old_addr
                .verify_ownership(params, m_xfer, &xfer_proof)
                .map_err(|e| {
                    AirgapError::Crypto(format!("Spark Name transfer verify error: {e}"))
                })?
            {
                return Err(AirgapError::Crypto(
                    "Spark Name transfer proof self-verification failed".to_string(),
                ));
            }
            let bytes = serialize(&xfer_proof);
            name_data.transfer_ownership_proof.clone_from(&bytes);
            Some(bytes)
        } else {
            None
        };

        // Reconstruct the exact consensus Spark V2 transaction (with ChaumProofV2 attached,
        // OP_SPARKSMINT outputs appended, and SparkNameTxData with empty address_ownership_proof)
        // to compute the exact txid bound by Firo Core CheckSparkNameTx.
        let spend = SpendTransaction {
            version: SpendTransactionVersion::V2,
            expected_output_count: parts.out_coins.len(),
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: parts.out_coins.clone(),
            set_id_block_hash: parts.block_hashes.clone(),
            cover_set_ids: parts.cover_set_ids.clone(),
            fee: parts.fee_sat,
            vout: parts.transparent_total_sat,
            extension_commitment: parts.extension_commitment,
            s1: verified.s1.clone(),
            c1: parts.c1.clone(),
            tags: verified.tags.clone(),
            grootle_proofs: parts.grootle_proofs.clone(),
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2: proof.clone(),
            balance_proof: parts.balance_proof.clone(),
            range_proof: parts.range_proof.clone(),
        };
        let mut tx_for_hash = parts.pre_tx.clone();
        spend
            .encode_payload(&mut tx_for_hash.extra_payload)
            .map_err(|e| AirgapError::Encode(format!("Spark V2 payload encode failed: {e}")))?;
        for coin in &parts.out_coins {
            let coin_bytes = serialize(coin);
            tx_for_hash.outputs.push(TxOut::new(
                Amount::ZERO,
                ScriptBuf::new_spark_smint(&coin_bytes),
            ));
        }
        name_data
            .consensus_encode(&mut tx_for_hash.extra_payload)
            .map_err(|e| AirgapError::Encode(format!("Spark Name encode failed: {e}")))?;

        let tx_digest = Uint256::from_bytes(*tx_for_hash.txid().as_bytes());
        let m_own = spark_name_ownership_message(&tx_digest, true).map_err(|e| {
            AirgapError::Crypto(format!("Spark Name ownership message failed: {e}"))
        })?;
        let own_proof = sn
            .target_addr
            .prove_ownership(params, m_own, keys.spark_spend_key(), ivk, rng)
            .map_err(|e| AirgapError::Crypto(format!("Spark Name ownership proof failed: {e}")))?;
        if !sn
            .target_addr
            .verify_ownership(params, m_own, &own_proof)
            .map_err(|e| AirgapError::Crypto(format!("Spark Name ownership verify error: {e}")))?
        {
            return Err(AirgapError::Crypto(
                "Spark Name ownership proof self-verification failed".to_string(),
            ));
        }
        (Some(serialize(&own_proof)), transfer_proof_bytes)
    } else {
        (None, None)
    };

    let chaum_proof_v2_bytes = serialize(&proof);
    let tags_bytes: Vec<Vec<u8>> = verified
        .tags
        .iter()
        .map(|t| t.to_bytes().to_vec())
        .collect();

    Ok(FiroSignedTx::SparkSpendSignature(SparkSpendSignature {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(keys.network()),
        account_fp: keys.account_fingerprint(),
        chaum_proof_v2_bytes,
        tags_bytes,
        tx_sig_hash: verified.tx_sig_hash,
        spark_name_ownership_proof,
        spark_name_transfer_proof,
    }))
}

fn sign_spark_spend_v2(
    req: &SparkSpendSignRequest,
    keys: &FiroAccountKeys,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<FiroSignedTx, AirgapError> {
    let view = keys.to_account_view(params)?;
    let verified = verify_spark_spend_v2(req, &view, params)?;
    sign_spark_spend_v2_verified(&verified, keys, params, rng)
}

// ---------------------------------------------------------------------------
// Opaque verified review handle (avoids duplicate confirm-time work on ARMv7)
// ---------------------------------------------------------------------------

enum VerifiedRequestInner {
    TransparentOrMint(TransparentSignRequest),
    SparkSpendV2(alloc::boxed::Box<VerifiedSparkSpendState>),
}

/// Opaque handle produced exclusively by [`review_sign_request_verified`],
/// binding the verified review summary and pre-computed Spark V2 witness state
/// to `(network, account, account_fp)` so [`sign_verified_request`] can sign on
/// confirm without re-deriving `FiroAccountView` or re-verifying all inputs.
pub struct VerifiedSignRequest {
    network: Network,
    account: u32,
    account_fp: [u8; 4],
    summary: TxReviewSummary,
    inner: VerifiedRequestInner,
}

impl VerifiedSignRequest {
    /// Returns the verified on-screen review summary.
    #[must_use]
    pub const fn summary(&self) -> &TxReviewSummary {
        &self.summary
    }

    /// Verified target network.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Verified BIP-44 account index.
    #[must_use]
    pub const fn account(&self) -> u32 {
        self.account
    }

    /// Verified 4-byte account fingerprint.
    #[must_use]
    pub const fn account_fp(&self) -> [u8; 4] {
        self.account_fp
    }
}

// ---------------------------------------------------------------------------
// Unified entry points
// ---------------------------------------------------------------------------

/// Trustlessly validates and summarizes any [`FiroSignRequest`] using only the
/// watch-only [`FiroAccountView`] and lightweight [`Params::minimal`] — touches
/// zero private spending keys — returning an opaque [`VerifiedSignRequest`]
/// ready for [`sign_verified_request`].
pub fn review_sign_request_verified(
    req: FiroSignRequest,
    view: &FiroAccountView,
    params: &Params,
) -> Result<VerifiedSignRequest, AirgapError> {
    match req {
        FiroSignRequest::TransparentOrMint(r) => {
            let summary = review_transparent_or_mint(&r, view, params)?;
            Ok(VerifiedSignRequest {
                network: view.network,
                account: view.account,
                account_fp: view.account_fp,
                summary,
                inner: VerifiedRequestInner::TransparentOrMint(r),
            })
        }
        FiroSignRequest::SparkSpendV2(r) => {
            let state = verify_spark_spend_v2(&r, view, params)?;
            let summary = state.summary.clone();
            Ok(VerifiedSignRequest {
                network: view.network,
                account: view.account,
                account_fp: view.account_fp,
                summary,
                inner: VerifiedRequestInner::SparkSpendV2(alloc::boxed::Box::new(state)),
            })
        }
    }
}

/// Trustlessly validates and summarizes any [`FiroSignRequest`] using only the
/// watch-only [`FiroAccountView`] and lightweight [`Params::minimal`] — touches
/// zero private spending keys.
pub fn review_sign_request(
    req: &FiroSignRequest,
    view: &FiroAccountView,
    params: &Params,
) -> Result<TxReviewSummary, AirgapError> {
    match req {
        FiroSignRequest::TransparentOrMint(r) => review_transparent_or_mint(r, view, params),
        FiroSignRequest::SparkSpendV2(r) => Ok(verify_spark_spend_v2(r, view, params)?.summary),
    }
}

/// Signs a previously verified [`VerifiedSignRequest`] after confirming that
/// `keys` match the exact `(network, account, account_fp)` bound at review time.
pub fn sign_verified_request(
    verified: &VerifiedSignRequest,
    keys: &FiroAccountKeys,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<FiroSignedTx, AirgapError> {
    if keys.network() != verified.network {
        return Err(AirgapError::NetworkMismatch {
            expected: network_display_name(verified.network),
            got: network_display_name(keys.network()),
        });
    }
    if keys.account() != verified.account {
        return Err(AirgapError::InvalidRequest(format!(
            "Signing keys account #{} does not match verified account #{}",
            keys.account(),
            verified.account
        )));
    }
    if keys.account_fingerprint() != verified.account_fp {
        return Err(AirgapError::FingerprintMismatch);
    }
    match &verified.inner {
        VerifiedRequestInner::TransparentOrMint(r) => {
            sign_transparent_or_mint_verified(r, keys, params, rng)
        }
        VerifiedRequestInner::SparkSpendV2(state) => {
            sign_spark_spend_v2_verified(state, keys, params, rng)
        }
    }
}

/// Trustlessly re-verifies and signs any [`FiroSignRequest`] using [`FiroAccountKeys`],
/// lightweight [`Params::minimal`], and hardware TRNG `rng`.
pub fn sign_request(
    req: &FiroSignRequest,
    keys: &FiroAccountKeys,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<FiroSignedTx, AirgapError> {
    match req {
        FiroSignRequest::TransparentOrMint(r) => sign_transparent_or_mint(r, keys, params, rng),
        FiroSignRequest::SparkSpendV2(r) => sign_spark_spend_v2(r, keys, params, rng),
    }
}
