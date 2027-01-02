//! Firo transaction primitives (`CTransaction`, `CTxIn`, `CTxOut`, `COutPoint`).
//!
//! Matches `src/primitives/transaction.h` in `firoorg/firo`:
//! - 32-bit version field packs `version: i16` (low 16 bits) and `tx_type: TxType` (high 16 bits).
//! - Supports optional BIP144 witness framing (`0x00` marker + flags).
//! - When `version == 3 && tx_type != TxType::Normal`, appends `extra_payload: Vec<u8>`.
//! - `txid()` hashes the non-witness serialization (including `extra_payload` for v3 special txs).

use alloc::vec::Vec;
use core::fmt;

use crate::hashes::{Sha256dEngine, Txid, Wtxid};

use crate::primitives::amount::Amount;
use crate::primitives::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, LimitedReader, MAX_VEC_SIZE, Read, Write,
    decode_bytes, decode_bytes_bounded, decode_vec, encode_bytes, encode_vec,
};
use crate::primitives::script::ScriptBuf;

/// Maximum number of witness stack items permitted per transaction input during
/// consensus decoding.
pub const MAX_WITNESS_ITEMS_PER_INPUT: usize = 16_384;

/// Special transaction types (`nType` packed into the upper 16 bits of the 32-bit version field).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TxType {
    /// Standard transparent / mint transaction (`TRANSACTION_NORMAL = 0`).
    #[default]
    Normal,
    /// DIP3 masternode provider registration (`TRANSACTION_PROVIDER_REGISTER = 1`).
    ProviderRegister,
    /// DIP3 masternode service update (`TRANSACTION_PROVIDER_UPDATE_SERVICE = 2`).
    ProviderUpdateService,
    /// DIP3 masternode registrar update (`TRANSACTION_PROVIDER_UPDATE_REGISTRAR = 3`).
    ProviderUpdateRegistrar,
    /// DIP3 masternode operator revocation (`TRANSACTION_PROVIDER_UPDATE_REVOKE = 4`).
    ProviderUpdateRevoke,
    /// DIP4 special coinbase transaction (`TRANSACTION_COINBASE = 5`).
    Coinbase,
    /// LLMQ quorum final commitment (`TRANSACTION_QUORUM_COMMITMENT = 6`).
    QuorumCommitment,
    /// On-chain spork payload (`TRANSACTION_SPORK = 7`).
    Spork,
    /// Legacy Lelantus JoinSplit payload (`TRANSACTION_LELANTUS = 8`).
    Lelantus,
    /// Spark spend transaction (`TRANSACTION_SPARK = 9`).
    Spark,
    /// Spark Name alias registration / transfer (`TRANSACTION_ALIAS = 10`).
    Alias,
    /// Spark v2 componentwise Chaum-Pedersen spend (`TRANSACTION_SPARK_V2 = 11`).
    SparkV2,
    /// Any future or unrecognized transaction type discriminant.
    Unknown(i16),
}

impl TxType {
    /// Converts a raw 16-bit wire discriminant into a [`TxType`].
    #[inline]
    pub const fn from_i16(v: i16) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::ProviderRegister,
            2 => Self::ProviderUpdateService,
            3 => Self::ProviderUpdateRegistrar,
            4 => Self::ProviderUpdateRevoke,
            5 => Self::Coinbase,
            6 => Self::QuorumCommitment,
            7 => Self::Spork,
            8 => Self::Lelantus,
            9 => Self::Spark,
            10 => Self::Alias,
            11 => Self::SparkV2,
            other => Self::Unknown(other),
        }
    }

    /// Converts this [`TxType`] back to its 16-bit wire discriminant.
    #[inline]
    pub const fn to_i16(self) -> i16 {
        match self {
            Self::Normal => 0,
            Self::ProviderRegister => 1,
            Self::ProviderUpdateService => 2,
            Self::ProviderUpdateRegistrar => 3,
            Self::ProviderUpdateRevoke => 4,
            Self::Coinbase => 5,
            Self::QuorumCommitment => 6,
            Self::Spork => 7,
            Self::Lelantus => 8,
            Self::Spark => 9,
            Self::Alias => 10,
            Self::SparkV2 => 11,
            Self::Unknown(v) => v,
        }
    }
}

/// Reference to a specific output of a previous transaction (`COutPoint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OutPoint {
    /// Transaction ID of the referenced transaction.
    pub txid: Txid,
    /// Zero-based index into the referenced transaction's `outputs`.
    pub vout: u32,
}

impl OutPoint {
    /// Null outpoint used in coinbase and privacy spend inputs (`hash = 0, vout = u32::MAX`).
    pub const NULL: Self = Self {
        txid: Txid::ZERO,
        vout: u32::MAX,
    };

    /// Creates a new outpoint.
    #[inline]
    pub const fn new(txid: Txid, vout: u32) -> Self {
        Self { txid, vout }
    }

    /// Returns `true` if this is the null outpoint.
    #[inline]
    pub const fn is_null(&self) -> bool {
        self.txid.is_zero() && self.vout == u32::MAX
    }

    /// Returns `true` if this is a Sigma mint group reference (`COutPoint::IsSigmaMintGroup`:
    /// `hash.IsNull() && n >= 1`, `src/primitives/transaction.h:73`).
    #[inline]
    pub const fn is_sigma_mint_group(&self) -> bool {
        self.txid.is_zero() && self.vout >= 1
    }
}

impl Default for OutPoint {
    #[inline]
    fn default() -> Self {
        Self::NULL
    }
}

impl fmt::Display for OutPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.txid, self.vout)
    }
}

impl Encodable for OutPoint {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.txid.consensus_encode(writer)?;
        n += self.vout.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for OutPoint {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let txid = Txid::consensus_decode(reader)?;
        let vout = u32::consensus_decode(reader)?;
        Ok(Self { txid, vout })
    }
}

/// Witness stack associated with a single transaction input (`CScriptWitness`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Witness(pub Vec<Vec<u8>>);

impl Witness {
    /// Creates an empty witness stack.
    #[inline]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Returns `true` if there are no witness stack elements.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Decodes a witness stack while charging its backing `Vec<u8>` header and
    /// payload bytes against `remaining_budget`.
    fn decode_with_budget<R: Read + ?Sized>(
        reader: &mut R,
        remaining_budget: &mut usize,
    ) -> Result<Self, EncodeError> {
        const STEP: usize = 256;

        let count = CompactSize::consensus_decode(reader)?.0;
        if count > MAX_WITNESS_ITEMS_PER_INPUT as u64 {
            return Err(EncodeError::OversizedVector { len: count });
        }
        let total = count as usize;
        let overhead = total.saturating_mul(core::mem::size_of::<Vec<u8>>());
        if overhead > *remaining_budget {
            return Err(EncodeError::OversizedVector { len: count });
        }
        *remaining_budget -= overhead;

        let mut stack = Vec::with_capacity(total.min(STEP));
        for _ in 0..total {
            if stack.len() == stack.capacity() {
                let remaining = total - stack.len();
                stack.reserve_exact(remaining.min(stack.capacity().max(STEP)));
            }
            let item = decode_bytes_bounded(reader, *remaining_budget)?;
            *remaining_budget -= item.len();
            stack.push(item);
        }
        Ok(Self(stack))
    }
}

impl Encodable for Witness {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = CompactSize(self.0.len() as u64).consensus_encode(writer)?;
        for item in &self.0 {
            n += encode_bytes(item, writer)?;
        }
        Ok(n)
    }
}

impl Decodable for Witness {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let mut budget = MAX_VEC_SIZE;
        Self::decode_with_budget(reader, &mut budget)
    }
}

/// A transaction input (`CTxIn`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TxIn {
    /// Outpoint being spent (or [`OutPoint::NULL`] for coinbase / privacy spend inputs).
    pub previous_output: OutPoint,
    /// Unlocking script (`scriptSig`).
    pub script_sig: ScriptBuf,
    /// Sequence number (`nSequence`, default `0xffff_ffff`).
    pub sequence: u32,
    /// Optional SegWit witness stack (serialized separately in BIP144 format).
    pub witness: Witness,
}

impl TxIn {
    /// Sequence value disabling `nLockTime` (`CTxIn::SEQUENCE_FINAL`).
    pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

    /// BIP68 flag disabling relative lock-time interpretation.
    pub const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;

    /// BIP68 flag selecting 512-second granularity instead of blocks.
    pub const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;

    /// BIP68 mask for the 16-bit relative lock-time value.
    pub const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_ffff;

    /// Creates a new input with [`Self::SEQUENCE_FINAL`] and an empty witness.
    #[inline]
    pub fn new(previous_output: OutPoint, script_sig: ScriptBuf) -> Self {
        Self {
            previous_output,
            script_sig,
            sequence: Self::SEQUENCE_FINAL,
            witness: Witness::new(),
        }
    }

    /// Returns `true` if this input is a Spark spend input (`prevout.is_null()` and `OP_SPARKSPEND`).
    #[inline]
    pub fn is_spark_spend(&self) -> bool {
        self.previous_output.is_null() && self.script_sig.is_spark_spend()
    }

    /// Returns `true` if this input is a Zerocoin spend (`CTxIn::IsZerocoinSpend`:
    /// `prevout.IsNull() && scriptSig[0] == OP_ZEROCOINSPEND`).
    #[inline]
    pub fn is_zerocoin_spend(&self) -> bool {
        self.previous_output.is_null() && self.script_sig.is_zerocoin_spend()
    }

    /// Returns `true` if this input is a Sigma spend (`CTxIn::IsSigmaSpend`:
    /// `prevout.IsSigmaMintGroup() && scriptSig[0] == OP_SIGMASPEND`).
    #[inline]
    pub fn is_sigma_spend(&self) -> bool {
        self.previous_output.is_sigma_mint_group() && self.script_sig.is_sigma_spend()
    }

    /// Returns `true` if this input is a Lelantus JoinSplit (`CTxIn::IsLelantusJoinSplit`:
    /// `prevout.IsNull() && scriptSig[0] in {OP_LELANTUSJOINSPLIT, OP_LELANTUSJOINSPLITPAYLOAD}`).
    #[inline]
    pub fn is_lelantus_joinsplit(&self) -> bool {
        self.previous_output.is_null() && self.script_sig.is_lelantus_joinsplit()
    }

    /// Returns `true` if this input is a Zerocoin-to-Sigma remint (`CTxIn::IsZerocoinRemint`:
    /// `prevout.IsNull() && scriptSig[0] == OP_ZEROCOINTOSIGMAREMINT`).
    #[inline]
    pub fn is_zerocoin_remint(&self) -> bool {
        self.previous_output.is_null() && self.script_sig.is_zerocoin_remint()
    }

    /// Returns `true` if this input is a Spark or legacy Firo privacy spend/remint input
    /// (carrying no regular transparent UTXO prevout).
    #[inline]
    pub fn is_privacy_spend(&self) -> bool {
        self.is_spark_spend()
            || self.is_zerocoin_spend()
            || self.is_sigma_spend()
            || self.is_lelantus_joinsplit()
            || self.is_zerocoin_remint()
    }
}

impl Default for TxIn {
    fn default() -> Self {
        Self {
            previous_output: OutPoint::NULL,
            script_sig: ScriptBuf::new(),
            sequence: Self::SEQUENCE_FINAL,
            witness: Witness::new(),
        }
    }
}

impl Encodable for TxIn {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.previous_output.consensus_encode(writer)?;
        n += self.script_sig.consensus_encode(writer)?;
        n += self.sequence.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for TxIn {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let previous_output = OutPoint::consensus_decode(reader)?;
        let script_sig = ScriptBuf::consensus_decode(reader)?;
        let sequence = u32::consensus_decode(reader)?;
        Ok(Self {
            previous_output,
            script_sig,
            sequence,
            witness: Witness::new(),
        })
    }
}

/// A transaction output (`CTxOut`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TxOut {
    /// Output value in satoshis.
    pub value: Amount,
    /// Locking script (`scriptPubKey`).
    pub script_pubkey: ScriptBuf,
}

impl TxOut {
    /// Creates a new transaction output.
    #[inline]
    pub const fn new(value: Amount, script_pubkey: ScriptBuf) -> Self {
        Self {
            value,
            script_pubkey,
        }
    }
}

impl Encodable for TxOut {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.value.consensus_encode(writer)?;
        n += self.script_pubkey.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for TxOut {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let value = Amount::consensus_decode(reader)?;
        let script_pubkey = ScriptBuf::consensus_decode(reader)?;
        Ok(Self {
            value,
            script_pubkey,
        })
    }
}

/// A Firo transaction (`CTransaction`), supporting standard v1/v2 transactions,
/// BIP144 witness serialization, and v3 DIP2/Spark special transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Transaction {
    /// Transaction version (`nVersion`, low 16 bits of wire version).
    pub version: i16,
    /// Special transaction type (`nType`, high 16 bits of wire version).
    pub tx_type: TxType,
    /// Transaction inputs (`vin`).
    pub inputs: Vec<TxIn>,
    /// Transaction outputs (`vout`).
    pub outputs: Vec<TxOut>,
    /// Lock time (`nLockTime`).
    pub lock_time: u32,
    /// Special transaction payload (`vExtraPayload`, serialized iff `version == 3 && tx_type != Normal`).
    pub extra_payload: Vec<u8>,
}

impl Transaction {
    /// Current default normal transaction version (`2`).
    pub const CURRENT_VERSION: i16 = 2;

    /// Special transaction version introducing `tx_type` and `extra_payload` (`3`).
    pub const SPECIAL_VERSION: i16 = 3;

    /// Returns `true` if any input has a non-empty witness stack.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    /// Returns `true` if this transaction carries a special `extra_payload` on the wire.
    #[inline]
    pub fn has_extra_payload(&self) -> bool {
        self.version == Self::SPECIAL_VERSION && self.tx_type != TxType::Normal
    }

    /// Returns `true` if this is a coinbase transaction, matching Firo Core's
    /// `CTransaction::IsCoinBase()` (`src/primitives/transaction.h`).
    pub fn is_coinbase(&self) -> bool {
        if self.inputs.len() != 1 || !self.inputs[0].previous_output.is_null() {
            return false;
        }
        match self.inputs[0].script_sig.as_bytes().first().copied() {
            None => true,
            Some(b) => {
                b != crate::primitives::script::Opcode::OP_ZEROCOINSPEND.to_u8()
                    && b != crate::primitives::script::Opcode::OP_ZEROCOINTOSIGMAREMINT.to_u8()
                    && b != crate::primitives::script::Opcode::OP_LELANTUSJOINSPLIT.to_u8()
                    && b != crate::primitives::script::Opcode::OP_LELANTUSJOINSPLITPAYLOAD.to_u8()
                    && b != crate::primitives::script::Opcode::OP_SPARKSPEND.to_u8()
            }
        }
    }

    /// Returns `true` if this is a Spark V1 or V2 spend (`CTransaction::IsSparkSpend`).
    #[inline]
    pub const fn is_spark_spend(&self) -> bool {
        self.version >= Self::SPECIAL_VERSION
            && matches!(self.tx_type, TxType::Spark | TxType::SparkV2)
    }

    /// Returns `true` if any input is a Zerocoin spend (`CTransaction::IsZerocoinSpend`).
    #[inline]
    pub fn is_zerocoin_spend(&self) -> bool {
        self.inputs.iter().any(TxIn::is_zerocoin_spend)
    }

    /// Returns `true` if any input is a Sigma spend (`CTransaction::IsSigmaSpend`).
    #[inline]
    pub fn is_sigma_spend(&self) -> bool {
        self.inputs.iter().any(TxIn::is_sigma_spend)
    }

    /// Returns `true` if this is a Lelantus JoinSplit (`CTransaction::IsLelantusJoinSplit`).
    #[inline]
    pub fn is_lelantus_joinsplit(&self) -> bool {
        (self.version >= Self::SPECIAL_VERSION && matches!(self.tx_type, TxType::Lelantus))
            || self.inputs.iter().any(TxIn::is_lelantus_joinsplit)
    }

    /// Returns `true` if any input is a Zerocoin-to-Sigma remint (`CTransaction::IsZerocoinRemint`).
    #[inline]
    pub fn is_zerocoin_remint(&self) -> bool {
        self.inputs.iter().any(TxIn::is_zerocoin_remint)
    }

    /// Returns `true` if this transaction spends from a shielded/privacy pool with no regular
    /// transparent UTXO inputs (`CTransaction::HasNoRegularInputs`).
    #[inline]
    pub fn has_no_regular_inputs(&self) -> bool {
        self.is_zerocoin_spend()
            || self.is_sigma_spend()
            || self.is_zerocoin_remint()
            || self.is_lelantus_joinsplit()
            || self.is_spark_spend()
    }

    /// Returns the packed 32-bit wire version (`(nVersion as i32) | ((nType as i32) << 16)`),
    /// matching Firo Core `SerializeTransaction` (sign-extending negative `nVersion`).
    #[inline]
    pub const fn packed_version(&self) -> i32 {
        (self.version as i32) | ((self.tx_type.to_i16() as i32) << 16)
    }

    /// Encodes the transaction with explicit control over witness serialization.
    pub fn encode_with_witness<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        allow_witness: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.packed_version().consensus_encode(writer)?;
        let use_witness = allow_witness && self.has_witness();
        if use_witness {
            n += 0u8.consensus_encode(writer)?; // dummy empty vin marker
            n += 1u8.consensus_encode(writer)?; // witness flag
        }
        n += encode_vec(&self.inputs, writer)?;
        n += encode_vec(&self.outputs, writer)?;
        if use_witness {
            for input in &self.inputs {
                n += input.witness.consensus_encode(writer)?;
            }
        }
        n += self.lock_time.consensus_encode(writer)?;
        if self.has_extra_payload() {
            n += encode_bytes(&self.extra_payload, writer)?;
        }
        Ok(n)
    }

    /// Decodes a transaction with explicit control over whether witness framing is permitted.
    pub fn decode_with_witness<R: Read + ?Sized>(
        reader: &mut R,
        allow_witness: bool,
    ) -> Result<Self, EncodeError> {
        let mut limited = LimitedReader::new(reader, MAX_VEC_SIZE);
        let reader = &mut limited;

        let packed = i32::consensus_decode(reader)?;
        let version = (packed & 0xffff) as i16;
        let tx_type = TxType::from_i16(((packed >> 16) & 0xffff) as i16);

        let mut inputs: Vec<TxIn> = decode_vec(reader)?;
        let mut flags = 0u8;
        let outputs: Vec<TxOut>;

        if inputs.is_empty() && allow_witness {
            flags = u8::consensus_decode(reader)?;
            if flags != 0 {
                inputs = decode_vec(reader)?;
                outputs = decode_vec(reader)?;
            } else {
                outputs = Vec::new();
            }
        } else {
            outputs = decode_vec(reader)?;
        }

        // Note: `firod v0.14.18.2` (`UnserializeTransaction`, forked from Bitcoin Core 0.14
        // prior to Bitcoin PR #10552) accepts BIP144 `0x00 0x01` framing even when every
        // decoded witness stack is empty, so we accept empty-witness framing here for full
        // consensus deserialization parity.
        if (flags & 1) != 0 && allow_witness {
            flags ^= 1;
            let mut witness_budget = MAX_VEC_SIZE;
            for input in &mut inputs {
                input.witness = Witness::decode_with_budget(reader, &mut witness_budget)?;
            }
        }
        if flags != 0 {
            return Err(EncodeError::UnknownTransactionFlags(flags));
        }

        let lock_time = u32::consensus_decode(reader)?;
        let extra_payload = if version == Self::SPECIAL_VERSION && tx_type != TxType::Normal {
            decode_bytes(reader)?
        } else {
            Vec::new()
        };

        Ok(Self {
            version,
            tx_type,
            inputs,
            outputs,
            lock_time,
            extra_payload,
        })
    }

    /// Computes the transaction ID (`txid`), hashing the non-witness serialization
    /// (including `extra_payload` for v3 special transactions).
    pub fn txid(&self) -> Txid {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_witness(&mut engine, false);
        Txid::from(engine.finalize())
    }

    /// Computes the witness transaction ID (`wtxid`), hashing the full witness serialization.
    pub fn wtxid(&self) -> Wtxid {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_witness(&mut engine, true);
        Wtxid::from(engine.finalize())
    }
}

impl Default for Transaction {
    fn default() -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            tx_type: TxType::Normal,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        }
    }
}

impl Encodable for Transaction {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_witness(writer, true)
    }
}

impl Decodable for Transaction {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Self::decode_with_witness(reader, true)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::primitives::encoding::{deserialize, serialize};

    #[test]
    fn v3_special_tx_roundtrip() {
        let tx = Transaction {
            version: Transaction::SPECIAL_VERSION,
            tx_type: TxType::SparkV2,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new_spark_spend())],
            outputs: vec![TxOut::new(
                Amount::from_sat(0),
                ScriptBuf::new_spark_smint(&[0xaa; 8]),
            )],
            lock_time: 0,
            extra_payload: vec![1, 2, 3, 4, 5],
        };

        // Packed 32-bit version = 3 | (11 << 16) = 0x000b_0003
        assert_eq!(tx.packed_version(), 0x000b_0003);
        let raw = serialize(&tx);
        assert_eq!(&raw[..4], &0x000b_0003_i32.to_le_bytes());

        let decoded: Transaction = deserialize(&raw).unwrap();
        assert_eq!(decoded, tx);
        assert_eq!(decoded.txid(), tx.txid());
    }

    #[test]
    fn witness_tx_roundtrip_and_txid_differs_from_wtxid() {
        let mut tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_bytes([0x01; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: TxIn::SEQUENCE_FINAL,
                witness: Witness(vec![vec![0x30, 0x44], vec![0x02; 33]]),
            }],
            outputs: vec![TxOut::new(Amount::ONE_FIRO, ScriptBuf::new())],
            lock_time: 42,
            extra_payload: Vec::new(),
        };

        let raw = serialize(&tx);
        let decoded: Transaction = deserialize(&raw).unwrap();
        assert_eq!(decoded, tx);
        assert_ne!(tx.txid().as_bytes(), tx.wtxid().as_bytes());

        // Clearing witness makes txid and wtxid identical.
        tx.inputs[0].witness.0.clear();
        assert_eq!(tx.txid().as_bytes(), tx.wtxid().as_bytes());
    }

    #[test]
    fn empty_witness_bip144_framing_is_accepted_matching_firod() {
        // Version 2, BIP144 marker=0x00, flag=0x01, 1 input, 1 output, 1 empty witness stack, locktime=0.
        // `firod v0.14.18.2` (`UnserializeTransaction`, pre-PR#10552) accepts empty-witness BIP144 framing.
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.push(0x00); // marker
        raw.push(0x01); // flag
        raw.push(0x01); // 1 input
        raw.extend_from_slice(&[0x11; 32]); // prev txid
        raw.extend_from_slice(&0u32.to_le_bytes()); // vout
        raw.push(0x00); // empty script_sig
        raw.extend_from_slice(&TxIn::SEQUENCE_FINAL.to_le_bytes());
        raw.push(0x01); // 1 output
        raw.extend_from_slice(&1000u64.to_le_bytes());
        raw.push(0x00); // empty script_pubkey
        raw.push(0x00); // 0 witness items for input 0
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock_time

        let tx = deserialize::<Transaction>(&raw).unwrap();
        assert!(!tx.has_witness());
        assert_eq!(tx.txid().as_bytes(), tx.wtxid().as_bytes());
    }

    #[test]
    fn is_coinbase_excludes_legacy_privacy_spends() {
        use crate::primitives::script::Opcode;

        let coinbase = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::NULL,
                ScriptBuf::from_bytes(vec![0x01, 0x01]),
            )],
            outputs: vec![TxOut::new(Amount::ONE_FIRO, ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(coinbase.is_coinbase());

        for op in [
            Opcode::OP_ZEROCOINSPEND,
            Opcode::OP_ZEROCOINTOSIGMAREMINT,
            Opcode::OP_LELANTUSJOINSPLIT,
            Opcode::OP_LELANTUSJOINSPLITPAYLOAD,
            Opcode::OP_SPARKSPEND,
        ] {
            let privacy_tx = Transaction {
                version: 2,
                tx_type: TxType::Normal,
                inputs: vec![TxIn::new(
                    OutPoint::NULL,
                    ScriptBuf::from_bytes(vec![op.to_u8(), 0x01, 0x02]),
                )],
                outputs: vec![TxOut::new(Amount::ONE_FIRO, ScriptBuf::new())],
                lock_time: 0,
                extra_payload: Vec::new(),
            };
            assert!(
                !privacy_tx.is_coinbase(),
                "privacy spend with opcode {op:?} must not be classified as coinbase"
            );
        }

        // Matches CTransaction::IsCoinBase() parity: OP_SIGMASPEND (0xc4) is not excluded.
        let cb_0xc4 = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::NULL,
                ScriptBuf::from_bytes(vec![Opcode::OP_SIGMASPEND.to_u8(), 0x01]),
            )],
            outputs: vec![TxOut::new(Amount::ONE_FIRO, ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(cb_0xc4.is_coinbase());

        // Negative nVersion sign-extends into the packed 32-bit wire version (matching C++).
        let neg_ver = Transaction {
            version: -1,
            tx_type: TxType::Normal,
            ..Default::default()
        };
        assert_eq!(neg_ver.packed_version(), -1i32);
    }

    #[test]
    fn witness_decode_enforces_item_count_and_cumulative_budget() {
        // Single witness declaring MAX_WITNESS_ITEMS_PER_INPUT + 1 items is rejected upfront.
        let oversized = serialize(&CompactSize((MAX_WITNESS_ITEMS_PER_INPUT + 1) as u64));
        assert!(matches!(
            deserialize::<Witness>(&oversized),
            Err(EncodeError::OversizedVector { .. })
        ));

        // Cumulative witness budget across multiple inputs in one transaction cannot exceed MAX_VEC_SIZE.
        // Construct a 2-input witness tx whose first input carries a 20 MiB witness item and whose
        // second input declares another 20 MiB item (total 40 MiB > 32 MiB MAX_VEC_SIZE).
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.push(0x00); // witness marker
        raw.push(0x01); // witness flag
        raw.push(0x02); // 2 inputs
        for idx in 0..2u32 {
            raw.extend_from_slice(&[0x11; 32]);
            raw.extend_from_slice(&idx.to_le_bytes());
            raw.push(0x00);
            raw.extend_from_slice(&TxIn::SEQUENCE_FINAL.to_le_bytes());
        }
        raw.push(0x01); // 1 output
        raw.extend_from_slice(&1000u64.to_le_bytes());
        raw.push(0x00);
        // Input 0 witness: 1 item of 20 MiB
        raw.push(0x01);
        let chunk_len = 20 * 1024 * 1024;
        raw.extend_from_slice(&serialize(&CompactSize(chunk_len as u64)));
        raw.resize(raw.len() + chunk_len, 0xaa);
        // Input 1 witness: 1 item declaring 20 MiB (truncated, rejected on budget before reading)
        raw.push(0x01);
        raw.extend_from_slice(&serialize(&CompactSize(chunk_len as u64)));

        assert!(matches!(
            deserialize::<Transaction>(&raw),
            Err(EncodeError::OversizedVector { .. })
        ));
    }

    #[test]
    fn legacy_privacy_spend_predicates_require_canonical_outpoints() {
        use crate::primitives::script::Opcode;

        let zc = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::NULL,
                ScriptBuf::from_bytes(vec![Opcode::OP_ZEROCOINSPEND.to_u8()]),
            )],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(zc.is_zerocoin_spend());
        assert!(zc.inputs[0].is_privacy_spend());
        assert!(zc.has_no_regular_inputs());

        let remint = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::NULL,
                ScriptBuf::from_bytes(vec![Opcode::OP_ZEROCOINTOSIGMAREMINT.to_u8()]),
            )],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(remint.is_zerocoin_remint());
        assert!(remint.inputs[0].is_privacy_spend());
        assert!(remint.has_no_regular_inputs());

        // Sigma spend uses (Txid::ZERO, group_id >= 1), NOT OutPoint::NULL or vout == 0.
        let sigma_group = OutPoint::new(Txid::ZERO, 1);
        assert!(sigma_group.is_sigma_mint_group());
        assert!(!sigma_group.is_null());
        assert!(!OutPoint::new(Txid::ZERO, 0).is_sigma_mint_group());

        let sigma = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                sigma_group,
                ScriptBuf::from_bytes(vec![Opcode::OP_SIGMASPEND.to_u8()]),
            )],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        assert!(sigma.is_sigma_spend());
        assert!(sigma.inputs[0].is_privacy_spend());
        assert!(sigma.has_no_regular_inputs());

        let lelantus = Transaction {
            version: 3,
            tx_type: TxType::Lelantus,
            inputs: vec![TxIn::new(
                OutPoint::NULL,
                ScriptBuf::from_bytes(vec![Opcode::OP_LELANTUSJOINSPLIT.to_u8()]),
            )],
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: vec![1, 2],
        };
        assert!(lelantus.is_lelantus_joinsplit());
        assert!(lelantus.inputs[0].is_privacy_spend());
        assert!(lelantus.has_no_regular_inputs());

        // Non-null UTXO prevout with privacy opcode byte must NOT be classified as a privacy spend.
        let regular_prev = OutPoint::new(Txid::from_bytes([0x42; 32]), 0);
        for op in [
            Opcode::OP_ZEROCOINSPEND,
            Opcode::OP_SIGMASPEND,
            Opcode::OP_LELANTUSJOINSPLIT,
            Opcode::OP_ZEROCOINTOSIGMAREMINT,
            Opcode::OP_SPARKSPEND,
        ] {
            let forged = TxIn::new(regular_prev, ScriptBuf::from_bytes(vec![op.to_u8()]));
            assert!(!forged.is_privacy_spend());
        }
    }
}
