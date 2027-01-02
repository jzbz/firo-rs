//! DIP2/DIP3/DIP4 special transaction payloads (`ProRegTx`, `ProUpServTx`,
//! `ProUpRegTx`, `ProUpRevTx`, `CbTx`, and `SporkTx`).
//!
//! Matches `src/evo/providertx.h`, `src/evo/cbtx.h`, and `src/evo/spork.h` in `firoorg/firo`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::crypto::{
    BLS_PUBLIC_KEY_SIZE, BLS_SIGNATURE_SIZE, BlsPublicKey, BlsScheme, BlsSignature, verify_message,
};
use crate::hashes::{MerkleRoot, PubkeyHash, Sha256dEngine, Txid, Uint256};
use crate::primitives::encoding::{
    Decodable, Encodable, EncodeError, Read, Write, decode_bytes, decode_vec, encode_bytes,
    encode_vec,
};
use crate::primitives::{
    Network, OutPoint, ScriptBuf, Transaction, TransparentAddress, TransparentAddressKind,
};

use crate::evo::error::EvoError;
use crate::evo::llmq::FinalCommitment;
use crate::evo::service::ServiceAddr;

/// Computes `CalcTxInputsHash(tx)`: `SHA256d` over all `tx.inputs[i].previous_output` in order.
pub fn calc_tx_inputs_hash(tx: &Transaction) -> Uint256 {
    let mut engine = Sha256dEngine::new();
    for inp in &tx.inputs {
        let _ = inp.previous_output.consensus_encode(&mut engine);
    }
    Uint256::from(engine.finalize())
}

/// DIP3 Provider Registration special transaction payload (`CProRegTx`, `TxType::ProviderRegister = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProRegTx {
    /// Payload version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// Masternode type (`0` = regular).
    pub mn_type: u16,
    /// Masternode mode (`0` = regular).
    pub mode: u16,
    /// Collateral outpoint (null hash means collateral is an output of this same tx at `vout`).
    pub collateral_outpoint: OutPoint,
    /// Masternode network endpoint (`CService`).
    pub addr: ServiceAddr,
    /// Owner public key hash (`CKeyID`).
    pub key_id_owner: PubkeyHash,
    /// Operator BLS12-381 public key (48 bytes).
    pub pub_key_operator: [u8; BLS_PUBLIC_KEY_SIZE],
    /// Voting public key hash (`CKeyID`).
    pub key_id_voting: PubkeyHash,
    /// Operator reward share in basis points (`0..=10000`, where `100` = 1%).
    pub operator_reward: u16,
    /// Owner payout script (`scriptPayout`).
    pub script_payout: ScriptBuf,
    /// Replay-protection hash of transaction inputs (`calc_tx_inputs_hash`).
    pub inputs_hash: Uint256,
    /// Signature proving ownership of the collateral key (empty if collateral is in the same tx).
    pub payload_sig: Vec<u8>,
}

impl ProRegTx {
    /// Current `CProRegTx` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;

    /// Encodes the payload, omitting `payload_sig` when `include_sig == false` (`SER_GETHASH`).
    pub fn encode_with_sig<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        include_sig: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.mn_type.consensus_encode(writer)?;
        n += self.mode.consensus_encode(writer)?;
        n += self.collateral_outpoint.consensus_encode(writer)?;
        n += self.addr.consensus_encode(writer)?;
        n += self.key_id_owner.consensus_encode(writer)?;
        n += self.pub_key_operator.consensus_encode(writer)?;
        n += self.key_id_voting.consensus_encode(writer)?;
        n += self.operator_reward.consensus_encode(writer)?;
        n += self.script_payout.consensus_encode(writer)?;
        n += self.inputs_hash.consensus_encode(writer)?;
        if include_sig {
            n += encode_bytes(&self.payload_sig, writer)?;
        }
        Ok(n)
    }

    /// Computes `SerializeHash(*this)` excluding `payload_sig`.
    pub fn payload_hash_without_sig(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_sig(&mut engine, false);
        Uint256::from(engine.finalize())
    }

    /// Constructs the exact human-readable signing string (`CProRegTx::MakeSignString`).
    pub fn make_sign_string(&self, network: Network) -> String {
        let payout_str = TransparentAddress::from_script(&self.script_payout, network).map_or_else(
            || hex_lower(self.script_payout.as_bytes()),
            |a| a.to_string(),
        );
        let owner_addr = TransparentAddress::p2pkh(self.key_id_owner, network);
        let voting_addr = TransparentAddress::p2pkh(self.key_id_voting, network);
        let hash = self.payload_hash_without_sig();
        format!(
            "{payout_str}|{}|{owner_addr}|{voting_addr}|{hash}",
            self.operator_reward
        )
    }

    /// Verifies `payload_sig` (65-byte compact signed message) against `collateral_address`.
    ///
    /// Rejects non-P2PKH collateral addresses (such as P2SH or Exchange addresses),
    /// matching `CheckProRegTx` in Firo Core `src/evo/providertx.cpp`.
    pub fn verify_collateral_signature(
        &self,
        collateral_address: &TransparentAddress,
    ) -> Result<bool, EvoError> {
        if !matches!(collateral_address.kind(), TransparentAddressKind::P2pkh(_)) {
            return Ok(false);
        }
        let sig: [u8; 65] = self
            .payload_sig
            .as_slice()
            .try_into()
            .map_err(|_| EvoError::InvalidPayload("ProRegTx signature must be 65 bytes"))?;
        let msg = self.make_sign_string(collateral_address.network());
        Ok(verify_message(collateral_address, msg.as_bytes(), &sig)?)
    }

    /// Returns `true` if `pub_key_operator` passes `firod v0.14.18.2`'s Legacy
    /// `CBLSPublicKey::CheckMalleable` wire validation.
    #[inline]
    pub fn has_canonical_legacy_operator_key(&self) -> bool {
        BlsPublicKey::is_canonical_legacy_wire(&self.pub_key_operator)
    }
}

impl Encodable for ProRegTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_sig(writer, true)
    }
}

impl Decodable for ProRegTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            mn_type: u16::consensus_decode(reader)?,
            mode: u16::consensus_decode(reader)?,
            collateral_outpoint: OutPoint::consensus_decode(reader)?,
            addr: ServiceAddr::consensus_decode(reader)?,
            key_id_owner: PubkeyHash::consensus_decode(reader)?,
            pub_key_operator: <[u8; BLS_PUBLIC_KEY_SIZE]>::consensus_decode(reader)?,
            key_id_voting: PubkeyHash::consensus_decode(reader)?,
            operator_reward: u16::consensus_decode(reader)?,
            script_payout: ScriptBuf::consensus_decode(reader)?,
            inputs_hash: Uint256::consensus_decode(reader)?,
            payload_sig: decode_bytes(reader)?,
        })
    }
}

/// DIP3 Provider Update Service payload (`CProUpServTx`, `TxType::ProviderUpdateService = 2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProUpServTx {
    /// Payload version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// `Txid` of the original `ProRegTx`.
    pub pro_tx_hash: Txid,
    /// Updated masternode endpoint (`CService`).
    pub addr: ServiceAddr,
    /// Operator payout script (`scriptOperatorPayout`).
    pub script_operator_payout: ScriptBuf,
    /// Replay-protection hash of transaction inputs.
    pub inputs_hash: Uint256,
    /// Operator BLS12-381 signature (96 bytes).
    pub sig: [u8; BLS_SIGNATURE_SIZE],
}

impl ProUpServTx {
    /// Current `CProUpServTx` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;

    /// Encodes with optional omission of `sig` for hashing.
    pub fn encode_with_sig<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        include_sig: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.pro_tx_hash.consensus_encode(writer)?;
        n += self.addr.consensus_encode(writer)?;
        n += self.script_operator_payout.consensus_encode(writer)?;
        n += self.inputs_hash.consensus_encode(writer)?;
        if include_sig {
            n += self.sig.consensus_encode(writer)?;
        }
        Ok(n)
    }

    /// Computes `SerializeHash(*this)` excluding `sig`.
    pub fn payload_hash_without_sig(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_sig(&mut engine, false);
        Uint256::from(engine.finalize())
    }

    /// Verifies the operator BLS signature under `scheme`.
    pub fn verify_operator_signature(
        &self,
        operator_pubkey: &BlsPublicKey,
        scheme: BlsScheme,
    ) -> Result<bool, EvoError> {
        let sig = BlsSignature::from_bytes(&self.sig, scheme)?;
        let hash = self.payload_hash_without_sig();
        Ok(sig.verify(operator_pubkey, hash.as_bytes(), scheme)?)
    }

    /// Verifies the operator BLS signature with `firod v0.14.18.2` `bls-dash` / RELIC
    /// Legacy consensus parity.
    pub fn verify_operator_signature_legacy_consensus(
        &self,
        operator_pubkey: &BlsPublicKey,
    ) -> Result<bool, EvoError> {
        let sig = BlsSignature::from_bytes_legacy_consensus(&self.sig)?;
        let hash = self.payload_hash_without_sig();
        Ok(sig.verify_legacy_consensus(operator_pubkey, hash.as_bytes())?)
    }
}

impl Encodable for ProUpServTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_sig(writer, true)
    }
}

impl Decodable for ProUpServTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            pro_tx_hash: Txid::consensus_decode(reader)?,
            addr: ServiceAddr::consensus_decode(reader)?,
            script_operator_payout: ScriptBuf::consensus_decode(reader)?,
            inputs_hash: Uint256::consensus_decode(reader)?,
            sig: <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?,
        })
    }
}

/// DIP3 Provider Update Registrar payload (`CProUpRegTx`, `TxType::ProviderUpdateRegistrar = 3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProUpRegTx {
    /// Payload version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// `Txid` of the original `ProRegTx`.
    pub pro_tx_hash: Txid,
    /// Masternode mode (`0`).
    pub mode: u16,
    /// Updated operator BLS12-381 public key (48 bytes).
    pub pub_key_operator: [u8; BLS_PUBLIC_KEY_SIZE],
    /// Updated voting public key hash (`CKeyID`).
    pub key_id_voting: PubkeyHash,
    /// Updated owner payout script (`scriptPayout`).
    pub script_payout: ScriptBuf,
    /// Replay-protection hash of transaction inputs.
    pub inputs_hash: Uint256,
    /// Owner compact recoverable ECDSA signature (65 bytes over `payload_hash_without_sig`).
    pub payload_sig: Vec<u8>,
}

impl ProUpRegTx {
    /// Current `CProUpRegTx` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;

    /// Encodes with optional omission of `payload_sig` for hashing.
    pub fn encode_with_sig<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        include_sig: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.pro_tx_hash.consensus_encode(writer)?;
        n += self.mode.consensus_encode(writer)?;
        n += self.pub_key_operator.consensus_encode(writer)?;
        n += self.key_id_voting.consensus_encode(writer)?;
        n += self.script_payout.consensus_encode(writer)?;
        n += self.inputs_hash.consensus_encode(writer)?;
        if include_sig {
            n += encode_bytes(&self.payload_sig, writer)?;
        }
        Ok(n)
    }

    /// Computes `SerializeHash(*this)` excluding `payload_sig`.
    pub fn payload_hash_without_sig(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_sig(&mut engine, false);
        Uint256::from(engine.finalize())
    }

    /// Verifies `payload_sig` (compact recoverable signature over raw 32-byte payload hash)
    /// against `owner_pubkey_hash`.
    pub fn verify_owner_signature(&self, owner_pubkey_hash: &PubkeyHash) -> Result<bool, EvoError> {
        let sig_bytes: [u8; 65] = self
            .payload_sig
            .as_slice()
            .try_into()
            .map_err(|_| EvoError::InvalidPayload("ProUpRegTx signature must be 65 bytes"))?;
        let flags = sig_bytes[0].wrapping_sub(27);
        let compressed = (flags & 4) != 0;
        let recid = flags & 3;
        let compact: [u8; 64] = sig_bytes[1..65].try_into().unwrap();
        let sig = crate::crypto::EcdsaSignature::from_compact(&compact)?;
        let hash = self.payload_hash_without_sig();
        let recovered = crate::crypto::PublicKey::recover_from_digest(
            hash.as_bytes(),
            &sig,
            recid,
            compressed,
        )?;
        Ok(&recovered.pubkey_hash() == owner_pubkey_hash)
    }

    /// Returns `true` if `pub_key_operator` passes `firod v0.14.18.2`'s Legacy
    /// `CBLSPublicKey::CheckMalleable` wire validation.
    #[inline]
    pub fn has_canonical_legacy_operator_key(&self) -> bool {
        BlsPublicKey::is_canonical_legacy_wire(&self.pub_key_operator)
    }
}

impl Encodable for ProUpRegTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_sig(writer, true)
    }
}

impl Decodable for ProUpRegTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            pro_tx_hash: Txid::consensus_decode(reader)?,
            mode: u16::consensus_decode(reader)?,
            pub_key_operator: <[u8; BLS_PUBLIC_KEY_SIZE]>::consensus_decode(reader)?,
            key_id_voting: PubkeyHash::consensus_decode(reader)?,
            script_payout: ScriptBuf::consensus_decode(reader)?,
            inputs_hash: Uint256::consensus_decode(reader)?,
            payload_sig: decode_bytes(reader)?,
        })
    }
}

/// Operator revocation reason codes (`CProUpRevTx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u16)]
pub enum RevocationReason {
    /// No specific reason (`0`).
    #[default]
    NotSpecified = 0,
    /// Termination of service (`1`).
    TerminationOfService = 1,
    /// Compromised operator keys (`2`).
    CompromisedKeys = 2,
    /// Planned key rotation (`3`).
    ChangeOfKeys = 3,
}

impl RevocationReason {
    /// Converts a raw `u16` reason code to [`RevocationReason`].
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::NotSpecified),
            1 => Some(Self::TerminationOfService),
            2 => Some(Self::CompromisedKeys),
            3 => Some(Self::ChangeOfKeys),
            _ => None,
        }
    }
}

/// DIP3 Provider Update Revoke payload (`CProUpRevTx`, `TxType::ProviderUpdateRevoke = 4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProUpRevTx {
    /// Payload version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// `Txid` of the original `ProRegTx`.
    pub pro_tx_hash: Txid,
    /// Revocation reason (`0..=3`).
    pub reason: u16,
    /// Replay-protection hash of transaction inputs.
    pub inputs_hash: Uint256,
    /// Operator BLS12-381 signature (96 bytes).
    pub sig: [u8; BLS_SIGNATURE_SIZE],
}

impl ProUpRevTx {
    /// Current `CProUpRevTx` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;

    /// Encodes with optional omission of `sig` for hashing.
    pub fn encode_with_sig<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        include_sig: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.pro_tx_hash.consensus_encode(writer)?;
        n += self.reason.consensus_encode(writer)?;
        n += self.inputs_hash.consensus_encode(writer)?;
        if include_sig {
            n += self.sig.consensus_encode(writer)?;
        }
        Ok(n)
    }

    /// Computes `SerializeHash(*this)` excluding `sig`.
    pub fn payload_hash_without_sig(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_sig(&mut engine, false);
        Uint256::from(engine.finalize())
    }

    /// Verifies the operator BLS signature under `scheme`.
    pub fn verify_operator_signature(
        &self,
        operator_pubkey: &BlsPublicKey,
        scheme: BlsScheme,
    ) -> Result<bool, EvoError> {
        let sig = BlsSignature::from_bytes(&self.sig, scheme)?;
        let hash = self.payload_hash_without_sig();
        Ok(sig.verify(operator_pubkey, hash.as_bytes(), scheme)?)
    }

    /// Verifies the operator BLS signature with `firod v0.14.18.2` `bls-dash` / RELIC
    /// Legacy consensus parity.
    pub fn verify_operator_signature_legacy_consensus(
        &self,
        operator_pubkey: &BlsPublicKey,
    ) -> Result<bool, EvoError> {
        let sig = BlsSignature::from_bytes_legacy_consensus(&self.sig)?;
        let hash = self.payload_hash_without_sig();
        Ok(sig.verify_legacy_consensus(operator_pubkey, hash.as_bytes())?)
    }
}

impl Encodable for ProUpRevTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_sig(writer, true)
    }
}

impl Decodable for ProUpRevTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            pro_tx_hash: Txid::consensus_decode(reader)?,
            reason: u16::consensus_decode(reader)?,
            inputs_hash: Uint256::consensus_decode(reader)?,
            sig: <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?,
        })
    }
}

/// DIP4 Coinbase special transaction payload (`CCbTx`, `TxType::Coinbase = 5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbTx {
    /// Payload version (`1` = MN list root only, `2` = adds quorum list merkle root).
    pub version: u16,
    /// Block height (`nHeight`).
    pub height: i32,
    /// Merkle root of the Deterministic Masternode List (`merkleRootMNList`).
    pub merkle_root_mn_list: MerkleRoot,
    /// Merkle root of active LLMQ quorum commitments (`merkleRootQuorums`, present iff `version >= 2`).
    pub merkle_root_quorums: Option<MerkleRoot>,
}

impl CbTx {
    /// Current `CCbTx` version (`2`).
    pub const CURRENT_VERSION: u16 = 2;

    /// Validates `CbTx` structural rules (`version` in `1..=2`, non-negative `height`,
    /// and `merkle_root_quorums` presence matching `version >= 2`).
    pub fn validate(&self) -> Result<(), EvoError> {
        if !(1..=Self::CURRENT_VERSION).contains(&self.version) {
            return Err(EvoError::InvalidPayload("unsupported CbTx version"));
        }
        if self.height < 0 {
            return Err(EvoError::InvalidPayload("CbTx height cannot be negative"));
        }
        if (self.version >= 2) != self.merkle_root_quorums.is_some() {
            return Err(EvoError::InvalidPayload(
                "CbTx merkle_root_quorums presence must match version >= 2",
            ));
        }
        Ok(())
    }
}

/// Computes `CalcMerkleRootQuorums` over active LLMQ [`FinalCommitment`]s, sorting their
/// `calc_hash()` digests in raw internal byte order (`uint256::Compare` / `memcmp`),
/// matching `CalcMerkleRootQuorums` in Firo Core `src/evo/cbtx.cpp`.
pub fn calc_merkle_root_quorums(commitments: &[FinalCommitment]) -> (MerkleRoot, bool) {
    let mut hashes: Vec<[u8; 32]> = commitments
        .iter()
        .map(|c| c.calc_hash().to_bytes())
        .collect();
    hashes.sort_unstable();
    crate::hashes::compute_merkle_root(&hashes)
}

impl Encodable for CbTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        if (self.version >= 2) != self.merkle_root_quorums.is_some() {
            return Err(EncodeError::InvalidData(
                "CbTx merkle_root_quorums presence must match version >= 2",
            ));
        }
        let mut n = self.version.consensus_encode(writer)?;
        n += self.height.consensus_encode(writer)?;
        n += self.merkle_root_mn_list.consensus_encode(writer)?;
        if let Some(q) = self.merkle_root_quorums {
            n += q.consensus_encode(writer)?;
        }
        Ok(n)
    }
}

impl Decodable for CbTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let version = u16::consensus_decode(reader)?;
        let height = i32::consensus_decode(reader)?;
        let merkle_root_mn_list = MerkleRoot::consensus_decode(reader)?;
        let merkle_root_quorums = if version >= 2 {
            Some(MerkleRoot::consensus_decode(reader)?)
        } else {
            None
        };
        Ok(Self {
            version,
            height,
            merkle_root_mn_list,
            merkle_root_quorums,
        })
    }
}

/// Spork action kind (`CSporkAction::ActionType` in Firo Core `src/evo/spork.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i16)]
pub enum SporkActionType {
    /// Disable a feature (`sporkDisable = 1`).
    Disable = 1,
    /// Re-enable a feature (`sporkEnable = 2`).
    Enable = 2,
    /// Limit a feature with a numeric parameter (`sporkLimit = 3`).
    Limit = 3,
}

/// Single action within a Firo on-chain [`SporkTx`] (`CSporkAction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SporkAction {
    /// Action type (`1` disable, `2` enable, `3` limit).
    pub action_type: SporkActionType,
    /// Feature name string.
    pub feature: String,
    /// Numeric parameter (used with `Limit`).
    pub parameter: i64,
    /// Optional auto-re-enable block height (`0` = manual).
    pub enable_at_height: i32,
}

impl Encodable for SporkAction {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = (self.action_type as i16).consensus_encode(writer)?;
        n += self.feature.consensus_encode(writer)?;
        n += self.parameter.consensus_encode(writer)?;
        n += self.enable_at_height.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for SporkAction {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let raw_type = i16::consensus_decode(reader)?;
        let action_type = match raw_type {
            1 => SporkActionType::Disable,
            2 => SporkActionType::Enable,
            3 => SporkActionType::Limit,
            _ => return Err(EncodeError::InvalidData("invalid SporkAction type")),
        };
        Ok(Self {
            action_type,
            feature: String::consensus_decode(reader)?,
            parameter: i64::consensus_decode(reader)?,
            enable_at_height: i32::consensus_decode(reader)?,
        })
    }
}

/// Firo on-chain Spork special transaction payload (`CSporkTx`, `TxType::Spork = 7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SporkTx {
    /// Payload version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// Spork actions applied by this transaction.
    pub actions: Vec<SporkAction>,
    /// Replay-protection hash of transaction inputs.
    pub inputs_hash: Uint256,
    /// Spork authority signature.
    pub sig: Vec<u8>,
}

impl SporkTx {
    /// Current `CSporkTx` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;

    /// Encodes with optional omission of `sig` for hashing.
    pub fn encode_with_sig<W: Write + ?Sized>(
        &self,
        writer: &mut W,
        include_sig: bool,
    ) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += encode_vec(&self.actions, writer)?;
        n += self.inputs_hash.consensus_encode(writer)?;
        if include_sig {
            n += encode_bytes(&self.sig, writer)?;
        }
        Ok(n)
    }

    /// Computes `SerializeHash(*this)` excluding `sig`.
    pub fn payload_hash_without_sig(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        let _ = self.encode_with_sig(&mut engine, false);
        Uint256::from(engine.finalize())
    }

    /// Verifies `sig` (65-byte compact recoverable ECDSA signature over
    /// `payload_hash_without_sig()`) against the P2PKH spork authority `spork_key_id`,
    /// matching `CSporkTx::CheckSignature` in Firo Core `src/evo/spork.cpp`.
    pub fn verify_signature(&self, spork_key_id: &PubkeyHash) -> Result<bool, EvoError> {
        let sig_bytes: [u8; 65] = self
            .sig
            .as_slice()
            .try_into()
            .map_err(|_| EvoError::InvalidPayload("SporkTx signature must be 65 bytes"))?;
        let flags = sig_bytes[0].wrapping_sub(27);
        let compressed = (flags & 4) != 0;
        let recid = flags & 3;
        let compact: [u8; 64] = sig_bytes[1..65].try_into().unwrap();
        let sig = crate::crypto::EcdsaSignature::from_compact(&compact)?;
        let hash = self.payload_hash_without_sig();
        let recovered = crate::crypto::PublicKey::recover_from_digest(
            hash.as_bytes(),
            &sig,
            recid,
            compressed,
        )?;
        Ok(&recovered.pubkey_hash() == spork_key_id)
    }
}

impl Encodable for SporkTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.encode_with_sig(writer, true)
    }
}

impl Decodable for SporkTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            actions: decode_vec(reader)?,
            inputs_hash: Uint256::consensus_decode(reader)?,
            sig: decode_bytes(reader)?,
        })
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use core::net::Ipv4Addr;

    use crate::crypto::{BlsSecretKey, SecretKey, sign_message};
    use crate::primitives::{deserialize, serialize};

    use super::*;

    #[test]
    fn proreg_proupserv_cbtx_roundtrip_and_signatures() {
        let collateral_sk = SecretKey::from_bytes([0x33; 32]).unwrap();
        let collateral_addr = collateral_sk
            .public_key()
            .to_p2pkh_address(Network::Mainnet);
        let op_bls_sk = BlsSecretKey::from_bytes([0x44; 32]).unwrap();
        let op_bls_pk = op_bls_sk.public_key();

        let mut reg = ProRegTx {
            version: ProRegTx::CURRENT_VERSION,
            mn_type: 0,
            mode: 0,
            collateral_outpoint: OutPoint::new(Txid::from_bytes([0x01; 32]), 0),
            addr: ServiceAddr::from_ipv4(Ipv4Addr::new(198, 51, 100, 10), 8168),
            key_id_owner: collateral_sk.public_key().pubkey_hash(),
            pub_key_operator: op_bls_pk.to_bytes(BlsScheme::Legacy),
            key_id_voting: collateral_sk.public_key().pubkey_hash(),
            operator_reward: 500,
            script_payout: collateral_addr.script_pubkey(),
            inputs_hash: Uint256::from_bytes([0xaa; 32]),
            payload_sig: Vec::new(),
        };

        let msg = reg.make_sign_string(Network::Mainnet);
        reg.payload_sig = sign_message(&collateral_sk, msg.as_bytes(), true).to_vec();
        assert!(reg.verify_collateral_signature(&collateral_addr).unwrap());

        let raw_reg = serialize(&reg);
        assert_eq!(deserialize::<ProRegTx>(&raw_reg).unwrap(), reg);

        // ProUpServTx signed by operator BLS key
        let mut up_serv = ProUpServTx {
            version: ProUpServTx::CURRENT_VERSION,
            pro_tx_hash: Txid::from_bytes([0x77; 32]),
            addr: ServiceAddr::from_ipv4(Ipv4Addr::new(198, 51, 100, 20), 8168),
            script_operator_payout: ScriptBuf::new(),
            inputs_hash: Uint256::from_bytes([0xbb; 32]),
            sig: [0u8; 96],
        };
        let hash = up_serv.payload_hash_without_sig();
        up_serv.sig = op_bls_sk
            .sign(hash.as_bytes(), BlsScheme::Legacy)
            .unwrap()
            .to_bytes(BlsScheme::Legacy);
        assert!(
            up_serv
                .verify_operator_signature(&op_bls_pk, BlsScheme::Legacy)
                .unwrap()
        );
        let raw_up = serialize(&up_serv);
        assert_eq!(deserialize::<ProUpServTx>(&raw_up).unwrap(), up_serv);

        // CbTx v1 & v2 roundtrip
        let cb1 = CbTx {
            version: 1,
            height: 100,
            merkle_root_mn_list: MerkleRoot::from_bytes([0x10; 32]),
            merkle_root_quorums: None,
        };
        assert_eq!(deserialize::<CbTx>(&serialize(&cb1)).unwrap(), cb1);

        let cb2 = CbTx {
            version: 2,
            height: 819_300,
            merkle_root_mn_list: MerkleRoot::from_bytes([0x11; 32]),
            merkle_root_quorums: Some(MerkleRoot::from_bytes([0x22; 32])),
        };
        assert_eq!(deserialize::<CbTx>(&serialize(&cb2)).unwrap(), cb2);
    }
}
