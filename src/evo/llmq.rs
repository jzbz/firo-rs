//! Long Living Masternode Quorums (LLMQ): quorum commitments (`CFinalCommitment`),
//! ChainLocks (`CChainLockSig`), and InstantSend locks (`CInstantSendLock`).
//!
//! Matches `src/llmq/quorums_commitment.h`, `quorums_chainlocks.h`,
//! `quorums_instantsend.h`, and `quorums_utils.cpp` in `firoorg/firo`.

use alloc::vec::Vec;

use crate::crypto::{
    BLS_PUBLIC_KEY_SIZE, BLS_SIGNATURE_SIZE, BlsPublicKey, BlsScheme, BlsSignature,
};
use crate::hashes::{BlockHash, Sha256d, Sha256dEngine, Txid, Uint256};
use crate::primitives::OutPoint;
use crate::primitives::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, Read, Write, encode_bytes, encode_vec,
    serialize_hash,
};

use crate::evo::error::EvoError;
use crate::evo::service::DynBitSet;

/// LLMQ quorum type identifier (`Consensus::LLMQType` in `src/consensus/params.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum LlmqType {
    /// 50 members, 30 (60%) threshold (`LLMQ_50_60 = 1`).
    Llmq50_60,
    /// 400 members, 240 (60%) threshold (`LLMQ_400_60 = 2`).
    Llmq400_60,
    /// 400 members, 340 (85%) threshold (`LLMQ_400_85 = 3`).
    Llmq400_85,
    /// 10 members, 7 (70%) threshold — testnet (`LLMQ_10_70 = 4`).
    Llmq10_70,
    /// 5 members, 3 (60%) threshold — regtest/testing (`LLMQ_5_60 = 100`).
    Llmq5_60,
    /// No / sentinel LLMQ type (`LLMQ_NONE = 0xff`).
    None,
    /// Any other raw quorum type byte.
    Unknown(u8),
}

impl LlmqType {
    /// Converts a raw wire byte into an [`LlmqType`].
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Llmq50_60,
            2 => Self::Llmq400_60,
            3 => Self::Llmq400_85,
            4 => Self::Llmq10_70,
            100 => Self::Llmq5_60,
            0xff => Self::None,
            other => Self::Unknown(other),
        }
    }

    /// Converts this [`LlmqType`] back to its raw wire byte.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Llmq50_60 => 1,
            Self::Llmq400_60 => 2,
            Self::Llmq400_85 => 3,
            Self::Llmq10_70 => 4,
            Self::Llmq5_60 => 100,
            Self::None => 0xff,
            Self::Unknown(v) => v,
        }
    }

    /// Returns `(quorum_size, quorum_threshold)` for known Firo LLMQ types.
    #[inline]
    pub const fn params(self) -> Option<(usize, usize)> {
        match self {
            Self::Llmq50_60 => Some((50, 30)),
            Self::Llmq400_60 => Some((400, 240)),
            Self::Llmq400_85 => Some((400, 340)),
            Self::Llmq10_70 => Some((10, 7)),
            Self::Llmq5_60 => Some((5, 3)),
            Self::None | Self::Unknown(_) => None,
        }
    }

    /// Returns the minimum required number of signers and valid members (`minSize`
    /// in Firo Core `Consensus::LLMQParams`) for known Firo LLMQ types.
    #[inline]
    pub const fn min_size(self) -> Option<usize> {
        match self {
            Self::Llmq50_60 => Some(40),
            Self::Llmq400_60 => Some(300),
            Self::Llmq400_85 => Some(350),
            Self::Llmq10_70 => Some(8),
            Self::Llmq5_60 => Some(3),
            Self::None | Self::Unknown(_) => None,
        }
    }
}

/// Computes `CLLMQUtils::BuildCommitmentHash` (`SHA256d` of quorum commitment fields).
pub fn build_commitment_hash(
    llmq_type: LlmqType,
    quorum_hash: &BlockHash,
    valid_members: &DynBitSet,
    quorum_public_key: &[u8; BLS_PUBLIC_KEY_SIZE],
    quorum_vvec_hash: &Uint256,
) -> Uint256 {
    let mut engine = Sha256dEngine::new();
    let _ = llmq_type.to_u8().consensus_encode(&mut engine);
    let _ = quorum_hash.consensus_encode(&mut engine);
    let _ = valid_members.consensus_encode(&mut engine);
    let _ = quorum_public_key.consensus_encode(&mut engine);
    let _ = quorum_vvec_hash.consensus_encode(&mut engine);
    Uint256::from(engine.finalize())
}

/// Computes `CLLMQUtils::BuildSignHash` (`SHA256d(llmq_type || quorum_hash || request_id || msg_hash)`).
pub fn build_sign_hash(
    llmq_type: LlmqType,
    quorum_hash: &BlockHash,
    request_id: &Uint256,
    msg_hash: &Uint256,
) -> Uint256 {
    let mut raw = [0u8; 97];
    raw[0] = llmq_type.to_u8();
    raw[1..33].copy_from_slice(quorum_hash.as_bytes());
    raw[33..65].copy_from_slice(request_id.as_bytes());
    raw[65..97].copy_from_slice(msg_hash.as_bytes());
    Uint256::from(Sha256d::hash(&raw))
}

/// Computes the Spark InstantSend lock pseudo-outpoint `txid` (`SHA256d(raw_tag_bytes)`),
/// matching `spark::CSparkState::GetLTagHash` / InstantSend Spark tag locking in `firod`.
pub fn spark_ltag_hash(raw_tag_bytes: &[u8]) -> Txid {
    Txid::from(Sha256d::hash(raw_tag_bytes))
}

/// Maps Spark spend linking-tag byte slices to Firo InstantSend pseudo-outpoints `(SHA256d(tag), 0)`.
pub fn adapt_spark_outpoints(raw_tags: &[&[u8]]) -> Vec<OutPoint> {
    raw_tags
        .iter()
        .map(|tag| OutPoint::new(spark_ltag_hash(tag), 0))
        .collect()
}

/// Finalized LLMQ DKG commitment (`llmq::CFinalCommitment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalCommitment {
    /// Commitment format version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// LLMQ type identifier.
    pub llmq_type: LlmqType,
    /// Block hash of the quorum's base DKG block (`quorumHash`).
    pub quorum_hash: BlockHash,
    /// Bitset indicating which quorum members contributed to `members_sig`.
    pub signers: DynBitSet,
    /// Bitset indicating which quorum members are valid.
    pub valid_members: DynBitSet,
    /// 48-byte BLS12-381 threshold quorum public key.
    pub quorum_public_key: [u8; BLS_PUBLIC_KEY_SIZE],
    /// Hash of the quorum's DKG verification vector (`quorumVvecHash`).
    pub quorum_vvec_hash: Uint256,
    /// 96-byte recovered threshold signature over `commitment_hash()`.
    pub quorum_sig: [u8; BLS_SIGNATURE_SIZE],
    /// 96-byte aggregated member signature over `commitment_hash()`.
    pub members_sig: [u8; BLS_SIGNATURE_SIZE],
}

impl FinalCommitment {
    /// Current `CFinalCommitment` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;

    /// Computes the consensus hash of this `FinalCommitment` (`SerializeHash(*this)`),
    /// used as leaf hash in `CbTx::merkle_root_quorums`.
    pub fn calc_hash(&self) -> Uint256 {
        Uint256::from(serialize_hash(self))
    }

    /// Computes the commitment hash signed by `quorum_sig` and `members_sig`.
    pub fn commitment_hash(&self) -> Uint256 {
        build_commitment_hash(
            self.llmq_type,
            &self.quorum_hash,
            &self.valid_members,
            &self.quorum_public_key,
            &self.quorum_vvec_hash,
        )
    }

    /// Returns `true` if this is a null (failed DKG) commitment.
    pub fn is_null(&self) -> bool {
        self.signers.count_ones() == 0
            && self.valid_members.count_ones() == 0
            && self.quorum_vvec_hash.is_zero()
            && self.quorum_public_key.iter().all(|&b| b == 0)
            && self.quorum_sig.iter().all(|&b| b == 0)
            && self.members_sig.iter().all(|&b| b == 0)
    }

    /// Verifies structural validity of a null (failed DKG) commitment (`CFinalCommitment::VerifyNull`).
    pub fn verify_null(&self) -> bool {
        self.version == Self::CURRENT_VERSION
            && self.llmq_type.params().is_some()
            && self.is_null()
            && self.signers.is_empty()
            && self.valid_members.is_empty()
    }

    /// Verifies `quorum_sig` against `quorum_public_key` under `scheme`.
    pub fn verify_quorum_signature(&self, scheme: BlsScheme) -> Result<bool, EvoError> {
        let pk = BlsPublicKey::from_bytes(&self.quorum_public_key, scheme)?;
        let sig = BlsSignature::from_bytes(&self.quorum_sig, scheme)?;
        let hash = self.commitment_hash();
        Ok(sig.verify(&pk, hash.as_bytes(), scheme)?)
    }

    /// Verifies `members_sig` against the BLS public keys of all members whose bit
    /// is set in `self.signers` using Dash/Firo secure aggregation
    /// (`CBLSSignature::VerifySecureAggregated`).
    ///
    /// Permits partial-membership quorums (`member_pubkeys.len() <= self.signers.len()`)
    /// matching Firo Core `CFinalCommitment::Verify`, provided no signer bit is set at or
    /// beyond `member_pubkeys.len()`.
    pub fn verify_members_signature(
        &self,
        member_pubkeys: &[BlsPublicKey],
        scheme: BlsScheme,
    ) -> Result<bool, EvoError> {
        if member_pubkeys.len() > self.signers.len() {
            return Err(EvoError::InvalidLlmq(
                "member_pubkeys length exceeds signers bitset",
            ));
        }
        if self.signers.any_set_from(member_pubkeys.len()) {
            return Ok(false);
        }
        let signing_pks: Vec<BlsPublicKey> = member_pubkeys
            .iter()
            .zip(self.signers.iter())
            .filter_map(|(&pk, signed)| signed.then_some(pk))
            .collect();
        if signing_pks.is_empty() || signing_pks.iter().any(BlsPublicKey::is_identity) {
            return Ok(false);
        }
        let sig = BlsSignature::from_bytes(&self.members_sig, scheme)?;
        let hash = self.commitment_hash();
        Ok(sig.verify_secure(&signing_pks, hash.as_bytes(), scheme)?)
    }

    /// Performs full quorum commitment verification: checks version, known `llmq_type`,
    /// quorum size (including partial-membership quorums `min_size <= len <= size`),
    /// signer/valid-member `min_size` thresholds, zero bits beyond `member_pubkeys.len()`,
    /// non-null `quorum_vvec_hash`, and both BLS signatures (`quorum_sig` and
    /// secure-aggregated `members_sig`).
    pub fn verify(
        &self,
        member_pubkeys: &[BlsPublicKey],
        scheme: BlsScheme,
    ) -> Result<bool, EvoError> {
        if self.version != Self::CURRENT_VERSION
            || self.is_null()
            || self.quorum_vvec_hash.is_zero()
        {
            return Ok(false);
        }
        let (Some((size, _threshold)), Some(min_size)) =
            (self.llmq_type.params(), self.llmq_type.min_size())
        else {
            return Ok(false);
        };
        if member_pubkeys.len() < min_size
            || member_pubkeys.len() > size
            || self.signers.len() != size
            || self.valid_members.len() != size
            || self.signers.any_set_from(member_pubkeys.len())
            || self.valid_members.any_set_from(member_pubkeys.len())
            || self.signers.count_ones() < min_size
            || self.valid_members.count_ones() < min_size
        {
            return Ok(false);
        }
        let quorum_pk = BlsPublicKey::from_bytes(&self.quorum_public_key, scheme)?;
        let quorum_sig = BlsSignature::from_bytes(&self.quorum_sig, scheme)?;
        let members_sig = BlsSignature::from_bytes(&self.members_sig, scheme)?;
        let signing_pks: Vec<BlsPublicKey> = member_pubkeys
            .iter()
            .zip(self.signers.iter())
            .filter_map(|(&pk, signed)| signed.then_some(pk))
            .collect();
        if signing_pks.is_empty() || signing_pks.iter().any(BlsPublicKey::is_identity) {
            return Ok(false);
        }
        let agg_members_pk = BlsPublicKey::aggregate_secure_weighted(&signing_pks, scheme)?;
        let hash = self.commitment_hash();
        Ok(BlsSignature::verify_pair_same_msg(
            &quorum_pk,
            &quorum_sig,
            &agg_members_pk,
            &members_sig,
            hash.as_bytes(),
            scheme,
        )?)
    }

    /// Performs full quorum commitment verification with `firod v0.14.18.2` `bls-dash` / RELIC
    /// Legacy consensus parity.
    pub fn verify_legacy_consensus(
        &self,
        member_pubkeys: &[BlsPublicKey],
    ) -> Result<bool, EvoError> {
        if self.version != Self::CURRENT_VERSION
            || self.is_null()
            || self.quorum_vvec_hash.is_zero()
        {
            return Ok(false);
        }
        let (Some((size, _threshold)), Some(min_size)) =
            (self.llmq_type.params(), self.llmq_type.min_size())
        else {
            return Ok(false);
        };
        if member_pubkeys.len() < min_size
            || member_pubkeys.len() > size
            || self.signers.len() != size
            || self.valid_members.len() != size
            || self.signers.any_set_from(member_pubkeys.len())
            || self.valid_members.any_set_from(member_pubkeys.len())
            || self.signers.count_ones() < min_size
            || self.valid_members.count_ones() < min_size
        {
            return Ok(false);
        }
        let quorum_pk = BlsPublicKey::from_bytes_legacy_consensus(&self.quorum_public_key)?;
        let quorum_sig = BlsSignature::from_bytes_legacy_consensus(&self.quorum_sig)?;
        let members_sig = BlsSignature::from_bytes_legacy_consensus(&self.members_sig)?;
        let signing_pks: Vec<BlsPublicKey> = member_pubkeys
            .iter()
            .zip(self.signers.iter())
            .filter_map(|(&pk, signed)| signed.then_some(pk))
            .collect();
        if signing_pks.is_empty() {
            return Ok(false);
        }
        let agg_members_pk =
            BlsPublicKey::aggregate_secure_weighted_legacy_consensus(&signing_pks)?;
        let hash = self.commitment_hash();
        Ok(BlsSignature::verify_pair_same_msg_legacy_consensus(
            &quorum_pk,
            &quorum_sig,
            &agg_members_pk,
            &members_sig,
            hash.as_bytes(),
        )?)
    }
}

impl Encodable for FinalCommitment {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.llmq_type.to_u8().consensus_encode(writer)?;
        n += self.quorum_hash.consensus_encode(writer)?;
        n += self.signers.consensus_encode(writer)?;
        n += self.valid_members.consensus_encode(writer)?;
        n += self.quorum_public_key.consensus_encode(writer)?;
        n += self.quorum_vvec_hash.consensus_encode(writer)?;
        n += self.quorum_sig.consensus_encode(writer)?;
        n += self.members_sig.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for FinalCommitment {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            llmq_type: LlmqType::from_u8(u8::consensus_decode(reader)?),
            quorum_hash: BlockHash::consensus_decode(reader)?,
            signers: DynBitSet::consensus_decode(reader)?,
            valid_members: DynBitSet::consensus_decode(reader)?,
            quorum_public_key: <[u8; BLS_PUBLIC_KEY_SIZE]>::consensus_decode(reader)?,
            quorum_vvec_hash: Uint256::consensus_decode(reader)?,
            quorum_sig: <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?,
            members_sig: <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?,
        })
    }
}

/// Quorum Commitment special transaction payload (`CFinalCommitmentTxPayload`, `TxType::QuorumCommitment = 6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumCommitmentTx {
    /// Payload version (`CURRENT_VERSION = 1`).
    pub version: u16,
    /// Block height in which this commitment is mined (`nHeight`).
    pub height: u32,
    /// Finalized LLMQ commitment.
    pub commitment: FinalCommitment,
}

impl QuorumCommitmentTx {
    /// Current `CFinalCommitmentTxPayload` version (`1`).
    pub const CURRENT_VERSION: u16 = 1;
}

impl Encodable for QuorumCommitmentTx {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.height.consensus_encode(writer)?;
        n += self.commitment.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for QuorumCommitmentTx {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            version: u16::consensus_decode(reader)?,
            height: u32::consensus_decode(reader)?,
            commitment: FinalCommitment::consensus_decode(reader)?,
        })
    }
}

/// ChainLock signature message (`llmq::CChainLockSig`, P2P command `"clsig"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLockSig {
    /// Locked block height (`nHeight`).
    pub height: i32,
    /// Locked block hash (`blockHash`).
    pub block_hash: BlockHash,
    /// 96-byte recovered LLMQ threshold BLS12-381 signature.
    pub sig: [u8; BLS_SIGNATURE_SIZE],
}

impl ChainLockSig {
    /// Computes the ChainLock signing request ID: `SHA256d("clsig" || height)`.
    pub fn request_id(&self) -> Uint256 {
        let mut raw = [0u8; 10];
        raw[0] = 5;
        raw[1..6].copy_from_slice(b"clsig");
        raw[6..10].copy_from_slice(&self.height.to_le_bytes());
        Uint256::from(Sha256d::hash(&raw))
    }

    /// Computes the 32-byte BLS signing hash for this ChainLock under `(llmq_type, quorum_hash)`.
    pub fn sign_hash(&self, llmq_type: LlmqType, quorum_hash: &BlockHash) -> Uint256 {
        let req_id = self.request_id();
        let msg_hash = Uint256::from_bytes(*self.block_hash.as_bytes());
        build_sign_hash(llmq_type, quorum_hash, &req_id, &msg_hash)
    }

    /// Verifies this ChainLock signature against the active signing quorum's public key,
    /// rejecting non-positive heights or null block hashes.
    pub fn verify(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &BlockHash,
        quorum_pubkey: &BlsPublicKey,
        scheme: BlsScheme,
    ) -> Result<bool, EvoError> {
        if self.height <= 0 || self.block_hash.is_zero() {
            return Ok(false);
        }
        let sig = BlsSignature::from_bytes(&self.sig, scheme)?;
        let hash = self.sign_hash(llmq_type, quorum_hash);
        Ok(sig.verify(quorum_pubkey, hash.as_bytes(), scheme)?)
    }

    /// Verifies this ChainLock signature with `firod v0.14.18.2` `bls-dash` / RELIC
    /// Legacy consensus parity.
    pub fn verify_legacy_consensus(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &BlockHash,
        quorum_pubkey: &BlsPublicKey,
    ) -> Result<bool, EvoError> {
        if self.height <= 0 || self.block_hash.is_zero() {
            return Ok(false);
        }
        let sig = BlsSignature::from_bytes_legacy_consensus(&self.sig)?;
        let hash = self.sign_hash(llmq_type, quorum_hash);
        Ok(sig.verify_legacy_consensus(quorum_pubkey, hash.as_bytes())?)
    }
}

impl Encodable for ChainLockSig {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.height.consensus_encode(writer)?;
        n += self.block_hash.consensus_encode(writer)?;
        n += self.sig.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for ChainLockSig {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self {
            height: i32::consensus_decode(reader)?,
            block_hash: BlockHash::consensus_decode(reader)?,
            sig: <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?,
        })
    }
}

/// InstantSend lock message (`llmq::CInstantSendLock`, P2P command `"islock"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstantSendLock {
    /// Locked transaction inputs (`inputs`).
    pub inputs: Vec<OutPoint>,
    /// Locked transaction ID (`txid`).
    pub txid: Txid,
    /// 96-byte recovered LLMQ threshold BLS12-381 signature.
    pub sig: [u8; BLS_SIGNATURE_SIZE],
}

impl InstantSendLock {
    /// Computes the InstantSend signing request ID: `SHA256d("islock" || inputs)`.
    pub fn request_id(&self) -> Uint256 {
        let mut engine = Sha256dEngine::new();
        let _ = encode_bytes(b"islock", &mut engine);
        let _ = encode_vec(&self.inputs, &mut engine);
        Uint256::from(engine.finalize())
    }

    /// Computes the 32-byte BLS signing hash for this InstantSend lock.
    pub fn sign_hash(&self, llmq_type: LlmqType, quorum_hash: &BlockHash) -> Uint256 {
        let req_id = self.request_id();
        let msg_hash = Uint256::from_bytes(*self.txid.as_bytes());
        build_sign_hash(llmq_type, quorum_hash, &req_id, &msg_hash)
    }

    /// Returns `true` if `inputs` is non-empty, `txid` is non-zero, and all input outpoints
    /// are non-null and pairwise distinct.
    fn has_valid_structure(&self) -> bool {
        if self.inputs.is_empty() || self.txid.is_zero() {
            return false;
        }
        let mut seen = alloc::collections::BTreeSet::new();
        for inp in &self.inputs {
            if inp.is_null() || !seen.insert(*inp) {
                return false;
            }
        }
        true
    }

    /// Verifies this InstantSend lock signature against the active signing quorum's public key,
    /// enforcing non-empty, non-null, duplicate-free `inputs` and non-zero `txid`.
    pub fn verify(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &BlockHash,
        quorum_pubkey: &BlsPublicKey,
        scheme: BlsScheme,
    ) -> Result<bool, EvoError> {
        if !self.has_valid_structure() {
            return Ok(false);
        }
        let sig = BlsSignature::from_bytes(&self.sig, scheme)?;
        let hash = self.sign_hash(llmq_type, quorum_hash);
        Ok(sig.verify(quorum_pubkey, hash.as_bytes(), scheme)?)
    }

    /// Verifies this InstantSend lock signature with `firod v0.14.18.2` `bls-dash` / RELIC
    /// Legacy consensus parity.
    pub fn verify_legacy_consensus(
        &self,
        llmq_type: LlmqType,
        quorum_hash: &BlockHash,
        quorum_pubkey: &BlsPublicKey,
    ) -> Result<bool, EvoError> {
        if !self.has_valid_structure() {
            return Ok(false);
        }
        let sig = BlsSignature::from_bytes_legacy_consensus(&self.sig)?;
        let hash = self.sign_hash(llmq_type, quorum_hash);
        Ok(sig.verify_legacy_consensus(quorum_pubkey, hash.as_bytes())?)
    }
}

impl Encodable for InstantSendLock {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = encode_vec(&self.inputs, writer)?;
        n += self.txid.consensus_encode(writer)?;
        n += self.sig.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for InstantSendLock {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        const MAX_ISLOCK_INPUTS: u64 = 32_768;
        const STEP: usize = 256;

        let count = CompactSize::consensus_decode(reader)?.0;
        if count > MAX_ISLOCK_INPUTS {
            return Err(EncodeError::OversizedVector { len: count });
        }
        let total = count as usize;
        let initial_cap = reader
            .remaining_hint()
            .map_or_else(|| total.min(STEP), |rem| total.min(STEP).min(rem / 36));
        let mut inputs = Vec::with_capacity(initial_cap);
        for _ in 0..total {
            let item = OutPoint::consensus_decode(reader)?;
            if inputs.len() == inputs.capacity() {
                let remaining = total - inputs.len();
                inputs.reserve_exact(remaining.min(inputs.capacity().max(STEP)));
            }
            inputs.push(item);
        }
        Ok(Self {
            inputs,
            txid: Txid::consensus_decode(reader)?,
            sig: <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::crypto::BlsSecretKey;
    use crate::primitives::{deserialize, serialize};

    use super::*;

    #[test]
    fn quorum_commitment_chainlock_and_instantsend_verify() {
        let quorum_sk = BlsSecretKey::from_bytes([0x55; 32]).unwrap();
        let quorum_pk = quorum_sk.public_key();
        let m1_sk = BlsSecretKey::from_bytes([0x11; 32]).unwrap();
        let m2_sk = BlsSecretKey::from_bytes([0x22; 32]).unwrap();
        let m3_sk = BlsSecretKey::from_bytes([0x33; 32]).unwrap();

        let quorum_hash = BlockHash::from_bytes([0xab; 32]);
        let mut fc = FinalCommitment {
            version: FinalCommitment::CURRENT_VERSION,
            llmq_type: LlmqType::Llmq50_60,
            quorum_hash,
            signers: DynBitSet::new(vec![true, false, true]),
            valid_members: DynBitSet::new(vec![true, true, true]),
            quorum_public_key: quorum_pk.to_bytes(BlsScheme::Legacy),
            quorum_vvec_hash: Uint256::from_bytes([0xcd; 32]),
            quorum_sig: [0u8; 96],
            members_sig: [0u8; 96],
        };

        let chash = fc.commitment_hash();
        fc.quorum_sig = quorum_sk
            .sign(chash.as_bytes(), BlsScheme::Legacy)
            .unwrap()
            .to_bytes(BlsScheme::Legacy);
        let s1 = m1_sk.sign(chash.as_bytes(), BlsScheme::Legacy).unwrap();
        let s3 = m3_sk.sign(chash.as_bytes(), BlsScheme::Legacy).unwrap();
        fc.members_sig = BlsSignature::aggregate_secure(
            &[m1_sk.public_key(), m3_sk.public_key()],
            &[s1, s3],
            BlsScheme::Legacy,
        )
        .unwrap()
        .to_bytes(BlsScheme::Legacy);

        assert!(fc.verify_quorum_signature(BlsScheme::Legacy).unwrap());
        assert!(
            fc.verify_members_signature(
                &[m1_sk.public_key(), m2_sk.public_key(), m3_sk.public_key()],
                BlsScheme::Legacy,
            )
            .unwrap()
        );
        // Plain insecure aggregate signature must be rejected by verify_members_signature.
        let mut fc_insecure = fc.clone();
        fc_insecure.members_sig = BlsSignature::aggregate(&[s1, s3]).to_bytes(BlsScheme::Legacy);
        assert!(
            !fc_insecure
                .verify_members_signature(
                    &[m1_sk.public_key(), m2_sk.public_key(), m3_sk.public_key()],
                    BlsScheme::Legacy,
                )
                .unwrap()
        );
        assert_eq!(deserialize::<FinalCommitment>(&serialize(&fc)).unwrap(), fc);

        // Identity pubkey in a selected signer slot (index 2) must fail verify_members_signature.
        let pks_with_id = [
            m1_sk.public_key(),
            m2_sk.public_key(),
            BlsPublicKey::identity(),
        ];
        assert!(
            !fc.verify_members_signature(&pks_with_id, BlsScheme::Legacy)
                .unwrap()
        );

        // Full verify rejects mismatched quorum size (3 != Llmq50_60 size 50).
        assert!(
            !fc.verify(
                &[m1_sk.public_key(), m2_sk.public_key(), m3_sk.public_key()],
                BlsScheme::Legacy,
            )
            .unwrap()
        );

        // is_null must return false if quorum_public_key/quorum_sig/members_sig is non-zero.
        let mut null_fc = FinalCommitment {
            version: 1,
            llmq_type: LlmqType::Llmq5_60,
            quorum_hash,
            signers: DynBitSet::new(vec![false; 5]),
            valid_members: DynBitSet::new(vec![false; 5]),
            quorum_public_key: [0u8; BLS_PUBLIC_KEY_SIZE],
            quorum_vvec_hash: Uint256::ZERO,
            quorum_sig: [0u8; BLS_SIGNATURE_SIZE],
            members_sig: [0u8; BLS_SIGNATURE_SIZE],
        };
        assert!(null_fc.is_null());
        null_fc.quorum_sig[0] = 1;
        assert!(!null_fc.is_null());

        // ChainLock
        let mut cl = ChainLockSig {
            height: 900_000,
            block_hash: BlockHash::from_bytes([0x99; 32]),
            sig: [0u8; 96],
        };
        let cl_hash = cl.sign_hash(LlmqType::Llmq50_60, &quorum_hash);
        cl.sig = quorum_sk
            .sign(cl_hash.as_bytes(), BlsScheme::Legacy)
            .unwrap()
            .to_bytes(BlsScheme::Legacy);
        assert!(
            cl.verify(
                LlmqType::Llmq50_60,
                &quorum_hash,
                &quorum_pk,
                BlsScheme::Legacy
            )
            .unwrap()
        );
        assert_eq!(deserialize::<ChainLockSig>(&serialize(&cl)).unwrap(), cl);

        // InstantSendLock
        let mut islock = InstantSendLock {
            inputs: vec![OutPoint::new(Txid::from_bytes([0x07; 32]), 1)],
            txid: Txid::from_bytes([0x08; 32]),
            sig: [0u8; 96],
        };
        let is_hash = islock.sign_hash(LlmqType::Llmq50_60, &quorum_hash);
        islock.sig = quorum_sk
            .sign(is_hash.as_bytes(), BlsScheme::Legacy)
            .unwrap()
            .to_bytes(BlsScheme::Legacy);
        assert!(
            islock
                .verify(
                    LlmqType::Llmq50_60,
                    &quorum_hash,
                    &quorum_pk,
                    BlsScheme::Legacy
                )
                .unwrap()
        );
        assert_eq!(
            deserialize::<InstantSendLock>(&serialize(&islock)).unwrap(),
            islock
        );
    }

    #[test]
    fn final_commitment_verify_enforces_min_size_and_nonzero_vvec() {
        let quorum_sk = BlsSecretKey::from_bytes([0x66; 32]).unwrap();
        let quorum_pk = quorum_sk.public_key();
        let member_sks: Vec<BlsSecretKey> = (1u8..=10)
            .map(|i| BlsSecretKey::from_bytes([i; 32]).unwrap())
            .collect();
        let member_pks: Vec<BlsPublicKey> =
            member_sks.iter().map(BlsSecretKey::public_key).collect();

        // Llmq10_70 has size=10, threshold=7, min_size=8.
        let build_fc = |signer_count: usize, valid_count: usize, vvec: Uint256| {
            let mut signers = vec![false; 10];
            for s in signers.iter_mut().take(signer_count) {
                *s = true;
            }
            let mut valid = vec![false; 10];
            for v in valid.iter_mut().take(valid_count) {
                *v = true;
            }
            let mut fc = FinalCommitment {
                version: FinalCommitment::CURRENT_VERSION,
                llmq_type: LlmqType::Llmq10_70,
                quorum_hash: BlockHash::from_bytes([0x42; 32]),
                signers: DynBitSet::new(signers),
                valid_members: DynBitSet::new(valid),
                quorum_public_key: quorum_pk.to_bytes(BlsScheme::Legacy),
                quorum_vvec_hash: vvec,
                quorum_sig: [0u8; 96],
                members_sig: [0u8; 96],
            };
            let chash = fc.commitment_hash();
            fc.quorum_sig = quorum_sk
                .sign(chash.as_bytes(), BlsScheme::Legacy)
                .unwrap()
                .to_bytes(BlsScheme::Legacy);
            let sigs: Vec<BlsSignature> = member_sks[..signer_count]
                .iter()
                .map(|sk| sk.sign(chash.as_bytes(), BlsScheme::Legacy).unwrap())
                .collect();
            fc.members_sig = BlsSignature::aggregate_secure(
                &member_pks[..signer_count],
                &sigs,
                BlsScheme::Legacy,
            )
            .unwrap()
            .to_bytes(BlsScheme::Legacy);
            fc
        };

        // 8 signers & 8 valid members with non-zero vvec passes.
        let good = build_fc(8, 8, Uint256::from_bytes([0x11; 32]));
        assert!(good.verify(&member_pks, BlsScheme::Legacy).unwrap());

        // 7 signers meets threshold=7 but fails min_size=8.
        let too_few_signers = build_fc(7, 8, Uint256::from_bytes([0x11; 32]));
        assert!(
            !too_few_signers
                .verify(&member_pks, BlsScheme::Legacy)
                .unwrap()
        );

        // 7 valid members fails min_size=8.
        let too_few_valid = build_fc(8, 7, Uint256::from_bytes([0x11; 32]));
        assert!(
            !too_few_valid
                .verify(&member_pks, BlsScheme::Legacy)
                .unwrap()
        );

        // All-zero quorum_vvec_hash must be rejected.
        let zero_vvec = build_fc(8, 8, Uint256::ZERO);
        assert!(!zero_vvec.verify(&member_pks, BlsScheme::Legacy).unwrap());
    }
}
