//! Spark Name alias payload (`CSparkNameTxData`) appended after the
//! [`SpendTransaction`](crate::spark::SpendTransaction) payload inside `Transaction::extra_payload`
//! for `TxType::Spark` (`9`) and `TxType::SparkV2` (`11`) transactions, matching
//! `src/sparkname.h` and `src/sparkname.cpp` in `firoorg/firo`.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::hashes::{Sha256d, Sha256dEngine, Uint256};
use crate::primitives::encoding::{
    Decodable, Encodable, EncodeError, Read, Write, decode_bytes_bounded, encode_bytes, serialize,
};
use crate::primitives::{COIN, Network};

use crate::spark::error::SparkError;
use crate::spark::keys::{OwnershipProof, SparkAddress};
use crate::spark::params::Params;
use crate::spark::scalar::SparkScalar;

/// Maximum Spark Name length in characters (`1..=20`, ASCII alphanumeric, `'-'`, or `'.'`).
pub const MAX_SPARK_NAME_LEN: usize = 20;

/// Maximum `additional_info` length in bytes (`1024`).
pub const MAX_ADDITIONAL_INFO_LEN: usize = 1024;

/// Nominal blocks per year used by Spark Names (`365 * 24 * 24 = 210_240`).
pub const SPARK_NAME_BLOCKS_PER_YEAR: u32 = 365 * 24 * 24;

/// Standard annual Spark Names registration/renewal fee in whole FIRO indexed by name length
/// `0..=20` (`standardSparkNamesFee` in `src/chainparams.cpp`).
pub const STANDARD_SPARK_NAMES_FEE_FIRO: [u64; 21] = [
    0, 1000, 100, 10, 10, 10, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
];

/// Maximum Spark Name validity duration in blocks before Spark Names v2.1 (`10` years = `2_102_400`).
pub const MAX_SPARK_NAME_VALIDITY_BLOCKS_PRE_V21: u32 = 2_102_400;

/// Maximum Spark Name validity duration in blocks from Spark Names v2.1 onward (`15` years = `3_153_600`).
pub const MAX_SPARK_NAME_VALIDITY_BLOCKS: u32 = 3_153_600;

/// Upper bound on encoded Spark Bech32m address string length accepted during wire decoding
/// (standard addresses are ~145 characters).
pub const MAX_SPARK_NAME_ADDRESS_LEN: usize = 256;

/// Upper bound on serialized [`OwnershipProof`] byte length accepted during wire decoding
/// (canonical proofs are 130 bytes).
pub const MAX_SPARK_NAME_PROOF_LEN: usize = 512;

/// Spark Name operation type (`CSparkNameTxData::OperationType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum SparkNameOperation {
    /// Register a new Spark Name or renew an existing registration (`opRegister = 0`).
    #[default]
    Register = 0,
    /// Transfer a Spark Name to a new Spark address (`opTransfer = 1`).
    Transfer = 1,
    /// Unregister an owned Spark Name (`opUnregister = 2`).
    Unregister = 2,
}

impl SparkNameOperation {
    /// Converts a wire byte to [`SparkNameOperation`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Register),
            1 => Some(Self::Transfer),
            2 => Some(Self::Unregister),
            _ => None,
        }
    }
}

/// Spark Name payload (`CSparkNameTxData` in `src/sparkname.h`).
///
/// Appended directly after the Spark spend payload inside `Transaction::extra_payload`
/// on `TxType::Spark` (`9`) and `TxType::SparkV2` (`11`) transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparkNameTxData {
    /// Payload version (`1` or `2`; current is `2`).
    pub version: u16,
    /// Hash committing to the transaction's inputs.
    pub inputs_hash: Uint256,
    /// Alias name (`1..=20` ASCII alphanumeric, `'-'`, or `'.'`).
    pub name: String,
    /// Destination Bech32m Spark address string.
    pub spark_address: String,
    /// Serialized [`OwnershipProof`] for `spark_address`.
    pub address_ownership_proof: Vec<u8>,
    /// Requested validity duration in blocks.
    pub validity_blocks: u32,
    /// Optional raw metadata bytes (up to 1024 bytes; arbitrary non-UTF-8 bytes permitted by Core).
    pub additional_info: Vec<u8>,
    /// Failsafe nonce incremented if the transaction hash overflows scalar order.
    pub hash_failsafe: u32,
    /// Operation type (serialized when `version >= 2`).
    pub operation: SparkNameOperation,
    /// Previous owner Spark address (serialized when `version >= 2 && operation == Transfer`).
    pub old_spark_address: String,
    /// Serialized [`OwnershipProof`] for `old_spark_address` (serialized when `Transfer`).
    pub transfer_ownership_proof: Vec<u8>,
}

impl SparkNameTxData {
    /// Current Spark Name payload version (`2`).
    pub const CURRENT_VERSION: u16 = 2;

    /// Returns `additional_info` as `&str` if it is valid UTF-8.
    #[inline]
    pub fn additional_info_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.additional_info).ok()
    }

    /// Returns a lossy UTF-8 display rendering of `additional_info`.
    #[inline]
    pub fn additional_info_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.additional_info)
    }

    /// Validates Spark Name syntax and structural invariants without decoding
    /// Bech32m addresses or ownership proofs:
    /// - `version` is `1` or `2`
    /// - `operation` is NOT `Unregister` (unconditionally rejected by Firo Core `CheckSparkNameTx`)
    /// - `name` is `1..=20` ASCII alphanumeric, `'-'`, or `'.'` characters
    ///   (matching `IsSparkNameValid` in Firo Core `src/sparkname.cpp`)
    /// - `spark_address` is non-empty
    /// - `validity_blocks` is in `1..=MAX_SPARK_NAME_VALIDITY_BLOCKS`
    /// - `additional_info` is at most `1024` bytes
    /// - v1 payloads use `Register` with empty transfer fields
    /// - `Transfer` carries non-empty `old_spark_address` and `transfer_ownership_proof`
    /// - non-`Transfer` payloads have empty transfer fields
    pub fn validate_syntax(&self) -> Result<(), SparkError> {
        self.validate_syntax_with_max_validity(MAX_SPARK_NAME_VALIDITY_BLOCKS)
    }

    /// Validates Spark Name syntax using the height-gated rules for `network` and `height`
    /// (`v2` gating at `spark_names_v2_start_block` and 10-year vs 15-year validity cap at
    /// `spark_names_v21_start_block`, matching `CSparkNameManager::CheckSparkNameTx`).
    pub fn validate_syntax_at_height(
        &self,
        network: Network,
        height: u32,
    ) -> Result<(), SparkError> {
        if height < network.params().spark_names_start_block {
            return Err(SparkError::InvalidSparkName(
                "Spark Names are not active at this height",
            ));
        }
        if self.version >= 2 && height < network.spark_names_v2_start_block() {
            return Err(SparkError::InvalidSparkName(
                "Spark Name v2 is not active at this height",
            ));
        }
        let max_validity = if height >= network.spark_names_v21_start_block() {
            MAX_SPARK_NAME_VALIDITY_BLOCKS
        } else {
            MAX_SPARK_NAME_VALIDITY_BLOCKS_PRE_V21
        };
        self.validate_syntax_with_max_validity(max_validity)
    }

    fn validate_syntax_with_max_validity(&self, max_validity: u32) -> Result<(), SparkError> {
        if !(1..=2).contains(&self.version) {
            return Err(SparkError::InvalidSparkName(
                "unsupported Spark Name version",
            ));
        }
        if self.name.is_empty() || self.name.len() > MAX_SPARK_NAME_LEN {
            return Err(SparkError::InvalidSparkName("name length must be 1..=20"));
        }
        if !self
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(SparkError::InvalidSparkName(
                "name may only contain ASCII alphanumeric characters, hyphens, and dots",
            ));
        }
        if self.spark_address.is_empty() {
            return Err(SparkError::InvalidSparkName(
                "spark_address must not be empty",
            ));
        }
        if self.validity_blocks == 0 || self.validity_blocks > max_validity {
            return Err(SparkError::InvalidSparkName("validity_blocks out of range"));
        }
        if self.additional_info.len() > MAX_ADDITIONAL_INFO_LEN {
            return Err(SparkError::InvalidSparkName(
                "additional_info exceeds 1024 bytes",
            ));
        }
        if self.version == 1
            && (self.operation != SparkNameOperation::Register
                || !self.old_spark_address.is_empty()
                || !self.transfer_ownership_proof.is_empty())
        {
            return Err(SparkError::InvalidSparkName(
                "Spark Name v1 only supports Register without transfer fields",
            ));
        }
        match self.operation {
            SparkNameOperation::Transfer => {
                if self.old_spark_address.is_empty() || self.transfer_ownership_proof.is_empty() {
                    return Err(SparkError::InvalidSparkName(
                        "Transfer requires non-empty old_spark_address and transfer_ownership_proof",
                    ));
                }
                if self
                    .old_spark_address
                    .eq_ignore_ascii_case(&self.spark_address)
                {
                    return Err(SparkError::InvalidSparkName(
                        "Transfer old and new Spark addresses must differ",
                    ));
                }
            }
            SparkNameOperation::Register => {
                if !self.old_spark_address.is_empty() || !self.transfer_ownership_proof.is_empty() {
                    return Err(SparkError::InvalidSparkName(
                        "non-Transfer Spark Name must not carry transfer fields",
                    ));
                }
            }
            SparkNameOperation::Unregister => {
                return Err(SparkError::InvalidSparkName(
                    "Unregister operation is rejected by Firo Core consensus",
                ));
            }
        }
        Ok(())
    }

    /// Validates Spark Name syntax, Bech32m Spark address encoding (optionally
    /// against `expected_network`), and canonical [`OwnershipProof`] wire encodings.
    pub fn validate(&self, expected_network: Option<Network>) -> Result<(), SparkError> {
        self.validate_syntax()?;
        self.validate_addresses_and_proofs(expected_network, true)
    }

    /// Validates Spark Name syntax, height-gated rules, Spark addresses, and
    /// [`OwnershipProof`] canonicality (required from `spark_chaum_v2_start_block`
    /// onward or whenever `is_spark_v2` is `true`, matching `CheckSparkNameTx`).
    pub fn validate_at_height(
        &self,
        network: Network,
        height: u32,
        is_spark_v2: bool,
    ) -> Result<(), SparkError> {
        self.validate_syntax_at_height(network, height)?;
        let require_canonical =
            is_spark_v2 || height >= network.params().spark_chaum_v2_start_block;
        self.validate_addresses_and_proofs(Some(network), require_canonical)
    }

    fn validate_addresses_and_proofs(
        &self,
        expected_network: Option<Network>,
        require_canonical_proof: bool,
    ) -> Result<(), SparkError> {
        let (new_addr, new_net) = match expected_network {
            Some(net) => (
                SparkAddress::decode_for_network(&self.spark_address, net)?,
                net,
            ),
            None => SparkAddress::decode(&self.spark_address)?,
        };
        if require_canonical_proof {
            let _ = self.decode_address_ownership_proof()?;
        } else {
            let _ = self.decode_address_ownership_proof_permissive()?;
        }
        if self.operation == SparkNameOperation::Transfer {
            let (old_addr, old_net) = match expected_network {
                Some(net) => (
                    SparkAddress::decode_for_network(&self.old_spark_address, net)?,
                    net,
                ),
                None => SparkAddress::decode(&self.old_spark_address)?,
            };
            if old_net != new_net {
                return Err(SparkError::InvalidSparkName(
                    "Transfer old and new Spark addresses belong to different networks",
                ));
            }
            if old_addr == new_addr {
                return Err(SparkError::InvalidSparkName(
                    "Transfer old and new Spark addresses must differ",
                ));
            }
            if require_canonical_proof {
                let _ = self.decode_transfer_ownership_proof()?;
            } else {
                let _ = self.decode_transfer_ownership_proof_permissive()?;
            }
        }
        Ok(())
    }

    /// Cryptographically verifies `address_ownership_proof` against `tx_hash_without_own_proof`
    /// (and `transfer_ownership_proof` against [`spark_name_transfer_message`] for `Transfer`),
    /// matching `CSparkNameManager::CheckSparkNameTx`.
    pub fn verify_proofs(
        &self,
        params: &Params,
        tx_hash_without_own_proof: &Uint256,
        is_v2_spend: bool,
        require_canonical_proof: bool,
    ) -> Result<bool, SparkError> {
        let (new_addr, _) = SparkAddress::decode(&self.spark_address)?;
        let addr_proof = if require_canonical_proof {
            self.decode_address_ownership_proof()?
        } else {
            self.decode_address_ownership_proof_permissive()?
        };
        let addr_msg = spark_name_ownership_message(tx_hash_without_own_proof, is_v2_spend)?;
        if !new_addr.verify_ownership(params, addr_msg, &addr_proof)? {
            return Ok(false);
        }
        if self.operation == SparkNameOperation::Transfer {
            let (old_addr, _) = SparkAddress::decode(&self.old_spark_address)?;
            if old_addr == new_addr {
                return Ok(false);
            }
            let xfer_proof = if require_canonical_proof {
                self.decode_transfer_ownership_proof()?
            } else {
                self.decode_transfer_ownership_proof_permissive()?
            };
            let xfer_msg = spark_name_transfer_message(self)?;
            if !old_addr.verify_ownership(params, xfer_msg, &xfer_proof)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Decodes `address_ownership_proof` into an [`OwnershipProof`], enforcing canonical
    /// round-trip wire encoding (`IsCanonicalOwnershipProof` in `src/sparkname.cpp:25`).
    pub fn decode_address_ownership_proof(&self) -> Result<OwnershipProof, SparkError> {
        decode_canonical_ownership_proof(&self.address_ownership_proof)
    }

    /// Decodes `address_ownership_proof` permissively, ignoring trailing bytes (matching
    /// historical pre-ChaumV2 `CDataStream` deserialization in `firod`).
    pub fn decode_address_ownership_proof_permissive(&self) -> Result<OwnershipProof, SparkError> {
        let (proof, _) = crate::primitives::deserialize_partial(&self.address_ownership_proof)?;
        Ok(proof)
    }

    /// Decodes `transfer_ownership_proof` into an [`OwnershipProof`], enforcing canonical
    /// round-trip wire encoding (`IsCanonicalOwnershipProof` in `src/sparkname.cpp:25`).
    pub fn decode_transfer_ownership_proof(&self) -> Result<OwnershipProof, SparkError> {
        decode_canonical_ownership_proof(&self.transfer_ownership_proof)
    }

    /// Decodes `transfer_ownership_proof` permissively, ignoring trailing bytes (matching
    /// historical pre-ChaumV2 `CDataStream` deserialization in `firod`).
    pub fn decode_transfer_ownership_proof_permissive(&self) -> Result<OwnershipProof, SparkError> {
        let (proof, _) = crate::primitives::deserialize_partial(&self.transfer_ownership_proof)?;
        Ok(proof)
    }
}

fn decode_canonical_ownership_proof(raw: &[u8]) -> Result<OwnershipProof, SparkError> {
    let proof: OwnershipProof = crate::primitives::deserialize(raw)?;
    if serialize(&proof).as_slice() != raw {
        return Err(SparkError::InvalidProof("non-canonical ownership proof"));
    }
    Ok(proof)
}

/// Canonicalizes a Spark Name for case-insensitive index lookups (`boost::to_lower_copy`
/// in `CSparkNameManager`).
#[inline]
#[must_use]
pub fn normalize_spark_name(name: &str) -> String {
    name.to_ascii_lowercase()
}

/// Validates Spark Name syntax (`CSparkNameManager::IsSparkNameValid`):
/// `1..=20` ASCII bytes in `[0-9A-Za-z.-]`.
pub fn is_spark_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SPARK_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Computes the mandatory Spark Name registration/renewal fee in satoshis for `name_len`
/// (`1..=20`) and `validity_blocks` (`1..=MAX_SPARK_NAME_VALIDITY_BLOCKS`).
pub fn spark_name_fee_sat(name_len: usize, validity_blocks: u32) -> Result<u64, SparkError> {
    if name_len == 0
        || name_len > MAX_SPARK_NAME_LEN
        || validity_blocks == 0
        || validity_blocks > MAX_SPARK_NAME_VALIDITY_BLOCKS
    {
        return Err(SparkError::InvalidSparkName(
            "invalid Spark Name length or validity duration",
        ));
    }
    let years = u64::from(validity_blocks).div_ceil(u64::from(SPARK_NAME_BLOCKS_PER_YEAR));
    let annual_firo = STANDARD_SPARK_NAMES_FEE_FIRO[name_len];
    annual_firo
        .checked_mul(COIN)
        .and_then(|v| v.checked_mul(years))
        .ok_or(SparkError::InvalidSparkName("Spark Name fee overflow"))
}

/// Encodes `data` with both ownership proof vectors cleared directly into `writer`
/// without cloning `SparkNameTxData`.
fn encode_cleared_spark_name_data<W: Write + ?Sized>(
    data: &SparkNameTxData,
    writer: &mut W,
) -> Result<usize, EncodeError> {
    if !(1..=2).contains(&data.version) {
        return Err(EncodeError::InvalidData("unsupported Spark Name version"));
    }
    if data.version == 1
        && (data.operation != SparkNameOperation::Register
            || !data.old_spark_address.is_empty()
            || !data.transfer_ownership_proof.is_empty())
    {
        return Err(EncodeError::InvalidData(
            "Spark Name v1 only supports Register without transfer fields",
        ));
    }
    if data.version == 2
        && data.operation != SparkNameOperation::Transfer
        && (!data.old_spark_address.is_empty() || !data.transfer_ownership_proof.is_empty())
    {
        return Err(EncodeError::InvalidData(
            "non-Transfer Spark Name cannot carry transfer fields",
        ));
    }

    let mut n = data.version.consensus_encode(writer)?;
    n += data.inputs_hash.consensus_encode(writer)?;
    n += data.name.consensus_encode(writer)?;
    n += data.spark_address.consensus_encode(writer)?;
    n += encode_bytes(&[], writer)?;
    n += data.validity_blocks.consensus_encode(writer)?;
    n += encode_bytes(&data.additional_info, writer)?;
    n += data.hash_failsafe.consensus_encode(writer)?;
    if data.version >= 2 {
        n += (data.operation as u8).consensus_encode(writer)?;
        if data.operation == SparkNameOperation::Transfer {
            n += data.old_spark_address.consensus_encode(writer)?;
            n += encode_bytes(&[], writer)?;
        }
    }
    Ok(n)
}

/// Computes `CSparkNameManager::GetSparkNameCommitment` (`src/sparkname.cpp`):
/// `SHA256d(CompactSize(24) || "FiroSparkNameExtensionV1" || ser(committed))`,
/// where both ownership proof vectors are cleared.
pub fn spark_name_commitment(data: &SparkNameTxData) -> Uint256 {
    let mut engine = Sha256dEngine::new();
    let _ = encode_bytes(b"FiroSparkNameExtensionV1", &mut engine);
    let _ = encode_cleared_spark_name_data(data, &mut engine);
    Uint256::from(engine.finalize())
}

/// Computes `CSparkNameManager::GetSparkNameOwnershipMessage` (`src/sparkname.cpp`):
/// - V1 (`is_v2_spend == false`): `Scalar::SetHex(digest.ToString())` (reversed display bytes `< N`).
/// - V2 (`is_v2_spend == true`): `memberFromSeed(SHA256d(CompactSize(27) || "SparkNameOwnershipMessageV2" || digest))`.
pub fn spark_name_ownership_message(
    digest: &Uint256,
    is_v2_spend: bool,
) -> Result<SparkScalar, SparkError> {
    if !is_v2_spend {
        let mut be = *digest.as_bytes();
        be.reverse();
        return SparkScalar::from_bytes(&be);
    }
    let mut engine = Sha256dEngine::new();
    encode_bytes(b"SparkNameOwnershipMessageV2", &mut engine)?;
    engine.input(digest.as_bytes());
    let seed = engine.finalize();
    SparkScalar::member_from_seed(seed.as_bytes())
}

/// Computes the Spark Name transfer ownership proof message (`src/sparkname.cpp`):
/// `Scalar::SetHex(SHA256d("SparkNameTransferProof\0" || ser(old_addr) || ser(new_addr) || SHA256d(ser(cleared))).ToString())`.
pub fn spark_name_transfer_message(data: &SparkNameTxData) -> Result<SparkScalar, SparkError> {
    let mut cleared_engine = Sha256dEngine::new();
    encode_cleared_spark_name_data(data, &mut cleared_engine)?;
    let data_hash = cleared_engine.finalize();

    let mut engine = Sha256dEngine::new();
    engine.input(b"SparkNameTransferProof\0");
    data.old_spark_address.consensus_encode(&mut engine)?;
    data.spark_address.consensus_encode(&mut engine)?;
    engine.input(data_hash.as_bytes());
    let mut be = *engine.finalize().as_bytes();
    be.reverse();
    SparkScalar::from_bytes(&be)
}

/// Computes the V2.1 transfer `inputsHash = SHA256d(u64_le(existing_expiration_height))`.
pub fn spark_name_transfer_inputs_hash(existing_expiration_height: u32) -> Uint256 {
    let le = u64::from(existing_expiration_height).to_le_bytes();
    Uint256::from_bytes(*Sha256d::hash(&le).as_bytes())
}

impl Encodable for SparkNameTxData {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        if !(1..=2).contains(&self.version) {
            return Err(EncodeError::InvalidData("unsupported Spark Name version"));
        }
        if self.version == 1
            && (self.operation != SparkNameOperation::Register
                || !self.old_spark_address.is_empty()
                || !self.transfer_ownership_proof.is_empty())
        {
            return Err(EncodeError::InvalidData(
                "Spark Name v1 only supports Register without transfer fields",
            ));
        }
        if self.version == 2
            && self.operation != SparkNameOperation::Transfer
            && (!self.old_spark_address.is_empty() || !self.transfer_ownership_proof.is_empty())
        {
            return Err(EncodeError::InvalidData(
                "non-Transfer Spark Name cannot carry transfer fields",
            ));
        }

        let mut n = self.version.consensus_encode(writer)?;
        n += self.inputs_hash.consensus_encode(writer)?;
        n += self.name.consensus_encode(writer)?;
        n += self.spark_address.consensus_encode(writer)?;
        n += encode_bytes(&self.address_ownership_proof, writer)?;
        n += self.validity_blocks.consensus_encode(writer)?;
        n += encode_bytes(&self.additional_info, writer)?;
        n += self.hash_failsafe.consensus_encode(writer)?;

        if self.version >= 2 {
            n += (self.operation as u8).consensus_encode(writer)?;
            if self.operation == SparkNameOperation::Transfer {
                n += self.old_spark_address.consensus_encode(writer)?;
                n += encode_bytes(&self.transfer_ownership_proof, writer)?;
            }
        }
        Ok(n)
    }
}

fn decode_string_bounded<R: Read + ?Sized>(
    reader: &mut R,
    max_len: usize,
) -> Result<String, EncodeError> {
    let bytes = decode_bytes_bounded(reader, max_len)?;
    String::from_utf8(bytes).map_err(|_| EncodeError::InvalidUtf8)
}

impl Decodable for SparkNameTxData {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let version = u16::consensus_decode(reader)?;
        if !(1..=2).contains(&version) {
            return Err(EncodeError::InvalidData("unsupported Spark Name version"));
        }
        let inputs_hash = Uint256::consensus_decode(reader)?;
        let name = decode_string_bounded(reader, MAX_SPARK_NAME_LEN)?;
        let spark_address = decode_string_bounded(reader, MAX_SPARK_NAME_ADDRESS_LEN)?;
        let address_ownership_proof = decode_bytes_bounded(reader, MAX_SPARK_NAME_PROOF_LEN)?;
        let validity_blocks = u32::consensus_decode(reader)?;
        let additional_info = decode_bytes_bounded(reader, MAX_ADDITIONAL_INFO_LEN)?;
        let hash_failsafe = u32::consensus_decode(reader)?;

        let mut operation = SparkNameOperation::Register;
        let mut old_spark_address = String::new();
        let mut transfer_ownership_proof = Vec::new();

        if version >= 2 {
            let op_byte = u8::consensus_decode(reader)?;
            operation = SparkNameOperation::from_u8(op_byte).ok_or(EncodeError::InvalidData(
                "invalid Spark Name operation type",
            ))?;
            if operation == SparkNameOperation::Transfer {
                old_spark_address = decode_string_bounded(reader, MAX_SPARK_NAME_ADDRESS_LEN)?;
                transfer_ownership_proof = decode_bytes_bounded(reader, MAX_SPARK_NAME_PROOF_LEN)?;
            }
        }

        Ok(Self {
            version,
            inputs_hash,
            name,
            spark_address,
            address_ownership_proof,
            validity_blocks,
            additional_info,
            hash_failsafe,
            operation,
            old_spark_address,
            transfer_ownership_proof,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::primitives::{deserialize, serialize};
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    #[test]
    fn spark_name_v2_transfer_roundtrip() {
        let data = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0x55; 32]),
            name: "firo-rust".to_string(),
            spark_address: "sm1example".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 105_120,
            additional_info: b"https://firo.org".to_vec(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Transfer,
            old_spark_address: "sm1old".to_string(),
            transfer_ownership_proof: vec![4, 5, 6],
        };
        data.validate_syntax().unwrap();
        let raw = serialize(&data);
        let decoded: SparkNameTxData = deserialize(&raw).unwrap();
        assert_eq!(decoded, data);

        // Dotted names match Firo Core IsSparkNameValid (0-9, A-Z, a-z, '-', '.').
        let mut dotted = data.clone();
        dotted.name = "alice.firo".to_string();
        dotted.validate_syntax().unwrap();

        // Reject invalid versions, zero/oversized validity, and v1 Transfer inconsistency.
        let mut bad_ver = data.clone();
        bad_ver.version = 3;
        assert!(bad_ver.validate_syntax().is_err());
        assert!(crate::primitives::try_serialize(&bad_ver).is_err());

        let mut v1_transfer = data.clone();
        v1_transfer.version = 1;
        assert!(v1_transfer.validate_syntax().is_err());
        assert!(crate::primitives::try_serialize(&v1_transfer).is_err());

        let mut bad_val = data;
        bad_val.validity_blocks = 0;
        assert!(bad_val.validate_syntax().is_err());
        bad_val.validity_blocks = MAX_SPARK_NAME_VALIDITY_BLOCKS + 1;
        assert!(bad_val.validate_syntax().is_err());
    }

    #[test]
    fn spark_name_full_validate_decodes_addresses_and_proofs() {
        use getrandom::SysRng;
        use rand_core::UnwrapErr;

        use crate::spark::keys::SpendKey;
        use crate::spark::params::Params;
        use crate::spark::scalar::SparkScalar;

        let params = Params::test_params();
        let mut rng = UnwrapErr(SysRng);
        let sk1 = SpendKey::random(&mut rng);
        let ivk1 = sk1.incoming_view_key(&params);
        let addr1 = ivk1.address(1, &params);
        let sk2 = SpendKey::random(&mut rng);
        let ivk2 = sk2.incoming_view_key(&params);
        let addr2 = ivk2.address(2, &params);

        let m = SparkScalar::from_u64(42);
        let proof1 = addr1
            .prove_ownership(&params, m, &sk1, &ivk1, &mut rng)
            .unwrap();
        let proof2 = addr2
            .prove_ownership(&params, m, &sk2, &ivk2, &mut rng)
            .unwrap();

        let tx_data = SparkNameTxData {
            version: 2,
            inputs_hash: Uint256::from_bytes([0x11; 32]),
            name: "user.one-2".to_string(),
            spark_address: addr2.encode(Network::Mainnet),
            address_ownership_proof: serialize(&proof2),
            validity_blocks: 105_120,
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Transfer,
            old_spark_address: addr1.encode(Network::Mainnet),
            transfer_ownership_proof: serialize(&proof1),
        };
        tx_data.validate(Some(Network::Mainnet)).unwrap();
        tx_data.validate(None).unwrap();
        assert!(tx_data.validate(Some(Network::Testnet)).is_err());

        // Non-UTF-8 additional_info round-trips cleanly (matching Firo Core std::string).
        let mut non_utf8 = tx_data.clone();
        non_utf8.additional_info = vec![0xff, 0xfe, 0x00, b'a'];
        let roundtrip: SparkNameTxData = deserialize(&serialize(&non_utf8)).unwrap();
        assert_eq!(roundtrip.additional_info, vec![0xff, 0xfe, 0x00, b'a']);
        assert!(roundtrip.additional_info_str().is_none());

        // Unregister operation is rejected by validate_syntax (matching CheckSparkNameTx DoS(100)).
        let mut unreg = tx_data.clone();
        unreg.operation = SparkNameOperation::Unregister;
        unreg.old_spark_address.clear();
        unreg.transfer_ownership_proof.clear();
        assert!(unreg.validate_syntax().is_err());

        // Pre-V2.1 height caps validity_blocks to 10 years (2_102_400), post-V2.1 allows 15 years.
        let mut long_val = tx_data.clone();
        long_val.validity_blocks = MAX_SPARK_NAME_VALIDITY_BLOCKS_PRE_V21 + 1;
        assert!(long_val.validate_syntax().is_ok());
        assert!(
            long_val
                .validate_syntax_at_height(
                    Network::Mainnet,
                    Network::Mainnet.spark_names_v21_start_block() - 1
                )
                .is_err()
        );
        assert!(
            long_val
                .validate_syntax_at_height(
                    Network::Mainnet,
                    Network::Mainnet.spark_names_v21_start_block()
                )
                .is_ok()
        );

        let mut bad_proof = tx_data;
        bad_proof.address_ownership_proof = vec![0xaa; 3];
        assert!(bad_proof.validate(Some(Network::Mainnet)).is_err());
    }

    #[test]
    fn spark_name_decode_rejects_oversized_fields() {
        let base = SparkNameTxData {
            version: SparkNameTxData::CURRENT_VERSION,
            inputs_hash: Uint256::from_bytes([0x55; 32]),
            name: "alice".to_string(),
            spark_address: "sm1example".to_string(),
            address_ownership_proof: vec![1, 2, 3],
            validity_blocks: 1000,
            additional_info: Vec::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };

        let mut bad_name = base.clone();
        bad_name.name = "a".repeat(MAX_SPARK_NAME_LEN + 1);
        assert!(matches!(
            deserialize::<SparkNameTxData>(&serialize(&bad_name)),
            Err(EncodeError::OversizedVector { len }) if len == (MAX_SPARK_NAME_LEN + 1) as u64
        ));

        let mut bad_info = base.clone();
        bad_info.additional_info = vec![b'x'; MAX_ADDITIONAL_INFO_LEN + 1];
        assert!(matches!(
            deserialize::<SparkNameTxData>(&serialize(&bad_info)),
            Err(EncodeError::OversizedVector { len }) if len == (MAX_ADDITIONAL_INFO_LEN + 1) as u64
        ));

        let mut bad_addr = base.clone();
        bad_addr.spark_address = "s".repeat(MAX_SPARK_NAME_ADDRESS_LEN + 1);
        assert!(matches!(
            deserialize::<SparkNameTxData>(&serialize(&bad_addr)),
            Err(EncodeError::OversizedVector { len }) if len == (MAX_SPARK_NAME_ADDRESS_LEN + 1) as u64
        ));

        let mut bad_proof = base;
        bad_proof.address_ownership_proof = vec![0xaa; MAX_SPARK_NAME_PROOF_LEN + 1];
        assert!(matches!(
            deserialize::<SparkNameTxData>(&serialize(&bad_proof)),
            Err(EncodeError::OversizedVector { len }) if len == (MAX_SPARK_NAME_PROOF_LEN + 1) as u64
        ));
    }
}
