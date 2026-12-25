//! Spark Name alias payload (`CSparkNameTxData`, `TRANSACTION_ALIAS = 10`)
//! matching `src/sparkname.h` in `firoorg/firo`.

use alloc::string::String;
use alloc::vec::Vec;

use firo_hashes::Uint256;
use firo_primitives::Network;
use firo_primitives::encoding::{
    Decodable, Encodable, EncodeError, Read, Write, decode_bytes_bounded, encode_bytes,
};

use crate::error::SparkError;
use crate::keys::{OwnershipProof, SparkAddress};

/// Maximum Spark Name length in characters (`1..=20`, ASCII alphanumeric, `'-'`, or `'.'`).
pub const MAX_SPARK_NAME_LEN: usize = 20;

/// Maximum `additional_info` length in bytes (`1024`).
pub const MAX_ADDITIONAL_INFO_LEN: usize = 1024;

/// Maximum Spark Name validity duration in blocks (`3_153_600`).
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

/// Spark Name special transaction payload (`CSparkNameTxData` in `src/sparkname.h`).
///
/// Stored inside `Transaction::extra_payload` (after Spark spend data when present)
/// for `TxType::Alias` (`TRANSACTION_ALIAS = 10`) transactions.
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
    /// Optional metadata string (up to 1024 bytes).
    pub additional_info: String,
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

    /// Validates Spark Name syntax and structural invariants without decoding
    /// Bech32m addresses or ownership proofs:
    /// - `version` is `1` or `2`
    /// - `name` is `1..=20` ASCII alphanumeric, `'-'`, or `'.'` characters
    ///   (matching `IsSparkNameValid` in Firo Core `src/sparkname.cpp`)
    /// - `spark_address` is non-empty
    /// - `validity_blocks` is in `1..=MAX_SPARK_NAME_VALIDITY_BLOCKS`
    /// - `additional_info` is at most `1024` bytes
    /// - v1 payloads use `Register` with empty transfer fields
    /// - `Transfer` carries non-empty `old_spark_address` and `transfer_ownership_proof`
    /// - non-`Transfer` payloads have empty transfer fields
    pub fn validate_syntax(&self) -> Result<(), SparkError> {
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
        if self.validity_blocks == 0 || self.validity_blocks > MAX_SPARK_NAME_VALIDITY_BLOCKS {
            return Err(SparkError::InvalidSparkName(
                "validity_blocks out of range (1..=3153600)",
            ));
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
            }
            SparkNameOperation::Register | SparkNameOperation::Unregister => {
                if !self.old_spark_address.is_empty() || !self.transfer_ownership_proof.is_empty() {
                    return Err(SparkError::InvalidSparkName(
                        "non-Transfer Spark Name must not carry transfer fields",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates Spark Name syntax, Bech32m Spark address encoding (optionally
    /// against `expected_network`), and embedded [`OwnershipProof`] wire encodings.
    pub fn validate(&self, expected_network: Option<Network>) -> Result<(), SparkError> {
        self.validate_syntax()?;
        let new_net = match expected_network {
            Some(net) => {
                let _ = SparkAddress::decode_for_network(&self.spark_address, net)?;
                net
            }
            None => SparkAddress::decode(&self.spark_address)?.1,
        };
        let _ = self.decode_address_ownership_proof()?;
        if self.operation == SparkNameOperation::Transfer {
            let old_net = match expected_network {
                Some(net) => {
                    let _ = SparkAddress::decode_for_network(&self.old_spark_address, net)?;
                    net
                }
                None => SparkAddress::decode(&self.old_spark_address)?.1,
            };
            if old_net != new_net {
                return Err(SparkError::InvalidSparkName(
                    "Transfer old and new Spark addresses belong to different networks",
                ));
            }
            let _ = self.decode_transfer_ownership_proof()?;
        }
        Ok(())
    }

    /// Decodes `address_ownership_proof` into an [`OwnershipProof`].
    pub fn decode_address_ownership_proof(&self) -> Result<OwnershipProof, SparkError> {
        Ok(firo_primitives::deserialize(&self.address_ownership_proof)?)
    }

    /// Decodes `transfer_ownership_proof` into an [`OwnershipProof`].
    pub fn decode_transfer_ownership_proof(&self) -> Result<OwnershipProof, SparkError> {
        Ok(firo_primitives::deserialize(
            &self.transfer_ownership_proof,
        )?)
    }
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
        n += self.additional_info.consensus_encode(writer)?;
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
        let additional_info = decode_string_bounded(reader, MAX_ADDITIONAL_INFO_LEN)?;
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
    use alloc::string::ToString;
    use alloc::vec;
    use firo_primitives::{deserialize, serialize};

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
            additional_info: "https://firo.org".to_string(),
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
        assert!(firo_primitives::try_serialize(&bad_ver).is_err());

        let mut v1_transfer = data.clone();
        v1_transfer.version = 1;
        assert!(v1_transfer.validate_syntax().is_err());
        assert!(firo_primitives::try_serialize(&v1_transfer).is_err());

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

        use crate::keys::SpendKey;
        use crate::params::Params;
        use crate::scalar::SparkScalar;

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
            additional_info: String::new(),
            hash_failsafe: 0,
            operation: SparkNameOperation::Transfer,
            old_spark_address: addr1.encode(Network::Mainnet),
            transfer_ownership_proof: serialize(&proof1),
        };
        tx_data.validate(Some(Network::Mainnet)).unwrap();
        tx_data.validate(None).unwrap();
        assert!(tx_data.validate(Some(Network::Testnet)).is_err());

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
            additional_info: String::new(),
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
        bad_info.additional_info = "x".repeat(MAX_ADDITIONAL_INFO_LEN + 1);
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
