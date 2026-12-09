//! Spark Name alias payload (`CSparkNameTxData`, `TRANSACTION_ALIAS = 10`)
//! matching `src/sparkname.h` in `firoorg/firo`.

use alloc::string::String;
use alloc::vec::Vec;

use firo_hashes::Uint256;
use firo_primitives::encoding::{
    Decodable, Encodable, EncodeError, Read, Write, decode_bytes, encode_bytes,
};

use crate::error::SparkError;
use crate::keys::OwnershipProof;

/// Maximum Spark Name length in characters (`1..=20`, alphanumeric + hyphen).
pub const MAX_SPARK_NAME_LEN: usize = 20;

/// Maximum `additional_info` length in bytes (`1024`).
pub const MAX_ADDITIONAL_INFO_LEN: usize = 1024;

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
    /// Alias name (`1..=20` ASCII alphanumeric or `'-'`).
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

    /// Validates basic Spark Name syntax (`1..=20` ASCII alphanumeric / `'-'`, `additional_info <= 1024`).
    pub fn validate_syntax(&self) -> Result<(), SparkError> {
        if self.name.is_empty() || self.name.len() > MAX_SPARK_NAME_LEN {
            return Err(SparkError::InvalidSparkName("name length must be 1..=20"));
        }
        if !self
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(SparkError::InvalidSparkName(
                "name may only contain ASCII alphanumeric characters and hyphens",
            ));
        }
        if self.additional_info.len() > MAX_ADDITIONAL_INFO_LEN {
            return Err(SparkError::InvalidSparkName(
                "additional_info exceeds 1024 bytes",
            ));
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

impl Decodable for SparkNameTxData {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let version = u16::consensus_decode(reader)?;
        let inputs_hash = Uint256::consensus_decode(reader)?;
        let name = String::consensus_decode(reader)?;
        let spark_address = String::consensus_decode(reader)?;
        let address_ownership_proof = decode_bytes(reader)?;
        let validity_blocks = u32::consensus_decode(reader)?;
        let additional_info = String::consensus_decode(reader)?;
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
                old_spark_address = String::consensus_decode(reader)?;
                transfer_ownership_proof = decode_bytes(reader)?;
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
    }
}
