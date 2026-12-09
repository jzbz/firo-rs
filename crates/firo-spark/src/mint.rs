//! Spark mint transaction (`src/libspark/mint_transaction.h` & `mint_transaction.cpp`).

use alloc::string::String;
use alloc::vec::Vec;

use firo_primitives::encoding::{Decodable, Encodable, EncodeError, serialize};
use rand_core::CryptoRng;

use crate::coin::{Coin, CoinType};
use crate::error::SparkError;
use crate::hash::hash_val;
use crate::keys::SparkAddress;
use crate::params::Params;
use crate::scalar::SparkScalar;
use crate::schnorr::{Schnorr, SchnorrProof};

/// Recipient output specification for a Spark mint transaction (`MintedCoinData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedCoinData {
    /// Destination Spark address.
    pub address: SparkAddress,
    /// Public mint value in satoshis.
    pub v: u64,
    /// Optional memo (up to `params.memo_bytes` bytes).
    pub memo: String,
}

/// Spark transparent-to-private mint bundle (`spark::MintTransaction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintTransaction {
    /// Minted Spark coins (all [`CoinType::Mint`]).
    pub coins: Vec<Coin>,
    /// Aggregated Schnorr proof proving knowledge of each coin's value commitment blinding factor.
    pub value_proof: SchnorrProof,
}

impl MintTransaction {
    /// Creates a new [`MintTransaction`] for `outputs` bound to `serial_context`.
    pub fn new(
        params: &Params,
        outputs: &[MintedCoinData],
        serial_context: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Self, SparkError> {
        if outputs.is_empty() {
            return Err(SparkError::InvalidTransaction(
                "mint transaction must contain at least one output",
            ));
        }

        let mut coins = Vec::with_capacity(outputs.len());
        let mut value_statement = Vec::with_capacity(outputs.len());
        let mut value_witness = Vec::with_capacity(outputs.len());

        for out in outputs {
            let k = SparkScalar::random(rng);
            let coin = Coin::new(
                params,
                CoinType::Mint,
                k,
                &out.address,
                out.v,
                &out.memo,
                serial_context.to_vec(),
            )?;
            value_statement.push(coin.c + (-params.g) * SparkScalar::from_u64(coin.v));
            value_witness.push(hash_val(k));
            coins.push(coin);
        }

        let schnorr = Schnorr::new(params.h);
        let value_proof = schnorr.prove(&value_witness, &value_statement, rng)?;
        Ok(Self { coins, value_proof })
    }

    /// Verifies the mint transaction's value commitment Schnorr proof.
    pub fn verify(&self, params: &Params) -> Result<bool, SparkError> {
        if self.coins.is_empty() {
            return Ok(false);
        }
        let mut value_statement = Vec::with_capacity(self.coins.len());
        for coin in &self.coins {
            if coin.coin_type != CoinType::Mint {
                return Ok(false);
            }
            value_statement.push(coin.c + (-params.g) * SparkScalar::from_u64(coin.v));
        }
        let schnorr = Schnorr::new(params.h);
        schnorr.verify(&value_statement, &self.value_proof)
    }

    /// Verifies a batch of [`MintTransaction`] proofs, using `rayon` parallelism when the
    /// `parallel` feature is enabled.
    pub fn verify_batch(txs: &[Self], params: &Params) -> Result<bool, SparkError> {
        #[cfg(feature = "parallel")]
        {
            use rayon::prelude::*;
            txs.par_iter()
                .try_fold(|| true, |acc, tx| Ok(acc && tx.verify(params)?))
                .try_reduce(|| true, |a, b| Ok(a && b))
        }
        #[cfg(not(feature = "parallel"))]
        {
            for tx in txs {
                if !tx.verify(params)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }

    /// Serializes each coin payload for `OP_SPARKMINT` outputs, appending `value_proof`
    /// to the first coin stream (matching `MintTransaction::getMintedCoinsSerialized`).
    pub fn serialize_coin_streams(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.coins.len());
        for (idx, coin) in self.coins.iter().enumerate() {
            let mut buf = serialize(coin);
            if idx == 0 {
                let _ = self.value_proof.consensus_encode(&mut buf);
            }
            out.push(buf);
        }
        out
    }

    /// Deserializes a [`MintTransaction`] from its per-output `OP_SPARKMINT` payloads
    /// (matching `MintTransaction::setMintTransaction`).
    pub fn deserialize_coin_streams(
        streams: &[&[u8]],
        memo_bytes: usize,
    ) -> Result<Self, EncodeError> {
        if streams.is_empty() {
            return Err(EncodeError::InvalidData("empty mint coin stream list"));
        }
        let mut coins = Vec::with_capacity(streams.len());
        let mut value_proof = SchnorrProof::default();

        for (idx, &raw) in streams.iter().enumerate() {
            let mut cursor = raw;
            let coin = Coin::decode_with_memo_bytes(&mut cursor, memo_bytes)?;
            coins.push(coin);
            if idx == 0 {
                value_proof = SchnorrProof::consensus_decode(&mut cursor)?;
            }
            if !cursor.is_empty() {
                return Err(EncodeError::TrailingBytes(cursor.len()));
            }
        }
        Ok(Self { coins, value_proof })
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;
    use crate::keys::SpendKey;

    #[test]
    fn mint_transaction_prove_serialize_verify() {
        let params = Params::test_params();
        let sk = SpendKey::random(&mut UnwrapErr(SysRng));
        let ivk = sk.incoming_view_key(&params);
        let outputs = [
            MintedCoinData {
                address: ivk.address(1, &params),
                v: 100_000_000,
                memo: "mint one".to_string(),
            },
            MintedCoinData {
                address: ivk.address(2, &params),
                v: 250_000_000,
                memo: "mint two".to_string(),
            },
        ];

        let mint = MintTransaction::new(&params, &outputs, b"ctx", &mut UnwrapErr(SysRng)).unwrap();
        assert!(mint.verify(&params).unwrap());

        let streams = mint.serialize_coin_streams();
        let refs: Vec<&[u8]> = streams.iter().map(Vec::as_slice).collect();
        let decoded = MintTransaction::deserialize_coin_streams(&refs, params.memo_bytes).unwrap();
        assert_eq!(decoded, mint);
        assert!(decoded.verify(&params).unwrap());
    }
}
