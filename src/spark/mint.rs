//! Spark mint transaction (`src/libspark/mint_transaction.h` & `mint_transaction.cpp`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, serialize};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::spark::coin::{Coin, CoinType};
use crate::spark::error::SparkError;
use crate::spark::keys::SparkAddress;
use crate::spark::params::Params;
use crate::spark::scalar::SparkScalar;
use crate::spark::schnorr::{Schnorr, SchnorrProof};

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

        let mut total_value: u64 = 0;
        let mut coins = Vec::with_capacity(outputs.len());
        let mut value_statement = Vec::with_capacity(outputs.len());
        let mut value_witness = Zeroizing::new(Vec::with_capacity(outputs.len()));

        for out in outputs {
            if out.v == 0 || out.v > crate::primitives::MAX_MONEY {
                return Err(SparkError::InvalidTransaction(
                    "mint output value out of monetary range",
                ));
            }
            total_value = total_value
                .checked_add(out.v)
                .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
                .ok_or(SparkError::InvalidTransaction(
                    "total mint value exceeds MAX_MONEY",
                ))?;
            let k = SparkScalar::random(rng);
            let (coin, hv, h_hv) = Coin::new_with_value_blind(
                params,
                CoinType::Mint,
                k,
                &out.address,
                out.v,
                &out.memo,
                serial_context.to_vec(),
            )?;
            value_statement.push(h_hv);
            value_witness.push(hv);
            coins.push(coin);
        }

        let schnorr = Schnorr::new(params.h);
        let value_proof = schnorr.prove_prechecked(&value_witness, &value_statement, rng)?;
        Ok(Self { coins, value_proof })
    }

    /// Verifies the mint transaction's value commitment Schnorr proof matching Firo Core
    /// `MintTransaction::verify` + `CheckSparkMintTransaction` / `CheckSparkMintDuplicates`
    /// (`CoinType::Mint`, `v <= MAX_MONEY`, total `<= MAX_MONEY`, unique `coin.hash()`, and
    /// Schnorr proof verification; permits `v == 0` and identity `S`/`K` like Core consensus).
    pub fn verify(&self, params: &Params) -> Result<bool, SparkError> {
        if self.coins.is_empty() {
            return Ok(false);
        }
        let mut total_value: u64 = 0;
        let mut value_statement = Vec::with_capacity(self.coins.len());
        let mut seen_hashes = alloc::collections::BTreeSet::new();
        let neg_g = -params.g;
        for coin in &self.coins {
            if coin.coin_type != CoinType::Mint || coin.v > crate::primitives::MAX_MONEY {
                return Ok(false);
            }
            let Some(next_total) = total_value.checked_add(coin.v) else {
                return Ok(false);
            };
            if next_total > crate::primitives::MAX_MONEY {
                return Ok(false);
            }
            total_value = next_total;
            if self.coins.len() > 1 && !seen_hashes.insert(coin.hash()) {
                return Ok(false);
            }
            value_statement.push(coin.c + neg_g.mul_vartime(SparkScalar::from_u64(coin.v)));
        }
        let schnorr = Schnorr::new(params.h);
        schnorr.verify(&value_statement, &self.value_proof)
    }

    /// Strict wallet/policy verification: in addition to [`Self::verify`], rejects
    /// zero-value mints, identity `S`/`K` points, and duplicate `S` commitments.
    pub fn verify_strict(&self, params: &Params) -> Result<bool, SparkError> {
        if self.coins.is_empty() {
            return Ok(false);
        }
        for coin in &self.coins {
            if coin.v == 0 || coin.s.is_identity() || coin.k.is_identity() {
                return Ok(false);
            }
        }
        match self.coins.len() {
            1 => {}
            2 => {
                if self.coins[0].s == self.coins[1].s {
                    return Ok(false);
                }
            }
            _ => {
                let s_pts: Vec<_> = self.coins.iter().map(|c| c.s).collect();
                let mut seen_s = alloc::collections::BTreeSet::new();
                let mut dup = false;
                crate::spark::group::SparkPoint::for_each_bytes_batch(&s_pts, |bytes| {
                    if !seen_s.insert(*bytes) {
                        dup = true;
                    }
                });
                if dup {
                    return Ok(false);
                }
            }
        }
        self.verify(params)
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
    /// matching Firo Core `MintTransaction::setMintTransaction` (ignores trailing bytes).
    pub fn deserialize_coin_streams(
        streams: &[&[u8]],
        memo_bytes: usize,
    ) -> Result<Self, EncodeError> {
        Self::deserialize_coin_streams_inner(streams, memo_bytes, false)
    }

    /// Strict variant of [`Self::deserialize_coin_streams`] that also rejects trailing
    /// unconsumed bytes in any `OP_SPARKMINT` stream.
    pub fn deserialize_coin_streams_strict(
        streams: &[&[u8]],
        memo_bytes: usize,
    ) -> Result<Self, EncodeError> {
        Self::deserialize_coin_streams_inner(streams, memo_bytes, true)
    }

    fn deserialize_coin_streams_inner(
        streams: &[&[u8]],
        memo_bytes: usize,
        reject_trailing: bool,
    ) -> Result<Self, EncodeError> {
        if streams.is_empty() {
            return Err(EncodeError::InvalidData("empty mint coin stream list"));
        }
        let mut coins = Vec::with_capacity(streams.len());
        let mut value_proof = SchnorrProof::default();

        for (idx, &raw) in streams.iter().enumerate() {
            let mut cursor = raw;
            let coin = Coin::decode_with_memo_bytes(&mut cursor, memo_bytes)?;
            if coin.coin_type != CoinType::Mint {
                return Err(EncodeError::InvalidData("expected Spark mint coin"));
            }
            coins.push(coin);
            if idx == 0 {
                value_proof = SchnorrProof::consensus_decode(&mut cursor)?;
            }
            if reject_trailing && !cursor.is_empty() {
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
    use crate::spark::keys::SpendKey;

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

        // MintTransaction::verify_strict rejects v == 0 and identity S/K.
        let mut zero_tx = decoded.clone();
        zero_tx.coins[0].v = 0;
        assert!(!zero_tx.verify_strict(&params).unwrap());

        let mut id_s_tx = decoded;
        id_s_tx.coins[0].s = crate::spark::SparkPoint::IDENTITY;
        assert!(!id_s_tx.verify_strict(&params).unwrap());

        // MintTransaction::new rejects zero and out-of-range values before proving.
        assert!(
            MintTransaction::new(
                &params,
                &[MintedCoinData {
                    address: ivk.address(4, &params),
                    v: 0,
                    memo: String::new(),
                }],
                b"ctx",
                &mut UnwrapErr(SysRng),
            )
            .is_err()
        );
        assert!(
            MintTransaction::new(
                &params,
                &[MintedCoinData {
                    address: ivk.address(4, &params),
                    v: crate::primitives::MAX_MONEY + 1,
                    memo: String::new(),
                }],
                b"ctx",
                &mut UnwrapErr(SysRng),
            )
            .is_err()
        );

        // deserialize_coin_streams rejects CoinType::Spend streams.
        let spend_coin = Coin::new(
            &params,
            CoinType::Spend,
            SparkScalar::random(&mut UnwrapErr(SysRng)),
            &ivk.address(3, &params),
            1_000,
            "",
            b"ctx".to_vec(),
        )
        .unwrap();
        let mut spend_stream = serialize(&spend_coin);
        let _ = mint.value_proof.consensus_encode(&mut spend_stream);
        assert!(
            MintTransaction::deserialize_coin_streams(
                &[spend_stream.as_slice()],
                params.memo_bytes
            )
            .is_err()
        );
    }
}
