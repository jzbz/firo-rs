//! Spark spend transactions (`TRANSACTION_SPARK` v1 & `TRANSACTION_SPARK_V2` v2)
//! matching `src/libspark/spend_transaction.h` and `spend_transaction.cpp`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::hashes::Uint256;
use crate::primitives::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, Read, Write, encode_bytes, encode_vec,
    serialize,
};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::spark::bpplus::{BpPlusProof, BpPlusRef};
use crate::spark::chaum::{Chaum, ChaumProofV1, ChaumProofV2, ChaumV2Context, MAX_CHAUM_V2_INPUTS};
use crate::spark::coin::{Coin, CoinType};
use crate::spark::decode_bounded_vec;
use crate::spark::error::SparkError;
use crate::spark::grootle::{GrootleProof, GrootleRef};
use crate::spark::group::{MsmScratch, SparkPoint, UnifiedMsmAccum};
use crate::spark::hash::{SparkHash, hash_ser1, hash_val, hash_val1};
use crate::spark::keys::{FullViewKey, SparkAddress, SpendKey};
use crate::spark::params::{Params, PreparedParams};
use crate::spark::scalar::SparkScalar;
use crate::spark::schnorr::{Schnorr, SchnorrProof};

/// Maximum number of Spark output coins permitted in a V2 spend transaction (`MAX_SPARK_V2_OUTPUTS = 16`).
pub const MAX_SPARK_V2_OUTPUTS: usize = 16;

/// Maximum number of inputs permitted when decoding a historical Spark V1 spend payload.
pub const MAX_V1_SPEND_INPUTS: usize = 512;

/// Wire version of a Spark spend transaction (`SpendTransactionVersion`).
///
/// Note on [`SpendTransactionVersion::V1`]: matching historical Firo Core
/// (`TRANSACTION_SPARK = 9`), V1 `ChaumProofV1` binds `fee + vout` as a single
/// sum and does not authenticate `set_id_block_hash` or the `fee` vs. `vout`
/// split inside the proof transcript. Prefer [`SpendTransactionVersion::V2`]
/// (`TRANSACTION_SPARK_V2 = 11`) for all newly constructed spend transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u8)]
pub enum SpendTransactionVersion {
    /// Historical deployed Spark spend (`TRANSACTION_SPARK = 9`).
    #[default]
    V1 = 1,
    /// Hard-fork Spark spend with componentwise ChaumProofV2 (`TRANSACTION_SPARK_V2 = 11`).
    V2 = 2,
}

/// Private witness data for one consumed Spark coin (`InputCoinData`).
///
/// Zeroizes secret scalars `s` and `k` on drop and redacts them in [`fmt::Debug`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct InputCoinData {
    /// Cover-set group identifier.
    pub cover_set_id: u64,
    /// Zero-based index of the consumed coin inside its cover set.
    pub index: usize,
    /// Recovered serial scalar `s`.
    pub s: SparkScalar,
    /// Recovered linking tag `T`.
    #[zeroize(skip)]
    pub tag: SparkPoint,
    /// Coin value in satoshis.
    pub v: u64,
    /// Coin blinding nonce `k`.
    pub k: SparkScalar,
}

impl fmt::Debug for InputCoinData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputCoinData")
            .field("cover_set_id", &self.cover_set_id)
            .field("index", &self.index)
            .field("s", &"[REDACTED]")
            .field("tag", &self.tag)
            .field("v", &self.v)
            .field("k", &"[REDACTED]")
            .finish()
    }
}

/// Cover-set metadata required when creating or verifying a spend (`CoverSetData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverSetData {
    /// Effective size of the cover set committed by the spend.
    pub cover_set_size: usize,
    /// Unique representation (hash/commitment) of the ordered cover set + transparent tx components.
    pub cover_set_representation: Vec<u8>,
}

/// Output coin specification for a Spark spend (`OutputCoinData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCoinData {
    /// Recipient Spark address.
    pub address: SparkAddress,
    /// Output value in satoshis.
    pub v: u64,
    /// UTF-8 memo (up to `params.memo_bytes` bytes).
    pub memo: String,
}

/// Spark spend transaction payload (`spark::SpendTransaction`), supporting both
/// V1 (`ChaumProofV1`) and V2 (`ChaumProofV2`) formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendTransaction {
    /// Spend wire version (`V1` or `V2`).
    pub version: SpendTransactionVersion,
    /// Expected Spark output count (required for V2 wire decoding/validation).
    pub expected_output_count: usize,
    /// Map of `cover_set_id -> cover_set_size` (populated before verification).
    pub cover_set_sizes: BTreeMap<u64, usize>,
    /// Map of `cover_set_id -> cover_set_representation` (populated before verification).
    pub cover_set_representations: BTreeMap<u64, Vec<u8>>,
    /// Output Spark coins (`OP_SPARKSMINT` outputs, populated before verification).
    pub out_coins: Vec<Coin>,

    // Serialized consensus fields:
    /// Map of `cover_set_id -> block_hash` anchoring each referenced cover set.
    pub set_id_block_hash: BTreeMap<u64, Uint256>,
    /// Cover-set ID referenced by each consumed input coin.
    pub cover_set_ids: Vec<u64>,
    /// Transaction fee in satoshis (`f`).
    pub fee: u64,
    /// Total transparent output value in satoshis (`vout`, not serialized in spend payload).
    pub vout: u64,
    /// 32-byte extension commitment (serialized in V2).
    pub extension_commitment: Uint256,
    /// Re-randomized serial commitments (`S1`).
    pub s1: Vec<SparkPoint>,
    /// Re-randomized value commitments (`C1`).
    pub c1: Vec<SparkPoint>,
    /// Linking tags (`T`) preventing double-spends.
    pub tags: Vec<SparkPoint>,
    /// Grootle membership proofs (one per input).
    pub grootle_proofs: Vec<GrootleProof>,
    /// Historical Chaum v1 proof (used when `version == V1`).
    pub chaum_proof_v1: ChaumProofV1,
    /// Componentwise Chaum v2 proof (used when `version == V2`).
    pub chaum_proof_v2: ChaumProofV2,
    /// Schnorr value-balance proof.
    pub balance_proof: SchnorrProof,
    /// Bulletproofs+ aggregated 64-bit range proof over `out_coins`.
    pub range_proof: BpPlusProof,
}

impl SpendTransaction {
    /// Builds and proves a new Spark [`SpendTransaction`] (`V1` or `V2`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        params: &Params,
        fvk: &FullViewKey,
        spend_key: &SpendKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        version: SpendTransactionVersion,
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, SparkError> {
        #[cfg(feature = "std")]
        if let Some(prepared) = PreparedParams::match_default_cached(params) {
            return Self::prove_prepared(
                prepared,
                fvk,
                spend_key,
                inputs,
                cover_set_data,
                cover_sets,
                fee,
                vout,
                outputs,
                version,
                extension_commitment,
                block_hashes,
                rng,
            );
        }
        Self::prove_inner(
            params,
            None,
            fvk,
            spend_key,
            inputs,
            cover_set_data,
            cover_sets,
            fee,
            vout,
            outputs,
            version,
            extension_commitment,
            block_hashes,
            rng,
        )
    }

    /// Builds and proves a new Spark [`SpendTransaction`] (`V1` or `V2`), reusing the
    /// pre-hashed Bulletproofs+ and Grootle generator transcripts cached in `prepared`.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_prepared(
        prepared: &PreparedParams,
        fvk: &FullViewKey,
        spend_key: &SpendKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        version: SpendTransactionVersion,
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, SparkError> {
        Self::prove_inner(
            prepared.params(),
            Some(prepared),
            fvk,
            spend_key,
            inputs,
            cover_set_data,
            cover_sets,
            fee,
            vout,
            outputs,
            version,
            extension_commitment,
            block_hashes,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prove_inner(
        params: &Params,
        prepared: Option<&PreparedParams>,
        fvk: &FullViewKey,
        spend_key: &SpendKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        version: SpendTransactionVersion,
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, SparkError> {
        let parts = Self::prepare_spend_parts(
            params,
            prepared,
            fvk,
            inputs,
            cover_set_data,
            cover_sets,
            fee,
            vout,
            outputs,
            version,
            extension_commitment,
            block_hashes,
            rng,
        )?;

        let w = parts.s1.len();
        let chaum_y = Zeroizing::new(alloc::vec![spend_key.r(); w]);
        let inner = Self::hash_bind_inner(
            &parts.unsigned.cover_set_representations,
            &parts.s1,
            &parts.unsigned.c1,
            &parts.unsigned.tags,
            &parts.unsigned.grootle_proofs,
            &parts.unsigned.balance_proof,
            &parts.unsigned.range_proof,
        );
        let serialized_out_coins = serialize_coins_batch(&parts.unsigned.out_coins);
        let mu = Self::hash_bind_serialized(&inner, &serialized_out_coins, parts.fee_plus_vout);

        let chaum = Chaum::new(params.f, params.g, params.h, params.u);
        let (chaum_proof_v1, chaum_proof_v2) = match version {
            SpendTransactionVersion::V1 => (
                chaum.prove_v1(
                    mu,
                    &parts.chaum_x,
                    &chaum_y,
                    &parts.chaum_z,
                    &parts.s1,
                    &parts.unsigned.tags,
                    rng,
                )?,
                ChaumProofV2::default(),
            ),
            SpendTransactionVersion::V2 => {
                let ctx = Self::build_chaum_v2_context_from_serialized(
                    serialized_out_coins,
                    fee,
                    vout,
                    extension_commitment,
                    &parts.unsigned.cover_set_ids,
                    &parts.unsigned.set_id_block_hash,
                );
                (
                    ChaumProofV1::default(),
                    chaum.prove_v2(
                        mu,
                        &ctx,
                        &parts.chaum_x,
                        &chaum_y,
                        &parts.chaum_z,
                        &parts.s1,
                        &parts.unsigned.tags,
                        rng,
                    )?,
                )
            }
        };

        drop(chaum_y);
        let UnsignedSpendV2 {
            expected_output_count,
            cover_set_sizes,
            cover_set_representations,
            out_coins,
            output_nonces: _,
            set_id_block_hash,
            cover_set_ids,
            fee,
            vout,
            extension_commitment,
            s1,
            c1,
            tags,
            grootle_proofs,
            balance_proof,
            range_proof,
        } = parts.unsigned;

        Ok(Self {
            version,
            expected_output_count,
            cover_set_sizes,
            cover_set_representations,
            out_coins,
            set_id_block_hash,
            cover_set_ids,
            fee,
            vout,
            extension_commitment,
            s1,
            c1,
            tags,
            grootle_proofs,
            chaum_proof_v1,
            chaum_proof_v2,
            balance_proof,
            range_proof,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_spend_parts(
        params: &Params,
        prepared: Option<&PreparedParams>,
        fvk: &FullViewKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        version: SpendTransactionVersion,
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<PreparedSpendParts, SparkError> {
        let w = inputs.len();
        let t = outputs.len();
        let max_set = params.max_cover_set_size();

        if w == 0 {
            return Err(SparkError::InvalidTransaction(
                "spend transaction must have at least one input",
            ));
        }
        if t == 0 || t > params.max_m_range {
            return Err(SparkError::InvalidTransaction(
                "spend output count out of parameter range",
            ));
        }
        if version == SpendTransactionVersion::V1 && w > MAX_V1_SPEND_INPUTS {
            return Err(SparkError::InvalidTransaction(
                "too many Spark V1 spend inputs",
            ));
        }
        if version == SpendTransactionVersion::V2
            && (w > MAX_CHAUM_V2_INPUTS || t > MAX_SPARK_V2_OUTPUTS)
        {
            return Err(SparkError::InvalidTransaction("bad Spark V2 dimensions"));
        }
        if fee > crate::primitives::MAX_MONEY || vout > crate::primitives::MAX_MONEY {
            return Err(SparkError::InvalidTransaction(
                "fee or vout exceeds MAX_MONEY",
            ));
        }
        let fee_plus_vout = fee
            .checked_add(vout)
            .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
            .ok_or(SparkError::InvalidTransaction(
                "fee + vout exceeds MAX_MONEY",
            ))?;

        // Fail fast on out-of-range or unbalanced inputs/outputs before running Grootle and BP+.
        let mut input_sum: u64 = 0;
        for inp in inputs {
            if inp.v > crate::primitives::MAX_MONEY {
                return Err(SparkError::InvalidTransaction(
                    "input value exceeds MAX_MONEY",
                ));
            }
            input_sum = input_sum
                .checked_add(inp.v)
                .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
                .ok_or(SparkError::InvalidTransaction("input value overflow"))?;
        }
        let mut output_sum: u64 = fee_plus_vout;
        for out in outputs {
            if out.v > crate::primitives::MAX_MONEY {
                return Err(SparkError::InvalidTransaction(
                    "output value exceeds MAX_MONEY",
                ));
            }
            output_sum = output_sum
                .checked_add(out.v)
                .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
                .ok_or(SparkError::InvalidTransaction("output value overflow"))?;
        }
        if input_sum != output_sum {
            return Err(SparkError::InvalidTransaction(
                "spend value balance mismatch",
            ));
        }

        let mut ref_ids = alloc::collections::BTreeSet::new();
        for inp in inputs {
            ref_ids.insert(inp.cover_set_id);
        }
        if version == SpendTransactionVersion::V2
            && (block_hashes.len() != ref_ids.len()
                || !ref_ids.iter().all(|id| block_hashes.contains_key(id)))
        {
            return Err(SparkError::InvalidTransaction(
                "missing Spark V2 cover-set block hash reference",
            ));
        }

        let mut cover_set_sizes = BTreeMap::new();
        let mut cover_set_representations = BTreeMap::new();
        for &id in &ref_ids {
            let data = cover_set_data
                .get(&id)
                .ok_or(SparkError::InvalidTransaction(
                    "missing cover set representation",
                ))?;
            if data.cover_set_size == 0 || data.cover_set_size > max_set {
                return Err(SparkError::InvalidTransaction(
                    "cover_set_size out of parameter range",
                ));
            }
            cover_set_sizes.insert(id, data.cover_set_size);
            cover_set_representations.insert(id, data.cover_set_representation.clone());
        }

        let grootle = GrootleRef::new(
            params.h,
            &params.g_grootle,
            &params.h_grootle,
            params.n_grootle,
            params.m_grootle,
        )?;
        let owned_grootle_tr;
        let grootle_base_tr = if let Some(p) = prepared {
            p.grootle_base_transcript()
        } else {
            owned_grootle_tr = grootle.base_transcript();
            &owned_grootle_tr
        };

        let mut cover_set_ids = Vec::with_capacity(w);
        let mut s1 = Vec::with_capacity(w);
        let mut c1 = Vec::with_capacity(w);
        let mut tags = Vec::with_capacity(w);
        let mut chaum_x = Zeroizing::new(Vec::with_capacity(w));
        let mut chaum_z = Zeroizing::new(Vec::with_capacity(w));
        let mut input_ser1 = Zeroizing::new(Vec::with_capacity(w));
        let mut input_val1 = Zeroizing::new(Vec::with_capacity(w));
        let mut inputs_by_set: BTreeMap<u64, Vec<usize>> = BTreeMap::new();

        let mut seen_input_tags = alloc::collections::BTreeSet::new();
        for (u, inp) in inputs.iter().enumerate() {
            if inp.tag.is_identity() || !seen_input_tags.insert(inp.tag.to_bytes()) {
                return Err(SparkError::InvalidTransaction(
                    "duplicate or identity linking tag in spend inputs",
                ));
            }
            let set_id = inp.cover_set_id;
            cover_set_ids.push(set_id);

            let ser1 = hash_ser1(inp.s, fvk.d_point());
            let val1 = hash_val1(inp.s, fvk.d_point());

            let s1_pt = SparkPoint::lincomb2_ct(params.f, inp.s, -params.h, ser1) + fvk.d_point();
            let c1_pt =
                SparkPoint::lincomb2_ct(params.g, SparkScalar::from_u64(inp.v), params.h, val1);

            s1.push(s1_pt);
            c1.push(c1_pt);
            tags.push(inp.tag);
            chaum_x.push(inp.s);
            chaum_z.push(-ser1);
            input_ser1.push(ser1);
            input_val1.push(val1);
            inputs_by_set.entry(set_id).or_default().push(u);
        }

        // Group Grootle proving by cover_set_id so each cover set's (S, C) point vectors
        // are extracted once and dropped before moving to the next cover set.
        let mut grootle_slots: Vec<Option<GrootleProof>> = (0..w).map(|_| None).collect();
        for (set_id, indices) in inputs_by_set {
            let set = cover_sets
                .get(&set_id)
                .ok_or(SparkError::InvalidTransaction("missing cover set"))?;
            let committed_size = *cover_set_sizes
                .get(&set_id)
                .ok_or(SparkError::InvalidTransaction("missing cover set size"))?;
            let rep =
                cover_set_representations
                    .get(&set_id)
                    .ok_or(SparkError::InvalidTransaction(
                        "missing cover set representation",
                    ))?;
            if set.len() > max_set || committed_size == 0 || committed_size > set.len() {
                return Err(SparkError::InvalidTransaction(
                    "cover set size inconsistent with cover set",
                ));
            }
            let active_set = &set[set.len() - committed_size..];

            let s_vec: Vec<SparkPoint> = active_set.iter().map(|c| c.s).collect();
            let c_vec: Vec<SparkPoint> = active_set.iter().map(|c| c.c).collect();

            for u in indices {
                let inp = &inputs[u];
                if inp.index >= committed_size {
                    return Err(SparkError::InvalidTransaction(
                        "input index exceeds committed cover_set_size",
                    ));
                }
                let grootle_aff =
                    prepared.map(|p| (p.h_aff(), p.g_grootle_aff(), p.h_grootle_aff()));
                let gp = grootle.prove_with_prepared(
                    grootle_base_tr,
                    grootle_aff,
                    inp.index,
                    input_ser1[u],
                    &s_vec,
                    s1[u],
                    hash_val(inp.k) - input_val1[u],
                    &c_vec,
                    c1[u],
                    rep,
                    rng,
                )?;
                grootle_slots[u] = Some(gp);
            }
        }
        drop(input_ser1);
        let grootle_proofs: Vec<GrootleProof> = grootle_slots
            .into_iter()
            .map(|slot| slot.expect("every input has a Grootle proof"))
            .collect();

        // Serial context for output coins is the consensus-encoded vector of linking tags `T`.
        let mut serial_context = Vec::new();
        let _ = encode_vec(&tags, &mut serial_context);

        let mut out_coins = Vec::with_capacity(t);
        let mut nonces = Zeroizing::new(Vec::with_capacity(t));
        let mut range_v = Zeroizing::new(Vec::with_capacity(t));
        let mut range_r = Zeroizing::new(Vec::with_capacity(t));
        let mut range_c = Vec::with_capacity(t);

        for out in outputs {
            let k = SparkScalar::random(rng);
            let (coin, hv, _) = Coin::new_with_value_blind(
                params,
                CoinType::Spend,
                k,
                &out.address,
                out.v,
                &out.memo,
                serial_context.clone(),
            )?;
            range_v.push(SparkScalar::from_u64(out.v));
            range_r.push(hv);
            range_c.push(coin.c);
            nonces.push(k);
            out_coins.push(coin);
        }

        let bp = BpPlusRef::new(params.g, params.h, &params.g_range, &params.h_range, 64)?;
        let bp_aff = prepared.map(|p| (p.g_aff(), p.h_aff(), p.g_range_aff(), p.h_range_aff()));
        let owned_bp_tr;
        let bp_tr = if let Some(p) = prepared {
            p.bpplus_base_transcript()
        } else {
            owned_bp_tr = bp.base_transcript();
            &owned_bp_tr
        };
        let range_proof =
            bp.prove_with_prepared(bp_tr, bp_aff, &range_v, &range_r, &range_c, rng)?;

        // Balance proof: sum(C1) - sum(out_coins.C) - (fee + vout)*G == witness * H
        let mut balance_stmt = SparkPoint::IDENTITY;
        let mut balance_witness = Zeroizing::new(SparkScalar::ZERO);
        for u in 0..w {
            balance_stmt += c1[u];
            *balance_witness += input_val1[u];
        }
        drop(input_val1);
        for j in 0..t {
            balance_stmt += -out_coins[j].c;
            *balance_witness -= range_r[j];
        }
        balance_stmt += -(params.g * SparkScalar::from_u64(fee_plus_vout));

        let schnorr = Schnorr::new(params.h);
        let balance_proof = schnorr.prove_single(*balance_witness, balance_stmt, rng)?;
        drop(balance_witness);

        let s1_copy = s1.clone();
        Ok(PreparedSpendParts {
            unsigned: UnsignedSpendV2 {
                expected_output_count: t,
                cover_set_sizes,
                cover_set_representations,
                out_coins,
                output_nonces: nonces,
                set_id_block_hash: block_hashes,
                cover_set_ids,
                fee,
                vout,
                extension_commitment,
                s1,
                c1,
                tags,
                grootle_proofs,
                balance_proof,
                range_proof,
            },
            s1: s1_copy,
            chaum_x,
            chaum_z,
            fee_plus_vout,
        })
    }

    /// Computes `SpendTransaction::hash_bind_inner`.
    pub fn hash_bind_inner(
        cover_set_representations: &BTreeMap<u64, Vec<u8>>,
        s1: &[SparkPoint],
        c1: &[SparkPoint],
        tags: &[SparkPoint],
        grootle_proofs: &[GrootleProof],
        balance_proof: &SchnorrProof,
        range_proof: &BpPlusProof,
    ) -> [u8; 64] {
        let mut h = SparkHash::new("BIND_INNER");
        h.include_stream(|w| {
            let _ = CompactSize(cover_set_representations.len() as u64).consensus_encode(w)?;
            for (&id, rep) in cover_set_representations {
                let _ = id.consensus_encode(w)?;
                let _ = encode_bytes(rep, w)?;
            }
            let _ = encode_vec(s1, w)?;
            let _ = encode_vec(c1, w)?;
            let _ = encode_vec(tags, w)?;
            let _ = encode_vec(grootle_proofs, w)?;
            let _ = balance_proof.consensus_encode(w)?;
            let _ = range_proof.consensus_encode(w)?;
            Ok(())
        });
        h.finalize()
    }

    /// Computes `SpendTransaction::hash_bind`.
    pub fn hash_bind(bind_inner: &[u8], out_coins: &[Coin], fee_plus_vout: u64) -> SparkScalar {
        let serialized_outputs = serialize_coins_batch(out_coins);
        Self::hash_bind_serialized(bind_inner, &serialized_outputs, fee_plus_vout)
    }

    fn hash_bind_serialized(
        bind_inner: &[u8],
        serialized_outputs: &[Vec<u8>],
        fee_plus_vout: u64,
    ) -> SparkScalar {
        let mut h = SparkHash::new("BIND");
        h.include_stream(|w| {
            let _ = encode_bytes(bind_inner, w)?;
            let _ = CompactSize(serialized_outputs.len() as u64).consensus_encode(w)?;
            for raw in serialized_outputs {
                w.write_all(raw)?;
            }
            let _ = fee_plus_vout.consensus_encode(w)?;
            Ok(())
        });
        h.finalize_scalar()
    }

    /// Constructs the [`ChaumV2Context`] committed by V2 spend proofs.
    pub fn build_chaum_v2_context(
        out_coins: &[Coin],
        fee: u64,
        transparent_value: u64,
        extension_commitment: Uint256,
        cover_set_ids: &[u64],
        block_hashes: &BTreeMap<u64, Uint256>,
    ) -> ChaumV2Context {
        let serialized_outputs = serialize_coins_batch(out_coins);
        Self::build_chaum_v2_context_from_serialized(
            serialized_outputs,
            fee,
            transparent_value,
            extension_commitment,
            cover_set_ids,
            block_hashes,
        )
    }

    fn build_chaum_v2_context_from_serialized(
        serialized_outputs: Vec<Vec<u8>>,
        fee: u64,
        transparent_value: u64,
        extension_commitment: Uint256,
        cover_set_ids: &[u64],
        block_hashes: &BTreeMap<u64, Uint256>,
    ) -> ChaumV2Context {
        let mut references =
            Vec::with_capacity(9 + cover_set_ids.len() * 8 + 9 + block_hashes.len() * 40);
        let _ = encode_vec(cover_set_ids, &mut references);
        let _ = CompactSize(block_hashes.len() as u64).consensus_encode(&mut references);
        for (&id, hash) in block_hashes {
            let _ = id.consensus_encode(&mut references);
            let _ = hash.consensus_encode(&mut references);
        }

        ChaumV2Context {
            serialized_cover_set_references: references,
            serialized_outputs,
            fee,
            transparent_value,
            extension_commitment: extension_commitment.to_bytes(),
        }
    }

    /// Verifies a single spend transaction against `cover_sets`.
    ///
    /// Set `require_single_input = true` for modern post-activation validation
    /// (enforces `inputs == 1` for V1; allows multi-input for V2), or `false`
    /// for historical pre-activation V1 blocks.
    pub fn verify(
        &self,
        params: &Params,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<bool, SparkError> {
        Self::verify_batch(
            params,
            core::slice::from_ref(self),
            cover_sets,
            require_single_input,
            rng,
        )
    }

    /// Verifies a single spend transaction against `cover_sets` using precomputed
    /// generator transcripts from `prepared`.
    pub fn verify_prepared(
        &self,
        prepared: &PreparedParams,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<bool, SparkError> {
        Self::verify_batch_prepared(
            prepared,
            core::slice::from_ref(self),
            cover_sets,
            require_single_input,
            rng,
        )
    }

    /// Batch-verifies a slice of spend transactions in a single unified GLV-Pippenger
    /// multi-scalar multiplication (folding Chaum V1/V2, balance Schnorr, Bulletproofs+,
    /// and Grootle cover-set buckets together with full static generator deduplication).
    pub fn verify_batch(
        params: &Params,
        transactions: &[Self],
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<bool, SparkError> {
        #[cfg(feature = "std")]
        if let Some(prepared) = PreparedParams::match_default_cached(params) {
            return Self::verify_batch_prepared(
                prepared,
                transactions,
                cover_sets,
                require_single_input,
                rng,
            );
        }
        Self::verify_batch_inner(
            params,
            None,
            transactions,
            cover_sets,
            require_single_input,
            rng,
        )
    }

    /// Batch-verifies a slice of spend transactions, reusing the pre-hashed Bulletproofs+
    /// and Grootle generator transcripts and pre-normalized affine generators cached in
    /// `prepared`.
    pub fn verify_batch_prepared(
        prepared: &PreparedParams,
        transactions: &[Self],
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<bool, SparkError> {
        Self::verify_batch_inner(
            prepared.params(),
            Some(prepared),
            transactions,
            cover_sets,
            require_single_input,
            rng,
        )
    }

    /// Batch-verifies a slice of spend transactions and, if the unified batch fails,
    /// performs `O(log B)` iterative binary-split blame attribution returning the sorted
    /// indices of every invalid transaction.
    ///
    /// Returns `Ok(Vec::new())` when all transactions are valid.
    pub fn verify_batch_with_blame(
        params: &Params,
        transactions: &[Self],
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<usize>, SparkError> {
        #[cfg(feature = "std")]
        if let Some(prepared) = PreparedParams::match_default_cached(params) {
            return Self::verify_batch_prepared_with_blame(
                prepared,
                transactions,
                cover_sets,
                require_single_input,
                rng,
            );
        }
        Self::verify_batch_with_blame_inner(
            params,
            None,
            transactions,
            cover_sets,
            require_single_input,
            rng,
        )
    }

    /// [`Self::verify_batch_with_blame`] reusing precomputed transcripts and affine
    /// generators from `prepared`.
    pub fn verify_batch_prepared_with_blame(
        prepared: &PreparedParams,
        transactions: &[Self],
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<usize>, SparkError> {
        Self::verify_batch_with_blame_inner(
            prepared.params(),
            Some(prepared),
            transactions,
            cover_sets,
            require_single_input,
            rng,
        )
    }

    fn verify_batch_with_blame_inner(
        params: &Params,
        prepared: Option<&PreparedParams>,
        transactions: &[Self],
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<usize>, SparkError> {
        if transactions.is_empty() {
            return Ok(Vec::new());
        }
        let _ = BpPlusRef::new(params.g, params.h, &params.g_range, &params.h_range, 64)?;
        let _ = GrootleRef::new(
            params.h,
            &params.g_grootle,
            &params.h_grootle,
            params.n_grootle,
            params.m_grootle,
        )?;

        // Pre-extract `(S, C)` slices once across all valid referenced cover sets so binary-split
        // blame attribution never re-extracts cover sets O(log B) times, while skipping missing or
        // oversized cover sets so a single bad transaction is blamed instead of aborting the batch.
        let max_set = params.max_cover_set_size();
        let mut cover_pts: BTreeMap<u64, (Vec<SparkPoint>, Vec<SparkPoint>)> = BTreeMap::new();
        for tx in transactions {
            for &set_id in &tx.cover_set_ids {
                if let alloc::collections::btree_map::Entry::Vacant(e) = cover_pts.entry(set_id)
                    && let Some(cs) = cover_sets.get(&set_id)
                    && cs.len() <= max_set
                {
                    let s_vec: Vec<SparkPoint> = cs.iter().map(|c| c.s).collect();
                    let v_vec: Vec<SparkPoint> = cs.iter().map(|c| c.c).collect();
                    e.insert((s_vec, v_vec));
                }
            }
        }

        let max_cover_len = cover_pts.values().map(|(s, _)| s.len()).max().unwrap_or(0);
        let mut provider = |sid: u64| -> Result<(&[SparkPoint], &[SparkPoint]), SparkError> {
            let (s, v) = cover_pts
                .get(&sid)
                .ok_or(SparkError::InvalidTransaction("cover set missing"))?;
            Ok((s.as_slice(), v.as_slice()))
        };

        let mut msm_scratch = MsmScratch::with_capacity((max_cover_len + 512).max(512));
        if Self::verify_batch_core(
            params,
            prepared,
            transactions,
            &mut provider,
            require_single_input,
            true,
            rng,
            &mut msm_scratch,
        )
        .unwrap_or(false)
        {
            return Ok(Vec::new());
        }

        // Bisect with `check_cross_tx_duplicates = false` so cross-transaction tag/output
        // collisions never misattribute blame inside sub-slices; cross-tx duplicates are
        // resolved deterministically left-to-right among individually valid transactions below.
        let mut bad_indices = Vec::new();
        let mut stack = Vec::new();
        stack.push((0usize, transactions.len()));

        while let Some((start, end)) = stack.pop() {
            let len = end - start;
            if len == 0 {
                continue;
            }
            if len == 1 {
                if !Self::verify_batch_core(
                    params,
                    prepared,
                    &transactions[start..end],
                    &mut provider,
                    require_single_input,
                    false,
                    rng,
                    &mut msm_scratch,
                )
                .unwrap_or(false)
                {
                    bad_indices.push(start);
                }
                continue;
            }
            let mid = start + len / 2;
            let right_ok = Self::verify_batch_core(
                params,
                prepared,
                &transactions[mid..end],
                &mut provider,
                require_single_input,
                false,
                rng,
                &mut msm_scratch,
            )
            .unwrap_or(false);
            let left_ok = Self::verify_batch_core(
                params,
                prepared,
                &transactions[start..mid],
                &mut provider,
                require_single_input,
                false,
                rng,
                &mut msm_scratch,
            )
            .unwrap_or(false);
            if !right_ok {
                stack.push((mid, end));
            }
            if !left_ok {
                stack.push((start, mid));
            }
            if left_ok && right_ok && !(start == 0 && end == transactions.len()) {
                for idx in start..end {
                    let single_ok = Self::verify_batch_core(
                        params,
                        prepared,
                        &transactions[idx..=idx],
                        &mut provider,
                        require_single_input,
                        false,
                        rng,
                        &mut msm_scratch,
                    )
                    .unwrap_or(false);
                    if !single_ok {
                        bad_indices.push(idx);
                    }
                }
            }
        }

        bad_indices.sort_unstable();
        bad_indices.dedup();

        // Deterministically blame cross-transaction duplicate linking tags or output coin
        // hashes left-to-right among all individually valid transactions, inserting a
        // transaction's tags and output hashes only when it is completely collision-free.
        let mut bad_set: alloc::collections::BTreeSet<usize> =
            bad_indices.iter().copied().collect();
        let mut seen_tags = alloc::collections::BTreeSet::new();
        let mut seen_out_hashes = alloc::collections::BTreeSet::new();
        for (idx, tx) in transactions.iter().enumerate() {
            if bad_set.contains(&idx) {
                continue;
            }
            let mut dup = false;
            let mut tx_tags = Vec::with_capacity(tx.tags.len());
            SparkPoint::for_each_bytes_batch(&tx.tags, |b| {
                if seen_tags.contains(b) || tx_tags.contains(b) {
                    dup = true;
                } else {
                    tx_tags.push(*b);
                }
            });
            let mut tx_out_hashes = Vec::with_capacity(tx.out_coins.len());
            if !dup {
                for coin in &tx.out_coins {
                    let h = coin.hash();
                    if seen_out_hashes.contains(&h) || tx_out_hashes.contains(&h) {
                        dup = true;
                        break;
                    }
                    tx_out_hashes.push(h);
                }
            }
            if dup {
                bad_set.insert(idx);
                bad_indices.push(idx);
            } else {
                for b in tx_tags {
                    seen_tags.insert(b);
                }
                for h in tx_out_hashes {
                    seen_out_hashes.insert(h);
                }
            }
        }

        bad_indices.sort_unstable();
        bad_indices.dedup();
        Ok(bad_indices)
    }

    fn verify_batch_inner(
        params: &Params,
        prepared: Option<&PreparedParams>,
        transactions: &[Self],
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        require_single_input: bool,
        rng: &mut impl CryptoRng,
    ) -> Result<bool, SparkError> {
        if transactions.is_empty() {
            return Ok(true);
        }
        let max_set = params.max_cover_set_size();
        let mut cover_pts: BTreeMap<u64, (Vec<SparkPoint>, Vec<SparkPoint>)> = BTreeMap::new();
        for tx in transactions {
            for &set_id in &tx.cover_set_ids {
                if let alloc::collections::btree_map::Entry::Vacant(e) = cover_pts.entry(set_id) {
                    let cs = cover_sets
                        .get(&set_id)
                        .ok_or(SparkError::InvalidTransaction("cover set missing"))?;
                    if cs.len() > max_set {
                        return Err(SparkError::InvalidTransaction("cover set exceeds maximum"));
                    }
                    let s_vec: Vec<SparkPoint> = cs.iter().map(|c| c.s).collect();
                    let v_vec: Vec<SparkPoint> = cs.iter().map(|c| c.c).collect();
                    e.insert((s_vec, v_vec));
                }
            }
        }

        let max_cover_len = cover_pts.values().map(|(s, _)| s.len()).max().unwrap_or(0);
        let mut provider = |sid: u64| -> Result<(&[SparkPoint], &[SparkPoint]), SparkError> {
            let (s, v) = cover_pts
                .get(&sid)
                .ok_or(SparkError::InvalidTransaction("cover set missing"))?;
            Ok((s.as_slice(), v.as_slice()))
        };
        let mut msm_scratch = MsmScratch::with_capacity((max_cover_len + 512).max(512));
        Self::verify_batch_core(
            params,
            prepared,
            transactions,
            &mut provider,
            require_single_input,
            true,
            rng,
            &mut msm_scratch,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_batch_core<'a, F>(
        params: &Params,
        prepared: Option<&PreparedParams>,
        transactions: &[Self],
        cover_provider: &mut F,
        require_single_input: bool,
        check_cross_tx_duplicates: bool,
        rng: &mut impl CryptoRng,
        msm_scratch: &mut MsmScratch,
    ) -> Result<bool, SparkError>
    where
        F: FnMut(u64) -> Result<(&'a [SparkPoint], &'a [SparkPoint]), SparkError>,
    {
        if transactions.is_empty() {
            return Ok(true);
        }

        let bp = BpPlusRef::new(params.g, params.h, &params.g_range, &params.h_range, 64)?;
        let grootle = GrootleRef::new(
            params.h,
            &params.g_grootle,
            &params.h_grootle,
            params.n_grootle,
            params.m_grootle,
        )?;

        let mut range_c_owned: Vec<Vec<SparkPoint>> = Vec::with_capacity(transactions.len());
        let mut range_proofs: Vec<&BpPlusProof> = Vec::with_capacity(transactions.len());
        let mut grootle_buckets: BTreeMap<u64, Vec<(usize, usize)>> = BTreeMap::new();
        let mut all_tags: Vec<SparkPoint> = Vec::with_capacity(transactions.len());
        let mut seen_out_hashes = alloc::collections::BTreeSet::new();
        let mut tx_mus: Vec<SparkScalar> = Vec::with_capacity(transactions.len());
        let mut tx_fee_plus_vout: Vec<u64> = Vec::with_capacity(transactions.len());
        let mut tx_serialized_outputs: Vec<Vec<Vec<u8>>> = Vec::with_capacity(transactions.len());

        // Transcript-bound batch randomizer seed: binds 256 bits of caller CSPRNG entropy
        // together with every transaction's `mu`, cover-set references, and full Chaum proof
        // (including A1/A2 commitments) so even deterministic RNGs cannot be exploited for
        // cross-proof cancellation.
        let mut rng_seed = [0u8; 32];
        rng.fill_bytes(&mut rng_seed);
        let mut seed_hasher = Sha256::new();
        seed_hasher.update(b"FIRO_SPARK_UNIFIED_BATCH_V1");
        seed_hasher.update(rng_seed);
        rng_seed.zeroize();
        seed_hasher.update((transactions.len() as u64).to_le_bytes());

        for (tx_idx, tx) in transactions.iter().enumerate() {
            let w = tx.cover_set_ids.len();
            let t = tx.out_coins.len();

            if w == 0
                || (tx.version == SpendTransactionVersion::V2 && w > MAX_CHAUM_V2_INPUTS)
                || (tx.version == SpendTransactionVersion::V1
                    && (w > MAX_V1_SPEND_INPUTS || (require_single_input && w != 1)))
            {
                return Ok(false);
            }
            if t == 0
                || t > params.max_m_range
                || (tx.version == SpendTransactionVersion::V2
                    && (t > MAX_SPARK_V2_OUTPUTS || t != tx.expected_output_count))
            {
                return Ok(false);
            }
            let mut tx_out_hashes = alloc::collections::BTreeSet::new();
            for coin in &tx.out_coins {
                if tx.version == SpendTransactionVersion::V2 && coin.coin_type != CoinType::Spend {
                    return Ok(false);
                }
                let h = coin.hash();
                if !tx_out_hashes.insert(h)
                    || (check_cross_tx_duplicates && !seen_out_hashes.insert(h))
                {
                    return Ok(false);
                }
            }
            let Some(fee_plus_vout) = tx.fee.checked_add(tx.vout) else {
                return Ok(false);
            };
            if tx.fee > crate::primitives::MAX_MONEY
                || tx.vout > crate::primitives::MAX_MONEY
                || fee_plus_vout > crate::primitives::MAX_MONEY
            {
                return Ok(false);
            }
            if tx.s1.len() != w
                || tx.c1.len() != w
                || tx.tags.len() != w
                || tx.grootle_proofs.len() != w
                || tx.cover_set_sizes.len() != tx.cover_set_representations.len()
            {
                return Err(SparkError::InvalidTransaction(
                    "bad spend transaction semantics",
                ));
            }
            let unique_set_ids: alloc::collections::BTreeSet<u64> =
                tx.cover_set_ids.iter().copied().collect();
            if tx.cover_set_sizes.len() != unique_set_ids.len()
                || tx.cover_set_representations.len() != unique_set_ids.len()
                || !unique_set_ids.iter().all(|id| {
                    tx.cover_set_sizes.contains_key(id)
                        && tx.cover_set_representations.contains_key(id)
                })
            {
                return Ok(false);
            }
            if tx.version == SpendTransactionVersion::V2
                && (tx.set_id_block_hash.len() != unique_set_ids.len()
                    || !unique_set_ids
                        .iter()
                        .all(|id| tx.set_id_block_hash.contains_key(id)))
            {
                return Ok(false);
            }
            for &tag in &tx.tags {
                if tag.is_identity() {
                    return Ok(false);
                }
                if check_cross_tx_duplicates {
                    all_tags.push(tag);
                }
            }
            if !check_cross_tx_duplicates && has_duplicate_points(&tx.tags) {
                return Ok(false);
            }

            range_c_owned.push(tx.out_coins.iter().map(|c| c.c).collect());
            range_proofs.push(&tx.range_proof);

            for (u, &set_id) in tx.cover_set_ids.iter().enumerate() {
                grootle_buckets.entry(set_id).or_default().push((tx_idx, u));
            }

            let inner = Self::hash_bind_inner(
                &tx.cover_set_representations,
                &tx.s1,
                &tx.c1,
                &tx.tags,
                &tx.grootle_proofs,
                &tx.balance_proof,
                &tx.range_proof,
            );
            let serialized_outputs = serialize_coins_batch(&tx.out_coins);
            let mu = Self::hash_bind_serialized(&inner, &serialized_outputs, fee_plus_vout);
            tx_mus.push(mu);
            tx_fee_plus_vout.push(fee_plus_vout);
            tx_serialized_outputs.push(serialized_outputs);

            seed_hasher.update([tx.version as u8]);
            seed_hasher.update(mu.to_bytes());
            seed_hasher.update(tx.fee.to_le_bytes());
            seed_hasher.update(tx.vout.to_le_bytes());
            seed_hasher.update(tx.extension_commitment.to_bytes());
            seed_hasher.update((tx.cover_set_ids.len() as u64).to_le_bytes());
            for &sid in &tx.cover_set_ids {
                seed_hasher.update(sid.to_le_bytes());
            }
            seed_hasher.update((tx.cover_set_sizes.len() as u64).to_le_bytes());
            for (&sid, &sz) in &tx.cover_set_sizes {
                seed_hasher.update(sid.to_le_bytes());
                seed_hasher.update((sz as u64).to_le_bytes());
            }
            seed_hasher.update((tx.set_id_block_hash.len() as u64).to_le_bytes());
            for (&sid, bh) in &tx.set_id_block_hash {
                seed_hasher.update(sid.to_le_bytes());
                seed_hasher.update(bh.to_bytes());
            }
            match tx.version {
                SpendTransactionVersion::V1 => {
                    seed_hasher.update(tx.chaum_proof_v1.a1.to_bytes());
                    seed_hasher.update((tx.chaum_proof_v1.a2.len() as u64).to_le_bytes());
                    SparkPoint::for_each_bytes_batch(&tx.chaum_proof_v1.a2, |b| {
                        seed_hasher.update(b);
                    });
                    seed_hasher.update(tx.chaum_proof_v1.t2.to_bytes());
                    seed_hasher.update(tx.chaum_proof_v1.t3.to_bytes());
                    seed_hasher.update((tx.chaum_proof_v1.t1.len() as u64).to_le_bytes());
                    for s in &tx.chaum_proof_v1.t1 {
                        seed_hasher.update(s.to_bytes());
                    }
                }
                SpendTransactionVersion::V2 => {
                    seed_hasher.update((tx.chaum_proof_v2.a1.len() as u64).to_le_bytes());
                    SparkPoint::for_each_bytes_batch(&tx.chaum_proof_v2.a1, |b| {
                        seed_hasher.update(b);
                    });
                    seed_hasher.update((tx.chaum_proof_v2.a2.len() as u64).to_le_bytes());
                    SparkPoint::for_each_bytes_batch(&tx.chaum_proof_v2.a2, |b| {
                        seed_hasher.update(b);
                    });
                    seed_hasher.update((tx.chaum_proof_v2.t1.len() as u64).to_le_bytes());
                    for s in &tx.chaum_proof_v2.t1 {
                        seed_hasher.update(s.to_bytes());
                    }
                    seed_hasher.update((tx.chaum_proof_v2.t2.len() as u64).to_le_bytes());
                    for s in &tx.chaum_proof_v2.t2 {
                        seed_hasher.update(s.to_bytes());
                    }
                    seed_hasher.update((tx.chaum_proof_v2.t3.len() as u64).to_le_bytes());
                    for s in &tx.chaum_proof_v2.t3 {
                        seed_hasher.update(s.to_bytes());
                    }
                }
            }
        }

        // Duplicate linking tag check (avoiding per-point inversions for 1..=2 items).
        if check_cross_tx_duplicates && has_duplicate_points(&all_tags) {
            return Ok(false);
        }

        let effective_seed: [u8; 32] = seed_hasher.finalize().into();
        let mut weights = BatchWeightGen::new(effective_seed);

        let est_cover_pts: usize = grootle_buckets
            .keys()
            .filter_map(|&sid| cover_provider(sid).ok().map(|(s, _)| s.len()))
            .sum();
        let mut accum = UnifiedMsmAccum::with_capacity(
            (est_cover_pts + 512).max(512),
            (params.g_range.len() + params.h_range.len() + params.g_grootle.len() * 2 + 16)
                .max(512),
        );
        // Fixed global generators `[F, G, H, U]` deduplicated across Chaum, Schnorr, BP+, Grootle.
        let mut fixed_acc = [SparkScalar::ZERO; 4];

        let chaum = Chaum::new(params.f, params.g, params.h, params.u);
        let schnorr = Schnorr::new(params.h);

        for (tx_idx, tx) in transactions.iter().enumerate() {
            let mu = tx_mus[tx_idx];
            let fee_plus_vout = tx_fee_plus_vout[tx_idx];

            match tx.version {
                SpendTransactionVersion::V2 => {
                    let ctx = Self::build_chaum_v2_context_from_serialized(
                        core::mem::take(&mut tx_serialized_outputs[tx_idx]),
                        tx.fee,
                        tx.vout,
                        tx.extension_commitment,
                        &tx.cover_set_ids,
                        &tx.set_id_block_hash,
                    );
                    if !chaum.accumulate_v2(
                        mu,
                        &ctx,
                        &tx.s1,
                        &tx.tags,
                        &tx.chaum_proof_v2,
                        || weights.next_scalar(*b"c2"),
                        &mut fixed_acc,
                        &mut accum,
                    ) {
                        return Ok(false);
                    }
                }
                SpendTransactionVersion::V1 => {
                    let w1 = weights.next_scalar(*b"c1");
                    let w2 = weights.next_scalar(*b"c1");
                    if chaum
                        .accumulate_v1(
                            mu,
                            &tx.s1,
                            &tx.tags,
                            &tx.chaum_proof_v1,
                            w1,
                            w2,
                            &mut fixed_acc,
                            &mut accum,
                        )
                        .is_err()
                    {
                        return Ok(false);
                    }
                }
            }

            // Balance proof: sum(C1) - sum(out_coins.C) - (fee + vout)*G == witness * H
            let mut balance_stmt = SparkPoint::IDENTITY;
            for &c1_pt in &tx.c1 {
                balance_stmt += c1_pt;
            }
            for coin in &tx.out_coins {
                balance_stmt += -coin.c;
            }
            balance_stmt += -params.g.mul_vartime(SparkScalar::from_u64(fee_plus_vout));

            let w_bal = weights.next_scalar(*b"bl");
            if schnorr
                .accumulate(
                    &[balance_stmt],
                    &tx.balance_proof,
                    w_bal,
                    &mut fixed_acc[2],
                    &mut accum,
                )
                .is_err()
            {
                return Ok(false);
            }
        }

        // Accumulate all Bulletproofs+ range proofs into the same MSM.
        let range_c_refs: Vec<&[SparkPoint]> = range_c_owned.iter().map(Vec::as_slice).collect();
        let bp_aff = prepared.map(|p| (p.g_range_aff(), p.h_range_aff()));
        let mut bp_g = SparkScalar::ZERO;
        let mut bp_h = SparkScalar::ZERO;
        if !bp.accumulate_batch(
            prepared.map(PreparedParams::bpplus_base_transcript),
            bp_aff,
            &range_c_refs,
            &range_proofs,
            || weights.next_scalar(*b"bp"),
            &mut bp_g,
            &mut bp_h,
            &mut accum,
        ) {
            return Ok(false);
        }
        fixed_acc[1] += bp_g;
        fixed_acc[2] += bp_h;

        // Accumulate all Grootle cover-set buckets into the same MSM, deduplicating
        // `G_grootle` and `H_grootle` across every bucket in the batch!
        let owned_grootle_tr;
        let grootle_base_tr = if let Some(p) = prepared {
            p.grootle_base_transcript()
        } else {
            owned_grootle_tr = grootle.base_transcript();
            &owned_grootle_tr
        };
        let nm_grootle = params.n_grootle * params.m_grootle;
        let mut grootle_gi_scalars = vec![SparkScalar::ZERO; nm_grootle];
        let mut grootle_hi_scalars = vec![SparkScalar::ZERO; nm_grootle];

        for (set_id, indices) in grootle_buckets {
            let (s_vec, v_vec) = cover_provider(set_id)?;

            let mut s1_batch = Vec::with_capacity(indices.len());
            let mut v1_batch = Vec::with_capacity(indices.len());
            let mut roots: Vec<&[u8]> = Vec::with_capacity(indices.len());
            let mut sizes = Vec::with_capacity(indices.len());
            let mut proofs: Vec<&GrootleProof> = Vec::with_capacity(indices.len());
            let mut item_weights = Vec::with_capacity(indices.len());

            for (tx_idx, u) in indices {
                let tx = &transactions[tx_idx];
                let size = *tx
                    .cover_set_sizes
                    .get(&set_id)
                    .ok_or(SparkError::InvalidTransaction("cover set size missing"))?;
                let rep = tx.cover_set_representations.get(&set_id).ok_or(
                    SparkError::InvalidTransaction("cover set representation missing"),
                )?;

                s1_batch.push(tx.s1[u]);
                v1_batch.push(tx.c1[u]);
                roots.push(rep.as_slice());
                sizes.push(size);
                proofs.push(&tx.grootle_proofs[u]);
                item_weights.push((weights.next_scalar(*b"g1"), weights.next_scalar(*b"g2")));
            }

            let bind_weight = weights.next_scalar(*b"gb");
            if !grootle.accumulate_bucket(
                Some(grootle_base_tr),
                s_vec,
                &s1_batch,
                v_vec,
                &v1_batch,
                &roots,
                &sizes,
                &proofs,
                bind_weight,
                &item_weights,
                &mut fixed_acc[2],
                &mut grootle_gi_scalars,
                &mut grootle_hi_scalars,
                &mut accum,
            ) {
                return Ok(false);
            }
        }

        // Emit deduplicated Grootle generators and global `[F, G, H, U]` generators once.
        if let Some(p) = prepared {
            let g_grootle_aff = p.g_grootle_aff();
            let h_grootle_aff = p.h_grootle_aff();
            for i in 0..nm_grootle {
                accum.push_affine(g_grootle_aff[i], grootle_gi_scalars[i]);
                accum.push_affine(h_grootle_aff[i], grootle_hi_scalars[i]);
            }
            accum.push_affine(p.f_aff(), fixed_acc[0]);
            accum.push_affine(p.g_aff(), fixed_acc[1]);
            accum.push_affine(p.h_aff(), fixed_acc[2]);
            accum.push_affine(p.u_aff(), fixed_acc[3]);
        } else {
            for i in 0..nm_grootle {
                accum.push_point(params.g_grootle[i], grootle_gi_scalars[i]);
                accum.push_point(params.h_grootle[i], grootle_hi_scalars[i]);
            }
            accum.push_point(params.f, fixed_acc[0]);
            accum.push_point(params.g, fixed_acc[1]);
            accum.push_point(params.h, fixed_acc[2]);
            accum.push_point(params.u, fixed_acc[3]);
        }

        Ok(accum.finish(msm_scratch).is_identity())
    }

    /// Consensus-encodes this spend transaction payload (V1 or V2 wire layout).
    pub fn encode_payload<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        match self.version {
            SpendTransactionVersion::V1 => {
                let mut n = encode_vec(&self.cover_set_ids, writer)?;
                n += CompactSize(self.set_id_block_hash.len() as u64).consensus_encode(writer)?;
                for (&id, hash) in &self.set_id_block_hash {
                    n += id.consensus_encode(writer)?;
                    n += hash.consensus_encode(writer)?;
                }
                n += self.fee.consensus_encode(writer)?;
                n += encode_vec(&self.s1, writer)?;
                n += encode_vec(&self.c1, writer)?;
                n += encode_vec(&self.tags, writer)?;
                n += encode_vec(&self.grootle_proofs, writer)?;
                n += self.chaum_proof_v1.consensus_encode(writer)?;
                n += self.balance_proof.consensus_encode(writer)?;
                n += self.range_proof.consensus_encode(writer)?;
                Ok(n)
            }
            SpendTransactionVersion::V2 => self.encode_payload_v2(writer),
        }
    }

    fn encode_payload_v2<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let input_count = self.cover_set_ids.len();
        let output_count = self.expected_output_count;
        if input_count == 0
            || input_count > MAX_CHAUM_V2_INPUTS
            || output_count == 0
            || output_count > MAX_SPARK_V2_OUTPUTS
        {
            return Err(EncodeError::InvalidData("bad Spark V2 dimensions"));
        }
        if !self
            .set_id_block_hash
            .keys()
            .all(|k| self.cover_set_ids.contains(k))
            || !self
                .cover_set_ids
                .iter()
                .all(|id| self.set_id_block_hash.contains_key(id))
        {
            return Err(EncodeError::InvalidData("Spark V2 cover-set hash mismatch"));
        }

        let mut n = (SpendTransactionVersion::V2 as u8).consensus_encode(writer)?;
        n += CompactSize(input_count as u64).consensus_encode(writer)?;
        n += CompactSize(output_count as u64).consensus_encode(writer)?;

        for &id in &self.cover_set_ids {
            n += id.consensus_encode(writer)?;
        }

        n += CompactSize(self.set_id_block_hash.len() as u64).consensus_encode(writer)?;
        for (&id, hash) in &self.set_id_block_hash {
            n += id.consensus_encode(writer)?;
            n += hash.consensus_encode(writer)?;
        }

        n += self.fee.consensus_encode(writer)?;
        n += self.extension_commitment.consensus_encode(writer)?;

        n += encode_fixed_vec(&self.s1, input_count, writer)?;
        n += encode_fixed_vec(&self.c1, input_count, writer)?;
        n += encode_fixed_vec(&self.tags, input_count, writer)?;

        if self.grootle_proofs.len() != input_count {
            return Err(EncodeError::InvalidData(
                "wrong Spark V2 Grootle proof count",
            ));
        }
        let expected_m = self.grootle_proofs[0].x.len();
        let expected_f = self.grootle_proofs[0].f.len();
        if expected_m == 0 || expected_f == 0 || !expected_f.is_multiple_of(expected_m) {
            return Err(EncodeError::InvalidData(
                "invalid Spark V2 Grootle proof dimensions",
            ));
        }
        for gp in &self.grootle_proofs {
            if gp.x.len() != expected_m || gp.x1.len() != expected_m || gp.f.len() != expected_f {
                return Err(EncodeError::InvalidData(
                    "inconsistent Spark V2 Grootle proof dimensions",
                ));
            }
            n += gp.a.consensus_encode(writer)?;
            n += gp.b.consensus_encode(writer)?;
            for pt in &gp.x {
                n += pt.consensus_encode(writer)?;
            }
            for pt in &gp.x1 {
                n += pt.consensus_encode(writer)?;
            }
            for sc in &gp.f {
                n += sc.consensus_encode(writer)?;
            }
            n += gp.z.consensus_encode(writer)?;
            n += gp.z_s.consensus_encode(writer)?;
            n += gp.z_v.consensus_encode(writer)?;
        }

        n += encode_fixed_vec(&self.chaum_proof_v2.a1, input_count, writer)?;
        n += encode_fixed_vec(&self.chaum_proof_v2.a2, input_count, writer)?;
        n += encode_fixed_vec(&self.chaum_proof_v2.t1, input_count, writer)?;
        n += encode_fixed_vec(&self.chaum_proof_v2.t2, input_count, writer)?;
        n += encode_fixed_vec(&self.chaum_proof_v2.t3, input_count, writer)?;

        n += self.balance_proof.consensus_encode(writer)?;

        let rounds = bpplus_rounds_for_outputs(output_count);
        n += self.range_proof.a.consensus_encode(writer)?;
        n += self.range_proof.a1.consensus_encode(writer)?;
        n += self.range_proof.b.consensus_encode(writer)?;
        n += self.range_proof.r1.consensus_encode(writer)?;
        n += self.range_proof.s1.consensus_encode(writer)?;
        n += self.range_proof.d1.consensus_encode(writer)?;
        n += encode_fixed_vec(&self.range_proof.l, rounds, writer)?;
        n += encode_fixed_vec(&self.range_proof.r, rounds, writer)?;
        Ok(n)
    }

    /// Decodes a spend transaction payload for `version` (`expected_output_count` and
    /// `params` are used for V2 fixed-length layout validation).
    pub fn decode_payload<R: Read + ?Sized>(
        reader: &mut R,
        params: &Params,
        version: SpendTransactionVersion,
        expected_output_count: usize,
    ) -> Result<Self, EncodeError> {
        match version {
            SpendTransactionVersion::V1 => {
                let cover_set_ids: Vec<u64> = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
                let raw_map_len = CompactSize::consensus_decode(reader)?.0;
                if raw_map_len > MAX_V1_SPEND_INPUTS as u64 {
                    return Err(EncodeError::OversizedVector { len: raw_map_len });
                }
                let map_len = raw_map_len as usize;
                let mut set_id_block_hash = BTreeMap::new();
                for _ in 0..map_len {
                    let id = u64::consensus_decode(reader)?;
                    let h = Uint256::consensus_decode(reader)?;
                    // Match C++ `std::map::insert` (first-wins on duplicate map keys).
                    set_id_block_hash.entry(id).or_insert(h);
                }
                let fee = u64::consensus_decode(reader)?;
                let s1 = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
                let c1 = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
                let tags = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
                let grootle_proofs = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
                if s1.len() != cover_set_ids.len()
                    || c1.len() != cover_set_ids.len()
                    || tags.len() != cover_set_ids.len()
                    || grootle_proofs.len() != cover_set_ids.len()
                {
                    return Err(EncodeError::InvalidData(
                        "mismatched Spark V1 input vector lengths",
                    ));
                }
                let chaum_proof_v1 = ChaumProofV1::consensus_decode(reader)?;
                let balance_proof = SchnorrProof::consensus_decode(reader)?;
                let range_proof = BpPlusProof::consensus_decode(reader)?;

                Ok(Self {
                    version,
                    expected_output_count,
                    cover_set_sizes: BTreeMap::new(),
                    cover_set_representations: BTreeMap::new(),
                    out_coins: Vec::new(),
                    set_id_block_hash,
                    cover_set_ids,
                    fee,
                    vout: 0,
                    extension_commitment: Uint256::ZERO,
                    s1,
                    c1,
                    tags,
                    grootle_proofs,
                    chaum_proof_v1,
                    chaum_proof_v2: ChaumProofV2::default(),
                    balance_proof,
                    range_proof,
                })
            }
            SpendTransactionVersion::V2 => {
                Self::decode_payload_v2(reader, params, expected_output_count)
            }
        }
    }

    fn decode_payload_v2<R: Read + ?Sized>(
        reader: &mut R,
        params: &Params,
        expected_output_count: usize,
    ) -> Result<Self, EncodeError> {
        let wire_ver = u8::consensus_decode(reader)?;
        if wire_ver != SpendTransactionVersion::V2 as u8 {
            return Err(EncodeError::InvalidData(
                "unsupported Spark spend proof version",
            ));
        }
        let raw_input_count = CompactSize::consensus_decode(reader)?.0;
        let raw_output_count = CompactSize::consensus_decode(reader)?.0;
        if raw_input_count == 0
            || raw_input_count > MAX_CHAUM_V2_INPUTS as u64
            || raw_output_count == 0
            || raw_output_count > MAX_SPARK_V2_OUTPUTS as u64
            || raw_output_count != expected_output_count as u64
        {
            return Err(EncodeError::InvalidData("bad Spark V2 dimensions"));
        }
        let input_count = raw_input_count as usize;
        let output_count = raw_output_count as usize;

        let cover_set_ids: Vec<u64> = decode_fixed_vec(reader, input_count)?;
        let raw_block_hash_count = CompactSize::consensus_decode(reader)?.0;
        if raw_block_hash_count > raw_input_count {
            return Err(EncodeError::InvalidData(
                "too many Spark V2 cover-set hashes",
            ));
        }
        let block_hash_count = raw_block_hash_count as usize;

        let mut set_id_block_hash = BTreeMap::new();
        let mut prev_id = 0u64;
        for i in 0..block_hash_count {
            let id = u64::consensus_decode(reader)?;
            let hash = Uint256::consensus_decode(reader)?;
            if (i != 0 && id <= prev_id) || set_id_block_hash.insert(id, hash).is_some() {
                return Err(EncodeError::InvalidData(
                    "non-canonical Spark V2 cover-set map",
                ));
            }
            prev_id = id;
        }
        if !set_id_block_hash.keys().all(|k| cover_set_ids.contains(k))
            || !cover_set_ids
                .iter()
                .all(|id| set_id_block_hash.contains_key(id))
        {
            return Err(EncodeError::InvalidData("Spark V2 cover-set hash mismatch"));
        }

        let fee = u64::consensus_decode(reader)?;
        let extension_commitment = Uint256::consensus_decode(reader)?;
        let s1 = decode_fixed_points_strict(reader, input_count)?;
        let c1 = decode_fixed_points_strict(reader, input_count)?;
        let tags = decode_fixed_points_strict(reader, input_count)?;

        let m = params.m_grootle;
        let f_size = m * (params.n_grootle - 1);
        let mut grootle_proofs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            let a = SparkPoint::decode_strict(reader)?;
            let b = SparkPoint::decode_strict(reader)?;
            let x = decode_fixed_points_strict(reader, m)?;
            let x1 = decode_fixed_points_strict(reader, m)?;
            let f = decode_fixed_vec(reader, f_size)?;
            let z = SparkScalar::consensus_decode(reader)?;
            let z_s = SparkScalar::consensus_decode(reader)?;
            let z_v = SparkScalar::consensus_decode(reader)?;
            grootle_proofs.push(GrootleProof {
                a,
                b,
                x,
                x1,
                f,
                z,
                z_s,
                z_v,
            });
        }

        let chaum_proof_v2 = ChaumProofV2 {
            a1: decode_fixed_points_strict(reader, input_count)?,
            a2: decode_fixed_points_strict(reader, input_count)?,
            t1: decode_fixed_vec(reader, input_count)?,
            t2: decode_fixed_vec(reader, input_count)?,
            t3: decode_fixed_vec(reader, input_count)?,
        };

        let balance_proof = SchnorrProof {
            a: SparkPoint::decode_strict(reader)?,
            t: SparkScalar::consensus_decode(reader)?,
        };

        let rounds = bpplus_rounds_for_outputs(output_count);
        let range_proof = BpPlusProof {
            a: SparkPoint::decode_strict(reader)?,
            a1: SparkPoint::decode_strict(reader)?,
            b: SparkPoint::decode_strict(reader)?,
            r1: SparkScalar::consensus_decode(reader)?,
            s1: SparkScalar::consensus_decode(reader)?,
            d1: SparkScalar::consensus_decode(reader)?,
            l: decode_fixed_points_strict(reader, rounds)?,
            r: decode_fixed_points_strict(reader, rounds)?,
        };

        Ok(Self {
            version: SpendTransactionVersion::V2,
            expected_output_count: output_count,
            cover_set_sizes: BTreeMap::new(),
            cover_set_representations: BTreeMap::new(),
            out_coins: Vec::new(),
            set_id_block_hash,
            cover_set_ids,
            fee,
            vout: 0,
            extension_commitment,
            s1,
            c1,
            tags,
            grootle_proofs,
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2,
            balance_proof,
            range_proof,
        })
    }

    /// Prepares the watch-only half of a Spark V2 spend using only [`FullViewKey`]
    /// (without [`SpendKey`]), producing all cover-set Grootle proofs, output coins,
    /// Bulletproofs+ range proof, and Schnorr value-balance proof for air-gapped
    /// split signing.
    ///
    /// An offline hardware signer holding [`SpendKey`] independently verifies the
    /// input/output coins and transparent commitments, generates only the compact
    /// [`ChaumProofV2`], and returns it to [`UnsignedSpendV2::finish`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_unsigned_v2(
        params: &Params,
        fvk: &FullViewKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<UnsignedSpendV2, SparkError> {
        #[cfg(feature = "std")]
        if let Some(prepared) = PreparedParams::match_default_cached(params) {
            return Self::prepare_unsigned_v2_inner(
                prepared.params(),
                Some(prepared),
                fvk,
                inputs,
                cover_set_data,
                cover_sets,
                fee,
                vout,
                outputs,
                extension_commitment,
                block_hashes,
                rng,
            );
        }
        Self::prepare_unsigned_v2_inner(
            params,
            None,
            fvk,
            inputs,
            cover_set_data,
            cover_sets,
            fee,
            vout,
            outputs,
            extension_commitment,
            block_hashes,
            rng,
        )
    }

    /// Prepares the watch-only half of a Spark V2 spend using precomputed [`PreparedParams`]
    /// directly without cloning or re-comparing the deployed generator tables.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_unsigned_v2_prepared(
        prepared: &PreparedParams,
        fvk: &FullViewKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<UnsignedSpendV2, SparkError> {
        Self::prepare_unsigned_v2_inner(
            prepared.params(),
            Some(prepared),
            fvk,
            inputs,
            cover_set_data,
            cover_sets,
            fee,
            vout,
            outputs,
            extension_commitment,
            block_hashes,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_unsigned_v2_inner(
        params: &Params,
        prepared: Option<&PreparedParams>,
        fvk: &FullViewKey,
        inputs: &[InputCoinData],
        cover_set_data: &BTreeMap<u64, CoverSetData>,
        cover_sets: &BTreeMap<u64, Vec<Coin>>,
        fee: u64,
        vout: u64,
        outputs: &[OutputCoinData],
        extension_commitment: Uint256,
        block_hashes: BTreeMap<u64, Uint256>,
        rng: &mut impl CryptoRng,
    ) -> Result<UnsignedSpendV2, SparkError> {
        let parts = Self::prepare_spend_parts(
            params,
            prepared,
            fvk,
            inputs,
            cover_set_data,
            cover_sets,
            fee,
            vout,
            outputs,
            SpendTransactionVersion::V2,
            extension_commitment,
            block_hashes,
            rng,
        )?;
        Ok(parts.unsigned)
    }
}

struct PreparedSpendParts {
    unsigned: UnsignedSpendV2,
    s1: Vec<SparkPoint>,
    chaum_x: Zeroizing<Vec<SparkScalar>>,
    chaum_z: Zeroizing<Vec<SparkScalar>>,
    fee_plus_vout: u64,
}

/// Companion-prepared half of a Spark V2 spend awaiting a hardware-produced
/// [`ChaumProofV2`] signature.
#[derive(Clone)]
pub struct UnsignedSpendV2 {
    /// Expected Spark output count.
    pub expected_output_count: usize,
    /// Map of `cover_set_id -> cover_set_size`.
    pub cover_set_sizes: BTreeMap<u64, usize>,
    /// Map of `cover_set_id -> cover_set_representation`.
    pub cover_set_representations: BTreeMap<u64, Vec<u8>>,
    /// Prepared `OP_SPARKSMINT` output coins.
    pub out_coins: Vec<Coin>,
    /// Per-output coin blinding nonces `k` (zeroized on drop; handed to the
    /// hardware signer so it can independently recompute each `out_coin`).
    pub output_nonces: Zeroizing<Vec<SparkScalar>>,
    /// Map of `cover_set_id -> block_hash`.
    pub set_id_block_hash: BTreeMap<u64, Uint256>,
    /// Cover-set ID referenced by each consumed input coin.
    pub cover_set_ids: Vec<u64>,
    /// Transaction fee in satoshis.
    pub fee: u64,
    /// Total transparent output value in satoshis.
    pub vout: u64,
    /// 32-byte extension commitment (`Uint256::ZERO` for ordinary spends).
    pub extension_commitment: Uint256,
    /// Re-randomized serial commitments (`S1`).
    pub s1: Vec<SparkPoint>,
    /// Re-randomized value commitments (`C1`).
    pub c1: Vec<SparkPoint>,
    /// Linking tags (`T`).
    pub tags: Vec<SparkPoint>,
    /// Grootle membership proofs (one per input).
    pub grootle_proofs: Vec<GrootleProof>,
    /// Schnorr value-balance proof.
    pub balance_proof: SchnorrProof,
    /// Bulletproofs+ aggregated 64-bit range proof over `out_coins`.
    pub range_proof: BpPlusProof,
}

impl fmt::Debug for UnsignedSpendV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnsignedSpendV2")
            .field("inputs", &self.cover_set_ids.len())
            .field("outputs", &self.expected_output_count)
            .field("fee", &self.fee)
            .field("vout", &self.vout)
            .finish_non_exhaustive()
    }
}

impl UnsignedSpendV2 {
    /// Attaches a hardware-produced [`ChaumProofV2`], verifies it against the
    /// prepared commitments, and assembles the complete consensus [`SpendTransaction`].
    pub fn finish(
        self,
        chaum_proof_v2: ChaumProofV2,
        params: &Params,
    ) -> Result<SpendTransaction, SparkError> {
        let w = self.cover_set_ids.len();
        let t = self.out_coins.len();
        if w == 0
            || w > MAX_CHAUM_V2_INPUTS
            || t == 0
            || t > MAX_SPARK_V2_OUTPUTS
            || t != self.expected_output_count
        {
            return Err(SparkError::InvalidTransaction("bad Spark V2 dimensions"));
        }
        if self.fee > crate::primitives::MAX_MONEY || self.vout > crate::primitives::MAX_MONEY {
            return Err(SparkError::InvalidTransaction(
                "fee or vout exceeds MAX_MONEY",
            ));
        }
        let fee_plus_vout = self
            .fee
            .checked_add(self.vout)
            .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
            .ok_or(SparkError::InvalidTransaction("fee + vout overflow"))?;
        if self.s1.len() != w
            || self.c1.len() != w
            || self.tags.len() != w
            || self.grootle_proofs.len() != w
        {
            return Err(SparkError::InvalidTransaction(
                "mismatched UnsignedSpendV2 input vector lengths",
            ));
        }
        if self.tags.iter().any(SparkPoint::is_identity) || has_duplicate_points(&self.tags) {
            return Err(SparkError::InvalidTransaction(
                "duplicate or identity linking tag in UnsignedSpendV2",
            ));
        }
        let mut seen_out = alloc::collections::BTreeSet::new();
        for coin in &self.out_coins {
            if coin.coin_type != CoinType::Spend || !seen_out.insert(coin.hash()) {
                return Err(SparkError::InvalidTransaction(
                    "invalid or duplicate output coin in UnsignedSpendV2",
                ));
            }
        }
        let unique_ids: alloc::collections::BTreeSet<u64> =
            self.cover_set_ids.iter().copied().collect();
        if self.cover_set_sizes.len() != unique_ids.len()
            || self.cover_set_representations.len() != unique_ids.len()
            || self.set_id_block_hash.len() != unique_ids.len()
            || !unique_ids.iter().all(|id| {
                self.cover_set_sizes.contains_key(id)
                    && self.cover_set_representations.contains_key(id)
                    && self.set_id_block_hash.contains_key(id)
            })
        {
            return Err(SparkError::InvalidTransaction(
                "UnsignedSpendV2 cover-set map mismatch",
            ));
        }
        let inner = SpendTransaction::hash_bind_inner(
            &self.cover_set_representations,
            &self.s1,
            &self.c1,
            &self.tags,
            &self.grootle_proofs,
            &self.balance_proof,
            &self.range_proof,
        );
        let serialized_outputs = serialize_coins_batch(&self.out_coins);
        let mu = SpendTransaction::hash_bind_serialized(&inner, &serialized_outputs, fee_plus_vout);
        let ctx = SpendTransaction::build_chaum_v2_context_from_serialized(
            serialized_outputs,
            self.fee,
            self.vout,
            self.extension_commitment,
            &self.cover_set_ids,
            &self.set_id_block_hash,
        );
        let chaum = Chaum::new(params.f, params.g, params.h, params.u);
        if !chaum.verify_v2(mu, &ctx, &self.s1, &self.tags, &chaum_proof_v2) {
            return Err(SparkError::InvalidProof(
                "attached ChaumProofV2 failed verification",
            ));
        }
        Ok(SpendTransaction {
            version: SpendTransactionVersion::V2,
            expected_output_count: self.expected_output_count,
            cover_set_sizes: self.cover_set_sizes,
            cover_set_representations: self.cover_set_representations,
            out_coins: self.out_coins,
            set_id_block_hash: self.set_id_block_hash,
            cover_set_ids: self.cover_set_ids,
            fee: self.fee,
            vout: self.vout,
            extension_commitment: self.extension_commitment,
            s1: self.s1,
            c1: self.c1,
            tags: self.tags,
            grootle_proofs: self.grootle_proofs,
            chaum_proof_v1: ChaumProofV1::default(),
            chaum_proof_v2,
            balance_proof: self.balance_proof,
            range_proof: self.range_proof,
        })
    }
}

struct BatchWeightGen {
    seed: [u8; 32],
    counter: u64,
}

impl BatchWeightGen {
    #[inline]
    const fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    #[inline]
    fn next_scalar(&mut self, domain: [u8; 2]) -> SparkScalar {
        loop {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(domain);
            h.update(self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let digest: [u8; 32] = h.finalize().into();
            let s = SparkScalar::from_bytes_mod_order(&digest);
            if !s.is_zero() {
                return s;
            }
        }
    }
}

/// Consensus-serializes a slice of [`Coin`]s while batch-normalizing all `(S, K, C)`
/// projective points across the slice in a single chunked Montgomery pass instead of
/// `3 * coins.len()` separate field inversions.
fn serialize_coins_batch(coins: &[Coin]) -> Vec<Vec<u8>> {
    if coins.is_empty() {
        return Vec::new();
    }
    if coins.len() == 1 {
        return vec![serialize(&coins[0])];
    }
    let mut pts = Vec::with_capacity(coins.len() * 3);
    for c in coins {
        pts.push(c.s);
        pts.push(c.k);
        pts.push(c.c);
    }
    let mut pt_bytes = Vec::with_capacity(pts.len());
    SparkPoint::for_each_bytes_batch(&pts, |b| pt_bytes.push(*b));

    let mut out = Vec::with_capacity(coins.len());
    for (idx, coin) in coins.iter().enumerate() {
        let mut buf = Vec::with_capacity(
            1 + 3 * crate::spark::group::GROUP_ELEMENT_LEN + coin.r_encrypted.ciphertext.len() + 64,
        );
        buf.push(coin.coin_type as u8);
        buf.extend_from_slice(&pt_bytes[idx * 3]);
        buf.extend_from_slice(&pt_bytes[idx * 3 + 1]);
        buf.extend_from_slice(&pt_bytes[idx * 3 + 2]);
        let _ = coin.r_encrypted.consensus_encode(&mut buf);
        if coin.coin_type == CoinType::Mint {
            let _ = coin.v.consensus_encode(&mut buf);
        }
        out.push(buf);
    }
    out
}

fn has_duplicate_points(points: &[SparkPoint]) -> bool {
    match points.len() {
        0 | 1 => false,
        2 => points[0] == points[1],
        _ => {
            let mut seen = alloc::collections::BTreeSet::new();
            let mut dup = false;
            SparkPoint::for_each_bytes_batch(points, |bytes| {
                if !seen.insert(*bytes) {
                    dup = true;
                }
            });
            dup
        }
    }
}

fn bpplus_rounds_for_outputs(output_count: usize) -> usize {
    let mut padded = 1usize;
    while padded < output_count {
        padded <<= 1;
    }
    let mut rounds = 0usize;
    let mut inner = 64 * padded;
    while inner > 1 {
        inner >>= 1;
        rounds += 1;
    }
    rounds
}

fn encode_fixed_vec<T: Encodable, W: Write + ?Sized>(
    values: &[T],
    expected: usize,
    writer: &mut W,
) -> Result<usize, EncodeError> {
    if values.len() != expected {
        return Err(EncodeError::InvalidData("wrong Spark V2 fixed vector size"));
    }
    let mut n = 0;
    for v in values {
        n += v.consensus_encode(writer)?;
    }
    Ok(n)
}

fn decode_fixed_vec<T: Decodable, R: Read + ?Sized>(
    reader: &mut R,
    expected: usize,
) -> Result<Vec<T>, EncodeError> {
    let mut out = Vec::with_capacity(expected);
    for _ in 0..expected {
        out.push(T::consensus_decode(reader)?);
    }
    Ok(out)
}

fn decode_fixed_points_strict<R: Read + ?Sized>(
    reader: &mut R,
    expected: usize,
) -> Result<Vec<SparkPoint>, EncodeError> {
    let mut out = Vec::with_capacity(expected);
    for _ in 0..expected {
        out.push(SparkPoint::decode_strict(reader)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;

    #[test]
    fn spend_transaction_v1_and_v2_end_to_end() {
        let params = Params::test_params();
        let sk = SpendKey::random(&mut UnwrapErr(SysRng));
        let fvk = sk.full_view_key(&params);
        let ivk = fvk.incoming_view_key();
        let sender_addr = ivk.address(1, &params);
        let recip_addr = ivk.address(2, &params);

        // Build a small cover set of 6 coins where coins 1, 2, and 4 belong to us.
        let mut cover_set = Vec::new();
        let mut my_inputs = Vec::new();
        for idx in 0..6usize {
            let k = SparkScalar::random(&mut UnwrapErr(SysRng));
            let ctx = alloc::format!("mint-{idx}").into_bytes();
            let v = if idx == 1 || idx == 2 {
                300_000_000
            } else {
                200_000_000
            };
            let coin = Coin::new(&params, CoinType::Mint, k, &sender_addr, v, "", ctx).unwrap();
            if idx == 1 || idx == 2 || idx == 4 {
                let id = coin.identify(&params, &ivk).unwrap();
                let rec = coin.recover(&params, &fvk, &id).unwrap();
                my_inputs.push(InputCoinData {
                    cover_set_id: 1,
                    index: idx,
                    s: rec.s,
                    tag: rec.tag,
                    v: id.v,
                    k: id.k,
                });
            }
            cover_set.push(coin);
        }

        let mut cover_sets = BTreeMap::new();
        cover_sets.insert(1u64, cover_set);
        let mut cover_set_data = BTreeMap::new();
        cover_set_data.insert(
            1u64,
            CoverSetData {
                cover_set_size: 6,
                cover_set_representation: b"set-1-root".to_vec(),
            },
        );
        let mut block_hashes = BTreeMap::new();
        block_hashes.insert(1u64, Uint256::from_bytes([0xaa; 32]));

        // 1) V1 single-input spend (300_000_000 -> 250_000_000 spark + 49_000_000 transparent + 1_000_000 fee)
        let v1_outputs = [OutputCoinData {
            address: recip_addr,
            v: 250_000_000,
            memo: "v1 spend".to_string(),
        }];
        let tx_v1 = SpendTransaction::prove(
            &params,
            &fvk,
            &sk,
            &my_inputs[..1],
            &cover_set_data,
            &cover_sets,
            1_000_000,
            49_000_000,
            &v1_outputs,
            SpendTransactionVersion::V1,
            Uint256::ZERO,
            block_hashes.clone(),
            &mut UnwrapErr(SysRng),
        )
        .unwrap();
        assert!(
            tx_v1
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // Round-trip V1 wire payload
        let mut raw_v1 = Vec::new();
        tx_v1.encode_payload(&mut raw_v1).unwrap();
        let mut cur = raw_v1.as_slice();
        let mut dec_v1 = SpendTransaction::decode_payload(
            &mut cur,
            &params,
            SpendTransactionVersion::V1,
            v1_outputs.len(),
        )
        .unwrap();
        assert_eq!(cur, b"");
        dec_v1.out_coins = tx_v1.out_coins.clone();
        dec_v1.cover_set_sizes = tx_v1.cover_set_sizes.clone();
        dec_v1.cover_set_representations = tx_v1.cover_set_representations.clone();
        dec_v1.vout = tx_v1.vout;
        assert!(
            dec_v1
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // 2) V2 multi-input spend (300M + 200M = 500M -> 200M + 290M spark + 10M fee)
        let v2_outputs = [
            OutputCoinData {
                address: recip_addr,
                v: 200_000_000,
                memo: "v2 out 1".to_string(),
            },
            OutputCoinData {
                address: sender_addr,
                v: 290_000_000,
                memo: "v2 change".to_string(),
            },
        ];
        let tx_v2 = SpendTransaction::prove(
            &params,
            &fvk,
            &sk,
            &my_inputs[1..3],
            &cover_set_data,
            &cover_sets,
            10_000_000,
            0,
            &v2_outputs,
            SpendTransactionVersion::V2,
            Uint256::ZERO,
            block_hashes,
            &mut UnwrapErr(SysRng),
        )
        .unwrap();
        assert!(
            tx_v2
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // Round-trip V2 wire payload
        let mut raw_v2 = Vec::new();
        tx_v2.encode_payload(&mut raw_v2).unwrap();
        let mut cur = raw_v2.as_slice();
        let mut dec_v2 = SpendTransaction::decode_payload(
            &mut cur,
            &params,
            SpendTransactionVersion::V2,
            v2_outputs.len(),
        )
        .unwrap();
        assert_eq!(cur, b"");
        dec_v2.out_coins = tx_v2.out_coins.clone();
        dec_v2.cover_set_sizes = tx_v2.cover_set_sizes.clone();
        dec_v2.cover_set_representations = tx_v2.cover_set_representations.clone();
        dec_v2.vout = tx_v2.vout;
        assert!(
            dec_v2
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // Batch verify disjoint V1 + V2 together!
        assert!(
            SpendTransaction::verify_batch(
                &params,
                &[dec_v1.clone(), dec_v2.clone()],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap()
        );

        // PreparedParams matches unprepared verification and proving.
        let prepared = PreparedParams::new(params.clone()).unwrap();
        assert!(
            SpendTransaction::verify_batch_prepared(
                &prepared,
                &[dec_v1.clone(), dec_v2.clone()],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap()
        );
        let tx_v2_prep = SpendTransaction::prove_prepared(
            &prepared,
            &fvk,
            &sk,
            &my_inputs[1..3],
            &cover_set_data,
            &cover_sets,
            10_000_000,
            0,
            &v2_outputs,
            SpendTransactionVersion::V2,
            Uint256::ZERO,
            dec_v2.set_id_block_hash.clone(),
            &mut UnwrapErr(SysRng),
        )
        .unwrap();
        assert!(
            tx_v2_prep
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );
        assert!(
            tx_v2_prep
                .verify_prepared(&prepared, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // Duplicate linking tag across a batch must fail verification.
        assert!(
            !SpendTransaction::verify_batch(
                &params,
                &[dec_v1.clone(), dec_v1.clone()],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap()
        );

        // Output coin with CoinType::Mint in a V2 spend tx must fail verification.
        let mut bad_out = dec_v2.clone();
        bad_out.out_coins[0].coin_type = CoinType::Mint;
        assert!(
            !bad_out
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // Duplicate output coin (same coin hash) and fee/vout > MAX_MONEY must fail.
        let mut dup_coin = dec_v2.clone();
        dup_coin.out_coins[1] = dup_coin.out_coins[0].clone();
        assert!(
            !dup_coin
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        let mut huge_fee = dec_v2.clone();
        huge_fee.fee = crate::primitives::MAX_MONEY + 1;
        assert!(
            !huge_fee
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        let mut huge_vout = dec_v2.clone();
        huge_vout.vout = crate::primitives::MAX_MONEY + 1;
        assert!(
            !huge_vout
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );

        // Identity balance statement must return Ok(false) and be isolated by blame bisection
        // instead of aborting the batch with Err.
        let mut id_bal = dec_v2.clone();
        id_bal.c1[0] = id_bal.out_coins[0].c
            + id_bal.out_coins[1].c
            + params.g * SparkScalar::from_u64(id_bal.fee + id_bal.vout)
            + (-id_bal.c1[1]);
        assert!(
            !id_bal
                .verify(&params, &cover_sets, true, &mut UnwrapErr(SysRng))
                .unwrap()
        );
        assert_eq!(
            SpendTransaction::verify_batch_with_blame(
                &params,
                &[dec_v1.clone(), id_bal],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap(),
            vec![1]
        );

        // Unified verify_batch_with_blame: valid batch -> empty; tampered or duplicate -> exact culprits.
        assert_eq!(
            SpendTransaction::verify_batch_with_blame(
                &params,
                &[dec_v1.clone(), dec_v2.clone()],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap(),
            Vec::<usize>::new()
        );

        let mut bad_grootle = dec_v2.clone();
        bad_grootle.grootle_proofs[0].z += SparkScalar::ONE;
        assert_eq!(
            SpendTransaction::verify_batch_with_blame(
                &params,
                &[dec_v1.clone(), bad_grootle],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap(),
            vec![1]
        );

        let mut bad_chaum = dec_v2.clone();
        bad_chaum.chaum_proof_v2.t1[0] += SparkScalar::ONE;
        assert_eq!(
            SpendTransaction::verify_batch_with_blame(
                &params,
                &[bad_chaum, dec_v1.clone()],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap(),
            vec![0]
        );

        // Duplicate linking tag across valid txs blames index 1.
        assert_eq!(
            SpendTransaction::verify_batch_with_blame(
                &params,
                &[dec_v1.clone(), dec_v1.clone()],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap(),
            vec![1]
        );

        // Cross-half duplicate linking tag with an unrelated invalid proof in the right half
        // MUST blame BOTH the duplicate (index 2) AND the invalid proof (index 3)!
        let mut bad_right = dec_v2.clone();
        bad_right.chaum_proof_v2.t1[0] += SparkScalar::ONE;
        assert_eq!(
            SpendTransaction::verify_batch_with_blame(
                &params,
                &[dec_v1.clone(), dec_v2.clone(), dec_v1, bad_right],
                &cover_sets,
                true,
                &mut UnwrapErr(SysRng)
            )
            .unwrap(),
            vec![2, 3]
        );
    }
}
