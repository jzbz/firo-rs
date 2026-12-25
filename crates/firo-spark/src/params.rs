//! Spark protocol public parameters and generator sets (`src/libspark/params.cpp`).

use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use crate::bpplus::BpPlusRef;
use crate::error::SparkError;
use crate::grootle::GrootleRef;
use crate::group::SparkPoint;
use crate::hash::hash_generator;
use crate::transcript::Transcript;

/// Upper bound on generator vector lengths (`64 * max_m_range` and
/// `n_grootle * m_grootle`) accepted by [`Params::new`] (deployed mainnet uses
/// `1024` range generators and `40` Grootle generators).
pub const MAX_SPARK_GENERATORS: usize = 16_384;

/// Spark protocol public parameters and precomputed domain-separated generators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    /// Global generator `F` (`hash_generator("F")`).
    pub f: SparkPoint,
    /// Standard secp256k1 base generator `G`.
    pub g: SparkPoint,
    /// Global generator `H` (`hash_generator("H")`).
    pub h: SparkPoint,
    /// Global generator `U` (`hash_generator("U")`).
    pub u: SparkPoint,
    /// Maximum unpadded memo length in bytes (`31` -> 32 bytes with length prefix).
    pub memo_bytes: usize,
    /// Maximum number of aggregated 64-bit range proofs per Bulletproofs+ instance (`16`).
    pub max_m_range: usize,
    /// Bulletproofs+ `G_range` generators (`64 * max_m_range`).
    pub g_range: Vec<SparkPoint>,
    /// Bulletproofs+ `H_range` generators (`64 * max_m_range`).
    pub h_range: Vec<SparkPoint>,
    /// Grootle radix `n` (`8` deployed, `2` test).
    pub n_grootle: usize,
    /// Grootle exponent `m` (`5` deployed -> anonymity set `8^5 = 32768`; `4` test -> `16`).
    pub m_grootle: usize,
    /// Grootle `G_grootle` generators (`n * m`).
    pub g_grootle: Vec<SparkPoint>,
    /// Grootle `H_grootle` generators (`n * m`).
    pub h_grootle: Vec<SparkPoint>,
}

impl Params {
    /// Constructs Spark parameters with explicit dimensions (matches `Params::Params`).
    pub fn new(
        memo_bytes: usize,
        max_m_range: usize,
        n_grootle: usize,
        m_grootle: usize,
    ) -> Result<Self, SparkError> {
        if memo_bytes > 251 {
            return Err(SparkError::InvalidCoin("memo_bytes exceeds 251"));
        }
        if max_m_range == 0 {
            return Err(SparkError::InvalidProof("max_m_range must be non-zero"));
        }
        if n_grootle < 2 || m_grootle < 3 {
            return Err(SparkError::InvalidProof("invalid Grootle parameters"));
        }
        let range_len = 64usize
            .checked_mul(max_m_range)
            .ok_or(SparkError::InvalidProof("range generator count overflow"))?;
        if range_len > MAX_SPARK_GENERATORS {
            return Err(SparkError::InvalidProof(
                "range generator count exceeds MAX_SPARK_GENERATORS",
            ));
        }
        let grootle_len = n_grootle
            .checked_mul(m_grootle)
            .ok_or(SparkError::InvalidProof("Grootle generator count overflow"))?;
        if grootle_len > MAX_SPARK_GENERATORS {
            return Err(SparkError::InvalidProof(
                "Grootle generator count exceeds MAX_SPARK_GENERATORS",
            ));
        }
        let m_u32 = u32::try_from(m_grootle)
            .map_err(|_| SparkError::InvalidProof("Grootle exponent overflow"))?;
        n_grootle
            .checked_pow(m_u32)
            .ok_or(SparkError::InvalidProof("Grootle cover set size overflow"))?;

        let f = hash_generator("F");
        let g = SparkPoint::GENERATOR;
        let h = hash_generator("H");
        let u = hash_generator("U");

        let mut g_range = Vec::with_capacity(range_len);
        let mut h_range = Vec::with_capacity(range_len);
        for i in 0..range_len {
            g_range.push(hash_generator(&format!("G_RANGE {i}")));
            h_range.push(hash_generator(&format!("H_RANGE {i}")));
        }

        let mut g_grootle = Vec::with_capacity(grootle_len);
        let mut h_grootle = Vec::with_capacity(grootle_len);
        for i in 0..grootle_len {
            g_grootle.push(hash_generator(&format!("G_GROOTLE {i}")));
            h_grootle.push(hash_generator(&format!("H_GROOTLE {i}")));
        }

        Ok(Self {
            f,
            g,
            h,
            u,
            memo_bytes,
            max_m_range,
            g_range,
            h_range,
            n_grootle,
            m_grootle,
            g_grootle,
            h_grootle,
        })
    }

    /// Deployed mainnet/testnet Spark parameters (`memo_bytes=31, max_m_range=16, n=8, m=5`).
    pub fn default_params() -> Self {
        Self::new(31, 16, 8, 5).expect("valid default Spark params")
    }

    /// Compact test Spark parameters matching `Params::get_test()` (`memo_bytes=31, max_m_range=16, n=2, m=4`).
    pub fn test_params() -> Self {
        Self::new(31, 16, 2, 4).expect("valid test Spark params")
    }

    /// Maximum cover-set size (`n_grootle^m_grootle`, i.e. 32,768 deployed).
    #[inline]
    pub fn max_cover_set_size(&self) -> usize {
        let exp = u32::try_from(self.m_grootle).unwrap_or(u32::MAX);
        self.n_grootle.saturating_pow(exp)
    }

    /// Precomputes immutable Bulletproofs+ and Grootle generator base transcripts from this
    /// parameter set so repeated spend proving/verification avoids re-normalizing and
    /// re-hashing all fixed generators on every call.
    pub fn prepare(&self) -> Result<PreparedParams, SparkError> {
        PreparedParams::new(self.clone())
    }
}

/// Immutable wrapper around [`Params`] carrying pre-hashed Bulletproofs+ and Grootle
/// generator base transcripts.
///
/// Use [`PreparedParams`] with [`crate::SpendTransaction::prove_prepared`],
/// [`crate::SpendTransaction::verify_prepared`], and
/// [`crate::SpendTransaction::verify_batch_prepared`] to avoid re-normalizing and
/// SHA-512-hashing all 2,128 deployed generators on every call.
#[derive(Clone)]
pub struct PreparedParams {
    params: Params,
    bpplus_base_tr: Transcript,
    grootle_base_tr: Transcript,
}

impl fmt::Debug for PreparedParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedParams")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl PreparedParams {
    /// Validates `params` and precomputes its Bulletproofs+ and Grootle generator transcripts.
    pub fn new(params: Params) -> Result<Self, SparkError> {
        let bp = BpPlusRef::new(params.g, params.h, &params.g_range, &params.h_range, 64)?;
        let grootle = GrootleRef::new(
            params.h,
            &params.g_grootle,
            &params.h_grootle,
            params.n_grootle,
            params.m_grootle,
        )?;
        let bpplus_base_tr = bp.base_transcript();
        let grootle_base_tr = grootle.base_transcript();
        Ok(Self {
            params,
            bpplus_base_tr,
            grootle_base_tr,
        })
    }

    /// Deployed mainnet/testnet Spark parameters with precomputed generator transcripts.
    pub fn default_params() -> Self {
        Self::new(Params::default_params()).expect("valid default Spark params")
    }

    /// Compact test Spark parameters with precomputed generator transcripts.
    pub fn test_params() -> Self {
        Self::new(Params::test_params()).expect("valid test Spark params")
    }

    /// Returns a shared reference to the underlying [`Params`].
    #[inline]
    pub fn params(&self) -> &Params {
        &self.params
    }

    #[inline]
    pub(crate) fn bpplus_base_transcript(&self) -> &Transcript {
        &self.bpplus_base_tr
    }

    #[inline]
    pub(crate) fn grootle_base_transcript(&self) -> &Transcript {
        &self.grootle_base_tr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_new_rejects_invalid_memo_range_and_overflowing_dimensions() {
        // memo_bytes > 251 breaks 1-byte CompactSize and u8 length prefix in Coin.
        assert!(Params::new(252, 1, 2, 3).is_err());
        assert!(Params::new(260, 1, 2, 3).is_err());
        // max_m_range == 0 cannot prove any range.
        assert!(Params::new(31, 0, 2, 3).is_err());
        // Overflowing 64 * max_m_range, n * m, or n^m must return Err instead of panicking.
        assert!(Params::new(31, usize::MAX, 2, 3).is_err());
        assert!(Params::new(31, 1, usize::MAX, 3).is_err());
        assert!(Params::new(31, 1, 2, 100).is_err());
        // Oversized generator counts beyond MAX_SPARK_GENERATORS are rejected before allocating.
        assert!(Params::new(31, (MAX_SPARK_GENERATORS / 64) + 1, 2, 3).is_err());
        assert!(Params::new(31, 1, MAX_SPARK_GENERATORS, 3).is_err());
        // Boundary valid memo_bytes = 251 still works.
        assert!(Params::new(251, 1, 2, 3).is_ok());
    }
}
