//! Spark protocol public parameters and generator sets (`src/libspark/params.cpp`).

use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use k256::AffinePoint;

use crate::spark::bpplus::BpPlusRef;
use crate::spark::error::SparkError;
use crate::spark::grootle::GrootleRef;
use crate::spark::group::SparkPoint;
use crate::spark::hash::hash_generator;
use crate::spark::scalar::SparkScalar;
use crate::spark::transcript::{LABEL_TRANSCRIPT_BPPLUS, LABEL_TRANSCRIPT_GROOTLE, Transcript};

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
        #[cfg(feature = "std")]
        {
            PreparedParams::default_cached().params().clone()
        }
        #[cfg(not(feature = "std"))]
        {
            Self::new(31, 16, 8, 5).expect("valid default Spark params")
        }
    }

    /// Compact test Spark parameters matching `Params::get_test()` (`memo_bytes=31, max_m_range=16, n=2, m=4`).
    pub fn test_params() -> Self {
        Self::new(31, 16, 2, 4).expect("valid test Spark params")
    }

    /// Lightweight Spark parameters initializing only the four global generators
    /// (`F`, `G`, `H`, `U`) with `memo_bytes = 31` and empty Bulletproofs+/Grootle
    /// generator tables.
    ///
    /// Suitable for resource-constrained hardware signers performing key/address
    /// derivation, coin identification/recovery, Spark mints, ownership proofs,
    /// and split Spark V2 Chaum proofs without allocating 2,128 range/Grootle
    /// generators. Passing these minimal parameters to full Bulletproofs+ or
    /// Grootle proving/verification fails cleanly with [`SparkError::InvalidProof`].
    pub fn minimal() -> Self {
        Self {
            f: hash_generator("F"),
            g: SparkPoint::GENERATOR,
            h: hash_generator("H"),
            u: hash_generator("U"),
            memo_bytes: 31,
            max_m_range: 16,
            g_range: Vec::new(),
            h_range: Vec::new(),
            n_grootle: 8,
            m_grootle: 5,
            g_grootle: Vec::new(),
            h_grootle: Vec::new(),
        }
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
/// generator base transcripts as well as pre-normalized affine generators.
///
/// Use [`PreparedParams`] with [`crate::spark::SpendTransaction::prove_prepared`],
/// [`crate::spark::SpendTransaction::verify_prepared`], and
/// [`crate::spark::SpendTransaction::verify_batch_prepared`] to avoid re-normalizing and
/// SHA-512-hashing all 2,128 deployed generators on every call.
#[derive(Clone)]
pub struct PreparedParams {
    params: Params,
    bpplus_base_tr: Transcript,
    grootle_base_tr: Transcript,
    f_aff: AffinePoint,
    g_aff: AffinePoint,
    h_aff: AffinePoint,
    u_aff: AffinePoint,
    g_range_aff: Vec<AffinePoint>,
    h_range_aff: Vec<AffinePoint>,
    g_grootle_aff: Vec<AffinePoint>,
    h_grootle_aff: Vec<AffinePoint>,
}

impl fmt::Debug for PreparedParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedParams")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

impl PreparedParams {
    /// Validates `params` and precomputes its Bulletproofs+ and Grootle generator transcripts
    /// along with pre-normalized affine generators.
    pub fn new(params: Params) -> Result<Self, SparkError> {
        let _ = BpPlusRef::new(params.g, params.h, &params.g_range, &params.h_range, 64)?;
        let _ = GrootleRef::new(
            params.h,
            &params.g_grootle,
            &params.h_grootle,
            params.n_grootle,
            params.m_grootle,
        )?;

        let globals =
            SparkPoint::batch_to_affine_vartime(&[params.f, params.g, params.h, params.u]);
        let (f_aff, g_aff, h_aff, u_aff) = (globals[0], globals[1], globals[2], globals[3]);
        let g_range_aff = SparkPoint::batch_to_affine_vartime(&params.g_range);
        let h_range_aff = SparkPoint::batch_to_affine_vartime(&params.h_range);
        let g_grootle_aff = SparkPoint::batch_to_affine_vartime(&params.g_grootle);
        let h_grootle_aff = SparkPoint::batch_to_affine_vartime(&params.h_grootle);

        // Build base transcripts directly from the pre-normalized affine generators.
        let mut bpplus_base_tr = Transcript::new(LABEL_TRANSCRIPT_BPPLUS);
        bpplus_base_tr.add_affine_point("G", &g_aff);
        bpplus_base_tr.add_affine_point("H", &h_aff);
        bpplus_base_tr.add_affine_points("Gi", &g_range_aff);
        bpplus_base_tr.add_affine_points("Hi", &h_range_aff);
        bpplus_base_tr.add_scalar("N", &SparkScalar::from_usize(64));

        let mut grootle_base_tr = Transcript::new(LABEL_TRANSCRIPT_GROOTLE);
        grootle_base_tr.add_affine_point("H", &h_aff);
        grootle_base_tr.add_affine_points("Gi", &g_grootle_aff);
        grootle_base_tr.add_affine_points("Hi", &h_grootle_aff);
        grootle_base_tr.add_scalar("n", &SparkScalar::from_usize(params.n_grootle));
        grootle_base_tr.add_scalar("m", &SparkScalar::from_usize(params.m_grootle));

        Ok(Self {
            params,
            bpplus_base_tr,
            grootle_base_tr,
            f_aff,
            g_aff,
            h_aff,
            u_aff,
            g_range_aff,
            h_range_aff,
            g_grootle_aff,
            h_grootle_aff,
        })
    }

    /// Returns a process-wide lazily initialized [`PreparedParams`] for the deployed
    /// mainnet/testnet parameters (`memo_bytes=31, max_m_range=16, n=8, m=5`).
    ///
    /// Constructing Spark parameters hashes 2,131 secp256k1 generators and pre-hashes both
    /// protocol transcripts; sharing this instance eliminates that cost across wallets and
    /// repeated verification calls.
    #[cfg(feature = "std")]
    pub fn default_cached() -> &'static Self {
        static DEFAULT: std::sync::OnceLock<PreparedParams> = std::sync::OnceLock::new();
        DEFAULT.get_or_init(|| {
            Self::new(Params::new(31, 16, 8, 5).expect("valid default Spark params"))
                .expect("valid default Spark params")
        })
    }

    /// Returns the cached default [`PreparedParams`] when `params` matches the standard
    /// deployed parameter set (`memo_bytes=31, max_m_range=16, n=8, m=5`) with populated
    /// generator tables, without initializing the cache for [`Params::minimal`] or test
    /// dimensions.
    #[cfg(feature = "std")]
    pub(crate) fn match_default_cached(params: &Params) -> Option<&'static Self> {
        const DEFAULT_RANGE_LEN: usize = 64 * 16;
        const DEFAULT_GROOTLE_LEN: usize = 8 * 5;
        if params.memo_bytes == 31
            && params.max_m_range == 16
            && params.n_grootle == 8
            && params.m_grootle == 5
            && params.g_range.len() == DEFAULT_RANGE_LEN
            && params.h_range.len() == DEFAULT_RANGE_LEN
            && params.g_grootle.len() == DEFAULT_GROOTLE_LEN
            && params.h_grootle.len() == DEFAULT_GROOTLE_LEN
        {
            let cached = Self::default_cached();
            if core::ptr::eq(params, &raw const cached.params) || &cached.params == params {
                return Some(cached);
            }
        }
        None
    }

    /// Deployed mainnet/testnet Spark parameters with precomputed generator transcripts.
    pub fn default_params() -> Self {
        #[cfg(feature = "std")]
        {
            Self::default_cached().clone()
        }
        #[cfg(not(feature = "std"))]
        {
            Self::new(Params::default_params()).expect("valid default Spark params")
        }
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

    #[inline]
    pub(crate) const fn f_aff(&self) -> AffinePoint {
        self.f_aff
    }

    #[inline]
    pub(crate) const fn g_aff(&self) -> AffinePoint {
        self.g_aff
    }

    #[inline]
    pub(crate) const fn h_aff(&self) -> AffinePoint {
        self.h_aff
    }

    #[inline]
    pub(crate) const fn u_aff(&self) -> AffinePoint {
        self.u_aff
    }

    #[inline]
    pub(crate) fn g_range_aff(&self) -> &[AffinePoint] {
        &self.g_range_aff
    }

    #[inline]
    pub(crate) fn h_range_aff(&self) -> &[AffinePoint] {
        &self.h_range_aff
    }

    #[inline]
    pub(crate) fn g_grootle_aff(&self) -> &[AffinePoint] {
        &self.g_grootle_aff
    }

    #[inline]
    pub(crate) fn h_grootle_aff(&self) -> &[AffinePoint] {
        &self.h_grootle_aff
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
