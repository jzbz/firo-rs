//! Spark protocol public parameters and generator sets (`src/libspark/params.cpp`).

use alloc::format;
use alloc::vec::Vec;

use crate::error::SparkError;
use crate::group::SparkPoint;
use crate::hash::hash_generator;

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
        if n_grootle < 2 || m_grootle < 3 {
            return Err(SparkError::InvalidProof("invalid Grootle parameters"));
        }
        let f = hash_generator("F");
        let g = SparkPoint::GENERATOR;
        let h = hash_generator("H");
        let u = hash_generator("U");

        let range_len = 64 * max_m_range;
        let mut g_range = Vec::with_capacity(range_len);
        let mut h_range = Vec::with_capacity(range_len);
        for i in 0..range_len {
            g_range.push(hash_generator(&format!("G_RANGE {i}")));
            h_range.push(hash_generator(&format!("H_RANGE {i}")));
        }

        let grootle_len = n_grootle * m_grootle;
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
        self.n_grootle.pow(self.m_grootle as u32)
    }
}
