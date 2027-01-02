//! Multi-key Schnorr proof of knowledge (`src/libspark/schnorr.cpp` & `schnorr_proof.h`).

use alloc::vec::Vec;

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};
use rand_core::CryptoRng;
use zeroize::Zeroize;

use crate::spark::error::SparkError;
use crate::spark::group::{SparkPoint, UnifiedMsmAccum};
use crate::spark::scalar::SparkScalar;
use crate::spark::transcript::{LABEL_TRANSCRIPT_SCHNORR, Transcript};

/// Spark Schnorr proof (`spark::SchnorrProof`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchnorrProof {
    /// Nonce commitment `A = r * G`.
    pub a: SparkPoint,
    /// Response scalar `t = r - sum_i (y_i * c^(i+1))`.
    pub t: SparkScalar,
}

impl Encodable for SchnorrProof {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.a.consensus_encode(writer)?;
        n += self.t.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for SchnorrProof {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let a = SparkPoint::consensus_decode(reader)?;
        let t = SparkScalar::consensus_decode(reader)?;
        Ok(Self { a, t })
    }
}

/// Prover/verifier for aggregated Schnorr proofs over generator `g`.
#[derive(Debug, Clone, Copy)]
pub struct Schnorr {
    /// Base generator `G`.
    pub g: SparkPoint,
}

impl Schnorr {
    /// Creates a Schnorr prover/verifier with generator `g`.
    #[inline]
    pub const fn new(g: SparkPoint) -> Self {
        Self { g }
    }

    fn challenge(&self, ys: &[SparkPoint], a: SparkPoint) -> SparkScalar {
        let mut t = Transcript::new(LABEL_TRANSCRIPT_SCHNORR);
        t.add_point("G", &self.g);
        t.add_points("Y", ys);
        t.add_point("A", &a);
        t.challenge("c")
    }

    /// Proves knowledge of `y` such that `y * G == Y`.
    pub fn prove_single(
        &self,
        y: SparkScalar,
        y_point: SparkPoint,
        rng: &mut impl CryptoRng,
    ) -> Result<SchnorrProof, SparkError> {
        self.prove(&[y], &[y_point], rng)
    }

    /// Proves knowledge of `ys[i]` such that `ys[i] * G == y_points[i]` for all `i`.
    pub fn prove(
        &self,
        ys: &[SparkScalar],
        y_points: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<SchnorrProof, SparkError> {
        if self.g.is_identity() {
            return Err(SparkError::InvalidProof("Schnorr generator is identity"));
        }
        if ys.is_empty() || ys.len() != y_points.len() {
            return Err(SparkError::InvalidProof(
                "mismatched Schnorr statement sizes",
            ));
        }
        for (&y, &yp) in ys.iter().zip(y_points.iter()) {
            if yp.is_identity() || self.g * y != yp {
                return Err(SparkError::InvalidProof("invalid Schnorr witness"));
            }
        }
        self.prove_prechecked(ys, y_points, rng)
    }

    /// Proves knowledge of `ys[i]` assuming the caller already constructed `y_points[i] = self.g * ys[i]`.
    pub(crate) fn prove_prechecked(
        &self,
        ys: &[SparkScalar],
        y_points: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<SchnorrProof, SparkError> {
        if self.g.is_identity() || ys.is_empty() || ys.len() != y_points.len() {
            return Err(SparkError::InvalidProof(
                "invalid Schnorr generator or statement sizes",
            ));
        }
        let mut r = SparkScalar::random(rng);
        let a = self.g * r;
        let c = self.challenge(y_points, a);

        let mut c_power = c;
        let mut t = r;
        r.zeroize();

        for &y in ys {
            if c_power.is_zero() {
                return Err(SparkError::InvalidProof(
                    "unexpected zero Schnorr challenge",
                ));
            }
            t += (-y) * c_power;
            c_power *= c;
        }

        Ok(SchnorrProof { a, t })
    }

    /// Verifies a single-key Schnorr proof.
    pub fn verify_single(
        &self,
        y_point: SparkPoint,
        proof: &SchnorrProof,
    ) -> Result<bool, SparkError> {
        self.verify(&[y_point], proof)
    }

    /// Verifies an aggregated Schnorr proof (`t*G - A + sum_i (c^(i+1) * Y_i) == 0`).
    pub fn verify(
        &self,
        y_points: &[SparkPoint],
        proof: &SchnorrProof,
    ) -> Result<bool, SparkError> {
        if self.g.is_identity() || y_points.is_empty() {
            return Err(SparkError::InvalidProof(
                "empty Schnorr statement or identity generator",
            ));
        }
        for yp in y_points {
            if yp.is_identity() {
                return Err(SparkError::InvalidProof(
                    "Schnorr statement contains identity",
                ));
            }
        }

        let c = self.challenge(y_points, proof.a);
        if y_points.len() == 1 {
            if c.is_zero() {
                return Err(SparkError::InvalidProof(
                    "unexpected zero Schnorr challenge",
                ));
            }
            return Ok(SparkPoint::lincomb2_vartime(self.g, proof.t, y_points[0], c) == proof.a);
        }

        let mut points = Vec::with_capacity(y_points.len() + 1);
        let mut scalars = Vec::with_capacity(y_points.len() + 1);
        points.push(self.g);
        scalars.push(proof.t);

        let mut c_power = c;
        for &yp in y_points {
            if c_power.is_zero() {
                return Err(SparkError::InvalidProof(
                    "unexpected zero Schnorr challenge",
                ));
            }
            points.push(yp);
            scalars.push(c_power);
            c_power *= c;
        }

        Ok(SparkPoint::multi_exp_vartime(&points, &scalars) == proof.a)
    }

    /// Accumulates a weighted Schnorr verification equation
    /// `weight * (t*G - A + sum_i c^(i+1) * Y_i) == 0` into `accum`, folding the base
    /// generator scalar into `g_acc`.
    pub(crate) fn accumulate(
        &self,
        y_points: &[SparkPoint],
        proof: &SchnorrProof,
        weight: SparkScalar,
        g_acc: &mut SparkScalar,
        accum: &mut UnifiedMsmAccum,
    ) -> Result<(), SparkError> {
        if self.g.is_identity() || y_points.is_empty() {
            return Err(SparkError::InvalidProof(
                "empty Schnorr statement or identity generator",
            ));
        }
        for yp in y_points {
            if yp.is_identity() {
                return Err(SparkError::InvalidProof(
                    "Schnorr statement contains identity",
                ));
            }
        }

        let c = self.challenge(y_points, proof.a);
        *g_acc += weight * proof.t;
        accum.push_point(proof.a, -weight);

        let mut c_power = c;
        for &yp in y_points {
            if c_power.is_zero() {
                return Err(SparkError::InvalidProof(
                    "unexpected zero Schnorr challenge",
                ));
            }
            accum.push_point(yp, weight * c_power);
            c_power *= c;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;

    #[test]
    fn schnorr_single_and_multi_roundtrip() {
        let s = Schnorr::new(SparkPoint::GENERATOR);
        let y1 = SparkScalar::from_u64(11);
        let y2 = SparkScalar::from_u64(22);
        let p1 = s.g * y1;
        let p2 = s.g * y2;

        let proof = s
            .prove(&[y1, y2], &[p1, p2], &mut UnwrapErr(SysRng))
            .unwrap();
        assert!(s.verify(&[p1, p2], &proof).unwrap());
        assert!(!s.verify(&[p2, p1], &proof).unwrap());
    }
}
