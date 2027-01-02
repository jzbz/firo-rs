//! Chaum-Pedersen zero-knowledge proofs (v1 historical & v2 componentwise)
//! matching `src/libspark/chaum.cpp` and `chaum_proof.h`.

use alloc::vec;
use alloc::vec::Vec;

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write, encode_vec};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::spark::decode_bounded_vec;
use crate::spark::error::SparkError;
use crate::spark::group::{SparkPoint, UnifiedMsmAccum};
use crate::spark::scalar::SparkScalar;
use crate::spark::spend::MAX_V1_SPEND_INPUTS;
use crate::spark::transcript::{LABEL_TRANSCRIPT_CHAUM, LABEL_TRANSCRIPT_CHAUM_V2, Transcript};

/// Maximum number of inputs allowed in a Chaum v2 proof (`MAX_CHAUM_V2_INPUTS = 100`).
pub const MAX_CHAUM_V2_INPUTS: usize = 100;

/// Historical deployed Chaum-Pedersen proof (`ChaumProofV1`, used by `TRANSACTION_SPARK`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChaumProofV1 {
    /// Aggregated first commitment `A1`.
    pub a1: SparkPoint,
    /// Per-input second commitments `A2`.
    pub a2: Vec<SparkPoint>,
    /// Per-input serial responses `t1`.
    pub t1: Vec<SparkScalar>,
    /// Aggregated key response `t2`.
    pub t2: SparkScalar,
    /// Aggregated blinding response `t3`.
    pub t3: SparkScalar,
}

impl Encodable for ChaumProofV1 {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.a1.consensus_encode(writer)?;
        n += encode_vec(&self.a2, writer)?;
        n += encode_vec(&self.t1, writer)?;
        n += self.t2.consensus_encode(writer)?;
        n += self.t3.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for ChaumProofV1 {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let a1 = SparkPoint::consensus_decode(reader)?;
        let a2 = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
        let t1 = decode_bounded_vec(reader, MAX_V1_SPEND_INPUTS)?;
        let t2 = SparkScalar::consensus_decode(reader)?;
        let t3 = SparkScalar::consensus_decode(reader)?;
        Ok(Self { a1, a2, t1, t2, t3 })
    }
}

/// Componentwise Chaum-Pedersen v2 proof (`ChaumProofV2`, used by `TRANSACTION_SPARK_V2`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChaumProofV2 {
    /// Per-input commitments `A1[i] = r[i]*F + s[i]*G + t[i]*H`.
    pub a1: Vec<SparkPoint>,
    /// Per-input commitments `A2[i] = r[i]*T[i] + s[i]*G`.
    pub a2: Vec<SparkPoint>,
    /// Per-input responses `t1[i] = r[i] + c*x[i]`.
    pub t1: Vec<SparkScalar>,
    /// Per-input responses `t2[i] = s[i] + c*y[i]`.
    pub t2: Vec<SparkScalar>,
    /// Per-input responses `t3[i] = t[i] + c*z[i]`.
    pub t3: Vec<SparkScalar>,
}

impl Encodable for ChaumProofV2 {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = encode_vec(&self.a1, writer)?;
        n += encode_vec(&self.a2, writer)?;
        n += encode_vec(&self.t1, writer)?;
        n += encode_vec(&self.t2, writer)?;
        n += encode_vec(&self.t3, writer)?;
        Ok(n)
    }
}

impl Decodable for ChaumProofV2 {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let a1 = decode_bounded_vec(reader, MAX_CHAUM_V2_INPUTS)?;
        let a2 = decode_bounded_vec(reader, MAX_CHAUM_V2_INPUTS)?;
        let t1 = decode_bounded_vec(reader, MAX_CHAUM_V2_INPUTS)?;
        let t2 = decode_bounded_vec(reader, MAX_CHAUM_V2_INPUTS)?;
        let t3 = decode_bounded_vec(reader, MAX_CHAUM_V2_INPUTS)?;
        Ok(Self { a1, a2, t1, t2, t3 })
    }
}

/// Additional transcript context bound into [`ChaumProofV2`] challenges (`ChaumV2Context`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChaumV2Context {
    /// Consensus-serialized cover-set references.
    pub serialized_cover_set_references: Vec<u8>,
    /// Consensus-serialized output coins (one byte vector per output coin).
    pub serialized_outputs: Vec<Vec<u8>>,
    /// Transaction fee in satoshis.
    pub fee: u64,
    /// Transparent output value in satoshis.
    pub transparent_value: u64,
    /// 32-byte extension commitment (all zeros if unused).
    pub extension_commitment: [u8; 32],
}

/// Chaum-Pedersen prover and verifier over generators `(F, G, H, U)`.
#[derive(Debug, Clone, Copy)]
pub struct Chaum {
    /// Generator `F`.
    pub f: SparkPoint,
    /// Generator `G`.
    pub g: SparkPoint,
    /// Generator `H`.
    pub h: SparkPoint,
    /// Generator `U`.
    pub u: SparkPoint,
}

impl Chaum {
    /// Creates a new Chaum prover/verifier with generators `(f, g, h, u)`.
    #[inline]
    pub const fn new(f: SparkPoint, g: SparkPoint, h: SparkPoint, u: SparkPoint) -> Self {
        Self { f, g, h, u }
    }

    #[inline]
    fn has_identity_generator(&self) -> bool {
        self.f.is_identity() || self.g.is_identity() || self.h.is_identity() || self.u.is_identity()
    }

    fn challenge_v1(
        &self,
        mu: SparkScalar,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        a1: SparkPoint,
        a2: &[SparkPoint],
    ) -> SparkScalar {
        let mut tr = Transcript::new(LABEL_TRANSCRIPT_CHAUM);
        tr.add_point("F", &self.f);
        tr.add_point("G", &self.g);
        tr.add_point("H", &self.h);
        tr.add_point("U", &self.u);
        tr.add_scalar("mu", &mu);
        tr.add_points("S", s_pts);
        tr.add_points("T", t_pts);
        tr.add_point("A1", &a1);
        tr.add_points("A2", a2);
        tr.challenge("c")
    }

    /// Generates a historical [`ChaumProofV1`] (`Chaum::prove_v1`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove_v1(
        &self,
        mu: SparkScalar,
        xs: &[SparkScalar],
        ys: &[SparkScalar],
        zs: &[SparkScalar],
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<ChaumProofV1, SparkError> {
        if self.has_identity_generator() {
            return Err(SparkError::InvalidProof("Chaum generator is identity"));
        }
        let n = xs.len();
        if n == 0 || ys.len() != n || zs.len() != n || s_pts.len() != n || t_pts.len() != n {
            return Err(SparkError::InvalidProof("bad Chaum v1 statement sizes"));
        }
        for i in 0..n {
            let g_y = self.g * ys[i];
            if self.f * xs[i] + g_y + self.h * zs[i] != s_pts[i] || t_pts[i] * xs[i] + g_y != self.u
            {
                return Err(SparkError::InvalidProof("invalid Chaum v1 witness"));
            }
        }

        let r =
            zeroize::Zeroizing::new((0..n).map(|_| SparkScalar::random(rng)).collect::<Vec<_>>());
        let s =
            zeroize::Zeroizing::new((0..n).map(|_| SparkScalar::random(rng)).collect::<Vec<_>>());
        let t = zeroize::Zeroizing::new(SparkScalar::random(rng));

        let mut a1 = self.h * *t;
        let mut a2 = Vec::with_capacity(n);
        for i in 0..n {
            let g_s = self.g * s[i];
            a1 += self.f * r[i] + g_s;
            a2.push(t_pts[i] * r[i] + g_s);
        }

        let c = self.challenge_v1(mu, s_pts, t_pts, a1, &a2);
        let mut t1 = Vec::with_capacity(n);
        let mut t2 = SparkScalar::ZERO;
        let mut t3 = *t;
        let mut c_pow = c;

        for i in 0..n {
            if c_pow.is_zero() {
                return Err(SparkError::InvalidProof("unexpected zero Chaum challenge"));
            }
            t1.push(r[i] + c_pow * xs[i]);
            t2 += s[i] + c_pow * ys[i];
            t3 += c_pow * zs[i];
            c_pow *= c;
        }

        drop(r);
        drop(s);
        drop(t);

        Ok(ChaumProofV1 { a1, a2, t1, t2, t3 })
    }

    /// Verifies a historical [`ChaumProofV1`] (`Chaum::verify_v1`).
    pub fn verify_v1(
        &self,
        mu: SparkScalar,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        proof: &ChaumProofV1,
        rng: &mut impl CryptoRng,
    ) -> Result<bool, SparkError> {
        if self.has_identity_generator() {
            return Err(SparkError::InvalidProof("Chaum generator is identity"));
        }
        let n = s_pts.len();
        if n == 0 || t_pts.len() != n || proof.a2.len() != n || proof.t1.len() != n {
            return Err(SparkError::InvalidProof("bad Chaum v1 proof semantics"));
        }
        for i in 0..n {
            if s_pts[i].is_identity() || t_pts[i].is_identity() {
                return Err(SparkError::InvalidProof("Chaum v1 input contains identity"));
            }
        }

        let c = self.challenge_v1(mu, s_pts, t_pts, proof.a1, &proof.a2);
        if c.is_zero() {
            return Err(SparkError::InvalidProof("unexpected zero Chaum challenge"));
        }
        let mut c_powers = Vec::with_capacity(n);
        c_powers.push(c);
        for i in 1..n {
            let next = c_powers[i - 1] * c;
            if next.is_zero() {
                return Err(SparkError::InvalidProof("unexpected zero Chaum challenge"));
            }
            c_powers.push(next);
        }

        // Mix caller CSPRNG entropy with the proof transcript so weak/deterministic RNGs
        // cannot be predicted when constructing forged multi-equation proofs.
        let mut rng_entropy = [0u8; 32];
        rng.fill_bytes(&mut rng_entropy);
        let mut w_counter = 0u64;
        let w = loop {
            let mut wh = Sha256::new();
            wh.update(b"FIRO_CHAUM_V1_VERIFY_W");
            wh.update(rng_entropy);
            wh.update(mu.to_bytes());
            wh.update(c.to_bytes());
            wh.update(proof.a1.to_bytes());
            wh.update(proof.t2.to_bytes());
            wh.update(proof.t3.to_bytes());
            wh.update(w_counter.to_le_bytes());
            w_counter = w_counter.wrapping_add(1);
            let digest: [u8; 32] = wh.finalize().into();
            let cand = SparkScalar::from_bytes_mod_order(&digest);
            if !cand.is_zero() {
                break cand;
            }
        };
        rng_entropy.zeroize();

        let mut points = Vec::with_capacity(2 * n + 6);
        let mut scalars = Vec::with_capacity(2 * n + 6);

        let mut f_scalar = SparkScalar::ZERO;
        for &t1_i in &proof.t1 {
            f_scalar -= t1_i;
        }
        points.push(self.f);
        scalars.push(f_scalar);

        points.push(self.g);
        scalars.push(-proof.t2 - w * proof.t2);

        points.push(self.h);
        scalars.push(-proof.t3);

        let mut u_scalar = SparkScalar::ZERO;
        for &cp in &c_powers {
            u_scalar += cp;
        }
        points.push(self.u);
        scalars.push(u_scalar * w);

        points.push(proof.a1);
        scalars.push(SparkScalar::ONE);

        let mut a2_sum = proof.a2[0];
        for &pt in &proof.a2[1..] {
            a2_sum += pt;
        }
        points.push(a2_sum);
        scalars.push(w);

        for i in 0..n {
            points.push(s_pts[i]);
            scalars.push(c_powers[i]);
            points.push(t_pts[i]);
            scalars.push((-w) * proof.t1[i]);
        }

        Ok(SparkPoint::multi_exp_vartime(&points, &scalars).is_identity())
    }

    /// Accumulates a historical [`ChaumProofV1`] verification check into a unified MSM
    /// accumulator using independent weights `(w1, w2)` for equation 1 and equation 2,
    /// folding fixed generators `[F, G, H, U]` into `fixed_acc`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accumulate_v1(
        &self,
        mu: SparkScalar,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        proof: &ChaumProofV1,
        w1: SparkScalar,
        w2: SparkScalar,
        fixed_acc: &mut [SparkScalar; 4],
        accum: &mut UnifiedMsmAccum,
    ) -> Result<(), SparkError> {
        if self.has_identity_generator() {
            return Err(SparkError::InvalidProof("Chaum generator is identity"));
        }
        let n = s_pts.len();
        if n == 0 || t_pts.len() != n || proof.a2.len() != n || proof.t1.len() != n {
            return Err(SparkError::InvalidProof("bad Chaum v1 proof semantics"));
        }
        for i in 0..n {
            if s_pts[i].is_identity() || t_pts[i].is_identity() {
                return Err(SparkError::InvalidProof("Chaum v1 input contains identity"));
            }
        }

        let c = self.challenge_v1(mu, s_pts, t_pts, proof.a1, &proof.a2);
        if c.is_zero() {
            return Err(SparkError::InvalidProof("unexpected zero Chaum challenge"));
        }
        let mut c_powers = Vec::with_capacity(n);
        c_powers.push(c);
        for i in 1..n {
            let next = c_powers[i - 1] * c;
            if next.is_zero() {
                return Err(SparkError::InvalidProof("unexpected zero Chaum challenge"));
            }
            c_powers.push(next);
        }

        let mut f_scalar = SparkScalar::ZERO;
        for &t1_i in &proof.t1 {
            f_scalar -= t1_i;
        }
        fixed_acc[0] += w1 * f_scalar;
        fixed_acc[1] -= (w1 + w2) * proof.t2;
        fixed_acc[2] -= w1 * proof.t3;

        let mut u_scalar = SparkScalar::ZERO;
        for &cp in &c_powers {
            u_scalar += cp;
        }
        fixed_acc[3] += w2 * u_scalar;

        accum.push_point(proof.a1, w1);

        let mut a2_sum = proof.a2[0];
        for &pt in &proof.a2[1..] {
            a2_sum += pt;
        }
        accum.push_point(a2_sum, w2);

        for i in 0..n {
            accum.push_point(s_pts[i], w1 * c_powers[i]);
            accum.push_point(t_pts[i], (-w2) * proof.t1[i]);
        }

        Ok(())
    }

    /// Verifies a single-input v1 proof directly (`Chaum::verify_single_input`).
    pub fn verify_single_input(
        &self,
        mu: SparkScalar,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        proof: &ChaumProofV1,
    ) -> Result<bool, SparkError> {
        if self.has_identity_generator() {
            return Err(SparkError::InvalidProof("Chaum generator is identity"));
        }
        if s_pts.len() != 1 || t_pts.len() != 1 {
            return Ok(false);
        }
        if proof.a2.len() != 1
            || proof.t1.len() != 1
            || s_pts[0].is_identity()
            || t_pts[0].is_identity()
        {
            return Err(SparkError::InvalidProof("bad Chaum single-input semantics"));
        }

        let c = self.challenge_v1(mu, s_pts, t_pts, proof.a1, &proof.a2);
        if c.is_zero() {
            return Err(SparkError::InvalidProof("unexpected zero Chaum challenge"));
        }

        let g_t2 = self.g.mul_vartime(proof.t2);
        let f_t1_h_t3 = SparkPoint::lincomb2_vartime(self.f, proof.t1[0], self.h, proof.t3);
        let first_left = proof.a1 + s_pts[0].mul_vartime(c);
        if first_left != f_t1_h_t3 + g_t2 {
            return Ok(false);
        }

        let second_left = proof.a2[0] + self.u.mul_vartime(c);
        let second_right = t_pts[0].mul_vartime(proof.t1[0]) + g_t2;
        Ok(second_left == second_right)
    }

    fn challenge_v2(
        &self,
        mu: SparkScalar,
        context: &ChaumV2Context,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        a1: &[SparkPoint],
        a2: &[SparkPoint],
    ) -> SparkScalar {
        let mut tr = Transcript::new(LABEL_TRANSCRIPT_CHAUM_V2);
        tr.add_bytes("version", &[2u8]);
        tr.add_bytes("input_count", &(s_pts.len() as u64).to_le_bytes());
        tr.add_point("F", &self.f);
        tr.add_point("G", &self.g);
        tr.add_point("H", &self.h);
        tr.add_point("U", &self.u);
        tr.add_scalar("mu", &mu);
        tr.add_points("S", s_pts);
        tr.add_points("T", t_pts);
        tr.add_points("A1", a1);
        tr.add_points("A2", a2);
        tr.add_bytes(
            "cover_set_references",
            &context.serialized_cover_set_references,
        );
        tr.add_bytes_vec("outputs", &context.serialized_outputs);
        tr.add_bytes("fee", &context.fee.to_le_bytes());
        tr.add_bytes(
            "transparent_value",
            &context.transparent_value.to_le_bytes(),
        );
        tr.add_bytes("extension_commitment", &context.extension_commitment);
        tr.challenge("c")
    }

    /// Generates a componentwise [`ChaumProofV2`] (`Chaum::prove_v2`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove_v2(
        &self,
        mu: SparkScalar,
        context: &ChaumV2Context,
        xs: &[SparkScalar],
        ys: &[SparkScalar],
        zs: &[SparkScalar],
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<ChaumProofV2, SparkError> {
        if self.has_identity_generator() {
            return Err(SparkError::InvalidProof("Chaum generator is identity"));
        }
        let n = xs.len();
        if n == 0
            || n > MAX_CHAUM_V2_INPUTS
            || ys.len() != n
            || zs.len() != n
            || s_pts.len() != n
            || t_pts.len() != n
        {
            return Err(SparkError::InvalidProof("bad Chaum v2 statement sizes"));
        }
        for i in 0..n {
            if s_pts[i].is_identity() || t_pts[i].is_identity() {
                return Err(SparkError::InvalidProof("invalid Chaum v2 witness"));
            }
            let g_y = self.g * ys[i];
            if self.f * xs[i] + g_y + self.h * zs[i] != s_pts[i] || t_pts[i] * xs[i] + g_y != self.u
            {
                return Err(SparkError::InvalidProof("invalid Chaum v2 witness"));
            }
        }

        let mut r = zeroize::Zeroizing::new(vec![SparkScalar::ZERO; n]);
        let mut s = zeroize::Zeroizing::new(vec![SparkScalar::ZERO; n]);
        let mut t = zeroize::Zeroizing::new(vec![SparkScalar::ZERO; n]);
        let mut a1 = Vec::with_capacity(n);
        let mut a2 = Vec::with_capacity(n);

        for i in 0..n {
            r[i] = SparkScalar::random(rng);
            s[i] = SparkScalar::random(rng);
            t[i] = SparkScalar::random(rng);
            let g_s = self.g * s[i];
            a1.push(self.f * r[i] + g_s + self.h * t[i]);
            a2.push(t_pts[i] * r[i] + g_s);
        }

        let c = self.challenge_v2(mu, context, s_pts, t_pts, &a1, &a2);
        if c.is_zero() {
            return Err(SparkError::InvalidProof(
                "unexpected zero Chaum v2 challenge",
            ));
        }

        let mut t1 = Vec::with_capacity(n);
        let mut t2 = Vec::with_capacity(n);
        let mut t3 = Vec::with_capacity(n);
        for i in 0..n {
            t1.push(r[i] + c * xs[i]);
            t2.push(s[i] + c * ys[i]);
            t3.push(t[i] + c * zs[i]);
        }

        drop(r);
        drop(s);
        drop(t);

        Ok(ChaumProofV2 { a1, a2, t1, t2, t3 })
    }

    /// Verifies a componentwise [`ChaumProofV2`] (`Chaum::verify_v2`).
    pub fn verify_v2(
        &self,
        mu: SparkScalar,
        context: &ChaumV2Context,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        proof: &ChaumProofV2,
    ) -> bool {
        if self.has_identity_generator() {
            return false;
        }
        let n = s_pts.len();
        if n == 0
            || n > MAX_CHAUM_V2_INPUTS
            || t_pts.len() != n
            || proof.a1.len() != n
            || proof.a2.len() != n
            || proof.t1.len() != n
            || proof.t2.len() != n
            || proof.t3.len() != n
        {
            return false;
        }
        for i in 0..n {
            if s_pts[i].is_identity()
                || t_pts[i].is_identity()
                || proof.a1[i].is_identity()
                || proof.a2[i].is_identity()
            {
                return false;
            }
        }

        let c = self.challenge_v2(mu, context, s_pts, t_pts, &proof.a1, &proof.a2);
        if c.is_zero() {
            return false;
        }

        let u_c = self.u.mul_vartime(c);
        for i in 0..n {
            let g_t2 = self.g.mul_vartime(proof.t2[i]);
            let f_t1_h_t3 = SparkPoint::lincomb2_vartime(self.f, proof.t1[i], self.h, proof.t3[i]);
            if proof.a1[i] + s_pts[i].mul_vartime(c) != f_t1_h_t3 + g_t2
                || proof.a2[i] + u_c != t_pts[i].mul_vartime(proof.t1[i]) + g_t2
            {
                return false;
            }
        }
        true
    }

    /// Accumulates all `2 * n` componentwise [`ChaumProofV2`] equations into a unified MSM
    /// accumulator using independent weights from `next_weight`, folding fixed generators
    /// `[F, G, H, U]` into `fixed_acc`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accumulate_v2(
        &self,
        mu: SparkScalar,
        context: &ChaumV2Context,
        s_pts: &[SparkPoint],
        t_pts: &[SparkPoint],
        proof: &ChaumProofV2,
        mut next_weight: impl FnMut() -> SparkScalar,
        fixed_acc: &mut [SparkScalar; 4],
        accum: &mut UnifiedMsmAccum,
    ) -> bool {
        if self.has_identity_generator() {
            return false;
        }
        let n = s_pts.len();
        if n == 0
            || n > MAX_CHAUM_V2_INPUTS
            || t_pts.len() != n
            || proof.a1.len() != n
            || proof.a2.len() != n
            || proof.t1.len() != n
            || proof.t2.len() != n
            || proof.t3.len() != n
        {
            return false;
        }
        for i in 0..n {
            if s_pts[i].is_identity()
                || t_pts[i].is_identity()
                || proof.a1[i].is_identity()
                || proof.a2[i].is_identity()
            {
                return false;
            }
        }

        let c = self.challenge_v2(mu, context, s_pts, t_pts, &proof.a1, &proof.a2);
        if c.is_zero() {
            return false;
        }

        for i in 0..n {
            let w1 = next_weight();
            let w2 = next_weight();

            // Eq 1: w1 * (A1[i] + c*S[i] - t1[i]*F - t2[i]*G - t3[i]*H) == 0
            accum.push_point(proof.a1[i], w1);
            accum.push_point(s_pts[i], w1 * c);
            fixed_acc[0] -= w1 * proof.t1[i];
            fixed_acc[1] -= (w1 + w2) * proof.t2[i];
            fixed_acc[2] -= w1 * proof.t3[i];

            // Eq 2: w2 * (A2[i] + c*U - t1[i]*T[i] - t2[i]*G) == 0
            accum.push_point(proof.a2[i], w2);
            fixed_acc[3] += w2 * c;
            accum.push_point(t_pts[i], (-w2) * proof.t1[i]);
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;
    use crate::spark::params::Params;

    #[test]
    fn chaum_v1_and_v2_prove_and_verify() {
        let params = Params::test_params();
        let chaum = Chaum::new(params.f, params.g, params.h, params.u);

        let n = 3;
        let xs: Vec<SparkScalar> = (0..n)
            .map(|_| SparkScalar::random(&mut UnwrapErr(SysRng)))
            .collect();
        let ys: Vec<SparkScalar> = (0..n)
            .map(|_| SparkScalar::random(&mut UnwrapErr(SysRng)))
            .collect();
        let zs: Vec<SparkScalar> = (0..n)
            .map(|_| SparkScalar::random(&mut UnwrapErr(SysRng)))
            .collect();
        let mut s_pts = Vec::new();
        let mut t_pts = Vec::new();
        for i in 0..n {
            s_pts.push(params.f * xs[i] + params.g * ys[i] + params.h * zs[i]);
            t_pts.push((params.u - params.g * ys[i]) * xs[i].invert().unwrap());
        }
        let mu = SparkScalar::random(&mut UnwrapErr(SysRng));

        // V1
        let p1 = chaum
            .prove_v1(mu, &xs, &ys, &zs, &s_pts, &t_pts, &mut UnwrapErr(SysRng))
            .unwrap();
        assert!(
            chaum
                .verify_v1(mu, &s_pts, &t_pts, &p1, &mut UnwrapErr(SysRng))
                .unwrap()
        );
        assert!(
            !chaum
                .verify_v1(
                    SparkScalar::from_u64(1),
                    &s_pts,
                    &t_pts,
                    &p1,
                    &mut UnwrapErr(SysRng)
                )
                .unwrap()
        );

        // V1 single-input
        let p1_single = chaum
            .prove_v1(
                mu,
                &xs[..1],
                &ys[..1],
                &zs[..1],
                &s_pts[..1],
                &t_pts[..1],
                &mut UnwrapErr(SysRng),
            )
            .unwrap();
        assert!(
            chaum
                .verify_single_input(mu, &s_pts[..1], &t_pts[..1], &p1_single)
                .unwrap()
        );

        // V2
        let ctx = ChaumV2Context {
            serialized_cover_set_references: vec![1, 2, 3],
            serialized_outputs: vec![vec![4, 5, 6]],
            fee: 1000,
            transparent_value: 0,
            extension_commitment: [0u8; 32],
        };
        let p2 = chaum
            .prove_v2(
                mu,
                &ctx,
                &xs,
                &ys,
                &zs,
                &s_pts,
                &t_pts,
                &mut UnwrapErr(SysRng),
            )
            .unwrap();
        assert!(chaum.verify_v2(mu, &ctx, &s_pts, &t_pts, &p2));
        let mut bad_ctx = ctx;
        bad_ctx.fee = 2000;
        assert!(!chaum.verify_v2(mu, &bad_ctx, &s_pts, &t_pts, &p2));
    }
}
