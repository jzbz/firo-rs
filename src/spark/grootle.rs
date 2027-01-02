//! Grootle one-out-of-many zero-knowledge membership proofs matching
//! `src/libspark/grootle.cpp` and `grootle_proof.h`.

use alloc::vec;
use alloc::vec::Vec;

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write, encode_vec};
use k256::AffinePoint;
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::spark::decode_bounded_vec;
use crate::spark::error::SparkError;
use crate::spark::group::{MsmScratch, SparkPoint, UnifiedMsmAccum};
use crate::spark::scalar::SparkScalar;
use crate::spark::transcript::{LABEL_TRANSCRIPT_GROOTLE, Transcript};

/// Maximum Grootle exponent `m` permitted during V1 consensus decoding (`x`/`x1` length).
pub const MAX_GROOTLE_M: usize = 64;

/// Maximum Grootle matrix response vector length `f` (`m * (n - 1)`) during V1 consensus decoding.
pub const MAX_GROOTLE_F_LEN: usize = 512;

/// Grootle one-out-of-many membership proof (`spark::GrootleProof`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrootleProof {
    /// Commitment `A`.
    pub a: SparkPoint,
    /// Commitment `B`.
    pub b: SparkPoint,
    /// Serial commitment polynomial commitments `X` (`m` points).
    pub x: Vec<SparkPoint>,
    /// Value commitment polynomial commitments `X1` (`m` points).
    pub x1: Vec<SparkPoint>,
    /// Matrix responses `f` (`m * (n - 1)` scalars).
    pub f: Vec<SparkScalar>,
    /// Combined blinding response `z`.
    pub z: SparkScalar,
    /// Serial offset response `zS`.
    pub z_s: SparkScalar,
    /// Value offset response `zV`.
    pub z_v: SparkScalar,
}

impl Encodable for GrootleProof {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.a.consensus_encode(writer)?;
        n += self.b.consensus_encode(writer)?;
        n += encode_vec(&self.x, writer)?;
        n += encode_vec(&self.x1, writer)?;
        n += encode_vec(&self.f, writer)?;
        n += self.z.consensus_encode(writer)?;
        n += self.z_s.consensus_encode(writer)?;
        n += self.z_v.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for GrootleProof {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let a = SparkPoint::consensus_decode(reader)?;
        let b = SparkPoint::consensus_decode(reader)?;
        let x = decode_bounded_vec(reader, MAX_GROOTLE_M)?;
        let x1 = decode_bounded_vec(reader, MAX_GROOTLE_M)?;
        let f = decode_bounded_vec(reader, MAX_GROOTLE_F_LEN)?;
        let z = SparkScalar::consensus_decode(reader)?;
        let z_s = SparkScalar::consensus_decode(reader)?;
        let z_v = SparkScalar::consensus_decode(reader)?;
        Ok(Self {
            a,
            b,
            x,
            x1,
            f,
            z,
            z_s,
            z_v,
        })
    }
}

/// Grootle prover and batch verifier (`spark::Grootle`).
#[derive(Debug, Clone)]
pub struct Grootle {
    /// Blinding generator `H`.
    pub h: SparkPoint,
    /// Vector generators `Gi` (`n * m`).
    pub gi: Vec<SparkPoint>,
    /// Vector generators `Hi` (`n * m`).
    pub hi: Vec<SparkPoint>,
    /// Radix `n` (`>= 2`).
    pub n: usize,
    /// Exponent `m` (`>= 2`).
    pub m: usize,
}

/// Borrowed-generator Grootle prover/verifier avoiding generator cloning.
pub(crate) struct GrootleRef<'a> {
    h: SparkPoint,
    gi: &'a [SparkPoint],
    hi: &'a [SparkPoint],
    n: usize,
    m: usize,
}

impl<'a> GrootleRef<'a> {
    pub(crate) fn new(
        h: SparkPoint,
        gi: &'a [SparkPoint],
        hi: &'a [SparkPoint],
        n: usize,
        m: usize,
    ) -> Result<Self, SparkError> {
        let Some(nm) = n.checked_mul(m) else {
            return Err(SparkError::InvalidProof("Grootle n * m overflow"));
        };
        let pow_ok = u32::try_from(m)
            .ok()
            .and_then(|mu| n.checked_pow(mu))
            .is_some();
        if n < 2
            || m < 2
            || !pow_ok
            || gi.len() != nm
            || hi.len() != nm
            || h.is_identity()
            || gi.iter().any(SparkPoint::is_identity)
            || hi.iter().any(SparkPoint::is_identity)
        {
            return Err(SparkError::InvalidProof("invalid Grootle parameters"));
        }
        Ok(Self { h, gi, hi, n, m })
    }
}

impl Grootle {
    /// Constructs a new [`Grootle`] instance over `(h, gi, hi, n, m)`.
    pub fn new(
        h: SparkPoint,
        gi: Vec<SparkPoint>,
        hi: Vec<SparkPoint>,
        n: usize,
        m: usize,
    ) -> Result<Self, SparkError> {
        let _ = GrootleRef::new(h, &gi, &hi, n, m)?;
        Ok(Self { h, gi, hi, n, m })
    }

    fn as_ref(&self) -> Result<GrootleRef<'_>, SparkError> {
        GrootleRef::new(self.h, &self.gi, &self.hi, self.n, self.m)
    }

    /// Generates a [`GrootleProof`] proving `S[l] - S1 == s*H` and `V[l] - V1 == v*H`
    /// without revealing the secret index `l` (`Grootle::prove`).
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        &self,
        l: usize,
        s_blind: SparkScalar,
        s_set: &[SparkPoint],
        s1: SparkPoint,
        v_blind: SparkScalar,
        v_set: &[SparkPoint],
        v1: SparkPoint,
        root: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<GrootleProof, SparkError> {
        self.as_ref()?
            .prove(l, s_blind, s_set, s1, v_blind, v_set, v1, root, rng)
    }

    /// Verifies a single [`GrootleProof`].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_single(
        &self,
        s_set: &[SparkPoint],
        s1: SparkPoint,
        v_set: &[SparkPoint],
        v1: SparkPoint,
        root: &[u8],
        size: usize,
        proof: &GrootleProof,
        rng: &mut impl CryptoRng,
    ) -> bool {
        self.verify_batch(s_set, &[s1], v_set, &[v1], &[root], &[size], &[proof], rng)
    }

    /// Verifies a batch of [`GrootleProof`]s sharing a monotonic cover set (`Grootle::verify`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_batch(
        &self,
        s_set: &[SparkPoint],
        s1_batch: &[SparkPoint],
        v_set: &[SparkPoint],
        v1_batch: &[SparkPoint],
        roots: &[&[u8]],
        sizes: &[usize],
        proofs: &[&GrootleProof],
        rng: &mut impl CryptoRng,
    ) -> bool {
        let Ok(inner) = self.as_ref() else {
            return false;
        };
        inner.verify_batch(s_set, s1_batch, v_set, v1_batch, roots, sizes, proofs, rng)
    }
}

impl GrootleRef<'_> {
    pub(crate) fn base_transcript(&self) -> Transcript {
        let mut base_tr = Transcript::new(LABEL_TRANSCRIPT_GROOTLE);
        base_tr.add_point("H", &self.h);
        base_tr.add_points("Gi", self.gi);
        base_tr.add_points("Hi", self.hi);
        base_tr.add_scalar("n", &SparkScalar::from_usize(self.n));
        base_tr.add_scalar("m", &SparkScalar::from_usize(self.m));
        base_tr
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prove(
        &self,
        l: usize,
        s_blind: SparkScalar,
        s_set: &[SparkPoint],
        s1: SparkPoint,
        v_blind: SparkScalar,
        v_set: &[SparkPoint],
        v1: SparkPoint,
        root: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<GrootleProof, SparkError> {
        let base_tr = self.base_transcript();
        self.prove_with_base_tr(
            &base_tr, l, s_blind, s_set, s1, v_blind, v_set, v1, root, rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prove_with_base_tr(
        &self,
        base_tr: &Transcript,
        l: usize,
        s_blind: SparkScalar,
        s_set: &[SparkPoint],
        s1: SparkPoint,
        v_blind: SparkScalar,
        v_set: &[SparkPoint],
        v1: SparkPoint,
        root: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<GrootleProof, SparkError> {
        self.prove_with_prepared(
            base_tr, None, l, s_blind, s_set, s1, v_blind, v_set, v1, root, rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prove_with_prepared(
        &self,
        base_tr: &Transcript,
        affine_gens: Option<(AffinePoint, &[AffinePoint], &[AffinePoint])>,
        l: usize,
        s_blind: SparkScalar,
        s_set: &[SparkPoint],
        s1: SparkPoint,
        v_blind: SparkScalar,
        v_set: &[SparkPoint],
        v1: SparkPoint,
        root: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<GrootleProof, SparkError> {
        let cap = self.n.pow(self.m as u32);
        let size = s_set.len();
        if size == 0 || size > cap || l >= size || v_set.len() != size {
            return Err(SparkError::InvalidProof("bad Grootle statement dimensions"));
        }
        if s_set[l] - s1 != self.h * s_blind || v_set[l] - v1 != self.h * v_blind {
            return Err(SparkError::InvalidProof("invalid Grootle witness"));
        }

        let mut tr = base_tr.clone();
        tr.add_bytes("root", root);
        tr.add_point("S1", &s1);
        tr.add_point("V1", &v1);

        let nm = self.n * self.m;

        // Pre-assemble affine basis `[Gi..., Hi..., H]` once for both `A` and `B` commitments.
        let mut vc_pts: Vec<AffinePoint> = Vec::with_capacity(2 * nm + 1);
        if let Some((h_aff, gi_aff, hi_aff)) = affine_gens {
            vc_pts.extend_from_slice(gi_aff);
            vc_pts.extend_from_slice(hi_aff);
            vc_pts.push(h_aff);
        } else {
            let mut proj_basis = Vec::with_capacity(2 * nm + 1);
            proj_basis.extend_from_slice(self.gi);
            proj_basis.extend_from_slice(self.hi);
            proj_basis.push(self.h);
            vc_pts = SparkPoint::batch_to_affine_vartime(&proj_basis);
        }
        let mut msm_scratch = MsmScratch::with_capacity(size.max(2 * nm + 1));

        // Compute A
        let mut a = Zeroizing::new(vec![SparkScalar::ZERO; nm]);
        for j in 0..self.m {
            for i in 1..self.n {
                let r = SparkScalar::random(rng);
                a[j * self.n + i] = r;
                a[j * self.n] -= r;
            }
        }
        let r_a = Zeroizing::new(SparkScalar::random(rng));
        let mut a_scs = Zeroizing::new(Vec::with_capacity(2 * nm + 1));
        a_scs.extend_from_slice(&a);
        for ai in a.iter() {
            a_scs.push(-ai.square());
        }
        a_scs.push(*r_a);
        let commit_a =
            SparkPoint::multi_exp_affine_with_scratch(&vc_pts, &a_scs, &mut msm_scratch, true);

        // Compute B
        let sigma = Zeroizing::new(convert_to_sigma(l, self.n, self.m));
        let two = SparkScalar::from_u64(2);
        let r_b = Zeroizing::new(SparkScalar::random(rng));
        let mut b_scs = Zeroizing::new(Vec::with_capacity(2 * nm + 1));
        b_scs.extend_from_slice(&sigma);
        for i in 0..nm {
            b_scs.push(a[i] * (SparkScalar::ONE - two * sigma[i]));
        }
        b_scs.push(*r_b);
        let commit_b =
            SparkPoint::multi_exp_affine_with_scratch(&vc_pts, &b_scs, &mut msm_scratch, true);

        // Compute polynomial convolutions P_i_j stored column-major (`p_cols[j * size + i]`)
        // in a `Zeroizing` buffer so witness polynomials and secret index digits are scrubbed
        // on drop.
        let mut p_cols = Zeroizing::new(vec![SparkScalar::ZERO; self.m * size]);
        let mut digits = Zeroizing::new(vec![0usize; self.m]);
        let mut coeffs = Zeroizing::new(Vec::with_capacity(self.m + 1));
        for i in 0..(size - 1) {
            decompose_into(i, self.n, &mut digits);
            coeffs.clear();
            coeffs.push(a[digits[0]]);
            coeffs.push(sigma[digits[0]]);
            for (j, &digit) in digits.iter().enumerate().skip(1) {
                convolve(
                    sigma[j * self.n + digit],
                    a[j * self.n + digit],
                    &mut coeffs,
                );
            }
            for j in 0..self.m {
                p_cols[j * size + i] = coeffs[j];
            }
        }

        // Optimized sum for last index (size - 1) through (n^m - 1)
        let last_digits = Zeroizing::new(decompose(size - 1, self.n, self.m));
        let l_digits = Zeroizing::new(decompose(l, self.n, self.m));

        let mut p_i_sum = Zeroizing::new(vec![SparkScalar::ONE]);
        let mut partial_p_s: Vec<Zeroizing<Vec<SparkScalar>>> = Vec::with_capacity(self.m);
        for j in (0..self.m).rev() {
            partial_p_s.push(Zeroizing::new((*p_i_sum).clone()));
            let idx = j * self.n + last_digits[j];
            convolve(sigma[idx], a[idx], &mut p_i_sum);
        }

        for j in 0..self.m {
            let mut a_sum = SparkScalar::ZERO;
            for i in (last_digits[j] + 1)..self.n {
                a_sum += a[j * self.n + i];
            }
            let x_sum = if l_digits[j] > last_digits[j] {
                SparkScalar::ONE
            } else {
                SparkScalar::ZERO
            };
            let poly = &mut partial_p_s[self.m - j - 1];
            convolve(x_sum, a_sum, poly);
            for k in 0..(self.m - j) {
                p_i_sum[j + k] += poly[k];
            }
        }
        for j in 0..self.m {
            p_cols[j * size + (size - 1)] = p_i_sum[j];
        }
        drop(partial_p_s);
        drop(p_i_sum);
        drop(l_digits);
        drop(last_digits);
        drop(coeffs);
        drop(digits);

        // Offset commitments — batch-normalize ONCE and reuse across all `m` MSMs.
        let mut s_offset = Vec::with_capacity(size);
        let mut v_offset = Vec::with_capacity(size);
        for k in 0..size {
            let so = s_set[k] - s1;
            let vo = v_set[k] - v1;
            if so.is_identity() || vo.is_identity() {
                return Err(SparkError::InvalidProof(
                    "Grootle commitment offset is identity",
                ));
            }
            s_offset.push(so);
            v_offset.push(vo);
        }
        let s_off_aff = SparkPoint::batch_to_affine_vartime(&s_offset);
        let v_off_aff = SparkPoint::batch_to_affine_vartime(&v_offset);
        drop(s_offset);
        drop(v_offset);
        let s_off_phi: Vec<AffinePoint> = s_off_aff
            .iter()
            .map(crate::spark::group::affine_endomorphism)
            .collect();
        let v_off_phi: Vec<AffinePoint> = v_off_aff
            .iter()
            .map(crate::spark::group::affine_endomorphism)
            .collect();

        let rho_s = Zeroizing::new(
            (0..self.m)
                .map(|_| SparkScalar::random(rng))
                .collect::<Vec<_>>(),
        );
        let rho_v = Zeroizing::new(
            (0..self.m)
                .map(|_| SparkScalar::random(rng))
                .collect::<Vec<_>>(),
        );

        // Pre-split each `p_col` ONCE per j and evaluate all `2 * m` independent cover-set
        // MSMs (in parallel under `feature = "parallel"`, with inner window parallelism
        // disabled so we don't spawn nested Rayon jobs or allocate 2*m*num_windows bucket tables).
        #[cfg(feature = "parallel")]
        let (x_pts, x1_pts) = {
            use rayon::prelude::*;
            let splits_by_j: Vec<Zeroizing<Vec<crate::spark::group::GlvSplit>>> = (0..self.m)
                .into_par_iter()
                .map(|j| {
                    let p_col = &p_cols[j * size..(j + 1) * size];
                    Zeroizing::new(p_col.iter().map(|sc| sc.split_lambda_signed()).collect())
                })
                .collect();
            let jobs: Vec<SparkPoint> = (0..(2 * self.m))
                .into_par_iter()
                .map(|job| {
                    let j = job % self.m;
                    let is_v = job >= self.m;
                    let mut local_scratch = MsmScratch::with_capacity(size.saturating_mul(2));
                    let (pts, phis) = if is_v {
                        (&v_off_aff, &v_off_phi)
                    } else {
                        (&s_off_aff, &s_off_phi)
                    };
                    let rho = if is_v { rho_v[j] } else { rho_s[j] };
                    crate::spark::group::msm_affine_pre_split_with_phi(
                        pts,
                        phis,
                        &splits_by_j[j],
                        &mut local_scratch,
                        true,
                        false,
                    ) + self.h * rho
                })
                .collect();
            let mut it = jobs.into_iter();
            let x_pts: Vec<SparkPoint> = it.by_ref().take(self.m).collect();
            let x1_pts: Vec<SparkPoint> = it.collect();
            (x_pts, x1_pts)
        };
        #[cfg(not(feature = "parallel"))]
        let (x_pts, x1_pts) = {
            let mut x_pts = Vec::with_capacity(self.m);
            let mut x1_pts = Vec::with_capacity(self.m);
            let mut splits = Zeroizing::new(Vec::with_capacity(size));
            for j in 0..self.m {
                let p_col = &p_cols[j * size..(j + 1) * size];
                splits.clear();
                splits.extend(p_col.iter().map(|sc| sc.split_lambda_signed()));
                x_pts.push(
                    crate::spark::group::msm_affine_pre_split_with_phi(
                        &s_off_aff,
                        &s_off_phi,
                        &splits,
                        &mut msm_scratch,
                        true,
                        true,
                    ) + self.h * rho_s[j],
                );
                x1_pts.push(
                    crate::spark::group::msm_affine_pre_split_with_phi(
                        &v_off_aff,
                        &v_off_phi,
                        &splits,
                        &mut msm_scratch,
                        true,
                        true,
                    ) + self.h * rho_v[j],
                );
            }
            (x_pts, x1_pts)
        };

        tr.add_point("A", &commit_a);
        tr.add_point("B", &commit_b);
        tr.add_points("X", &x_pts);
        tr.add_points("X1", &x1_pts);
        let x_chal = tr.challenge("x");

        let mut f = Vec::with_capacity(self.m * (self.n - 1));
        for j in 0..self.m {
            for i in 1..self.n {
                f.push(sigma[j * self.n + i] * x_chal + a[j * self.n + i]);
            }
        }

        let z = *r_b * x_chal + *r_a;

        let x_pow_m = x_chal.pow_u64(self.m as u64);
        let mut sum_s = SparkScalar::ZERO;
        let mut sum_v = SparkScalar::ZERO;
        let mut x_pow = SparkScalar::ONE;
        for j in 0..self.m {
            if x_pow.is_zero() {
                return Err(SparkError::InvalidProof(
                    "unexpected zero Grootle challenge",
                ));
            }
            sum_s += rho_s[j] * x_pow;
            sum_v += rho_v[j] * x_pow;
            x_pow *= x_chal;
        }
        let z_s = s_blind * x_pow_m - sum_s;
        let z_v = v_blind * x_pow_m - sum_v;

        Ok(GrootleProof {
            a: commit_a,
            b: commit_b,
            x: x_pts,
            x1: x1_pts,
            f,
            z,
            z_s,
            z_v,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_batch(
        &self,
        s_set: &[SparkPoint],
        s1_batch: &[SparkPoint],
        v_set: &[SparkPoint],
        v1_batch: &[SparkPoint],
        roots: &[&[u8]],
        sizes: &[usize],
        proofs: &[&GrootleProof],
        rng: &mut impl CryptoRng,
    ) -> bool {
        self.verify_batch_with_base_tr(
            None, s_set, s1_batch, v_set, v1_batch, roots, sizes, proofs, rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_batch_with_base_tr(
        &self,
        cached_base_tr: Option<&Transcript>,
        s_set: &[SparkPoint],
        s1_batch: &[SparkPoint],
        v_set: &[SparkPoint],
        v1_batch: &[SparkPoint],
        roots: &[&[u8]],
        sizes: &[usize],
        proofs: &[&GrootleProof],
        rng: &mut impl CryptoRng,
    ) -> bool {
        if proofs.is_empty() {
            let cap = self.n.pow(self.m as u32);
            return !s_set.is_empty()
                && s_set.len() <= cap
                && s_set.len() == v_set.len()
                && s1_batch.is_empty()
                && v1_batch.is_empty()
                && roots.is_empty()
                && sizes.is_empty();
        }

        if s1_batch.len() != proofs.len()
            || v1_batch.len() != proofs.len()
            || roots.len() != proofs.len()
            || sizes.len() != proofs.len()
        {
            return false;
        }
        let mut rng_entropy = [0u8; 32];
        rng.fill_bytes(&mut rng_entropy);
        let mut seed_hasher = Sha256::new();
        seed_hasher.update(b"FIRO_GROOTLE_VERIFY_BATCH_V1");
        seed_hasher.update(rng_entropy);
        rng_entropy.zeroize();
        seed_hasher.update((proofs.len() as u64).to_le_bytes());
        for t in 0..proofs.len() {
            seed_hasher.update(s1_batch[t].to_bytes());
            seed_hasher.update(v1_batch[t].to_bytes());
            seed_hasher.update((roots[t].len() as u64).to_le_bytes());
            seed_hasher.update(roots[t]);
            seed_hasher.update((sizes[t] as u64).to_le_bytes());
            seed_hasher.update(proofs[t].a.to_bytes());
            seed_hasher.update(proofs[t].b.to_bytes());
            seed_hasher.update(proofs[t].z.to_bytes());
            seed_hasher.update(proofs[t].z_s.to_bytes());
            seed_hasher.update(proofs[t].z_v.to_bytes());
        }
        let seed: [u8; 32] = seed_hasher.finalize().into();
        let mut weight_counter = 0u64;
        let mut next_weight = || loop {
            let mut wh = Sha256::new();
            wh.update(seed);
            wh.update(weight_counter.to_le_bytes());
            weight_counter = weight_counter.wrapping_add(1);
            let digest: [u8; 32] = wh.finalize().into();
            let w = SparkScalar::from_bytes_mod_order(&digest);
            if !w.is_zero() {
                break w;
            }
        };

        let bind_weight = next_weight();
        let weights: Vec<(SparkScalar, SparkScalar)> = (0..proofs.len())
            .map(|_| (next_weight(), next_weight()))
            .collect();

        let nm = self.n * self.m;
        let mut h_acc = SparkScalar::ZERO;
        let mut gi_scalars = vec![SparkScalar::ZERO; nm];
        let mut hi_scalars = vec![SparkScalar::ZERO; nm];
        let mut accum = UnifiedMsmAccum::with_capacity(0, s_set.len().saturating_mul(2) + 2 * nm);

        if !self.accumulate_bucket(
            cached_base_tr,
            s_set,
            s1_batch,
            v_set,
            v1_batch,
            roots,
            sizes,
            proofs,
            bind_weight,
            &weights,
            &mut h_acc,
            &mut gi_scalars,
            &mut hi_scalars,
            &mut accum,
        ) {
            return false;
        }

        accum.push_point(self.h, h_acc);
        for i in 0..nm {
            accum.push_point(self.gi[i], gi_scalars[i]);
            accum.push_point(self.hi[i], hi_scalars[i]);
        }

        let mut scratch = MsmScratch::new();
        accum.finish(&mut scratch).is_identity()
    }

    /// Accumulates a bucket of Grootle proofs sharing one monotonic cover set `(s_set, v_set)`
    /// into a shared [`UnifiedMsmAccum`], folding `H`, `Gi`, and `Hi` scalar contributions into
    /// caller-owned accumulators so multiple cover-set buckets deduplicate static generators too.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accumulate_bucket(
        &self,
        cached_base_tr: Option<&Transcript>,
        s_set: &[SparkPoint],
        s1_batch: &[SparkPoint],
        v_set: &[SparkPoint],
        v1_batch: &[SparkPoint],
        roots: &[&[u8]],
        sizes: &[usize],
        proofs: &[&GrootleProof],
        bind_weight: SparkScalar,
        weights: &[(SparkScalar, SparkScalar)],
        h_acc: &mut SparkScalar,
        gi_scalars: &mut [SparkScalar],
        hi_scalars: &mut [SparkScalar],
        accum: &mut UnifiedMsmAccum,
    ) -> bool {
        let cap = self.n.pow(self.m as u32);
        let num_proofs = proofs.len();
        if s_set.is_empty()
            || s_set.len() > cap
            || s_set.len() != v_set.len()
            || s1_batch.len() != num_proofs
            || v1_batch.len() != num_proofs
            || roots.len() != num_proofs
            || sizes.len() != num_proofs
            || weights.len() != num_proofs
        {
            return false;
        }
        if num_proofs == 0 {
            return true;
        }

        let mut max_size = 0usize;
        for (t, proof) in proofs.iter().enumerate() {
            // Match Firo Core `Grootle::verify` (`src/libspark/grootle.cpp:417`): check vector
            // dimensions without rejecting identity `A, B, X, X1` proof commitments.
            if sizes[t] == 0
                || sizes[t] > s_set.len()
                || proof.x.len() != self.m
                || proof.x1.len() != self.m
                || proof.f.len() != self.m * (self.n - 1)
            {
                return false;
            }
            if sizes[t] > max_size {
                max_size = sizes[t];
            }
        }

        let owned_base_tr;
        let base_tr = if let Some(tr) = cached_base_tr {
            tr
        } else {
            owned_base_tr = self.base_transcript();
            &owned_base_tr
        };

        let set_len = s_set.len();
        let base_offset = set_len - max_size;

        #[cfg(feature = "parallel")]
        let commit_scalars = if num_proofs >= 2 {
            use rayon::prelude::*;

            let n = self.n;
            let m = self.m;
            let nm = n * m;
            let indices: Vec<usize> = (0..num_proofs).collect();
            let partials: Option<Vec<GrootleProofPartial>> = indices
                .par_iter()
                .map(|&t| {
                    let mut p_h = SparkScalar::ZERO;
                    let mut p_gi = vec![SparkScalar::ZERO; nm];
                    let mut p_hi = vec![SparkScalar::ZERO; nm];
                    let mut p_commit = vec![SparkScalar::ZERO; sizes[t]];
                    let mut p_dyn = Vec::with_capacity(4 + 2 * m);
                    let ok = accumulate_single_grootle_proof(
                        base_tr,
                        n,
                        m,
                        s1_batch[t],
                        v1_batch[t],
                        roots[t],
                        sizes[t],
                        proofs[t],
                        bind_weight,
                        weights[t].0,
                        weights[t].1,
                        &mut p_h,
                        &mut p_gi,
                        &mut p_hi,
                        &mut p_commit,
                        0,
                        &mut p_dyn,
                    );
                    ok.then_some(GrootleProofPartial {
                        h_scalar: p_h,
                        gi_scalars: p_gi,
                        hi_scalars: p_hi,
                        size: sizes[t],
                        commit_scalars: p_commit,
                        dyn_terms: p_dyn,
                    })
                })
                .collect();

            let Some(partials) = partials else {
                return false;
            };

            let mut commit_scalars = vec![SparkScalar::ZERO; max_size];
            for part in partials {
                *h_acc += part.h_scalar;
                for i in 0..nm {
                    gi_scalars[i] += part.gi_scalars[i];
                    hi_scalars[i] += part.hi_scalars[i];
                }
                let rel_offset = max_size - part.size;
                for (dst, &src) in commit_scalars[rel_offset..]
                    .iter_mut()
                    .zip(part.commit_scalars.iter())
                {
                    *dst += src;
                }
                for (pt, sc) in part.dyn_terms {
                    accum.push_point(pt, sc);
                }
            }
            commit_scalars
        } else {
            let mut commit_scalars = vec![SparkScalar::ZERO; max_size];
            let mut dyn_terms = Vec::with_capacity(4 + 2 * self.m);
            for t in 0..num_proofs {
                dyn_terms.clear();
                let offset = max_size - sizes[t];
                if !accumulate_single_grootle_proof(
                    base_tr,
                    self.n,
                    self.m,
                    s1_batch[t],
                    v1_batch[t],
                    roots[t],
                    sizes[t],
                    proofs[t],
                    bind_weight,
                    weights[t].0,
                    weights[t].1,
                    h_acc,
                    gi_scalars,
                    hi_scalars,
                    &mut commit_scalars,
                    offset,
                    &mut dyn_terms,
                ) {
                    return false;
                }
                for &(pt, sc) in &dyn_terms {
                    accum.push_point(pt, sc);
                }
            }
            commit_scalars
        };

        #[cfg(not(feature = "parallel"))]
        let commit_scalars = {
            let mut commit_scalars = vec![SparkScalar::ZERO; max_size];
            let mut dyn_terms = Vec::with_capacity(4 + 2 * self.m);
            for t in 0..num_proofs {
                dyn_terms.clear();
                let offset = max_size - sizes[t];
                if !accumulate_single_grootle_proof(
                    base_tr,
                    self.n,
                    self.m,
                    s1_batch[t],
                    v1_batch[t],
                    roots[t],
                    sizes[t],
                    proofs[t],
                    bind_weight,
                    weights[t].0,
                    weights[t].1,
                    h_acc,
                    gi_scalars,
                    hi_scalars,
                    &mut commit_scalars,
                    offset,
                    &mut dyn_terms,
                ) {
                    return false;
                }
                for &(pt, sc) in &dyn_terms {
                    accum.push_point(pt, sc);
                }
            }
            commit_scalars
        };

        for (i, &sc) in commit_scalars.iter().enumerate() {
            if !sc.is_zero() {
                accum.push_point(s_set[base_offset + i], sc);
                accum.push_point(v_set[base_offset + i], sc * bind_weight);
            }
        }

        true
    }
}

#[cfg(feature = "parallel")]
struct GrootleProofPartial {
    h_scalar: SparkScalar,
    gi_scalars: Vec<SparkScalar>,
    hi_scalars: Vec<SparkScalar>,
    size: usize,
    commit_scalars: Vec<SparkScalar>,
    dyn_terms: Vec<(SparkPoint, SparkScalar)>,
}

#[allow(clippy::too_many_arguments)]
fn accumulate_single_grootle_proof(
    base_tr: &Transcript,
    n: usize,
    m: usize,
    s1: SparkPoint,
    v1: SparkPoint,
    root: &[u8],
    size: usize,
    proof: &GrootleProof,
    bind_weight: SparkScalar,
    w1: SparkScalar,
    w2: SparkScalar,
    h_acc: &mut SparkScalar,
    gi_scalars: &mut [SparkScalar],
    hi_scalars: &mut [SparkScalar],
    commit_scalars: &mut [SparkScalar],
    commit_offset: usize,
    dyn_terms: &mut Vec<(SparkPoint, SparkScalar)>,
) -> bool {
    let mut tr = base_tr.clone();
    tr.add_bytes("root", root);
    tr.add_point("S1", &s1);
    tr.add_point("V1", &v1);
    tr.add_point("A", &proof.a);
    tr.add_point("B", &proof.b);
    tr.add_points("X", &proof.x);
    tr.add_points("X1", &proof.x1);
    let x_chal = tr.challenge("x");

    let Some(f_full) = compute_fs(proof, x_chal, n, m) else {
        return false;
    };

    let nm = n * m;
    dyn_terms.push((proof.a, -w1));
    dyn_terms.push((proof.b, (-x_chal) * w1));

    *h_acc += proof.z * w1;
    for i in 0..nm {
        gi_scalars[i] += f_full[i] * w1;
        hi_scalars[i] += f_full[i] * (x_chal - f_full[i]) * w1;
    }

    *h_acc += (proof.z_s + bind_weight * proof.z_v) * (-w2);

    accumulate_batch_fis_weighted(&f_full, n, m, size - 1, w2, commit_scalars, commit_offset);

    let last_digits = decompose(size - 1, n, m);
    let mut pow = SparkScalar::ONE;
    let mut f_part_product = Vec::with_capacity(m);
    for j in (0..m).rev() {
        f_part_product.push(pow);
        pow *= f_full[j * n + last_digits[j]];
    }

    let mut x_powers = SparkScalar::ONE;
    for j in 0..m {
        let mut fi_sum = SparkScalar::ZERO;
        for i in (last_digits[j] + 1)..n {
            fi_sum += f_full[j * n + i];
        }
        pow += fi_sum * x_powers * f_part_product[m - j - 1];
        x_powers *= x_chal;
    }

    let pow_scaled = pow * w2;
    let last_idx = commit_offset + size - 1;
    commit_scalars[last_idx] += pow_scaled;

    // Because every row j of `f_full` sums to `x_chal`, the sum of all `n^m` leaf products
    // (`f_sum + pow`) is identically `x_chal^m` (`x_powers`), saving `size - 1` scalar adds.
    let s1_scalar = -(x_powers * w2);
    dyn_terms.push((s1, s1_scalar));
    dyn_terms.push((v1, s1_scalar * bind_weight));

    let mut x_pow = SparkScalar::ONE;
    for j in 0..m {
        if x_pow.is_zero() {
            return false;
        }
        let x_scalar = (-x_pow) * w2;
        dyn_terms.push((proof.x[j], x_scalar));
        dyn_terms.push((proof.x1[j], x_scalar * bind_weight));
        x_pow *= x_chal;
    }

    true
}

fn convert_to_sigma(mut num: usize, n: usize, m: usize) -> Vec<SparkScalar> {
    let mut out = Vec::with_capacity(n * m);
    for _ in 0..m {
        for i in 0..n {
            out.push(if i == num % n {
                SparkScalar::ONE
            } else {
                SparkScalar::ZERO
            });
        }
        num /= n;
    }
    out
}

fn decompose_into(mut num: usize, n: usize, out: &mut [usize]) {
    for slot in out.iter_mut() {
        *slot = num % n;
        num /= n;
    }
}

fn decompose(num: usize, n: usize, m: usize) -> Vec<usize> {
    let mut out = vec![0usize; m];
    decompose_into(num, n, &mut out);
    out
}

fn convolve(x_1: SparkScalar, x_0: SparkScalar, coeffs: &mut Vec<SparkScalar>) {
    let degree = coeffs.len() - 1;
    coeffs.push(x_1 * coeffs[degree]);
    for i in (1..=degree).rev() {
        coeffs[i] = x_0 * coeffs[i] + x_1 * coeffs[i - 1];
    }
    coeffs[0] *= x_0;
}

fn compute_fs(
    proof: &GrootleProof,
    x: SparkScalar,
    n: usize,
    m: usize,
) -> Option<Vec<SparkScalar>> {
    for &fj in &proof.f {
        if fj == x {
            return None;
        }
    }
    let mut f_full = Vec::with_capacity(n * m);
    let k = n - 1;
    for j in 0..m {
        f_full.push(SparkScalar::ZERO);
        let mut sum = SparkScalar::ZERO;
        for i in 0..k {
            let val = proof.f[j * k + i];
            sum += val;
            f_full.push(val);
        }
        f_full[j * n] = x - sum;
    }
    Some(f_full)
}

/// Iteratively accumulates `weight * prod_{j=0}^{m-1} f_mat[j*n + digit_j(idx)]` into
/// `commit_scalars[offset + idx]` for `idx in 0..count`, pre-scaling only the `n` top-row
/// entries by `weight` and using stack arrays for `n <= 16, m <= 8` (zero heap allocation).
fn accumulate_batch_fis_weighted(
    f_mat: &[SparkScalar],
    n: usize,
    m: usize,
    count: usize,
    weight: SparkScalar,
    commit_scalars: &mut [SparkScalar],
    offset: usize,
) {
    if count == 0 {
        return;
    }
    let top_base = (m - 1) * n;
    let mut top_stack = [SparkScalar::ZERO; 16];
    let mut top_heap = Vec::new();
    let top_weighted: &[SparkScalar] = if n <= 16 {
        for i in 0..n {
            top_stack[i] = f_mat[top_base + i] * weight;
        }
        &top_stack[..n]
    } else {
        top_heap.reserve_exact(n);
        for i in 0..n {
            top_heap.push(f_mat[top_base + i] * weight);
        }
        &top_heap
    };

    let mut digits_stack = [0usize; 8];
    let mut prefix_stack = [SparkScalar::ONE; 8];
    let mut digits_heap = Vec::new();
    let mut prefix_heap = Vec::new();
    let (digits, prefix): (&mut [usize], &mut [SparkScalar]) = if m <= 8 {
        (&mut digits_stack[..m], &mut prefix_stack[..m])
    } else {
        digits_heap.resize(m, 0usize);
        prefix_heap.resize(m, SparkScalar::ONE);
        (&mut digits_heap, &mut prefix_heap)
    };

    prefix[0] = top_weighted[0];
    for lvl in 1..m {
        let j = m - 1 - lvl;
        prefix[lvl] = prefix[lvl - 1] * f_mat[j * n];
    }

    let mut produced = 0usize;
    loop {
        commit_scalars[offset + produced] += prefix[m - 1];
        produced += 1;
        if produced == count {
            break;
        }

        let mut lvl = m - 1;
        loop {
            digits[lvl] += 1;
            if digits[lvl] < n {
                break;
            }
            digits[lvl] = 0;
            lvl -= 1;
        }
        for k in lvl..m {
            prefix[k] = if k == 0 {
                top_weighted[digits[0]]
            } else {
                let j = m - 1 - k;
                prefix[k - 1] * f_mat[j * n + digits[k]]
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;
    use crate::spark::params::Params;

    #[test]
    fn grootle_prove_and_batch_verify_non_power_of_two_set() {
        let params = Params::test_params();
        let grootle = Grootle::new(
            params.h,
            params.g_grootle.clone(),
            params.h_grootle.clone(),
            params.n_grootle,
            params.m_grootle,
        )
        .unwrap();

        // Cover set of size 11 (< 2^4 = 16)
        let size = 11;
        let s_set: Vec<SparkPoint> = (0..size)
            .map(|_| params.g * SparkScalar::random(&mut UnwrapErr(SysRng)))
            .collect();
        let v_set: Vec<SparkPoint> = (0..size)
            .map(|_| params.f * SparkScalar::random(&mut UnwrapErr(SysRng)))
            .collect();

        let l = 6;
        let s_blind = SparkScalar::random(&mut UnwrapErr(SysRng));
        let v_blind = SparkScalar::random(&mut UnwrapErr(SysRng));
        let s1 = s_set[l] - params.h * s_blind;
        let v1 = v_set[l] - params.h * v_blind;
        let root = b"cover-set-root";

        let proof = grootle
            .prove(
                l,
                s_blind,
                &s_set,
                s1,
                v_blind,
                &v_set,
                v1,
                root,
                &mut UnwrapErr(SysRng),
            )
            .unwrap();
        assert!(grootle.verify_single(
            &s_set,
            s1,
            &v_set,
            v1,
            root,
            size,
            &proof,
            &mut UnwrapErr(SysRng)
        ));
        assert!(!grootle.verify_single(
            &s_set,
            s1,
            &v_set,
            v1,
            b"wrong-root",
            size,
            &proof,
            &mut UnwrapErr(SysRng)
        ));

        // Second proof over a smaller suffix (size = 7) of the same cover set (len = 11),
        // matching Grootle's `start_idx = set_len - size` alignment.
        let size2 = 7;
        let offset = size - size2;
        let l2 = 3;
        let s_blind2 = SparkScalar::random(&mut UnwrapErr(SysRng));
        let v_blind2 = SparkScalar::random(&mut UnwrapErr(SysRng));
        let s1_2 = s_set[offset + l2] - params.h * s_blind2;
        let v1_2 = v_set[offset + l2] - params.h * v_blind2;
        let root2 = b"cover-set-root-suffix-7";
        let proof2 = grootle
            .prove(
                l2,
                s_blind2,
                &s_set[offset..],
                s1_2,
                v_blind2,
                &v_set[offset..],
                v1_2,
                root2,
                &mut UnwrapErr(SysRng),
            )
            .unwrap();

        // Heterogeneous multi-proof batch verification passes.
        assert!(grootle.verify_batch(
            &s_set,
            &[s1_2, s1],
            &v_set,
            &[v1_2, v1],
            &[root2.as_slice(), root.as_slice()],
            &[size2, size],
            &[&proof2, &proof],
            &mut UnwrapErr(SysRng),
        ));

        // 1 valid + 1 tampered proof in batch must fail (both positions).
        let mut bad_proof2 = proof2.clone();
        bad_proof2.z_s += SparkScalar::ONE;
        assert!(!grootle.verify_batch(
            &s_set,
            &[s1_2, s1],
            &v_set,
            &[v1_2, v1],
            &[root2.as_slice(), root.as_slice()],
            &[size2, size],
            &[&bad_proof2, &proof],
            &mut UnwrapErr(SysRng),
        ));

        let mut bad_proof1 = proof.clone();
        bad_proof1.z_v += SparkScalar::ONE;
        assert!(!grootle.verify_batch(
            &s_set,
            &[s1_2, s1],
            &v_set,
            &[v1_2, v1],
            &[root2.as_slice(), root.as_slice()],
            &[size2, size],
            &[&proof2, &bad_proof1],
            &mut UnwrapErr(SysRng),
        ));
    }
}
