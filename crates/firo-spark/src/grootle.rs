//! Grootle one-out-of-many zero-knowledge membership proofs matching
//! `src/libspark/grootle.cpp` and `grootle_proof.h`.

use alloc::vec;
use alloc::vec::Vec;

use firo_primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write, encode_vec};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::decode_bounded_vec;
use crate::error::SparkError;
use crate::group::SparkPoint;
use crate::scalar::SparkScalar;
use crate::transcript::{LABEL_TRANSCRIPT_GROOTLE, Transcript};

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
        if n < 2 || m < 2 || !pow_ok || gi.len() != nm || hi.len() != nm {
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

        // Compute A
        let mut a = Zeroizing::new(vec![SparkScalar::ZERO; nm]);
        for j in 0..self.m {
            for i in 1..self.n {
                let r = SparkScalar::random(rng);
                a[j * self.n + i] = r;
                a[j * self.n] -= r;
            }
        }
        let d = Zeroizing::new(a.iter().map(|ai| -ai.square()).collect::<Vec<_>>());
        let r_a = Zeroizing::new(SparkScalar::random(rng));
        let commit_a = vector_commit(self.gi, self.hi, &a, &d, self.h, *r_a);

        // Compute B
        let sigma = Zeroizing::new(convert_to_sigma(l, self.n, self.m));
        let two = SparkScalar::from_u64(2);
        let c = Zeroizing::new(
            (0..nm)
                .map(|i| a[i] * (SparkScalar::ONE - two * sigma[i]))
                .collect::<Vec<_>>(),
        );
        let r_b = Zeroizing::new(SparkScalar::random(rng));
        let commit_b = vector_commit(self.gi, self.hi, &sigma, &c, self.h, *r_b);

        // Compute polynomial convolutions P_i_j stored column-major (`p_cols[j * size + i]`)
        // to avoid `O(size)` per-row Vec allocations and the final column transpose copy.
        let mut p_cols = vec![SparkScalar::ZERO; self.m * size];
        let mut digits = vec![0usize; self.m];
        let mut coeffs = Vec::with_capacity(self.m + 1);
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
        let last_digits = decompose(size - 1, self.n, self.m);
        let l_digits = decompose(l, self.n, self.m);

        let mut p_i_sum = vec![SparkScalar::ONE];
        let mut partial_p_s: Vec<Vec<SparkScalar>> = Vec::with_capacity(self.m);
        for j in (0..self.m).rev() {
            partial_p_s.push(p_i_sum.clone());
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

        // Offset commitments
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

        let mut x_pts = Vec::with_capacity(self.m);
        let mut x1_pts = Vec::with_capacity(self.m);
        for j in 0..self.m {
            let p_col = &p_cols[j * size..(j + 1) * size];
            x_pts.push(SparkPoint::multi_exp(&s_offset, p_col) + self.h * rho_s[j]);
            x1_pts.push(SparkPoint::multi_exp(&v_offset, p_col) + self.h * rho_v[j]);
        }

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
        let cap = self.n.pow(self.m as u32);
        let num_proofs = proofs.len();
        if s_set.is_empty()
            || s_set.len() > cap
            || s_set.len() != v_set.len()
            || s1_batch.len() != num_proofs
            || v1_batch.len() != num_proofs
            || roots.len() != num_proofs
            || sizes.len() != num_proofs
        {
            return false;
        }
        if num_proofs == 0 {
            return true;
        }

        for (t, proof) in proofs.iter().enumerate() {
            if sizes[t] == 0
                || sizes[t] > s_set.len()
                || proof.x.len() != self.m
                || proof.x1.len() != self.m
                || proof.f.len() != self.m * (self.n - 1)
                || proof.a.is_identity()
                || proof.b.is_identity()
            {
                return false;
            }
            for j in 0..self.m {
                if proof.x[j].is_identity() || proof.x1[j].is_identity() {
                    return false;
                }
            }
        }

        let bind_weight = SparkScalar::random(rng);
        let set_len = s_set.len();

        let nm = self.n * self.m;
        let mut h_scalar = SparkScalar::ZERO;
        let mut gi_scalars = vec![SparkScalar::ZERO; nm];
        let mut hi_scalars = vec![SparkScalar::ZERO; nm];
        let mut commit_scalars = vec![SparkScalar::ZERO; set_len];

        let mut points = Vec::new();
        let mut scalars = Vec::new();

        let owned_base_tr;
        let base_tr = if let Some(tr) = cached_base_tr {
            tr
        } else {
            owned_base_tr = self.base_transcript();
            &owned_base_tr
        };

        for (t, &proof) in proofs.iter().enumerate() {
            let mut tr = base_tr.clone();
            tr.add_bytes("root", roots[t]);
            tr.add_point("S1", &s1_batch[t]);
            tr.add_point("V1", &v1_batch[t]);
            tr.add_point("A", &proof.a);
            tr.add_point("B", &proof.b);
            tr.add_points("X", &proof.x);
            tr.add_points("X1", &proof.x1);
            let x_chal = tr.challenge("x");

            let w1 = SparkScalar::random(rng);
            let w2 = SparkScalar::random(rng);

            let Some(f_full) = compute_fs(proof, x_chal, self.n, self.m) else {
                return false;
            };

            let size = sizes[t];

            points.push(proof.a);
            scalars.push(-w1);
            points.push(proof.b);
            scalars.push((-x_chal) * w1);

            h_scalar += proof.z * w1;
            for i in 0..nm {
                gi_scalars[i] += f_full[i] * w1;
                hi_scalars[i] += f_full[i] * (x_chal - f_full[i]) * w1;
            }

            h_scalar += (proof.z_s + bind_weight * proof.z_v) * (-w2);

            let mut f_sum_scaled = SparkScalar::ZERO;
            let start_idx = set_len - size;
            let end_idx = start_idx + size - 1;
            let mut cursor = start_idx;
            compute_batch_fis(
                &mut f_sum_scaled,
                w2,
                self.m as isize,
                &f_full,
                &mut cursor,
                start_idx,
                end_idx,
                &mut commit_scalars,
                self.n,
            );

            let last_digits = decompose(size - 1, self.n, self.m);
            let mut pow = SparkScalar::ONE;
            let mut f_part_product = Vec::with_capacity(self.m);
            for j in (0..self.m).rev() {
                f_part_product.push(pow);
                pow *= f_full[j * self.n + last_digits[j]];
            }

            let mut x_powers = SparkScalar::ONE;
            for j in 0..self.m {
                let mut fi_sum = SparkScalar::ZERO;
                for i in (last_digits[j] + 1)..self.n {
                    fi_sum += f_full[j * self.n + i];
                }
                pow += fi_sum * x_powers * f_part_product[self.m - j - 1];
                x_powers *= x_chal;
            }

            let pow_scaled = pow * w2;
            f_sum_scaled += pow_scaled;
            commit_scalars[set_len - 1] += pow_scaled;

            let s1_scalar = -f_sum_scaled;
            points.push(s1_batch[t]);
            scalars.push(s1_scalar);
            points.push(v1_batch[t]);
            scalars.push(s1_scalar * bind_weight);

            let mut x_pow = SparkScalar::ONE;
            for j in 0..self.m {
                if x_pow.is_zero() {
                    return false;
                }
                let x_scalar = (-x_pow) * w2;
                points.push(proof.x[j]);
                scalars.push(x_scalar);
                points.push(proof.x1[j]);
                scalars.push(x_scalar * bind_weight);
                x_pow *= x_chal;
            }
        }

        points.push(self.h);
        scalars.push(h_scalar);
        for i in 0..nm {
            points.push(self.gi[i]);
            scalars.push(gi_scalars[i]);
            points.push(self.hi[i]);
            scalars.push(hi_scalars[i]);
        }
        for i in 0..set_len {
            let sc = commit_scalars[i];
            if !sc.is_zero() {
                points.push(s_set[i]);
                scalars.push(sc);
                points.push(v_set[i]);
                scalars.push(sc * bind_weight);
            }
        }

        SparkPoint::multi_exp_vartime(&points, &scalars).is_identity()
    }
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

fn vector_commit(
    gi: &[SparkPoint],
    hi: &[SparkPoint],
    a: &[SparkScalar],
    b: &[SparkScalar],
    h: SparkPoint,
    r: SparkScalar,
) -> SparkPoint {
    SparkPoint::multi_exp(gi, a) + SparkPoint::multi_exp(hi, b) + h * r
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

#[allow(clippy::too_many_arguments)]
fn compute_batch_fis(
    f_sum_scaled: &mut SparkScalar,
    f_i: SparkScalar,
    mut j: isize,
    f: &[SparkScalar],
    cursor: &mut usize,
    start_idx: usize,
    end_idx: usize,
    commit_scalars: &mut [SparkScalar],
    n: usize,
) {
    if *cursor >= end_idx {
        return;
    }
    j -= 1;
    if j == -1 {
        if *cursor >= start_idx {
            commit_scalars[*cursor] += f_i;
            *cursor += 1;
            *f_sum_scaled += f_i;
        }
        return;
    }
    let ju = j as usize;
    for i in 0..n {
        if *cursor >= end_idx {
            return;
        }
        let t = f[ju * n + i] * f_i;
        compute_batch_fis(
            f_sum_scaled,
            t,
            j,
            f,
            cursor,
            start_idx,
            end_idx,
            commit_scalars,
            n,
        );
    }
}

#[cfg(test)]
mod tests {
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;
    use crate::params::Params;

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
