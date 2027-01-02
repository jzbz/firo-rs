//! Bulletproofs+ aggregated 64-bit range proofs matching
//! `src/libspark/bpplus.cpp` and `bpplus_proof.h`.

use alloc::vec;
use alloc::vec::Vec;

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write, encode_vec};
use k256::AffinePoint;
use k256::elliptic_curve::subtle::{Choice, ConditionallySelectable};
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::spark::decode_bounded_vec;
use crate::spark::error::SparkError;
use crate::spark::group::{MsmScratch, SparkPoint, UnifiedMsmAccum};
use crate::spark::scalar::SparkScalar;
use crate::spark::transcript::{LABEL_TRANSCRIPT_BPPLUS, Transcript};

/// Maximum inner-product reduction rounds permitted when decoding a [`BpPlusProof`]
/// (deployed Spark uses `log2(64 * 16) = 10` rounds).
pub const MAX_BPPLUS_ROUNDS: usize = 64;

/// Bulletproofs+ range proof (`spark::BPPlusProof`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BpPlusProof {
    /// Initial bit commitment `A`.
    pub a: SparkPoint,
    /// Inner-product final round commitment `A1`.
    pub a1: SparkPoint,
    /// Inner-product final blinding commitment `B`.
    pub b: SparkPoint,
    /// Final response `r1`.
    pub r1: SparkScalar,
    /// Final response `s1`.
    pub s1: SparkScalar,
    /// Final response `d1`.
    pub d1: SparkScalar,
    /// Left inner-product reduction points `L`.
    pub l: Vec<SparkPoint>,
    /// Right inner-product reduction points `R`.
    pub r: Vec<SparkPoint>,
}

impl Encodable for BpPlusProof {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.a.consensus_encode(writer)?;
        n += self.a1.consensus_encode(writer)?;
        n += self.b.consensus_encode(writer)?;
        n += self.r1.consensus_encode(writer)?;
        n += self.s1.consensus_encode(writer)?;
        n += self.d1.consensus_encode(writer)?;
        n += encode_vec(&self.l, writer)?;
        n += encode_vec(&self.r, writer)?;
        Ok(n)
    }
}

impl Decodable for BpPlusProof {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let a = SparkPoint::consensus_decode(reader)?;
        let a1 = SparkPoint::consensus_decode(reader)?;
        let b = SparkPoint::consensus_decode(reader)?;
        let r1 = SparkScalar::consensus_decode(reader)?;
        let s1 = SparkScalar::consensus_decode(reader)?;
        let d1 = SparkScalar::consensus_decode(reader)?;
        let l = decode_bounded_vec(reader, MAX_BPPLUS_ROUNDS)?;
        let r = decode_bounded_vec(reader, MAX_BPPLUS_ROUNDS)?;
        Ok(Self {
            a,
            a1,
            b,
            r1,
            s1,
            d1,
            l,
            r,
        })
    }
}

#[inline]
const fn is_nonzero_pow2(n: usize) -> bool {
    n.is_power_of_two()
}

#[inline]
const fn floor_log2(n: usize) -> usize {
    (usize::BITS - 1 - n.leading_zeros()) as usize
}

/// Bulletproofs+ aggregated range prover and batch verifier (`spark::BPPlus`).
#[derive(Debug, Clone)]
pub struct BpPlus {
    /// Value generator `G`.
    pub g: SparkPoint,
    /// Blinding generator `H`.
    pub h: SparkPoint,
    /// Vector generators `Gi`.
    pub gi: Vec<SparkPoint>,
    /// Vector generators `Hi`.
    pub hi: Vec<SparkPoint>,
    /// Bit length `N` (must be a non-zero power of 2, `64` in Spark).
    pub bit_len: usize,
}

/// Borrowed-generator Bulletproofs+ prover/verifier avoiding generator cloning.
pub(crate) struct BpPlusRef<'a> {
    g: SparkPoint,
    h: SparkPoint,
    gi: &'a [SparkPoint],
    hi: &'a [SparkPoint],
    bit_len: usize,
    two_n_minus_one: SparkScalar,
}

impl<'a> BpPlusRef<'a> {
    pub(crate) fn new(
        g: SparkPoint,
        h: SparkPoint,
        gi: &'a [SparkPoint],
        hi: &'a [SparkPoint],
        bit_len: usize,
    ) -> Result<Self, SparkError> {
        if gi.len() != hi.len()
            || !is_nonzero_pow2(bit_len)
            || bit_len > 128
            || gi.len() < bit_len
            || g.is_identity()
            || h.is_identity()
            || gi.iter().any(SparkPoint::is_identity)
            || hi.iter().any(SparkPoint::is_identity)
        {
            return Err(SparkError::InvalidProof("invalid BPPlus parameters"));
        }
        let mut two_n = SparkScalar::from_u64(2);
        for _ in 0..floor_log2(bit_len) {
            two_n = two_n.square();
        }
        let two_n_minus_one = two_n - SparkScalar::ONE;
        Ok(Self {
            g,
            h,
            gi,
            hi,
            bit_len,
            two_n_minus_one,
        })
    }
}

impl BpPlus {
    /// Creates a new [`BpPlus`] prover/verifier for `bit_len`-bit values.
    pub fn new(
        g: SparkPoint,
        h: SparkPoint,
        gi: Vec<SparkPoint>,
        hi: Vec<SparkPoint>,
        bit_len: usize,
    ) -> Result<Self, SparkError> {
        let _ = BpPlusRef::new(g, h, &gi, &hi, bit_len)?;
        Ok(Self {
            g,
            h,
            gi,
            hi,
            bit_len,
        })
    }

    fn as_ref(&self) -> Result<BpPlusRef<'_>, SparkError> {
        BpPlusRef::new(self.g, self.h, &self.gi, &self.hi, self.bit_len)
    }

    /// Generates an aggregated [`BpPlusProof`] proving each `v[j]` lies in `[0, 2^bit_len)`
    /// for commitments `C[j] = v[j]*G + r[j]*H` (`BPPlus::prove`).
    pub fn prove(
        &self,
        unpadded_v: &[SparkScalar],
        unpadded_r: &[SparkScalar],
        unpadded_c: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<BpPlusProof, SparkError> {
        self.as_ref()?
            .prove(unpadded_v, unpadded_r, unpadded_c, rng)
    }

    /// Verifies a single [`BpPlusProof`].
    pub fn verify_single(
        &self,
        unpadded_c: &[SparkPoint],
        proof: &BpPlusProof,
        rng: &mut impl CryptoRng,
    ) -> bool {
        self.verify_batch(&[unpadded_c], &[proof], rng)
    }

    /// Verifies a batch of [`BpPlusProof`]s in a single multi-scalar multiplication (`BPPlus::verify`).
    pub fn verify_batch(
        &self,
        unpadded_c_batch: &[&[SparkPoint]],
        proofs: &[&BpPlusProof],
        rng: &mut impl CryptoRng,
    ) -> bool {
        let Ok(inner) = self.as_ref() else {
            return false;
        };
        inner.verify_batch(unpadded_c_batch, proofs, rng)
    }
}

impl BpPlusRef<'_> {
    pub(crate) fn base_transcript(&self) -> Transcript {
        let mut base_tr = Transcript::new(LABEL_TRANSCRIPT_BPPLUS);
        base_tr.add_point("G", &self.g);
        base_tr.add_point("H", &self.h);
        base_tr.add_points("Gi", self.gi);
        base_tr.add_points("Hi", self.hi);
        base_tr.add_scalar("N", &SparkScalar::from_usize(self.bit_len));
        base_tr
    }

    pub(crate) fn prove(
        &self,
        unpadded_v: &[SparkScalar],
        unpadded_r: &[SparkScalar],
        unpadded_c: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<BpPlusProof, SparkError> {
        let base_tr = self.base_transcript();
        self.prove_with_base_tr(&base_tr, unpadded_v, unpadded_r, unpadded_c, rng)
    }

    pub(crate) fn prove_with_base_tr(
        &self,
        base_tr: &Transcript,
        unpadded_v: &[SparkScalar],
        unpadded_r: &[SparkScalar],
        unpadded_c: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<BpPlusProof, SparkError> {
        self.prove_with_prepared(base_tr, None, unpadded_v, unpadded_r, unpadded_c, rng)
    }

    pub(crate) fn prove_with_prepared(
        &self,
        base_tr: &Transcript,
        affine_gens: Option<(AffinePoint, AffinePoint, &[AffinePoint], &[AffinePoint])>,
        unpadded_v: &[SparkScalar],
        unpadded_r: &[SparkScalar],
        unpadded_c: &[SparkPoint],
        rng: &mut impl CryptoRng,
    ) -> Result<BpPlusProof, SparkError> {
        let unpadded_m = unpadded_c.len();
        if unpadded_m == 0 || unpadded_v.len() != unpadded_m || unpadded_r.len() != unpadded_m {
            return Err(SparkError::InvalidProof("bad BPPlus statement sizes"));
        }

        let m = if is_nonzero_pow2(unpadded_m) {
            unpadded_m
        } else {
            1usize << (floor_log2(unpadded_m) + 1)
        };
        let n = self.bit_len;
        let nm = n * m;
        if nm > self.gi.len() {
            return Err(SparkError::InvalidProof(
                "BPPlus exceeds generator capacity",
            ));
        }

        let mut tr = base_tr.clone();
        tr.add_points("C", unpadded_c);

        let mut v = Zeroizing::new(unpadded_v.to_vec());
        let mut r = Zeroizing::new(unpadded_r.to_vec());
        let mut c = unpadded_c.to_vec();
        v.resize(m, SparkScalar::ZERO);
        r.resize(m, SparkScalar::ZERO);
        c.resize(m, SparkPoint::IDENTITY);

        for j in 0..m {
            if self.g * v[j] + self.h * r[j] != c[j] {
                return Err(SparkError::InvalidProof(
                    "invalid BPPlus witness commitment",
                ));
            }
        }

        let (g_aff, h_aff, mut gi1_aff, mut hi1_aff) =
            if let Some((ga, ha, gi_a, hi_a)) = affine_gens {
                (ga, ha, gi_a[..nm].to_vec(), hi_a[..nm].to_vec())
            } else {
                let gh = SparkPoint::batch_to_affine_vartime(&[self.g, self.h]);
                (
                    gh[0],
                    gh[1],
                    SparkPoint::batch_to_affine_vartime(&self.gi[..nm]),
                    SparkPoint::batch_to_affine_vartime(&self.hi[..nm]),
                )
            };

        let mut a_l = Zeroizing::new(Vec::with_capacity(nm));
        let mut a_r = Zeroizing::new(Vec::with_capacity(nm));
        let alpha = Zeroizing::new(SparkScalar::random(rng));
        let mut proof_a = self.h * *alpha;
        let mut bit_idx = 0usize;
        for vj in v.iter() {
            let bits = vj.to_bits_le();
            if bits[n..].iter().any(|&b| b) {
                return Err(SparkError::InvalidProof(
                    "BPPlus witness value exceeds 2^bit_len - 1",
                ));
            }
            for &bit in bits.iter().take(n) {
                let s = SparkScalar::from_u64(u64::from(bit));
                a_l.push(s);
                a_r.push(s - SparkScalar::ONE);
                // When bit == 1: a_l = 1, a_r = 0 -> +gi[bit_idx].
                // When bit == 0: a_l = 0, a_r = -1 -> -hi[bit_idx].
                let selected = AffinePoint::conditional_select(
                    &(-hi1_aff[bit_idx]),
                    &gi1_aff[bit_idx],
                    Choice::from(u8::from(bit)),
                );
                proof_a.0 += &selected;
                bit_idx += 1;
            }
        }
        tr.add_point("A", &proof_a);

        let y = tr.challenge("y");
        let y_inv = y.invert_vartime().ok_or(SparkError::InvalidScalar)?;
        let z = tr.challenge("z");
        let z_sq = z.square();

        let mut y_powers = vec![SparkScalar::ZERO; nm + 2];
        y_powers[0] = SparkScalar::ONE;
        y_powers[1] = y;
        for i in 2..(nm + 2) {
            y_powers[i] = y_powers[i - 1] * y;
        }
        // Precompute y^(-2^k) for each halving round by squaring y_inv.
        let rounds = floor_log2(nm);
        let mut y_inv_pow2 = Vec::with_capacity(rounds);
        if rounds > 0 {
            let mut cur = y_inv;
            y_inv_pow2.push(cur);
            for _ in 1..rounds {
                cur = cur.square();
                y_inv_pow2.push(cur);
            }
        }

        let two = SparkScalar::from_u64(2);
        let mut d = vec![SparkScalar::ZERO; nm];
        d[0] = z_sq;
        for i in 1..n {
            d[i] = two * d[i - 1];
        }
        for j in 1..m {
            for i in 0..n {
                d[j * n + i] = d[(j - 1) * n + i] * z_sq;
            }
        }

        let mut a1 = Zeroizing::new((0..nm).map(|i| a_l[i] - z).collect::<Vec<_>>());
        let mut b1 = Zeroizing::new(
            (0..nm)
                .map(|i| a_r[i] + d[i] * y_powers[nm - i] + z)
                .collect::<Vec<_>>(),
        );

        let mut alpha1 = Zeroizing::new(*alpha);
        drop(alpha);
        let mut z_even = SparkScalar::ONE;
        for rj in r.iter() {
            z_even *= z_sq;
            *alpha1 += z_even * (*rj) * y_powers[nm + 1];
        }

        let mut gi1 = self.gi[..nm].to_vec();
        let mut hi1 = self.hi[..nm].to_vec();
        let mut n1 = nm;
        let mut round_idx = rounds;
        let mut proof_l = Vec::with_capacity(rounds);
        let mut proof_r = Vec::with_capacity(rounds);

        let mut l_pts: Vec<AffinePoint> = Vec::with_capacity(nm + 2);
        let mut l_scs = Zeroizing::new(Vec::with_capacity(nm + 2));
        let mut r_pts: Vec<AffinePoint> = Vec::with_capacity(nm + 2);
        let mut r_scs = Zeroizing::new(Vec::with_capacity(nm + 2));
        let mut msm_scratch = MsmScratch::with_capacity(nm + 2);

        while n1 > 1 {
            n1 /= 2;
            round_idx -= 1;
            let mut d_l = SparkScalar::random(rng);
            let mut d_r = SparkScalar::random(rng);

            let y_n1 = y_powers[n1];
            let y_n1_inv = y_inv_pow2[round_idx];

            let mut c_l = SparkScalar::ZERO;
            let mut c_r = SparkScalar::ZERO;
            for i in 0..n1 {
                let y_i1 = y_powers[i + 1];
                c_l += a1[i] * y_i1 * b1[i + n1];
                c_r += a1[i + n1] * y_i1 * b1[i];
            }
            c_r *= y_n1;

            l_pts.clear();
            l_scs.clear();
            r_pts.clear();
            r_scs.clear();

            for i in 0..n1 {
                l_pts.push(gi1_aff[i + n1]);
                l_scs.push(a1[i] * y_n1_inv);
                l_pts.push(hi1_aff[i]);
                l_scs.push(b1[i + n1]);

                r_pts.push(gi1_aff[i]);
                r_scs.push(a1[i + n1] * y_n1);
                r_pts.push(hi1_aff[i + n1]);
                r_scs.push(b1[i]);
            }
            l_pts.push(g_aff);
            l_scs.push(c_l);
            l_pts.push(h_aff);
            l_scs.push(d_l);

            r_pts.push(g_aff);
            r_scs.push(c_r);
            r_pts.push(h_aff);
            r_scs.push(d_r);

            let l_pt =
                SparkPoint::multi_exp_affine_with_scratch(&l_pts, &l_scs, &mut msm_scratch, true);
            let r_pt =
                SparkPoint::multi_exp_affine_with_scratch(&r_pts, &r_scs, &mut msm_scratch, true);
            proof_l.push(l_pt);
            proof_r.push(r_pt);

            tr.add_point("L", &l_pt);
            tr.add_point("R", &r_pt);
            let e = tr.challenge("e");
            let e_inv = e.invert_vartime().ok_or(SparkError::InvalidScalar)?;
            let e_y_n1_inv = e * y_n1_inv;
            let y_n1_e_inv = y_n1 * e_inv;

            for i in 0..n1 {
                gi1[i] = SparkPoint::lincomb2_vartime(gi1[i], e_inv, gi1[i + n1], e_y_n1_inv);
                hi1[i] = SparkPoint::lincomb2_vartime(hi1[i], e, hi1[i + n1], e_inv);
                a1[i] = a1[i] * e + a1[i + n1] * y_n1_e_inv;
                b1[i] = b1[i] * e_inv + b1[i + n1] * e;
            }
            gi1.truncate(n1);
            hi1.truncate(n1);
            a1.truncate(n1);
            b1.truncate(n1);

            if n1 > 1 {
                let mut combined = Vec::with_capacity(2 * n1);
                combined.extend_from_slice(&gi1);
                combined.extend_from_slice(&hi1);
                let mut combined_aff = SparkPoint::batch_to_affine_vartime(&combined);
                hi1_aff = combined_aff.split_off(n1);
                gi1_aff = combined_aff;
            }

            *alpha1 = d_l * e.square() + *alpha1 + d_r * e_inv.square();
            d_l.zeroize();
            d_r.zeroize();
        }

        let r_rand = Zeroizing::new(SparkScalar::random(rng));
        let s_rand = Zeroizing::new(SparkScalar::random(rng));
        let d_rand = Zeroizing::new(SparkScalar::random(rng));
        let eta_rand = Zeroizing::new(SparkScalar::random(rng));

        let g_a1_scalar = Zeroizing::new(*r_rand * y * b1[0] + *s_rand * y * a1[0]);
        let g_b_scalar = Zeroizing::new(*r_rand * y * *s_rand);
        let proof_a1 =
            gi1[0] * *r_rand + hi1[0] * *s_rand + self.g * *g_a1_scalar + self.h * *d_rand;
        let proof_b = self.g * *g_b_scalar + self.h * *eta_rand;

        tr.add_point("A1", &proof_a1);
        tr.add_point("B", &proof_b);
        let e1 = tr.challenge("e1");

        let r1 = *r_rand + a1[0] * e1;
        let s1 = *s_rand + b1[0] * e1;
        let d1 = *eta_rand + *d_rand * e1 + *alpha1 * e1.square();

        Ok(BpPlusProof {
            a: proof_a,
            a1: proof_a1,
            b: proof_b,
            r1,
            s1,
            d1,
            l: proof_l,
            r: proof_r,
        })
    }

    pub(crate) fn verify_batch(
        &self,
        unpadded_c_batch: &[&[SparkPoint]],
        proofs: &[&BpPlusProof],
        rng: &mut impl CryptoRng,
    ) -> bool {
        self.verify_batch_with_base_tr(None, unpadded_c_batch, proofs, rng)
    }

    pub(crate) fn verify_batch_with_base_tr(
        &self,
        cached_base_tr: Option<&Transcript>,
        unpadded_c_batch: &[&[SparkPoint]],
        proofs: &[&BpPlusProof],
        rng: &mut impl CryptoRng,
    ) -> bool {
        if unpadded_c_batch.len() != proofs.len() {
            return false;
        }
        if proofs.is_empty() {
            return true;
        }
        let mut rng_entropy = [0u8; 32];
        rng.fill_bytes(&mut rng_entropy);
        let mut seed_hasher = Sha256::new();
        seed_hasher.update(b"FIRO_BPPLUS_VERIFY_BATCH_V1");
        seed_hasher.update(rng_entropy);
        rng_entropy.zeroize();
        seed_hasher.update((proofs.len() as u64).to_le_bytes());
        for (cs, p) in unpadded_c_batch.iter().zip(proofs.iter()) {
            seed_hasher.update((cs.len() as u64).to_le_bytes());
            SparkPoint::for_each_bytes_batch(cs, |b| seed_hasher.update(b));
            seed_hasher.update(p.a.to_bytes());
            seed_hasher.update(p.a1.to_bytes());
            seed_hasher.update(p.b.to_bytes());
            seed_hasher.update(p.r1.to_bytes());
            seed_hasher.update(p.s1.to_bytes());
            seed_hasher.update(p.d1.to_bytes());
        }
        let seed: [u8; 32] = seed_hasher.finalize().into();
        let mut weight_counter = 0u64;

        let mut g_acc = SparkScalar::ZERO;
        let mut h_acc = SparkScalar::ZERO;
        let mut accum = UnifiedMsmAccum::with_capacity(0, 256);
        if !self.accumulate_batch(
            cached_base_tr,
            None,
            unpadded_c_batch,
            proofs,
            || loop {
                let mut wh = Sha256::new();
                wh.update(seed);
                wh.update(weight_counter.to_le_bytes());
                weight_counter = weight_counter.wrapping_add(1);
                let digest: [u8; 32] = wh.finalize().into();
                let w = SparkScalar::from_bytes_mod_order(&digest);
                if !w.is_zero() {
                    break w;
                }
            },
            &mut g_acc,
            &mut h_acc,
            &mut accum,
        ) {
            return false;
        }
        accum.push_point(self.g, g_acc);
        accum.push_point(self.h, h_acc);
        let mut scratch = MsmScratch::new();
        accum.finish(&mut scratch).is_identity()
    }

    /// Accumulates a batch of Bulletproofs+ range proofs into a shared [`UnifiedMsmAccum`],
    /// deduplicating `Gi`/`Hi` range generators across all proofs and folding `G`/`H`
    /// contributions into `g_acc`/`h_acc`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn accumulate_batch(
        &self,
        cached_base_tr: Option<&Transcript>,
        affine_gens: Option<(&[AffinePoint], &[AffinePoint])>,
        unpadded_c_batch: &[&[SparkPoint]],
        proofs: &[&BpPlusProof],
        mut next_weight: impl FnMut() -> SparkScalar,
        g_acc: &mut SparkScalar,
        h_acc: &mut SparkScalar,
        accum: &mut UnifiedMsmAccum,
    ) -> bool {
        if unpadded_c_batch.len() != proofs.len() {
            return false;
        }
        if proofs.is_empty() {
            return true;
        }

        let n = self.bit_len;
        let mut max_m = 0usize;

        for (c_slice, proof) in unpadded_c_batch.iter().zip(proofs.iter()) {
            let unpadded_m = c_slice.len();
            if unpadded_m == 0 {
                return false;
            }
            let m = if is_nonzero_pow2(unpadded_m) {
                unpadded_m
            } else {
                1usize << (floor_log2(unpadded_m) + 1)
            };
            if m > max_m {
                max_m = m;
            }
            let rounds = proof.l.len();
            if proof.r.len() != rounds || floor_log2(n * m) != rounds {
                return false;
            }
        }
        let max_nm = max_m * n;
        if max_nm > self.gi.len() {
            return false;
        }

        let mut gi_scalars = vec![SparkScalar::ZERO; max_nm];
        let mut hi_scalars = vec![SparkScalar::ZERO; max_nm];

        // Reuse cached generator prefix transcript if provided, or hash once for this batch.
        let owned_base_tr;
        let base_tr = if let Some(tr) = cached_base_tr {
            tr
        } else {
            owned_base_tr = self.base_transcript();
            &owned_base_tr
        };

        for (c_slice, &proof) in unpadded_c_batch.iter().zip(proofs.iter()) {
            let unpadded_m = c_slice.len();
            let rounds = proof.l.len();
            let w = next_weight();

            let mut tr = base_tr.clone();
            tr.add_points("C", c_slice);
            tr.add_point("A", &proof.a);

            let m = if is_nonzero_pow2(unpadded_m) {
                unpadded_m
            } else {
                1usize << (floor_log2(unpadded_m) + 1)
            };

            let y = tr.challenge("y");
            if y.is_zero() {
                return false;
            }
            let z = tr.challenge("z");
            if z.is_zero() {
                return false;
            }
            let z_sq = z.square();

            let mut e = Vec::with_capacity(rounds);
            for j in 0..rounds {
                tr.add_point("L", &proof.l[j]);
                tr.add_point("R", &proof.r[j]);
                let ej = tr.challenge("e");
                if ej.is_zero() {
                    return false;
                }
                e.push(ej);
            }

            // Batch-invert [y, e[0], ..., e[rounds - 1]] in a single variable-time inversion.
            let mut to_inv = Vec::with_capacity(1 + rounds);
            to_inv.push(y);
            to_inv.extend_from_slice(&e);
            let mut prefix = Vec::with_capacity(to_inv.len());
            let mut acc = SparkScalar::ONE;
            for &val in &to_inv {
                prefix.push(acc);
                acc *= val;
            }
            let Some(mut inv_acc) = acc.invert_vartime() else {
                return false;
            };
            let mut invs = vec![SparkScalar::ZERO; to_inv.len()];
            for idx in (0..to_inv.len()).rev() {
                invs[idx] = inv_acc * prefix[idx];
                inv_acc *= to_inv[idx];
            }
            let y_inv = invs[0];
            let e_inv = &invs[1..];

            // Compute both `sum_y = sum_{k=1..=nm} y^k` and `y_nm = y^(nm)` in `rounds` squarings.
            let mut sum_y = y;
            let mut y_nm = y;
            for _ in 0..rounds {
                sum_y += sum_y * y_nm;
                y_nm = y_nm.square();
            }
            let y_nm_1 = y_nm * y;

            tr.add_point("A1", &proof.a1);
            tr.add_point("B", &proof.b);
            let e1 = tr.challenge("e1");
            if e1.is_zero() {
                return false;
            }
            let e1_sq = e1.square();

            let mut c_scalar = (-e1_sq) * z_sq * y_nm_1 * w;
            for &cj in *c_slice {
                accum.push_point(cj, c_scalar);
                c_scalar *= z_sq;
            }

            accum.push_point(proof.b, -w);
            accum.push_point(proof.a1, (-w) * e1);
            accum.push_point(proof.a, (-w) * e1_sq);

            *h_acc += w * proof.d1;

            let nm = n * m;

            let mut sum_d = z_sq;
            let mut temp_z = sum_d;
            let mut temp_2m = 2 * m;
            while temp_2m > 2 {
                sum_d += sum_d * temp_z;
                temp_z = temp_z.square();
                temp_2m /= 2;
            }
            sum_d *= self.two_n_minus_one;

            *g_acc +=
                w * (proof.r1 * y * proof.s1 + e1_sq * (y_nm_1 * z * sum_d + (z_sq - z) * sum_y));

            // Expand Bulletproofs s-vector in nm - 1 multiplications instead of O(nm * rounds).
            let mut s = vec![SparkScalar::ZERO; nm];
            let mut s0 = SparkScalar::ONE;
            for &ej_inv in e_inv {
                s0 *= ej_inv;
            }
            s[0] = s0;
            for k in 0..rounds {
                let step = 1usize << k;
                let e_sq = e[rounds - 1 - k].square();
                for i in 0..step {
                    s[step + i] = s[i] * e_sq;
                }
            }

            let w_r1_e1 = w * proof.r1 * e1;
            let w_s1_e1 = w * proof.s1 * e1;
            let w_e1_sq = w * e1_sq;
            let w_e1_sq_z = w_e1_sq * z;

            let mut iter_y_inv = SparkScalar::ONE;
            let mut iter_y_nm = y_nm;
            let mut z_chunk = z_sq;
            for chunk_j in 0..m {
                let mut d_val = z_chunk;
                for bit_i in 0..n {
                    let i = chunk_j * n + bit_i;
                    gi_scalars[i] += w_r1_e1 * iter_y_inv * s[i] + w_e1_sq_z;
                    hi_scalars[i] +=
                        w_s1_e1 * s[nm - 1 - i] - w_e1_sq * (d_val * iter_y_nm) - w_e1_sq_z;
                    iter_y_inv *= y_inv;
                    iter_y_nm *= y_inv;
                    d_val = d_val + d_val;
                }
                z_chunk *= z_sq;
            }

            let neg_w_e1_sq = w * (-e1_sq);
            for j in 0..rounds {
                accum.push_point(proof.l[j], neg_w_e1_sq * e[j].square());
                accum.push_point(proof.r[j], neg_w_e1_sq * e_inv[j].square());
            }
        }

        if let Some((gi_aff, hi_aff)) = affine_gens {
            for i in 0..max_nm {
                accum.push_affine(gi_aff[i], gi_scalars[i]);
                accum.push_affine(hi_aff[i], hi_scalars[i]);
            }
        } else {
            for i in 0..max_nm {
                accum.push_point(self.gi[i], gi_scalars[i]);
                accum.push_point(self.hi[i], hi_scalars[i]);
            }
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
    fn bpplus_non_power_of_two_and_batch_verify() {
        let params = Params::test_params();
        let bp = BpPlus::new(
            params.g,
            params.h,
            params.g_range.clone(),
            params.h_range.clone(),
            64,
        )
        .unwrap();

        // 3 commitments (padded internally to 4)
        let vs = [
            SparkScalar::from_u64(0),
            SparkScalar::from_u64(123_456_789),
            SparkScalar::from_u64(u64::MAX),
        ];
        let rs: Vec<SparkScalar> = (0..3)
            .map(|_| SparkScalar::random(&mut UnwrapErr(SysRng)))
            .collect();
        let cs: Vec<SparkPoint> = vs
            .iter()
            .zip(rs.iter())
            .map(|(&v, &r)| params.g * v + params.h * r)
            .collect();

        let proof = bp.prove(&vs, &rs, &cs, &mut UnwrapErr(SysRng)).unwrap();
        assert!(bp.verify_single(&cs, &proof, &mut UnwrapErr(SysRng)));

        // Tampered commitment fails
        let mut bad_cs = cs.clone();
        bad_cs[1] += params.g;
        assert!(!bp.verify_single(&bad_cs, &proof, &mut UnwrapErr(SysRng)));

        // Second heterogeneous proof with 1 commitment batched alongside the 3-commitment proof.
        let v1 = [SparkScalar::from_u64(42)];
        let r1 = [SparkScalar::random(&mut UnwrapErr(SysRng))];
        let c1 = [params.g * v1[0] + params.h * r1[0]];
        let proof1 = bp.prove(&v1, &r1, &c1, &mut UnwrapErr(SysRng)).unwrap();

        assert!(bp.verify_batch(
            &[&c1[..], &cs[..]],
            &[&proof1, &proof],
            &mut UnwrapErr(SysRng),
        ));

        // 1 valid + 1 tampered proof in batch must fail (both positions).
        let mut bad_proof1 = proof1.clone();
        bad_proof1.r1 += SparkScalar::ONE;
        assert!(!bp.verify_batch(
            &[&c1[..], &cs[..]],
            &[&bad_proof1, &proof],
            &mut UnwrapErr(SysRng),
        ));

        let mut bad_proof3 = proof.clone();
        bad_proof3.d1 += SparkScalar::ONE;
        assert!(!bp.verify_batch(
            &[&c1[..], &cs[..]],
            &[&proof1, &bad_proof3],
            &mut UnwrapErr(SysRng),
        ));

        // Out-of-range witness value v = 2^64 must be rejected by prove().
        let v_oob = SparkScalar::from_u64(u64::MAX) + SparkScalar::ONE;
        let r_oob = SparkScalar::random(&mut UnwrapErr(SysRng));
        let c_oob = params.g * v_oob + params.h * r_oob;
        assert!(
            bp.prove(&[v_oob], &[r_oob], &[c_oob], &mut UnwrapErr(SysRng))
                .is_err()
        );

        // Mutating public BpPlus fields to invalid parameters fails gracefully instead of panicking.
        let mut mutated = bp.clone();
        mutated.bit_len = 3; // not a power of two
        assert!(
            mutated
                .prove(&v1, &r1, &c1, &mut UnwrapErr(SysRng))
                .is_err()
        );
        assert!(!mutated.verify_single(&c1, &proof1, &mut UnwrapErr(SysRng)));
    }
}
