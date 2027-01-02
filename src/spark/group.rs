//! secp256k1 group element wrapper matching Firo Core's 34-byte `secp_primitives::GroupElement`.
//!
//! Wire format (`GroupElement::serialize_size = 34`):
//! - `bytes[0..32]`: big-endian affine `x` coordinate (`0` for infinity)
//! - `bytes[32]`: `y` oddness byte (`0` even, `1` odd; on deserialize, matches
//!   `secp256k1_ge_set_xo_var` where `odd >= 2` always negates the quadratic-residue root!)
//! - `bytes[33]`: infinity flag (`0` finite, non-zero infinity)

use alloc::vec::Vec;
use core::ops::{Add, AddAssign, Mul, Neg, Sub, SubAssign};

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::hazmat::FieldArithmetic;
use k256::elliptic_curve::ops::{LinearCombination, MulVartime};
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::elliptic_curve::{BatchNormalize, CurveAffine, Group};
use k256::{AffinePoint, ProjectivePoint, Sec1Point, Secp256k1};
use zeroize::Zeroize;

type FieldElement = <Secp256k1 as FieldArithmetic>::FieldElement;

/// secp256k1 GLV endomorphism beta (`beta^3 = 1 mod p`, `phi(x, y) = (beta * x, y)`).
const ENDOMORPHISM_BETA_BE: [u8; 32] = [
    0x7a, 0xe9, 0x6a, 0x2b, 0x65, 0x7c, 0x07, 0x10, 0x6e, 0x64, 0x47, 0x9e, 0xac, 0x34, 0x34, 0xe9,
    0x9c, 0xf0, 0x49, 0x75, 0x12, 0xf5, 0x89, 0x95, 0xc1, 0x39, 0x6c, 0x28, 0x71, 0x95, 0x01, 0xee,
];

/// Reusable scratchpad for GLV-accelerated signed-digit Pippenger MSM.
#[derive(Default, Clone, Debug)]
pub(crate) struct MsmScratch {
    buckets: Vec<ProjectivePoint>,
    populated: Vec<bool>,
    half_scalars: Vec<u128>,
    half_points: Vec<AffinePoint>,
    carries: Vec<u8>,
}

impl MsmScratch {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            buckets: Vec::new(),
            populated: Vec::new(),
            half_scalars: Vec::new(),
            half_points: Vec::new(),
            carries: Vec::new(),
        }
    }

    pub(crate) fn with_capacity(max_terms: usize) -> Self {
        let half_cap = max_terms.saturating_mul(2);
        let w = optimal_glv_window(half_cap);
        let num_buckets = 1usize << (w - 1);
        Self {
            buckets: Vec::with_capacity(num_buckets),
            populated: Vec::with_capacity(num_buckets),
            half_scalars: Vec::with_capacity(half_cap),
            half_points: Vec::with_capacity(half_cap),
            carries: Vec::with_capacity(half_cap),
        }
    }
}

/// Accumulator for unified multi-proof MSM verification that avoids re-normalizing
/// pre-normalized affine generators while batch-normalizing dynamic proof points once.
pub(crate) struct UnifiedMsmAccum {
    affine_pts: Vec<AffinePoint>,
    affine_scs: Vec<SparkScalar>,
    proj_pts: Vec<ProjectivePoint>,
    proj_scs: Vec<SparkScalar>,
    unit_acc: ProjectivePoint,
}

impl UnifiedMsmAccum {
    pub(crate) fn with_capacity(affine_cap: usize, proj_cap: usize) -> Self {
        Self {
            affine_pts: Vec::with_capacity(affine_cap),
            affine_scs: Vec::with_capacity(affine_cap),
            proj_pts: Vec::with_capacity(proj_cap),
            proj_scs: Vec::with_capacity(proj_cap),
            unit_acc: ProjectivePoint::IDENTITY,
        }
    }

    #[inline]
    pub(crate) fn push_affine(&mut self, pt: AffinePoint, sc: SparkScalar) {
        if sc.is_zero() || bool::from(pt.is_identity()) {
            return;
        }
        if sc == SparkScalar::ONE {
            self.unit_acc += &pt;
        } else if sc == -SparkScalar::ONE {
            self.unit_acc += &(-pt);
        } else {
            self.affine_pts.push(pt);
            self.affine_scs.push(sc);
        }
    }

    #[inline]
    pub(crate) fn push_point(&mut self, pt: SparkPoint, sc: SparkScalar) {
        if sc.is_zero() || pt.is_identity() {
            return;
        }
        if sc == SparkScalar::ONE {
            self.unit_acc += pt.0;
        } else if sc == -SparkScalar::ONE {
            self.unit_acc -= pt.0;
        } else {
            self.proj_pts.push(pt.0);
            self.proj_scs.push(sc);
        }
    }

    pub(crate) fn finish(mut self, scratch: &mut MsmScratch) -> SparkPoint {
        let total_active = self.affine_pts.len() + self.proj_pts.len();
        if total_active == 0 {
            return SparkPoint(self.unit_acc);
        }
        if total_active < 24 {
            let mut acc = self.unit_acc;
            if !self.proj_pts.is_empty() {
                acc += small_lincomb_vartime(&self.proj_pts, &self.proj_scs);
            }
            if !self.affine_pts.is_empty() {
                let mut proj_from_aff = Vec::with_capacity(self.affine_pts.len());
                for pt in &self.affine_pts {
                    proj_from_aff.push(ProjectivePoint::from(*pt));
                }
                acc += small_lincomb_vartime(&proj_from_aff, &self.affine_scs);
            }
            return SparkPoint(acc);
        }

        if !self.proj_pts.is_empty() {
            self.affine_pts.reserve(self.proj_pts.len());
            batch_normalize_proj_into(&self.proj_pts, &mut self.affine_pts);
            self.affine_scs.extend_from_slice(&self.proj_scs);
            drop(self.proj_pts);
            drop(self.proj_scs);
        }

        let msm = msm_affine_glv_inner(&self.affine_pts, &self.affine_scs, scratch, false);
        SparkPoint(msm + self.unit_acc)
    }
}

/// Optimal signed-digit Pippenger window width `w` in `4..=13` for `n_half` 128-bit GLV
/// half-terms under k256 complete projective/mixed addition costs (`ceil(129 / w) * (n + 2^w)`).
#[inline]
const fn optimal_glv_window(n_half: usize) -> usize {
    if n_half < 44 {
        4
    } else if n_half < 144 {
        5
    } else if n_half < 342 {
        6
    } else if n_half < 960 {
        7
    } else if n_half < 1_664 {
        8
    } else if n_half < 2_816 {
        9
    } else if n_half < 11_264 {
        10
    } else if n_half < 24_576 {
        11
    } else if n_half < 40_960 {
        12
    } else {
        13
    }
}

/// Computes the secp256k1 GLV endomorphism `phi(x, y) = (beta * x, y)` in affine form.
#[inline]
pub(crate) fn affine_endomorphism(p: &AffinePoint) -> AffinePoint {
    if bool::from(p.is_identity()) {
        return AffinePoint::IDENTITY;
    }
    #[cfg(feature = "std")]
    let beta = *{
        static BETA: std::sync::OnceLock<FieldElement> = std::sync::OnceLock::new();
        BETA.get_or_init(|| {
            Option::<FieldElement>::from(FieldElement::from_repr(ENDOMORPHISM_BETA_BE.into()))
                .expect("valid beta constant")
        })
    };
    #[cfg(not(feature = "std"))]
    let beta = Option::<FieldElement>::from(FieldElement::from_repr(ENDOMORPHISM_BETA_BE.into()))
        .expect("valid beta constant");
    let x = Option::<FieldElement>::from(FieldElement::from_repr(p.x())).expect("valid affine x");
    let x_beta = x * beta;
    Option::<AffinePoint>::from(AffinePoint::from_coordinates(&x_beta.to_repr(), &p.y()))
        .expect("endomorphism of valid point lies on curve")
}

/// Batch-normalizes a slice of non-identity projective points in 64-point stack chunks
/// using Montgomery's trick (compatible with `no_std` without `k256/alloc`).
pub(crate) fn batch_normalize_proj_into(points: &[ProjectivePoint], out: &mut Vec<AffinePoint>) {
    for chunk in points.chunks(64) {
        if chunk.len() == 64 {
            let arr: [ProjectivePoint; 64] = chunk.try_into().unwrap();
            out.extend_from_slice(&ProjectivePoint::batch_normalize_vartime(&arr));
        } else {
            let mut arr = [ProjectivePoint::GENERATOR; 64];
            arr[..chunk.len()].copy_from_slice(chunk);
            let norm = ProjectivePoint::batch_normalize_vartime(&arr);
            out.extend_from_slice(&norm[..chunk.len()]);
        }
    }
}

fn small_lincomb_vartime(pts: &[ProjectivePoint], scs: &[SparkScalar]) -> ProjectivePoint {
    let mut acc = ProjectivePoint::IDENTITY;
    let mut i = 0usize;
    let m = pts.len();
    while i + 8 <= m {
        acc += ProjectivePoint::lincomb_vartime(&[
            (pts[i], scs[i].0),
            (pts[i + 1], scs[i + 1].0),
            (pts[i + 2], scs[i + 2].0),
            (pts[i + 3], scs[i + 3].0),
            (pts[i + 4], scs[i + 4].0),
            (pts[i + 5], scs[i + 5].0),
            (pts[i + 6], scs[i + 6].0),
            (pts[i + 7], scs[i + 7].0),
        ]);
        i += 8;
    }
    if i + 4 <= m {
        acc += ProjectivePoint::lincomb_vartime(&[
            (pts[i], scs[i].0),
            (pts[i + 1], scs[i + 1].0),
            (pts[i + 2], scs[i + 2].0),
            (pts[i + 3], scs[i + 3].0),
        ]);
        i += 4;
    }
    if i + 2 <= m {
        acc += ProjectivePoint::lincomb_vartime(&[(pts[i], scs[i].0), (pts[i + 1], scs[i + 1].0)]);
        i += 2;
    }
    if i < m {
        acc += pts[i].mul_vartime(scs[i].0);
    }
    acc
}

fn small_lincomb_ct(pts: &[ProjectivePoint], scs: &[SparkScalar]) -> ProjectivePoint {
    let mut acc = ProjectivePoint::IDENTITY;
    let mut i = 0usize;
    let m = pts.len();
    while i + 4 <= m {
        acc += ProjectivePoint::lincomb(&[
            (pts[i], scs[i].0),
            (pts[i + 1], scs[i + 1].0),
            (pts[i + 2], scs[i + 2].0),
            (pts[i + 3], scs[i + 3].0),
        ]);
        i += 4;
    }
    if i + 2 <= m {
        acc += ProjectivePoint::lincomb(&[(pts[i], scs[i].0), (pts[i + 1], scs[i + 1].0)]);
        i += 2;
    }
    if i < m {
        acc += pts[i] * scs[i].0;
    }
    acc
}

/// Core GLV-accelerated signed-digit Pippenger MSM over pre-normalized `AffinePoint`s
/// with bottom-up carry-only window scanning (zero `num_windows * m` digit table allocation).
///
/// Under `feature = "parallel"`, distributes independent Pippenger windows across `rayon`
/// workers when `n_half >= 1024` (e.g. 32,768-coin Spark V2 cover-set verification).
fn msm_affine_glv_inner(
    affine_pts: &[AffinePoint],
    active_scs: &[SparkScalar],
    scratch: &mut MsmScratch,
    zeroize_scalars: bool,
) -> ProjectivePoint {
    debug_assert_eq!(affine_pts.len(), active_scs.len());
    scratch.half_scalars.clear();
    scratch.half_points.clear();
    scratch
        .half_scalars
        .reserve(affine_pts.len().saturating_mul(2));
    scratch
        .half_points
        .reserve(affine_pts.len().saturating_mul(2));

    for (pt, sc) in affine_pts.iter().zip(active_scs.iter()) {
        if sc.is_zero() || bool::from(pt.is_identity()) {
            continue;
        }
        let ((k1, neg1), (k2, neg2)) = sc.split_lambda_signed();
        if k1 != 0 {
            let p1 = if neg1 { -(*pt) } else { *pt };
            scratch.half_scalars.push(k1);
            scratch.half_points.push(p1);
        }
        if k2 != 0 {
            let phi = affine_endomorphism(pt);
            let p2 = if neg2 { -phi } else { phi };
            scratch.half_scalars.push(k2);
            scratch.half_points.push(p2);
        }
    }

    msm_half_terms_inner(scratch, zeroize_scalars, true)
}

/// Pre-decomposed GLV scalar pair `((k1, neg1), (k2, neg2))`.
pub(crate) type GlvSplit = ((u128, bool), (u128, bool));

/// Evaluates a GLV-accelerated signed-digit Pippenger MSM over pre-split
/// [`GlvSplit`] scalar pairs and precomputed `phi(P) = (beta * x, y)` affine points,
/// allowing callers running multiple MSMs over the same point basis (such as Grootle
/// `S` and `V` offset sets across `m` columns) to compute `phi(P)` once and disable
/// nested window parallelism when an outer `rayon` loop is already active.
pub(crate) fn msm_affine_pre_split_with_phi(
    affine_pts: &[AffinePoint],
    phi_pts: &[AffinePoint],
    splits: &[GlvSplit],
    scratch: &mut MsmScratch,
    zeroize_scalars: bool,
    allow_parallel: bool,
) -> SparkPoint {
    debug_assert_eq!(affine_pts.len(), phi_pts.len());
    debug_assert_eq!(affine_pts.len(), splits.len());
    scratch.half_scalars.clear();
    scratch.half_points.clear();
    scratch
        .half_scalars
        .reserve(affine_pts.len().saturating_mul(2));
    scratch
        .half_points
        .reserve(affine_pts.len().saturating_mul(2));

    for ((pt, phi), &((k1, neg1), (k2, neg2))) in
        affine_pts.iter().zip(phi_pts.iter()).zip(splits.iter())
    {
        if bool::from(pt.is_identity()) {
            continue;
        }
        if k1 != 0 {
            let p1 = if neg1 { -(*pt) } else { *pt };
            scratch.half_scalars.push(k1);
            scratch.half_points.push(p1);
        }
        if k2 != 0 {
            let p2 = if neg2 { -(*phi) } else { *phi };
            scratch.half_scalars.push(k2);
            scratch.half_points.push(p2);
        }
    }

    SparkPoint(msm_half_terms_inner(
        scratch,
        zeroize_scalars,
        allow_parallel,
    ))
}

fn msm_half_terms_inner(
    scratch: &mut MsmScratch,
    zeroize_scalars: bool,
    allow_parallel: bool,
) -> ProjectivePoint {
    let n_half = scratch.half_scalars.len();
    if n_half == 0 {
        return ProjectivePoint::IDENTITY;
    }

    let w = optimal_glv_window(n_half);
    // Treating each < 2^128 half-scalar as 129 bits with bit 128 == 0 guarantees that
    // the top signed digit fits in [0..=2^(w-1)] with carry_out == 0.
    let num_windows = 129usize.div_ceil(w);
    let num_buckets = 1usize << (w - 1);
    let mask = (1u128 << w) - 1;
    let half_radix = 1u32 << (w - 1);
    let radix = 1i32 << w;

    debug_assert!(num_windows <= 33);
    let mut window_sums = [ProjectivePoint::IDENTITY; 33];
    let mut window_nonempty = [false; 33];

    #[cfg(feature = "parallel")]
    let ran_parallel = if allow_parallel && n_half >= 1024 && num_windows >= 2 {
        use rayon::prelude::*;
        let half_scalars = scratch.half_scalars.as_slice();
        let half_points = scratch.half_points.as_slice();
        let results: Vec<(ProjectivePoint, bool)> = (0..num_windows)
            .into_par_iter()
            .map(|win_idx| {
                let mut buckets = alloc::vec![ProjectivePoint::IDENTITY; num_buckets];
                let mut populated = alloc::vec![false; num_buckets];
                let bit_shift = win_idx * w;
                // Closed-form O(1) carry into window `win_idx`: in balanced radix-2^w
                // recoding (digits in [-2^(w-1)..=2^(w-1)]), carry_in(k) == 1 iff
                // `(sc mod 2^(k*w)) > ((2^(k*w) - 1) / (2^w - 1)) * 2^(w - 1)`.
                let (has_carry_thresh, low_mask, carry_thresh) = if bit_shift == 0 {
                    (false, 0u128, 0u128)
                } else {
                    let lm = if bit_shift >= 128 {
                        u128::MAX
                    } else {
                        (1u128 << bit_shift) - 1
                    };
                    (true, lm, (lm / mask) << (w - 1))
                };
                for i in 0..n_half {
                    let sc = half_scalars[i];
                    let carry = if has_carry_thresh {
                        u32::from((sc & low_mask) > carry_thresh)
                    } else {
                        0
                    };
                    let raw = if bit_shift < 128 {
                        ((sc >> bit_shift) & mask) as u32
                    } else {
                        0
                    };
                    let val = raw + carry;
                    let digit: i32 = if val > half_radix {
                        (val as i32) - radix
                    } else {
                        val as i32
                    };
                    if digit > 0 {
                        let idx = (digit - 1) as usize;
                        let pt = &half_points[i];
                        if populated[idx] {
                            buckets[idx] += pt;
                        } else {
                            buckets[idx] = ProjectivePoint::from(*pt);
                            populated[idx] = true;
                        }
                    } else if digit < 0 {
                        let idx = ((-digit) - 1) as usize;
                        let neg_pt = -half_points[i];
                        if populated[idx] {
                            buckets[idx] += &neg_pt;
                        } else {
                            buckets[idx] = ProjectivePoint::from(neg_pt);
                            populated[idx] = true;
                        }
                    }
                }
                let mut running = ProjectivePoint::IDENTITY;
                let mut window_sum = ProjectivePoint::IDENTITY;
                let mut running_started = false;
                let mut sum_started = false;
                for idx in (0..num_buckets).rev() {
                    if populated[idx] {
                        if running_started {
                            running += buckets[idx];
                        } else {
                            running = buckets[idx];
                            running_started = true;
                        }
                    }
                    if running_started {
                        if sum_started {
                            window_sum += running;
                        } else {
                            window_sum = running;
                            sum_started = true;
                        }
                    }
                }
                (window_sum, sum_started)
            })
            .collect();
        for (win_idx, (sum, nonempty)) in results.into_iter().enumerate() {
            window_sums[win_idx] = sum;
            window_nonempty[win_idx] = nonempty;
        }
        true
    } else {
        false
    };
    #[cfg(not(feature = "parallel"))]
    let ran_parallel = {
        let _ = allow_parallel;
        false
    };

    if !ran_parallel {
        scratch.carries.clear();
        scratch.carries.resize(n_half, 0u8);
        if scratch.buckets.len() < num_buckets {
            scratch
                .buckets
                .resize(num_buckets, ProjectivePoint::IDENTITY);
            scratch.populated.resize(num_buckets, false);
        }

        for win_idx in 0..num_windows {
            let bit_shift = win_idx * w;
            for i in 0..n_half {
                let raw = if bit_shift < 128 {
                    ((scratch.half_scalars[i] >> bit_shift) & mask) as u32
                } else {
                    0
                };
                let val = raw + u32::from(scratch.carries[i]);
                let digit: i32 = if val > half_radix {
                    scratch.carries[i] = 1;
                    (val as i32) - radix
                } else {
                    scratch.carries[i] = 0;
                    val as i32
                };

                if digit > 0 {
                    let idx = (digit - 1) as usize;
                    let pt = &scratch.half_points[i];
                    if scratch.populated[idx] {
                        scratch.buckets[idx] += pt;
                    } else {
                        scratch.buckets[idx] = ProjectivePoint::from(*pt);
                        scratch.populated[idx] = true;
                    }
                } else if digit < 0 {
                    let idx = ((-digit) - 1) as usize;
                    let neg_pt = -scratch.half_points[i];
                    if scratch.populated[idx] {
                        scratch.buckets[idx] += &neg_pt;
                    } else {
                        scratch.buckets[idx] = ProjectivePoint::from(neg_pt);
                        scratch.populated[idx] = true;
                    }
                }
            }

            let mut running = ProjectivePoint::IDENTITY;
            let mut window_sum = ProjectivePoint::IDENTITY;
            let mut running_started = false;
            let mut sum_started = false;
            for idx in (0..num_buckets).rev() {
                if scratch.populated[idx] {
                    scratch.populated[idx] = false;
                    if running_started {
                        running += scratch.buckets[idx];
                    } else {
                        running = scratch.buckets[idx];
                        running_started = true;
                    }
                }
                if running_started {
                    if sum_started {
                        window_sum += running;
                    } else {
                        window_sum = running;
                        sum_started = true;
                    }
                }
            }
            if sum_started {
                window_sums[win_idx] = window_sum;
                window_nonempty[win_idx] = true;
            }
        }

        debug_assert!(
            scratch.carries.iter().all(|&c| c == 0),
            "signed-digit carry must vanish after ceil(129 / w) windows"
        );
    }

    if zeroize_scalars {
        scratch.half_scalars.zeroize();
        scratch.carries.zeroize();
    }

    let mut total = ProjectivePoint::IDENTITY;
    let mut total_started = false;
    for win_idx in (0..num_windows).rev() {
        if total_started {
            for _ in 0..w {
                total.double_in_place();
            }
        }
        if window_nonempty[win_idx] {
            if total_started {
                total += window_sums[win_idx];
            } else {
                total = window_sums[win_idx];
                total_started = true;
            }
        }
    }

    total
}

use crate::spark::error::SparkError;
use crate::spark::scalar::SparkScalar;

/// Serialized size of a Firo `secp_primitives::GroupElement` in bytes (`34`).
pub const GROUP_ELEMENT_LEN: usize = 34;

/// secp256k1 group element matching Firo Core's `secp_primitives::GroupElement`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparkPoint(pub(crate) ProjectivePoint);

impl Default for SparkPoint {
    #[inline]
    fn default() -> Self {
        Self::IDENTITY
    }
}

impl SparkPoint {
    /// Point at infinity (group identity).
    pub const IDENTITY: Self = Self(ProjectivePoint::IDENTITY);

    /// Standard secp256k1 base generator `G`.
    pub const GENERATOR: Self = Self(ProjectivePoint::GENERATOR);

    /// Returns `true` if this point is the identity (point at infinity).
    #[inline]
    pub fn is_identity(&self) -> bool {
        bool::from(self.0.is_identity())
    }

    /// Constant-time batch serialization of up to `N` secret points into 34-byte
    /// `GroupElement` buffers using a single field inversion (`BatchNormalize::batch_normalize`).
    pub(crate) fn batch_to_bytes_ct<const N: usize>(
        points: &[Self],
        out: &mut [[u8; GROUP_ELEMENT_LEN]; N],
    ) {
        debug_assert!(points.len() <= N);
        let mut proj = [ProjectivePoint::GENERATOR; N];
        for (dst, src) in proj.iter_mut().zip(points.iter()) {
            *dst = src.0;
        }
        let affines = ProjectivePoint::batch_normalize(&proj);
        for i in 0..points.len() {
            let mut buf = [0u8; GROUP_ELEMENT_LEN];
            if points[i].is_identity() {
                buf[33] = 1;
            } else {
                buf[0..32].copy_from_slice(&affines[i].x());
                buf[32] = u8::from(bool::from(affines[i].y_is_odd()));
            }
            out[i] = buf;
        }
    }

    /// Serializes a slice of points to Firo Core's exact 34-byte `GroupElement` format
    /// using chunked Montgomery batch inversion (one field inversion per 64 points),
    /// invoking `f` with each serialized 34-byte buffer in order.
    pub(crate) fn for_each_bytes_batch(
        points: &[Self],
        mut f: impl FnMut(&[u8; GROUP_ELEMENT_LEN]),
    ) {
        const CHUNK: usize = 64;
        for chunk in points.chunks(CHUNK) {
            let mut proj = [ProjectivePoint::GENERATOR; CHUNK];
            let mut is_id = [false; CHUNK];
            for (i, p) in chunk.iter().enumerate() {
                if p.is_identity() {
                    is_id[i] = true;
                } else {
                    proj[i] = p.0;
                }
            }
            let affines = ProjectivePoint::batch_normalize_vartime(&proj);
            for i in 0..chunk.len() {
                let mut out = [0u8; GROUP_ELEMENT_LEN];
                if is_id[i] {
                    out[33] = 1;
                } else {
                    out[0..32].copy_from_slice(&affines[i].x());
                    out[32] = u8::from(bool::from(affines[i].y_is_odd()));
                }
                f(&out);
            }
        }
    }

    /// Serializes to Firo Core's exact 34-byte `GroupElement` format.
    pub fn to_bytes(self) -> [u8; GROUP_ELEMENT_LEN] {
        let mut out = [0u8; GROUP_ELEMENT_LEN];
        if self.is_identity() {
            out[33] = 1;
            return out;
        }
        let affine = self.0.to_affine();
        let encoded = affine.to_sec1_point(true);
        let bytes = encoded.as_bytes();
        // SEC1 compressed: bytes[0] is 0x02 (even y) or 0x03 (odd y), bytes[1..33] is x.
        out[0..32].copy_from_slice(&bytes[1..33]);
        out[32] = u8::from(bytes[0] == 0x03);
        out[33] = 0;
        out
    }

    /// Strictly deserializes a canonical wire-encoded 34-byte `GroupElement`
    /// (matching Firo Core's Spark V2 byte-exact re-serialization check in
    /// `src/spark/state.cpp`).
    ///
    /// Rejects non-canonical infinity encodings (`bytes[33] > 1` or non-zero prefix bytes
    /// when `bytes[33] == 1`), `oddness > 1`, and unreduced `x >= p`. Use [`Self::from_bytes`]
    /// where Firo Core's permissive `GroupElement::deserialize` / `secp256k1_ge_set_xo_var`
    /// semantics apply (V1 spends, coins, addresses, and hash-to-curve).
    pub fn from_bytes_strict(bytes: &[u8; GROUP_ELEMENT_LEN]) -> Result<Self, SparkError> {
        let oddness = bytes[32];
        let infinity = bytes[33];
        if infinity == 1 {
            if bytes[0..33].iter().all(|&b| b == 0) {
                return Ok(Self::IDENTITY);
            }
            return Err(SparkError::InvalidPoint);
        }
        if infinity != 0 || oddness > 1 {
            return Err(SparkError::InvalidPoint);
        }
        let x_bytes: [u8; 32] = bytes[0..32].try_into().unwrap();
        let x = Option::<FieldElement>::from(FieldElement::from_repr(x_bytes.into()))
            .ok_or(SparkError::InvalidPoint)?;
        let rhs = x.square() * x + FieldElement::from(7u64);
        let mut y = Option::<FieldElement>::from(rhs.sqrt())
            .ok_or(SparkError::InvalidPoint)?
            .normalize();
        if u8::from(bool::from(y.is_odd())) != oddness {
            y = y.negate(1).normalize();
        }
        let ep = Sec1Point::from_affine_coordinates(&x.to_repr(), &y.to_repr(), false);
        let affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
            .ok_or(SparkError::InvalidPoint)?;
        Ok(Self(ProjectivePoint::from(affine)))
    }

    /// Deserializes a 34-byte `GroupElement` matching `GroupElement::deserialize`
    /// and `secp256k1_ge_set_xo_var` in Firo Core (including `odd >= 2` semantics
    /// used by `hash_generator` and `Hash::finalize_group`!).
    pub fn from_bytes(bytes: &[u8; GROUP_ELEMENT_LEN]) -> Result<Self, SparkError> {
        let oddness = bytes[32];
        let infinity = bytes[33];
        if infinity != 0 {
            return Ok(Self::IDENTITY);
        }

        let x_bytes: [u8; 32] = bytes[0..32].try_into().unwrap();
        // Match secp256k1_fe_set_b32 (reduces x mod p = 2^256 - 0x1000003d1 if x >= p).
        let x = if let Some(fe) =
            Option::<FieldElement>::from(FieldElement::from_repr(x_bytes.into()))
        {
            fe
        } else {
            // p <= x < 2^256 => x - p = (x mod 2^64) + 0x1_0000_03d1 (wrapping 64-bit).
            let lo = u64::from_be_bytes(x_bytes[24..32].try_into().unwrap());
            FieldElement::from(lo.wrapping_add(0x0000_0001_0000_03d1))
        };

        // Compute rhs = x^3 + 7 and check if quadratic residue (secp256k1_ge_set_xquad).
        let x2 = x.square();
        let x3 = x2 * x;
        let rhs = x3 + FieldElement::from(7u64);
        let y_opt: Option<FieldElement> = rhs.sqrt().into();
        let mut y = y_opt.ok_or(SparkError::InvalidPoint)?.normalize();

        // Exact match to secp256k1_ge_set_xo_var:
        //   if (secp256k1_fe_is_odd(&r->y) != (int)oddness) { negate(&r->y); }
        // Note: when oddness >= 2, is_odd (0 or 1) != oddness is ALWAYS true!
        let y_is_odd = u8::from(bool::from(y.is_odd()));
        if y_is_odd != oddness {
            y = y.negate(1).normalize();
        }

        // Construct AffinePoint directly from normalized (x, y) via uncompressed SEC1
        // so k256 does not re-compute the modular square root a second time.
        let ep = Sec1Point::from_affine_coordinates(&x.to_repr(), &y.to_repr(), false);
        let affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep))
            .ok_or(SparkError::InvalidPoint)?;

        // Sanity check x matches normalized x.
        debug_assert_eq!(affine.x().as_slice(), x.to_repr().as_slice());
        Ok(Self(ProjectivePoint::from(affine)))
    }

    /// Strictly consensus-decodes a canonical 34-byte `GroupElement` (used for Spark V2
    /// spend payloads).
    #[inline]
    pub(crate) fn decode_strict<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let bytes = <[u8; GROUP_ELEMENT_LEN]>::consensus_decode(reader)?;
        Self::from_bytes_strict(&bytes)
            .map_err(|_| EncodeError::InvalidData("non-canonical Spark group element"))
    }

    /// Serializes a pre-normalized [`AffinePoint`] to Firo Core's 34-byte format.
    #[inline]
    pub(crate) fn affine_to_bytes(affine: &AffinePoint) -> [u8; GROUP_ELEMENT_LEN] {
        let mut out = [0u8; GROUP_ELEMENT_LEN];
        if bool::from(affine.is_identity()) {
            out[33] = 1;
        } else {
            out[0..32].copy_from_slice(&affine.x());
            out[32] = u8::from(bool::from(affine.y_is_odd()));
        }
        out
    }

    /// Batch-normalizes a slice of [`SparkPoint`]s to [`AffinePoint`]s using 64-point
    /// Montgomery chunks, preserving identity points.
    pub(crate) fn batch_to_affine_vartime(points: &[Self]) -> Vec<AffinePoint> {
        const CHUNK: usize = 64;
        let mut out = Vec::with_capacity(points.len());
        for chunk in points.chunks(CHUNK) {
            let mut proj = [ProjectivePoint::GENERATOR; CHUNK];
            let mut is_id = [false; CHUNK];
            for (i, p) in chunk.iter().enumerate() {
                if p.is_identity() {
                    is_id[i] = true;
                } else {
                    proj[i] = p.0;
                }
            }
            let affines = ProjectivePoint::batch_normalize_vartime(&proj);
            for i in 0..chunk.len() {
                out.push(if is_id[i] {
                    AffinePoint::IDENTITY
                } else {
                    affines[i]
                });
            }
        }
        out
    }

    /// Variable-time scalar multiplication (`k * self`) using k256's GLV + wNAF-5
    /// (for public scalars such as Fiat-Shamir challenges or public mint values).
    #[inline]
    pub(crate) fn mul_vartime(self, rhs: SparkScalar) -> Self {
        Self(self.0.mul_vartime(rhs.0))
    }

    /// Computes `s1 * p1 + s2 * p2` in constant time using Strauss/Shamir's trick.
    #[inline]
    pub(crate) fn lincomb2_ct(p1: Self, s1: SparkScalar, p2: Self, s2: SparkScalar) -> Self {
        Self(ProjectivePoint::lincomb(&[(p1.0, s1.0), (p2.0, s2.0)]))
    }

    /// Computes `s1 * p1 + s2 * p2` using k256's GLV-accelerated variable-time linear combination
    /// (for public Fiat-Shamir scalars).
    #[inline]
    pub(crate) fn lincomb2_vartime(p1: Self, s1: SparkScalar, p2: Self, s2: SparkScalar) -> Self {
        Self(ProjectivePoint::lincomb_vartime(&[
            (p1.0, s1.0),
            (p2.0, s2.0),
        ]))
    }

    /// Computes a multi-scalar multiplication `sum_i (scalars[i] * points[i])`.
    ///
    /// Uses signed-digit Pippenger bucket accumulation with batch-normalized mixed
    /// affine additions for larger batches (`>= 24` non-trivial terms) and direct
    /// accumulation for small inputs.
    pub fn multi_exp(points: &[Self], scalars: &[SparkScalar]) -> Self {
        Self::multi_exp_inner(points, scalars, true)
    }

    /// Computes a variable-time multi-scalar multiplication `sum_i (scalars[i] * points[i])`
    /// intended for public verifier inputs (where scalars are public Fiat-Shamir challenges
    /// and batch weights).
    pub fn multi_exp_vartime(points: &[Self], scalars: &[SparkScalar]) -> Self {
        Self::multi_exp_inner(points, scalars, false)
    }

    /// Computes a multi-scalar multiplication over pre-normalized [`AffinePoint`]s,
    /// reusing `scratch` to avoid repeated heap allocations.
    pub(crate) fn multi_exp_affine_with_scratch(
        points: &[AffinePoint],
        scalars: &[SparkScalar],
        scratch: &mut MsmScratch,
        zeroize_scalars: bool,
    ) -> Self {
        assert_eq!(
            points.len(),
            scalars.len(),
            "multi_exp points and scalars length mismatch"
        );
        let n = points.len();
        if n == 0 {
            return Self::IDENTITY;
        }

        let neg_one = -SparkScalar::ONE;
        let mut unit_acc = ProjectivePoint::IDENTITY;
        let mut active_pts: Vec<AffinePoint> = Vec::with_capacity(n);
        let mut active_scs: Vec<SparkScalar> = Vec::with_capacity(n);

        for (&p, &s) in points.iter().zip(scalars.iter()) {
            if s.is_zero() || bool::from(p.is_identity()) {
                continue;
            }
            if s == SparkScalar::ONE {
                unit_acc += &p;
            } else if s == neg_one {
                unit_acc += &(-p);
            } else {
                active_pts.push(p);
                active_scs.push(s);
            }
        }

        let m = active_pts.len();
        if m == 0 {
            return Self(unit_acc);
        }
        if m < 24 {
            let proj_pts: Vec<ProjectivePoint> =
                active_pts.into_iter().map(ProjectivePoint::from).collect();
            let sum = if zeroize_scalars {
                small_lincomb_ct(&proj_pts, &active_scs)
            } else {
                small_lincomb_vartime(&proj_pts, &active_scs)
            };
            if zeroize_scalars {
                for s in &mut active_scs {
                    s.zeroize();
                }
            }
            return Self(unit_acc + sum);
        }

        let total = msm_affine_glv_inner(&active_pts, &active_scs, scratch, zeroize_scalars);
        if zeroize_scalars {
            for s in &mut active_scs {
                s.zeroize();
            }
        }
        Self(total + unit_acc)
    }

    fn multi_exp_inner(points: &[Self], scalars: &[SparkScalar], zeroize_scalars: bool) -> Self {
        assert_eq!(
            points.len(),
            scalars.len(),
            "multi_exp points and scalars length mismatch"
        );
        let n = points.len();
        if n == 0 {
            return Self::IDENTITY;
        }

        let neg_one = -SparkScalar::ONE;
        let mut unit_acc = ProjectivePoint::IDENTITY;
        let mut active_pts: Vec<ProjectivePoint> = Vec::with_capacity(n);
        let mut active_scs: Vec<SparkScalar> = Vec::with_capacity(n);

        for (&p, &s) in points.iter().zip(scalars.iter()) {
            if s.is_zero() || p.is_identity() {
                continue;
            }
            if s == SparkScalar::ONE {
                unit_acc += p.0;
            } else if s == neg_one {
                unit_acc -= p.0;
            } else {
                active_pts.push(p.0);
                active_scs.push(s);
            }
        }

        let m = active_pts.len();
        if m == 0 {
            return Self(unit_acc);
        }
        if m < 24 {
            let sum = if zeroize_scalars {
                small_lincomb_ct(&active_pts, &active_scs)
            } else {
                small_lincomb_vartime(&active_pts, &active_scs)
            };
            if zeroize_scalars {
                for s in &mut active_scs {
                    s.zeroize();
                }
            }
            return Self(unit_acc + sum);
        }

        let mut affine_pts: Vec<AffinePoint> = Vec::with_capacity(m);
        batch_normalize_proj_into(&active_pts, &mut affine_pts);
        drop(active_pts);

        let mut scratch = MsmScratch::with_capacity(m);
        let total = msm_affine_glv_inner(&affine_pts, &active_scs, &mut scratch, zeroize_scalars);
        if zeroize_scalars {
            for s in &mut active_scs {
                s.zeroize();
            }
        }
        Self(total + unit_acc)
    }
}

// Required for `AffinePoint::from_encoded_point`.

impl Add for SparkPoint {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl AddAssign for SparkPoint {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}

impl Sub for SparkPoint {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}

impl SubAssign for SparkPoint {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 -= rhs.0;
    }
}

impl Neg for SparkPoint {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl Mul<SparkScalar> for SparkPoint {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: SparkScalar) -> Self {
        Self(self.0 * rhs.0)
    }
}

impl Encodable for SparkPoint {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.to_bytes().consensus_encode(writer)
    }
}

impl Decodable for SparkPoint {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let bytes = <[u8; GROUP_ELEMENT_LEN]>::consensus_decode(reader)?;
        Self::from_bytes(&bytes)
            .map_err(|_| EncodeError::InvalidData("invalid Spark group element"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_element_34_byte_roundtrip_and_msm() {
        let g = SparkPoint::GENERATOR;
        let encoded = g.to_bytes();
        assert_eq!(encoded[33], 0);
        assert_eq!(SparkPoint::from_bytes(&encoded).unwrap(), g);

        let id_bytes = SparkPoint::IDENTITY.to_bytes();
        assert_eq!(id_bytes[33], 1);
        assert!(SparkPoint::from_bytes(&id_bytes).unwrap().is_identity());
        assert!(
            SparkPoint::from_bytes_strict(&id_bytes)
                .unwrap()
                .is_identity()
        );

        let mut bad_inf = id_bytes;
        bad_inf[33] = 2;
        assert!(SparkPoint::from_bytes_strict(&bad_inf).is_err());
        let mut dirty_inf = id_bytes;
        dirty_inf[0] = 1;
        assert!(SparkPoint::from_bytes_strict(&dirty_inf).is_err());
        let mut x_ge_p = [0xffu8; GROUP_ELEMENT_LEN];
        x_ge_p[32] = 0;
        x_ge_p[33] = 0;
        assert!(SparkPoint::from_bytes_strict(&x_ge_p).is_err());

        // Compare Pippenger MSM (> 32 terms) against naive sum
        let mut pts = Vec::new();
        let mut scs = Vec::new();
        let mut expected = SparkPoint::IDENTITY;
        for i in 1u64..=40 {
            let p = g * SparkScalar::from_u64(i * 7 + 3);
            let s = SparkScalar::from_u64(i * 13 + 5);
            expected += p * s;
            pts.push(p);
            scs.push(s);
        }
        assert_eq!(SparkPoint::multi_exp(&pts, &scs), expected);
        assert_eq!(SparkPoint::multi_exp_vartime(&pts, &scs), expected);

        // Verify chunked batch serialization matches `to_bytes` across identity and >64 points.
        let mut batch_pts = Vec::with_capacity(70);
        batch_pts.push(SparkPoint::IDENTITY);
        let mut acc = g;
        for i in 1..70 {
            batch_pts.push(if i == 64 { SparkPoint::IDENTITY } else { acc });
            acc += g;
        }
        let mut idx = 0usize;
        SparkPoint::for_each_bytes_batch(&batch_pts, |b| {
            assert_eq!(*b, batch_pts[idx].to_bytes());
            idx += 1;
        });
        assert_eq!(idx, batch_pts.len());

        // Test edge scalars (0, +1, -1, n-1 with top bit set, carry-threshold boundaries)
        // and larger window tiers including >= 1024 half-terms (`count = 600`, `w = 8`,
        // `bit_shift = 128` under `feature = "parallel"`).
        for count in [1usize, 15, 24, 60, 150, 600] {
            let mut pts = Vec::with_capacity(count);
            let mut scs = Vec::with_capacity(count);
            let mut exp = SparkPoint::IDENTITY;
            let mut cur_p = g;
            for i in 0..count {
                let s = match i % 7 {
                    0 => SparkScalar::ZERO,
                    1 => SparkScalar::ONE,
                    2 => -SparkScalar::ONE,
                    3 => -SparkScalar::from_u64((i as u64) + 2), // high MSB scalars
                    4 => SparkScalar::from_bytes(&[0x80; 32]).unwrap(), // w=8 carry threshold
                    5 => SparkScalar::from_bytes(&[0x88; 32]).unwrap(), // w=4 carry threshold
                    _ => SparkScalar::from_u64((i as u64) * 1_000_003 + 17),
                };
                let p = if i == 4 { SparkPoint::IDENTITY } else { cur_p };
                exp += p * s;
                pts.push(p);
                scs.push(s);
                cur_p += g;
            }
            assert_eq!(SparkPoint::multi_exp(&pts, &scs), exp);
            assert_eq!(SparkPoint::multi_exp_vartime(&pts, &scs), exp);

            // Also verify UnifiedMsmAccum mixing pre-normalized affine and projective terms.
            let aff = SparkPoint::batch_to_affine_vartime(&pts);
            let mut accum = UnifiedMsmAccum::with_capacity(count / 2 + 1, count / 2 + 1);
            for i in 0..count {
                if i % 2 == 0 {
                    accum.push_affine(aff[i], scs[i]);
                } else {
                    accum.push_point(pts[i], scs[i]);
                }
            }
            let mut scratch = MsmScratch::new();
            assert_eq!(accum.finish(&mut scratch), exp);
        }

        // Verify affine_endomorphism matches k256 ProjectivePoint::endomorphism().
        let p = g * SparkScalar::from_u64(12_345_678);
        let p_aff = p.0.to_affine();
        assert_eq!(
            ProjectivePoint::from(affine_endomorphism(&p_aff)),
            p.0.endomorphism()
        );
    }
}
