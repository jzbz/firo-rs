//! secp256k1 group element wrapper matching Firo Core's 34-byte `secp_primitives::GroupElement`.
//!
//! Wire format (`GroupElement::serialize_size = 34`):
//! - `bytes[0..32]`: big-endian affine `x` coordinate (`0` for infinity)
//! - `bytes[32]`: `y` oddness byte (`0` even, `1` odd; on deserialize, matches
//!   `secp256k1_ge_set_xo_var` where `odd >= 2` always negates the quadratic-residue root!)
//! - `bytes[33]`: infinity flag (`0` finite, non-zero infinity)

use alloc::vec::Vec;
use core::ops::{Add, AddAssign, Mul, Neg, Sub, SubAssign};

use firo_primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::hazmat::FieldArithmetic;
use k256::elliptic_curve::ops::LinearCombination;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::elliptic_curve::subtle::{Choice, ConditionallySelectable};
use k256::elliptic_curve::{BatchNormalize, Group};
use k256::{AffinePoint, ProjectivePoint, Sec1Point, Secp256k1};
use zeroize::Zeroize;

type FieldElement = <Secp256k1 as FieldArithmetic>::FieldElement;

use crate::error::SparkError;
use crate::scalar::SparkScalar;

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
    #[cfg(not(feature = "parallel"))]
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

    /// Constant-time selection: returns `if_true` when `choice` is `true`, else `if_false`.
    #[inline]
    pub(crate) fn select_ct(if_false: Self, if_true: Self, choice: bool) -> Self {
        Self(ProjectivePoint::conditional_select(
            &if_false.0,
            &if_true.0,
            Choice::from(u8::from(choice)),
        ))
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
            let mut acc = unit_acc;
            for (p, s) in active_pts.iter().zip(active_scs.iter()) {
                acc += *p * s.0;
            }
            if zeroize_scalars {
                for s in &mut active_scs {
                    s.zeroize();
                }
            }
            return Self(acc);
        }

        // Batch-normalize active points in 64-point stack chunks using Montgomery's trick
        // (compatible with no_std/k256 without alloc feature) so bucket accumulation uses
        // fast mixed projective+affine additions.
        let mut affine_pts: Vec<AffinePoint> = Vec::with_capacity(m);
        for chunk in active_pts.chunks(64) {
            if chunk.len() == 64 {
                let arr: [ProjectivePoint; 64] = chunk.try_into().unwrap();
                affine_pts.extend_from_slice(&ProjectivePoint::batch_normalize_vartime(&arr));
            } else {
                let mut arr = [ProjectivePoint::GENERATOR; 64];
                arr[..chunk.len()].copy_from_slice(chunk);
                let norm = ProjectivePoint::batch_normalize_vartime(&arr);
                affine_pts.extend_from_slice(&norm[..chunk.len()]);
            }
        }
        drop(active_pts);

        // Signed-digit (Booth) Pippenger bucketed MSM over 256-bit scalars.
        // Using `num_windows = (256 / c) + 1` ensures the top window has at least
        // one zero bit above bit 255, so the final carry after recoding is always 0.
        let window_bits: usize = if m >= 2048 {
            11
        } else if m >= 512 {
            9
        } else if m >= 128 {
            7
        } else if m >= 48 {
            6
        } else {
            5
        };
        let half = 1usize << (window_bits - 1);
        let radix = 1usize << window_bits;
        let mask = radix - 1;
        let num_buckets = half;
        let num_windows = (256 / window_bits) + 1;

        // Precompute signed window digits in window-major order `[w * m + i]` for
        // sequential cache access during bucket accumulation.
        let mut digits = alloc::vec![0i16; num_windows * m];
        for (i, s) in active_scs.iter().enumerate() {
            let mut sb = s.to_bytes();
            let mut limbs = [
                u64::from_be_bytes(sb[24..32].try_into().unwrap()),
                u64::from_be_bytes(sb[16..24].try_into().unwrap()),
                u64::from_be_bytes(sb[8..16].try_into().unwrap()),
                u64::from_be_bytes(sb[0..8].try_into().unwrap()),
            ];
            if zeroize_scalars {
                sb.zeroize();
            }

            let mut carry = 0usize;
            for w in 0..num_windows {
                let bit_start = w * window_bits;
                let raw = if bit_start >= 256 {
                    0
                } else {
                    let word = bit_start >> 6;
                    let bit = bit_start & 63;
                    let lo = (limbs[word] >> bit) as usize;
                    let combined = if bit + window_bits > 64 && word + 1 < 4 {
                        lo | ((limbs[word + 1] << (64 - bit)) as usize)
                    } else {
                        lo
                    };
                    combined & mask
                };
                let val = raw + carry;
                if val > half {
                    digits[w * m + i] = (val as isize - radix as isize) as i16;
                    carry = 1;
                } else {
                    digits[w * m + i] = val as i16;
                    carry = 0;
                }
            }
            if zeroize_scalars {
                limbs.zeroize();
            }
            debug_assert_eq!(carry, 0);
        }
        if zeroize_scalars {
            for s in &mut active_scs {
                s.zeroize();
            }
        }

        let mut buckets = alloc::vec![ProjectivePoint::IDENTITY; num_buckets];
        let mut populated = alloc::vec![false; num_buckets];
        let mut total = ProjectivePoint::IDENTITY;
        let mut total_started = false;

        for w in (0..num_windows).rev() {
            if total_started {
                for _ in 0..window_bits {
                    total = total.double();
                }
            }

            let window_digits = &digits[w * m..(w + 1) * m];
            for (pt, &digit) in affine_pts.iter().zip(window_digits.iter()) {
                if digit > 0 {
                    let idx = (digit as usize) - 1;
                    if populated[idx] {
                        buckets[idx] += pt;
                    } else {
                        buckets[idx] = ProjectivePoint::from(*pt);
                        populated[idx] = true;
                    }
                } else if digit < 0 {
                    let idx = ((-digit) as usize) - 1;
                    let neg_pt = -(*pt);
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
            for idx in (0..num_buckets).rev() {
                if populated[idx] {
                    populated[idx] = false;
                    if running_started {
                        running += buckets[idx];
                    } else {
                        running = buckets[idx];
                        running_started = true;
                    }
                }
                if running_started {
                    window_sum += running;
                }
            }
            if running_started {
                if total_started {
                    total += window_sum;
                } else {
                    total = window_sum;
                    total_started = true;
                }
            }
        }

        if zeroize_scalars {
            digits.zeroize();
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

        // Test edge scalars (0, +1, -1, n-1 with top bit set) and larger window tiers.
        for count in [1usize, 24, 60, 150] {
            let mut pts = Vec::with_capacity(count);
            let mut scs = Vec::with_capacity(count);
            let mut exp = SparkPoint::IDENTITY;
            let mut cur_p = g;
            for i in 0..count {
                let s = match i % 5 {
                    0 => SparkScalar::ZERO,
                    1 => SparkScalar::ONE,
                    2 => -SparkScalar::ONE,
                    3 => -SparkScalar::from_u64((i as u64) + 2), // high MSB scalars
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
        }
    }
}
