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
use k256::elliptic_curve::Group;
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::hazmat::FieldArithmetic;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::{AffinePoint, ProjectivePoint, Sec1Point, Secp256k1};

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

        // Assemble SEC1 compressed form from normalized (x, y) to construct AffinePoint.
        let final_odd = bool::from(y.is_odd());
        let mut sec1 = [0u8; 33];
        sec1[0] = if final_odd { 0x03 } else { 0x02 };
        sec1[1..33].copy_from_slice(&x.to_repr());

        let affine = Sec1Point::from_bytes(sec1)
            .ok()
            .and_then(|ep| Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&ep)))
            .ok_or(SparkError::InvalidPoint)?;

        // Sanity check x matches normalized x.
        debug_assert_eq!(affine.x().as_slice(), x.to_repr().as_slice());
        Ok(Self(ProjectivePoint::from(affine)))
    }

    /// Computes a multi-scalar multiplication `sum_i (scalars[i] * points[i])`.
    ///
    /// Uses Pippenger's bucket algorithm for larger batches (`>= 32` terms) and
    /// direct accumulation for small inputs.
    pub fn multi_exp(points: &[Self], scalars: &[SparkScalar]) -> Self {
        assert_eq!(
            points.len(),
            scalars.len(),
            "multi_exp points and scalars length mismatch"
        );
        let n = points.len();
        if n == 0 {
            return Self::IDENTITY;
        }
        if n < 32 {
            let mut acc = ProjectivePoint::IDENTITY;
            for (p, s) in points.iter().zip(scalars.iter()) {
                if !s.is_zero() && !p.is_identity() {
                    acc += p.0 * s.0;
                }
            }
            return Self(acc);
        }

        // Pippenger bucketed MSM over 256-bit scalars.
        let window_bits: usize = if n >= 2048 {
            10
        } else if n >= 512 {
            8
        } else if n >= 128 {
            6
        } else {
            5
        };
        let num_buckets = (1usize << window_bits) - 1;
        let num_windows = 256usize.div_ceil(window_bits);

        let scalar_bytes: Vec<[u8; 32]> = scalars.iter().map(|s| s.to_bytes()).collect();
        let mut total = ProjectivePoint::IDENTITY;

        for w in (0..num_windows).rev() {
            for _ in 0..window_bits {
                total = total.double();
            }

            let mut buckets = alloc::vec![ProjectivePoint::IDENTITY; num_buckets];
            let bit_start = w * window_bits;

            for (pt, sb) in points.iter().zip(scalar_bytes.iter()) {
                if pt.is_identity() {
                    continue;
                }
                let mut val = 0usize;
                for b in 0..window_bits {
                    let bit_pos = bit_start + b;
                    if bit_pos >= 256 {
                        break;
                    }
                    let byte_idx = 31 - (bit_pos / 8);
                    let bit_in_byte = bit_pos % 8;
                    if (sb[byte_idx] >> bit_in_byte) & 1 != 0 {
                        val |= 1 << b;
                    }
                }
                if val > 0 {
                    buckets[val - 1] += pt.0;
                }
            }

            let mut running = ProjectivePoint::IDENTITY;
            let mut window_sum = ProjectivePoint::IDENTITY;
            for bucket in buckets.into_iter().rev() {
                running += bucket;
                window_sum += running;
            }
            total += window_sum;
        }

        Self(total)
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
    }
}
