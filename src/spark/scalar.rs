//! secp256k1 scalar wrapper matching Firo Core's `secp_primitives::Scalar`.

use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};
use k256::Scalar;
use k256::U256;
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::ops::Reduce;
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::spark::error::SparkError;

/// Serialized size of a secp256k1 scalar in bytes (`SCALAR_ENCODING = 32`).
pub const SCALAR_LEN: usize = 32;

/// secp256k1 scalar element matching `secp_primitives::Scalar` serialization
/// (32-byte big-endian, strict `< n`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SparkScalar(pub(crate) Scalar);

impl SparkScalar {
    /// Additive identity (`0`).
    pub const ZERO: Self = Self(Scalar::ZERO);

    /// Multiplicative identity (`1`).
    pub const ONE: Self = Self(Scalar::ONE);

    /// Constructs a scalar from a `u64`.
    #[inline]
    pub fn from_u64(v: u64) -> Self {
        Self(Scalar::from(v))
    }

    /// Constructs a scalar from a `usize`.
    #[inline]
    pub fn from_usize(v: usize) -> Self {
        Self(Scalar::from(v as u64))
    }

    /// Parses 32 big-endian bytes, rejecting values `>= n` (matches `Scalar::deserialize`).
    pub fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Result<Self, SparkError> {
        let opt: Option<Scalar> = Scalar::from_repr((*bytes).into()).into();
        opt.map(Self).ok_or(SparkError::InvalidScalar)
    }

    /// Parses 32 big-endian bytes, reducing modulo `n` if `>= n`.
    #[inline]
    pub fn from_bytes_mod_order(bytes: &[u8; SCALAR_LEN]) -> Self {
        Self(<Scalar as Reduce<U256>>::reduce(&U256::from_be_slice(
            bytes,
        )))
    }

    /// Serializes to 32 big-endian bytes (matches `Scalar::serialize`).
    #[inline]
    pub fn to_bytes(self) -> [u8; SCALAR_LEN] {
        self.0.to_bytes().into()
    }

    /// Returns `true` if this scalar is zero.
    #[inline]
    pub fn is_zero(&self) -> bool {
        bool::from(self.0.is_zero())
    }

    /// Returns the multiplicative inverse, or `None` if zero.
    #[inline]
    pub fn invert(self) -> Option<Self> {
        let opt: Option<Scalar> = self.0.invert().into();
        opt.map(Self)
    }

    /// Variable-time multiplicative inverse (for public Fiat-Shamir challenges).
    #[inline]
    pub(crate) fn invert_vartime(self) -> Option<Self> {
        let opt: Option<Scalar> = self.0.invert_vartime().into();
        opt.map(Self)
    }

    /// Decomposes `self` via secp256k1's GLV endomorphism into two signed `< 2^128`
    /// half-scalars `((k1, neg1), (k2, neg2))` satisfying:
    /// `self == (if neg1 { -k1 } else { k1 }) + (if neg2 { -k2 } else { k2 }) * lambda (mod n)`.
    #[inline]
    pub(crate) fn split_lambda_signed(self) -> ((u128, bool), (u128, bool)) {
        // Little-endian 64-bit limbs of GLV lattice projection constants G1 and G2.
        const G1_LIMBS: [u64; 4] = [
            0xe893_209a_45db_b031,
            0x3daa_8a14_71e8_ca7f,
            0xe86c_90e4_9284_eb15,
            0x3086_d221_a7d4_6bcd,
        ];
        const G2_LIMBS: [u64; 4] = [
            0x1571_b4ae_8ac4_7f71,
            0x2212_08ac_9df5_06c6,
            0x6f54_7fa9_0abf_e4c4,
            0xe443_7ed6_010e_8828,
        ];
        // -b1 = 0xe4437ed6010e88286f547fa90abfe4c3
        const MINUS_B1_U128: u128 = 0xe443_7ed6_010e_8828_6f54_7fa9_0abf_e4c3;
        // a1 = b2 = 0x3086d221a7d46bcde86c90e49284eb15
        const B2_U128: u128 = 0x3086_d221_a7d4_6bcd_e86c_90e4_9284_eb15;
        // Low 128 bits of a2 = a1 + (-b1) = 2^128 + A2_LO_U128
        const A2_LO_U128: u128 = B2_U128.wrapping_add(MINUS_B1_U128);

        let bytes = self.to_bytes();
        let k_limbs = [
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        ];

        let c1 = mul_shift_384(&k_limbs, &G1_LIMBS);
        let c2 = mul_shift_384(&k_limbs, &G2_LIMBS);

        // Both exact lattice remainders `r2 = c1*(-b1) - c2*b2` and `r1 = k - c1*a1 - c2*a2`
        // lie strictly inside `(-2^128, 2^128)` in Z, so 129-bit two's-complement arithmetic
        // recovers their exact signs and magnitudes without 256-bit modular multiplications.
        let p_c1_mb1 = mul_u128_mod_2_129(c1, MINUS_B1_U128);
        let p_c2_b2 = mul_u128_mod_2_129(c2, B2_U128);
        let (r2_lo, r2_sign) = sub_mod_2_129(p_c1_mb1, p_c2_b2);

        let k_mod = (
            (u128::from(k_limbs[1]) << 64) | u128::from(k_limbs[0]),
            (k_limbs[2] as u8) & 1,
        );
        let p_c1_a1 = mul_u128_mod_2_129(c1, B2_U128);
        let (c2_a2_lo, c2_a2_hi) = mul_u128_mod_2_129(c2, A2_LO_U128);
        let p_c2_a2 = (c2_a2_lo, (c2_a2_hi ^ ((c2 as u8) & 1)) & 1);
        let (r1_lo, r1_sign) = sub_mod_2_129(sub_mod_2_129(k_mod, p_c1_a1), p_c2_a2);

        let neg1 = r1_sign != 0;
        let neg2 = r2_sign != 0;
        let k1 = if neg1 { r1_lo.wrapping_neg() } else { r1_lo };
        let k2 = if neg2 { r2_lo.wrapping_neg() } else { r2_lo };
        ((k1, neg1), (k2, neg2))
    }

    /// Returns `self * self`.
    #[inline]
    pub fn square(self) -> Self {
        Self(self.0.square())
    }

    /// Returns `self^exp` via square-and-multiply.
    pub fn pow_u64(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Samples a uniformly random non-zero scalar via unbiased rejection sampling (`< n`).
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut buf = [0u8; 32];
        loop {
            rng.fill_bytes(&mut buf);
            if let Ok(s) = Self::from_bytes(&buf)
                && !s.is_zero()
            {
                buf.zeroize();
                return s;
            }
        }
    }

    /// Exact port of `Scalar::memberFromSeed(unsigned char* seed)` in Firo Core:
    /// deserializes `seed` (rejecting overflow), then iteratively hashes with single
    /// SHA-256 until a valid non-zero scalar is produced.
    pub fn member_from_seed(seed: &[u8; 32]) -> Result<Self, SparkError> {
        let cur = Self::from_bytes(seed)?;
        let mut buf = cur.to_bytes();
        loop {
            buf = Sha256::digest(buf).into();
            if let Ok(candidate) = Self::from_bytes(&buf)
                && !candidate.is_zero()
            {
                buf.zeroize();
                return Ok(candidate);
            }
        }
    }

    /// Returns the 256 bits of this scalar in LSB-first order (`Scalar::get_bits` in Firo Core).
    pub fn to_bits_le(self) -> [bool; 256] {
        let bytes = self.to_bytes();
        let mut bits = [false; 256];
        for (i, bit) in bits.iter_mut().enumerate() {
            let byte_idx = 31 - (i / 8);
            let bit_idx = i % 8;
            *bit = ((bytes[byte_idx] >> bit_idx) & 1) == 1;
        }
        bits
    }
}

impl Zeroize for SparkScalar {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Add for SparkScalar {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}

impl AddAssign for SparkScalar {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.0 += rhs.0;
    }
}

impl Sub for SparkScalar {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}

impl SubAssign for SparkScalar {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 -= rhs.0;
    }
}

impl Mul for SparkScalar {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}

impl MulAssign for SparkScalar {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        self.0 *= rhs.0;
    }
}

impl Neg for SparkScalar {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl Encodable for SparkScalar {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.to_bytes().consensus_encode(writer)
    }
}

impl Decodable for SparkScalar {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let bytes = <[u8; SCALAR_LEN]>::consensus_decode(reader)?;
        Self::from_bytes(&bytes).map_err(|_| EncodeError::InvalidData("scalar overflow"))
    }
}

/// Computes `round((a * b) / 2^384) = ((a * b) + 2^383) >> 384` for 4-limb little-endian
/// 256-bit integers `a` and `b` where the rounded quotient fits in `u128`.
#[inline]
fn mul_shift_384(a: &[u64; 4], b: &[u64; 4]) -> u128 {
    let mut p = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        let ai = u128::from(a[i]);
        for j in 0..4 {
            let prod = ai * u128::from(b[j]) + u128::from(p[i + j]) + carry;
            p[i + j] = prod as u64;
            carry = prod >> 64;
        }
        p[i + 4] = carry as u64;
    }
    let round_bit = u128::from(p[5] >> 63);
    let hi = (u128::from(p[7]) << 64) | u128::from(p[6]);
    hi + round_bit
}

/// Computes `(a * b) mod 2^129` as `(low_128_bits, bit_128)`.
#[inline]
const fn mul_u128_mod_2_129(a: u128, b: u128) -> (u128, u8) {
    let a_lo = (a as u64) as u128;
    let a_hi = a >> 64;
    let b_lo = (b as u64) as u128;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3_bit0 = ((a_hi as u64).wrapping_mul(b_hi as u64) as u8) & 1;

    let mid = (p0 >> 64) + ((p1 as u64) as u128) + ((p2 as u64) as u128);
    let lo = ((p0 as u64) as u128) | (((mid as u64) as u128) << 64);
    let bit128 = ((((mid >> 64) + (p1 >> 64) + (p2 >> 64)) as u8).wrapping_add(p3_bit0)) & 1;
    (lo, bit128)
}

/// Computes `(a - b) mod 2^129` for `(low_128_bits, bit_128)` pairs.
#[inline]
const fn sub_mod_2_129(a: (u128, u8), b: (u128, u8)) -> (u128, u8) {
    let (lo, borrow) = a.0.overflowing_sub(b.0);
    let hi = a.1.wrapping_sub(b.1).wrapping_sub(borrow as u8) & 1;
    (lo, hi)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::scalar::IsHigh;

    fn reference_split_lambda_signed(s: SparkScalar) -> ((u128, bool), (u128, bool)) {
        const G1_LIMBS: [u64; 4] = [
            0xe893_209a_45db_b031,
            0x3daa_8a14_71e8_ca7f,
            0xe86c_90e4_9284_eb15,
            0x3086_d221_a7d4_6bcd,
        ];
        const G2_LIMBS: [u64; 4] = [
            0x1571_b4ae_8ac4_7f71,
            0x2212_08ac_9df5_06c6,
            0x6f54_7fa9_0abf_e4c4,
            0xe443_7ed6_010e_8828,
        ];
        const MINUS_B1_U128: u128 = 0xe443_7ed6_010e_8828_6f54_7fa9_0abf_e4c3;
        const B2_U128: u128 = 0x3086_d221_a7d4_6bcd_e86c_90e4_9284_eb15;
        const MINUS_LAMBDA_BE: [u8; 32] = [
            0xac, 0x9c, 0x52, 0xb3, 0x3f, 0xa3, 0xcf, 0x1f, 0x5a, 0xd9, 0xe3, 0xfd, 0x77, 0xed,
            0x9b, 0xa4, 0xa8, 0x80, 0xb9, 0xfc, 0x8e, 0xc7, 0x39, 0xc2, 0xe0, 0xcf, 0xc8, 0x10,
            0xb5, 0x12, 0x83, 0xcf,
        ];
        let bytes = s.to_bytes();
        let k_limbs = [
            u64::from_be_bytes(bytes[24..32].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[0..8].try_into().unwrap()),
        ];
        let c1 = Scalar::from(mul_shift_384(&k_limbs, &G1_LIMBS));
        let c2 = Scalar::from(mul_shift_384(&k_limbs, &G2_LIMBS));
        let r2 = c1 * Scalar::from(MINUS_B1_U128) - c2 * Scalar::from(B2_U128);
        let r1 = s.0 + r2 * Scalar::from_repr(MINUS_LAMBDA_BE.into()).unwrap();
        let neg1 = bool::from(r1.is_high());
        let neg2 = bool::from(r2.is_high());
        let b1: [u8; 32] = (if neg1 { -r1 } else { r1 }).to_bytes().into();
        let b2: [u8; 32] = (if neg2 { -r2 } else { r2 }).to_bytes().into();
        (
            (u128::from_be_bytes(b1[16..32].try_into().unwrap()), neg1),
            (u128::from_be_bytes(b2[16..32].try_into().unwrap()), neg2),
        )
    }

    #[test]
    fn glv_split_lambda_signed_reconstructs_scalars() {
        // secp256k1 endomorphism eigenvalue lambda
        const LAMBDA_BE: [u8; 32] = [
            0x53, 0x63, 0xad, 0x4c, 0xc0, 0x5c, 0x30, 0xe0, 0xa5, 0x26, 0x1c, 0x02, 0x88, 0x12,
            0x64, 0x5a, 0x12, 0x2e, 0x22, 0xea, 0x20, 0x81, 0x66, 0x78, 0xdf, 0x02, 0x96, 0x7c,
            0x1b, 0x23, 0xbd, 0x72,
        ];
        let lambda = SparkScalar::from_bytes(&LAMBDA_BE).unwrap();
        let mut test_scalars = alloc::vec![
            SparkScalar::ZERO,
            SparkScalar::ONE,
            -SparkScalar::ONE,
            SparkScalar::from_u64(2),
            -SparkScalar::from_u64(2),
            lambda,
            -lambda,
            SparkScalar::from_bytes(&[0x7f; 32]).unwrap(),
            SparkScalar::from_bytes(&[
                0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 1,
            ])
            .unwrap(),
            SparkScalar::from_bytes_mod_order(&[0xab; 32]),
            SparkScalar::from_bytes_mod_order(&[0xcd; 32]),
        ];
        let mut state = [0x5au8; 32];
        for i in 0..512u32 {
            let mut h = Sha256::new();
            h.update(state);
            h.update(i.to_le_bytes());
            state = h.finalize().into();
            test_scalars.push(SparkScalar::from_bytes_mod_order(&state));
        }
        for s in test_scalars {
            let split = s.split_lambda_signed();
            assert_eq!(split, reference_split_lambda_signed(s));
            let ((k1, neg1), (k2, neg2)) = split;
            let s1 = SparkScalar(Scalar::from(k1));
            let s2 = SparkScalar(Scalar::from(k2));
            let r1 = if neg1 { -s1 } else { s1 };
            let r2 = if neg2 { -s2 } else { s2 };
            assert_eq!(r1 + r2 * lambda, s);
        }
    }
}
