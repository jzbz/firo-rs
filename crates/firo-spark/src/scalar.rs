//! secp256k1 scalar wrapper matching Firo Core's `secp_primitives::Scalar`.

use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use firo_primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};
use k256::Scalar;
use k256::U256;
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::ops::Reduce;
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::SparkError;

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

    /// Samples a uniformly random non-zero scalar (`Scalar::randomize`).
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        let mut buf = [0u8; 32];
        loop {
            rng.fill_bytes(&mut buf);
            let s = Self::from_bytes_mod_order(&buf);
            if !s.is_zero() {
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
