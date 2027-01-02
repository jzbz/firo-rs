//! Pure-Rust Dash/Firo BLS12-381 signatures, aggregation, and threshold recovery.
//!
//! Matches `src/bls/bls.cpp` in `firoorg/firo` and `dashpay/bls-signatures`:
//! - [`BlsScheme::Legacy`] (`fLegacyDefault = true` in Firo Core): Dash/Relic
//!   `ep2_map_legacy` (Shallue–van de Woestijne + Budroni-Pintore cofactor clear)
//!   and legacy 48-byte G1 / 96-byte G2 serialization.
//! - [`BlsScheme::Basic`] (IETF RFC 9380): `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`
//!   with standard Zcash/IETF compressed 48-byte G1 / 96-byte G2 serialization.
//! - Threshold secret/public/signature share evaluation & Lagrange interpolation
//!   matching `bls::Threshold` (`src/threshold.cpp`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Add, Neg};

use ark_bls12_381::{Bls12_381, Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::hashing::HashToCurve;
use ark_ec::hashing::curve_maps::wb::WBMap;
use ark_ec::hashing::map_to_curve_hasher::MapToCurveBasedHasher;
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup, VariableBaseMSM};
use ark_ff::field_hashers::HashToField;
use ark_ff::{BigInt, BigInteger, Field, One, PrimeField, Zero, batch_inversion};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::error::CryptoError;

/// BLS12-381 secret key length in bytes (`BLS_CURVE_SECKEY_SIZE`).
pub const BLS_SECRET_KEY_SIZE: usize = 32;

/// BLS12-381 compressed public key (G1) length in bytes (`BLS_CURVE_PUBKEY_SIZE`).
pub const BLS_PUBLIC_KEY_SIZE: usize = 48;

/// BLS12-381 compressed signature (G2) length in bytes (`BLS_CURVE_SIG_SIZE`).
pub const BLS_SIGNATURE_SIZE: usize = 96;

/// BLS12-381 quorum member ID length in bytes (`BLS_CURVE_ID_SIZE`).
pub const BLS_ID_SIZE: usize = 32;

/// IETF Basic scheme ciphersuite DST (`BasicSchemeMPL::CIPHERSUITE_ID`).
pub const BASIC_SCHEME_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

/// BLS12-381 signature & serialization scheme supported by Firo/Dash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BlsScheme {
    /// Dash/Firo legacy Relic scheme (`fLegacy = true`, Firo Core default).
    #[default]
    Legacy,
    /// Standard IETF Basic scheme (`fLegacy = false`, `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`).
    Basic,
}

/// 32-byte BLS12-381 secret key (`Fr` scalar), zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct BlsSecretKey {
    bytes: [u8; BLS_SECRET_KEY_SIZE],
}

impl BlsSecretKey {
    /// Parses a 32-byte big-endian secret key (`1 <= sk < r`).
    pub fn from_bytes(bytes: [u8; BLS_SECRET_KEY_SIZE]) -> Result<Self, CryptoError> {
        let scalar = fr_from_be_strict(&bytes)?;
        if scalar.is_zero() {
            return Err(CryptoError::InvalidBls("BLS secret key cannot be zero"));
        }
        Ok(Self { bytes })
    }

    /// Parses a 32-byte big-endian secret key, reducing modulo the curve order `r`
    /// if needed (matches `PrivateKey::FromBytes(..., modOrder = true)`).
    pub fn from_bytes_mod_order(bytes: [u8; BLS_SECRET_KEY_SIZE]) -> Result<Self, CryptoError> {
        let scalar = Fr::from_be_bytes_mod_order(&bytes);
        if scalar.is_zero() {
            return Err(CryptoError::InvalidBls("BLS secret key reduced to zero"));
        }
        Ok(Self::from_scalar(scalar))
    }

    /// Creates a secret key from a non-zero `Fr` scalar.
    fn from_scalar(scalar: Fr) -> Self {
        let mut out = [0u8; 32];
        let mut be = scalar.into_bigint().to_bytes_be();
        let start = 32 - be.len();
        out[start..].copy_from_slice(&be);
        be.zeroize();
        Self { bytes: out }
    }

    /// Returns the 32-byte big-endian secret key representation.
    #[inline]
    pub const fn to_bytes(&self) -> [u8; BLS_SECRET_KEY_SIZE] {
        self.bytes
    }

    #[inline]
    fn to_scalar(&self) -> Fr {
        Fr::from_be_bytes_mod_order(&self.bytes)
    }

    /// Derives the corresponding G1 [`BlsPublicKey`].
    pub fn public_key(&self) -> BlsPublicKey {
        let point = (G1Projective::generator() * self.to_scalar()).into_affine();
        BlsPublicKey(point)
    }

    /// Signs `message` under `scheme`.
    ///
    /// For [`BlsScheme::Legacy`], `message` must be a 32-byte hash (`uint256`),
    /// matching `CBLSSecretKey::Sign(const uint256&)` in Firo Core.
    pub fn sign(&self, message: &[u8], scheme: BlsScheme) -> Result<BlsSignature, CryptoError> {
        let h = hash_to_g2(message, scheme)?;
        let sig = (h * self.to_scalar()).into_affine();
        Ok(BlsSignature(sig))
    }

    /// Aggregates multiple secret keys (`sum(sk_i) mod r`, matching `CBLSSecretKey::AggregateInsecure`).
    pub fn aggregate(keys: &[Self]) -> Result<Self, CryptoError> {
        if keys.is_empty() {
            return Err(CryptoError::InvalidBls(
                "cannot aggregate empty secret key list",
            ));
        }
        let mut acc = Fr::zero();
        for k in keys {
            acc += k.to_scalar();
        }
        if acc.is_zero() {
            return Err(CryptoError::InvalidBls("aggregated secret key is zero"));
        }
        Ok(Self::from_scalar(acc))
    }

    /// Evaluates a Shamir secret-sharing polynomial `msk[0] + msk[1]*id + ... + msk[t-1]*id^(t-1)`
    /// at member `id` (`bls::Threshold::PrivateKeyShare`).
    pub fn secret_key_share(msk: &[Self], id: &[u8; BLS_ID_SIZE]) -> Result<Self, CryptoError> {
        if msk.is_empty() {
            return Err(CryptoError::InvalidBls("empty master secret key vector"));
        }
        let x = Fr::from_be_bytes_mod_order(id);
        if x.is_zero() {
            return Err(CryptoError::InvalidBls(
                "threshold member ID must be non-zero mod r",
            ));
        }
        let mut acc = Fr::zero();
        let mut x_pow = Fr::one();
        for coeff in msk {
            acc += coeff.to_scalar() * x_pow;
            x_pow *= x;
        }
        if acc.is_zero() {
            return Err(CryptoError::InvalidBls(
                "evaluated secret key share is zero",
            ));
        }
        Ok(Self::from_scalar(acc))
    }

    /// Recovers the threshold secret key at `x = 0` via Lagrange interpolation over `(shares, ids)`.
    pub fn recover(shares: &[Self], ids: &[[u8; BLS_ID_SIZE]]) -> Result<Self, CryptoError> {
        if shares.len() != ids.len() {
            return Err(CryptoError::InvalidBls("shares and ids length mismatch"));
        }
        let coeffs = lagrange_coefficients(ids)?;
        let mut acc = Fr::zero();
        for (share, lambda) in shares.iter().zip(coeffs.iter()) {
            acc += share.to_scalar() * lambda;
        }
        if acc.is_zero() {
            return Err(CryptoError::InvalidBls("recovered secret key is zero"));
        }
        Ok(Self::from_scalar(acc))
    }
}

impl fmt::Debug for BlsSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlsSecretKey([REDACTED])")
    }
}

impl PartialEq for BlsSecretKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.bytes.iter().zip(other.bytes.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for BlsSecretKey {}

/// BLS12-381 public key in G1 (48 bytes compressed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlsPublicKey(G1Affine);

impl BlsPublicKey {
    /// Identity (point at infinity) public key.
    pub fn identity() -> Self {
        Self(G1Affine::identity())
    }

    /// Returns `true` if this is the point at infinity.
    #[inline]
    pub fn is_identity(&self) -> bool {
        self.0.is_zero()
    }

    /// Serializes to 48-byte compressed format for `scheme`.
    pub fn to_bytes(&self, scheme: BlsScheme) -> [u8; BLS_PUBLIC_KEY_SIZE] {
        serialize_g1(&self.0, scheme)
    }

    /// Deserializes a 48-byte compressed G1 public key for `scheme`, verifying
    /// curve membership and prime-order subgroup membership.
    pub fn from_bytes(
        bytes: &[u8; BLS_PUBLIC_KEY_SIZE],
        scheme: BlsScheme,
    ) -> Result<Self, CryptoError> {
        deserialize_g1(bytes, scheme, true).map(Self)
    }

    /// Returns `true` if this is a RELIC off-curve Legacy G1 wire point `(x, y=0)`
    /// (`is_canonical_legacy_wire == true` with `x^3 + 4` non-residue mod `p`, as observed on
    /// Firo mainnet block `1,372,216` `ProUpRegTx`).
    #[inline]
    pub fn is_off_curve_relic(&self) -> bool {
        !self.0.is_zero() && !self.0.is_on_curve()
    }

    /// Returns `true` iff `bytes` is a non-zero 48-byte Legacy G1 public key that passes
    /// `firod v0.14.18.2`'s `CBLSPublicKey::SetByteVector` + `CheckMalleable` (`bls-dash 1.1.0`
    /// + `relic 3a23142be`, `src/bls/bls.h:111-194`).
    pub fn is_canonical_legacy_wire(bytes: &[u8; BLS_PUBLIC_KEY_SIZE]) -> bool {
        if bytes.iter().all(|&b| b == 0) {
            return false;
        }
        if (bytes[0] & 0xc0) == 0xc0 {
            return bytes[0] == 0xc0 && bytes[1..].iter().all(|&b| b == 0);
        }
        let sign = (bytes[0] & 0x80) != 0;
        let mut x_bytes = *bytes;
        x_bytes[0] &= 0x7f;
        let Ok(x) = fq_from_be48_strict(&x_bytes) else {
            return false;
        };
        if !sign {
            return true;
        }
        let rhs = x * x * x + Fq::from(4u64);
        rhs.legendre().is_qr()
    }

    /// Deserializes a 48-byte Legacy G1 public key with `firod v0.14.18.2` `bls-dash 1.1.0` /
    /// `relic 3a23142be` consensus parity:
    /// - rejects all-zero bytes;
    /// - accepts canonical infinity `0xc0 || [0; 47]`;
    /// - skips prime-order subgroup check under `fLegacy = true`;
    /// - accepts RELIC off-curve points `(x, y=0)` when `x < p` and bit 7 (`0x80`) is clear.
    pub fn from_bytes_legacy_consensus(
        bytes: &[u8; BLS_PUBLIC_KEY_SIZE],
    ) -> Result<Self, CryptoError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidBls("all-zero legacy G1 public key"));
        }
        if (bytes[0] & 0xc0) == 0xc0 {
            if bytes[0] == 0xc0 && bytes[1..].iter().all(|&b| b == 0) {
                return Ok(Self(G1Affine::identity()));
            }
            return Err(CryptoError::InvalidBls(
                "non-canonical G1 point at infinity",
            ));
        }
        let sign = (bytes[0] & 0x80) != 0;
        let mut x_bytes = *bytes;
        x_bytes[0] &= 0x7f;
        let x = fq_from_be48_strict(&x_bytes)?;
        let rhs = x * x * x + Fq::from(4u64);
        if let Some(mut y) = rhs.sqrt() {
            if rhs.is_zero() && sign {
                return Err(CryptoError::InvalidBls(
                    "non-canonical legacy G1 public key",
                ));
            }
            if fq_is_lex_largest(&y) != sign {
                y = -y;
            }
            let pt = G1Affine::new_unchecked(x, y);
            if serialize_g1(&pt, BlsScheme::Legacy) != *bytes {
                return Err(CryptoError::InvalidBls(
                    "non-canonical legacy G1 public key",
                ));
            }
            Ok(Self(pt))
        } else {
            if sign {
                return Err(CryptoError::InvalidBls(
                    "non-canonical off-curve legacy G1 public key",
                ));
            }
            Ok(Self(G1Affine::new_unchecked(x, Fq::zero())))
        }
    }

    /// Computes Diffie-Hellman key exchange `sk * peer_pk` in G1 (`CBLSPublicKey::DHKeyExchange`),
    /// rejecting identity or off-curve RELIC public keys.
    pub fn dh_key_exchange(sk: &BlsSecretKey, peer_pk: &Self) -> Result<Self, CryptoError> {
        if peer_pk.is_identity() || peer_pk.is_off_curve_relic() {
            return Err(CryptoError::InvalidBls(
                "cannot perform DH key exchange with identity or off-curve pubkey",
            ));
        }
        let shared = (G1Projective::from(peer_pk.0) * sk.to_scalar()).into_affine();
        if shared.is_zero() {
            return Err(CryptoError::InvalidBls("DH key exchange produced identity"));
        }
        Ok(Self(shared))
    }

    /// Aggregates multiple G1 public keys by point addition.
    pub fn aggregate(keys: &[Self]) -> Self {
        let mut acc = G1Projective::zero();
        for k in keys {
            acc += k.0;
        }
        Self(acc.into_affine())
    }

    fn aggregate_secure_weighted_inner(
        pubkeys: &[Self],
        scheme: BlsScheme,
        allow_identity: bool,
    ) -> Result<Self, CryptoError> {
        if pubkeys.is_empty() {
            return Err(CryptoError::InvalidBls("pubkeys must be non-empty"));
        }
        if !allow_identity
            && pubkeys
                .iter()
                .any(|pk| pk.is_identity() || pk.is_off_curve_relic())
        {
            return Err(CryptoError::InvalidBls(
                "identity or off-curve pubkey in secure aggregate",
            ));
        }
        let mut sorted: Vec<([u8; BLS_PUBLIC_KEY_SIZE], Self)> = pubkeys
            .iter()
            .map(|pk| (pk.to_bytes(scheme), *pk))
            .collect();
        sorted.sort_by_key(|a| a.0);

        let ts = hash_pubkeys_secure(sorted.iter().map(|(bytes, _)| bytes));
        let has_off_curve = sorted.iter().any(|(_, pk)| pk.is_off_curve_relic());
        let agg_pk = if sorted.len() >= 8 && !has_off_curve {
            let bases: Vec<G1Affine> = sorted.iter().map(|(_, pk)| pk.0).collect();
            G1Projective::msm_unchecked(&bases, &ts)
        } else {
            let mut acc = G1Projective::zero();
            for ((_, pk), t) in sorted.iter().zip(ts.iter()) {
                if !pk.is_off_curve_relic() {
                    acc += G1Projective::from(pk.0) * t;
                }
            }
            acc
        };
        Ok(Self(agg_pk.into_affine()))
    }

    /// Computes the rogue-key-safe `HashPubKeys`-weighted aggregate public key
    /// `sum_i (t_i * sorted_pk[i])` used by `CoreMPL::VerifySecure` / `QcTx.membersSig`,
    /// accelerating batches of `>= 8` keys via Pippenger G1 MSM.
    pub fn aggregate_secure_weighted(
        pubkeys: &[Self],
        scheme: BlsScheme,
    ) -> Result<Self, CryptoError> {
        Self::aggregate_secure_weighted_inner(pubkeys, scheme, false)
    }

    /// Computes `HashPubKeys`-weighted aggregate public key under Legacy `bls-dash`
    /// consensus rules, permitting canonical `0xc0..00` identity entries in `pubkeys`.
    pub fn aggregate_secure_weighted_legacy_consensus(
        pubkeys: &[Self],
    ) -> Result<Self, CryptoError> {
        Self::aggregate_secure_weighted_inner(pubkeys, BlsScheme::Legacy, true)
    }

    /// Evaluates a public-key verification vector `mpk[0] + id*mpk[1] + ...` at `id`.
    pub fn public_key_share(mpk: &[Self], id: &[u8; BLS_ID_SIZE]) -> Result<Self, CryptoError> {
        if mpk.is_empty() {
            return Err(CryptoError::InvalidBls("empty master public key vector"));
        }
        let x = Fr::from_be_bytes_mod_order(id);
        if x.is_zero() {
            return Err(CryptoError::InvalidBls(
                "threshold member ID must be non-zero mod r",
            ));
        }
        let mut acc = G1Projective::zero();
        let mut x_pow = Fr::one();
        for coeff in mpk {
            acc += G1Projective::from(coeff.0) * x_pow;
            x_pow *= x;
        }
        Ok(Self(acc.into_affine()))
    }

    /// Recovers the threshold public key at `x = 0` via Lagrange interpolation,
    /// using Pippenger G1 MSM for `>= 4` shares.
    pub fn recover(shares: &[Self], ids: &[[u8; BLS_ID_SIZE]]) -> Result<Self, CryptoError> {
        if shares.len() != ids.len() {
            return Err(CryptoError::InvalidBls("shares and ids length mismatch"));
        }
        let coeffs = lagrange_coefficients(ids)?;
        let acc = if shares.len() >= 4 {
            let bases: Vec<G1Affine> = shares.iter().map(|s| s.0).collect();
            G1Projective::msm_unchecked(&bases, &coeffs)
        } else {
            let mut acc = G1Projective::zero();
            for (share, lambda) in shares.iter().zip(coeffs.iter()) {
                acc += G1Projective::from(share.0) * lambda;
            }
            acc
        };
        Ok(Self(acc.into_affine()))
    }
}

/// BLS12-381 signature in G2 (96 bytes compressed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlsSignature(G2Affine);

impl BlsSignature {
    /// Identity (point at infinity) signature.
    pub fn identity() -> Self {
        Self(G2Affine::identity())
    }

    /// Returns `true` if this is the point at infinity.
    #[inline]
    pub fn is_identity(&self) -> bool {
        self.0.is_zero()
    }

    /// Serializes to 96-byte compressed format for `scheme`.
    pub fn to_bytes(&self, scheme: BlsScheme) -> [u8; BLS_SIGNATURE_SIZE] {
        serialize_g2(&self.0, scheme)
    }

    /// Deserializes a 96-byte compressed G2 signature for `scheme`, verifying
    /// curve membership and prime-order subgroup membership.
    pub fn from_bytes(
        bytes: &[u8; BLS_SIGNATURE_SIZE],
        scheme: BlsScheme,
    ) -> Result<Self, CryptoError> {
        deserialize_g2(bytes, scheme, true).map(Self)
    }

    /// Returns `true` iff `bytes` is a non-zero 96-byte Legacy G2 signature that passes
    /// `firod v0.14.18.2`'s `CBLSSignature::SetByteVector` + `CheckMalleable`.
    pub fn is_canonical_legacy_wire(bytes: &[u8; BLS_SIGNATURE_SIZE]) -> bool {
        if bytes.iter().all(|&b| b == 0) {
            return false;
        }
        if (bytes[0] & 0xc0) == 0xc0 {
            return bytes[0] == 0xc0 && bytes[1..].iter().all(|&b| b == 0);
        }
        let sign = (bytes[0] & 0x80) != 0;
        let mut c0_bytes = [0u8; 48];
        c0_bytes.copy_from_slice(&bytes[0..48]);
        c0_bytes[0] &= 0x7f;
        let mut c1_bytes = [0u8; 48];
        c1_bytes.copy_from_slice(&bytes[48..96]);
        let (Ok(c0), Ok(c1)) = (
            fq_from_be48_strict(&c0_bytes),
            fq_from_be48_strict(&c1_bytes),
        ) else {
            return false;
        };
        if !sign {
            return true;
        }
        let x = Fq2::new(c0, c1);
        let rhs = x * x * x + Fq2::new(Fq::from(4u64), Fq::from(4u64));
        match rhs.sqrt() {
            Some(mut y) => {
                if fq2_is_lex_largest(&y) != sign {
                    y = -y;
                }
                fq_is_lex_largest(&y.c1) == sign
            }
            None => false,
        }
    }

    /// Deserializes a 96-byte Legacy G2 signature with `firod` `bls-dash` consensus parity:
    /// rejects all-zero bytes, skips prime-order subgroup check under `fLegacy = true`, and
    /// enforces `CBLSWrapper::CheckMalleable` canonical round-trip.
    pub fn from_bytes_legacy_consensus(
        bytes: &[u8; BLS_SIGNATURE_SIZE],
    ) -> Result<Self, CryptoError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(CryptoError::InvalidBls("all-zero legacy G2 signature"));
        }
        deserialize_g2(bytes, BlsScheme::Legacy, false).map(Self)
    }

    /// Verifies a single signature against `pubkey` and `message` under `scheme`.
    pub fn verify(
        &self,
        pubkey: &BlsPublicKey,
        message: &[u8],
        scheme: BlsScheme,
    ) -> Result<bool, CryptoError> {
        if pubkey.is_identity() || pubkey.is_off_curve_relic() || self.is_identity() {
            return Ok(false);
        }
        let hm = hash_to_g2(message, scheme)?;
        let g1_neg = G1Affine::generator().neg();
        Ok(safe_multi_pairing(
            [g1_neg, pubkey.0],
            [self.0, hm.into_affine()],
        ))
    }

    /// Verifies a single Legacy signature with `firod v0.14.18.2` `bls-dash 1.1.0`/`relic`
    /// consensus parity (skipping canonical `0xc0..00` infinity and RELIC off-curve G1 pairs
    /// in the pairing product, and safely rejecting torsion G2 Miller-loop zeroes).
    pub fn verify_legacy_consensus(
        &self,
        pubkey: &BlsPublicKey,
        message: &[u8],
    ) -> Result<bool, CryptoError> {
        let mut g1s = [G1Affine::identity(); 2];
        let mut g2s = [G2Affine::identity(); 2];
        let mut n = 0usize;
        if !self.is_identity() {
            g1s[n] = G1Affine::generator().neg();
            g2s[n] = self.0;
            n += 1;
        }
        if !pubkey.is_identity() && !pubkey.is_off_curve_relic() {
            let hm = hash_to_g2(message, BlsScheme::Legacy)?;
            g1s[n] = pubkey.0;
            g2s[n] = hm.into_affine();
            n += 1;
        }
        if n == 0 {
            return Ok(true);
        }
        Ok(safe_multi_pairing(
            g1s[..n].iter().copied(),
            g2s[..n].iter().copied(),
        ))
    }

    /// Jointly verifies two signatures `(pk1, sig1)` and `(pk2, sig2)` over the
    /// **same** `message` under `scheme` (such as `quorum_sig` and `members_sig`
    /// in an LLMQ `FinalCommitment`).
    pub fn verify_pair_same_msg(
        pk1: &BlsPublicKey,
        sig1: &Self,
        pk2: &BlsPublicKey,
        sig2: &Self,
        message: &[u8],
        scheme: BlsScheme,
    ) -> Result<bool, CryptoError> {
        if pk1.is_identity()
            || pk1.is_off_curve_relic()
            || sig1.is_identity()
            || pk2.is_identity()
            || pk2.is_off_curve_relic()
            || sig2.is_identity()
        {
            return Ok(false);
        }

        let mut h = Sha256::new();
        h.update(b"FIRO_BLS_PAIR_SAME_MSG_V1");
        h.update([u8::from(matches!(scheme, BlsScheme::Basic))]);
        h.update(pk1.to_bytes(scheme));
        h.update(sig1.to_bytes(scheme));
        h.update(pk2.to_bytes(scheme));
        h.update(sig2.to_bytes(scheme));
        h.update(message);
        let d: [u8; 32] = h.finalize().into();
        let mut r = Fr::from_be_bytes_mod_order(&d);
        if r.is_zero() {
            r = Fr::one();
        }

        let hm = hash_to_g2(message, scheme)?.into_affine();
        let combined_pk = (G1Projective::from(pk1.0) + G1Projective::from(pk2.0) * r).into_affine();
        let g1_neg = G1Affine::generator().neg();
        let g1_neg_r = (G1Projective::from(g1_neg) * r).into_affine();
        Ok(safe_multi_pairing(
            [combined_pk, g1_neg, g1_neg_r],
            [hm, sig1.0, sig2.0],
        ))
    }

    /// Jointly verifies two Legacy consensus signatures `(pk1, sig1)` and `(pk2, sig2)`
    /// over the same 32-byte `message`.
    pub fn verify_pair_same_msg_legacy_consensus(
        pk1: &BlsPublicKey,
        sig1: &Self,
        pk2: &BlsPublicKey,
        sig2: &Self,
        message: &[u8],
    ) -> Result<bool, CryptoError> {
        if pk1.is_identity()
            || pk1.is_off_curve_relic()
            || sig1.is_identity()
            || pk2.is_identity()
            || pk2.is_off_curve_relic()
            || sig2.is_identity()
        {
            return Ok(sig1.verify_legacy_consensus(pk1, message)?
                && sig2.verify_legacy_consensus(pk2, message)?);
        }
        Self::verify_pair_same_msg(pk1, sig1, pk2, sig2, message, BlsScheme::Legacy)
    }

    /// Aggregates multiple G2 signatures by point addition (`AggregateInsecure`).
    pub fn aggregate(sigs: &[Self]) -> Self {
        let mut acc = G2Projective::zero();
        for s in sigs {
            acc += s.0;
        }
        Self(acc.into_affine())
    }

    /// Verifies an aggregate signature over `(pubkeys[i], messages[i])` pairs
    /// (`e(-G1, sig) * prod_i e(pk_i, H(m_i)) == 1`).
    pub fn verify_aggregate(
        &self,
        pubkeys: &[BlsPublicKey],
        messages: &[&[u8]],
        scheme: BlsScheme,
    ) -> Result<bool, CryptoError> {
        if pubkeys.is_empty() || pubkeys.len() != messages.len() {
            return Err(CryptoError::InvalidBls(
                "pubkeys and messages must be non-empty and equal length",
            ));
        }
        if self.is_identity() {
            return Ok(false);
        }
        // Require pairwise distinct messages to prevent BLS rogue-key forgery.
        let mut seen_msgs = alloc::collections::BTreeSet::new();
        for &msg in messages {
            if !seen_msgs.insert(msg) {
                return Ok(false);
            }
        }
        let mut g1s = Vec::with_capacity(pubkeys.len() + 1);
        let mut g2_projs = Vec::with_capacity(messages.len());
        g1s.push(G1Affine::generator().neg());

        for (pk, msg) in pubkeys.iter().zip(messages.iter()) {
            if pk.is_identity() || pk.is_off_curve_relic() {
                return Ok(false);
            }
            g1s.push(pk.0);
            g2_projs.push(hash_to_g2(msg, scheme)?);
        }
        let hm_affs = G2Projective::normalize_batch(&g2_projs);
        let mut g2s = Vec::with_capacity(messages.len() + 1);
        g2s.push(self.0);
        g2s.extend_from_slice(&hm_affs);
        Ok(safe_multi_pairing(g1s, g2s))
    }

    /// Aggregates multiple G2 signatures using Dash/Chia's rogue-key-resistant
    /// secure aggregation (`CoreMPL::AggregateSecure`).
    ///
    /// Public keys are serialized under `scheme` and sorted lexicographically
    /// alongside their signatures before deriving per-signer weighting scalars
    /// `t_i = SHA256(be_u32(i) || SHA256(concat_sorted_pks)) mod r`.
    pub fn aggregate_secure(
        pubkeys: &[BlsPublicKey],
        sigs: &[Self],
        scheme: BlsScheme,
    ) -> Result<Self, CryptoError> {
        if pubkeys.is_empty() || pubkeys.len() != sigs.len() {
            return Err(CryptoError::InvalidBls(
                "pubkeys and signatures must be non-empty and equal length",
            ));
        }
        if pubkeys
            .iter()
            .any(|pk| pk.is_identity() || pk.is_off_curve_relic())
            || sigs.iter().any(Self::is_identity)
        {
            return Err(CryptoError::InvalidBls(
                "identity or off-curve key/signature in secure aggregate",
            ));
        }
        let mut pairs: Vec<([u8; BLS_PUBLIC_KEY_SIZE], [u8; BLS_SIGNATURE_SIZE], Self)> = pubkeys
            .iter()
            .zip(sigs.iter())
            .map(|(pk, sig)| (pk.to_bytes(scheme), sig.to_bytes(scheme), *sig))
            .collect();
        pairs.sort_by_key(|a| (a.0, a.1));

        let ts = hash_pubkeys_secure(pairs.iter().map(|(bytes, _, _)| bytes));
        let acc = if pairs.len() >= 4 {
            let bases: Vec<G2Affine> = pairs.iter().map(|(_, _, sig)| sig.0).collect();
            G2Projective::msm_unchecked(&bases, &ts)
        } else {
            let mut acc = G2Projective::zero();
            for ((_, _, sig), t) in pairs.iter().zip(ts.iter()) {
                acc += G2Projective::from(sig.0) * t;
            }
            acc
        };
        Ok(Self(acc.into_affine()))
    }

    /// Verifies a secure-aggregated signature over a single `message` signed by
    /// `pubkeys` (`CoreMPL::VerifySecure`, used by Firo/Dash LLMQ `FinalCommitment`).
    pub fn verify_secure(
        &self,
        pubkeys: &[BlsPublicKey],
        message: &[u8],
        scheme: BlsScheme,
    ) -> Result<bool, CryptoError> {
        if pubkeys.is_empty() {
            return Err(CryptoError::InvalidBls("pubkeys must be non-empty"));
        }
        if self.is_identity()
            || pubkeys
                .iter()
                .any(|pk| pk.is_identity() || pk.is_off_curve_relic())
        {
            return Ok(false);
        }
        let agg_pk = BlsPublicKey::aggregate_secure_weighted(pubkeys, scheme)?;
        self.verify(&agg_pk, message, scheme)
    }

    /// Verifies a Legacy `HashPubKeys` secure-aggregated signature with `firod`
    /// `bls-dash` / RELIC consensus parity.
    pub fn verify_secure_legacy_consensus(
        &self,
        pubkeys: &[BlsPublicKey],
        message: &[u8],
    ) -> Result<bool, CryptoError> {
        if pubkeys.is_empty() {
            return Err(CryptoError::InvalidBls("pubkeys must be non-empty"));
        }
        let agg_pk = BlsPublicKey::aggregate_secure_weighted_legacy_consensus(pubkeys)?;
        self.verify_legacy_consensus(&agg_pk, message)
    }

    /// Recovers a threshold G2 signature at `x = 0` via Lagrange interpolation
    /// (`bls::Threshold::SignatureRecover`), using Pippenger G2 MSM for `>= 4` shares.
    pub fn recover(shares: &[Self], ids: &[[u8; BLS_ID_SIZE]]) -> Result<Self, CryptoError> {
        if shares.len() != ids.len() {
            return Err(CryptoError::InvalidBls("shares and ids length mismatch"));
        }
        let coeffs = lagrange_coefficients(ids)?;
        let acc = if shares.len() >= 4 {
            let bases: Vec<G2Affine> = shares.iter().map(|s| s.0).collect();
            G2Projective::msm_unchecked(&bases, &coeffs)
        } else {
            let mut acc = G2Projective::zero();
            for (share, lambda) in shares.iter().zip(coeffs.iter()) {
                acc += G2Projective::from(share.0) * lambda;
            }
            acc
        };
        Ok(Self(acc.into_affine()))
    }
}

/// Non-panicking multi-pairing identity check (`multi_miller_loop` + `final_exponentiation`).
#[inline]
fn safe_multi_pairing<I1, I2>(g1s: I1, g2s: I2) -> bool
where
    I1: IntoIterator<Item = G1Affine>,
    I2: IntoIterator<Item = G2Affine>,
{
    let ml = Bls12_381::multi_miller_loop(g1s, g2s);
    Bls12_381::final_exponentiation(ml).is_some_and(|r| r.is_zero())
}

enum BatchMsg {
    Inline32([u8; 32]),
    Heap(Vec<u8>),
}

impl BatchMsg {
    #[inline]
    fn from_slice(msg: &[u8]) -> Self {
        if let Ok(arr) = <[u8; 32]>::try_from(msg) {
            Self::Inline32(arr)
        } else {
            Self::Heap(msg.to_vec())
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline32(arr) => arr,
            Self::Heap(v) => v,
        }
    }
}

struct BatchEntry {
    index: usize,
    pk: G1Affine,
    pk_bytes: [u8; BLS_PUBLIC_KEY_SIZE],
    msg: BatchMsg,
    scheme: BlsScheme,
    sig: G2Affine,
    sig_bytes: [u8; BLS_SIGNATURE_SIZE],
    caller_weight: u128,
    structurally_valid: bool,
}

/// Randomized multi-pairing batch verifier for BLS12-381 `Legacy` and `Basic`
/// signatures with deterministic `O(log M)` binary-split blame attribution.
///
/// Identical `(scheme, message)` entries share a single `hash_to_g2` (cached
/// across bisection steps) and pairing term `(sum rho_k * PK_k, H(m))`, and all
/// signatures collapse into one `(-G1, sum rho_k * S_k)` term evaluated via
/// Pippenger MSM and batch affine normalization in a single multi-pairing.
///
/// Per-entry batch scalars mix caller-supplied randomness with a SHA-256
/// transcript commitment over all `(pk, msg, sig)` tuples in the slice,
/// preventing cancelling-forgery attacks even under constant caller weights.
#[derive(Default)]
pub struct BlsBatchVerifier {
    entries: Vec<BatchEntry>,
}

impl BlsBatchVerifier {
    /// Creates an empty batch verifier.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Creates a batch verifier pre-allocated for `capacity` signatures.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    /// Returns the number of queued verification entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries have been queued.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Queues a single signature check `(pubkey, message, signature)` with an
    /// independent 128-bit random weight (mixed with a full batch transcript hash
    /// at verification time so constant/predictable caller weights remain safe).
    pub fn push(
        &mut self,
        pubkey: &BlsPublicKey,
        message: &[u8],
        signature: &BlsSignature,
        scheme: BlsScheme,
        random_weight_u128: u128,
    ) {
        let index = self.entries.len();
        let legacy_bad_len = matches!(scheme, BlsScheme::Legacy) && message.len() != 32;
        if pubkey.is_identity()
            || pubkey.is_off_curve_relic()
            || signature.is_identity()
            || legacy_bad_len
        {
            self.entries.push(BatchEntry {
                index,
                pk: G1Affine::identity(),
                pk_bytes: [0u8; BLS_PUBLIC_KEY_SIZE],
                msg: BatchMsg::Inline32([0u8; 32]),
                scheme,
                sig: G2Affine::identity(),
                sig_bytes: [0u8; BLS_SIGNATURE_SIZE],
                caller_weight: random_weight_u128,
                structurally_valid: false,
            });
            return;
        }
        self.entries.push(BatchEntry {
            index,
            pk: pubkey.0,
            pk_bytes: pubkey.to_bytes(scheme),
            msg: BatchMsg::from_slice(message),
            scheme,
            sig: signature.0,
            sig_bytes: signature.to_bytes(scheme),
            caller_weight: random_weight_u128,
            structurally_valid: true,
        });
    }

    /// Queues a rogue-key-safe `VerifySecure` check (`QcTx.membersSig`), collapsing
    /// `pubkeys` via `HashPubKeys` into a single effective `G1` key before batch pairing.
    pub fn push_secure(
        &mut self,
        pubkeys: &[BlsPublicKey],
        message: &[u8],
        signature: &BlsSignature,
        scheme: BlsScheme,
        random_weight_u128: u128,
    ) {
        if let Ok(agg_pk) = BlsPublicKey::aggregate_secure_weighted(pubkeys, scheme) {
            self.push(&agg_pk, message, signature, scheme, random_weight_u128);
        } else {
            self.push(
                &BlsPublicKey::identity(),
                message,
                signature,
                scheme,
                random_weight_u128,
            );
        }
    }

    /// Verifies the entire batch in one multi-pairing. Returns `true` iff every entry is valid.
    pub fn verify_all(&self) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        if self.entries.iter().any(|e| !e.structurally_valid) {
            return false;
        }
        let mut hm_cache = BTreeMap::new();
        verify_batch_slice(&self.entries, &mut hm_cache)
    }

    /// Verifies the batch; on failure, deterministically bisects (`O(log M)`) to return
    /// `Err(lowest_invalid_index)`.
    pub fn verify_or_find_first_invalid(&self) -> Result<(), usize> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let first_structural = self
            .entries
            .iter()
            .find(|e| !e.structurally_valid)
            .map(|e| e.index);

        let mut hm_cache = BTreeMap::new();
        if first_structural.is_none() && verify_batch_slice(&self.entries, &mut hm_cache) {
            return Ok(());
        }

        let limit = first_structural.unwrap_or(self.entries.len());
        if limit == 0 {
            return Err(0);
        }
        match bisect_first_invalid(&self.entries[..limit], &mut hm_cache) {
            Some(idx) => Err(idx),
            None => Err(first_structural.expect("batch failed without invalid entry")),
        }
    }
}

fn derive_batch_weights(entries: &[BatchEntry]) -> Vec<Fr> {
    let mut th = Sha256::new();
    th.update(b"FIRO_BLS_BATCH_V1");
    th.update((entries.len() as u64).to_le_bytes());
    for e in entries {
        th.update((e.index as u64).to_le_bytes());
        th.update([u8::from(matches!(e.scheme, BlsScheme::Basic))]);
        th.update(e.pk_bytes);
        th.update(e.sig_bytes);
        let msg_bytes = e.msg.as_slice();
        th.update((msg_bytes.len() as u64).to_le_bytes());
        th.update(msg_bytes);
        th.update(e.caller_weight.to_le_bytes());
    }
    let seed: [u8; 32] = th.finalize().into();

    let mut weights = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        let mut wh = Sha256::new();
        wh.update(b"FIRO_BLS_BATCH_W1");
        wh.update(seed);
        wh.update((i as u64).to_le_bytes());
        wh.update(e.caller_weight.to_le_bytes());
        let d: [u8; 32] = wh.finalize().into();
        let mut w = Fr::from_be_bytes_mod_order(&d);
        if w.is_zero() {
            w = Fr::one();
        }
        weights.push(w);
    }
    weights
}

fn verify_batch_slice<'a>(
    entries: &'a [BatchEntry],
    hm_cache: &mut BTreeMap<(u8, &'a [u8]), Option<G2Affine>>,
) -> bool {
    type MsgGroup = (BlsScheme, Vec<G1Affine>, Vec<Fr>);

    if entries.is_empty() {
        return true;
    }
    if entries.iter().any(|e| !e.structurally_valid) {
        return false;
    }

    let weights = derive_batch_weights(entries);

    let mut by_msg: BTreeMap<(u8, &'a [u8]), MsgGroup> = BTreeMap::new();
    let mut sig_bases = Vec::with_capacity(entries.len());
    for (e, &w) in entries.iter().zip(weights.iter()) {
        sig_bases.push(e.sig);
        let scheme_tag = u8::from(matches!(e.scheme, BlsScheme::Basic));
        let group = by_msg
            .entry((scheme_tag, e.msg.as_slice()))
            .or_insert_with(|| (e.scheme, Vec::new(), Vec::new()));
        group.1.push(e.pk);
        group.2.push(w);
    }

    let agg_sig_proj = if sig_bases.len() >= 4 {
        G2Projective::msm_unchecked(&sig_bases, &weights)
    } else {
        let mut acc = G2Projective::zero();
        for (s, w) in sig_bases.iter().zip(weights.iter()) {
            acc += G2Projective::from(*s) * w;
        }
        acc
    };

    // Resolve any uncached H(m) values in a single batch normalization pass.
    let mut missing_keys: Vec<(u8, &'a [u8])> = Vec::new();
    let mut missing_proj: Vec<G2Projective> = Vec::new();
    for (&key, (scheme, _, _)) in &by_msg {
        if let alloc::collections::btree_map::Entry::Vacant(e) = hm_cache.entry(key) {
            if let Ok(pt) = hash_to_g2(key.1, *scheme) {
                missing_keys.push(key);
                missing_proj.push(pt);
            } else {
                e.insert(None);
                return false;
            }
        }
    }
    if !missing_proj.is_empty() {
        let normalized = G2Projective::normalize_batch(&missing_proj);
        for (k, pt) in missing_keys.into_iter().zip(normalized) {
            hm_cache.insert(k, Some(pt));
        }
    }

    // Compute per-message weighted PK sums via MSM and batch-normalize them together.
    let mut pk_sums_proj = Vec::with_capacity(by_msg.len());
    let mut msg_hms = Vec::with_capacity(by_msg.len());
    for (&key, (_, pks, ws)) in &by_msg {
        let Some(&Some(hm_aff)) = hm_cache.get(&key) else {
            return false;
        };
        let pk_sum = if pks.len() >= 4 {
            G1Projective::msm_unchecked(pks, ws)
        } else {
            let mut acc = G1Projective::zero();
            for (pk, w) in pks.iter().zip(ws.iter()) {
                acc += G1Projective::from(*pk) * w;
            }
            acc
        };
        pk_sums_proj.push(pk_sum);
        msg_hms.push(hm_aff);
    }

    let pk_sums_aff = G1Projective::normalize_batch(&pk_sums_proj);
    let mut g1s = Vec::with_capacity(pk_sums_aff.len() + 1);
    let mut g2s = Vec::with_capacity(pk_sums_aff.len() + 1);
    g1s.push(G1Affine::generator().neg());
    g2s.push(agg_sig_proj.into_affine());
    for (pk_aff, hm_aff) in pk_sums_aff.into_iter().zip(msg_hms) {
        if !pk_aff.is_zero() {
            g1s.push(pk_aff);
            g2s.push(hm_aff);
        }
    }

    safe_multi_pairing(g1s, g2s)
}

fn bisect_first_invalid<'a>(
    slice: &'a [BatchEntry],
    hm_cache: &mut BTreeMap<(u8, &'a [u8]), Option<G2Affine>>,
) -> Option<usize> {
    if slice.is_empty() || verify_batch_slice(slice, hm_cache) {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = slice.len();
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if verify_batch_slice(&slice[lo..mid], hm_cache) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Some(slice[lo].index)
}

/// Computes Dash/Chia `HashPubKeys` rogue-key-defense weighting scalars
/// `t_i = SHA256(be_u32(i) || SHA256(concat_sorted_pks)) mod r` for a
/// lexicographically sorted sequence of 48-byte serialized G1 public keys.
fn hash_pubkeys_secure<'a, I>(sorted_pk_bytes: I) -> Vec<Fr>
where
    I: ExactSizeIterator<Item = &'a [u8; BLS_PUBLIC_KEY_SIZE]>,
{
    let count = sorted_pk_bytes.len();
    let mut hasher = Sha256::new();
    for pk_bytes in sorted_pk_bytes {
        hasher.update(pk_bytes);
    }
    let pk_hash: [u8; 32] = hasher.finalize().into();

    let mut ts = Vec::with_capacity(count);
    for i in 0..count {
        let mut buf = [0u8; 4 + 32];
        buf[..4].copy_from_slice(&(i as u32).to_be_bytes());
        buf[4..].copy_from_slice(&pk_hash);
        let digest: [u8; 32] = Sha256::digest(buf).into();
        ts.push(Fr::from_be_bytes_mod_order(&digest));
    }
    ts
}

/// Computes Lagrange basis coefficients `L_i(0)` for distinct evaluation points `ids`
/// using one Montgomery batch inversion (`O(1)` field inversions).
fn lagrange_coefficients(ids: &[[u8; BLS_ID_SIZE]]) -> Result<Vec<Fr>, CryptoError> {
    if ids.is_empty() {
        return Err(CryptoError::InvalidBls("empty threshold ID list"));
    }
    let xs: Vec<Fr> = ids
        .iter()
        .map(|id| Fr::from_be_bytes_mod_order(id))
        .collect();
    if xs.iter().any(Fr::is_zero) {
        return Err(CryptoError::InvalidBls(
            "threshold member ID must be non-zero mod r",
        ));
    }
    let n = xs.len();
    let mut total_prod = Fr::one();
    let mut dens = vec![Fr::one(); n];
    for i in 0..n {
        let xi = xs[i];
        total_prod *= xi;
        for j in (i + 1)..n {
            let diff = xs[j] - xi;
            if diff.is_zero() {
                return Err(CryptoError::InvalidBls("duplicate threshold member ID"));
            }
            dens[i] *= diff;
            dens[j] *= -diff;
        }
    }
    for (den, &xi) in dens.iter_mut().zip(xs.iter()) {
        *den *= xi;
    }
    batch_inversion(&mut dens);
    Ok(dens
        .into_iter()
        .map(|den_inv| total_prod * den_inv)
        .collect())
}

fn fr_from_be_strict(bytes: &[u8; 32]) -> Result<Fr, CryptoError> {
    let mut limbs = [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ];
    let res = Fr::from_bigint(BigInt::<4>::new(limbs)).ok_or(CryptoError::InvalidBls(
        "scalar >= BLS12-381 subgroup order",
    ));
    limbs.zeroize();
    res
}

#[inline]
fn fq_to_be48(f: &Fq) -> [u8; 48] {
    let limbs = f.into_bigint().0;
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&limbs[5].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[4].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[3].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[2].to_be_bytes());
    out[32..40].copy_from_slice(&limbs[1].to_be_bytes());
    out[40..48].copy_from_slice(&limbs[0].to_be_bytes());
    out
}

fn fq_from_be48_strict(bytes: &[u8; 48]) -> Result<Fq, CryptoError> {
    let limbs = [
        u64::from_be_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]),
        u64::from_be_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]),
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ];
    Fq::from_bigint(BigInt::<6>::new(limbs)).ok_or(CryptoError::InvalidBls(
        "field element >= BLS12-381 prime p",
    ))
}

/// `(Fq::MODULUS - 1) / 2` for BLS12-381 base field `Fq`.
const FQ_HALF_P: BigInt<6> = BigInt::new([
    0xdcff_7fff_ffff_d555,
    0x0f55_ffff_58a9_ffff,
    0xb398_6950_7b58_7b12,
    0xb23b_a5c2_79c2_895f,
    0x258d_d3db_21a5_d66b,
    0x0d00_88f5_1cbf_f34d,
]);

/// Returns `true` if `f` is lexicographically larger than `-f` (i.e., `f > (p-1)/2`).
#[inline]
fn fq_is_lex_largest(f: &Fq) -> bool {
    f.into_bigint() > FQ_HALF_P
}

/// Returns `true` if `f: Fq2` is lexicographically larger than `-f` (IETF rule).
#[inline]
fn fq2_is_lex_largest(f: &Fq2) -> bool {
    if f.c1.is_zero() {
        fq_is_lex_largest(&f.c0)
    } else {
        fq_is_lex_largest(&f.c1)
    }
}

fn serialize_g1(point: &G1Affine, scheme: BlsScheme) -> [u8; 48] {
    let mut out = [0u8; 48];
    if point.is_zero() {
        out[0] = 0xc0;
        return out;
    }
    out = fq_to_be48(&point.x);
    let sign = fq_is_lex_largest(&point.y);
    match scheme {
        BlsScheme::Legacy => {
            if sign {
                out[0] |= 0x80;
            }
        }
        BlsScheme::Basic => {
            out[0] |= 0x80;
            if sign {
                out[0] |= 0x20;
            }
        }
    }
    out
}

fn deserialize_g1(
    bytes: &[u8; 48],
    scheme: BlsScheme,
    check_subgroup: bool,
) -> Result<G1Affine, CryptoError> {
    if (bytes[0] & 0xc0) == 0xc0 {
        if bytes[0] == 0xc0 && bytes[1..].iter().all(|&b| b == 0) {
            return Ok(G1Affine::identity());
        }
        return Err(CryptoError::InvalidBls(
            "non-canonical G1 point at infinity",
        ));
    }

    let want_largest = match scheme {
        BlsScheme::Legacy => {
            if (bytes[0] & 0x60) != 0 {
                return Err(CryptoError::InvalidBls("invalid legacy G1 flag bits"));
            }
            (bytes[0] & 0x80) != 0
        }
        BlsScheme::Basic => {
            if (bytes[0] & 0x80) == 0 || (bytes[0] & 0x40) != 0 {
                return Err(CryptoError::InvalidBls("invalid basic G1 flag bits"));
            }
            (bytes[0] & 0x20) != 0
        }
    };

    let mut x_bytes = *bytes;
    x_bytes[0] &= 0x1f;
    let x = fq_from_be48_strict(&x_bytes)?;
    let rhs = x * x * x + Fq::from(4u64);
    let mut y = rhs
        .sqrt()
        .ok_or(CryptoError::InvalidBls("G1 x-coordinate not on curve"))?;
    if fq_is_lex_largest(&y) != want_largest {
        y = -y;
    }
    let pt = G1Affine::new_unchecked(x, y);
    if !pt.is_on_curve() {
        return Err(CryptoError::InvalidBls("G1 point not on curve"));
    }
    if check_subgroup && !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(CryptoError::InvalidBls("G1 point not in prime subgroup"));
    }
    if serialize_g1(&pt, scheme) != *bytes {
        return Err(CryptoError::InvalidBls("non-canonical G1 point encoding"));
    }
    Ok(pt)
}

fn serialize_g2(point: &G2Affine, scheme: BlsScheme) -> [u8; 96] {
    let mut out = [0u8; 96];
    if point.is_zero() {
        out[0] = 0xc0;
        return out;
    }
    match scheme {
        BlsScheme::Legacy => {
            // Relic legacy G2 order: x.c0 || x.c1, with sign bit (y.c1 > (p-1)/2) at bit 0x80 of byte 0.
            out[0..48].copy_from_slice(&fq_to_be48(&point.x.c0));
            out[48..96].copy_from_slice(&fq_to_be48(&point.x.c1));
            if fq_is_lex_largest(&point.y.c1) {
                out[0] |= 0x80;
            }
        }
        BlsScheme::Basic => {
            // IETF/Zcash G2 order: x.c1 || x.c0, with compression bit 0x80 and sign bit 0x20.
            out[0..48].copy_from_slice(&fq_to_be48(&point.x.c1));
            out[48..96].copy_from_slice(&fq_to_be48(&point.x.c0));
            out[0] |= 0x80;
            if fq2_is_lex_largest(&point.y) {
                out[0] |= 0x20;
            }
        }
    }
    out
}

fn deserialize_g2(
    bytes: &[u8; 96],
    scheme: BlsScheme,
    check_subgroup: bool,
) -> Result<G2Affine, CryptoError> {
    if (bytes[0] & 0xc0) == 0xc0 {
        if bytes[0] == 0xc0 && bytes[1..].iter().all(|&b| b == 0) {
            return Ok(G2Affine::identity());
        }
        return Err(CryptoError::InvalidBls(
            "non-canonical G2 point at infinity",
        ));
    }

    let (x, want_largest) = match scheme {
        BlsScheme::Legacy => {
            if (bytes[0] & 0x60) != 0 || (bytes[48] & 0xe0) != 0 {
                return Err(CryptoError::InvalidBls("invalid legacy G2 flag bits"));
            }
            let want = (bytes[0] & 0x80) != 0;
            let mut c0_bytes = [0u8; 48];
            c0_bytes.copy_from_slice(&bytes[0..48]);
            c0_bytes[0] &= 0x7f;
            let mut c1_bytes = [0u8; 48];
            c1_bytes.copy_from_slice(&bytes[48..96]);
            let x = Fq2::new(
                fq_from_be48_strict(&c0_bytes)?,
                fq_from_be48_strict(&c1_bytes)?,
            );
            (x, want)
        }
        BlsScheme::Basic => {
            if (bytes[0] & 0x80) == 0 || (bytes[0] & 0x40) != 0 || (bytes[48] & 0xe0) != 0 {
                return Err(CryptoError::InvalidBls("invalid basic G2 flag bits"));
            }
            let want = (bytes[0] & 0x20) != 0;
            let mut c1_bytes = [0u8; 48];
            c1_bytes.copy_from_slice(&bytes[0..48]);
            c1_bytes[0] &= 0x1f;
            let mut c0_bytes = [0u8; 48];
            c0_bytes.copy_from_slice(&bytes[48..96]);
            let x = Fq2::new(
                fq_from_be48_strict(&c0_bytes)?,
                fq_from_be48_strict(&c1_bytes)?,
            );
            (x, want)
        }
    };

    let b = Fq2::new(Fq::from(4u64), Fq::from(4u64));
    let rhs = x * x * x + b;
    let mut y = rhs
        .sqrt()
        .ok_or(CryptoError::InvalidBls("G2 x-coordinate not on curve"))?;

    // Both RELIC `ep2_upk` (`relic_ep2_pck.c:105-115`) and IETF Basic fall back to `y.c0`
    // when `y.c1 == 0`, and canonical round-trip check below rejects non-canonical sign bits.
    if fq2_is_lex_largest(&y) != want_largest {
        y = -y;
    }

    let pt = G2Affine::new_unchecked(x, y);
    if !pt.is_on_curve() {
        return Err(CryptoError::InvalidBls("G2 point not on curve"));
    }
    if check_subgroup && !pt.is_in_correct_subgroup_assuming_on_curve() {
        return Err(CryptoError::InvalidBls("G2 point not in prime subgroup"));
    }
    if serialize_g2(&pt, scheme) != *bytes {
        return Err(CryptoError::InvalidBls("non-canonical G2 point encoding"));
    }
    Ok(pt)
}

/// RFC 9380 Section 5.3.1 `expand_message_xmd` + `hash_to_field` using `sha2 0.11::Sha256`,
/// operating entirely on stack buffers for standard BLS12-381 `hash_to_g2` calls (`256` bytes).
struct Sha256XmdFieldHasher {
    dst_prime: [u8; 256],
    dst_prime_len: usize,
    len_per_base_elem: usize,
}

impl Sha256XmdFieldHasher {
    fn expand_into(&self, msg: &[u8], out: &mut [u8]) {
        const B_IN_BYTES: usize = 32;
        const S_IN_BYTES: usize = 64;

        let len_in_bytes = out.len();
        let ell = len_in_bytes.div_ceil(B_IN_BYTES);
        assert!(ell <= 255, "expand_message_xmd ell > 255");
        let lib_str = (len_in_bytes as u16).to_be_bytes();
        let dst_prime = &self.dst_prime[..self.dst_prime_len];

        let mut h0 = Sha256::new();
        h0.update([0u8; S_IN_BYTES]);
        h0.update(msg);
        h0.update(lib_str);
        h0.update([0u8]);
        h0.update(dst_prime);
        let b0: [u8; B_IN_BYTES] = h0.finalize().into();

        let mut h1 = Sha256::new();
        h1.update(b0);
        h1.update([1u8]);
        h1.update(dst_prime);
        let mut bi: [u8; B_IN_BYTES] = h1.finalize().into();

        let first_copy = len_in_bytes.min(B_IN_BYTES);
        out[..first_copy].copy_from_slice(&bi[..first_copy]);

        for i in 2..=ell {
            let mut xored = [0u8; B_IN_BYTES];
            for (x, (a, b)) in xored.iter_mut().zip(b0.iter().zip(bi.iter())) {
                *x = a ^ b;
            }
            let mut hi = Sha256::new();
            hi.update(xored);
            hi.update([i as u8]);
            hi.update(dst_prime);
            bi = hi.finalize().into();
            let start = (i - 1) * B_IN_BYTES;
            let copy_len = (len_in_bytes - start).min(B_IN_BYTES);
            out[start..start + copy_len].copy_from_slice(&bi[..copy_len]);
        }
    }
}

impl<F: Field> HashToField<F> for Sha256XmdFieldHasher {
    fn new(domain: &[u8]) -> Self {
        let mut dst_prime = [0u8; 256];
        let dst_len = if domain.len() > 255 {
            let mut h = Sha256::new();
            h.update(b"H2C-OVERSIZE-DST-");
            h.update(domain);
            let digest: [u8; 32] = h.finalize().into();
            dst_prime[..32].copy_from_slice(&digest);
            32
        } else {
            dst_prime[..domain.len()].copy_from_slice(domain);
            domain.len()
        };
        dst_prime[dst_len] = dst_len as u8;
        let dst_prime_len = dst_len + 1;

        let len_per_base_elem = (F::BasePrimeField::MODULUS_BIT_SIZE as usize + 128).div_ceil(8);
        Self {
            dst_prime,
            dst_prime_len,
            len_per_base_elem,
        }
    }

    fn hash_to_field<const N: usize>(&self, msg: &[u8]) -> [F; N] {
        let m = F::extension_degree() as usize;
        let len_in_bytes = N * m * self.len_per_base_elem;
        if len_in_bytes <= 256 {
            let mut uniform = [0u8; 256];
            self.expand_into(msg, &mut uniform[..len_in_bytes]);
            return core::array::from_fn(|i| {
                let elems = (0..m).map(|j| {
                    let off = self.len_per_base_elem * (j + i * m);
                    F::BasePrimeField::from_be_bytes_mod_order(
                        &uniform[off..off + self.len_per_base_elem],
                    )
                });
                F::from_base_prime_field_elems(elems).expect("exact extension degree elements")
            });
        }
        let mut uniform = vec![0u8; len_in_bytes];
        self.expand_into(msg, &mut uniform);
        core::array::from_fn(|i| {
            let elems = (0..m).map(|j| {
                let off = self.len_per_base_elem * (j + i * m);
                F::BasePrimeField::from_be_bytes_mod_order(
                    &uniform[off..off + self.len_per_base_elem],
                )
            });
            F::from_base_prime_field_elems(elems).expect("exact extension degree elements")
        })
    }
}

/// Hashes `message` to a point in G2 according to `scheme`.
fn hash_to_g2(message: &[u8], scheme: BlsScheme) -> Result<G2Projective, CryptoError> {
    match scheme {
        BlsScheme::Basic => {
            let hasher = MapToCurveBasedHasher::<
                G2Projective,
                Sha256XmdFieldHasher,
                WBMap<ark_bls12_381::g2::Config>,
            >::new(BASIC_SCHEME_DST)
            .map_err(|_| CryptoError::InvalidBls("failed to initialize IETF G2 hasher"))?;
            let pt = hasher
                .hash(message)
                .map_err(|_| CryptoError::InvalidBls("IETF hash_to_curve failed"))?;
            Ok(G2Projective::from(pt))
        }
        BlsScheme::Legacy => ep2_map_legacy(message),
    }
}

/// Exact Rust port of `ep2_map_legacy` from `dashpay/bls-signatures/src/legacy.cpp`.
fn ep2_map_legacy(msg: &[u8]) -> Result<G2Projective, CryptoError> {
    if msg.len() != 32 {
        return Err(CryptoError::InvalidBls(
            "legacy BLS scheme requires a 32-byte message hash",
        ));
    }

    let hash_fq = |tag: &[u8; 7]| -> Fq {
        let mut input = [0u8; 40];
        input[..32].copy_from_slice(msg);
        input[32..39].copy_from_slice(tag);

        let mut wide = [0u8; 64];
        input[39] = 0;
        wide[..32].copy_from_slice(&Sha256::digest(input));
        input[39] = 1;
        wide[32..64].copy_from_slice(&Sha256::digest(input));
        Fq::from_be_bytes_mod_order(&wide)
    };

    let t0 = Fq2::new(hash_fq(b"G2_0_c0"), hash_fq(b"G2_0_c1"));
    let t1 = Fq2::new(hash_fq(b"G2_1_c0"), hash_fq(b"G2_1_c1"));

    let p0 = ep2_sw_encode(t0);
    let p1 = ep2_sw_encode(t1);
    Ok(ep2_mul_cof_b12(&(p0 + p1)))
}

/// Precomputed RELIC `B12_P381_S3 = sqrt(-3) mod p` and
/// `B12_P381_S32 = (sqrt(-3) - 1) / 2 mod p` in `Fq` Montgomery form.
const EP2_SQRT_NEG3_FQ2: Fq2 = Fq2::new(
    Fq::new_unchecked(BigInt::new([
        0x1dec_6c36_f318_1f22,
        0xb4b9_bb64_1054_b457,
        0x2569_5a2b_e941_5286,
        0x982b_6cbf_66c7_49bc,
        0x7d58_e1ae_1feb_7873,
        0x062c_9630_0937_c0b9,
    ])),
    Fq::new_unchecked(BigInt::new([0, 0, 0, 0, 0, 0])),
);

const EP2_HALF_SQRT_NEG3_M1_FQ2: Fq2 = Fq2::new(
    Fq::new_unchecked(BigInt::new([
        0x30f1_361b_798a_64e8,
        0xf3b8_ddab_7ece_5a2a,
        0x16a8_ca3a_c615_77f7,
        0xc26a_2ff8_74fd_029b,
        0x3636_b766_6070_1c6e,
        0x051b_a4ab_241b_6160,
    ])),
    Fq::new_unchecked(BigInt::new([0, 0, 0, 0, 0, 0])),
);

/// Exact Rust port of `ep2_sw_encode` from `dashpay/bls-signatures/src/legacy.cpp`.
#[allow(clippy::many_single_char_names)]
fn ep2_sw_encode(t: Fq2) -> G2Projective {
    if t.is_zero() {
        return G2Projective::zero();
    }

    let parity = fq_is_lex_largest(&t.c1);
    let b = Fq2::new(Fq::from(4u64), Fq::from(4u64));
    let one = Fq2::one();

    let w_denom = t * t + b + one;
    if w_denom.is_zero() {
        let g = G2Projective::generator();
        return if parity { -g } else { g };
    }

    // `index = ((((xx1 - 1) * xx2) % 3) + 3) % 3` selects `x1` whenever `y1.is_some()`,
    // `x2` whenever `y1.is_none() && y2.is_some()`, and `x3` only when both fail (25%).
    // Evaluating lazily avoids 50% of `Fq2::sqrt()` calls and 75% of `Fq2::inverse()` calls.
    let w = w_denom.inverse().expect("non-zero w_denom") * EP2_SQRT_NEG3_FQ2 * t;
    let x1 = (-w) * t + EP2_HALF_SQRT_NEG3_M1_FQ2;
    let (x, mut y) = if let Some(y1) = (x1 * x1 * x1 + b).sqrt() {
        (x1, y1)
    } else {
        let x2 = -x1 - one;
        if let Some(y2) = (x2 * x2 * x2 + b).sqrt() {
            (x2, y2)
        } else {
            let x3 = (w * w).inverse().expect("non-zero w^2") + one;
            (x3, (x3 * x3 * x3 + b).sqrt().expect("x3 is valid"))
        }
    };

    if fq_is_lex_largest(&y.c1) != parity {
        y = -y;
    }

    G2Projective::from(G2Affine::new_unchecked(x, y))
}

/// Precomputed untwist-Frobenius-twist endomorphism constants on BLS12-381 G2:
/// `PSI_X = (1 + u)^(-(p - 1) / 3)` and `PSI_Y = (1 + u)^(-(p - 1) / 2)`
/// (in `Fq` Montgomery form, verified by unit tests against runtime exponentiation).
const EP2_PSI_X: Fq2 = Fq2::new(
    Fq::new_unchecked(BigInt::new([0, 0, 0, 0, 0, 0])),
    Fq::new_unchecked(BigInt::new([
        0x890d_c9e4_8675_45c3,
        0x2af3_2253_3285_a5d5,
        0x5088_0866_309b_7e2c,
        0xa20d_1b8c_7e88_1024,
        0x14e4_f04f_e2db_9068,
        0x14e5_6d3f_1564_853a,
    ])),
);

const EP2_PSI_Y: Fq2 = Fq2::new(
    Fq::new_unchecked(BigInt::new([
        0x3e2f_585d_a55c_9ad1,
        0x4294_213d_86c1_8183,
        0x3828_44c8_8b62_3732,
        0x92ad_2afd_1910_3e18,
        0x1d79_4e4f_ac7c_f0b9,
        0x0bd5_92fc_7d82_5ec8,
    ])),
    Fq::new_unchecked(BigInt::new([
        0x7bcf_a7a2_5aa3_0fda,
        0xdc17_dec1_2a92_7e7c,
        0x2f08_8dd8_6b4e_bef1,
        0xd1ca_2087_da74_d4a7,
        0x2da2_5966_96ce_bc1d,
        0x0e2b_7eed_bbfd_87d2,
    ])),
);

/// Applies the untwist-Frobenius-twist endomorphism `psi` (`ep2_frb(P, 1)`) in
/// Jacobian/projective coordinates on BLS12-381 G2 without affine inversions.
#[inline]
fn ep2_psi_proj(p: &G2Projective) -> G2Projective {
    if p.is_zero() {
        return *p;
    }
    let x_conj = Fq2::new(p.x.c0, -p.x.c1);
    let y_conj = Fq2::new(p.y.c0, -p.y.c1);
    let z_conj = Fq2::new(p.z.c0, -p.z.c1);
    G2Projective::new_unchecked(x_conj * EP2_PSI_X, y_conj * EP2_PSI_Y, z_conj)
}

/// Exact Rust port of `ep2_mul_cof_b12` from `dashpay/bls-signatures/src/legacy.cpp`:
/// `r = (x^2 - x - 1)P + psi((x - 1)P) + psi^2(2P)` where `x = -0xd201000000010000`.
fn ep2_mul_cof_b12(p_proj: &G2Projective) -> G2Projective {
    const X_ABS: [u64; 1] = [0xd201_0000_0001_0000];
    if p_proj.is_zero() {
        return G2Projective::zero();
    }
    // t0 = x * P = -(X_ABS * P)
    let t0 = -p_proj.mul_bigint(X_ABS);
    // t1 = x^2 * P = -(X_ABS * t0)
    let t1 = -t0.mul_bigint(X_ABS);

    // t2 = (x^2 - x - 1) * P
    let mut t2 = t1 - t0 - *p_proj;

    // t3 = psi((x - 1) * P)
    t2 = t2.add(ep2_psi_proj(&(t0 - *p_proj)));

    // t4 = psi^2(2 * P)
    let two_p = *p_proj + *p_proj;
    t2 = t2.add(ep2_psi_proj(&ep2_psi_proj(&two_p)));
    t2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
        let s = s.strip_prefix("0x").unwrap_or(s);
        assert_eq!(s.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn ietf_basic_scheme_dash_test_vector() {
        // From dashpay/bls-signatures/src/test.cpp ("IETF test vectors" / "Pyecc vector")
        let sk_bytes: [u8; 32] =
            decode_hex("0101010101010101010101010101010101010101010101010101010101010101");
        let msg = [3u8, 1, 4, 1, 5, 9];
        let expected_sig: [u8; 96] = decode_hex(
            "96ba34fac33c7f129d602a0bc8a3d43f9abc014eceaab7359146b4b150e57b80\
             8645738f35671e9e10e0d862a30cab70074eb5831d13e6a5b162d01eebe687d0\
             164adbd0a864370a7c222a2768d7704da254f1bf1823665bc2361f9dd8c00e99",
        );

        let sk = BlsSecretKey::from_bytes(sk_bytes).unwrap();
        let pk = sk.public_key();
        let sig = sk.sign(&msg, BlsScheme::Basic).unwrap();

        assert_eq!(sig.to_bytes(BlsScheme::Basic), expected_sig);
        let parsed = BlsSignature::from_bytes(&expected_sig, BlsScheme::Basic).unwrap();
        assert_eq!(parsed, sig);
        assert!(sig.verify(&pk, &msg, BlsScheme::Basic).unwrap());
        assert!(!sig.verify(&pk, b"wrong", BlsScheme::Basic).unwrap());
    }

    #[test]
    fn dash_legacy_scheme_official_threshold_vector() {
        // From dashpay/bls-signatures/src/test.cpp ("Legacy scheme")
        // Note: strSignHash is in Bitcoin/Dash uint256 reversed-hex display order!
        let mut sign_hash: [u8; 32] =
            decode_hex("b6d8ee31bbd375dfd55d5fb4b02cfccc68709e64f4c5ffcd3895ceb46540311d");
        sign_hash.reverse();

        let expected_pk: [u8; 48] = decode_hex(
            "97a12b918eac73718d55b7fca60435ec0b442d7e24b45cbd80f5cf2ea2e14c41\
             64333fffdb00d27e309abbafacaa9c34",
        );
        let expected_sig: [u8; 96] = decode_hex(
            "031c536960c9c44efefa4a3334d2d1b808f46abe121cd14a1d0b6ee6b6dca85f\
             d3087d86fe5b1327e6792be53f4ed4df19c3af3aac79c0bb9dc36fc2a30ba566\
             de6a82cd3e4af2d6654cbe02bb52769a06c1644a4c63b3c3a6fd16e5e68e5c0b",
        );
        let sk_share_0: [u8; 32] =
            decode_hex("43dd263542a8d10bc9f843b46f15c86cd87e00c8f45fe5339b30c08e3233d8e3");
        let expected_sig_share_0: [u8; 96] = decode_hex(
            "0888879c99852460912fd28c7a9138926c1e87fd6609fd2d3d307764e49feb85\
             702fd8f9b3b836bc11f7ce151b769dc70b760879d26f8c33a29e24f69297f45e\
             f028f0794e63ddb0610db7de1a608b6d6a2129ada62b845004a408f651fd44a5",
        );

        // Verify signing a single share produces the exact 96-byte legacy signature!
        let sk0 = BlsSecretKey::from_bytes(sk_share_0).unwrap();
        let sig0 = sk0.sign(&sign_hash, BlsScheme::Legacy).unwrap();
        assert_eq!(sig0.to_bytes(BlsScheme::Legacy), expected_sig_share_0);

        // Verify deserializing and verifying the full threshold public key and signature!
        let pk = BlsPublicKey::from_bytes(&expected_pk, BlsScheme::Legacy).unwrap();
        assert_eq!(pk.to_bytes(BlsScheme::Legacy), expected_pk);

        let sig = BlsSignature::from_bytes(&expected_sig, BlsScheme::Legacy).unwrap();
        assert_eq!(sig.to_bytes(BlsScheme::Legacy), expected_sig);

        assert!(
            sig.verify(&pk, &sign_hash, BlsScheme::Legacy).unwrap(),
            "Dash/Firo official Legacy threshold signature must verify!"
        );
    }

    #[test]
    fn bls_threshold_shamir_share_and_recover() {
        // 3-of-5 threshold scheme
        let msk = [
            BlsSecretKey::from_bytes([1u8; 32]).unwrap(),
            BlsSecretKey::from_bytes([2u8; 32]).unwrap(),
            BlsSecretKey::from_bytes([3u8; 32]).unwrap(),
        ];
        let master_pk = msk[0].public_key();
        let mpk: Vec<BlsPublicKey> = msk.iter().map(BlsSecretKey::public_key).collect();

        let ids: [[u8; 32]; 3] = [[0x10; 32], [0x20; 32], [0x30; 32]];
        let msg = [0xab; 32];

        let sk_shares: Vec<BlsSecretKey> = ids
            .iter()
            .map(|id| BlsSecretKey::secret_key_share(&msk, id).unwrap())
            .collect();
        let pk_shares: Vec<BlsPublicKey> = ids
            .iter()
            .map(|id| BlsPublicKey::public_key_share(&mpk, id).unwrap())
            .collect();
        for (sk, pk) in sk_shares.iter().zip(pk_shares.iter()) {
            assert_eq!(sk.public_key(), *pk);
        }

        let sig_shares: Vec<BlsSignature> = sk_shares
            .iter()
            .map(|sk| sk.sign(&msg, BlsScheme::Legacy).unwrap())
            .collect();

        let recovered_pk = BlsPublicKey::recover(&pk_shares, &ids).unwrap();
        assert_eq!(recovered_pk, master_pk);

        let recovered_sig = BlsSignature::recover(&sig_shares, &ids).unwrap();
        let direct_sig = msk[0].sign(&msg, BlsScheme::Legacy).unwrap();
        assert_eq!(recovered_sig, direct_sig);
        assert!(
            recovered_sig
                .verify(&master_pk, &msg, BlsScheme::Legacy)
                .unwrap()
        );
    }

    #[test]
    fn bls_aggregate_verify() {
        let sk1 = BlsSecretKey::from_bytes([0x11; 32]).unwrap();
        let sk2 = BlsSecretKey::from_bytes([0x22; 32]).unwrap();
        let m1 = [0xaa; 32];
        let m2 = [0xbb; 32];

        for scheme in [BlsScheme::Legacy, BlsScheme::Basic] {
            let s1 = sk1.sign(&m1, scheme).unwrap();
            let s2 = sk2.sign(&m2, scheme).unwrap();
            let agg = BlsSignature::aggregate(&[s1, s2]);
            assert!(
                agg.verify_aggregate(&[sk1.public_key(), sk2.public_key()], &[&m1, &m2], scheme)
                    .unwrap()
            );
            // Duplicate messages must be rejected (rogue-key defense).
            let s2_dup = sk2.sign(&m1, scheme).unwrap();
            let agg_dup = BlsSignature::aggregate(&[s1, s2_dup]);
            assert!(
                !agg_dup
                    .verify_aggregate(&[sk1.public_key(), sk2.public_key()], &[&m1, &m1], scheme)
                    .unwrap()
            );
        }

        // Zero member ID must be rejected in threshold share evaluation and recovery.
        let zero_id = [0u8; BLS_ID_SIZE];
        let one_id = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 1,
        ];
        assert!(BlsSecretKey::secret_key_share(core::slice::from_ref(&sk1), &zero_id).is_err());
        assert!(BlsPublicKey::public_key_share(&[sk1.public_key()], &zero_id).is_err());
        assert!(BlsSecretKey::recover(&[sk1.clone(), sk2.clone()], &[zero_id, one_id]).is_err());
        assert!(
            BlsPublicKey::recover(&[sk1.public_key(), sk2.public_key()], &[one_id, zero_id])
                .is_err()
        );
        let sig1 = sk1.sign(&m1, BlsScheme::Legacy).unwrap();
        let sig2 = sk2.sign(&m1, BlsScheme::Legacy).unwrap();
        assert!(BlsSignature::recover(&[sig1, sig2], &[one_id, zero_id]).is_err());
    }

    #[test]
    fn bls_secure_aggregate_verify_and_rogue_key_rejection() {
        let sk1 = BlsSecretKey::from_bytes([0x11; 32]).unwrap();
        let sk2 = BlsSecretKey::from_bytes([0x22; 32]).unwrap();
        let sk3 = BlsSecretKey::from_bytes([0x33; 32]).unwrap();
        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();
        let pk3 = sk3.public_key();
        let msg = [0x55; 32];

        for scheme in [BlsScheme::Legacy, BlsScheme::Basic] {
            let s1 = sk1.sign(&msg, scheme).unwrap();
            let s2 = sk2.sign(&msg, scheme).unwrap();
            let s3 = sk3.sign(&msg, scheme).unwrap();

            let pks = [pk1, pk2, pk3];
            let sigs = [s1, s2, s3];
            let agg = BlsSignature::aggregate_secure(&pks, &sigs, scheme).unwrap();

            // Verifies regardless of input public key ordering.
            assert!(agg.verify_secure(&pks, &msg, scheme).unwrap());
            assert!(agg.verify_secure(&[pk3, pk1, pk2], &msg, scheme).unwrap());
            assert!(!agg.verify_secure(&pks, &[0x66; 32], scheme).unwrap());

            // Plain insecure aggregate signature MUST fail verify_secure.
            let insecure_agg = BlsSignature::aggregate(&sigs);
            assert!(!insecure_agg.verify_secure(&pks, &msg, scheme).unwrap());

            // Classic rogue-key attack: attacker chooses pk_rogue = sk_a*G - pk1 so
            // pk1 + pk_rogue = sk_a*G, and signs only with sk_a.
            let sk_a = BlsSecretKey::from_bytes([0x44; 32]).unwrap();
            let pk_rogue =
                BlsPublicKey((G1Projective::from(sk_a.public_key().0) - pk1.0).into_affine());
            let forged_sig = sk_a.sign(&msg, scheme).unwrap();
            // Plain sum(pk) verification would accept forged_sig, but verify_secure rejects it!
            let naive_agg_pk = BlsPublicKey::aggregate(&[pk1, pk_rogue]);
            assert!(forged_sig.verify(&naive_agg_pk, &msg, scheme).unwrap());
            assert!(
                !forged_sig
                    .verify_secure(&[pk1, pk_rogue], &msg, scheme)
                    .unwrap()
            );
        }
    }

    #[test]
    fn ep2_psi_constants_and_fq_half_p_match_runtime_formulas() {
        fn div_u384_by_3(mut limbs: [u64; 6]) -> [u64; 6] {
            let mut rem = 0u128;
            for limb in limbs.iter_mut().rev() {
                let cur = (rem << 64) | u128::from(*limb);
                *limb = (cur / 3) as u64;
                rem = cur % 3;
            }
            assert_eq!(rem, 0);
            limbs
        }

        let mut p_minus_1 = Fq::MODULUS;
        p_minus_1.0[0] -= 1;
        let mut exp_y = p_minus_1;
        exp_y.div2();
        let exp_x = div_u384_by_3(p_minus_1.0);

        let non_residue = Fq2::new(Fq::one(), Fq::one());
        let expected_psi_x = non_residue.pow(exp_x).inverse().unwrap();
        let expected_psi_y = non_residue.pow(exp_y.0).inverse().unwrap();
        assert_eq!(EP2_PSI_X, expected_psi_x);
        assert_eq!(EP2_PSI_Y, expected_psi_y);
        assert_eq!(FQ_HALF_P, exp_y);
        let exp_s3 = Fq::from_be_bytes_mod_order(&[
            0xbe, 0x32, 0xce, 0x5f, 0xbe, 0xed, 0x9c, 0xa3, 0x74, 0xd3, 0x8c, 0x0e, 0xd4, 0x1e,
            0xef, 0xd5, 0xbb, 0x67, 0x52, 0x77, 0xcd, 0xf1, 0x2d, 0x11, 0xbc, 0x2f, 0xb0, 0x26,
            0xc4, 0x14, 0x00, 0x04, 0x5c, 0x03, 0xff, 0xff, 0xff, 0xfd, 0xff, 0xfd,
        ]);
        let exp_s32 = Fq::from_be_bytes_mod_order(&[
            0x5f, 0x19, 0x67, 0x2f, 0xdf, 0x76, 0xce, 0x51, 0xba, 0x69, 0xc6, 0x07, 0x6a, 0x0f,
            0x77, 0xea, 0xdd, 0xb3, 0xa9, 0x3b, 0xe6, 0xf8, 0x96, 0x88, 0xde, 0x17, 0xd8, 0x13,
            0x62, 0x0a, 0x00, 0x02, 0x2e, 0x01, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xfe,
        ]);
        assert_eq!(EP2_SQRT_NEG3_FQ2.c0, exp_s3);
        assert_eq!(EP2_HALF_SQRT_NEG3_M1_FQ2.c0, exp_s32);

        // Boundary check for fq_is_lex_largest against big-endian byte comparison.
        let half_p = Fq::from_bigint(FQ_HALF_P).unwrap();
        let boundaries = [
            Fq::zero(),
            Fq::one(),
            half_p,
            half_p + Fq::one(),
            -Fq::one(),
        ];
        for f in boundaries {
            let expected = fq_to_be48(&f) > fq_to_be48(&(-f));
            assert_eq!(fq_is_lex_largest(&f), expected);
        }
    }

    #[test]
    fn bls_verify_pair_same_msg_and_batch_verifier() {
        let sk1 = BlsSecretKey::from_bytes([0x11; 32]).unwrap();
        let sk2 = BlsSecretKey::from_bytes([0x22; 32]).unwrap();
        let sk3 = BlsSecretKey::from_bytes([0x33; 32]).unwrap();
        let pk1 = sk1.public_key();
        let pk2 = sk2.public_key();
        let pk3 = sk3.public_key();
        let msg_a = [0xaa; 32];
        let msg_b = [0xbb; 32];

        for scheme in [BlsScheme::Legacy, BlsScheme::Basic] {
            let s1a = sk1.sign(&msg_a, scheme).unwrap();
            let s2a = sk2.sign(&msg_a, scheme).unwrap();
            let s3b = sk3.sign(&msg_b, scheme).unwrap();

            // verify_pair_same_msg: valid pair passes, tampered sig or msg fails.
            assert!(
                BlsSignature::verify_pair_same_msg(&pk1, &s1a, &pk2, &s2a, &msg_a, scheme).unwrap()
            );
            assert!(
                !BlsSignature::verify_pair_same_msg(&pk1, &s1a, &pk2, &s3b, &msg_a, scheme)
                    .unwrap()
            );
            assert!(
                !BlsSignature::verify_pair_same_msg(&pk1, &s2a, &pk2, &s2a, &msg_a, scheme)
                    .unwrap()
            );

            // BlsBatchVerifier: valid batch (with same-message dedup + push_secure).
            let secure_pks = [pk1, pk2, pk3];
            let secure_sigs = [
                sk1.sign(&msg_b, scheme).unwrap(),
                sk2.sign(&msg_b, scheme).unwrap(),
                s3b,
            ];
            let secure_agg =
                BlsSignature::aggregate_secure(&secure_pks, &secure_sigs, scheme).unwrap();

            let mut batch = BlsBatchVerifier::new();
            batch.push(&pk1, &msg_a, &s1a, scheme, 101);
            batch.push(&pk2, &msg_a, &s2a, scheme, 202); // shares msg_a with entry 0
            batch.push(&pk3, &msg_b, &s3b, scheme, 303);
            batch.push_secure(&secure_pks, &msg_b, &secure_agg, scheme, 404);
            assert_eq!(batch.len(), 4);
            assert!(batch.verify_all());
            assert_eq!(batch.verify_or_find_first_invalid(), Ok(()));

            // Corrupt entry 1 and entry 3: batch fails and bisect pinpoints lowest invalid index (1).
            let mut bad_batch = BlsBatchVerifier::new();
            bad_batch.push(&pk1, &msg_a, &s1a, scheme, 101);
            bad_batch.push(&pk2, &msg_a, &s3b, scheme, 202); // wrong sig (index 1)
            bad_batch.push(&pk3, &msg_b, &s3b, scheme, 303);
            bad_batch.push_secure(&secure_pks, &msg_b, &s1a, scheme, 404); // wrong sig (index 3)
            assert!(!bad_batch.verify_all());
            assert_eq!(bad_batch.verify_or_find_first_invalid(), Err(1));

            // Only entry 3 corrupted: bisect pinpoints index 3.
            let mut bad_tail = BlsBatchVerifier::new();
            bad_tail.push(&pk1, &msg_a, &s1a, scheme, 101);
            bad_tail.push(&pk2, &msg_a, &s2a, scheme, 202);
            bad_tail.push(&pk3, &msg_b, &s3b, scheme, 303);
            bad_tail.push_secure(&secure_pks, &msg_b, &s1a, scheme, 404);
            assert!(!bad_tail.verify_all());
            assert_eq!(bad_tail.verify_or_find_first_invalid(), Err(3));
        }
    }

    #[test]
    fn bls_aggregate_secure_weighted_matches_large_quorum_msm_path() {
        // Test >= 8 public keys so aggregate_secure_weighted exercises the MSM path.
        let mut sks = Vec::with_capacity(12);
        let mut pks = Vec::with_capacity(12);
        let mut sigs = Vec::with_capacity(12);
        let msg = [0x77; 32];
        for i in 1u8..=12 {
            let sk = BlsSecretKey::from_bytes([i; 32]).unwrap();
            pks.push(sk.public_key());
            sigs.push(sk.sign(&msg, BlsScheme::Basic).unwrap());
            sks.push(sk);
        }
        let agg = BlsSignature::aggregate_secure(&pks, &sigs, BlsScheme::Basic).unwrap();
        assert!(agg.verify_secure(&pks, &msg, BlsScheme::Basic).unwrap());
        assert!(
            !agg.verify_secure(&pks, &[0x78; 32], BlsScheme::Basic)
                .unwrap()
        );
    }
}
