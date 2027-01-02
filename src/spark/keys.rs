//! Spark key hierarchy (`SpendKey`, `FullViewKey`, `IncomingViewKey`),
//! Bech32m `SparkAddress` encoding/decoding, and `OwnershipProof`
//! matching `src/libspark/keys.cpp` and `ownership_proof.h`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::hashes::Sha256dEngine;
use crate::primitives::Network;
use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::spark::error::SparkError;
use crate::spark::f4grumble::F4Grumble;
use crate::spark::group::{GROUP_ELEMENT_LEN, SparkPoint};
use crate::spark::hash::{
    AES_BLOCK_SIZE, diversifier_decrypt, diversifier_encrypt, hash_div, hash_q2, kdf_diversifier,
};
use crate::spark::params::Params;
use crate::spark::scalar::SparkScalar;
use crate::spark::transcript::{LABEL_TRANSCRIPT_OWNERSHIP, Transcript};

/// Total unscrambled Spark address payload size: `16 (d) + 34 (Q1) + 34 (Q2) = 84` bytes.
pub const SPARK_ADDRESS_RAW_LEN: usize = AES_BLOCK_SIZE + 2 * GROUP_ELEMENT_LEN;

/// Canonical encoded length of a [`FullViewKey`] (`32 (s1) + 32 (s2) + 34 (D) + 34 (P2) = 132` bytes).
pub const FULL_VIEW_KEY_LEN: usize = 2 * crate::spark::scalar::SCALAR_LEN + 2 * GROUP_ELEMENT_LEN;

/// Canonical encoded length of an [`IncomingViewKey`] (`32 (s1) + 34 (P2) = 66` bytes).
pub const INCOMING_VIEW_KEY_LEN: usize = crate::spark::scalar::SCALAR_LEN + GROUP_ELEMENT_LEN;

/// Spark master spend key `(s1, s2, r)`, zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SpendKey {
    s1: SparkScalar,
    s2: SparkScalar,
    r: SparkScalar,
}

impl SpendKey {
    /// Generates a random [`SpendKey`] from `rng` (`SpendKey::SpendKey(params)`).
    pub fn random(rng: &mut impl CryptoRng) -> Self {
        Self {
            s1: SparkScalar::random(rng),
            s2: SparkScalar::random(rng),
            r: SparkScalar::random(rng),
        }
    }

    /// Deterministically derives `(s1, s2)` from master scalar `r`, matching the
    /// pinned consensus/wallet derivation in `SpendKey::SpendKey(params, r)` (`keys.cpp`):
    /// - `s1 = memberFromSeed(SHA256d("s1_generation" || ser(r)))`
    /// - `s2 = memberFromSeed(SHA256d("s2_generation"))` (pinned historical quirk!)
    pub fn from_r(r: SparkScalar) -> Result<Self, SparkError> {
        if r.is_zero() {
            return Err(SparkError::InvalidScalar);
        }
        let r_bytes = Zeroizing::new(r.to_bytes());

        let mut h1 = Sha256dEngine::new();
        h1.input(b"s1_generation");
        h1.input(&*r_bytes);
        let seed1 = Zeroizing::new(h1.finalize().to_bytes());
        let s1 = SparkScalar::member_from_seed(&seed1)?;

        let mut h2 = Sha256dEngine::new();
        h2.input(b"s2_generation");
        let seed2 = Zeroizing::new(h2.finalize().to_bytes());
        let s2 = SparkScalar::member_from_seed(&seed2)?;

        Ok(Self { s1, s2, r })
    }

    /// Constructs a spend key directly from explicit `(s1, s2, r)` scalars.
    #[inline]
    pub const fn from_parts(s1: SparkScalar, s2: SparkScalar, r: SparkScalar) -> Self {
        Self { s1, s2, r }
    }

    /// Returns `s1`.
    #[inline]
    pub const fn s1(&self) -> SparkScalar {
        self.s1
    }

    /// Returns `s2`.
    #[inline]
    pub const fn s2(&self) -> SparkScalar {
        self.s2
    }

    /// Returns `r`.
    #[inline]
    pub const fn r(&self) -> SparkScalar {
        self.r
    }

    /// Derives the corresponding [`FullViewKey`].
    pub fn full_view_key(&self, params: &Params) -> FullViewKey {
        FullViewKey::from_spend_key(self, params)
    }

    /// Derives the corresponding [`IncomingViewKey`].
    pub fn incoming_view_key(&self, params: &Params) -> IncomingViewKey {
        IncomingViewKey::from_full_view_key(&self.full_view_key(params))
    }
}

impl PartialEq for SpendKey {
    fn eq(&self, other: &Self) -> bool {
        self.s1 == other.s1 && self.s2 == other.s2 && self.r == other.r
    }
}

impl Eq for SpendKey {}

impl fmt::Debug for SpendKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpendKey([REDACTED])")
    }
}

/// Spark full view key `(s1, s2, D, P2)` — can identify incoming coins and
/// recover serial numbers / linking tags (`T`) to track spends without spend authority.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FullViewKey {
    s1: SparkScalar,
    s2: SparkScalar,
    #[zeroize(skip)]
    d_point: SparkPoint,
    #[zeroize(skip)]
    p2: SparkPoint,
}

impl FullViewKey {
    /// Derives a [`FullViewKey`] from a [`SpendKey`] (`D = G*r`, `P2 = F*s2 + D`).
    pub fn from_spend_key(spend_key: &SpendKey, params: &Params) -> Self {
        let d_point = params.g * spend_key.r;
        let p2 = params.f * spend_key.s2 + d_point;
        Self {
            s1: spend_key.s1,
            s2: spend_key.s2,
            d_point,
            p2,
        }
    }

    /// Constructs a [`FullViewKey`] from explicit components, enforcing non-zero
    /// scalars, non-identity points, and the algebraic invariant `P2 == s2 * F + D`.
    pub fn from_parts(
        s1: SparkScalar,
        s2: SparkScalar,
        d_point: SparkPoint,
        p2: SparkPoint,
        params: &Params,
    ) -> Result<Self, SparkError> {
        if s1.is_zero() || s2.is_zero() {
            return Err(SparkError::InvalidScalar);
        }
        if d_point.is_identity() || p2.is_identity() {
            return Err(SparkError::InvalidPoint);
        }
        if params.f * s2 + d_point != p2 {
            return Err(SparkError::InvalidPoint);
        }
        Ok(Self {
            s1,
            s2,
            d_point,
            p2,
        })
    }

    /// Encodes this [`FullViewKey`] into its canonical 132-byte representation
    /// (`s1[32] || s2[32] || D[34] || P2[34]`).
    pub fn to_bytes(&self) -> [u8; FULL_VIEW_KEY_LEN] {
        let mut out = [0u8; FULL_VIEW_KEY_LEN];
        out[0..32].copy_from_slice(&self.s1.to_bytes());
        out[32..64].copy_from_slice(&self.s2.to_bytes());
        out[64..98].copy_from_slice(&self.d_point.to_bytes());
        out[98..132].copy_from_slice(&self.p2.to_bytes());
        out
    }

    /// Decodes a canonical 132-byte [`FullViewKey`] and verifies algebraic consistency
    /// (`P2 == s2 * F + D`) against `params`.
    pub fn from_bytes(
        bytes: &[u8; FULL_VIEW_KEY_LEN],
        params: &Params,
    ) -> Result<Self, SparkError> {
        let s1_arr: [u8; 32] = bytes[0..32].try_into().unwrap();
        let s2_arr: [u8; 32] = bytes[32..64].try_into().unwrap();
        let d_arr: [u8; 34] = bytes[64..98].try_into().unwrap();
        let p2_arr: [u8; 34] = bytes[98..132].try_into().unwrap();
        let s1 = SparkScalar::from_bytes(&s1_arr)?;
        let s2 = SparkScalar::from_bytes(&s2_arr)?;
        let d_point = SparkPoint::from_bytes_strict(&d_arr)?;
        let p2 = SparkPoint::from_bytes_strict(&p2_arr)?;
        Self::from_parts(s1, s2, d_point, p2, params)
    }

    /// Returns `s1`.
    #[inline]
    pub const fn s1(&self) -> SparkScalar {
        self.s1
    }

    /// Returns `s2`.
    #[inline]
    pub const fn s2(&self) -> SparkScalar {
        self.s2
    }

    /// Returns `D = r*G`.
    #[inline]
    pub const fn d_point(&self) -> SparkPoint {
        self.d_point
    }

    /// Returns `P2 = s2*F + D`.
    #[inline]
    pub const fn p2(&self) -> SparkPoint {
        self.p2
    }

    /// Derives the corresponding [`IncomingViewKey`].
    pub const fn incoming_view_key(&self) -> IncomingViewKey {
        IncomingViewKey::from_full_view_key(self)
    }
}

impl fmt::Debug for FullViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FullViewKey([REDACTED])")
    }
}

/// Spark incoming view key `(s1, P2)` — can derive diversified addresses and
/// detect/decrypt incoming coins without learning spend tags.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct IncomingViewKey {
    s1: SparkScalar,
    #[zeroize(skip)]
    p2: SparkPoint,
}

impl IncomingViewKey {
    /// Derives an [`IncomingViewKey`] from a [`FullViewKey`].
    #[inline]
    pub const fn from_full_view_key(fvk: &FullViewKey) -> Self {
        Self {
            s1: fvk.s1,
            p2: fvk.p2,
        }
    }

    /// Constructs an [`IncomingViewKey`] from explicit components, rejecting zero
    /// `s1` or an identity `P2` point.
    pub fn from_parts(s1: SparkScalar, p2: SparkPoint) -> Result<Self, SparkError> {
        if s1.is_zero() {
            return Err(SparkError::InvalidScalar);
        }
        if p2.is_identity() {
            return Err(SparkError::InvalidPoint);
        }
        Ok(Self { s1, p2 })
    }

    /// Encodes this [`IncomingViewKey`] into its canonical 66-byte representation
    /// (`s1[32] || P2[34]`).
    pub fn to_bytes(&self) -> [u8; INCOMING_VIEW_KEY_LEN] {
        let mut out = [0u8; INCOMING_VIEW_KEY_LEN];
        out[0..32].copy_from_slice(&self.s1.to_bytes());
        out[32..66].copy_from_slice(&self.p2.to_bytes());
        out
    }

    /// Decodes a canonical 66-byte [`IncomingViewKey`].
    pub fn from_bytes(bytes: &[u8; INCOMING_VIEW_KEY_LEN]) -> Result<Self, SparkError> {
        let s1_arr: [u8; 32] = bytes[0..32].try_into().unwrap();
        let p2_arr: [u8; 34] = bytes[32..66].try_into().unwrap();
        let s1 = SparkScalar::from_bytes(&s1_arr)?;
        let p2 = SparkPoint::from_bytes_strict(&p2_arr)?;
        Self::from_parts(s1, p2)
    }

    /// Returns `s1`.
    #[inline]
    pub const fn s1(&self) -> SparkScalar {
        self.s1
    }

    /// Returns `P2`.
    #[inline]
    pub const fn p2(&self) -> SparkPoint {
        self.p2
    }

    /// Decrypts a 16-byte encrypted diversifier `d` into its `u64` index `i`.
    pub fn get_diversifier(&self, d: &[u8; AES_BLOCK_SIZE]) -> Result<u64, SparkError> {
        let mut key = kdf_diversifier(self.s1);
        let res = diversifier_decrypt(&key, d);
        key.zeroize();
        res
    }

    /// Derives the diversified [`SparkAddress`] for index `i`.
    pub fn address(&self, i: u64, params: &Params) -> SparkAddress {
        SparkAddress::from_incoming_view_key(self, i, params)
    }
}

impl fmt::Debug for IncomingViewKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IncomingViewKey([REDACTED])")
    }
}

/// Proof of Spark address ownership (`spark::OwnershipProof` in `ownership_proof.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipProof {
    /// Commitment point `A = a*H + b*G + c*F`.
    pub a: SparkPoint,
    /// Response scalar `t1`.
    pub t1: SparkScalar,
    /// Response scalar `t2`.
    pub t2: SparkScalar,
    /// Response scalar `t3`.
    pub t3: SparkScalar,
}

impl Encodable for OwnershipProof {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.a.consensus_encode(writer)?;
        n += self.t1.consensus_encode(writer)?;
        n += self.t2.consensus_encode(writer)?;
        n += self.t3.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for OwnershipProof {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let a = SparkPoint::consensus_decode(reader)?;
        let t1 = SparkScalar::consensus_decode(reader)?;
        let t2 = SparkScalar::consensus_decode(reader)?;
        let t3 = SparkScalar::consensus_decode(reader)?;
        Ok(Self { a, t1, t2, t3 })
    }
}

/// Diversified Spark payment address `(d, Q1, Q2)` encoded via `F4Grumble` + Bech32m
/// (`sm1...` mainnet, `st1...` testnet, `sd1...` devnet, `sr1...` regtest).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SparkAddress {
    /// 16-byte AES-256 encrypted diversifier `d`.
    pub d: [u8; AES_BLOCK_SIZE],
    /// Viewing public key component `Q1 = s1 * H_div(d)`.
    pub q1: SparkPoint,
    /// Spending public key component `Q2 = H_Q2(s1, i) * F + P2`.
    pub q2: SparkPoint,
}

impl SparkAddress {
    /// Derives a diversified [`SparkAddress`] for index `i` from `ivk`.
    pub fn from_incoming_view_key(ivk: &IncomingViewKey, i: u64, params: &Params) -> Self {
        let mut key = kdf_diversifier(ivk.s1);
        let d = diversifier_encrypt(&key, i);
        key.zeroize();

        let q1 = hash_div(&d) * ivk.s1;
        let q2 = params.f * hash_q2(ivk.s1, SparkScalar::from_u64(i)) + ivk.p2;
        Self { d, q1, q2 }
    }

    /// Encodes this Spark address into a Bech32m string for `network` (`sm1...`, `st1...`, etc.).
    pub fn encode(&self, network: Network) -> String {
        let mut raw = [0u8; SPARK_ADDRESS_RAW_LEN];
        raw[0..AES_BLOCK_SIZE].copy_from_slice(&self.d);
        raw[AES_BLOCK_SIZE..AES_BLOCK_SIZE + GROUP_ELEMENT_LEN]
            .copy_from_slice(&self.q1.to_bytes());
        raw[AES_BLOCK_SIZE + GROUP_ELEMENT_LEN..].copy_from_slice(&self.q2.to_bytes());

        let fg =
            F4Grumble::new(network.spark_network_byte(), SPARK_ADDRESS_RAW_LEN).expect("84 <= 128");
        let scrambled = fg.encode(&raw).expect("exact 84 bytes");

        let hrp = Hrp::parse(network.spark_hrp()).expect("valid static Spark HRP");
        bech32::encode::<Bech32m>(hrp, &scrambled).expect("valid Bech32m encoding")
    }

    /// Decodes a Bech32m Spark address string with strict canonicality and non-identity
    /// checks (preventing 7-way Bech32m padding malleability and identity-key addresses),
    /// returning `(address, network)`.
    pub fn decode(s: &str) -> Result<(Self, Network), SparkError> {
        let checked = CheckedHrpstring::new::<Bech32m>(s)
            .map_err(|_| SparkError::InvalidAddress("bad Bech32m encoding or checksum"))?;
        let hrp = checked.hrp();
        let hrp_str = hrp.as_str();
        let network = Network::ALL
            .into_iter()
            .find(|n| n.spark_hrp().eq_ignore_ascii_case(hrp_str))
            .ok_or(SparkError::InvalidAddress("unknown Spark address HRP"))?;

        // Enforce canonical Bech32m 5-bit stream length (ceil(84 * 8 / 5) = 135) and
        // zero trailing 3 padding bits to prevent 7-way address malleability.
        let mut fe_count = 0usize;
        let mut last_fe = 0u8;
        for fe in checked.fe32_iter() {
            fe_count += 1;
            last_fe = fe.to_u8();
        }
        if fe_count != 135 || (last_fe & 0x07) != 0 {
            return Err(SparkError::InvalidAddress(
                "non-canonical Bech32m padding or payload length",
            ));
        }

        let scrambled: Vec<u8> = checked.byte_iter().collect();
        if scrambled.len() != SPARK_ADDRESS_RAW_LEN {
            return Err(SparkError::InvalidAddress("bad Spark address payload size"));
        }

        let fg = F4Grumble::new(network.spark_network_byte(), SPARK_ADDRESS_RAW_LEN)?;
        let raw = fg.decode(&scrambled)?;

        let d: [u8; AES_BLOCK_SIZE] = raw[0..AES_BLOCK_SIZE].try_into().unwrap();
        let q1_bytes: [u8; GROUP_ELEMENT_LEN] = raw
            [AES_BLOCK_SIZE..AES_BLOCK_SIZE + GROUP_ELEMENT_LEN]
            .try_into()
            .unwrap();
        let q2_bytes: [u8; GROUP_ELEMENT_LEN] = raw[AES_BLOCK_SIZE + GROUP_ELEMENT_LEN..]
            .try_into()
            .unwrap();

        let q1 = SparkPoint::from_bytes(&q1_bytes)
            .map_err(|_| SparkError::InvalidAddress("invalid Q1 point"))?;
        let q2 = SparkPoint::from_bytes(&q2_bytes)
            .map_err(|_| SparkError::InvalidAddress("invalid Q2 point"))?;
        if q1.is_identity() || q2.is_identity() {
            return Err(SparkError::InvalidAddress(
                "Spark address contains identity point",
            ));
        }

        Ok((Self { d, q1, q2 }, network))
    }

    /// Decodes a Bech32m Spark address matching Firo Core `spark::Address::decode`
    /// (`src/libspark/keys.cpp:210`) permissively: accepts any HRP of length `>= 2`
    /// starting with `'s'` whose second byte identifies a Firo network, ignores
    /// non-zero trailing Bech32m padding bits, and permits identity `Q1`/`Q2` points.
    ///
    /// Prefer [`Self::decode`] for user-facing wallets; use this helper only when
    /// matching historical Firo Core consensus address parsing.
    pub fn decode_permissive(s: &str) -> Result<(Self, Network), SparkError> {
        let checked = CheckedHrpstring::new::<Bech32m>(s)
            .map_err(|_| SparkError::InvalidAddress("bad Bech32m encoding or checksum"))?;
        let hrp = checked.hrp();
        let hrp_bytes = hrp.as_str().as_bytes();
        if hrp_bytes.len() < 2 || !hrp_bytes[0].eq_ignore_ascii_case(&b's') {
            return Err(SparkError::InvalidAddress("bad Spark address HRP"));
        }
        let net_byte = hrp_bytes[1].to_ascii_lowercase();
        let network = Network::ALL
            .into_iter()
            .find(|n| n.spark_network_byte() == net_byte)
            .ok_or(SparkError::InvalidAddress("unknown Spark address network"))?;

        // Convert 5-bit groups to 8-bit bytes without enforcing zero padding bits (matching Core convertbits(..., false)).
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut scrambled = Vec::with_capacity(SPARK_ADDRESS_RAW_LEN);
        for fe in checked.fe32_iter() {
            acc = (acc << 5) | u32::from(fe.to_u8());
            bits += 5;
            while bits >= 8 {
                bits -= 8;
                scrambled.push(((acc >> bits) & 0xff) as u8);
            }
        }
        if scrambled.len() != SPARK_ADDRESS_RAW_LEN {
            return Err(SparkError::InvalidAddress("bad Spark address payload size"));
        }

        let fg = F4Grumble::new(network.spark_network_byte(), SPARK_ADDRESS_RAW_LEN)?;
        let raw = fg.decode(&scrambled)?;

        let d: [u8; AES_BLOCK_SIZE] = raw[0..AES_BLOCK_SIZE].try_into().unwrap();
        let q1_bytes: [u8; GROUP_ELEMENT_LEN] = raw
            [AES_BLOCK_SIZE..AES_BLOCK_SIZE + GROUP_ELEMENT_LEN]
            .try_into()
            .unwrap();
        let q2_bytes: [u8; GROUP_ELEMENT_LEN] = raw[AES_BLOCK_SIZE + GROUP_ELEMENT_LEN..]
            .try_into()
            .unwrap();

        let q1 = SparkPoint::from_bytes(&q1_bytes)
            .map_err(|_| SparkError::InvalidAddress("invalid Q1 point"))?;
        let q2 = SparkPoint::from_bytes(&q2_bytes)
            .map_err(|_| SparkError::InvalidAddress("invalid Q2 point"))?;

        Ok((Self { d, q1, q2 }, network))
    }

    /// Decodes a Bech32m Spark address string and enforces that it belongs to `expected_network`.
    pub fn decode_for_network(s: &str, expected_network: Network) -> Result<Self, SparkError> {
        let (addr, actual) = Self::decode(s)?;
        if actual != expected_network {
            return Err(SparkError::InvalidAddress("Spark address network mismatch"));
        }
        Ok(addr)
    }

    fn ownership_challenge(
        &self,
        params: &Params,
        m: SparkScalar,
        a: SparkPoint,
        h_div: SparkPoint,
    ) -> SparkScalar {
        let mut t = Transcript::new(LABEL_TRANSCRIPT_OWNERSHIP);
        t.add_point("G", &params.g);
        t.add_point("F", &params.f);
        t.add_point("H", &h_div);
        t.add_point("A", &a);
        t.add_scalar("m", &m);
        t.add_bytes("d", &self.d);
        t.add_point("Q1", &self.q1);
        t.add_point("Q2", &self.q2);
        t.challenge("c")
    }

    /// Generates an [`OwnershipProof`] bound to scalar message `m` (`Address::prove_own`).
    pub fn prove_ownership(
        &self,
        params: &Params,
        m: SparkScalar,
        spend_key: &SpendKey,
        ivk: &IncomingViewKey,
        rng: &mut impl CryptoRng,
    ) -> Result<OwnershipProof, SparkError> {
        if self.q1.is_identity() || self.q2.is_identity() {
            return Err(SparkError::InvalidAddress(
                "Spark address contains identity point",
            ));
        }
        if ivk.s1() != spend_key.s1 {
            return Err(SparkError::InvalidProof(
                "IncomingViewKey does not match SpendKey",
            ));
        }
        let i = ivk.get_diversifier(&self.d)?;
        let h_div = hash_div(&self.d);
        let q2_exp = Zeroizing::new(hash_q2(spend_key.s1, SparkScalar::from_u64(i)) + spend_key.s2);
        if h_div * spend_key.s1 != self.q1 || params.f * *q2_exp + params.g * spend_key.r != self.q2
        {
            return Err(SparkError::InvalidProof(
                "ownership witness does not match SparkAddress",
            ));
        }

        let a_rand = Zeroizing::new(SparkScalar::random(rng));
        let b_rand = Zeroizing::new(SparkScalar::random(rng));
        let c_rand = Zeroizing::new(SparkScalar::random(rng));

        let a_pt = h_div * *a_rand + params.g * *b_rand + params.f * *c_rand;
        if a_pt.is_identity() {
            return Err(SparkError::InvalidProof("ownership commitment is identity"));
        }

        let x = self.ownership_challenge(params, m, a_pt, h_div);
        if x.is_zero() {
            return Err(SparkError::InvalidProof(
                "unexpected zero ownership challenge",
            ));
        }
        let x_sqr = x.square();

        let xs1 = Zeroizing::new(x * spend_key.s1);
        let xr = Zeroizing::new(x_sqr * spend_key.r);
        let xq2 = Zeroizing::new(x_sqr * *q2_exp);
        let t1 = *a_rand + *xs1;
        let t2 = *b_rand + *xr;
        let t3 = *c_rand + *xq2;

        Ok(OwnershipProof {
            a: a_pt,
            t1,
            t2,
            t3,
        })
    }

    /// Verifies an [`OwnershipProof`] against message scalar `m` (`Address::verify_own`).
    pub fn verify_ownership(
        &self,
        params: &Params,
        m: SparkScalar,
        proof: &OwnershipProof,
    ) -> Result<bool, SparkError> {
        if proof.a.is_identity() || self.q1.is_identity() || self.q2.is_identity() {
            return Ok(false);
        }
        let h_div = hash_div(&self.d);
        let x = self.ownership_challenge(params, m, proof.a, h_div);
        if x.is_zero() {
            return Ok(false);
        }
        let x_sqr = x.square();
        let left = proof.a + self.q1 * x + self.q2 * x_sqr;
        let right = h_div * proof.t1 + params.g * proof.t2 + params.f * proof.t3;
        Ok(left == right)
    }
}

#[cfg(test)]
mod tests {
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;

    #[test]
    fn spend_key_pinned_derivation_and_address_roundtrip() {
        let params = Params::test_params();
        let r1 = SparkScalar::from_u64(0x1234_5678);
        let r2 = SparkScalar::from_u64(0x8765_4321);

        let sk1 = SpendKey::from_r(r1).unwrap();
        let sk2 = SpendKey::from_r(r2).unwrap();
        assert_ne!(sk1.s1(), sk2.s1());
        // Pinned historical Firo quirk: s2 is identical across all derived spend keys.
        assert_eq!(sk1.s2(), sk2.s2());

        let ivk = sk1.incoming_view_key(&params);
        let addr = ivk.address(12_345, &params);
        for net in Network::ALL {
            let encoded = addr.encode(net);
            assert!(encoded.starts_with(net.spark_hrp()));
            let (decoded, dec_net) = SparkAddress::decode(&encoded).unwrap();
            assert_eq!(dec_net, net);
            assert_eq!(decoded, addr);
        }

        // Ownership proof roundtrip.
        let m = SparkScalar::from_u64(999);
        let proof = addr
            .prove_ownership(&params, m, &sk1, &ivk, &mut UnwrapErr(SysRng))
            .unwrap();
        assert!(addr.verify_ownership(&params, m, &proof).unwrap());
        assert!(
            !addr
                .verify_ownership(&params, SparkScalar::from_u64(1000), &proof)
                .unwrap()
        );
    }

    #[test]
    fn spend_key_from_r_rejects_zero_and_member_from_seed_is_nonzero() {
        assert_eq!(
            SpendKey::from_r(SparkScalar::ZERO).err(),
            Some(SparkError::InvalidScalar)
        );
        let s = SparkScalar::member_from_seed(&[0x11; 32]).unwrap();
        assert!(!s.is_zero());
    }

    #[test]
    fn spark_address_rejects_identity_points_and_nonzero_bech32m_padding() {
        use bech32::Fe32IterExt;

        let params = Params::test_params();
        let sk = SpendKey::random(&mut UnwrapErr(SysRng));
        let ivk = sk.incoming_view_key(&params);
        let addr = ivk.address(7, &params);

        // Identity Q1 or Q2 must fail decode, verify_ownership, and Coin::new.
        let bad_addr = SparkAddress {
            d: addr.d,
            q1: SparkPoint::IDENTITY,
            q2: addr.q2,
        };
        let encoded_bad = bad_addr.encode(Network::Mainnet);
        assert!(SparkAddress::decode(&encoded_bad).is_err());
        let dummy_proof = OwnershipProof {
            a: params.g,
            t1: SparkScalar::ONE,
            t2: SparkScalar::ONE,
            t3: SparkScalar::ONE,
        };
        assert!(
            !bad_addr
                .verify_ownership(&params, SparkScalar::ONE, &dummy_proof)
                .unwrap()
        );
        assert!(
            crate::spark::Coin::new(
                &params,
                crate::spark::CoinType::Mint,
                SparkScalar::ONE,
                &bad_addr,
                1000,
                "",
                Vec::new(),
            )
            .is_err()
        );

        // Non-zero trailing Bech32m padding bits (bit 0 set on the 135th Fe32) must fail decode.
        let valid = addr.encode(Network::Mainnet);
        let checked = CheckedHrpstring::new::<Bech32m>(&valid).unwrap();
        let mut fes: Vec<bech32::Fe32> = checked.fe32_iter().collect();
        assert_eq!(fes.len(), 135);
        let last_mutated = bech32::Fe32::try_from(fes[134].to_u8() | 0x01).unwrap();
        fes[134] = last_mutated;
        let hrp = Hrp::parse(Network::Mainnet.spark_hrp()).unwrap();
        let malleated: String = fes
            .into_iter()
            .with_checksum::<Bech32m>(&hrp)
            .chars()
            .collect();
        assert!(SparkAddress::decode(&malleated).is_err());
    }
}
