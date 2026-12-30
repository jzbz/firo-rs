//! BIP32 Hierarchical Deterministic (HD) key derivation and BIP44 path helpers
//! for Firo (`m/44'/136'/account'/change/index`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::hashes::hash160;
use crate::primitives::address::{base58check_decode, base58check_encode};
use crate::primitives::{BIP44_COIN_TYPE, Network};
use hmac::{Hmac, KeyInit, Mac};
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::ops::Reduce;
use k256::{ProjectivePoint, Scalar, U256};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::error::CryptoError;
use crate::crypto::keys::{PublicKey, SecretKey};

type HmacSha512 = Hmac<Sha512>;

/// Hardened child index bit (`0x8000_0000`).
pub const HARDENED_BIT: u32 = 0x8000_0000;

/// Single component in a BIP32 derivation path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChildNumber {
    /// Non-hardened index (`0..2^31`).
    Normal(u32),
    /// Hardened index (`0..2^31`, encoded with `HARDENED_BIT` set).
    Hardened(u32),
}

impl ChildNumber {
    /// Constructs a normal child number, returning an error if `index >= 2^31`.
    pub const fn normal(index: u32) -> Result<Self, CryptoError> {
        if index >= HARDENED_BIT {
            return Err(CryptoError::InvalidBip32("normal child index >= 2^31"));
        }
        Ok(Self::Normal(index))
    }

    /// Constructs a hardened child number, returning an error if `index >= 2^31`.
    pub const fn hardened(index: u32) -> Result<Self, CryptoError> {
        if index >= HARDENED_BIT {
            return Err(CryptoError::InvalidBip32("hardened child index >= 2^31"));
        }
        Ok(Self::Hardened(index))
    }

    /// Converts a raw 32-bit BIP32 child index to a [`ChildNumber`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        if raw & HARDENED_BIT != 0 {
            Self::Hardened(raw & !HARDENED_BIT)
        } else {
            Self::Normal(raw)
        }
    }

    /// Converts to the raw 32-bit BIP32 child index.
    #[inline]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::Normal(i) => i,
            Self::Hardened(i) => i | HARDENED_BIT,
        }
    }

    /// Returns `true` if this child index is hardened.
    #[inline]
    pub const fn is_hardened(self) -> bool {
        matches!(self, Self::Hardened(_))
    }
}

impl fmt::Display for ChildNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Normal(i) => write!(f, "{i}"),
            Self::Hardened(i) => write!(f, "{i}'"),
        }
    }
}

/// BIP32 derivation path (e.g. `m/44'/136'/0'/0/0`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerivationPath(Vec<ChildNumber>);

impl DerivationPath {
    /// Creates a derivation path from a slice of [`ChildNumber`]s.
    #[inline]
    pub fn from_slice(children: &[ChildNumber]) -> Self {
        Self(children.to_vec())
    }

    /// Returns the Firo BIP44 path `m/44'/136'/account'/change/index` (or coin type `1'` on testnet/regtest/devnet).
    pub fn bip44(
        network: Network,
        account: u32,
        change: u32,
        index: u32,
    ) -> Result<Self, CryptoError> {
        let coin_type = match network {
            Network::Mainnet => BIP44_COIN_TYPE,
            Network::Testnet | Network::Devnet | Network::Regtest => 1,
        };
        Ok(Self(alloc::vec![
            ChildNumber::hardened(44)?,
            ChildNumber::hardened(coin_type)?,
            ChildNumber::hardened(account)?,
            ChildNumber::normal(change)?,
            ChildNumber::normal(index)?,
        ]))
    }

    /// Returns the child components of this path.
    #[inline]
    pub fn as_slice(&self) -> &[ChildNumber] {
        &self.0
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("m")?;
        for c in &self.0 {
            write!(f, "/{c}")?;
        }
        Ok(())
    }
}

impl FromStr for DerivationPath {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split('/');
        let first = parts
            .next()
            .ok_or(CryptoError::InvalidBip32("empty derivation path"))?;
        if first != "m" && first != "M" {
            return Err(CryptoError::InvalidBip32(
                "derivation path must start with 'm'",
            ));
        }
        let mut children = Vec::new();
        for part in parts {
            if part.is_empty() {
                return Err(CryptoError::InvalidBip32("empty path segment"));
            }
            if let Some(num_str) = part.strip_suffix('\'').or_else(|| part.strip_suffix('h')) {
                let idx: u32 = num_str
                    .parse()
                    .map_err(|_| CryptoError::InvalidBip32("invalid hardened index"))?;
                children.push(ChildNumber::hardened(idx)?);
            } else {
                let idx: u32 = part
                    .parse()
                    .map_err(|_| CryptoError::InvalidBip32("invalid normal index"))?;
                children.push(ChildNumber::normal(idx)?);
            }
        }
        Ok(Self(children))
    }
}

/// BIP32 extended private key (`xprv` / `tprv`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ExtendedPrivKey {
    #[zeroize(skip)]
    network: Network,
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    secret_key: SecretKey,
}

impl ExtendedPrivKey {
    /// Derives the BIP32 master extended private key from a seed (16..=64 bytes).
    pub fn from_seed(seed: &[u8], network: Network) -> Result<Self, CryptoError> {
        if !(16..=64).contains(&seed.len()) {
            return Err(CryptoError::InvalidBip32(
                "seed length must be between 16 and 64 bytes",
            ));
        }
        let mut mac =
            HmacSha512::new_from_slice(b"Bitcoin seed").expect("HMAC accepts any key length");
        mac.update(seed);
        let mut out: [u8; 64] = mac.finalize().into_bytes().into();
        let sk_res = SecretKey::from_slice(&out[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&out[32..64]);
        out.zeroize();

        let secret_key = match sk_res {
            Ok(sk) => sk,
            Err(e) => {
                chain_code.zeroize();
                return Err(e);
            }
        };

        Ok(Self {
            network,
            depth: 0,
            parent_fingerprint: [0u8; 4],
            child_number: 0,
            chain_code,
            secret_key,
        })
    }

    /// Returns the network associated with this extended key.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the derivation depth (`0` for master).
    #[inline]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns the 4-byte parent key fingerprint (`[0; 4]` for master).
    #[inline]
    pub const fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// Returns the raw 32-bit BIP32 child index (`0` for master).
    #[inline]
    pub const fn child_number(&self) -> u32 {
        self.child_number
    }

    /// Returns the 32-byte chain code.
    #[inline]
    pub const fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    /// Returns the underlying secp256k1 [`SecretKey`].
    #[inline]
    pub const fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// Returns the 4-byte BIP32 key fingerprint (`Hash160(compressed_pubkey)[..4]`).
    pub fn fingerprint(&self) -> [u8; 4] {
        let h = hash160(&self.secret_key.public_key().to_compressed_bytes());
        let mut fp = [0u8; 4];
        fp.copy_from_slice(&h.as_bytes()[..4]);
        fp
    }

    /// Converts this extended private key into its corresponding [`ExtendedPubKey`].
    pub fn to_xpub(&self) -> ExtendedPubKey {
        ExtendedPubKey {
            network: self.network,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: self.chain_code,
            public_key: self.secret_key.public_key(),
        }
    }

    /// Derives a single child extended private key (hardened or normal).
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self, CryptoError> {
        let (ChildNumber::Normal(idx) | ChildNumber::Hardened(idx)) = child;
        if idx >= HARDENED_BIT {
            return Err(CryptoError::InvalidBip32("child index >= 2^31"));
        }
        let depth = self
            .depth
            .checked_add(1)
            .ok_or(CryptoError::InvalidBip32("max depth 255 exceeded"))?;

        let mut mac =
            HmacSha512::new_from_slice(&self.chain_code).expect("HMAC accepts 32-byte key");
        let sk_bytes = Zeroizing::new(self.secret_key.to_bytes());
        match child {
            ChildNumber::Hardened(_) => {
                mac.update(&[0u8]);
                mac.update(&*sk_bytes);
            }
            ChildNumber::Normal(_) => {
                mac.update(&self.secret_key.public_key().to_compressed_bytes());
            }
        }
        mac.update(&child.to_u32().to_be_bytes());

        let out = Zeroizing::new(<[u8; 64]>::from(mac.finalize().into_bytes()));
        let mut il = Zeroizing::new([0u8; 32]);
        il.copy_from_slice(&out[..32]);
        let mut ir = Zeroizing::new([0u8; 32]);
        ir.copy_from_slice(&out[32..64]);
        drop(out);

        let tweak_opt: Option<Scalar> = Scalar::from_repr((*il).into()).into();
        drop(il);
        let tweak = Zeroizing::new(
            tweak_opt.ok_or(CryptoError::InvalidBip32("derived tweak >= curve order"))?,
        );
        if bool::from(tweak.is_zero()) {
            return Err(CryptoError::InvalidBip32("derived tweak is zero"));
        }

        let parent_u256 = Zeroizing::new(U256::from_be_slice(&*sk_bytes));
        drop(sk_bytes);
        let parent_scalar = Zeroizing::new(<Scalar as Reduce<U256>>::reduce(&parent_u256));
        drop(parent_u256);
        let child_scalar = Zeroizing::new(*parent_scalar + *tweak);
        drop(parent_scalar);
        drop(tweak);
        if bool::from(child_scalar.is_zero()) {
            return Err(CryptoError::InvalidBip32(
                "derived child secret key is zero",
            ));
        }
        let child_bytes = Zeroizing::new(<[u8; 32]>::from(child_scalar.to_bytes()));
        drop(child_scalar);
        let child_sk = SecretKey::from_bytes(*child_bytes)?;
        drop(child_bytes);

        Ok(Self {
            network: self.network,
            depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child.to_u32(),
            chain_code: *ir,
            secret_key: child_sk,
        })
    }

    /// Derives a descendant key along `path`.
    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self, CryptoError> {
        let mut current = self.clone();
        for &child in path.as_slice() {
            current = current.derive_child(child)?;
        }
        Ok(current)
    }

    /// Serializes as Base58Check `xprv` / `tprv`.
    pub fn encode(&self) -> String {
        let mut buf = [0u8; 78];
        buf[0..4].copy_from_slice(&self.network.xprv_prefix());
        buf[4] = self.depth;
        buf[5..9].copy_from_slice(&self.parent_fingerprint);
        buf[9..13].copy_from_slice(&self.child_number.to_be_bytes());
        buf[13..45].copy_from_slice(&self.chain_code);
        buf[45] = 0x00;
        buf[46..78].copy_from_slice(&self.secret_key.to_bytes());
        let s = base58check_encode(&buf);
        buf.zeroize();
        s
    }

    /// Decodes a Base58Check `xprv` / `tprv`, inferring the network from its version bytes.
    ///
    /// Note that Testnet and Regtest share `tprv` version bytes and infer [`Network::Testnet`];
    /// use [`Self::decode_for_network`] when targeting a specific network.
    pub fn decode(s: &str) -> Result<Self, CryptoError> {
        Self::decode_inner(s, None)
    }

    /// Decodes a Base58Check `xprv` / `tprv` and validates that its version bytes
    /// match `expected`, returning [`CryptoError::NetworkMismatch`] if they belong
    /// to a different Firo network.
    pub fn decode_for_network(s: &str, expected: Network) -> Result<Self, CryptoError> {
        Self::decode_inner(s, Some(expected))
    }

    fn decode_inner(s: &str, expected: Option<Network>) -> Result<Self, CryptoError> {
        let raw = Zeroizing::new(base58check_decode(s)?);
        if raw.len() != 78 || raw[45] != 0x00 {
            return Err(CryptoError::InvalidBip32("malformed xprv payload"));
        }
        let version: [u8; 4] = raw[0..4].try_into().unwrap();
        let network = match expected {
            Some(exp) if exp.xprv_prefix() == version => exp,
            Some(_) => {
                if Network::ALL.into_iter().any(|n| n.xprv_prefix() == version) {
                    return Err(CryptoError::NetworkMismatch);
                }
                return Err(CryptoError::InvalidBip32("unknown xprv version bytes"));
            }
            None => Network::ALL
                .into_iter()
                .find(|n| n.xprv_prefix() == version)
                .ok_or(CryptoError::InvalidBip32("unknown xprv version bytes"))?,
        };
        let depth = raw[4];
        let parent_fingerprint: [u8; 4] = raw[5..9].try_into().unwrap();
        let child_number = u32::from_be_bytes(raw[9..13].try_into().unwrap());
        if depth == 0 && (parent_fingerprint != [0u8; 4] || child_number != 0) {
            return Err(CryptoError::InvalidBip32(
                "depth-0 xprv must have zero parent fingerprint and child number",
            ));
        }
        let chain_code: [u8; 32] = raw[13..45].try_into().unwrap();
        let secret_key = SecretKey::from_slice(&raw[46..78])?;
        Ok(Self {
            network,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            secret_key,
        })
    }
}

impl fmt::Debug for ExtendedPrivKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtendedPrivKey")
            .field("network", &self.network)
            .field("depth", &self.depth)
            .field("child_number", &self.child_number)
            .finish_non_exhaustive()
    }
}

/// BIP32 extended public key (`xpub` / `tpub`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedPubKey {
    network: Network,
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    public_key: PublicKey,
}

impl ExtendedPubKey {
    /// Returns the network associated with this extended public key.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the derivation depth (`0` for master).
    #[inline]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns the 4-byte parent key fingerprint (`[0; 4]` for master).
    #[inline]
    pub const fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// Returns the raw 32-bit BIP32 child index (`0` for master).
    #[inline]
    pub const fn child_number(&self) -> u32 {
        self.child_number
    }

    /// Returns the underlying secp256k1 [`PublicKey`].
    #[inline]
    pub const fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// Returns the 4-byte key fingerprint (`Hash160(compressed_pubkey)[..4]`).
    pub fn fingerprint(&self) -> [u8; 4] {
        let h = hash160(&self.public_key.to_compressed_bytes());
        let mut fp = [0u8; 4];
        fp.copy_from_slice(&h.as_bytes()[..4]);
        fp
    }

    /// Derives a non-hardened child extended public key.
    pub fn derive_child(&self, child: ChildNumber) -> Result<Self, CryptoError> {
        let idx = match child {
            ChildNumber::Normal(i) => i,
            ChildNumber::Hardened(_) => {
                return Err(CryptoError::InvalidBip32(
                    "cannot derive hardened child from extended public key",
                ));
            }
        };
        if idx >= HARDENED_BIT {
            return Err(CryptoError::InvalidBip32("normal child index >= 2^31"));
        }
        let depth = self
            .depth
            .checked_add(1)
            .ok_or(CryptoError::InvalidBip32("max depth 255 exceeded"))?;

        let mut mac =
            HmacSha512::new_from_slice(&self.chain_code).expect("HMAC accepts 32-byte key");
        mac.update(&self.public_key.to_compressed_bytes());
        mac.update(&child.to_u32().to_be_bytes());
        let out: [u8; 64] = mac.finalize().into_bytes().into();

        let mut il = [0u8; 32];
        il.copy_from_slice(&out[..32]);
        let mut ir = [0u8; 32];
        ir.copy_from_slice(&out[32..64]);

        let tweak_opt: Option<Scalar> = Scalar::from_repr(il.into()).into();
        let tweak = tweak_opt.ok_or(CryptoError::InvalidBip32("derived tweak >= curve order"))?;
        if bool::from(tweak.is_zero()) {
            return Err(CryptoError::InvalidBip32("derived tweak is zero"));
        }

        let parent_point = ProjectivePoint::from(*self.public_key.verifying_key().as_affine());
        let child_point = (ProjectivePoint::GENERATOR * tweak + parent_point).to_affine();
        let verifying = k256::ecdsa::VerifyingKey::from_affine(child_point)
            .map_err(|_| CryptoError::InvalidBip32("derived child point at infinity"))?;
        let child_pk = PublicKey::from_slice(verifying.to_sec1_point(true).as_bytes())?;

        Ok(Self {
            network: self.network,
            depth,
            parent_fingerprint: self.fingerprint(),
            child_number: child.to_u32(),
            chain_code: ir,
            public_key: child_pk,
        })
    }

    /// Serializes as canonical 78-byte BIP-32 extended public key payload.
    pub fn to_bytes(&self) -> [u8; 78] {
        let mut buf = [0u8; 78];
        buf[0..4].copy_from_slice(&self.network.xpub_prefix());
        buf[4] = self.depth;
        buf[5..9].copy_from_slice(&self.parent_fingerprint);
        buf[9..13].copy_from_slice(&self.child_number.to_be_bytes());
        buf[13..45].copy_from_slice(&self.chain_code);
        buf[45..78].copy_from_slice(&self.public_key.to_compressed_bytes());
        buf
    }

    /// Decodes a canonical 78-byte BIP-32 extended public key payload, inferring
    /// the network from its version bytes.
    pub fn from_bytes(raw: &[u8; 78]) -> Result<Self, CryptoError> {
        Self::from_bytes_inner(raw, None)
    }

    /// Decodes a canonical 78-byte BIP-32 extended public key payload and validates
    /// that its version bytes match `expected`.
    pub fn from_bytes_for_network(raw: &[u8; 78], expected: Network) -> Result<Self, CryptoError> {
        Self::from_bytes_inner(raw, Some(expected))
    }

    /// Serializes as Base58Check `xpub` / `tpub`.
    pub fn encode(&self) -> String {
        base58check_encode(&self.to_bytes())
    }

    /// Decodes a Base58Check `xpub` / `tpub`, inferring the network from its version bytes.
    ///
    /// Note that Testnet and Regtest share `tpub` version bytes and infer [`Network::Testnet`];
    /// use [`Self::decode_for_network`] when targeting a specific network.
    pub fn decode(s: &str) -> Result<Self, CryptoError> {
        Self::decode_inner(s, None)
    }

    /// Decodes a Base58Check `xpub` / `tpub` and validates that its version bytes
    /// match `expected`, returning [`CryptoError::NetworkMismatch`] if they belong
    /// to a different Firo network.
    pub fn decode_for_network(s: &str, expected: Network) -> Result<Self, CryptoError> {
        Self::decode_inner(s, Some(expected))
    }

    fn decode_inner(s: &str, expected: Option<Network>) -> Result<Self, CryptoError> {
        let raw = base58check_decode(s)?;
        let arr: &[u8; 78] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidBip32("malformed xpub payload"))?;
        Self::from_bytes_inner(arr, expected)
    }

    fn from_bytes_inner(raw: &[u8; 78], expected: Option<Network>) -> Result<Self, CryptoError> {
        let version: [u8; 4] = raw[0..4].try_into().unwrap();
        let network = match expected {
            Some(exp) if exp.xpub_prefix() == version => exp,
            Some(_) => {
                if Network::ALL.into_iter().any(|n| n.xpub_prefix() == version) {
                    return Err(CryptoError::NetworkMismatch);
                }
                return Err(CryptoError::InvalidBip32("unknown xpub version bytes"));
            }
            None => Network::ALL
                .into_iter()
                .find(|n| n.xpub_prefix() == version)
                .ok_or(CryptoError::InvalidBip32("unknown xpub version bytes"))?,
        };
        let depth = raw[4];
        let parent_fingerprint: [u8; 4] = raw[5..9].try_into().unwrap();
        let child_number = u32::from_be_bytes(raw[9..13].try_into().unwrap());
        if depth == 0 && (parent_fingerprint != [0u8; 4] || child_number != 0) {
            return Err(CryptoError::InvalidBip32(
                "depth-0 xpub must have zero parent fingerprint and child number",
            ));
        }
        let chain_code: [u8; 32] = raw[13..45].try_into().unwrap();
        let public_key = PublicKey::from_slice(&raw[45..78])?;
        Ok(Self {
            network,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            public_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip32_official_test_vector_1() {
        // BIP32 Test Vector 1 (mainnet version bytes match Firo mainnet xprv/xpub)
        let seed: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let m = ExtendedPrivKey::from_seed(&seed, Network::Mainnet).unwrap();
        assert_eq!(
            m.encode(),
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        );
        assert_eq!(
            m.to_xpub().encode(),
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        );

        let path: DerivationPath = "m/0'/1/2'/2/1000000000".parse().unwrap();
        let leaf = m.derive_path(&path).unwrap();
        assert_eq!(
            leaf.encode(),
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"
        );
        assert_eq!(
            leaf.to_xpub().encode(),
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
        );

        // Public child derivation matches private child derivation for normal indices.
        let parent_path: DerivationPath = "m/0'/1/2'/2".parse().unwrap();
        let parent_xpub = m.derive_path(&parent_path).unwrap().to_xpub();
        let pub_child = parent_xpub
            .derive_child(ChildNumber::normal(1_000_000_000).unwrap())
            .unwrap();
        assert_eq!(pub_child, leaf.to_xpub());

        // Round-trip encode/decode.
        assert_eq!(
            ExtendedPubKey::decode(&pub_child.encode()).unwrap(),
            pub_child
        );
        assert_eq!(
            ExtendedPrivKey::decode(&leaf.encode()).unwrap().encode(),
            leaf.encode()
        );
    }

    #[test]
    fn firo_bip44_path() {
        let p = DerivationPath::bip44(Network::Mainnet, 0, 0, 5).unwrap();
        assert_eq!(alloc::format!("{p}"), "m/44'/136'/0'/0/5");
    }

    #[test]
    fn rejects_out_of_range_child_number_and_invalid_depth_zero_keys() {
        let seed = [0x42u8; 16];
        let m = ExtendedPrivKey::from_seed(&seed, Network::Mainnet).unwrap();
        let m_pub = m.to_xpub();

        assert!(m.derive_child(ChildNumber::Normal(HARDENED_BIT)).is_err());
        assert!(m.derive_child(ChildNumber::Hardened(HARDENED_BIT)).is_err());
        assert!(
            m_pub
                .derive_child(ChildNumber::Normal(HARDENED_BIT))
                .is_err()
        );

        // BIP32 Test Vector 5: depth == 0 with non-zero parent fingerprint or non-zero child number.
        assert!(ExtendedPubKey::decode(
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm"
        )
        .is_err());
        assert!(ExtendedPrivKey::decode(
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH"
        )
        .is_err());
        assert!(ExtendedPubKey::decode(
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYWWFn"
        )
        .is_err());
        assert!(ExtendedPrivKey::decode(
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J"
        )
        .is_err());

        // Network-checked decoding resolves shared Regtest/Testnet prefixes and rejects mismatches.
        let reg_xprv = ExtendedPrivKey::from_seed(&seed, Network::Regtest).unwrap();
        let reg_xprv_str = reg_xprv.encode();
        let reg_xpub_str = reg_xprv.to_xpub().encode();
        assert_eq!(
            ExtendedPrivKey::decode_for_network(&reg_xprv_str, Network::Regtest)
                .unwrap()
                .network(),
            Network::Regtest
        );
        assert_eq!(
            ExtendedPubKey::decode_for_network(&reg_xpub_str, Network::Regtest)
                .unwrap()
                .network(),
            Network::Regtest
        );
        assert_eq!(
            ExtendedPrivKey::decode_for_network(&reg_xprv_str, Network::Mainnet).unwrap_err(),
            CryptoError::NetworkMismatch
        );
        assert_eq!(
            ExtendedPubKey::decode_for_network(&reg_xpub_str, Network::Mainnet).unwrap_err(),
            CryptoError::NetworkMismatch
        );
    }
}
