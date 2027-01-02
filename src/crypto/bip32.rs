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
use k256::elliptic_curve::group::Curve;
use k256::elliptic_curve::ops::Reduce;
use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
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
            if children.len() >= u8::MAX as usize {
                return Err(CryptoError::InvalidBip32("max depth 255 exceeded"));
            }
            if let Some(num_str) = part
                .strip_suffix('\'')
                .or_else(|| part.strip_suffix('h'))
                .or_else(|| part.strip_suffix('H'))
            {
                if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CryptoError::InvalidBip32("invalid hardened index"));
                }
                let idx: u32 = num_str
                    .parse()
                    .map_err(|_| CryptoError::InvalidBip32("invalid hardened index"))?;
                children.push(ChildNumber::hardened(idx)?);
            } else {
                if !part.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CryptoError::InvalidBip32("invalid normal index"));
                }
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
        let mut raw_mac = mac.finalize().into_bytes();
        let sk_res = SecretKey::from_slice(&raw_mac[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&raw_mac[32..64]);
        raw_mac.as_mut_slice().zeroize();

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
        self.derive_child_step(child, true)
    }

    fn derive_child_step(
        &self,
        child: ChildNumber,
        need_fingerprint: bool,
    ) -> Result<Self, CryptoError> {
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
        let parent_fingerprint = match child {
            ChildNumber::Hardened(_) => {
                mac.update(&[0u8]);
                mac.update(self.secret_key.as_bytes());
                if need_fingerprint {
                    self.fingerprint()
                } else {
                    [0u8; 4]
                }
            }
            ChildNumber::Normal(_) => {
                let compressed = self.secret_key.public_key().to_compressed_bytes();
                mac.update(&compressed);
                if need_fingerprint {
                    let h = hash160(&compressed);
                    let mut fp = [0u8; 4];
                    fp.copy_from_slice(&h.as_bytes()[..4]);
                    fp
                } else {
                    [0u8; 4]
                }
            }
        };
        mac.update(&child.to_u32().to_be_bytes());

        let mut raw_mac = mac.finalize().into_bytes();
        let mut il = Zeroizing::new([0u8; 32]);
        il.copy_from_slice(&raw_mac[..32]);
        let mut ir = Zeroizing::new([0u8; 32]);
        ir.copy_from_slice(&raw_mac[32..64]);
        raw_mac.as_mut_slice().zeroize();

        let tweak_opt: Option<Scalar> = Scalar::from_repr((*il).into()).into();
        drop(il);
        let mut tweak =
            tweak_opt.ok_or(CryptoError::InvalidBip32("derived tweak >= curve order"))?;
        if bool::from(tweak.is_zero()) {
            return Err(CryptoError::InvalidBip32("derived tweak is zero"));
        }

        let mut parent_u256 = U256::from_be_slice(self.secret_key.as_bytes());
        let mut parent_scalar = <Scalar as Reduce<U256>>::reduce(&parent_u256);
        parent_u256.zeroize();
        let mut child_scalar = parent_scalar + tweak;
        parent_scalar.zeroize();
        tweak.zeroize();
        if bool::from(child_scalar.is_zero()) {
            return Err(CryptoError::InvalidBip32(
                "derived child secret key is zero",
            ));
        }
        let mut child_bytes: [u8; 32] = child_scalar.to_bytes().into();
        child_scalar.zeroize();
        let child_sk_res = SecretKey::from_bytes(child_bytes);
        child_bytes.zeroize();
        let child_sk = child_sk_res?;

        Ok(Self {
            network: self.network,
            depth,
            parent_fingerprint,
            child_number: child.to_u32(),
            chain_code: *ir,
            secret_key: child_sk,
        })
    }

    /// Derives a descendant key along `path`, skipping unused intermediate parent
    /// fingerprints on hardened steps.
    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self, CryptoError> {
        let steps = path.as_slice();
        if steps.is_empty() {
            return Ok(self.clone());
        }
        let last = steps.len() - 1;
        let mut current = self.derive_child_step(steps[0], last == 0)?;
        for (i, &child) in steps.iter().enumerate().skip(1) {
            current = current.derive_child_step(child, i == last)?;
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

    /// Returns the 32-byte chain code.
    #[inline]
    pub const fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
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

        let compressed = self.public_key.to_compressed_bytes();
        let mut mac =
            HmacSha512::new_from_slice(&self.chain_code).expect("HMAC accepts 32-byte key");
        mac.update(&compressed);
        mac.update(&child.to_u32().to_be_bytes());
        let mut raw_mac = mac.finalize().into_bytes();

        let mut il = [0u8; 32];
        il.copy_from_slice(&raw_mac[..32]);
        let mut ir = [0u8; 32];
        ir.copy_from_slice(&raw_mac[32..64]);
        raw_mac.as_mut_slice().zeroize();

        let tweak_opt: Option<Scalar> = Scalar::from_repr(il.into()).into();
        il.zeroize();
        let mut tweak =
            tweak_opt.ok_or(CryptoError::InvalidBip32("derived tweak >= curve order"))?;
        if bool::from(tweak.is_zero()) {
            return Err(CryptoError::InvalidBip32("derived tweak is zero"));
        }

        let parent_point = ProjectivePoint::from(*self.public_key.verifying_key().as_affine());
        let child_point = (ProjectivePoint::GENERATOR * tweak + parent_point).to_affine();
        tweak.zeroize();
        let verifying = k256::ecdsa::VerifyingKey::from_affine(child_point)
            .map_err(|_| CryptoError::InvalidBip32("derived child point at infinity"))?;
        let child_pk = PublicKey::from_verifying_key_compressed(verifying);

        let h = hash160(&compressed);
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&h.as_bytes()[..4]);

        Ok(Self {
            network: self.network,
            depth,
            parent_fingerprint,
            child_number: child.to_u32(),
            chain_code: ir,
            public_key: child_pk,
        })
    }

    /// Derives a non-hardened descendant extended public key along `path`.
    pub fn derive_path(&self, path: &DerivationPath) -> Result<Self, CryptoError> {
        let mut current = *self;
        for &child in path.as_slice() {
            current = current.derive_child(child)?;
        }
        Ok(current)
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
        let raw = Zeroizing::new(base58check_decode(s)?);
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

/// Precomputed BIP32 public branch deriver for fast watch-only / gap-limit scanning
/// along a fixed normal branch (`m/44'/136'/account'/change/*`).
///
/// Caches the HMAC-SHA512 prefix state (`HMAC(chain_code, parent_compressed_pubkey || ...)`),
/// parent `ProjectivePoint`, and parent fingerprint, and supports Montgomery batch
/// affine normalization across batches of child indices via [`Self::derive_children_batch`].
#[derive(Clone)]
pub struct PubBranchDeriver {
    network: Network,
    child_depth: u8,
    parent_fingerprint: [u8; 4],
    mac_prefix: HmacSha512,
    parent_point: ProjectivePoint,
}

impl PubBranchDeriver {
    /// Initializes a branch deriver for normal children of `parent`.
    pub fn new(parent: &ExtendedPubKey) -> Result<Self, CryptoError> {
        let child_depth = parent
            .depth
            .checked_add(1)
            .ok_or(CryptoError::InvalidBip32("max depth 255 exceeded"))?;
        let compressed = parent.public_key.to_compressed_bytes();
        let mut mac_prefix =
            HmacSha512::new_from_slice(&parent.chain_code).expect("HMAC accepts 32-byte key");
        mac_prefix.update(&compressed);
        let h = hash160(&compressed);
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&h.as_bytes()[..4]);
        let parent_point = ProjectivePoint::from(*parent.public_key.verifying_key().as_affine());
        Ok(Self {
            network: parent.network,
            child_depth,
            parent_fingerprint,
            mac_prefix,
            parent_point,
        })
    }

    /// Derives the normal child at `index` (`0..2^31`).
    pub fn derive_child(&self, index: u32) -> Result<ExtendedPubKey, CryptoError> {
        if index >= HARDENED_BIT {
            return Err(CryptoError::InvalidBip32("normal child index >= 2^31"));
        }
        let mut mac = self.mac_prefix.clone();
        mac.update(&index.to_be_bytes());
        let raw_mac = mac.finalize().into_bytes();
        let mut il = [0u8; 32];
        il.copy_from_slice(&raw_mac[..32]);
        let mut ir = [0u8; 32];
        ir.copy_from_slice(&raw_mac[32..64]);

        let tweak_opt: Option<Scalar> = Scalar::from_repr(il.into()).into();
        let tweak = tweak_opt.ok_or(CryptoError::InvalidBip32("derived tweak >= curve order"))?;
        if bool::from(tweak.is_zero()) {
            return Err(CryptoError::InvalidBip32("derived tweak is zero"));
        }
        let child_point = (ProjectivePoint::GENERATOR * tweak + self.parent_point).to_affine();
        let verifying = k256::ecdsa::VerifyingKey::from_affine(child_point)
            .map_err(|_| CryptoError::InvalidBip32("derived child point at infinity"))?;
        Ok(ExtendedPubKey {
            network: self.network,
            depth: self.child_depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: index,
            chain_code: ir,
            public_key: PublicKey::from_verifying_key_compressed(verifying),
        })
    }

    /// Derives `count` consecutive normal children starting at `start_index`,
    /// normalizing all `count` Jacobian points in a single Montgomery batch inversion.
    pub fn derive_children_batch(
        &self,
        start_index: u32,
        count: usize,
    ) -> Result<Vec<ExtendedPubKey>, CryptoError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let last_index = u64::from(start_index) + (count as u64) - 1;
        if last_index >= u64::from(HARDENED_BIT) {
            return Err(CryptoError::InvalidBip32("normal child index >= 2^31"));
        }
        let mut proj = Vec::with_capacity(count);
        let mut chain_codes = Vec::with_capacity(count);
        for offset in 0..count {
            let idx = start_index + offset as u32;
            let mut mac = self.mac_prefix.clone();
            mac.update(&idx.to_be_bytes());
            let raw_mac = mac.finalize().into_bytes();
            let mut il = [0u8; 32];
            il.copy_from_slice(&raw_mac[..32]);
            let mut ir = [0u8; 32];
            ir.copy_from_slice(&raw_mac[32..64]);

            let tweak_opt: Option<Scalar> = Scalar::from_repr(il.into()).into();
            let tweak =
                tweak_opt.ok_or(CryptoError::InvalidBip32("derived tweak >= curve order"))?;
            if bool::from(tweak.is_zero()) {
                return Err(CryptoError::InvalidBip32("derived tweak is zero"));
            }
            proj.push(ProjectivePoint::GENERATOR * tweak + self.parent_point);
            chain_codes.push(ir);
        }

        let mut affines = alloc::vec![AffinePoint::IDENTITY; count];
        ProjectivePoint::batch_normalize(&proj, &mut affines);

        let mut out = Vec::with_capacity(count);
        for (offset, (aff, chain_code)) in affines.into_iter().zip(chain_codes).enumerate() {
            let verifying = k256::ecdsa::VerifyingKey::from_affine(aff)
                .map_err(|_| CryptoError::InvalidBip32("derived child point at infinity"))?;
            out.push(ExtendedPubKey {
                network: self.network,
                depth: self.child_depth,
                parent_fingerprint: self.parent_fingerprint,
                child_number: start_index + offset as u32,
                chain_code,
                public_key: PublicKey::from_verifying_key_compressed(verifying),
            });
        }
        Ok(out)
    }
}

/// Precomputed BIP32 private branch deriver for fast normal-child derivation
/// along a fixed branch (`m/44'/136'/account'/change/*`), zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivBranchDeriver {
    #[zeroize(skip)]
    network: Network,
    child_depth: u8,
    parent_fingerprint: [u8; 4],
    chain_code: [u8; 32],
    parent_compressed_pk: [u8; 33],
    parent_scalar: Scalar,
}

impl PrivBranchDeriver {
    /// Initializes a private branch deriver for normal children of `parent`.
    pub fn new(parent: &ExtendedPrivKey) -> Result<Self, CryptoError> {
        let child_depth = parent
            .depth
            .checked_add(1)
            .ok_or(CryptoError::InvalidBip32("max depth 255 exceeded"))?;
        let parent_compressed_pk = parent.secret_key.public_key().to_compressed_bytes();
        let h = hash160(&parent_compressed_pk);
        let mut parent_fingerprint = [0u8; 4];
        parent_fingerprint.copy_from_slice(&h.as_bytes()[..4]);
        let mut parent_u256 = U256::from_be_slice(parent.secret_key.as_bytes());
        let parent_scalar = <Scalar as Reduce<U256>>::reduce(&parent_u256);
        parent_u256.zeroize();
        Ok(Self {
            network: parent.network,
            child_depth,
            parent_fingerprint,
            chain_code: parent.chain_code,
            parent_compressed_pk,
            parent_scalar,
        })
    }

    /// Derives the normal child [`ExtendedPrivKey`] at `index` (`0..2^31`) with
    /// zero elliptic-curve scalar multiplications.
    pub fn derive_child(&self, index: u32) -> Result<ExtendedPrivKey, CryptoError> {
        if index >= HARDENED_BIT {
            return Err(CryptoError::InvalidBip32("normal child index >= 2^31"));
        }
        let mut mac =
            HmacSha512::new_from_slice(&self.chain_code).expect("HMAC accepts 32-byte key");
        mac.update(&self.parent_compressed_pk);
        mac.update(&index.to_be_bytes());
        let mut raw_mac = mac.finalize().into_bytes();

        let mut il = [0u8; 32];
        il.copy_from_slice(&raw_mac[..32]);
        let mut ir = [0u8; 32];
        ir.copy_from_slice(&raw_mac[32..64]);
        raw_mac.as_mut_slice().zeroize();

        let tweak_opt: Option<Scalar> = Scalar::from_repr(il.into()).into();
        il.zeroize();
        let Some(mut tweak) = tweak_opt else {
            ir.zeroize();
            return Err(CryptoError::InvalidBip32("derived tweak >= curve order"));
        };
        if bool::from(tweak.is_zero()) {
            ir.zeroize();
            return Err(CryptoError::InvalidBip32("derived tweak is zero"));
        }
        let mut child_scalar = self.parent_scalar + tweak;
        tweak.zeroize();
        if bool::from(child_scalar.is_zero()) {
            ir.zeroize();
            return Err(CryptoError::InvalidBip32(
                "derived child secret key is zero",
            ));
        }
        let mut child_bytes: [u8; 32] = child_scalar.to_bytes().into();
        child_scalar.zeroize();
        let sk_res = SecretKey::from_bytes(child_bytes);
        child_bytes.zeroize();
        let secret_key = match sk_res {
            Ok(sk) => sk,
            Err(e) => {
                ir.zeroize();
                return Err(e);
            }
        };

        Ok(ExtendedPrivKey {
            network: self.network,
            depth: self.child_depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: index,
            chain_code: ir,
            secret_key,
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
