//! Transparent Firo addresses (P2PKH, P2SH, and Exchange `EXX`/`EXT`/`EXD`/`EXR`).
//!
//! Uses Base58Check encoding (`payload || sha256d(payload)[..4]`) with exact
//! version prefixes from `src/chainparams.cpp`.
//!
//! Exchange addresses carry a 3-byte version prefix and lock funds with
//! `OP_EXCHANGEADDR` + P2PKH; consensus rules prevent spending directly from
//! Spark to an Exchange address.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use crate::hashes::{PubkeyHash, ScriptHash, sha256d};
use zeroize::{Zeroize, Zeroizing};

use crate::primitives::network::Network;
use crate::primitives::script::ScriptBuf;

/// Upper bound on Base58Check input length accepted by [`base58check_decode`]
/// (covers addresses, WIF keys, and BIP32 `xprv`/`xpub` strings while preventing
/// quadratic-time decoding DoS on oversized untrusted inputs).
pub const MAX_BASE58_INPUT_LEN: usize = 256;

/// Error returned when decoding or validating a transparent Firo address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressError {
    /// Input was not valid Base58.
    InvalidBase58,
    /// Decoded payload was too short to hold a version prefix and 4-byte checksum.
    TooShort,
    /// Base58Check 4-byte SHA256d checksum did not match.
    InvalidChecksum,
    /// Version prefix did not match any known Firo address type or network.
    UnknownPrefix,
    /// Address is valid on `actual`, not the `expected` network.
    NetworkMismatch {
        /// Expected network.
        expected: Network,
        /// Network decoded from the address prefix.
        actual: Network,
    },
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBase58 => write!(f, "invalid Base58 encoding"),
            Self::TooShort => write!(f, "Base58Check payload too short"),
            Self::InvalidChecksum => write!(f, "invalid Base58Check checksum"),
            Self::UnknownPrefix => write!(f, "unknown Firo address version prefix"),
            Self::NetworkMismatch { expected, actual } => {
                write!(
                    f,
                    "address network mismatch: expected {expected}, got {actual}"
                )
            }
        }
    }
}

impl core::error::Error for AddressError {}

/// Encodes `payload` with a 4-byte `SHA256d` checksum into a Base58Check string.
///
/// The temporary payload + checksum buffer is zeroized on every exit path so callers
/// encoding WIF or BIP32 private keys do not leave secret bytes behind on the stack or heap.
pub fn base58check_encode(payload: &[u8]) -> String {
    let mut checksum = sha256d(payload).to_bytes();
    let total = payload.len() + 4;
    let encoded = if total <= 128 {
        let mut buf = Zeroizing::new([0u8; 128]);
        buf[..payload.len()].copy_from_slice(payload);
        buf[payload.len()..total].copy_from_slice(&checksum[..4]);
        bs58::encode(&buf[..total]).into_string()
    } else {
        let mut full = Zeroizing::new(Vec::with_capacity(total));
        full.extend_from_slice(payload);
        full.extend_from_slice(&checksum[..4]);
        bs58::encode(&full[..]).into_string()
    };
    checksum.zeroize();
    encoded
}

/// Decodes and verifies a Base58Check string, returning the payload without checksum.
///
/// Inputs longer than [`MAX_BASE58_INPUT_LEN`] are rejected before decoding, and the
/// intermediate decoded buffer is zeroized on every exit path.
pub fn base58check_decode(s: &str) -> Result<Vec<u8>, AddressError> {
    if s.len() > MAX_BASE58_INPUT_LEN {
        return Err(AddressError::InvalidBase58);
    }
    let mut raw = Zeroizing::new([0u8; MAX_BASE58_INPUT_LEN]);
    let decoded_len = bs58::decode(s)
        .onto(&mut raw[..])
        .map_err(|_| AddressError::InvalidBase58)?;
    if decoded_len < 4 {
        return Err(AddressError::TooShort);
    }
    let split = decoded_len - 4;
    let (payload, checksum) = raw[..decoded_len].split_at(split);
    let expected = sha256d(payload);
    if &expected.as_bytes()[..4] != checksum {
        return Err(AddressError::InvalidChecksum);
    }
    Ok(payload.to_vec())
}

/// Payload variant of a transparent Firo address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TransparentAddressKind {
    /// Standard Pay-to-Public-Key-Hash (`a...` on mainnet).
    P2pkh(PubkeyHash),
    /// Standard Pay-to-Script-Hash (`3...`/`4...` on mainnet).
    P2sh(ScriptHash),
    /// Transparent-only Exchange address (`EXX...` mainnet, `EXT...` testnet,
    /// `EXD...` devnet, `EXR...` regtest).
    Exchange(PubkeyHash),
}

/// A validated transparent Firo address bound to a specific [`Network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransparentAddress {
    network: Network,
    kind: TransparentAddressKind,
}

impl TransparentAddress {
    /// Creates a P2PKH address from a 20-byte [`PubkeyHash`].
    #[inline]
    pub const fn p2pkh(pubkey_hash: PubkeyHash, network: Network) -> Self {
        Self {
            network,
            kind: TransparentAddressKind::P2pkh(pubkey_hash),
        }
    }

    /// Creates a P2SH address from a 20-byte [`ScriptHash`].
    #[inline]
    pub const fn p2sh(script_hash: ScriptHash, network: Network) -> Self {
        Self {
            network,
            kind: TransparentAddressKind::P2sh(script_hash),
        }
    }

    /// Creates a Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`) from a 20-byte [`PubkeyHash`].
    #[inline]
    pub const fn exchange(pubkey_hash: PubkeyHash, network: Network) -> Self {
        Self {
            network,
            kind: TransparentAddressKind::Exchange(pubkey_hash),
        }
    }

    /// Extracts a transparent address from a standard locking script (`scriptPubKey`), if recognized.
    pub fn from_script(script: &ScriptBuf, network: Network) -> Option<Self> {
        if let Some(pkh) = script.p2pkh_pubkey_hash() {
            return Some(Self::p2pkh(pkh, network));
        }
        if let Some(pkh) = script.exchange_pubkey_hash() {
            return Some(Self::exchange(pkh, network));
        }
        if let Some(sh) = script.p2sh_script_hash() {
            return Some(Self::p2sh(sh, network));
        }
        None
    }

    /// Parses a Base58Check address and validates that it matches `expected_network`.
    ///
    /// Note that Testnet and Regtest share P2PKH (`65`) and P2SH (`178`) prefixes;
    /// this method resolves that ambiguity using `expected_network`.
    pub fn parse_for_network(s: &str, expected_network: Network) -> Result<Self, AddressError> {
        let mut payload = base58check_decode(s)?;
        let params = expected_network.params();

        let res = (|| {
            if payload.len() == 21 {
                let mut hash = [0u8; 20];
                hash.copy_from_slice(&payload[1..21]);
                if payload[0] == params.p2pkh_prefix {
                    return Ok(Self::p2pkh(PubkeyHash::from_bytes(hash), expected_network));
                }
                if payload[0] == params.p2sh_prefix {
                    return Ok(Self::p2sh(ScriptHash::from_bytes(hash), expected_network));
                }
            } else if payload.len() == 23 && payload[..3] == params.exchange_prefix {
                let mut hash = [0u8; 20];
                hash.copy_from_slice(&payload[3..23]);
                return Ok(Self::exchange(
                    PubkeyHash::from_bytes(hash),
                    expected_network,
                ));
            }

            // Check if valid on another network without re-decoding Base58Check.
            if let Ok(other) = Self::from_decoded_payload(&payload) {
                return Err(AddressError::NetworkMismatch {
                    expected: expected_network,
                    actual: other.network,
                });
            }

            if payload.is_empty() {
                Err(AddressError::TooShort)
            } else {
                Err(AddressError::UnknownPrefix)
            }
        })();
        payload.zeroize();
        res
    }

    fn from_decoded_payload(payload: &[u8]) -> Result<Self, AddressError> {
        if payload.is_empty() {
            return Err(AddressError::TooShort);
        }
        if payload.len() == 21 {
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&payload[1..21]);
            for net in Network::ALL {
                let p = net.params();
                if payload[0] == p.p2pkh_prefix {
                    return Ok(Self::p2pkh(PubkeyHash::from_bytes(hash), net));
                }
                if payload[0] == p.p2sh_prefix {
                    return Ok(Self::p2sh(ScriptHash::from_bytes(hash), net));
                }
            }
        } else if payload.len() == 23 {
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&payload[3..23]);
            for net in Network::ALL {
                if payload[..3] == net.params().exchange_prefix {
                    return Ok(Self::exchange(PubkeyHash::from_bytes(hash), net));
                }
            }
        }
        Err(AddressError::UnknownPrefix)
    }

    /// Returns the network associated with this address.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the address payload variant.
    #[inline]
    pub const fn kind(&self) -> TransparentAddressKind {
        self.kind
    }

    /// Returns `true` if this is a Firo Exchange address (`EXX`/`EXT`/`EXD`/`EXR`).
    #[inline]
    pub const fn is_exchange(&self) -> bool {
        matches!(self.kind, TransparentAddressKind::Exchange(_))
    }

    /// Builds the corresponding `scriptPubKey` locking script.
    pub fn script_pubkey(&self) -> ScriptBuf {
        match self.kind {
            TransparentAddressKind::P2pkh(pkh) => ScriptBuf::new_p2pkh(&pkh),
            TransparentAddressKind::P2sh(sh) => ScriptBuf::new_p2sh(&sh),
            TransparentAddressKind::Exchange(pkh) => ScriptBuf::new_exchange_p2pkh(&pkh),
        }
    }

    /// Encodes this address into `out` on the stack without heap allocations.
    fn encode_to_stack<'a>(&self, out: &'a mut [u8; 40]) -> &'a str {
        let params = self.network.params();
        let mut raw = [0u8; 27];
        let payload_len = match self.kind {
            TransparentAddressKind::P2pkh(pkh) => {
                raw[0] = params.p2pkh_prefix;
                raw[1..21].copy_from_slice(pkh.as_bytes());
                21
            }
            TransparentAddressKind::P2sh(sh) => {
                raw[0] = params.p2sh_prefix;
                raw[1..21].copy_from_slice(sh.as_bytes());
                21
            }
            TransparentAddressKind::Exchange(pkh) => {
                raw[..3].copy_from_slice(&params.exchange_prefix);
                raw[3..23].copy_from_slice(pkh.as_bytes());
                23
            }
        };
        let checksum = sha256d(&raw[..payload_len]);
        raw[payload_len..payload_len + 4].copy_from_slice(&checksum.as_bytes()[..4]);
        let len = bs58::encode(&raw[..payload_len + 4])
            .onto(&mut out[..])
            .expect("27-byte payload fits in 40 Base58 characters");
        core::str::from_utf8(&out[..len]).expect("Base58 alphabet is ASCII")
    }

    /// Encodes this address as a Base58Check string.
    pub fn encode(&self) -> String {
        let mut out = [0u8; 40];
        String::from(self.encode_to_stack(&mut out))
    }
}

impl fmt::Display for TransparentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = [0u8; 40];
        let s = self.encode_to_stack(&mut out);
        fmt::Display::fmt(s, f)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for TransparentAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out = [0u8; 40];
        serializer.serialize_str(self.encode_to_stack(&mut out))
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for TransparentAddress {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AddrVisitor;
        impl serde::de::Visitor<'_> for AddrVisitor {
            type Value = TransparentAddress;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Base58Check transparent Firo address")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_str(AddrVisitor)
    }
}

impl FromStr for TransparentAddress {
    type Err = AddressError;

    /// Parses a transparent Firo address, inferring the network from its version prefix.
    ///
    /// When Testnet and Regtest share P2PKH/P2SH prefixes (`65`/`178`), this
    /// resolves to [`Network::Testnet`]; use [`Self::parse_for_network`] when
    /// targeting a specific network.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut payload = base58check_decode(s)?;
        let res = Self::from_decoded_payload(&payload);
        payload.zeroize();
        res
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn mainnet_addresses_and_prefixes() {
        let pkh = PubkeyHash::from_bytes([0x42; 20]);
        let p2pkh = TransparentAddress::p2pkh(pkh, Network::Mainnet);
        let encoded = p2pkh.to_string();
        assert!(
            encoded.starts_with('a'),
            "mainnet P2PKH must start with 'a', got {encoded}"
        );
        assert_eq!(
            TransparentAddress::parse_for_network(&encoded, Network::Mainnet).unwrap(),
            p2pkh
        );

        let ex = TransparentAddress::exchange(pkh, Network::Mainnet);
        let ex_str = ex.to_string();
        assert!(
            ex_str.starts_with("EXX"),
            "mainnet exchange addr must start with 'EXX', got {ex_str}"
        );
        assert!(ex.is_exchange());
        assert_eq!(
            TransparentAddress::parse_for_network(&ex_str, Network::Mainnet).unwrap(),
            ex
        );
        assert_eq!(
            TransparentAddress::from_script(&ex.script_pubkey(), Network::Mainnet),
            Some(ex)
        );
    }

    #[test]
    fn all_network_exchange_prefixes() {
        let pkh = PubkeyHash::from_bytes([0x10; 20]);
        assert!(
            TransparentAddress::exchange(pkh, Network::Mainnet)
                .to_string()
                .starts_with("EXX")
        );
        assert!(
            TransparentAddress::exchange(pkh, Network::Testnet)
                .to_string()
                .starts_with("EXT")
        );
        assert!(
            TransparentAddress::exchange(pkh, Network::Devnet)
                .to_string()
                .starts_with("EXD")
        );
        assert!(
            TransparentAddress::exchange(pkh, Network::Regtest)
                .to_string()
                .starts_with("EXR")
        );
    }

    #[test]
    fn network_mismatch_and_bad_checksum() {
        let pkh = PubkeyHash::from_bytes([0xab; 20]);
        let main_addr = TransparentAddress::p2pkh(pkh, Network::Mainnet).to_string();
        assert_eq!(
            TransparentAddress::parse_for_network(&main_addr, Network::Testnet),
            Err(AddressError::NetworkMismatch {
                expected: Network::Testnet,
                actual: Network::Mainnet,
            })
        );

        let mut corrupted = main_addr.into_bytes();
        let last = corrupted.len() - 1;
        corrupted[last] = if corrupted[last] == b'1' { b'2' } else { b'1' };
        let corrupted_str = String::from_utf8(corrupted).unwrap();
        assert_eq!(
            corrupted_str.parse::<TransparentAddress>(),
            Err(AddressError::InvalidChecksum)
        );
    }

    #[test]
    fn firo_core_chainparams_addresses() {
        // Real mainnet & testnet addresses from src/chainparams.cpp in firoorg/firo
        let mainnet_addrs = [
            "aFrAVZFr8pva5mG8XKaUH8EXcFVVNxLiuB",
            "aLgRaYSFk6iVw2FqY1oei8Tdn2aTsGPVmP",
            "aFA2TbqG9cnhhzX5Yny2pBJRK5EaEqLCH7",
            "a7GJ9bYfbZqvXmEmxzxZyZYtUTQmzckpjG",
        ];
        for s in mainnet_addrs {
            let addr = TransparentAddress::parse_for_network(s, Network::Mainnet).unwrap();
            assert_eq!(addr.to_string(), s);
            assert!(!addr.is_exchange());
            assert_eq!(
                TransparentAddress::from_script(&addr.script_pubkey(), Network::Mainnet),
                Some(addr)
            );
        }

        let testnet_addrs = [
            "TUuKypsbbnHHmZ2auC2BBWfaP1oTEnxjK2",
            "TWDxLLKsFp6qcV1LL4U2uNmW4HwMcapmMU",
            "TGEGf26GwyUBE2P2o2beBAfE9Y438dCp5t",
        ];
        for s in testnet_addrs {
            let addr = TransparentAddress::parse_for_network(s, Network::Testnet).unwrap();
            assert_eq!(addr.to_string(), s);
            let regtest_addr = TransparentAddress::parse_for_network(s, Network::Regtest).unwrap();
            assert_eq!(regtest_addr.to_string(), s);
        }
    }
}
