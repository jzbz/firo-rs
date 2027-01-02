//! Cryptographic hash functions and strongly-typed digest newtypes for Firo.
//!
//! All types in this crate are `no_std`-compatible. Byte-reversal conventions
//! match Firo Core (`uint256`):
//! - Raw wire representation is stored as little-endian bytes (`as_bytes()`).
//! - Human-readable hex formatting (`Display` / `FromStr`) for `Sha256d`,
//!   `BlockHash`, `Txid`, `Wtxid`, `MerkleRoot`, `MixHash`, and `Uint256` uses
//!   big-endian (byte-reversed) order, matching `uint256::ToString()` in Firo Core.
//! - `Sha256`, `Hash160`, `PubkeyHash`, and `ScriptHash` display in natural
//!   (forward) byte order.
//!
//! # Examples
//!
//! ```
//! use firo_rs::hashes::{BlockHash, Sha256d};
//!
//! let h = Sha256d::hash(b"");
//! // SHA256d("") wire bytes begin with 0x5df6e0e2, displayed reversed:
//! assert_eq!(h.as_bytes()[0..4], [0x5d, 0xf6, 0xe0, 0xe2]);
//!
//! let genesis: BlockHash =
//!     "4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233"
//!         .parse()
//!         .unwrap();
//! assert_eq!(
//!     genesis.to_string(),
//!     "4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233"
//! );
//! ```

use core::fmt;
use core::str::FromStr;

use ripemd::Ripemd160;
use sha2::{Digest, Sha256 as Sha2_256};

pub mod merkle;
pub mod sha256_x8;

pub use merkle::{compute_merkle_root, compute_merkle_root_exact, compute_merkle_root_from_iter};
pub use sha256_x8::{sha256_64, sha256d_64, sha256d_64_x8, sha256d_slices_x8};

/// Error returned when parsing a hex-encoded hash digest or constructing one from a byte slice fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HexError {
    /// Input had an unexpected length: hex characters (excluding any optional
    /// `0x`/`0X` prefix) when returned by `FromStr`, or raw bytes when returned
    /// by `from_slice`.
    InvalidLength {
        /// Expected number of hex characters (`2 * byte_len`) or raw bytes (`byte_len`).
        expected: usize,
        /// Actual number of hex characters or raw bytes encountered.
        got: usize,
    },
    /// Encountered a non-hexadecimal ASCII byte.
    InvalidChar {
        /// Byte offset within the hex payload after stripping any optional `0x`/`0X` prefix.
        index: usize,
        /// Invalid byte value.
        byte: u8,
    },
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidLength { expected, got } => {
                write!(f, "invalid length: expected {expected}, got {got}")
            }
            Self::InvalidChar { index, byte } => {
                write!(
                    f,
                    "invalid hex character 0x{byte:02x} at byte index {index}"
                )
            }
        }
    }
}

impl core::error::Error for HexError {}

#[inline]
const fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_array<const N: usize>(s: &str, reversed: bool) -> Result<[u8; N], HexError> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let raw = s.as_bytes();
    if raw.len() != N * 2 {
        return Err(HexError::InvalidLength {
            expected: N * 2,
            got: raw.len(),
        });
    }
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let hi_idx = i * 2;
        let lo_idx = hi_idx + 1;
        let hi = decode_nibble(raw[hi_idx]).ok_or(HexError::InvalidChar {
            index: hi_idx,
            byte: raw[hi_idx],
        })?;
        let lo = decode_nibble(raw[lo_idx]).ok_or(HexError::InvalidChar {
            index: lo_idx,
            byte: raw[lo_idx],
        })?;
        let dest = if reversed { N - 1 - i } else { i };
        out[dest] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

fn fmt_hex(
    bytes: &[u8],
    reversed: bool,
    alternate_0x: bool,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 66];
    debug_assert!(bytes.len() <= 32);
    let len = bytes.len();
    let offset = if alternate_0x {
        buf[0] = b'0';
        buf[1] = b'x';
        2
    } else {
        0
    };
    for i in 0..len {
        let b = if reversed {
            bytes[len - 1 - i]
        } else {
            bytes[i]
        };
        buf[offset + i * 2] = LUT[(b >> 4) as usize];
        buf[offset + i * 2 + 1] = LUT[(b & 0x0f) as usize];
    }
    // `buf` contains only ASCII hex digits (and optional `0x`).
    let s = core::str::from_utf8(&buf[..offset + len * 2]).expect("ASCII hex is valid UTF-8");
    fmt::Display::fmt(s, f)
}

macro_rules! impl_hash_type {
    (
        $(#[$meta:meta])*
        pub struct $name:ident([u8; $len:expr], reversed = $rev:expr);
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        #[repr(transparent)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Digest length in bytes.
            pub const LEN: usize = $len;

            /// All-zero digest.
            pub const ZERO: Self = Self([0u8; $len]);

            /// Constructs from a raw byte array in wire/internal byte order.
            #[inline]
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// Constructs from a byte slice in wire/internal byte order.
            #[inline]
            pub fn from_slice(slice: &[u8]) -> Result<Self, HexError> {
                if slice.len() != $len {
                    return Err(HexError::InvalidLength {
                        expected: $len,
                        got: slice.len(),
                    });
                }
                let mut arr = [0u8; $len];
                arr.copy_from_slice(slice);
                Ok(Self(arr))
            }

            /// Returns the underlying bytes in wire/internal byte order.
            #[inline]
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Consumes the digest and returns the inner byte array.
            #[inline]
            pub const fn to_bytes(self) -> [u8; $len] {
                self.0
            }

            /// Returns `true` if every byte is zero.
            #[inline]
            pub const fn is_zero(&self) -> bool {
                let mut i = 0;
                while i < $len {
                    if self.0[i] != 0 {
                        return false;
                    }
                    i += 1;
                }
                true
            }
        }

        impl AsRef<[u8]> for $name {
            #[inline]
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<[u8; $len]> for $name {
            #[inline]
            fn from(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }
        }

        impl From<$name> for [u8; $len] {
            #[inline]
            fn from(hash: $name) -> Self {
                hash.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt_hex(&self.0, $rev, false, f)
            }
        }

        impl fmt::LowerHex for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt_hex(&self.0, $rev, f.alternate(), f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }

        impl FromStr for $name {
            type Err = HexError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                parse_hex_array::<$len>(s, $rev).map(Self)
            }
        }

        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                if serializer.is_human_readable() {
                    const LUT: &[u8; 16] = b"0123456789abcdef";
                    let mut buf = [0u8; $len * 2];
                    for i in 0..$len {
                        let b = if $rev { self.0[$len - 1 - i] } else { self.0[i] };
                        buf[i * 2] = LUT[(b >> 4) as usize];
                        buf[i * 2 + 1] = LUT[(b & 0x0f) as usize];
                    }
                    let s = core::str::from_utf8(&buf).expect("ASCII hex is valid UTF-8");
                    serializer.serialize_str(s)
                } else {
                    serializer.serialize_bytes(&self.0)
                }
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                if deserializer.is_human_readable() {
                    struct HexVisitor;
                    impl serde::de::Visitor<'_> for HexVisitor {
                        type Value = $name;

                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                            write!(f, "a {}-character hex string", $len * 2)
                        }

                        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                            v.parse().map_err(E::custom)
                        }
                    }
                    deserializer.deserialize_str(HexVisitor)
                } else {
                    struct BytesVisitor;
                    impl serde::de::Visitor<'_> for BytesVisitor {
                        type Value = $name;

                        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                            write!(f, "{} raw bytes", $len)
                        }

                        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                            $name::from_slice(v).map_err(E::custom)
                        }
                    }
                    deserializer.deserialize_bytes(BytesVisitor)
                }
            }
        }
    };
}

impl_hash_type! {
    /// Raw 256-bit unsigned hash value stored in little-endian wire order and
    /// formatted in big-endian (reversed) hex, matching Firo Core `uint256`.
    pub struct Uint256([u8; 32], reversed = true);
}

impl_hash_type! {
    /// Single SHA-256 digest (forward byte order).
    pub struct Sha256([u8; 32], reversed = false);
}

impl_hash_type! {
    /// Double SHA-256 digest (`SHA256(SHA256(x))`), displayed in reversed hex.
    pub struct Sha256d([u8; 32], reversed = true);
}

impl_hash_type! {
    /// `RIPEMD160(SHA256(x))` 20-byte digest (forward byte order).
    pub struct Hash160([u8; 20], reversed = false);
}

impl_hash_type! {
    /// Firo block header hash (`SHA256d` of serialized header), displayed in reversed hex.
    pub struct BlockHash([u8; 32], reversed = true);
}

impl_hash_type! {
    /// Firo transaction ID (`SHA256d` of non-witness serialized transaction), displayed in reversed hex.
    pub struct Txid([u8; 32], reversed = true);
}

impl_hash_type! {
    /// Firo witness transaction ID (`SHA256d` of full serialized transaction), displayed in reversed hex.
    pub struct Wtxid([u8; 32], reversed = true);
}

impl_hash_type! {
    /// Transaction merkle tree root hash, displayed in reversed hex.
    pub struct MerkleRoot([u8; 32], reversed = true);
}

impl_hash_type! {
    /// `FiroPoW` / `ProgPoW` 256-bit mix hash, displayed in reversed hex.
    pub struct MixHash([u8; 32], reversed = true);
}

impl_hash_type! {
    /// 20-byte hash of a public key (`Hash160(pubkey)`), used in P2PKH and Exchange addresses.
    pub struct PubkeyHash([u8; 20], reversed = false);
}

impl_hash_type! {
    /// 20-byte hash of a redeem script (`Hash160(script)`), used in P2SH addresses.
    pub struct ScriptHash([u8; 20], reversed = false);
}

/// Computes `SHA256(data)`.
pub fn sha256(data: &[u8]) -> Sha256 {
    let mut engine = Sha256Engine::new();
    engine.input(data);
    engine.finalize()
}

/// Computes `SHA256(SHA256(data))`.
pub fn sha256d(data: &[u8]) -> Sha256d {
    let mut engine = Sha256dEngine::new();
    engine.input(data);
    engine.finalize()
}

/// Computes `RIPEMD160(SHA256(data))`.
pub fn hash160(data: &[u8]) -> Hash160 {
    let mut engine = Hash160Engine::new();
    engine.input(data);
    engine.finalize()
}

impl Sha256 {
    /// Computes the SHA-256 hash of `data`.
    #[inline]
    pub fn hash(data: &[u8]) -> Self {
        sha256(data)
    }

    /// Creates a streaming SHA-256 hash engine.
    #[inline]
    pub fn engine() -> Sha256Engine {
        Sha256Engine::new()
    }
}

impl Sha256d {
    /// Computes the double SHA-256 hash of `data`.
    #[inline]
    pub fn hash(data: &[u8]) -> Self {
        sha256d(data)
    }

    /// Creates a streaming double SHA-256 hash engine.
    #[inline]
    pub fn engine() -> Sha256dEngine {
        Sha256dEngine::new()
    }
}

impl Hash160 {
    /// Computes `RIPEMD160(SHA256(data))`.
    #[inline]
    pub fn hash(data: &[u8]) -> Self {
        hash160(data)
    }

    /// Creates a streaming `Hash160` engine.
    #[inline]
    pub fn engine() -> Hash160Engine {
        Hash160Engine::new()
    }
}

impl PubkeyHash {
    /// Hashes a serialized public key into a `PubkeyHash`.
    #[inline]
    pub fn hash(pubkey_bytes: &[u8]) -> Self {
        Self(hash160(pubkey_bytes).0)
    }
}

impl ScriptHash {
    /// Hashes a serialized redeem script into a `ScriptHash`.
    #[inline]
    pub fn hash(script_bytes: &[u8]) -> Self {
        Self(hash160(script_bytes).0)
    }
}

impl From<Sha256d> for BlockHash {
    #[inline]
    fn from(h: Sha256d) -> Self {
        Self(h.0)
    }
}

impl From<Sha256d> for Txid {
    #[inline]
    fn from(h: Sha256d) -> Self {
        Self(h.0)
    }
}

impl From<Sha256d> for Wtxid {
    #[inline]
    fn from(h: Sha256d) -> Self {
        Self(h.0)
    }
}

impl From<Sha256d> for MerkleRoot {
    #[inline]
    fn from(h: Sha256d) -> Self {
        Self(h.0)
    }
}

impl From<Sha256d> for Uint256 {
    #[inline]
    fn from(h: Sha256d) -> Self {
        Self(h.0)
    }
}

impl From<Txid> for MerkleRoot {
    #[inline]
    fn from(txid: Txid) -> Self {
        Self(txid.0)
    }
}

impl From<Hash160> for PubkeyHash {
    #[inline]
    fn from(h: Hash160) -> Self {
        Self(h.0)
    }
}

impl From<Hash160> for ScriptHash {
    #[inline]
    fn from(h: Hash160) -> Self {
        Self(h.0)
    }
}

/// Streaming single SHA-256 hash engine.
#[derive(Clone, Default)]
pub struct Sha256Engine(Sha2_256);

impl Sha256Engine {
    /// Creates a new SHA-256 engine.
    #[inline]
    pub fn new() -> Self {
        Self(Sha2_256::new())
    }

    /// Feeds bytes into the hash state.
    #[inline]
    pub fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns the 32-byte digest.
    #[inline]
    pub fn finalize(self) -> Sha256 {
        let out: [u8; 32] = self.0.finalize().into();
        Sha256(out)
    }
}

/// Streaming double SHA-256 hash engine.
#[derive(Clone, Default)]
pub struct Sha256dEngine(Sha2_256);

impl Sha256dEngine {
    /// Creates a new double SHA-256 engine.
    #[inline]
    pub fn new() -> Self {
        Self(Sha2_256::new())
    }

    /// Feeds bytes into the hash state.
    #[inline]
    pub fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns `SHA256(SHA256(input))`.
    #[inline]
    pub fn finalize(self) -> Sha256d {
        let first = self.0.finalize();
        let second: [u8; 32] = Sha2_256::digest(first).into();
        Sha256d(second)
    }
}

/// Streaming `RIPEMD160(SHA256(x))` hash engine.
#[derive(Clone, Default)]
pub struct Hash160Engine(Sha2_256);

impl Hash160Engine {
    /// Creates a new `Hash160` engine.
    #[inline]
    pub fn new() -> Self {
        Self(Sha2_256::new())
    }

    /// Feeds bytes into the hash state.
    #[inline]
    pub fn input(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finalizes and returns `RIPEMD160(SHA256(input))`.
    #[inline]
    pub fn finalize(self) -> Hash160 {
        let first = self.0.finalize();
        let second: [u8; 20] = Ripemd160::digest(first).into();
        Hash160(second)
    }
}

#[cfg(feature = "std")]
impl std::io::Write for Sha256Engine {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.input(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "std")]
impl std::io::Write for Sha256dEngine {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.input(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "std")]
impl std::io::Write for Hash160Engine {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.input(buf);
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn sha256_known_vector() {
        let h = sha256(b"abc");
        assert_eq!(
            h.to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let parsed: Sha256 = h.to_string().parse().unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn sha256d_reversed_display() {
        // Double SHA-256 of empty input:
        // forward: 5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456
        // reversed (Bitcoin/Firo uint256 display): 56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d
        let h = sha256d(b"");
        assert_eq!(h.as_bytes()[0], 0x5d);
        assert_eq!(h.as_bytes()[31], 0x56);
        assert_eq!(
            h.to_string(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d"
        );
        let parsed: Sha256d = h.to_string().parse().unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn hash160_known_vector() {
        // Hash160 (RIPEMD-160(SHA-256(""))) of empty input
        let h = hash160(b"");
        assert_eq!(h.to_string(), "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb");
        let parsed: Hash160 = h.to_string().parse().unwrap();
        assert_eq!(parsed, h);
    }

    #[test]
    fn block_hash_0x_prefix_and_roundtrip() {
        let s = "0x4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233";
        let bh: BlockHash = s.parse().unwrap();
        assert_eq!(bh.as_bytes()[0], 0x33);
        assert_eq!(bh.as_bytes()[31], 0x43);
        assert_eq!(
            bh.to_string(),
            "4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233"
        );
    }

    #[test]
    fn hex_errors() {
        assert_eq!(
            "abcd".parse::<BlockHash>(),
            Err(HexError::InvalidLength {
                expected: 64,
                got: 4
            })
        );
        let mut bad = [b'0'; 64];
        bad[5] = b'z';
        let bad_str = core::str::from_utf8(&bad).unwrap();
        assert_eq!(
            bad_str.parse::<BlockHash>(),
            Err(HexError::InvalidChar {
                index: 5,
                byte: b'z'
            })
        );
    }
}
