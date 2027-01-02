//! Consensus wire serialization matching Firo Core's `CDataStream` format.
//!
//! Operates in `no_std + alloc` environments using lightweight [`Read`] and
//! [`Write`] traits so hashing and encoding require zero allocations when
//! streaming directly into a hash engine.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::hashes::{
    BlockHash, Hash160, MerkleRoot, MixHash, PubkeyHash, ScriptHash, Sha256, Sha256d,
    Sha256dEngine, Txid, Uint256, Wtxid,
};

/// Maximum vector/byte-slice allocation permitted during consensus decoding (32 MiB).
pub const MAX_VEC_SIZE: usize = 32 * 1024 * 1024;

/// Errors produced during consensus serialization or deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// Reached end of input before reading the expected number of bytes.
    UnexpectedEof,
    /// `CompactSize` integer was not minimally encoded.
    NonMinimalCompactSize,
    /// Decoded collection length exceeds the enforced maximum limit.
    OversizedVector {
        /// Declared element or byte count.
        len: u64,
    },
    /// Invalid UTF-8 string bytes.
    InvalidUtf8,
    /// Invalid transaction flag byte during witness deserialization.
    UnknownTransactionFlags(u8),
    /// Trailing unconsumed bytes remained after full decode.
    TrailingBytes(usize),
    /// Invalid or unrecognized enum discriminant or field value.
    InvalidData(&'static str),
    /// Underlying I/O write/read failure (when using `std::io` adapters).
    #[cfg(feature = "std")]
    Io(String),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of input"),
            Self::NonMinimalCompactSize => write!(f, "non-minimal CompactSize encoding"),
            Self::OversizedVector { len } => {
                write!(
                    f,
                    "decoded vector length {len} exceeds maximum allowed limit"
                )
            }
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 string"),
            Self::UnknownTransactionFlags(flags) => {
                write!(f, "unknown transaction witness flags: 0x{flags:02x}")
            }
            Self::TrailingBytes(n) => write!(f, "{n} unexpected trailing bytes after decode"),
            Self::InvalidData(msg) => write!(f, "invalid consensus data: {msg}"),
            #[cfg(feature = "std")]
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// Minimal `no_std` byte reader for consensus deserialization.
pub trait Read {
    /// Reads exactly `buf.len()` bytes or returns an error.
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), EncodeError>;

    /// Returns an exact upper bound on unread bytes remaining in the input when known
    /// (such as for in-memory `&[u8]` slices), or `None` for unbounded streaming readers.
    #[inline]
    fn remaining_hint(&self) -> Option<usize> {
        None
    }

    /// Reads exactly `len` bytes into a `Vec<u8>`, growing in bounded chunks for streaming
    /// readers or copying directly in a single allocation for in-memory slices.
    fn read_vec(&mut self, len: usize) -> Result<Vec<u8>, EncodeError> {
        const CHUNK_SIZE: usize = 64 * 1024;
        if let Some(rem) = self.remaining_hint()
            && rem < len
        {
            return Err(EncodeError::UnexpectedEof);
        }
        let mut buf = Vec::with_capacity(len.min(CHUNK_SIZE));
        while buf.len() < len {
            let step = (len - buf.len()).min(CHUNK_SIZE);
            let old_len = buf.len();
            buf.resize(old_len + step, 0);
            self.read_exact(&mut buf[old_len..old_len + step])?;
        }
        Ok(buf)
    }
}

/// Reader wrapper enforcing a cumulative byte-read budget (such as [`MAX_VEC_SIZE`])
/// across an entire decoded consensus object (`Transaction` or `Block`).
pub(crate) struct LimitedReader<'a, R: Read + ?Sized> {
    inner: &'a mut R,
    limit: usize,
    consumed: usize,
}

impl<'a, R: Read + ?Sized> LimitedReader<'a, R> {
    #[inline]
    pub(crate) const fn new(inner: &'a mut R, limit: usize) -> Self {
        Self {
            inner,
            limit,
            consumed: 0,
        }
    }

    #[inline]
    fn charge(&mut self, bytes: usize) -> Result<(), EncodeError> {
        let next = self.consumed.saturating_add(bytes);
        if next > self.limit {
            return Err(EncodeError::OversizedVector { len: next as u64 });
        }
        self.consumed = next;
        Ok(())
    }
}

impl<R: Read + ?Sized> Read for LimitedReader<'_, R> {
    #[inline]
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), EncodeError> {
        self.charge(buf.len())?;
        self.inner.read_exact(buf)
    }

    #[inline]
    fn remaining_hint(&self) -> Option<usize> {
        let rem_budget = self.limit.saturating_sub(self.consumed);
        self.inner.remaining_hint().map(|r| r.min(rem_budget))
    }

    #[inline]
    fn read_vec(&mut self, len: usize) -> Result<Vec<u8>, EncodeError> {
        self.charge(len)?;
        self.inner.read_vec(len)
    }
}

/// Minimal `no_std` byte writer for consensus serialization.
pub trait Write {
    /// Writes all bytes in `buf`.
    fn write_all(&mut self, buf: &[u8]) -> Result<(), EncodeError>;
}

impl Read for &[u8] {
    #[inline]
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), EncodeError> {
        if self.len() < buf.len() {
            return Err(EncodeError::UnexpectedEof);
        }
        let (head, tail) = self.split_at(buf.len());
        buf.copy_from_slice(head);
        *self = tail;
        Ok(())
    }

    #[inline]
    fn remaining_hint(&self) -> Option<usize> {
        Some(self.len())
    }

    #[inline]
    fn read_vec(&mut self, len: usize) -> Result<Vec<u8>, EncodeError> {
        if self.len() < len {
            return Err(EncodeError::UnexpectedEof);
        }
        let (head, tail) = self.split_at(len);
        *self = tail;
        Ok(head.to_vec())
    }
}

impl Write for Vec<u8> {
    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        self.extend_from_slice(buf);
        Ok(())
    }
}

impl Write for Sha256dEngine {
    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        self.input(buf);
        Ok(())
    }
}

/// Counter-only writer that computes serialized byte length without allocating.
#[derive(Debug, Default, Clone, Copy)]
pub struct ByteCounter(pub usize);

impl Write for ByteCounter {
    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(())
    }
}

/// Adapter wrapping any `std::io::Read` or `std::io::Write` for use with
/// consensus encoding traits.
#[cfg(feature = "std")]
pub struct IoAdapter<T>(pub T);

#[cfg(feature = "std")]
impl<R: std::io::Read> Read for IoAdapter<R> {
    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), EncodeError> {
        self.0.read_exact(buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                EncodeError::UnexpectedEof
            } else {
                EncodeError::Io(alloc::format!("{e}"))
            }
        })
    }
}

#[cfg(feature = "std")]
impl<W: std::io::Write> Write for IoAdapter<W> {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        self.0
            .write_all(buf)
            .map_err(|e| EncodeError::Io(alloc::format!("{e}")))
    }
}

/// Trait for types that can be encoded in Firo's consensus wire format.
pub trait Encodable {
    /// Writes the consensus-serialized representation to `writer`.
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError>;
}

/// Trait for types that can be decoded from Firo's consensus wire format.
pub trait Decodable: Sized {
    /// Reads the consensus-serialized representation from `reader`.
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError>;
}

/// Encodes `value` into a newly allocated `Vec<u8>`, returning any [`EncodeError`].
///
/// Prefer this over [`serialize`] for fallible [`Encodable`] types such as
/// [`MtpHashData`](crate::primitives::MtpHashData) or complex consensus structures.
pub fn try_serialize<T: Encodable + ?Sized>(value: &T) -> Result<Vec<u8>, EncodeError> {
    let cap = try_serialized_size(value)?;
    let mut buf = Vec::with_capacity(cap);
    value.consensus_encode(&mut buf)?;
    Ok(buf)
}

/// Encodes `value` into a newly allocated `Vec<u8>`.
///
/// Discards any [`EncodeError`] returned by `consensus_encode`; use [`try_serialize`]
/// when encoding fallible types.
pub fn serialize<T: Encodable + ?Sized>(value: &T) -> Vec<u8> {
    let cap = serialized_size(value);
    let mut buf = Vec::with_capacity(cap);
    let _ = value.consensus_encode(&mut buf);
    buf
}

/// Decodes a value from `bytes`, failing if unconsumed trailing bytes remain.
pub fn deserialize<T: Decodable>(bytes: &[u8]) -> Result<T, EncodeError> {
    let mut cursor = bytes;
    let value = T::consensus_decode(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(EncodeError::TrailingBytes(cursor.len()));
    }
    Ok(value)
}

/// Decodes a value from the start of `bytes`, returning both the value and
/// the number of bytes consumed.
pub fn deserialize_partial<T: Decodable>(bytes: &[u8]) -> Result<(T, usize), EncodeError> {
    let start_len = bytes.len();
    let mut cursor = bytes;
    let value = T::consensus_decode(&mut cursor)?;
    Ok((value, start_len - cursor.len()))
}

/// Computes `SHA256d` over the consensus serialization of `value` without
/// allocating an intermediate buffer, returning any [`EncodeError`].
pub fn try_serialize_hash<T: Encodable + ?Sized>(value: &T) -> Result<Sha256d, EncodeError> {
    let mut engine = Sha256dEngine::new();
    value.consensus_encode(&mut engine)?;
    Ok(engine.finalize())
}

/// Computes `SHA256d` over the consensus serialization of `value` without
/// allocating an intermediate buffer.
///
/// Discards any [`EncodeError`] returned by `consensus_encode`; use [`try_serialize_hash`]
/// when hashing fallible types.
pub fn serialize_hash<T: Encodable + ?Sized>(value: &T) -> Sha256d {
    let mut engine = Sha256dEngine::new();
    let _ = value.consensus_encode(&mut engine);
    engine.finalize()
}

/// Returns the consensus-serialized byte size of `value`, propagating any [`EncodeError`].
pub fn try_serialized_size<T: Encodable + ?Sized>(value: &T) -> Result<usize, EncodeError> {
    let mut counter = ByteCounter(0);
    value.consensus_encode(&mut counter)?;
    Ok(counter.0)
}

/// Returns the consensus-serialized byte size of `value`.
///
/// Discards any [`EncodeError`] returned by `consensus_encode`; use [`try_serialized_size`]
/// when measuring fallible types.
pub fn serialized_size<T: Encodable + ?Sized>(value: &T) -> usize {
    let mut counter = ByteCounter(0);
    let _ = value.consensus_encode(&mut counter);
    counter.0
}

/// Variable-length unsigned integer (`CompactSize` in Bitcoin/Firo Core).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CompactSize(pub u64);

impl CompactSize {
    /// Returns the encoded byte length of this `CompactSize` value.
    #[inline]
    pub const fn encoded_len(self) -> usize {
        match self.0 {
            0..=0xfc => 1,
            0xfd..=0xffff => 3,
            0x1_0000..=0xffff_ffff => 5,
            _ => 9,
        }
    }
}

impl Encodable for CompactSize {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        match self.0 {
            0..=0xfc => {
                writer.write_all(&[self.0 as u8])?;
                Ok(1)
            }
            0xfd..=0xffff => {
                writer.write_all(&[0xfd])?;
                writer.write_all(&(self.0 as u16).to_le_bytes())?;
                Ok(3)
            }
            0x1_0000..=0xffff_ffff => {
                writer.write_all(&[0xfe])?;
                writer.write_all(&(self.0 as u32).to_le_bytes())?;
                Ok(5)
            }
            v => {
                writer.write_all(&[0xff])?;
                writer.write_all(&v.to_le_bytes())?;
                Ok(9)
            }
        }
    }
}

impl Decodable for CompactSize {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let first = u8::consensus_decode(reader)?;
        match first {
            0..=0xfc => Ok(Self(u64::from(first))),
            0xfd => {
                let v = u16::consensus_decode(reader)?;
                if v < 0xfd {
                    return Err(EncodeError::NonMinimalCompactSize);
                }
                Ok(Self(u64::from(v)))
            }
            0xfe => {
                let v = u32::consensus_decode(reader)?;
                if v < 0x1_0000 {
                    return Err(EncodeError::NonMinimalCompactSize);
                }
                Ok(Self(u64::from(v)))
            }
            0xff => {
                let v = u64::consensus_decode(reader)?;
                if v < 0x1_0000_0000 {
                    return Err(EncodeError::NonMinimalCompactSize);
                }
                Ok(Self(v))
            }
        }
    }
}

macro_rules! impl_int_codec {
    ($($ty:ty),* $(,)?) => {
        $(
            impl Encodable for $ty {
                #[inline]
                fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
                    let bytes = self.to_le_bytes();
                    writer.write_all(&bytes)?;
                    Ok(bytes.len())
                }
            }

            impl Decodable for $ty {
                #[inline]
                fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
                    let mut buf = [0u8; core::mem::size_of::<$ty>()];
                    reader.read_exact(&mut buf)?;
                    Ok(Self::from_le_bytes(buf))
                }
            }
        )*
    };
}

impl_int_codec!(u8, u16, u32, u64, i8, i16, i32, i64);

impl Encodable for bool {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        u8::from(*self).consensus_encode(writer)
    }
}

impl Decodable for bool {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        match u8::consensus_decode(reader)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(EncodeError::InvalidData("boolean byte must be 0 or 1")),
        }
    }
}

impl<const N: usize> Encodable for [u8; N] {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        writer.write_all(self)?;
        Ok(N)
    }
}

impl<const N: usize> Decodable for [u8; N] {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let mut buf = [0u8; N];
        reader.read_exact(&mut buf)?;
        Ok(buf)
    }
}

/// Encodes a byte slice prefixed by its `CompactSize` length.
pub fn encode_bytes<W: Write + ?Sized>(bytes: &[u8], writer: &mut W) -> Result<usize, EncodeError> {
    let mut len = CompactSize(bytes.len() as u64).consensus_encode(writer)?;
    writer.write_all(bytes)?;
    len += bytes.len();
    Ok(len)
}

/// Decodes a `CompactSize`-prefixed byte vector bounded by `max_len` (at most [`MAX_VEC_SIZE`]).
pub fn decode_bytes_bounded<R: Read + ?Sized>(
    reader: &mut R,
    max_len: usize,
) -> Result<Vec<u8>, EncodeError> {
    let cap_limit = max_len.min(MAX_VEC_SIZE);
    let len = CompactSize::consensus_decode(reader)?.0;
    if len > cap_limit as u64 {
        return Err(EncodeError::OversizedVector { len });
    }
    reader.read_vec(len as usize)
}

/// Decodes a `CompactSize`-prefixed byte vector with [`MAX_VEC_SIZE`] bounds check.
pub fn decode_bytes<R: Read + ?Sized>(reader: &mut R) -> Result<Vec<u8>, EncodeError> {
    decode_bytes_bounded(reader, MAX_VEC_SIZE)
}

impl Encodable for Vec<u8> {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        encode_bytes(self, writer)
    }
}

impl Decodable for Vec<u8> {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        decode_bytes(reader)
    }
}

impl Encodable for String {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        encode_bytes(self.as_bytes(), writer)
    }
}

impl Decodable for String {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let bytes = decode_bytes(reader)?;
        Self::from_utf8(bytes).map_err(|_| EncodeError::InvalidUtf8)
    }
}

/// Encodes a slice of `Encodable` items prefixed by its `CompactSize` count.
pub fn encode_vec<T: Encodable, W: Write + ?Sized>(
    items: &[T],
    writer: &mut W,
) -> Result<usize, EncodeError> {
    let mut written = CompactSize(items.len() as u64).consensus_encode(writer)?;
    for item in items {
        written += item.consensus_encode(writer)?;
    }
    Ok(written)
}

/// Decodes a `CompactSize`-prefixed vector of `Decodable` items, bounding the
/// backing `Vec<T>` allocation to [`MAX_VEC_SIZE`] bytes.
pub fn decode_vec<T: Decodable, R: Read + ?Sized>(reader: &mut R) -> Result<Vec<T>, EncodeError> {
    const STEP: usize = 1024;

    let count = CompactSize::consensus_decode(reader)?.0;
    let max_items = (MAX_VEC_SIZE / core::mem::size_of::<T>().max(1)) as u64;
    if count > max_items {
        return Err(EncodeError::OversizedVector { len: count });
    }
    let total = count as usize;
    let initial_cap = reader
        .remaining_hint()
        .map_or_else(|| total.min(STEP), |rem| total.min(STEP).min(rem));
    let mut items = Vec::with_capacity(initial_cap);
    for _ in 0..total {
        let item = T::consensus_decode(reader)?;
        if items.len() == items.capacity() {
            let remaining = total - items.len();
            items.reserve_exact(remaining.min(items.capacity().max(STEP)));
        }
        items.push(item);
    }
    Ok(items)
}

macro_rules! impl_hash_codec {
    ($($ty:ty),* $(,)?) => {
        $(
            impl Encodable for $ty {
                #[inline]
                fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
                    writer.write_all(self.as_bytes())?;
                    Ok(<$ty>::LEN)
                }
            }

            impl Decodable for $ty {
                #[inline]
                fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
                    let mut buf = [0u8; <$ty>::LEN];
                    reader.read_exact(&mut buf)?;
                    Ok(Self::from_bytes(buf))
                }
            }
        )*
    };
}

impl_hash_codec!(
    Uint256, Sha256, Sha256d, Hash160, BlockHash, Txid, Wtxid, MerkleRoot, MixHash, PubkeyHash,
    ScriptHash,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_size_boundaries() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (0xfc, &[0xfc]),
            (0xfd, &[0xfd, 0xfd, 0x00]),
            (0xffff, &[0xfd, 0xff, 0xff]),
            (0x1_0000, &[0xfe, 0x00, 0x00, 0x01, 0x00]),
            (0xffff_ffff, &[0xfe, 0xff, 0xff, 0xff, 0xff]),
            (
                0x1_0000_0000,
                &[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
            ),
        ];
        for &(val, expected) in cases {
            let encoded = serialize(&CompactSize(val));
            assert_eq!(encoded.as_slice(), expected);
            assert_eq!(CompactSize(val).encoded_len(), expected.len());
            let decoded: CompactSize = deserialize(expected).unwrap();
            assert_eq!(decoded.0, val);
        }
    }

    #[test]
    fn rejects_non_minimal_compact_size() {
        assert_eq!(
            deserialize::<CompactSize>(&[0xfd, 0xfc, 0x00]),
            Err(EncodeError::NonMinimalCompactSize)
        );
        assert_eq!(
            deserialize::<CompactSize>(&[0xfe, 0xff, 0xff, 0x00, 0x00]),
            Err(EncodeError::NonMinimalCompactSize)
        );
        assert_eq!(
            deserialize::<CompactSize>(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]),
            Err(EncodeError::NonMinimalCompactSize)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert_eq!(
            deserialize::<u32>(&[1, 2, 3, 4, 5]),
            Err(EncodeError::TrailingBytes(1))
        );
    }

    #[test]
    fn decode_bytes_chunks_reads_without_upfront_allocation() {
        struct TrackingReader<'a> {
            inner: &'a [u8],
            max_read_len: usize,
        }
        impl Read for TrackingReader<'_> {
            fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), EncodeError> {
                self.max_read_len = self.max_read_len.max(buf.len());
                self.inner.read_exact(buf)
            }
        }

        // 5-byte truncated CompactSize(MAX_VEC_SIZE = 32 MiB)
        let truncated = [0xfe, 0x00, 0x00, 0x00, 0x02];
        let mut reader = TrackingReader {
            inner: &truncated,
            max_read_len: 0,
        };
        assert_eq!(decode_bytes(&mut reader), Err(EncodeError::UnexpectedEof));
        assert!(
            reader.max_read_len <= 64 * 1024,
            "decode_bytes requested {} bytes upfront (expected <= 65536)",
            reader.max_read_len
        );

        // Multi-chunk round-trip (> 64 KiB)
        let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let encoded = serialize(&payload);
        let mut reader2 = TrackingReader {
            inner: &encoded,
            max_read_len: 0,
        };
        let decoded = decode_bytes(&mut reader2).unwrap();
        assert_eq!(decoded, payload);
        assert!(reader2.max_read_len <= 64 * 1024);
    }

    #[test]
    fn decode_vec_bounds_total_backing_bytes() {
        // 32-byte items: max_items = MAX_VEC_SIZE / 32 = 1_048_576.
        // CompactSize(1_048_577) must be rejected before reading items.
        let oversized = serialize(&CompactSize((MAX_VEC_SIZE / 32 + 1) as u64));
        let mut cursor = oversized.as_slice();
        let err = decode_vec::<[u8; 32], _>(&mut cursor).unwrap_err();
        assert_eq!(
            err,
            EncodeError::OversizedVector {
                len: (MAX_VEC_SIZE / 32 + 1) as u64
            }
        );
        let msg = alloc::format!("{err}");
        assert!(msg.contains("1048577"));
        assert!(!msg.contains(&alloc::format!("{MAX_VEC_SIZE}")));
    }
}
