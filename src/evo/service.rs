//! Network endpoint (`CService`) and dynamic bitset (`DYNBITSET`) codecs used
//! by Firo Evolution and LLMQ messages.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::primitives::encoding::{CompactSize, Decodable, Encodable, EncodeError, Read, Write};

/// IPv4-mapped IPv6 prefix (`::ffff:0:0/96`).
const IPV4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// Maximum number of bits permitted when decoding a [`DynBitSet`] (well above
/// the largest Firo LLMQ quorum size of 400).
pub const MAX_DYNBITSET_BITS: usize = 4_096;

/// 18-byte Firo/Bitcoin network endpoint (`CService`: 16-byte IPv6/IPv4-mapped IP + big-endian `u16` port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ServiceAddr {
    /// 16-byte network-order IPv6 address (IPv4 addresses use `::ffff:a.b.c.d`).
    pub ip: [u8; 16],
    /// TCP port (serialized big-endian on the wire).
    pub port: u16,
}

impl ServiceAddr {
    /// Null / unspecified service address (`[::]:0`).
    pub const NULL: Self = Self {
        ip: [0u8; 16],
        port: 0,
    };

    /// Creates a [`ServiceAddr`] from an IPv4 address and TCP port.
    #[inline]
    pub const fn from_ipv4(ip: Ipv4Addr, port: u16) -> Self {
        let octets = ip.octets();
        let mut raw = [0u8; 16];
        raw[10] = 0xff;
        raw[11] = 0xff;
        raw[12] = octets[0];
        raw[13] = octets[1];
        raw[14] = octets[2];
        raw[15] = octets[3];
        Self { ip: raw, port }
    }

    /// Creates a [`ServiceAddr`] from an IPv6 address and TCP port.
    #[inline]
    pub const fn from_ipv6(ip: Ipv6Addr, port: u16) -> Self {
        Self {
            ip: ip.octets(),
            port,
        }
    }

    /// Converts to a standard [`SocketAddr`].
    pub fn to_socket_addr(self) -> SocketAddr {
        if self.ip[..12] == IPV4_MAPPED_PREFIX {
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(self.ip[12], self.ip[13], self.ip[14], self.ip[15]),
                self.port,
            ))
        } else {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(self.ip), self.port, 0, 0))
        }
    }

    /// Returns `true` if IP and port are all zeros.
    #[inline]
    pub fn is_null(&self) -> bool {
        self.ip == [0u8; 16] && self.port == 0
    }
}

impl From<SocketAddr> for ServiceAddr {
    fn from(addr: SocketAddr) -> Self {
        match addr {
            SocketAddr::V4(v4) => Self::from_ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => Self::from_ipv6(*v6.ip(), v6.port()),
        }
    }
}

impl fmt::Display for ServiceAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_socket_addr())
    }
}

impl Encodable for ServiceAddr {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        writer.write_all(&self.ip)?;
        writer.write_all(&self.port.to_be_bytes())?;
        Ok(18)
    }
}

impl Decodable for ServiceAddr {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let mut ip = [0u8; 16];
        reader.read_exact(&mut ip)?;
        let mut port_be = [0u8; 2];
        reader.read_exact(&mut port_be)?;
        Ok(Self {
            ip,
            port: u16::from_be_bytes(port_be),
        })
    }
}

/// Dynamic bitset matching Dash/Firo Core `DYNBITSET(std::vector<bool>)`:
/// `CompactSize(num_bits)` followed by `ceil(num_bits / 8)` bytes with LSB-first bit order.
///
/// Internally stored as packed bytes (`ceil(bit_len / 8)`) so wire encoding and
/// decoding require zero temporary buffers and avoid 8× `Vec<bool>` memory amplification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynBitSet {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl DynBitSet {
    /// Creates a new bitset from a `Vec<bool>`.
    pub fn new(bits: Vec<bool>) -> Self {
        let bit_len = bits.len();
        let mut bytes = vec![0u8; bit_len.div_ceil(8)];
        for (i, bit) in bits.into_iter().enumerate() {
            if bit {
                bytes[i / 8] |= 1u8 << (i % 8);
            }
        }
        Self { bytes, bit_len }
    }

    /// Creates a zero-initialized bitset of `bit_len` bits.
    pub fn zeros(bit_len: usize) -> Self {
        Self {
            bytes: vec![0u8; bit_len.div_ceil(8)],
            bit_len,
        }
    }

    /// Returns the number of bits in the bitset.
    #[inline]
    pub const fn len(&self) -> usize {
        self.bit_len
    }

    /// Returns `true` if the bitset has zero length.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.bit_len == 0
    }

    /// Returns the value of the bit at `index`, or `false` if out of bounds.
    #[inline]
    pub fn get(&self, index: usize) -> bool {
        if index >= self.bit_len {
            return false;
        }
        (self.bytes[index / 8] >> (index % 8)) & 1 != 0
    }

    /// Sets the bit at `index` if `index < self.len()`.
    #[inline]
    pub fn set(&mut self, index: usize, value: bool) {
        if index >= self.bit_len {
            return;
        }
        if value {
            self.bytes[index / 8] |= 1u8 << (index % 8);
        } else {
            self.bytes[index / 8] &= !(1u8 << (index % 8));
        }
    }

    /// Iterates over all bits in LSB-first order.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = bool> + '_ {
        (0..self.bit_len).map(|i| (self.bytes[i / 8] >> (i % 8)) & 1 != 0)
    }

    /// Returns `true` if any bit in `start..self.len()` is set.
    #[inline]
    pub fn any_set_from(&self, start: usize) -> bool {
        if start >= self.bit_len {
            return false;
        }
        let first_byte = start / 8;
        let first_mask = !((1u8 << (start % 8)) - 1);
        if (self.bytes[first_byte] & first_mask) != 0 {
            return true;
        }
        self.bytes[first_byte + 1..].iter().any(|&b| b != 0)
    }

    /// Expands the bitset into a `Vec<bool>`.
    pub fn to_vec(&self) -> Vec<bool> {
        self.iter().collect()
    }

    /// Returns the underlying packed LSB-first byte slice.
    #[inline]
    pub fn as_packed_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Counts how many bits are set to `true`.
    #[inline]
    pub fn count_ones(&self) -> usize {
        self.bytes.iter().map(|b| b.count_ones() as usize).sum()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DynBitSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_vec().serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DynBitSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bits = Vec::<bool>::deserialize(deserializer)?;
        if bits.len() > MAX_DYNBITSET_BITS {
            return Err(serde::de::Error::custom(
                "DynBitSet exceeds MAX_DYNBITSET_BITS",
            ));
        }
        Ok(Self::new(bits))
    }
}

impl Encodable for DynBitSet {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = CompactSize(self.bit_len as u64).consensus_encode(writer)?;
        writer.write_all(&self.bytes)?;
        n += self.bytes.len();
        Ok(n)
    }
}

impl Decodable for DynBitSet {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let raw_bit_count = CompactSize::consensus_decode(reader)?.0;
        if raw_bit_count > MAX_DYNBITSET_BITS as u64 {
            return Err(EncodeError::OversizedVector { len: raw_bit_count });
        }
        let bit_len = raw_bit_count as usize;
        let byte_len = bit_len.div_ceil(8);
        let bytes = reader.read_vec(byte_len)?;

        // Reject non-zero trailing padding bits for canonical consensus decoding.
        let rem = bit_len % 8;
        if rem != 0 {
            let mask = !((1u8 << rem) - 1);
            if (bytes[byte_len - 1] & mask) != 0 {
                return Err(EncodeError::InvalidData(
                    "non-zero padding bits in DYNBITSET",
                ));
            }
        }

        Ok(Self { bytes, bit_len })
    }
}

#[cfg(test)]
mod tests {
    use crate::primitives::{deserialize, serialize};

    use super::*;

    #[test]
    fn service_addr_and_dynbitset_roundtrip() {
        let svc = ServiceAddr::from_ipv4(Ipv4Addr::LOCALHOST, 8168);
        let raw = serialize(&svc);
        assert_eq!(raw.len(), 18);
        assert_eq!(&raw[16..18], &8168u16.to_be_bytes());
        assert_eq!(deserialize::<ServiceAddr>(&raw).unwrap(), svc);

        let bs = DynBitSet::new(vec![
            true, false, true, true, false, false, false, false, true,
        ]);
        let raw_bs = serialize(&bs);
        assert_eq!(raw_bs, vec![9, 0b0000_1101, 0b0000_0001]);
        assert_eq!(deserialize::<DynBitSet>(&raw_bs).unwrap(), bs);
    }
}
