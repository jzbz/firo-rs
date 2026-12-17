//! Network endpoint (`CService`) and dynamic bitset (`DYNBITSET`) codecs used
//! by Firo Evolution and LLMQ messages.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use firo_primitives::encoding::{CompactSize, Decodable, Encodable, EncodeError, Read, Write};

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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DynBitSet(pub Vec<bool>);

impl DynBitSet {
    /// Creates a new bitset from a `Vec<bool>`.
    #[inline]
    pub const fn new(bits: Vec<bool>) -> Self {
        Self(bits)
    }

    /// Returns the number of bits in the bitset.
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the bitset has zero length.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Counts how many bits are set to `true`.
    #[inline]
    pub fn count_ones(&self) -> usize {
        self.0.iter().filter(|&&b| b).count()
    }
}

impl Encodable for DynBitSet {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let bit_count = self.0.len();
        let mut n = CompactSize(bit_count as u64).consensus_encode(writer)?;
        let byte_len = bit_count.div_ceil(8);
        let mut packed = vec![0u8; byte_len];
        for (i, &bit) in self.0.iter().enumerate() {
            if bit {
                packed[i / 8] |= 1u8 << (i % 8);
            }
        }
        writer.write_all(&packed)?;
        n += byte_len;
        Ok(n)
    }
}

impl Decodable for DynBitSet {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let raw_bit_count = CompactSize::consensus_decode(reader)?.0;
        if raw_bit_count > MAX_DYNBITSET_BITS as u64 {
            return Err(EncodeError::OversizedVector { len: raw_bit_count });
        }
        let bit_count = raw_bit_count as usize;
        let byte_len = bit_count.div_ceil(8);
        let mut packed = vec![0u8; byte_len];
        reader.read_exact(&mut packed)?;

        // Reject non-zero trailing padding bits for canonical consensus decoding.
        let rem = bit_count % 8;
        if rem != 0 {
            let mask = !((1u8 << rem) - 1);
            if (packed[byte_len - 1] & mask) != 0 {
                return Err(EncodeError::InvalidData(
                    "non-zero padding bits in DYNBITSET",
                ));
            }
        }

        let mut bits = Vec::with_capacity(bit_count);
        for i in 0..bit_count {
            bits.push((packed[i / 8] >> (i % 8)) & 1 != 0);
        }
        Ok(Self(bits))
    }
}

#[cfg(test)]
mod tests {
    use firo_primitives::{deserialize, serialize};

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
