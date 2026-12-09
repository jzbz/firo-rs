//! Firo P2P network messages (Bitcoin-compatible + Firo Evo / LLMQ / Dandelion extensions).
//!
//! Protocol version, service flags, inventory discriminants, and command strings match
//! `src/version.h`, `src/protocol.h`, `src/protocol.cpp`, and `src/net_processing.cpp`
//! in `firoorg/firo`.

use core::ops::{BitAnd, BitOr, BitOrAssign};

use firo_crypto::bls::BLS_SIGNATURE_SIZE;
use firo_evo::{
    ChainLockSig, FinalCommitment, GetMnListDiff, InstantSendLock, MnListDiff, ServiceAddr,
};
use firo_hashes::{BlockHash, Txid, Uint256};
use firo_primitives::encoding::{
    CompactSize, Decodable, Encodable, EncodeError, Read, Write, deserialize, serialize,
};
use firo_primitives::{Block, BlockHeader, Network, Transaction};

use crate::error::P2pError;
use crate::frame::RawMessage;

/// Current Firo Core P2P protocol version (`PROTOCOL_VERSION` in `src/version.h`).
pub const PROTOCOL_VERSION: i32 = 90_031;

/// Minimum peer protocol version accepted by Firo Core (`MIN_PEER_PROTO_VERSION`).
pub const MIN_PEER_PROTO_VERSION: i32 = 90_030;

/// Protocol version introducing Deterministic Masternode Lists (`DMN_PROTO_VERSION`).
pub const DMN_PROTO_VERSION: i32 = 90_030;

/// Protocol version introducing LLMQ messages (`LLMQS_PROTO_VERSION`).
pub const LLMQS_PROTO_VERSION: i32 = 90_030;

/// Default user-agent string advertised by `firo-p2p`.
pub const DEFAULT_USER_AGENT: &str = "/firo-rs:0.1.0/";

/// Maximum number of entries allowed in a single `inv` / `getdata` / `notfound` message.
pub const MAX_INV_SZ: usize = 50_000;

/// Maximum number of headers allowed in a single `headers` message (`MAX_HEADERS_RESULTS`).
pub const MAX_HEADERS_RESULTS: usize = 2_000;

/// Maximum length of the `version` sub-version string (`MAX_SUBVERSION_LENGTH`).
pub const MAX_SUBVERSION_LENGTH: usize = 256;

/// P2P service bitfield (`ServiceFlags` in `src/protocol.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ServiceFlags(pub u64);

impl ServiceFlags {
    /// No services advertised (`NODE_NONE`).
    pub const NONE: Self = Self(0);
    /// Full node capable of serving historical blocks (`NODE_NETWORK = 1 << 0`).
    pub const NETWORK: Self = Self(1 << 0);
    /// BIP64 getutxo support (`NODE_GETUTXO = 1 << 1`).
    pub const GETUTXO: Self = Self(1 << 1);
    /// BIP37 bloom filter support (`NODE_BLOOM = 1 << 2`).
    pub const BLOOM: Self = Self(1 << 2);
    /// BIP144 witness serialization support (`NODE_WITNESS = 1 << 3`).
    pub const WITNESS: Self = Self(1 << 3);
    /// Xtreme Thinblocks (`NODE_XTHIN = 1 << 4`).
    pub const XTHIN: Self = Self(1 << 4);
    /// BIP159 pruned node serving recent blocks (`NODE_NETWORK_LIMITED = 1 << 10`).
    pub const NETWORK_LIMITED: Self = Self(1 << 10);

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for ServiceFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for ServiceFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for ServiceFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl Encodable for ServiceFlags {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.0.consensus_encode(writer)
    }
}

impl Decodable for ServiceFlags {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        Ok(Self(u64::consensus_decode(reader)?))
    }
}

/// Network address without timestamp (26 bytes, used inside `version` messages).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NetAddr {
    /// Services supported by this node.
    pub services: ServiceFlags,
    /// 16-byte IPv6 (or IPv4-mapped IPv6) address and big-endian TCP port.
    pub addr: ServiceAddr,
}

impl NetAddr {
    /// Creates an empty/unspecified `NetAddr` (`0.0.0.0:0`, `NODE_NONE`).
    pub const fn empty() -> Self {
        Self {
            services: ServiceFlags::NONE,
            addr: ServiceAddr {
                ip: [0u8; 16],
                port: 0,
            },
        }
    }

    /// Creates a `NetAddr` from a standard library [`std::net::SocketAddr`].
    pub fn from_socket_addr(services: ServiceFlags, sock: std::net::SocketAddr) -> Self {
        let addr = match sock {
            std::net::SocketAddr::V4(v4) => ServiceAddr::from_ipv4(*v4.ip(), v4.port()),
            std::net::SocketAddr::V6(v6) => ServiceAddr::from_ipv6(*v6.ip(), v6.port()),
        };
        Self { services, addr }
    }
}

impl Encodable for NetAddr {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.services.consensus_encode(writer)?;
        n += self.addr.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for NetAddr {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let services = ServiceFlags::consensus_decode(reader)?;
        let addr = ServiceAddr::consensus_decode(reader)?;
        Ok(Self { services, addr })
    }
}

/// Default `CAddress::nTime` initialized by Firo Core (`100_000_000`).
pub const DEFAULT_CADDR_TIME: u32 = 100_000_000;

/// Timestamped network address (30 bytes, used in `addr` and Firo `version` messages).
///
/// Unlike Bitcoin Core (`INIT_PROTO_VERSION = 209 < CADDR_TIME_VERSION = 31402`),
/// Firo Core sets `INIT_PROTO_VERSION == CADDR_TIME_VERSION == 90013`, so `CAddress`
/// includes the 4-byte `nTime` field inside `version` messages as well as `addr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TimestampedNetAddr {
    /// Unix timestamp (seconds) when the node was last seen active.
    pub timestamp: u32,
    /// Network address and services.
    pub addr: NetAddr,
}

impl TimestampedNetAddr {
    /// Creates an empty/unspecified `TimestampedNetAddr` with Firo Core's default timestamp.
    pub const fn empty() -> Self {
        Self {
            timestamp: DEFAULT_CADDR_TIME,
            addr: NetAddr::empty(),
        }
    }

    /// Creates a `TimestampedNetAddr` from a standard library [`std::net::SocketAddr`]
    /// using Firo Core's default `CAddress` timestamp (`100_000_000`).
    pub fn from_socket_addr(services: ServiceFlags, sock: std::net::SocketAddr) -> Self {
        Self {
            timestamp: DEFAULT_CADDR_TIME,
            addr: NetAddr::from_socket_addr(services, sock),
        }
    }
}

impl Encodable for TimestampedNetAddr {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.timestamp.consensus_encode(writer)?;
        n += self.addr.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for TimestampedNetAddr {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let timestamp = u32::consensus_decode(reader)?;
        let addr = NetAddr::consensus_decode(reader)?;
        Ok(Self { timestamp, addr })
    }
}

/// `version` handshake message, including Firo's timestamped `CAddress` fields and
/// optional trailing `mnauth` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VersionMessage {
    /// Protocol version (`PROTOCOL_VERSION = 90031`).
    pub version: i32,
    /// Services advertised by the sender.
    pub services: ServiceFlags,
    /// Sender's current Unix timestamp (seconds).
    pub timestamp: i64,
    /// Network address of the receiving node (30-byte Firo `CAddress`).
    pub receiver: TimestampedNetAddr,
    /// Network address of the sending node (30-byte Firo `CAddress`).
    pub sender: TimestampedNetAddr,
    /// Random nonce for self-connection detection.
    pub nonce: u64,
    /// Sub-version / user-agent string (e.g. `"/firo-rs:0.1.0/"`).
    pub user_agent: String,
    /// Last block height known to the sender.
    pub start_height: i32,
    /// Whether the remote peer should announce relayed transactions (BIP37).
    pub relay: bool,
    /// Optional 32-byte masternode authentication challenge (`receivedMNAuthChallenge`).
    pub mnauth_challenge: Option<Uint256>,
}

impl Encodable for VersionMessage {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += self.services.consensus_encode(writer)?;
        n += self.timestamp.consensus_encode(writer)?;
        n += self.receiver.consensus_encode(writer)?;
        n += self.sender.consensus_encode(writer)?;
        n += self.nonce.consensus_encode(writer)?;
        let ua_bytes = self.user_agent.as_bytes();
        n += CompactSize(ua_bytes.len() as u64).consensus_encode(writer)?;
        writer.write_all(ua_bytes)?;
        n += ua_bytes.len();
        n += self.start_height.consensus_encode(writer)?;
        n += self.relay.consensus_encode(writer)?;
        if let Some(challenge) = &self.mnauth_challenge {
            n += challenge.consensus_encode(writer)?;
        }
        Ok(n)
    }
}

impl Decodable for VersionMessage {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let version = i32::consensus_decode(reader)?;
        let services = ServiceFlags::consensus_decode(reader)?;
        let timestamp = i64::consensus_decode(reader)?;
        let receiver = TimestampedNetAddr::consensus_decode(reader)?;
        let sender = TimestampedNetAddr::consensus_decode(reader)?;
        let nonce = u64::consensus_decode(reader)?;

        let ua_len = CompactSize::consensus_decode(reader)?.0 as usize;
        if ua_len > MAX_SUBVERSION_LENGTH {
            return Err(EncodeError::OversizedVector { len: ua_len as u64 });
        }
        let mut ua_bytes = vec![0u8; ua_len];
        reader.read_exact(&mut ua_bytes)?;
        let user_agent = String::from_utf8_lossy(&ua_bytes).into_owned();

        let start_height = i32::consensus_decode(reader)?;
        let relay = match bool::consensus_decode(reader) {
            Ok(b) => b,
            Err(EncodeError::UnexpectedEof) => true,
            Err(e) => return Err(e),
        };
        let mnauth_challenge = match Uint256::consensus_decode(reader) {
            Ok(c) => Some(c),
            Err(EncodeError::UnexpectedEof) => None,
            Err(e) => return Err(e),
        };

        Ok(Self {
            version,
            services,
            timestamp,
            receiver,
            sender,
            nonce,
            user_agent,
            start_height,
            relay,
            mnauth_challenge,
        })
    }
}

/// Bitmask added to inventory types when requesting BIP144 witness serialization.
pub const MSG_WITNESS_FLAG: u32 = 1 << 30;

/// Inventory object discriminant (`GetDataMsg` in `src/protocol.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum InvType {
    /// Undefined (`0`).
    Undefined,
    /// Transaction (`MSG_TX = 1`).
    Tx,
    /// Full block (`MSG_BLOCK = 2`).
    Block,
    /// BIP37 Merkle block (`MSG_FILTERED_BLOCK = 3`).
    FilteredBlock,
    /// BIP152 compact block (`MSG_CMPCT_BLOCK = 4`).
    CmpctBlock,
    /// Dandelion++ stem-phase transaction (`MSG_DANDELION_TX = 5`).
    DandelionTx,
    /// Witness-serialized transaction (`MSG_WITNESS_TX`).
    WitnessTx,
    /// Witness-serialized block (`MSG_WITNESS_BLOCK`).
    WitnessBlock,
    /// Witness-serialized filtered block (`MSG_FILTERED_WITNESS_BLOCK`).
    FilteredWitnessBlock,
    /// Witness-serialized Dandelion++ transaction (`MSG_DANDELION_WITNESS_TX`).
    DandelionWitnessTx,
    /// LLMQ final commitment (`MSG_QUORUM_FINAL_COMMITMENT = 21`).
    QuorumFinalCommitment,
    /// LLMQ DKG contribution (`MSG_QUORUM_CONTRIB = 23`).
    QuorumContrib,
    /// LLMQ DKG complaint (`MSG_QUORUM_COMPLAINT = 24`).
    QuorumComplaint,
    /// LLMQ DKG justification (`MSG_QUORUM_JUSTIFICATION = 25`).
    QuorumJustification,
    /// LLMQ DKG premature commitment (`MSG_QUORUM_PREMATURE_COMMITMENT = 26`).
    QuorumPrematureCommitment,
    /// LLMQ recovered signature (`MSG_QUORUM_RECOVERED_SIG = 28`).
    QuorumRecoveredSig,
    /// ChainLock signature (`MSG_CLSIG = 29`).
    ChainLockSig,
    /// InstantSend lock (`MSG_ISLOCK = 30`).
    InstantSendLock,
    /// Unrecognized inventory type value.
    Unknown(u32),
}

impl InvType {
    /// Converts from the raw 32-bit wire discriminant.
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Undefined,
            1 => Self::Tx,
            2 => Self::Block,
            3 => Self::FilteredBlock,
            4 => Self::CmpctBlock,
            5 => Self::DandelionTx,
            x if x == 1 | MSG_WITNESS_FLAG => Self::WitnessTx,
            x if x == 2 | MSG_WITNESS_FLAG => Self::WitnessBlock,
            x if x == 3 | MSG_WITNESS_FLAG => Self::FilteredWitnessBlock,
            x if x == 5 | MSG_WITNESS_FLAG => Self::DandelionWitnessTx,
            21 => Self::QuorumFinalCommitment,
            23 => Self::QuorumContrib,
            24 => Self::QuorumComplaint,
            25 => Self::QuorumJustification,
            26 => Self::QuorumPrematureCommitment,
            28 => Self::QuorumRecoveredSig,
            29 => Self::ChainLockSig,
            30 => Self::InstantSendLock,
            other => Self::Unknown(other),
        }
    }

    /// Converts to the raw 32-bit wire discriminant.
    #[inline]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::Undefined => 0,
            Self::Tx => 1,
            Self::Block => 2,
            Self::FilteredBlock => 3,
            Self::CmpctBlock => 4,
            Self::DandelionTx => 5,
            Self::WitnessTx => 1 | MSG_WITNESS_FLAG,
            Self::WitnessBlock => 2 | MSG_WITNESS_FLAG,
            Self::FilteredWitnessBlock => 3 | MSG_WITNESS_FLAG,
            Self::DandelionWitnessTx => 5 | MSG_WITNESS_FLAG,
            Self::QuorumFinalCommitment => 21,
            Self::QuorumContrib => 23,
            Self::QuorumComplaint => 24,
            Self::QuorumJustification => 25,
            Self::QuorumPrematureCommitment => 26,
            Self::QuorumRecoveredSig => 28,
            Self::ChainLockSig => 29,
            Self::InstantSendLock => 30,
            Self::Unknown(v) => v,
        }
    }
}

/// Inventory vector item (`CInv` in `src/protocol.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Inventory {
    /// Type of inventory object.
    pub inv_type: InvType,
    /// Object hash (txid, block hash, commitment hash, clsig hash, etc.).
    pub hash: Uint256,
}

impl Inventory {
    /// Convenience constructor for a transaction inventory entry.
    pub fn tx(txid: Txid) -> Self {
        Self {
            inv_type: InvType::Tx,
            hash: Uint256::from_bytes(*txid.as_bytes()),
        }
    }

    /// Convenience constructor for a block inventory entry.
    pub fn block(block_hash: BlockHash) -> Self {
        Self {
            inv_type: InvType::Block,
            hash: Uint256::from_bytes(*block_hash.as_bytes()),
        }
    }
}

impl Encodable for Inventory {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.inv_type.to_u32().consensus_encode(writer)?;
        n += self.hash.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for Inventory {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let inv_type = InvType::from_u32(u32::consensus_decode(reader)?);
        let hash = Uint256::consensus_decode(reader)?;
        Ok(Self { inv_type, hash })
    }
}

/// `getheaders` or `getblocks` block locator request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BlockLocatorMessage {
    /// Protocol version (`PROTOCOL_VERSION as u32`).
    pub version: u32,
    /// Block locator hashes, newest first.
    pub locator_hashes: Vec<BlockHash>,
    /// Hash of the last desired block/header (`BlockHash::ZERO` for no limit).
    pub stop_hash: BlockHash,
}

impl BlockLocatorMessage {
    /// Constructs a new locator request using [`PROTOCOL_VERSION`].
    pub fn new(locator_hashes: Vec<BlockHash>, stop_hash: BlockHash) -> Self {
        Self {
            version: PROTOCOL_VERSION as u32,
            locator_hashes,
            stop_hash,
        }
    }
}

impl Encodable for BlockLocatorMessage {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.version.consensus_encode(writer)?;
        n += CompactSize(self.locator_hashes.len() as u64).consensus_encode(writer)?;
        for h in &self.locator_hashes {
            n += h.consensus_encode(writer)?;
        }
        n += self.stop_hash.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for BlockLocatorMessage {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let version = u32::consensus_decode(reader)?;
        let count = CompactSize::consensus_decode(reader)?.0 as usize;
        if count > 101 {
            return Err(EncodeError::OversizedVector { len: count as u64 });
        }
        let mut locator_hashes = Vec::with_capacity(count);
        for _ in 0..count {
            locator_hashes.push(BlockHash::consensus_decode(reader)?);
        }
        let stop_hash = BlockHash::consensus_decode(reader)?;
        Ok(Self {
            version,
            locator_hashes,
            stop_hash,
        })
    }
}

/// `headers` message carrying a batch of block headers (without MTP proof data, each followed by
/// a `0` transaction count on the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersMessage {
    /// Block headers in chain order.
    pub headers: Vec<BlockHeader>,
}

impl HeadersMessage {
    /// Encodes the `headers` payload (each header without MTP proof data + `0x00` tx count).
    pub fn encode_payload(&self) -> Result<Vec<u8>, EncodeError> {
        let mut buf = Vec::new();
        CompactSize(self.headers.len() as u64).consensus_encode(&mut buf)?;
        for header in &self.headers {
            header.encode_with_mtp_data(&mut buf, false)?;
            CompactSize(0).consensus_encode(&mut buf)?;
        }
        Ok(buf)
    }

    /// Decodes a `headers` payload using `network`'s MTP / ProgPoW timestamp switch rules.
    pub fn decode_payload(mut bytes: &[u8], network: Network) -> Result<Self, EncodeError> {
        let count = CompactSize::consensus_decode(&mut bytes)?.0 as usize;
        if count > MAX_HEADERS_RESULTS {
            return Err(EncodeError::OversizedVector { len: count as u64 });
        }
        let mut headers = Vec::with_capacity(count);
        for _ in 0..count {
            let header = BlockHeader::decode_for_network(&mut bytes, network, false)?;
            let _tx_count = CompactSize::consensus_decode(&mut bytes)?;
            headers.push(header);
        }
        Ok(Self { headers })
    }
}

/// BIP61 `reject` message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RejectMessage {
    /// Command name of the rejected message.
    pub message: String,
    /// Numeric BIP61 rejection code.
    pub code: u8,
    /// Human-readable rejection reason.
    pub reason: String,
    /// Optional 32-byte hash of the rejected block or transaction.
    pub data: Option<Uint256>,
}

impl Encodable for RejectMessage {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = CompactSize(self.message.len() as u64).consensus_encode(writer)?;
        writer.write_all(self.message.as_bytes())?;
        n += self.message.len();
        n += self.code.consensus_encode(writer)?;
        n += CompactSize(self.reason.len() as u64).consensus_encode(writer)?;
        writer.write_all(self.reason.as_bytes())?;
        n += self.reason.len();
        if let Some(hash) = &self.data {
            n += hash.consensus_encode(writer)?;
        }
        Ok(n)
    }
}

impl Decodable for RejectMessage {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let msg_len = CompactSize::consensus_decode(reader)?.0 as usize;
        if msg_len > 64 {
            return Err(EncodeError::OversizedVector {
                len: msg_len as u64,
            });
        }
        let mut msg_bytes = vec![0u8; msg_len];
        reader.read_exact(&mut msg_bytes)?;
        let message = String::from_utf8_lossy(&msg_bytes).into_owned();

        let code = u8::consensus_decode(reader)?;

        let reason_len = CompactSize::consensus_decode(reader)?.0 as usize;
        if reason_len > 256 {
            return Err(EncodeError::OversizedVector {
                len: reason_len as u64,
            });
        }
        let mut reason_bytes = vec![0u8; reason_len];
        reader.read_exact(&mut reason_bytes)?;
        let reason = String::from_utf8_lossy(&reason_bytes).into_owned();

        let data = match Uint256::consensus_decode(reader) {
            Ok(h) => Some(h),
            Err(EncodeError::UnexpectedEof) => None,
            Err(e) => return Err(e),
        };

        Ok(Self {
            message,
            code,
            reason,
            data,
        })
    }
}

/// BIP152 `sendcmpct` announcement preference message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SendCmpctMessage {
    /// Whether to use high-bandwidth compact block relaying.
    pub announce: bool,
    /// Compact block protocol version (typically `1` or `2`).
    pub version: u64,
}

impl Encodable for SendCmpctMessage {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.announce.consensus_encode(writer)?;
        n += self.version.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for SendCmpctMessage {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let announce = bool::consensus_decode(reader)?;
        let version = u64::consensus_decode(reader)?;
        Ok(Self { announce, version })
    }
}

/// Firo/Dash `mnauth` masternode authentication message (`CMNAuth` in `src/evo/mnauth.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MnAuthMessage {
    /// ProRegTx hash identifying the masternode.
    pub pro_reg_tx_hash: Txid,
    /// 96-byte BLS12-381 signature over the peer's `mnauth_challenge` and public key hash.
    pub sig: [u8; BLS_SIGNATURE_SIZE],
}

impl Encodable for MnAuthMessage {
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        let mut n = self.pro_reg_tx_hash.consensus_encode(writer)?;
        n += self.sig.consensus_encode(writer)?;
        Ok(n)
    }
}

impl Decodable for MnAuthMessage {
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        let pro_reg_tx_hash = Txid::consensus_decode(reader)?;
        let sig = <[u8; BLS_SIGNATURE_SIZE]>::consensus_decode(reader)?;
        Ok(Self {
            pro_reg_tx_hash,
            sig,
        })
    }
}

/// Typed Firo P2P network message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkMessage {
    /// `version` handshake message.
    Version(VersionMessage),
    /// `verack` handshake acknowledgement.
    Verack,
    /// `addr` peer address list.
    Addr(Vec<TimestampedNetAddr>),
    /// `sendaddrv2` BIP155 signalling.
    SendAddrV2,
    /// `inv` inventory announcement.
    Inv(Vec<Inventory>),
    /// `getdata` inventory data request.
    GetData(Vec<Inventory>),
    /// `notfound` response to `getdata`.
    NotFound(Vec<Inventory>),
    /// `getblocks` block locator request.
    GetBlocks(BlockLocatorMessage),
    /// `getheaders` header locator request.
    GetHeaders(BlockLocatorMessage),
    /// `headers` header response.
    Headers(HeadersMessage),
    /// `tx` transaction message.
    Tx(Transaction),
    /// `dandeliontx` Dandelion++ stem-phase transaction message.
    DandelionTx(Transaction),
    /// `block` full block message.
    Block(Block),
    /// `getaddr` peer address request.
    GetAddr,
    /// `mempool` BIP35 mempool inventory request.
    MemPool,
    /// `ping` liveness probe with 64-bit nonce.
    Ping(u64),
    /// `pong` response echoing the `ping` nonce.
    Pong(u64),
    /// `sendheaders` BIP130 header-announcement preference.
    SendHeaders,
    /// `feefilter` BIP133 minimum relay fee rate (satoshis per kB).
    FeeFilter(u64),
    /// `sendcmpct` BIP152 compact block preference.
    SendCmpct(SendCmpctMessage),
    /// `reject` BIP61 rejection notification.
    Reject(RejectMessage),
    /// `getmnlistd` Deterministic Masternode List diff request (DIP4).
    GetMnListDiff(GetMnListDiff),
    /// `mnlistdiff` Deterministic Masternode List diff response (DIP4).
    MnListDiff(MnListDiff),
    /// `qfcommit` LLMQ final commitment message.
    QuorumFinalCommitment(FinalCommitment),
    /// `clsig` ChainLock signature message.
    ChainLockSig(ChainLockSig),
    /// `islock` InstantSend lock message.
    InstantSendLock(InstantSendLock),
    /// `mnauth` masternode authentication message.
    MnAuth(MnAuthMessage),
    /// `qsendrecsigs` request to relay recovered LLMQ signatures.
    QSendRecSigs(bool),
    /// Any other recognized or future Firo command preserved verbatim.
    Unknown {
        /// Wire command name.
        command: String,
        /// Raw payload bytes.
        payload: Vec<u8>,
    },
}

fn encode_bounded_vec<T: Encodable>(items: &[T]) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    CompactSize(items.len() as u64).consensus_encode(&mut out)?;
    for item in items {
        item.consensus_encode(&mut out)?;
    }
    Ok(out)
}

fn decode_bounded_vec<T: Decodable>(mut bytes: &[u8], max: usize) -> Result<Vec<T>, EncodeError> {
    let count = CompactSize::consensus_decode(&mut bytes)?.0 as usize;
    if count > max {
        return Err(EncodeError::OversizedVector { len: count as u64 });
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(T::consensus_decode(&mut bytes)?);
    }
    Ok(out)
}

impl NetworkMessage {
    /// Returns the wire command name (matching `NetMsgType::*` in `src/protocol.cpp`).
    pub fn command(&self) -> &str {
        match self {
            Self::Version(_) => "version",
            Self::Verack => "verack",
            Self::Addr(_) => "addr",
            Self::SendAddrV2 => "sendaddrv2",
            Self::Inv(_) => "inv",
            Self::GetData(_) => "getdata",
            Self::NotFound(_) => "notfound",
            Self::GetBlocks(_) => "getblocks",
            Self::GetHeaders(_) => "getheaders",
            Self::Headers(_) => "headers",
            Self::Tx(_) => "tx",
            Self::DandelionTx(_) => "dandeliontx",
            Self::Block(_) => "block",
            Self::GetAddr => "getaddr",
            Self::MemPool => "mempool",
            Self::Ping(_) => "ping",
            Self::Pong(_) => "pong",
            Self::SendHeaders => "sendheaders",
            Self::FeeFilter(_) => "feefilter",
            Self::SendCmpct(_) => "sendcmpct",
            Self::Reject(_) => "reject",
            Self::GetMnListDiff(_) => "getmnlistd",
            Self::MnListDiff(_) => "mnlistdiff",
            Self::QuorumFinalCommitment(_) => "qfcommit",
            Self::ChainLockSig(_) => "clsig",
            Self::InstantSendLock(_) => "islock",
            Self::MnAuth(_) => "mnauth",
            Self::QSendRecSigs(_) => "qsendrecsigs",
            Self::Unknown { command, .. } => command.as_str(),
        }
    }

    /// Encodes this message into a framed [`RawMessage`] for `network`.
    pub fn to_raw(&self, network: Network) -> Result<RawMessage, P2pError> {
        let payload = match self {
            Self::Version(m) => serialize(m),
            Self::Verack | Self::SendAddrV2 | Self::GetAddr | Self::MemPool | Self::SendHeaders => {
                Vec::new()
            }
            Self::Addr(addrs) => encode_bounded_vec(addrs)?,
            Self::Inv(v) | Self::GetData(v) | Self::NotFound(v) => encode_bounded_vec(v)?,
            Self::GetBlocks(m) | Self::GetHeaders(m) => serialize(m),
            Self::Headers(m) => m.encode_payload()?,
            Self::Tx(tx) | Self::DandelionTx(tx) => serialize(tx),
            Self::Block(block) => serialize(block),
            Self::Ping(n) | Self::Pong(n) | Self::FeeFilter(n) => serialize(n),
            Self::SendCmpct(m) => serialize(m),
            Self::Reject(m) => serialize(m),
            Self::GetMnListDiff(m) => serialize(m),
            Self::MnListDiff(m) => serialize(m),
            Self::QuorumFinalCommitment(m) => serialize(m),
            Self::ChainLockSig(m) => serialize(m),
            Self::InstantSendLock(m) => serialize(m),
            Self::MnAuth(m) => serialize(m),
            Self::QSendRecSigs(b) => serialize(b),
            Self::Unknown { payload, .. } => payload.clone(),
        };
        Ok(RawMessage::new(network.magic(), self.command(), payload))
    }

    /// Decodes a typed [`NetworkMessage`] from a validated [`RawMessage`] using `network` rules.
    pub fn from_raw(raw: &RawMessage, network: Network) -> Result<Self, P2pError> {
        let p = raw.payload.as_slice();
        let msg = match raw.command.as_str() {
            "version" => Self::Version(deserialize(p)?),
            "verack" => Self::Verack,
            "addr" => Self::Addr(decode_bounded_vec(p, 1_000)?),
            "sendaddrv2" => Self::SendAddrV2,
            "inv" => Self::Inv(decode_bounded_vec(p, MAX_INV_SZ)?),
            "getdata" => Self::GetData(decode_bounded_vec(p, MAX_INV_SZ)?),
            "notfound" => Self::NotFound(decode_bounded_vec(p, MAX_INV_SZ)?),
            "getblocks" => Self::GetBlocks(deserialize(p)?),
            "getheaders" => Self::GetHeaders(deserialize(p)?),
            "headers" => Self::Headers(HeadersMessage::decode_payload(p, network)?),
            "tx" => Self::Tx(deserialize(p)?),
            "dandeliontx" => Self::DandelionTx(deserialize(p)?),
            "block" => {
                let mut slice = p;
                Self::Block(Block::decode_for_network(&mut slice, network)?)
            }
            "getaddr" => Self::GetAddr,
            "mempool" => Self::MemPool,
            "ping" => Self::Ping(deserialize(p)?),
            "pong" => Self::Pong(deserialize(p)?),
            "sendheaders" => Self::SendHeaders,
            "feefilter" => Self::FeeFilter(deserialize(p)?),
            "sendcmpct" => Self::SendCmpct(deserialize(p)?),
            "reject" => Self::Reject(deserialize(p)?),
            "getmnlistd" => Self::GetMnListDiff(deserialize(p)?),
            "mnlistdiff" => Self::MnListDiff(deserialize(p)?),
            "qfcommit" => Self::QuorumFinalCommitment(deserialize(p)?),
            "clsig" => Self::ChainLockSig(deserialize(p)?),
            "islock" => Self::InstantSendLock(deserialize(p)?),
            "mnauth" => Self::MnAuth(deserialize(p)?),
            "qsendrecsigs" => Self::QSendRecSigs(deserialize(p)?),
            other => Self::Unknown {
                command: other.to_string(),
                payload: raw.payload.clone(),
            },
        };
        Ok(msg)
    }
}
