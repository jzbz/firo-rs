//! Async TCP peer connection and handshake client for Firo P2P nodes.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::evo::GetMnListDiff;
use crate::hashes::{BlockHash, Uint256};
use crate::primitives::Network;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use crate::p2p::error::P2pError;
use crate::p2p::frame::{
    MAX_MESSAGE_PAYLOAD, MESSAGE_HEADER_SIZE, MessageHeader, payload_checksum,
};
use crate::p2p::messages::{
    BlockLocatorMessage, DEFAULT_USER_AGENT, Inventory, MIN_PEER_PROTO_VERSION, NetworkMessage,
    PROTOCOL_VERSION, ServiceFlags, TimestampedNetAddr, VersionMessage,
};

/// Maximum frames processed during a single handshake before aborting.
const MAX_HANDSHAKE_FRAMES: usize = 128;
/// Maximum cumulative payload bytes buffered before handshake completion.
const MAX_PRE_HANDSHAKE_BUFFERED_BYTES: usize = 2 * 1024 * 1024;
/// Maximum unrelated frames skipped while awaiting a `pong` response.
const MAX_PING_FRAMES: usize = 1024;

/// Configuration for connecting to and handshaking with a Firo P2P peer.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// Target Firo network (determines magic bytes and header decoding rules).
    pub network: Network,
    /// Protocol version to advertise (defaults to [`PROTOCOL_VERSION`]).
    pub protocol_version: i32,
    /// Services to advertise (defaults to `NODE_NONE` for client connections).
    pub services: ServiceFlags,
    /// User-agent string (defaults to [`DEFAULT_USER_AGENT`]).
    pub user_agent: String,
    /// Local chain tip height advertised in `version`.
    pub start_height: i32,
    /// Whether to request transaction relay (`fRelay`).
    pub relay: bool,
    /// Random 64-bit nonce for self-connection detection.
    pub nonce: u64,
    /// Optional 32-byte `mnauth` challenge sent in the `version` message.
    pub mnauth_challenge: Option<Uint256>,
    /// Per-operation I/O timeout.
    pub timeout: Duration,
    /// Minimum remote peer protocol version accepted during outbound handshakes
    /// (defaults to [`MIN_PEER_PROTO_VERSION`]; set to `0` for crawlers inspecting older peers).
    pub min_peer_protocol_version: i32,
    /// Whether to send `sendaddrv2` (BIP155) before `verack` to opt into `addrv2` responses.
    pub send_addrv2: bool,
    /// Whether to send `sendheaders` (BIP130) immediately after completing the handshake.
    pub send_headers: bool,
}

impl PeerConfig {
    /// Creates a client configuration for `network` with sensible defaults and a CSPRNG nonce.
    pub fn new(network: Network) -> Self {
        let mut nonce_bytes = [0u8; 8];
        let nonce = if getrandom::fill(&mut nonce_bytes).is_ok() {
            let n = u64::from_le_bytes(nonce_bytes);
            if n == 0 { 1 } else { n }
        } else {
            1
        };
        Self {
            network,
            protocol_version: PROTOCOL_VERSION,
            services: ServiceFlags::NONE,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            start_height: 0,
            relay: false,
            nonce,
            mnauth_challenge: None,
            timeout: Duration::from_secs(15),
            min_peer_protocol_version: MIN_PEER_PROTO_VERSION,
            send_addrv2: false,
            send_headers: false,
        }
    }

    /// Builds a [`VersionMessage`] for an explicit `receiver` address (useful for SOCKS5 / Tor
    /// streams where the socket peer address is the local proxy).
    pub fn build_version_for(&self, receiver: TimestampedNetAddr) -> VersionMessage {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        VersionMessage {
            version: self.protocol_version,
            services: self.services,
            timestamp,
            receiver,
            sender: TimestampedNetAddr::empty(),
            nonce: self.nonce,
            user_agent: self.user_agent.clone(),
            start_height: self.start_height,
            relay: self.relay,
            mnauth_challenge: self.mnauth_challenge,
        }
    }

    /// Builds a [`VersionMessage`] for the given remote peer socket address.
    pub fn build_version(&self, remote: SocketAddr) -> VersionMessage {
        self.build_version_for(TimestampedNetAddr::from_socket_addr(
            ServiceFlags::NETWORK,
            remote,
        ))
    }
}

/// Threshold above which consumed bytes are compacted in `PeerConnection::read_buf`
/// and idle buffer capacity is shrunk back to.
const READ_BUF_COMPACT_THRESHOLD: usize = 64 * 1024;

/// An active asynchronous TCP connection to a Firo P2P peer.
#[derive(Debug)]
pub struct PeerConnection {
    stream: TcpStream,
    network: Network,
    timeout: Duration,
    peer_version: Option<VersionMessage>,
    peer_supports_addrv2: bool,
    buffered: VecDeque<NetworkMessage>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

/// Maximum frame payload size accepted prior to completing the `version`/`verack` handshake (256 KiB).
const MAX_PRE_HANDSHAKE_FRAME_PAYLOAD: usize = 256 * 1024;

impl PeerConnection {
    /// Connects to `addr` over TCP and performs the Firo `version`/`verack` handshake.
    pub async fn connect(addr: SocketAddr, config: &PeerConfig) -> Result<Self, P2pError> {
        let stream = tokio::time::timeout(config.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| P2pError::Timeout)??;
        let mut conn = Self::from_stream(stream, config.network, config.timeout);
        conn.handshake_outbound(config).await?;
        Ok(conn)
    }

    /// Wraps an already-established [`TcpStream`] without performing a handshake yet.
    pub fn from_stream(stream: TcpStream, network: Network, timeout: Duration) -> Self {
        Self {
            stream,
            network,
            timeout,
            peer_version: None,
            peer_supports_addrv2: false,
            buffered: VecDeque::new(),
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }

    /// Returns the Firo network of this connection.
    #[inline]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the configured per-operation I/O timeout.
    #[inline]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Updates the per-operation I/O timeout for subsequent reads and writes.
    #[inline]
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Returns the remote peer's `version` message once the handshake has completed.
    #[inline]
    pub fn peer_version(&self) -> Option<&VersionMessage> {
        self.peer_version.as_ref()
    }

    /// Returns `true` if the remote peer sent `sendaddrv2` (BIP155) during handshake.
    #[inline]
    pub const fn peer_supports_addrv2(&self) -> bool {
        self.peer_supports_addrv2
    }

    /// Returns the remote TCP socket address.
    pub fn peer_addr(&self) -> Result<SocketAddr, P2pError> {
        Ok(self.stream.peer_addr()?)
    }

    /// Consumes this connection and returns the underlying [`TcpStream`].
    #[inline]
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }

    /// Sends one typed [`NetworkMessage`] over the TCP stream.
    pub async fn send(&mut self, msg: &NetworkMessage) -> Result<(), P2pError> {
        let raw = msg.to_raw(self.network)?;
        tokio::time::timeout(self.timeout, raw.write_to(&mut self.stream))
            .await
            .map_err(|_| P2pError::Timeout)?
    }

    #[inline]
    fn unread_len(&self) -> usize {
        self.read_buf.len() - self.read_pos
    }

    /// Advances the read cursor by `n` bytes, compacting amortized O(1) and
    /// shrinking excess capacity once the buffer empties.
    fn consume_read_buf(&mut self, n: usize) {
        self.read_pos += n;
        if self.read_pos == self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
            if self.read_buf.capacity() > READ_BUF_COMPACT_THRESHOLD {
                self.read_buf.shrink_to(READ_BUF_COMPACT_THRESHOLD);
            }
        } else if self.read_pos >= READ_BUF_COMPACT_THRESHOLD
            && self.read_pos * 2 >= self.read_buf.len()
        {
            self.read_buf.copy_within(self.read_pos.., 0);
            self.read_buf.truncate(self.read_buf.len() - self.read_pos);
            self.read_pos = 0;
        }
    }

    /// Reads one bounded chunk from the socket into `self.read_buf`.
    async fn read_more_bounded(&mut self, target_frame_bytes: usize) -> Result<usize, P2pError> {
        if self.read_buf.len() == self.read_buf.capacity() {
            if self.read_pos > 0 && self.read_pos * 2 >= self.read_buf.len() {
                self.read_buf.copy_within(self.read_pos.., 0);
                self.read_buf.truncate(self.read_buf.len() - self.read_pos);
                self.read_pos = 0;
            }
            if self.read_buf.len() == self.read_buf.capacity() {
                let remaining = target_frame_bytes.saturating_sub(self.unread_len());
                let grow = remaining.clamp(4 * 1024, READ_BUF_COMPACT_THRESHOLD);
                self.read_buf.reserve(grow);
            }
        }
        Ok(self.stream.read_buf(&mut self.read_buf).await?)
    }

    /// Reads the next framed [`NetworkMessage`] directly from `self.read_buf` without copying
    /// payloads of known commands into an intermediate `Vec<u8>`, enforcing `max_payload`.
    async fn recv_wire_raw_with_limit(
        &mut self,
        max_payload: usize,
    ) -> Result<(NetworkMessage, usize), P2pError> {
        let expected_magic = self.network.magic();
        while self.unread_len() < MESSAGE_HEADER_SIZE {
            let n = self.read_more_bounded(MESSAGE_HEADER_SIZE).await?;
            if n == 0 {
                return Err(P2pError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading P2P message header",
                )));
            }
        }

        let header_bytes: [u8; MESSAGE_HEADER_SIZE] = self.read_buf
            [self.read_pos..self.read_pos + MESSAGE_HEADER_SIZE]
            .try_into()
            .unwrap();
        let header = MessageHeader::from_bytes(&header_bytes);
        if header.magic != expected_magic {
            self.consume_read_buf(MESSAGE_HEADER_SIZE);
            return Err(P2pError::InvalidMagic {
                expected: expected_magic,
                got: header.magic,
            });
        }
        let command = match header.command_str() {
            Ok(c) => c.to_string(),
            Err(e) => {
                self.consume_read_buf(MESSAGE_HEADER_SIZE);
                return Err(e);
            }
        };
        let payload_len = header.length as usize;
        if payload_len > max_payload {
            self.consume_read_buf(MESSAGE_HEADER_SIZE);
            return Err(P2pError::PayloadTooLarge {
                size: payload_len,
                max: max_payload,
            });
        }

        let total_len = MESSAGE_HEADER_SIZE + payload_len;
        while self.unread_len() < total_len {
            let n = self.read_more_bounded(total_len).await?;
            if n == 0 {
                return Err(P2pError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while reading P2P message payload",
                )));
            }
        }

        let payload_start = self.read_pos + MESSAGE_HEADER_SIZE;
        let payload_end = self.read_pos + total_len;
        let actual_checksum = payload_checksum(&self.read_buf[payload_start..payload_end]);
        if actual_checksum != header.checksum {
            self.consume_read_buf(total_len);
            return Err(P2pError::InvalidChecksum {
                expected: actual_checksum,
                got: header.checksum,
            });
        }

        let decoded = NetworkMessage::decode_known_command(
            &command,
            &self.read_buf[payload_start..payload_end],
            self.network,
        );
        let msg = match decoded {
            Ok(Some(m)) => {
                self.consume_read_buf(total_len);
                m
            }
            Ok(None) => {
                let payload = self.read_buf[payload_start..payload_end].to_vec();
                self.consume_read_buf(total_len);
                NetworkMessage::Unknown { command, payload }
            }
            Err(e) => {
                self.consume_read_buf(total_len);
                return Err(e);
            }
        };

        // Track BIP155 `sendaddrv2` negotiation whether it arrives before or after `verack`
        // (`firod v0.14.18.2` transmits `sendaddrv2` immediately after `verack`).
        if matches!(msg, NetworkMessage::SendAddrV2) && self.peer_version.is_some() {
            self.peer_supports_addrv2 = true;
        }

        Ok((msg, payload_len))
    }

    /// Reads the next [`NetworkMessage`] directly from the wire without applying an outer timeout
    /// (callers bound it with `tokio::time::timeout`).
    async fn recv_wire_raw(&mut self) -> Result<(NetworkMessage, usize), P2pError> {
        self.recv_wire_raw_with_limit(MAX_MESSAGE_PAYLOAD).await
    }

    /// Reads the next [`NetworkMessage`] directly from the wire, bypassing `self.buffered`.
    async fn recv_wire(&mut self) -> Result<NetworkMessage, P2pError> {
        let (msg, _) = tokio::time::timeout(self.timeout, self.recv_wire_raw())
            .await
            .map_err(|_| P2pError::Timeout)??;
        Ok(msg)
    }

    /// Sends one typed [`NetworkMessage`] without an outer timeout (for deadline-wrapped flows).
    async fn send_unbounded(&mut self, msg: &NetworkMessage) -> Result<(), P2pError> {
        let raw = msg.to_raw(self.network)?;
        raw.write_to(&mut self.stream).await
    }

    /// Receives and decodes the next [`NetworkMessage`] from the peer, draining any messages
    /// buffered during the handshake before reading from the TCP stream.
    pub async fn recv(&mut self) -> Result<NetworkMessage, P2pError> {
        if let Some(msg) = self.buffered.pop_front() {
            return Ok(msg);
        }
        self.recv_wire().await
    }

    /// Executes an outbound `version`/`verack` handshake using the TCP socket's remote address
    /// as the `receiver` field in `version`.
    pub async fn handshake_outbound(
        &mut self,
        config: &PeerConfig,
    ) -> Result<VersionMessage, P2pError> {
        let remote = self.stream.peer_addr()?;
        let receiver = TimestampedNetAddr::from_socket_addr(ServiceFlags::NETWORK, remote);
        self.handshake_outbound_with_receiver(config, receiver)
            .await
    }

    /// Executes an outbound `version`/`verack` handshake with an explicit `receiver` address
    /// (for example, [`TimestampedNetAddr::empty()`] when dialing through a SOCKS5 / Tor proxy).
    ///
    /// Enforces a total wall-clock deadline (`self.timeout`), a frame-count cap, and a 2 MiB
    /// pre-handshake buffer budget.
    pub async fn handshake_outbound_with_receiver(
        &mut self,
        config: &PeerConfig,
        receiver: TimestampedNetAddr,
    ) -> Result<VersionMessage, P2pError> {
        let deadline = self.timeout;
        tokio::time::timeout(deadline, async {
            let our_version = config.build_version_for(receiver);
            self.send_unbounded(&NetworkMessage::Version(our_version))
                .await?;

            let mut got_verack = false;
            let mut peer_version: Option<VersionMessage> = None;
            let mut frames = 0usize;
            let mut buffered_bytes = 0usize;

            while !(got_verack && peer_version.is_some()) {
                if frames >= MAX_HANDSHAKE_FRAMES {
                    return Err(P2pError::HandshakeFailed(
                        "exceeded maximum handshake frame count".to_string(),
                    ));
                }
                frames += 1;

                let (msg, payload_len) = self
                    .recv_wire_raw_with_limit(MAX_PRE_HANDSHAKE_FRAME_PAYLOAD)
                    .await?;
                match msg {
                    NetworkMessage::Version(v) => {
                        if peer_version.is_some() {
                            return Err(P2pError::HandshakeFailed(
                                "duplicate version message during handshake".to_string(),
                            ));
                        }
                        if v.version < config.min_peer_protocol_version {
                            return Err(P2pError::HandshakeFailed(format!(
                                "peer protocol version {} < minimum {}",
                                v.version, config.min_peer_protocol_version
                            )));
                        }
                        if v.nonce == config.nonce {
                            return Err(P2pError::HandshakeFailed(
                                "connected to self (matching version nonce)".to_string(),
                            ));
                        }
                        peer_version = Some(v);
                        // Send `verack` BEFORE `sendaddrv2` to match `firod v0.14.18.2`
                        // (`net_processing.cpp:1516,1678`, which penalizes pre-verack messages
                        // with `Misbehaving(+1)` and drops pre-verack `sendaddrv2`).
                        self.send_unbounded(&NetworkMessage::Verack).await?;
                        if config.send_addrv2 {
                            self.send_unbounded(&NetworkMessage::SendAddrV2).await?;
                        }
                    }
                    NetworkMessage::Verack => {
                        if peer_version.is_none() {
                            return Err(P2pError::HandshakeFailed(
                                "received verack before version".to_string(),
                            ));
                        }
                        got_verack = true;
                    }
                    NetworkMessage::Ping(nonce) => {
                        self.send_unbounded(&NetworkMessage::Pong(nonce)).await?;
                    }
                    NetworkMessage::Reject(r) => {
                        return Err(P2pError::HandshakeFailed(format!(
                            "peer rejected {} ({}): {}",
                            r.message, r.code, r.reason
                        )));
                    }
                    NetworkMessage::SendAddrV2 => {
                        if peer_version.is_none() {
                            return Err(P2pError::HandshakeFailed(
                                "received sendaddrv2 before version".to_string(),
                            ));
                        }
                        self.peer_supports_addrv2 = true;
                    }
                    NetworkMessage::SendHeaders
                    | NetworkMessage::SendCmpct(_)
                    | NetworkMessage::FeeFilter(_)
                    | NetworkMessage::MnAuth(_)
                    | NetworkMessage::QSendRecSigs(_) => {}
                    other => {
                        if peer_version.is_some()
                            && self.buffered.len() < 64
                            && buffered_bytes.saturating_add(payload_len)
                                <= MAX_PRE_HANDSHAKE_BUFFERED_BYTES
                        {
                            buffered_bytes += payload_len;
                            self.buffered.push_back(other);
                        }
                    }
                }
            }

            if config.send_headers {
                self.send_unbounded(&NetworkMessage::SendHeaders).await?;
            }

            let v = peer_version.ok_or_else(|| {
                P2pError::HandshakeFailed("handshake completed without peer version".to_string())
            })?;
            self.peer_version = Some(v.clone());
            Ok(v)
        })
        .await
        .map_err(|_| P2pError::Timeout)?
    }

    /// Executes an inbound `version`/`verack` handshake (receives peer's `version` first,
    /// validates version/nonce, replies with `version` + `verack`, then awaits the peer's `verack`).
    pub async fn handshake_inbound(
        &mut self,
        config: &PeerConfig,
    ) -> Result<VersionMessage, P2pError> {
        let remote = self.stream.peer_addr()?;
        let deadline = self.timeout;
        tokio::time::timeout(deadline, async {
            let (first, _) = self
                .recv_wire_raw_with_limit(MAX_PRE_HANDSHAKE_FRAME_PAYLOAD)
                .await?;
            let peer_v = match first {
                NetworkMessage::Version(v) => v,
                NetworkMessage::Reject(r) => {
                    return Err(P2pError::HandshakeFailed(format!(
                        "peer rejected {} ({}): {}",
                        r.message, r.code, r.reason
                    )));
                }
                other => {
                    return Err(P2pError::UnexpectedMessage {
                        expected: "version",
                        got: other.command().to_string(),
                    });
                }
            };
            if peer_v.version < config.min_peer_protocol_version {
                return Err(P2pError::HandshakeFailed(format!(
                    "peer protocol version {} < minimum {}",
                    peer_v.version, config.min_peer_protocol_version
                )));
            }
            if peer_v.nonce == config.nonce {
                return Err(P2pError::HandshakeFailed(
                    "connected to self (matching version nonce)".to_string(),
                ));
            }

            let our_version = config.build_version(remote);
            self.send_unbounded(&NetworkMessage::Version(our_version))
                .await?;
            // Match `firod v0.14.18.2` ordering: `verack` before `sendaddrv2`.
            self.send_unbounded(&NetworkMessage::Verack).await?;
            if config.send_addrv2 {
                self.send_unbounded(&NetworkMessage::SendAddrV2).await?;
            }

            let mut frames = 1usize;
            let mut buffered_bytes = 0usize;
            loop {
                if frames >= MAX_HANDSHAKE_FRAMES {
                    return Err(P2pError::HandshakeFailed(
                        "exceeded maximum handshake frame count".to_string(),
                    ));
                }
                frames += 1;

                let (msg, payload_len) = self
                    .recv_wire_raw_with_limit(MAX_PRE_HANDSHAKE_FRAME_PAYLOAD)
                    .await?;
                match msg {
                    NetworkMessage::Verack => break,
                    NetworkMessage::Version(_) => {
                        return Err(P2pError::HandshakeFailed(
                            "duplicate version message during handshake".to_string(),
                        ));
                    }
                    NetworkMessage::Reject(r) => {
                        return Err(P2pError::HandshakeFailed(format!(
                            "peer rejected {} ({}): {}",
                            r.message, r.code, r.reason
                        )));
                    }
                    NetworkMessage::Ping(nonce) => {
                        self.send_unbounded(&NetworkMessage::Pong(nonce)).await?;
                    }
                    NetworkMessage::SendAddrV2 => {
                        self.peer_supports_addrv2 = true;
                    }
                    NetworkMessage::SendHeaders
                    | NetworkMessage::SendCmpct(_)
                    | NetworkMessage::FeeFilter(_)
                    | NetworkMessage::MnAuth(_)
                    | NetworkMessage::QSendRecSigs(_) => {}
                    other => {
                        if self.buffered.len() < 64
                            && buffered_bytes.saturating_add(payload_len)
                                <= MAX_PRE_HANDSHAKE_BUFFERED_BYTES
                        {
                            buffered_bytes += payload_len;
                            self.buffered.push_back(other);
                        }
                    }
                }
            }
            if config.send_headers {
                self.send_unbounded(&NetworkMessage::SendHeaders).await?;
            }
            self.peer_version = Some(peer_v.clone());
            Ok(peer_v)
        })
        .await
        .map_err(|_| P2pError::Timeout)?
    }

    /// Sends a `ping` message and waits until the matching `pong` is returned within a total
    /// `self.timeout` deadline, re-buffering unrelated inbound messages so callers receive them
    /// in order on subsequent [`Self::recv`] calls.
    pub async fn ping(&mut self, nonce: u64) -> Result<(), P2pError> {
        let deadline = self.timeout;
        let mut stashed = VecDeque::new();
        let res = tokio::time::timeout(deadline, async {
            self.send_unbounded(&NetworkMessage::Ping(nonce)).await?;
            for _ in 0..MAX_PING_FRAMES {
                let msg = if let Some(m) = self.buffered.pop_front() {
                    m
                } else {
                    self.recv_wire_raw().await?.0
                };
                match msg {
                    NetworkMessage::Pong(n) if n == nonce => return Ok(()),
                    NetworkMessage::Ping(other) => {
                        self.send_unbounded(&NetworkMessage::Pong(other)).await?;
                    }
                    other => {
                        if stashed.len() < 64 {
                            stashed.push_back(other);
                        }
                    }
                }
            }
            Err(P2pError::Timeout)
        })
        .await
        .map_err(|_| P2pError::Timeout);

        // Preserve original message order by placing stashed messages ahead of remaining buffered ones.
        while let Some(msg) = stashed.pop_back() {
            self.buffered.push_front(msg);
        }
        res?
    }

    /// Sends a `getheaders` request starting from `locator_hashes` up to `stop_hash`.
    pub async fn request_headers(
        &mut self,
        locator_hashes: Vec<BlockHash>,
        stop_hash: BlockHash,
    ) -> Result<(), P2pError> {
        self.send(&NetworkMessage::GetHeaders(BlockLocatorMessage::new(
            locator_hashes,
            stop_hash,
        )))
        .await
    }

    /// Sends a `getaddr` request asking the remote peer for known peer addresses.
    pub async fn request_addr(&mut self) -> Result<(), P2pError> {
        self.send(&NetworkMessage::GetAddr).await
    }

    /// Sends a `getdata` request for the specified inventory objects (blocks, transactions, etc.).
    pub async fn request_data(&mut self, inventory: Vec<Inventory>) -> Result<(), P2pError> {
        self.send(&NetworkMessage::GetData(inventory)).await
    }

    /// Sends a BIP35 `mempool` request asking the peer to announce its current mempool inventory.
    pub async fn request_mempool(&mut self) -> Result<(), P2pError> {
        self.send(&NetworkMessage::MemPool).await
    }

    /// Sends a DIP4 `getmnlistd` request for the Deterministic Masternode List diff between
    /// `base_block_hash` and `block_hash`.
    pub async fn request_mnlist_diff(
        &mut self,
        base_block_hash: BlockHash,
        block_hash: BlockHash,
    ) -> Result<(), P2pError> {
        self.send(&NetworkMessage::GetMnListDiff(GetMnListDiff {
            base_block_hash,
            block_hash,
        }))
        .await
    }
}
