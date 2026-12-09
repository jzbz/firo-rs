//! Async TCP peer connection and handshake client for Firo P2P nodes.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use firo_evo::GetMnListDiff;
use firo_hashes::{BlockHash, Uint256};
use firo_primitives::Network;
use tokio::net::TcpStream;

use crate::error::P2pError;
use crate::frame::RawMessage;
use crate::messages::{
    BlockLocatorMessage, DEFAULT_USER_AGENT, Inventory, MIN_PEER_PROTO_VERSION, NetworkMessage,
    PROTOCOL_VERSION, ServiceFlags, TimestampedNetAddr, VersionMessage,
};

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
    /// Creates a client configuration for `network` with sensible defaults.
    pub fn new(network: Network) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_nanos() as u64);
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

/// An active asynchronous TCP connection to a Firo P2P peer.
#[derive(Debug)]
pub struct PeerConnection {
    stream: TcpStream,
    network: Network,
    timeout: Duration,
    peer_version: Option<VersionMessage>,
    peer_supports_addrv2: bool,
    buffered: VecDeque<NetworkMessage>,
}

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

    /// Reads the next [`NetworkMessage`] directly from the wire, bypassing `self.buffered`.
    async fn recv_wire(&mut self) -> Result<NetworkMessage, P2pError> {
        let magic = self.network.magic();
        let raw =
            tokio::time::timeout(self.timeout, RawMessage::read_from(&mut self.stream, magic))
                .await
                .map_err(|_| P2pError::Timeout)??;
        NetworkMessage::from_raw(&raw, self.network)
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
    /// Any non-handshake messages pipelined by the remote peer before `verack` (such as `addr`,
    /// `addrv2`, `inv`, `spork`, or unknown commands) are buffered and returned by subsequent
    /// [`Self::recv`] calls.
    pub async fn handshake_outbound_with_receiver(
        &mut self,
        config: &PeerConfig,
        receiver: TimestampedNetAddr,
    ) -> Result<VersionMessage, P2pError> {
        let our_version = config.build_version_for(receiver);
        self.send(&NetworkMessage::Version(our_version)).await?;

        let mut got_verack = false;
        let mut peer_version: Option<VersionMessage> = None;

        while !(got_verack && peer_version.is_some()) {
            match self.recv_wire().await? {
                NetworkMessage::Version(v) => {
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
                    if config.send_addrv2 {
                        self.send(&NetworkMessage::SendAddrV2).await?;
                    }
                    self.send(&NetworkMessage::Verack).await?;
                }
                NetworkMessage::Verack => {
                    got_verack = true;
                }
                NetworkMessage::Ping(nonce) => {
                    self.send(&NetworkMessage::Pong(nonce)).await?;
                }
                NetworkMessage::Reject(r) => {
                    return Err(P2pError::HandshakeFailed(format!(
                        "peer rejected {} ({}): {}",
                        r.message, r.code, r.reason
                    )));
                }
                NetworkMessage::SendAddrV2 => {
                    self.peer_supports_addrv2 = true;
                }
                // Firo/Bitcoin peers may pipeline signaling or early messages (e.g. sendheaders,
                // sendcmpct, feefilter, mnauth, spork, addr, inv) around version/verack.
                // Ignore pure signaling frames and buffer data messages for subsequent `recv()`.
                NetworkMessage::SendHeaders
                | NetworkMessage::SendCmpct(_)
                | NetworkMessage::FeeFilter(_)
                | NetworkMessage::MnAuth(_)
                | NetworkMessage::QSendRecSigs(_) => {}
                other => {
                    if self.buffered.len() < 64 {
                        self.buffered.push_back(other);
                    }
                }
            }
        }

        if config.send_headers {
            self.send(&NetworkMessage::SendHeaders).await?;
        }

        let v = peer_version.ok_or_else(|| {
            P2pError::HandshakeFailed("handshake completed without peer version".to_string())
        })?;
        self.peer_version = Some(v.clone());
        Ok(v)
    }

    /// Executes an inbound `version`/`verack` handshake (receives peer's `version` first,
    /// replies with `version` + `verack`, then awaits the peer's `verack`).
    pub async fn handshake_inbound(
        &mut self,
        config: &PeerConfig,
    ) -> Result<VersionMessage, P2pError> {
        let remote = self.stream.peer_addr()?;
        let peer_v = match self.recv_wire().await? {
            NetworkMessage::Version(v) => v,
            other => {
                return Err(P2pError::UnexpectedMessage {
                    expected: "version",
                    got: other.command().to_string(),
                });
            }
        };
        let our_version = config.build_version(remote);
        self.send(&NetworkMessage::Version(our_version)).await?;
        if config.send_addrv2 {
            self.send(&NetworkMessage::SendAddrV2).await?;
        }
        self.send(&NetworkMessage::Verack).await?;

        loop {
            match self.recv_wire().await? {
                NetworkMessage::Verack => break,
                NetworkMessage::Ping(nonce) => {
                    self.send(&NetworkMessage::Pong(nonce)).await?;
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
                    if self.buffered.len() < 64 {
                        self.buffered.push_back(other);
                    }
                }
            }
        }
        if config.send_headers {
            self.send(&NetworkMessage::SendHeaders).await?;
        }
        self.peer_version = Some(peer_v.clone());
        Ok(peer_v)
    }

    /// Sends a `ping` message and waits until the matching `pong` is returned, skipping
    /// unrelated asynchronous announcements.
    pub async fn ping(&mut self, nonce: u64) -> Result<(), P2pError> {
        self.send(&NetworkMessage::Ping(nonce)).await?;
        loop {
            match self.recv().await? {
                NetworkMessage::Pong(n) if n == nonce => return Ok(()),
                NetworkMessage::Ping(other) => {
                    self.send(&NetworkMessage::Pong(other)).await?;
                }
                _ => {}
            }
        }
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
