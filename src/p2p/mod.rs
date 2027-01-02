//! Firo P2P wire protocol framing, message definitions, and async TCP peer client.
//!
//! Supports standard Bitcoin-compatible messages alongside Firo-specific extensions
//! including Dandelion++ (`dandeliontx`), Deterministic Masternode List diffs
//! (`getmnlistd` / `mnlistdiff`), LLMQ Final Commitments (`qfcommit`), ChainLocks
//! (`clsig`), InstantSend locks (`islock`), and Masternode Authentication (`mnauth`).
//!
//! # Examples
//!
//! ```
//! use firo_rs::p2p::{NetworkMessage, RawMessage};
//! use firo_rs::primitives::Network;
//!
//! let msg = NetworkMessage::Ping(0x1234_5678);
//! let raw = msg.to_raw(Network::Mainnet).unwrap();
//! let wire = raw.encode().unwrap();
//! let (decoded_raw, _) = RawMessage::decode(&wire, Network::Mainnet.magic()).unwrap();
//! assert_eq!(NetworkMessage::from_raw(&decoded_raw, Network::Mainnet).unwrap(), msg);
//! ```

pub mod error;
pub mod frame;
pub mod messages;
pub mod peer;

pub use error::P2pError;
pub use frame::{
    COMMAND_SIZE, MAX_MESSAGE_PAYLOAD, MAX_PROTOCOL_MESSAGE_LENGTH, MESSAGE_HEADER_SIZE,
    MessageHeader, RawMessage, payload_checksum,
};
pub use messages::{
    AddrV2, AddrV2Entry, BlockLocatorMessage, DEFAULT_CADDR_TIME, DEFAULT_USER_AGENT,
    DMN_PROTO_VERSION, HeadersMessage, InvType, Inventory, LLMQS_PROTO_VERSION, MAX_ADDR_SZ,
    MAX_ADDRV2_LEN, MAX_HEADERS_RESULTS, MAX_INV_SZ, MAX_SUBVERSION_LENGTH, MIN_PEER_PROTO_VERSION,
    MSG_WITNESS_FLAG, MnAuthMessage, NetAddr, NetworkMessage, PROTOCOL_VERSION, RejectMessage,
    SendCmpctMessage, ServiceFlags, TimestampedNetAddr, VersionMessage,
};
pub use peer::{PeerConfig, PeerConnection};

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;
    use std::time::Duration;

    use crate::crypto::bls::{BlsScheme, BlsSecretKey};
    use crate::evo::{ChainLockSig, GetMnListDiff};
    use crate::hashes::{BlockHash, Uint256};
    use crate::primitives::{Block, Network};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn frame_magic_checksum_and_command_validation() {
        let raw = RawMessage::new(Network::Mainnet.magic(), "verack", Vec::new());
        let encoded = raw.encode().unwrap();
        assert_eq!(encoded.len(), MESSAGE_HEADER_SIZE);
        assert_eq!(&encoded[0..4], &Network::Mainnet.magic());
        assert_eq!(&encoded[4..10], b"verack");
        assert_eq!(&encoded[10..16], &[0u8; 6]);
        // SHA256d("") starts with 5df6e0e2
        assert_eq!(&encoded[20..24], &[0x5d, 0xf6, 0xe0, 0xe2]);

        let (decoded, consumed) = RawMessage::decode(&encoded, Network::Mainnet.magic()).unwrap();
        assert_eq!(consumed, MESSAGE_HEADER_SIZE);
        assert_eq!(decoded, raw);

        // Wrong network magic fails cleanly.
        assert!(matches!(
            RawMessage::decode(&encoded, Network::Testnet.magic()),
            Err(P2pError::InvalidMagic { .. })
        ));

        // Corrupted checksum fails cleanly.
        let mut bad = encoded.clone();
        bad[20] ^= 0xff;
        assert!(matches!(
            RawMessage::decode(&bad, Network::Mainnet.magic()),
            Err(P2pError::InvalidChecksum { .. })
        ));
    }

    #[test]
    fn firo_message_roundtrips() {
        let net = Network::Mainnet;

        // Version with optional Firo mnauth challenge.
        let version = VersionMessage {
            version: PROTOCOL_VERSION,
            services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            timestamp: 1_700_000_000,
            receiver: TimestampedNetAddr::empty(),
            sender: TimestampedNetAddr::empty(),
            nonce: 0x0102_0304_0506_0708,
            user_agent: "/Satoshi:0.14.13.0/".to_string(),
            start_height: 950_000,
            relay: true,
            mnauth_challenge: Some(Uint256::from_bytes([0xab; 32])),
        };
        let msg = NetworkMessage::Version(version.clone());
        let raw = msg.to_raw(net).unwrap();
        assert_eq!(raw.command, "version");
        assert_eq!(NetworkMessage::from_raw(&raw, net).unwrap(), msg);

        // Inventory with Firo-specific discriminants (Dandelion, ChainLock, InstantSend).
        let inv = NetworkMessage::Inv(vec![
            Inventory {
                inv_type: InvType::DandelionTx,
                hash: Uint256::from_bytes([1u8; 32]),
            },
            Inventory {
                inv_type: InvType::ChainLockSig,
                hash: Uint256::from_bytes([2u8; 32]),
            },
            Inventory {
                inv_type: InvType::InstantSendLock,
                hash: Uint256::from_bytes([3u8; 32]),
            },
            Inventory {
                inv_type: InvType::QuorumFinalCommitment,
                hash: Uint256::from_bytes([4u8; 32]),
            },
        ]);
        let raw_inv = inv.to_raw(net).unwrap();
        assert_eq!(NetworkMessage::from_raw(&raw_inv, net).unwrap(), inv);

        // Headers message containing the Mainnet genesis header.
        let genesis = Block::genesis(net);
        let headers_msg = NetworkMessage::Headers(HeadersMessage {
            headers: vec![genesis.header.clone()],
        });
        let raw_hdr = headers_msg.to_raw(net).unwrap();
        assert_eq!(raw_hdr.command, "headers");
        assert_eq!(
            NetworkMessage::from_raw(&raw_hdr, net).unwrap(),
            headers_msg
        );

        // Full genesis block message.
        let block_msg = NetworkMessage::Block(genesis);
        let raw_blk = block_msg.to_raw(net).unwrap();
        assert_eq!(NetworkMessage::from_raw(&raw_blk, net).unwrap(), block_msg);

        // ChainLockSig (`clsig`) message.
        let sk = BlsSecretKey::from_bytes_mod_order([0x11; 32]).unwrap();
        let clsig = ChainLockSig {
            height: 850_000,
            block_hash: BlockHash::from_bytes([0x42; 32]),
            sig: sk
                .sign(&[0xaa; 32], BlsScheme::Legacy)
                .unwrap()
                .to_bytes(BlsScheme::Legacy),
        };
        let cl_msg = NetworkMessage::ChainLockSig(clsig);
        let raw_cl = cl_msg.to_raw(net).unwrap();
        assert_eq!(raw_cl.command, "clsig");
        assert_eq!(NetworkMessage::from_raw(&raw_cl, net).unwrap(), cl_msg);

        // GetMnListDiff (`getmnlistd`) message.
        let gmd = NetworkMessage::GetMnListDiff(GetMnListDiff {
            base_block_hash: BlockHash::ZERO,
            block_hash: BlockHash::from_bytes([0x99; 32]),
        });
        let raw_gmd = gmd.to_raw(net).unwrap();
        assert_eq!(raw_gmd.command, "getmnlistd");
        assert_eq!(NetworkMessage::from_raw(&raw_gmd, net).unwrap(), gmd);
    }

    #[tokio::test]
    async fn loopback_handshake_ping_and_evo_exchange() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut srv_cfg = PeerConfig::new(Network::Regtest);
            srv_cfg.nonce = 0x1111_2222_3333_4444;
            srv_cfg.user_agent = "/Satoshi:0.14.13.0/".to_string();
            srv_cfg.start_height = 420;
            let mut peer =
                PeerConnection::from_stream(stream, Network::Regtest, Duration::from_secs(5));
            let client_v = peer.handshake_inbound(&srv_cfg).await.unwrap();
            assert_eq!(client_v.user_agent, DEFAULT_USER_AGENT);

            // Handle ping -> pong
            match peer.recv().await.unwrap() {
                NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await.unwrap(),
                other => panic!("expected ping, got {}", other.command()),
            }

            // Receive getmnlistd and reply with a ChainLockSig
            match peer.recv().await.unwrap() {
                NetworkMessage::GetMnListDiff(req) => {
                    assert_eq!(req.base_block_hash, BlockHash::ZERO);
                    let sk = BlsSecretKey::from_bytes_mod_order([0x22; 32]).unwrap();
                    let clsig = ChainLockSig {
                        height: 420,
                        block_hash: req.block_hash,
                        sig: sk
                            .sign(&[0xbb; 32], BlsScheme::Legacy)
                            .unwrap()
                            .to_bytes(BlsScheme::Legacy),
                    };
                    peer.send(&NetworkMessage::ChainLockSig(clsig))
                        .await
                        .unwrap();
                }
                other => panic!("expected getmnlistd, got {}", other.command()),
            }
        });

        let mut cli_cfg = PeerConfig::new(Network::Regtest);
        cli_cfg.nonce = 0xaaaa_bbbb_cccc_dddd;
        let mut client = PeerConnection::connect(addr, &cli_cfg).await.unwrap();
        assert_eq!(client.peer_version().unwrap().start_height, 420);

        client.ping(0xdead_beef).await.unwrap();

        let target_block = BlockHash::from_bytes([0x55; 32]);
        client
            .request_mnlist_diff(BlockHash::ZERO, target_block)
            .await
            .unwrap();
        match client.recv().await.unwrap() {
            NetworkMessage::ChainLockSig(cl) => {
                assert_eq!(cl.height, 420);
                assert_eq!(cl.block_hash, target_block);
            }
            other => panic!("expected clsig, got {}", other.command()),
        }

        server_task.await.unwrap();
    }

    #[test]
    fn bip155_addrv2_roundtrip_and_tor_v3_hostname() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        // Well-known Tor v3 test vector (pubkey = 32 bytes -> 56-char base32 + ".onion").
        // Verified against Tor rend-spec-v3.txt:
        // pubkey = [0x01; 32], checksum = SHA3-256(".onion checksum" || pubkey || 0x03)[..2]
        let entries = vec![
            AddrV2Entry {
                timestamp: 1_700_000_000,
                services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
                addr: AddrV2::Ipv4(Ipv4Addr::new(95, 217, 1, 2)),
                port: 8168,
            },
            AddrV2Entry {
                timestamp: 1_700_000_001,
                services: ServiceFlags::NETWORK,
                addr: AddrV2::Ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                port: 8168,
            },
            AddrV2Entry {
                timestamp: 1_700_000_002,
                services: ServiceFlags::NETWORK_LIMITED,
                addr: AddrV2::TorV2([0x11; 10]),
                port: 8168,
            },
            AddrV2Entry {
                timestamp: 1_700_000_003,
                services: ServiceFlags::NETWORK,
                addr: AddrV2::TorV3([0x42; 32]),
                port: 8168,
            },
            AddrV2Entry {
                timestamp: 1_700_000_004,
                services: ServiceFlags::NETWORK,
                addr: AddrV2::I2p([0xaa; 32]),
                port: 0,
            },
            AddrV2Entry {
                timestamp: 1_700_000_005,
                services: ServiceFlags::NETWORK,
                addr: AddrV2::Cjdns(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
                port: 8168,
            },
            AddrV2Entry {
                timestamp: 1_700_000_006,
                services: ServiceFlags::NONE,
                addr: AddrV2::Unknown {
                    network_id: 99,
                    addr: vec![1, 2, 3],
                },
                port: 9999,
            },
        ];

        let msg = NetworkMessage::AddrV2(entries.clone());
        let raw = msg.to_raw(Network::Mainnet).unwrap();
        assert_eq!(raw.command, "addrv2");
        assert_eq!(
            NetworkMessage::from_raw(&raw, Network::Mainnet).unwrap(),
            msg
        );

        let onion = entries[3].addr.to_tor_v3_hostname().unwrap();
        assert_eq!(
            onion,
            "ijbeeqscijbeeqscijbeeqscijbeeqscijbeeqscijbeeqscijbezhid.onion"
        );

        let i2p = entries[4].addr.to_i2p_hostname().unwrap();
        assert_eq!(
            i2p,
            "vkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkvkva.b32.i2p"
        );

        // Invalid length for founding BIP155 network (IPv4 with 3 bytes) must fail cleanly.
        let bad_payload = vec![
            1, // count = 1
            0, 0, 0, 0, // timestamp
            1, // services = 1
            1, // network_id = IPv4
            3, 1, 2, 3, // wrong length (3 != 4)
            0x1f, 0xe8, // port 8168
        ];
        let bad_raw = RawMessage::new(Network::Mainnet.magic(), "addrv2", bad_payload);
        assert!(NetworkMessage::from_raw(&bad_raw, Network::Mainnet).is_err());

        // BIP155 CJDNS must start with 0xfc and IPv6 must not be IPv4-mapped.
        assert_eq!(
            DEFAULT_USER_AGENT,
            concat!("/firo-rs:", env!("CARGO_PKG_VERSION"), "/")
        );
        let bad_cjdns = NetworkMessage::AddrV2(vec![AddrV2Entry {
            timestamp: 1,
            services: ServiceFlags::NONE,
            addr: AddrV2::Cjdns(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)),
            port: 8168,
        }]);
        assert!(bad_cjdns.to_raw(Network::Mainnet).is_err());

        let mapped_ipv6 = NetworkMessage::AddrV2(vec![AddrV2Entry {
            timestamp: 1,
            services: ServiceFlags::NONE,
            addr: AddrV2::Ipv6(Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped()),
            port: 8168,
        }]);
        assert!(mapped_ipv6.to_raw(Network::Mainnet).is_err());
    }

    #[tokio::test]
    async fn crawler_handshake_negotiates_addrv2_and_buffers_early_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut srv_cfg = PeerConfig::new(Network::Mainnet);
            srv_cfg.nonce = 0x5555_6666_7777_8888;
            srv_cfg.protocol_version = 90_026; // Older than MIN_PEER_PROTO_VERSION
            srv_cfg.send_addrv2 = true;

            let mut peer =
                PeerConnection::from_stream(stream, Network::Mainnet, Duration::from_secs(5));
            let _ = peer.recv().await.unwrap(); // client version
            peer.send(&NetworkMessage::Version(srv_cfg.build_version(addr)))
                .await
                .unwrap();
            peer.send(&NetworkMessage::SendAddrV2).await.unwrap();
            // Pipeline an unknown/early message before verack (like real Firo Core `spork`).
            peer.send(&NetworkMessage::Unknown {
                command: "spork".to_string(),
                payload: vec![1, 2, 3, 4],
            })
            .await
            .unwrap();
            peer.send(&NetworkMessage::Verack).await.unwrap();

            // Expect client's verack then sendaddrv2 (matching firod v0.14.18.2 ordering).
            assert_eq!(peer.recv().await.unwrap(), NetworkMessage::Verack);
            assert_eq!(peer.recv().await.unwrap(), NetworkMessage::SendAddrV2);
        });

        let mut cli_cfg = PeerConfig::new(Network::Mainnet);
        cli_cfg.nonce = 0x9999_aaaa_bbbb_cccc;
        cli_cfg.min_peer_protocol_version = 0;
        cli_cfg.send_addrv2 = true;

        let mut client = PeerConnection::connect(addr, &cli_cfg).await.unwrap();
        assert_eq!(client.peer_version().unwrap().version, 90_026);
        assert!(client.peer_supports_addrv2());

        // Buffered `spork` message arrives cleanly on first recv().
        match client.recv().await.unwrap() {
            NetworkMessage::Unknown { command, payload } => {
                assert_eq!(command, "spork");
                assert_eq!(payload, vec![1, 2, 3, 4]);
            }
            other => panic!("expected buffered spork, got {}", other.command()),
        }

        server_task.await.unwrap();
    }

    #[test]
    fn truncated_inv_and_headers_fail_without_oversized_preallocation() {
        // 3-byte inv payload claiming 50_000 entries (0xfd 0x50 0xc3).
        let inv_raw = RawMessage::new(Network::Mainnet.magic(), "inv", vec![0xfd, 0x50, 0xc3]);
        assert!(matches!(
            NetworkMessage::from_raw(&inv_raw, Network::Mainnet),
            Err(P2pError::Encode(
                crate::primitives::EncodeError::UnexpectedEof
            ))
        ));

        // 3-byte headers payload claiming 2_000 entries (0xfd 0xd0 0x07).
        let hdr_raw = RawMessage::new(Network::Mainnet.magic(), "headers", vec![0xfd, 0xd0, 0x07]);
        assert!(matches!(
            NetworkMessage::from_raw(&hdr_raw, Network::Mainnet),
            Err(P2pError::Encode(
                crate::primitives::EncodeError::UnexpectedEof
            ))
        ));
    }

    #[test]
    fn to_raw_propagates_encode_error_for_malformed_mtp_block() {
        use crate::hashes::{MerkleRoot, Uint256};
        use crate::primitives::{Block, BlockHeader, HeaderPow, MtpHashData};

        let bad_block = Block {
            header: BlockHeader {
                version: 0x2000_0000,
                prev_blockhash: BlockHash::ZERO,
                merkle_root: MerkleRoot::ZERO,
                time: 1_550_000_000,
                bits: 0x1d00_ffff,
                pow: HeaderPow::Mtp {
                    nonce: 1,
                    version_mtp: 0x1000,
                    mtp_hash_value: Uint256::ZERO,
                    reserved: [Uint256::ZERO, Uint256::ZERO],
                    mtp_hash_data: Some(MtpHashData {
                        hash_root_mtp: [0x01; 16], // non-zero (unstripped)
                        block_mtp: vec![],         // invalid dimensions!
                        proof_mtp: vec![],
                    }),
                },
            },
            transactions: vec![],
        };
        assert!(matches!(
            NetworkMessage::Block(bad_block).to_raw(Network::Mainnet),
            Err(P2pError::Encode(
                crate::primitives::EncodeError::InvalidData(_)
            ))
        ));
    }

    #[tokio::test]
    async fn message_header_trailing_bytes_and_cancel_safe_recv() {
        use tokio::io::AsyncWriteExt;

        // Non-graphic ASCII commands must be rejected at MessageHeader::new.
        assert!(MessageHeader::new(Network::Mainnet.magic(), "ver ack", &[]).is_err());
        assert!(MessageHeader::new(Network::Mainnet.magic(), "ver\0", &[]).is_err());

        // Non-empty payload on empty commands and trailing bytes on inv must fail.
        let bad_verack = RawMessage::new(Network::Mainnet.magic(), "verack", vec![0x01]);
        assert!(NetworkMessage::from_raw(&bad_verack, Network::Mainnet).is_err());
        let bad_inv = RawMessage::new(Network::Mainnet.magic(), "inv", vec![0x00, 0xff]);
        assert!(NetworkMessage::from_raw(&bad_inv, Network::Mainnet).is_err());

        // Cancel-safe recv: partial frame before timeout must resume cleanly on next recv().
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let msg = NetworkMessage::Ping(0x1234_5678_9abc_def0);
        let wire = msg.to_raw(Network::Mainnet).unwrap().encode().unwrap();

        let writer = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // Send first 10 bytes (mid-header), wait past client's first timeout, then send rest.
            s.write_all(&wire[..10]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            s.write_all(&wire[10..]).await.unwrap();
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut peer =
            PeerConnection::from_stream(stream, Network::Mainnet, Duration::from_millis(30));
        assert!(matches!(peer.recv().await, Err(P2pError::Timeout)));
        peer.set_timeout(Duration::from_secs(2));
        assert_eq!(peer.recv().await.unwrap(), msg);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn sendaddrv2_before_version_is_rejected_and_pipelined_burst_decodes() {
        use tokio::io::AsyncWriteExt;

        // 1. Outbound handshake rejects SendAddrV2 sent before Version.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut peer =
                PeerConnection::from_stream(stream, Network::Mainnet, Duration::from_secs(5));
            let _ = peer.recv().await.unwrap(); // client version
            peer.send(&NetworkMessage::SendAddrV2).await.unwrap();
        });
        let cfg = PeerConfig::new(Network::Mainnet);
        assert!(matches!(
            PeerConnection::connect(addr, &cfg).await,
            Err(P2pError::HandshakeFailed(_))
        ));
        srv.await.unwrap();

        // 2. Pipelined burst of many frames exceeding 64 KiB exercises cursor compaction.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let burst_writer = tokio::spawn(async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            let mut wire = Vec::new();
            for i in 0..8u64 {
                let payload = vec![i as u8; 16 * 1024];
                let msg = NetworkMessage::Unknown {
                    command: "custom".to_string(),
                    payload,
                };
                wire.extend_from_slice(&msg.to_raw(Network::Mainnet).unwrap().encode().unwrap());
            }
            s.write_all(&wire).await.unwrap();
        });
        let stream2 = tokio::net::TcpStream::connect(addr2).await.unwrap();
        let mut peer2 =
            PeerConnection::from_stream(stream2, Network::Mainnet, Duration::from_secs(5));
        for i in 0..8u64 {
            match peer2.recv().await.unwrap() {
                NetworkMessage::Unknown { command, payload } => {
                    assert_eq!(command, "custom");
                    assert_eq!(payload.len(), 16 * 1024);
                    assert!(payload.iter().all(|&b| b == i as u8));
                }
                other => panic!("unexpected message: {}", other.command()),
            }
        }
        burst_writer.await.unwrap();

        // 3. InvalidMagic poisons the stream so trailing garbage cannot be parsed as a frame,
        //    and ping() preserves > 64 unrelated inbound frames in exact order without loss.
        let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let poison_writer = tokio::spawn(async move {
            let (mut s, _) = listener3.accept().await.unwrap();
            let mut bad_wire = vec![0xde, 0xad, 0xbe, 0xef];
            bad_wire.extend_from_slice(&[0u8; 20]);
            bad_wire.extend_from_slice(
                &NetworkMessage::Ping(7)
                    .to_raw(Network::Mainnet)
                    .unwrap()
                    .encode()
                    .unwrap(),
            );
            s.write_all(&bad_wire).await.unwrap();
        });
        let stream3 = tokio::net::TcpStream::connect(addr3).await.unwrap();
        let mut peer3 =
            PeerConnection::from_stream(stream3, Network::Mainnet, Duration::from_secs(2));
        assert!(matches!(
            peer3.recv().await,
            Err(P2pError::InvalidMagic { .. })
        ));
        assert!(matches!(peer3.recv().await, Err(P2pError::Io(_))));
        poison_writer.await.unwrap();

        let listener4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr4 = listener4.local_addr().unwrap();
        let ping_srv = tokio::spawn(async move {
            let (stream, _) = listener4.accept().await.unwrap();
            let mut peer =
                PeerConnection::from_stream(stream, Network::Regtest, Duration::from_secs(5));
            let NetworkMessage::Ping(nonce) = peer.recv().await.unwrap() else {
                panic!("expected ping");
            };
            for i in 0..80u64 {
                peer.send(&NetworkMessage::FeeFilter(i)).await.unwrap();
            }
            peer.send(&NetworkMessage::Pong(nonce)).await.unwrap();
        });
        let stream4 = tokio::net::TcpStream::connect(addr4).await.unwrap();
        let mut peer4 =
            PeerConnection::from_stream(stream4, Network::Regtest, Duration::from_secs(5));
        peer4.ping(0x4242).await.unwrap();
        for i in 0..80u64 {
            assert_eq!(peer4.recv().await.unwrap(), NetworkMessage::FeeFilter(i));
        }
        ping_srv.await.unwrap();
    }
}
