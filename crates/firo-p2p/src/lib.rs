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
//! use firo_p2p::{NetworkMessage, RawMessage};
//! use firo_primitives::Network;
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
    COMMAND_SIZE, MAX_MESSAGE_PAYLOAD, MESSAGE_HEADER_SIZE, MessageHeader, RawMessage,
    payload_checksum,
};
pub use messages::{
    BlockLocatorMessage, DEFAULT_CADDR_TIME, DEFAULT_USER_AGENT, DMN_PROTO_VERSION, HeadersMessage,
    InvType, Inventory, LLMQS_PROTO_VERSION, MAX_HEADERS_RESULTS, MAX_INV_SZ,
    MAX_SUBVERSION_LENGTH, MIN_PEER_PROTO_VERSION, MSG_WITNESS_FLAG, MnAuthMessage, NetAddr,
    NetworkMessage, PROTOCOL_VERSION, RejectMessage, SendCmpctMessage, ServiceFlags,
    TimestampedNetAddr, VersionMessage,
};
pub use peer::{PeerConfig, PeerConnection};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use firo_crypto::bls::{BlsScheme, BlsSecretKey};
    use firo_evo::{ChainLockSig, GetMnListDiff};
    use firo_hashes::{BlockHash, Uint256};
    use firo_primitives::{Block, Network};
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
}
