//! Live Firo Mainnet P2P smoke test (`#[ignore]` by default).
//!
//! Verifies end-to-end pure-Rust P2P interoperability against real mainnet peers:
//! 1. DNS seed discovery (`Network::Mainnet.dns_seeds()`).
//! 2. Outbound `version`/`verack` handshake with BIP155 `sendaddrv2` negotiation.
//! 3. `getaddr` -> `addr` / `addrv2` peer discovery (IPv4 / IPv6 / Tor v3 / I2P).
//! 4. `getheaders` chain traversal from genesis (2,000 headers).
//! 5. `getdata` full block downloads across all 3 Firo PoW eras:
//!    - Legacy block 1
//!    - MTP block 120,000
//!    - FiroPoW block 1,426,174 (with FiroPoW verification + `CbTx`)
//! 6. Live DIP4 `getmnlistd` -> `mnlistdiff` Deterministic Masternode List &
//!    LLMQ quorum decoding, verified against `CbTx.merkle_root_mn_list` and the
//!    block header merkle root.
//! 7. Live BIP35 `mempool` request and message stream inspection.
//!
//! Run manually with:
//! ```bash
//! cargo test -p firo-rs --features full --test mainnet_p2p_smoke --release -- --ignored --nocapture
//! ```

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use firo_rs::evo::{CbTx, SimplifiedMnList};
use firo_rs::p2p::{
    AddrV2, InvType, Inventory, NetworkMessage, PeerConfig, PeerConnection, ServiceFlags,
};
use firo_rs::pow::{EpochContext, clamped_epoch_number, verify_header};
use firo_rs::primitives::encoding::deserialize;
use firo_rs::{Block, BlockHash, HeaderPow, Network};
use serde_json::Value;
use tokio::net::lookup_host;

const FIXTURES_JSON: &str = include_str!("fixtures/mainnet_fixtures.json");

fn fixture_block_hash(key: &str) -> BlockHash {
    let v: Value = serde_json::from_str(FIXTURES_JSON).expect("valid mainnet_fixtures.json");
    v[key]["hash"]
        .as_str()
        .expect("block hash in fixture")
        .parse()
        .expect("valid block hash hex")
}

async fn resolve_mainnet_candidates(limit: usize) -> Vec<SocketAddr> {
    let port = Network::Mainnet.default_p2p_port();
    let mut addrs = Vec::new();
    for seed in Network::Mainnet.dns_seeds() {
        let host = format!("{seed}:{port}");
        if let Ok(Ok(iter)) = tokio::time::timeout(Duration::from_secs(4), lookup_host(&host)).await
        {
            for addr in iter {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                    if addrs.len() >= limit {
                        return addrs;
                    }
                }
            }
        }
    }
    addrs
}

async fn connect_full_node(candidates: &[SocketAddr]) -> (SocketAddr, PeerConnection) {
    for &addr in candidates {
        let mut cfg = PeerConfig::new(Network::Mainnet);
        cfg.timeout = Duration::from_secs(12);
        cfg.send_addrv2 = true;
        cfg.send_headers = true;
        cfg.relay = true;
        cfg.min_peer_protocol_version = 0;

        match PeerConnection::connect(addr, &cfg).await {
            Ok(peer) => {
                let v = peer.peer_version().expect("version set after handshake");
                println!(
                    "[handshake] connected {addr}: proto={} ua={:?} height={} services=0x{:x} addrv2={}",
                    v.version,
                    v.user_agent,
                    v.start_height,
                    v.services.0,
                    peer.peer_supports_addrv2()
                );
                if v.services.contains(ServiceFlags::NETWORK) && v.start_height > 1_426_174 {
                    return (addr, peer);
                }
            }
            Err(e) => {
                println!("[handshake] skip {addr}: {e}");
            }
        }
    }
    panic!("failed to connect to any synced full-node peer from mainnet DNS seeds");
}

#[derive(Default)]
struct AddrStats {
    total: usize,
    v4: usize,
    v6: usize,
    tor_v3: usize,
    i2p: usize,
}

impl AddrStats {
    fn record(&mut self, msg: &NetworkMessage) -> bool {
        match msg {
            NetworkMessage::Addr(list) => {
                self.total += list.len();
                for entry in list {
                    match entry.addr.addr.to_socket_addr() {
                        SocketAddr::V4(_) => self.v4 += 1,
                        SocketAddr::V6(_) => self.v6 += 1,
                    }
                }
                println!(
                    "[addr] received {} v1 addrs (total={}, v4={}, v6={})",
                    list.len(),
                    self.total,
                    self.v4,
                    self.v6
                );
                true
            }
            NetworkMessage::AddrV2(list) => {
                self.total += list.len();
                for entry in list {
                    match &entry.addr {
                        AddrV2::Ipv4(_) => self.v4 += 1,
                        AddrV2::Ipv6(_) | AddrV2::Cjdns(_) => self.v6 += 1,
                        AddrV2::TorV3(_) => {
                            self.tor_v3 += 1;
                            assert!(entry.addr.to_tor_v3_hostname().is_some());
                        }
                        AddrV2::I2p(_) => {
                            self.i2p += 1;
                            assert!(entry.addr.to_i2p_hostname().is_some());
                        }
                        AddrV2::TorV2(_) | AddrV2::Unknown { .. } => {}
                    }
                }
                println!(
                    "[addrv2] received {} entries (total={}, v4={}, v6={}, torv3={}, i2p={})",
                    list.len(),
                    self.total,
                    self.v4,
                    self.v6,
                    self.tor_v3,
                    self.i2p
                );
                true
            }
            _ => false,
        }
    }
}

#[tokio::test]
#[ignore = "requires live internet access to Firo mainnet P2P peers"]
async fn mainnet_p2p_crawl_headers_blocks_mnlist_and_mempool() {
    // 1. Resolve DNS seeds.
    let candidates = resolve_mainnet_candidates(24).await;
    assert!(
        !candidates.is_empty(),
        "DNS seeds returned zero mainnet peer addresses"
    );
    println!("[dns] resolved {} candidate peers", candidates.len());

    // 2. Handshake with a synced mainnet full node.
    let (peer_addr, mut peer) = connect_full_node(&candidates).await;
    println!("[sync] using mainnet peer {peer_addr}");

    // Request addresses immediately after handshake so we catch the peer's first
    // `SendMessages` flush (before `nNextAddrSend` advances by Poisson ~30s), while
    // also tolerating trickle-delayed `addr`/`addrv2` responses during subsequent steps.
    peer.request_addr().await.expect("send getaddr");

    // 3. Ping liveness check.
    let mut addrs = AddrStats::default();

    peer.send(&NetworkMessage::Ping(0x1234_5678_9abc_def0))
        .await
        .expect("send ping");
    loop {
        match peer.recv().await.expect("recv pong") {
            NetworkMessage::Pong(0x1234_5678_9abc_def0) => break,
            NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await.expect("pong"),
            other => {
                let _ = addrs.record(&other);
            }
        }
    }
    println!("[ping] pong ok");
    if peer.peer_version().is_some_and(|v| v.version >= 90030) {
        assert!(
            peer.peer_supports_addrv2(),
            "expected BIP155 sendaddrv2 negotiation with Firo v0.14.18+ peer"
        );
    }

    // 4. `getheaders` from mainnet genesis.
    let genesis_hash = Network::Mainnet.params().genesis_hash;
    peer.request_headers(vec![genesis_hash], BlockHash::ZERO)
        .await
        .expect("send getheaders");
    let headers = loop {
        match peer.recv().await.expect("recv headers") {
            NetworkMessage::Headers(h) => break h.headers,
            NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await.expect("pong"),
            other => {
                let _ = addrs.record(&other);
            }
        }
    };
    assert_eq!(headers.len(), 2_000, "expected 2,000 headers from genesis");
    assert_eq!(headers[0].prev_blockhash, genesis_hash);
    for pair in headers.windows(2) {
        assert_eq!(pair[1].prev_blockhash, pair[0].block_hash());
    }
    println!(
        "[headers] received {} chained headers (block 1 = {})",
        headers.len(),
        headers[0].block_hash()
    );

    // 5. Download real blocks across all 3 PoW eras via `getdata`.
    let legacy_hash = fixture_block_hash("legacy_block_1");
    let mtp_hash = fixture_block_hash("mtp_block_120000");
    let firopow_hash = fixture_block_hash("firopow_block_1426174");
    assert_eq!(headers[0].block_hash(), legacy_hash);

    peer.request_data(vec![
        Inventory::block(legacy_hash),
        Inventory::block(mtp_hash),
        Inventory::block(firopow_hash),
    ])
    .await
    .expect("send getdata");

    let mut fetched: Vec<Block> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while fetched.len() < 3 && Instant::now() < deadline {
        match peer.recv().await.expect("recv block") {
            NetworkMessage::Block(blk) => {
                let h = blk.block_hash();
                let (merkle, mutated) = blk.compute_merkle_root();
                assert!(!mutated);
                assert_eq!(merkle, blk.header.merkle_root);
                println!(
                    "[block] decoded {h} (txs={}, pow={:?})",
                    blk.transactions.len(),
                    match blk.header.pow {
                        HeaderPow::Legacy { .. } => "Legacy",
                        HeaderPow::Mtp { .. } => "Mtp",
                        HeaderPow::ProgPow { .. } => "ProgPow",
                    }
                );
                fetched.push(blk);
            }
            NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await.expect("pong"),
            other => {
                let _ = addrs.record(&other);
            }
        }
    }
    assert_eq!(fetched.len(), 3, "expected all 3 era blocks via P2P");

    let firopow_blk = fetched
        .iter()
        .find(|b| b.block_hash() == firopow_hash)
        .expect("firopow block fetched");
    let HeaderPow::ProgPow { height, .. } = firopow_blk.header.pow else {
        panic!("expected ProgPow header");
    };
    let epoch = clamped_epoch_number(height, Network::Mainnet);
    let ctx = EpochContext::new(epoch);
    verify_header(&firopow_blk.header, Network::Mainnet, &ctx).expect("verify FiroPoW");
    println!("[pow] verified live P2P FiroPoW block {height} (epoch {epoch})");

    // 6. Live DIP4 `getmnlistd` -> `mnlistdiff` verification against `firopow_hash`.
    peer.request_mnlist_diff(genesis_hash, firopow_hash)
        .await
        .expect("send getmnlistd");
    let diff = loop {
        match peer.recv().await.expect("recv mnlistdiff") {
            NetworkMessage::MnListDiff(d) => break d,
            NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await.expect("pong"),
            other => {
                let _ = addrs.record(&other);
            }
        }
    };
    assert_eq!(diff.block_hash, firopow_hash);

    let (pmt_root, pmt_matches) = diff
        .cb_tx_merkle_tree
        .extract_matches()
        .expect("valid partial merkle tree");
    assert_eq!(pmt_root, firopow_blk.header.merkle_root);
    assert_eq!(pmt_matches.len(), 1);
    assert_eq!(pmt_matches[0].as_bytes(), diff.cb_tx.txid().as_bytes());

    let cbtx: CbTx = deserialize(&diff.cb_tx.extra_payload).expect("decode CbTx");
    let mn_list = SimplifiedMnList::new(BlockHash::ZERO)
        .apply_diff(&diff)
        .expect("apply mnlistdiff");
    let (mn_root, mutated) = mn_list.calc_merkle_root();
    assert!(!mutated);
    assert_eq!(
        mn_root, cbtx.merkle_root_mn_list,
        "computed MN list merkle root must match CbTx.merkle_root_mn_list"
    );
    let valid_mns = mn_list.iter().filter(|m| m.is_valid).count();
    println!(
        "[mnlistdiff] verified {} masternodes ({valid_mns} valid), {} new quorums at height {}",
        mn_list.len(),
        diff.new_quorums.len(),
        cbtx.height
    );

    // 7. Live `mempool` request (only if peer advertises NODE_BLOOM) + wait for any trickled `addr`.
    if peer
        .peer_version()
        .is_some_and(|v| v.services.contains(ServiceFlags::BLOOM))
    {
        peer.request_mempool().await.expect("send mempool");
    }
    peer.set_timeout(Duration::from_secs(5));
    let mut seen_msgs = 0usize;
    let stream_end = Instant::now() + Duration::from_secs(if addrs.total > 0 { 4 } else { 35 });
    while Instant::now() < stream_end {
        match peer.recv().await {
            Ok(NetworkMessage::Inv(items)) => {
                let tx_invs = items
                    .iter()
                    .filter(|i| matches!(i.inv_type, InvType::Tx | InvType::WitnessTx))
                    .count();
                let cl_invs = items
                    .iter()
                    .filter(|i| i.inv_type == InvType::ChainLockSig)
                    .count();
                let is_invs = items
                    .iter()
                    .filter(|i| i.inv_type == InvType::InstantSendLock)
                    .count();
                println!(
                    "[stream] inv: total={} tx={tx_invs} clsig={cl_invs} islock={is_invs}",
                    items.len()
                );
                seen_msgs += 1;
            }
            Ok(NetworkMessage::Ping(n)) => {
                let _ = peer.send(&NetworkMessage::Pong(n)).await;
            }
            Ok(other) => {
                if !addrs.record(&other) {
                    println!("[stream] received {}", other.command());
                }
                seen_msgs += 1;
                if addrs.total > 0 && seen_msgs >= 2 {
                    break;
                }
            }
            Err(_) => {
                if addrs.total > 0 {
                    break;
                }
            }
        }
    }
    assert!(addrs.total > 0, "expected peer to answer getaddr");
    println!(
        "[stream] finished listening ({seen_msgs} messages observed, addrs={})",
        addrs.total
    );
}
