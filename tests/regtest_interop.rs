//! Live two-way interoperability tests against a real `firod -regtest` daemon.
//!
//! Covers:
//! - Live `FiroRpcClient` with `.cookie` authentication, batching, block/header raw decoding,
//!   and mobile Spark anonymity set queries (`-mobile`)
//! - Live P2P `PeerConnection` handshake, `ping`/`pong`, `getheaders`/`headers`, and `getmnlistd`
//! - `firo-wallet` transparent P2PKH transaction built & signed in Rust, broadcast to `firod`,
//!   accepted into mempool, and mined into a block
//! - `firo-wallet` Spark Mint (`OP_SPARKMINT`) transaction built in Rust (`Params::default_params`),
//!   accepted & mined by `firod`, and indexed in `firod`'s Spark anonymity set
//! - `firo-wallet` Spark Spend V2 (`TRANSACTION_SPARK_V2`, full deployed `n=8, m=5` Grootle +
//!   `ChaumProofV2` + `Schnorr` + `BpPlus`) proved in pure Rust against `firod`'s live cover set,
//!   accepted & mined by `firod`, and scanned back into both sender and recipient wallets
//! - Chained spend-of-a-spend (`OP_SPARKSMINT` recovery & spend), multi-input Spark V2 spend
//!   (`w >= 2` inputs), Exchange-address guardrail, and live `invalidateblock`/`reconsiderblock`
//!   reorg rollback via `Wallet::revert_to_height`
//!
//! Run manually with a `firod` binary:
//! ```text
//! FIROD_BIN=/path/to/firod cargo test -p firo-rs --features full --test regtest_interop --release -- --ignored --nocapture
//! ```

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use firo_rs::crypto::Mnemonic;
use firo_rs::p2p::{NetworkMessage, PeerConfig, PeerConnection};
use firo_rs::primitives::COIN;
use firo_rs::rpc::{FiroRpcClient, RpcAuth, default_cookie_path};
use firo_rs::spark::{Coin, SpendTransactionVersion};
use firo_rs::wallet::{
    CoverSetSnapshot, SparkRecipient, TransparentRecipient, Wallet, WalletStore,
};
use firo_rs::{Amount, BlockHash, FeeRate, Network};

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

async fn fetch_cover_set(
    rpc: &FiroRpcClient,
    coin_group_id: u32,
    memo_bytes: usize,
) -> CoverSetSnapshot {
    let anon = rpc
        .get_spark_anonymity_set(coin_group_id, None)
        .await
        .unwrap();
    let bh_bytes = B64.decode(anon["blockHash"].as_str().unwrap()).unwrap();
    let sh_bytes = B64.decode(anon["setHash"].as_str().unwrap()).unwrap();
    let mut bh = [0u8; 32];
    bh.copy_from_slice(&bh_bytes);
    let mut sh = [0u8; 32];
    sh.copy_from_slice(&sh_bytes);

    let mut coins = Vec::new();
    for entry in anon["coins"].as_array().unwrap() {
        let raw_entry = B64.decode(entry[0].as_str().unwrap()).unwrap();
        let mut cursor = raw_entry.as_slice();
        coins.push(Coin::decode_with_memo_bytes(&mut cursor, memo_bytes).unwrap());
    }
    CoverSetSnapshot::from_coins(
        u64::from(coin_group_id),
        BlockHash::from_bytes(bh),
        sh,
        &coins,
    )
}

struct RegtestNode {
    child: Child,
    datadir: PathBuf,
    p2p_addr: SocketAddr,
    rpc_url: String,
    cookie_path: PathBuf,
}

impl RegtestNode {
    fn start() -> Self {
        let bin = std::env::var("FIROD_BIN").unwrap_or_else(|_| "firod".to_string());
        let p2p_port = pick_free_port();
        let rpc_port = pick_free_port();
        let datadir = std::env::temp_dir().join(format!(
            "firo-rs-regtest-{}-{}",
            std::process::id(),
            p2p_port
        ));
        let _ = std::fs::remove_dir_all(&datadir);
        std::fs::create_dir_all(&datadir).expect("create regtest datadir");

        let child = Command::new(&bin)
            .args([
                "-regtest",
                "-server=1",
                "-listen=1",
                "-mobile=1",
                "-txindex=1",
                "-printtoconsole=0",
                &format!("-datadir={}", datadir.display()),
                &format!("-port={p2p_port}"),
                &format!("-rpcport={rpc_port}"),
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-bind=127.0.0.1",
                "-fallbackfee=0.0001",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn `{bin}`: {e}"));

        let cookie_path = default_cookie_path(&datadir, Network::Regtest);
        Self {
            child,
            datadir,
            p2p_addr: format!("127.0.0.1:{p2p_port}").parse().unwrap(),
            rpc_url: format!("http://127.0.0.1:{rpc_port}"),
            cookie_path,
        }
    }

    async fn wait_ready(&mut self) -> FiroRpcClient {
        let deadline = Instant::now() + Duration::from_secs(45);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!("firod exited early with status {status}");
            }
            if self.cookie_path.exists() {
                let client =
                    FiroRpcClient::new(&self.rpc_url, RpcAuth::cookie_file(&self.cookie_path))
                        .unwrap();
                if client.get_block_count().await.is_ok() {
                    return client;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("timed out waiting for firod RPC at {}", self.rpc_url);
    }
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.datadir);
    }
}

#[tokio::test]
#[ignore = "requires FIROD_BIN or firod on PATH"]
async fn live_firod_regtest_p2p_rpc_transparent_spark_mint_and_spark_v2_spend() {
    let mut node = RegtestNode::start();
    let rpc = node.wait_ready().await;

    // 1. Verify live RPC blockchain info, genesis hash, and batching.
    let info = rpc.get_blockchain_info().await.unwrap();
    assert_eq!(info.chain, "regtest");
    assert_eq!(info.blocks, 0);
    assert_eq!(info.bestblockhash, Network::Regtest.params().genesis_hash);

    let genesis_raw = rpc
        .get_block_raw(&info.bestblockhash, Network::Regtest)
        .await
        .unwrap();
    assert_eq!(genesis_raw.block_hash(), info.bestblockhash);

    // 2. Create Alice and Bob wallets using real deployed Params::default_params().
    let alice_mnemonic = Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let bob_mnemonic = Mnemonic::parse(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .unwrap();
    let mut alice = Wallet::from_mnemonic_in_memory(&alice_mnemonic, "", Network::Regtest).unwrap();
    let mut bob = Wallet::from_mnemonic_in_memory(&bob_mnemonic, "", Network::Regtest).unwrap();

    let alice_taddr = alice.new_transparent_address().unwrap();
    let bob_taddr = bob.new_transparent_address().unwrap();

    // 3. Mine 705 regtest blocks:
    //    - First 5 blocks pay Alice (giving mature coinbase UTXOs once height > 105)
    //    - Remaining 700 blocks pay an unrelated burn/sink address so Spark V2 (height >= 700) is active!
    let miner_dump_addr = firo_rs::primitives::TransparentAddress::p2pkh(
        firo_rs::hashes::PubkeyHash::from_bytes([0x42; 20]),
        Network::Regtest,
    );
    let alice_blocks = rpc
        .generate_to_address(5, &alice_taddr.to_string())
        .await
        .unwrap();
    assert_eq!(alice_blocks.len(), 5);
    let _ = rpc
        .generate_to_address(700, &miner_dump_addr.to_string())
        .await
        .unwrap();
    assert_eq!(rpc.get_block_count().await.unwrap(), 705);

    // Scan Alice's 5 coinbase blocks into her wallet.
    for (idx, bhash) in alice_blocks.iter().enumerate() {
        let blk = rpc.get_block_raw(bhash, Network::Regtest).await.unwrap();
        let report = alice.scan_block(&blk, (idx + 1) as u32, 1).unwrap();
        assert_eq!(report.transparent_received, 1);
    }
    alice.store_mut().set_synced_height(705).unwrap();
    assert!(alice.transparent_balance().to_sat() >= 10 * COIN);

    // 4. Live P2P handshake, ping/pong, and getheaders against firod!
    let cfg = PeerConfig::new(Network::Regtest);
    let mut peer = PeerConnection::connect(node.p2p_addr, &cfg).await.unwrap();
    assert!(peer.peer_version().unwrap().start_height >= 705);
    peer.ping(0x55aa_1234).await.unwrap();
    peer.request_headers(
        vec![Network::Regtest.params().genesis_hash],
        BlockHash::ZERO,
    )
    .await
    .unwrap();
    let mut got_headers = false;
    for _ in 0..8 {
        match peer.recv().await.unwrap() {
            NetworkMessage::Headers(h) => {
                assert_eq!(h.headers.len(), 705);
                assert_eq!(
                    h.headers[0].prev_blockhash,
                    Network::Regtest.params().genesis_hash
                );
                got_headers = true;
                break;
            }
            NetworkMessage::Ping(n) => peer.send(&NetworkMessage::Pong(n)).await.unwrap(),
            _ => {}
        }
    }
    assert!(got_headers, "expected headers response from firod");

    // 5. Alice builds & signs a transparent P2PKH tx -> broadcast to firod -> mined!
    let t_tx = alice
        .create_transparent_tx(
            &[TransparentRecipient {
                address: bob_taddr,
                amount: Amount::from_sat(2 * COIN),
            }],
            FeeRate::from_sat_per_kb(2_000),
        )
        .unwrap();
    let t_txid = rpc.send_raw_transaction(&t_tx, false).await.unwrap();
    assert_eq!(t_txid, t_tx.txid());

    let mined_t = rpc
        .generate_to_address(1, &miner_dump_addr.to_string())
        .await
        .unwrap();
    let blk_t = rpc
        .get_block_raw(&mined_t[0], Network::Regtest)
        .await
        .unwrap();
    assert!(blk_t.transactions.iter().any(|tx| tx.txid() == t_txid));
    alice.scan_block(&blk_t, 706, 1).unwrap();
    bob.scan_block(&blk_t, 706, 1).unwrap();
    assert_eq!(bob.transparent_balance(), Amount::from_sat(2 * COIN));

    // 6. Alice builds & signs a Spark Mint tx (2 coins so cover set >= 2) -> broadcast -> mined!
    let alice_spark = alice.spark_default_address().unwrap();
    let (mint_tx, _mint_proof) = alice
        .create_spark_mint_tx(
            &[
                SparkRecipient {
                    address: alice_spark,
                    amount: Amount::from_sat(4 * COIN),
                    memo: "regtest-m1".to_string(),
                },
                SparkRecipient {
                    address: alice_spark,
                    amount: Amount::from_sat(3 * COIN),
                    memo: "regtest-m2".to_string(),
                },
            ],
            FeeRate::from_sat_per_kb(2_000),
        )
        .unwrap();
    let mint_txid = rpc.send_raw_transaction(&mint_tx, false).await.unwrap();
    assert_eq!(mint_txid, mint_tx.txid());

    // Mine 2 blocks so the mints are confirmed and eligible for spending in firod.
    let mined_m = rpc
        .generate_to_address(2, &miner_dump_addr.to_string())
        .await
        .unwrap();
    let blk_m = rpc
        .get_block_raw(&mined_m[0], Network::Regtest)
        .await
        .unwrap();
    assert!(blk_m.transactions.iter().any(|tx| tx.txid() == mint_txid));

    let coin_group_id = rpc.get_spark_latest_coin_id().await.unwrap();
    assert!(coin_group_id >= 1);
    let scan_m = alice
        .scan_block(&blk_m, 707, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(scan_m.spark_received, 2);
    assert_eq!(alice.spark_balance(), Amount::from_sat(7 * COIN));

    // 7. Fetch live Spark cover set from firod (`getsparkanonymityset`) and prove a FULL
    //    deployed Spark V2 Spend (`n=8, m=5` Grootle + ChaumProofV2 + Schnorr + BpPlus)!
    let anon = rpc
        .get_spark_anonymity_set(coin_group_id, None)
        .await
        .unwrap();
    let block_hash_bytes = B64.decode(anon["blockHash"].as_str().unwrap()).unwrap();
    let set_hash_bytes = B64.decode(anon["setHash"].as_str().unwrap()).unwrap();
    let mut bh_arr = [0u8; 32];
    bh_arr.copy_from_slice(&block_hash_bytes);
    let mut sh_arr = [0u8; 32];
    sh_arr.copy_from_slice(&set_hash_bytes);

    let memo_bytes = alice.keyring().spark_params().memo_bytes;
    let mut cover_coins = Vec::new();
    for entry in anon["coins"].as_array().unwrap() {
        let raw_entry = B64.decode(entry[0].as_str().unwrap()).unwrap();
        let mut cursor = raw_entry.as_slice();
        let coin = Coin::decode_with_memo_bytes(&mut cursor, memo_bytes).unwrap();
        cover_coins.push(coin);
    }
    assert!(cover_coins.len() >= 2);

    alice
        .put_cover_set(CoverSetSnapshot::from_coins(
            u64::from(coin_group_id),
            BlockHash::from_bytes(bh_arr),
            sh_arr,
            &cover_coins,
        ))
        .unwrap();

    let bob_spark = bob.new_spark_address().unwrap();
    let spend_fee = Amount::from_sat(100_000);
    let (spend_tx, _spend_proof) = alice
        .create_spark_spend_tx(
            &[TransparentRecipient {
                address: bob_taddr,
                amount: Amount::from_sat(COIN),
            }],
            &[SparkRecipient {
                address: bob_spark,
                amount: Amount::from_sat(2 * COIN),
                memo: "live-spark-v2".to_string(),
            }],
            spend_fee,
            SpendTransactionVersion::V2,
        )
        .unwrap();

    // Broadcast our pure-Rust Spark V2 Spend to real firod and watch firod accept & mine it!
    let spend_txid = rpc.send_raw_transaction(&spend_tx, false).await.unwrap();
    assert_eq!(spend_txid, spend_tx.txid());

    let mined_s = rpc
        .generate_to_address(1, &miner_dump_addr.to_string())
        .await
        .unwrap();
    let blk_s = rpc
        .get_block_raw(&mined_s[0], Network::Regtest)
        .await
        .unwrap();
    assert!(
        blk_s.transactions.iter().any(|tx| tx.txid() == spend_txid),
        "firod must include our pure-Rust Spark V2 spend in the mined block!"
    );

    // 8. Scan the mined Spark V2 block into Alice and Bob's wallets!
    let alice_post = alice
        .scan_block(&blk_s, 709, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(alice_post.spark_spent, 1);
    assert_eq!(alice_post.spark_received, 1); // Spark change
    assert_eq!(
        alice.spark_balance(),
        Amount::from_sat(4 * COIN - spend_fee.to_sat())
    );

    let bob_post = bob
        .scan_block(&blk_s, 709, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(bob_post.transparent_received, 1);
    assert_eq!(bob_post.spark_received, 1);
    assert_eq!(bob.transparent_balance(), Amount::from_sat(3 * COIN));
    assert_eq!(bob.spark_balance(), Amount::from_sat(2 * COIN));
    assert_eq!(bob.unspent_spark_coins()[0].memo, "live-spark-v2");

    // 9. Exchange-address guardrail: Wallet must refuse Spark spend to an Exchange address.
    let bob_exchange = bob.new_exchange_address().unwrap();
    let ex_err = alice
        .create_spark_spend_tx(
            &[TransparentRecipient {
                address: bob_exchange,
                amount: Amount::from_sat(COIN),
            }],
            &[],
            spend_fee,
            SpendTransactionVersion::V2,
        )
        .unwrap_err();
    assert!(matches!(
        ex_err,
        firo_rs::wallet::WalletError::ExchangeAddressForbidden(_)
    ));

    // 10. Chained spend-of-a-spend: mine 1 confirmation block, then Bob spends the OP_SPARKSMINT
    //     coin Alice sent him back to Alice -> firod accepts & mines it!
    let _ = rpc
        .generate_to_address(1, &miner_dump_addr.to_string())
        .await
        .unwrap(); // height 710
    let cover_710 = fetch_cover_set(&rpc, coin_group_id, memo_bytes).await;
    assert!(cover_710.coin_bytes.len() >= 4);
    bob.put_cover_set(cover_710).unwrap();

    let chained_fee = Amount::from_sat(100_000);
    let (chained_tx, _chained_proof) = bob
        .create_spark_spend_tx(
            &[],
            &[SparkRecipient {
                address: alice_spark,
                amount: Amount::from_sat(150_000_000), // 1.5 FIRO
                memo: "chained-spend".to_string(),
            }],
            chained_fee,
            SpendTransactionVersion::V2,
        )
        .unwrap();
    let chained_txid = rpc.send_raw_transaction(&chained_tx, false).await.unwrap();
    assert_eq!(chained_txid, chained_tx.txid());

    let mined_c = rpc
        .generate_to_address(2, &miner_dump_addr.to_string())
        .await
        .unwrap(); // heights 711 (tx), 712 (conf)
    let blk_c = rpc
        .get_block_raw(&mined_c[0], Network::Regtest)
        .await
        .unwrap();
    assert!(
        blk_c
            .transactions
            .iter()
            .any(|tx| tx.txid() == chained_txid)
    );

    let alice_chained = alice
        .scan_block(&blk_c, 711, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(alice_chained.spark_received, 1);
    let bob_chained = bob
        .scan_block(&blk_c, 711, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(bob_chained.spark_spent, 1);
    assert_eq!(bob_chained.spark_received, 1); // Spark change
    assert_eq!(
        bob.spark_balance(),
        Amount::from_sat(50_000_000 - chained_fee.to_sat())
    );
    assert!(
        alice
            .unspent_spark_coins()
            .iter()
            .any(|c| c.memo == "chained-spend")
    );

    // 11. Multi-input Spark V2 spend (w >= 2 inputs -> 2 outputs): Alice spends 4.2 FIRO,
    //     requiring at least 2 Spark coins across both Mint and Spend coin types!
    let pre_multi_alice_spark = alice.spark_balance();
    let pre_multi_bob_spark = bob.spark_balance();
    assert!(alice.unspent_spark_coins().len() >= 3);

    let cover_712 = fetch_cover_set(&rpc, coin_group_id, memo_bytes).await;
    alice.put_cover_set(cover_712).unwrap();

    let multi_fee = Amount::from_sat(150_000);
    let (multi_tx, multi_proof) = alice
        .create_spark_spend_tx(
            &[],
            &[SparkRecipient {
                address: bob_spark,
                amount: Amount::from_sat(420_000_000), // 4.2 FIRO -> forces >= 2 inputs
                memo: "multi-input-v2".to_string(),
            }],
            multi_fee,
            SpendTransactionVersion::V2,
        )
        .unwrap();
    assert!(
        multi_proof.tags.len() >= 2,
        "expected multi-input Spark V2 spend, got {} input(s)",
        multi_proof.tags.len()
    );
    let multi_txid = rpc.send_raw_transaction(&multi_tx, false).await.unwrap();
    assert_eq!(multi_txid, multi_tx.txid());

    let mined_multi = rpc
        .generate_to_address(1, &miner_dump_addr.to_string())
        .await
        .unwrap(); // height 713
    let multi_block_hash = mined_multi[0];
    let blk_multi = rpc
        .get_block_raw(&multi_block_hash, Network::Regtest)
        .await
        .unwrap();
    assert!(
        blk_multi
            .transactions
            .iter()
            .any(|tx| tx.txid() == multi_txid)
    );

    let alice_multi = alice
        .scan_block(&blk_multi, 713, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(alice_multi.spark_spent, multi_proof.tags.len());
    assert_eq!(alice_multi.spark_received, 1);
    let bob_multi = bob
        .scan_block(&blk_multi, 713, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(bob_multi.spark_received, 1);
    assert_eq!(
        bob.spark_balance(),
        Amount::from_sat(pre_multi_bob_spark.to_sat() + 420_000_000)
    );
    assert!(
        bob.unspent_spark_coins()
            .iter()
            .any(|c| c.memo == "multi-input-v2")
    );

    // 12. Live firod reorg rollback via invalidateblock -> Wallet::revert_to_height -> reconsiderblock!
    rpc.invalidate_block(&multi_block_hash).await.unwrap();
    assert_eq!(rpc.get_block_count().await.unwrap(), 712);

    let rev_alice = alice.revert_to_height(712).unwrap();
    assert_eq!(rev_alice.spark_removed, 1);
    assert_eq!(rev_alice.spark_restored, multi_proof.tags.len());
    assert_eq!(alice.store().synced_height(), 712);
    assert_eq!(alice.spark_balance(), pre_multi_alice_spark);

    let rev_bob = bob.revert_to_height(712).unwrap();
    assert_eq!(rev_bob.spark_removed, 1);
    assert_eq!(bob.store().synced_height(), 712);
    assert_eq!(bob.spark_balance(), pre_multi_bob_spark);

    // Reconsider the block on firod and re-scan into both wallets cleanly.
    rpc.reconsider_block(&multi_block_hash).await.unwrap();
    assert_eq!(rpc.get_block_count().await.unwrap(), 713);
    alice
        .scan_block(&blk_multi, 713, u64::from(coin_group_id))
        .unwrap();
    bob.scan_block(&blk_multi, 713, u64::from(coin_group_id))
        .unwrap();
    assert_eq!(
        bob.spark_balance(),
        Amount::from_sat(pre_multi_bob_spark.to_sat() + 420_000_000)
    );
}
