//! End-to-end demonstration of HD key derivation, transparent funding, Spark minting,
//! and Spark V2 private spending via the top-level `firo-rs` umbrella crate.
//!
//! Run with:
//! ```text
//! cargo run --features wallet --example wallet_spark_flow --release
//! ```

use firo_rs::crypto::mnemonic::Mnemonic;
use firo_rs::hashes::{BlockHash, Sha256};
use firo_rs::spark::{Params, SpendTransactionVersion};
use firo_rs::wallet::{
    CoverSetSnapshot, DEFAULT_SPARK_NCOUNT, MemoryStore, SparkRecipient, TransparentRecipient,
    Wallet, WalletKeyring,
};
use firo_rs::{Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, TxType};
use zeroize::Zeroize;

fn main() {
    let mnemonic = Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .expect("valid BIP39 mnemonic");
    let mut seed = mnemonic.to_seed("");

    // Use `Params::test_params()` for fast demo proving (`Params::default_params()` for mainnet).
    let keyring = WalletKeyring::from_seed_with_params(
        &seed,
        Network::Regtest,
        Params::test_params(),
        DEFAULT_SPARK_NCOUNT,
    )
    .expect("valid keyring");
    seed.zeroize();
    let mut wallet = Wallet::new(keyring, MemoryStore::new());

    let t_addr = wallet
        .new_transparent_address()
        .expect("transparent address");
    let s_addr = wallet.spark_default_address().expect("spark address");
    println!("Transparent address : {t_addr}");
    println!(
        "Spark address       : {}",
        wallet.keyring().encode_spark_address(&s_addr).unwrap()
    );

    // Simulate receiving 10 FIRO transparently.
    let funding_tx = Transaction {
        version: 2,
        tx_type: TxType::Normal,
        inputs: vec![TxIn::new(
            OutPoint::new(firo_rs::hashes::Txid::from_bytes([0x99; 32]), 0),
            ScriptBuf::from_bytes(vec![0x01]),
        )],
        outputs: vec![TxOut::new(
            Amount::from_sat(10 * firo_rs::primitives::COIN),
            t_addr.script_pubkey(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    wallet.scan_transaction(&funding_tx, Some(1), 1).unwrap();
    println!(
        "Funded transparent  : {} sat",
        wallet.transparent_balance().to_sat()
    );

    // Mint two Spark coins (4 FIRO + 3 FIRO) to populate a 2-coin cover set.
    let (mint_tx, mint_payload) = wallet
        .create_spark_mint_tx(
            &[
                SparkRecipient {
                    address: s_addr,
                    amount: Amount::from_sat(4 * firo_rs::primitives::COIN),
                    memo: "vault-1".to_string(),
                },
                SparkRecipient {
                    address: s_addr,
                    amount: Amount::from_sat(3 * firo_rs::primitives::COIN),
                    memo: "vault-2".to_string(),
                },
            ],
            FeeRate::from_sat_per_kb(1_000),
        )
        .expect("mint tx");
    wallet.scan_transaction(&mint_tx, Some(2), 1).unwrap();
    println!(
        "Spark balance       : {} sat",
        wallet.spark_balance().to_sat()
    );

    // Register cover-set snapshot and construct a Spark V2 Spend.
    let snapshot = CoverSetSnapshot::from_coins(
        1,
        BlockHash::from_bytes([0x11; 32]),
        *Sha256::hash(b"demo-cover-set").as_bytes(),
        &mint_payload.coins,
    );
    wallet.put_cover_set(snapshot).unwrap();

    let (spend_tx, _spend_payload) = wallet
        .create_spark_spend_tx(
            &[TransparentRecipient {
                address: t_addr,
                amount: Amount::from_sat(firo_rs::primitives::COIN),
            }],
            &[SparkRecipient {
                address: s_addr,
                amount: Amount::from_sat(2 * firo_rs::primitives::COIN),
                memo: "private transfer".to_string(),
            }],
            Amount::from_sat(10_000),
            SpendTransactionVersion::V2,
        )
        .expect("spark v2 spend");
    wallet.scan_transaction(&spend_tx, Some(3), 1).unwrap();

    println!("Spark V2 spend txid : {}", spend_tx.txid());
    println!(
        "Post-spend Spark    : {} sat",
        wallet.spark_balance().to_sat()
    );
    println!(
        "Post-spend total    : {} sat",
        wallet.total_balance().to_sat()
    );
}
