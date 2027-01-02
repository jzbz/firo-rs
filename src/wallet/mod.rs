//! Unified Firo HD wallet crate covering transparent BIP44 and Spark privacy accounts.
//!
//! Provides:
//! - [`WalletKeyring`]: BIP39/BIP32/BIP44 (`m/44'/136'/0'/...`) transparent + Firo Core
//!   compatible Spark spend/view key derivation (`m/44'/<coin>'/0'/6/<ncount>`)
//! - [`WalletStore`], [`MemoryStore`], [`JsonFileStore`], and [`EncryptedFileStore`]: pluggable
//!   UTXO, Spark coin, and cover-set state persistence
//! - [`Wallet`] and watch-only [`ViewWallet`]: full spending wallets and read-only view wallets
//! - Transparent P2PKH, Spark Mint (`OP_SPARKMINT`), and Spark Spend V1/V2 (`OP_SPARKSPEND`
//!   + `OP_SPARKSMINT`) transaction builders with the Exchange-address safety guardrail
//! - Block and transaction scanner that tracks transparent UTXOs, recovers Spark coins, and
//!   detects Spark spends via on-chain linking tags
//!
//! # Examples
//!
//! ```
//! use firo_rs::crypto::Mnemonic;
//! use firo_rs::primitives::Network;
//! use firo_rs::wallet::Wallet;
//!
//! let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
//! let mnemonic = Mnemonic::parse(phrase).unwrap();
//! let mut wallet = Wallet::from_mnemonic_in_memory(&mnemonic, "", Network::Mainnet).unwrap();
//! let t_addr = wallet.new_transparent_address().unwrap();
//! let ex_addr = wallet.new_exchange_address().unwrap();
//! let spark_addr = wallet.spark_default_address().unwrap();
//! assert!(!t_addr.is_exchange());
//! assert!(ex_addr.is_exchange());
//! assert!(wallet.keyring().encode_spark_address(&spark_addr).unwrap().starts_with("sm1"));
//! ```

pub mod builder;
pub mod error;
pub mod keys;
pub mod scanner;
pub mod store;
#[allow(clippy::module_inception)]
pub mod wallet;

pub use builder::{
    CoinSelection, DUST_THRESHOLD, SparkRecipient, TransparentRecipient,
    build_spark_mint_tx_at_height_with_rng, build_spark_mint_tx_with_rng,
    build_spark_spend_tx_with_rng, build_transparent_tx, build_transparent_tx_at_height,
    mint_serial_context, select_spark_coins, select_utxos, select_utxos_at_height,
};
pub use error::WalletError;
pub use keys::{
    BIP44_EXTERNAL_CHAIN, BIP44_INTERNAL_CHAIN, BIP44_PURPOSE, BIP44_SPARK_INDEX,
    BIP44_TEST_COIN_TYPE, DEFAULT_SPARK_NCOUNT, SPARK_CHANGE_DIVERSIFIER, ViewKeyring,
    WalletKeyring, bip44_coin_type,
};
pub use scanner::{
    ScanReport, extract_spark_coins, extract_spark_spend_tags, scan_block, scan_block_view,
    scan_transaction, scan_transaction_view, transaction_serial_context,
};
pub use store::{
    COINBASE_MATURITY, CoverSetSnapshot, DEFAULT_KDF_ITERATIONS, EncryptedFileStore, JsonFileStore,
    MAX_KDF_ITERATIONS, MAX_WALLET_FILE_BYTES, MemoryStore, ReorgReport, SparkCoinRecord,
    TrackedAddress, TransparentUtxo, WalletSnapshot, WalletStore,
};
pub use wallet::{ViewWallet, Wallet};

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use std::collections::BTreeMap;

    use crate::crypto::keys::{EcdsaSignature, PublicKey};
    use crate::crypto::mnemonic::Mnemonic;
    use crate::crypto::sighash::{SighashType, legacy_sighash};
    use crate::hashes::{BlockHash, Sha256, Txid};
    use crate::primitives::{
        Amount, COIN, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, TxType,
    };
    use crate::spark::{Params, SpendTransaction, SpendTransactionVersion};
    use getrandom::SysRng;
    use rand_core::UnwrapErr;

    use super::*;

    fn test_wallet_from_phrase(phrase: &str, network: Network) -> Wallet<MemoryStore> {
        let mnemonic = Mnemonic::parse(phrase).unwrap();
        let seed = mnemonic.to_seed("");
        let keyring = WalletKeyring::from_seed_with_params(
            &seed,
            network,
            Params::test_params(),
            DEFAULT_SPARK_NCOUNT,
        )
        .unwrap();
        Wallet::new(keyring, MemoryStore::new())
    }

    #[test]
    fn hd_key_derivation_is_deterministic_and_network_aware() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = Mnemonic::parse(phrase).unwrap();
        let kr1 = WalletKeyring::from_mnemonic(&m, "", Network::Mainnet).unwrap();
        let kr2 = WalletKeyring::from_mnemonic(&m, "", Network::Mainnet).unwrap();

        let (_, _, addr1) = kr1.derive_transparent_key(false, 0).unwrap();
        let (_, _, addr2) = kr2.derive_transparent_key(false, 0).unwrap();
        assert_eq!(addr1, addr2);
        assert!(addr1.to_string().starts_with('a') || addr1.to_string().starts_with('Z'));

        let ex = kr1.derive_exchange_address(false, 0).unwrap();
        assert!(ex.is_exchange());
        assert!(ex.to_string().starts_with("EXX"));

        let s1 = kr1
            .encode_spark_address(&kr1.spark_default_address().unwrap())
            .unwrap();
        let s2 = kr2
            .encode_spark_address(&kr2.spark_default_address().unwrap())
            .unwrap();
        assert_eq!(s1, s2);
        assert!(s1.starts_with("sm1"));

        let kr_reg = WalletKeyring::from_mnemonic(&m, "", Network::Regtest).unwrap();
        let s_reg = kr_reg
            .encode_spark_address(&kr_reg.spark_default_address().unwrap())
            .unwrap();
        assert!(s_reg.starts_with("sr1"));
    }

    #[test]
    fn transparent_mint_and_spark_v2_spend_end_to_end() {
        let alice_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let bob_phrase =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";

        let mut alice = test_wallet_from_phrase(alice_phrase, Network::Regtest);
        let mut bob = test_wallet_from_phrase(bob_phrase, Network::Regtest);

        // 1. Fund Alice's first transparent receiving address with 10 FIRO.
        let alice_taddr = alice.new_transparent_address().unwrap();
        let funding_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([0x99; 32]), 0),
                ScriptBuf::from_bytes(vec![1, 2, 3]),
            )],
            outputs: vec![TxOut::new(
                Amount::from_sat(10 * COIN),
                alice_taddr.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let r_fund = alice.scan_transaction(&funding_tx, Some(100), 1).unwrap();
        assert_eq!(r_fund.transparent_received, 1);
        assert_eq!(alice.transparent_balance(), Amount::from_sat(10 * COIN));

        // 2. Alice sends 1 FIRO transparently to Bob and verifies ECDSA signature.
        let bob_taddr = bob.new_transparent_address().unwrap();
        let t_tx = alice
            .create_transparent_tx(
                &[TransparentRecipient {
                    address: bob_taddr,
                    amount: Amount::from_sat(COIN),
                }],
                FeeRate::from_sat_per_kb(1_000),
            )
            .unwrap();
        // Verify the P2PKH ECDSA signature against legacy_sighash.
        let script_sig_bytes = t_tx.inputs[0].script_sig.as_bytes();
        let sig_len = script_sig_bytes[0] as usize;
        let der_sig = &script_sig_bytes[1..sig_len]; // excludes trailing sighash byte
        let sighash_byte = script_sig_bytes[sig_len];
        assert_eq!(sighash_byte, SighashType::ALL.to_u8());
        let pk_len = script_sig_bytes[sig_len + 1] as usize;
        let pk_bytes = &script_sig_bytes[sig_len + 2..sig_len + 2 + pk_len];
        let pk = PublicKey::from_slice(pk_bytes).unwrap();
        let sig = EcdsaSignature::from_der(der_sig).unwrap();
        let sighash = legacy_sighash(&t_tx, 0, &alice_taddr.script_pubkey(), SighashType::ALL);
        pk.verify_digest(sighash.as_bytes(), &sig).unwrap();

        let r_alice_t = alice.scan_transaction(&t_tx, Some(101), 1).unwrap();
        assert_eq!(r_alice_t.transparent_spent, 1);
        assert_eq!(r_alice_t.transparent_received, 1); // change
        let r_bob_t = bob.scan_transaction(&t_tx, Some(101), 1).unwrap();
        assert_eq!(r_bob_t.transparent_received, 1);
        assert_eq!(bob.transparent_balance(), Amount::from_sat(COIN));

        // 3. Alice mints two Spark coins (3 FIRO and 2 FIRO) to herself so the cover set has >= 2 coins.
        let alice_spark_addr = alice.spark_default_address().unwrap();
        let mut rng = UnwrapErr(SysRng);
        let (mint_tx, spark_mint) = alice
            .create_spark_mint_tx_with_rng(
                &[
                    SparkRecipient {
                        address: alice_spark_addr,
                        amount: Amount::from_sat(3 * COIN),
                        memo: "mint-1".to_string(),
                    },
                    SparkRecipient {
                        address: alice_spark_addr,
                        amount: Amount::from_sat(2 * COIN),
                        memo: "mint-2".to_string(),
                    },
                ],
                FeeRate::from_sat_per_kb(1_000),
                &mut rng,
            )
            .unwrap();
        assert!(spark_mint.verify(alice.keyring().spark_params()).unwrap());

        let r_mint = alice.scan_transaction(&mint_tx, Some(102), 1).unwrap();
        assert_eq!(r_mint.spark_received, 2);
        assert_eq!(alice.spark_balance(), Amount::from_sat(5 * COIN));

        // 4. Register cover set snapshot containing the two minted coins.
        let block_hash = BlockHash::from_bytes([0x33; 32]);
        let set_hash = *Sha256::hash(b"cover-set-1").as_bytes();
        let snapshot = CoverSetSnapshot::from_coins(1, block_hash, set_hash, &spark_mint.coins);
        alice.put_cover_set(snapshot.clone()).unwrap();

        // 5. Exchange-address guardrail MUST reject Spark spend to an Exchange address.
        let bob_exchange = bob.new_exchange_address().unwrap();
        assert!(bob_exchange.is_exchange());
        let err = alice
            .create_spark_spend_tx_with_rng(
                &[TransparentRecipient {
                    address: bob_exchange,
                    amount: Amount::from_sat(COIN),
                }],
                &[],
                Amount::from_sat(10_000),
                SpendTransactionVersion::V2,
                &mut rng,
            )
            .unwrap_err();
        assert!(matches!(err, WalletError::ExchangeAddressForbidden(_)));

        // 6. Alice executes a Spark V2 Spend: 1.5 FIRO private to Bob (with memo) + 0.5 FIRO
        //    transparent to Bob's P2PKH address + 0.0001 FIRO fee (rest returns as Spark change).
        let bob_spark_addr = bob.new_spark_address().unwrap();
        let fee = Amount::from_sat(10_000);
        let (spend_tx, spend_payload) = alice
            .create_spark_spend_tx_with_rng(
                &[TransparentRecipient {
                    address: bob_taddr,
                    amount: Amount::from_sat(COIN / 2),
                }],
                &[SparkRecipient {
                    address: bob_spark_addr,
                    amount: Amount::from_sat(COIN + COIN / 2),
                    memo: "hi bob".to_string(),
                }],
                fee,
                SpendTransactionVersion::V2,
                &mut rng,
            )
            .unwrap();
        assert_eq!(spend_tx.version, 3);
        assert_eq!(spend_tx.tx_type, TxType::SparkV2);

        // Verify the consensus SpendTransaction ZK proof directly!
        let mut cover_sets = BTreeMap::new();
        cover_sets.insert(1u64, spark_mint.coins.clone());
        assert!(
            SpendTransaction::verify_batch(
                alice.keyring().spark_params(),
                &[spend_payload],
                &cover_sets,
                false,
                &mut rng,
            )
            .unwrap()
        );

        // 7. Scan the Spark spend tx into both Alice's and Bob's wallets!
        let r_alice_spend = alice.scan_transaction(&spend_tx, Some(103), 1).unwrap();
        assert_eq!(r_alice_spend.spark_spent, 1); // spent the 3 FIRO coin
        assert_eq!(r_alice_spend.spark_received, 1); // received 0.9999 FIRO Spark change
        assert_eq!(
            alice.spark_balance(),
            Amount::from_sat(5 * COIN - 2 * COIN - fee.to_sat())
        );

        let r_bob_spend = bob.scan_transaction(&spend_tx, Some(103), 1).unwrap();
        assert_eq!(r_bob_spend.transparent_received, 1);
        assert_eq!(r_bob_spend.spark_received, 1);
        assert_eq!(bob.spark_balance(), Amount::from_sat(COIN + COIN / 2));
        assert_eq!(bob.unspent_spark_coins()[0].memo, "hi bob");
        assert_eq!(bob.transparent_balance(), Amount::from_sat(COIN + COIN / 2));

        // 8. Chained spend: Bob spends his newly received `OP_SPARKSMINT` coin back to Alice
        //    (verifies `serial_context = encode_vec(&spend.tags)` recovery for Spend coins!).
        let spend_out_coins: Vec<_> = extract_spark_coins(&spend_tx, bob.keyring().spark_params())
            .unwrap()
            .into_iter()
            .map(|(_, c)| c)
            .collect();
        let mut combined_set = spark_mint.coins.clone();
        combined_set.extend(spend_out_coins);
        let snap2 = CoverSetSnapshot::from_coins(
            1,
            BlockHash::from_bytes([0x44; 32]),
            *Sha256::hash(b"cover-set-1-after-spend").as_bytes(),
            &combined_set,
        );
        bob.put_cover_set(snap2).unwrap();

        let alice_spark_2 = alice.new_spark_address().unwrap();
        let (chained_tx, chained_payload) = bob
            .create_spark_spend_tx_with_rng(
                &[],
                &[SparkRecipient {
                    address: alice_spark_2,
                    amount: Amount::from_sat(COIN),
                    memo: "chained reply".to_string(),
                }],
                fee,
                SpendTransactionVersion::V2,
                &mut rng,
            )
            .unwrap();
        let mut cover_sets_2 = BTreeMap::new();
        cover_sets_2.insert(1u64, combined_set);
        assert!(
            SpendTransaction::verify_batch(
                bob.keyring().spark_params(),
                &[chained_payload],
                &cover_sets_2,
                false,
                &mut rng,
            )
            .unwrap()
        );
        let r_alice_chained = alice.scan_transaction(&chained_tx, Some(104), 1).unwrap();
        assert_eq!(r_alice_chained.spark_received, 1);
        let r_bob_chained = bob.scan_transaction(&chained_tx, Some(104), 1).unwrap();
        assert_eq!(r_bob_chained.spark_spent, 1);
        assert_eq!(r_bob_chained.spark_received, 1); // Bob's change coin
        assert_eq!(
            bob.spark_balance(),
            Amount::from_sat(COIN / 2 - fee.to_sat())
        );
    }

    #[test]
    fn json_file_store_roundtrip_persists_state() {
        let dir = std::env::temp_dir().join(format!("firo-wallet-test-{}", std::process::id()));
        let path = dir.join("wallet.json");
        let _ = std::fs::remove_file(&path);

        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = Mnemonic::parse(phrase).unwrap();
        let kr = WalletKeyring::from_mnemonic(&m, "", Network::Regtest).unwrap();

        {
            let store = JsonFileStore::open(&path).unwrap();
            let mut wallet = Wallet::new(kr.clone(), store);
            let addr = wallet.new_transparent_address().unwrap();
            wallet
                .store_mut()
                .upsert_utxo(TransparentUtxo {
                    outpoint: OutPoint::new(Txid::from_bytes([0x11; 32]), 0),
                    value: Amount::from_sat(5 * COIN),
                    script_pubkey_bytes: addr.script_pubkey().into_bytes(),
                    height: Some(50),
                    spent: false,
                    spent_height: None,
                    is_coinbase: false,
                    derivation: Some((false, 0)),
                })
                .unwrap();
            wallet.store_mut().set_synced_height(50).unwrap();
        }

        // Reopen from disk and confirm state matches.
        let reopened = JsonFileStore::open(&path).unwrap();
        let wallet = Wallet::new(kr, reopened);
        assert_eq!(wallet.store().synced_height(), 50);
        assert_eq!(wallet.transparent_balance(), Amount::from_sat(5 * COIN));
        assert_eq!(wallet.store().all_addresses().len(), 1);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn encrypted_file_store_roundtrip_wrong_passphrase_and_tamper() {
        let dir = std::env::temp_dir().join(format!("firo-wallet-enc-{}", std::process::id()));
        let path = dir.join("wallet.enc");
        let _ = std::fs::remove_file(&path);

        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let m = Mnemonic::parse(phrase).unwrap();
        let kr = WalletKeyring::from_mnemonic(&m, "", Network::Regtest).unwrap();

        {
            let store =
                EncryptedFileStore::open_with_iterations(&path, b"strong-passphrase", 1_000)
                    .unwrap();
            let mut wallet = Wallet::new(kr.clone(), store);
            let addr = wallet.new_transparent_address().unwrap();
            wallet
                .store_mut()
                .upsert_utxo(TransparentUtxo {
                    outpoint: OutPoint::new(Txid::from_bytes([0x22; 32]), 1),
                    value: Amount::from_sat(3 * COIN),
                    script_pubkey_bytes: addr.script_pubkey().into_bytes(),
                    height: Some(77),
                    spent: false,
                    spent_height: None,
                    is_coinbase: false,
                    derivation: Some((false, 0)),
                })
                .unwrap();
            wallet.store_mut().set_synced_height(77).unwrap();
        }

        // Plaintext JSON fields must not appear on disk.
        let disk_bytes = std::fs::read(&path).unwrap();
        assert!(disk_bytes.starts_with(b"FIROWAL1"));
        assert!(!String::from_utf8_lossy(&disk_bytes).contains("synced_height"));

        // Wrong passphrase must fail decryption.
        assert!(EncryptedFileStore::open(&path, b"wrong-passphrase").is_err());

        // Correct passphrase recovers full wallet state.
        let reopened = EncryptedFileStore::open(&path, b"strong-passphrase").unwrap();
        let wallet = Wallet::new(kr, reopened);
        assert_eq!(wallet.store().synced_height(), 77);
        assert_eq!(wallet.transparent_balance(), Amount::from_sat(3 * COIN));

        // Tampered header or ciphertext must fail AEAD authentication.
        let mut tampered = disk_bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(&path, &tampered).unwrap();
        assert!(EncryptedFileStore::open(&path, b"strong-passphrase").is_err());

        // Tampered KDF iteration header must fail decryption (changes both derived key and AAD;
        // same-key AAD isolation is tested directly in `store::tests`).
        let mut tampered_hdr = disk_bytes;
        tampered_hdr[8] ^= 0x01;
        std::fs::write(&path, &tampered_hdr).unwrap();
        assert!(EncryptedFileStore::open(&path, b"strong-passphrase").is_err());

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn spark_coin_record_debug_redacts_secrets() {
        let rec = SparkCoinRecord {
            coin_bytes: vec![1, 2, 3],
            coin_hash: crate::hashes::Uint256::ZERO,
            txid: Txid::from_bytes([0x11; 32]),
            vout: 0,
            cover_set_id: 1,
            height: Some(10),
            diversifier: 0,
            value: 500,
            k_bytes: [0xde; 32],
            memo: "secret".to_string(),
            serial_bytes: [0xad; 32],
            tag_bytes: vec![0u8; 34],
            spent: false,
            spent_height: None,
        };
        let dbg = format!("{rec:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("222")); // 0xde decimal
        assert!(!dbg.contains("173")); // 0xad decimal
    }

    #[test]
    fn reorg_rollback_restores_transparent_and_spark_state() {
        let mut alice = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        let mut bob = test_wallet_from_phrase(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            Network::Regtest,
        );

        let alice_taddr = alice.new_transparent_address().unwrap();
        let alice_spark = alice.spark_default_address().unwrap();
        let bob_spark = bob.spark_default_address().unwrap();

        // Height 100: Alice receives 10 FIRO transparent.
        let fund_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_bytes([0x99; 32]), 0),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x64]),
                sequence: u32::MAX,
                witness: crate::primitives::Witness::default(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(10 * COIN),
                script_pubkey: alice_taddr.script_pubkey(),
            }],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        alice.scan_transaction(&fund_tx, Some(100), 1).unwrap();
        alice.store_mut().set_synced_height(100).unwrap();
        assert_eq!(alice.transparent_balance(), Amount::from_sat(10 * COIN));

        // Height 101: Alice mints 2 Spark coins (4 FIRO + 3 FIRO), spending her 10 FIRO UTXO.
        let (mint_tx, mint_proof) = alice
            .create_spark_mint_tx(
                &[
                    SparkRecipient {
                        address: alice_spark,
                        amount: Amount::from_sat(4 * COIN),
                        memo: "m1".to_string(),
                    },
                    SparkRecipient {
                        address: alice_spark,
                        amount: Amount::from_sat(3 * COIN),
                        memo: "m2".to_string(),
                    },
                ],
                FeeRate::from_sat_per_kb(1_000),
            )
            .unwrap();
        alice.scan_transaction(&mint_tx, Some(101), 1).unwrap();
        alice.store_mut().set_synced_height(101).unwrap();
        assert_eq!(alice.spark_balance(), Amount::from_sat(7 * COIN));
        let post_mint_transparent = alice.transparent_balance();
        assert!(post_mint_transparent < Amount::from_sat(3 * COIN));

        // Register cover set and spend a Spark coin at height 102.
        let cover_set = CoverSetSnapshot::from_coins(
            1,
            BlockHash::from_bytes([0xaa; 32]),
            [0xbb; 32],
            &mint_proof.coins,
        );
        alice.put_cover_set(cover_set).unwrap();

        let spend_fee = Amount::from_sat(10_000);
        let (spend_tx, _) = alice
            .create_spark_spend_tx(
                &[],
                &[SparkRecipient {
                    address: bob_spark,
                    amount: Amount::from_sat(2 * COIN),
                    memo: "reorg-me".to_string(),
                }],
                spend_fee,
                SpendTransactionVersion::V2,
            )
            .unwrap();
        alice.scan_transaction(&spend_tx, Some(102), 1).unwrap();
        alice.store_mut().set_synced_height(102).unwrap();
        bob.scan_transaction(&spend_tx, Some(102), 1).unwrap();
        bob.store_mut().set_synced_height(102).unwrap();
        assert_eq!(
            alice.spark_balance(),
            Amount::from_sat(5 * COIN - spend_fee.to_sat())
        );
        assert_eq!(bob.spark_balance(), Amount::from_sat(2 * COIN));

        // Reorg back to height 101: undoes the height-102 Spark V2 spend!
        let r_alice = alice.revert_to_height(101).unwrap();
        assert_eq!(
            r_alice,
            ReorgReport {
                transparent_removed: 0,
                transparent_restored: 0,
                spark_removed: 1,  // Spark change from height 102 removed
                spark_restored: 1, // Spent Spark input restored to unspent
            }
        );
        assert_eq!(alice.store().synced_height(), 101);
        assert_eq!(alice.spark_balance(), Amount::from_sat(7 * COIN));
        assert_eq!(alice.unspent_spark_coins().len(), 2);

        let r_bob = bob.revert_to_height(101).unwrap();
        assert_eq!(r_bob.spark_removed, 1);
        assert_eq!(bob.spark_balance(), Amount::ZERO);
        assert_eq!(bob.store().synced_height(), 101);

        // Reorg further back to height 100: undoes the height-101 mint + transparent spend!
        let r_alice_100 = alice.revert_to_height(100).unwrap();
        assert_eq!(
            r_alice_100,
            ReorgReport {
                transparent_removed: 1,  // Transparent change from height 101 removed
                transparent_restored: 1, // Original 10 FIRO UTXO restored
                spark_removed: 2,        // Both minted Spark coins removed
                spark_restored: 0,
            }
        );
        assert_eq!(alice.store().synced_height(), 100);
        assert_eq!(alice.transparent_balance(), Amount::from_sat(10 * COIN));
        assert_eq!(alice.spark_balance(), Amount::ZERO);
    }

    #[test]
    fn watch_only_view_wallet_tracks_full_and_incoming_activity() {
        let mut alice = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        let bob = test_wallet_from_phrase(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            Network::Regtest,
        );

        let mut full_watch = ViewWallet::in_memory(alice.export_view_keyring());
        let mut incoming_watch = ViewWallet::in_memory(alice.export_incoming_view_keyring());
        assert!(full_watch.keyring().can_detect_spark_spends());
        assert!(!incoming_watch.keyring().can_detect_spark_spends());
        assert_eq!(
            full_watch.keyring().external_xpub(),
            &alice.keyring().external_xpub().unwrap()
        );
        assert_eq!(
            full_watch.keyring().internal_xpub(),
            &alice.keyring().internal_xpub().unwrap()
        );
        assert_ne!(
            full_watch.keyring().external_xpub(),
            &alice.keyring().account_xpub()
        );

        // Network mismatch must be rejected on construction.
        let wrong_net = ViewKeyring::from_full_view_key(
            Network::Mainnet,
            alice.keyring().external_xpub().unwrap(),
            alice.keyring().internal_xpub().unwrap(),
            alice.keyring().spark_full_view_key().clone(),
        );
        assert!(matches!(
            wrong_net,
            Err(WalletError::NetworkMismatch { .. })
        ));

        // Address derivation via xpub + view keys matches full Wallet bit-for-bit.
        let alice_taddr = alice.new_transparent_address().unwrap();
        assert_eq!(full_watch.new_transparent_address().unwrap(), alice_taddr);
        assert_eq!(
            incoming_watch.new_transparent_address().unwrap(),
            alice_taddr
        );
        // Also pre-register internal change index 0 on both watch-only wallets (used by mint).
        let alice_spark = alice.spark_default_address().unwrap();
        assert_eq!(full_watch.spark_default_address().unwrap(), alice_spark);
        assert_eq!(incoming_watch.spark_default_address().unwrap(), alice_spark);

        let fund_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_bytes([0x99; 32]), 0),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x0a]),
                sequence: u32::MAX,
                witness: crate::primitives::Witness::default(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(10 * COIN),
                script_pubkey: alice_taddr.script_pubkey(),
            }],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        alice.scan_transaction(&fund_tx, Some(10), 1).unwrap();
        full_watch.scan_transaction(&fund_tx, Some(10), 1).unwrap();
        incoming_watch
            .scan_transaction(&fund_tx, Some(10), 1)
            .unwrap();
        assert_eq!(
            full_watch.transparent_balance(),
            Amount::from_sat(10 * COIN)
        );
        assert_eq!(
            incoming_watch.transparent_balance(),
            Amount::from_sat(10 * COIN)
        );

        let (mint_tx, mint_proof) = alice
            .create_spark_mint_tx(
                &[
                    SparkRecipient {
                        address: alice_spark,
                        amount: Amount::from_sat(4 * COIN),
                        memo: "watch-m1".to_string(),
                    },
                    SparkRecipient {
                        address: alice_spark,
                        amount: Amount::from_sat(3 * COIN),
                        memo: "watch-m2".to_string(),
                    },
                ],
                FeeRate::from_sat_per_kb(1_000),
            )
            .unwrap();
        // Register change address 0 on watch wallets so transparent change is also tracked.
        let _ = full_watch.new_change_address().unwrap();
        let _ = incoming_watch.new_change_address().unwrap();

        alice.scan_transaction(&mint_tx, Some(11), 1).unwrap();
        full_watch.scan_transaction(&mint_tx, Some(11), 1).unwrap();
        incoming_watch
            .scan_transaction(&mint_tx, Some(11), 1)
            .unwrap();
        assert_eq!(
            full_watch.transparent_balance(),
            alice.transparent_balance()
        );
        assert_eq!(full_watch.spark_balance(), Amount::from_sat(7 * COIN));
        assert_eq!(incoming_watch.spark_balance(), Amount::from_sat(7 * COIN));
        assert!(
            incoming_watch
                .unspent_spark_coins()
                .iter()
                .any(|c| c.memo == "watch-m1")
        );

        // Spend a Spark coin to Bob and confirm full_watch detects the spend while
        // incoming_watch only sees incoming change (cannot link outgoing spend tags).
        alice
            .put_cover_set(CoverSetSnapshot::from_coins(
                1,
                BlockHash::from_bytes([0xaa; 32]),
                [0xbb; 32],
                &mint_proof.coins,
            ))
            .unwrap();
        let fee = Amount::from_sat(10_000);
        let (spend_tx, _) = alice
            .create_spark_spend_tx(
                &[],
                &[SparkRecipient {
                    address: bob.spark_default_address().unwrap(),
                    amount: Amount::from_sat(2 * COIN),
                    memo: "to-bob".to_string(),
                }],
                fee,
                SpendTransactionVersion::V2,
            )
            .unwrap();

        alice.scan_transaction(&spend_tx, Some(12), 1).unwrap();
        let fw_r = full_watch.scan_transaction(&spend_tx, Some(12), 1).unwrap();
        let iv_r = incoming_watch
            .scan_transaction(&spend_tx, Some(12), 1)
            .unwrap();

        assert_eq!(fw_r.spark_spent, 1);
        assert_eq!(fw_r.spark_received, 1);
        assert_eq!(full_watch.spark_balance(), alice.spark_balance());

        assert_eq!(iv_r.spark_spent, 0);
        assert_eq!(iv_r.spark_received, 1);

        // Reorg rollback works identically on watch-only ViewWallet.
        let rev = full_watch.revert_to_height(11).unwrap();
        assert_eq!(rev.spark_removed, 1);
        assert_eq!(rev.spark_restored, 1);
        assert_eq!(full_watch.spark_balance(), Amount::from_sat(7 * COIN));
    }

    #[test]
    fn failed_tx_build_does_not_burn_change_index_and_flush_failure_rolls_back_store() {
        let mut wallet = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        assert_eq!(wallet.store().snapshot().next_internal_index, 0);

        // Failed transparent tx build must not advance next_internal_index.
        assert!(matches!(
            wallet.create_transparent_tx(&[], FeeRate::from_sat_per_kb(1_000)),
            Err(WalletError::InvalidRecipient(_))
        ));
        assert_eq!(wallet.store().snapshot().next_internal_index, 0);

        // Failed Spark mint build must not advance next_internal_index.
        assert!(matches!(
            wallet.create_spark_mint_tx(&[], FeeRate::from_sat_per_kb(1_000)),
            Err(WalletError::InvalidRecipient(_))
        ));
        assert_eq!(wallet.store().snapshot().next_internal_index, 0);

        // Failed flush in JsonFileStore must roll back in-memory state.
        let dir =
            std::env::temp_dir().join(format!("firo-wallet-rollback-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wallet.json");
        let mut store = JsonFileStore::open(&path).unwrap();
        store.set_synced_height(50).unwrap();
        assert_eq!(store.synced_height(), 50);

        // Block flush by replacing the target file with a directory so rename fails with EISDIR.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        assert!(store.set_synced_height(99).is_err());
        assert_eq!(store.synced_height(), 50);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wallet_security_hardening_kdf_perms_overflow_spoofing_and_batch() {
        let dir = std::env::temp_dir().join(format!(
            "firo-wallet-hardening-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // RV-044: MAX_KDF_ITERATIONS enforced on creation and load.
        let enc_path = dir.join("wallet.enc");
        assert!(
            EncryptedFileStore::open_with_iterations(&enc_path, b"pw", MAX_KDF_ITERATIONS + 1)
                .is_err()
        );
        let mut enc_store = EncryptedFileStore::open_with_iterations(&enc_path, b"pw", 4).unwrap();
        enc_store.set_synced_height(10).unwrap();

        // RV-045: Owner-only 0o600 file permissions on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&enc_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "wallet file must have mode 0o600");
        }

        // Tamper header kdf_iterations to MAX_KDF_ITERATIONS + 1 -> rejected before PBKDF2.
        let mut blob = std::fs::read(&enc_path).unwrap();
        blob[8..12].copy_from_slice(&(MAX_KDF_ITERATIONS + 1).to_le_bytes());
        std::fs::write(&enc_path, &blob).unwrap();
        assert!(EncryptedFileStore::open(&enc_path, b"pw").is_err());

        // RV-081: JsonFileStore::batch commits atomically and rolls back on error.
        let json_path = dir.join("batch.json");
        let mut jstore = JsonFileStore::open(&json_path).unwrap();
        jstore
            .batch(|s| {
                s.set_synced_height(12)?;
                s.set_synced_height(25)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(jstore.synced_height(), 25);
        let res: Result<(), WalletError> = jstore.batch(|s| {
            s.set_synced_height(99)?;
            Err(WalletError::Storage("simulated failure".to_string()))
        });
        assert!(res.is_err());
        assert_eq!(jstore.synced_height(), 25);

        // RV-047 & RV-049: overflow in coin selection and balance summation never panics.
        let u1 = TransparentUtxo {
            outpoint: OutPoint::new(Txid::from_bytes([1; 32]), 0),
            value: Amount::from_sat(u64::MAX - 10),
            script_pubkey_bytes: vec![],
            height: Some(1),
            spent: false,
            spent_height: None,
            is_coinbase: false,
            derivation: None,
        };
        let u2 = TransparentUtxo {
            outpoint: OutPoint::new(Txid::from_bytes([2; 32]), 0),
            value: Amount::from_sat(100),
            script_pubkey_bytes: vec![],
            height: Some(1),
            spent: false,
            spent_height: None,
            is_coinbase: false,
            derivation: None,
        };
        assert!(
            select_utxos(
                &[u1.clone(), u2.clone()],
                Amount::from_sat(u64::MAX),
                0,
                FeeRate::from_sat_per_kb(1_000),
            )
            .is_err()
        );
        let mut w = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        w.store_mut().upsert_utxo(u1).unwrap();
        w.store_mut().upsert_utxo(u2).unwrap();
        assert_eq!(w.transparent_balance(), Amount::from_sat(u64::MAX));

        // RV-048: spoofed OP_SPARKMINT whose TxOut.value != coin.v is ignored.
        let spark_addr = w.spark_default_address().unwrap();
        let params = w.keyring().spark_params();
        let mint_tx = crate::spark::MintTransaction::new(
            params,
            &[crate::spark::MintedCoinData {
                address: spark_addr,
                v: 5 * COIN,
                memo: String::new(),
            }],
            &mint_serial_context(&[]),
            &mut UnwrapErr(SysRng),
        )
        .unwrap();
        let mut script = vec![crate::primitives::Opcode::OP_SPARKMINT.to_u8()];
        script.extend_from_slice(&mint_tx.serialize_coin_streams()[0]);
        let spoofed_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![],
            outputs: vec![TxOut::new(
                Amount::from_sat(1),
                ScriptBuf::from_bytes(script),
            )],
            lock_time: 0,
            extra_payload: vec![],
        };
        assert_eq!(extract_spark_coins(&spoofed_tx, params).unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn coinbase_maturity_view_keyring_validation_rescan_idempotency_and_v1_single_input() {
        let mut alice = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        let addr = alice.new_transparent_address().unwrap();

        // 1. Coinbase maturity: mined at height 1 -> immature through height 99, mature at height 100.
        let cb_tx = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::NULL,
                ScriptBuf::from_bytes(vec![0x01, 0x01]),
            )],
            outputs: vec![TxOut::new(Amount::from_sat(6 * COIN), addr.script_pubkey())],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        let rep1 = alice.scan_transaction(&cb_tx, Some(1), 1).unwrap();
        assert_eq!(rep1.transparent_received, 1);
        // Rescanning the same tx reports 0 duplicate state transitions.
        let rep2 = alice.scan_transaction(&cb_tx, Some(1), 1).unwrap();
        assert_eq!(rep2.transparent_received, 0);

        alice.store_mut().set_synced_height(99).unwrap();
        assert_eq!(alice.transparent_balance(), Amount::ZERO);
        assert_eq!(
            alice.immature_transparent_balance(),
            Amount::from_sat(6 * COIN)
        );
        assert!(
            alice
                .create_transparent_tx(
                    &[TransparentRecipient {
                        address: addr,
                        amount: Amount::from_sat(COIN),
                    }],
                    FeeRate::from_sat_per_kb(1_000),
                )
                .is_err()
        );

        alice.store_mut().set_synced_height(100).unwrap();
        assert_eq!(alice.transparent_balance(), Amount::from_sat(6 * COIN));
        assert_eq!(alice.immature_transparent_balance(), Amount::ZERO);
        assert!(
            alice
                .create_transparent_tx(
                    &[TransparentRecipient {
                        address: addr,
                        amount: Amount::from_sat(COIN),
                    }],
                    FeeRate::from_sat_per_kb(1_000),
                )
                .is_ok()
        );

        // 2. ViewKeyring rejects depth-3 account xpub and swapped external/internal chains.
        let acct = alice.keyring().account_xpub();
        let ext = alice.keyring().external_xpub().unwrap();
        let int = alice.keyring().internal_xpub().unwrap();
        let fvk = alice.keyring().spark_full_view_key().clone();
        assert!(ViewKeyring::from_full_view_key(Network::Regtest, acct, int, fvk.clone()).is_err());
        assert!(ViewKeyring::from_full_view_key(Network::Regtest, int, ext, fvk).is_err());

        // 3. Missing derivation on selected UTXO fails before burning next_internal_index.
        let mut w_noderiv = test_wallet_from_phrase(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            Network::Regtest,
        );
        let dest = w_noderiv.new_transparent_address().unwrap();
        w_noderiv
            .store_mut()
            .upsert_utxo(TransparentUtxo {
                outpoint: OutPoint::new(Txid::from_bytes([0x77; 32]), 0),
                value: Amount::from_sat(5 * COIN),
                script_pubkey_bytes: dest.script_pubkey().into_bytes(),
                height: Some(10),
                spent: false,
                spent_height: None,
                is_coinbase: false,
                derivation: None,
            })
            .unwrap();
        assert_eq!(w_noderiv.store().snapshot().next_internal_index, 0);
        assert!(matches!(
            w_noderiv.create_transparent_tx(
                &[TransparentRecipient {
                    address: dest,
                    amount: Amount::from_sat(COIN),
                }],
                FeeRate::from_sat_per_kb(1_000),
            ),
            Err(WalletError::UnsupportedScript(_))
        ));
        assert_eq!(w_noderiv.store().snapshot().next_internal_index, 0);

        // 4. V1 Spark spend refuses to combine two 2-FIRO coins for a 3-FIRO payment (w == 1 limit).
        let alice_spark = alice.spark_default_address().unwrap();
        let (mint_tx, mint_proof) = alice
            .create_spark_mint_tx(
                &[
                    SparkRecipient {
                        address: alice_spark,
                        amount: Amount::from_sat(2 * COIN),
                        memo: "c1".to_string(),
                    },
                    SparkRecipient {
                        address: alice_spark,
                        amount: Amount::from_sat(2 * COIN),
                        memo: "c2".to_string(),
                    },
                ],
                FeeRate::from_sat_per_kb(1_000),
            )
            .unwrap();
        alice.scan_transaction(&mint_tx, Some(101), 1).unwrap();
        alice
            .put_cover_set(CoverSetSnapshot::from_coins(
                1,
                BlockHash::from_bytes([0xaa; 32]),
                [0xbb; 32],
                &mint_proof.coins,
            ))
            .unwrap();
        assert!(matches!(
            alice.create_spark_spend_tx(
                &[],
                &[SparkRecipient {
                    address: alice_spark,
                    amount: Amount::from_sat(3 * COIN),
                    memo: String::new(),
                }],
                Amount::from_sat(10_000),
                SpendTransactionVersion::V1,
            ),
            Err(WalletError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn standalone_builders_skip_coinbase_and_at_height_enforces_maturity() {
        let mnemonic = Mnemonic::parse(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let seed = mnemonic.to_seed("");
        let keyring =
            WalletKeyring::from_seed_with_params(&seed, Network::Regtest, Params::test_params(), 1)
                .unwrap();
        let (_, _, addr) = keyring.derive_transparent_key(false, 0).unwrap();
        let (_, _, change) = keyring.derive_transparent_key(true, 0).unwrap();
        let spark_dest = keyring.spark_default_address().unwrap();

        let cb_utxo = TransparentUtxo {
            outpoint: OutPoint::new(Txid::from_bytes([0x77; 32]), 0),
            value: Amount::from_sat(5 * COIN),
            script_pubkey_bytes: addr.script_pubkey().as_bytes().to_vec(),
            height: Some(10),
            spent: false,
            spent_height: None,
            is_coinbase: true,
            derivation: Some((false, 0)),
        };
        let t_recip = [TransparentRecipient {
            address: addr,
            amount: Amount::from_sat(COIN),
        }];
        let s_recip = [SparkRecipient {
            address: spark_dest,
            amount: Amount::from_sat(COIN),
            memo: "cb-mint".to_string(),
        }];
        let fee_rate = FeeRate::from_sat_per_kb(1_000);

        // Height-less public builders skip coinbase UTXOs (matching select_utxos).
        let cb_slice = std::slice::from_ref(&cb_utxo);
        assert!(matches!(
            build_transparent_tx(&keyring, cb_slice, &t_recip, &change, fee_rate),
            Err(WalletError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            build_spark_mint_tx_with_rng(
                &keyring,
                keyring.spark_params(),
                cb_slice,
                &s_recip,
                &change,
                fee_rate,
                &mut UnwrapErr(SysRng),
            ),
            Err(WalletError::InsufficientFunds { .. })
        ));

        // Height-aware builders reject immature coinbase (height 108 -> 99 confirmations)...
        assert!(matches!(
            build_transparent_tx_at_height(&keyring, cb_slice, &t_recip, &change, fee_rate, 108),
            Err(WalletError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            build_spark_mint_tx_at_height_with_rng(
                &keyring,
                keyring.spark_params(),
                cb_slice,
                &s_recip,
                &change,
                fee_rate,
                108,
                &mut UnwrapErr(SysRng),
            ),
            Err(WalletError::InsufficientFunds { .. })
        ));

        // ...and accept mature coinbase at height 109 (100 confirmations: h + COINBASE_MATURITY - 1).
        let tx =
            build_transparent_tx_at_height(&keyring, cb_slice, &t_recip, &change, fee_rate, 109)
                .unwrap();
        assert_eq!(tx.inputs.len(), 1);
        let (mint_tx, mint_proof) = build_spark_mint_tx_at_height_with_rng(
            &keyring,
            keyring.spark_params(),
            cb_slice,
            &s_recip,
            &change,
            fee_rate,
            109,
            &mut UnwrapErr(SysRng),
        )
        .unwrap();
        assert_eq!(mint_tx.inputs.len(), 1);
        assert!(mint_proof.verify(keyring.spark_params()).unwrap());
    }

    #[test]
    fn spark_mint_rejects_exchange_change_and_unconfirmed_spark_coins_unspendable() {
        let mut alice = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        let addr = alice.new_transparent_address().unwrap();
        let exchange_change = alice.new_exchange_address().unwrap();
        let spark_dest = alice.spark_default_address().unwrap();
        let utxo = TransparentUtxo {
            outpoint: OutPoint::new(Txid::from_bytes([0x66; 32]), 0),
            value: Amount::from_sat(5 * COIN),
            script_pubkey_bytes: addr.script_pubkey().into_bytes(),
            height: Some(10),
            spent: false,
            spent_height: None,
            is_coinbase: false,
            derivation: Some((false, 0)),
        };
        let s_recip = [SparkRecipient {
            address: spark_dest,
            amount: Amount::from_sat(COIN),
            memo: String::new(),
        }];
        let fee_rate = FeeRate::from_sat_per_kb(1_000);

        // C7: Spark Mint must reject Exchange change address.
        assert!(matches!(
            build_spark_mint_tx_with_rng(
                alice.keyring(),
                alice.keyring().spark_params(),
                std::slice::from_ref(&utxo),
                &s_recip,
                &exchange_change,
                fee_rate,
                &mut UnwrapErr(SysRng),
            ),
            Err(WalletError::ExchangeAddressForbidden(_))
        ));
        assert!(matches!(
            build_spark_mint_tx_at_height_with_rng(
                alice.keyring(),
                alice.keyring().spark_params(),
                std::slice::from_ref(&utxo),
                &s_recip,
                &exchange_change,
                fee_rate,
                100,
                &mut UnwrapErr(SysRng),
            ),
            Err(WalletError::ExchangeAddressForbidden(_))
        ));

        // C17: Unconfirmed Spark coins (height: None) must not be selected for V1 or V2 spends.
        let unconfirmed_coin = SparkCoinRecord {
            coin_bytes: vec![0x01],
            coin_hash: crate::hashes::Uint256::from_bytes([0x88; 32]),
            txid: Txid::from_bytes([0x88; 32]),
            vout: 0,
            cover_set_id: 1,
            height: None,
            diversifier: 0,
            value: 5 * COIN,
            k_bytes: [0x11; 32],
            memo: String::new(),
            serial_bytes: [0x22; 32],
            tag_bytes: vec![0x02; 34],
            spent: false,
            spent_height: None,
        };
        assert!(matches!(
            select_spark_coins(
                std::slice::from_ref(&unconfirmed_coin),
                Amount::from_sat(COIN)
            ),
            Err(WalletError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            build_spark_spend_tx_with_rng(
                alice.keyring(),
                alice.keyring().spark_params(),
                std::slice::from_ref(&unconfirmed_coin),
                &|_| None,
                &[],
                &s_recip,
                Amount::from_sat(10_000),
                SpendTransactionVersion::V1,
                &mut UnwrapErr(SysRng),
            ),
            Err(WalletError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn scanner_handles_spark_name_extension_and_store_base64_and_open_errors() {
        use crate::primitives::encoding::Encodable as _;

        // C6: Spark spend with appended CSparkNameTxData extracts tags cleanly.
        let mut alice = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        let t_addr = alice.new_transparent_address().unwrap();
        let fund_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([0x51; 32]), 0),
                ScriptBuf::from_bytes(vec![0x01, 0x01]),
            )],
            outputs: vec![TxOut::new(
                Amount::from_sat(10 * COIN),
                t_addr.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        alice.scan_transaction(&fund_tx, Some(10), 1).unwrap();
        let spark_addr = alice.spark_default_address().unwrap();
        let (mint_tx, mint_proof) = alice
            .create_spark_mint_tx(
                &[
                    SparkRecipient {
                        address: spark_addr,
                        amount: Amount::from_sat(3 * COIN),
                        memo: String::new(),
                    },
                    SparkRecipient {
                        address: spark_addr,
                        amount: Amount::from_sat(2 * COIN),
                        memo: String::new(),
                    },
                ],
                FeeRate::from_sat_per_kb(1_000),
            )
            .unwrap();
        alice.scan_transaction(&mint_tx, Some(11), 1).unwrap();
        alice
            .put_cover_set(CoverSetSnapshot::from_coins(
                1,
                BlockHash::from_bytes([0xaa; 32]),
                [0xbb; 32],
                &mint_proof.coins,
            ))
            .unwrap();
        let (mut spend_tx, spend_payload) = alice
            .create_spark_spend_tx(
                &[],
                &[SparkRecipient {
                    address: spark_addr,
                    amount: Amount::from_sat(COIN),
                    memo: String::new(),
                }],
                Amount::from_sat(10_000),
                SpendTransactionVersion::V2,
            )
            .unwrap();
        let name_data = crate::spark::SparkNameTxData {
            version: 2,
            inputs_hash: crate::hashes::Uint256::ZERO,
            name: "alice".to_string(),
            spark_address: alice.keyring().encode_spark_address(&spark_addr).unwrap(),
            address_ownership_proof: vec![0x01; 16],
            validity_blocks: 1000,
            additional_info: b"bio".to_vec(),
            hash_failsafe: 0,
            operation: crate::spark::SparkNameOperation::Register,
            old_spark_address: String::new(),
            transfer_ownership_proof: Vec::new(),
        };
        name_data
            .consensus_encode(&mut spend_tx.extra_payload)
            .unwrap();
        let tags = extract_spark_spend_tags(&spend_tx, alice.keyring().spark_params()).unwrap();
        assert_eq!(tags, spend_payload.tags);

        // C25: CoverSetSnapshot serializes coin_bytes as base64 and deserializes legacy arrays.
        let snap = CoverSetSnapshot {
            cover_set_id: 7,
            block_hash: BlockHash::from_bytes([0x12; 32]),
            set_hash: [0x34; 32],
            coin_bytes: vec![vec![0xde, 0xad, 0xbe, 0xef]],
        };
        let encoded = serde_json::to_string(&snap).unwrap();
        assert!(encoded.contains("\"3q2+7w==\""));
        let decoded: CoverSetSnapshot = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, snap);
        let legacy_json = encoded.replace("\"3q2+7w==\"", "[222,173,190,239]");
        let decoded_legacy: CoverSetSnapshot = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(decoded_legacy, snap);

        // C19 / C24: Opening a directory path must return Err (not treat as missing file).
        let dir =
            std::env::temp_dir().join(format!("firo-wallet-open-dir-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(JsonFileStore::open(&dir).is_err());
        assert!(EncryptedFileStore::open(&dir, b"pw").is_err());
        let _ = std::fs::remove_dir(&dir);

        // QK-0034 regression: a privacy spend carrying a forged non-null outpoint must NOT
        // mark a tracked transparent UTXO as spent!
        let mut victim = test_wallet_from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            Network::Regtest,
        );
        let victim_addr = victim.new_transparent_address().unwrap();
        let fund_tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([0xaa; 32]), 0),
                ScriptBuf::from_bytes(vec![1]),
            )],
            outputs: vec![TxOut::new(
                Amount::from_sat(5 * COIN),
                victim_addr.script_pubkey(),
            )],
            lock_time: 0,
            extra_payload: Vec::new(),
        };
        victim.scan_transaction(&fund_tx, Some(10), 1).unwrap();
        assert_eq!(victim.transparent_balance(), Amount::from_sat(5 * COIN));

        let mut forged_privacy_spend = spend_tx;
        forged_privacy_spend.inputs[0].previous_output = OutPoint::new(fund_tx.txid(), 0);
        let rep = victim
            .scan_transaction(&forged_privacy_spend, Some(11), 1)
            .unwrap();
        assert_eq!(rep.transparent_spent, 0);
        assert_eq!(victim.transparent_balance(), Amount::from_sat(5 * COIN));

        // Sub-dust transparent recipient and Exchange change_address are rejected upfront.
        assert!(matches!(
            victim.create_transparent_tx(
                &[TransparentRecipient {
                    address: victim_addr,
                    amount: Amount::from_sat(DUST_THRESHOLD.to_sat() - 1),
                }],
                FeeRate::from_sat_per_kb(1_000),
            ),
            Err(WalletError::InvalidRecipient(_))
        ));
        let ex_chg = victim.new_exchange_address().unwrap();
        assert!(matches!(
            build_transparent_tx(
                victim.keyring(),
                &victim.unspent_utxos(),
                &[TransparentRecipient {
                    address: victim_addr,
                    amount: Amount::from_sat(COIN),
                }],
                &ex_chg,
                FeeRate::from_sat_per_kb(1_000),
            ),
            Err(WalletError::ExchangeAddressForbidden(_))
        ));

        // HARDENED_BIT boundary enforced on transparent index allocation and snapshot validation.
        let mut exhausted = MemoryStore::from_snapshot(WalletSnapshot {
            next_external_index: crate::crypto::bip32::HARDENED_BIT,
            ..WalletSnapshot::default()
        });
        assert!(exhausted.next_transparent_index(false).is_err());
        let bad_snap = WalletSnapshot {
            next_external_index: crate::crypto::bip32::HARDENED_BIT + 1,
            ..WalletSnapshot::default()
        };
        assert!(bad_snap.validate().is_err());
    }
}
