//! Cross-implementation verification against real Firo Mainnet blocks and
//! transactions fetched from the live Firo chain.
//!
//! Any single-byte mismatch in block header framing (Legacy, stripped MTP, or
//! FiroPoW), transaction serialization, `legacy_sighash`, FiroPoW epoch clamping
//! & verification, Evolution `CbTx`/`QuorumCommitmentTx`, or Spark Mint / Spark
//! V2 Spend codecs causes these tests to fail immediately.

use firo_rs::crypto::keys::{EcdsaSignature, PublicKey};
use firo_rs::crypto::sighash::{SighashType, legacy_sighash};
use firo_rs::evo::{CbTx, QuorumCommitmentTx};
use firo_rs::pow::{EpochContext, clamped_epoch_number, verify_header};
use firo_rs::primitives::encoding::{deserialize, serialize};
use firo_rs::spark::{
    BpPlus, Coin, MintTransaction, Params, Schnorr, SparkPoint, SparkScalar, SpendTransaction,
    SpendTransactionVersion,
};
use firo_rs::{Block, BlockHash, HeaderPow, Network, Opcode, ScriptBuf, Transaction, TxType, Txid};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use serde_json::Value;

const FIXTURES_JSON: &str = include_str!("fixtures/mainnet_fixtures.json");

fn fixtures() -> Value {
    serde_json::from_str(FIXTURES_JSON).expect("valid mainnet_fixtures.json")
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

#[test]
fn mainnet_legacy_block_1_roundtrip_hash_and_merkle() {
    let f = &fixtures()["legacy_block_1"];
    let raw = decode_hex(f["rawblock"].as_str().unwrap());
    let expected_hash: BlockHash = f["hash"].as_str().unwrap().parse().unwrap();
    let expected_txid: Txid = f["txids"][0].as_str().unwrap().parse().unwrap();

    let mut cursor = raw.as_slice();
    let block = Block::decode_for_network(&mut cursor, Network::Mainnet).unwrap();
    assert!(cursor.is_empty(), "trailing bytes in Legacy block 1");
    assert!(matches!(block.header.pow, HeaderPow::Legacy { .. }));
    assert_eq!(block.block_hash(), expected_hash);
    assert_eq!(block.transactions.len(), 1);
    assert_eq!(block.transactions[0].txid(), expected_txid);

    let (merkle, mutated) = block.compute_merkle_root();
    assert!(!mutated);
    assert_eq!(merkle, block.header.merkle_root);
    assert_eq!(serialize(&block), raw);
}

#[test]
fn mainnet_stripped_mtp_block_120000_roundtrip_hash_and_merkle() {
    let f = &fixtures()["mtp_block_120000"];
    let raw = decode_hex(f["rawblock"].as_str().unwrap());
    let expected_hash: BlockHash = f["hash"].as_str().unwrap().parse().unwrap();

    let mut cursor = raw.as_slice();
    let block = Block::decode_for_network(&mut cursor, Network::Mainnet).unwrap();
    assert!(cursor.is_empty(), "trailing bytes in MTP block 120000");

    match &block.header.pow {
        HeaderPow::Mtp { mtp_hash_data, .. } => {
            assert!(
                mtp_hash_data
                    .as_ref()
                    .is_some_and(firo_rs::primitives::MtpHashData::is_stripped),
                "historical mainnet MTP block should carry stripped MTP marker"
            );
        }
        other => panic!("expected MTP header, got {other:?}"),
    }

    assert_eq!(block.block_hash(), expected_hash);
    assert_eq!(block.transactions.len(), 2);
    for (i, tx) in block.transactions.iter().enumerate() {
        let expected_txid: Txid = f["txids"][i].as_str().unwrap().parse().unwrap();
        assert_eq!(tx.txid(), expected_txid);
    }

    let (merkle, mutated) = block.compute_merkle_root();
    assert!(!mutated);
    assert_eq!(merkle, block.header.merkle_root);
    assert_eq!(serialize(&block), raw);
}

#[test]
fn mainnet_firopow_block_1426174_pow_cbtx_and_onchain_p2pkh_sighash() {
    let f = &fixtures()["firopow_block_1426174"];
    let raw = decode_hex(f["rawblock"].as_str().unwrap());
    let expected_hash: BlockHash = f["hash"].as_str().unwrap().parse().unwrap();
    let prevout_script =
        ScriptBuf::from_bytes(decode_hex(f["tx1_prevout_script"].as_str().unwrap()));

    // 1. Decode full FiroPoW block and verify hash, merkle root, and byte-exact re-serialization.
    let mut cursor = raw.as_slice();
    let block = Block::decode_for_network(&mut cursor, Network::Mainnet).unwrap();
    assert!(cursor.is_empty(), "trailing bytes in FiroPoW block 1426174");
    assert_eq!(block.block_hash(), expected_hash);
    assert_eq!(serialize(&block), raw);

    let (merkle, mutated) = block.compute_merkle_root();
    assert!(!mutated);
    assert_eq!(merkle, block.header.merkle_root);

    // 2. Verify real mainnet FiroPoW proof-of-work (exercises mainnet epoch clamping!).
    let height = match block.header.pow {
        HeaderPow::ProgPow { height, .. } => height,
        other => panic!("expected ProgPoW header, got {other:?}"),
    };
    assert_eq!(height, 1_426_174);
    let epoch = clamped_epoch_number(height, Network::Mainnet);
    let ctx = EpochContext::new(epoch);
    verify_header(&block.header, Network::Mainnet, &ctx)
        .expect("real mainnet FiroPoW header must pass verify_header");

    // 3. Decode real mainnet v3 CbTx coinbase payload and verify byte-exact round-trip.
    let coinbase = &block.transactions[0];
    assert_eq!(coinbase.version, 3);
    assert_eq!(coinbase.tx_type, TxType::Coinbase);
    let cbtx: CbTx = deserialize(&coinbase.extra_payload).unwrap();
    assert_eq!(cbtx.height, 1_426_174);
    assert_eq!(serialize(&cbtx), coinbase.extra_payload);

    // 4. Verify real on-chain mainnet P2PKH ECDSA signature against our recomputed legacy_sighash.
    let p2pkh_tx = &block.transactions[1];
    let expected_txid: Txid = f["txids"][1].as_str().unwrap().parse().unwrap();
    assert_eq!(p2pkh_tx.txid(), expected_txid);
    assert_eq!(p2pkh_tx.inputs.len(), 1);

    let sig_script = p2pkh_tx.inputs[0].script_sig.as_bytes();
    let sig_push_len = sig_script[0] as usize;
    let sig_with_ht = &sig_script[1..=sig_push_len];
    let (&ht_byte, der_sig) = sig_with_ht.split_last().unwrap();
    let pk_push_len = sig_script[1 + sig_push_len] as usize;
    let pk_bytes = &sig_script[2 + sig_push_len..2 + sig_push_len + pk_push_len];

    let pk = PublicKey::from_slice(pk_bytes).unwrap();
    let sig = EcdsaSignature::from_der(der_sig).unwrap();
    let sighash = legacy_sighash(
        p2pkh_tx,
        0,
        &prevout_script,
        SighashType(u32::from(ht_byte)),
    );
    pk.verify_digest(sighash.as_bytes(), &sig)
        .expect("real mainnet P2PKH ECDSA signature must verify against legacy_sighash");
}

#[test]
fn mainnet_quorum_commitment_tx_1426169_roundtrip() {
    let f = &fixtures()["quorum_commitment_tx_1426169"];
    let raw = decode_hex(f["rawtx"].as_str().unwrap());

    let tx: Transaction = deserialize(&raw).unwrap();
    assert_eq!(tx.version, 3);
    assert_eq!(tx.tx_type, TxType::QuorumCommitment);
    assert_eq!(serialize(&tx), raw);

    let qc: QuorumCommitmentTx = deserialize(&tx.extra_payload).unwrap();
    assert_eq!(qc.height, 1_426_169);
    assert_eq!(serialize(&qc), tx.extra_payload);
    assert!(
        qc.commitment
            .verify_quorum_signature(firo_rs::crypto::BlsScheme::Legacy)
            .expect("mainnet quorum commitment BLS signature must decode cleanly"),
        "real mainnet quorum commitment BLS quorum_sig must verify"
    );
}

#[test]
fn mainnet_spark_mint_tx_1426166_decodes_and_verifies_schnorr_proof() {
    let f = &fixtures()["spark_mint_tx_1426166"];
    let raw = decode_hex(f["rawtx"].as_str().unwrap());

    let tx: Transaction = deserialize(&raw).unwrap();
    assert_eq!(serialize(&tx), raw);

    let params = Params::default_params();
    let mut mint_streams = Vec::new();
    for out in &tx.outputs {
        let bytes = out.script_pubkey.as_bytes();
        if bytes.first() == Some(&Opcode::OP_SPARKMINT.to_u8()) {
            mint_streams.push(&bytes[1..]);
        }
    }
    assert!(
        !mint_streams.is_empty(),
        "expected at least one OP_SPARKMINT output"
    );

    let mint_tx = MintTransaction::deserialize_coin_streams(&mint_streams, params.memo_bytes)
        .expect("real mainnet OP_SPARKMINT streams must decode cleanly");
    assert!(
        mint_tx.verify(&params).unwrap(),
        "real mainnet Spark Mint Schnorr value proof must verify!"
    );
    assert_eq!(
        mint_tx.serialize_coin_streams(),
        mint_streams
            .iter()
            .map(|s| s.to_vec())
            .collect::<Vec<Vec<u8>>>()
    );
}

#[test]
fn mainnet_spark_v2_spend_tx_1426172_decodes_and_roundtrips_byte_exact() {
    let f = &fixtures()["spark_v2_spend_tx_1426172"];
    let raw = decode_hex(f["rawtx"].as_str().unwrap());
    let expected_txid: Txid = f["txid"].as_str().unwrap().parse().unwrap();

    let tx: Transaction = deserialize(&raw).unwrap();
    assert_eq!(tx.version, 3);
    assert_eq!(tx.tx_type, TxType::SparkV2);
    assert_eq!(tx.txid(), expected_txid);
    assert_eq!(serialize(&tx), raw);

    let params = Params::default_params();

    // Decode all OP_SPARKSMINT output coins and verify byte-exact re-serialization.
    let mut out_coins = Vec::new();
    for out in &tx.outputs {
        let bytes = out.script_pubkey.as_bytes();
        if bytes.first() == Some(&Opcode::OP_SPARKSMINT.to_u8()) {
            let coin_raw = &bytes[1..];
            let mut cursor = coin_raw;
            let coin = Coin::decode_with_memo_bytes(&mut cursor, params.memo_bytes)
                .expect("real mainnet OP_SPARKSMINT coin must decode");
            assert!(cursor.is_empty(), "trailing bytes in OP_SPARKSMINT coin");
            assert_eq!(serialize(&coin), coin_raw);
            out_coins.push(coin);
        }
    }
    assert_eq!(out_coins.len(), 2);

    // Decode the 21.7 KiB real mainnet Spark V2 SpendTransaction payload and re-encode byte-exact!
    let mut cursor = tx.extra_payload.as_slice();
    let spend = SpendTransaction::decode_payload(
        &mut cursor,
        &params,
        SpendTransactionVersion::V2,
        out_coins.len(),
    )
    .expect("real mainnet Spark V2 SpendTransaction payload must decode");
    assert!(
        cursor.is_empty(),
        "trailing bytes after Spark V2 SpendTransaction payload"
    );
    assert_ne!(spend.tags.len(), 0);
    assert_eq!(spend.tags.len(), spend.cover_set_ids.len());
    assert_eq!(spend.grootle_proofs.len(), spend.cover_set_ids.len());

    let mut reencoded = Vec::new();
    spend.encode_payload(&mut reencoded).unwrap();
    assert_eq!(
        reencoded, tx.extra_payload,
        "re-encoded Spark V2 payload must match real mainnet bytes verbatim"
    );

    // Verify the real mainnet Bulletproofs+ range proof over the OP_SPARKSMINT output commitments!
    let bp = BpPlus::new(
        params.g,
        params.h,
        params.g_range.clone(),
        params.h_range.clone(),
        64,
    )
    .unwrap();
    let commitments: Vec<SparkPoint> = out_coins.iter().map(|c| c.c).collect();
    let mut rng = UnwrapErr(SysRng);
    assert!(
        bp.verify_single(&commitments, &spend.range_proof, &mut rng),
        "real mainnet Spark V2 Bulletproofs+ range proof must verify!"
    );

    // Verify the real mainnet Schnorr value-balance proof:
    // sum(C1_in) - sum(C_out) - (fee + transparent_out) * G == balance_stmt
    let transparent_out_sat: u64 = tx
        .outputs
        .iter()
        .filter(|o| o.script_pubkey.as_bytes().first() != Some(&Opcode::OP_SPARKSMINT.to_u8()))
        .map(|o| o.value.to_sat())
        .sum();
    let mut balance_stmt = SparkPoint::IDENTITY;
    for c1 in &spend.c1 {
        balance_stmt += *c1;
    }
    for out_c in &commitments {
        balance_stmt -= *out_c;
    }
    balance_stmt -= params.g * SparkScalar::from_u64(spend.fee + transparent_out_sat);
    let schnorr = Schnorr::new(params.h);
    assert!(
        schnorr
            .verify(&[balance_stmt], &spend.balance_proof)
            .unwrap(),
        "real mainnet Spark V2 Schnorr value-balance proof must verify!"
    );
}
