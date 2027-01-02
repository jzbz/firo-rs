//! End-to-end protocol & adversarial security tests for `firo-airgap`.

use std::collections::BTreeMap;

use firo_rs::airgap::*;
use firo_rs::hashes::Uint256;
use firo_rs::primitives::encoding::{Decodable, serialize};
use firo_rs::primitives::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, TxType};
use firo_rs::spark::{
    ChaumProofV2, CoverSetData, InputCoinData, MintTransaction, MintedCoinData, OutputCoinData,
    Params, SpendTransaction,
};
use getrandom::SysRng;
use rand_core::UnwrapErr;

fn make_keys(
    entropy_byte: u8,
    passphrase: &str,
    network: Network,
    account: u32,
) -> FiroAccountKeys {
    let app_seed = derive_passport_app_seed(&[entropy_byte; 32]);
    let master = master_xprv_from_app_seed(&app_seed, passphrase, network).unwrap();
    FiroAccountKeys::derive(&master, account).unwrap()
}

#[test]
fn passport_app_seed_is_deterministic_and_pinned() {
    // 12-word "abandon ... about" entropy = 16 zero bytes.
    let app_seed = derive_passport_app_seed(&[0u8; 16]);
    // Pinned known-answer vector: HMAC-SHA256(key = b"Firo Passport\0\0\0", msg = [0u8; 16]).
    let expected_hex = encode_hex_lower(&app_seed);
    assert_eq!(
        expected_hex,
        "76ab866563a57950c3f9015bd20d99cded70055b9f8fc01bc7a645e716141bca"
    );
    assert_eq!(app_seed, derive_passport_app_seed(&[0u8; 16]));
    assert_ne!(app_seed, derive_passport_app_seed(&[1u8; 16]));

    let params = Params::minimal();
    let master_main = master_xprv_from_app_seed(&app_seed, "", Network::Mainnet).unwrap();
    let keys_main = FiroAccountKeys::derive(&master_main, 0).unwrap();
    let view_main = keys_main.to_account_view(&params).unwrap();
    assert_eq!(view_main.external_xpub.depth(), 4);
    assert_eq!(view_main.internal_xpub.depth(), 4);
    assert_eq!(view_main.account_fp, keys_main.account_fingerprint());

    let (_, recv0) = view_main.derive_transparent_pubkey(0, 0).unwrap();
    assert!(recv0.encode().starts_with('a') || recv0.encode().starts_with('Z'));
    let ex0 = view_main.derive_exchange_address(0, 0).unwrap();
    assert!(ex0.encode().starts_with("EXX"));
    let spark0 = view_main.derive_spark_address_string(0, &params);
    assert!(spark0.starts_with("sm1"));

    // Passphrase opens a completely distinct wallet.
    let master_hidden =
        master_xprv_from_app_seed(&app_seed, "hidden-vault", Network::Mainnet).unwrap();
    let keys_hidden = FiroAccountKeys::derive(&master_hidden, 0).unwrap();
    assert_ne!(
        keys_main.account_fingerprint(),
        keys_hidden.account_fingerprint()
    );
}

#[test]
fn firoview_and_account_qr_roundtrip_depth4_isolated() {
    let params = Params::minimal();
    for net in [Network::Mainnet, Network::Testnet] {
        let keys = make_keys(0x21, "", net, 0);
        let view = keys.to_account_view(&params).unwrap();

        // FullViewKey bundle roundtrip.
        let full_str = view.encode_firoview(1_234_567, false).unwrap();
        assert!(full_str.starts_with("firoview1"));
        let decoded_full = decode_firoview_bundle(&full_str, &params).unwrap();
        assert_eq!(decoded_full.network, net);
        assert_eq!(decoded_full.birthday_height, 1_234_567);
        assert!(decoded_full.view.spark_view.is_full());
        assert_eq!(decoded_full.view.account_fp, view.account_fp);
        assert_eq!(
            decoded_full.view.derive_spark_address_string(0, &params),
            view.derive_spark_address_string(0, &params)
        );
        assert_eq!(
            decoded_full.view.derive_transparent_pubkey(0, 5).unwrap().1,
            view.derive_transparent_pubkey(0, 5).unwrap().1
        );

        // Incoming-only bundle roundtrip.
        let inc_str = view.encode_firoview(0, true).unwrap();
        let decoded_inc = decode_firoview_bundle(&inc_str, &params).unwrap();
        assert!(!decoded_inc.view.spark_view.is_full());
        assert_eq!(
            decoded_inc.view.derive_spark_address_string(7, &params),
            view.derive_spark_address_string(7, &params)
        );

        // AccountQrPayload UR roundtrip.
        let qr = AccountQrPayload::from_view(&view, "Primary", false, false).unwrap();
        let ur = qr.to_ur_string().unwrap();
        assert!(ur.starts_with("UR:FIRO-ACCOUNT/"));
        let cbor = decode_single_ur(&ur, UR_TYPE_ACCOUNT).unwrap();
        let qr_back = AccountQrPayload::decode_cbor(&cbor).unwrap();
        assert_eq!(qr_back, qr);
    }
}

#[test]
fn transparent_and_spark_mint_trustless_review_and_sign() {
    let params = Params::minimal();
    let keys = make_keys(0x55, "", Network::Testnet, 0);
    let view = keys.to_account_view(&params).unwrap();

    let (_, in_addr) = view.derive_transparent_pubkey(0, 0).unwrap();
    let (_, chg_addr) = view.derive_transparent_pubkey(1, 0).unwrap();
    let (_, recip_addr) = view.derive_transparent_pubkey(0, 9).unwrap();
    let own_spark = view.derive_spark_address_string(0, &params);

    // Construct a real funding transaction paying `in_addr` 2.0 FIRO.
    let funding = Transaction {
        version: 2,
        tx_type: TxType::Normal,
        inputs: vec![TxIn::new(
            OutPoint::new(firo_rs::hashes::Txid::from_bytes([0x11; 32]), 0),
            ScriptBuf::new(),
        )],
        outputs: vec![TxOut::new(
            Amount::from_sat(200_000_000),
            in_addr.script_pubkey(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let prev_tx = serialize(&funding);
    let prev_txid = *funding.txid().as_bytes();

    // Build a Rosen Bridge OP_RETURN payload (Ethereum, 20-byte EVM dest).
    let mut rosen = Vec::new();
    rosen.push(3u8); // Ethereum
    rosen.extend_from_slice(&500_000u64.to_be_bytes());
    rosen.extend_from_slice(&100_000u64.to_be_bytes());
    rosen.push(20u8);
    rosen.extend_from_slice(&[0xab; 20]);
    let op_ret_script = ScriptBuf::new_op_return(&rosen);

    // 1. Transparent send + Rosen Bridge OP_RETURN + verified change.
    let tx_req = FiroSignRequest::TransparentOrMint(TransparentSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Testnet),
        account: 0,
        account_fp: Some(view.account_fp),
        tx_version: 2,
        lock_time: 0,
        inputs: vec![TransparentInputMeta {
            prev_txid,
            prev_vout: 0,
            sequence: u32::MAX - 1,
            value_sat: 200_000_000,
            branch: 0,
            index: 0,
            prev_script: in_addr.script_pubkey().into_bytes(),
            prev_tx: prev_tx.clone(),
        }],
        outputs: vec![
            TransparentOutputMeta {
                value_sat: 120_000_000,
                script_pubkey: recip_addr.script_pubkey().into_bytes(),
                is_change: false,
                branch: None,
                index: None,
            },
            TransparentOutputMeta {
                value_sat: 0,
                script_pubkey: op_ret_script.into_bytes(),
                is_change: false,
                branch: None,
                index: None,
            },
            TransparentOutputMeta {
                value_sat: 79_990_000,
                script_pubkey: chg_addr.script_pubkey().into_bytes(),
                is_change: true,
                branch: Some(1),
                index: Some(0),
            },
        ],
        spark_mints: Vec::new(),
    });

    let cbor = encode_sign_request(&tx_req).unwrap();
    let decoded_req = decode_sign_request(&cbor).unwrap();
    let review = review_sign_request(&decoded_req, &view, &params).unwrap();
    assert_eq!(review.tx_kind, TxKindDisplay::Transparent);
    assert_eq!(review.fee_sat, 10_000);
    assert_eq!(review.send_total_sat, 120_000_000);
    assert_eq!(review.change_total_sat, 79_990_000);
    assert_eq!(review.data_outputs.len(), 1);
    assert!(
        review.data_outputs[0]
            .header
            .contains("ROSEN BRIDGE -> ETHEREUM")
    );

    let signed = sign_request(&decoded_req, &keys, &params, &mut UnwrapErr(SysRng)).unwrap();
    let FiroSignedTx::FullTransaction(raw_tx) = signed else {
        panic!("expected FullTransaction");
    };
    let mut cur = raw_tx.as_slice();
    let parsed_tx = Transaction::decode_with_witness(&mut cur, true).unwrap();
    assert_eq!(cur, b"");
    assert!(!parsed_tx.inputs[0].script_sig.is_empty());

    // 2. Spark Mint (shielding transparent -> own Spark address).
    let mint_req = FiroSignRequest::TransparentOrMint(TransparentSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Testnet),
        account: 0,
        account_fp: Some(view.account_fp),
        tx_version: 2,
        lock_time: 0,
        inputs: vec![TransparentInputMeta {
            prev_txid,
            prev_vout: 0,
            sequence: u32::MAX - 1,
            value_sat: 200_000_000,
            branch: 0,
            index: 0,
            prev_script: in_addr.script_pubkey().into_bytes(),
            prev_tx,
        }],
        outputs: vec![TransparentOutputMeta {
            value_sat: 99_990_000,
            script_pubkey: chg_addr.script_pubkey().into_bytes(),
            is_change: true,
            branch: Some(1),
            index: Some(0),
        }],
        spark_mints: vec![SparkMintOutputMeta {
            spark_address: own_spark,
            value_sat: 100_000_000,
            memo: "shielded".to_string(),
            is_own_spark: true,
            own_diversifier: Some(0),
        }],
    });
    let mint_review = review_sign_request(&mint_req, &view, &params).unwrap();
    assert_eq!(mint_review.tx_kind, TxKindDisplay::SparkMint);
    assert_eq!(
        mint_review.recipients[0].kind,
        RecipientDisplayKind::OwnSpark
    );
    assert_eq!(mint_review.fee_sat, 10_000);

    let signed_mint = sign_request(&mint_req, &keys, &params, &mut UnwrapErr(SysRng)).unwrap();
    let FiroSignedTx::FullTransaction(raw_mint_tx) = signed_mint else {
        panic!("expected FullTransaction for Spark mint");
    };
    let mut cur = raw_mint_tx.as_slice();
    let parsed_mint = Transaction::decode_with_witness(&mut cur, true).unwrap();
    assert!(parsed_mint.outputs[0].script_pubkey.is_spark_mint());
    let coin_stream = &parsed_mint.outputs[0].script_pubkey.as_bytes()[1..];
    let decoded_mint = MintTransaction::deserialize_coin_streams(&[coin_stream], 31).unwrap();
    assert!(decoded_mint.verify(&params).unwrap());
}

#[test]
fn split_spark_v2_spend_end_to_end_and_exchange_guardrail() {
    // Companion uses full test_params (proves Grootle + BP+); hardware signer
    // uses lightweight Params::minimal() (zero 2,128-point table!) matched to
    // the active network's Grootle dimensions.
    let companion_params = Params::test_params();
    let mut hw_params = Params::minimal();
    hw_params.n_grootle = companion_params.n_grootle;
    hw_params.m_grootle = companion_params.m_grootle;
    let mut rng = UnwrapErr(SysRng);

    let alice_keys = make_keys(0x77, "", Network::Mainnet, 0);
    let alice_view = alice_keys.to_account_view(&hw_params).unwrap();
    let alice_fvk = alice_view.spark_view.full().unwrap();
    let alice_ivk = alice_fvk.incoming_view_key();
    let alice_spark_addr = alice_view.derive_spark_address(0, &hw_params);
    let alice_change_addr = alice_view.derive_spark_address(SPARK_CHANGE_DIVERSIFIER, &hw_params);

    let bob_keys = make_keys(0x88, "", Network::Mainnet, 0);
    let bob_view = bob_keys.to_account_view(&hw_params).unwrap();
    let bob_spark_addr = bob_view.derive_spark_address(0, &hw_params);
    let (_, bob_transparent_addr) = bob_view.derive_transparent_pubkey(0, 0).unwrap();
    let bob_exchange_addr = bob_view.derive_exchange_address(0, 0).unwrap();

    // Create a cover set of 6 Spark coins; Alice owns index 3 (5.0 FIRO).
    let mut cover_coins = Vec::new();
    for i in 0..6u64 {
        let addr = if i == 3 {
            alice_spark_addr
        } else {
            bob_spark_addr
        };
        let val = if i == 3 { 500_000_000 } else { 100_000_000 };
        let mint = MintTransaction::new(
            &companion_params,
            &[MintedCoinData {
                address: addr,
                v: val,
                memo: format!("c{i}"),
            }],
            b"mint-ctx",
            &mut rng,
        )
        .unwrap();
        cover_coins.push(mint.coins.into_iter().next().unwrap());
    }

    let spent_coin = cover_coins[3].clone();
    let identified = spent_coin.identify(&companion_params, &alice_ivk).unwrap();
    let recovered = spent_coin
        .recover(&companion_params, alice_fvk, &identified)
        .unwrap();

    // Companion prepares a hybrid Spark V2 spend:
    // 2.0 FIRO private to Bob + 1.0 FIRO transparent to Bob + 1.999 FIRO Spark change + 0.001 FIRO fee.
    let fee_sat = 100_000u64;
    let vout_sat = 100_000_000u64;
    let pre_tx = Transaction {
        version: 3,
        tx_type: TxType::SparkV2,
        inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new_spark_spend())],
        outputs: vec![TxOut::new(
            Amount::from_sat(vout_sat),
            bob_transparent_addr.script_pubkey(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let tx_sig_hash = *pre_tx.txid().as_bytes();
    let set_hash = [0xaa; 32];
    let block_hash = [0xbb; 32];
    let mut rep = Vec::with_capacity(64);
    rep.extend_from_slice(&set_hash);
    rep.extend_from_slice(&tx_sig_hash);

    let mut cover_sets = BTreeMap::new();
    cover_sets.insert(1u64, cover_coins);
    let mut cover_set_data = BTreeMap::new();
    cover_set_data.insert(
        1u64,
        CoverSetData {
            cover_set_size: 6,
            cover_set_representation: rep,
        },
    );
    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(1u64, Uint256::from_bytes(block_hash));

    let outputs = vec![
        OutputCoinData {
            address: bob_spark_addr,
            v: 200_000_000,
            memo: "private invoice".to_string(),
        },
        OutputCoinData {
            address: alice_change_addr,
            v: 199_900_000,
            memo: String::new(),
        },
    ];

    // Companion uses ONLY FullViewKey (NO SpendKey)!
    let unsigned = SpendTransaction::prepare_unsigned_v2(
        &companion_params,
        alice_fvk,
        &[InputCoinData {
            cover_set_id: 1,
            index: 3,
            s: recovered.s,
            tag: recovered.tag,
            v: identified.v,
            k: identified.k,
        }],
        &cover_set_data,
        &cover_sets,
        fee_sat,
        vout_sat,
        &outputs,
        Uint256::ZERO,
        block_hashes,
        &mut rng,
    )
    .unwrap();

    // Package SparkSpendSignRequest for Passport Prime.
    let spend_req = SparkSpendSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Mainnet),
        account: 0,
        account_fp: Some(alice_view.account_fp),
        lock_time: 0,
        fee_sat,
        inputs: vec![SparkSpendInputMeta {
            cover_set_id: 1,
            coin_bytes: serialize(&spent_coin),
            serial_context: b"mint-ctx".to_vec(),
        }],
        cover_set_anchors: vec![CoverSetAnchor {
            cover_set_id: 1,
            set_hash,
            block_hash,
        }],
        transparent_outputs: vec![SparkTransparentOutputMeta {
            value_sat: vout_sat,
            script_pubkey: bob_transparent_addr.script_pubkey().into_bytes(),
            is_own_transparent: false,
            branch: None,
            index: None,
        }],
        spark_outputs: vec![
            SparkSpendOutputMeta {
                spark_address: bob_spark_addr.encode(Network::Mainnet),
                value_sat: 200_000_000,
                memo: "private invoice".to_string(),
                nonce_k: unsigned.output_nonces[0].to_bytes(),
                is_change: false,
                change_diversifier: None,
            },
            SparkSpendOutputMeta {
                spark_address: alice_change_addr.encode(Network::Mainnet),
                value_sat: 199_900_000,
                memo: String::new(),
                nonce_k: unsigned.output_nonces[1].to_bytes(),
                is_change: true,
                change_diversifier: Some(SPARK_CHANGE_DIVERSIFIER),
            },
        ],
        grootle_proofs_bytes: unsigned.grootle_proofs.iter().map(serialize).collect(),
        balance_proof_bytes: serialize(&unsigned.balance_proof),
        range_proof_bytes: serialize(&unsigned.range_proof),
        extension_commitment: [0u8; 32],
        spark_name: None,
    };

    // CBOR roundtrip + hardware trustless review using Params::minimal().
    let req_bytes = encode_sign_request(&FiroSignRequest::SparkSpendV2(spend_req.clone())).unwrap();
    let decoded_req = decode_sign_request(&req_bytes).unwrap();
    let review = review_sign_request(&decoded_req, &alice_view, &hw_params).unwrap();
    assert_eq!(review.tx_kind, TxKindDisplay::SparkSpendV2);
    assert_eq!(review.input_total_sat, 500_000_000);
    assert_eq!(review.send_total_sat, 300_000_000);
    assert_eq!(review.change_total_sat, 199_900_000);
    assert!(review.change_is_spark);
    assert_eq!(review.fee_sat, 100_000);
    assert_eq!(review.recipients.len(), 2);

    // Hardware signs ONLY ChaumProofV2 using Params::minimal().
    let signed = sign_request(&decoded_req, &alice_keys, &hw_params, &mut rng).unwrap();
    let signed_bytes = encode_signed_tx(&signed).unwrap();
    assert!(signed_bytes.len() < 1024); // Compact response (~300-400 bytes)!
    let FiroSignedTx::SparkSpendSignature(sig_resp) = decode_signed_tx(&signed_bytes).unwrap()
    else {
        panic!("expected SparkSpendSignature");
    };
    assert_eq!(sig_resp.tx_sig_hash, tx_sig_hash);
    assert_eq!(sig_resp.account_fp, alice_view.account_fp);

    // Companion attaches ChaumProofV2 and verifies full consensus SpendTransaction against cover set!
    let mut cur = sig_resp.chaum_proof_v2_bytes.as_slice();
    let chaum_proof = ChaumProofV2::consensus_decode(&mut cur).unwrap();
    assert_eq!(cur, b"");
    let final_spend = unsigned.finish(chaum_proof, &companion_params).unwrap();
    assert!(
        final_spend
            .verify(&companion_params, &cover_sets, false, &mut rng)
            .unwrap()
    );

    // Adversarial check 1: Exchange address in Spark spend MUST be refused!
    let mut bad_ex = spend_req.clone();
    bad_ex.transparent_outputs[0].script_pubkey = bob_exchange_addr.script_pubkey().into_bytes();
    assert!(matches!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_ex),
            &alice_view,
            &hw_params
        ),
        Err(AirgapError::ExchangeAddressForbidden(_))
    ));

    // Adversarial check 2: Non-zero extension_commitment MUST be refused!
    let mut bad_ext = spend_req.clone();
    bad_ext.extension_commitment[0] = 1;
    assert!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_ext),
            &alice_view,
            &hw_params
        )
        .is_err()
    );

    // Adversarial check 3: Fee lie / balance mismatch MUST be refused!
    let mut bad_fee = spend_req.clone();
    bad_fee.fee_sat += 1;
    assert!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_fee),
            &alice_view,
            &hw_params
        )
        .is_err()
    );

    // Adversarial check 4: OP_RETURN inside Spark V2 spend MUST be refused!
    let mut bad_opret = spend_req.clone();
    bad_opret
        .transparent_outputs
        .push(SparkTransparentOutputMeta {
            value_sat: 0,
            script_pubkey: ScriptBuf::new_op_return(b"test").into_bytes(),
            is_own_transparent: false,
            branch: None,
            index: None,
        });
    assert!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_opret),
            &alice_view,
            &hw_params
        )
        .is_err()
    );

    // Adversarial check 5: Mismatched Grootle dimensions (mainnet minimal vs test_params proof) MUST be refused!
    let mainnet_minimal = Params::minimal();
    assert!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(spend_req.clone()),
            &alice_view,
            &mainnet_minimal
        )
        .is_err()
    );

    // Verified-request shortcut signs identically and rejects wrong keys!
    let verified = review_sign_request_verified(
        FiroSignRequest::SparkSpendV2(spend_req),
        &alice_view,
        &hw_params,
    )
    .unwrap();
    assert!(sign_verified_request(&verified, &bob_keys, &hw_params, &mut rng).is_err());
    let fast_signed = sign_verified_request(&verified, &alice_keys, &hw_params, &mut rng).unwrap();
    let FiroSignedTx::SparkSpendSignature(fast_sig) = fast_signed else {
        panic!("expected SparkSpendSignature");
    };
    assert_eq!(fast_sig.tx_sig_hash, tx_sig_hash);
}

#[test]
fn transparent_exchange_and_spark_message_signing_roundtrip() {
    let params = Params::minimal();
    let mut rng = UnwrapErr(SysRng);

    for net in [Network::Mainnet, Network::Testnet] {
        let keys = make_keys(0x42, "", net, 0);
        let view = keys.to_account_view(&params).unwrap();

        let cases = [
            (
                MessageKeyKind::TransparentP2pkh,
                0u32,
                3u64,
                view.derive_transparent_pubkey(0, 3).unwrap().1.encode(),
            ),
            (
                MessageKeyKind::Exchange,
                0u32,
                2u64,
                view.derive_exchange_address(0, 2).unwrap().encode(),
            ),
            (
                MessageKeyKind::Spark,
                0u32,
                42u64,
                view.derive_spark_address_string(42, &params),
            ),
        ];

        for (kind, branch, index, expected_addr) in cases {
            let req = SignMessageRequest {
                version: MESSAGE_FORMAT_VERSION,
                network: network_wire_name(net).to_string(),
                kind,
                account: 0,
                branch,
                index,
                account_fp: Some(view.account_fp),
                message: "Firo Passport Prime proof of ownership".to_string(),
                expected_address: Some(expected_addr.clone()),
            };
            let cbor = req.encode_cbor().unwrap();
            let decoded = SignMessageRequest::decode_cbor(&cbor).unwrap();
            let review = review_sign_message(&view, &decoded, &params).unwrap();
            assert_eq!(review.address, expected_addr);
            assert!(!review.has_bidi_or_invisible);

            let resp = sign_firo_message(&keys, &decoded, &params, &mut rng).unwrap();
            let resp_cbor = resp.encode_cbor().unwrap();
            let resp_back = SignMessageResponse::decode_cbor(&resp_cbor).unwrap();
            assert_eq!(resp_back, resp);

            verify_firo_message_signature(
                net,
                kind,
                &expected_addr,
                &req.message,
                &resp.signature,
                &params,
            )
            .unwrap();
            assert!(
                verify_firo_message_signature(
                    net,
                    kind,
                    &expected_addr,
                    "Tampered",
                    &resp.signature,
                    &params
                )
                .is_err()
            );
        }
    }
}

#[test]
fn balance_and_ur_fountain_stream_roundtrip() {
    let text = format_balance_text(
        Network::Mainnet,
        Some("a1b2c3d4"),
        125_5000_0000,
        100_0000_0000,
        25_5000_0000,
        Some(188.25),
        "Firo Embers",
        "2026-12-30",
        Some(7),
        Some(12),
    );
    let parsed = parse_balance_text(&text, "QR").unwrap();
    assert_eq!(parsed.firo_display, "125.5000 FIRO");
    assert_eq!(parsed.spark_display, "100.0000 FIRO");
    assert_eq!(parsed.transparent_display, "25.5000 FIRO");
    assert_eq!(parsed.fiat_display, "$188.25 USD");
    assert_eq!(parsed.next_index, Some(7));
    assert_eq!(parsed.next_spark_index, Some(12));

    // Oversupply balance must be refused.
    assert!(parse_balance_text("firo=999999999\n", "QR").is_err());

    // Multi-part UR fountain roundtrip (UrFrameStream -> UrFrameCollector).
    let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
    let mut stream = UrFrameStream::new(UR_TYPE_SIGN_REQUEST, &payload, 160);
    assert!(stream.is_multipart());
    let mut collector = UrFrameCollector::new(UR_TYPE_SIGN_REQUEST);
    let mut recovered = None;
    for _ in 0..32 {
        let (frame, _, _) = stream.next_frame(&payload).unwrap();
        if let Some(done) = collector.feed(&frame).unwrap() {
            recovered = Some(done);
            break;
        }
    }
    assert_eq!(recovered.as_deref(), Some(payload.as_slice()));

    // Adversarial balance checks: unsupported version & out-of-range Spark index refused.
    assert!(parse_balance_text("version=2\nfiro=1.0\n", "QR").is_err());
    assert!(
        parse_balance_text("version=1\nfiro=1.0\nnext_spark_index=4294967296\n", "QR").is_err()
    );

    // Adversarial UR collector checks: oversized sequence_count & slice-bounds mismatch refused without panic.
    let mut bad_col = UrFrameCollector::new(UR_TYPE_SIGN_REQUEST);
    let huge_seq = format!(
        "UR:{}/1-4294967295/aaaa",
        UR_TYPE_SIGN_REQUEST.to_ascii_uppercase()
    );
    assert!(bad_col.feed(&huge_seq).is_err());
    let mut cbor_bad_part = Vec::new();
    minicbor::Encoder::new(&mut cbor_bad_part)
        .array(5)
        .unwrap()
        .u32(1)
        .unwrap()
        .u32(1)
        .unwrap()
        .u32(1000)
        .unwrap()
        .u32(0)
        .unwrap()
        .bytes(&[0x42])
        .unwrap();
    let bw =
        foundation_ur::bytewords::encode(&cbor_bad_part, foundation_ur::bytewords::Style::Minimal);
    let bad_slice_frame = format!(
        "UR:{}/1-1/{}",
        UR_TYPE_SIGN_REQUEST.to_ascii_uppercase(),
        bw.to_ascii_uppercase()
    );
    assert!(bad_col.feed(&bad_slice_frame).is_err());
}

#[test]
fn security_hardening_regression_checks() {
    let params = Params::minimal();
    let keys = make_keys(0x33, "", Network::Mainnet, 0);
    let view = keys.to_account_view(&params).unwrap();

    // 1. fee_is_worrying warns on 0-send consolidation paying > 0.01 FIRO.
    assert!(fee_is_worrying(2_000_000, 0));
    assert!(!fee_is_worrying(500_000, 0));

    // 2. review_sign_message flags CRLF, Unicode Tags, and never truncates raw hex past 256 B.
    let long_msg = format!("hello\r\n{}\u{E0041}", "a".repeat(300));
    let msg_req = SignMessageRequest {
        version: MESSAGE_FORMAT_VERSION,
        network: "mainnet".to_string(),
        kind: MessageKeyKind::TransparentP2pkh,
        account: 0,
        branch: 0,
        index: 0,
        account_fp: Some(view.account_fp),
        message: long_msg.clone(),
        expected_address: None,
    };
    let msg_rev = review_sign_message(&view, &msg_req, &params).unwrap();
    assert!(msg_rev.has_control_chars);
    assert!(msg_rev.has_bidi_or_invisible);
    assert_eq!(msg_rev.message_hex.len(), long_msg.len() * 2);

    // 3. decode_firoview_bundle rejects depth-3 xpub bundles.
    let app_seed = derive_passport_app_seed(&[0x33; 32]);
    let master = master_xprv_from_app_seed(&app_seed, "", Network::Mainnet).unwrap();
    let depth3 = master
        .derive_path(&"m/44'/136'/0'".parse().unwrap())
        .unwrap()
        .to_xpub();
    assert_eq!(depth3.depth(), 3);
    let mut bad_payload = Vec::new();
    bad_payload.push(VIEW_BUNDLE_VERSION);
    bad_payload.push(network_to_wire_id(Network::Mainnet));
    bad_payload.extend_from_slice(&0u32.to_le_bytes());
    bad_payload.extend_from_slice(&depth3.to_bytes());
    bad_payload.extend_from_slice(&depth3.to_bytes());
    bad_payload.push(1u8);
    bad_payload.extend_from_slice(&keys.spark_full_view_key(&params).to_bytes());
    let hrp = bech32::Hrp::parse(VIEW_BUNDLE_HRP).unwrap();
    let bad_firoview = bech32::encode::<bech32::Bech32m>(hrp, &bad_payload).unwrap();
    assert!(decode_firoview_bundle(&bad_firoview, &params).is_err());

    // 4. Bounded CBOR decode rejects > MAX_DEVICE_INPUTS before constructing TransparentSignRequest.
    let mut crafted = Vec::new();
    {
        let mut enc = minicbor::Encoder::new(&mut crafted);
        enc.array(2).unwrap().u32(0).unwrap(); // TransparentOrMint variant
        enc.array(9)
            .unwrap()
            .u8(TX_FORMAT_VERSION)
            .unwrap()
            .u8(0)
            .unwrap()
            .u32(0)
            .unwrap()
            .null()
            .unwrap()
            .i16(2)
            .unwrap()
            .u32(0)
            .unwrap()
            .array((MAX_DEVICE_INPUTS + 1) as u64)
            .unwrap();
    }
    assert!(decode_sign_request(&crafted).is_err());

    // 5. Balance supply cap matches Firo consensus MAX_MONEY (21_000_000 FIRO).
    assert!(parse_balance_text("firo=21000000.0000\n", "QR").is_ok());
    assert!(parse_balance_text("firo=21000000.0001\n", "QR").is_err());

    // 6. Debug redaction on AccountExportItem, AccountExportPackage, AccountQrPayload, SparkSpendOutputMeta.
    let firoview = view.encode_firoview(0, false).unwrap();
    let item = AccountExportItem {
        index: 0,
        name: "Primary".to_string(),
        path: "m/44'/136'/0'".to_string(),
        firoview: firoview.clone(),
        full_view: true,
        fingerprint: format_fingerprint(view.account_fp),
        spark_address: view.derive_spark_address_string(0, &params),
    };
    assert!(!format!("{item:?}").contains(&firoview));
    assert!(format!("{item:?}").contains("[REDACTED]"));
    let pkg = AccountExportPackage::new(Network::Mainnet, false, vec![item]);
    assert!(!format!("{pkg:?}").contains(&firoview));
    let qr_payload = AccountQrPayload::from_view(&view, "Primary", false, false).unwrap();
    assert!(!format!("{qr_payload:?}").contains(&firoview));
    let out_meta = SparkSpendOutputMeta {
        spark_address: view.derive_spark_address_string(0, &params),
        value_sat: 1000,
        memo: "secret-memo".to_string(),
        nonce_k: [0xde; 32],
        is_change: false,
        change_diversifier: None,
    };
    let out_meta_dbg = format!("{out_meta:?}");
    assert!(out_meta_dbg.contains("[REDACTED]"));
    assert!(!out_meta_dbg.contains("222"));
    assert!(!out_meta_dbg.contains("secret-memo"));

    // 7. UR single-part size cap, newline-separated feed, and UrFrameStream encoder parity.
    let oversized_ur = format!(
        "UR:FIRO-ACCOUNT/{}",
        "a".repeat(MAX_UR_MESSAGE_BYTES * 2 + 512)
    );
    assert!(decode_single_ur(&oversized_ur, UR_TYPE_ACCOUNT).is_err());

    let payload: Vec<u8> = (0..900).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let ref_frames = encode_ur_frames(UR_TYPE_SIGN_REQUEST, &payload, 150);
    let mut stream = UrFrameStream::new(UR_TYPE_SIGN_REQUEST, &payload, 150);
    let mut streamed = Vec::new();
    for expected in &ref_frames {
        let (got, _, _) = stream.next_frame(&payload).unwrap();
        assert_eq!(
            &got, expected,
            "UrFrameStream must match foundation_ur::Encoder"
        );
        streamed.push(got);
    }
    let joined = streamed.join("\n");
    let mut batch_col = UrFrameCollector::new(UR_TYPE_SIGN_REQUEST);
    assert_eq!(
        batch_col.feed(&joined).unwrap().as_deref(),
        Some(payload.as_slice())
    );

    // 8. SparkMint rejects Exchange (OP_EXCHANGEADDR) outputs and raw OP_SPARKMINT in outputs.
    let (_, in_addr) = view.derive_transparent_pubkey(0, 0).unwrap();
    let ex_addr = view.derive_exchange_address(0, 0).unwrap();
    let funding = Transaction {
        version: 2,
        tx_type: TxType::Normal,
        inputs: vec![TxIn::new(
            OutPoint::new(firo_rs::hashes::Txid::from_bytes([0x22; 32]), 0),
            ScriptBuf::new(),
        )],
        outputs: vec![TxOut::new(
            Amount::from_sat(200_000_000),
            in_addr.script_pubkey(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let prev_tx = serialize(&funding);
    let prev_txid = *funding.txid().as_bytes();
    let bad_mint_ex = FiroSignRequest::TransparentOrMint(TransparentSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Mainnet),
        account: 0,
        account_fp: Some(view.account_fp),
        tx_version: 2,
        lock_time: 0,
        inputs: vec![TransparentInputMeta {
            prev_txid,
            prev_vout: 0,
            sequence: u32::MAX - 1,
            value_sat: 200_000_000,
            branch: 0,
            index: 0,
            prev_script: in_addr.script_pubkey().into_bytes(),
            prev_tx: prev_tx.clone(),
        }],
        outputs: vec![TransparentOutputMeta {
            value_sat: 99_990_000,
            script_pubkey: ex_addr.script_pubkey().into_bytes(),
            is_change: false,
            branch: None,
            index: None,
        }],
        spark_mints: vec![SparkMintOutputMeta {
            spark_address: view.derive_spark_address_string(0, &params),
            value_sat: 100_000_000,
            memo: String::new(),
            is_own_spark: true,
            own_diversifier: Some(0),
        }],
    });
    assert!(matches!(
        review_sign_request(&bad_mint_ex, &view, &params),
        Err(AirgapError::ExchangeAddressForbidden(_))
    ));
}

#[test]
fn split_spark_name_v21_register_and_transfer_end_to_end() {
    use firo_rs::primitives::encoding::Encodable;
    use firo_rs::primitives::{TransparentAddress, TransparentAddressKind};
    use firo_rs::spark::{
        Coin, CoinType, OwnershipProof, SPARK_NAME_BLOCKS_PER_YEAR, SparkNameOperation,
        SparkNameTxData, SparkScalar, spark_name_commitment, spark_name_fee_sat,
        spark_name_ownership_message, spark_name_transfer_inputs_hash, spark_name_transfer_message,
    };

    let companion_params = firo_rs::spark::PreparedParams::default_cached()
        .params()
        .clone();
    let hw_params = Params::minimal();
    let mut rng = UnwrapErr(SysRng);

    let app_seed = derive_passport_app_seed(&[0x77; 32]);
    let master = master_xprv_from_app_seed(&app_seed, "", Network::Mainnet).unwrap();
    let alice_keys = FiroAccountKeys::derive(&master, 0).unwrap();
    let alice_view = alice_keys.to_account_view(&hw_params).unwrap();
    let alice_fvk = alice_keys.spark_full_view_key(&companion_params);
    let alice_ivk = alice_fvk.incoming_view_key();

    // Mint an owned Spark coin worth 5.0 FIRO + a decoy coin.
    let alice_recv = alice_view.derive_spark_address(1, &companion_params);
    let spent_coin = Coin::new(
        &companion_params,
        CoinType::Mint,
        SparkScalar::random(&mut rng),
        &alice_recv,
        500_000_000,
        "fund",
        b"sn-ctx".to_vec(),
    )
    .unwrap();
    let decoy_coin = Coin::new(
        &companion_params,
        CoinType::Mint,
        SparkScalar::random(&mut rng),
        &alice_view.derive_spark_address(2, &companion_params),
        100_000_000,
        "",
        b"sn-decoy".to_vec(),
    )
    .unwrap();
    let mut cover_sets = BTreeMap::new();
    cover_sets.insert(1u64, vec![spent_coin.clone(), decoy_coin]);
    let set_hash = [0x33u8; 32];
    let block_hash = [0x44u8; 32];
    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(1u64, Uint256::from_bytes(block_hash));

    let id = spent_coin.identify(&companion_params, &alice_ivk).unwrap();
    let rec = spent_coin
        .recover(&companion_params, &alice_fvk, &id)
        .unwrap();

    let comm_fund = TransparentAddress::parse_for_network(
        Network::Mainnet.community_fund_address(),
        Network::Mainnet,
    )
    .unwrap();
    let TransparentAddressKind::P2pkh(comm_pkh) = comm_fund.kind() else {
        panic!("expected P2PKH community fund");
    };

    // ---------------- 1. REGISTER @firo-hw (1 year = 1 FIRO fee) ----------------
    let name = "firo-hw".to_string();
    let target_div = 5u64;
    let validity_blocks = SPARK_NAME_BLOCKS_PER_YEAR;
    let name_fee_sat = spark_name_fee_sat(name.len(), validity_blocks).unwrap();
    assert_eq!(name_fee_sat, 100_000_000);
    let target_addr = alice_view.derive_spark_address(target_div, &hw_params);
    let target_addr_str = target_addr.encode(Network::Mainnet);
    let info = "https://firo.org".to_string();

    let reg_data = SparkNameTxData {
        version: SparkNameTxData::CURRENT_VERSION,
        inputs_hash: Uint256::ZERO,
        name: name.clone(),
        spark_address: target_addr_str.clone(),
        address_ownership_proof: Vec::new(),
        validity_blocks,
        additional_info: info.as_bytes().to_vec(),
        hash_failsafe: 0,
        operation: SparkNameOperation::Register,
        old_spark_address: String::new(),
        transfer_ownership_proof: Vec::new(),
    };
    let reg_comm = spark_name_commitment(&reg_data);
    let fee_script = ScriptBuf::new_spark_name_fee(&comm_pkh, &name, &target_addr_str);

    let spend_fee_sat = 50_000u64;
    let change_sat = 500_000_000 - name_fee_sat - spend_fee_sat;
    let change_addr = alice_view.derive_spark_address(SPARK_CHANGE_DIVERSIFIER, &companion_params);

    let pre_tx = Transaction {
        version: 3,
        tx_type: TxType::SparkV2,
        inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new_spark_spend())],
        outputs: vec![TxOut::new(
            Amount::from_sat(name_fee_sat),
            fee_script.clone(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let tx_sig_hash = *pre_tx.txid().as_bytes();
    let mut rep = Vec::with_capacity(64);
    rep.extend_from_slice(&set_hash);
    rep.extend_from_slice(&tx_sig_hash);
    let mut cover_set_data = BTreeMap::new();
    cover_set_data.insert(
        1u64,
        CoverSetData {
            cover_set_size: 2,
            cover_set_representation: rep,
        },
    );

    let unsigned = SpendTransaction::prepare_unsigned_v2(
        &companion_params,
        &alice_fvk,
        &[InputCoinData {
            s: rec.s,
            v: id.v,
            k: id.k,
            tag: rec.tag,
            cover_set_id: 1,
            index: 0,
        }],
        &cover_set_data,
        &cover_sets,
        spend_fee_sat,
        name_fee_sat,
        &[OutputCoinData {
            address: change_addr,
            v: change_sat,
            memo: String::new(),
        }],
        reg_comm,
        block_hashes.clone(),
        &mut rng,
    )
    .unwrap();

    let reg_req = SparkSpendSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Mainnet),
        account: 0,
        account_fp: Some(alice_view.account_fp),
        lock_time: 0,
        fee_sat: spend_fee_sat,
        inputs: vec![SparkSpendInputMeta {
            cover_set_id: 1,
            coin_bytes: serialize(&spent_coin),
            serial_context: b"sn-ctx".to_vec(),
        }],
        cover_set_anchors: vec![CoverSetAnchor {
            cover_set_id: 1,
            set_hash,
            block_hash,
        }],
        transparent_outputs: vec![SparkTransparentOutputMeta {
            value_sat: name_fee_sat,
            script_pubkey: fee_script.as_bytes().to_vec(),
            is_own_transparent: false,
            branch: None,
            index: None,
        }],
        spark_outputs: vec![SparkSpendOutputMeta {
            spark_address: change_addr.encode(Network::Mainnet),
            value_sat: change_sat,
            memo: String::new(),
            nonce_k: unsigned.output_nonces[0].to_bytes(),
            is_change: true,
            change_diversifier: Some(SPARK_CHANGE_DIVERSIFIER),
        }],
        grootle_proofs_bytes: unsigned.grootle_proofs.iter().map(serialize).collect(),
        balance_proof_bytes: serialize(&unsigned.balance_proof),
        range_proof_bytes: serialize(&unsigned.range_proof),
        extension_commitment: reg_comm.to_bytes(),
        spark_name: Some(SparkNameRequestMeta {
            operation: SparkNameAction::Register,
            name: name.clone(),
            validity_blocks,
            target_diversifier: target_div,
            additional_info: info.clone(),
            old_diversifier: None,
            existing_expiration_height: None,
            is_renewal: false,
        }),
    };

    // CBOR roundtrip + trustless hardware review & sign with Params::minimal().
    let req_bytes = encode_sign_request(&FiroSignRequest::SparkSpendV2(reg_req.clone())).unwrap();
    let decoded_req = decode_sign_request(&req_bytes).unwrap();
    let verified = review_sign_request_verified(decoded_req, &alice_view, &hw_params).unwrap();
    assert_eq!(verified.summary().tx_kind, TxKindDisplay::SparkName);
    let sn_rev = verified.summary().spark_name.as_ref().unwrap();
    assert_eq!(sn_rev.name, name);
    assert_eq!(sn_rev.name_fee_sat, name_fee_sat);
    assert_eq!(sn_rev.validity_years(), 1);
    assert_eq!(sn_rev.target_address, target_addr_str);

    let signed = sign_verified_request(&verified, &alice_keys, &hw_params, &mut rng).unwrap();
    let signed_bytes = encode_signed_tx(&signed).unwrap();
    let FiroSignedTx::SparkSpendSignature(sig) = decode_signed_tx(&signed_bytes).unwrap() else {
        panic!("expected SparkSpendSignature");
    };
    assert!(sig.spark_name_transfer_proof.is_none());
    let own_proof_bytes = sig.spark_name_ownership_proof.as_ref().unwrap();
    assert_eq!(own_proof_bytes.len(), 130);

    // Companion assembles SpendTransaction + SparkNameTxData and verifies BOTH ChaumV2 AND OwnershipProof!
    let mut cur = sig.chaum_proof_v2_bytes.as_slice();
    let chaum_proof = ChaumProofV2::consensus_decode(&mut cur).unwrap();
    assert_eq!(cur, b"");
    let final_spend = unsigned.finish(chaum_proof, &companion_params).unwrap();
    assert!(
        final_spend
            .verify(&companion_params, &cover_sets, false, &mut rng)
            .unwrap()
    );

    let mut assembled_for_hash = pre_tx;
    final_spend
        .encode_payload(&mut assembled_for_hash.extra_payload)
        .unwrap();
    for coin in &final_spend.out_coins {
        assembled_for_hash.outputs.push(TxOut::new(
            Amount::ZERO,
            ScriptBuf::new_spark_smint(&serialize(coin)),
        ));
    }
    reg_data
        .consensus_encode(&mut assembled_for_hash.extra_payload)
        .unwrap();
    let tx_digest = Uint256::from_bytes(*assembled_for_hash.txid().as_bytes());
    let m_own = spark_name_ownership_message(&tx_digest, true).unwrap();
    let own_proof: OwnershipProof = firo_rs::primitives::deserialize(own_proof_bytes).unwrap();
    assert!(
        target_addr
            .verify_ownership(&companion_params, m_own, &own_proof)
            .unwrap()
    );

    // Tamper checks: redirected Community Fund pkh, underpaid fee, or bad commitment MUST be rejected!
    let mut bad_fund = reg_req.clone();
    let (_, attacker_addr) = alice_view.derive_transparent_pubkey(0, 0).unwrap();
    let TransparentAddressKind::P2pkh(att_pkh) = attacker_addr.kind() else {
        panic!("p2pkh");
    };
    bad_fund.transparent_outputs[0].script_pubkey =
        ScriptBuf::new_spark_name_fee(&att_pkh, &name, &target_addr_str).into_bytes();
    assert!(matches!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_fund),
            &alice_view,
            &hw_params
        ),
        Err(AirgapError::ScriptMismatch(_))
    ));

    let mut bad_fee = reg_req.clone();
    bad_fee.transparent_outputs[0].value_sat -= 1;
    assert!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_fee),
            &alice_view,
            &hw_params
        )
        .is_err()
    );

    // [AIRGAP-BUG-1] Non-minimal OP_PUSHDATA1 encoding of OP_SPARKNAMEID fee script tag
    // MUST be rejected with ScriptMismatch even though extract_spark_name_fee() parses the same strings!
    let mut non_minimal_fee_script = comm_fund.script_pubkey().into_bytes();
    non_minimal_fee_script.push(firo_rs::primitives::Opcode::OP_SPARKNAMEID.to_u8());
    non_minimal_fee_script.push(firo_rs::primitives::Opcode::OP_PUSHDATA1.to_u8());
    non_minimal_fee_script.push(name.len() as u8);
    non_minimal_fee_script.extend_from_slice(name.as_bytes());
    non_minimal_fee_script.push(firo_rs::primitives::Opcode::OP_DROP.to_u8());
    non_minimal_fee_script.push(firo_rs::primitives::Opcode::OP_PUSHDATA1.to_u8());
    non_minimal_fee_script.push(target_addr_str.len() as u8);
    non_minimal_fee_script.extend_from_slice(target_addr_str.as_bytes());
    non_minimal_fee_script.push(firo_rs::primitives::Opcode::OP_DROP.to_u8());
    assert!(
        firo_rs::primitives::ScriptBuf::from_bytes(non_minimal_fee_script.clone())
            .extract_spark_name_fee()
            .is_some(),
        "extract_spark_name_fee parses non-minimal OP_PUSHDATA1, so airgap review must enforce canonical bytes"
    );
    let mut non_minimal_req = reg_req.clone();
    non_minimal_req.transparent_outputs[0].script_pubkey = non_minimal_fee_script;
    assert!(matches!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(non_minimal_req),
            &alice_view,
            &hw_params
        ),
        Err(AirgapError::ScriptMismatch(_))
    ));

    // Malformed UTF-8 inside an OP_SPARKNAMEID script MUST return ScriptMismatch.
    let mut bad_utf8_fee = comm_fund.script_pubkey().into_bytes();
    bad_utf8_fee.extend_from_slice(&[
        firo_rs::primitives::Opcode::OP_SPARKNAMEID.to_u8(),
        1,
        0xff,
        1,
        b'a',
        firo_rs::primitives::Opcode::OP_2DROP.to_u8(),
        firo_rs::primitives::Opcode::OP_DROP.to_u8(),
    ]);
    let mut bad_utf8_req = reg_req.clone();
    bad_utf8_req.transparent_outputs[0].script_pubkey = bad_utf8_fee;
    assert!(matches!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_utf8_req),
            &alice_view,
            &hw_params
        ),
        Err(AirgapError::ScriptMismatch(_))
    ));

    let mut bad_comm = reg_req;
    bad_comm.extension_commitment[0] ^= 0xff;
    assert!(
        review_sign_request(
            &FiroSignRequest::SparkSpendV2(bad_comm),
            &alice_view,
            &hw_params
        )
        .is_err()
    );

    // ---------------- 2. TRANSFER @firo-hw (div 5 -> div 6) ----------------
    let new_div = 6u64;
    let new_addr = alice_view.derive_spark_address(new_div, &hw_params);
    let new_addr_str = new_addr.encode(Network::Mainnet);
    let existing_exp = 1_600_000u32;
    let xfer_data = SparkNameTxData {
        version: SparkNameTxData::CURRENT_VERSION,
        inputs_hash: spark_name_transfer_inputs_hash(existing_exp),
        name: name.clone(),
        spark_address: new_addr_str.clone(),
        address_ownership_proof: Vec::new(),
        validity_blocks,
        additional_info: info.as_bytes().to_vec(),
        hash_failsafe: 0,
        operation: SparkNameOperation::Transfer,
        old_spark_address: target_addr_str,
        transfer_ownership_proof: Vec::new(),
    };
    let xfer_comm = spark_name_commitment(&xfer_data);
    let xfer_fee_script = ScriptBuf::new_spark_name_fee(&comm_pkh, &name, &new_addr_str);
    let xfer_pre_tx = Transaction {
        version: 3,
        tx_type: TxType::SparkV2,
        inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new_spark_spend())],
        outputs: vec![TxOut::new(
            Amount::from_sat(name_fee_sat),
            xfer_fee_script.clone(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let xfer_tx_sig_hash = *xfer_pre_tx.txid().as_bytes();
    let mut xfer_rep = Vec::with_capacity(64);
    xfer_rep.extend_from_slice(&set_hash);
    xfer_rep.extend_from_slice(&xfer_tx_sig_hash);
    let mut xfer_cs_data = BTreeMap::new();
    xfer_cs_data.insert(
        1u64,
        CoverSetData {
            cover_set_size: 2,
            cover_set_representation: xfer_rep,
        },
    );
    let xfer_unsigned = SpendTransaction::prepare_unsigned_v2(
        &companion_params,
        &alice_fvk,
        &[InputCoinData {
            s: rec.s,
            v: id.v,
            k: id.k,
            tag: rec.tag,
            cover_set_id: 1,
            index: 0,
        }],
        &xfer_cs_data,
        &cover_sets,
        spend_fee_sat,
        name_fee_sat,
        &[OutputCoinData {
            address: change_addr,
            v: change_sat,
            memo: String::new(),
        }],
        xfer_comm,
        block_hashes,
        &mut rng,
    )
    .unwrap();

    let xfer_req = SparkSpendSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Mainnet),
        account: 0,
        account_fp: Some(alice_view.account_fp),
        lock_time: 0,
        fee_sat: spend_fee_sat,
        inputs: vec![SparkSpendInputMeta {
            cover_set_id: 1,
            coin_bytes: serialize(&spent_coin),
            serial_context: b"sn-ctx".to_vec(),
        }],
        cover_set_anchors: vec![CoverSetAnchor {
            cover_set_id: 1,
            set_hash,
            block_hash,
        }],
        transparent_outputs: vec![SparkTransparentOutputMeta {
            value_sat: name_fee_sat,
            script_pubkey: xfer_fee_script.as_bytes().to_vec(),
            is_own_transparent: false,
            branch: None,
            index: None,
        }],
        spark_outputs: vec![SparkSpendOutputMeta {
            spark_address: change_addr.encode(Network::Mainnet),
            value_sat: change_sat,
            memo: String::new(),
            nonce_k: xfer_unsigned.output_nonces[0].to_bytes(),
            is_change: true,
            change_diversifier: Some(SPARK_CHANGE_DIVERSIFIER),
        }],
        grootle_proofs_bytes: xfer_unsigned.grootle_proofs.iter().map(serialize).collect(),
        balance_proof_bytes: serialize(&xfer_unsigned.balance_proof),
        range_proof_bytes: serialize(&xfer_unsigned.range_proof),
        extension_commitment: xfer_comm.to_bytes(),
        spark_name: Some(SparkNameRequestMeta {
            operation: SparkNameAction::Transfer,
            name,
            validity_blocks,
            target_diversifier: new_div,
            additional_info: info,
            old_diversifier: Some(target_div),
            existing_expiration_height: Some(existing_exp),
            is_renewal: false,
        }),
    };

    let xfer_verified = review_sign_request_verified(
        decode_sign_request(
            &encode_sign_request(&FiroSignRequest::SparkSpendV2(xfer_req)).unwrap(),
        )
        .unwrap(),
        &alice_view,
        &hw_params,
    )
    .unwrap();
    let xfer_signed =
        sign_verified_request(&xfer_verified, &alice_keys, &hw_params, &mut rng).unwrap();
    let FiroSignedTx::SparkSpendSignature(xsig) =
        decode_signed_tx(&encode_signed_tx(&xfer_signed).unwrap()).unwrap()
    else {
        panic!("expected SparkSpendSignature");
    };
    let xfer_proof_bytes = xsig.spark_name_transfer_proof.as_ref().unwrap();
    let new_own_proof_bytes = xsig.spark_name_ownership_proof.as_ref().unwrap();
    assert_eq!(xfer_proof_bytes.len(), 130);
    assert_eq!(new_own_proof_bytes.len(), 130);

    // Verify transfer_ownership_proof against old owner address.
    let m_xfer = spark_name_transfer_message(&xfer_data).unwrap();
    let xfer_proof: OwnershipProof = firo_rs::primitives::deserialize(xfer_proof_bytes).unwrap();
    assert!(
        target_addr
            .verify_ownership(&companion_params, m_xfer, &xfer_proof)
            .unwrap()
    );

    // Verify new owner's address_ownership_proof against txid with transfer_ownership_proof populated!
    let mut cur = xsig.chaum_proof_v2_bytes.as_slice();
    let xchaum = ChaumProofV2::consensus_decode(&mut cur).unwrap();
    let xfinal_spend = xfer_unsigned.finish(xchaum, &companion_params).unwrap();
    assert!(
        xfinal_spend
            .verify(&companion_params, &cover_sets, false, &mut rng)
            .unwrap()
    );

    let mut xtx = xfer_pre_tx;
    xfinal_spend.encode_payload(&mut xtx.extra_payload).unwrap();
    for coin in &xfinal_spend.out_coins {
        xtx.outputs.push(TxOut::new(
            Amount::ZERO,
            ScriptBuf::new_spark_smint(&serialize(coin)),
        ));
    }
    let mut xfer_data_with_old_proof = xfer_data;
    xfer_data_with_old_proof.transfer_ownership_proof = xfer_proof_bytes.clone();
    xfer_data_with_old_proof
        .consensus_encode(&mut xtx.extra_payload)
        .unwrap();
    let xdigest = Uint256::from_bytes(*xtx.txid().as_bytes());
    let xm_own = spark_name_ownership_message(&xdigest, true).unwrap();
    let new_own_proof: OwnershipProof =
        firo_rs::primitives::deserialize(new_own_proof_bytes).unwrap();
    assert!(
        new_addr
            .verify_ownership(&companion_params, xm_own, &new_own_proof)
            .unwrap()
    );
}

#[test]
fn legacy_v1_spark_spend_cbor_without_spark_name_fields_decodes() {
    // Legacy 14-element SparkSpendSignRequest array (pre-Spark-Name field 14 absent).
    let mut legacy_req = Vec::new();
    {
        let mut e = minicbor::Encoder::new(&mut legacy_req);
        e.array(2).unwrap().u32(1).unwrap().array(1).unwrap(); // FiroSignRequest::SparkSpendV2([0])
        e.array(14)
            .unwrap()
            .u8(TX_FORMAT_VERSION)
            .unwrap()
            .u8(0)
            .unwrap()
            .u32(0)
            .unwrap()
            .null()
            .unwrap()
            .u32(0)
            .unwrap()
            .u64(10_000)
            .unwrap()
            .array(0)
            .unwrap()
            .array(0)
            .unwrap()
            .array(0)
            .unwrap()
            .array(0)
            .unwrap()
            .array(0)
            .unwrap()
            .bytes(&[])
            .unwrap()
            .bytes(&[])
            .unwrap()
            .bytes(&[0u8; 32])
            .unwrap();
    }
    let FiroSignRequest::SparkSpendV2(decoded_req) = decode_sign_request(&legacy_req).unwrap()
    else {
        panic!("expected SparkSpendV2");
    };
    assert!(decoded_req.spark_name.is_none());

    // Legacy 6-element SparkSpendSignature array (pre-Spark-Name fields 6 & 7 absent).
    let mut legacy_sig = Vec::new();
    {
        let mut e = minicbor::Encoder::new(&mut legacy_sig);
        e.array(2).unwrap().u32(1).unwrap().array(1).unwrap(); // FiroSignedTx::SparkSpendSignature([0])
        e.array(6)
            .unwrap()
            .u8(TX_FORMAT_VERSION)
            .unwrap()
            .u8(0)
            .unwrap()
            .bytes(&[0xaa; 4])
            .unwrap()
            .bytes(&[0xcc; 8])
            .unwrap()
            .array(0)
            .unwrap()
            .bytes(&[0xbb; 32])
            .unwrap();
    }
    let FiroSignedTx::SparkSpendSignature(decoded_sig) = decode_signed_tx(&legacy_sig).unwrap()
    else {
        panic!("expected SparkSpendSignature");
    };
    assert!(decoded_sig.spark_name_ownership_proof.is_none());
    assert!(decoded_sig.spark_name_transfer_proof.is_none());
}

#[test]
fn spark_name_validity_anti_spoofing_ur_session_recovery_and_zero_change_guard() {
    use firo_rs::spark::SPARK_NAME_BLOCKS_PER_YEAR;

    // 1. SparkNameReview never labels sub-year or non-multiple validity_blocks as "1 year".
    let mut rev = SparkNameReview {
        operation: SparkNameAction::Register,
        is_renewal: false,
        name: "alice".to_string(),
        target_address: "sm1example".to_string(),
        target_diversifier: 1,
        old_address: None,
        old_diversifier: None,
        validity_blocks: 1,
        name_fee_sat: 1_000_000_000,
        additional_info: String::new(),
    };
    assert!(!rev.is_whole_year_multiple());
    assert_eq!(rev.format_validity_display(), "< 1 year (1 blocks)");

    rev.validity_blocks = SPARK_NAME_BLOCKS_PER_YEAR;
    assert!(rev.is_whole_year_multiple());
    assert_eq!(rev.format_validity_display(), "1 year (210240 blocks)");

    rev.validity_blocks = SPARK_NAME_BLOCKS_PER_YEAR + 10;
    assert!(!rev.is_whole_year_multiple());
    assert_eq!(
        rev.format_validity_display(),
        "210250 blocks (~1+ yr, 2-yr fee)"
    );

    // 2. UrFrameCollector self-heals when switching mid-stream to a different payload of the same UR type.
    let payload_a: Vec<u8> = (0..700).map(|i| (i % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..820).map(|i| ((i * 3 + 17) % 251) as u8).collect();
    let frames_a = encode_ur_frames(UR_TYPE_SIGNED_TX, &payload_a, 120);
    let frames_b = encode_ur_frames(UR_TYPE_SIGNED_TX, &payload_b, 120);
    let mut collector = UrFrameCollector::new(UR_TYPE_SIGNED_TX);
    assert!(collector.feed(&frames_a[0]).unwrap().is_none());
    assert!(collector.feed(&frames_a[1]).unwrap().is_none());
    let mut got_b = None;
    for fb in &frames_b {
        if let Some(done) = collector.feed(fb).unwrap() {
            got_b = Some(done);
            break;
        }
    }
    assert_eq!(got_b.as_deref(), Some(payload_b.as_slice()));

    // And the same collector can immediately decode session A cleanly afterward.
    let mut got_a = None;
    for fa in &frames_a {
        if let Some(done) = collector.feed(fa).unwrap() {
            got_a = Some(done);
            break;
        }
    }
    assert_eq!(got_a.as_deref(), Some(payload_a.as_slice()));

    // 3. Zero-satoshi transparent change output must be refused.
    let params = Params::minimal();
    let keys = make_keys(0x55, "", Network::Mainnet, 0);
    let view = keys.to_account_view(&params).unwrap();
    let (_, in_addr) = view.derive_transparent_pubkey(0, 0).unwrap();
    let (_, chg_addr) = view.derive_transparent_pubkey(1, 0).unwrap();
    let (_, dst_addr) = view.derive_transparent_pubkey(0, 1).unwrap();
    let funding = Transaction {
        version: 2,
        tx_type: TxType::Normal,
        inputs: vec![TxIn::new(
            OutPoint::new(firo_rs::hashes::Txid::from_bytes([0x44; 32]), 0),
            ScriptBuf::new(),
        )],
        outputs: vec![TxOut::new(
            Amount::from_sat(100_000_000),
            in_addr.script_pubkey(),
        )],
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let prev_tx = serialize(&funding);
    let prev_txid = *funding.txid().as_bytes();
    let zero_chg_req = FiroSignRequest::TransparentOrMint(TransparentSignRequest {
        version: TX_FORMAT_VERSION,
        network: network_to_wire_id(Network::Mainnet),
        account: 0,
        account_fp: Some(view.account_fp),
        tx_version: 2,
        lock_time: 0,
        inputs: vec![TransparentInputMeta {
            prev_txid,
            prev_vout: 0,
            sequence: u32::MAX - 1,
            value_sat: 100_000_000,
            branch: 0,
            index: 0,
            prev_script: in_addr.script_pubkey().into_bytes(),
            prev_tx,
        }],
        outputs: vec![
            TransparentOutputMeta {
                value_sat: 99_990_000,
                script_pubkey: dst_addr.script_pubkey().into_bytes(),
                is_change: false,
                branch: None,
                index: None,
            },
            TransparentOutputMeta {
                value_sat: 0,
                script_pubkey: chg_addr.script_pubkey().into_bytes(),
                is_change: true,
                branch: Some(1),
                index: Some(0),
            },
        ],
        spark_mints: Vec::new(),
    });
    assert!(review_sign_request(&zero_chg_req, &view, &params).is_err());

    // 4. [AIRGAP-BUG-2] Multi-part UR fountain collector MUST reject a corrupted CRC-32 checksum!
    let bad_crc_payload = [0x5a; 80];
    let mut cbor_part1 = Vec::new();
    minicbor::Encoder::new(&mut cbor_part1)
        .array(5)
        .unwrap()
        .u32(1)
        .unwrap()
        .u32(2)
        .unwrap()
        .u32(80)
        .unwrap()
        .u32(0xdead_beef) // wrong CRC-32 for [0x5a; 80]
        .unwrap()
        .bytes(&bad_crc_payload[..40])
        .unwrap();
    let mut cbor_part2 = Vec::new();
    minicbor::Encoder::new(&mut cbor_part2)
        .array(5)
        .unwrap()
        .u32(2)
        .unwrap()
        .u32(2)
        .unwrap()
        .u32(80)
        .unwrap()
        .u32(0xdead_beef)
        .unwrap()
        .bytes(&bad_crc_payload[40..])
        .unwrap();
    let bw1 =
        foundation_ur::bytewords::encode(&cbor_part1, foundation_ur::bytewords::Style::Minimal);
    let bw2 =
        foundation_ur::bytewords::encode(&cbor_part2, foundation_ur::bytewords::Style::Minimal);
    let f1 = format!(
        "UR:{}/1-2/{}",
        UR_TYPE_SIGN_REQUEST.to_ascii_uppercase(),
        bw1.to_ascii_uppercase()
    );
    let f2 = format!(
        "UR:{}/2-2/{}",
        UR_TYPE_SIGN_REQUEST.to_ascii_uppercase(),
        bw2.to_ascii_uppercase()
    );
    let mut crc_col = UrFrameCollector::new(UR_TYPE_SIGN_REQUEST);
    assert_eq!(crc_col.feed(&f1).unwrap(), None);
    assert!(matches!(crc_col.feed(&f2), Err(AirgapError::Decode(_))));

    // 5. parse_op_return_script handles minimal 1-byte integer opcodes OP_1NEGATE and OP_1..=OP_16.
    assert_eq!(
        firo_rs::airgap::tx::parse_op_return_script(&[0x6a, 0x4f]),
        Some(vec![0x81])
    );
    assert_eq!(
        firo_rs::airgap::tx::parse_op_return_script(&[0x6a, 0x51]),
        Some(vec![1])
    );
    assert_eq!(
        firo_rs::airgap::tx::parse_op_return_script(&[0x6a, 0x60]),
        Some(vec![16])
    );
}
