//! Adversarial & negative-path tests for `firo-spark` proofs, AEAD, and 34-byte points.

use std::collections::BTreeMap;

use firo_hashes::Uint256;
use firo_primitives::encoding::Decodable;
use firo_spark::{
    Coin, CoinType, CoverSetData, FullViewKey, GROUP_ELEMENT_LEN, IncomingViewKey, InputCoinData,
    MintTransaction, MintedCoinData, OutputCoinData, Params, SparkAddress, SparkPoint, SparkScalar,
    SpendKey, SpendTransaction, SpendTransactionVersion, aead_decrypt_and_verify, aead_encrypt,
};
use getrandom::SysRng;
use rand_core::UnwrapErr;

#[test]
fn tampered_mint_transaction_fails_verification() {
    let params = Params::test_params();
    let mut rng = UnwrapErr(SysRng);
    let sk = SpendKey::random(&mut rng);
    let fvk = FullViewKey::from_spend_key(&sk, &params);
    let ivk = IncomingViewKey::from_full_view_key(&fvk);
    let addr = SparkAddress::from_incoming_view_key(&ivk, 0, &params);

    let mint = MintTransaction::new(
        &params,
        &[MintedCoinData {
            address: addr,
            v: 100_000,
            memo: "valid".to_string(),
        }],
        b"ctx",
        &mut rng,
    )
    .unwrap();
    assert!(mint.verify(&params).unwrap());

    // Tampered coin value fails verification.
    let mut bad_val = mint.clone();
    bad_val.coins[0].v += 1;
    assert!(!bad_val.verify(&params).unwrap());

    // Tampered coin type (Spend instead of Mint) fails verification.
    let mut bad_type = mint.clone();
    bad_type.coins[0].coin_type = CoinType::Spend;
    assert!(!bad_type.verify(&params).unwrap());

    // Tampered Schnorr proof scalar fails verification.
    let mut bad_proof = mint.clone();
    bad_proof.value_proof.t += SparkScalar::ONE;
    assert!(!bad_proof.verify(&params).unwrap());
}

#[test]
fn tampered_spark_v2_spend_proofs_fail_verification() {
    let params = Params::test_params();
    let mut rng = UnwrapErr(SysRng);

    let sk = SpendKey::random(&mut rng);
    let fvk = FullViewKey::from_spend_key(&sk, &params);
    let ivk = IncomingViewKey::from_full_view_key(&fvk);
    let addr = SparkAddress::from_incoming_view_key(&ivk, 0, &params);

    let mint = MintTransaction::new(
        &params,
        &[
            MintedCoinData {
                address: addr,
                v: 500_000,
                memo: "c0".to_string(),
            },
            MintedCoinData {
                address: addr,
                v: 250_000,
                memo: "c1".to_string(),
            },
        ],
        b"mint-ctx",
        &mut rng,
    )
    .unwrap();

    let id0 = mint.coins[0].identify(&params, &ivk).unwrap();
    let rec0 = mint.coins[0].recover(&params, &fvk, &id0).unwrap();

    let mut cover_sets = BTreeMap::new();
    cover_sets.insert(1u64, mint.coins.clone());
    let mut cover_set_data = BTreeMap::new();
    cover_set_data.insert(
        1u64,
        CoverSetData {
            cover_set_size: 2,
            cover_set_representation: vec![0xaa; 64],
        },
    );
    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(1u64, Uint256::from_bytes([0x11; 32]));

    let spend = SpendTransaction::prove(
        &params,
        &fvk,
        &sk,
        &[InputCoinData {
            cover_set_id: 1,
            index: 0,
            s: rec0.s,
            tag: rec0.tag,
            v: id0.v,
            k: id0.k,
        }],
        &cover_set_data,
        &cover_sets,
        1_000,
        100_000,
        &[OutputCoinData {
            address: addr,
            v: 399_000,
            memo: "out".to_string(),
        }],
        SpendTransactionVersion::V2,
        Uint256::ZERO,
        block_hashes,
        &mut rng,
    )
    .unwrap();

    // Baseline valid proof verifies.
    assert!(
        SpendTransaction::verify_batch(
            &params,
            std::slice::from_ref(&spend),
            &cover_sets,
            false,
            &mut rng,
        )
        .unwrap()
    );

    // 1. Tampered fee breaks value balance & Chaum V2 binding.
    let mut bad_fee = spend.clone();
    bad_fee.fee += 1;
    assert!(
        !SpendTransaction::verify_batch(&params, &[bad_fee], &cover_sets, false, &mut rng).unwrap()
    );

    // 2. Tampered Grootle proof scalar fails batch verification.
    let mut bad_grootle = spend.clone();
    bad_grootle.grootle_proofs[0].z += SparkScalar::ONE;
    assert!(
        !SpendTransaction::verify_batch(&params, &[bad_grootle], &cover_sets, false, &mut rng)
            .unwrap()
    );

    // 3. Tampered Chaum V2 proof scalar fails verification.
    let mut bad_chaum = spend.clone();
    bad_chaum.chaum_proof_v2.t1[0] += SparkScalar::ONE;
    assert!(
        !SpendTransaction::verify_batch(&params, &[bad_chaum], &cover_sets, false, &mut rng)
            .unwrap()
    );

    // 4. Tampered Bulletproofs+ range proof scalar fails verification.
    let mut bad_bp = spend.clone();
    bad_bp.range_proof.r1 += SparkScalar::ONE;
    assert!(
        !SpendTransaction::verify_batch(&params, &[bad_bp], &cover_sets, false, &mut rng).unwrap()
    );

    // 5. Tampered balance Schnorr proof fails verification.
    let mut bad_bal = spend.clone();
    bad_bal.balance_proof.t += SparkScalar::ONE;
    assert!(
        !SpendTransaction::verify_batch(&params, &[bad_bal], &cover_sets, false, &mut rng).unwrap()
    );

    // 6. Tampered cover-set representation breaks Grootle + Chaum V2 transcript binding.
    let mut bad_rep = spend.clone();
    bad_rep.cover_set_representations.get_mut(&1).unwrap()[0] ^= 0xff;
    assert!(
        !SpendTransaction::verify_batch(&params, &[bad_rep], &cover_sets, false, &mut rng).unwrap()
    );
}

#[test]
fn tampered_aead_ownership_proof_and_point_edge_cases() {
    let params = Params::test_params();
    let mut rng = UnwrapErr(SysRng);

    // 1. Key-committing AEAD rejects modified ciphertext, tag, or wrong prekey.
    let prekey = SparkPoint::GENERATOR * SparkScalar::from_u64(7);
    let enc = aead_encrypt(prekey, b"domain", b"secret payload");
    let dec = aead_decrypt_and_verify(prekey, b"domain", &enc).unwrap();
    assert_eq!(dec, b"secret payload");

    let mut bad_ct = enc.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(aead_decrypt_and_verify(prekey, b"domain", &bad_ct).is_err());

    let mut bad_key = enc.clone();
    bad_key.key_commitment[0] ^= 0x01;
    assert!(aead_decrypt_and_verify(prekey, b"domain", &bad_key).is_err());

    let wrong_prekey = SparkPoint::GENERATOR * SparkScalar::from_u64(8);
    assert!(aead_decrypt_and_verify(wrong_prekey, b"domain", &enc).is_err());

    // 2. Tampered OwnershipProof fails verification.
    let sk = SpendKey::random(&mut rng);
    let fvk = FullViewKey::from_spend_key(&sk, &params);
    let ivk = IncomingViewKey::from_full_view_key(&fvk);
    let addr = SparkAddress::from_incoming_view_key(&ivk, 3, &params);
    let msg = SparkScalar::from_u64(12_345);
    let proof = addr
        .prove_ownership(&params, msg, &sk, &ivk, &mut rng)
        .unwrap();
    assert!(addr.verify_ownership(&params, msg, &proof).unwrap());
    assert!(
        !addr
            .verify_ownership(&params, SparkScalar::from_u64(12_346), &proof)
            .unwrap()
    );
    let mut bad_proof = proof;
    bad_proof.t1 += SparkScalar::ONE;
    assert!(!addr.verify_ownership(&params, msg, &bad_proof).unwrap());

    // 3. 34-byte GroupElement oddness >= 2 edge case matches secp256k1_ge_set_xo_var:
    //    `oddness = 2` always negates sqrt(x^3+7), producing the opposite y parity from `oddness = 0` or `1`!
    let mut g_bytes = SparkPoint::GENERATOR.to_bytes();
    assert_eq!(g_bytes.len(), GROUP_ELEMENT_LEN);
    let orig_oddness = g_bytes[32];
    g_bytes[32] = 2; // oddness >= 2 unconditionally negates sqrt(x^3+7)
    let p_odd2 = SparkPoint::from_bytes(&g_bytes).unwrap();
    let expected = if orig_oddness == 0 {
        -SparkPoint::GENERATOR
    } else {
        SparkPoint::GENERATOR
    };
    assert_eq!(p_odd2, expected);

    // Truncated point slice must fail decoding.
    let mut short = &g_bytes[..GROUP_ELEMENT_LEN - 1];
    assert!(SparkPoint::consensus_decode(&mut short).is_err());

    // Wrong IVK cannot identify another wallet's coin.
    let other_sk = SpendKey::random(&mut rng);
    let other_ivk =
        IncomingViewKey::from_full_view_key(&FullViewKey::from_spend_key(&other_sk, &params));
    let coin = Coin::new(
        &params,
        CoinType::Mint,
        SparkScalar::random(&mut rng),
        &addr,
        1_000,
        "private",
        b"ctx".to_vec(),
    )
    .unwrap();
    assert!(coin.identify(&params, &other_ivk).is_err());
}
