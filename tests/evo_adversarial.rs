//! Adversarial & negative-path tests for `firo-evo` BLS signatures, LLMQ messages, and codecs.

use firo_rs::crypto::bls::{BlsScheme, BlsSecretKey, BlsSignature};
use firo_rs::evo::{
    ChainLockSig, DynBitSet, FinalCommitment, InstantSendLock, LlmqType, SporkAction,
    SporkActionType,
};
use firo_rs::hashes::{BlockHash, Txid, Uint256};
use firo_rs::primitives::OutPoint;
use firo_rs::primitives::encoding::{deserialize, serialize};

#[test]
fn tampered_chainlock_and_instantsend_fail_verification() {
    let sk = BlsSecretKey::from_bytes_mod_order([0x51; 32]).unwrap();
    let pk = sk.public_key();
    let qhash = BlockHash::from_bytes([0xaa; 32]);

    // Valid ChainLockSig
    let mut cl = ChainLockSig {
        height: 900_000,
        block_hash: BlockHash::from_bytes([0xbb; 32]),
        sig: [0u8; 96],
    };
    let sign_hash = cl.sign_hash(LlmqType::Llmq400_60, &qhash);
    cl.sig = sk
        .sign(sign_hash.as_bytes(), BlsScheme::Legacy)
        .unwrap()
        .to_bytes(BlsScheme::Legacy);
    assert!(
        cl.verify(LlmqType::Llmq400_60, &qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );

    // Wrong height fails
    let mut bad_h = cl.clone();
    bad_h.height += 1;
    assert!(
        !bad_h
            .verify(LlmqType::Llmq400_60, &qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );

    // Wrong LLMQ type fails
    assert!(
        !cl.verify(LlmqType::Llmq50_60, &qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );

    // Wrong quorum hash fails
    let wrong_qhash = BlockHash::from_bytes([0xac; 32]);
    assert!(
        !cl.verify(LlmqType::Llmq400_60, &wrong_qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );

    // Valid InstantSendLock
    let mut islock = InstantSendLock {
        inputs: vec![OutPoint::new(Txid::from_bytes([0x12; 32]), 0)],
        txid: Txid::from_bytes([0x34; 32]),
        sig: [0u8; 96],
    };
    let is_hash = islock.sign_hash(LlmqType::Llmq50_60, &qhash);
    islock.sig = sk
        .sign(is_hash.as_bytes(), BlsScheme::Legacy)
        .unwrap()
        .to_bytes(BlsScheme::Legacy);
    assert!(
        islock
            .verify(LlmqType::Llmq50_60, &qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );

    // Tampered txid fails
    let mut bad_txid = islock.clone();
    bad_txid.txid = Txid::from_bytes([0x35; 32]);
    assert!(
        !bad_txid
            .verify(LlmqType::Llmq50_60, &qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );

    // Tampered input outpoint fails
    let mut bad_in = islock.clone();
    bad_in.inputs[0].vout = 1;
    assert!(
        !bad_in
            .verify(LlmqType::Llmq50_60, &qhash, &pk, BlsScheme::Legacy)
            .unwrap()
    );
}

#[test]
fn hostile_dynbitset_rejected() {
    // Non-zero unused high bits in trailing byte must be rejected.
    // bit_size = 5 (uses bits 0..5), byte = 0xff sets bits 5..8 illegally.
    let bad_trailing = [0x05, 0xff];
    assert!(deserialize::<DynBitSet>(&bad_trailing).is_err());

    // Truncated byte payload (declares 16 bits = 2 bytes, supplies only 1 byte).
    let truncated = [0x10, 0x01];
    assert!(deserialize::<DynBitSet>(&truncated).is_err());
}

#[test]
fn spork_action_type_wire_values_match_firo_core() {
    for (variant, wire_i16) in [
        (SporkActionType::Disable, 1i16),
        (SporkActionType::Enable, 2i16),
        (SporkActionType::Limit, 3i16),
    ] {
        let action = SporkAction {
            action_type: variant,
            feature: "spark".to_string(),
            parameter: 0,
            enable_at_height: 0,
        };
        let bytes = serialize(&action);
        assert_eq!(&bytes[..2], &wire_i16.to_le_bytes());
        let decoded: SporkAction = deserialize(&bytes).unwrap();
        assert_eq!(decoded, action);
    }

    // Wire values 0 and 4 are invalid in Firo Core (`sporkDisable=1..=sporkLimit=3`).
    let mut bad = serialize(&SporkAction {
        action_type: SporkActionType::Disable,
        feature: "spark".to_string(),
        parameter: 0,
        enable_at_height: 0,
    });
    for invalid in [0i16, 4i16, -1i16] {
        bad[..2].copy_from_slice(&invalid.to_le_bytes());
        assert!(deserialize::<SporkAction>(&bad).is_err());
    }
}

#[test]
fn llmq_partial_membership_quorum_verification() {
    let llmq_type = LlmqType::Llmq5_60; // size = 5, min_size = 3, threshold = 3
    let sks: Vec<BlsSecretKey> = (1u8..=4)
        .map(|i| BlsSecretKey::from_bytes_mod_order([i * 11; 32]).unwrap())
        .collect();
    let pks: Vec<_> = sks.iter().map(BlsSecretKey::public_key).collect();
    let quorum_hash = BlockHash::from_bytes([0x42; 32]);
    let quorum_vvec_hash = Uint256::from(firo_rs::hashes::Sha256d::hash(b"vvec"));

    let mut fc = FinalCommitment {
        version: 1,
        llmq_type,
        quorum_hash,
        signers: DynBitSet::new(vec![true, true, true, true, false]),
        valid_members: DynBitSet::new(vec![true, true, true, true, false]),
        quorum_public_key: pks[0].to_bytes(BlsScheme::Legacy),
        quorum_vvec_hash,
        quorum_sig: [0u8; 96],
        members_sig: [0u8; 96],
    };
    let chash = fc.commitment_hash();
    fc.quorum_sig = sks[0]
        .sign(chash.as_bytes(), BlsScheme::Legacy)
        .unwrap()
        .to_bytes(BlsScheme::Legacy);
    let msigs: Vec<_> = sks
        .iter()
        .map(|sk| sk.sign(chash.as_bytes(), BlsScheme::Legacy).unwrap())
        .collect();
    fc.members_sig = BlsSignature::aggregate_secure(&pks, &msigs, BlsScheme::Legacy)
        .unwrap()
        .to_bytes(BlsScheme::Legacy);

    // Partial quorum (4 of 5 members >= min_size=3) verifies cleanly when bit 4 is unset.
    assert!(fc.verify(&pks, BlsScheme::Legacy).unwrap());

    // Setting a signer or valid_members bit at index >= members.len() MUST fail.
    let mut bad_signers = fc.clone();
    bad_signers.signers = DynBitSet::new(vec![true, true, true, true, true]);
    assert!(!bad_signers.verify(&pks, BlsScheme::Legacy).unwrap());

    let mut bad_valid = fc;
    bad_valid.valid_members = DynBitSet::new(vec![true, true, true, true, true]);
    assert!(!bad_valid.verify(&pks, BlsScheme::Legacy).unwrap());
}
