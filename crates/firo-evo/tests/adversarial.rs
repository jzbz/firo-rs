//! Adversarial & negative-path tests for `firo-evo` BLS signatures, LLMQ messages, and codecs.

use firo_crypto::bls::{BlsScheme, BlsSecretKey};
use firo_evo::{ChainLockSig, DynBitSet, InstantSendLock, LlmqType};
use firo_hashes::{BlockHash, Txid};
use firo_primitives::OutPoint;
use firo_primitives::encoding::deserialize;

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
