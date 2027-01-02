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

#[test]
fn proreg_p2sh_collateral_rejection_cbtx_spork_and_atomic_mnlist_diff() {
    use std::net::Ipv4Addr;

    use firo_rs::crypto::{SecretKey, sign_message};
    use firo_rs::evo::{
        CbTx, MnListDiff, PartialMerkleTree, ProRegTx, ServiceAddr, SimplifiedMnList,
        SimplifiedMnListEntry, SporkTx,
    };
    use firo_rs::hashes::{MerkleRoot, PubkeyHash, ScriptHash};
    use firo_rs::primitives::{
        Amount, Network, ScriptBuf, Transaction, TransparentAddress, TxIn, TxOut, TxType,
    };

    // 1. ProRegTx::verify_collateral_signature must reject non-P2PKH collateral addresses even if hash bytes match!
    let col_sk = SecretKey::from_bytes([0x41; 32]).unwrap();
    let col_pk = col_sk.public_key();
    let pkh = col_pk.pubkey_hash();
    let p2pkh_addr = TransparentAddress::p2pkh(pkh, Network::Mainnet);
    let p2sh_addr =
        TransparentAddress::p2sh(ScriptHash::from_bytes(*pkh.as_bytes()), Network::Mainnet);
    let service = ServiceAddr::from_ipv4(Ipv4Addr::new(198, 51, 100, 10), 8168);

    let mut proreg = ProRegTx {
        version: ProRegTx::CURRENT_VERSION,
        mn_type: 0,
        mode: 0,
        collateral_outpoint: OutPoint::new(Txid::from_bytes([0x11; 32]), 0),
        addr: service,
        key_id_owner: pkh,
        pub_key_operator: [0u8; 48],
        key_id_voting: pkh,
        operator_reward: 0,
        script_payout: p2pkh_addr.script_pubkey(),
        inputs_hash: Uint256::ZERO,
        payload_sig: Vec::new(),
    };
    let msg = proreg.make_sign_string(Network::Mainnet);
    proreg.payload_sig = sign_message(&col_sk, msg.as_bytes(), true).to_vec();
    assert!(proreg.verify_collateral_signature(&p2pkh_addr).unwrap());
    // Passing a P2SH address with the exact same 20-byte hash must return Ok(false).
    assert!(!proreg.verify_collateral_signature(&p2sh_addr).unwrap());

    // 2. CbTx::validate checks version and merkle_root_quorums rules.
    let valid_cbtx = CbTx {
        version: 2,
        height: 100,
        merkle_root_mn_list: MerkleRoot::from_bytes([0x22; 32]),
        merkle_root_quorums: Some(MerkleRoot::from_bytes([0x33; 32])),
    };
    valid_cbtx.validate().unwrap();
    let bad_cbtx_v1_with_quorums = CbTx {
        version: 1,
        height: 100,
        merkle_root_mn_list: MerkleRoot::ZERO,
        merkle_root_quorums: Some(MerkleRoot::ZERO),
    };
    assert!(bad_cbtx_v1_with_quorums.validate().is_err());
    let bad_cbtx_v3 = CbTx {
        version: 3,
        height: 100,
        merkle_root_mn_list: MerkleRoot::ZERO,
        merkle_root_quorums: None,
    };
    assert!(bad_cbtx_v3.validate().is_err());

    // 3. SporkTx::verify_signature verifies against expected signer PubkeyHash.
    let spork_sk = SecretKey::from_bytes([0x52; 32]).unwrap();
    let spork_pkh = spork_sk.public_key().pubkey_hash();
    let mut spork_tx = SporkTx {
        version: SporkTx::CURRENT_VERSION,
        actions: vec![SporkAction {
            action_type: SporkActionType::Enable,
            feature: "spark".to_string(),
            parameter: 0,
            enable_at_height: 1000,
        }],
        inputs_hash: Uint256::from_bytes([0x77; 32]),
        sig: Vec::new(),
    };
    let spork_hash = spork_tx.payload_hash_without_sig();
    let (sp_sig, sp_recid) = spork_sk.sign_digest_recoverable(spork_hash.as_bytes());
    let mut sp_sig65 = Vec::with_capacity(65);
    sp_sig65.push(27 + 4 + sp_recid);
    sp_sig65.extend_from_slice(&sp_sig.to_compact());
    spork_tx.sig = sp_sig65;
    assert!(spork_tx.verify_signature(&spork_pkh).unwrap());
    assert!(
        !spork_tx
            .verify_signature(&PubkeyHash::from_bytes([0x99; 20]))
            .unwrap()
    );

    // 4. SimplifiedMnList::apply_diff_mut is atomic on error (does not leave half-applied state).
    let entry1 = SimplifiedMnListEntry {
        pro_reg_tx_hash: Txid::from_bytes([0x01; 32]),
        confirmed_hash: BlockHash::ZERO,
        service,
        pub_key_operator: [0x11; 48],
        key_id_voting: PubkeyHash::ZERO,
        is_valid: true,
    };
    let entry2 = SimplifiedMnListEntry {
        pro_reg_tx_hash: Txid::from_bytes([0x02; 32]),
        ..entry1.clone()
    };
    let mut list = SimplifiedMnList::new(BlockHash::from_bytes([0xaa; 32]));
    list.upsert(entry1.clone());
    list.upsert(entry2.clone());
    let root_before = list.calc_merkle_root_cached();

    // Diff deletes entry1 AND also tries to delete unknown entry 0xff -> must fail without deleting entry1!
    let bad_diff = MnListDiff {
        base_block_hash: list.block_hash,
        block_hash: BlockHash::from_bytes([0xbb; 32]),
        cb_tx_merkle_tree: PartialMerkleTree::default(),
        cb_tx: Transaction {
            version: Transaction::SPECIAL_VERSION,
            tx_type: TxType::Coinbase,
            inputs: vec![TxIn::new(OutPoint::NULL, ScriptBuf::new())],
            outputs: vec![TxOut::new(Amount::ZERO, ScriptBuf::new())],
            lock_time: 0,
            extra_payload: Vec::new(),
        },
        deleted_mns: vec![entry1.pro_reg_tx_hash, Txid::from_bytes([0xff; 32])],
        mn_list: Vec::new(),
        deleted_quorums: Vec::new(),
        new_quorums: Vec::new(),
    };
    assert!(list.apply_diff_mut(&bad_diff).is_err());
    assert_eq!(list.len(), 2);
    assert_eq!(list.get(&entry1.pro_reg_tx_hash), Some(&entry1));
    assert_eq!(list.get(&entry2.pro_reg_tx_hash), Some(&entry2));
    assert_eq!(list.calc_merkle_root(), root_before);
}
