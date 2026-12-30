//! Property-based panic-freedom and wire round-trip tests covering every consensus,
//! Spark, Evolution, and P2P parser in the workspace.

use firo_rs::airgap::{
    AccountQrPayload, SignMessageRequest, SignMessageResponse, UR_TYPE_SIGN_REQUEST,
    UrFrameCollector, decode_firoview_bundle, decode_sign_request, decode_signed_tx,
    decode_single_ur, parse_balance_text, parse_op_return_script, try_parse_rosen_payload,
};
use firo_rs::evo::{
    CbTx, ChainLockSig, DynBitSet, InstantSendLock, MnListDiff, ProRegTx, QuorumCommitmentTx,
    ServiceAddr,
};
use firo_rs::hashes::{PubkeyHash, ScriptHash};
use firo_rs::p2p::{NetworkMessage, RawMessage};
use firo_rs::primitives::MAX_MONEY;
use firo_rs::primitives::address::base58check_decode;
use firo_rs::primitives::encoding::{CompactSize, Decodable, deserialize, serialize};
use firo_rs::spark::{
    Coin, F4GRUMBLE_MAX_SIZE, F4Grumble, GROUP_ELEMENT_LEN, Params, SparkAddress, SparkPoint,
    SpendTransaction, SpendTransactionVersion,
};
use firo_rs::{Amount, Block, BlockHeader, FeeRate, Network, Transaction, TransparentAddress};
use proptest::prelude::*;

fn arb_network() -> impl Strategy<Value = Network> {
    prop_oneof![
        Just(Network::Mainnet),
        Just(Network::Testnet),
        Just(Network::Devnet),
        Just(Network::Regtest),
    ]
}

fn arb_compact_size() -> impl Strategy<Value = u64> {
    prop_oneof![
        0u64..253,
        253u64..=u64::from(u16::MAX),
        (u64::from(u16::MAX) + 1)..=u64::from(u32::MAX),
        (u64::from(u32::MAX) + 1)..=u64::MAX,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // -------------------------------------------------------------------------
    // Panic-freedom on arbitrary untrusted wire bytes
    // -------------------------------------------------------------------------

    #[test]
    fn consensus_decoders_never_panic_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        network in arb_network(),
        include_mtp in any::<bool>(),
    ) {
        let _ = deserialize::<CompactSize>(&bytes);
        let _ = deserialize::<Transaction>(&bytes);

        let mut hdr_cur = bytes.as_slice();
        let _ = BlockHeader::decode_for_network(&mut hdr_cur, network, include_mtp);

        let mut blk_cur = bytes.as_slice();
        let _ = Block::decode_for_network(&mut blk_cur, network);
    }

    #[test]
    fn address_and_base58_decoders_never_panic_on_arbitrary_strings(
        s in ".*",
        network in arb_network(),
    ) {
        let _ = base58check_decode(&s);
        let _ = s.parse::<TransparentAddress>();
        let _ = TransparentAddress::parse_for_network(&s, network);
        let _ = SparkAddress::decode_for_network(&s, network);
    }

    #[test]
    fn spark_decoders_never_panic_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        point_bytes in prop::array::uniform32(any::<u8>()),
        oddness in any::<u8>(),
        infinity in prop_oneof![9 => Just(0u8), 1 => any::<u8>()],
    ) {
        let mut arr = [0u8; GROUP_ELEMENT_LEN];
        arr[..32].copy_from_slice(&point_bytes);
        arr[32] = oddness;
        arr[33] = infinity;
        if let Ok(pt) = SparkPoint::from_bytes(&arr) {
            // Every accepted point must round-trip cleanly through canonical bytes.
            let canonical = pt.to_bytes();
            let reparsed = SparkPoint::from_bytes(&canonical).unwrap();
            prop_assert_eq!(pt, reparsed);
        }

        let mut pt_cur = bytes.as_slice();
        let _ = SparkPoint::consensus_decode(&mut pt_cur);

        let mut coin_cur = bytes.as_slice();
        let _ = Coin::decode_with_memo_bytes(&mut coin_cur, 31);

        let params = Params::test_params();
        let mut v1_cur = bytes.as_slice();
        let _ = SpendTransaction::decode_payload(&mut v1_cur, &params, SpendTransactionVersion::V1, 1);
        let mut v2_cur = bytes.as_slice();
        let _ = SpendTransaction::decode_payload(&mut v2_cur, &params, SpendTransactionVersion::V2, 1);
    }

    #[test]
    fn evo_and_p2p_decoders_never_panic_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        network in arb_network(),
    ) {
        let _ = deserialize::<ServiceAddr>(&bytes);
        let _ = deserialize::<DynBitSet>(&bytes);
        let _ = deserialize::<ProRegTx>(&bytes);
        let _ = deserialize::<CbTx>(&bytes);
        let _ = deserialize::<QuorumCommitmentTx>(&bytes);
        let _ = deserialize::<ChainLockSig>(&bytes);
        let _ = deserialize::<InstantSendLock>(&bytes);
        let _ = deserialize::<MnListDiff>(&bytes);

        if let Ok((raw, _)) = RawMessage::decode(&bytes, network.magic()) {
            let _ = NetworkMessage::from_raw(&raw, network);
        }
    }

    #[test]
    fn p2p_from_raw_never_panics_for_all_commands(
        cmd_idx in 0usize..30,
        payload in prop::collection::vec(any::<u8>(), 0..512),
        network in arb_network(),
    ) {
        const COMMANDS: [&str; 30] = [
            "version",
            "verack",
            "addr",
            "addrv2",
            "sendaddrv2",
            "inv",
            "getdata",
            "notfound",
            "getblocks",
            "getheaders",
            "headers",
            "tx",
            "dandeliontx",
            "block",
            "ping",
            "pong",
            "feefilter",
            "sendcmpct",
            "reject",
            "getmnlistd",
            "mnlistdiff",
            "qfcommit",
            "clsig",
            "islock",
            "mnauth",
            "qsendrecsigs",
            "getaddr",
            "mempool",
            "sendheaders",
            "unknowncmd",
        ];
        let raw = RawMessage::new(network.magic(), COMMANDS[cmd_idx], payload);
        let _ = NetworkMessage::from_raw(&raw, network);
    }

    // -------------------------------------------------------------------------
    // Round-trip algebraic and serialization properties
    // -------------------------------------------------------------------------

    #[test]
    fn compact_size_roundtrips_all_tiers(v in arb_compact_size()) {
        let encoded = serialize(&CompactSize(v));
        let decoded: CompactSize = deserialize(&encoded).unwrap();
        prop_assert_eq!(decoded.0, v);
    }

    #[test]
    fn amount_display_parse_roundtrip(sat in 0u64..=MAX_MONEY) {
        let amt = Amount::from_sat(sat);
        let s = amt.to_string();
        let numeric = s.strip_suffix(" FIRO").expect("Amount Display includes FIRO unit");
        let parsed = Amount::from_firo_str(numeric).unwrap();
        prop_assert_eq!(parsed, amt);
    }

    #[test]
    fn transparent_addresses_roundtrip_and_match_scripts(
        hash in prop::array::uniform20(any::<u8>()),
        kind in 0u8..3,
        network in arb_network(),
    ) {
        let addr = match kind {
            0 => TransparentAddress::p2pkh(PubkeyHash::from_bytes(hash), network),
            1 => TransparentAddress::p2sh(ScriptHash::from_bytes(hash), network),
            _ => TransparentAddress::exchange(PubkeyHash::from_bytes(hash), network),
        };
        let encoded = addr.to_string();
        let parsed = TransparentAddress::parse_for_network(&encoded, network).unwrap();
        prop_assert_eq!(parsed, addr);

        let script = addr.script_pubkey();
        prop_assert_eq!(TransparentAddress::from_script(&script, network), Some(addr));
        prop_assert_eq!(addr.is_exchange(), kind == 2);
    }

    #[test]
    fn f4grumble_encode_decode_roundtrip(
        network in arb_network(),
        data in prop::collection::vec(any::<u8>(), 2..=F4GRUMBLE_MAX_SIZE),
    ) {
        let f4 = F4Grumble::new(network.spark_network_byte(), data.len()).unwrap();
        let enc = f4.encode(&data).unwrap();
        let dec = f4.decode(&enc).unwrap();
        prop_assert_eq!(dec, data);
    }

    #[test]
    fn dynbitset_roundtrip(bits in prop::collection::vec(any::<bool>(), 0..=256)) {
        let bs = DynBitSet::new(bits);
        let encoded = serialize(&bs);
        let decoded: DynBitSet = deserialize(&encoded).unwrap();
        prop_assert_eq!(decoded, bs);
    }

    #[test]
    fn p2p_raw_frame_roundtrip(
        cmd in "[a-z0-9]{1,12}",
        payload in prop::collection::vec(any::<u8>(), 0..256),
        network in arb_network(),
    ) {
        let raw = RawMessage::new(network.magic(), cmd, payload);
        let wire = raw.encode().unwrap();
        let (decoded, consumed) = RawMessage::decode(&wire, network.magic()).unwrap();
        prop_assert_eq!(consumed, wire.len());
        prop_assert_eq!(decoded, raw);
    }

    #[test]
    fn airgap_decoders_never_panic_on_arbitrary_bytes_and_strings(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        s in ".*",
    ) {
        let minimal = Params::minimal();
        let _ = decode_sign_request(&bytes);
        let _ = decode_signed_tx(&bytes);
        let _ = SignMessageRequest::decode_cbor(&bytes);
        let _ = SignMessageResponse::decode_cbor(&bytes);
        let _ = AccountQrPayload::decode_cbor(&bytes);
        let _ = parse_op_return_script(&bytes);
        let _ = try_parse_rosen_payload(&bytes);

        let _ = decode_firoview_bundle(&s, &minimal);
        let _ = parse_balance_text(&s, "QR");
        let _ = decode_single_ur(&s, UR_TYPE_SIGN_REQUEST);
        let mut collector = UrFrameCollector::new(UR_TYPE_SIGN_REQUEST);
        let _ = collector.feed(&s);
    }

    #[test]
    fn fee_rate_is_monotonic_and_positive_for_nonzero_rate_and_size(
        sat_per_kb in 1u64..100_000,
        small_bytes in 1usize..10_000,
        extra_bytes in 0usize..10_000,
    ) {
        let rate = FeeRate::from_sat_per_kb(sat_per_kb);
        let fee_small = rate.fee_for_bytes(small_bytes);
        let fee_large = rate.fee_for_bytes(small_bytes + extra_bytes);
        prop_assert!(fee_small.to_sat() >= 1);
        prop_assert!(fee_large >= fee_small);
        prop_assert_eq!(rate.fee_for_bytes(0), Amount::ZERO);
    }
}
