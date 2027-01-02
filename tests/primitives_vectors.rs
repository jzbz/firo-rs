//! Upstream `base58_keys_invalid.json` vectors and hostile consensus decoder boundary tests.

use firo_rs::primitives::encoding::{CompactSize, EncodeError, deserialize};
use firo_rs::primitives::{Network, Transaction, TransparentAddress};

#[test]
fn firo_core_invalid_base58_keys_rejected() {
    let invalid: &[&str] = &[
        "",
        "x",
        "37qgekLpCCHrQuSjvX3fs496FWTGsHFHizjJAs6NPcR47aefnnCWECAhHV6E3g4YN7u7Yuwod5Y",
        "dzb7VV1Ui55BARxv7ATxAtCUeJsANKovDGWFVgpTbhq9gvPqP3yv",
        "MuNu7ZAEDFiHthiunm7dPjwKqrVNCM3mAz6rP9zFveQu14YA8CxExSJTHcVP9DErn6u84E6Ej7S",
        "rPpQpYknyNQ5AEHuY6H8ijJJrYc2nDKKk9jjmKEXsWzyAQcFGpDLU2Zvsmoi8JLR7hAwoy3RQWf",
        "4Uc3FmN6NQ6zLBK5QQBXRBUREaaHwCZYsGCueHauuDmJpZKn6jkEskMB2Zi2CNgtb5r6epWEFfUJq",
        "7aQgR5DFQ25vyXmqZAWmnVCjL3PkBcdVkBUpjrjMTcghHx3E8wb",
        "17QpPprjeg69fW1DV8DcYYCKvWjYhXvWkov6MJ1iTTvMFj6weAqW7wybZeH57WTNxXVCRH4veVs",
        "KxuACDviz8Xvpn1xAh9MfopySZNuyajYMZWz16Dv2mHHryznWUp3",
        "7nK3GSmqdXJQtdohvGfJ7KsSmn3TmGqExug49583bDAL91pVSGq5xS9SHoAYL3Wv3ijKTit65th",
        "cTivdBmq7bay3RFGEBBuNfMh2P1pDCgRYN2Wbxmgwr4ki3jNUL2va",
        "gjMV4vjNjyMrna4fsAr8bWxAbwtmMUBXJS3zL4NJt5qjozpbQLmAfK1uA3CquSqsZQMpoD1g2nk",
        "emXm1naBMoVzPjbk7xpeTVMFy4oDEe25UmoyGgKEB1gGWsK8kRGs",
        "1G9u6oCVCPh2o8m3t55ACiYvG1y5BHewUkDSdiQarDcYXXhFHYdzMdYfUAhfxn5vNZBwpgUNpso",
        "2MnmgiRH4eGLyLc9eAqStzk7dFgBjFtUCtu",
        "461QQ2sYWxU7H2PV4oBwJGNch8XVTYYbZxU",
        "cSNjAsnhgtiFMi6MtfvgscMB2Cbhn2v1FUYfviJ1CdjfidvmeW6mn",
    ];

    for s in invalid {
        assert!(
            s.parse::<TransparentAddress>().is_err(),
            "invalid address unexpectedly parsed: {s:?}"
        );
        for net in Network::ALL {
            assert!(
                TransparentAddress::parse_for_network(s, net).is_err(),
                "invalid address unexpectedly parsed for {net}: {s:?}"
            );
        }
    }
}

#[test]
fn hostile_consensus_decoder_rejects_malformed_inputs() {
    // Non-minimal CompactSize encodings must be refused.
    assert_eq!(
        deserialize::<CompactSize>(&[0xfd, 0xfc, 0x00]),
        Err(EncodeError::NonMinimalCompactSize)
    );
    assert_eq!(
        deserialize::<CompactSize>(&[0xfe, 0xff, 0xff, 0x00, 0x00]),
        Err(EncodeError::NonMinimalCompactSize)
    );
    assert_eq!(
        deserialize::<CompactSize>(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]),
        Err(EncodeError::NonMinimalCompactSize)
    );

    // Oversized vector allocation declared in CompactSize (> 32 MiB) must fail before allocating.
    let hostile_vec_len = [0xfe, 0x01, 0x00, 0x00, 0x02]; // 33_554_433 bytes
    assert!(matches!(
        deserialize::<Vec<u8>>(&hostile_vec_len),
        Err(EncodeError::OversizedVector { .. })
    ));

    // A v3 special transaction missing its extra_payload CompactSize must fail with UnexpectedEof.
    let mut bad_type_tx = Vec::new();
    let packed: u32 = 3 | (99 << 16);
    bad_type_tx.extend_from_slice(&packed.to_le_bytes());
    bad_type_tx.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // 0 vin, 0 vout, locktime 0
    assert_eq!(
        deserialize::<Transaction>(&bad_type_tx),
        Err(EncodeError::UnexpectedEof)
    );
    // With a valid extra_payload length, forward-compatible TxType::Unknown(99) is preserved.
    bad_type_tx.push(0x00);
    let parsed_unknown: Transaction = deserialize(&bad_type_tx).unwrap();
    assert_eq!(
        parsed_unknown.tx_type,
        firo_rs::primitives::TxType::Unknown(99)
    );

    // Unknown SegWit flag byte (0x02) must be rejected.
    let bad_witness_flag = [
        0x01, 0x00, 0x00, 0x00, // version 1
        0x00, 0x02, // marker 0x00, invalid flag 0x02
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        deserialize::<Transaction>(&bad_witness_flag),
        Err(EncodeError::UnknownTransactionFlags(2))
    );

    // Oversized Base58Check input (> MAX_BASE58_INPUT_LEN) must be rejected before decoding.
    let huge_b58 = "1".repeat(firo_rs::primitives::address::MAX_BASE58_INPUT_LEN + 1);
    assert!(firo_rs::primitives::address::base58check_decode(&huge_b58).is_err());

    // Truncated transaction must fail with UnexpectedEof.
    assert_eq!(
        deserialize::<Transaction>(&[0x01, 0x00, 0x00, 0x00, 0x01]),
        Err(EncodeError::UnexpectedEof)
    );

    // Empty-witness BIP144 framing (`0x00 0x01` with empty witness stacks) is accepted
    // matching `firod v0.14.18.2`.
    let empty_witness_bip144 = [
        0x02, 0x00, 0x00, 0x00, // version 2
        0x00, 0x01, // BIP144 marker + flag
        0x01, // 1 input
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, // prev txid
        0x00, 0x00, 0x00, 0x00, // prev vout
        0x00, // empty scriptSig
        0xff, 0xff, 0xff, 0xff, // sequence
        0x01, // 1 output
        0x00, 0xe1, 0xf5, 0x05, 0x00, 0x00, 0x00, 0x00, // 1 FIRO
        0x01, 0x51, // scriptPubKey = OP_1
        0x00, // witness stack len = 0
        0x00, 0x00, 0x00, 0x00, // lock_time
    ];
    let tx_ew: Transaction = deserialize(&empty_witness_bip144).unwrap();
    assert!(!tx_ew.has_witness());
}

#[test]
fn hash_formatting_amount_parsing_and_base58_empty_roundtrip() {
    use firo_rs::hashes::Uint256;
    use firo_rs::primitives::address::{base58check_decode, base58check_encode};
    use firo_rs::primitives::{Amount, AmountError};

    let h = Uint256::from_bytes([0xab; 32]);
    assert_eq!(format!("{h:.8}"), "abababab");
    assert_eq!(format!("{h:#x}").len(), 66);
    assert!(format!("{h:#x}").starts_with("0x"));
    assert_eq!(format!("{h:>68}").len(), 68);
    assert!(format!("{h:>68}").starts_with("    "));

    // Amount::from_firo_str validates syntax before reporting Negative.
    assert_eq!(Amount::from_firo_str("-"), Err(AmountError::InvalidFormat));
    assert_eq!(
        Amount::from_firo_str("-abc"),
        Err(AmountError::InvalidFormat)
    );
    assert_eq!(
        Amount::from_firo_str("-1.2.3"),
        Err(AmountError::InvalidFormat)
    );
    assert_eq!(Amount::from_firo_str("-1"), Err(AmountError::Negative));
    assert_eq!(
        Amount::from_firo_str("-0.00000001"),
        Err(AmountError::Negative)
    );
    assert_eq!(Amount::from_firo_str("-0.0"), Err(AmountError::Negative));

    // Empty Base58Check payload round-trips cleanly.
    let enc_empty = base58check_encode(&[]);
    assert_eq!(base58check_decode(&enc_empty).unwrap(), Vec::<u8>::new());
}
