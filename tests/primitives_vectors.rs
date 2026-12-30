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
}
