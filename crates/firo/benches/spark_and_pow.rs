//! Criterion benchmarks for FiroPoW verification and deployed-size Spark V2 proving/verification.
//!
//! Run with:
//! ```bash
//! cargo bench -p firo --features full --bench spark_and_pow
//! ```

#![allow(missing_docs)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use firo::hashes::Uint256;
use firo::pow::{EpochContext, clamped_epoch_number, firopow_hash, reverse_32, verify_header};
use firo::primitives::{Block, HeaderPow, Network};
use firo::spark::{
    CoverSetData, InputCoinData, MintTransaction, MintedCoinData, OutputCoinData, Params,
    SparkAddress, SparkScalar, SpendKey, SpendTransaction, SpendTransactionVersion,
};
use getrandom::SysRng;
use rand_core::UnwrapErr;

const MAINNET_FIXTURES_JSON: &str = include_str!("../tests/fixtures/mainnet_fixtures.json");

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn bench_firopow(c: &mut Criterion) {
    let fixtures: serde_json::Value = serde_json::from_str(MAINNET_FIXTURES_JSON).unwrap();
    let raw = decode_hex(
        fixtures["firopow_block_1426174"]["rawblock"]
            .as_str()
            .unwrap(),
    );
    let mut cursor = raw.as_slice();
    let block = Block::decode_for_network(&mut cursor, Network::Mainnet).unwrap();
    let HeaderPow::ProgPow {
        height, nonce64, ..
    } = block.header.pow
    else {
        panic!("expected ProgPoW header");
    };
    let epoch = clamped_epoch_number(height, Network::Mainnet);
    let ctx = EpochContext::new(epoch);
    let header_hash_be = reverse_32(block.header.progpow_header_hash().unwrap().to_bytes());
    let expected = verify_header(&block.header, Network::Mainnet, &ctx).unwrap();
    assert_eq!(
        firopow_hash(&ctx, height, &header_hash_be, nonce64).final_hash,
        reverse_32(expected.to_bytes()),
    );

    let mut group = c.benchmark_group("firopow");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(3));

    group.bench_function("firopow_hash_mainnet_1426174", |b| {
        b.iter(|| {
            black_box(firopow_hash(
                black_box(&ctx),
                black_box(height),
                black_box(&header_hash_be),
                black_box(nonce64),
            ))
        });
    });

    group.bench_function("verify_header_mainnet_1426174", |b| {
        b.iter(|| {
            let res =
                verify_header(black_box(&block.header), Network::Mainnet, black_box(&ctx)).unwrap();
            black_box(res)
        });
    });

    group.sample_size(10);
    group.bench_function("epoch_context_new_epoch0", |b| {
        b.iter(|| black_box(EpochContext::new(black_box(0))));
    });

    group.finish();
}

fn bench_spark_v2(c: &mut Criterion) {
    // Full deployed Firo parameters: n = 8, m = 5 Grootle + 64-bit Bulletproofs+.
    let params = Params::default_params();
    let alice_sk = SpendKey::from_r(SparkScalar::from_u64(0x1111_2222)).unwrap();
    let alice_fvk = alice_sk.full_view_key(&params);
    let alice_ivk = alice_sk.incoming_view_key(&params);
    let alice_addr = SparkAddress::from_incoming_view_key(&alice_ivk, 0, &params);

    let bob_sk = SpendKey::from_r(SparkScalar::from_u64(0x3333_4444)).unwrap();
    let bob_ivk = bob_sk.incoming_view_key(&params);
    let bob_addr = SparkAddress::from_incoming_view_key(&bob_ivk, 0, &params);

    let serial_context = b"firo-rs-bench-ctx";
    let mint_outputs = vec![MintedCoinData {
        address: alice_addr,
        v: 500_000_000,
        memo: "bench-mint".to_string(),
    }];

    // Pre-build a 16-coin cover set and a valid deployed-size Spark V2 SpendTransaction.
    let mut cover_coins = Vec::with_capacity(16);
    for i in 0..16u8 {
        let m = MintTransaction::new(
            &params,
            &[MintedCoinData {
                address: alice_addr,
                v: 500_000_000,
                memo: format!("coin-{i}"),
            }],
            serial_context,
            &mut UnwrapErr(SysRng),
        )
        .unwrap();
        cover_coins.push(m.coins.into_iter().next().unwrap());
    }
    let mint_tx = MintTransaction::new(
        &params,
        &mint_outputs,
        serial_context,
        &mut UnwrapErr(SysRng),
    )
    .unwrap();
    let target_coin = &cover_coins[5];
    let identified = target_coin.identify(&params, &alice_ivk).unwrap();
    let recovered = target_coin
        .recover(&params, &alice_fvk, &identified)
        .unwrap();

    let mut cover_sets = BTreeMap::new();
    cover_sets.insert(1u64, cover_coins.clone());
    let mut cover_set_data = BTreeMap::new();
    cover_set_data.insert(
        1u64,
        CoverSetData {
            cover_set_size: cover_coins.len(),
            cover_set_representation: vec![0xab; 32],
        },
    );
    let mut block_hashes = BTreeMap::new();
    block_hashes.insert(1u64, Uint256::from_bytes([0xcd; 32]));

    let inputs = vec![InputCoinData {
        cover_set_id: 1,
        index: 5,
        s: recovered.s,
        tag: recovered.tag,
        v: identified.v,
        k: identified.k,
    }];
    let outputs = vec![
        OutputCoinData {
            address: bob_addr,
            v: 200_000_000,
            memo: "bench-pay".to_string(),
        },
        OutputCoinData {
            address: alice_addr,
            v: 299_900_000,
            memo: "bench-change".to_string(),
        },
    ];
    let fee = 100_000u64;
    let ext_commit = Uint256::from_bytes([0xef; 32]);

    let spend_tx = SpendTransaction::prove(
        &params,
        &alice_fvk,
        &alice_sk,
        &inputs,
        &cover_set_data,
        &cover_sets,
        fee,
        0,
        &outputs,
        SpendTransactionVersion::V2,
        ext_commit,
        block_hashes.clone(),
        &mut UnwrapErr(SysRng),
    )
    .unwrap();

    let spend_batch = [spend_tx];
    assert!(
        SpendTransaction::verify_batch(
            &params,
            &spend_batch,
            &cover_sets,
            false,
            &mut UnwrapErr(SysRng)
        )
        .unwrap()
    );

    let mut group = c.benchmark_group("spark_v2_deployed");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(3));

    group.bench_function("coin_identify_match", |b| {
        b.iter(|| {
            let id = target_coin
                .identify(black_box(&params), black_box(&alice_ivk))
                .unwrap();
            black_box(id)
        });
    });

    group.bench_function("coin_identify_miss", |b| {
        b.iter(|| {
            let err = target_coin
                .identify(black_box(&params), black_box(&bob_ivk))
                .unwrap_err();
            black_box(err)
        });
    });

    let scan_batch: Vec<_> = (0..256)
        .map(|i| cover_coins[i % cover_coins.len()].clone())
        .collect();
    group.bench_function("coin_identify_batch_256", |b| {
        b.iter(|| {
            let found = firo::spark::Coin::identify_batch(
                black_box(&scan_batch),
                black_box(&params),
                black_box(&bob_ivk),
            );
            black_box(found)
        });
    });

    group.bench_function("mint_prove_1_coin", |b| {
        b.iter(|| {
            let tx = MintTransaction::new(
                black_box(&params),
                black_box(&mint_outputs),
                black_box(serial_context),
                &mut UnwrapErr(SysRng),
            )
            .unwrap();
            black_box(tx)
        });
    });

    group.bench_function("mint_verify_1_coin", |b| {
        b.iter(|| {
            let ok = mint_tx.verify(black_box(&params)).unwrap();
            assert!(ok);
            black_box(ok)
        });
    });

    group.sample_size(10);
    group.bench_function("spend_prove_1in_2out_n8_m5", |b| {
        b.iter(|| {
            let tx = SpendTransaction::prove(
                black_box(&params),
                black_box(&alice_fvk),
                black_box(&alice_sk),
                black_box(&inputs),
                black_box(&cover_set_data),
                black_box(&cover_sets),
                fee,
                0,
                black_box(&outputs),
                SpendTransactionVersion::V2,
                ext_commit,
                block_hashes.clone(),
                &mut UnwrapErr(SysRng),
            )
            .unwrap();
            black_box(tx)
        });
    });

    group.bench_function("spend_verify_1in_2out_n8_m5", |b| {
        b.iter(|| {
            let ok = SpendTransaction::verify_batch(
                black_box(&params),
                black_box(&spend_batch),
                black_box(&cover_sets),
                false,
                &mut UnwrapErr(SysRng),
            )
            .unwrap();
            assert!(ok);
            black_box(ok)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_firopow, bench_spark_v2);
criterion_main!(benches);
