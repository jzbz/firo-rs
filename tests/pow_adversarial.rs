//! Adversarial & negative-path tests for `firo-pow` FiroPoW header verification.

use firo_rs::hashes::{BlockHash, MerkleRoot, MixHash};
use firo_rs::pow::{EpochContext, PowError, verify_header};
use firo_rs::primitives::{Block, BlockHeader, HeaderPow, Network};

#[test]
fn tampered_firopow_headers_rejected() {
    // Construct a minimal ProgPoW header at height 1 with trivial regtest difficulty and
    // mine a valid nonce, then assert every tamper vector fails.
    let ctx = EpochContext::new(0);
    let mut header = BlockHeader {
        version: 0x2000_0000,
        prev_blockhash: BlockHash::ZERO,
        merkle_root: MerkleRoot::ZERO,
        time: Network::Regtest.params().progpow_switch_time,
        bits: 0x207f_ffff, // easy regtest target
        pow: HeaderPow::ProgPow {
            height: 1,
            nonce64: 0,
            mix_hash: MixHash::ZERO,
        },
    };

    let hdr_hash = header.progpow_header_hash().unwrap();
    let hdr_be = firo_rs::pow::reverse_32(*hdr_hash.as_bytes());
    let mut valid_nonce = 0u64;
    for nonce in 0u64..1_000 {
        let res = firo_rs::pow::firopow_hash(&ctx, 1, &hdr_be, nonce);
        header.pow = HeaderPow::ProgPow {
            height: 1,
            nonce64: nonce,
            mix_hash: MixHash::from_bytes(firo_rs::pow::reverse_32(res.mix_hash)),
        };
        if verify_header(&header, Network::Regtest, &ctx).is_ok() {
            valid_nonce = nonce;
            break;
        }
    }
    verify_header(&header, Network::Regtest, &ctx).expect("mined regtest header must verify");

    // 1. Tampered mix_hash must fail.
    let mut bad_mix = header.clone();
    if let HeaderPow::ProgPow {
        ref mut mix_hash, ..
    } = bad_mix.pow
    {
        let mut b = *mix_hash.as_bytes();
        b[0] ^= 0x01;
        *mix_hash = MixHash::from_bytes(b);
    }
    assert!(verify_header(&bad_mix, Network::Regtest, &ctx).is_err());

    // 2. Tampered nonce64 must fail.
    let mut bad_nonce = header.clone();
    if let HeaderPow::ProgPow {
        ref mut nonce64, ..
    } = bad_nonce.pow
    {
        *nonce64 = valid_nonce + 1;
    }
    assert!(verify_header(&bad_nonce, Network::Regtest, &ctx).is_err());

    // 3. Impossibly tight difficulty target must fail.
    let mut tight_bits = header.clone();
    tight_bits.bits = 0x1700_0001;
    assert_eq!(
        verify_header(&tight_bits, Network::Regtest, &ctx),
        Err(PowError::TargetExceeded)
    );

    // 4. Negative compact bits must fail.
    let mut neg_bits = header.clone();
    neg_bits.bits = 0x1d80_0001;
    assert_eq!(
        verify_header(&neg_bits, Network::Regtest, &ctx),
        Err(PowError::InvalidCompactBits(0x1d80_0001))
    );

    // 5. Legacy genesis header passed to FiroPoW verify_header must fail.
    let legacy_genesis = Block::genesis(Network::Mainnet).header;
    assert_eq!(
        verify_header(&legacy_genesis, Network::Mainnet, &ctx),
        Err(PowError::NotProgPowHeader)
    );

    // 6. Wrong epoch context must fail.
    let wrong_ctx = EpochContext::new(1);
    assert_eq!(
        verify_header(&header, Network::Regtest, &wrong_ctx),
        Err(PowError::EpochMismatch {
            expected: 0,
            got: 1,
        })
    );
}
