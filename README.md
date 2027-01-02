# firo-rs

[![CI](https://github.com/jzbz/firo-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/jzbz/firo-rs/actions/workflows/ci.yml)

Pure-Rust library for the **Firo** cryptocurrency: consensus primitives,
addresses (P2PKH, P2SH, Exchange, and Bech32m Spark), BIP32/39/44 HD keys,
low-S ECDSA, Dash/Firo BLS12-381, FiroPoW verification, the **Spark** privacy
protocol (`V1` & `V2`), air-gapped hardware-wallet interchange (`airgap`),
Evolution special transactions and LLMQ/ChainLock verification, P2P wire
networking, a typed `firod` JSON-RPC client, and a unified transparent + Spark
HD wallet.

Built from scratch against [`firoorg/firo`](https://github.com/firoorg/firo)
as the specification, with `#![forbid(unsafe_code)]` across the entire crate
and `no_std + alloc` support across all core consensus, cryptography, PoW,
Spark, air-gap, and Evolution modules. MIT licensed.

> **Not audited.** `firo-rs` has not undergone an independent security audit.
> Wire formats and cryptographic primitives are pinned against `firoorg/firo`
> and upstream test vectors, which does not rule out logic, side-channel, or
> memory-handling bugs. Read [SECURITY.md](SECURITY.md) and test on
> regtest/testnet before trusting it with mainnet funds.

## Modules

| Module | Feature | `no_std` | Responsibility |
| --- | --- | :---: | --- |
| [`firo_rs::hashes`](src/hashes) | *(always)* | Yes | `Sha256`, `Sha256d`, `Hash160`, `Uint256`, and typed digests (`BlockHash`, `Txid`, `Wtxid`, `MerkleRoot`, `MixHash`, `PubkeyHash`, `ScriptHash`) with Firo Core reversed-hex formatting |
| [`firo_rs::primitives`](src/primitives) | *(always)* | Yes | Canonical `CompactSize` / `CDataStream` codec, Mainnet/Testnet/Devnet/Regtest `ChainParams`, `Amount`/`FeeRate`, `BlockHeader` (Legacy / MTP / ProgPoW), `Block`, v1/v2/v3 `Transaction` + `TxType`, `ScriptBuf` & Firo opcodes, transparent & Exchange addresses |
| [`firo_rs::crypto`](src/crypto) | `crypto` (+ `bls`) | Yes | secp256k1 keys & WIF, RFC 6979 low-S ECDSA, BIP32/39/44 (`136'`), `"Zcoin Signed Message:\n"`, legacy/v3/SegWit-v0 sighash, and Dash/Firo BLS12-381 (`Legacy` & IETF `Basic` with threshold Lagrange recovery) |
| [`firo_rs::pow`](src/pow) | `pow` | Yes | FiroPoW (ProgPoW 0.9.4) Keccak-f[800], Ethash light-cache/dataset item generation, per-network epoch clamping, and header verifier |
| [`firo_rs::spark`](src/spark) | `spark` | Yes | Pure-Rust `libspark`: 34-byte `SparkPoint` + Pippenger MSM, `SparkHash`/`SparkKdf`, `F4Grumble`, key-committing ChaCha20-Poly1305 AEAD, `SpendKey`/`FullViewKey`/`IncomingViewKey`, Bech32m `SparkAddress`, `OwnershipProof`, `Coin`, `MintTransaction`, Schnorr / Chaum (`V1` & `V2`) / Grootle / Bulletproofs+, `SpendTransaction` (`V1` & `V2`), and `SparkNameTxData` (`TRANSACTION_ALIAS`) |
| [`firo_rs::airgap`](src/airgap) | `airgap` (+ `ur`) | Yes | Air-gapped hardware-wallet interchange protocol: KeyOS `GetAppSeed` derivation, depth-4 watch-only `firoview1...` bundles, CBOR/UR 2.0 envelopes, trustless Transparent / Spark Mint / split Spark V2 Spend review & signing, and Transparent / Exchange / Spark message signing |
| [`firo_rs::evo`](src/evo) | `evo` | Yes | DIP2/DIP3 special transactions (`ProRegTx`, `ProUpServTx`, `ProUpRegTx`, `ProUpRevTx`, `CbTx` v1/v2, `SporkTx`), `ServiceAddr` (`CService`) & canonical `DynBitSet`, Deterministic Masternode Lists (`SimplifiedMnList`, `MnListDiff`), LLMQ `FinalCommitment`, `ChainLockSig` (`CLSIG`), and `InstantSendLock` (`ISLOCK`) |
| [`firo_rs::p2p`](src/p2p) | `p2p` | `std` | 24-byte `CMessageHeader` wire framing, Firo protocol messages (`PROTOCOL_VERSION = 90031`, `mnauth` challenge, Dandelion++, `getmnlistd`/`mnlistdiff`, `qfcommit`, `clsig`, `islock`), and async `tokio` TCP `PeerConnection` |
| [`firo_rs::rpc`](src/rpc) | `rpc` (+ `rustls-tls`) | `std` | Async `firod` JSON-RPC client with HTTP Basic and `.cookie` authentication, request batching, raw block/tx decoding, and typed methods for blockchain, mining, Evo/LLMQ, Spark, and Spark Names |
| [`firo_rs::wallet`](src/wallet) | `wallet` | `std` | Unified BIP44 transparent + Spark HD keyring, `Wallet` & watch-only `ViewWallet`, pluggable `WalletStore` (`MemoryStore`, atomic `JsonFileStore`, & `EncryptedFileStore`), coin selection, transparent P2PKH / Spark Mint / Spark Spend (`V1` & `V2`) builders, block/tx scanner, and the Exchange-address guardrail |

## Scope & Design

Low-level elliptic-curve arithmetic, standard hashes, symmetric ciphers, and
BIP39/Bech32/Base58 codecs are delegated to audited or widely deployed Rust
crates ([`k256`], [`ark-bls12-381`], [`sha2`], [`sha3`], [`ripemd`],
[`hmac`], [`aes`], [`chacha20poly1305`], [`bip39`], [`bech32`], [`bs58`]);
this crate owns the Firo-specific protocol logic, zero-knowledge proofs
over `k256`, FiroPoW, Dash/Firo BLS mapping, Evolution consensus types, P2P,
RPC, air-gap signing, and wallet orchestration.

**Out of scope:** Legacy privacy proof systems (Zerocoin, Sigma, Lelantus) are
not implemented for proving or verification. Their script opcodes and `TxType`
discriminants (`0..=11`) are preserved in `firo_rs::primitives` so historical
blocks and transactions parse cleanly.

[`k256`]: https://crates.io/crates/k256
[`ark-bls12-381`]: https://crates.io/crates/ark-bls12-381
[`sha2`]: https://crates.io/crates/sha2
[`sha3`]: https://crates.io/crates/sha3
[`ripemd`]: https://crates.io/crates/ripemd
[`hmac`]: https://crates.io/crates/hmac
[`aes`]: https://crates.io/crates/aes
[`chacha20poly1305`]: https://crates.io/crates/chacha20poly1305
[`bip39`]: https://crates.io/crates/bip39
[`bech32`]: https://crates.io/crates/bech32
[`bs58`]: https://crates.io/crates/bs58

## Firo Consensus & Protocol Details

Several Firo Core behaviors diverge from plain Bitcoin or standard cryptographic
defaults and are load-bearing for interoperability. `firo-rs` mirrors each of
them directly from `firoorg/firo`:

### Three Block-Header PoW Eras

`CBlockHeader` changes wire layout depending on `nTime` relative to each
network's `nMTPSwitchTime` and `nPPSwitchTime` (`Legacy` -> `MTP` -> `ProgPoW`),
with `ZC_GENESIS_BLOCK_TIME = 1414776286` special-cased so genesis always
decodes as `Legacy` even on Regtest. `BlockHeader::block_hash()` excludes
`mtp_hash_data` (`SER_GETHASH`), and `BlockHeader::decode_for_network` must be
used when reading raw headers from disk, P2P, or RPC.

### FiroPoW Epoch Clamping

FiroPoW (ProgPoW 0.9.4, 1-block period) clamps epoch growth per network via
`max_pp_epoch` and `terminal_pp_epoch` in `ChainParams` so DAG size caps
match `src/crypto/progpow.cpp` on Mainnet, Testnet, Devnet, and Regtest.

### Exchange Addresses (`EXX` / `EXT` / `EXD` / `EXR`)

Firo transparent-only Exchange addresses use a 3-byte Base58Check version
prefix and prepend `OP_EXCHANGEADDR` (`0xe0`) ahead of standard P2PKH (26
bytes total). `firo_rs::wallet` enforces a hard guardrail refusing to construct a
Spark spend that pays any transparent output to an Exchange address
(`WalletError::ExchangeAddressForbidden`).

### Legacy vs IETF Basic BLS12-381

Firo's Evolution layer uses Dash's BLS12-381 `Legacy` scheme alongside the
newer IETF `Basic` scheme (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`).
They differ in both wire layout and hash-to-curve:

| Property | `BlsScheme::Legacy` | `BlsScheme::Basic` |
| --- | --- | --- |
| G2 `Fp2` wire order | `x.c0 ‖ x.c1` | `x.c1 ‖ x.c0` |
| Compression / sign bits | `0x80` | `0x80 \| 0x20` |
| Hash-to-G2 | Relic `ep2_map_legacy` (inverse M-type twist Frobenius) | RFC 9380 `SSWU` |
| Message input | 32-byte hash (note: `uint256` hex in Dash vectors is reversed) | Arbitrary bytes |

Both schemes are implemented in pure Rust over `ark-bls12-381` in
`firo_rs::crypto::bls`.

### Spark Wire & Derivation Specifics

- **34-byte points (`SparkPoint`)**: Matches `secp_primitives::GroupElement`
  (`x[32] ‖ oddness[1] ‖ infinity[1]`), using Firo Core's permissive
  `secp256k1_ge_set_xo_var` rule (where `oddness >= 2` unconditionally negates
  `sqrt`) for general/V1 deserialization and enforcing strict canonical point
  encoding (`from_bytes_strict`) on Spark V2 spend payloads.
- **Pinned `SpendKey::from_r`**: Derives `s2` solely from `"s2_generation"`,
  matching Firo Core's historical derivation.
- **HD wallet derivation (`CSparkWallet::generateSpendKey`)**: Derives
  `m/44'/<coin_type>'/0'/6/<ncount>` (`coin_type = 136` on Mainnet, `1` on
  test networks; default `ncount = 1`), hashes
  `SHA256d("r_generation" ‖ secret_32 ‖ ncount_ascii)` through
  `SparkScalar::member_from_seed`, and reserves diversifier `0x270F` (`9999`)
  for Spark change outputs.
- **Two `serial_context` formats**: `OP_SPARKMINT` coins bind to the
  concatenation of serialized unsigned `TxIn`s (empty `script_sig`, no leading
  `CompactSize`); `OP_SPARKSMINT` coins in a spend bind to
  `encode_vec(&spend.tags)`. Both are computed automatically by `firo_rs::wallet`.
- **Spark V2 (`TRANSACTION_SPARK_V2 = 11`)**: Uses fixed-length wire vectors
  without inner `CompactSize` prefixes and binds componentwise `ChaumProofV2`
  to serialized output coins, fee, transparent value, and extension commitment.
- **Signed messages**: Uses the historical `"Zcoin Signed Message:\n"` magic
  prefix preserved in Firo Core.

## Usage

Add `firo-rs` with only the feature flags you need:

```toml
[dependencies]
firo-rs = { version = "0.1", features = ["full"] }
```

For bare-metal / embedded `no_std` targets (e.g. hardware signers without
BLS12-381 or `std`):

```toml
[dependencies]
firo-rs = { version = "0.1", default-features = false, features = ["airgap"] }
```

Every published version is cut from a signed tag, and the `.crate` records the
commit it was packaged from in `.cargo_vcs_info.json`. The tag's GitHub release
carries a `SHA256SUMS` covering the published `.crate`, signed with PGP key
`252B 901C 8885 3CF9 F939  2559 2497 38C8 641C 3359`, so the bytes crates.io
serves can be checked against that key rather than only the registry's word.

To depend on the signed tag directly instead:

```toml
[dependencies]
firo-rs = { git = "https://github.com/jzbz/firo-rs", tag = "v0.1.0", features = ["full"] }
```

### Addresses & Scripts

```rust
use firo_rs::{Network, TransparentAddress};

let addr = TransparentAddress::parse_for_network(
    "aFrAVZFr8pva5mG8XKaUH8EXcFVVNxLiuB",
    Network::Mainnet,
)?;
assert!(!addr.is_exchange());
let script = addr.script_pubkey(); // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
assert_eq!(TransparentAddress::from_script(&script, Network::Mainnet), Some(addr));
```

Note that Testnet and Regtest share P2PKH (`65`) and P2SH (`178`) prefixes, so
prefer `TransparentAddress::parse_for_network` when the expected network is
known.

### Unified HD Wallet (Transparent + Spark V2)

```rust
use firo_rs::crypto::mnemonic::Mnemonic;
use firo_rs::spark::SpendTransactionVersion;
use firo_rs::wallet::{SparkRecipient, TransparentRecipient, Wallet};
use firo_rs::{Amount, FeeRate, Network};

let mnemonic = Mnemonic::parse("abandon abandon ... about")?;
let mut wallet = Wallet::from_mnemonic_in_memory(&mnemonic, "", Network::Mainnet)?;

let recv_transparent = wallet.new_transparent_address()?; // m/44'/136'/0'/0/0
let recv_exchange = wallet.new_exchange_address()?;       // EXX...
let recv_spark = wallet.spark_default_address()?;         // sm1...

// After scanning funding transactions via `wallet.scan_block(...)`:
let (mint_tx, _mint_proof) = wallet.create_spark_mint_tx(
    &[SparkRecipient {
        address: recv_spark,
        amount: Amount::from_sat(100_000_000),
        memo: "deposit".into(),
    }],
    FeeRate::from_sat_per_kb(1_000),
)?;

// After scanning the mint + registering the cover-set snapshot:
let (spend_tx, _spend_proof) = wallet.create_spark_spend_tx(
    &[TransparentRecipient {
        address: recv_transparent,
        amount: Amount::from_sat(25_000_000),
    }],
    &[SparkRecipient {
        address: recv_spark,
        amount: Amount::from_sat(50_000_000),
        memo: "private payment".into(),
    }],
    Amount::from_sat(10_000),
    SpendTransactionVersion::V2,
)?;
```

A complete, self-contained demo is bundled in
[examples/wallet_spark_flow.rs](examples/wallet_spark_flow.rs):

```bash
cargo run --features wallet --example wallet_spark_flow --release
```

### FiroPoW Header Verification

```rust
use firo_rs::pow::{EpochContext, PowError, clamped_epoch_number, verify_header};
use firo_rs::{BlockHeader, HeaderPow, Network};

fn check_progpow_header(header: &BlockHeader, network: Network) -> Result<(), PowError> {
    let HeaderPow::ProgPow { height, .. } = header.pow else {
        return Err(PowError::NotProgPowHeader);
    };
    let epoch = clamped_epoch_number(height, network);
    let ctx = EpochContext::new(epoch);
    let _pow_hash = verify_header(header, network, &ctx)?;
    Ok(())
}
```

### Evolution / ChainLock Verification

```rust
use firo_rs::crypto::bls::{BlsPublicKey, BlsScheme};
use firo_rs::evo::{ChainLockSig, LlmqType};
use firo_rs::BlockHash;

fn verify_clsig(
    clsig: &ChainLockSig,
    quorum_hash: &BlockHash,
    quorum_pubkey: &BlsPublicKey,
) -> Result<bool, firo_rs::evo::EvoError> {
    clsig.verify(LlmqType::Llmq400_60, quorum_hash, quorum_pubkey, BlsScheme::Legacy)
}
```

### P2P & `firod` JSON-RPC Clients

```rust
use firo_rs::p2p::{PeerConfig, PeerConnection};
use firo_rs::rpc::{FiroRpcClient, RpcAuth};
use firo_rs::Network;

async fn query_node() -> Result<(), Box<dyn std::error::Error>> {
    // Async P2P handshake + ping
    let cfg = PeerConfig::new(Network::Mainnet);
    let mut peer = PeerConnection::connect("127.0.0.1:8168".parse()?, &cfg).await?;
    peer.ping(42).await?;

    // Async JSON-RPC with .cookie or Basic auth
    let rpc = FiroRpcClient::for_local_network(
        Network::Mainnet,
        RpcAuth::user_pass("firouser", "firopass"),
    )?;
    let info = rpc.get_blockchain_info().await?;
    let spark_bal = rpc.get_spark_balance().await?;
    println!("height={} spark_avail={}", info.blocks, spark_bal.available_balance);
    Ok(())
}
```

## Feature Flags

| Feature | Default | Effect |
| --- | :---: | --- |
| `std` | yes | Enables `std` across dependencies and `std::error::Error` impls |
| `crypto` | yes | Enables `firo_rs::crypto` (secp256k1 ECDSA, WIF, BIP32/39/44, messages, sighash) |
| `bls` | yes | Enables `firo_rs::crypto::bls` (Dash/Firo BLS12-381 via `ark-bls12-381`) |
| `pow` | yes | Enables `firo_rs::pow` (FiroPoW / ProgPoW 0.9.4) |
| `spark` | yes | Enables `firo_rs::spark` (pure-Rust Spark `V1`/`V2` and Spark Names) |
| `airgap` | no | Enables `crypto`, `spark`, `serde`, and `firo_rs::airgap` (`no_std` hardware-signer protocol, without BLS12-381) |
| `ur` | no | Enables `std`, `airgap`, `firo_rs::airgap::ur` (UR 2.0 QR framing), and `.firoacct` JSON serialization |
| `evo` | yes | Enables `crypto`, `bls`, and `firo_rs::evo` (DIP2/DIP3, DML, LLMQ, ChainLocks, InstantSend) |
| `p2p` | no | Enables `std`, `evo`, and `firo_rs::p2p` |
| `rpc` | no | Enables `std`, `serde`, and HTTP `firo_rs::rpc` (`firod` JSON-RPC client) |
| `rustls-tls` | no | Enables `rpc` with `rustls` HTTPS support (zero OpenSSL dependency) |
| `wallet` | no | Enables `std`, `crypto`, `spark`, `serde`, and `firo_rs::wallet` |
| `serde` | no | Enables `serde` serialization across `hashes`, `primitives`, `crypto`, `evo`, and `p2p` types |
| `parallel` | no | Enables `rayon` multi-core Spark coin scanning, Grootle MSMs, and batch verification |
| `full` | no | Enables all features above |

With `default-features = false`, `firo-rs` compiles as `#![no_std]` requiring
only `alloc` across `hashes`, `primitives`, `crypto`, `bls`, `pow`, `spark`,
`airgap`, `evo`, and `serde`.

## Correctness & Verification Status

Every consensus parser, hash, and proof system was written directly against
`firoorg/firo` and pinned by unit, vector, adversarial, and real-mainnet
integration tests:

- **Real mainnet on-chain fixtures** ([mainnet_onchain.rs](tests/mainnet_onchain.rs)):
  - Mainnet Legacy block `1` and stripped MTP block `120,000`: byte-exact
    decode, header hash, merkle root, and re-serialization.
  - Mainnet FiroPoW block `1,426,174`: real mainnet FiroPoW proof-of-work
    verification (`verify_header` with clamped epoch), v3 `CbTx` coinbase
    round-trip, and an on-chain P2PKH transaction whose embedded ECDSA
    signature verifies against our recomputed `legacy_sighash`.
  - Mainnet `QuorumCommitmentTx` (height `1,426,169`): byte-exact decode and
    re-serialization.
  - Mainnet `OP_SPARKMINT` (height `1,426,166`): stream decoding, byte-exact
    re-serialization, and real mainnet Spark Mint Schnorr proof verification.
  - Mainnet `TRANSACTION_SPARK_V2` spend (height `1,426,172`, 21.7 KiB
    payload): byte-exact decode and re-serialization of the full Spark V2
    payload and `OP_SPARKSMINT` coins, plus verification of the real mainnet
    Bulletproofs+ range proof and Schnorr value-balance proof.
- **Genesis blocks & addresses**: Exact `Block::genesis` hashes and merkle
  roots verified against `src/chainparams.cpp` for Mainnet, Testnet, Devnet,
  and Regtest; real `chainparams.cpp` transparent addresses, all four Exchange
  prefixes (`EXX`/`EXT`/`EXD`/`EXR`), and upstream `base58_keys_invalid.json`
  rejections.
- **Cryptography**: Official BIP32 test vectors 1, 2, and 3 (including
  leading-zero key retention), BIP39 standard vector, 35 diverse rows from
  `firoorg/firo/src/test/data/sighash.json`, Firo Core regtest WIF vectors,
  official Dash `Legacy` BLS12-381 threshold signature vector, and IETF
  `Basic` BLS12-381 test vector.
- **FiroPoW**: Official `firopow_test_vectors.hpp` full epoch-0 vectors,
  Mainnet epoch-clamping assertions, and tampered header rejections.
- **Spark (`V1` & `V2`), Evolution, P2P & RPC**: End-to-end Spark `Mint` and
  `Spend` (`V1`/`V2`) proving, batched verification, chained Spark V2
  spend-of-a-spend recovery, tampered-proof negative tests across every ZK
  component and BLS message, hostile `CompactSize`/`DynBitSet`/`SparkPoint`
  boundary tests, TCP loopback P2P handshake + Evo message exchange, and local
  mock HTTP JSON-RPC single/batch/`.cookie`/raw-block tests.

- **Live `firod -regtest` interoperability** ([regtest_interop.rs](tests/regtest_interop.rs)):
  - Verified against official `firod v0.14.18.2` in `-regtest -mobile=1 -txindex=1`:
    live `.cookie` JSON-RPC (`getblockchaininfo`, `getblock`, `generatetoaddress`,
    `sendrawtransaction`, `getsparklatestcoinid`, `getsparkanonymityset`,
    `invalidateblock`, `reconsiderblock`), live P2P `version`/`verack` handshake,
    `ping`/`pong`, and `getheaders` (705 headers), plus `firo_rs::wallet`-built
    transparent P2PKH, `OP_SPARKMINT`, single-input and multi-input (`w >= 2`)
    deployed-size `TRANSACTION_SPARK_V2` spends (`n=8, m=5` Grootle +
    `ChaumProofV2` + Schnorr + 64-bit Bulletproofs+), chained spend-of-a-spend
    (`OP_SPARKSMINT` recovery & re-spend), Exchange-address guardrail, and live
    `invalidateblock` reorg rollback (`Wallet::revert_to_height`).
- **Opt-in live Mainnet P2P smoke test** ([mainnet_p2p_smoke.rs](tests/mainnet_p2p_smoke.rs)):
  - Exercises DNS seed resolution, outbound `version`/`verack`/`sendaddrv2`
    handshake, `getaddr`, `getheaders` (2,000 headers from genesis), `getdata`
    across Legacy/MTP/FiroPoW blocks, DIP4 `getmnlistd`/`mnlistdiff` verified
    against `CbTx.merkle_root_mn_list`, and BIP35 `mempool` streaming against
    live mainnet peers.
- **Property-based fuzz/round-trip tests** ([proptests.rs](tests/proptests.rs)):
  - `proptest` panic-freedom suites over arbitrary byte slices and strings for
    every consensus, address, Spark, air-gap, Evolution, and P2P decoder, plus
    round-trip properties for `CompactSize`, `Amount`, `FeeRate`,
    `TransparentAddress`, `F4Grumble`, `DynBitSet`, and `RawMessage`.

**What has not yet been tested:** Live mainnet transaction broadcasts, full
mainnet IBD sync, and live LLMQ ChainLock / InstantSend signature validation
against a running masternode network.

## Security Notes

See [SECURITY.md](SECURITY.md) for the vulnerability reporting process, threat
model, and known limits. Highlights:

- **Zeroization**: `SecretKey`, `ExtendedPrivKey`, `SpendKey`, `FullViewKey`,
  and intermediate BIP39/Spark derivation seeds implement `Zeroize` /
  `ZeroizeOnDrop`. `SecretKey`, `SpendKey`, and `ExtendedPrivKey` redact secret
  material in `Debug` output.
- **Deterministic signatures**: ECDSA signatures use RFC 6979 deterministic
  nonces with low-S normalization.
- **Bounded deserialization**: `CompactSize` rejects non-minimal encodings,
  consensus transaction/block/vector decoding enforces a 32 MiB stream and
  allocation ceiling before allocating, and `firo_rs::p2p` validates magic,
  ASCII command framing, payload size (4 MB default protocol cap, configurable
  up to 32 MiB), and `SHA256d` checksums before decoding.
- **Exchange-address guardrail**: `firo_rs::wallet` refuses to build a Spark spend
  with any transparent output targeting an Exchange address.
- **Memory safety**: `#![forbid(unsafe_code)]` is enabled crate-wide.
- **Release overflow checks**: Cargo ignores `[profile]` in library crates;
  consuming wallet binaries should enable overflow checks in release builds:

```toml
[profile.release]
overflow-checks = true
```

## Development

Requires Rust 1.89+ (edition 2024). See [CHANGELOG.md](CHANGELOG.md) for
release notes.

```bash
cargo test --release --all-features
cargo check --no-default-features --features crypto,bls,pow,spark,airgap,evo
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

# Optional: live firod -regtest two-way interoperability suite
FIROD_BIN=/path/to/firod cargo test --features full --test regtest_interop --release -- --ignored --nocapture

# Criterion benchmarks (FiroPoW header verification & deployed Spark V2 proving/verification)
cargo bench --features full --bench spark_and_pow
```

## License

MIT — see [LICENSE](LICENSE).
