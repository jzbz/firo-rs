# Changelog

Notable changes per release.

This library has **not** been independently audited. See [SECURITY.md](SECURITY.md).

## 0.1.0 — 2026-12-30

Initial pure-Rust `firo-rs` crate release (`#![forbid(unsafe_code)]`, Rust 2024, MSRV 1.89) organized behind modular Cargo features:

- **`hashes`** (`no_std + alloc`, always enabled): `Sha256`, `Sha256d`, `Hash160`, `Uint256`, streaming SIMD merkle roots, and typed digests (`BlockHash`, `Txid`, `Wtxid`, `MerkleRoot`, `MixHash`, `PubkeyHash`, `ScriptHash`) with Firo Core reversed-hex display/parsing.
- **`primitives`** (`no_std + alloc`, always enabled): Canonical `CompactSize` / `CDataStream` serialization, Mainnet/Testnet/Devnet/Regtest `ChainParams`, `Amount`/`FeeRate`, `BlockHeader` (Legacy / MTP / ProgPoW), `Block`, v1/v2/v3 `Transaction` + special `TxType`, `ScriptBuf` with Firo opcodes (`OP_EXCHANGEADDR`, `OP_SPARKMINT`, `OP_SPARKSMINT`, `OP_SPARKSPEND`, `OP_SPARKNAMEID`), and Base58Check P2PKH/P2SH/Exchange addresses.
- **`crypto`** + **`bls`** (`no_std + alloc`): secp256k1 keys & WIF, RFC 6979 low-S ECDSA, BIP32/39/44 (`136'`), `"Zcoin Signed Message:\n"` message signing, legacy/v3/SegWit-v0 sighash, and Dash/Firo BLS12-381 (`Legacy` and IETF `Basic` schemes, aggregation, batch verification, and threshold Lagrange recovery).
- **`pow`** (`no_std + alloc`): Pure-Rust FiroPoW (ProgPoW 0.9.4) Keccak-f[800], Ethash light-cache/dataset item generation, per-network epoch clamping, and header verification pinned against `firopow_test_vectors.hpp`.
- **`spark`** (`no_std + alloc`, optional `parallel`): Pure-Rust Spark (`libspark`) protocol — 34-byte `SparkPoint` + Pippenger MSM, `SparkHash`/`SparkKdf`, `F4Grumble`, key-committing ChaCha20-Poly1305 AEAD, `SpendKey`/`FullViewKey`/`IncomingViewKey`, Bech32m `SparkAddress`, `OwnershipProof`, `Coin`, `MintTransaction`, Schnorr / Chaum (`V1` & `V2`) / Grootle / Bulletproofs+, `SpendTransaction` (`V1` & `V2`), and `SparkNameTxData` (`TRANSACTION_ALIAS` v1 & v2).
- **`airgap`** + **`ur`** (`no_std + alloc`; `ur` enables `std` UR 2.0 QR framing and `.firoacct` JSON export): Air-gapped hardware-wallet interchange protocol — KeyOS `GetAppSeed` derivation, depth-4 watch-only `firoview1...` bundles, bounded CBOR envelopes, `VerifiedSignRequest`, trustless Transparent / Spark Mint / split Spark V2 Spend review & signing, companion balance updates, and Transparent / Exchange / Spark message signing.
- **`evo`** (`no_std + alloc`): `ServiceAddr` (`CService`), packed canonical `DynBitSet`, DIP2/DIP3 special transactions (`ProRegTx`, `ProUpServTx`, `ProUpRegTx`, `ProUpRevTx`, `CbTx` v1/v2, `SporkTx`), `PartialMerkleTree`, `SimplifiedMnList` / `MnListDiff`, LLMQ `FinalCommitment`, `ChainLockSig`, and `InstantSendLock`.
- **`p2p`** (`std`): 24-byte `CMessageHeader` framing, Firo protocol messages (`PROTOCOL_VERSION = 90031`, `mnauth` challenge, Dandelion++, BIP155 `addrv2`, `getmnlistd`/`mnlistdiff`, `qfcommit`, `clsig`, `islock`), and async `tokio` TCP `PeerConnection`.
- **`rpc`** + **`rustls-tls`** (`std`): Async `firod` JSON-RPC client with HTTP Basic and `.cookie` auth, single & batch execution, raw consensus block/header/tx decoding, and typed blockchain, mining, Evo/LLMQ, Spark, and Spark Names methods matching `firod v0.14.18.2`.
- **`wallet`** (`std`, optional `parallel`): Unified BIP44 transparent + Firo Core Spark HD keyring, `Wallet` & watch-only `ViewWallet`, pluggable `WalletStore` (`MemoryStore`, atomic `JsonFileStore`, and AEAD-authenticated `EncryptedFileStore`), coin selection, transparent P2PKH / Spark Mint / Spark Spend (`V1` & `V2`) builders with the Exchange-address guardrail, and block/tx scanner.
- **Verification & CI**: Real mainnet fixtures, vector/adversarial suites, `proptest` property suite, `wallet_spark_flow` example, opt-in live `firod -regtest` interop and mainnet P2P smoke suites, `criterion` benchmarks, and GitHub Actions (`test`, `msrv` 1.89 `--locked` + bare-metal `thumbv7em-none-eabihf`, pinned `lint`, advisory `lint-latest`, `no-std`, `package`, pinned `docs`, `audit`).
