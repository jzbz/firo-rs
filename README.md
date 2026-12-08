# firo-rs

A modular, pure-Rust library suite for the **Firo** cryptocurrency, built for consensus-exact compatibility with [`firoorg/firo`](https://github.com/firoorg/firo).

- **Pure Rust & safe**: `#![forbid(unsafe_code)]` across the entire workspace.
- **`no_std + alloc` core**: `firo-hashes`, `firo-primitives`, `firo-crypto`, `firo-pow`, `firo-spark`, and `firo-evo` compile cleanly with `--no-default-features`.
- **Consensus-verified**: Genesis hashes, Base58Check/Exchange/Bech32m Spark addresses, Dash/Firo Legacy & IETF Basic BLS12-381 vectors, official FiroPoW epoch-0 test vectors, Spark V1/V2 proofs, and Evolution DIP2/DIP3/DIP4 structures are tested directly against Firo Core rules.

## Workspace Crates

| Crate | `no_std` | Description |
| --- | :---: | --- |
| `firo-hashes` | Yes | Strongly-typed cryptographic hashes (`Sha256`, `Sha256d`, `Hash160`, `BlockHash`, `Txid`, `Wtxid`, `MerkleRoot`, `MixHash`) |
| `firo-primitives` | Yes | Consensus serialization, network parameters (Mainnet/Testnet/Devnet/Regtest), `Amount`, `BlockHeader` (Legacy / MTP / FiroPoW), `Block`, `Transaction` (v1/v2/v3 + special `TxType`), `ScriptBuf` & Firo opcodes, transparent & Exchange (`EXX`/`EXT`/`EXD`/`EXR`) addresses |
| `firo-crypto` | Yes | Pure-Rust secp256k1 ECDSA (low-S RFC 6979), WIF, BIP32/39/44 (`136'`), `"Zcoin Signed Message:\n"` signing, legacy/v3/witness sighash, and Dash/Firo BLS12-381 (`Legacy` + IETF `Basic` with threshold recovery) |
| `firo-pow` | Yes | Pure-Rust FiroPoW (ProgPoW 0.9.4) light-cache, per-network epoch clamping, and header verifier |
| `firo-spark` | Yes | Pure-Rust Spark privacy protocol (`libspark`, Bech32m addresses, Chaum-Pedersen v1/v2, Bulletproofs+, Grootle, Mint/Spend V1 & V2 txs, Spark Names) |
| `firo-evo` | Yes | DIP2/DIP3 special transactions (`ProRegTx`, `ProUpServTx`, `ProUpRegTx`, `ProUpRevTx`, `CbTx`, `SporkTx`), Deterministic Masternode Lists (`MnListDiff`), LLMQ Quorum Commitments, ChainLocks (`CLSIG`), and InstantSend (`ISLOCK`) |
| `firo-p2p` | `std` | 24-byte wire framing, Firo/Evo/LLMQ/Dandelion++ P2P messages (`PROTOCOL_VERSION = 90031`), and async `tokio` TCP peer client |
| `firo-rpc` | `std` | Typed async `firod` JSON-RPC client (Basic & `.cookie` auth, batching, blockchain, rawtx, Evo/LLMQ, Spark & Spark Names) |
| `firo-wallet` | `std` | Unified transparent BIP44 + Spark HD wallet, coin selection, block/tx scanner, Exchange-address safety guardrail, `MemoryStore` & `JsonFileStore` |
| `firo` | Optional | Top-level umbrella crate re-exporting all workspace crates behind Cargo feature flags (`crypto`, `pow`, `spark`, `evo`, `p2p`, `rpc`, `wallet`, `serde`, `full`) |

## Quick Start

Add the umbrella crate with the features you need:

```toml
[dependencies]
firo = { version = "0.1", features = ["full"] }
```

Or run the bundled transparent + Spark V2 wallet example:

```bash
cargo run -p firo --features wallet --example wallet_spark_flow --release
```

## Verification

```bash
cargo test --workspace --release --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo doc --workspace --no-deps --all-features
```

## License

MIT — see [LICENSE](LICENSE).
