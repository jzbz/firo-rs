# firo-rs

A modular, pure-Rust library suite for the **Firo** cryptocurrency, built for consensus-exact compatibility with [`firoorg/firo`](https://github.com/firoorg/firo).

## Workspace Crates

| Crate | Status | Description |
| --- | --- | --- |
| `firo-hashes` | Milestone 1 | Strongly-typed cryptographic hashes (`Sha256`, `Sha256d`, `Hash160`, `BlockHash`, `Txid`, `Wtxid`, `MerkleRoot`, `MixHash`) |
| `firo-primitives` | Milestone 1 | Consensus serialization, network parameters, `Amount`, `BlockHeader` (Legacy / MTP / FiroPoW), `Block`, `Transaction` (v1/v2/v3 + special `TxType`), `Script` & Firo opcodes, transparent & Exchange (`EXX`/`EXT`/`EXD`/`EXR`) addresses |
| `firo` | Milestone 1 | Top-level umbrella crate re-exporting workspace crates behind Cargo feature flags |
| `firo-crypto` | Milestone 2 | Pure-Rust secp256k1 ECDSA, WIF, BIP32/39/44 (`136'`), message signing, sighash, and Dash/Firo BLS12-381 (`Legacy` + IETF `Basic`) |
| `firo-pow` | Milestone 2 | Pure-Rust FiroPoW (ProgPoW 0.9.4) light-cache & header verifier |
| `firo-spark` | Milestone 3 | Pure-Rust Spark privacy protocol (`libspark`, Bech32m addresses, Chaum-Pedersen v1/v2, Bulletproofs+, Grootle, Mint/Spend txs, Spark Names) |
| `firo-evo` | Milestone 4 | DIP2/DIP3 special transactions, Deterministic Masternode Lists, LLMQ Quorum Commitments, ChainLocks & InstantSend |
| `firo-p2p` | Milestone 5 | P2P wire protocol framing, Firo/Evo/LLMQ/Dandelion messages, async TCP peer client |
| `firo-rpc` | Milestone 5 | Typed async `firod` JSON-RPC client (blockchain, rawtx, Evo/LLMQ, Spark & Spark Names) |
| `firo-wallet` | Planned (M6) | Unified transparent + Spark HD wallet, coin selection, scanner, transaction builder |

## License

MIT — see [LICENSE](LICENSE).
