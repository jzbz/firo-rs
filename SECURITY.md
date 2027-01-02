# Security

## This library has not been audited

`firo-rs` has had no independent security audit. It implements Firo's consensus
wire formats, FiroPoW, BLS12-381, the Spark privacy protocol (`V1` & `V2`),
Evolution special transactions / LLMQ verification, P2P, RPC, and HD wallet
logic against `firoorg/firo` source and test vectors. That pins the covered
formats; it does not make the library safe to hold significant value with. Read
the code and test on regtest/testnet before trusting it with mainnet funds.

What "checked against `firoorg/firo`" does and does not mean:

- **Does mean:** Genesis blocks, `chainparams.cpp` transparent & Exchange
  addresses, regtest WIF keys, BIP32/BIP39 vectors, Dash `Legacy` and IETF
  `Basic` BLS12-381 vectors, official FiroPoW epoch-0 vectors, and Spark V1/V2
  end-to-end proofs are verified in the test suite. See
  [Correctness & Verification Status](README.md#correctness--verification-status)
  in the README for exact coverage.
- **Does not mean:** the library is free of memory-handling, side-channel,
  validation, or logic bugs, that the covered surface is complete, or that
  anyone has attacked it. Live wire interoperability has been exercised against
  `firod v0.14.18.2` on regtest, not against mainnet or a live LLMQ masternode
  network.

## Reporting a vulnerability

Email **jz@jz.bz**. Please do not open a public issue for anything that could
affect funds or privacy.

There is no bounty and no formal SLA. Expect an acknowledgement within a few
days.

Once published to crates.io, any defect that could affect funds or privacy is
fixed in a new release first; affected versions are then yanked and a
[RustSec](https://rustsec.org) advisory is filed so `cargo audit` flags builds
that pin an affected version in `Cargo.lock`.

## Threat model and known limits

### Key material is wiped on drop, not protected in memory

`SecretKey`, `ExtendedPrivKey`, `SpendKey`, `FullViewKey`, `IncomingViewKey`,
`BlsSecretKey`, `IdentifiedCoinData`, `RecoveredCoinData`, `InputCoinData`,
`SparkCoinRecord`, `SparkSpendOutputMeta`, and intermediate BIP39/Spark/Base58Check/`firoview1`
derivation, decode, and wallet JSON buffers implement `Zeroize` / `ZeroizeOnDrop`,
and `sha2`, `sha3`, `ripemd`, `hmac`, `aes`, and `chacha20poly1305` are compiled
with their `zeroize` features enabled so digest, MAC, and cipher states wipe on
drop. Every secret-bearing type redacts secret fields (including decrypted coin
memos in `IdentifiedCoinData`, output blinding nonces in `SparkSpendOutputMeta`,
RPC URL credentials in `FiroRpcClient`, and `firoview1` bundles in
`AccountExportItem`/`AccountQrPayload`) in `Debug` output.

This shrinks the exposure window; it does not close it:

- Values copied by-value before dropping, temporary stack frames inside hash /
  KDF / elliptic-curve crates, and caller-held serialized strings (such as WIF
  or `xprv`) remain the caller's responsibility.
- `JsonFileStore` in `firo_rs::wallet` writes plaintext JSON for convenience in
  testing/debugging. For production disk storage, use `EncryptedFileStore`
  (PBKDF2-HMAC-SHA512 + ChaCha20-Poly1305 AEAD with authenticated header and
  atomic persistence) or a custom encrypted `WalletStore`.
- **BIP32 non-hardened Spark branch (`m/44'/<coin>'/0'/6/<ncount>`):** Firo Core
  derives Spark spend keys on a non-hardened sibling branch of the transparent
  chains (`.../0` and `.../1`). Never export the depth-3 `account_xpub`
  (`WalletKeyring::account_xpub`) alongside any exposed non-hardened child
  private key, as BIP32 parent-key recovery would expose the Spark spend branch.
  `ViewKeyring` exports only depth-4 `external_xpub` (`.../0`) and
  `internal_xpub` (`.../1`).

### No constant-time guarantees for Firo-specific code

Low-level secp256k1 and BLS12-381 arithmetic is delegated to `k256` and
`ark-bls12-381`, which document their own side-channel properties. Firo-specific
glue across this crate — including Base58Check (`bs58`), Bech32m (`bech32`),
consensus serialization, Spark proof orchestration (Pippenger MSM bucket
indexing, Grootle/Bulletproofs+ loops), and wallet coin selection — is **not**
written to be constant-time.

### Untrusted input

- `base58check_decode` gates input length (`MAX_BASE58_INPUT_LEN = 256`) ahead
  of quadratic Base58 decoding and wipes its intermediate buffer on every exit.
- `CompactSize` rejects non-minimal encodings; consensus transaction, block, and
  vector decoding caps stream reads and allocations at 32 MiB (`MAX_VEC_SIZE`),
  and trailing bytes are rejected.
- `firo_rs::p2p` validates 4-byte network magic, null-padded ASCII command framing,
  payload length (4 MB default protocol cap matching `MAX_PROTOCOL_MESSAGE_LENGTH`,
  configurable up to 32 MiB), and 4-byte `SHA256d` checksums before decoding
  message payloads, poisoning the connection on framing or mid-frame write errors.
- Constrained or embedded devices should enforce tighter application-level size
  limits before passing untrusted buffers into decoders.

### Exchange-address guardrail

`firo_rs::wallet` and `firo_rs::airgap` refuse to build or sign a Spark Mint or
Spark Spend with any transparent output targeting an Exchange address
(`EXX`/`EXT`/`EXD`/`EXR` or any `OP_EXCHANGEADDR`-prefixed script), returning
`WalletError::ExchangeAddressForbidden` / `AirgapError::ExchangeAddressForbidden`.
Callers constructing raw `SpendTransaction` payloads directly via
`firo_rs::spark` bypass these layers and must enforce this rule themselves.

### Live `firod` interoperability

The opt-in integration suites `tests/regtest_interop.rs` and
`tests/mainnet_p2p_smoke.rs` verify live P2P handshake/`getheaders`/
block downloads/DIP4 `mnlistdiff`, `.cookie` JSON-RPC, and `firod` mempool/block
acceptance of `firo_rs::wallet`-constructed transparent P2PKH, Spark Mint, and
deployed-size Spark V2 Spend transactions against `firod v0.14.18.2`. Live
mainnet broadcasts and live LLMQ `clsig`/`islock` signature verification against
a running masternode network have not yet been exercised.

### Overflow checks are the application's call

Cargo ignores `[profile]` settings in library crates. Build consuming wallet or
signing binaries with overflow checks enabled in release mode:

```toml
[profile.release]
overflow-checks = true
```

## Supported versions

Pre-1.0: only the latest release receives security fixes.
