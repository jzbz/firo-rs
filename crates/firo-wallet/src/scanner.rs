//! Blockchain and transaction scanner for transparent UTXOs and Spark privacy coins.

use firo_primitives::encoding::{EncodeError, encode_vec, serialize};
use firo_primitives::{Amount, Block, Opcode, OutPoint, Transaction, TxType};
use firo_spark::{
    Coin, CoinType, FullViewKey, IncomingViewKey, MintTransaction, Params, SparkPoint,
    SpendTransaction, SpendTransactionVersion,
};

use crate::builder::mint_serial_context;
use crate::error::WalletError;
use crate::store::{SparkCoinRecord, TransparentUtxo, WalletStore};

/// Summary of wallet-relevant events discovered while scanning a transaction or block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Number of newly received transparent UTXOs detected.
    pub transparent_received: usize,
    /// Number of previously tracked transparent UTXOs marked spent.
    pub transparent_spent: usize,
    /// Number of newly received Spark coins (`OP_SPARKMINT` or `OP_SPARKSMINT`) recovered.
    pub spark_received: usize,
    /// Number of previously tracked Spark coins marked spent via linking tags.
    pub spark_spent: usize,
}

impl ScanReport {
    /// Accumulates counts from another [`ScanReport`].
    pub fn merge(&mut self, other: &Self) {
        self.transparent_received += other.transparent_received;
        self.transparent_spent += other.transparent_spent;
        self.spark_received += other.spark_received;
        self.spark_spent += other.spark_spent;
    }

    /// Returns `true` if any wallet-relevant event occurred.
    pub const fn is_relevant(&self) -> bool {
        self.transparent_received > 0
            || self.transparent_spent > 0
            || self.spark_received > 0
            || self.spark_spent > 0
    }
}

/// Extracts spent Spark linking tags `T` from a `TxType::Spark` or `TxType::SparkV2` transaction.
pub fn extract_spark_spend_tags(
    tx: &Transaction,
    params: &Params,
) -> Result<Vec<SparkPoint>, WalletError> {
    let version = match tx.tx_type {
        TxType::Spark => SpendTransactionVersion::V1,
        TxType::SparkV2 => SpendTransactionVersion::V2,
        _ => return Ok(Vec::new()),
    };
    let expected_outputs = tx
        .outputs
        .iter()
        .filter(|o| o.script_pubkey.as_bytes().first() == Some(&Opcode::OP_SPARKSMINT.to_u8()))
        .count();
    let mut cursor = tx.extra_payload.as_slice();
    let spend = SpendTransaction::decode_payload(&mut cursor, params, version, expected_outputs)?;
    if !cursor.is_empty() {
        return Err(WalletError::Encode(EncodeError::TrailingBytes(
            cursor.len(),
        )));
    }
    Ok(spend.tags)
}

/// Computes the exact Firo Core `serial_context` for any Spark-bearing transaction
/// (matching `getSerialContext` in `src/spark/state.cpp`):
/// - For `TxType::Spark` / `TxType::SparkV2`: `encode_vec(&spend.tags)`
/// - For `OP_SPARKMINT` transactions: concatenated unsigned `TxIn`s
pub fn transaction_serial_context(
    tx: &Transaction,
    params: &Params,
) -> Result<Vec<u8>, WalletError> {
    match tx.tx_type {
        TxType::Spark | TxType::SparkV2 => {
            let tags = extract_spark_spend_tags(tx, params)?;
            let mut buf = Vec::new();
            encode_vec(&tags, &mut buf)?;
            Ok(buf)
        }
        _ => Ok(mint_serial_context(&tx.inputs)),
    }
}

/// Extracts all Spark coins (`(vout, Coin)`) carried in `OP_SPARKMINT` or `OP_SPARKSMINT`
/// outputs of `tx`, attaching each coin's consensus `serial_context`.
pub fn extract_spark_coins(
    tx: &Transaction,
    params: &Params,
) -> Result<Vec<(u32, Coin)>, WalletError> {
    extract_spark_coins_with_tags(tx, params, None)
}

fn extract_spark_coins_with_tags(
    tx: &Transaction,
    params: &Params,
    predecoded_tags: Option<&[SparkPoint]>,
) -> Result<Vec<(u32, Coin)>, WalletError> {
    let mut mint_indices = Vec::new();
    let mut mint_streams = Vec::new();
    let mut spend_coins = Vec::new();

    for (vout, out) in tx.outputs.iter().enumerate() {
        let bytes = out.script_pubkey.as_bytes();
        let Some(&first) = bytes.first() else {
            continue;
        };
        if first == Opcode::OP_SPARKMINT.to_u8() && tx.tx_type == TxType::Normal {
            mint_indices.push(vout as u32);
            mint_streams.push(&bytes[1..]);
        } else if first == Opcode::OP_SPARKSMINT.to_u8()
            && matches!(tx.tx_type, TxType::Spark | TxType::SparkV2)
        {
            let mut cursor = &bytes[1..];
            if let Ok(coin) = Coin::decode_with_memo_bytes(&mut cursor, params.memo_bytes)
                && cursor.is_empty()
                && coin.coin_type == CoinType::Spend
            {
                spend_coins.push((vout as u32, coin));
            }
        }
    }

    if mint_streams.is_empty() && spend_coins.is_empty() {
        return Ok(Vec::new());
    }

    let serial_context = match (tx.tx_type, predecoded_tags) {
        (TxType::Spark | TxType::SparkV2, Some(tags)) => {
            let mut buf = Vec::new();
            encode_vec(tags, &mut buf)?;
            buf
        }
        _ => transaction_serial_context(tx, params)?,
    };
    let mut result = Vec::with_capacity(mint_streams.len() + spend_coins.len());

    if !mint_streams.is_empty()
        && let Ok(mint_tx) =
            MintTransaction::deserialize_coin_streams(&mint_streams, params.memo_bytes)
        && mint_tx.verify(params) == Ok(true)
    {
        let values_match = mint_indices
            .iter()
            .zip(mint_tx.coins.iter())
            .all(|(&vout, coin)| {
                coin.coin_type == CoinType::Mint
                    && coin.v == tx.outputs[vout as usize].value.to_sat()
                    && Amount::from_sat(coin.v).in_money_range()
            });
        if values_match {
            for (vout, mut coin) in mint_indices.into_iter().zip(mint_tx.coins) {
                coin.serial_context.clone_from(&serial_context);
                result.push((vout, coin));
            }
        }
    }

    for (vout, mut coin) in spend_coins {
        coin.serial_context.clone_from(&serial_context);
        result.push((vout, coin));
    }

    Ok(result)
}

/// Scans a single consensus-validated [`Transaction`] for transparent and Spark wallet activity
/// using a full view key, updating `store`.
///
/// Callers must only pass transactions obtained from a validated chain/mempool source; the
/// scanner checks monetary bounds and Spark Mint Schnorr proofs but does not perform full
/// consensus script or UTXO validation.
#[allow(clippy::too_many_arguments)]
pub fn scan_transaction<S: WalletStore>(
    tx: &Transaction,
    height: Option<u32>,
    cover_set_id: u64,
    params: &Params,
    fvk: &FullViewKey,
    ivk: &IncomingViewKey,
    store: &mut S,
) -> Result<ScanReport, WalletError> {
    scan_transaction_view(tx, height, cover_set_id, params, Some(fvk), ivk, store)
}

/// Scans a single consensus-validated [`Transaction`] with an optional [`FullViewKey`]
/// (watch-only / incoming-only).
///
/// When `fvk` is `Some`, Spark serial scalars and linking tags are recovered and outgoing Spark
/// spends are detected. When `fvk` is `None`, incoming Spark coins and memos are still decrypted
/// and tracked, while outgoing Spark spends cannot be linked.
///
/// [`ScanReport`] counts reflect only actual wallet state transitions (newly tracked outputs
/// and newly spent tracked coins), so rescanning an already-seen transaction reports zero
/// duplicate transitions.
#[allow(clippy::too_many_arguments)]
pub fn scan_transaction_view<S: WalletStore>(
    tx: &Transaction,
    height: Option<u32>,
    cover_set_id: u64,
    params: &Params,
    fvk: Option<&FullViewKey>,
    ivk: &IncomingViewKey,
    store: &mut S,
) -> Result<ScanReport, WalletError> {
    let spend_tags = if matches!(tx.tx_type, TxType::Spark | TxType::SparkV2) {
        Some(extract_spark_spend_tags(tx, params)?)
    } else {
        None
    };

    store.batch(|store| {
        let mut report = ScanReport::default();
        let txid = tx.txid();
        let is_coinbase = tx.is_coinbase();

        // 1. Mark any spent transparent UTXOs.
        for inp in &tx.inputs {
            if !inp.previous_output.is_null() {
                let was_unspent = store
                    .get_utxo(&inp.previous_output)
                    .is_some_and(|u| !u.spent);
                if store.mark_utxo_spent(&inp.previous_output, height)? && was_unspent {
                    report.transparent_spent += 1;
                }
            }
        }

        // 2. Mark any spent Spark coins via linking tags in Spark spend transactions (requires FVK).
        if fvk.is_some()
            && let Some(ref tags) = spend_tags
        {
            for tag in tags {
                let tag_bytes = tag.to_bytes();
                let newly_spent = store.unspent_spark_tag_count(&tag_bytes);
                if store.mark_spark_tag_spent(&tag_bytes, height)? {
                    report.spark_spent += newly_spent;
                }
            }
        }

        // 3. Detect incoming transparent P2PKH (and Exchange-prefixed P2PKH) outputs belonging to us.
        for (vout, out) in tx.outputs.iter().enumerate() {
            if !out.value.in_money_range() {
                continue;
            }
            let pkh = out
                .script_pubkey
                .p2pkh_pubkey_hash()
                .or_else(|| out.script_pubkey.exchange_pubkey_hash());

            if let Some(pkh) = pkh
                && let Some(tracked) = store.find_address_by_pkh(&pkh)
            {
                let outpoint = OutPoint::new(txid, vout as u32);
                let is_new = store.get_utxo(&outpoint).is_none();
                store.upsert_utxo(TransparentUtxo {
                    outpoint,
                    value: out.value,
                    script_pubkey_bytes: out.script_pubkey.as_bytes().to_vec(),
                    height,
                    spent: false,
                    spent_height: None,
                    is_coinbase,
                    derivation: Some((tracked.change, tracked.index)),
                })?;
                if is_new {
                    report.transparent_received += 1;
                }
            }
        }

        // 4. Identify and recover any Spark coins (`OP_SPARKMINT` and `OP_SPARKSMINT`) belonging to us.
        let extracted = extract_spark_coins_with_tags(tx, params, spend_tags.as_deref())?;
        if !extracted.is_empty() {
            let (vouts, coins): (Vec<u32>, Vec<Coin>) = extracted.into_iter().unzip();
            for (idx, identified) in Coin::identify_batch(&coins, params, ivk) {
                let vout = vouts[idx];
                let coin = &coins[idx];
                let (serial_bytes, tag_bytes) = if let Some(fvk) = fvk {
                    let recovered = coin.recover(params, fvk, &identified)?;
                    (recovered.s.to_bytes(), recovered.tag.to_bytes().to_vec())
                } else {
                    ([0u8; 32], Vec::new())
                };
                let coin_hash = coin.hash();
                let is_new = !store.has_spark_coin(&coin_hash);
                let coin_bytes = serialize(coin);
                let record = SparkCoinRecord {
                    coin_bytes,
                    coin_hash,
                    txid,
                    vout,
                    cover_set_id,
                    height,
                    diversifier: identified.i,
                    value: identified.v,
                    k_bytes: identified.k.to_bytes(),
                    memo: identified.memo.clone(),
                    serial_bytes,
                    tag_bytes,
                    spent: false,
                    spent_height: None,
                };
                store.upsert_spark_coin(record)?;
                if is_new {
                    report.spark_received += 1;
                }
            }
        }

        Ok(report)
    })
}

/// Scans every transaction in a consensus-validated `block` at `height`, updating `store`
/// and advancing `synced_height`.
///
/// Callers are responsible for verifying block header PoW, merkle root, and chain linkage
/// before passing blocks to the scanner.
#[allow(clippy::too_many_arguments)]
pub fn scan_block<S: WalletStore>(
    block: &Block,
    height: u32,
    cover_set_id: u64,
    params: &Params,
    fvk: &FullViewKey,
    ivk: &IncomingViewKey,
    store: &mut S,
) -> Result<ScanReport, WalletError> {
    scan_block_view(block, height, cover_set_id, params, Some(fvk), ivk, store)
}

/// Scans every transaction in a consensus-validated `block` at `height` with an optional
/// [`FullViewKey`] (watch-only).
///
/// When the `parallel` feature is enabled, all Spark coins across every transaction in `block`
/// are identified in parallel via `Coin::identify_batch` while store updates remain deterministic.
#[allow(clippy::too_many_arguments)]
pub fn scan_block_view<S: WalletStore>(
    block: &Block,
    height: u32,
    cover_set_id: u64,
    params: &Params,
    fvk: Option<&FullViewKey>,
    ivk: &IncomingViewKey,
    store: &mut S,
) -> Result<ScanReport, WalletError> {
    let mut total = ScanReport::default();

    // Collect all Spark coins (and decode each Spark spend payload once) across the entire
    // block so `Coin::identify_batch` can scan the whole block in parallel when enabled.
    let mut block_spark_meta: Vec<(usize, firo_hashes::Txid, u32)> = Vec::new();
    let mut block_spark_coins: Vec<Coin> = Vec::new();
    let mut tx_ids = Vec::with_capacity(block.transactions.len());
    let mut spend_tags_by_tx: std::collections::BTreeMap<usize, Vec<SparkPoint>> =
        std::collections::BTreeMap::new();

    for (tx_idx, tx) in block.transactions.iter().enumerate() {
        let txid = tx.txid();
        tx_ids.push(txid);
        let tags = if matches!(tx.tx_type, TxType::Spark | TxType::SparkV2) {
            let decoded = extract_spark_spend_tags(tx, params)?;
            spend_tags_by_tx.insert(tx_idx, decoded);
            spend_tags_by_tx.get(&tx_idx).map(Vec::as_slice)
        } else {
            None
        };
        for (vout, coin) in extract_spark_coins_with_tags(tx, params, tags)? {
            block_spark_meta.push((tx_idx, txid, vout));
            block_spark_coins.push(coin);
        }
    }

    let mut identified_by_tx: std::collections::BTreeMap<
        usize,
        Vec<(usize, firo_spark::IdentifiedCoinData)>,
    > = std::collections::BTreeMap::new();
    if !block_spark_coins.is_empty() {
        for (coin_idx, identified) in Coin::identify_batch(&block_spark_coins, params, ivk) {
            let (tx_idx, _, _) = block_spark_meta[coin_idx];
            identified_by_tx
                .entry(tx_idx)
                .or_default()
                .push((coin_idx, identified));
        }
    }

    // Apply all transparent and Spark state transitions in deterministic transaction order
    // inside a single atomic store batch so file-backed stores flush once per block.
    store.batch(|store| {
        for (tx_idx, tx) in block.transactions.iter().enumerate() {
            let txid = tx_ids[tx_idx];
            let is_coinbase = tx_idx == 0 && tx.is_coinbase();
            let mut report = ScanReport::default();

            for inp in &tx.inputs {
                if !inp.previous_output.is_null() {
                    let was_unspent = store
                        .get_utxo(&inp.previous_output)
                        .is_some_and(|u| !u.spent);
                    if store.mark_utxo_spent(&inp.previous_output, Some(height))? && was_unspent {
                        report.transparent_spent += 1;
                    }
                }
            }

            if fvk.is_some()
                && let Some(tags) = spend_tags_by_tx.get(&tx_idx)
            {
                for tag in tags {
                    let tag_bytes = tag.to_bytes();
                    let newly_spent = store.unspent_spark_tag_count(&tag_bytes);
                    if store.mark_spark_tag_spent(&tag_bytes, Some(height))? {
                        report.spark_spent += newly_spent;
                    }
                }
            }

            for (vout, out) in tx.outputs.iter().enumerate() {
                if !out.value.in_money_range() {
                    continue;
                }
                let pkh = out
                    .script_pubkey
                    .p2pkh_pubkey_hash()
                    .or_else(|| out.script_pubkey.exchange_pubkey_hash());

                if let Some(pkh) = pkh
                    && let Some(tracked) = store.find_address_by_pkh(&pkh)
                {
                    let outpoint = OutPoint::new(txid, vout as u32);
                    let is_new = store.get_utxo(&outpoint).is_none();
                    store.upsert_utxo(TransparentUtxo {
                        outpoint,
                        value: out.value,
                        script_pubkey_bytes: out.script_pubkey.as_bytes().to_vec(),
                        height: Some(height),
                        spent: false,
                        spent_height: None,
                        is_coinbase,
                        derivation: Some((tracked.change, tracked.index)),
                    })?;
                    if is_new {
                        report.transparent_received += 1;
                    }
                }
            }

            if let Some(matches) = identified_by_tx.remove(&tx_idx) {
                for (coin_idx, identified) in matches {
                    let (_, _, vout) = block_spark_meta[coin_idx];
                    let coin = &block_spark_coins[coin_idx];
                    let (serial_bytes, tag_bytes) = if let Some(fvk) = fvk {
                        let recovered = coin.recover(params, fvk, &identified)?;
                        (recovered.s.to_bytes(), recovered.tag.to_bytes().to_vec())
                    } else {
                        ([0u8; 32], Vec::new())
                    };
                    let coin_hash = coin.hash();
                    let is_new = !store.has_spark_coin(&coin_hash);
                    let record = SparkCoinRecord {
                        coin_bytes: serialize(coin),
                        coin_hash,
                        txid,
                        vout,
                        cover_set_id,
                        height: Some(height),
                        diversifier: identified.i,
                        value: identified.v,
                        k_bytes: identified.k.to_bytes(),
                        memo: identified.memo.clone(),
                        serial_bytes,
                        tag_bytes,
                        spent: false,
                        spent_height: None,
                    };
                    store.upsert_spark_coin(record)?;
                    if is_new {
                        report.spark_received += 1;
                    }
                }
            }

            total.merge(&report);
        }

        if height > store.synced_height() {
            store.set_synced_height(height)?;
        }
        Ok(total)
    })
}
