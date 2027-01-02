//! Coin selection and transaction builders for transparent P2PKH, Spark Mint (`OP_SPARKMINT`),
//! and Spark Spend V1/V2 (`OP_SPARKSPEND` + `OP_SPARKSMINT`) transactions.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::bip32::{ChildNumber, ExtendedPrivKey};
use crate::crypto::keys::{PublicKey, SecretKey};
use crate::crypto::sighash::{LegacySighashAllPrecomp, SighashType, legacy_sighash};
use crate::hashes::Uint256;
use crate::primitives::encoding::{Encodable, serialize};
use crate::primitives::{
    Amount, FeeRate, Opcode, OutPoint, ScriptBuf, Transaction, TransparentAddress, TxIn, TxOut,
    TxType,
};
use crate::spark::{
    Coin, CoverSetData, InputCoinData, MintTransaction, MintedCoinData, OutputCoinData, Params,
    SparkAddress, SpendTransaction, SpendTransactionVersion,
};
use rand_core::CryptoRng;

use crate::wallet::error::WalletError;
use crate::wallet::keys::WalletKeyring;
use crate::wallet::store::{CoverSetSnapshot, SparkCoinRecord, TransparentUtxo};

/// Default dust threshold for transparent change outputs (546 satoshis).
pub const DUST_THRESHOLD: Amount = Amount::from_sat(546);

/// Approximate byte size of a single signed P2PKH transaction input.
const ESTIMATED_P2PKH_INPUT_BYTES: usize = 148;
/// Approximate byte size of a single P2PKH transaction output.
const ESTIMATED_P2PKH_OUTPUT_BYTES: usize = 34;
/// Base overhead of a non-witness transaction (version + vin/vout varints + locktime).
const ESTIMATED_TX_OVERHEAD_BYTES: usize = 12;

/// A transparent payment destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparentRecipient {
    /// Destination transparent address (P2PKH, P2SH, or Exchange for transparent txs).
    pub address: TransparentAddress,
    /// Amount to send.
    pub amount: Amount,
}

/// A private Spark payment destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparkRecipient {
    /// Destination Spark address.
    pub address: SparkAddress,
    /// Amount to send.
    pub amount: Amount,
    /// Optional UTF-8 memo (up to `params.memo_bytes`).
    pub memo: String,
}

/// Result of deterministic transparent coin selection.
#[derive(Debug, Clone)]
pub struct CoinSelection {
    /// Selected unspent UTXOs.
    pub selected: Vec<TransparentUtxo>,
    /// Total input value.
    pub total_in: Amount,
    /// Computed transaction fee.
    pub fee: Amount,
    /// Change amount returned to the wallet (`Amount::ZERO` if absorbed into fee as dust).
    pub change: Amount,
}

/// Computes the exact Firo Core `serial_context` for a Spark Mint transaction:
/// concatenation of each input serialized with an empty `script_sig` (no leading CompactSize).
pub fn mint_serial_context(inputs: &[TxIn]) -> Vec<u8> {
    let mut buf = Vec::new();
    for inp in inputs {
        let cleared = TxIn {
            previous_output: inp.previous_output,
            script_sig: ScriptBuf::new(),
            sequence: inp.sequence,
            witness: crate::primitives::Witness::default(),
        };
        let _ = cleared.consensus_encode(&mut buf);
    }
    buf
}

/// Selects unspent non-coinbase transparent UTXOs (largest-first) to cover
/// `target_amount` plus fee at `fee_rate`, given `extra_output_bytes` for non-change outputs.
///
/// Coinbase UTXOs are skipped because maturity cannot be checked without `synced_height`;
/// use [`select_utxos_at_height`] when spending coinbase outputs.
pub fn select_utxos(
    utxos: &[TransparentUtxo],
    target_amount: Amount,
    extra_output_bytes: usize,
    fee_rate: FeeRate,
) -> Result<CoinSelection, WalletError> {
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && !u.is_coinbase && u.value.to_sat() > 0)
        .collect();
    select_utxos_from_candidates(candidates, target_amount, extra_output_bytes, fee_rate)
}

/// Selects unspent transparent UTXOs mature at `synced_height` (largest-first) to cover
/// `target_amount` plus fee at `fee_rate`, given `extra_output_bytes` for non-change outputs.
pub fn select_utxos_at_height(
    utxos: &[TransparentUtxo],
    target_amount: Amount,
    extra_output_bytes: usize,
    fee_rate: FeeRate,
    synced_height: u32,
) -> Result<CoinSelection, WalletError> {
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && u.is_mature(synced_height) && u.value.to_sat() > 0)
        .collect();
    select_utxos_from_candidates(candidates, target_amount, extra_output_bytes, fee_rate)
}

fn select_utxos_from_candidates(
    mut candidates: Vec<&TransparentUtxo>,
    target_amount: Amount,
    extra_output_bytes: usize,
    fee_rate: FeeRate,
) -> Result<CoinSelection, WalletError> {
    candidates.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| a.outpoint.txid.as_bytes().cmp(b.outpoint.txid.as_bytes()))
            .then_with(|| a.outpoint.vout.cmp(&b.outpoint.vout))
    });

    let mut selected: Vec<&TransparentUtxo> = Vec::new();
    let mut total_sat: u64 = 0;
    let target_sat = target_amount.to_sat();

    for utxo in candidates {
        let Some(next_total) = total_sat.checked_add(utxo.value.to_sat()) else {
            return Err(WalletError::InsufficientFunds {
                needed: target_amount,
                available: Amount::from_sat(total_sat),
            });
        };
        total_sat = next_total;
        selected.push(utxo);

        let Some(base_size) = selected
            .len()
            .checked_mul(ESTIMATED_P2PKH_INPUT_BYTES)
            .and_then(|n| n.checked_add(ESTIMATED_TX_OVERHEAD_BYTES))
            .and_then(|n| n.checked_add(extra_output_bytes))
        else {
            return Err(WalletError::InsufficientFunds {
                needed: Amount::from_sat(u64::MAX),
                available: Amount::from_sat(total_sat),
            });
        };
        let fee_with_change = base_size
            .checked_add(ESTIMATED_P2PKH_OUTPUT_BYTES)
            .map_or(u64::MAX, |sz| fee_rate.fee_for_bytes(sz).to_sat());
        let fee_no_change = fee_rate.fee_for_bytes(base_size).to_sat();

        if let Some(req_with_change) = target_sat.checked_add(fee_with_change)
            && total_sat >= req_with_change
        {
            let change_sat = total_sat - req_with_change;
            let selected_owned: Vec<TransparentUtxo> = selected.into_iter().cloned().collect();
            if change_sat >= DUST_THRESHOLD.to_sat() {
                return Ok(CoinSelection {
                    selected: selected_owned,
                    total_in: Amount::from_sat(total_sat),
                    fee: Amount::from_sat(fee_with_change),
                    change: Amount::from_sat(change_sat),
                });
            }
            // Absorb sub-dust change into the fee.
            return Ok(CoinSelection {
                selected: selected_owned,
                total_in: Amount::from_sat(total_sat),
                fee: Amount::from_sat(total_sat - target_sat),
                change: Amount::ZERO,
            });
        } else if let Some(req_no_change) = target_sat.checked_add(fee_no_change)
            && total_sat >= req_no_change
        {
            let selected_owned: Vec<TransparentUtxo> = selected.into_iter().cloned().collect();
            return Ok(CoinSelection {
                selected: selected_owned,
                total_in: Amount::from_sat(total_sat),
                fee: Amount::from_sat(total_sat - target_sat),
                change: Amount::ZERO,
            });
        }
    }

    let needed = Amount::from_sat(
        target_sat.saturating_add(
            selected
                .len()
                .max(1)
                .checked_mul(ESTIMATED_P2PKH_INPUT_BYTES)
                .and_then(|n| n.checked_add(ESTIMATED_TX_OVERHEAD_BYTES))
                .and_then(|n| n.checked_add(extra_output_bytes))
                .map_or(u64::MAX, |sz| fee_rate.fee_for_bytes(sz).to_sat()),
        ),
    );
    Err(WalletError::InsufficientFunds {
        needed,
        available: Amount::from_sat(total_sat),
    })
}

/// Selects confirmed, unspent Spark coins (largest-first) to cover `target_amount`
/// (outputs + fee). Unconfirmed mempool coins (`height: None`) are excluded because they
/// are not yet part of an on-chain anonymity cover set.
pub fn select_spark_coins(
    coins: &[SparkCoinRecord],
    target_amount: Amount,
) -> Result<(Vec<SparkCoinRecord>, Amount), WalletError> {
    let mut candidates: Vec<&SparkCoinRecord> = coins
        .iter()
        .filter(|c| !c.spent && c.height.is_some() && c.value > 0)
        .collect();
    candidates.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| a.txid.as_bytes().cmp(b.txid.as_bytes()))
            .then_with(|| a.vout.cmp(&b.vout))
            .then_with(|| a.coin_hash.as_bytes().cmp(b.coin_hash.as_bytes()))
    });

    let target_sat = target_amount.to_sat();
    let mut selected: Vec<&SparkCoinRecord> = Vec::new();
    let mut total_sat: u64 = 0;

    for coin in candidates {
        let Some(next_total) = total_sat.checked_add(coin.value) else {
            return Err(WalletError::InsufficientFunds {
                needed: target_amount,
                available: Amount::from_sat(total_sat),
            });
        };
        total_sat = next_total;
        selected.push(coin);
        if total_sat >= target_sat {
            let owned: Vec<SparkCoinRecord> = selected.into_iter().cloned().collect();
            return Ok((owned, Amount::from_sat(total_sat)));
        }
    }

    Err(WalletError::InsufficientFunds {
        needed: target_amount,
        available: Amount::from_sat(total_sat),
    })
}

/// Signs all transparent P2PKH inputs of `tx` using the BIP44 keys in `keyring`,
/// memoizing depth-4 branch keys, per-address keypairs, and `SIGHASH_ALL` precomputation
/// (`O(N)` instead of `O(N^2)` for multi-input transactions).
fn sign_p2pkh_inputs(
    tx: &mut Transaction,
    selected: &[TransparentUtxo],
    keyring: &WalletKeyring,
) -> Result<(), WalletError> {
    let mut external_branch: Option<ExtendedPrivKey> = None;
    let mut internal_branch: Option<ExtendedPrivKey> = None;
    let mut key_cache: BTreeMap<(bool, u32), (SecretKey, PublicKey)> = BTreeMap::new();
    let mut precomp = (selected.len() >= 2).then(|| LegacySighashAllPrecomp::new(tx));
    let mut script_sigs = Vec::with_capacity(selected.len());

    for (idx, utxo) in selected.iter().enumerate() {
        let Some((change, addr_index)) = utxo.derivation else {
            return Err(WalletError::UnsupportedScript(format!(
                "missing BIP44 derivation for UTXO {}:{}",
                utxo.outpoint.txid, utxo.outpoint.vout
            )));
        };

        let (sk, pk) = match key_cache.entry((change, addr_index)) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let branch =
                    if change {
                        match &internal_branch {
                            Some(b) => b,
                            None => internal_branch
                                .insert(keyring.derive_transparent_branch_xprv(true)?),
                        }
                    } else {
                        match &external_branch {
                            Some(b) => b,
                            None => external_branch
                                .insert(keyring.derive_transparent_branch_xprv(false)?),
                        }
                    };
                let child = branch.derive_child(ChildNumber::normal(addr_index)?)?;
                let sk = child.secret_key().clone();
                let pk = sk.public_key();
                entry.insert((sk, pk))
            }
        };

        let script_code = utxo.script_pubkey();
        let sighash = if let Some(ref mut p) = precomp {
            p.sighash_all(idx, &script_code)
        } else {
            legacy_sighash(tx, idx, &script_code, SighashType::ALL)
        };
        let sig = sk.sign_digest(sighash.as_bytes());

        let mut sig_with_hashtype = sig.to_der();
        sig_with_hashtype.push(SighashType::ALL.to_u8());

        let mut script_sig = ScriptBuf::new();
        script_sig.push_slice(&sig_with_hashtype);
        script_sig.push_slice(&pk.to_compressed_bytes());
        script_sigs.push(script_sig);
    }
    drop(precomp);
    for (inp, script_sig) in tx.inputs.iter_mut().zip(script_sigs) {
        inp.script_sig = script_sig;
    }
    Ok(())
}

/// Builds and signs a standard transparent P2PKH transaction (`TxType::Normal`).
///
/// Coinbase UTXOs are skipped because maturity cannot be checked without `synced_height`;
/// use [`build_transparent_tx_at_height`] when spending mature coinbase outputs.
pub fn build_transparent_tx(
    keyring: &WalletKeyring,
    utxos: &[TransparentUtxo],
    recipients: &[TransparentRecipient],
    change_address: &TransparentAddress,
    fee_rate: FeeRate,
) -> Result<Transaction, WalletError> {
    if change_address.network() != keyring.network() {
        return Err(WalletError::NetworkMismatch {
            expected: keyring.network(),
            got: change_address.network(),
        });
    }
    if change_address.is_exchange() {
        return Err(WalletError::ExchangeAddressForbidden(*change_address));
    }
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && !u.is_coinbase && u.value.to_sat() > 0)
        .collect();
    build_transparent_tx_from_candidates(keyring, candidates, recipients, fee_rate, || {
        Ok(*change_address)
    })
}

/// Builds and signs a standard transparent P2PKH transaction (`TxType::Normal`), including
/// coinbase UTXOs that are mature at `synced_height`.
pub fn build_transparent_tx_at_height(
    keyring: &WalletKeyring,
    utxos: &[TransparentUtxo],
    recipients: &[TransparentRecipient],
    change_address: &TransparentAddress,
    fee_rate: FeeRate,
    synced_height: u32,
) -> Result<Transaction, WalletError> {
    if change_address.network() != keyring.network() {
        return Err(WalletError::NetworkMismatch {
            expected: keyring.network(),
            got: change_address.network(),
        });
    }
    if change_address.is_exchange() {
        return Err(WalletError::ExchangeAddressForbidden(*change_address));
    }
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && u.is_mature(synced_height) && u.value.to_sat() > 0)
        .collect();
    build_transparent_tx_from_candidates(keyring, candidates, recipients, fee_rate, || {
        Ok(*change_address)
    })
}

pub(crate) fn build_transparent_tx_with_change(
    keyring: &WalletKeyring,
    utxos: &[TransparentUtxo],
    recipients: &[TransparentRecipient],
    fee_rate: FeeRate,
    alloc_change: impl FnOnce() -> Result<TransparentAddress, WalletError>,
) -> Result<Transaction, WalletError> {
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && u.value.to_sat() > 0)
        .collect();
    build_transparent_tx_from_candidates(keyring, candidates, recipients, fee_rate, alloc_change)
}

fn build_transparent_tx_from_candidates(
    keyring: &WalletKeyring,
    candidates: Vec<&TransparentUtxo>,
    recipients: &[TransparentRecipient],
    fee_rate: FeeRate,
    alloc_change: impl FnOnce() -> Result<TransparentAddress, WalletError>,
) -> Result<Transaction, WalletError> {
    if recipients.is_empty() {
        return Err(WalletError::InvalidRecipient(
            "transparent transaction requires at least one recipient".to_string(),
        ));
    }

    let mut target_sat: u64 = 0;
    let mut outputs = Vec::with_capacity(recipients.len() + 1);
    let mut output_bytes: usize = 0;

    for r in recipients {
        if r.address.network() != keyring.network() {
            return Err(WalletError::NetworkMismatch {
                expected: keyring.network(),
                got: r.address.network(),
            });
        }
        if r.amount < DUST_THRESHOLD || !r.amount.in_money_range() {
            return Err(WalletError::InvalidRecipient(
                "transparent recipient amount must be within [DUST_THRESHOLD, MAX_MONEY]"
                    .to_string(),
            ));
        }
        target_sat = target_sat
            .checked_add(r.amount.to_sat())
            .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
            .ok_or_else(|| {
                WalletError::InvalidRecipient("recipient amount overflow".to_string())
            })?;
        let script = r.address.script_pubkey();
        output_bytes += 9 + script.len();
        outputs.push(TxOut::new(r.amount, script));
    }

    let selection = select_utxos_from_candidates(
        candidates,
        Amount::from_sat(target_sat),
        output_bytes,
        fee_rate,
    )?;

    for utxo in &selection.selected {
        if utxo.derivation.is_none() {
            return Err(WalletError::UnsupportedScript(format!(
                "missing BIP44 derivation for UTXO {}:{}",
                utxo.outpoint.txid, utxo.outpoint.vout
            )));
        }
    }

    if selection.change.to_sat() > 0 {
        let change_address = alloc_change()?;
        if change_address.network() != keyring.network() {
            return Err(WalletError::NetworkMismatch {
                expected: keyring.network(),
                got: change_address.network(),
            });
        }
        if change_address.is_exchange() {
            return Err(WalletError::ExchangeAddressForbidden(change_address));
        }
        outputs.push(TxOut::new(selection.change, change_address.script_pubkey()));
    }

    let inputs: Vec<TxIn> = selection
        .selected
        .iter()
        .map(|u| TxIn {
            previous_output: u.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: u32::MAX - 1,
            witness: crate::primitives::Witness::default(),
        })
        .collect();

    let mut tx = Transaction {
        version: 2,
        tx_type: TxType::Normal,
        inputs,
        outputs,
        lock_time: 0,
        extra_payload: Vec::new(),
    };

    sign_p2pkh_inputs(&mut tx, &selection.selected, keyring)?;
    Ok(tx)
}

/// Builds and signs a consensus Spark Mint transaction (`TxType::Normal` with `OP_SPARKMINT`
/// outputs bound via `serial_context` to the selected transparent inputs).
///
/// Coinbase UTXOs are skipped because maturity cannot be checked without `synced_height`;
/// use [`build_spark_mint_tx_at_height_with_rng`] when spending mature coinbase outputs.
pub fn build_spark_mint_tx_with_rng(
    keyring: &WalletKeyring,
    params: &Params,
    utxos: &[TransparentUtxo],
    recipients: &[SparkRecipient],
    change_address: &TransparentAddress,
    fee_rate: FeeRate,
    rng: &mut impl CryptoRng,
) -> Result<(Transaction, MintTransaction), WalletError> {
    if change_address.network() != keyring.network() {
        return Err(WalletError::NetworkMismatch {
            expected: keyring.network(),
            got: change_address.network(),
        });
    }
    if change_address.is_exchange() {
        return Err(WalletError::ExchangeAddressForbidden(*change_address));
    }
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && !u.is_coinbase)
        .collect();
    build_spark_mint_tx_from_candidates(
        keyring,
        params,
        candidates,
        recipients,
        fee_rate,
        rng,
        || Ok(*change_address),
    )
}

/// Builds and signs a consensus Spark Mint transaction (`TxType::Normal` with `OP_SPARKMINT`
/// outputs), including coinbase UTXOs that are mature at `synced_height`.
#[allow(clippy::too_many_arguments)]
pub fn build_spark_mint_tx_at_height_with_rng(
    keyring: &WalletKeyring,
    params: &Params,
    utxos: &[TransparentUtxo],
    recipients: &[SparkRecipient],
    change_address: &TransparentAddress,
    fee_rate: FeeRate,
    synced_height: u32,
    rng: &mut impl CryptoRng,
) -> Result<(Transaction, MintTransaction), WalletError> {
    if change_address.network() != keyring.network() {
        return Err(WalletError::NetworkMismatch {
            expected: keyring.network(),
            got: change_address.network(),
        });
    }
    if change_address.is_exchange() {
        return Err(WalletError::ExchangeAddressForbidden(*change_address));
    }
    let candidates: Vec<&TransparentUtxo> = utxos
        .iter()
        .filter(|u| !u.spent && u.is_mature(synced_height))
        .collect();
    build_spark_mint_tx_from_candidates(
        keyring,
        params,
        candidates,
        recipients,
        fee_rate,
        rng,
        || Ok(*change_address),
    )
}

pub(crate) fn build_spark_mint_tx_with_change(
    keyring: &WalletKeyring,
    params: &Params,
    utxos: &[TransparentUtxo],
    recipients: &[SparkRecipient],
    fee_rate: FeeRate,
    rng: &mut impl CryptoRng,
    alloc_change: impl FnOnce() -> Result<TransparentAddress, WalletError>,
) -> Result<(Transaction, MintTransaction), WalletError> {
    let candidates: Vec<&TransparentUtxo> = utxos.iter().filter(|u| !u.spent).collect();
    build_spark_mint_tx_from_candidates(
        keyring,
        params,
        candidates,
        recipients,
        fee_rate,
        rng,
        alloc_change,
    )
}

fn build_spark_mint_tx_from_candidates(
    keyring: &WalletKeyring,
    params: &Params,
    candidates: Vec<&TransparentUtxo>,
    recipients: &[SparkRecipient],
    fee_rate: FeeRate,
    rng: &mut impl CryptoRng,
    alloc_change: impl FnOnce() -> Result<TransparentAddress, WalletError>,
) -> Result<(Transaction, MintTransaction), WalletError> {
    if recipients.is_empty() {
        return Err(WalletError::InvalidRecipient(
            "Spark mint transaction requires at least one recipient".to_string(),
        ));
    }

    let mut target_sat: u64 = 0;
    let mut mint_data = Vec::with_capacity(recipients.len());
    for r in recipients {
        if r.amount.to_sat() == 0 || !r.amount.in_money_range() {
            return Err(WalletError::InvalidRecipient(
                "Spark mint amount must be within (0, MAX_MONEY]".to_string(),
            ));
        }
        if r.memo.len() > params.memo_bytes {
            return Err(WalletError::InvalidRecipient(format!(
                "Spark memo length {} exceeds max {}",
                r.memo.len(),
                params.memo_bytes
            )));
        }
        target_sat = target_sat
            .checked_add(r.amount.to_sat())
            .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
            .ok_or_else(|| WalletError::InvalidRecipient("mint amount overflow".to_string()))?;
        mint_data.push(MintedCoinData {
            address: r.address,
            v: r.amount.to_sat(),
            memo: r.memo.clone(),
        });
    }

    // Exact serialized size of each OP_SPARKMINT TxOut derived from `params.memo_bytes`
    // (1B coin_type + 3*34B points + ciphertext_len + 17B tag + 33B commit + 8B v + 1B OP_SPARKMINT
    // + 11B TxOut framing, plus 66B aggregated Schnorr proof on output 0).
    let per_mint_out_bytes = 173 + Coin::expected_mint_ciphertext_len(params.memo_bytes);
    let estimated_mint_output_bytes = recipients
        .len()
        .saturating_mul(per_mint_out_bytes)
        .saturating_add(70);
    let selection = select_utxos_from_candidates(
        candidates,
        Amount::from_sat(target_sat),
        estimated_mint_output_bytes,
        fee_rate,
    )?;

    for utxo in &selection.selected {
        if utxo.derivation.is_none() {
            return Err(WalletError::UnsupportedScript(format!(
                "missing BIP44 derivation for UTXO {}:{}",
                utxo.outpoint.txid, utxo.outpoint.vout
            )));
        }
    }

    let inputs: Vec<TxIn> = selection
        .selected
        .iter()
        .map(|u| TxIn {
            previous_output: u.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: u32::MAX - 1,
            witness: crate::primitives::Witness::default(),
        })
        .collect();

    // Exact Firo Core serial_context: concatenated unsigned TxIns.
    let serial_context = mint_serial_context(&inputs);
    let mint_tx = MintTransaction::new(params, &mint_data, &serial_context, rng)?;
    if !mint_tx.verify(params)? {
        return Err(WalletError::Spark(crate::spark::SparkError::InvalidProof(
            "Spark mint Schnorr proof verification failed",
        )));
    }

    let streams = mint_tx.serialize_coin_streams();
    let mut outputs = Vec::with_capacity(streams.len() + 1);
    for (stream, r) in streams.into_iter().zip(recipients.iter()) {
        let mut script_bytes = Vec::with_capacity(1 + stream.len());
        script_bytes.push(Opcode::OP_SPARKMINT.to_u8());
        script_bytes.extend_from_slice(&stream);
        outputs.push(TxOut::new(r.amount, ScriptBuf::from_bytes(script_bytes)));
    }
    if selection.change.to_sat() > 0 {
        let change_address = alloc_change()?;
        if change_address.network() != keyring.network() {
            return Err(WalletError::NetworkMismatch {
                expected: keyring.network(),
                got: change_address.network(),
            });
        }
        if change_address.is_exchange() {
            return Err(WalletError::ExchangeAddressForbidden(change_address));
        }
        outputs.push(TxOut::new(selection.change, change_address.script_pubkey()));
    }

    let mut tx = Transaction {
        version: 2,
        tx_type: TxType::Normal,
        inputs,
        outputs,
        lock_time: 0,
        extra_payload: Vec::new(),
    };

    sign_p2pkh_inputs(&mut tx, &selection.selected, keyring)?;
    Ok((tx, mint_tx))
}

/// Builds and proves a consensus Spark Spend transaction (`TxType::Spark` for V1 or
/// `TxType::SparkV2` for V2), enforcing the Exchange-address safety guardrail.
///
/// Any unspent input remainder (`sum(inputs) - sum(outputs) - fee`) is returned as a private
/// Spark change output to `keyring.spark_change_address()` (diversifier `0x270F`). If there
/// are no explicit private recipients and zero remainder, a zero-value Spark change output is
/// appended so V2 Bulletproofs+ range proofs remain structurally valid.
#[allow(clippy::too_many_arguments)]
pub fn build_spark_spend_tx_with_rng(
    keyring: &WalletKeyring,
    params: &Params,
    spark_coins: &[SparkCoinRecord],
    cover_set_lookup: &dyn Fn(u64) -> Option<CoverSetSnapshot>,
    transparent_outputs: &[TransparentRecipient],
    private_outputs: &[SparkRecipient],
    fee: Amount,
    version: SpendTransactionVersion,
    rng: &mut impl CryptoRng,
) -> Result<(Transaction, SpendTransaction), WalletError> {
    if transparent_outputs.is_empty() && private_outputs.is_empty() {
        return Err(WalletError::InvalidRecipient(
            "Spark spend requires at least one transparent or private recipient".to_string(),
        ));
    }
    if !fee.in_money_range() {
        return Err(WalletError::InvalidRecipient(
            "Spark spend fee exceeds MAX_MONEY".to_string(),
        ));
    }

    // Hard compliance guardrail: NEVER allow a Spark spend to pay an Exchange address.
    let mut transparent_out_sat: u64 = 0;
    let mut tx_outputs = Vec::new();
    for r in transparent_outputs {
        if r.address.network() != keyring.network() {
            return Err(WalletError::NetworkMismatch {
                expected: keyring.network(),
                got: r.address.network(),
            });
        }
        if r.address.is_exchange() {
            return Err(WalletError::ExchangeAddressForbidden(r.address));
        }
        if r.amount < DUST_THRESHOLD || !r.amount.in_money_range() {
            return Err(WalletError::InvalidRecipient(
                "transparent output amount must be within [DUST_THRESHOLD, MAX_MONEY]".to_string(),
            ));
        }
        transparent_out_sat = transparent_out_sat
            .checked_add(r.amount.to_sat())
            .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
            .ok_or_else(|| {
                WalletError::InvalidRecipient("transparent output overflow".to_string())
            })?;
        tx_outputs.push(TxOut::new(r.amount, r.address.script_pubkey()));
    }

    let mut private_out_sat: u64 = 0;
    let mut priv_output_data = Vec::with_capacity(private_outputs.len() + 1);
    for r in private_outputs {
        if r.amount.to_sat() == 0 || !r.amount.in_money_range() {
            return Err(WalletError::InvalidRecipient(
                "private Spark output amount must be within (0, MAX_MONEY]".to_string(),
            ));
        }
        if r.memo.len() > params.memo_bytes {
            return Err(WalletError::InvalidRecipient(format!(
                "Spark memo length {} exceeds max {}",
                r.memo.len(),
                params.memo_bytes
            )));
        }
        private_out_sat = private_out_sat
            .checked_add(r.amount.to_sat())
            .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
            .ok_or_else(|| WalletError::InvalidRecipient("private output overflow".to_string()))?;
        priv_output_data.push(OutputCoinData {
            address: r.address,
            v: r.amount.to_sat(),
            memo: r.memo.clone(),
        });
    }

    let total_needed_sat = transparent_out_sat
        .checked_add(private_out_sat)
        .and_then(|v| v.checked_add(fee.to_sat()))
        .filter(|&sum| sum <= crate::primitives::MAX_MONEY)
        .ok_or_else(|| WalletError::InvalidRecipient("spend total overflow".to_string()))?;

    let (selected, total_in) = match version {
        SpendTransactionVersion::V1 => {
            // Post-activation Firo consensus restricts V1 Spark spends to a single input (w == 1),
            // and only confirmed coins belong to a finalized anonymity cover set.
            let largest = spark_coins
                .iter()
                .filter(|c| !c.spent && c.height.is_some() && c.value > 0)
                .max_by(|a, b| {
                    a.value
                        .cmp(&b.value)
                        .then_with(|| b.txid.as_bytes().cmp(a.txid.as_bytes()))
                        .then_with(|| b.vout.cmp(&a.vout))
                        .then_with(|| b.coin_hash.as_bytes().cmp(a.coin_hash.as_bytes()))
                });
            match largest {
                Some(coin) if coin.value >= total_needed_sat => {
                    (vec![coin.clone()], Amount::from_sat(coin.value))
                }
                Some(largest) => {
                    return Err(WalletError::InsufficientFunds {
                        needed: Amount::from_sat(total_needed_sat),
                        available: Amount::from_sat(largest.value),
                    });
                }
                None => {
                    return Err(WalletError::InsufficientFunds {
                        needed: Amount::from_sat(total_needed_sat),
                        available: Amount::ZERO,
                    });
                }
            }
        }
        SpendTransactionVersion::V2 => {
            let (sel, total) = select_spark_coins(spark_coins, Amount::from_sat(total_needed_sat))?;
            if sel.len() > crate::spark::MAX_CHAUM_V2_INPUTS {
                return Err(WalletError::Spark(
                    crate::spark::SparkError::InvalidTransaction(
                        "selected Spark inputs exceed MAX_CHAUM_V2_INPUTS",
                    ),
                ));
            }
            (sel, total)
        }
    };
    let change_sat = total_in.to_sat() - total_needed_sat;

    // Add Spark change output when change > 0, or a 0-value output when no private outputs exist
    // (Bulletproofs+ and V2 require at least 1 private output coin).
    if change_sat > 0 || priv_output_data.is_empty() {
        priv_output_data.push(OutputCoinData {
            address: keyring.spark_change_address()?,
            v: change_sat,
            memo: String::new(),
        });
    }
    let max_priv_outputs = match version {
        SpendTransactionVersion::V1 => params.max_m_range,
        SpendTransactionVersion::V2 => params.max_m_range.min(crate::spark::MAX_SPARK_V2_OUTPUTS),
    };
    if priv_output_data.len() > max_priv_outputs {
        return Err(WalletError::InvalidRecipient(format!(
            "Spark spend output count {} (including change) exceeds maximum {}",
            priv_output_data.len(),
            max_priv_outputs
        )));
    }

    // Construct the pre-proof consensus transaction shell to compute `sig = tx.txid()`.
    let tx_type = match version {
        SpendTransactionVersion::V1 => TxType::Spark,
        SpendTransactionVersion::V2 => TxType::SparkV2,
    };
    let mut tx = Transaction {
        version: 3,
        tx_type,
        inputs: vec![TxIn::new(
            OutPoint::NULL,
            ScriptBuf::from_bytes(vec![Opcode::OP_SPARKSPEND.to_u8()]),
        )],
        outputs: tx_outputs,
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let tx_sig_hash = tx.txid();

    // Gather cover sets referenced by selected coins and locate each coin's index.
    let mut referenced_ids = BTreeSet::new();
    for c in &selected {
        referenced_ids.insert(c.cover_set_id);
    }

    let mut cover_sets: BTreeMap<u64, Vec<Coin>> = BTreeMap::new();
    let mut cover_set_data: BTreeMap<u64, CoverSetData> = BTreeMap::new();
    let mut block_hashes: BTreeMap<u64, Uint256> = BTreeMap::new();
    let mut found_indices: Vec<Option<usize>> = vec![None; selected.len()];

    for set_id in referenced_ids {
        let snapshot = cover_set_lookup(set_id).ok_or(WalletError::MissingCoverSet(set_id))?;
        if snapshot.coin_bytes.len() < 2 {
            return Err(WalletError::CoverSetTooSmall {
                cover_set_id: set_id,
                size: snapshot.coin_bytes.len(),
            });
        }
        // Fast path: match selected coins against raw serialized cover-set bytes before
        // falling back to projective curve point equality.
        let mut unmatched_slots: Vec<usize> = Vec::new();
        for (slot, rec) in selected.iter().enumerate() {
            if rec.cover_set_id == set_id {
                if let Some(idx) = snapshot
                    .coin_bytes
                    .iter()
                    .position(|raw| raw == &rec.coin_bytes)
                {
                    found_indices[slot] = Some(idx);
                } else {
                    unmatched_slots.push(slot);
                }
            }
        }

        let coins = snapshot.decode_coins(params.memo_bytes)?;
        if !unmatched_slots.is_empty() {
            let mut targets: Vec<(usize, Coin)> = Vec::with_capacity(unmatched_slots.len());
            for slot in unmatched_slots {
                targets.push((slot, selected[slot].decode_coin(params.memo_bytes)?));
            }
            let mut remaining = targets.len();
            for (idx, set_coin) in coins.iter().enumerate() {
                for (slot, target_coin) in &targets {
                    if found_indices[*slot].is_none() && set_coin == target_coin {
                        found_indices[*slot] = Some(idx);
                        remaining -= 1;
                    }
                }
                if remaining == 0 {
                    break;
                }
            }
            if remaining > 0 {
                return Err(WalletError::CoinNotInCoverSet {
                    cover_set_id: set_id,
                });
            }
        }

        // Exact Firo Core cover_set_representation = setHash || tx_sig_hash
        let mut rep = Vec::with_capacity(64);
        rep.extend_from_slice(&snapshot.set_hash);
        rep.extend_from_slice(tx_sig_hash.as_bytes());

        cover_set_data.insert(
            set_id,
            CoverSetData {
                cover_set_size: coins.len(),
                cover_set_representation: rep,
            },
        );
        cover_sets.insert(set_id, coins);
        block_hashes.insert(set_id, Uint256::from_bytes(*snapshot.block_hash.as_bytes()));
    }

    let mut input_data = Vec::with_capacity(selected.len());
    for (rec, idx_opt) in selected.iter().zip(found_indices) {
        let index = idx_opt.ok_or(WalletError::CoinNotInCoverSet {
            cover_set_id: rec.cover_set_id,
        })?;
        input_data.push(InputCoinData {
            cover_set_id: rec.cover_set_id,
            index,
            s: rec.serial_scalar()?,
            tag: rec.tag_point()?,
            v: rec.value,
            k: rec.k_scalar()?,
        });
    }

    let spend_tx = if core::ptr::eq(params, keyring.spark_params()) {
        SpendTransaction::prove_prepared(
            keyring.spark_prepared_params(),
            keyring.spark_full_view_key(),
            keyring.spark_spend_key(),
            &input_data,
            &cover_set_data,
            &cover_sets,
            fee.to_sat(),
            transparent_out_sat,
            &priv_output_data,
            version,
            Uint256::ZERO,
            block_hashes,
            rng,
        )?
    } else {
        SpendTransaction::prove(
            params,
            keyring.spark_full_view_key(),
            keyring.spark_spend_key(),
            &input_data,
            &cover_set_data,
            &cover_sets,
            fee.to_sat(),
            transparent_out_sat,
            &priv_output_data,
            version,
            Uint256::ZERO,
            block_hashes,
            rng,
        )?
    };

    // Serialize spend proof payload into `tx.extra_payload` and append `OP_SPARKSMINT` outputs.
    let mut payload_buf = Vec::new();
    spend_tx.encode_payload(&mut payload_buf)?;
    tx.extra_payload = payload_buf;
    for out_coin in &spend_tx.out_coins {
        let coin_bytes = serialize(out_coin);
        let mut script_bytes = Vec::with_capacity(1 + coin_bytes.len());
        script_bytes.push(Opcode::OP_SPARKSMINT.to_u8());
        script_bytes.extend_from_slice(&coin_bytes);
        tx.outputs.push(TxOut::new(
            Amount::ZERO,
            ScriptBuf::from_bytes(script_bytes),
        ));
    }

    Ok((tx, spend_tx))
}
