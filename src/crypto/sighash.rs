//! Firo transaction signature hash (sighash) computation.
//!
//! Matches `SignatureHash` and `CTransactionSignatureSerializer` in
//! `src/script/interpreter.cpp` of `firoorg/firo`, including v3 special
//! transaction `extra_payload` hashing.

use alloc::vec::Vec;

use crate::hashes::{Sha256d, Sha256dEngine, Uint256};
use crate::primitives::encoding::{CompactSize, Encodable, EncodeError, Write, encode_bytes};
use crate::primitives::{Amount, Opcode, ScriptBuf, Transaction, TxOut};

/// Standard Bitcoin/Firo ECDSA sighash flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SighashType(pub u32);

impl SighashType {
    /// Sign all inputs and all outputs (`0x01`).
    pub const ALL: Self = Self(0x01);
    /// Sign all inputs and no outputs (`0x02`).
    pub const NONE: Self = Self(0x02);
    /// Sign all inputs and only the output at the same index (`0x03`).
    pub const SINGLE: Self = Self(0x03);
    /// Modifier flag: sign only the current input (`0x80`).
    pub const ANYONECANPAY: u32 = 0x80;

    /// `SIGHASH_ALL | SIGHASH_ANYONECANPAY` (`0x81`).
    pub const ALL_ANYONECANPAY: Self = Self(0x01 | Self::ANYONECANPAY);
    /// `SIGHASH_NONE | SIGHASH_ANYONECANPAY` (`0x82`).
    pub const NONE_ANYONECANPAY: Self = Self(0x02 | Self::ANYONECANPAY);
    /// `SIGHASH_SINGLE | SIGHASH_ANYONECANPAY` (`0x83`).
    pub const SINGLE_ANYONECANPAY: Self = Self(0x03 | Self::ANYONECANPAY);

    /// Returns the base sighash mode (`self.0 & 0x1f`).
    #[inline]
    pub const fn base_type(self) -> u32 {
        self.0 & 0x1f
    }

    /// Returns `true` if `SIGHASH_ANYONECANPAY` is set.
    #[inline]
    pub const fn anyone_can_pay(self) -> bool {
        (self.0 & Self::ANYONECANPAY) != 0
    }

    /// Returns the single trailing sighash byte appended to a DER signature in `scriptSig`.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        self.0 as u8
    }
}

/// 1 KiB rolling stack-buffered `SHA256d` writer that coalesces dozens of small
/// integer/hash fields before calling `Sha256::update`.
struct StackSha256d {
    buf: [u8; 1024],
    len: usize,
    eng: Option<Sha256dEngine>,
}

impl StackSha256d {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0u8; 1024],
            len: 0,
            eng: None,
        }
    }

    #[inline]
    fn input(&mut self, bytes: &[u8]) {
        if self.len + bytes.len() <= self.buf.len() {
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            return;
        }
        let eng = self.eng.get_or_insert_with(Sha256dEngine::new);
        if self.len > 0 {
            eng.input(&self.buf[..self.len]);
            self.len = 0;
        }
        if bytes.len() >= self.buf.len() {
            eng.input(bytes);
        } else {
            self.buf[..bytes.len()].copy_from_slice(bytes);
            self.len = bytes.len();
        }
    }

    #[inline]
    fn finalize(mut self) -> Sha256d {
        if let Some(mut eng) = self.eng.take() {
            if self.len > 0 {
                eng.input(&self.buf[..self.len]);
            }
            eng.finalize()
        } else {
            let mut eng = Sha256dEngine::new();
            eng.input(&self.buf[..self.len]);
            eng.finalize()
        }
    }
}

impl Write for StackSha256d {
    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> Result<(), EncodeError> {
        self.input(buf);
        Ok(())
    }
}

/// Visits every contiguous non-`OP_CODESEPARATOR` slice of `script` in order,
/// preserving exact pushdata boundaries (including truncated or oversized pushdata).
fn for_each_non_separator_chunk(script: &[u8], mut emit: impl FnMut(&[u8])) {
    let sep = Opcode::OP_CODESEPARATOR.to_u8();
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    while i < script.len() {
        let op = script[i];
        if op == sep {
            if i > chunk_start {
                emit(&script[chunk_start..i]);
            }
            i += 1;
            chunk_start = i;
            continue;
        }
        i += 1;
        let push_len: usize = match op {
            1..=75 => op as usize,
            0x4c => {
                if i >= script.len() {
                    break;
                }
                let n = script[i] as usize;
                i += 1;
                n
            }
            0x4d => {
                if i + 2 > script.len() {
                    break;
                }
                let n = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                i += 2;
                n
            }
            0x4e => {
                if i + 4 > script.len() {
                    break;
                }
                let n = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                i += 4;
                n
            }
            _ => 0,
        };
        i = i.saturating_add(push_len).min(script.len());
    }
    if chunk_start < script.len() {
        emit(&script[chunk_start..]);
    }
}

/// Writes `CompactSize(cleaned_len) || cleaned_script` directly into `writer`
/// with zero heap allocations, skipping all `OP_CODESEPARATOR` opcodes.
fn write_script_code_no_separators<W: Write + ?Sized>(script: &[u8], writer: &mut W) {
    if !script.contains(&Opcode::OP_CODESEPARATOR.to_u8()) {
        let _ = encode_bytes(script, writer);
        return;
    }
    let mut cleaned_len = 0usize;
    for_each_non_separator_chunk(script, |chunk| {
        cleaned_len += chunk.len();
    });
    let _ = CompactSize(cleaned_len as u64).consensus_encode(writer);
    for_each_non_separator_chunk(script, |chunk| {
        let _ = writer.write_all(chunk);
    });
}

/// Precomputed BIP143 transaction digests (`PrecomputedTransactionData`) that
/// eliminate `O(N^2)` hashing when computing [`segwit_v0_sighash_precomputed`]
/// across multiple inputs of the same transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrecomputedTransactionData {
    /// `SHA256d` of all input [`OutPoint`](crate::primitives::OutPoint)s.
    pub hash_prevouts: Uint256,
    /// `SHA256d` of all input `sequence` values.
    pub hash_sequence: Uint256,
    /// `SHA256d` of all serialized [`TxOut`]s.
    pub hash_outputs: Uint256,
}

impl PrecomputedTransactionData {
    /// Precomputes the reusable BIP143 digests for `tx`.
    pub fn new(tx: &Transaction) -> Self {
        Self {
            hash_prevouts: prevouts_hash(tx),
            hash_sequence: sequence_hash(tx),
            hash_outputs: outputs_hash(tx),
        }
    }
}

fn prevouts_hash(tx: &Transaction) -> Uint256 {
    let mut eng = StackSha256d::new();
    for inp in &tx.inputs {
        let _ = inp.previous_output.consensus_encode(&mut eng);
    }
    Uint256::from(eng.finalize())
}

fn sequence_hash(tx: &Transaction) -> Uint256 {
    let mut eng = StackSha256d::new();
    for inp in &tx.inputs {
        let _ = inp.sequence.consensus_encode(&mut eng);
    }
    Uint256::from(eng.finalize())
}

fn outputs_hash(tx: &Transaction) -> Uint256 {
    let mut eng = StackSha256d::new();
    for out in &tx.outputs {
        let _ = out.consensus_encode(&mut eng);
    }
    Uint256::from(eng.finalize())
}

/// Incremental rolling precomputation for legacy `SIGHASH_ALL` (`0x01`) across
/// ascending inputs of a multi-input transaction, avoiding `O(N^2)` re-encoding
/// of input prefixes and serialized outputs.
#[derive(Clone)]
pub struct LegacySighashAllPrecomp<'a> {
    tx: &'a Transaction,
    prefix_eng: Sha256dEngine,
    prefix_idx: usize,
    empty_inputs_flat: Vec<u8>,
    tail_bytes: Vec<u8>,
}

impl<'a> LegacySighashAllPrecomp<'a> {
    /// Initializes rolling `SIGHASH_ALL` precomputation for `tx`.
    pub fn new(tx: &'a Transaction) -> Self {
        let mut prefix_eng = Sha256dEngine::new();
        let _ = tx.packed_version().consensus_encode(&mut prefix_eng);
        let _ = CompactSize(tx.inputs.len() as u64).consensus_encode(&mut prefix_eng);

        let mut empty_inputs_flat = Vec::with_capacity(tx.inputs.len().saturating_mul(41));
        for inp in &tx.inputs {
            let _ = inp.previous_output.consensus_encode(&mut empty_inputs_flat);
            empty_inputs_flat.push(0u8); // CompactSize(0)
            let _ = inp.sequence.consensus_encode(&mut empty_inputs_flat);
        }

        let mut tail_bytes = Vec::with_capacity(
            tx.outputs
                .len()
                .saturating_mul(40)
                .saturating_add(tx.extra_payload.len())
                .saturating_add(16),
        );
        let _ = CompactSize(tx.outputs.len() as u64).consensus_encode(&mut tail_bytes);
        for out in &tx.outputs {
            let _ = out.consensus_encode(&mut tail_bytes);
        }
        let _ = tx.lock_time.consensus_encode(&mut tail_bytes);
        if tx.has_extra_payload() {
            let _ = encode_bytes(&tx.extra_payload, &mut tail_bytes);
        }
        let _ = SighashType::ALL.0.consensus_encode(&mut tail_bytes);

        Self {
            tx,
            prefix_eng,
            prefix_idx: 0,
            empty_inputs_flat,
            tail_bytes,
        }
    }

    /// Computes the legacy `SIGHASH_ALL` digest for `input_index`.
    ///
    /// Returns the Bitcoin/Firo sentinel `0100...00` when `input_index >= tx.inputs.len()`.
    pub fn sighash_all(&mut self, input_index: usize, script_code: &ScriptBuf) -> Sha256d {
        if input_index >= self.tx.inputs.len() {
            let mut one = [0u8; 32];
            one[0] = 1;
            return Sha256d::from_bytes(one);
        }
        let mut eng = if input_index >= self.prefix_idx {
            let start_byte = self.prefix_idx * 41;
            let end_byte = input_index * 41;
            if end_byte > start_byte {
                self.prefix_eng
                    .input(&self.empty_inputs_flat[start_byte..end_byte]);
            }
            self.prefix_idx = input_index;
            self.prefix_eng.clone()
        } else {
            let mut fresh = Sha256dEngine::new();
            let _ = self.tx.packed_version().consensus_encode(&mut fresh);
            let _ = CompactSize(self.tx.inputs.len() as u64).consensus_encode(&mut fresh);
            fresh.input(&self.empty_inputs_flat[..input_index * 41]);
            fresh
        };

        let txin = &self.tx.inputs[input_index];
        let _ = txin.previous_output.consensus_encode(&mut eng);
        write_script_code_no_separators(script_code.as_bytes(), &mut eng);
        let _ = txin.sequence.consensus_encode(&mut eng);
        let suffix_start = (input_index + 1) * 41;
        if suffix_start < self.empty_inputs_flat.len() {
            eng.input(&self.empty_inputs_flat[suffix_start..]);
        }
        eng.input(&self.tail_bytes);
        eng.finalize()
    }
}

/// Computes the legacy transaction sighash (`SIGVERSION_BASE`), including Firo's
/// packed 32-bit `version | (tx_type << 16)` and v3 `extra_payload`.
///
/// Mirrors Firo Core's quirk: if `input_index >= tx.inputs.len()` or
/// `SIGHASH_SINGLE` with `input_index >= tx.outputs.len()`, returns the
/// 256-bit integer `1` (`0100...00` in little-endian).
pub fn legacy_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &ScriptBuf,
    sighash_type: SighashType,
) -> Sha256d {
    let mut one = [0u8; 32];
    one[0] = 1;
    let one_hash = Sha256d::from_bytes(one);

    if input_index >= tx.inputs.len() {
        return one_hash;
    }
    let hash_none = sighash_type.base_type() == SighashType::NONE.0;
    let hash_single = sighash_type.base_type() == SighashType::SINGLE.0;
    let anyone_can_pay = sighash_type.anyone_can_pay();

    if hash_single && input_index >= tx.outputs.len() {
        return one_hash;
    }

    let mut engine = StackSha256d::new();

    // 1. Packed version | (type << 16)
    let _ = tx.packed_version().consensus_encode(&mut engine);

    // 2. Inputs
    let num_inputs = if anyone_can_pay { 1 } else { tx.inputs.len() };
    let _ = CompactSize(num_inputs as u64).consensus_encode(&mut engine);
    for i in 0..num_inputs {
        let actual_idx = if anyone_can_pay { input_index } else { i };
        let txin = &tx.inputs[actual_idx];
        let _ = txin.previous_output.consensus_encode(&mut engine);
        if actual_idx == input_index {
            write_script_code_no_separators(script_code.as_bytes(), &mut engine);
        } else {
            let _ = CompactSize(0).consensus_encode(&mut engine);
        }
        if actual_idx != input_index && (hash_single || hash_none) {
            let _ = 0u32.consensus_encode(&mut engine);
        } else {
            let _ = txin.sequence.consensus_encode(&mut engine);
        }
    }

    // 3. Outputs
    let num_outputs = if hash_none {
        0
    } else if hash_single {
        input_index + 1
    } else {
        tx.outputs.len()
    };
    let _ = CompactSize(num_outputs as u64).consensus_encode(&mut engine);
    let blank = TxOut::new(Amount::from_sat(u64::MAX), ScriptBuf::new());
    for (i, output) in tx.outputs.iter().enumerate().take(num_outputs) {
        if hash_single && i != input_index {
            // Blank output: nValue = -1 (0xffff_ffff_ffff_ffff), empty script
            let _ = blank.consensus_encode(&mut engine);
        } else {
            let _ = output.consensus_encode(&mut engine);
        }
    }

    // 4. Lock time
    let _ = tx.lock_time.consensus_encode(&mut engine);

    // 5. Firo v3 special transaction extra payload
    if tx.has_extra_payload() {
        let _ = encode_bytes(&tx.extra_payload, &mut engine);
    }

    // 6. 4-byte little-endian sighash type
    let _ = sighash_type.0.consensus_encode(&mut engine);

    engine.finalize()
}

/// Computes the BIP143 SegWit v0 sighash (`SIGVERSION_WITNESS_V0`).
pub fn segwit_v0_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &ScriptBuf,
    amount: Amount,
    sighash_type: SighashType,
) -> Sha256d {
    segwit_v0_sighash_precomputed(tx, input_index, script_code, amount, sighash_type, None)
}

/// Computes the BIP143 SegWit v0 sighash (`SIGVERSION_WITNESS_V0`), reusing
/// precomputed transaction digests when `cache` is provided.
pub fn segwit_v0_sighash_precomputed(
    tx: &Transaction,
    input_index: usize,
    script_code: &ScriptBuf,
    amount: Amount,
    sighash_type: SighashType,
    cache: Option<&PrecomputedTransactionData>,
) -> Sha256d {
    if input_index >= tx.inputs.len() {
        let mut one = [0u8; 32];
        one[0] = 1;
        return Sha256d::from_bytes(one);
    }
    let hash_none = sighash_type.base_type() == SighashType::NONE.0;
    let hash_single = sighash_type.base_type() == SighashType::SINGLE.0;
    let anyone_can_pay = sighash_type.anyone_can_pay();

    let hash_prevouts = if anyone_can_pay {
        Uint256::ZERO
    } else {
        cache.map_or_else(|| prevouts_hash(tx), |c| c.hash_prevouts)
    };

    let hash_sequence = if !anyone_can_pay && !hash_single && !hash_none {
        cache.map_or_else(|| sequence_hash(tx), |c| c.hash_sequence)
    } else {
        Uint256::ZERO
    };

    let hash_outputs = if !hash_single && !hash_none {
        cache.map_or_else(|| outputs_hash(tx), |c| c.hash_outputs)
    } else if hash_single && input_index < tx.outputs.len() {
        let mut e = StackSha256d::new();
        let _ = tx.outputs[input_index].consensus_encode(&mut e);
        Uint256::from(e.finalize())
    } else {
        Uint256::ZERO
    };

    let txin = &tx.inputs[input_index];
    let mut engine = StackSha256d::new();
    // Firo Core `SignatureHash` (`SIGVERSION_WITNESS_V0`, `src/script/interpreter.cpp:1219`)
    // hashes unpacked `txTo.nVersion` (`int32_t`) without `nType << 16`.
    let _ = i32::from(tx.version).consensus_encode(&mut engine);
    let _ = hash_prevouts.consensus_encode(&mut engine);
    let _ = hash_sequence.consensus_encode(&mut engine);
    let _ = txin.previous_output.consensus_encode(&mut engine);
    let _ = script_code.consensus_encode(&mut engine);
    let _ = amount.consensus_encode(&mut engine);
    let _ = txin.sequence.consensus_encode(&mut engine);
    let _ = hash_outputs.consensus_encode(&mut engine);
    let _ = tx.lock_time.consensus_encode(&mut engine);
    let _ = sighash_type.0.consensus_encode(&mut engine);
    engine.finalize()
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use crate::hashes::{PubkeyHash, Txid};
    use crate::primitives::{OutPoint, TxIn, TxType};

    use super::*;

    fn strip_code_separators_for_test(script: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(script.len());
        for_each_non_separator_chunk(script, |chunk| out.extend_from_slice(chunk));
        out
    }

    #[test]
    fn legacy_sighash_commits_to_v3_extra_payload() {
        let script = ScriptBuf::new_p2pkh(&PubkeyHash::from_bytes([0x22; 20]));
        let mut tx1 = Transaction {
            version: Transaction::SPECIAL_VERSION,
            tx_type: TxType::ProviderRegister,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([0x11; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: vec![TxOut::new(Amount::ONE_FIRO, script.clone())],
            lock_time: 0,
            extra_payload: vec![1, 2, 3],
        };
        let h1 = legacy_sighash(&tx1, 0, &script, SighashType::ALL);
        tx1.extra_payload.push(4);
        let h2 = legacy_sighash(&tx1, 0, &script, SighashType::ALL);
        assert_ne!(h1, h2);
    }

    #[test]
    fn legacy_sighash_all_precomp_matches_legacy_sighash() {
        let script_a = ScriptBuf::new_p2pkh(&PubkeyHash::from_bytes([0x22; 20]));
        let script_b = ScriptBuf::from_bytes(vec![
            Opcode::OP_DUP.to_u8(),
            Opcode::OP_CODESEPARATOR.to_u8(),
            Opcode::OP_HASH160.to_u8(),
        ]);
        let tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: (0u32..10)
                .map(|i| {
                    TxIn::new(
                        OutPoint::new(Txid::from_bytes([i as u8; 32]), i),
                        ScriptBuf::new(),
                    )
                })
                .collect(),
            outputs: vec![
                TxOut::new(Amount::ONE_FIRO, script_a.clone()),
                TxOut::new(Amount::from_sat(50_000), script_a.clone()),
            ],
            lock_time: 42,
            extra_payload: vec![],
        };
        let mut precomp = LegacySighashAllPrecomp::new(&tx);
        for i in 0..tx.inputs.len() {
            let sc = if i % 2 == 0 { &script_a } else { &script_b };
            assert_eq!(
                precomp.sighash_all(i, sc),
                legacy_sighash(&tx, i, sc, SighashType::ALL)
            );
        }
        // Non-monotonic lookup also matches identically.
        assert_eq!(
            precomp.sighash_all(2, &script_a),
            legacy_sighash(&tx, 2, &script_a, SighashType::ALL)
        );
    }

    #[test]
    fn sighash_single_oob_returns_one() {
        let tx = Transaction {
            version: 2,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::default(), TxIn::default()],
            outputs: vec![TxOut::new(Amount::ONE_FIRO, ScriptBuf::new())],
            lock_time: 0,
            extra_payload: vec![],
        };
        let h = legacy_sighash(&tx, 1, &ScriptBuf::new(), SighashType::SINGLE);
        let mut expected = [0u8; 32];
        expected[0] = 1;
        assert_eq!(h.as_bytes(), &expected);
    }

    #[test]
    fn segwit_v0_sighash_encodes_4byte_version_and_guards_oob() {
        let script = ScriptBuf::new_p2pkh(&PubkeyHash::from_bytes([0x22; 20]));
        let tx = Transaction {
            version: 1,
            tx_type: TxType::Normal,
            inputs: vec![TxIn::new(
                OutPoint::new(Txid::from_bytes([0x11; 32]), 0),
                ScriptBuf::new(),
            )],
            outputs: vec![TxOut::new(Amount::ONE_FIRO, script.clone())],
            lock_time: 0x0000_0011,
            extra_payload: vec![],
        };
        let amount = Amount::from_sat(600_000_000);
        let got = segwit_v0_sighash(&tx, 0, &script, amount, SighashType::ALL);
        let pre = PrecomputedTransactionData::new(&tx);
        assert_eq!(
            got,
            segwit_v0_sighash_precomputed(&tx, 0, &script, amount, SighashType::ALL, Some(&pre))
        );

        let mut hp = Sha256dEngine::new();
        let _ = tx.inputs[0].previous_output.consensus_encode(&mut hp);
        let hash_prevouts = hp.finalize();

        let mut hs = Sha256dEngine::new();
        let _ = tx.inputs[0].sequence.consensus_encode(&mut hs);
        let hash_sequence = hs.finalize();

        let mut ho = Sha256dEngine::new();
        let _ = tx.outputs[0].consensus_encode(&mut ho);
        let hash_outputs = ho.finalize();

        let mut preimage = Sha256dEngine::new();
        let _ = 1i32.consensus_encode(&mut preimage);
        let _ = hash_prevouts.consensus_encode(&mut preimage);
        let _ = hash_sequence.consensus_encode(&mut preimage);
        let _ = tx.inputs[0].previous_output.consensus_encode(&mut preimage);
        let _ = script.consensus_encode(&mut preimage);
        let _ = amount.consensus_encode(&mut preimage);
        let _ = tx.inputs[0].sequence.consensus_encode(&mut preimage);
        let _ = hash_outputs.consensus_encode(&mut preimage);
        let _ = tx.lock_time.consensus_encode(&mut preimage);
        let _ = SighashType::ALL.0.consensus_encode(&mut preimage);
        let expected = preimage.finalize();

        assert_eq!(
            got, expected,
            "segwit_v0_sighash must encode 4-byte nVersion"
        );

        let oob = segwit_v0_sighash(&tx, 1, &script, amount, SighashType::ALL);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(oob.as_bytes(), &one);
    }

    #[test]
    fn strip_code_separators_preserves_truncated_pushdata_and_huge_len() {
        assert_eq!(
            strip_code_separators_for_test(&[0x4d, 0xab]),
            vec![0x4d, 0xab]
        );
        assert_eq!(
            strip_code_separators_for_test(&[0x4e, 0xab, 0x00]),
            vec![0x4e, 0xab, 0x00]
        );
        assert_eq!(
            strip_code_separators_for_test(&[0x4e, 0xff, 0xff, 0xff, 0xff, 0xab]),
            vec![0x4e, 0xff, 0xff, 0xff, 0xff, 0xab]
        );
    }
}
