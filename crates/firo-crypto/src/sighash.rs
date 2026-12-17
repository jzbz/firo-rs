//! Firo transaction signature hash (sighash) computation.
//!
//! Matches `SignatureHash` and `CTransactionSignatureSerializer` in
//! `src/script/interpreter.cpp` of `firoorg/firo`, including v3 special
//! transaction `extra_payload` hashing.

use firo_hashes::{Sha256d, Sha256dEngine, Uint256};
use firo_primitives::encoding::{CompactSize, Encodable, encode_bytes};
use firo_primitives::{Amount, Opcode, ScriptBuf, Transaction, TxOut};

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

/// Strips all `OP_CODESEPARATOR` bytes from `script_code` (per legacy `CTransactionSignatureSerializer`).
fn strip_code_separators(script: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(script.len());
    let mut i = 0;
    while i < script.len() {
        let op = script[i];
        if op == Opcode::OP_CODESEPARATOR.to_u8() {
            i += 1;
            continue;
        }
        out.push(op);
        i += 1;
        // Skip pushdata payload bytes verbatim so 0xab inside data is preserved.
        let push_len: usize = match op {
            1..=75 => op as usize,
            0x4c => {
                if i >= script.len() {
                    break;
                }
                let n = script[i] as usize;
                out.push(script[i]);
                i += 1;
                n
            }
            0x4d => {
                if i + 2 > script.len() {
                    out.extend_from_slice(&script[i..]);
                    break;
                }
                let n = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
                out.extend_from_slice(&script[i..i + 2]);
                i += 2;
                n
            }
            0x4e => {
                if i + 4 > script.len() {
                    out.extend_from_slice(&script[i..]);
                    break;
                }
                let n = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                    as usize;
                out.extend_from_slice(&script[i..i + 4]);
                i += 4;
                n
            }
            _ => 0,
        };
        let end = i.saturating_add(push_len).min(script.len());
        out.extend_from_slice(&script[i..end]);
        i = end;
    }
    out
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

    let cleaned_buf;
    let cleaned_script: &[u8] = if script_code
        .as_bytes()
        .contains(&Opcode::OP_CODESEPARATOR.to_u8())
    {
        cleaned_buf = strip_code_separators(script_code.as_bytes());
        &cleaned_buf
    } else {
        script_code.as_bytes()
    };
    let mut engine = Sha256dEngine::new();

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
            let _ = encode_bytes(cleaned_script, &mut engine);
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
    for (i, output) in tx.outputs.iter().enumerate().take(num_outputs) {
        if hash_single && i != input_index {
            // Blank output: nValue = -1 (0xffff_ffff_ffff_ffff), empty script
            let blank = TxOut::new(Amount::from_sat(u64::MAX), ScriptBuf::new());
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
        let mut e = Sha256dEngine::new();
        for inp in &tx.inputs {
            let _ = inp.previous_output.consensus_encode(&mut e);
        }
        Uint256::from(e.finalize())
    };

    let hash_sequence = if !anyone_can_pay && !hash_single && !hash_none {
        let mut e = Sha256dEngine::new();
        for inp in &tx.inputs {
            let _ = inp.sequence.consensus_encode(&mut e);
        }
        Uint256::from(e.finalize())
    } else {
        Uint256::ZERO
    };

    let hash_outputs = if !hash_single && !hash_none {
        let mut e = Sha256dEngine::new();
        for out in &tx.outputs {
            let _ = out.consensus_encode(&mut e);
        }
        Uint256::from(e.finalize())
    } else if hash_single && input_index < tx.outputs.len() {
        let mut e = Sha256dEngine::new();
        let _ = tx.outputs[input_index].consensus_encode(&mut e);
        Uint256::from(e.finalize())
    } else {
        Uint256::ZERO
    };

    let txin = &tx.inputs[input_index];
    let mut engine = Sha256dEngine::new();
    let _ = tx.packed_version().consensus_encode(&mut engine);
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

    use firo_hashes::{PubkeyHash, Txid};
    use firo_primitives::{OutPoint, TxIn, TxType};

    use super::*;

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

        // Compute BIP143 preimage explicitly with 4-byte LE nVersion:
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

        // Out-of-bounds input_index must not panic (mirrors legacy_sighash returning 1).
        let oob = segwit_v0_sighash(&tx, 1, &script, amount, SighashType::ALL);
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(oob.as_bytes(), &one);
    }

    #[test]
    fn strip_code_separators_preserves_truncated_pushdata_and_huge_len() {
        // Truncated OP_PUSHDATA2 whose single length byte happens to be OP_CODESEPARATOR (0xab).
        assert_eq!(strip_code_separators(&[0x4d, 0xab]), vec![0x4d, 0xab]);
        // Truncated OP_PUSHDATA4 with 0xab in length bytes.
        assert_eq!(
            strip_code_separators(&[0x4e, 0xab, 0x00]),
            vec![0x4e, 0xab, 0x00]
        );
        // Huge OP_PUSHDATA4 length (u32::MAX) must not overflow on 32-bit targets.
        assert_eq!(
            strip_code_separators(&[0x4e, 0xff, 0xff, 0xff, 0xff, 0xab]),
            vec![0x4e, 0xff, 0xff, 0xff, 0xff, 0xab]
        );
    }
}
