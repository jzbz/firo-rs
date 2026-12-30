//! Four-round Feistel scrambler `F4Grumble` matching `src/libspark/f4grumble.cpp`.

use alloc::vec::Vec;

use sha2::{Digest, Sha512};

use crate::spark::error::SparkError;

const LABEL_F4GRUMBLE_G: &[u8] = b"SPARK_F4GRUMBLE_G";
const LABEL_F4GRUMBLE_H: &[u8] = b"SPARK_F4GRUMBLE_H";

/// Maximum input size in bytes supported by `F4Grumble` (`2 * 64 = 128`).
pub const F4GRUMBLE_MAX_SIZE: usize = 128;

/// 4-round unbalanced Feistel network used to scramble Spark address payloads.
#[derive(Debug, Clone, Copy)]
pub struct F4Grumble {
    network: u8,
    l_m: usize,
    l_l: usize,
    l_r: usize,
}

impl F4Grumble {
    /// Constructs a scrambler for `network` byte (`b'm'`, `b't'`, `b'd'`, `b'r'`) and payload length `len`.
    pub fn new(network: u8, len: usize) -> Result<Self, SparkError> {
        if len > F4GRUMBLE_MAX_SIZE {
            return Err(SparkError::InvalidAddress(
                "F4Grumble input exceeds 128 bytes",
            ));
        }
        let l_l = len / 2;
        let l_r = len - l_l;
        Ok(Self {
            network,
            l_m: len,
            l_l,
            l_r,
        })
    }

    /// Scrambles `input` of length `self.l_m`.
    pub fn encode(&self, input: &[u8]) -> Result<Vec<u8>, SparkError> {
        if input.len() != self.l_m {
            return Err(SparkError::InvalidAddress(
                "F4Grumble input length mismatch",
            ));
        }
        let a = &input[..self.l_l];
        let b = &input[self.l_l..];

        let x = xor_vecs(b, &self.round_g(0, a));
        let y = xor_vecs(a, &self.round_h(0, &x));
        let d = xor_vecs(&x, &self.round_g(1, &y));
        let c = xor_vecs(&y, &self.round_h(1, &d));

        let mut out = Vec::with_capacity(self.l_m);
        out.extend_from_slice(&c);
        out.extend_from_slice(&d);
        Ok(out)
    }

    /// Unscrambles `input` of length `self.l_m`.
    pub fn decode(&self, input: &[u8]) -> Result<Vec<u8>, SparkError> {
        if input.len() != self.l_m {
            return Err(SparkError::InvalidAddress(
                "F4Grumble input length mismatch",
            ));
        }
        let c = &input[..self.l_l];
        let d = &input[self.l_l..];

        let y = xor_vecs(c, &self.round_h(1, d));
        let x = xor_vecs(d, &self.round_g(1, &y));
        let a = xor_vecs(&y, &self.round_h(0, &x));
        let b = xor_vecs(&x, &self.round_g(0, &a));

        let mut out = Vec::with_capacity(self.l_m);
        out.extend_from_slice(&a);
        out.extend_from_slice(&b);
        Ok(out)
    }

    fn round_g(&self, i: u8, u: &[u8]) -> Vec<u8> {
        let mut h = Sha512::new();
        h.update(LABEL_F4GRUMBLE_G);
        h.update([self.network, i]);
        h.update(u);
        let digest: [u8; 64] = h.finalize().into();
        digest[..self.l_r].to_vec()
    }

    fn round_h(&self, i: u8, u: &[u8]) -> Vec<u8> {
        let mut h = Sha512::new();
        h.update(LABEL_F4GRUMBLE_H);
        h.update([self.network, i]);
        h.update(u);
        let digest: [u8; 64] = h.finalize().into();
        digest[..self.l_l].to_vec()
    }
}

fn xor_vecs(x: &[u8], y: &[u8]) -> Vec<u8> {
    debug_assert_eq!(x.len(), y.len());
    x.iter().zip(y.iter()).map(|(a, b)| a ^ b).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f4grumble_roundtrip_all_sizes() {
        for len in 0..=F4GRUMBLE_MAX_SIZE {
            let input: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
            let fg = F4Grumble::new(b'm', len).unwrap();
            let enc = fg.encode(&input).unwrap();
            assert_eq!(enc.len(), len);
            let dec = fg.decode(&enc).unwrap();
            assert_eq!(dec, input);
        }
        assert!(F4Grumble::new(b'm', F4GRUMBLE_MAX_SIZE + 1).is_err());
    }
}
