//! Fiat-Shamir transcript matching `src/libspark/transcript.cpp`.

use k256::AffinePoint;
use sha2::{Digest, Sha512};

use crate::spark::group::SparkPoint;
use crate::spark::hash::{HASH_MODE_TRANSCRIPT, LABEL_PROTOCOL};
use crate::spark::scalar::SparkScalar;

const FLAG_DOMAIN: u8 = 0;
const FLAG_DATA: u8 = 1;
const FLAG_VECTOR: u8 = 2;
const FLAG_CHALLENGE: u8 = 3;

/// Transcript label for Bulletproofs+ range proofs.
pub const LABEL_TRANSCRIPT_BPPLUS: &str = "BULLETPROOF_PLUS_V1";
/// Transcript label for Chaum-Pedersen v1 proofs.
pub const LABEL_TRANSCRIPT_CHAUM: &str = "CHAUM_V1";
/// Transcript label for Chaum-Pedersen v2 proofs (`TRANSACTION_SPARK_V2`).
pub const LABEL_TRANSCRIPT_CHAUM_V2: &str = "CHAUM_V2";
/// Transcript label for Grootle one-out-of-many proofs.
pub const LABEL_TRANSCRIPT_GROOTLE: &str = "GROOTLE_V1";
/// Transcript label for Schnorr balance proofs.
pub const LABEL_TRANSCRIPT_SCHNORR: &str = "SCHNORR_V1";
/// Transcript label for Spark address ownership proofs.
pub const LABEL_TRANSCRIPT_OWNERSHIP: &str = "OWNERSHIP_V1";

/// SHA-512 Fiat-Shamir transcript matching `spark::Transcript`.
#[derive(Clone)]
pub struct Transcript {
    state: Sha512,
}

impl Transcript {
    /// Initializes a new transcript with `domain`.
    pub fn new(domain: &str) -> Self {
        let mut state = Sha512::new();
        state.update(LABEL_PROTOCOL);
        state.update([HASH_MODE_TRANSCRIPT]);
        let mut t = Self { state };
        t.include_flag(FLAG_DOMAIN);
        t.include_label(domain);
        t
    }

    /// Adds a labeled [`SparkPoint`].
    pub fn add_point(&mut self, label: &str, point: &SparkPoint) {
        self.include_flag(FLAG_DATA);
        self.include_label(label);
        self.include_data(&point.to_bytes());
    }

    /// Adds a labeled slice of [`SparkPoint`]s.
    pub fn add_points(&mut self, label: &str, points: &[SparkPoint]) {
        self.include_flag(FLAG_VECTOR);
        self.include_size(points.len());
        self.include_label(label);
        SparkPoint::for_each_bytes_batch(points, |bytes| {
            self.include_data(bytes);
        });
    }

    /// Adds a single pre-normalized [`AffinePoint`] without re-inverting Z.
    pub(crate) fn add_affine_point(&mut self, label: &str, point: &AffinePoint) {
        self.include_flag(FLAG_DATA);
        self.include_label(label);
        self.include_data(&SparkPoint::affine_to_bytes(point));
    }

    /// Adds a labeled slice of pre-normalized [`AffinePoint`]s without re-inverting Z.
    pub(crate) fn add_affine_points(&mut self, label: &str, points: &[AffinePoint]) {
        self.include_flag(FLAG_VECTOR);
        self.include_size(points.len());
        self.include_label(label);
        for p in points {
            self.include_data(&SparkPoint::affine_to_bytes(p));
        }
    }

    /// Adds a labeled [`SparkScalar`].
    pub fn add_scalar(&mut self, label: &str, scalar: &SparkScalar) {
        self.include_flag(FLAG_DATA);
        self.include_label(label);
        self.include_data(&scalar.to_bytes());
    }

    /// Adds a labeled slice of [`SparkScalar`]s.
    pub fn add_scalars(&mut self, label: &str, scalars: &[SparkScalar]) {
        self.include_flag(FLAG_VECTOR);
        self.include_size(scalars.len());
        self.include_label(label);
        for s in scalars {
            self.include_data(&s.to_bytes());
        }
    }

    /// Adds a labeled byte slice.
    pub fn add_bytes(&mut self, label: &str, data: &[u8]) {
        self.include_flag(FLAG_DATA);
        self.include_label(label);
        self.include_data(data);
    }

    /// Adds a labeled slice of byte slices.
    pub fn add_bytes_vec<T: AsRef<[u8]>>(&mut self, label: &str, items: &[T]) {
        self.include_flag(FLAG_VECTOR);
        self.include_size(items.len());
        self.include_label(label);
        for item in items {
            self.include_data(item.as_ref());
        }
    }

    /// Produces a domain-separated challenge scalar and advances the transcript state.
    pub fn challenge(&mut self, label: &str) -> SparkScalar {
        self.include_flag(FLAG_CHALLENGE);
        self.include_label(label);

        let mut counter = 0u8;
        loop {
            let mut state_counter = self.state.clone();
            state_counter.update([counter]);
            let digest: [u8; 64] = state_counter.clone().finalize().into();
            let candidate: [u8; 32] = digest[0..32].try_into().unwrap();
            if let Ok(scalar) = SparkScalar::from_bytes(&candidate) {
                self.state = state_counter;
                return scalar;
            }
            counter = counter.wrapping_add(1);
        }
    }

    #[inline]
    fn include_size(&mut self, size: usize) {
        let mut size_bytes = [0u8; 32];
        size_bytes[24..32].copy_from_slice(&(size as u64).to_be_bytes());
        self.state.update(size_bytes);
    }

    #[inline]
    fn include_flag(&mut self, flag: u8) {
        self.state.update([flag]);
    }

    #[inline]
    fn include_label(&mut self, label: &str) {
        self.include_data(label.as_bytes());
    }

    #[inline]
    fn include_data(&mut self, data: &[u8]) {
        self.include_size(data.len());
        self.state.update(data);
    }
}
