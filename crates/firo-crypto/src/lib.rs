//! Pure-Rust cryptography for the Firo cryptocurrency.
//!
//! Includes:
//! - secp256k1 transparent keys, WIF encoding, and low-S ECDSA signing/verification
//! - BIP32 HD derivation, BIP39 mnemonics, and Firo BIP44 (`m/44'/136'/...`) paths
//! - Firo signed messages (`"Zcoin Signed Message:\n"`)
//! - Legacy, v3 special-transaction, and SegWit v0 transaction sighash
//! - Pure-Rust Dash/Firo BLS12-381 (`Legacy` and IETF `Basic` schemes, aggregation,
//!   and threshold Lagrange recovery)

#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod bip32;
pub mod bls;
pub mod error;
pub mod keys;
pub mod message;
pub mod mnemonic;
pub mod sighash;

pub use bip32::{ChildNumber, DerivationPath, ExtendedPrivKey, ExtendedPubKey, HARDENED_BIT};
pub use bls::{
    BASIC_SCHEME_DST, BLS_ID_SIZE, BLS_PUBLIC_KEY_SIZE, BLS_SECRET_KEY_SIZE, BLS_SIGNATURE_SIZE,
    BlsPublicKey, BlsScheme, BlsSecretKey, BlsSignature,
};
pub use error::CryptoError;
pub use keys::{EcdsaSignature, PublicKey, SecretKey};
pub use message::{
    FIRO_MESSAGE_MAGIC, message_hash, recover_message_pubkey, sign_message, verify_message,
};
pub use mnemonic::Mnemonic;
pub use sighash::{SighashType, legacy_sighash, segwit_v0_sighash};
