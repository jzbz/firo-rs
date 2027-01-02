//! Pure-Rust cryptography for the Firo cryptocurrency.
//!
//! Includes:
//! - secp256k1 transparent keys, WIF encoding, and low-S ECDSA signing/verification
//! - BIP32 HD derivation, BIP39 mnemonics, and Firo BIP44 (`m/44'/136'/...`) paths
//! - Firo signed messages (`"Zcoin Signed Message:\n"`)
//! - Legacy, v3 special-transaction, and SegWit v0 transaction sighash
//! - Pure-Rust Dash/Firo BLS12-381 (`Legacy` and IETF `Basic` schemes, aggregation,
//!   and threshold Lagrange recovery)
//!
//! # Examples
//!
//! ```
//! use firo_rs::crypto::bls::{BlsScheme, BlsSecretKey};
//! use firo_rs::crypto::{DerivationPath, ExtendedPrivKey, Mnemonic};
//! use firo_rs::primitives::Network;
//!
//! let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
//! let seed = Mnemonic::parse(phrase).unwrap().to_seed("");
//! let master = ExtendedPrivKey::from_seed(&seed, Network::Mainnet).unwrap();
//! let path = DerivationPath::bip44(Network::Mainnet, 0, 0, 0).unwrap();
//! let child = master.derive_path(&path).unwrap();
//! let sig = child.secret_key().sign_digest(&[0x42; 32]);
//! child.secret_key().public_key().verify_digest(&[0x42; 32], &sig).unwrap();
//!
//! let bsk = BlsSecretKey::from_bytes_mod_order([0x11; 32]).unwrap();
//! let bsig = bsk.sign(&[0xaa; 32], BlsScheme::Legacy).unwrap();
//! assert!(bsig.verify(&bsk.public_key(), &[0xaa; 32], BlsScheme::Legacy).unwrap());
//! ```

pub mod bip32;
#[cfg(feature = "bls")]
pub mod bls;
pub mod error;
pub mod keys;
pub mod message;
pub mod mnemonic;
pub mod sighash;

pub use bip32::{
    ChildNumber, DerivationPath, ExtendedPrivKey, ExtendedPubKey, HARDENED_BIT, PrivBranchDeriver,
    PubBranchDeriver,
};
#[cfg(feature = "bls")]
pub use bls::{
    BASIC_SCHEME_DST, BLS_ID_SIZE, BLS_PUBLIC_KEY_SIZE, BLS_SECRET_KEY_SIZE, BLS_SIGNATURE_SIZE,
    BlsBatchVerifier, BlsPublicKey, BlsScheme, BlsSecretKey, BlsSignature,
};
pub use error::CryptoError;
pub use keys::{EcdsaSignature, PublicKey, SecretKey};
pub use message::{
    FIRO_MESSAGE_MAGIC, message_hash, recover_message_pubkey, sign_message, verify_message,
};
pub use mnemonic::Mnemonic;
pub use sighash::{
    LegacySighashAllPrecomp, PrecomputedTransactionData, SighashType, legacy_sighash,
    segwit_v0_sighash, segwit_v0_sighash_precomputed,
};
