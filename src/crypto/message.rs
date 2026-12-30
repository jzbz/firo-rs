//! Firo signed message hashing, signing, and verification (`signmessage` / `verifymessage`).
//!
//! Matches `strMessageMagic = "Zcoin Signed Message:\n"` in `src/validation.cpp`
//! of `firoorg/firo`.

use crate::hashes::{Sha256d, Sha256dEngine};
use crate::primitives::encoding::{CompactSize, Encodable};
use crate::primitives::{Network, TransparentAddress};

use crate::crypto::error::CryptoError;
use crate::crypto::keys::{EcdsaSignature, PublicKey, SecretKey};

/// Firo Core's `strMessageMagic` prefix for signed messages.
pub const FIRO_MESSAGE_MAGIC: &str = "Zcoin Signed Message:\n";

/// Computes the double-SHA256 digest of a Firo signed message:
/// `SHA256d(CompactSize(magic.len()) || magic || CompactSize(msg.len()) || msg)`.
pub fn message_hash(message: &[u8]) -> Sha256d {
    let mut engine = Sha256dEngine::new();
    let magic = FIRO_MESSAGE_MAGIC.as_bytes();
    let _ = CompactSize(magic.len() as u64).consensus_encode(&mut engine);
    engine.input(magic);
    let _ = CompactSize(message.len() as u64).consensus_encode(&mut engine);
    engine.input(message);
    engine.finalize()
}

/// Signs `message` with `secret_key`, returning a 65-byte Bitcoin/Firo compact
/// recoverable signature (`header || r || s`).
pub fn sign_message(secret_key: &SecretKey, message: &[u8], compressed: bool) -> [u8; 65] {
    let digest = message_hash(message);
    let (sig, recid) = secret_key.sign_digest_recoverable(digest.as_bytes());
    let mut out = [0u8; 65];
    out[0] = 27 + recid + if compressed { 4 } else { 0 };
    out[1..65].copy_from_slice(&sig.to_compact());
    out
}

/// Recovers the signing [`PublicKey`] from a 65-byte compact recoverable signature
/// and `message`, matching `CPubKey::RecoverCompact` in Firo Core (`src/pubkey.cpp:188`).
pub fn recover_message_pubkey(
    message: &[u8],
    signature: &[u8; 65],
) -> Result<PublicKey, CryptoError> {
    let flags = signature[0].wrapping_sub(27);
    let compressed = (flags & 4) != 0;
    let recid = flags & 3;
    let compact: [u8; 64] = signature[1..65].try_into().unwrap();
    let sig = EcdsaSignature::from_compact(&compact)?;
    let digest = message_hash(message);
    PublicKey::recover_from_digest(digest.as_bytes(), &sig, recid, compressed)
}

/// Verifies that `signature` is a valid Firo signed message produced by the key
/// controlling `address`.
///
/// Note: In addition to standard P2PKH addresses (matching `firod`'s `verifymessage` RPC),
/// this helper also verifies Firo Exchange addresses (`EXX`/`EXT`/`EXD`/`EXR`) using the
/// same `"Zcoin Signed Message:\n"` digest as an extension for Firo wallets. Callers
/// requiring strict `firod` `verifymessage` parity should reject `address.is_exchange()`.
pub fn verify_message(
    address: &TransparentAddress,
    message: &[u8],
    signature: &[u8; 65],
) -> Result<bool, CryptoError> {
    let pubkey = recover_message_pubkey(message, signature)?;
    let network: Network = address.network();
    let derived = if address.is_exchange() {
        pubkey.to_exchange_address(network)
    } else {
        pubkey.to_p2pkh_address(network)
    };
    Ok(&derived == address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_firo_message() {
        let sk = SecretKey::from_bytes([0x77; 32]).unwrap();
        let addr = sk.public_key().to_p2pkh_address(Network::Mainnet);
        let msg = b"Hello Firo!";

        let sig = sign_message(&sk, msg, true);
        assert!(verify_message(&addr, msg, &sig).unwrap());
        assert!(!verify_message(&addr, b"Tampered", &sig).unwrap());
    }
}
