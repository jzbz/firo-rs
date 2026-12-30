//! Air-gapped Firo message signing and verification for Transparent P2PKH,
//! Exchange (`EXX`/`EXT`), and Spark (`OwnershipProof`) addresses.
//!
//! Transparent P2PKH and Spark message signatures are bit-for-bit compatible with
//! `firod v0.14.18.2` (`signmessage` / `verifymessage` using `"Zcoin Signed Message:\n"`,
//! and `signmessagewithsparkaddress` / `verifymessagewithsparkaddress` using
//! `OwnershipProof`), `firo-purse`, and Firo Embers. Exchange-address (`EXX`/`EXT`)
//! signing uses the same `"Zcoin Signed Message:\n"` digest and 65-byte compact
//! recoverable ECDSA format as a `firo-rs` / `firo-airgap` extension (`firod`'s
//! `verifymessage` RPC accepts standard P2PKH addresses only).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::crypto::message::{message_hash, sign_message, verify_message};
use crate::primitives::encoding::{Decodable, serialize};
use crate::primitives::{Network, TransparentAddress};
use crate::spark::{OwnershipProof, Params, SparkAddress, SparkScalar};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use minicbor::{Decode, Encode};
use rand_core::CryptoRng;

use crate::airgap::keys::{
    BIP44_EXTERNAL_CHAIN, BIP44_INTERNAL_CHAIN, FiroAccountKeys, FiroAccountView,
    address_path_string, spark_address_path_string,
};
use crate::airgap::{
    AirgapError, encode_hex_lower, is_bidi_or_invisible_char, network_display_name,
    network_wire_name, parse_network_wire_name,
};

/// Current CBOR message-signing envelope version (`1`).
pub const MESSAGE_FORMAT_VERSION: u8 = 1;
/// Maximum serialized `.firomsg` CBOR payload length (`8 KiB`).
pub const MAX_FIROMSG_BYTES: usize = 8 * 1024;
/// Maximum UTF-8 message byte length (`4096` bytes).
pub const MAX_MESSAGE_BYTES: usize = 4096;

const HARDENED_BIT: u32 = 0x8000_0000;

/// Key/address class used to sign a Firo message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(index_only)]
pub enum MessageKeyKind {
    /// Standard transparent P2PKH address (`a...` / `T...`).
    #[n(0)]
    TransparentP2pkh,
    /// Firo transparent Exchange address (`EXX...` / `EXT...`; `firo-rs` extension using
    /// the standard `"Zcoin Signed Message:\n"` compact ECDSA format — `firod` `verifymessage`
    /// only verifies standard P2PKH addresses).
    #[n(1)]
    Exchange,
    /// Private Spark address (`sm1...` / `st1...`, `OwnershipProof`).
    #[n(2)]
    Spark,
}

impl MessageKeyKind {
    /// Human-readable display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TransparentP2pkh => "Transparent (P2PKH)",
            Self::Exchange => "Exchange Address",
            Self::Spark => "Spark Address (OwnershipProof)",
        }
    }
}

/// Air-gapped Firo message signing request (`UR:FIRO-SIGN-MESSAGE/...` or `*.firomsg`).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SignMessageRequest {
    /// Envelope version (`1`).
    #[n(0)]
    pub version: u8,
    /// Wire network name (`"mainnet"`, `"testnet"`, `"regtest"`).
    #[n(1)]
    pub network: String,
    /// Key kind (Transparent P2PKH, Exchange, or Spark).
    #[n(2)]
    pub kind: MessageKeyKind,
    /// BIP-44 account index.
    #[n(3)]
    pub account: u32,
    /// Derivation branch (`0` or `1` for Transparent/Exchange; `0` for Spark).
    #[n(4)]
    pub branch: u32,
    /// Address index (`< 2^31` for Transparent/Exchange) or Spark diversifier `u64`.
    #[n(5)]
    pub index: u64,
    /// Optional 4-byte account fingerprint.
    #[cbor(n(6), with = "minicbor::bytes")]
    pub account_fp: Option<[u8; 4]>,
    /// UTF-8 plaintext message to sign.
    #[n(7)]
    pub message: String,
    /// Optional companion-claimed address checked strictly against device derivation.
    #[n(8)]
    pub expected_address: Option<String>,
}

/// Air-gapped Firo signed-message response (`UR:FIRO-SIGNATURE/...` or `*-signed.firomsg`).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct SignMessageResponse {
    /// Envelope version (`1`).
    #[n(0)]
    pub version: u8,
    /// Wire network name.
    #[n(1)]
    pub network: String,
    /// Key kind used to sign.
    #[n(2)]
    pub kind: MessageKeyKind,
    /// Derived signing address.
    #[n(3)]
    pub address: String,
    /// 65-byte compact recoverable ECDSA (Transparent/Exchange) or 130-byte `OwnershipProof` (Spark).
    #[cbor(n(4), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
    /// 4-byte account fingerprint of the signing wallet.
    #[cbor(n(5), with = "minicbor::bytes")]
    pub account_fp: [u8; 4],
}

impl SignMessageRequest {
    /// Validates structural bounds and returns the resolved [`Network`].
    pub fn validate(&self) -> Result<Network, AirgapError> {
        if self.version != MESSAGE_FORMAT_VERSION {
            return Err(AirgapError::UnsupportedVersion(self.version));
        }
        let net = parse_network_wire_name(&self.network).ok_or_else(|| {
            AirgapError::InvalidRequest(format!("Unsupported network \"{}\"", self.network))
        })?;
        if self.account >= HARDENED_BIT {
            return Err(AirgapError::InvalidRequest(
                "Invalid hardened account index".to_string(),
            ));
        }
        match self.kind {
            MessageKeyKind::TransparentP2pkh | MessageKeyKind::Exchange => {
                if self.branch != BIP44_EXTERNAL_CHAIN && self.branch != BIP44_INTERNAL_CHAIN {
                    return Err(AirgapError::InvalidRequest(format!(
                        "Unsupported derivation branch {}",
                        self.branch
                    )));
                }
                if self.index >= u64::from(HARDENED_BIT) {
                    return Err(AirgapError::InvalidRequest(
                        "Invalid hardened address index".to_string(),
                    ));
                }
            }
            MessageKeyKind::Spark => {
                if self.branch != 0 {
                    return Err(AirgapError::InvalidRequest(
                        "Spark message signing requires branch 0".to_string(),
                    ));
                }
            }
        }
        if self.message.is_empty() {
            return Err(AirgapError::InvalidRequest(
                "Message cannot be empty".to_string(),
            ));
        }
        if self.message.len() > MAX_MESSAGE_BYTES {
            return Err(AirgapError::InvalidRequest(format!(
                "Message too large ({} bytes; max {MAX_MESSAGE_BYTES})",
                self.message.len()
            )));
        }
        Ok(net)
    }

    /// Encodes to CBOR bytes.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, AirgapError> {
        let mut buf = Vec::new();
        minicbor::encode(self, &mut buf)
            .map_err(|e| AirgapError::Encode(format!("message request CBOR: {e}")))?;
        Ok(buf)
    }

    /// Decodes from CBOR bytes with size cap, trailing-byte rejection, and validation.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, AirgapError> {
        if bytes.len() > MAX_FIROMSG_BYTES {
            return Err(AirgapError::InvalidRequest(format!(
                "Message request too large ({} bytes; max {MAX_FIROMSG_BYTES})",
                bytes.len()
            )));
        }
        let mut d = minicbor::Decoder::new(bytes);
        let req: Self = d
            .decode()
            .map_err(|e| AirgapError::Decode(format!("bad message request CBOR: {e}")))?;
        if d.position() != bytes.len() {
            return Err(AirgapError::Decode(
                "trailing bytes after message request".to_string(),
            ));
        }
        req.validate()?;
        Ok(req)
    }
}

impl SignMessageResponse {
    /// Formats the signature in Firo Core's canonical display encoding:
    /// Base64 for Transparent/Exchange, lowercase hex for Spark `OwnershipProof`.
    #[must_use]
    pub fn display_signature(&self) -> String {
        match self.kind {
            MessageKeyKind::TransparentP2pkh | MessageKeyKind::Exchange => {
                BASE64_STD.encode(&self.signature)
            }
            MessageKeyKind::Spark => encode_hex_lower(&self.signature),
        }
    }

    /// Label for the displayed signature encoding (`"BASE64 SIGNATURE"` or `"SPARK PROOF (HEX)"`).
    #[must_use]
    pub const fn display_signature_label(&self) -> &'static str {
        match self.kind {
            MessageKeyKind::TransparentP2pkh | MessageKeyKind::Exchange => "BASE64 SIGNATURE",
            MessageKeyKind::Spark => "SPARK OWNERSHIP PROOF (HEX)",
        }
    }

    /// Encodes to CBOR bytes.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, AirgapError> {
        let mut buf = Vec::new();
        minicbor::encode(self, &mut buf)
            .map_err(|e| AirgapError::Encode(format!("message response CBOR: {e}")))?;
        Ok(buf)
    }

    /// Decodes from CBOR bytes with size, trailing-byte, version, and length checks.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, AirgapError> {
        if bytes.len() > MAX_FIROMSG_BYTES {
            return Err(AirgapError::InvalidRequest(
                "Message response too large".to_string(),
            ));
        }
        let mut d = minicbor::Decoder::new(bytes);
        let resp: Self = d
            .decode()
            .map_err(|e| AirgapError::Decode(format!("bad message response CBOR: {e}")))?;
        if d.position() != bytes.len() {
            return Err(AirgapError::Decode(
                "trailing bytes after message response".to_string(),
            ));
        }
        if resp.version != MESSAGE_FORMAT_VERSION {
            return Err(AirgapError::UnsupportedVersion(resp.version));
        }
        match resp.kind {
            MessageKeyKind::TransparentP2pkh | MessageKeyKind::Exchange => {
                if resp.signature.len() != 65 {
                    return Err(AirgapError::Decode(format!(
                        "invalid compact signature length {} (expected 65)",
                        resp.signature.len()
                    )));
                }
            }
            MessageKeyKind::Spark => {
                if resp.signature.len() != 130 {
                    return Err(AirgapError::Decode(format!(
                        "invalid Spark OwnershipProof length {} (expected 130)",
                        resp.signature.len()
                    )));
                }
            }
        }
        Ok(resp)
    }
}

/// Verified on-device review details for a [`SignMessageRequest`] (touches zero private keys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageReview {
    /// Target Firo network.
    pub network: Network,
    /// Key class (Transparent, Exchange, Spark).
    pub kind: MessageKeyKind,
    /// BIP-44 account index.
    pub account: u32,
    /// Human-readable derivation path.
    pub path: String,
    /// Re-derived canonical signing address.
    pub address: String,
    /// Display-safe message text with control/bare-CR/BiDi/invisible chars escaped.
    pub message: String,
    /// Lowercase UTF-8 hex when control/BiDi/non-ASCII characters are present.
    pub message_hex: String,
    /// Exact UTF-8 byte length signed over the wire.
    pub byte_len: usize,
    /// True when the message contains non-ASCII characters.
    pub has_non_ascii: bool,
    /// True when the message contains control characters or bare CR.
    pub has_control_chars: bool,
    /// True when the message contains BiDi overrides or invisible format characters.
    pub has_bidi_or_invisible: bool,
}

/// Derives Firo Core's consensus Spark ownership-proof message scalar
/// (`src/spark/sparkmessage.cpp:15-22`):
/// `Scalar::SetHex(SHA256d("Zcoin Signed Message:\n" || message).GetHex())`.
///
/// Bitcoin/Firo `uint256::GetHex()` reverses the 32 internal digest bytes before
/// parsing as a big-endian secp256k1 scalar (`< N`).
pub fn spark_message_scalar(message: &str) -> Result<SparkScalar, AirgapError> {
    let digest = message_hash(message.as_bytes());
    let mut be = *digest.as_bytes();
    be.reverse();
    SparkScalar::from_bytes(&be)
        .map_err(|_| AirgapError::Crypto("message digest >= secp256k1 scalar order".to_string()))
}

/// Independently verifies ownership and builds the on-screen review summary from
/// the watch-only [`FiroAccountView`] and lightweight [`Params::minimal`].
pub fn review_sign_message(
    view: &FiroAccountView,
    req: &SignMessageRequest,
    params: &Params,
) -> Result<MessageReview, AirgapError> {
    let req_net = req.validate()?;
    if req_net != view.network {
        return Err(AirgapError::NetworkMismatch {
            expected: network_display_name(view.network),
            got: network_display_name(req_net),
        });
    }
    if req.account != view.account {
        return Err(AirgapError::InvalidRequest(format!(
            "Message request account #{} does not match active account #{}",
            req.account, view.account
        )));
    }
    if let Some(fp) = req.account_fp
        && view.account_fp != fp
    {
        return Err(AirgapError::FingerprintMismatch);
    }

    let (path, derived_addr) = match req.kind {
        MessageKeyKind::TransparentP2pkh => {
            let idx = req.index as u32;
            let (_, addr) = view.derive_transparent_pubkey(req.branch, idx)?;
            (
                address_path_string(req_net, req.account, req.branch, idx),
                addr.encode(),
            )
        }
        MessageKeyKind::Exchange => {
            let idx = req.index as u32;
            let addr = view.derive_exchange_address(req.branch, idx)?;
            (
                address_path_string(req_net, req.account, req.branch, idx),
                addr.encode(),
            )
        }
        MessageKeyKind::Spark => {
            let addr = view.derive_spark_address_string(req.index, params);
            (
                spark_address_path_string(req_net, req.account, req.index),
                addr,
            )
        }
    };

    if let Some(expected) = req.expected_address.as_deref()
        && expected.trim() != derived_addr
    {
        let safe_expected = crate::airgap::sanitize_text(expected, 160);
        return Err(AirgapError::ScriptMismatch(format!(
            "Address mismatch: companion claimed {safe_expected}, but {path} derives to {derived_addr}"
        )));
    }

    let has_non_ascii = !req.message.is_ascii();
    let has_bidi_or_invisible = req.message.chars().any(is_bidi_or_invisible_char);
    let mut has_control_chars = false;
    let mut display_message = String::with_capacity(req.message.len());
    for c in req.message.chars() {
        if c == '\r' {
            has_control_chars = true;
            display_message.push_str("\\r");
        } else if is_bidi_or_invisible_char(c) {
            let _ = write!(display_message, "\\u{{{:04X}}}", c as u32);
        } else if c.is_control() && c != '\n' && c != '\t' {
            has_control_chars = true;
            let _ = write!(display_message, "\\x{:02X}", c as u32);
        } else {
            display_message.push(c);
        }
    }
    let message_hex = if has_control_chars || has_bidi_or_invisible || has_non_ascii {
        encode_hex_lower(req.message.as_bytes())
    } else {
        String::new()
    };

    Ok(MessageReview {
        network: req_net,
        kind: req.kind,
        account: req.account,
        path,
        address: derived_addr,
        message: display_message,
        message_hex,
        byte_len: req.message.len(),
        has_non_ascii,
        has_control_chars,
        has_bidi_or_invisible,
    })
}

/// Signs a validated [`SignMessageRequest`] (Transparent P2PKH, Exchange, or Spark)
/// and self-verifies the signature before returning.
pub fn sign_firo_message(
    keys: &FiroAccountKeys,
    req: &SignMessageRequest,
    params: &Params,
    rng: &mut impl CryptoRng,
) -> Result<SignMessageResponse, AirgapError> {
    let view = keys.to_account_view(params)?;
    let review = review_sign_message(&view, req, params)?;
    let account_fp = keys.account_fingerprint();

    let signature = match req.kind {
        MessageKeyKind::TransparentP2pkh | MessageKeyKind::Exchange => {
            let (sk, _, _) = keys.derive_transparent_key(req.branch, req.index as u32)?;
            sign_message(&sk, req.message.as_bytes(), true).to_vec()
        }
        MessageKeyKind::Spark => {
            let fvk = keys.spark_full_view_key(params);
            let ivk = fvk.incoming_view_key();
            let addr = SparkAddress::from_incoming_view_key(&ivk, req.index, params);
            let msg_scalar = spark_message_scalar(&req.message)?;
            let proof = addr
                .prove_ownership(params, msg_scalar, keys.spark_spend_key(), &ivk, rng)
                .map_err(|e| AirgapError::Crypto(format!("Spark ownership proof failed: {e}")))?;
            serialize(&proof)
        }
    };

    let resp = SignMessageResponse {
        version: MESSAGE_FORMAT_VERSION,
        network: network_wire_name(review.network).to_string(),
        kind: req.kind,
        address: review.address,
        signature,
        account_fp,
    };

    // Self-verify before returning so a corrupted signature never leaves the device.
    verify_firo_message_signature(
        review.network,
        resp.kind,
        &resp.address,
        &req.message,
        &resp.signature,
        params,
    )?;

    Ok(resp)
}

/// Verifies a Firo message signature (65-byte compact recoverable ECDSA for
/// Transparent/Exchange, or 130-byte canonical [`OwnershipProof`] for Spark).
pub fn verify_firo_message_signature(
    network: Network,
    kind: MessageKeyKind,
    address: &str,
    message: &str,
    signature: &[u8],
    params: &Params,
) -> Result<(), AirgapError> {
    match kind {
        MessageKeyKind::TransparentP2pkh | MessageKeyKind::Exchange => {
            let sig65: &[u8; 65] = signature.try_into().map_err(|_| {
                AirgapError::InvalidRequest("Signature must be 65 bytes".to_string())
            })?;
            let parsed = TransparentAddress::parse_for_network(address, network)
                .map_err(|e| AirgapError::InvalidRequest(format!("Invalid address: {e}")))?;
            let expected_exchange = matches!(kind, MessageKeyKind::Exchange);
            if parsed.is_exchange() != expected_exchange {
                return Err(AirgapError::InvalidRequest(
                    "Address type does not match message key kind".to_string(),
                ));
            }
            let ok = verify_message(&parsed, message.as_bytes(), sig65)
                .map_err(|e| AirgapError::Crypto(format!("Signature verification error: {e}")))?;
            if !ok {
                return Err(AirgapError::Crypto(
                    "Recovered public key does not match address".to_string(),
                ));
            }
            Ok(())
        }
        MessageKeyKind::Spark => {
            let spark_addr = SparkAddress::decode_for_network(address, network)
                .map_err(|e| AirgapError::InvalidRequest(format!("Invalid Spark address: {e}")))?;
            let mut cursor = signature;
            let proof = OwnershipProof::consensus_decode(&mut cursor)
                .map_err(|e| AirgapError::Decode(format!("Malformed Spark proof: {e}")))?;
            if !cursor.is_empty() {
                return Err(AirgapError::Decode(
                    "Trailing bytes after Spark OwnershipProof".to_string(),
                ));
            }
            // Enforce canonical proof encoding matching `src/spark/sparkmessage.cpp:52-55`.
            if serialize(&proof) != signature {
                return Err(AirgapError::Decode(
                    "Non-canonical Spark OwnershipProof encoding".to_string(),
                ));
            }
            let msg_scalar = spark_message_scalar(message)?;
            let ok = spark_addr
                .verify_ownership(params, msg_scalar, &proof)
                .map_err(|e| AirgapError::Crypto(format!("Spark proof verify error: {e}")))?;
            if !ok {
                return Err(AirgapError::Crypto(
                    "Spark OwnershipProof failed verification".to_string(),
                ));
            }
            Ok(())
        }
    }
}
