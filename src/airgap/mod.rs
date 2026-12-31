//! Air-gapped hardware-wallet interchange protocol for **Firo** (Foundation
//! Passport Prime <-> Firo Embers / `firo-purse`).
//!
//! Pure Rust, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, with zero C/C++
//! dependencies. Supports:
//!
//! - **Deterministic KeyOS `GetAppSeed` derivation** (`HMAC-SHA256(key = PASSPORT_APP_ID_BYTES, msg = master_entropy)`).
//! - **Depth-4 watch-only pairing (`firoview1...`, `UR:FIRO-ACCOUNT`, `.firoacct`)**:
//!   exports depth-4 external/internal `xpub`s (`m/44'/<coin>'/<acct>'/0` & `/1`)
//!   paired with a Spark [`crate::spark::FullViewKey`] or [`crate::spark::IncomingViewKey`]
//!   — never the depth-3 account `xpub`, isolating Firo Core's non-hardened Spark
//!   sibling branch (`.../6/1`).
//! - **Trustless Transparent & Spark Mint (`OP_SPARKMINT`) signing**: verifies
//!   every input against its funding transaction (`txid`, `value`, `script_pubkey`),
//!   re-derives input and change scripts from device keys, decodes `OP_RETURN`
//!   (including Rosen Bridge payloads) and refuses `>0` coin burns, and signs
//!   with RFC 6979 low-S ECDSA + device-TRNG Spark Mint Schnorr proofs.
//! - **Trustless Split Spark V2 Spend signing (`TRANSACTION_SPARK_V2`)**: the
//!   online watch-only companion builds the cover-set Grootle, Bulletproofs+, and
//!   Schnorr balance proofs using only `FullViewKey`; the offline hardware signer
//!   independently verifies every spent coin via `ivk`/`fvk`, re-derives every
//!   output `Coin`, enforces exact value conservation and the Exchange-address
//!   guardrail (`EXX`/`EXT` forbidden), binds `tx_sig_hash`, `mu`, and
//!   `ChaumV2Context`, and produces only the compact `ChaumProofV2` using
//!   [`crate::spark::Params::minimal`] (zero cover set, zero 2,128-point table).
//! - **Transparent, Exchange, and Spark (`OwnershipProof`) message signing**:
//!   compatible with `firod v0.14.18.2` (`signmessage` / `signmessagewithsparkaddress`).
//! - **Companion balance display (`balance.firo` / `UR:FIRO-BALANCE`)** with
//!   Spark + Transparent split and receive-index synchronization.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use sha3::{Digest, Keccak256};

pub mod balance;
pub mod keys;
pub mod message;
pub mod tx;
#[cfg(feature = "ur")]
pub mod ur;

pub use balance::{BalancePayload, format_balance_text, parse_balance_text};
pub use keys::{
    ACCOUNT_FORMAT_VERSION, AccountExportItem, AccountExportPackage, AccountQrPayload,
    BIP44_EXTERNAL_CHAIN, BIP44_INTERNAL_CHAIN, BIP44_PURPOSE, BIP44_SPARK_INDEX,
    BIP44_TEST_COIN_TYPE, DEFAULT_SPARK_NCOUNT, FiroAccountKeys, FiroAccountView,
    PASSPORT_APP_ID_BYTES, PASSPORT_APP_ID_HEX, SPARK_CHANGE_DIVERSIFIER, SparkViewMaterial,
    VIEW_BUNDLE_HRP, VIEW_BUNDLE_VERSION, bip44_coin_type, decode_firoview_bundle,
    derive_passport_app_seed, derive_passport_recovery_phrase, encode_firoview_bundle,
    format_fingerprint, master_xprv_from_app_seed, parse_fingerprint,
};
pub use message::{
    MAX_FIROMSG_BYTES, MAX_MESSAGE_BYTES, MESSAGE_FORMAT_VERSION, MessageKeyKind, MessageReview,
    SignMessageRequest, SignMessageResponse, review_sign_message, sign_firo_message,
    spark_message_scalar, verify_firo_message_signature,
};
pub use tx::{
    CoverSetAnchor, FiroSignRequest, FiroSignedTx, MAX_DEVICE_INPUTS, MAX_DEVICE_OUTPUTS,
    MAX_DEVICE_SPARK_INPUTS, MAX_FIROTX_BYTES, MAX_OP_RETURN_BYTES, OpReturnView,
    RecipientDisplayKind, RecipientView, SparkMintOutputMeta, SparkNameAction,
    SparkNameRequestMeta, SparkNameReview, SparkSpendInputMeta, SparkSpendOutputMeta,
    SparkSpendSignRequest, SparkSpendSignature, SparkTransparentOutputMeta, TX_FORMAT_VERSION,
    TransparentInputMeta, TransparentOutputMeta, TransparentSignRequest, TxKindDisplay,
    TxReviewSummary, VerifiedSignRequest, decode_sign_request, decode_signed_tx,
    encode_sign_request, encode_signed_tx, fee_is_worrying, locktime_warning, mint_serial_context,
    parse_op_return_script, review_sign_request, review_sign_request_verified, sign_request,
    sign_verified_request, verify_wire_network,
};
#[cfg(feature = "ur")]
pub use ur::{
    MAX_UR_MESSAGE_BYTES, MAX_UR_SEQUENCE_COUNT, UrFrameCollector, UrFrameStream, decode_single_ur,
    encode_single_ur, encode_ur_frames,
};

/// Blockchain Commons UR type for watch-only account export (`UR:FIRO-ACCOUNT/...`).
pub const UR_TYPE_ACCOUNT: &str = "firo-account";
/// Blockchain Commons UR type for unsigned transaction requests (`UR:FIRO-SIGN-REQUEST/...`).
pub const UR_TYPE_SIGN_REQUEST: &str = "firo-sign-request";
/// Blockchain Commons UR type for signed transactions / Spark Chaum responses (`UR:FIRO-SIGNED-TX/...`).
pub const UR_TYPE_SIGNED_TX: &str = "firo-signed-tx";
/// Blockchain Commons UR type for message signing requests (`UR:FIRO-SIGN-MESSAGE/...`).
pub const UR_TYPE_SIGN_MESSAGE: &str = "firo-sign-message";
/// Blockchain Commons UR type for signed message responses (`UR:FIRO-SIGNATURE/...`).
pub const UR_TYPE_SIGNATURE: &str = "firo-signature";
/// Blockchain Commons UR type for companion balance updates (`UR:FIRO-BALANCE/...`).
pub const UR_TYPE_BALANCE: &str = "firo-balance";

/// Maximum accepted companion balance payload length in bytes.
pub const MAX_BALANCE_BYTES: usize = 2048;

/// Error returned by air-gap encoding, validation, review, and signing operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AirgapError {
    /// CBOR or consensus encoding failed.
    Encode(String),
    /// CBOR, Bech32m, Base58, or consensus decoding failed.
    Decode(String),
    /// Request or payload violated structural, range, or security invariants.
    InvalidRequest(String),
    /// Package format version is unsupported.
    UnsupportedVersion(u8),
    /// Payload targeted a different Firo network than the active device network.
    NetworkMismatch {
        /// Network active on the device.
        expected: &'static str,
        /// Network declared by the payload.
        got: &'static str,
    },
    /// Account fingerprint did not match the active wallet/account/passphrase.
    FingerprintMismatch,
    /// Re-derived input or change script/address did not match the request.
    ScriptMismatch(String),
    /// Funding transaction verification failed (txid, vout, value, or script mismatch).
    FundingMismatch(String),
    /// Spark spends are forbidden from paying Firo Exchange (`EXX`/`EXT`) addresses.
    ExchangeAddressForbidden(String),
    /// Underlying key derivation or cryptographic operation failed.
    Crypto(String),
}

impl fmt::Display for AirgapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(msg) => write!(f, "Encode error: {msg}"),
            Self::Decode(msg) => write!(f, "Decode error: {msg}"),
            Self::InvalidRequest(msg) => f.write_str(msg),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported airgap format version {v}"),
            Self::NetworkMismatch { expected, got } => write!(
                f,
                "Request is for {got}, but device is set to {expected}. Switch network and try again."
            ),
            Self::FingerprintMismatch => {
                f.write_str("This request belongs to a different wallet, account, or passphrase.")
            }
            Self::ScriptMismatch(msg) => write!(f, "Script/address verification failed: {msg}"),
            Self::FundingMismatch(msg) => {
                write!(f, "Funding transaction verification failed: {msg}")
            }
            Self::ExchangeAddressForbidden(addr) => write!(
                f,
                "Spark spends cannot pay Exchange address {addr} (use a standard transparent address first)."
            ),
            Self::Crypto(msg) => write!(f, "Cryptographic error: {msg}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AirgapError {}

/// Wire network byte mapping matching `firo-purse` and `firoview1...` (`0..=3`).
#[must_use]
pub const fn network_to_wire_id(network: crate::primitives::Network) -> u8 {
    match network {
        crate::primitives::Network::Mainnet => 0,
        crate::primitives::Network::Testnet => 1,
        crate::primitives::Network::Devnet => 2,
        crate::primitives::Network::Regtest => 3,
    }
}

/// Converts a wire network byte (`0..=3`) back to [`crate::primitives::Network`].
#[must_use]
pub const fn network_from_wire_id(id: u8) -> Option<crate::primitives::Network> {
    match id {
        0 => Some(crate::primitives::Network::Mainnet),
        1 => Some(crate::primitives::Network::Testnet),
        2 => Some(crate::primitives::Network::Devnet),
        3 => Some(crate::primitives::Network::Regtest),
        _ => None,
    }
}

/// Canonical lowercase wire name for `network`.
#[must_use]
pub const fn network_wire_name(network: crate::primitives::Network) -> &'static str {
    match network {
        crate::primitives::Network::Mainnet => "mainnet",
        crate::primitives::Network::Testnet => "testnet",
        crate::primitives::Network::Devnet => "devnet",
        crate::primitives::Network::Regtest => "regtest",
    }
}

/// Human-readable display label for `network`.
#[must_use]
pub const fn network_display_name(network: crate::primitives::Network) -> &'static str {
    match network {
        crate::primitives::Network::Mainnet => "Mainnet",
        crate::primitives::Network::Testnet => "Testnet",
        crate::primitives::Network::Devnet => "Devnet",
        crate::primitives::Network::Regtest => "Regtest",
    }
}

/// Parses a wire network name (`mainnet`, `testnet`, `testnet3`, `devnet`, `regtest`).
#[must_use]
pub fn parse_network_wire_name(s: &str) -> Option<crate::primitives::Network> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Some(crate::primitives::Network::Mainnet),
        "testnet" | "testnet3" | "test" => Some(crate::primitives::Network::Testnet),
        "devnet" => Some(crate::primitives::Network::Devnet),
        "regtest" => Some(crate::primitives::Network::Regtest),
        _ => None,
    }
}

/// Format satoshis (`1e8 = 1 FIRO`) as a human-readable FIRO string (minimum 4dp,
/// full 8dp precision when non-zero digits appear beyond 4dp).
#[must_use]
pub fn format_firo_sats(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    let mut s = format!("{whole}.{frac:08}");
    let dot = s.find('.').unwrap_or(s.len());
    while s.ends_with('0') && s.len() > dot + 5 {
        s.pop();
    }
    format!("{s} FIRO")
}

/// True for Unicode BiDi override/isolate controls, zero-width/invisible format
/// characters, Unicode Tags, variation selectors, Hangul/Braille fillers, and
/// Unicode line/paragraph separators that can spoof display text.
#[must_use]
pub const fn is_bidi_or_invisible_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Strips control, BiDi, zero-width, and invisible characters and caps length on
/// untrusted display strings.
#[must_use]
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Encodes `bytes` as lowercase hexadecimal.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Decodes an even-length ASCII hex string into raw bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, AirgapError> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(AirgapError::Decode("hex string has odd length".to_string()));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])
            .ok_or_else(|| AirgapError::Decode("invalid hex character".to_string()))?;
        let lo = hex_nibble(bytes[i + 1])
            .ok_or_else(|| AirgapError::Decode("invalid hex character".to_string()))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Split an address into emphasized start/end 5-char verification groups for
/// human comparison on Passport Prime's screen.
///
/// Works cleanly for both 34–36 char Transparent/Exchange addresses and 145-char
/// Bech32m Spark (`sm1...`/`st1...`) addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkedAddress {
    /// Leading 5-char verification group (highlighted).
    pub top_first: String,
    /// Middle groups on the upper lines.
    pub top_rest: String,
    /// Middle groups on the lower lines.
    pub bottom_rest: String,
    /// Trailing verification group (highlighted).
    pub bottom_last: String,
}

/// Splits `addr` into visual 5-character verification groups.
#[must_use]
pub fn chunk_address(addr: &str) -> ChunkedAddress {
    let groups: Vec<String> = addr
        .as_bytes()
        .chunks(5)
        .map(|c| core::str::from_utf8(c).unwrap_or("").to_string())
        .collect();
    if groups.len() <= 8 {
        let split = groups.len().div_ceil(2);
        let (top, bottom) = groups.split_at(split);
        ChunkedAddress {
            top_first: top.first().cloned().unwrap_or_default(),
            top_rest: top.get(1..).unwrap_or(&[]).join(" "),
            bottom_rest: bottom
                .get(..bottom.len().saturating_sub(1))
                .unwrap_or(&[])
                .join(" "),
            bottom_last: bottom.last().cloned().unwrap_or_default(),
        }
    } else {
        // Long Spark Bech32m addresses (~145 chars = 29 groups): highlight first
        // two groups (`sm1xx xxxxx`) and trailing checksum group, wrapping middle.
        let top_first = groups[..2].join(" ");
        let mid_end = groups.len().saturating_sub(2);
        let mid = &groups[2..mid_end];
        let split = mid.len().div_ceil(2);
        let (upper, lower) = mid.split_at(split);
        let bottom_last = groups[mid_end..].join(" ");
        ChunkedAddress {
            top_first,
            top_rest: upper.join(" "),
            bottom_rest: lower.join(" "),
            bottom_last,
        }
    }
}

/// Decoded Rosen Bridge `OP_RETURN` lock payload (`firo-qt` / `firo-embers` parity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosenBridgeSummary {
    /// Destination chain numeric ID (`0..=7`).
    pub to_chain_id: u8,
    /// Human-readable destination chain name.
    pub to_chain_name: &'static str,
    /// Bridge fee in satoshis.
    pub bridge_fee_sat: u64,
    /// Destination network fee in satoshis.
    pub network_fee_sat: u64,
    /// Formatted destination address (EIP-55 `0x...` for Ethereum/BNB, ASCII or hex otherwise).
    pub to_address: String,
}

/// Maps Rosen Bridge destination chain byte IDs to canonical chain names.
#[must_use]
pub const fn rosen_chain_name(id: u8) -> Option<&'static str> {
    match id {
        0 => Some("Ergo"),
        1 => Some("Cardano"),
        2 => Some("Bitcoin"),
        3 => Some("Ethereum"),
        4 => Some("BNB Chain"),
        5 => Some("Dogecoin"),
        6 => Some("Bitcoin Runes"),
        7 => Some("Firo"),
        _ => None,
    }
}

/// Attempts to parse a binary Rosen Bridge `OP_RETURN` payload:
/// `[toChain:1][bridgeFee:8 BE][networkFee:8 BE][addrLen:1][toAddress:addrLen]`.
#[must_use]
pub fn try_parse_rosen_payload(data: &[u8]) -> Option<RosenBridgeSummary> {
    if data.len() < 19 {
        return None;
    }
    let to_chain_id = data[0];
    let to_chain_name = rosen_chain_name(to_chain_id)?;
    let bridge_fee_sat = u64::from_be_bytes(data[1..9].try_into().ok()?);
    let network_fee_sat = u64::from_be_bytes(data[9..17].try_into().ok()?);
    let addr_len = usize::from(data[17]);
    if addr_len == 0 || data.len() != 18 + addr_len {
        return None;
    }
    let raw_addr = &data[18..];
    let to_address = if matches!(to_chain_id, 3 | 4) {
        if raw_addr.len() != 20 {
            return None;
        }
        format_eip55_address(raw_addr)
    } else if raw_addr.iter().all(u8::is_ascii_graphic) {
        core::str::from_utf8(raw_addr).map_or_else(
            |_| format!("0x{}", encode_hex_lower(raw_addr)),
            ToString::to_string,
        )
    } else {
        format!("0x{}", encode_hex_lower(raw_addr))
    };
    Some(RosenBridgeSummary {
        to_chain_id,
        to_chain_name,
        bridge_fee_sat,
        network_fee_sat,
        to_address,
    })
}

/// Formats a 20-byte EVM address using EIP-55 mixed-case Keccak-256 checksum.
#[must_use]
pub fn format_eip55_address(addr20: &[u8]) -> String {
    let hex_lower = encode_hex_lower(addr20);
    let hash = Keccak256::digest(hex_lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in hex_lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}
