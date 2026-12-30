//! Companion-reported passive balance display (`balance.firo` / `UR:FIRO-BALANCE/...`).
//!
//! Balance data is strictly cosmetic — signing always verifies real funding
//! transactions and Spark coins independently.

use alloc::format;
use alloc::string::{String, ToString};
use core::fmt::Write as _;

use crate::primitives::Network;
use serde::{Deserialize, Serialize};

use crate::airgap::keys::{format_fingerprint, parse_fingerprint};
use crate::airgap::{
    AirgapError, MAX_BALANCE_BYTES, network_wire_name, parse_network_wire_name, sanitize_text,
};

const HARDENED_BIT: u32 = 0x8000_0000;
const MAX_SPARK_INDEX: u64 = i32::MAX as u64;
const BALANCE_FORMAT_VERSION: u8 = 1;
const MAX_FIRO_SUPPLY: f64 = 21_000_000.0;

/// Sanitized companion-reported balance (passive display only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalancePayload {
    /// Optional target network reported by the companion.
    pub network: Option<String>,
    /// Optional 8-hex account fingerprint identifying which account this snapshot describes.
    pub account_fp: Option<String>,
    /// Formatted total balance (e.g. `"124.5000 FIRO"`).
    pub firo_display: String,
    /// Optional formatted Spark private balance (e.g. `"100.0000 FIRO"`).
    #[serde(default)]
    pub spark_display: String,
    /// Optional formatted transparent balance (e.g. `"24.5000 FIRO"`).
    #[serde(default)]
    pub transparent_display: String,
    /// Optional formatted fiat value (e.g. `"$185.20 USD"`).
    pub fiat_display: String,
    /// Sanitized source/timestamp note.
    pub source_note: String,
    /// Next transparent receive index reported by companion (applied on import, not persisted here).
    #[serde(skip)]
    pub next_index: Option<u32>,
    /// Next Spark diversifier index reported by companion (applied on import, not persisted here).
    #[serde(skip)]
    pub next_spark_index: Option<u64>,
}

impl BalancePayload {
    /// Resolves `self.network` into a [`Network`] if present and valid.
    #[must_use]
    pub fn parsed_network(&self) -> Option<Network> {
        self.network.as_deref().and_then(parse_network_wire_name)
    }
}

/// Parses and strictly sanitizes a companion balance `key=value` payload.
///
/// Supported keys: `version`, `network`, `account_fp`, `firo`, `spark`,
/// `transparent`, `fiat`/`usd`, `currency`, `via`, `asof`, `next_index`,
/// `next_spark_index`.
pub fn parse_balance_text(text: &str, default_via: &str) -> Result<BalancePayload, AirgapError> {
    if text.len() > MAX_BALANCE_BYTES {
        return Err(AirgapError::InvalidRequest(
            "Balance payload too large".to_string(),
        ));
    }

    let mut firo = String::new();
    let mut spark = String::new();
    let mut transparent = String::new();
    let mut fiat = String::new();
    let mut currency = "USD".to_string();
    let mut via = String::new();
    let mut asof = String::new();
    let mut network: Option<String> = None;
    let mut account_fp: Option<String> = None;
    let mut next_index: Option<u32> = None;
    let mut next_spark_index: Option<u64> = None;

    for line in text.lines().take(32) {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "version" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        let ver = v_trimmed.parse::<u8>().map_err(|_| {
                            AirgapError::InvalidRequest(
                                "Invalid balance payload version".to_string(),
                            )
                        })?;
                        if ver != BALANCE_FORMAT_VERSION {
                            return Err(AirgapError::UnsupportedVersion(ver));
                        }
                    }
                }
                "firo" => firo = v.trim().to_string(),
                "spark" => spark = v.trim().to_string(),
                "transparent" | "trans" => transparent = v.trim().to_string(),
                "fiat" | "usd" => fiat = v.trim().to_string(),
                "currency" => {
                    let c = sanitize_text(v, 8).to_ascii_uppercase();
                    if !c.is_empty() && c.chars().all(|ch| ch.is_ascii_alphabetic()) {
                        currency = c;
                    }
                }
                "via" => via = sanitize_text(v, 24),
                "asof" => asof = sanitize_text(v, 28),
                "network" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        let parsed = parse_network_wire_name(v_trimmed).ok_or_else(|| {
                            AirgapError::InvalidRequest(format!(
                                "Unsupported balance network \"{}\"",
                                sanitize_text(v_trimmed, 24)
                            ))
                        })?;
                        network = Some(network_wire_name(parsed).to_string());
                    }
                }
                "account_fp" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        let fp = parse_fingerprint(v_trimmed).ok_or_else(|| {
                            AirgapError::InvalidRequest(
                                "Invalid balance account fingerprint".to_string(),
                            )
                        })?;
                        account_fp = Some(format_fingerprint(fp));
                    }
                }
                "next_index" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        if !v_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(AirgapError::InvalidRequest(
                                "Invalid balance next_index".to_string(),
                            ));
                        }
                        let idx = v_trimmed
                            .parse::<u32>()
                            .ok()
                            .filter(|i| *i < HARDENED_BIT)
                            .ok_or_else(|| {
                                AirgapError::InvalidRequest(
                                    "Invalid balance next_index".to_string(),
                                )
                            })?;
                        next_index = Some(idx);
                    }
                }
                "next_spark_index" => {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        if !v_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(AirgapError::InvalidRequest(
                                "Invalid balance next_spark_index".to_string(),
                            ));
                        }
                        let idx = v_trimmed
                            .parse::<u64>()
                            .ok()
                            .filter(|&i| i <= MAX_SPARK_INDEX)
                            .ok_or_else(|| {
                                AirgapError::InvalidRequest(
                                    "Invalid balance next_spark_index".to_string(),
                                )
                            })?;
                        next_spark_index = Some(idx);
                    }
                }
                _ => {}
            }
        }
    }

    let firo_val = parse_firo_float(&firo).ok_or_else(|| {
        AirgapError::InvalidRequest("Balance payload missing valid firo amount".to_string())
    })?;
    let firo_display = format_firo_float(firo_val);

    let spark_display = if spark.is_empty() {
        String::new()
    } else {
        let v = parse_firo_float(&spark).ok_or_else(|| {
            AirgapError::InvalidRequest("Invalid spark balance amount".to_string())
        })?;
        format_firo_float(v)
    };

    let transparent_display = if transparent.is_empty() {
        String::new()
    } else {
        let v = parse_firo_float(&transparent).ok_or_else(|| {
            AirgapError::InvalidRequest("Invalid transparent balance amount".to_string())
        })?;
        format_firo_float(v)
    };

    let fiat_display = fiat
        .parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && (0.0..1e12).contains(n))
        .map(|n| format_fiat_amount(if n == 0.0 { 0.0 } else { n }, &currency))
        .unwrap_or_default();

    let transport = if via.is_empty() {
        sanitize_text(default_via, 24)
    } else {
        via
    };
    let source_note = if asof.is_empty() {
        format!("Updated via {transport}")
    } else {
        format!("Updated via {transport} · {asof}")
    };

    Ok(BalancePayload {
        network,
        account_fp,
        firo_display,
        spark_display,
        transparent_display,
        fiat_display,
        source_note,
        next_index,
        next_spark_index,
    })
}

/// Formats a companion balance export (`balance.firo` / `UR:FIRO-BALANCE`) from
/// satoshi totals and optional fiat/index metadata.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn format_balance_text(
    network: Network,
    account_fp: Option<&str>,
    total_sat: u64,
    spark_sat: u64,
    transparent_sat: u64,
    fiat_usd: Option<f64>,
    via: &str,
    asof: &str,
    next_index: Option<u32>,
    next_spark_index: Option<u64>,
) -> String {
    let mut out = String::new();
    out.push_str("version=1\n");
    let _ = writeln!(out, "network={}", network_wire_name(network));
    if let Some(fp) = account_fp.filter(|s| !s.trim().is_empty()) {
        let _ = writeln!(out, "account_fp={}", fp.trim().to_ascii_lowercase());
    }
    let _ = writeln!(out, "firo={}", sats_to_decimal_str(total_sat));
    let _ = writeln!(out, "spark={}", sats_to_decimal_str(spark_sat));
    let _ = writeln!(out, "transparent={}", sats_to_decimal_str(transparent_sat));
    if let Some(usd) = fiat_usd.filter(|n| n.is_finite() && *n >= 0.0) {
        let _ = writeln!(out, "fiat={usd:.2}\ncurrency=USD");
    }
    if !via.trim().is_empty() {
        let _ = writeln!(out, "via={}", sanitize_text(via, 24));
    }
    if !asof.trim().is_empty() {
        let _ = writeln!(out, "asof={}", sanitize_text(asof, 28));
    }
    if let Some(idx) = next_index {
        let _ = writeln!(out, "next_index={idx}");
    }
    if let Some(sidx) = next_spark_index {
        let _ = writeln!(out, "next_spark_index={sidx}");
    }
    out
}

fn sats_to_decimal_str(sats: u64) -> String {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    format!("{whole}.{frac:08}")
}

fn parse_firo_float(raw: &str) -> Option<f64> {
    let v: f64 = raw.parse().ok()?;
    if !v.is_finite() || !(0.0..=MAX_FIRO_SUPPLY).contains(&v) {
        return None;
    }
    Some(if v == 0.0 { 0.0 } else { v })
}

fn format_firo_float(val: f64) -> String {
    let mut s = format!("{val:.4}");
    if val >= 1000.0
        && let Some((int_part, frac)) = s.split_once('.')
    {
        s = format!("{}.{frac}", insert_thousands(int_part));
    }
    format!("{s} FIRO")
}

fn format_fiat_amount(val: f64, currency: &str) -> String {
    let s = format!("{val:.2}");
    let (int_part, frac) = s.split_once('.').unwrap_or((&s, "00"));
    let grouped = insert_thousands(int_part);
    match currency {
        "USD" => format!("${grouped}.{frac} USD"),
        "EUR" => format!("€{grouped}.{frac}"),
        "GBP" => format!("£{grouped}.{frac}"),
        other => format!("{grouped}.{frac} {other}"),
    }
}

fn insert_thousands(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}
