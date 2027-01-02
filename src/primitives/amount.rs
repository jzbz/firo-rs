//! Firo monetary amounts and fee rates.
//!
//! Matches `src/amount.h` in Firo Core:
//! - `COIN = 100_000_000` satoshis per FIRO.
//! - `MAX_MONEY = 21_000_000 * COIN` (consensus sanity bound).

use core::fmt;
use core::ops::{Add, Sub};

use crate::primitives::encoding::{Decodable, Encodable, EncodeError, Read, Write};

/// Number of satoshis (base units) per 1 FIRO.
pub const COIN: u64 = 100_000_000;

/// Number of satoshis per 0.01 FIRO.
pub const CENT: u64 = 1_000_000;

/// Maximum valid monetary amount in consensus rules (`21_000_000 * COIN`).
pub const MAX_MONEY: u64 = 21_000_000 * COIN;

/// Error returned when parsing or constructing a Firo [`Amount`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AmountError {
    /// Value exceeded `u64::MAX` or `i64::MAX` during conversion/parsing.
    Overflow,
    /// Value was negative when an unsigned amount was required.
    Negative,
    /// Decimal string had more than 8 fractional digits or invalid syntax.
    InvalidFormat,
}

impl fmt::Display for AmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow => write!(f, "amount overflow"),
            Self::Negative => write!(f, "amount cannot be negative"),
            Self::InvalidFormat => write!(f, "invalid FIRO amount format"),
        }
    }
}

impl core::error::Error for AmountError {}

/// Non-negative Firo amount denominated in satoshis (`1 FIRO = 10^8 satoshis`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(transparent)]
pub struct Amount(u64);

impl Amount {
    /// Zero FIRO.
    pub const ZERO: Self = Self(0);

    /// One satoshi (`0.00000001 FIRO`).
    pub const ONE_SAT: Self = Self(1);

    /// One FIRO (`100_000_000` satoshis).
    pub const ONE_FIRO: Self = Self(COIN);

    /// Consensus maximum amount (`21_000_000 FIRO`).
    pub const MAX_MONEY: Self = Self(MAX_MONEY);

    /// Constructs an `Amount` from satoshis.
    #[inline]
    pub const fn from_sat(satoshis: u64) -> Self {
        Self(satoshis)
    }

    /// Constructs an `Amount` from whole FIRO units, checking for overflow.
    #[inline]
    pub const fn from_firo(whole_firo: u64) -> Option<Self> {
        match whole_firo.checked_mul(COIN) {
            Some(sats) => Some(Self(sats)),
            None => None,
        }
    }

    /// Parses a decimal FIRO string such as `"12.345"` or `"0.00000001"`.
    pub fn from_firo_str(s: &str) -> Result<Self, AmountError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(AmountError::InvalidFormat);
        }
        let (is_neg, s) = if let Some(rest) = s.strip_prefix('-') {
            (true, rest)
        } else {
            (false, s.strip_prefix('+').unwrap_or(s))
        };
        if s.is_empty() {
            return Err(AmountError::InvalidFormat);
        }
        let (whole_str, frac_str) = match s.split_once('.') {
            Some((w, f)) => {
                if f.contains('.') || f.len() > 8 || (w.is_empty() && f.is_empty()) {
                    return Err(AmountError::InvalidFormat);
                }
                (w, f)
            }
            None => (s, ""),
        };
        if !whole_str.bytes().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(AmountError::InvalidFormat);
        }
        if is_neg {
            return Err(AmountError::Negative);
        }

        let whole: u64 = if whole_str.is_empty() {
            0
        } else {
            whole_str.parse().map_err(|_| AmountError::Overflow)?
        };

        let mut frac: u64 = 0;
        if !frac_str.is_empty() {
            let parsed: u64 = frac_str.parse().map_err(|_| AmountError::Overflow)?;
            let scale = 10u64.pow((8 - frac_str.len()) as u32);
            frac = parsed.checked_mul(scale).ok_or(AmountError::Overflow)?;
        }

        let total = whole
            .checked_mul(COIN)
            .and_then(|w| w.checked_add(frac))
            .ok_or(AmountError::Overflow)?;
        Ok(Self(total))
    }

    /// Returns the amount in satoshis.
    #[inline]
    pub const fn to_sat(self) -> u64 {
        self.0
    }

    /// Returns `true` if the amount lies within `[0, MAX_MONEY]`.
    #[inline]
    pub const fn in_money_range(self) -> bool {
        self.0 <= MAX_MONEY
    }

    /// Checked addition.
    #[inline]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Checked subtraction.
    #[inline]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Checked multiplication by a scalar.
    #[inline]
    pub const fn checked_mul(self, rhs: u64) -> Option<Self> {
        match self.0.checked_mul(rhs) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / COIN;
        let frac = self.0 % COIN;
        write!(f, "{whole}.{frac:08} FIRO")
    }
}

impl Add for Amount {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self::Output {
        self.checked_add(rhs).expect("Amount addition overflow")
    }
}

impl Sub for Amount {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self::Output {
        self.checked_sub(rhs).expect("Amount subtraction underflow")
    }
}

impl Encodable for Amount {
    #[inline]
    fn consensus_encode<W: Write + ?Sized>(&self, writer: &mut W) -> Result<usize, EncodeError> {
        self.0.consensus_encode(writer)
    }
}

impl Decodable for Amount {
    #[inline]
    fn consensus_decode<R: Read + ?Sized>(reader: &mut R) -> Result<Self, EncodeError> {
        u64::consensus_decode(reader).map(Self)
    }
}

/// Fee rate in satoshis per 1,000 bytes (matching Firo Core `CFeeRate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FeeRate(u64);

impl FeeRate {
    /// Constructs a fee rate from satoshis per kilobyte (1,000 bytes).
    #[inline]
    pub const fn from_sat_per_kb(sat_per_kb: u64) -> Self {
        Self(sat_per_kb)
    }

    /// Returns the fee rate in satoshis per 1,000 bytes.
    #[inline]
    pub const fn sat_per_kb(self) -> u64 {
        self.0
    }

    /// Computes the fee for a serialized transaction of `bytes` size, matching
    /// Firo Core `CFeeRate::GetFee(size_t nBytes)`.
    #[inline]
    pub const fn fee_for_bytes(self, bytes: usize) -> Amount {
        let fee = (self.0 as u128 * bytes as u128) / 1000;
        let fee = if fee == 0 && bytes > 0 && self.0 > 0 {
            1
        } else if fee > u64::MAX as u128 {
            u64::MAX
        } else {
            fee as u64
        };
        Amount::from_sat(fee)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn amount_parsing_and_formatting() {
        assert_eq!(Amount::from_firo_str("0").unwrap(), Amount::ZERO);
        assert_eq!(Amount::from_firo_str("1").unwrap(), Amount::ONE_FIRO);
        assert_eq!(
            Amount::from_firo_str("0.00000001").unwrap(),
            Amount::ONE_SAT
        );
        assert_eq!(
            Amount::from_firo_str("12.345").unwrap(),
            Amount::from_sat(1_234_500_000)
        );
        assert_eq!(
            Amount::from_sat(1_234_500_000).to_string(),
            "12.34500000 FIRO"
        );
        assert!(Amount::MAX_MONEY.in_money_range());
        assert!(!Amount::from_sat(MAX_MONEY + 1).in_money_range());
        assert_eq!(Amount::from_firo_str("-1"), Err(AmountError::Negative));
        assert_eq!(
            Amount::from_firo_str("1.123456789"),
            Err(AmountError::InvalidFormat)
        );
    }

    #[test]
    fn fee_rate_calculation() {
        let rate = FeeRate::from_sat_per_kb(1000);
        assert_eq!(rate.fee_for_bytes(250), Amount::from_sat(250));
        assert_eq!(rate.fee_for_bytes(0), Amount::ZERO);
        assert_eq!(
            FeeRate::from_sat_per_kb(u64::MAX).fee_for_bytes(2000),
            Amount::from_sat(u64::MAX)
        );
    }

    #[test]
    fn bare_plus_sign_is_rejected_as_invalid_format() {
        assert_eq!(Amount::from_firo_str("+"), Err(AmountError::InvalidFormat));
        assert_eq!(
            Amount::from_firo_str(" + "),
            Err(AmountError::InvalidFormat)
        );
        assert_eq!(Amount::from_firo_str("+0").unwrap(), Amount::ZERO);
        assert_eq!(
            Amount::from_firo_str("+1.5").unwrap(),
            Amount::from_sat(150_000_000)
        );
    }
}
