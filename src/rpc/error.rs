//! Error types for the `firod` JSON-RPC client.

use alloc::string::String;

use std::fmt;

use crate::primitives::EncodeError;

/// Errors returned by [`crate::rpc::FiroRpcClient`].
#[derive(Debug)]
#[non_exhaustive]
pub enum RpcError {
    /// Transport or HTTP client error from `reqwest`.
    Http(reqwest::Error),
    /// Non-success HTTP response that did not contain a JSON-RPC error object.
    HttpStatus {
        /// HTTP status code (e.g. 401, 403, 500).
        status: u16,
        /// Raw response body text.
        body: String,
    },
    /// JSON serialization or deserialization error.
    Json(serde_json::Error),
    /// Error object returned by `firod` in the JSON-RPC response.
    Rpc {
        /// Numeric JSON-RPC / Bitcoin Core error code.
        code: i64,
        /// Error message from `firod`.
        message: String,
    },
    /// Failed to read a `.cookie` authentication file.
    CookieIo(std::io::Error),
    /// Cookie file did not contain a valid `username:password` pair.
    InvalidCookieFormat,
    /// Hex string returned by `firod` could not be decoded.
    HexDecode(String),
    /// Consensus deserialization of a raw transaction, block, or header failed.
    ConsensusDecode(EncodeError),
    /// JSON-RPC response contained neither a `result` nor an `error`.
    MissingResult,
    /// Batch response length did not match the number of requests sent.
    BatchLengthMismatch {
        /// Number of requests submitted.
        expected: usize,
        /// Number of responses returned.
        got: usize,
    },
    /// Caller supplied an invalid RPC argument before sending the request.
    InvalidParameter(String),
    /// HTTP response body exceeded the configured maximum byte limit.
    ResponseTooLarge {
        /// Configured byte limit that was exceeded.
        limit: usize,
    },
    /// JSON-RPC response `id` did not match the request `id` (or was duplicated in a batch).
    ResponseIdMismatch {
        /// Expected request ID (or batch base ID).
        expected: u64,
        /// Received response ID, if present.
        got: Option<u64>,
    },
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(e) => write!(f, "HTTP transport error: {e}"),
            Self::HttpStatus { status, body } => {
                write!(f, "HTTP error {status}: {body}")
            }
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Rpc { code, message } => write!(f, "firod RPC error ({code}): {message}"),
            Self::CookieIo(e) => write!(f, "failed to read RPC cookie file: {e}"),
            Self::InvalidCookieFormat => write!(f, "invalid RPC cookie file format"),
            Self::HexDecode(msg) => write!(f, "hex decode error: {msg}"),
            Self::ConsensusDecode(e) => write!(f, "consensus decode error: {e}"),
            Self::MissingResult => write!(f, "JSON-RPC response missing result field"),
            Self::BatchLengthMismatch { expected, got } => {
                write!(
                    f,
                    "JSON-RPC batch length mismatch: expected {expected}, got {got}"
                )
            }
            Self::InvalidParameter(msg) => write!(f, "invalid RPC parameter: {msg}"),
            Self::ResponseTooLarge { limit } => {
                write!(
                    f,
                    "HTTP RPC response exceeded maximum size of {limit} bytes"
                )
            }
            Self::ResponseIdMismatch { expected, got } => {
                write!(
                    f,
                    "JSON-RPC response id mismatch: expected {expected}, got {got:?}"
                )
            }
        }
    }
}

impl std::error::Error for RpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Http(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::CookieIo(e) => Some(e),
            Self::ConsensusDecode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<reqwest::Error> for RpcError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err)
    }
}

impl From<serde_json::Error> for RpcError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<EncodeError> for RpcError {
    fn from(err: EncodeError) -> Self {
        Self::ConsensusDecode(err)
    }
}
