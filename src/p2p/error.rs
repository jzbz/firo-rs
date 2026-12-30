//! Error types for Firo P2P wire framing and peer communication.

use alloc::string::String;

use std::fmt;

use crate::primitives::EncodeError;

/// Errors returned by Firo P2P wire framing, message decoding, and TCP peer operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum P2pError {
    /// Underlying socket / stream I/O error.
    Io(std::io::Error),
    /// Consensus serialization or deserialization failure.
    Encode(EncodeError),
    /// Network magic bytes did not match the expected Firo network.
    InvalidMagic {
        /// Expected 4-byte `pchMessageStart`.
        expected: [u8; 4],
        /// Received 4-byte magic.
        got: [u8; 4],
    },
    /// Message payload exceeded the protocol safety limit.
    PayloadTooLarge {
        /// Declared payload size in bytes.
        size: usize,
        /// Maximum allowed payload size in bytes.
        max: usize,
    },
    /// Payload SHA256d checksum mismatch.
    InvalidChecksum {
        /// Computed 4-byte checksum.
        expected: [u8; 4],
        /// Checksum carried in the message header.
        got: [u8; 4],
    },
    /// Message command name was empty, non-ASCII, or exceeded 12 bytes.
    InvalidCommand(String),
    /// Handshake or request received an unexpected message type.
    UnexpectedMessage {
        /// Expected command name.
        expected: &'static str,
        /// Actual command name received.
        got: String,
    },
    /// Peer handshake failed (for example, protocol version too old or self-connection).
    HandshakeFailed(String),
    /// Network I/O operation timed out.
    Timeout,
}

impl fmt::Display for P2pError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Encode(e) => write!(f, "consensus codec error: {e}"),
            Self::InvalidMagic { expected, got } => {
                write!(
                    f,
                    "invalid network magic: expected {expected:02x?}, got {got:02x?}"
                )
            }
            Self::PayloadTooLarge { size, max } => {
                write!(f, "P2P payload too large: {size} bytes (max {max})")
            }
            Self::InvalidChecksum { expected, got } => {
                write!(
                    f,
                    "invalid P2P checksum: expected {expected:02x?}, got {got:02x?}"
                )
            }
            Self::InvalidCommand(cmd) => write!(f, "invalid P2P command: {cmd:?}"),
            Self::UnexpectedMessage { expected, got } => {
                write!(
                    f,
                    "unexpected P2P message: expected {expected:?}, got {got:?}"
                )
            }
            Self::HandshakeFailed(msg) => write!(f, "P2P handshake failed: {msg}"),
            Self::Timeout => write!(f, "P2P operation timed out"),
        }
    }
}

impl std::error::Error for P2pError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Encode(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for P2pError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<EncodeError> for P2pError {
    fn from(err: EncodeError) -> Self {
        Self::Encode(err)
    }
}
