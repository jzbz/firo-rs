//! 24-byte Firo P2P wire message envelope framing (`CMessageHeader`).

use firo_hashes::Sha256d;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::P2pError;

/// Fixed byte length of the Firo P2P message header.
pub const MESSAGE_HEADER_SIZE: usize = 24;

/// Maximum length of the null-padded ASCII command field in bytes.
pub const COMMAND_SIZE: usize = 12;

/// Maximum P2P message payload size (32 MiB, matching Firo Core `MAX_SIZE = 0x02000000`).
pub const MAX_MESSAGE_PAYLOAD: usize = 32 * 1024 * 1024;

/// Computes the 4-byte P2P payload checksum (`SHA256d(payload)[0..4]`).
#[inline]
pub fn payload_checksum(payload: &[u8]) -> [u8; 4] {
    let hash = Sha256d::hash(payload);
    let b = hash.as_bytes();
    [b[0], b[1], b[2], b[3]]
}

/// Decoded 24-byte P2P wire frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageHeader {
    /// 4-byte network magic (`pchMessageStart`).
    pub magic: [u8; 4],
    /// Null-padded 12-byte ASCII command name.
    pub command: [u8; COMMAND_SIZE],
    /// Payload length in bytes (little-endian on the wire).
    pub length: u32,
    /// First 4 bytes of `SHA256d(payload)`.
    pub checksum: [u8; 4],
}

impl MessageHeader {
    /// Builds a frame header from network magic, command string, and payload bytes.
    pub fn new(magic: [u8; 4], command: &str, payload: &[u8]) -> Result<Self, P2pError> {
        if command.is_empty() || command.len() > COMMAND_SIZE || !command.is_ascii() {
            return Err(P2pError::InvalidCommand(command.to_string()));
        }
        if payload.len() > MAX_MESSAGE_PAYLOAD {
            return Err(P2pError::PayloadTooLarge {
                size: payload.len(),
                max: MAX_MESSAGE_PAYLOAD,
            });
        }
        let mut cmd_bytes = [0u8; COMMAND_SIZE];
        cmd_bytes[..command.len()].copy_from_slice(command.as_bytes());

        Ok(Self {
            magic,
            command: cmd_bytes,
            length: payload.len() as u32,
            checksum: payload_checksum(payload),
        })
    }

    /// Serializes this header into its exact 24-byte wire representation.
    pub fn to_bytes(&self) -> [u8; MESSAGE_HEADER_SIZE] {
        let mut buf = [0u8; MESSAGE_HEADER_SIZE];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4..16].copy_from_slice(&self.command);
        buf[16..20].copy_from_slice(&self.length.to_le_bytes());
        buf[20..24].copy_from_slice(&self.checksum);
        buf
    }

    /// Parses a 24-byte wire header without validating magic or payload.
    pub fn from_bytes(bytes: &[u8; MESSAGE_HEADER_SIZE]) -> Self {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let mut command = [0u8; COMMAND_SIZE];
        command.copy_from_slice(&bytes[4..16]);
        let length = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mut checksum = [0u8; 4];
        checksum.copy_from_slice(&bytes[20..24]);
        Self {
            magic,
            command,
            length,
            checksum,
        }
    }

    /// Extracts the trimmed ASCII command name, rejecting trailing non-zero bytes after the
    /// first null byte or non-ASCII characters (matching `CMessageHeader::IsValid`).
    pub fn command_str(&self) -> Result<&str, P2pError> {
        let nul_pos = self
            .command
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(COMMAND_SIZE);
        if nul_pos == 0 {
            return Err(P2pError::InvalidCommand(String::new()));
        }
        // All bytes after the first null terminator must also be zero.
        if self.command[nul_pos..].iter().any(|&b| b != 0) {
            return Err(P2pError::InvalidCommand(format!("{:?}", self.command)));
        }
        let slice = &self.command[..nul_pos];
        if !slice.iter().all(u8::is_ascii_graphic) {
            return Err(P2pError::InvalidCommand(format!("{slice:?}")));
        }
        std::str::from_utf8(slice).map_err(|_| P2pError::InvalidCommand(format!("{slice:?}")))
    }
}

/// A framed raw P2P message with validated magic, command, and checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    /// Network magic bytes.
    pub magic: [u8; 4],
    /// Trimmed ASCII command name (e.g. `"version"`, `"clsig"`, `"mnlistdiff"`).
    pub command: String,
    /// Raw consensus-encoded message payload.
    pub payload: Vec<u8>,
}

impl RawMessage {
    /// Constructs a new raw message frame.
    pub fn new(magic: [u8; 4], command: impl Into<String>, payload: Vec<u8>) -> Self {
        Self {
            magic,
            command: command.into(),
            payload,
        }
    }

    /// Encodes the complete wire frame (24-byte header + payload).
    pub fn encode(&self) -> Result<Vec<u8>, P2pError> {
        let header = MessageHeader::new(self.magic, &self.command, &self.payload)?;
        let mut out = Vec::with_capacity(MESSAGE_HEADER_SIZE + self.payload.len());
        out.extend_from_slice(&header.to_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes a complete wire frame from a byte slice, checking network magic and checksum.
    pub fn decode(bytes: &[u8], expected_magic: [u8; 4]) -> Result<(Self, usize), P2pError> {
        if bytes.len() < MESSAGE_HEADER_SIZE {
            return Err(P2pError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated P2P header",
            )));
        }
        let mut hdr_bytes = [0u8; MESSAGE_HEADER_SIZE];
        hdr_bytes.copy_from_slice(&bytes[..MESSAGE_HEADER_SIZE]);
        let header = MessageHeader::from_bytes(&hdr_bytes);
        if header.magic != expected_magic {
            return Err(P2pError::InvalidMagic {
                expected: expected_magic,
                got: header.magic,
            });
        }
        let command = header.command_str()?.to_string();
        let len = header.length as usize;
        if len > MAX_MESSAGE_PAYLOAD {
            return Err(P2pError::PayloadTooLarge {
                size: len,
                max: MAX_MESSAGE_PAYLOAD,
            });
        }
        let total = MESSAGE_HEADER_SIZE + len;
        if bytes.len() < total {
            return Err(P2pError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated P2P payload",
            )));
        }
        let payload = bytes[MESSAGE_HEADER_SIZE..total].to_vec();
        let expected_checksum = payload_checksum(&payload);
        if header.checksum != expected_checksum {
            return Err(P2pError::InvalidChecksum {
                expected: expected_checksum,
                got: header.checksum,
            });
        }
        Ok((
            Self {
                magic: header.magic,
                command,
                payload,
            },
            total,
        ))
    }

    /// Writes this framed message to an async stream and flushes it.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<(), P2pError> {
        let header = MessageHeader::new(self.magic, &self.command, &self.payload)?;
        writer.write_all(&header.to_bytes()).await?;
        if !self.payload.is_empty() {
            writer.write_all(&self.payload).await?;
        }
        writer.flush().await?;
        Ok(())
    }

    /// Reads and validates one framed message from an async stream.
    pub async fn read_from<R: AsyncRead + Unpin>(
        reader: &mut R,
        expected_magic: [u8; 4],
    ) -> Result<Self, P2pError> {
        let mut hdr_bytes = [0u8; MESSAGE_HEADER_SIZE];
        reader.read_exact(&mut hdr_bytes).await?;
        let header = MessageHeader::from_bytes(&hdr_bytes);
        if header.magic != expected_magic {
            return Err(P2pError::InvalidMagic {
                expected: expected_magic,
                got: header.magic,
            });
        }
        let command = header.command_str()?.to_string();
        let len = header.length as usize;
        if len > MAX_MESSAGE_PAYLOAD {
            return Err(P2pError::PayloadTooLarge {
                size: len,
                max: MAX_MESSAGE_PAYLOAD,
            });
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        let expected_checksum = payload_checksum(&payload);
        if header.checksum != expected_checksum {
            return Err(P2pError::InvalidChecksum {
                expected: expected_checksum,
                got: header.checksum,
            });
        }
        Ok(Self {
            magic: header.magic,
            command,
            payload,
        })
    }
}
