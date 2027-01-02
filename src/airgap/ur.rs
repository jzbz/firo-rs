//! Blockchain Commons UR 2.0 encoding, constant-memory animated Luby fountain
//! streaming (`UrFrameStream`), and multi-part decoding (`UrFrameCollector`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::airgap::AirgapError;

/// Default upper bound on reassembled UR payload bytes (512 KiB).
pub const MAX_UR_MESSAGE_BYTES: usize = 512 * 1024;
/// Default upper bound on multi-part UR fountain sequence count (bounds memory & CPU).
pub const MAX_UR_SEQUENCE_COUNT: u32 = 4096;

/// Encodes raw payload bytes as an uppercase single-part UR string (`UR:<TYPE>/<BYTEWORDS>`).
#[must_use]
pub fn encode_single_ur(ur_type: &str, payload: &[u8]) -> String {
    let bw = foundation_ur::bytewords::encode(payload, foundation_ur::bytewords::Style::Minimal);
    let mut out = String::with_capacity(4 + ur_type.len() + bw.len());
    out.push_str("UR:");
    out.push_str(ur_type);
    out.push('/');
    out.push_str(&bw);
    out.make_ascii_uppercase();
    out
}

/// Decodes a single-part UR string and verifies its `ur_type`, enforcing
/// [`MAX_UR_MESSAGE_BYTES`] before allocating decoded output.
pub fn decode_single_ur(ur_string: &str, expected_type: &str) -> Result<Vec<u8>, AirgapError> {
    let trimmed = ur_string.trim();
    let max_frame_chars = MAX_UR_MESSAGE_BYTES.saturating_mul(2).saturating_add(256);
    if trimmed.len() > max_frame_chars {
        return Err(AirgapError::InvalidRequest(
            "UR single-part string exceeds maximum allowed length".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let ur = foundation_ur::UR::parse(&lower)
        .map_err(|e| AirgapError::Decode(format!("Invalid UR: {e:?}")))?;
    if ur.as_type() != expected_type {
        return Err(AirgapError::InvalidRequest(format!(
            "Expected UR type {expected_type}, got {}",
            ur.as_type()
        )));
    }
    match ur {
        foundation_ur::UR::SinglePart { message, .. } => {
            let bytes =
                foundation_ur::bytewords::decode(message, foundation_ur::bytewords::Style::Minimal)
                    .map_err(|e| AirgapError::Decode(format!("Invalid UR bytewords: {e:?}")))?;
            if bytes.len() > MAX_UR_MESSAGE_BYTES {
                return Err(AirgapError::InvalidRequest(format!(
                    "UR single-part payload exceeds maximum {MAX_UR_MESSAGE_BYTES} bytes"
                )));
            }
            Ok(bytes)
        }
        foundation_ur::UR::SinglePartDeserialized { message, .. } => {
            if message.len() > MAX_UR_MESSAGE_BYTES {
                return Err(AirgapError::InvalidRequest(format!(
                    "UR single-part payload exceeds maximum {MAX_UR_MESSAGE_BYTES} bytes"
                )));
            }
            Ok(message.to_vec())
        }
        foundation_ur::UR::MultiPart { .. } | foundation_ur::UR::MultiPartDeserialized { .. } => {
            Err(AirgapError::InvalidRequest(
                "Expected single-part UR, received multi-part frame".to_string(),
            ))
        }
    }
}

/// Encodes raw payload bytes into uppercase UR frames (single-part when small,
/// otherwise Luby fountain multi-part frames suitable for an animated QR loop).
#[must_use]
pub fn encode_ur_frames(ur_type: &str, payload: &[u8], max_fragment_len: usize) -> Vec<String> {
    let frag = max_fragment_len.max(40);
    if payload.len() <= frag {
        return vec![encode_single_ur(ur_type, payload)];
    }
    let mut enc = foundation_ur::Encoder::new();
    enc.start(ur_type, payload, frag);
    let seq_len = enc.sequence_count().max(1) as usize;
    let count = (seq_len + (seq_len / 2).max(2)).min(seq_len.saturating_mul(2).max(2));
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let mut s = enc.next_part().to_string();
        s.make_ascii_uppercase();
        frames.push(s);
    }
    frames
}

/// Constant-memory streaming UR frame producer for animated multi-part QR output
/// on Passport Prime (avoids materializing a `Vec<String>` of fountain parts in RAM).
pub struct UrFrameStream {
    ur_type: &'static str,
    fragment_len: usize,
    seq_len: u32,
    checksum: u32,
    next_seq: u32,
    is_multipart: bool,
    chooser: foundation_ur::fountain::chooser::FragmentChooser,
    scratch: Vec<u8>,
}

/// Computes IEEE 802.3 CRC-32 (ISO-HDLC), matching Blockchain Commons UR fountain checksums.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

impl UrFrameStream {
    /// Initializes a streaming UR frame generator for `payload` directly without
    /// instantiating a throwaway `foundation_ur::Encoder`.
    #[must_use]
    pub fn new(ur_type: &'static str, payload: &[u8], max_fragment_len: usize) -> Self {
        let frag = max_fragment_len.max(40);
        if payload.len() <= frag {
            return Self {
                ur_type,
                fragment_len: payload.len(),
                seq_len: 1,
                checksum: 0,
                next_seq: 0,
                is_multipart: false,
                chooser: foundation_ur::fountain::chooser::FragmentChooser::new(),
                scratch: Vec::new(),
            };
        }
        let fragment_len = foundation_ur::fountain::fragment_length(payload.len(), frag).max(1);
        let seq_len = u32::try_from(payload.len().div_ceil(fragment_len))
            .unwrap_or(u32::MAX)
            .max(1);
        let checksum = crc32_ieee(payload);
        Self {
            ur_type,
            fragment_len,
            seq_len,
            checksum,
            next_seq: 0,
            is_multipart: true,
            chooser: foundation_ur::fountain::chooser::FragmentChooser::new(),
            scratch: vec![0u8; fragment_len],
        }
    }

    /// Returns `true` if `payload` requires multi-part animated UR frames.
    #[must_use]
    pub const fn is_multipart(&self) -> bool {
        self.is_multipart
    }

    /// Produces the next uppercase UR string and `(display_index, sequence_len)`.
    pub fn next_frame(&mut self, payload: &[u8]) -> Option<(String, usize, usize)> {
        if payload.is_empty() {
            return None;
        }
        if !self.is_multipart {
            self.next_seq = 1;
            return Some((encode_single_ur(self.ur_type, payload), 0, 1));
        }
        // Periodically cycle back to pure single-fragment parts `1..=seq_len` so a scanner
        // joining mid-stream does not wait indefinitely on mixed Luby frames or wrap u32.
        let cycle_cap = self.seq_len.saturating_mul(8).max(64);
        if self.next_seq >= cycle_cap {
            self.next_seq = 1;
        } else {
            self.next_seq += 1;
        }
        let indexes: BTreeSet<usize> =
            self.chooser
                .choose_fragments(self.next_seq, self.seq_len, self.checksum);
        self.scratch.fill(0);
        for index in indexes {
            let start = index.saturating_mul(self.fragment_len);
            if let Some(rest) = payload.get(start..) {
                let slice = rest.get(..self.fragment_len).unwrap_or(rest);
                for (dst, &src) in self.scratch.iter_mut().zip(slice.iter()) {
                    *dst ^= src;
                }
            }
        }
        let part = foundation_ur::fountain::part::Part {
            sequence: self.next_seq,
            sequence_count: self.seq_len,
            message_length: payload.len(),
            checksum: self.checksum,
            data: &self.scratch,
        };
        let ur = foundation_ur::UR::MultiPartDeserialized {
            ur_type: self.ur_type,
            fragment: part,
        };
        let mut s = ur.to_string();
        s.make_ascii_uppercase();
        let display_idx = ((self.next_seq - 1) % self.seq_len) as usize;
        Some((s, display_idx, self.seq_len as usize))
    }
}

/// Incremental multi-part (or single-part) UR decoder for companion wallets,
/// enforcing strict header, length, and sequence-count bounds before touching
/// `foundation_ur::Decoder`.
pub struct UrFrameCollector {
    decoder: foundation_ur::Decoder,
    expected_type: Option<String>,
    max_message_bytes: usize,
    max_sequence_count: u32,
    active_session: Option<(String, u32, usize, u32)>,
}

impl Default for UrFrameCollector {
    fn default() -> Self {
        Self {
            decoder: foundation_ur::Decoder::default(),
            expected_type: None,
            max_message_bytes: MAX_UR_MESSAGE_BYTES,
            max_sequence_count: MAX_UR_SEQUENCE_COUNT,
            active_session: None,
        }
    }
}

impl UrFrameCollector {
    /// Creates a new UR collector expecting `expected_type` (lowercase, e.g. `"firo-signed-tx"`).
    #[must_use]
    pub fn new(expected_type: &str) -> Self {
        Self::new_with_limits(expected_type, MAX_UR_MESSAGE_BYTES, MAX_UR_SEQUENCE_COUNT)
    }

    /// Creates a new UR collector with explicit payload byte and sequence-count caps.
    #[must_use]
    pub fn new_with_limits(
        expected_type: &str,
        max_message_bytes: usize,
        max_sequence_count: u32,
    ) -> Self {
        Self {
            decoder: foundation_ur::Decoder::default(),
            expected_type: Some(expected_type.to_ascii_lowercase()),
            max_message_bytes: max_message_bytes.max(1),
            max_sequence_count: max_sequence_count.max(1),
            active_session: None,
        }
    }

    /// Resets any partial multi-part reassembly state.
    pub fn reset(&mut self) {
        self.decoder = foundation_ur::Decoder::default();
        self.active_session = None;
    }

    fn sync_session(&mut self, ur_type: &str, part: &foundation_ur::fountain::part::Part<'_>) {
        let key = (
            ur_type.to_ascii_lowercase(),
            part.sequence_count,
            part.message_length,
            part.checksum,
        );
        if self.active_session.as_ref() != Some(&key) {
            self.decoder = foundation_ur::Decoder::default();
            self.active_session = Some(key);
        }
    }

    fn validate_part(
        &self,
        part: &foundation_ur::fountain::part::Part<'_>,
    ) -> Result<(), AirgapError> {
        if part.sequence == 0 || part.sequence_count == 0 {
            return Err(AirgapError::Decode(
                "UR multi-part sequence and sequence_count must be positive".to_string(),
            ));
        }
        if part.sequence_count > self.max_sequence_count {
            return Err(AirgapError::InvalidRequest(format!(
                "UR sequence_count {} exceeds maximum {}",
                part.sequence_count, self.max_sequence_count
            )));
        }
        if part.message_length == 0 || part.message_length > self.max_message_bytes {
            return Err(AirgapError::InvalidRequest(format!(
                "UR message_length {} out of bounds (1..={})",
                part.message_length, self.max_message_bytes
            )));
        }
        if part.data.is_empty() || part.data.len() > part.message_length {
            return Err(AirgapError::Decode(
                "UR fragment length out of range".to_string(),
            ));
        }
        let seq_count = usize::try_from(part.sequence_count)
            .map_err(|_| AirgapError::InvalidRequest("UR sequence_count overflow".to_string()))?;
        let total_cap = part.data.len().checked_mul(seq_count).ok_or_else(|| {
            AirgapError::InvalidRequest("UR fragment capacity overflow".to_string())
        })?;
        if part.message_length > total_cap {
            return Err(AirgapError::Decode(
                "UR message_length exceeds sequence_count * fragment_length".to_string(),
            ));
        }
        let max_padded_cap = self.max_message_bytes.saturating_add(part.data.len());
        if total_cap > max_padded_cap {
            return Err(AirgapError::InvalidRequest(
                "UR padded buffer size exceeds maximum allowed payload".to_string(),
            ));
        }
        // Reject wildly oversized padding on small messages (at most 1 extra fragment slack).
        if total_cap.saturating_sub(part.message_length) >= part.data.len() {
            return Err(AirgapError::Decode(
                "UR fragment_length/sequence_count inconsistent with message_length".to_string(),
            ));
        }
        Ok(())
    }

    /// Feeds one scanned or pasted UR frame (or newline-separated sequence of frames).
    /// Returns `Ok(Some(payload))` once reassembly is complete, or `Ok(None)` if more
    /// frames are needed.
    pub fn feed(&mut self, ur_frame: &str) -> Result<Option<Vec<u8>>, AirgapError> {
        let max_batch_lines = usize::try_from(self.max_sequence_count)
            .unwrap_or(MAX_UR_SEQUENCE_COUNT as usize)
            .saturating_mul(4)
            .max(16);
        let mut fed_any = false;
        let mut lines_seen = 0usize;
        for line in ur_frame.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            lines_seen += 1;
            if lines_seen > max_batch_lines {
                return Err(AirgapError::InvalidRequest(
                    "UR frame batch exceeds maximum frame count".to_string(),
                ));
            }
            fed_any = true;
            if let Some(done) = self.feed_single(trimmed)? {
                return Ok(Some(done));
            }
        }
        if !fed_any {
            return Err(AirgapError::Decode("Empty UR frame".to_string()));
        }
        Ok(None)
    }

    fn feed_single(&mut self, trimmed: &str) -> Result<Option<Vec<u8>>, AirgapError> {
        let max_frame_chars = self.max_message_bytes.saturating_mul(2).saturating_add(256);
        if trimmed.len() > max_frame_chars {
            return Err(AirgapError::InvalidRequest(
                "UR frame exceeds maximum allowed length".to_string(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let ur = foundation_ur::UR::parse(&lower)
            .map_err(|e| AirgapError::Decode(format!("Invalid UR frame: {e:?}")))?;
        if let Some(exp) = &self.expected_type
            && ur.as_type() != exp.as_str()
        {
            return Err(AirgapError::InvalidRequest(format!(
                "Expected UR type {exp}, got {}",
                ur.as_type()
            )));
        }
        match ur {
            foundation_ur::UR::SinglePart { message, .. } => {
                let bytes = foundation_ur::bytewords::decode(
                    message,
                    foundation_ur::bytewords::Style::Minimal,
                )
                .map_err(|e| AirgapError::Decode(format!("Invalid UR bytewords: {e:?}")))?;
                if bytes.len() > self.max_message_bytes {
                    return Err(AirgapError::InvalidRequest(format!(
                        "UR single-part payload exceeds maximum {} bytes",
                        self.max_message_bytes
                    )));
                }
                self.reset();
                return Ok(Some(bytes));
            }
            foundation_ur::UR::SinglePartDeserialized { message, .. } => {
                if message.len() > self.max_message_bytes {
                    return Err(AirgapError::InvalidRequest(format!(
                        "UR single-part payload exceeds maximum {} bytes",
                        self.max_message_bytes
                    )));
                }
                self.reset();
                return Ok(Some(message.to_vec()));
            }
            foundation_ur::UR::MultiPart {
                ur_type,
                fragment,
                sequence,
                sequence_count,
            } => {
                if sequence == 0 || sequence_count == 0 || sequence_count > self.max_sequence_count
                {
                    return Err(AirgapError::InvalidRequest(format!(
                        "UR multi-part header {sequence}-{sequence_count} out of bounds"
                    )));
                }
                let raw_cbor = foundation_ur::bytewords::decode(
                    fragment,
                    foundation_ur::bytewords::Style::Minimal,
                )
                .map_err(|e| AirgapError::Decode(format!("Invalid UR part bytewords: {e:?}")))?;
                let mut d = minicbor::Decoder::new(&raw_cbor);
                if d.array()
                    .map_err(|e| AirgapError::Decode(format!("Invalid UR part CBOR: {e}")))?
                    != Some(5)
                {
                    return Err(AirgapError::Decode(
                        "Invalid UR part CBOR array length".to_string(),
                    ));
                }
                let part_seq = d
                    .u32()
                    .map_err(|e| AirgapError::Decode(format!("Invalid UR part sequence: {e}")))?;
                let part_seq_count = d.u32().map_err(|e| {
                    AirgapError::Decode(format!("Invalid UR part sequence_count: {e}"))
                })?;
                let part_msg_len_u32 = d.u32().map_err(|e| {
                    AirgapError::Decode(format!("Invalid UR part message_length: {e}"))
                })?;
                let part_checksum = d
                    .u32()
                    .map_err(|e| AirgapError::Decode(format!("Invalid UR part checksum: {e}")))?;
                let part_data = d
                    .bytes()
                    .map_err(|e| AirgapError::Decode(format!("Invalid UR part data: {e}")))?;
                if d.position() != raw_cbor.len() {
                    return Err(AirgapError::Decode(
                        "Trailing bytes in UR multi-part CBOR".to_string(),
                    ));
                }
                if part_seq != sequence || part_seq_count != sequence_count {
                    return Err(AirgapError::Decode(
                        "UR multi-part CBOR header does not match URI sequence header".to_string(),
                    ));
                }
                let part_msg_len = usize::try_from(part_msg_len_u32).map_err(|_| {
                    AirgapError::InvalidRequest("UR message_length overflow".to_string())
                })?;
                let part = foundation_ur::fountain::part::Part {
                    sequence: part_seq,
                    sequence_count: part_seq_count,
                    message_length: part_msg_len,
                    checksum: part_checksum,
                    data: part_data,
                };
                self.validate_part(&part)?;
                self.sync_session(ur_type, &part);
                let validated_ur = foundation_ur::UR::MultiPartDeserialized {
                    ur_type,
                    fragment: part,
                };
                self.decoder.receive(validated_ur).map_err(|e| {
                    AirgapError::Decode(format!("UR fountain decode failed: {e:?}"))
                })?;
            }
            foundation_ur::UR::MultiPartDeserialized { ur_type, fragment } => {
                self.validate_part(&fragment)?;
                self.sync_session(ur_type, &fragment);
                self.decoder
                    .receive(foundation_ur::UR::MultiPartDeserialized { ur_type, fragment })
                    .map_err(|e| {
                        AirgapError::Decode(format!("UR fountain decode failed: {e:?}"))
                    })?;
            }
        }
        if self.decoder.is_complete() {
            let msg = self
                .decoder
                .message()
                .map_err(|e| AirgapError::Decode(format!("UR message decode failed: {e:?}")))?
                .ok_or_else(|| {
                    AirgapError::Decode("UR decoder complete without message".to_string())
                })?;
            if msg.len() > self.max_message_bytes {
                self.reset();
                return Err(AirgapError::InvalidRequest(
                    "Reassembled UR payload exceeded maximum size".to_string(),
                ));
            }
            if let Some((_, _, expected_len, expected_crc)) = &self.active_session
                && (msg.len() != *expected_len || crc32_ieee(msg) != *expected_crc)
            {
                self.reset();
                return Err(AirgapError::Decode(
                    "UR fountain CRC32 checksum mismatch".to_string(),
                ));
            }
            let out = msg.to_vec();
            self.reset();
            Ok(Some(out))
        } else {
            Ok(None)
        }
    }

    /// Current estimated completion fraction in `0.0..=1.0`.
    #[must_use]
    pub fn progress(&self) -> f64 {
        self.decoder.estimated_percent_complete()
    }
}
