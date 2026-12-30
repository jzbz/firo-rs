//! Blockchain Commons UR 2.0 encoding, constant-memory animated Luby fountain
//! streaming (`UrFrameStream`), and multi-part decoding (`UrFrameCollector`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::AirgapError;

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

/// Decodes a single-part UR string and verifies its `ur_type`.
pub fn decode_single_ur(ur_string: &str, expected_type: &str) -> Result<Vec<u8>, AirgapError> {
    let lower = ur_string.trim().to_ascii_lowercase();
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
            foundation_ur::bytewords::decode(message, foundation_ur::bytewords::Style::Minimal)
                .map_err(|e| AirgapError::Decode(format!("Invalid UR bytewords: {e:?}")))
        }
        foundation_ur::UR::SinglePartDeserialized { message, .. } => Ok(message.to_vec()),
        foundation_ur::UR::MultiPart { .. }
        | foundation_ur::UR::MultiPartDeserialized { .. } => Err(AirgapError::InvalidRequest(
            "Expected single-part UR, received multi-part frame".to_string(),
        )),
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

impl UrFrameStream {
    /// Initializes a streaming UR frame generator for `payload`.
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
        let mut probe = foundation_ur::Encoder::new();
        probe.start(ur_type, payload, frag);
        let seq_len = probe.sequence_count().max(1);
        let first = probe.next_part();
        let (fragment_len, checksum) = match first.as_part() {
            Some(p) => (p.data.len().max(1), p.checksum),
            None => (
                foundation_ur::fountain::fragment_length(payload.len(), frag).max(1),
                0,
            ),
        };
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
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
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

/// Incremental multi-part (or single-part) UR decoder for companion wallets.
#[derive(Default)]
pub struct UrFrameCollector {
    decoder: foundation_ur::Decoder,
    expected_type: Option<String>,
}

impl UrFrameCollector {
    /// Creates a new UR collector expecting `expected_type` (lowercase, e.g. `"firo-signed-tx"`).
    #[must_use]
    pub fn new(expected_type: &str) -> Self {
        Self {
            decoder: foundation_ur::Decoder::default(),
            expected_type: Some(expected_type.to_ascii_lowercase()),
        }
    }

    /// Feeds one scanned or pasted UR frame (or newline-separated sequence of frames).
    /// Returns `Ok(Some(payload))` once reassembly is complete, or `Ok(None)` if more
    /// frames are needed.
    pub fn feed(&mut self, ur_frame: &str) -> Result<Option<Vec<u8>>, AirgapError> {
        let lower = ur_frame.trim().to_ascii_lowercase();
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
                return Ok(Some(bytes));
            }
            foundation_ur::UR::SinglePartDeserialized { message, .. } => {
                return Ok(Some(message.to_vec()));
            }
            other => {
                self.decoder.receive(other).map_err(|e| {
                    AirgapError::Decode(format!("UR fountain decode failed: {e:?}"))
                })?;
            }
        }
        if self.decoder.is_complete() {
            let msg = self
                .decoder
                .message()
                .map_err(|e| AirgapError::Decode(format!("UR message decode failed: {e:?}")))?
                .ok_or_else(|| AirgapError::Decode("UR decoder complete without message".to_string()))?;
            Ok(Some(msg.to_vec()))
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
