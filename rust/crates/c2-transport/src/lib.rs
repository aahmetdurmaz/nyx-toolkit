//! Pluggable transport layer.
//!
//! A transport moves whole JSON frames between agent/server. Protocols with
//! size limits (DNS TXT, SMTP bodies, IMAP/POP messages) use the fragmenter:
//! every piece is an ASCII line `C2F1|<id>|<seq>|<total>|<base64>` that any of
//! those carriers can hold.

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransportError {
    #[error("transport closed")]
    Closed,
    #[error("io: {0}")]
    Io(String),
    #[error("protocol: {0}")]
    Protocol(String),
}

#[async_trait]
pub trait Transport: Send {
    fn name(&self) -> &'static str;
    async fn send(&mut self, frame: &str) -> Result<(), TransportError>;
    /// Blocks until a frame is available; `Ok(None)` means the transport is
    /// closed and no further frames will arrive.
    async fn recv(&mut self) -> Result<Option<String>, TransportError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Ws,
    HttpPoll,
    Dns,
    SmtpImap,
    SmtpPop,
}

impl TransportKind {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.to_ascii_lowercase().as_str() {
            "ws" | "websocket" => Ok(Self::Ws),
            "http" | "http-poll" => Ok(Self::HttpPoll),
            "dns" | "dns-txt" => Ok(Self::Dns),
            "smtp-imap" | "mail" => Ok(Self::SmtpImap),
            "smtp-pop" | "pop" => Ok(Self::SmtpPop),
            other => Err(format!("bilinmeyen tasima: {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ws => "ws",
            Self::HttpPoll => "http-poll",
            Self::Dns => "dns",
            Self::SmtpImap => "smtp-imap",
            Self::SmtpPop => "smtp-pop",
        }
    }

    pub fn parse_list(value: &str) -> Vec<TransportKind> {
        value
            .split(',')
            .filter_map(|part| TransportKind::parse(part.trim()).ok())
            .collect()
    }
}

pub const HEADER: &str = "C2F1";
pub const DEFAULT_MAX_CHUNK: usize = 180;
pub const MAX_TOTAL_CHUNKS: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("bad header")]
    Header,
    #[error("bad base64")]
    Base64,
    #[error("bad field")]
    Field,
    #[error("id mismatch")]
    IdMismatch,
    #[error("too many chunks")]
    TooManyChunks,
}

/// Splits one frame into carrier-safe lines.
pub fn split_frame(id: &str, payload: &[u8], max_chunk: usize) -> Vec<String> {
    if payload.is_empty() {
        return vec![format!("{HEADER}|{id}|0|1|")];
    }
    let max_chunk = max_chunk.max(1);
    let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
    let total = chunks.len();
    let mut out = Vec::with_capacity(total);
    for (index, chunk) in chunks.iter().enumerate() {
        out.push(format!(
            "{HEADER}|{id}|{index}|{total}|{}",
            STANDARD_NO_PAD.encode(chunk)
        ));
    }
    out
}

/// Collects fragments belonging to one frame id. Out-of-order arrival and
/// duplicates are fine; a different id is rejected and the caller starts a
/// new reassembler.
#[derive(Default)]
pub struct Reassembler {
    id: Option<String>,
    total: usize,
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    max_total: usize,
}

impl Reassembler {
    pub fn new() -> Self {
        Self {
            max_total: MAX_TOTAL_CHUNKS,
            ..Self::default()
        }
    }

    pub fn with_max_total(max_total: usize) -> Self {
        Self {
            max_total: max_total.max(1),
            ..Self::default()
        }
    }

    /// Reassembles raw bytes. DNS carries sealed frames, which are not UTF-8.
    pub fn accept_bytes(&mut self, line: &str) -> Result<Option<Vec<u8>>, FrameError> {
        let rest = line
            .strip_prefix(&format!("{HEADER}|"))
            .ok_or(FrameError::Header)?;
        let mut fields = rest.splitn(4, '|');
        let id = fields.next().ok_or(FrameError::Field)?;
        let seq: usize = fields
            .next()
            .ok_or(FrameError::Field)?
            .parse()
            .map_err(|_| FrameError::Field)?;
        let total: usize = fields
            .next()
            .ok_or(FrameError::Field)?
            .parse()
            .map_err(|_| FrameError::Field)?;
        let data = fields.next().unwrap_or("");

        if total == 0 || total > self.max_total || seq >= total {
            return Err(FrameError::TooManyChunks);
        }
        match &self.id {
            None => {
                self.id = Some(id.to_string());
                self.total = total;
                self.parts = vec![None; total];
            }
            Some(current) if current != id => return Err(FrameError::IdMismatch),
            Some(_) if total != self.total => return Err(FrameError::Field),
            Some(_) => {}
        }

        if self.parts[seq].is_none() {
            let bytes = if data.is_empty() {
                Vec::new()
            } else {
                STANDARD_NO_PAD
                    .decode(data)
                    .or_else(|_| STANDARD.decode(data))
                    .map_err(|_| FrameError::Base64)?
            };
            self.parts[seq] = Some(bytes);
            self.received += 1;
        }

        if self.received == self.total {
            let mut payload = Vec::new();
            for part in &self.parts {
                payload.extend_from_slice(part.as_deref().unwrap_or(&[]));
            }
            *self = Reassembler {
                max_total: self.max_total,
                ..Reassembler::default()
            };
            return Ok(Some(payload));
        }
        Ok(None)
    }

    /// Text frames (mail bodies, JSON) still come back as a String.
    pub fn accept(&mut self, line: &str) -> Result<Option<String>, FrameError> {
        match self.accept_bytes(line)? {
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| FrameError::Base64),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_transport_names() {
        assert_eq!(TransportKind::parse("WS").unwrap(), TransportKind::Ws);
        assert_eq!(
            TransportKind::parse("http-poll").unwrap(),
            TransportKind::HttpPoll
        );
        assert_eq!(TransportKind::parse("dns-txt").unwrap(), TransportKind::Dns);
        assert_eq!(
            TransportKind::parse("mail").unwrap(),
            TransportKind::SmtpImap
        );
        assert_eq!(TransportKind::parse("pop").unwrap(), TransportKind::SmtpPop);
        assert!(TransportKind::parse("carrier-pigeon").is_err());
        assert_eq!(
            TransportKind::parse_list("ws,dns,bogus"),
            vec![TransportKind::Ws, TransportKind::Dns]
        );
    }

    #[test]
    fn round_trips_across_multiple_chunks() {
        let payload = "merhaba dünya, bu bir çerçeve".repeat(20);
        let id = "ab12cd34";
        let lines = split_frame(id, payload.as_bytes(), 32);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|line| line.is_ascii()));

        let mut reassembler = Reassembler::new();
        let mut assembled = None;
        for line in lines.iter().rev() {
            if let Some(frame) = reassembler.accept(line).unwrap() {
                assembled = Some(frame);
            }
        }
        assert_eq!(assembled.as_deref(), Some(payload.as_str()));
    }

    #[test]
    fn duplicates_are_ignored() {
        let lines = split_frame("id1", b"hello world", 4);
        let mut reassembler = Reassembler::new();
        let mut assembled = None;
        for line in lines.iter().chain(lines.iter()) {
            if let Some(frame) = reassembler.accept(line).unwrap() {
                assembled = Some(frame);
            }
        }
        assert_eq!(assembled.as_deref(), Some("hello world"));
    }

    #[test]
    fn rejects_mismatched_ids_and_bad_chunks() {
        let mut reassembler = Reassembler::new();
        assert!(reassembler.accept("C2F1|a|0|1|aGk").unwrap().is_some());
        reassembler = Reassembler::new();
        reassembler.accept("C2F1|a|0|2|aGk").unwrap();
        assert_eq!(
            reassembler.accept("C2F1|b|1|2|aGk"),
            Err(FrameError::IdMismatch)
        );
        assert_eq!(
            Reassembler::new().accept("C2F1|x|0|99|aGk"),
            Err(FrameError::TooManyChunks)
        );
        assert_eq!(
            Reassembler::new().accept("C2F1|x|0|1|!!!"),
            Err(FrameError::Base64)
        );
        assert_eq!(Reassembler::new().accept("nope"), Err(FrameError::Header));
    }

    #[test]
    fn empty_payload_produces_one_frame() {
        let lines = split_frame("empty", b"", 10);
        assert_eq!(lines.len(), 1);
        let mut reassembler = Reassembler::new();
        assert_eq!(reassembler.accept(&lines[0]).unwrap().as_deref(), Some(""));
    }
}
