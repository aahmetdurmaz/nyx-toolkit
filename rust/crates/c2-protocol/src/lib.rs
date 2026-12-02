//! Wire protocol shared by server and agent.
//!
//! Mirrors `agent/protocol.js`: the message type constants and the validation
//! rules that guard every frame the server accepts.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

pub mod msg {
    pub const HELLO: &str = "hello";
    pub const TASK: &str = "task";
    pub const OUT: &str = "out";
    pub const DONE: &str = "done";
    pub const PTY_OPEN: &str = "pty-open";
    pub const PTY_IN: &str = "pty-in";
    pub const PTY_OUT: &str = "pty-out";
    pub const PTY_RESIZE: &str = "pty-resize";
    pub const PTY_CLOSE: &str = "pty-close";
    pub const PING: &str = "ping";
    pub const PONG: &str = "pong";
    pub const DOWNLOAD: &str = "download";
    pub const DL_BEGIN: &str = "dl-begin";
    pub const DL_CHUNK: &str = "dl-chunk";
    pub const DL_END: &str = "dl-end";
    pub const DL_ERROR: &str = "dl-error";
    pub const RECONFIGURE: &str = "reconfigure";
    pub const MSG: &str = "msg";
    pub const ACK: &str = "ack";
    /// Remove the agent from this host and exit.
    pub const UNINSTALL: &str = "uninstall";
    /// Operator changed the offline beacon mode.
    pub const BEACON: &str = "beacon";
    /// Server asks the agent to open a TCP stream to the fixed forward target.
    pub const FWD_OPEN: &str = "fwd-open";
    /// Agent reports the target connection is up.
    pub const FWD_OPENED: &str = "fwd-opened";
    /// One chunk of forwarded bytes (canonical base64).
    pub const FWD_DATA: &str = "fwd-data";
    /// Bytes written to the far end, credited back to the sending window.
    pub const FWD_ACK: &str = "fwd-ack";
    /// Either side ended the stream.
    pub const FWD_CLOSE: &str = "fwd-close";
    /// Agent could not open or drive the target connection.
    pub const FWD_ERROR: &str = "fwd-error";

    pub const ALL: &[&str] = &[
        HELLO,
        TASK,
        OUT,
        DONE,
        PTY_OPEN,
        PTY_IN,
        PTY_OUT,
        PTY_RESIZE,
        PTY_CLOSE,
        PING,
        PONG,
        DOWNLOAD,
        DL_BEGIN,
        DL_CHUNK,
        DL_END,
        DL_ERROR,
        RECONFIGURE,
        MSG,
        ACK,
        UNINSTALL,
        BEACON,
        FWD_OPEN,
        FWD_OPENED,
        FWD_DATA,
        FWD_ACK,
        FWD_CLOSE,
        FWD_ERROR,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidationError(pub &'static str);

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ValidationError {}

fn is_non_empty_str(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| !s.is_empty())
}

fn is_integer(value: &Value) -> bool {
    value
        .as_f64()
        .is_some_and(|n| n.is_finite() && n.fract() == 0.0)
}

fn is_positive_integer(value: &Value) -> bool {
    is_integer(value) && value.as_f64().is_some_and(|n| n > 0.0)
}

fn is_base64(text: &str) -> bool {
    !text.is_empty()
        && STANDARD
            .decode(text)
            .map(|bytes| STANDARD.encode(bytes) == text)
            .unwrap_or(false)
}

/// Largest raw payload one `fwd-data` frame may carry. The sender chunks at
/// this size; validation rejects anything bigger so a buggy peer cannot make
/// the receiver buffer arbitrary frames.
pub const MAX_FWD_CHUNK: usize = 16 * 1024;

/// Validates a decoded JSON message. The error strings are part of the wire
/// contract with the Node implementation and its tests.
pub fn validate(value: &Value) -> Result<(), ValidationError> {
    let object = value.as_object().ok_or(ValidationError("not-object"))?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or(ValidationError("unknown-type"))?;
    if !msg::ALL.contains(&kind) {
        return Err(ValidationError("unknown-type"));
    }

    match kind {
        msg::HELLO => {
            if !is_non_empty_str(object.get("token")) {
                return Err(ValidationError("token-required"));
            }
            if !is_non_empty_str(object.get("id")) {
                return Err(ValidationError("id-required"));
            }
        }
        msg::TASK => {
            if !object.get("id").is_some_and(is_integer) {
                return Err(ValidationError("id-required"));
            }
            if !object.get("cmd").is_some_and(Value::is_string) {
                return Err(ValidationError("cmd-required"));
            }
        }
        msg::PTY_IN | msg::PTY_OUT => {
            if !object
                .get("data")
                .and_then(Value::as_str)
                .is_some_and(is_base64)
            {
                return Err(ValidationError("data-required"));
            }
        }
        msg::PTY_RESIZE => {
            if !object.get("cols").is_some_and(is_positive_integer) {
                return Err(ValidationError("cols-required"));
            }
            if !object.get("rows").is_some_and(is_positive_integer) {
                return Err(ValidationError("rows-required"));
            }
        }
        msg::DL_BEGIN | msg::DL_CHUNK | msg::DL_END | msg::DL_ERROR => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
            if kind == msg::DL_CHUNK {
                if !object.get("seq").is_some_and(is_integer) {
                    return Err(ValidationError("seq-required"));
                }
                if !object
                    .get("data")
                    .and_then(Value::as_str)
                    .is_some_and(is_base64)
                {
                    return Err(ValidationError("data-required"));
                }
            }
        }
        msg::MSG => {
            if !is_non_empty_str(object.get("topic")) {
                return Err(ValidationError("topic-required"));
            }
            if !is_non_empty_str(object.get("id")) {
                return Err(ValidationError("id-required"));
            }
        }
        msg::ACK => {
            if !is_non_empty_str(object.get("topic")) {
                return Err(ValidationError("topic-required"));
            }
            if !object.get("seq").is_some_and(is_integer) {
                return Err(ValidationError("seq-required"));
            }
        }
        msg::DOWNLOAD => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
            if !is_non_empty_str(object.get("path")) {
                return Err(ValidationError("path-required"));
            }
        }
        msg::FWD_OPEN => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
            if !is_non_empty_str(object.get("host")) {
                return Err(ValidationError("host-required"));
            }
            let port_ok = object.get("port").is_some_and(|port| {
                is_positive_integer(port) && port.as_f64().is_some_and(|n| n <= 65535.0)
            });
            if !port_ok {
                return Err(ValidationError("port-required"));
            }
        }
        msg::FWD_OPENED | msg::FWD_CLOSE => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
        }
        msg::FWD_DATA => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
            let Some(text) = object
                .get("data")
                .and_then(Value::as_str)
                .filter(|text| is_base64(text))
            else {
                return Err(ValidationError("data-required"));
            };
            if b64_decode(text)
                .map(|bytes| bytes.len())
                .unwrap_or(0)
                > MAX_FWD_CHUNK
            {
                return Err(ValidationError("data-too-large"));
            }
        }
        msg::FWD_ACK => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
            let count_ok = object
                .get("n")
                .is_some_and(|n| is_integer(n) && n.as_f64().is_some_and(|v| v >= 0.0));
            if !count_ok {
                return Err(ValidationError("n-required"));
            }
        }
        msg::FWD_ERROR => {
            if !object.get("id").is_some_and(is_positive_integer) {
                return Err(ValidationError("id-required"));
            }
            if !is_non_empty_str(object.get("error")) {
                return Err(ValidationError("error-required"));
            }
        }
        _ => {}
    }

    Ok(())
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Application-layer AEAD for transports that are not covered by the Noise
/// channel (DNS names/answers, mail bodies). `nonce(24) || ciphertext`.
pub mod seal {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

    pub const NONCE: usize = 24;

    pub fn key_from_hex(text: &str) -> Option<[u8; 32]> {
        let text = text.trim();
        if text.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
            let pair = std::str::from_utf8(chunk).ok()?;
            out[index] = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(out)
    }

    pub fn key_hex(key: &[u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for byte in key {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    /// Encrypts with a fresh random nonce; the nonce travels with the frame.
    pub fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
        let mut nonce = [0u8; NONCE];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        match cipher.encrypt(XNonce::from_slice(&nonce), plain) {
            Ok(mut sealed) => {
                let mut out = Vec::with_capacity(NONCE + sealed.len());
                out.extend_from_slice(&nonce);
                out.append(&mut sealed);
                out
            }
            // Encryption only fails on absurd sizes; callers treat an empty
            // frame as a dropped packet.
            Err(_) => Vec::new(),
        }
    }

    pub fn open(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() <= NONCE {
            return None;
        }
        let (nonce, body) = sealed.split_at(NONCE);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
        cipher.decrypt(XNonce::from_slice(nonce), body).ok()
    }
}

/// The offline health ping.
///
/// Deliberately pattern-free: a single AEAD blob of random-looking bytes
/// with a random length. There is no magic header and no fixed size; the
/// server finds the key by trial-opening with the agents it knows, so the
/// datagram cannot be fingerprinted by content or length.
pub mod beacon {
    pub const LABEL: usize = 16;
    /// Smallest possible datagram: nonce + tag + label + timestamp.
    pub const MIN: usize = 24 + 16 + LABEL + 8;
    /// Padding is uniform in `0..=MAX_PADDING`.
    pub const MAX_PADDING: usize = 48;
    pub const MAX: usize = MIN + MAX_PADDING;

    pub fn packet(label: &str, key: &[u8; 32], millis: u64) -> Vec<u8> {
        let mut plain = Vec::with_capacity(LABEL + 8 + MAX_PADDING);
        let mut label_bytes = label.as_bytes().to_vec();
        label_bytes.resize(LABEL, b'0');
        plain.extend_from_slice(&label_bytes[..LABEL]);
        plain.extend_from_slice(&millis.to_be_bytes());
        let mut pad = vec![
            0u8;
            rand_core::RngCore::next_u32(&mut rand_core::OsRng) as usize
                % (MAX_PADDING + 1)
        ];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut pad);
        plain.extend_from_slice(&pad);
        super::seal::seal(key, &plain)
    }

    /// Opens a datagram with one key and returns (label, timestamp).
    pub fn open(key: &[u8; 32], packet: &[u8]) -> Option<(String, u64)> {
        if packet.len() < MIN || packet.len() > MAX {
            return None;
        }
        let plain = super::seal::open(key, packet)?;
        if plain.len() < LABEL + 8 {
            return None;
        }
        let label = String::from_utf8_lossy(&plain[..LABEL]).to_string();
        let millis = u64::from_be_bytes(plain[LABEL..LABEL + 8].try_into().ok()?);
        Some((label, millis))
    }
}

pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_type_is_rejected() {
        assert_eq!(
            validate(&json!({ "type": "nope" })).unwrap_err().0,
            "unknown-type"
        );
        assert_eq!(validate(&json!({})).unwrap_err().0, "unknown-type");
    }

    #[test]
    fn non_object_is_rejected() {
        assert_eq!(validate(&json!([1, 2])).unwrap_err().0, "not-object");
        assert_eq!(validate(&json!("text")).unwrap_err().0, "not-object");
        assert_eq!(validate(&json!(null)).unwrap_err().0, "not-object");
    }

    #[test]
    fn hello_requires_token_and_id() {
        assert_eq!(
            validate(&json!({ "type": msg::HELLO })).unwrap_err().0,
            "token-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::HELLO, "token": "t" }))
                .unwrap_err()
                .0,
            "id-required"
        );
        assert!(validate(&json!({ "type": msg::HELLO, "token": "t", "id": "a1" })).is_ok());
    }

    #[test]
    fn task_requires_integer_id_and_cmd() {
        assert_eq!(
            validate(&json!({ "type": msg::TASK, "id": 1 }))
                .unwrap_err()
                .0,
            "cmd-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::TASK, "id": "1", "cmd": "x" }))
                .unwrap_err()
                .0,
            "id-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::TASK, "id": 1.5, "cmd": "x" }))
                .unwrap_err()
                .0,
            "id-required"
        );
        assert!(validate(&json!({ "type": msg::TASK, "id": 1, "cmd": "whoami" })).is_ok());
    }

    #[test]
    fn pty_data_must_be_canonical_base64() {
        assert_eq!(
            validate(&json!({ "type": msg::PTY_OUT, "data": "!!" }))
                .unwrap_err()
                .0,
            "data-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::PTY_IN, "data": "" }))
                .unwrap_err()
                .0,
            "data-required"
        );
        assert!(validate(&json!({ "type": msg::PTY_OUT, "data": "aGk=" })).is_ok());
        assert!(validate(&json!({ "type": msg::PTY_IN, "data": b64_encode(b"hi") })).is_ok());
    }

    #[test]
    fn pty_resize_requires_positive_integers() {
        assert_eq!(
            validate(&json!({ "type": msg::PTY_RESIZE, "cols": 0, "rows": 30 }))
                .unwrap_err()
                .0,
            "cols-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::PTY_RESIZE, "cols": 120, "rows": -1 }))
                .unwrap_err()
                .0,
            "rows-required"
        );
        assert!(validate(&json!({ "type": msg::PTY_RESIZE, "cols": 120, "rows": 30 })).is_ok());
    }

    #[test]
    fn frame_types_without_required_fields_are_accepted() {
        for kind in [
            msg::DONE,
            msg::OUT,
            msg::PING,
            msg::PONG,
            msg::PTY_CLOSE,
            msg::PTY_OPEN,
        ] {
            assert!(validate(&json!({ "type": kind })).is_ok(), "{kind}");
        }
    }

    #[test]
    fn download_frames_require_id_and_chunk_data() {
        assert!(validate(&json!({ "type": msg::DOWNLOAD, "id": 1, "path": "C:\\x" })).is_ok());
        assert_eq!(
            validate(&json!({ "type": msg::DOWNLOAD, "id": 1 }))
                .unwrap_err()
                .0,
            "path-required"
        );
        assert!(validate(&json!({ "type": msg::DL_BEGIN, "id": 2 })).is_ok());
        assert_eq!(
            validate(&json!({ "type": msg::DL_CHUNK, "id": 2, "seq": 0 }))
                .unwrap_err()
                .0,
            "data-required"
        );
        assert!(validate(&json!({
            "type": msg::DL_CHUNK,
            "id": 2,
            "seq": 0,
            "data": b64_encode(b"hi"),
        }))
        .is_ok());
    }

    #[test]
    fn base64_helpers_round_trip() {
        let encoded = b64_encode(b"merhaba");
        assert!(is_base64(&encoded));
        assert_eq!(b64_decode(&encoded).unwrap(), b"merhaba");
        assert_eq!(b64_decode("!!"), None);
    }

    #[test]
    fn fwd_open_requires_id_host_and_valid_port() {
        assert_eq!(
            validate(&json!({ "type": msg::FWD_OPEN }))
                .unwrap_err()
                .0,
            "id-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::FWD_OPEN, "id": 1, "port": 80 }))
                .unwrap_err()
                .0,
            "host-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::FWD_OPEN, "id": 1, "host": "127.0.0.1" }))
                .unwrap_err()
                .0,
            "port-required"
        );
        assert_eq!(
            validate(&json!({ "type": msg::FWD_OPEN, "id": 1, "host": "h", "port": 65536 }))
                .unwrap_err()
                .0,
            "port-required"
        );
        assert!(validate(
            &json!({ "type": msg::FWD_OPEN, "id": 1, "host": "127.0.0.1", "port": 3389 })
        )
        .is_ok());
    }

    #[test]
    fn fwd_data_requires_canonical_base64() {
        assert_eq!(
            validate(&json!({ "type": msg::FWD_DATA, "id": 1, "data": "!!" }))
                .unwrap_err()
                .0,
            "data-required"
        );
        assert!(validate(&json!({ "type": msg::FWD_DATA, "id": 1, "data": b64_encode(b"hi") })).is_ok());
        // The receiver must never buffer a frame larger than one chunk.
        let too_big = b64_encode(&vec![0u8; MAX_FWD_CHUNK + 1]);
        assert_eq!(
            validate(&json!({ "type": msg::FWD_DATA, "id": 1, "data": too_big }))
                .unwrap_err()
                .0,
            "data-too-large"
        );
        let exact = b64_encode(&vec![0u8; MAX_FWD_CHUNK]);
        assert!(validate(&json!({ "type": msg::FWD_DATA, "id": 1, "data": exact })).is_ok());
    }

    #[test]
    fn fwd_ack_requires_non_negative_count_and_close_requires_id() {
        assert_eq!(
            validate(&json!({ "type": msg::FWD_ACK, "id": 1, "n": -1 }))
                .unwrap_err()
                .0,
            "n-required"
        );
        assert!(validate(&json!({ "type": msg::FWD_ACK, "id": 1, "n": 0 })).is_ok());
        assert_eq!(
            validate(&json!({ "type": msg::FWD_CLOSE }))
                .unwrap_err()
                .0,
            "id-required"
        );
        assert!(validate(&json!({ "type": msg::FWD_CLOSE, "id": 2, "reason": "eof" })).is_ok());
        assert_eq!(
            validate(&json!({ "type": msg::FWD_ERROR, "id": 2, "error": "" }))
                .unwrap_err()
                .0,
            "error-required"
        );
    }
}

#[cfg(test)]
mod beacon_tests {
    use crate::beacon;

    #[test]
    fn beacon_has_no_fixed_shape() {
        let key = [5u8; 32];
        let mut lengths = std::collections::HashSet::new();
        let mut prefixes = std::collections::HashSet::new();
        for _ in 0..60 {
            let packet = beacon::packet("0123456789abcdef", &key, 7);
            assert!(packet.len() >= beacon::MIN && packet.len() <= beacon::MAX);
            lengths.insert(packet.len());
            prefixes.insert(packet[0]);
            assert_eq!(
                beacon::open(&key, &packet),
                Some(("0123456789abcdef".to_string(), 7))
            );
        }
        assert!(lengths.len() > 5, "lengths must vary");
        assert!(prefixes.len() > 5, "no fixed magic byte");
        assert!(beacon::open(&[6u8; 32], &beacon::packet("0123456789abcdef", &key, 7)).is_none());
    }
}

#[cfg(test)]
mod seal_tests {
    use super::seal;

    #[test]
    fn round_trip_and_tamper() {
        let key = [7u8; 32];
        let sealed = seal::seal(&key, b"command output");
        assert_ne!(&sealed[24..], b"command output");
        assert_eq!(seal::open(&key, &sealed).expect("open"), b"command output");
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(seal::open(&key, &tampered).is_none());
        assert!(seal::open(&[8u8; 32], &sealed).is_none());
        assert_eq!(seal::key_from_hex(&seal::key_hex(&key)), Some(key));
    }
}
