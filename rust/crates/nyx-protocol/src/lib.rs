use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;

pub mod nyx;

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
    pub const UNINSTALL: &str = "uninstall";
    pub const BEACON: &str = "beacon";
    pub const LOG: &str = "log";

    pub const SCREEN_START: &str = "screen-start";
    pub const SCREEN_STOP: &str = "screen-stop";
    pub const SCREEN_MONITORS: &str = "screen-monitors";
    pub const SCREEN_FRAME: &str = "screen-frame";
    pub const INPUT_EVENT: &str = "input-event";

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
        LOG,
        SCREEN_START,
        SCREEN_STOP,
        SCREEN_MONITORS,
        SCREEN_FRAME,
        INPUT_EVENT,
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
    let bytes = text.as_bytes();
    let len = bytes.len();
    if len == 0 || len % 4 != 0 {
        return false;
    }
    let pad = bytes
        .iter()
        .rev()
        .take_while(|byte| **byte == b'=')
        .count();
    if pad > 2 {
        return false;
    }
    let body = &bytes[..len - pad];
    if !body
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'+' || *byte == b'/')
    {
        return false;
    }
    if pad > 0 {
        let last = body.last().copied().unwrap_or(0);
        let index = match last {
            b'A'..=b'Z' => (last - b'A') as usize,
            b'a'..=b'z' => (last - b'a' + 26) as usize,
            b'0'..=b'9' => (last - b'0' + 52) as usize,
            b'+' => 62,
            b'/' => 63,
            _ => return false,
        };
        if pad == 1 && index & 0b11 != 0 {
            return false;
        }
        if pad == 2 && index & 0b1111 != 0 {
            return false;
        }
    }
    true
}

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
        msg::SCREEN_FRAME => {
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
        msg::INPUT_EVENT => {
            if !is_non_empty_str(object.get("kind")) {
                return Err(ValidationError("kind-required"));
            }
        }
        _ => {}
    }

    Ok(())
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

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

pub mod beacon {
    pub const LABEL: usize = 16;
    pub const MIN: usize = 24 + 16 + LABEL + 8;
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
            msg::SCREEN_START,
            msg::SCREEN_STOP,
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
    fn screen_frame_requires_seq_and_data() {
        assert_eq!(
            validate(&json!({ "type": msg::SCREEN_FRAME, "seq": 1 }))
                .unwrap_err()
                .0,
            "data-required"
        );
        assert!(validate(&json!({
            "type": msg::SCREEN_FRAME,
            "seq": 1,
            "key": true,
            "data": b64_encode(b"nal-unit"),
        }))
        .is_ok());
    }

    #[test]
    fn input_event_requires_kind() {
        assert_eq!(
            validate(&json!({ "type": msg::INPUT_EVENT }))
                .unwrap_err()
                .0,
            "kind-required"
        );
        assert!(validate(&json!({ "type": msg::INPUT_EVENT, "kind": "mouse-move" })).is_ok());
    }

    #[test]
    fn base64_helpers_round_trip() {
        let encoded = b64_encode(b"merhaba");
        assert!(is_base64(&encoded));
        assert_eq!(b64_decode(&encoded).unwrap(), b"merhaba");
        assert_eq!(b64_decode("!!"), None);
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

pub mod auto_enroll {
    use sha2::{Digest, Sha256};

    pub const PREFIX: &str = "nyx-auto:";

    pub fn fingerprint(machine_id: &str, hostname: &str, mac: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(machine_id.trim().as_bytes());
        hasher.update(b"\n");
        hasher.update(hostname.trim().as_bytes());
        hasher.update(b"\n");
        hasher.update(mac.trim().to_ascii_lowercase().as_bytes());
        let digest = hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    pub fn token(machine_id: &str, hostname: &str, mac: &str) -> String {
        format!("{PREFIX}{}", fingerprint(machine_id, hostname, mac))
    }

    pub fn parse(token: &str) -> Option<String> {
        let rest = token.trim().strip_prefix(PREFIX)?;
        if rest.len() != 64 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(rest.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod auto_enroll_tests {
    use super::auto_enroll;

    #[test]
    fn fingerprint_is_stable_and_mac_case_insensitive() {
        let first = auto_enroll::token("mid-1", "host-1", "AA:BB:CC:DD:EE:FF");
        let second = auto_enroll::token("mid-1", "host-1", "aa:bb:cc:dd:ee:ff");
        assert_eq!(first, second);
        assert_eq!(
            auto_enroll::parse(&first),
            Some(first.strip_prefix("nyx-auto:").unwrap().to_string())
        );
        assert_eq!(auto_enroll::parse("nyx-auto:short"), None);
        assert_eq!(auto_enroll::parse("something-else"), None);
    }

    #[test]
    fn different_inputs_produce_different_tokens() {
        let a = auto_enroll::token("mid-1", "host-1", "aa:bb:cc:dd:ee:ff");
        let b = auto_enroll::token("mid-2", "host-1", "aa:bb:cc:dd:ee:ff");
        let c = auto_enroll::token("mid-1", "host-2", "aa:bb:cc:dd:ee:ff");
        assert_ne!(a, b);
        assert_ne!(a, c);
    }
}
