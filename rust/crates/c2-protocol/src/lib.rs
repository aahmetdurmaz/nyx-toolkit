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
        _ => {}
    }

    Ok(())
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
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
}
