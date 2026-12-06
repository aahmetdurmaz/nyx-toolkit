//! The `/poll` contract: what a poll reply carries, and when an agent is
//! registered. Uses a raw TCP client because parity tests avoid extra deps.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ssh_key::{Algorithm, LineEnding, PrivateKey};

fn target_dir() -> PathBuf {
    std::env::current_exe()
        .expect("exe")
        .parent()
        .expect("deps")
        .parent()
        .expect("target")
        .to_path_buf()
}

fn rust_bin(name: &str) -> PathBuf {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let path = target_dir().join(format!("{name}{suffix}"));
    assert!(path.exists(), "{} missing", path.display());
    path
}

struct Proc {
    child: Child,
    out: Arc<Mutex<Vec<u8>>>,
}

impl Proc {
    fn spawn(mut command: Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn");
        let out = Arc::new(Mutex::new(Vec::new()));
        for stream in [
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
        ]
        .into_iter()
        .flatten()
        {
            let sink = out.clone();
            let mut stream = stream;
            std::thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => sink.lock().unwrap().extend_from_slice(&buffer[..count]),
                    }
                }
            });
        }
        Self { child, out }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn port_after(text: &str, marker: &str) -> Option<u16> {
    let rest = text.split(marker).nth(1)?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn start_server() -> (Proc, u16, u16) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-poll-contract-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");
    let keys_path = dir.join("authorized_keys");
    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let _ = private.to_openssh(LineEnding::LF).expect("encode");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("keys");

    let server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "fleet-token",
            "--ui-token",
            "ui-token",
            "--ui-port",
            "0",
            "--admin-keys",
            keys_path.to_str().expect("utf8"),
            "--downloads-dir",
            dir.join("downloads").to_str().expect("utf8"),
            "--db",
            dir.join("c2.db").to_str().expect("utf8"),
            "--log-file",
            dir.join("c2-server.log").to_str().expect("utf8"),
            "--dns-port",
            "0",
            "--beacon-port",
            "0",
            "--gateway-port",
            "0",
        ]);
        command
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = server.text();
        if let (Some(http), Some(ui)) = (
            port_after(&text, "listening on "),
            port_after(&text, "ui listening on "),
        ) {
            return (server, http, ui);
        }
        assert!(Instant::now() < deadline, "server did not start: {text:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// One request over a fresh connection; `Connection: close` means the body is
/// everything after the blank line.
fn http(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("Connection: close\r\n\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).expect("write");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    (status, body)
}

fn listed_agents(ui_port: u16) -> String {
    let (status, body) = http(
        ui_port,
        "GET",
        "/api/agents",
        &[("Authorization", "Bearer ui-token")],
        "",
    );
    assert_eq!(status, 200, "agents api: {body}");
    body
}

#[test]
fn unknown_agent_without_body_gets_an_empty_reply_and_is_not_registered() {
    let (mut server, http_port, ui_port) = start_server();
    let (status, body) = http(
        http_port,
        "GET",
        "/poll?agent=ghost",
        &[("Authorization", "Bearer fleet-token")],
        "",
    );
    assert_eq!(status, 200, "poll: {body}");
    assert!(body.contains("\"nextMs\""), "reply has no nextMs: {body}");
    assert!(body.contains("\"tasks\":[]"), "reply is not empty: {body}");
    assert!(
        !listed_agents(ui_port).contains("\"ghost\""),
        "a bodyless GET must not register the agent"
    );
    server.kill();
}

#[test]
fn post_hello_registers_the_agent() {
    let (mut server, http_port, ui_port) = start_server();
    let (status, body) = http(
        http_port,
        "POST",
        "/poll?agent=a1",
        &[("Authorization", "Bearer fleet-token")],
        r#"{"host":"h","user":"u","os":"linux","tags":[]}"#,
    );
    assert_eq!(status, 200, "poll: {body}");
    let agents = listed_agents(ui_port);
    assert!(agents.contains("\"a1\""), "agent not listed: {agents}");
    assert!(
        agents.contains("\"poll\""),
        "agent transport is not poll: {agents}"
    );
    server.kill();
}

/// Like `http`, but the body is raw bytes in both directions and the caller
/// picks the content type. Returns the status, the reply's content type and
/// its body bytes.
fn http_bytes(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("Connection: close\r\n\r\n");
    let mut raw = request.into_bytes();
    raw.extend_from_slice(body);
    stream.write_all(&raw).expect("write");

    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).expect("read");
    let split = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header end");
    let head = String::from_utf8_lossy(&reply[..split]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let content_type = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-type")
                .then(|| value.trim().to_string())
        })
        .unwrap_or_default();
    (status, content_type, reply[split + 4..].to_vec())
}

#[test]
fn nyx_poll_registers_with_a_packet_hello_and_replies_with_a_bundle() {
    use c2_protocol::nyx::{decode_bundle, encode_bundle, Packet};
    use serde_json::json;

    let (mut server, http_port, ui_port) = start_server();
    let auth = ("Authorization", "Bearer fleet-token");
    let nyx = ("Content-Type", "application/x-nyx");

    let hello = encode_bundle(&[Packet::from_value(
        &json!({ "type": "hello", "host": "h", "user": "u", "os": "windows", "tags": [] }),
    )]);
    let (status, content_type, body) =
        http_bytes(http_port, "POST", "/poll?agent=n1", &[auth, nyx], &hello);
    assert_eq!(status, 200);
    assert!(
        content_type.starts_with("application/x-nyx"),
        "{content_type}"
    );
    let packets = decode_bundle(&body).expect("reply is a bundle");
    let plan = packets
        .iter()
        .filter_map(Packet::to_value)
        .find(|value| value["type"] == "plan")
        .expect("reply carries a plan packet");
    assert!(plan["nextMs"].is_u64(), "{plan}");
    assert!(
        listed_agents(ui_port).contains("\"n1\""),
        "packet hello must register the agent"
    );

    // A bodyless GET asks for packets with Accept alone.
    let (status, content_type, body) = http_bytes(
        http_port,
        "GET",
        "/poll?agent=n1",
        &[auth, ("Accept", "application/x-nyx")],
        b"",
    );
    assert_eq!(status, 200);
    assert!(content_type.starts_with("application/x-nyx"));
    assert!(decode_bundle(&body).is_ok());

    // A plain JSON client is untouched.
    let (status, body) = http(http_port, "GET", "/poll?agent=n1", &[auth], "");
    assert_eq!(status, 200);
    assert!(body.contains("\"tasks\""), "{body}");
    server.kill();
}
