//! Offline beacon: a tiny sealed UDP ping keeps an agent on the board when it
//! has no working channel, and a stale or forged ping does not.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use c2_noise::{Initiator, StaticKeys, KEY_LEN};
use serde_json::{json, Value};
use ssh_key::{Algorithm, PrivateKey};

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
    #[allow(dead_code)]
    stdin: Option<ChildStdin>,
}

impl Proc {
    fn spawn(mut command: Command) -> Self {
        command
            .stdin(Stdio::piped())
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
        let stdin = child.stdin.take();
        Self { child, out, stdin }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.out.lock().unwrap()).into_owned()
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http(port: u16, method: &str, path: &str, token: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    if let Some(body) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    if let Some(body) = body {
        request.push_str(body);
    }
    stream.write_all(request.as_bytes()).expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read");
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (
        status,
        text.split("\r\n\r\n").nth(1).unwrap_or("").to_string(),
    )
}

fn write_frame(stream: &mut TcpStream, payload: &[u8]) {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .expect("len");
    stream.write_all(payload).expect("payload");
}

fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).ok()?;
    let mut payload = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut payload).ok()?;
    Some(payload)
}

fn port_after(text: &str, marker: &str) -> Option<u16> {
    let rest = text.split(marker).nth(1)?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn noise_pubkey(text: &str) -> Option<String> {
    let rest = text.split("noise public key: ").nth(1)?;
    let key: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_hexdigit())
        .collect();
    (key.len() == 64).then_some(key)
}

/// Enrolls one agent through the real gateway and returns its provisioning
/// config (label, key, beacon server).
fn enroll(gateway: u16, pinned: &[u8; KEY_LEN], key: &StaticKeys, name: &str) -> Value {
    let mut stream = TcpStream::connect(("127.0.0.1", gateway)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let prologue = c2_noise::prologue("default");
    let mut initiator = Initiator::new(pinned, key, &prologue).expect("initiator");
    let first = initiator.write(&[]).expect("m1");
    write_frame(&mut stream, &first);
    let second = read_frame(&mut stream).expect("m2");
    let challenge = initiator.read(&second).expect("m2 open");
    let third = initiator.write(&[]).expect("m3");
    write_frame(&mut stream, &third);
    let mut transport = initiator.into_transport().expect("transport");
    let request = json!({
        "type": "provision",
        "host": name,
        "machineid": "beacon-board",
        "enroll": "beacon-enroll",
        "nonce": String::from_utf8_lossy(&challenge),
    });
    let frame = transport
        .encrypt(request.to_string().as_bytes())
        .expect("encrypt");
    write_frame(&mut stream, &frame);
    let reply = read_frame(&mut stream).expect("reply");
    let plain = transport.decrypt(&reply).expect("decrypt");
    serde_json::from_slice(&plain).expect("json")
}

fn beacon_packet(label: &str, key: &[u8; 32], millis: u64) -> Vec<u8> {
    c2_protocol::beacon::packet(label, key, millis)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

#[test]
fn beacon_keeps_an_offline_agent_visible() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-beacon-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("keys");

    let mut server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "beacon-token",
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
            "--gateway-port",
            "0",
            "--beacon-port",
            "0",
            "--ui-token",
            "uisecret",
            "--enroll-token",
            "beacon-enroll",
        ]);
        command
    });

    let (gateway, ui, beacon, pinned) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(gateway), Some(ui), Some(beacon), Some(pinned)) = (
                port_after(&text, "gateway listening on "),
                port_after(&text, "ui listening on "),
                port_after(&text, "beacon listening on "),
                noise_pubkey(&text),
            ) {
                break (gateway, ui, beacon, c2_noise::unhex(&pinned).expect("pin"));
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let agent_key = StaticKeys::generate().expect("agent key");
    let reply = enroll(gateway, &pinned, &agent_key, "beacon-box");
    let id = reply["id"].as_str().expect("id").to_string();
    let config = &reply["config"];
    let label = config["dnsLabel"].as_str().expect("label").to_string();
    let key =
        c2_protocol::seal::key_from_hex(config["dnsKey"].as_str().expect("key")).expect("hex");
    assert_eq!(
        config["beacon"]["server"].as_str(),
        Some(format!("127.0.0.1:{beacon}").as_str())
    );

    let socket = UdpSocket::bind("127.0.0.1:0").expect("udp");
    let mut checks: Vec<(&str, bool)> = Vec::new();

    // A fresh seal puts the (never connected) agent on the board.
    socket
        .send_to(
            &beacon_packet(&label, &key, now_ms()),
            ("127.0.0.1", beacon),
        )
        .expect("send");
    let mut visible = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let (_, body) = http(ui, "GET", "/api/agents", "uisecret", None);
        if body.contains(&id) && body.contains("\"beacon\":true") {
            visible = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    checks.push(("beacon-brings-agent-online", visible));

    // A stale timestamp is refused, so a captured packet has a short life.
    let second = enroll(
        gateway,
        &pinned,
        &StaticKeys::generate().expect("k2"),
        "beacon-box2",
    );
    let second_id = second["id"].as_str().expect("id2").to_string();
    let second_label = second["config"]["dnsLabel"]
        .as_str()
        .expect("l2")
        .to_string();
    let second_key =
        c2_protocol::seal::key_from_hex(second["config"]["dnsKey"].as_str().expect("k2"))
            .expect("hex");
    socket
        .send_to(
            &beacon_packet(&second_label, &second_key, now_ms() - 10 * 60 * 1000),
            ("127.0.0.1", beacon),
        )
        .expect("send stale");
    std::thread::sleep(Duration::from_millis(600));
    let (_, body) = http(ui, "GET", "/api/agents", "uisecret", None);
    checks.push(("stale-beacon-refused", !body.contains(&second_id)));

    // A wrong key is refused too.
    socket
        .send_to(
            &beacon_packet(&second_label, &[9u8; 32], now_ms()),
            ("127.0.0.1", beacon),
        )
        .expect("send forged");
    std::thread::sleep(Duration::from_millis(600));
    let (_, body) = http(ui, "GET", "/api/agents", "uisecret", None);
    checks.push(("forged-beacon-refused", !body.contains(&second_id)));

    // The operator can switch modes from the UI API.
    let (status, body) = http(
        ui,
        "POST",
        &format!("/api/agents/{id}/beacon"),
        "uisecret",
        Some("{\"mode\":\"stealth\",\"intervalSec\":45}"),
    );
    checks.push((
        "beacon-mode-updated",
        status == 200 && body.contains("\"mode\":\"stealth\"") && body.contains("45"),
    ));
    let (_, body) = http(ui, "GET", "/api/agents", "uisecret", None);
    checks.push((
        "beacon-mode-exposed",
        body.contains("\"beaconMode\":\"stealth\"") && body.contains("\"beaconSecs\":45"),
    ));
    let (status, _) = http(
        ui,
        "POST",
        &format!("/api/agents/{id}/beacon"),
        "uisecret",
        Some("{\"mode\":\"loud\"}"),
    );
    checks.push(("beacon-mode-validated", status == 400));

    server.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "beacon: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
