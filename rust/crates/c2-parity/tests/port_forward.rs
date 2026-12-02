//! End-to-end port forwarding: two listeners over one poll agent, byte parity
//! through the bridge, and a stop that leaves the other forward working.
//!
//! Every process is real (server, gateway and agent), and the operator side is
//! the `c2-admin --json` one-shot mode, so the test exercises the same wires an
//! operator uses.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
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

fn noise_pubkey(text: &str) -> Option<String> {
    let rest = text.split("noise public key: ").nth(1)?;
    let key: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_hexdigit())
        .collect();
    (key.len() == 64).then_some(key)
}

fn port_after(text: &str, marker: &str) -> Option<u16> {
    let rest = text.split(marker).nth(1)?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// One HTTP request over a fresh connection (parity tests carry no client dep).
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

fn agents_body(ui: u16) -> String {
    let (status, body) = http(
        ui,
        "GET",
        "/api/agents",
        &[("Authorization", "Bearer ui-token")],
        "",
    );
    assert_eq!(status, 200, "agents api: {body}");
    body
}

fn provisioning_body(ui: u16) -> String {
    let (status, body) = http(
        ui,
        "GET",
        "/api/provisioning",
        &[("Authorization", "Bearer ui-token")],
        "",
    );
    assert_eq!(status, 200, "provisioning api: {body}");
    body
}

fn wait_until(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if check() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn wait_poll_agent(ui: u16, timeout: Duration) -> bool {
    wait_until(timeout, || {
        let body = agents_body(ui);
        body.contains("\"a1\"") && body.contains("\"transport\":\"poll\"")
    })
}

/// A port the OS just reported free, for the echo servers below.
fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("probe bind");
    listener.local_addr().expect("probe addr").port()
}

/// An echo service on `127.0.0.1:<free port>`, standing in for the service on
/// the agent's host. Every connection is echoed back verbatim.
fn echo_server() -> (u16, std::thread::JoinHandle<()>) {
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("echo bind");
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buffer = [0u8; 8192];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            if stream.write_all(&buffer[..count]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

/// Server + one poll agent (the default, through the gateway) + the admin key.
struct Rig {
    server: Proc,
    agent: Proc,
    ui: u16,
    ws_url: String,
    key_path: PathBuf,
    dir: PathBuf,
}

fn rig() -> Rig {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-port-forward-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let key_path = dir.join("id_ed25519");
    fs::write(
        &key_path,
        private
            .to_openssh(LineEnding::LF)
            .expect("encode")
            .as_bytes(),
    )
    .expect("write key");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("write keys");

    let server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "fleet-token",
            "--enroll-token",
            "enroll-token",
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

    let (http_port, gateway_port, ui, pubkey) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(http), Some(gateway), Some(ui), Some(key)) = (
                port_after(&text, "listening on "),
                port_after(&text, "gateway listening on "),
                port_after(&text, "ui listening on "),
                noise_pubkey(&text),
            ) {
                break (http, gateway, ui, key);
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{gateway_port}"),
            "--token",
            "fleet-token",
            "--enroll",
            "enroll-token",
            "--server-pubkey",
            &pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            dir.join("agent.state").to_str().expect("utf8"),
            "--id",
            "a1",
        ]);
        command
    });

    assert!(
        wait_poll_agent(ui, Duration::from_secs(30)),
        "agent never showed up on poll: {}",
        agents_body(ui)
    );

    Rig {
        server,
        agent,
        ui,
        ws_url: format!("ws://127.0.0.1:{http_port}"),
        key_path,
        dir,
    }
}

/// Runs one `c2-admin --json` command and returns its `data` payload.
fn admin_json(rig: &Rig, command: &[&str]) -> Value {
    let output = Command::new(rust_bin("c2-admin"))
        .args([
            "--server",
            &rig.ws_url,
            "--identity",
            rig.key_path.to_str().expect("utf8"),
            "--json",
        ])
        .args(command)
        .output()
        .expect("run c2-admin");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let envelope = stdout
        .lines()
        .rev()
        .find_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .unwrap_or_else(|| {
            panic!(
                "c2-admin `{}` emitted no JSON\nstdout: {stdout}\nstderr: {stderr}",
                command.join(" ")
            )
        });
    assert_eq!(
        envelope["ok"].as_bool(),
        Some(true),
        "c2-admin `{}` failed: {envelope}\nstderr: {stderr}",
        command.join(" ")
    );
    // The one-shot CLI unwraps the server's reply payload into the envelope's
    // `data` field for every command.
    envelope.get("data").cloned().unwrap_or(Value::Null)
}

fn endpoint_port(value: &Value) -> u16 {
    value
        .as_str()
        .expect("listen text")
        .rsplit(':')
        .next()
        .expect("port")
        .parse()
        .expect("port number")
}

/// Sends `payload` to a forwarded listener and requires the exact bytes back.
fn roundtrip(port: u16, payload: &[u8]) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("client connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("client timeout");
    stream.write_all(payload).expect("client write");
    let mut got = vec![0u8; payload.len()];
    stream
        .read_exact(&mut got)
        .expect("client read (forwarded echo did not come back)");
    assert_eq!(got, payload);
}

#[test]
fn forwards_two_ports_and_stops_them() {
    let mut rig = rig();
    let (target_a, _echo_a) = echo_server();
    let (target_b, _echo_b) = echo_server();

    let target_a_text = target_a.to_string();
    let target_b_text = target_b.to_string();
    let first = admin_json(&rig, &["forward", "a1", &target_a_text, "listen=0"]);
    let port_a = endpoint_port(&first["listen"]);
    assert_eq!(
        first["transportChange"]["from"], "poll",
        "a poll agent must report the ws upgrade: {first}"
    );
    assert_eq!(first["transportChange"]["to"], "ws");

    let second = admin_json(&rig, &["forward", "a1", &target_b_text, "listen=0"]);
    let port_b = endpoint_port(&second["listen"]);
    assert_ne!(port_a, port_b, "both forwards got the same listen port");

    roundtrip(port_a, b"merhaba-1");
    roundtrip(port_b, b"merhaba-2");

    let forwards = admin_json(&rig, &["forwards"]);
    let rows = forwards["forwards"]
        .as_array()
        .unwrap_or_else(|| panic!("no forwards array: {forwards}"));
    assert_eq!(rows.len(), 2, "expected two forwards: {forwards}");

    let id_a = first["id"].as_u64().expect("id");
    let id_a_text = id_a.to_string();
    admin_json(&rig, &["forward-stop", &id_a_text]);

    // The stopped listener must release its port, and must not serve the
    // echoed payload any more.
    let released = wait_until(Duration::from_secs(10), || {
        TcpListener::bind(("127.0.0.1", port_a)).is_ok()
    });
    assert!(released, "forward {id_a} kept port {port_a} bound");

    // The other forward keeps working after the first one stops.
    roundtrip(port_b, b"hala-2");

    // A transient upgrade must not rewrite the provisioning record.
    let provisioning = provisioning_body(rig.ui);
    assert!(
        provisioning.contains("\"agent\":\"a1\"")
            && provisioning.contains("\"transport\":\"poll\""),
        "provision record changed: {provisioning}"
    );

    let _ = &rig.dir;
    rig.agent.kill();
    rig.server.kill();
}
