//! REST API and web UI: list agents, run a command, read the answer, batch,
//! download and reconfigure — all over plain HTTP with a bearer token.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// Minimal HTTP/1.1 client: returns (status, body).
fn http(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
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
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// Reads only the status line and headers; returns the declared body size.
fn content_length(port: u16, path: &str) -> Option<usize> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
        if head.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head).to_lowercase();
    let rest = text.split("content-length:").nth(1)?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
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

fn port_after(text: &str, marker: &str) -> Option<u16> {
    let rest = text.split(marker).nth(1)?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn wait_for(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if check() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

#[test]
fn rest_api_drives_an_agent_end_to_end() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-api-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("write keys");

    let mut server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "api-token",
            "--enroll-token",
            "api-enroll",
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
            "--ui-token",
            "uisecret",
        ]);
        command
    });

    let (port, gateway_port, ui_port, pubkey) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(port), Some(gateway), Some(ui), Some(key)) = (
                port_after(&text, "listening on "),
                port_after(&text, "gateway listening on "),
                port_after(&text, "ui listening on "),
                noise_pubkey(&text),
            ) {
                break (port, gateway, ui, key);
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let state_path = dir.join("agent.state");
    let mut agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{gateway_port}"),
            "--token",
            "api-token",
            "--enroll",
            "api-enroll",
            "--server-pubkey",
            &pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            state_path.to_str().expect("utf8"),
            "--id",
            "a1",
        ]);
        command
    });

    let mut checks: Vec<(&str, bool)> = Vec::new();

    let (status, _) = http(ui_port, "GET", "/api/agents", None, None);
    checks.push(("api-requires-token", status == 401));

    // The operator surface has its own listener; the agent port must not
    // serve the API at all (even with the right token).
    let (status, _) = http(port, "GET", "/api/agents", Some("uisecret"), None);
    checks.push(("api-not-on-agent-port", status == 404));
    checks.push((
        "ui-listener-separate",
        ui_port != port && ui_port != gateway_port,
    ));

    let (status, body) = http(ui_port, "GET", "/api/health", Some("uisecret"), None);
    checks.push(("health", status == 200 && body.contains("\"ok\":true")));

    let listed = wait_for(Duration::from_secs(20), || {
        let (status, body) = http(ui_port, "GET", "/api/agents", Some("uisecret"), None);
        status == 200 && body.contains("\"a1\"") && body.contains("\"online\":true")
    });
    checks.push(("agents-listed", listed));

    // run a command and read its output back through the API
    let (status, body) = http(
        ui_port,
        "POST",
        "/api/agents/a1/run",
        Some("uisecret"),
        Some("{\"cmd\":\"Write-Output ('API' + 'OK')\"}"),
    );
    let task = body
        .split("\"task\":")
        .nth(1)
        .and_then(|rest| {
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            digits.parse::<u64>().ok()
        })
        .unwrap_or(0);
    checks.push(("run-created-task", status == 200 && task > 0));

    let finished = wait_for(Duration::from_secs(30), || {
        let (_, body) = http(
            ui_port,
            "GET",
            &format!("/api/tasks/{task}"),
            Some("uisecret"),
            None,
        );
        body.contains("\"state\":\"done\"") && body.contains("APIOK")
    });
    checks.push(("task-output", finished));

    // batch across all agents
    let (_, body) = http(
        ui_port,
        "POST",
        "/api/batch",
        Some("uisecret"),
        Some("{\"cmd\":\"Write-Output ('BATCH' + 'OK')\",\"target\":\"all\"}"),
    );
    let batch = body
        .split("\"batch\":")
        .nth(1)
        .and_then(|rest| {
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            digits.parse::<u64>().ok()
        })
        .unwrap_or(0);
    let batch_ok = wait_for(Duration::from_secs(30), || {
        let (_, body) = http(
            ui_port,
            "GET",
            &format!("/api/batches/{batch}"),
            Some("uisecret"),
            None,
        );
        body.contains("BATCHOK")
    });
    checks.push(("batch-output", batch > 0 && batch_ok));

    // reconfigure and download
    let (status, body) = http(
        ui_port,
        "POST",
        "/api/agents/a1/reconfigure",
        Some("uisecret"),
        Some("{\"transport\":\"poll\"}"),
    );
    checks.push((
        "reconfigure",
        status == 200 && body.contains("\"transport\":\"poll\""),
    ));
    checks.push((
        "transport-switched-via-api",
        wait_for(Duration::from_secs(20), || {
            let (_, body) = http(ui_port, "GET", "/api/agents", Some("uisecret"), None);
            body.contains("\"transport\":\"poll\"")
        }),
    ));

    let payload = "API-DOWNLOAD-MARKER\n".repeat(40);
    let payload_path = dir.join("api-payload.txt");
    fs::write(&payload_path, payload.as_bytes()).expect("write payload");
    let request = format!(
        "{{\"agent\":\"a1\",\"path\":{},\"chunkSize\":64,\"intervalMs\":0,\"windowMs\":0}}",
        serde_json::to_string(&payload_path.to_string_lossy().to_string()).expect("json")
    );
    let (status, body) = http(
        ui_port,
        "POST",
        "/api/downloads",
        Some("uisecret"),
        Some(&request),
    );
    checks.push((
        "download-created",
        status == 200 && body.contains("\"id\":"),
    ));
    let saved = dir.join("downloads").join("a1-api-payload.txt");
    checks.push((
        "download-reassembled",
        wait_for(Duration::from_secs(60), || {
            fs::read(&saved)
                .map(|data| data == payload.as_bytes())
                .unwrap_or(false)
        }),
    ));

    let (_, body) = http(ui_port, "GET", "/api/provisioning", Some("uisecret"), None);
    checks.push(("provisioning-listed", body.contains("\"a1\"")));

    let (status, body) = http(ui_port, "GET", "/api/ui", None, None);
    let declared = content_length(ui_port, "/api/ui").unwrap_or(0);
    checks.push((
        "ui-served",
        status == 200 && body.contains("c2 console") && declared > 8000,
    ));

    agent.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "rest-api: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}

fn json_body(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap_or_else(|error| panic!("bad json {body:?}: {error}"))
}

#[test]
fn forward_endpoints_round_trip() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-api-fwd-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("write keys");

    let mut server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "api-token",
            "--enroll-token",
            "api-enroll",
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
            "--ui-token",
            "uisecret",
        ]);
        command
    });

    let (gateway_port, ui_port, pubkey) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(gateway), Some(ui), Some(key)) = (
                port_after(&text, "gateway listening on "),
                port_after(&text, "ui listening on "),
                noise_pubkey(&text),
            ) {
                break (gateway, ui, key);
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let state_path = dir.join("agent.state");
    let mut agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{gateway_port}"),
            "--token",
            "api-token",
            "--enroll",
            "api-enroll",
            "--server-pubkey",
            &pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            state_path.to_str().expect("utf8"),
            "--id",
            "a1",
        ]);
        command
    });

    let listed = wait_for(Duration::from_secs(20), || {
        let (status, body) = http(ui_port, "GET", "/api/agents", Some("uisecret"), None);
        status == 200 && body.contains("\"a1\"")
    });
    assert!(listed, "agent a1 never registered");

    // A bound-but-idle socket stands in for the agent-side service.
    let target = TcpListener::bind(("127.0.0.1", 0)).expect("target bind");
    let target_port = target.local_addr().expect("target addr").port();

    let payload = format!("{{\"agent\":\"a1\",\"port\":{target_port},\"listen\":0}}");
    let (status, body) = http(
        ui_port,
        "POST",
        "/api/forwards",
        Some("uisecret"),
        Some(&payload),
    );
    assert_eq!(status, 200, "POST /api/forwards failed: {body}");
    let created = json_body(&body);
    let id = created["id"].as_u64().expect("forward id");
    assert_eq!(created["agent"], "a1");
    assert_eq!(created["target"], format!("127.0.0.1:{target_port}"));
    let listen_port: u16 = created["listen"]
        .as_str()
        .expect("listen")
        .rsplit_once(':')
        .expect("host:port")
        .1
        .parse()
        .expect("listen port");
    assert!(listen_port > 0, "ephemeral listen port was not returned");

    let (status, body) = http(ui_port, "GET", "/api/forwards", Some("uisecret"), None);
    assert_eq!(status, 200, "GET /api/forwards failed: {body}");
    let listed = json_body(&body);
    let rows = listed["forwards"].as_array().expect("forwards array");
    assert_eq!(rows.len(), 1, "the started forward is missing from the list");
    assert_eq!(rows[0]["id"].as_u64(), Some(id));

    let (status, body) = http(
        ui_port,
        "DELETE",
        &format!("/api/forwards/{id}"),
        Some("uisecret"),
        None,
    );
    assert_eq!(status, 200, "DELETE /api/forwards/{id} failed: {body}");
    let stopped = json_body(&body);
    assert_eq!(stopped["ok"], true);
    assert_eq!(stopped["id"].as_u64(), Some(id));

    let (status, body) = http(ui_port, "GET", "/api/forwards", Some("uisecret"), None);
    assert_eq!(status, 200, "GET /api/forwards failed: {body}");
    let listed = json_body(&body);
    assert!(
        listed["forwards"].as_array().expect("forwards array").is_empty(),
        "the forward survived its stop"
    );

    agent.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);
}
