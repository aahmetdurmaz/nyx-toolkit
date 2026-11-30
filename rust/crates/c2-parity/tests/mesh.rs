//! Two servers joined by the mesh: each sees the other's agents, an agent
//! enrolled on one can be adopted by the other, and commands run remotely.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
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

struct Node {
    proc: Proc,
    gateway: u16,
    ui: u16,
    mesh: u16,
    pubkey: String,
}

#[allow(clippy::too_many_arguments)]
fn start_node(dir: &Path, keys: &Path, node: &str, secret: &str, peers: &[String]) -> Node {
    let mut command = Command::new(rust_bin("c2-server"));
    command.args([
        "--port",
        "0",
        "--token",
        "mesh-token",
        "--admin-keys",
        keys.to_str().expect("utf8"),
        "--downloads-dir",
        dir.join(node).join("downloads").to_str().expect("utf8"),
        "--db",
        dir.join(node).join("c2.db").to_str().expect("utf8"),
        "--log-file",
        dir.join(node).join("c2-server.log").to_str().expect("utf8"),
        "--dns-port",
        "0",
        "--gateway-port",
        "0",
        "--beacon-port",
        "0",
        "--ui-token",
        "uisecret",
        "--enroll-token",
        "mesh-enroll",
        "--mesh-node",
        node,
        "--mesh-secret",
        secret,
        "--mesh-port",
        "0",
    ]);
    for peer in peers {
        command.args(["--mesh-peer", peer]);
    }
    let proc = Proc::spawn(command);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = proc.text();
        if let (Some(gateway), Some(ui), Some(mesh), Some(pubkey)) = (
            port_after(&text, "gateway listening on "),
            port_after(&text, "ui listening on "),
            port_after(&text, "mesh listening on "),
            noise_pubkey(&text),
        ) {
            return Node {
                proc,
                gateway,
                ui,
                mesh,
                pubkey,
            };
        }
        assert!(
            Instant::now() < deadline,
            "{} did not start: {text:?}",
            node
        );
        std::thread::sleep(Duration::from_millis(25));
    }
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

/// Enrolls through the gateway; returns the whole reply.
fn check_in(gateway: u16, pinned: &[u8; KEY_LEN], key: &StaticKeys, body: Value) -> Value {
    let mut stream = TcpStream::connect(("127.0.0.1", gateway)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let prologue = c2_noise::prologue("default");
    let mut initiator = Initiator::new(pinned, key, &prologue).expect("initiator");
    let first = initiator.write(&[]).expect("m1");
    write_frame(&mut stream, &first);
    let second = read_frame(&mut stream).expect("m2");
    let challenge = initiator.read(&second).expect("open m2");
    let third = initiator.write(&[]).expect("m3");
    write_frame(&mut stream, &third);
    let mut transport = initiator.into_transport().expect("transport");
    let mut request = body;
    request["type"] = json!("provision");
    request["nonce"] = json!(String::from_utf8_lossy(&challenge));
    let frame = transport
        .encrypt(request.to_string().as_bytes())
        .expect("encrypt");
    write_frame(&mut stream, &frame);
    let reply = read_frame(&mut stream).expect("reply");
    let plain = transport.decrypt(&reply).expect("decrypt");
    serde_json::from_slice(&plain).expect("json")
}

#[test]
fn two_nodes_share_agents_and_commands() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-mesh-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");
    fs::create_dir_all(dir.join("alpha")).expect("alpha");
    fs::create_dir_all(dir.join("beta")).expect("beta");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("keys");

    let secret = "mesh-test-secret";
    let alpha = start_node(&dir, &keys_path, "alpha", secret, &[]);
    // beta dials alpha; snapshots flow both ways over that link.
    let beta = start_node(
        &dir,
        &keys_path,
        "beta",
        secret,
        &[format!("127.0.0.1:{}", alpha.mesh)],
    );

    let mut checks: Vec<(&str, bool)> = Vec::new();
    let linked = wait_for(Duration::from_secs(20), || {
        let (_, body) = http(alpha.ui, "GET", "/api/mesh", "uisecret", None);
        body.contains("\"node\":\"beta\"")
    });
    checks.push(("nodes-linked", linked));

    // A real agent enrolls at beta (raw check-ins alone never register an
    // agent in a node's registry, and the snapshot is registry-based).
    let mut agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{}", beta.gateway),
            "--enroll",
            "mesh-enroll",
            "--server-pubkey",
            &beta.pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            dir.join("agent.state").to_str().expect("utf8"),
        ]);
        command
    });
    let online_on_beta = wait_for(Duration::from_secs(25), || {
        let (_, body) = http(beta.ui, "GET", "/api/agents", "uisecret", None);
        body.contains("\"online\":true")
    });
    checks.push(("agent-onlined-on-beta", online_on_beta));
    let id = {
        let (_, body) = http(beta.ui, "GET", "/api/agents", "uisecret", None);
        serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|value| value["agents"][0]["id"].as_str().map(str::to_string))
            .unwrap_or_default()
    };

    // The provisioning config handed to an agent lists every node, so it can
    // be served by any of them, and carries the shared credential.
    let agent_key = StaticKeys::generate().expect("agent key");
    let pin = c2_noise::unhex(&beta.pubkey).expect("pin");
    let reply = check_in(
        beta.gateway,
        &pin,
        &agent_key,
        json!({ "host": "mesh-box", "machineid": "board-1", "enroll": "mesh-enroll" }),
    );
    let config = reply.get("config").cloned().unwrap_or(Value::Null);
    checks.push((
        "config-lists-both-nodes",
        config["meshNodes"]
            .as_array()
            .map(|nodes| nodes.len() >= 2)
            .unwrap_or(false),
    ));
    checks.push((
        "mesh-credential-issued",
        config["meshCredential"]["mac"].as_str().is_some(),
    ));

    // Alpha sees beta's agent in the aggregated view.
    let visible = wait_for(Duration::from_secs(20), || {
        let (_, body) = http(alpha.ui, "GET", "/api/mesh", "uisecret", None);
        body.contains(&id)
    });
    checks.push(("peer-agent-visible", visible));

    // The credential lets alpha adopt the same agent (agent talking to any
    // node): a check-in with just the mesh credential must succeed.
    let credential = config["meshCredential"].clone();
    let alpha_pin = c2_noise::unhex(&alpha.pubkey).expect("pin");
    let adopted = check_in(
        alpha.gateway,
        &alpha_pin,
        &agent_key,
        json!({
            "host": "mesh-box",
            "machineid": "board-1",
            "mesh": credential,
        }),
    );
    checks.push((
        "mesh-credential-accepted",
        adopted.get("type").and_then(Value::as_str) == Some("provision"),
    ));

    // A command sent from alpha to beta runs on beta and the output comes back.
    let (status, body) = http(
        alpha.ui,
        "POST",
        "/api/mesh/beta/run",
        "uisecret",
        Some(&json!({ "agent": id, "cmd": "Write-Output MESHOK" }).to_string()),
    );
    let task = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|value| value["task"].as_u64())
        .unwrap_or(0);
    checks.push(("mesh-command-accepted", status == 200 && task > 0));
    let output = wait_for(Duration::from_secs(30), || {
        let (_, body) = http(
            alpha.ui,
            "GET",
            &format!("/api/mesh/beta/tasks/{task}"),
            "uisecret",
            None,
        );
        body.contains("MESHOK")
    });
    checks.push(("mesh-command-output", output));

    agent.kill();
    let mut alpha = alpha;
    let mut beta = beta;
    alpha.proc.kill();
    beta.proc.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "mesh: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}

/// A download is striped across both nodes at once: every other chunk goes
/// to the helper, which forwards it over the mesh to the head, and the head
/// puts the file back together.
#[test]
fn download_stripes_across_nodes() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-xfer-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");
    fs::create_dir_all(dir.join("alpha")).expect("alpha");
    fs::create_dir_all(dir.join("beta")).expect("beta");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("keys");

    let secret = "mesh-xfer-secret";
    let alpha = start_node(&dir, &keys_path, "alpha", secret, &[]);
    let beta = start_node(
        &dir,
        &keys_path,
        "beta",
        secret,
        &[format!("127.0.0.1:{}", alpha.mesh)],
    );

    let linked = wait_for(Duration::from_secs(20), || {
        let (_, body) = http(alpha.ui, "GET", "/api/mesh", "uisecret", None);
        body.contains("\"node\":\"beta\"")
    });
    let mut checks: Vec<(&str, bool)> = Vec::new();
    checks.push(("nodes-linked", linked));

    // The agent's channel is alpha; it adopts beta through the mesh.
    let mut agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{}", alpha.gateway),
            "--enroll",
            "mesh-enroll",
            "--server-pubkey",
            &alpha.pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            dir.join("agent.state").to_str().expect("utf8"),
        ]);
        command
    });
    let online = wait_for(Duration::from_secs(25), || {
        let (_, body) = http(alpha.ui, "GET", "/api/agents", "uisecret", None);
        body.contains("\"online\":true")
    });
    checks.push(("agent-online", online));
    let id = {
        let (_, body) = http(alpha.ui, "GET", "/api/agents", "uisecret", None);
        serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|value| value["agents"][0]["id"].as_str().map(str::to_string))
            .unwrap_or_default()
    };

    // A file large enough to need many chunks.
    let payload: Vec<u8> = (0..48_000u32).map(|value| (value % 251) as u8).collect();
    let source = dir.join("payload.bin");
    fs::write(&source, &payload).expect("payload");

    let (status, _) = http(
        alpha.ui,
        "POST",
        "/api/downloads",
        "uisecret",
        Some(
            &json!({
                "agent": id,
                "path": source.to_string_lossy(),
                "chunkSize": 512,
                "intervalMs": 0,
                "windowMs": 0,
            })
            .to_string(),
        ),
    );
    checks.push(("download-started", status == 200));

    let assembled = dir.join("alpha").join("downloads");
    let done = wait_for(Duration::from_secs(60), || {
        let Ok(entries) = fs::read_dir(&assembled) else {
            return false;
        };
        entries.flatten().any(|entry| {
            fs::read(entry.path())
                .map(|bytes| bytes == payload)
                .unwrap_or(false)
        })
    });
    checks.push(("file-assembled-on-head", done));

    // The helper never created a download job of its own.
    let (_, body) = http(beta.ui, "GET", "/api/downloads", "uisecret", None);
    checks.push(("helper-has-no-job", body.contains("\"downloads\":[]")));

    // Every part was checked against its BLAKE3 on arrival, and the head
    // verified the main hash of the reassembled file.
    let (_, body) = http(alpha.ui, "GET", "/api/downloads", "uisecret", None);
    let job = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|value| value["downloads"].get(0).cloned())
        .unwrap_or(Value::Null);
    checks.push((
        "all-parts-verified",
        job["chunksVerified"].as_u64() == job["chunksTotal"].as_u64()
            && job["chunksTotal"].as_u64().unwrap_or(0) > 0,
    ));
    checks.push((
        "main-hash-exposed",
        job["blake3"]
            .as_str()
            .map(|value| value.len() == 64)
            .unwrap_or(false),
    ));

    agent.kill();
    let mut alpha = alpha;
    let mut beta = beta;
    alpha.proc.kill();
    beta.proc.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "mesh-transfer: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
