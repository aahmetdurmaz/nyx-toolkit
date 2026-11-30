//! Enrollment, re-activation and revocation over the Noise gateway.
//!
//! The check-ins here are made by a real Noise XK initiator, so the test
//! covers the same bytes an agent would send.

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

fn write_frame(stream: &mut TcpStream, payload: &[u8]) {
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .expect("length");
    stream.write_all(payload).expect("payload");
    stream.flush().expect("flush");
}

fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).ok()?;
    let mut payload = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut payload).ok()?;
    Some(payload)
}

/// One provisioning check-in, exactly as an agent would send it: Noise XK,
/// then one encrypted JSON request and one encrypted reply.
struct Agent {
    keys: StaticKeys,
}

impl Agent {
    fn new() -> Self {
        Self {
            keys: StaticKeys::generate().expect("keys"),
        }
    }

    fn check_in(&self, gateway: u16, pinned: &[u8; KEY_LEN], request: Value) -> Value {
        let mut stream = TcpStream::connect(("127.0.0.1", gateway)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let prologue = c2_noise::prologue("default");
        let mut initiator = Initiator::new(pinned, &self.keys, &prologue).expect("initiator");
        let first = initiator.write(&[]).expect("m1");
        write_frame(&mut stream, &first);
        let Some(second) = read_frame(&mut stream) else {
            return Value::Null;
        };
        let Ok(challenge) = initiator.read(&second) else {
            return Value::Null;
        };
        let nonce = String::from_utf8_lossy(&challenge).to_string();
        let mut request = request;
        request["nonce"] = json!(nonce);
        let third = initiator.write(&[]).expect("m3");
        write_frame(&mut stream, &third);
        let mut transport = initiator.into_transport().expect("transport");
        let frame = transport
            .encrypt(request.to_string().as_bytes())
            .expect("encrypt");
        write_frame(&mut stream, &frame);
        let Some(reply) = read_frame(&mut stream) else {
            return Value::Null;
        };
        let Ok(plain) = transport.decrypt(&reply) else {
            return Value::Null;
        };
        serde_json::from_slice(&plain).unwrap_or(Value::Null)
    }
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

struct Server {
    proc: Proc,
    gateway: u16,
    ui: u16,
    pubkey: [u8; KEY_LEN],
    pubkey_hex: String,
}

fn start_server(dir: &Path, keys: &Path) -> Server {
    let proc = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "enroll-token-shared",
            "--admin-keys",
            keys.to_str().expect("utf8"),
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
            "--session-ttl",
            "3600",
        ]);
        command
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = proc.text();
        if let (Some(gateway), Some(ui), Some(pubkey_hex)) = (
            port_after(&text, "gateway listening on "),
            port_after(&text, "ui listening on "),
            noise_pubkey(&text),
        ) {
            let pubkey = c2_noise::unhex(&pubkey_hex).expect("pubkey");
            return Server {
                proc,
                gateway,
                ui,
                pubkey,
                pubkey_hex,
            };
        }
        assert!(Instant::now() < deadline, "server did not start: {text:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn noise_enrollment_reactivation_and_revocation() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-enroll-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("write keys");

    let mut checks: Vec<(&str, bool)> = Vec::new();

    let mut server = start_server(&dir, &keys_path);
    let agent = Agent::new();
    let stranger = Agent::new();

    // unknown key, no session, no enrollment: refused
    let refused = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({"type": "provision", "host": "box", "machineid": "mb-1"}),
    );
    checks.push((
        "check-in-without-credential-refused",
        refused.get("type").and_then(Value::as_str) == Some("provision-error"),
    ));

    // the operator mints a one-time enrollment token over the API
    let (status, body) = http(
        server.ui,
        "POST",
        "/api/enrollments",
        "uisecret",
        Some("{\"uses\":1}"),
    );
    let enrollment = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|value| value["token"].as_str().map(str::to_string))
        .unwrap_or_default();
    checks.push((
        "enrollment-created",
        status == 200 && !enrollment.is_empty(),
    ));

    // first check-in: the server composes the id from host + machine + snowflake
    let reply = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({
            "type": "provision",
            "host": "box",
            "machineid": "mb-1",
            "enroll": enrollment,
        }),
    );
    let id = reply
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let session = reply
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let snowflake = id.rsplit('-').next().unwrap_or("");
    checks.push((
        "id-is-composed",
        id.starts_with("box-mb-1-") && snowflake.len() == 16,
    ));
    checks.push((
        "session-issued",
        reply.get("type").and_then(Value::as_str) == Some("provision") && session.len() == 64,
    ));

    // the enrollment token was one-time
    let reused = stranger.check_in(
        server.gateway,
        &server.pubkey,
        json!({"type": "provision", "host": "box2", "machineid": "mb-2", "enroll": enrollment}),
    );
    checks.push((
        "enrollment-is-single-use",
        reused.get("type").and_then(Value::as_str) == Some("provision-error"),
    ));

    // flow B: the session token on the moka hot path
    let repeat = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({
            "type": "provision",
            "host": "box",
            "machineid": "mb-1",
            "id": id,
            "session": session,
        }),
    );
    checks.push((
        "session-check-in",
        repeat.get("id").and_then(Value::as_str) == Some(id.as_str()),
    ));

    // a different static key cannot borrow the token
    let stolen = stranger.check_in(
        server.gateway,
        &server.pubkey,
        json!({
            "type": "provision",
            "host": "box",
            "machineid": "mb-1",
            "id": id,
            "session": session,
        }),
    );
    checks.push((
        "session-needs-the-matching-key",
        stolen.get("type").and_then(Value::as_str) == Some("provision-error"),
    ));

    let (_, body) = http(server.ui, "GET", "/api/sessions", "uisecret", None);
    checks.push(("session-listed", body.contains(&id)));

    // ---- flow C: no session at all, the static key re-activates ----
    let reactivated = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({"type": "provision", "host": "box", "machineid": "mb-1"}),
    );
    let fresh_session = reactivated
        .get("session")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    checks.push((
        "reactivation-without-session",
        reactivated.get("type").and_then(Value::as_str) == Some("provision")
            && fresh_session.len() == 64,
    ));

    // ---- restart: the session comes back from redb ----
    server.proc.kill();
    let mut server = start_server(&dir, &keys_path);
    let after_restart = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({
            "type": "provision",
            "host": "box",
            "machineid": "mb-1",
            "id": id,
            "session": fresh_session,
        }),
    );
    checks.push((
        "session-survives-restart",
        after_restart.get("type").and_then(Value::as_str) == Some("provision"),
    ));

    // ---- flow D: revocation kills the session and the identity ----
    let (_, body) = http(
        server.ui,
        "POST",
        &format!("/api/agents/{id}/revoke"),
        "uisecret",
        Some("{}"),
    );
    checks.push(("revoke-reported", body.contains("\"revoked\":true")));
    let revoked = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({"type": "provision", "host": "box", "machineid": "mb-1"}),
    );
    checks.push((
        "revoked-agent-refused",
        revoked.get("type").and_then(Value::as_str) == Some("provision-error"),
    ));

    server.proc.kill();
    let mut server = start_server(&dir, &keys_path);
    let still_revoked = agent.check_in(
        server.gateway,
        &server.pubkey,
        json!({"type": "provision", "host": "box", "machineid": "mb-1"}),
    );
    checks.push((
        "revoke-survives-restart",
        still_revoked.get("type").and_then(Value::as_str) == Some("provision-error"),
    ));

    // ---- a real agent binary enrolls and shows up in the fleet ----
    let (_, body) = http(
        server.ui,
        "POST",
        "/api/enrollments",
        "uisecret",
        Some("{}"),
    );
    let agent_enrollment = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|value| value["token"].as_str().map(str::to_string))
        .unwrap_or_default();
    let state_path = dir.join("agent.state");
    let mut agent_proc = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{}", server.gateway),
            "--token",
            "enroll-token-shared",
            "--enroll",
            &agent_enrollment,
            "--server-pubkey",
            &server.pubkey_hex,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            state_path.to_str().expect("utf8"),
        ]);
        command
    });
    let online = wait_for(Duration::from_secs(30), || {
        let (_, body) = http(server.ui, "GET", "/api/agents", "uisecret", None);
        body.contains("\"online\":true")
    });
    checks.push(("agent-enrolled-and-online", online));
    let saved: Option<Value> = fs::read_to_string(&state_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok());
    checks.push((
        "agent-kept_its_session",
        saved
            .as_ref()
            .and_then(|value| value["session"].as_str())
            .map(|session| session.len() == 64)
            .unwrap_or(false),
    ));
    checks.push((
        "enrollment-not-on-agent-disk",
        !fs::read_to_string(&state_path)
            .unwrap_or_default()
            .contains(&agent_enrollment),
    ));
    checks.push(("agent-key-on-disk", dir.join("agent.key").exists()));

    // ---- uninstall: the fleet forgets it and the agent deletes its files ----
    let agent_id = saved
        .as_ref()
        .and_then(|value| value["id"].as_str())
        .unwrap_or_default()
        .to_string();
    let (status, body) = http(
        server.ui,
        "POST",
        &format!("/api/agents/{agent_id}/uninstall"),
        "uisecret",
        Some("{}"),
    );
    checks.push((
        "uninstall-accepted",
        status == 200 && body.contains("\"removed\":true"),
    ));
    checks.push((
        "agent-self-deleted",
        wait_for(Duration::from_secs(20), || {
            !state_path.exists() && !dir.join("agent.key").exists()
        }),
    ));
    checks.push((
        "fleet-forgot-the-agent",
        wait_for(Duration::from_secs(10), || {
            let (_, body) = http(server.ui, "GET", "/api/agents", "uisecret", None);
            body.contains("\"agents\":[]")
        }),
    ));

    agent_proc.kill();
    server.proc.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "enrollment: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
