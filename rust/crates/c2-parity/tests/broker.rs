//! Message broker end to end: a message published while the agent is offline
//! is delivered when it comes back, and everything survives a server restart.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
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
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

struct Server {
    proc: Proc,
    #[allow(dead_code)]
    port: u16,
    gateway: u16,
    ui: u16,
    pubkey: String,
}

fn start_server(dir: &std::path::Path, keys_path: &std::path::Path) -> Server {
    let proc = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "broker-token",
            "--enroll-token",
            "broker-enroll",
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
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = proc.text();
        if let (Some(port), Some(gateway), Some(ui), Some(pubkey)) = (
            port_after(&text, "listening on "),
            port_after(&text, "gateway listening on "),
            port_after(&text, "ui listening on "),
            noise_pubkey(&text),
        ) {
            return Server {
                proc,
                port,
                gateway,
                ui,
                pubkey,
            };
        }
        assert!(Instant::now() < deadline, "server did not start: {text:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn spawn_agent(gateway: u16, state: &std::path::Path, pubkey: &str, key: &std::path::Path) -> Proc {
    Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{gateway}"),
            "--token",
            "broker-token",
            "--enroll",
            "broker-enroll",
            "--server-pubkey",
            pubkey,
            "--key",
            key.to_str().expect("utf8"),
            "--state",
            state.to_str().expect("utf8"),
            "--id",
            "a1",
        ]);
        command
    })
}

#[test]
fn broker_delivers_to_offline_agents_and_survives_restarts() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-broker-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("write keys");

    let mut checks: Vec<(&str, bool)> = Vec::new();

    // ---- first server life: nobody is online yet ----
    let mut server = start_server(&dir, &keys_path);

    let (status, _) = http(
        server.ui,
        "POST",
        "/api/agents/a1/subscribe",
        "uisecret",
        Some("{\"topic\":\"ops\"}"),
    );
    checks.push(("subscribe-before-online", status == 200));

    let (status, body) = http(
        server.ui,
        "POST",
        "/api/topics/ops/publish",
        "uisecret",
        Some("{\"cmd\":\"Write-Output ('OFFLINE' + 'MSG')\"}"),
    );
    checks.push((
        "publish-while-offline",
        status == 200 && body.contains("\"seq\":1"),
    ));

    // ---- the agent finally comes online ----
    let mut agent = spawn_agent(
        server.gateway,
        &dir.join("agent.state"),
        &server.pubkey,
        &dir.join("agent.key"),
    );

    let delivered = wait_for(Duration::from_secs(60), || {
        let (_, body) = http(
            server.ui,
            "GET",
            "/api/topics/ops/messages",
            "uisecret",
            None,
        );
        body.contains("OFFLINEMSG")
    });
    checks.push(("offline-message-delivered", delivered));

    let acked = wait_for(Duration::from_secs(30), || {
        let (_, body) = http(
            server.ui,
            "GET",
            "/api/topics/ops/messages",
            "uisecret",
            None,
        );
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) else {
            return false;
        };
        value["messages"]
            .as_array()
            .map(|messages| {
                messages.iter().any(|message| {
                    message["acks"]
                        .as_array()
                        .map(|acks| {
                            acks.iter().any(|ack| {
                                if ack["agent"] != "a1" {
                                    return false;
                                }
                                ack["result"]
                                    .as_str()
                                    .and_then(|text| {
                                        serde_json::from_str::<serde_json::Value>(text).ok()
                                    })
                                    .map(|result| result["state"] == "done")
                                    .unwrap_or(false)
                            })
                        })
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false)
    });
    checks.push(("message-acked", acked));

    let (_, before) = http(server.ui, "GET", "/api/topics", "uisecret", None);
    checks.push(("topic-listed", before.contains("\"topic\":\"ops\"")));

    // ---- restart the server: topics and cursors live in sqlite ----
    agent.kill();
    server.proc.kill();
    let mut server = start_server(&dir, &keys_path);

    let (status, _) = http(
        server.ui,
        "POST",
        "/api/topics/ops/publish",
        "uisecret",
        Some("{\"cmd\":\"Write-Output ('AFTER' + 'RESTART')\"}"),
    );
    checks.push(("publish-after-restart", status == 200));

    let mut agent = spawn_agent(
        server.gateway,
        &dir.join("agent.state"),
        &server.pubkey,
        &dir.join("agent.key"),
    );
    let delivered_after = wait_for(Duration::from_secs(60), || {
        let (_, body) = http(
            server.ui,
            "GET",
            "/api/topics/ops/messages",
            "uisecret",
            None,
        );
        body.contains("AFTERRESTART")
    });
    checks.push(("delivered-after-restart", delivered_after));

    // seq 1 was acked before the restart and must not run a second time
    let duplicated = wait_for(Duration::from_secs(4), || {
        let (_, body) = http(
            server.ui,
            "GET",
            "/api/topics/ops/messages",
            "uisecret",
            None,
        );
        body.matches("OFFLINEMSG").count() > 1
    });
    checks.push(("no-redelivery-after-ack", !duplicated));

    // ---- the same flow over the dns channel: the agent is put on dns, then
    // goes offline, a message is published, and it must arrive on reconnect ----
    let (status, _) = http(
        server.ui,
        "POST",
        "/api/agents/a1/reconfigure",
        "uisecret",
        Some("{\"transport\":\"dns\"}"),
    );
    checks.push(("switch-to-dns", status == 200));

    agent.kill();
    std::thread::sleep(Duration::from_millis(500));
    let (status, _) = http(
        server.ui,
        "POST",
        "/api/topics/ops/publish",
        "uisecret",
        Some("{\"cmd\":\"Write-Output ('DNS' + 'OFFLINE')\"}"),
    );
    checks.push(("publish-while-offline-on-dns", status == 200));

    let mut agent = spawn_agent(
        server.gateway,
        &dir.join("agent.state"),
        &server.pubkey,
        &dir.join("agent.key"),
    );
    let on_dns = wait_for(Duration::from_secs(30), || {
        let (_, body) = http(server.ui, "GET", "/api/agents", "uisecret", None);
        body.contains("\"transport\":\"dns\"")
    });
    checks.push(("agent-on-dns", on_dns));

    let dns_delivered = wait_for(Duration::from_secs(60), || {
        let (_, body) = http(
            server.ui,
            "GET",
            "/api/topics/ops/messages",
            "uisecret",
            None,
        );
        body.contains("DNSOFFLINE")
    });
    checks.push(("dns-offline-delivery", dns_delivered));

    agent.kill();
    server.proc.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "broker: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
