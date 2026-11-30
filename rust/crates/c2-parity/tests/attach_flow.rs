//! On-demand websocket attach: a poll agent upgrades for a live terminal and
//! returns to poll when the last admin leaves. The provision record must never
//! change.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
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

    fn send(&mut self, line: &str) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = stdin.write_all(format!("{line}\n").as_bytes());
            let _ = stdin.flush();
        }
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

fn wait_text(admin: &Proc, needle: &str, timeout: Duration) -> bool {
    wait_until(timeout, || admin.text().contains(needle))
}

fn wait_listed(admin: &mut Proc, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        admin.send("list");
        std::thread::sleep(Duration::from_millis(150));
        if admin
            .text()
            .rsplit("#  id")
            .next()
            .unwrap_or("")
            .contains("a1")
        {
            return true;
        }
    }
    false
}

fn wait_transport(ui: u16, transport: &str, timeout: Duration) -> bool {
    wait_until(timeout, || {
        let body = agents_body(ui);
        body.contains("\"a1\"") && body.contains(&format!("\"transport\":\"{transport}\""))
    })
}

/// Server + one poll agent (the default) + an admin CLI attached to it.
struct Rig {
    server: Proc,
    admin: Proc,
    agent: Proc,
    ui: u16,
    ws_url: String,
    key_path: PathBuf,
    gateway: String,
    pubkey: String,
    dir: PathBuf,
}

impl Rig {
    fn admin_cli(&self) -> Proc {
        Proc::spawn({
            let mut command = Command::new(rust_bin("c2-admin"));
            command.args([
                "--server",
                &self.ws_url,
                "--identity",
                self.key_path.to_str().expect("utf8"),
            ]);
            command
        })
    }

    fn spawn_agent(&self, id: &str) -> Proc {
        Proc::spawn({
            let mut command = Command::new(rust_bin("c2-agent"));
            command.args([
                "--gateway",
                &self.gateway,
                "--token",
                "fleet-token",
                "--enroll",
                "enroll-token",
                "--server-pubkey",
                &self.pubkey,
                "--key",
                self.dir.join(format!("{id}.key")).to_str().expect("utf8"),
                "--state",
                self.dir.join(format!("{id}.state")).to_str().expect("utf8"),
                "--id",
                id,
            ]);
            command
        })
    }
}

fn rig() -> Rig {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-attach-flow-{}-{stamp}", std::process::id()));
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

    let admin = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-admin"));
        command.args([
            "--server",
            &format!("ws://127.0.0.1:{http_port}"),
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });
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
        wait_transport(ui, "poll", Duration::from_secs(30)),
        "agent never showed up on poll: {}",
        agents_body(ui)
    );

    Rig {
        server,
        admin,
        agent,
        ui,
        ws_url: format!("ws://127.0.0.1:{http_port}"),
        key_path,
        gateway: format!("127.0.0.1:{gateway_port}"),
        pubkey,
        dir,
    }
}

#[test]
fn poll_agent_upgrades_for_attach_and_returns_to_poll() {
    let mut rig = rig();
    assert!(
        wait_listed(&mut rig.admin, Duration::from_secs(10)),
        "admin never listed a1"
    );
    rig.admin.send("use 1");
    assert!(
        wait_text(&rig.admin, "interaktif mod", Duration::from_secs(20)),
        "admin never reached pty mode: {}",
        rig.admin.text()
    );
    assert!(
        wait_transport(rig.ui, "ws", Duration::from_secs(10)),
        "agent did not upgrade to ws: {}",
        agents_body(rig.ui)
    );

    rig.admin.send("detach");
    assert!(
        wait_text(&rig.admin, "-- detached", Duration::from_secs(10)),
        "admin did not detach: {}",
        rig.admin.text()
    );
    assert!(
        wait_transport(rig.ui, "poll", Duration::from_secs(20)),
        "agent did not return to poll: {}",
        agents_body(rig.ui)
    );

    let provisioning = provisioning_body(rig.ui);
    assert!(
        provisioning.contains("\"agent\":\"a1\"")
            && provisioning.contains("\"transport\":\"poll\""),
        "provision record changed: {provisioning}"
    );

    rig.agent.kill();
    rig.admin.kill();
    rig.server.kill();
}

#[test]
fn second_admin_survives_first_detach() {
    let mut rig = rig();
    let mut second = rig.admin_cli();

    assert!(
        wait_listed(&mut rig.admin, Duration::from_secs(10)),
        "admin never listed a1"
    );
    rig.admin.send("use 1");
    assert!(
        wait_text(&rig.admin, "interaktif mod", Duration::from_secs(20)),
        "first admin never attached: {}",
        rig.admin.text()
    );
    assert!(
        wait_listed(&mut second, Duration::from_secs(10)),
        "second admin never listed a1"
    );
    second.send("use 1");
    assert!(
        wait_text(&second, "interaktif mod", Duration::from_secs(20)),
        "second admin never attached: {}",
        second.text()
    );
    assert!(
        wait_transport(rig.ui, "ws", Duration::from_secs(10)),
        "agent did not upgrade: {}",
        agents_body(rig.ui)
    );

    // The first admin leaves; the shared upgrade must stay up for the second.
    rig.admin.send("detach");
    assert!(wait_text(
        &rig.admin,
        "-- detached",
        Duration::from_secs(10)
    ));
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        wait_transport(rig.ui, "ws", Duration::from_secs(1)),
        "agent left ws while another admin was still attached: {}",
        agents_body(rig.ui)
    );

    second.send("detach");
    assert!(wait_text(&second, "-- detached", Duration::from_secs(10)));
    assert!(
        wait_transport(rig.ui, "poll", Duration::from_secs(20)),
        "agent did not return to poll after the last detach: {}",
        agents_body(rig.ui)
    );

    rig.agent.kill();
    rig.admin.kill();
    second.kill();
    rig.server.kill();
}

fn wait_record(ui: u16, agent: &str, transport: &str, timeout: Duration) -> bool {
    wait_until(timeout, || {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&provisioning_body(ui)) else {
            return false;
        };
        value["agents"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .any(|row| row["agent"] == agent && row["transport"] == transport)
            })
            .unwrap_or(false)
    })
}

#[test]
fn provision_all_migrates_every_record() {
    let mut rig = rig();
    let mut second = rig.spawn_agent("a2");
    assert!(
        wait_until(Duration::from_secs(30), || agents_body(rig.ui)
            .matches("\"id\":")
            .count()
            >= 2),
        "second agent never connected: {}",
        agents_body(rig.ui)
    );
    assert!(wait_listed(&mut rig.admin, Duration::from_secs(10)));

    // Move both agents to ws on purpose, then migrate the whole fleet back.
    rig.admin.send("provision a1 ws");
    rig.admin.send("provision a2 ws");
    assert!(
        wait_record(rig.ui, "a1", "ws", Duration::from_secs(15)),
        "a1 record not ws. admin says: {} provisioning: {}",
        rig.admin.text(),
        provisioning_body(rig.ui)
    );
    assert!(
        wait_record(rig.ui, "a2", "ws", Duration::from_secs(15)),
        "a2 record not ws. provisioning: {}",
        provisioning_body(rig.ui)
    );

    rig.admin.send("provision all poll");
    assert!(
        wait_until(Duration::from_secs(15), || rig
            .admin
            .text()
            .contains("provisioned 2 agents")),
        "bulk result missing: {}",
        rig.admin.text()
    );
    assert!(wait_record(rig.ui, "a1", "poll", Duration::from_secs(10)));
    assert!(wait_record(rig.ui, "a2", "poll", Duration::from_secs(10)));

    rig.agent.kill();
    second.kill();
    rig.admin.kill();
    rig.server.kill();
}
