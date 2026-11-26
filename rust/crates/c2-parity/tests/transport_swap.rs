//! The server can swap a live agent's transport: the agent starts with only
//! the gateway address, learns its channel during provisioning, and follows a
//! `provision` command from the operator without restarting.

use std::fs;
use std::io::{Read, Write};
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

/// Waits for a live `list` row that shows the agent on `transport`
/// (the same line must carry the agent, the transport and "online").
fn wait_transport(admin: &mut Proc, transport: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        admin.send("list");
        std::thread::sleep(Duration::from_millis(150));
        let text = admin.text();
        let found =
            text.lines().rev().take(200).any(|line| {
                line.contains("a1") && line.contains(transport) && line.contains("online")
            });
        if found {
            return true;
        }
    }
    false
}

fn run_batch(admin: &mut Proc, marker: &str) -> bool {
    let before_batches = admin.text().matches("batch ").count();
    admin.send(&format!("all \"Write-Output ('{marker}')\""));
    let mut batch_id = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let text = admin.text();
        if text.matches("batch ").count() > before_batches {
            if let Some(rest) = text.rsplit("batch ").next() {
                let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    batch_id = Some(digits);
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let Some(id) = batch_id else {
        return false;
    };
    let before_marker = admin.text().matches(marker).count();
    let deadline = Instant::now() + Duration::from_secs(40);
    while Instant::now() < deadline {
        admin.send(&format!("batch {id}"));
        if admin.text().matches(marker).count() > before_marker {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

#[test]
fn server_swaps_a_live_agents_transport() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-swap-{}-{stamp}", std::process::id()));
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

    let mut server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "swap-token",
            "--enroll-token",
            "swap-enroll",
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

    let (ws_port, gateway_port, pubkey) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(ws), Some(_dns), Some(gateway), Some(key)) = (
                port_after(&text, "listening on "),
                port_after(&text, "dns listening on "),
                port_after(&text, "gateway listening on "),
                noise_pubkey(&text),
            ) {
                break (ws, gateway, key);
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let ws_url = format!("ws://127.0.0.1:{ws_port}");
    let gateway = format!("127.0.0.1:{gateway_port}");

    let mut admin = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-admin"));
        command.args([
            "--server",
            &ws_url,
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });
    admin.send("provision a1 transport=ws");
    std::thread::sleep(Duration::from_millis(600));

    // Only the gateway address is configured on the agent.
    let agent_state = dir.join("agent.state");
    let mut agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &gateway,
            "--token",
            "swap-token",
            "--enroll",
            "swap-enroll",
            "--server-pubkey",
            &pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            agent_state.to_str().expect("utf8"),
            "--id",
            "a1",
        ]);
        command
    });

    let mut checks: Vec<(&str, bool)> = Vec::new();

    fn wait_text(admin: &mut Proc, needle: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if admin.text().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn wait_listed(admin: &mut Proc, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            admin.send("list");
            let text = admin.text();
            let latest = text.rsplit("#  id").next().unwrap_or("");
            if latest.contains("online") && latest.contains("a1") {
                return true;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        false
    }

    fn send_line(admin: &mut Proc, cmd: &str, expect: &str, timeout: Duration) -> bool {
        admin.send(cmd);
        wait_text(admin, expect, timeout)
    }

    // A second operator does the provisioning while the first stays attached,
    // which is the real "swap under a live session" case.
    let mut operator = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-admin"));
        command.args([
            "--server",
            &ws_url,
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });

    checks.push((
        "provisioned-over-ws",
        wait_transport(&mut operator, "ws", Duration::from_secs(20)),
    ));
    checks.push(("batch-on-ws", run_batch(&mut operator, "SWAPONE")));

    checks.push((
        "attached-admin-sees-agent",
        wait_listed(&mut admin, Duration::from_secs(20)),
    ));

    // 1) interactive PTY over websocket
    wait_listed(&mut admin, Duration::from_secs(5));
    admin.send("use 1");
    checks.push((
        "pty-over-ws",
        send_line(
            &mut admin,
            "Write-Output ('PTY' + 'ONE')",
            "PTYONE",
            Duration::from_secs(20),
        ),
    ));

    // 2) swap to dns while the terminal is attached: the session does not die,
    //    it switches to line mode and keeps running commands
    operator.send("provision a1 transport=dns");
    checks.push((
        "switched-to-dns",
        wait_transport(&mut operator, "dns", Duration::from_secs(25)),
    ));
    checks.push((
        "session-switched-to-line",
        wait_text(&mut admin, "satir modu", Duration::from_secs(20)),
    ));
    checks.push(("batch-on-dns", run_batch(&mut operator, "SWAPTWO")));
    checks.push((
        "dns-line-output",
        send_line(
            &mut admin,
            "Write-Output ('DNS' + 'LINE')",
            "DNSLINE",
            Duration::from_secs(30),
        ),
    ));

    // 3) same over the pull transport, same session
    operator.send("provision a1 transport=poll");
    checks.push((
        "switched-to-poll",
        wait_transport(&mut operator, "poll", Duration::from_secs(25)),
    ));
    checks.push((
        "poll-line-output",
        send_line(
            &mut admin,
            "Write-Output ('POLL' + 'LINE')",
            "POLLLINE",
            Duration::from_secs(30),
        ),
    ));

    // 4) a dns agent that is attached from the start goes straight to line mode
    admin.send(".exit");
    std::thread::sleep(Duration::from_millis(400));
    wait_transport(&mut admin, "poll", Duration::from_secs(10));
    wait_listed(&mut admin, Duration::from_secs(5));
    admin.send("use 1");
    checks.push((
        "line-mode-on-attach",
        wait_text(&mut admin, "satir modu", Duration::from_secs(10)),
    ));
    // operator commands keep working while attached in line mode
    checks.push((
        "admin-command-while-attached",
        send_line(&mut admin, "list", "online", Duration::from_secs(10)),
    ));

    // 5) back to websocket: the same session becomes interactive again
    operator.send("provision a1 transport=ws");
    checks.push((
        "switched-back-to-ws",
        wait_transport(&mut operator, "ws", Duration::from_secs(25)),
    ));
    checks.push((
        "session-switched-back-to-pty",
        wait_text(&mut admin, "interaktif mod", Duration::from_secs(15)),
    ));
    std::thread::sleep(Duration::from_millis(1200));
    checks.push((
        "pty-again-on-ws",
        send_line(
            &mut admin,
            "Write-Output ('PTY' + 'BACK')",
            "PTYBACK",
            Duration::from_secs(20),
        ),
    ));

    if checks.iter().any(|(_, ok)| !ok) {
        eprintln!(
            "ADM:
{}",
            admin.text()
        );
        eprintln!(
            "OP:
{}",
            operator.text()
        );
    }
    operator.kill();
    admin.kill();
    agent.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "transport-swap: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}

/// An agent that starts on the pull transport must still follow a
/// reconfigure: the frame arrives inside the poll response, not over a socket.
#[test]
fn pull_agent_follows_reconfigure() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-pullswap-{}-{stamp}", std::process::id()));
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

    let mut server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "pull-token",
            "--enroll-token",
            "pull-enroll",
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

    let (ws_port, gateway_port, pubkey) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(ws), Some(_dns), Some(gateway), Some(key)) = (
                port_after(&text, "listening on "),
                port_after(&text, "dns listening on "),
                port_after(&text, "gateway listening on "),
                noise_pubkey(&text),
            ) {
                break (ws, gateway, key);
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let ws_url = format!("ws://127.0.0.1:{ws_port}");

    let mut operator = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-admin"));
        command.args([
            "--server",
            &ws_url,
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });

    // The agent is provisioned as pull before it ever connects.
    operator.send("provision a1 transport=poll");
    std::thread::sleep(Duration::from_millis(600));
    let agent_state = dir.join("agent.state");
    let mut agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &format!("127.0.0.1:{gateway_port}"),
            "--token",
            "pull-token",
            "--enroll",
            "pull-enroll",
            "--server-pubkey",
            &pubkey,
            "--key",
            dir.join("agent.key").to_str().expect("utf8"),
            "--state",
            agent_state.to_str().expect("utf8"),
            "--id",
            "a1",
        ]);
        command
    });

    let mut checks: Vec<(&str, bool)> = Vec::new();
    checks.push((
        "starts-on-poll",
        wait_transport(&mut operator, "poll", Duration::from_secs(20)),
    ));

    operator.send("provision a1 transport=ws");
    checks.push((
        "poll-to-ws",
        wait_transport(&mut operator, "ws", Duration::from_secs(20)),
    ));
    checks.push(("batch-after-poll-to-ws", run_batch(&mut operator, "PULLWS")));

    operator.send("provision a1 transport=dns");
    checks.push((
        "ws-to-dns",
        wait_transport(&mut operator, "dns", Duration::from_secs(20)),
    ));

    operator.send("provision a1 transport=poll");
    checks.push((
        "dns-back-to-poll",
        wait_transport(&mut operator, "poll", Duration::from_secs(20)),
    ));

    operator.kill();
    agent.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "pull-reconfigure: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
