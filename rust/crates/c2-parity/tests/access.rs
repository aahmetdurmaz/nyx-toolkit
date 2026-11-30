//! Operator access: the REST/UI listener is its own port (loopback by
//! default) and the configured allow lists decide who gets through.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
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

fn http(port: u16, path: &str, token: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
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

struct Running {
    proc: Proc,
    port: u16,
    gateway: u16,
    ui: u16,
}

fn start(dir: &Path, keys: &Path, config_name: &str, config: &str) -> Running {
    let config_path = dir.join(config_name);
    fs::write(&config_path, config).expect("config");
    let proc = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--config",
            config_path.to_str().expect("utf8"),
            "--admin-keys",
            keys.to_str().expect("utf8"),
            "--port",
            "0",
            "--dns-port",
            "0",
            "--beacon-port",
            "0",
            "--gateway-port",
            "0",
            "--downloads-dir",
            dir.join("downloads").to_str().expect("utf8"),
            "--db",
            dir.join("c2.db").to_str().expect("utf8"),
            "--log-file",
            dir.join("c2-server.log").to_str().expect("utf8"),
        ]);
        command
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = proc.text();
        if let (Some(port), Some(gateway), Some(ui)) = (
            port_after(&text, "listening on "),
            port_after(&text, "gateway listening on "),
            port_after(&text, "ui listening on "),
        ) {
            return Running {
                proc,
                port,
                gateway,
                ui,
            };
        }
        assert!(Instant::now() < deadline, "server did not start: {text:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn ui_listener_and_firewall_follow_the_config() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-access-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("write keys");

    let mut checks: Vec<(&str, bool)> = Vec::new();

    // ---- the UI has its own listener and honours [ui] allow ----
    let mut running = start(
        &dir,
        &keys_path,
        "ui.toml",
        r#"
[server]
token = "access-token"
bind = "127.0.0.1"

[ui]
token = "uisecret"
bind = "127.0.0.1"
allow = ["10.0.0.0/8"]
"#,
    );

    checks.push((
        "ui-listener-separate-port",
        running.ui != running.port && running.ui != running.gateway,
    ));
    // loopback is not in the allow list, so the operator surface says no
    let (status, _) = http(running.ui, "/api/health", "uisecret");
    checks.push(("ui-allow-list-enforced", status == 403));

    // ... while the agent-facing port is unaffected by the ui policy
    let (status, _) = http(running.port, "/health", "access-token");
    checks.push(("agent-port-unaffected-by-ui-allow", status == 200));

    // the agent port never serves the operator API, even with the ui token
    let (status, _) = http(running.port, "/api/agents", "uisecret");
    checks.push(("api-not-on-agent-port", status == 404));

    running.proc.kill();

    // ---- native firewall: everyone outside the allow list is refused ----
    let mut running = start(
        &dir,
        &keys_path,
        "fw.toml",
        r#"
[server]
token = "access-token"
bind = "127.0.0.1"

[ui]
token = "uisecret"

[firewall]
mode = "native"
allow = ["10.0.0.0/8"]
allow_loopback = false
"#,
    );

    let blocked_http = wait_for(Duration::from_secs(10), || {
        let (status, _) = http(running.port, "/health", "access-token");
        status == 403
    });
    checks.push(("native-firewall-blocks-http", blocked_http));

    let blocked_ui = wait_for(Duration::from_secs(10), || {
        let (status, _) = http(running.ui, "/api/health", "uisecret");
        status == 403
    });
    checks.push(("native-firewall-blocks-ui", blocked_ui));

    // the provisioning gateway drops the connection without answering
    let gateway_dropped = {
        let mut stream = TcpStream::connect(("127.0.0.1", running.gateway)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let request = "{\"type\":\"provision\",\"token\":\"access-token\",\"id\":\"a1\"}\n";
        let _ = stream.write_all(request.as_bytes());
        let mut buffer = [0u8; 256];
        match stream.read(&mut buffer) {
            Ok(0) => true,
            Ok(_) => false,
            Err(_) => true,
        }
    };
    checks.push(("native-firewall-blocks-gateway", gateway_dropped));

    running.proc.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "access: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
