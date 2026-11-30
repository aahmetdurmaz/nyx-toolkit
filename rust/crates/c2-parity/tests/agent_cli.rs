//! One-shot `--json` mode of `c2-admin`: a single envelope on stdout, an
//! actionable exit code, no interactive console.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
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

struct Rig {
    server: Proc,
    agent: Proc,
    ws: String,
    key: PathBuf,
    dir: PathBuf,
    gateway: String,
    pubkey: String,
}

impl Rig {
    fn admin(&self, extra: &[&str], command: &[&str]) -> Output {
        let mut args = vec![
            "--server".to_string(),
            self.ws.clone(),
            "--identity".to_string(),
            self.key.to_str().expect("utf8").to_string(),
        ];
        args.extend(extra.iter().map(|value| value.to_string()));
        args.extend(command.iter().map(|value| value.to_string()));
        Command::new(rust_bin("c2-admin"))
            .args(args)
            .output()
            .expect("run admin")
    }

    fn json(&self, extra: &[&str], command: &[&str]) -> (i32, serde_json::Value) {
        let out = self.admin(extra, command);
        let code = out.status.code().unwrap_or(-1);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(
            text.lines().count(),
            1,
            "stdout must be one JSON line: {text:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value = serde_json::from_str(text.trim()).unwrap_or_else(|error| {
            panic!("not json ({error}): {text:?} stderr: {}", String::from_utf8_lossy(&out.stderr))
        });
        (code, value)
    }
}

fn rig() -> Rig {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-agent-cli-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let key = dir.join("id_ed25519");
    fs::write(
        &key,
        private
            .to_openssh(LineEnding::LF)
            .expect("encode")
            .as_bytes(),
    )
    .expect("write key");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, private.public_key().to_openssh().expect("pub")).expect("keys");

    let server = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-server"));
        command.args([
            "--port",
            "0",
            "--token",
            "fleet-token",
            "--enroll-token",
            "enroll-token",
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

    let (http_port, gateway_port, pubkey) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(http), Some(gateway), Some(key)) = (
                port_after(&text, "listening on "),
                port_after(&text, "gateway listening on "),
                noise_pubkey(&text),
            ) {
                break (http, gateway, key);
            }
            assert!(
                Instant::now() < deadline,
                "server did not start: {text:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let ws = format!("ws://127.0.0.1:{http_port}");
    let gateway = format!("127.0.0.1:{gateway_port}");

    let agent = Proc::spawn({
        let mut command = Command::new(rust_bin("c2-agent"));
        command.args([
            "--gateway",
            &gateway,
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

    // Wait until the agent shows up through the very interface under test.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (_, value) = {
            let out = Command::new(rust_bin("c2-admin"))
                .args([
                    "--server",
                    &ws,
                    "--identity",
                    key.to_str().expect("utf8"),
                    "--json",
                    "list",
                ])
                .output()
                .expect("run admin");
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            (0, serde_json::from_str::<serde_json::Value>(text.trim()).unwrap_or(serde_json::Value::Null))
        };
        if value["data"]["agents"]
            .as_array()
            .map(|rows| rows.iter().any(|row| row["id"] == "a1"))
            .unwrap_or(false)
        {
            break;
        }
        assert!(Instant::now() < deadline, "agent never listed");
        std::thread::sleep(Duration::from_millis(200));
    }

    Rig {
        server,
        agent,
        ws,
        key,
        dir,
        gateway,
        pubkey,
    }
}

#[test]
fn json_list_returns_a_single_envelope() {
    let mut rig = rig();
    let (code, value) = rig.json(&["--json"], &["list"]);
    assert_eq!(code, 0);
    assert_eq!(value["ok"], true);
    let agents = value["data"]["agents"].as_array().expect("agents");
    assert!(
        agents.iter().any(|row| row["id"] == "a1"),
        "a1 missing: {value}"
    );
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_without_command_is_a_usage_error() {
    let mut rig = rig();
    let out = rig.admin(&["--json"], &[]);
    assert_eq!(out.status.code(), Some(2));
    let text = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
    assert_eq!(value["ok"], false);
    assert_eq!(value["code"], "usage");
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_run_returns_a_task_id() {
    let mut rig = rig();
    let (code, value) = rig.json(&["--json"], &["run", "a1", "Write-Output ('JSON'+'RUN')"]);
    assert_eq!(code, 0, "value: {value}");
    assert_eq!(value["ok"], true);
    assert!(value["data"]["task"].as_u64().is_some(), "no task id: {value}");
    assert_eq!(value["data"]["agent"], "a1");
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_unknown_agent_is_reported_before_sending() {
    let mut rig = rig();
    let (code, value) = rig.json(&["--json"], &["run", "ghost", "hostname"]);
    assert_eq!(code, 1);
    assert_eq!(value["ok"], false);
    assert_eq!(value["code"], "unknown-agent");
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_destructive_command_needs_the_flag() {
    let mut rig = rig();
    let (code, value) = rig.json(&["--json"], &["uninstall", "a1"]);
    assert_eq!(code, 1);
    assert_eq!(value["ok"], false);
    assert_eq!(value["code"], "destructive-not-allowed");
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_use_is_interactive_only() {
    let mut rig = rig();
    let (code, value) = rig.json(&["--json"], &["use", "a1"]);
    assert_eq!(code, 2);
    assert_eq!(value["code"], "interactive-only");
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_run_wait_returns_the_task_result() {
    let mut rig = rig();
    let (code, value) = rig.json(
        &["--json", "--wait", "--timeout", "30"],
        &["run", "a1", "Write-Output ('JSON'+'WAIT')"],
    );
    assert_eq!(code, 0, "value: {value}");
    let result = &value["data"]["result"];
    assert_eq!(result["state"], "done", "value: {value}");
    assert_eq!(result["exitCode"], 0);
    assert!(
        result["output"].as_str().unwrap_or("").contains("JSONWAIT"),
        "output missing: {value}"
    );
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_all_wait_returns_every_row() {
    let mut rig = rig();
    let (code, value) = rig.json(
        &["--json", "--wait", "--timeout", "30"],
        &["all", "Write-Output ('JSON'+'ALL')"],
    );
    assert_eq!(code, 0, "value: {value}");
    let rows = value["data"]["rows"].as_array().expect("rows");
    assert!(!rows.is_empty(), "no rows: {value}");
    assert!(
        rows.iter().all(|row| matches!(
            row["state"].as_str(),
            Some("done" | "error" | "timeout" | "unknown")
        )),
        "not all terminal: {value}"
    );
    assert!(
        rows.iter().any(|row| row["output"]
            .as_str()
            .unwrap_or("")
            .contains("JSONALL")),
        "marker missing: {value}"
    );
    rig.agent.kill();
    rig.server.kill();
}

#[test]
fn json_wait_timeout_exits_with_code_three() {
    let mut rig = rig();
    let (code, value) = rig.json(
        &["--json", "--wait", "--timeout", "1"],
        &["run", "a1", "Start-Sleep -Seconds 5"],
    );
    assert_eq!(code, 3, "value: {value}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["code"], "timeout");
    rig.agent.kill();
    rig.server.kill();
}
