//! DNS tunnel end-to-end: agent talks to the server only over UDP/TXT.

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

fn bin_command(role: &str) -> Command {
    let name = match role {
        "server" => "c2-server",
        "agent" => "c2-agent",
        _ => "c2-admin",
    };
    Command::new(rust_bin(name))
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

fn port_after(text: &str, marker: &str) -> Option<u16> {
    let rest = text.split(marker).nth(1)?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

#[test]
fn dns_tunnel_carries_tasks_and_results() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-dns-test-{}-{stamp}", std::process::id()));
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
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "dns-token",
            "--admin-keys",
            keys_path.to_str().expect("utf8"),
            "--dns-port",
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

    let (ws_port, dns_port) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(ws), Some(dns)) = (
                port_after(&text, "listening on "),
                port_after(&text, "dns listening on "),
            ) {
                break (ws, dns);
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let ws_url = format!("ws://127.0.0.1:{ws_port}");
    let mut agent = Proc::spawn({
        let mut command = bin_command("agent");
        command.args([
            "--server",
            &ws_url,
            "--token",
            "dns-token",
            "--id",
            "a1",
            "--transport",
            "dns",
            "--dns-server",
            &format!("127.0.0.1:{dns_port}"),
        ]);
        command
    });
    let mut admin = Proc::spawn({
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &ws_url,
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });

    let mut checks: Vec<(&str, bool)> = Vec::new();

    let mut listed = false;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        admin.send("list");
        let text = admin.text();
        if text.contains("a1") && text.contains("dns") {
            listed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    checks.push(("dns-agent-listed", listed));

    admin.send("all \"Write-Output ('DNS' + 'OK')\"");
    let batch_id = {
        let mut found = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(rest) = admin.text().split("batch ").nth(1) {
                let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    found = Some(digits);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        found
    };
    checks.push(("dns-batch-created", batch_id.is_some()));

    let mut result_ok = false;
    if let Some(id) = &batch_id {
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            admin.send(&format!("batch {id}"));
            let text = admin.text();
            if text.contains("DNSOK") {
                result_ok = text.contains("done") && text.contains("exit=0");
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    checks.push(("dns-result", result_ok));

    // DNS exfiltration: the file is compressed on the agent and shipped in
    // small chunks, then reassembled by the server.
    let payload = "DNS-DOWNLOAD-MARKER-42\n".repeat(48);
    let payload_path = dir.join("dns-payload.txt");
    fs::write(&payload_path, payload.as_bytes()).expect("write payload");
    let saved_path = dir.join("downloads").join("a1-dns-payload.txt");
    admin.send(&format!(
        "download a1 {} chunk=48 interval=0 window=0 level=3 block=1024 delay=0",
        payload_path.display()
    ));
    let download_id = {
        let mut found = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(rest) = admin.text().split("download ").nth(1) {
                let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<u64>() {
                    found = Some(id);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        found
    };
    checks.push(("dns-download-requested", download_id.is_some()));

    let mut downloaded = false;
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Ok(saved) = fs::read(&saved_path) {
            downloaded = saved == payload.as_bytes();
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    checks.push(("dns-download-reassembled", downloaded));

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
        "dns-transport: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
