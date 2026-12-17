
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
        "server" => "nyx-server",
        "agent" => "nyx-agent",
        _ => "nyx-admin",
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

fn scenario(kind: &str) -> Vec<(&'static str, bool)> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("nyx-mail-test-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let mailbox = runtime
        .block_on(nyx_mail::mock::MockMailbox::start())
        .expect("mock mail");
    let ports = (
        mailbox.smtp_port,
        if kind == "imap" {
            mailbox.imap_port
        } else {
            mailbox.pop_port
        },
    );
    std::thread::spawn(move || {
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_secs(180)).await;
        });
    });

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

    let smtp = format!("127.0.0.1:{}", ports.0);
    let read_url = format!("{kind}://127.0.0.1:{}", ports.1);
    let transport = format!("mail-{kind}");

    let mut server = Proc::spawn({
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "mail-token",
            "--admin-keys",
            keys_path.to_str().expect("utf8"),
            "--downloads-dir",
            dir.join("downloads").to_str().expect("utf8"),
            "--db",
            dir.join("nyx.db").to_str().expect("utf8"),
            "--log-file",
            dir.join("nyx-server.log").to_str().expect("utf8"),
            "--mail-smtp",
            &smtp,
            "--mail-read",
            &read_url,
            "--mail-user",
            "server@nyx.local",
            "--mail-pass",
            "secret",
            "--mail-address",
            "server@nyx.local",
        ]);
        command
    });

    let mut agent = Proc::spawn({
        let mut command = bin_command("agent");
        command.args([
            "--token",
            "mail-token",
            "--id",
            "a1",
            "--transport",
            &transport,
            "--mail-smtp",
            &smtp,
            "--mail-read",
            &read_url,
            "--mail-user",
            "a1@nyx.local",
            "--mail-pass",
            "secret",
            "--mail-address",
            "a1@nyx.local",
            "--mail-server-address",
            "server@nyx.local",
        ]);
        command
    });

    let (ws_port, admin_port) = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let (Some(port), Some(admin)) = (
                port_after(&text, "listening on "),
                port_after(&text, "admin listening on "),
            ) {
                break (port, admin);
            }
            assert!(
                Instant::now() < deadline,
                "server did not start: {:?}",
                server.text()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let ws_url = format!("ws://127.0.0.1:{ws_port}");
    let admin_url = format!("ws://127.0.0.1:{admin_port}");
    let mut admin = Proc::spawn({
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &admin_url,
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });

    let mut checks: Vec<(&str, bool)> = Vec::new();

    let mut listed = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        admin.send("list");
        let text = admin.text();
        if text.contains("a1") && text.contains("mail") {
            listed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    checks.push(("agent-listed", listed));

    admin.send("all \"Write-Output ('MAIL' + 'OK')\"");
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
    checks.push(("batch-created", batch_id.is_some()));

    let mut result_ok = false;
    if let Some(id) = &batch_id {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            admin.send(&format!("batch {id}"));
            let text = admin.text();
            if text.contains("MAILOK") {
                result_ok = text.contains("done") && text.contains("exit=0");
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    checks.push(("result", result_ok));

    let payload = "MAIL-DOWNLOAD-MARKER-77\n".repeat(60);
    let payload_path = dir.join("mail-payload.txt");
    fs::write(&payload_path, payload.as_bytes()).expect("write payload");
    let saved_path = dir.join("downloads").join("a1-mail-payload.txt");
    admin.send(&format!(
        "download a1 {} chunk=64 interval=0 window=0 level=3 block=1024 delay=0",
        payload_path.display()
    ));
    let mut downloaded = false;
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        if let Ok(saved) = fs::read(&saved_path) {
            downloaded = saved == payload.as_bytes();
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    checks.push(("download-reassembled", downloaded));

    admin.kill();
    agent.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);

    checks
}

#[test]
fn mail_tunnels_carry_tasks_results_and_downloads() {
    let mut compared = 0usize;
    let mut differences = 0usize;
    let mut report = String::new();
    for kind in ["imap", "pop"] {
        let checks = scenario(kind);
        for (check, ok) in checks {
            compared += 1;
            if !ok {
                differences += 1;
                report.push_str(&format!(
                    "FAIL {kind} :: {check}
"
                ));
            }
        }
    }
    eprintln!("mail-transport: {compared} checks compared, {differences} differences");
    assert!(differences == 0, "{report}");
}
