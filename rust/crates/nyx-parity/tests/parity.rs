use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ssh_key::{Algorithm, LineEnding, PrivateKey};

fn target_dir() -> PathBuf {
    std::env::current_exe()
        .expect("test exe")
        .parent()
        .expect("deps dir")
        .parent()
        .expect("target dir")
        .to_path_buf()
}

fn rust_bin(name: &str) -> PathBuf {
    let suffix = if cfg!(windows) { ".exe" } else { "" };
    let path = target_dir().join(format!("{name}{suffix}"));
    assert!(
        path.exists(),
        "{} missing — run `cargo build --workspace --bins` first",
        path.display()
    );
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

fn write_identity(dir: &Path, name: &str) -> (PathBuf, String) {
    let mut rng = rand_core::OsRng;
    let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
    let private_path = dir.join(format!("{name}.key"));
    let openssh = private.to_openssh(LineEnding::LF).expect("encode");
    fs::write(&private_path, openssh.as_bytes()).expect("write key");
    let public = private.public_key().to_openssh().expect("pub");
    (private_path, public)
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
        let mut child = command.spawn().expect("spawn process");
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

    fn wait_any(&self, needles: &[&str], timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let text = self.text().to_lowercase();
            if needles
                .iter()
                .any(|needle| text.contains(&needle.to_lowercase()))
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    fn wait(&self, needle: &str, timeout: Duration) -> bool {
        let target = needle.to_lowercase();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.text().to_lowercase().contains(&target) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Env {
    server: Proc,
    agent: Proc,
    admin: Proc,
    dir: PathBuf,
}

fn temp_dir(name: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nyx-parity-{}-{}-{stamp}",
        name,
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn start_environment(name: &str, force_poll: bool, token: &str) -> Env {
    let dir = temp_dir(name);
    let (private_path, public) = write_identity(&dir, "admin");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, public).expect("write authorized keys");

    let downloads_dir = dir.join("downloads");
    let mut server_cmd = bin_command("server");
    server_cmd.args([
        "--port",
        "0",
        "--token",
        token,
        "--admin-keys",
        keys_path.to_str().expect("utf8 path"),
        "--downloads-dir",
        downloads_dir.to_str().expect("utf8 path"),
        "--db",
        dir.join("nyx.db").to_str().expect("utf8 path"),
        "--log-file",
        dir.join("nyx-server.log").to_str().expect("utf8 path"),
    ]);
    let server = Proc::spawn(server_cmd);

    let port = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let Some(rest) = text.split("listening on ").nth(1) {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(port) = digits.parse::<u16>() {
                    break port;
                }
            }
            assert!(Instant::now() < deadline, "server did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let url = format!("ws://127.0.0.1:{port}");
    let admin_url = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let Some(rest) = text.split("admin listening on ").nth(1) {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(admin) = digits.parse::<u16>() {
                    break format!("ws://127.0.0.1:{admin}");
                }
            }
            assert!(Instant::now() < deadline, "admin did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let mut agent_cmd = bin_command("agent");
    agent_cmd.args(["--server", &url, "--token", token, "--id", "a1"]);
    if force_poll {
        agent_cmd.env("NYX_FORCE_POLL", "1");
    }
    let agent = Proc::spawn(agent_cmd);

    let admin_cmd = {
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &admin_url,
            "--identity",
            private_path.to_str().expect("utf8 path"),
        ]);
        command
    };
    let admin = Proc::spawn(admin_cmd);

    Env {
        server,
        agent,
        admin,
        dir,
    }
}

fn stop(mut env: Env) {
    env.admin.kill();
    env.agent.kill();
    env.server.kill();
    let _ = fs::remove_dir_all(&env.dir);
}

fn wait_listed(env: &mut Env) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        env.admin.send("list");
        if env.admin.text().contains("a1") {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn scenario(name: &str, force_poll: bool) -> (String, Vec<(String, bool)>) {
    let mut env = start_environment(name, force_poll, "parity-secret");
    let mut checks: Vec<(String, bool)> = Vec::new();

    checks.push(("list".into(), wait_listed(&mut env)));

    env.admin.send("all \"Write-Output ('ALL' + 'HOST')\"");
    let batch_id = {
        let mut found = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(rest) = env.admin.text().split("batch ").nth(1) {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    found = Some(digits);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        found
    };
    checks.push(("batch-created".into(), batch_id.is_some()));

    let mut marker_ok = false;
    let mut state_ok = false;
    if let Some(id) = &batch_id {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            env.admin.send(&format!("batch {id}"));
            let text = env.admin.text();
            if text.contains("ALLHOST") {
                marker_ok = true;
                state_ok = text.contains("done") && text.contains("exit=0");
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    checks.push(("all-marker".into(), marker_ok));
    checks.push(("all-done-exit0".into(), state_ok));

    env.admin.send("use 1");
    checks.push((
        "use-attached".into(),
        env.admin
            .wait_any(&["attached to a1"], Duration::from_secs(20)),
    ));
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "user".to_string());
    std::thread::sleep(Duration::from_millis(1_500));
    env.admin
        .send("Write-Output (\"WHO\" + \"AMI-\" + $env:USERNAME)");
    checks.push(("use-whoami".into(), {
        let ok = env
            .admin
            .wait(&format!("WHOAMI-{user}"), Duration::from_secs(15));
        if !ok {
            eprintln!("DEBUG admin text after whoami:\n{}", env.admin.text());
        }
        ok
    }));
    env.admin.send(".exit");
    checks.push((
        "use-detach".into(),
        env.admin.wait("detached from a1", Duration::from_secs(5)),
    ));

    let payload = "DOWNLOAD-MARKER-0123456789\n".repeat(40);
    let payload_path = env.dir.join("payload.txt");
    fs::write(&payload_path, payload.as_bytes()).expect("write payload");
    let saved_path = env.dir.join("downloads").join("a1-payload.txt");
    env.admin.send(&format!(
        "download a1 {} chunk=64 interval=0 window=0 level=3 block=1024 delay=0",
        payload_path.display()
    ));
    let download_id = {
        let mut found = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(rest) = env.admin.text().split("download ").nth(1) {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(id) = digits.parse::<u64>() {
                    found = Some(id);
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        found
    };
    checks.push(("download-requested".into(), download_id.is_some()));

    let mut downloaded = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(saved) = fs::read(&saved_path) {
            downloaded = saved == payload.as_bytes();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    checks.push(("download-reassembled".into(), downloaded));

    if let Some(id) = download_id {
        let before = env.admin.text().matches("saved: ").count();
        let mut status_done = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            env.admin.send(&format!("download-status {id}"));
            if env.admin.text().matches("saved: ").count() > before {
                status_done = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        checks.push(("download-status-done".into(), status_done));
    }

    stop(env);
    (format!("{name} (force_poll={force_poll})"), checks)
}

#[test]
fn admin_channel_scenarios() {
    let results = [scenario("ws", false), scenario("pull", true)];

    let mut compared = 0usize;
    let mut differences = 0usize;
    let mut report = String::new();
    for (name, checks) in &results {
        for (check, ok) in checks {
            compared += 1;
            if !ok {
                differences += 1;
                report.push_str(&format!("FAIL {name} :: {check}\n"));
            }
        }
    }
    eprintln!("admin-parity: {compared} checks compared, {differences} differences");
    assert!(differences == 0, "{report}");
}

#[test]
fn unauthorized_key_is_rejected() {
    let mut compared = 0usize;
    let mut differences = 0usize;

    let dir = temp_dir("authz");
    let (_authorized_private, authorized_public) = write_identity(&dir, "authorized");
    let (rogue_private, _rogue_public) = write_identity(&dir, "rogue");
    let keys_path = dir.join("authorized_keys");
    fs::write(&keys_path, authorized_public).expect("write keys");

    let mut server = Proc::spawn({
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "auth-token",
            "--admin-keys",
            keys_path.to_str().expect("utf8 path"),
            "--db",
            dir.join("nyx.db").to_str().expect("utf8 path"),
        ]);
        command
    });
    let port = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let Some(rest) = text.split("listening on ").nth(1) {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(port) = digits.parse::<u16>() {
                    break port;
                }
            }
            assert!(Instant::now() < deadline, "server did not start");
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let admin_url = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = server.text();
            if let Some(rest) = text.split("admin listening on ").nth(1) {
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(admin) = digits.parse::<u16>() {
                    break format!("ws://127.0.0.1:{admin}");
                }
            }
            assert!(Instant::now() < deadline, "admin did not start: {text:?}");
            std::thread::sleep(Duration::from_millis(25));
        }
    };
    let mut rogue = Proc::spawn({
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &admin_url,
            "--identity",
            rogue_private.to_str().expect("utf8 path"),
        ]);
        command
    });

    let rejected = rogue.wait("yetkili", Duration::from_secs(10));
    compared += 1;
    if !rejected {
        differences += 1;
    }
    rogue.send("list");

    rogue.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);

    eprintln!("admin-auth: {compared} checks compared, {differences} differences");
    assert_eq!(differences, 0);
}
