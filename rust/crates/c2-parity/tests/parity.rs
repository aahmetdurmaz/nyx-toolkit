//! Differential harness: runs the same scenario against the Node and Rust
//! implementations and compares the operator-visible outcomes.
//!
//! Requires `cargo build --workspace --bins` first so both Rust binaries
//! exist beside this test executable.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Impl {
    Node,
    Rust,
}

impl Impl {
    fn label(self) -> &'static str {
        match self {
            Impl::Node => "node",
            Impl::Rust => "rust",
        }
    }
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is ...\c2\rust\crates\c2-parity; no canonicalize:
    // Windows verbatim paths (`\\?\...`) make `node` exit silently.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("rust dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

/// The Node implementation is deleted at cut-over; its legs are skipped then
/// (the differential evidence was recorded before deletion, see PORTING.md).
fn node_available() -> bool {
    repo_root().join("server/index.js").exists() && repo_root().join("agent/agent.js").exists()
}

fn impls() -> Vec<Impl> {
    if node_available() {
        vec![Impl::Node, Impl::Rust]
    } else {
        eprintln!("parity: Node implementation absent — Node legs skipped");
        vec![Impl::Rust]
    }
}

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

    fn write_line(&mut self, line: &str) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = stdin.write_all(format!("{line}\n").as_bytes());
            let _ = stdin.flush();
        }
    }

    fn wait_for(&self, needle: &str, timeout: Duration) -> bool {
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

struct Transport {
    server: Impl,
    agent: Impl,
    force_poll: bool,
}

fn node_program() -> &'static str {
    if cfg!(windows) {
        "node.exe"
    } else {
        "node"
    }
}

fn server_command(kind: Impl, token: &str) -> Command {
    match kind {
        Impl::Node => {
            let mut command = Command::new(node_program());
            command
                .arg(repo_root().join("server/index.js"))
                .args(["--port", "0", "--token", token])
                .current_dir(repo_root());
            command
        }
        Impl::Rust => {
            let mut command = Command::new(rust_bin("c2-server"));
            command.args(["--port", "0", "--token", token]);
            command
        }
    }
}

fn agent_command(kind: Impl, url: &str, token: &str, id: &str) -> Command {
    match kind {
        Impl::Node => {
            let mut command = Command::new(node_program());
            command
                .arg(repo_root().join("agent/agent.js"))
                .args(["--server", url, "--token", token, "--id", id])
                .current_dir(repo_root());
            command
        }
        Impl::Rust => {
            let mut command = Command::new(rust_bin("c2-agent"));
            command.args(["--server", url, "--token", token, "--id", id]);
            command
        }
    }
}

fn username() -> String {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "user".to_string())
}

fn run_scenario(transport: &Transport) -> (String, Vec<(String, bool)>) {
    let name = format!(
        "server={} agent={} mode={}",
        transport.server.label(),
        transport.agent.label(),
        if transport.force_poll { "pull" } else { "ws" }
    );
    let token = "parity-secret";
    let mut server = Proc::spawn(server_command(transport.server, token));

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
            assert!(
                Instant::now() < deadline,
                "server did not start: {text:?} status={:?}",
                server.child.try_wait()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    };

    let url = format!("ws://127.0.0.1:{port}");
    let mut agent_cmd = agent_command(transport.agent, &url, token, "a1");
    if transport.force_poll {
        agent_cmd.env("C2_FORCE_POLL", "1");
    }
    let mut agent = Proc::spawn(agent_cmd);

    let mut checks: Vec<(String, bool)> = Vec::new();

    // 1. list shows the agent
    let mut listed = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        server.write_line("list");
        if server.text().contains("a1") {
            listed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    checks.push(("list".into(), listed));

    // 2. broadcast command; the marker is not present in any earlier output
    server.write_line("all \"Write-Output ('ALL' + 'HOST')\"");
    let mut batch_id = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(rest) = server.text().split("batch ").nth(1) {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                batch_id = Some(digits);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    checks.push(("batch-created".into(), batch_id.is_some()));

    let mut batch_ok = false;
    let mut state_ok = false;
    if let Some(id) = &batch_id {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            server.write_line(&format!("batch {id}"));
            let text = server.text();
            if text.contains("ALLHOST") {
                batch_ok = true;
                state_ok = text.contains("done") && text.contains("exit=0");
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    checks.push(("all-marker".into(), batch_ok));
    checks.push(("all-done-exit0".into(), state_ok));

    // 3. interactive session (non-TTY line mode): whoami reaches the shell
    server.write_line("use 1");
    let attached = server.wait_for("type lines", Duration::from_secs(5));
    server.write_line("Write-Output (\"WHO\" + \"AMI-\" + $env:USERNAME)");
    let marker = format!("WHOAMI-{}", username());
    let whoami = server.wait_for(&marker, Duration::from_secs(15));
    checks.push(("use-attached".into(), attached));
    checks.push(("use-whoami".into(), whoami));

    server.write_line(".exit");
    let detached = server.wait_for("detached from a1", Duration::from_secs(5));
    checks.push(("use-detach".into(), detached));

    server.write_line(".exit");

    agent.kill();
    server.kill();

    (name, checks)
}

fn start_pair(
    server_impl: Impl,
    agent_impl: Impl,
    token: &str,
    agent_token: &str,
    id: &str,
    force_poll: bool,
) -> (Proc, Proc) {
    let server = Proc::spawn(server_command(server_impl, token));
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
    let mut agent_cmd = agent_command(
        agent_impl,
        &format!("ws://127.0.0.1:{port}"),
        agent_token,
        id,
    );
    if force_poll {
        agent_cmd.env("C2_FORCE_POLL", "1");
    }
    let agent = Proc::spawn(agent_cmd);
    (server, agent)
}

fn run_batch_case(server_impl: Impl, agent_impl: Impl, cmd: &str, expect: &str) -> (bool, bool) {
    let (mut server, mut agent) = start_pair(
        server_impl,
        agent_impl,
        "edge-secret",
        "edge-secret",
        "a1",
        false,
    );

    let mut listed = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        server.write_line("list");
        if server.text().contains("a1") {
            listed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    server.write_line(&format!("all \"{cmd}\""));
    let mut batch_id = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(rest) = server.text().split("batch ").nth(1) {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                batch_id = Some(digits);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let mut saw_expect = false;
    let mut saw_done = false;
    if let Some(id) = &batch_id {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            server.write_line(&format!("batch {id}"));
            let text = server.text();
            if text.contains(expect) {
                saw_expect = true;
                saw_done = text.contains("done");
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    agent.kill();
    server.kill();
    (listed, saw_expect && saw_done)
}

#[test]
fn edge_commands_agree() {
    let cases = [
        ("cmd /c exit 3", "exit=3"),
        ("Write-Output ('__DONE_1_dead__ 0')", "__DONE_1_dead__ 0"),
    ];
    let mut compared = 0usize;
    let mut differences = 0usize;
    let mut report = String::new();
    for (cmd, expect) in cases {
        for (server_impl, agent_impl) in impls().into_iter().map(|kind| (kind, kind)) {
            let (listed, ok) = run_batch_case(server_impl, agent_impl, cmd, expect);
            compared += 2;
            if !listed {
                differences += 1;
                report.push_str(&format!(
                    "FAIL list server={} cmd={cmd}\n",
                    server_impl.label()
                ));
            }
            if !ok {
                differences += 1;
                report.push_str(&format!(
                    "FAIL result server={} cmd={cmd}\n",
                    server_impl.label()
                ));
            }
        }
    }
    eprintln!("parity-edge: {compared} checks compared, {differences} differences");
    assert!(differences == 0, "{report}");
}

#[test]
fn wrong_token_agent_never_registers() {
    let mut compared = 0usize;
    let mut differences = 0usize;
    for server_impl in impls() {
        let (mut server, mut agent) = start_pair(
            server_impl,
            server_impl,
            "right-token",
            "wrong-token",
            "bad1",
            false,
        );
        std::thread::sleep(Duration::from_millis(1500));
        server.write_line("list");
        std::thread::sleep(Duration::from_millis(500));
        let registered = server.text().contains("bad1");
        compared += 1;
        if registered {
            differences += 1;
        }
        agent.kill();
        server.kill();
    }
    eprintln!("parity-auth: {compared} checks compared, {differences} differences");
    assert_eq!(differences, 0);
}

#[test]
fn implementations_agree_on_operator_scenarios() {
    let mut scenarios = vec![
        Transport {
            server: Impl::Node,
            agent: Impl::Node,
            force_poll: false,
        },
        Transport {
            server: Impl::Rust,
            agent: Impl::Rust,
            force_poll: false,
        },
        Transport {
            server: Impl::Node,
            agent: Impl::Rust,
            force_poll: false,
        },
        Transport {
            server: Impl::Rust,
            agent: Impl::Node,
            force_poll: false,
        },
        Transport {
            server: Impl::Rust,
            agent: Impl::Rust,
            force_poll: true,
        },
    ];
    if !node_available() {
        scenarios.retain(|scenario| {
            scenario.server == Impl::Rust && scenario.agent == Impl::Rust
        });
    }

    let mut results = Vec::new();
    for scenario in &scenarios {
        results.push(run_scenario(scenario));
    }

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

    eprintln!(
        "parity: {} scenarios, {} checks compared, {} differences",
        scenarios.len(),
        compared,
        differences
    );
    assert!(differences == 0, "{report}");
}
