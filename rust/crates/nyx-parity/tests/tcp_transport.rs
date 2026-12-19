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

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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

fn wait_ports(server: &Proc, markers: &[&str]) -> Vec<u16> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let text = server.text();
        let ports: Option<Vec<u16>> = markers
            .iter()
            .map(|marker| port_after(&text, marker))
            .collect();
        if let Some(ports) = ports {
            return ports;
        }
        assert!(Instant::now() < deadline, "server did not start: {text:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn setup(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("nyx-{tag}-{}-{stamp}", std::process::id()));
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
    (dir, keys_path)
}

fn wait_online(admin: &mut Proc, id: &str, transport: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        admin.send("list");
        std::thread::sleep(Duration::from_millis(150));
        let text = admin.text();
        let latest = text.rsplit("#  id").next().unwrap_or("");
        if latest.contains(id) && latest.contains(transport) && latest.contains("online") {
            return true;
        }
    }
    false
}

fn run_command(admin: &mut Proc, id: &str, marker: &str, timeout: Duration) -> bool {
    admin.send(&format!("all \"Write-Output '{marker}'\""));
    let mut batch_id: Option<u64> = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(rest) = admin.text().split("batch ").nth(1) {
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            if let Ok(id) = digits.parse::<u64>() {
                batch_id = Some(id);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let Some(batch_id) = batch_id else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        admin.send(&format!("batch {batch_id}"));
        std::thread::sleep(Duration::from_millis(250));
        let text = admin.text();
        if text.contains(marker) && text.contains("exit=0") {
            return true;
        }
    }
    let _ = id;
    false
}

#[test]
fn tcp_transport_carries_tasks_and_results() {
    let (dir, keys_path) = setup("tcp-test");
    let mut server = Proc::spawn({
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "tcp-token",
            "--enroll-token",
            "tcp-enroll",
            "--admin-keys",
            keys_path.to_str().expect("utf8"),
            "--dns-port",
            "0",
            "--beacon-port",
            "0",
            "--gateway-port",
            "0",
            "--tcp-port",
            "0",
            "--downloads-dir",
            dir.join("downloads").to_str().expect("utf8"),
            "--db",
            dir.join("nyx.db").to_str().expect("utf8"),
            "--log-file",
            dir.join("nyx-server.log").to_str().expect("utf8"),
        ]);
        command
    });

    let ports = wait_ports(
        &server,
        &[
            "listening on ",
            "admin listening on ",
            "gateway listening on ",
            "tcp listening on ",
        ],
    );
    let (ws_port, admin_port, gateway_port, tcp_port) = (ports[0], ports[1], ports[2], ports[3]);
    let pubkey = noise_pubkey(&server.text()).expect("pubkey");
    let ws_url = format!("ws://127.0.0.1:{ws_port}");
    let admin_url = format!("ws://127.0.0.1:{admin_port}");
    let gateway = format!("127.0.0.1:{gateway_port}");

    let mut admin = Proc::spawn({
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &admin_url,
            "--identity",
            dir.join("id_ed25519").to_str().expect("utf8"),
        ]);
        command
    });
    admin.send("provision a1 transport=tcp");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        admin.send("provisioning");
        std::thread::sleep(Duration::from_millis(100));
        if admin.text().contains("a1") && admin.text().contains("tcp") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "provisioning never listed: {}",
            admin.text()
        );
    }

    let mut agent = Proc::spawn({
        let mut command = bin_command("agent");
        command.args([
            "--gateway",
            &gateway,
            "--token",
            "tcp-token",
            "--enroll",
            "tcp-enroll",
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
        wait_online(&mut admin, "a1", "tcp", Duration::from_secs(30)),
        "agent never came up over tcp: admin={} agent={}",
        admin.text(),
        agent.text()
    );
    assert!(
        run_command(&mut admin, "a1", "TCPOK", Duration::from_secs(30)),
        "task result never arrived: admin={} agent={}",
        admin.text(),
        agent.text()
    );

    let _ = ws_url;
    let _ = tcp_port;
    agent.kill();
    admin.kill();
    server.kill();
}

#[test]
fn tcp_only_disables_udp_listeners_and_advertises_no_udp_endpoints() {
    let (dir, keys_path) = setup("tcp-only");
    let mut server = Proc::spawn({
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "tcp-token",
            "--enroll-token",
            "tcp-enroll",
            "--admin-keys",
            keys_path.to_str().expect("utf8"),
            "--dns-port",
            "0",
            "--beacon-port",
            "0",
            "--gateway-port",
            "0",
            "--tcp-port",
            "0",
            "--tcp-only",
            "--downloads-dir",
            dir.join("downloads").to_str().expect("utf8"),
            "--db",
            dir.join("nyx.db").to_str().expect("utf8"),
            "--log-file",
            dir.join("nyx-server.log").to_str().expect("utf8"),
        ]);
        command
    });

    let ports = wait_ports(
        &server,
        &[
            "listening on ",
            "admin listening on ",
            "gateway listening on ",
            "tcp listening on ",
        ],
    );
    let admin_port = ports[1];
    let gateway_port = ports[2];
    let pubkey = noise_pubkey(&server.text()).expect("pubkey");
    let admin_url = format!("ws://127.0.0.1:{admin_port}");
    let gateway = format!("127.0.0.1:{gateway_port}");

    let mut admin = Proc::spawn({
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &admin_url,
            "--identity",
            dir.join("id_ed25519").to_str().expect("utf8"),
        ]);
        command
    });

    let mut agent = Proc::spawn({
        let mut command = bin_command("agent");
        command.args([
            "--gateway",
            &gateway,
            "--token",
            "tcp-token",
            "--enroll",
            "tcp-enroll",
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
        wait_online(&mut admin, "a1", "poll", Duration::from_secs(30)),
        "agent never came up: admin={} agent={}",
        admin.text(),
        agent.text()
    );

    let text = server.text();
    assert!(
        !text.contains("dns listening on"),
        "dns listener started: {text}"
    );
    assert!(
        !text.contains("beacon listening on"),
        "beacon listener started: {text}"
    );

    admin.send("config a1");
    std::thread::sleep(Duration::from_millis(500));
    admin.send("provisioning");
    std::thread::sleep(Duration::from_millis(500));
    let config = admin.text();
    assert!(
        !config.contains("dnsServer")
            || config.contains("\"dnsServer\": null")
            || !config.contains("127.0.0.1:"),
        "udp endpoints leaked into config: {config}"
    );

    agent.kill();
    admin.kill();
    server.kill();
}

#[test]
fn admin_channel_is_not_on_the_agent_port() {
    let (dir, keys_path) = setup("admin-port");
    let mut server = Proc::spawn({
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "tcp-token",
            "--enroll-token",
            "tcp-enroll",
            "--admin-keys",
            keys_path.to_str().expect("utf8"),
            "--dns-port",
            "0",
            "--beacon-port",
            "0",
            "--gateway-port",
            "0",
            "--downloads-dir",
            dir.join("downloads").to_str().expect("utf8"),
            "--db",
            dir.join("nyx.db").to_str().expect("utf8"),
            "--log-file",
            dir.join("nyx-server.log").to_str().expect("utf8"),
        ]);
        command
    });
    let ports = wait_ports(&server, &["listening on ", "admin listening on "]);
    let (agent_port, admin_port) = (ports[0], ports[1]);
    assert_ne!(agent_port, admin_port);

    let mut stream = std::net::TcpStream::connect(("127.0.0.1", agent_port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let request = "GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    stream.write_all(request.as_bytes()).expect("write");
    let mut response = [0u8; 512];
    let count = stream.read(&mut response).unwrap_or(0);
    let head = String::from_utf8_lossy(&response[..count]);
    assert!(
        head.contains("404") || head.contains("not-found"),
        "agent port accepted /admin upgrade: {head}"
    );

    let mut admin = Proc::spawn({
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &format!("ws://127.0.0.1:{admin_port}"),
            "--identity",
            dir.join("id_ed25519").to_str().expect("utf8"),
        ]);
        command
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        admin.send("list");
        std::thread::sleep(Duration::from_millis(150));
        if admin.text().contains("id") || admin.text().contains("agent") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "admin channel on its own port failed: {}",
            admin.text()
        );
    }
    admin.kill();
    server.kill();
}
