//! One server, every transport: websocket, http poll, dns and mail agents
//! connect to the same daemon and all of them can run commands and upload
//! files.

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

#[test]
fn one_server_serves_every_transport() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("c2-mixed-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&dir).expect("tmp");

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let mailbox = runtime
        .block_on(c2_mail::mock::MockMailbox::start())
        .expect("mock mail");
    let mail_ports = (mailbox.smtp_port, mailbox.imap_port, mailbox.pop_port);
    std::thread::spawn(move || {
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_secs(240)).await;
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

    let smtp = format!("127.0.0.1:{}", mail_ports.0);
    let imap = format!("imap://127.0.0.1:{}", mail_ports.1);
    let pop = format!("pop://127.0.0.1:{}", mail_ports.2);

    // One fixed server command: ws + poll on the TCP port, dns on the UDP
    // port, mail through the mailbox.
    let mut server = Proc::spawn({
        let mut command = bin_command("server");
        command.args([
            "--port",
            "0",
            "--token",
            "mixed-token",
            "--enroll-token",
            "mixed-enroll",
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
            "--mail-agent-imap",
            &imap,
            "--mail-agent-pop",
            &pop,
            "--mail-smtp",
            &smtp,
            "--mail-read",
            &imap,
            "--mail-user",
            "server@c2.local",
            "--mail-pass",
            "secret",
            "--mail-address",
            "server@c2.local",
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
        let mut command = bin_command("admin");
        command.args([
            "--server",
            &ws_url,
            "--identity",
            key_path.to_str().expect("utf8"),
        ]);
        command
    });
    for (agent, transport) in [
        ("ws1", "ws"),
        ("poll1", "poll"),
        ("dns1", "dns"),
        ("mail1", "mail-imap"),
        ("pop1", "mail-pop"),
    ] {
        admin.send(&format!("provision {agent} transport={transport}"));
    }
    let mut provisioned = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        admin.send("provisioning");
        let text = admin.text();
        if ["ws1", "poll1", "dns1", "mail1", "pop1"]
            .iter()
            .filter(|id| text.contains(*id))
            .count()
            == 5
        {
            provisioned = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let spawn_agent = |id: &str| {
        let gateway = gateway.clone();
        let state_path = dir.join(format!("agent-{id}.state"));
        let mut command = bin_command("agent");
        command.args([
            "--gateway",
            &gateway,
            "--token",
            "mixed-token",
            "--enroll",
            "mixed-enroll",
            "--server-pubkey",
            &pubkey,
            "--key",
            dir.join(format!("agent-{id}.key")).to_str().expect("utf8"),
            "--state",
            state_path.to_str().expect("utf8"),
            "--id",
            id,
        ]);
        Proc::spawn(command)
    };
    let mut ws_agent = spawn_agent("ws1");
    let mut poll_agent = spawn_agent("poll1");
    let mut dns_agent = spawn_agent("dns1");
    let mut mail_agent = spawn_agent("mail1");
    let mut pop_agent = spawn_agent("pop1");

    let mut checks: Vec<(&str, bool)> = Vec::new();
    checks.push(("provisioned-before-connect", provisioned));

    let mut listed = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        admin.send("list");
        let text = admin.text();
        // The provisioning table also names the agents; only the newest list
        // table (after its "#  id" header) proves they actually connected.
        let latest = text.rsplit("#  id").next().unwrap_or("");
        if latest.contains("online")
            && ["ws1", "poll1", "dns1", "mail1", "pop1"]
                .iter()
                .all(|id| latest.contains(id))
        {
            listed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    checks.push(("all-agents-listed", listed));

    let latest = admin
        .text()
        .rsplit("#  id")
        .next()
        .unwrap_or("")
        .to_string();
    checks.push((
        "transports-reported",
        latest.contains("ws")
            && latest.contains("poll")
            && latest.contains("dns")
            && latest.contains("mail"),
    ));

    admin.send("all \"Write-Output ('MIX' + 'OK')\"");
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

    let mut batch_ok = false;
    if let Some(id) = &batch_id {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            admin.send(&format!("batch {id}"));
            let text = admin.text();
            if text.matches("MIXOK").count() >= 5
                && text.matches(" done ").count() >= 5
                && text.contains("exit=0")
            {
                batch_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    checks.push(("all-four-ran", batch_ok));

    let payload = "MIXED-TRANSPORT-PAYLOAD-31\n".repeat(40);
    let payload_path = dir.join("payload.txt");
    fs::write(&payload_path, payload.as_bytes()).expect("write payload");
    for agent in ["ws1", "poll1", "dns1", "mail1", "pop1"] {
        admin.send(&format!(
            "download {agent} {} chunk=64 interval=0 window=0 level=3 block=1024 delay=0",
            payload_path.display()
        ));
    }
    let saved = |agent: &str| dir.join("downloads").join(format!("{agent}-payload.txt"));
    let mut downloaded = 0;
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        downloaded = ["ws1", "poll1", "dns1", "mail1", "pop1"]
            .iter()
            .filter(|agent| {
                fs::read(saved(agent))
                    .map(|data| data == payload.as_bytes())
                    .unwrap_or(false)
            })
            .count();
        if downloaded == 5 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    checks.push(("every-transport-downloaded", downloaded == 5));

    // Default job parameters, incompressible payload: the agent itself must
    // clamp the chunk size for dns so the frame stays inside the server's
    // reassembly budget.
    let mut seed: u32 = 0x1234_5678;
    let random: Vec<u8> = (0..8192u32)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            (seed & 0xff) as u8
        })
        .collect();
    let random_path = dir.join("random.bin");
    fs::write(&random_path, &random).expect("write random");
    admin.send(&format!("download dns1 {}", random_path.display()));
    admin.send(&format!("download mail1 {}", random_path.display()));
    let default_dns = dir.join("downloads").join("dns1-random.bin");
    let default_mail = dir.join("downloads").join("mail1-random.bin");
    let mut dns_ok = false;
    let mut mail_ok = false;
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline && !(dns_ok && mail_ok) {
        dns_ok = fs::read(&default_dns)
            .map(|data| data == random)
            .unwrap_or(false);
        mail_ok = fs::read(&default_mail)
            .map(|data| data == random)
            .unwrap_or(false);
        std::thread::sleep(Duration::from_millis(200));
    }
    checks.push(("default-params-dns-download", dns_ok));
    checks.push(("default-params-mail-download", mail_ok));

    admin.kill();
    ws_agent.kill();
    poll_agent.kill();
    dns_agent.kill();
    mail_agent.kill();
    pop_agent.kill();
    server.kill();
    let _ = fs::remove_dir_all(&dir);

    let failed: Vec<&str> = checks
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(name, _)| *name)
        .collect();
    eprintln!(
        "mixed-transports: {} checks compared, {} differences",
        checks.len(),
        failed.len()
    );
    assert!(failed.is_empty(), "failed: {failed:?}");
}
