//! Remote operator console. Authenticates to `/admin` with an SSH key:
//! the server sends a nonce, the admin signs it with ed25519 and the server
//! checks the key against its authorized list.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use crossterm::terminal;
use ed25519_dalek::Signer;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use ssh_key::private::KeypairData;
use ssh_key::PrivateKey;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

#[derive(clap::Args)]
pub struct AdminArgs {
    /// Sunucu adresi, ör. ws://127.0.0.1:8080
    #[arg(long)]
    server: String,
    /// OpenSSH özel anahtarı (varsayılan: ~/.ssh/id_ed25519)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Tek komut çalıştır, stdout'a tek bir JSON zarfı yaz ve çık.
    #[arg(long)]
    json: bool,
    /// Yıkıcı komutlara (uninstall, revoke, provision, enroll) izin ver.
    #[arg(long = "allow-destructive")]
    allow_destructive: bool,
    /// Tek-atım modunda görev/batch bitene kadar bekle.
    #[arg(long)]
    wait: bool,
    /// Bekleme bütçesi, saniye (varsayılan 300).
    #[arg(long, default_value_t = 300)]
    timeout: u64,
    /// Çalıştırılacak komut, ör. `run a1 hostname`. Bayraklar komuttan önce gelir.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Empty,
    List,
    Use(String),
    Run {
        target: String,
        cmd: String,
    },
    All {
        cmd: String,
    },
    Tag {
        tag: String,
        cmd: String,
    },
    Batch(u64),
    Download {
        target: String,
        path: String,
        opts: Vec<(String, String)>,
    },
    Downloads,
    DownloadStatus(u64),
    Forward {
        target: String,
        port: u16,
        listen: Option<u16>,
        target_addr: Option<String>,
    },
    Forwards,
    ForwardStop(u64),
    Clear,
    Provision {
        target: String,
        transport: String,
    },
    Provisioning,
    Enroll {
        ttl: Option<u64>,
        uses: Option<u32>,
    },
    Sessions,
    Revoke(String),
    Uninstall(String),
    Config(String),
    Publish {
        topic: String,
        body: String,
    },
    Topics,
    History {
        topic: String,
        limit: usize,
    },
    Subscribe {
        target: String,
        topic: String,
        remove: bool,
    },
    Subscriptions(String),
    Directive {
        name: String,
        args: Vec<String>,
    },
    Unknown(String),
}

pub fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.trim().chars() {
        if ch == '"' {
            quoted = !quoted;
            continue;
        }
        if !quoted && ch.is_whitespace() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

pub fn parse_command(line: &str) -> Parsed {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Parsed::Empty;
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        let mut parts = rest.split_whitespace();
        let name = parts.next().unwrap_or("").to_string();
        let args = parts.map(str::to_string).collect();
        return Parsed::Directive { name, args };
    }
    let tokens = tokenize(trimmed);
    let Some((head, rest)) = tokens.split_first() else {
        return Parsed::Empty;
    };
    match head.as_str() {
        "exit" | "quit" => Parsed::Directive {
            name: "exit".to_string(),
            args: vec![],
        },
        "list" => Parsed::List,
        "use" if rest.len() == 1 => Parsed::Use(rest[0].clone()),
        "run" if rest.len() >= 2 => Parsed::Run {
            target: rest[0].clone(),
            cmd: rest[1..].join(" "),
        },
        "all" if !rest.is_empty() => Parsed::All {
            cmd: rest.join(" "),
        },
        "tag" if rest.len() >= 2 => Parsed::Tag {
            tag: rest[0].clone(),
            cmd: rest[1..].join(" "),
        },
        "batch" if rest.len() == 1 => Parsed::Batch(rest[0].parse().unwrap_or(0)),
        "download" if rest.len() >= 2 => Parsed::Download {
            target: rest[0].clone(),
            path: rest[1].clone(),
            opts: rest[2..]
                .iter()
                .filter_map(|item| {
                    item.split_once('=')
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                })
                .collect(),
        },
        "downloads" => Parsed::Downloads,
        "download-status" if rest.len() == 1 => {
            Parsed::DownloadStatus(rest[0].parse().unwrap_or(0))
        }
        "forward" if rest.len() >= 2 => {
            let Ok(port) = rest[1].parse::<u16>() else {
                return Parsed::Unknown(trimmed.to_string());
            };
            let mut listen = None;
            let mut target_addr = None;
            for item in &rest[2..] {
                if let Some(value) = item.strip_prefix("listen=") {
                    let Ok(parsed) = value.parse::<u16>() else {
                        return Parsed::Unknown(trimmed.to_string());
                    };
                    listen = Some(parsed);
                } else if let Some(value) = item.strip_prefix("target=") {
                    target_addr = Some(value.to_string());
                }
            }
            Parsed::Forward {
                target: rest[0].clone(),
                port,
                listen,
                target_addr,
            }
        }
        "forwards" => Parsed::Forwards,
        "forward-stop" if rest.len() == 1 => match rest[0].parse::<u64>() {
            Ok(id) if id > 0 => Parsed::ForwardStop(id),
            _ => Parsed::Unknown(trimmed.to_string()),
        },
        "provision" if rest.len() >= 2 => Parsed::Provision {
            target: rest[0].clone(),
            transport: rest[1..]
                .join(" ")
                .trim_start_matches("transport=")
                .to_string(),
        },
        "clear" => Parsed::Clear,
        "provisioning" => Parsed::Provisioning,
        "enroll" => Parsed::Enroll {
            ttl: rest.first().and_then(|value| value.parse().ok()),
            uses: rest.get(1).and_then(|value| value.parse().ok()),
        },
        "sessions" => Parsed::Sessions,
        "revoke" if rest.len() == 1 => Parsed::Revoke(rest[0].clone()),
        "uninstall" if rest.len() == 1 => Parsed::Uninstall(rest[0].clone()),
        "pub" | "publish" if rest.len() >= 2 => Parsed::Publish {
            topic: rest[0].clone(),
            body: rest[1..].join(" "),
        },
        "topics" => Parsed::Topics,
        "history" if !rest.is_empty() => Parsed::History {
            topic: rest[0].clone(),
            limit: rest
                .get(1)
                .and_then(|value| value.parse().ok())
                .unwrap_or(20),
        },
        "sub" if rest.len() == 2 => Parsed::Subscribe {
            target: rest[0].clone(),
            topic: rest[1].clone(),
            remove: false,
        },
        "unsub" if rest.len() == 2 => Parsed::Subscribe {
            target: rest[0].clone(),
            topic: rest[1].clone(),
            remove: true,
        },
        "subs" if rest.len() == 1 => Parsed::Subscriptions(rest[0].clone()),
        "config" if rest.len() == 1 => Parsed::Config(rest[0].clone()),
        _ => Parsed::Unknown(trimmed.to_string()),
    }
}

#[derive(Debug, Clone, Deserialize)]
struct AgentView {
    id: String,
    host: String,
    user: String,
    #[serde(default)]
    tags: Vec<String>,
    transport: String,
    online: bool,
}

enum InputEvent {
    Line(String),
    Bytes(Vec<u8>),
    Detach,
    Quit,
}

fn write_out(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

fn enter_session_screen(is_tty: bool) {
    if is_tty {
        // Draw the remote shell on its own screen so its redraws cannot
        // corrupt the local console.
        write_out(b"[?1049h[2J[H");
    }
}

fn leave_session_screen(is_tty: bool) {
    if is_tty {
        write_out(b"[?1049l");
    }
}

/// Lines starting with these are operator commands even while attached in
/// line mode; everything else is a command for the agent.
const ADMIN_COMMANDS: [&str; 23] = [
    "list",
    "use",
    "run",
    "all",
    "tag",
    "batch",
    "download",
    "downloads",
    "download-status",
    "forward",
    "forwards",
    "forward-stop",
    "provision",
    "provisioning",
    "enroll",
    "sessions",
    "revoke",
    "uninstall",
    "config",
    "clear",
    "help",
    "exit",
    "quit",
];

fn prompt(is_tty: bool) {
    if is_tty {
        write_out(b"c2> ");
    }
}

fn strip_win32_input_mode(bytes: &[u8]) -> Vec<u8> {
    const NEEDLE: &[u8] = b"\x1b[?9001h";
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(NEEDLE) {
            index += NEEDLE.len();
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    out
}

fn spawn_reader(tx: mpsc::UnboundedSender<InputEvent>, is_tty: bool, in_session: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock();
        let mut buffer = [0u8; 256];
        let mut line: Vec<u8> = Vec::new();
        loop {
            let count = match handle.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let chunk = &buffer[..count];
            if in_session.load(Ordering::SeqCst) {
                if let Some(pos) = chunk.iter().position(|byte| *byte == 0x1d) {
                    if pos > 0 {
                        let _ = tx.send(InputEvent::Bytes(chunk[..pos].to_vec()));
                    }
                    let _ = tx.send(InputEvent::Detach);
                    continue;
                }
                let _ = tx.send(InputEvent::Bytes(chunk.to_vec()));
                continue;
            }
            for byte in chunk {
                match byte {
                    b'\r' | b'\n' => {
                        let taken = std::mem::take(&mut line);
                        if is_tty {
                            write_out(b"\r\n");
                        }
                        let _ = tx.send(InputEvent::Line(
                            String::from_utf8_lossy(&taken).into_owned(),
                        ));
                    }
                    0x7f | 0x08 => {
                        line.pop();
                        if is_tty {
                            write_out(b"\x08 \x08");
                        }
                    }
                    0x03 | 0x04 => {
                        let _ = tx.send(InputEvent::Quit);
                    }
                    other if *other >= 0x20 => {
                        line.push(*other);
                        if is_tty {
                            write_out(&[*other]);
                        }
                    }
                    _ => {}
                }
            }
        }
    });
}

fn print_list(agents: &[AgentView]) {
    if agents.is_empty() {
        write_out(b"no agents\n");
        return;
    }
    write_out(b"#  id                 host                 user        transport  state    tags\n");
    for (index, agent) in agents.iter().enumerate() {
        let state = if agent.online { "online" } else { "offline" };
        let line = format!(
            "{:<2} {:<18} {:<20} {:<11} {:<10} {:<8} {}\n",
            index + 1,
            agent.id,
            agent.host,
            agent.user,
            agent.transport,
            state,
            agent.tags.join(",")
        );
        write_out(line.as_bytes());
    }
}

fn print_rows(rows: &[Value]) {
    for row in rows {
        let agent = row.get("agent").and_then(Value::as_str).unwrap_or("");
        let state = row.get("state").and_then(Value::as_str).unwrap_or("");
        let code = row
            .get("exitCode")
            .and_then(Value::as_i64)
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        let output = row.get("output").and_then(Value::as_str).unwrap_or("");
        let first_line: String = output
            .trim()
            .lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(120)
            .collect();
        write_out(format!("  {agent}  {state}  exit={code}  {first_line}\n").as_bytes());
    }
}

fn print_forwards(forwards: &[Value]) {
    if forwards.is_empty() {
        write_out(b"no forwards\n");
        return;
    }
    write_out(b"id  agent               listen                    target                    streams  state\n");
    for row in forwards {
        let id = row.get("id").and_then(Value::as_u64).unwrap_or(0);
        let agent = row.get("agent").and_then(Value::as_str).unwrap_or("");
        let listen = row.get("listen").and_then(Value::as_str).unwrap_or("");
        let target = row.get("target").and_then(Value::as_str).unwrap_or("");
        let streams = row.get("streams").and_then(Value::as_u64).unwrap_or(0);
        let state = row.get("state").and_then(Value::as_str).unwrap_or("");
        write_out(
            format!("{id:<3} {agent:<19} {listen:<25} {target:<25} {streams:>7}  {state}\n")
                .as_bytes(),
        );
    }
}

fn print_topics(topics: &[Value]) {
    if topics.is_empty() {
        write_out(b"no topics\n");
        return;
    }
    write_out(b"topic                          messages  latest  subscribers\n");
    for topic in topics {
        let name = topic.get("topic").and_then(Value::as_str).unwrap_or("");
        let messages = topic.get("messages").and_then(Value::as_i64).unwrap_or(0);
        let latest = topic.get("latest").and_then(Value::as_i64).unwrap_or(0);
        let subscribers = topic
            .get("subscribers")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        write_out(format!("{name:<30} {messages:>8} {latest:>7} {subscribers:>12}\n").as_bytes());
    }
}

fn print_history(rows: &[Value]) {
    if rows.is_empty() {
        write_out(b"no messages\n");
        return;
    }
    for row in rows {
        let topic = row.get("topic").and_then(Value::as_str).unwrap_or("");
        let seq = row.get("seq").and_then(Value::as_i64).unwrap_or(0);
        let payload = row.get("payload").and_then(Value::as_str).unwrap_or("");
        let preview: String = payload.chars().take(100).collect();
        write_out(format!("{topic}#{seq}  {preview}\n").as_bytes());
        if let Some(acks) = row.get("acks").and_then(Value::as_array) {
            for ack in acks {
                let agent = ack.get("agent").and_then(Value::as_str).unwrap_or("");
                let result = ack.get("result").and_then(Value::as_str).unwrap_or("");
                let mut state = "-".to_string();
                let mut output = String::new();
                if let Ok(value) = serde_json::from_str::<Value>(result) {
                    state = value
                        .get("state")
                        .and_then(Value::as_str)
                        .unwrap_or("-")
                        .to_string();
                    output = value
                        .get("output")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(80)
                        .collect();
                }
                write_out(format!("    {agent}: {state} {output}\n").as_bytes());
            }
        }
    }
}

fn print_provisioning(entries: &[Value]) {
    if entries.is_empty() {
        write_out(
            b"no provisioning records
",
        );
        return;
    }
    write_out(
        b"agent                transport   configured  updated
",
    );
    for entry in entries {
        let agent = entry.get("agent").and_then(Value::as_str).unwrap_or("");
        let transport = entry.get("transport").and_then(Value::as_str).unwrap_or("");
        let configured = entry
            .get("configured")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let updated = entry.get("updatedAt").and_then(Value::as_u64).unwrap_or(0);
        write_out(
            format!(
                "{:<20} {:<11} {:<11} {}
",
                agent,
                transport,
                if configured { "yes" } else { "no" },
                updated
            )
            .as_bytes(),
        );
    }
}

fn print_downloads(items: &[Value]) {
    if items.is_empty() {
        write_out(b"no downloads\n");
        return;
    }
    write_out(
        b"id  agent               state      chunks        pct        orig        comp  name\n",
    );
    for item in items {
        let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
        let agent = item.get("agent").and_then(Value::as_str).unwrap_or("");
        let state = item.get("state").and_then(Value::as_str).unwrap_or("");
        let received = item
            .get("chunksReceived")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = item.get("chunksTotal").and_then(Value::as_u64).unwrap_or(0);
        let orig = item
            .get("originalSize")
            .and_then(Value::as_u64)
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        let comp = item
            .get("compressedSize")
            .and_then(Value::as_u64)
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
        let pct = if state == "done" {
            100
        } else {
            (received * 100).checked_div(total).unwrap_or(0)
        };
        let mut line = format!(
            "{:<3} {:<19} {:<10} {:>5}/{:<5} {:>4}% {:>10} {:>10}  {name}\n",
            id, agent, state, received, total, pct, orig, comp
        );
        if let Some(saved) = item.get("savedPath").and_then(Value::as_str) {
            line.push_str(&format!("    saved: {saved}\n"));
        }
        if let Some(error) = item.get("error").and_then(Value::as_str) {
            line.push_str(&format!("    error: {error}\n"));
        }
        write_out(line.as_bytes());
    }
}

fn download_params(opts: &[(String, String)]) -> Value {
    let mut map = serde_json::Map::new();
    for (key, value) in opts {
        let target = match key.as_str() {
            "chunk" | "chunkSize" => "chunkSize",
            "interval" | "intervalMs" => "intervalMs",
            "window" | "windowMs" => "windowMs",
            "level" | "compressLevel" => "compressLevel",
            "block" | "compressBlock" => "compressBlock",
            "delay" | "compressDelayMs" => "compressDelayMs",
            _ => continue,
        };
        if let Ok(number) = value.parse::<u64>() {
            map.insert(target.to_string(), json!(number));
        }
    }
    Value::Object(map)
}

fn show_help() {
    write_out(
        b"commands: list | use <n> | run <n> \"<cmd>\" | all \"<cmd>\" | tag <tag> \"<cmd>\" | batch <id>\n\
          download <n> <path> [chunk=4096 interval=100 window=0 level=19 block=262144 delay=200]\n\
          downloads | download-status <id>\n\
          forward <n|id> <port> [listen=<port>] [target=<host:port>] | forwards | forward-stop <id>\n\
          provision <n|id|all> <ws|poll|dns|mail-imap|mail-pop> | provisioning | config <n|id>
          enroll [ttl_secs] [uses] | sessions | revoke <n|id> | uninstall <n|id>\n\
          pub <topic> <cmd|json> | topics | history <topic> [n] | sub <n|id> <topic> | unsub <n|id> <topic> | subs <n|id>\n\
directives: .help .exit .reset <n>\n",
    );
}

fn default_identity() -> Option<PathBuf> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()?;
    Some(PathBuf::from(home).join(".ssh").join("id_ed25519"))
}

fn signing_key(path: &std::path::Path) -> Result<(ed25519_dalek::SigningKey, String), String> {
    let private = PrivateKey::read_openssh_file(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if private.is_encrypted() {
        return Err("şifreli SSH anahtarı desteklenmiyor (şifresiz anahtar kullanın)".to_string());
    }
    let seed = match private.key_data() {
        KeypairData::Ed25519(pair) => pair.private.to_bytes(),
        _ => return Err("yalnızca ed25519 SSH anahtarı destekleniyor".to_string()),
    };
    let public = private
        .public_key()
        .to_openssh()
        .map_err(|error| error.to_string())?;
    Ok((ed25519_dalek::SigningKey::from_bytes(&seed), public))
}

async fn authenticate(
    stream: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    signing: &ed25519_dalek::SigningKey,
    public_key: &str,
) -> Result<(), String> {
    let challenge = tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .map_err(|_| "sunucu challenge göndermedi".to_string())?
        .ok_or_else(|| "bağlantı kapandı".to_string())?
        .map_err(|error| error.to_string())?;
    let Message::Text(text) = challenge else {
        return Err("beklenmeyen yanıt".to_string());
    };
    let value: Value = serde_json::from_str(text.as_str()).map_err(|error| error.to_string())?;
    let nonce = value
        .get("nonce")
        .and_then(Value::as_str)
        .and_then(|text| STANDARD.decode(text).ok())
        .ok_or_else(|| "challenge eksik".to_string())?;
    let signature = STANDARD.encode(signing.sign(&nonce).to_bytes());
    let auth = json!({
        "type": "admin-auth",
        "public_key": public_key,
        "signature": signature,
    });
    sink.send(Message::Text(auth.to_string().into()))
        .await
        .map_err(|error| error.to_string())?;

    let reply = tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .map_err(|_| "kimlik doğrulama yanıtı gelmedi".to_string())?
        .ok_or_else(|| "bağlantı kapandı".to_string())?
        .map_err(|error| error.to_string())?;
    let Message::Text(text) = reply else {
        return Err("beklenmeyen yanıt".to_string());
    };
    let value: Value = serde_json::from_str(text.as_str()).map_err(|error| error.to_string())?;
    match value.get("type").and_then(Value::as_str) {
        Some("admin-auth-ok") => Ok(()),
        _ => Err("SSH anahtarı yetkili değil".to_string()),
    }
}

type AdminSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// One-shot failure with a machine code and the process exit status it maps to.
struct CliError {
    code: &'static str,
    message: String,
    exit: i32,
}

impl CliError {
    fn new(code: &'static str, message: impl Into<String>, exit: i32) -> Self {
        Self {
            code,
            message: message.into(),
            exit,
        }
    }
}

/// Prints exactly one JSON envelope on stdout.
fn emit(value: &Value) {
    match serde_json::to_string(value) {
        Ok(text) => println!("{text}"),
        Err(_) => println!(r#"{{"ok":false,"error":"serialize","code":"server-error"}}"#),
    }
}

fn envelope_error(error: &CliError) {
    emit(&json!({ "ok": false, "error": error.message, "code": error.code }));
}

/// The server reply without the transport fields the agent does not need.
fn payload(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.remove("type");
        object.remove("request");
    }
    value
}

async fn await_reply(
    stream: &mut futures_util::stream::SplitStream<AdminSocket>,
    request: u64,
    expected: &str,
) -> Result<Value, CliError> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let next = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| CliError::new("timeout", "the server did not answer", 3))?;
        let Some(Ok(Message::Text(text))) = next else {
            return Err(CliError::new(
                "connect-failed",
                "the admin connection closed",
                4,
            ));
        };
        let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else {
            continue;
        };
        let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "admin-error" {
            let message = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("server error")
                .to_string();
            return Err(CliError::new("server-error", message, 1));
        }
        let matches_request = value.get("request").and_then(Value::as_u64) == Some(request);
        if matches_request && kind == expected {
            return Ok(value);
        }
    }
}

/// Runs one command against the admin channel and prints a single JSON
/// envelope. Used by `--json`; the interactive console never sees this path.
async fn run_once(args: &AdminArgs, command: &[String]) -> i32 {
    if command.is_empty() {
        let error = CliError::new(
            "usage",
            "no command given; pass one, e.g. `list` or `run a1 hostname`",
            2,
        );
        envelope_error(&error);
        return error.exit;
    }
    let parsed = parse_command(&command.join(" "));
    if is_destructive(&parsed) && !args.allow_destructive {
        let error = CliError::new(
            "destructive-not-allowed",
            "destructive command requires --allow-destructive",
            1,
        );
        envelope_error(&error);
        return error.exit;
    }

    let identity = args
        .identity
        .clone()
        .or_else(default_identity)
        .unwrap_or_else(|| PathBuf::from("id_ed25519"));
    let (signing, public_key) = match signing_key(&identity) {
        Ok(pair) => pair,
        Err(message) => {
            let error = CliError::new("auth-failed", message, 4);
            envelope_error(&error);
            return error.exit;
        }
    };
    let url = format!(
        "{}/admin",
        args.server.trim_end_matches('/').replace("http", "ws")
    );
    let socket = match tokio_tungstenite::connect_async(url.as_str()).await {
        Ok((socket, _)) => socket,
        Err(error) => {
            let error = CliError::new("connect-failed", error.to_string(), 4);
            envelope_error(&error);
            return error.exit;
        }
    };
    let (mut sink, mut stream) = socket.split();
    if let Err(message) = authenticate(&mut stream, &mut sink, &signing, &public_key).await {
        let error = CliError::new("auth-failed", message, 4);
        envelope_error(&error);
        return error.exit;
    }

    // Agent-targeted commands accept the same index/id forms as the console:
    // fetch the list once and resolve before sending anything.
    let mut request = 1u64;
    let mut agents: Vec<AgentView> = Vec::new();
    if needs_agents(&parsed) {
        let frame = json!({ "type": "admin-list", "request": request });
        if sink
            .send(Message::Text(frame.to_string().into()))
            .await
            .is_err()
        {
            let error = CliError::new("connect-failed", "the admin connection closed", 4);
            envelope_error(&error);
            return error.exit;
        }
        match await_reply(&mut stream, request, "admin-list-result").await {
            Ok(value) => {
                agents = serde_json::from_value(
                    value
                        .get("agents")
                        .cloned()
                        .unwrap_or(Value::Array(Vec::new())),
                )
                .unwrap_or_default();
            }
            Err(error) => {
                envelope_error(&error);
                return error.exit;
            }
        }
        request += 1;
    }
    let (frame, expected) = match frame_for(&parsed, &agents, request) {
        Ok(pair) => pair,
        Err(error) => {
            envelope_error(&error);
            return error.exit;
        }
    };
    if sink
        .send(Message::Text(frame.to_string().into()))
        .await
        .is_err()
    {
        let error = CliError::new("connect-failed", "the admin connection closed", 4);
        envelope_error(&error);
        return error.exit;
    }
    match await_reply(&mut stream, request, expected).await {
        Ok(value) => {
            let mut envelope = payload(value);
            if matches!(parsed, Parsed::Forward { .. }) {
                // `admin-forward-result` carries the new record under "data";
                // the one-shot envelope already owns the outer "data" key.
                if let Some(inner) = envelope.get("data").cloned() {
                    envelope = inner;
                }
            }
            if args.wait {
                let deadline =
                    tokio::time::Instant::now() + Duration::from_secs(args.timeout.max(1));
                let wait_request = request + 1;
                match &parsed {
                    Parsed::Run { .. } => {
                        let Some(task) = envelope.get("task").and_then(Value::as_u64) else {
                            let error = CliError::new("server-error", "no task id in the reply", 1);
                            envelope_error(&error);
                            return error.exit;
                        };
                        match await_task(&mut sink, &mut stream, task, wait_request, deadline).await
                        {
                            Ok(result) => envelope["result"] = payload(result),
                            Err(error) => {
                                envelope_error(&error);
                                return error.exit;
                            }
                        }
                    }
                    Parsed::All { .. } | Parsed::Tag { .. } => {
                        let rows = match envelope.get("batch").and_then(Value::as_u64) {
                            Some(batch) => {
                                match await_batch(
                                    &mut sink,
                                    &mut stream,
                                    batch,
                                    wait_request,
                                    deadline,
                                )
                                .await
                                {
                                    Ok(value) => value
                                        .get("rows")
                                        .cloned()
                                        .unwrap_or(Value::Array(Vec::new())),
                                    Err(error) => {
                                        envelope_error(&error);
                                        return error.exit;
                                    }
                                }
                            }
                            // Nothing matched: an empty batch is already done.
                            None => Value::Array(Vec::new()),
                        };
                        envelope["rows"] = rows;
                    }
                    _ => {}
                }
            }
            emit(&json!({ "ok": true, "data": envelope }));
            0
        }
        Err(error) => {
            envelope_error(&error);
            error.exit
        }
    }
}

fn is_destructive(parsed: &Parsed) -> bool {
    matches!(
        parsed,
        Parsed::Uninstall(_) | Parsed::Revoke(_) | Parsed::Provision { .. } | Parsed::Enroll { .. }
    )
}

/// Commands whose target has to be resolved against the agent list first.
fn needs_agents(parsed: &Parsed) -> bool {
    matches!(
        parsed,
        Parsed::Run { .. }
            | Parsed::Download { .. }
            | Parsed::Forward { .. }
            | Parsed::Config(_)
            | Parsed::Revoke(_)
            | Parsed::Uninstall(_)
            | Parsed::Provision { .. }
            | Parsed::Subscribe { .. }
            | Parsed::Subscriptions(_)
    )
}

fn resolve_target(agents: &[AgentView], target: &str) -> Result<String, CliError> {
    resolve_agent(agents, target)
        .map(|agent| agent.id)
        .ok_or_else(|| CliError::new("unknown-agent", format!("no such agent: {target}"), 1))
}

/// Builds the admin frame for one parsed command and the reply type it expects.
fn frame_for(
    parsed: &Parsed,
    agents: &[AgentView],
    request: u64,
) -> Result<(Value, &'static str), CliError> {
    Ok(match parsed {
        Parsed::List => (
            json!({ "type": "admin-list", "request": request }),
            "admin-list-result",
        ),
        Parsed::Run { target, cmd } => (
            json!({
                "type": "admin-run",
                "agent": resolve_target(agents, target)?,
                "cmd": cmd,
                "request": request,
            }),
            "admin-run-result",
        ),
        Parsed::All { cmd } => (
            json!({ "type": "admin-batch", "target": "all", "cmd": cmd, "request": request }),
            "admin-batch-result",
        ),
        Parsed::Tag { tag, cmd } => (
            json!({
                "type": "admin-batch",
                "target": "tag",
                "tag": tag,
                "cmd": cmd,
                "request": request,
            }),
            "admin-batch-result",
        ),
        Parsed::Batch(batch) => (
            json!({ "type": "admin-batch-summary", "batch": batch, "request": request }),
            "admin-batch-summary-result",
        ),
        Parsed::Download { target, path, opts } => {
            let mut frame = json!({
                "type": "admin-download",
                "agent": resolve_target(agents, target)?,
                "path": path,
                "request": request,
            });
            if let (Some(object), Value::Object(extra)) =
                (frame.as_object_mut(), download_params(opts))
            {
                object.extend(extra);
            }
            (frame, "admin-download-result")
        }
        Parsed::Downloads => (
            json!({ "type": "admin-downloads", "request": request }),
            "admin-downloads-result",
        ),
        Parsed::DownloadStatus(id) => (
            json!({ "type": "admin-download-status", "id": id, "request": request }),
            "admin-download-status-result",
        ),
        Parsed::Forward {
            target,
            port,
            listen,
            target_addr,
        } => {
            let mut frame = json!({
                "type": "admin-forward",
                "agent": resolve_target(agents, target)?,
                "port": port,
                "request": request,
            });
            frame["listen"] = listen.map(Value::from).unwrap_or(Value::Null);
            frame["target"] = target_addr
                .as_deref()
                .map(Value::from)
                .unwrap_or(Value::Null);
            (frame, "admin-forward-result")
        }
        Parsed::Forwards => (
            json!({ "type": "admin-forwards", "request": request }),
            "admin-forwards-result",
        ),
        Parsed::ForwardStop(id) => (
            json!({ "type": "admin-forward-stop", "id": id, "request": request }),
            "admin-forward-stop-result",
        ),
        Parsed::Provisioning => (
            json!({ "type": "admin-provisioning", "request": request }),
            "admin-provisioning-result",
        ),
        Parsed::Topics => (
            json!({ "type": "admin-topics", "request": request }),
            "admin-topics-result",
        ),
        Parsed::History { topic, limit } => (
            json!({
                "type": "admin-history",
                "topic": topic,
                "limit": limit,
                "request": request,
            }),
            "admin-history-result",
        ),
        Parsed::Publish { topic, body } => {
            let payload = if let Ok(value) = serde_json::from_str::<Value>(body) {
                value
            } else {
                json!({ "cmd": body })
            };
            (
                json!({
                    "type": "admin-publish",
                    "topic": topic,
                    "payload": payload.to_string(),
                    "request": request,
                }),
                "admin-publish-result",
            )
        }
        Parsed::Config(target) => (
            json!({
                "type": "admin-agent-config",
                "agent": resolve_target(agents, target)?,
                "request": request,
            }),
            "admin-agent-config-result",
        ),
        Parsed::Sessions => (
            json!({ "type": "admin-sessions", "request": request }),
            "admin-sessions-result",
        ),
        Parsed::Uninstall(target) => (
            json!({
                "type": "admin-uninstall",
                "agent": resolve_target(agents, target)?,
                "request": request,
            }),
            "admin-uninstall-result",
        ),
        Parsed::Revoke(target) => (
            json!({
                "type": "admin-revoke",
                "agent": resolve_target(agents, target)?,
                "request": request,
            }),
            "admin-revoke-result",
        ),
        Parsed::Provision { target, transport } => {
            let agent = if target == "all" {
                "all".to_string()
            } else {
                resolve_target(agents, target)?
            };
            (
                json!({
                    "type": "admin-provision",
                    "agent": agent,
                    "transport": transport,
                    "request": request,
                }),
                "admin-provision-result",
            )
        }
        Parsed::Enroll { ttl, uses } => (
            json!({ "type": "admin-enroll", "ttl": ttl, "uses": uses, "request": request }),
            "admin-enroll-result",
        ),
        Parsed::Subscribe {
            target,
            topic,
            remove,
        } => (
            json!({
                "type": "admin-subscribe",
                "agent": resolve_target(agents, target)?,
                "topic": topic,
                "remove": remove,
                "request": request,
            }),
            "admin-subscribe-result",
        ),
        Parsed::Subscriptions(target) => (
            json!({
                "type": "admin-subscriptions",
                "agent": resolve_target(agents, target)?,
                "request": request,
            }),
            "admin-subscriptions-result",
        ),
        Parsed::Use(_) => {
            return Err(CliError::new(
                "interactive-only",
                "attach/use needs the interactive console; run commands one by one instead",
                2,
            ))
        }
        other => {
            return Err(CliError::new(
                "unknown-command",
                format!("unsupported command: {}", summarize(other)),
                2,
            ))
        }
    })
}

fn is_terminal_state(state: &str) -> bool {
    matches!(state, "done" | "error" | "timeout" | "unknown")
}

async fn send_frame_once(
    sink: &mut futures_util::stream::SplitSink<AdminSocket, Message>,
    frame: &Value,
) -> Result<(), CliError> {
    sink.send(Message::Text(frame.to_string().into()))
        .await
        .map_err(|_| CliError::new("connect-failed", "the admin connection closed", 4))
}

/// Polls `admin-task` until the task reaches a terminal state or the deadline
/// passes. The task keeps running server-side on a client timeout.
async fn await_task(
    sink: &mut futures_util::stream::SplitSink<AdminSocket, Message>,
    stream: &mut futures_util::stream::SplitStream<AdminSocket>,
    task: u64,
    request: u64,
    deadline: tokio::time::Instant,
) -> Result<Value, CliError> {
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(CliError::new(
                "timeout",
                format!("task {task} did not finish in time; ask again with `task {task}`"),
                3,
            ));
        }
        send_frame_once(
            sink,
            &json!({ "type": "admin-task", "task": task, "request": request }),
        )
        .await?;
        let value = await_reply(stream, request, "admin-task-result").await?;
        let state = value.get("state").and_then(Value::as_str).unwrap_or("");
        if is_terminal_state(state) {
            return Ok(value);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// Same for a batch: waits until every row is terminal.
async fn await_batch(
    sink: &mut futures_util::stream::SplitSink<AdminSocket, Message>,
    stream: &mut futures_util::stream::SplitStream<AdminSocket>,
    batch: u64,
    request: u64,
    deadline: tokio::time::Instant,
) -> Result<Value, CliError> {
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Err(CliError::new(
                "timeout",
                format!("batch {batch} did not finish in time; ask again with `batch {batch}`"),
                3,
            ));
        }
        send_frame_once(
            sink,
            &json!({ "type": "admin-batch-summary", "batch": batch, "request": request }),
        )
        .await?;
        let value = await_reply(stream, request, "admin-batch-summary-result").await?;
        let done = value
            .get("rows")
            .and_then(Value::as_array)
            .map(|rows| {
                rows.iter().all(|row| {
                    is_terminal_state(row.get("state").and_then(Value::as_str).unwrap_or(""))
                })
            })
            .unwrap_or(false);
        if done {
            return Ok(value);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

fn summarize(parsed: &Parsed) -> &'static str {
    match parsed {
        Parsed::Empty => "empty",
        Parsed::List => "list",
        Parsed::Use(_) => "use",
        Parsed::Run { .. } => "run",
        Parsed::All { .. } => "all",
        Parsed::Tag { .. } => "tag",
        Parsed::Batch(_) => "batch",
        Parsed::Download { .. } => "download",
        Parsed::Downloads => "downloads",
        Parsed::DownloadStatus(_) => "download-status",
        Parsed::Forward { .. } => "forward",
        Parsed::Forwards => "forwards",
        Parsed::ForwardStop(_) => "forward-stop",
        Parsed::Clear => "clear",
        Parsed::Provision { .. } => "provision",
        Parsed::Provisioning => "provisioning",
        Parsed::Enroll { .. } => "enroll",
        Parsed::Sessions => "sessions",
        Parsed::Revoke(_) => "revoke",
        Parsed::Uninstall(_) => "uninstall",
        Parsed::Publish { .. } => "pub",
        Parsed::Topics => "topics",
        Parsed::History { .. } => "history",
        Parsed::Subscribe { remove: false, .. } => "sub",
        Parsed::Subscribe { remove: true, .. } => "unsub",
        Parsed::Subscriptions(_) => "subs",
        Parsed::Config(_) => "config",
        Parsed::Directive { .. } => "directive",
        Parsed::Unknown(_) => "unknown",
    }
}

pub async fn run(args: AdminArgs) {
    if args.json {
        let command = args.command.clone();
        let code = run_once(&args, &command).await;
        std::process::exit(code);
    }
    let identity = args
        .identity
        .or_else(default_identity)
        .unwrap_or_else(|| PathBuf::from("id_ed25519"));
    let (signing, public_key) = match signing_key(&identity) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("anahtar: {error}");
            std::process::exit(1);
        }
    };

    let url = format!(
        "{}/admin",
        args.server.trim_end_matches('/').replace("http", "ws")
    );
    let socket = match tokio_tungstenite::connect_async(url.as_str()).await {
        Ok((socket, _)) => socket,
        Err(error) => {
            eprintln!("bağlantı hatası: {error}");
            std::process::exit(1);
        }
    };
    let (mut sink, mut stream) = socket.split();
    if let Err(error) = authenticate(&mut stream, &mut sink, &signing, &public_key).await {
        eprintln!("kimlik doğrulama: {error}");
        std::process::exit(1);
    }

    let is_tty = crossterm::tty::IsTty::is_tty(&std::io::stdin());
    if is_tty {
        let _ = terminal::enable_raw_mode();
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<InputEvent>();
    let in_session = Arc::new(AtomicBool::new(false));
    spawn_reader(tx.clone(), is_tty, in_session.clone());

    let mut agents: Vec<AgentView> = Vec::new();
    let mut session: Option<String> = None;
    // Line mode: the agent's channel has no PTY, so each entered line is run
    // as a command and its output is printed when it comes back.
    let mut session_line = false;
    let mut session_pending = false;
    let mut session_host = String::new();
    // Lines typed before the server answered the attach are replayed once the
    // session mode is known, so nothing gets lost.
    let mut pending_lines: Vec<String> = Vec::new();
    let mut awaiting_task: Option<u64> = None;
    let mut typed_line = String::new();
    let mut request_id: u64 = 0;
    let mut resize = tokio::time::interval(Duration::from_millis(500));
    let mut task_poll = tokio::time::interval(Duration::from_millis(300));
    let mut last_size: Option<(u16, u16)> = None;
    prompt(is_tty);

    loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Some(InputEvent::Line(line)) => {
                        if handle_line(
                            &line,
                            &mut session,
                            &agents,
                            &mut sink,
                            &mut request_id,
                            is_tty,
                            &in_session,
                            &mut session_line,
                            &mut session_pending,
                            &mut awaiting_task,
                            &mut pending_lines,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Some(InputEvent::Bytes(bytes)) => {
                        let Some(agent) = session.clone() else { continue };
                        let mut forward: Vec<u8> = Vec::new();
                        let mut detach_now = false;
                        for byte in bytes.iter().copied() {
                            if byte == b'\r' || byte == b'\n' {
                                let word = typed_line.trim().to_string();
                                typed_line.clear();
                                if word == "exit" || word == ".exit" {
                                    detach_now = true;
                                    break;
                                }
                                forward.push(byte);
                            } else {
                                if byte >= 0x20 {
                                    typed_line.push(byte as char);
                                }
                                forward.push(byte);
                            }
                        }
                        if detach_now {
                            // Clear the remote input line, then detach.
                            let _ = send_frame(&mut sink, json!({
                                "type": "admin-pty-in",
                                "agent": agent,
                                "data": STANDARD.encode(b"\x15"),
                            })).await;
                            session.take();
                            session_line = false;
                            awaiting_task = None;
                            in_session.store(false, Ordering::SeqCst);
                            let _ = send_frame(&mut sink, json!({ "type": "admin-detach" })).await;
                            leave_session_screen(is_tty);
                            write_out(format!("-- detached from {agent} --\n").as_bytes());
                            prompt(is_tty);
                        } else if !forward.is_empty() {
                            let _ = send_frame(&mut sink, json!({
                                "type": "admin-pty-in",
                                "agent": agent,
                                "data": STANDARD.encode(&forward),
                            })).await;
                        }
                    }
                    Some(InputEvent::Detach) => {
                        if let Some(agent) = session.take() {
                            session_line = false;
                            awaiting_task = None;
                            in_session.store(false, Ordering::SeqCst);
                            let _ = send_frame(&mut sink, json!({ "type": "admin-detach" })).await;
                            leave_session_screen(is_tty);
                            write_out(format!("-- detached from {agent} --\n").as_bytes());
                        }
                        prompt(is_tty);
                    }
                    Some(InputEvent::Quit) => {
                        if let Some(agent) = session.take() {
                            in_session.store(false, Ordering::SeqCst);
                            let _ = send_frame(&mut sink, json!({ "type": "admin-detach" })).await;
                            let _ = agent;
                        }
                        break;
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                let Some(Ok(Message::Text(text))) = incoming else { break };
                let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else { continue };
                match value.get("type").and_then(Value::as_str) {
                    Some("admin-list-result") => {
                        agents = serde_json::from_value(
                            value.get("agents").cloned().unwrap_or(Value::Array(Vec::new())),
                        ).unwrap_or_default();
                        print_list(&agents);
                        prompt(is_tty);
                    }
                    Some("admin-run-result") => {
                        let task = value.get("task").and_then(Value::as_u64).unwrap_or(0);
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        if session_line && session.is_some() {
                            // Line mode: wait for this task's answer.
                            awaiting_task = Some(task);
                        } else {
                            write_out(format!("task {task} -> {agent}\n").as_bytes());
                            prompt(is_tty);
                        }
                    }
                    Some("admin-task-result") => {
                        let task = value.get("task").and_then(Value::as_u64).unwrap_or(0);
                        let state = value.get("state").and_then(Value::as_str).unwrap_or("");
                        if awaiting_task == Some(task)
                            && matches!(state, "done" | "error" | "timeout" | "unknown")
                        {
                            awaiting_task = None;
                            let output = value.get("output").and_then(Value::as_str).unwrap_or("");
                            write_out(output.as_bytes());
                            let code = value
                                .get("exitCode")
                                .and_then(Value::as_i64)
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "-".to_string());
                            write_out(format!("[exit={code}]\n").as_bytes());
                            prompt(is_tty);
                        }
                    }
                    Some("admin-batch-result") => {
                        match value.get("batch").and_then(Value::as_u64) {
                            Some(batch) => {
                                let count = value.get("agents").and_then(Value::as_u64).unwrap_or(0);
                                write_out(format!("batch {batch} ({count} agents)\n").as_bytes());
                            }
                            None => write_out(b"no agents\n"),
                        }
                        prompt(is_tty);
                    }
                    Some("admin-batch-summary-result") => {
                        let rows = value.get("rows").and_then(Value::as_array).cloned().unwrap_or_default();
                        print_rows(&rows);
                        prompt(is_tty);
                    }
                    Some("admin-attach-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let host = value.get("host").and_then(Value::as_str).unwrap_or("");
                        let transport = value
                            .get("transport")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        let mode = value.get("mode").and_then(Value::as_str).unwrap_or("pty");
                        if value.get("ok").and_then(Value::as_bool) == Some(false) {
                            let error = value
                                .get("error")
                                .and_then(Value::as_str)
                                .unwrap_or("attach failed");
                            session.take();
                            session_pending = false;
                            in_session.store(false, Ordering::SeqCst);
                            write_out(
                                format!("-- attach to {agent} failed: {error} --\n").as_bytes(),
                            );
                            prompt(is_tty);
                        } else if session.is_some() {
                            session_host = host.to_string();
                            session_pending = false;
                            let line_mode = mode.eq_ignore_ascii_case("line");
                            session_line = line_mode;
                            in_session.store(is_tty && !line_mode, Ordering::SeqCst);
                            if line_mode {
                                leave_session_screen(is_tty);
                                write_out(
                                    format!(
                                        "-- attached to {agent} ({host}) [{transport}]: satir modu -- her satir bir komut, .exit ile ayril --\n"
                                    )
                                    .as_bytes(),
                                );
                            } else {
                                if is_tty {
                                    enter_session_screen(true);
                                }
                                write_out(
                                    format!(
                                        "-- attached to {agent} ({host}) [{transport}]: interaktif mod (PTY). Ctrl+] ile ayril --\n"
                                    )
                                    .as_bytes(),
                                );
                            }
                            prompt(is_tty);
                            let mut queued_lines = std::mem::take(&mut pending_lines);
                            queued_lines.reverse();
                            for queued_line in queued_lines {
                                let _ = handle_line(
                                    &queued_line,
                                    &mut session,
                                    &agents,
                                    &mut sink,
                                    &mut request_id,
                                    is_tty,
                                    &in_session,
                                    &mut session_line,
                                    &mut session_pending,
                                    &mut awaiting_task,
                                    &mut pending_lines,
                                )
                                .await;
                            }
                        }
                    }
                    Some("admin-session-mode") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let transport = value
                            .get("transport")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        let mode = value.get("mode").and_then(Value::as_str).unwrap_or("line");
                        if session.is_some() {
                            let line_mode = mode.eq_ignore_ascii_case("line");
                            if session_line != line_mode {
                                session_line = line_mode;
                                in_session.store(is_tty && !line_mode, Ordering::SeqCst);
                                if line_mode {
                                    leave_session_screen(is_tty);
                                    write_out(
                                        format!(
                                            "-- {agent} ({transport}): kanal degisti, satir moduna gecildi -- her satir bir komut --\n"
                                        )
                                        .as_bytes(),
                                    );
                                } else {
                                    if is_tty {
                                        enter_session_screen(true);
                                    }
                                    write_out(
                                        format!(
                                            "-- {agent} ({transport}): kanal degisti, interaktif mod (PTY) etkin --\n"
                                        )
                                        .as_bytes(),
                                    );
                                }
                                let _ = session_host;
                                prompt(is_tty);
                            }
                        }
                    }
                    Some("admin-pty-closed") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let reason = value
                            .get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("terminal closed");
                        if session.as_deref() == Some(agent) {
                            session = None;
                            in_session.store(false, Ordering::SeqCst);
                            leave_session_screen(is_tty);
                            write_out(format!("-- terminal closed: {reason} --
        ").as_bytes());
                        }
                        prompt(is_tty);
                    }
                    Some("admin-pty-out") => {
                        if let Some(data) = value.get("data").and_then(Value::as_str) {
                            if let Ok(bytes) = STANDARD.decode(data) {
                                write_out(&strip_win32_input_mode(&bytes));
                            }
                        }
                    }
                    Some("admin-provision-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let transport = value
                            .get("transport")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if let Some(count) = value.get("agents").and_then(Value::as_u64) {
                            write_out(
                                format!("provisioned {count} agents -> {transport}\n").as_bytes(),
                            );
                            prompt(is_tty);
                        } else {
                            let pushed = value
                                .get("pushed")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let note = if pushed {
                                "pushed to the live agent"
                            } else {
                                "stored; applies on the next gateway connect"
                            };
                            write_out(
                                format!("provisioned {agent} -> {transport} ({note})\n").as_bytes(),
                            );
                            prompt(is_tty);
                        }
                    }
                    Some("admin-publish-result") => {
                        let topic = value.get("topic").and_then(Value::as_str).unwrap_or("");
                        let seq = value.get("seq").and_then(Value::as_i64).unwrap_or(0);
                        write_out(format!("published {topic}#{seq}\n").as_bytes());
                        prompt(is_tty);
                    }
                    Some("admin-topics-result") => {
                        let topics = value
                            .get("topics")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        print_topics(&topics);
                        prompt(is_tty);
                    }
                    Some("admin-history-result") => {
                        let rows = value
                            .get("rows")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        print_history(&rows);
                        prompt(is_tty);
                    }
                    Some("admin-subscribe-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let topic = value.get("topic").and_then(Value::as_str).unwrap_or("");
                        let subscribed = value
                            .get("subscribed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let verb = if subscribed { "subscribed" } else { "unsubscribed" };
                        write_out(format!("{agent} {verb} {topic}\n").as_bytes());
                        prompt(is_tty);
                    }
                    Some("admin-subscriptions-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let topics = value
                            .get("topics")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let names: Vec<String> = topics
                            .iter()
                            .filter_map(|topic| topic.as_str().map(str::to_string))
                            .collect();
                        write_out(format!("{agent}: {}\n", names.join(", ")).as_bytes());
                        prompt(is_tty);
                    }
                    Some("admin-provisioning-result") => {
                        let entries = value
                            .get("agents")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        print_provisioning(&entries);
                        prompt(is_tty);
                    }
                    Some("admin-enroll-result") => {
                        let token = value.get("token").and_then(Value::as_str).unwrap_or("");
                        let ttl = value.get("ttl").and_then(Value::as_u64).unwrap_or(0);
                        let uses = value.get("uses").and_then(Value::as_u64);
                        let uses = match uses {
                            Some(uses) => uses.to_string(),
                            None => "sinirsiz".to_string(),
                        };
                        write_out(
                            format!(
                                "enrollment token: {token}\n  ttl: {ttl}s   kullanim: {uses}\n  agent: --enroll {token}\n"
                            )
                            .as_bytes(),
                        );
                        prompt(is_tty);
                    }
                    Some("admin-sessions-result") => {
                        let sessions = value
                            .get("sessions")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        if sessions.is_empty() {
                            write_out(b"no live sessions\n");
                        }
                        for session in sessions {
                            let agent =
                                session.get("agent").and_then(Value::as_str).unwrap_or("");
                            let machine =
                                session.get("machine").and_then(Value::as_str).unwrap_or("");
                            let expires =
                                session.get("expiresAt").and_then(Value::as_u64).unwrap_or(0);
                            write_out(
                                format!("{agent}  {machine}  expires {expires}\n").as_bytes(),
                            );
                        }
                        prompt(is_tty);
                    }
                    Some("admin-uninstall-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let removed = value
                            .get("removed")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if removed {
                            write_out(format!("agent uninstalled: {agent}\n").as_bytes());
                        } else {
                            write_out(format!("no such agent: {agent}\n").as_bytes());
                        }
                        prompt(is_tty);
                    }
                    Some("admin-revoke-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let revoked = value
                            .get("revoked")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if revoked {
                            write_out(format!("session revoked: {agent}\n").as_bytes());
                        } else {
                            write_out(format!("no live session for {agent}\n").as_bytes());
                        }
                        prompt(is_tty);
                    }
                    Some("admin-agent-config-result") => {
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let transport = value
                            .get("transport")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        match value.get("config") {
                            Some(config) if !config.is_null() => {
                                let text = serde_json::to_string_pretty(config)
                                    .unwrap_or_else(|_| config.to_string());
                                write_out(
                                    format!("config {agent} ({transport}):
{text}
").as_bytes(),
                                );
                            }
                            _ => {
                                write_out(
                                    format!(
                                        "config {agent}: not provisioned yet (transport {transport})
        "
                                    )
                                    .as_bytes(),
                                );
                            }
                        }
                        prompt(is_tty);
                    }
                    Some("admin-download-result") => {
                        let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
                        let path = value.get("path").and_then(Value::as_str).unwrap_or("");
                        write_out(format!("download {id} -> {agent}: {path}\n").as_bytes());
                        write_out(
                            format!("  track with: downloads | download-status {id}\n").as_bytes(),
                        );
                        prompt(is_tty);
                    }
                    Some("admin-downloads-result") => {
                        let items = value
                            .get("downloads")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        print_downloads(&items);
                        prompt(is_tty);
                    }
                    Some("admin-download-status-result") => {
                        let item = value.get("download").cloned();
                        print_downloads(&item.into_iter().collect::<Vec<Value>>());
                        prompt(is_tty);
                    }
                    Some("admin-forward-result") => {
                        let data = value.get("data").cloned().unwrap_or(Value::Null);
                        let id = data.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let agent = data.get("agent").and_then(Value::as_str).unwrap_or("");
                        let listen = data.get("listen").and_then(Value::as_str).unwrap_or("");
                        let target = data.get("target").and_then(Value::as_str).unwrap_or("");
                        write_out(
                            format!("forward {id} -> {agent}: {listen} => {target}\n").as_bytes(),
                        );
                        if let Some(warning) = data.get("warning").and_then(Value::as_str) {
                            write_out(format!("warning: {warning}\n").as_bytes());
                        }
                        prompt(is_tty);
                    }
                    Some("admin-forwards-result") => {
                        let forwards = value
                            .get("forwards")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        print_forwards(&forwards);
                        prompt(is_tty);
                    }
                    Some("admin-forward-stop-result") => {
                        let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
                        write_out(format!("forward {id} stopped\n").as_bytes());
                        prompt(is_tty);
                    }
                    Some("admin-error") => {
                        let error = value.get("error").and_then(Value::as_str).unwrap_or("error");
                        write_out(format!("error: {error}\n").as_bytes());
                        prompt(is_tty);
                    }
                    Some("admin-auth-failed") => {
                        write_out(b"SSH anahtari yetkili degil\n");
                        break;
                    }
                    _ => {}
                }
            }
            _ = task_poll.tick(), if awaiting_task.is_some() => {
                if let Some(id) = awaiting_task {
                    let _ = send_frame(&mut sink, json!({ "type": "admin-task", "task": id })).await;
                }
            }
            _ = resize.tick(), if session.is_some() && !session_line => {
                if let Some(agent) = &session {
                    if let Ok(size) = terminal::size() {
                        if last_size == Some(size) {
                            continue;
                        }
                        last_size = Some(size);
                        let (cols, rows) = size;
                        let _ = send_frame(&mut sink, json!({
                            "type": "admin-pty-resize",
                            "agent": agent,
                            "cols": cols,
                            "rows": rows,
                        })).await;
                    }
                }
            }
        }
    }

    if is_tty {
        let _ = terminal::disable_raw_mode();
    }
    write_out(b"\n");
}

async fn send_frame(
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    value: Value,
) -> Result<(), String> {
    sink.send(Message::Text(value.to_string().into()))
        .await
        .map_err(|error| error.to_string())
}

fn resolve_agent(agents: &[AgentView], target: &str) -> Option<AgentView> {
    if let Ok(index) = target.parse::<usize>() {
        return agents.get(index.saturating_sub(1)).cloned();
    }
    agents
        .iter()
        .find(|agent| agent.id == target || agent.host == target)
        .cloned()
}

#[allow(clippy::too_many_arguments)]
async fn handle_line(
    line: &str,
    session: &mut Option<String>,
    agents: &[AgentView],
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    request_id: &mut u64,
    is_tty: bool,
    in_session: &AtomicBool,
    session_line: &mut bool,
    session_pending: &mut bool,
    awaiting_task: &mut Option<u64>,
    #[allow(clippy::ptr_arg)] pending_lines: &mut Vec<String>,
) -> bool {
    if let Some(agent) = session.clone() {
        if matches!(line.trim(), ".exit" | "exit" | "quit" | "detach") {
            session.take();
            *session_line = false;
            *awaiting_task = None;
            in_session.store(false, Ordering::SeqCst);
            let _ = send_frame(sink, json!({ "type": "admin-detach" })).await;
            leave_session_screen(is_tty);
            write_out(format!("-- detached from {agent} --\n").as_bytes());
            prompt(is_tty);
            return false;
        }
        if *session_pending {
            // The attach answer has not arrived yet: hold the line so the
            // first command the operator types is not lost.
            if !line.trim().is_empty() {
                pending_lines.push(line.to_string());
            }
            return false;
        }
        if *session_line {
            // Line mode still lets you drive the operator console: commands
            // like list/provision/use are admin commands, anything else runs
            // on the agent.
            let head = line
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !ADMIN_COMMANDS.contains(&head.as_str()) {
                if line.trim().is_empty() {
                    prompt(is_tty);
                    return false;
                }
                *request_id += 1;
                let request = *request_id;
                let _ = send_frame(
                    sink,
                    json!({
                        "type": "admin-run",
                        "agent": agent,
                        "cmd": line,
                        "request": request,
                    }),
                )
                .await;
                return false;
            }
        }
        let _ = send_frame(
            sink,
            json!({
                "type": "admin-pty-in",
                "agent": agent,
                "data": STANDARD.encode(format!("{line}\r").as_bytes()),
            }),
        )
        .await;
        return false;
    }

    *request_id += 1;
    let request = *request_id;
    match parse_command(line) {
        Parsed::Empty => prompt(is_tty),
        Parsed::List => {
            let _ = send_frame(sink, json!({ "type": "admin-list", "request": request })).await;
        }
        Parsed::Use(target) => match resolve_agent(agents, &target) {
            Some(agent) => {
                // Which kind of session (PTY or line by line) is decided by
                // the server from the agent's live transport, so a stale
                // local list cannot pick the wrong one.
                session.replace(agent.id.clone());
                *session_line = false;
                *session_pending = true;
                *awaiting_task = None;
                in_session.store(false, Ordering::SeqCst);
                let _ = send_frame(
                    sink,
                    json!({ "type": "admin-attach", "agent": agent.id, "request": request }),
                )
                .await;
                write_out(format!("-- attaching to {} ... --\n", agent.id).as_bytes());
            }
            None => write_out(format!("no such agent: {target}\n").as_bytes()),
        },
        Parsed::Run { target, cmd } => match resolve_agent(agents, &target) {
            Some(agent) => {
                let _ = send_frame(
                    sink,
                    json!({ "type": "admin-run", "agent": agent.id, "cmd": cmd, "request": request }),
                )
                .await;
            }
            None => write_out(format!("no such agent: {target}\n").as_bytes()),
        },
        Parsed::All { cmd } => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-batch", "target": "all", "cmd": cmd, "request": request }),
            )
            .await;
        }
        Parsed::Tag { tag, cmd } => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-batch", "target": "tag", "tag": tag, "cmd": cmd, "request": request }),
            )
            .await;
        }
        Parsed::Batch(batch) => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-batch-summary", "batch": batch, "request": request }),
            )
            .await;
        }
        Parsed::Download { target, path, opts } => match resolve_agent(agents, &target) {
            Some(agent) => {
                let mut frame = json!({
                    "type": "admin-download",
                    "agent": agent.id,
                    "path": path,
                    "request": request,
                });
                if let (Some(object), Value::Object(extra)) =
                    (frame.as_object_mut(), download_params(&opts))
                {
                    object.extend(extra);
                }
                let _ = send_frame(sink, frame).await;
            }
            None => write_out(format!("no such agent: {target}\n").as_bytes()),
        },
        Parsed::Clear => {
            write_out(b"[2J[H");
            prompt(is_tty);
        }
        Parsed::Provision { target, transport } => {
            let agent = resolve_agent(agents, &target)
                .map(|agent| agent.id)
                .unwrap_or(target);
            let _ = send_frame(
                sink,
                json!({
                    "type": "admin-provision",
                    "agent": agent,
                    "transport": transport,
                    "request": request,
                }),
            )
            .await;
        }
        Parsed::Publish { topic, body } => {
            let payload = if let Ok(value) = serde_json::from_str::<Value>(&body) {
                value
            } else {
                json!({ "cmd": body })
            };
            let _ = send_frame(
                sink,
                json!({
                    "type": "admin-publish",
                    "topic": topic,
                    "payload": payload.to_string(),
                    "request": request,
                }),
            )
            .await;
        }
        Parsed::Topics => {
            let _ = send_frame(sink, json!({ "type": "admin-topics", "request": request })).await;
        }
        Parsed::History { topic, limit } => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-history", "topic": topic, "limit": limit, "request": request }),
            )
            .await;
        }
        Parsed::Subscribe {
            target,
            topic,
            remove,
        } => {
            let agent = resolve_agent(agents, &target)
                .map(|agent| agent.id)
                .unwrap_or(target);
            let _ = send_frame(
                sink,
                json!({
                    "type": "admin-subscribe",
                    "agent": agent,
                    "topic": topic,
                    "remove": remove,
                    "request": request,
                }),
            )
            .await;
        }
        Parsed::Subscriptions(target) => {
            let agent = resolve_agent(agents, &target)
                .map(|agent| agent.id)
                .unwrap_or(target);
            let _ = send_frame(
                sink,
                json!({ "type": "admin-subscriptions", "agent": agent, "request": request }),
            )
            .await;
        }
        Parsed::Provisioning => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-provisioning", "request": request }),
            )
            .await;
        }
        Parsed::Enroll { ttl, uses } => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-enroll", "ttl": ttl, "uses": uses, "request": request }),
            )
            .await;
        }
        Parsed::Sessions => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-sessions", "request": request }),
            )
            .await;
        }
        Parsed::Revoke(target) => {
            let agent = resolve_agent(agents, &target)
                .map(|agent| agent.id)
                .unwrap_or(target);
            let _ = send_frame(
                sink,
                json!({ "type": "admin-revoke", "agent": agent, "request": request }),
            )
            .await;
        }
        Parsed::Uninstall(target) => {
            let agent = resolve_agent(agents, &target)
                .map(|agent| agent.id)
                .unwrap_or(target);
            let _ = send_frame(
                sink,
                json!({ "type": "admin-uninstall", "agent": agent, "request": request }),
            )
            .await;
        }
        Parsed::Config(target) => {
            let agent = resolve_agent(agents, &target)
                .map(|agent| agent.id)
                .unwrap_or(target);
            let _ = send_frame(
                sink,
                json!({ "type": "admin-agent-config", "agent": agent, "request": request }),
            )
            .await;
        }
        Parsed::Downloads => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-downloads", "request": request }),
            )
            .await;
        }
        Parsed::DownloadStatus(id) => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-download-status", "id": id, "request": request }),
            )
            .await;
        }
        Parsed::Forward {
            target,
            port,
            listen,
            target_addr,
        } => match resolve_agent(agents, &target) {
            Some(agent) => {
                let mut frame = json!({
                    "type": "admin-forward",
                    "agent": agent.id,
                    "port": port,
                    "request": request,
                });
                frame["listen"] = listen.map(Value::from).unwrap_or(Value::Null);
                frame["target"] = target_addr
                    .as_deref()
                    .map(Value::from)
                    .unwrap_or(Value::Null);
                let _ = send_frame(sink, frame).await;
            }
            None => write_out(format!("no such agent: {target}\n").as_bytes()),
        },
        Parsed::Forwards => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-forwards", "request": request }),
            )
            .await;
        }
        Parsed::ForwardStop(id) => {
            let _ = send_frame(
                sink,
                json!({ "type": "admin-forward-stop", "id": id, "request": request }),
            )
            .await;
        }
        Parsed::Directive { name, args } => match name.as_str() {
            "exit" | "quit" => return true,
            "help" => show_help(),
            "reset" => {
                let target = args.first().map(String::as_str).unwrap_or("");
                match resolve_agent(agents, target) {
                    Some(agent) => {
                        let _ = send_frame(
                            sink,
                            json!({ "type": "admin-reset", "agent": agent.id, "request": request }),
                        )
                        .await;
                        write_out(format!("reset requested for {}\n", agent.id).as_bytes());
                    }
                    None => write_out(b"usage: .reset <n>\n"),
                }
            }
            _ => show_help(),
        },
        Parsed::Unknown(raw) => write_out(format!("unknown command: {raw}\n").as_bytes()),
    }
    if session.is_none() {
        prompt(is_tty);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_like_the_previous_cli() {
        assert_eq!(parse_command(""), Parsed::Empty);
        assert_eq!(
            parse_command(".exit"),
            Parsed::Directive {
                name: "exit".into(),
                args: vec![]
            }
        );
        assert_eq!(parse_command("list"), Parsed::List);
        assert_eq!(parse_command("use 2"), Parsed::Use("2".into()));
        assert_eq!(
            parse_command("all \"hostname\""),
            Parsed::All {
                cmd: "hostname".into()
            }
        );
        assert_eq!(
            parse_command("tag web \"uptime\""),
            Parsed::Tag {
                tag: "web".into(),
                cmd: "uptime".into()
            }
        );
        assert_eq!(
            parse_command("run 3 \"ipconfig\""),
            Parsed::Run {
                target: "3".into(),
                cmd: "ipconfig".into()
            }
        );
        assert_eq!(parse_command("batch 7"), Parsed::Batch(7));
        assert_eq!(
            parse_command("download 2 C:\\tmp\\a.txt chunk=64 level=3"),
            Parsed::Download {
                target: "2".into(),
                path: "C:\\tmp\\a.txt".into(),
                opts: vec![("chunk".into(), "64".into()), ("level".into(), "3".into())],
            }
        );
        assert_eq!(parse_command("downloads"), Parsed::Downloads);
        assert_eq!(
            parse_command("download-status 4"),
            Parsed::DownloadStatus(4)
        );
    }

    #[test]
    fn prints_and_strips_sequences() {
        assert_eq!(strip_win32_input_mode(b"a\x1b[?9001hb"), b"ab".to_vec());
    }

    #[test]
    fn parses_forward_commands() {
        assert_eq!(
            parse_command("forward a1 3389"),
            Parsed::Forward {
                target: "a1".into(),
                port: 3389,
                listen: None,
                target_addr: None,
            }
        );
        assert_eq!(
            parse_command("forward a1 3389 listen=13389 target=10.0.0.5:3389"),
            Parsed::Forward {
                target: "a1".into(),
                port: 3389,
                listen: Some(13389),
                target_addr: Some("10.0.0.5:3389".into()),
            }
        );
        assert_eq!(parse_command("forwards"), Parsed::Forwards);
        assert_eq!(parse_command("forward-stop 3"), Parsed::ForwardStop(3));
        assert_eq!(parse_command("forward"), Parsed::Unknown("forward".into()));
        assert_eq!(
            parse_command("forward a1 3389 listen=abc"),
            Parsed::Unknown("forward a1 3389 listen=abc".into())
        );
        assert_eq!(
            parse_command("forward-stop 0"),
            Parsed::Unknown("forward-stop 0".into())
        );
    }
}
