//! Mail transport primitives: SMTP sending, IMAP/POP3 reading, and the
//! frame encoding used by both sides.
//!
//! Plain TCP only (no TLS): run it against a lab mail server or the mock
//! servers in [`mock`].

pub mod mock;

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const HEADER: &str = "C2MAIL1";
const TIMEOUT: Duration = Duration::from_secs(15);
const LINE_WRAP: usize = 76;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadKind {
    Imap,
    Pop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailConfig {
    pub smtp: String,
    pub read: String,
    pub read_kind: ReadKind,
    pub user: String,
    pub pass: String,
}

impl MailConfig {
    pub fn new(smtp: &str, read: &str, user: &str, pass: &str) -> Result<Self, String> {
        let (read_kind, host) = parse_read(read)?;
        Ok(Self {
            smtp: smtp.to_string(),
            read: host,
            read_kind,
            user: user.to_string(),
            pass: pass.to_string(),
        })
    }
}

/// `imap://host:port`, `pop://host:port` (the scheme may be dropped when
/// `kind` is given explicitly by the caller through the transport name).
pub fn parse_read(value: &str) -> Result<(ReadKind, String), String> {
    let (scheme, host) = value
        .split_once("://")
        .ok_or_else(|| "mail read: imap://host:port veya pop://host:port bekleniyor".to_string())?;
    let host = host.trim_end_matches('/').to_string();
    if host.is_empty() || !host.contains(':') {
        return Err("mail read: host:port gerekli".to_string());
    }
    match scheme.to_ascii_lowercase().as_str() {
        "imap" => Ok((ReadKind::Imap, host)),
        "pop" | "pop3" => Ok((ReadKind::Pop, host)),
        _ => Err(format!("mail read: bilinmeyen protokol {scheme}")),
    }
}

/// Wraps a frame into the mail body: header line then wrapped base64.
pub fn encode_body(value: &Value) -> String {
    let encoded = STANDARD.encode(value.to_string().as_bytes());
    let mut body = String::with_capacity(encoded.len() + encoded.len() / LINE_WRAP + 16);
    body.push_str(HEADER);
    body.push('\n');
    for chunk in encoded.as_bytes().chunks(LINE_WRAP) {
        body.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        body.push('\n');
    }
    body
}

/// Decodes a body (headers already stripped) into the frame.
pub fn decode_body(body: &str) -> Option<Value> {
    let mut lines = body.lines();
    if lines.next()?.trim() != HEADER {
        return None;
    }
    let encoded: String = lines.map(str::trim).collect();
    serde_json::from_slice(&STANDARD.decode(encoded).ok()?).ok()
}

/// Splits raw message bytes into the body (after the blank line) and decodes.
pub fn decode_message(raw: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(raw);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    decode_body(body)
}

struct Conn {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl Conn {
    async fn connect(addr: &str) -> Result<Self, String> {
        let stream = tokio::time::timeout(TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("connect timeout {addr}"))?
            .map_err(|error| format!("connect {addr}: {error}"))?;
        Ok(Self {
            stream,
            buffer: Vec::new(),
        })
    }

    async fn fill(&mut self) -> Result<usize, String> {
        let mut chunk = [0u8; 8192];
        let read = tokio::time::timeout(TIMEOUT, self.stream.read(&mut chunk))
            .await
            .map_err(|_| "read timeout".to_string())?
            .map_err(|error| format!("read: {error}"))?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    async fn read_line(&mut self) -> Result<String, String> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line[..line.len() - 1])
                    .trim_end_matches('\r')
                    .to_string());
            }
            if self.fill().await? == 0 {
                return Err("connection closed".to_string());
            }
        }
    }

    async fn read_exact(&mut self, size: usize) -> Result<Vec<u8>, String> {
        while self.buffer.len() < size {
            if self.fill().await? == 0 {
                return Err("connection closed".to_string());
            }
        }
        Ok(self.buffer.drain(..size).collect())
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        tokio::time::timeout(TIMEOUT, self.stream.write_all(data))
            .await
            .map_err(|_| "write timeout".to_string())?
            .map_err(|error| format!("write: {error}"))
    }

    async fn write_line(&mut self, line: &str) -> Result<(), String> {
        self.write_all(format!("{line}\r\n").as_bytes()).await
    }
}

fn dot_stuff(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 8);
    for line in body.split('\n') {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn dot_unstuff(lines: &[String]) -> String {
    lines
        .iter()
        .map(|line| line.strip_prefix('.').unwrap_or(line).to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Sends one frame as an email.
pub async fn send(config: &MailConfig, from: &str, to: &str, value: &Value) -> Result<(), String> {
    let subject = value
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("frame")
        .to_string();
    let body = encode_body(value);
    let mut terminated = dot_stuff(&body);
    terminated.push_str(".\r\n");
    let message = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: c2 {subject}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n{terminated}\r\n"
    );

    let mut conn = Conn::connect(&config.smtp).await?;
    let greeting = conn.read_line().await?;
    if !greeting.starts_with("220") {
        return Err(format!("smtp greeting: {greeting}"));
    }
    conn.write_line("EHLO c2").await?;
    read_reply(&mut conn).await?;
    conn.write_line(&format!("MAIL FROM:<{from}>")).await?;
    read_reply(&mut conn).await?;
    conn.write_line(&format!("RCPT TO:<{to}>")).await?;
    read_reply(&mut conn).await?;
    conn.write_line("DATA").await?;
    let prompt = conn.read_line().await?;
    if !prompt.starts_with("354") {
        return Err(format!("smtp data: {prompt}"));
    }
    conn.write_all(message.as_bytes()).await?;
    let accepted = conn.read_line().await?;
    let _ = conn.write_line("QUIT").await;
    if !accepted.starts_with("250") {
        return Err(format!("smtp accept: {accepted}"));
    }
    Ok(())
}

/// Reads a (possibly multiline) SMTP reply and checks its final code.
async fn read_reply(conn: &mut Conn) -> Result<(), String> {
    loop {
        let line = conn.read_line().await?;
        if line.len() < 4 {
            continue;
        }
        let code: String = line.chars().take(3).collect();
        if !code.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(format!("smtp reply: {line}"));
        }
        if line.as_bytes()[3] == b' ' {
            if code != "250" && code != "220" && code != "235" {
                return Err(format!("smtp {code}: {line}"));
            }
            return Ok(());
        }
    }
}

async fn imap_command(conn: &mut Conn, tag: &str, command: &str) -> Result<Vec<String>, String> {
    conn.write_line(&format!("{tag} {command}")).await?;
    let mut lines = Vec::new();
    loop {
        let line = conn.read_line().await?;
        let tagged = line.starts_with(&format!("{tag} "));
        lines.push(line.clone());
        if tagged {
            if !line.contains(" OK") {
                return Err(format!("imap {tag}: {line}"));
            }
            return Ok(lines);
        }
    }
}

async fn imap_fetch_one(conn: &mut Conn, tag: &str, id: u64) -> Result<Vec<u8>, String> {
    conn.write_line(&format!("{tag} FETCH {id} BODY[]")).await?;
    let mut message = Vec::new();
    loop {
        let line = conn.read_line().await?;
        if line.starts_with(&format!("{tag} ")) {
            if !line.contains(" OK") {
                return Err(format!("imap fetch {id}: {line}"));
            }
            return Ok(message);
        }
        if let Some(size) = literal_size(&line) {
            message = conn.read_exact(size).await?;
        }
    }
}

fn literal_size(line: &str) -> Option<usize> {
    let start = line.rfind('{')?;
    let rest = &line[start + 1..];
    let end = rest.find('}')?;
    rest[..end].parse().ok()
}

async fn imap_fetch(config: &MailConfig) -> Result<Vec<Value>, String> {
    let mut conn = Conn::connect(&config.read).await?;
    let greeting = conn.read_line().await?;
    if !greeting.starts_with("* OK") && !greeting.starts_with("* PREAUTH") {
        return Err(format!("imap greeting: {greeting}"));
    }
    imap_command(
        &mut conn,
        "a1",
        &format!("LOGIN \"{}\" \"{}\"", config.user, config.pass),
    )
    .await?;
    imap_command(&mut conn, "a2", "SELECT INBOX").await?;
    let lines = imap_command(&mut conn, "a3", "SEARCH ALL").await?;
    let mut ids: Vec<u64> = Vec::new();
    for line in &lines {
        if let Some(rest) = line.strip_prefix("* SEARCH") {
            ids.extend(
                rest.split_whitespace()
                    .filter_map(|item| item.parse::<u64>().ok()),
            );
        }
    }

    let mut frames = Vec::new();
    for id in &ids {
        let message = imap_fetch_one(&mut conn, "a4", *id).await?;
        if let Some(value) = decode_message(&message) {
            frames.push(value);
        }
    }
    for id in &ids {
        imap_command(&mut conn, "a5", &format!("STORE {id} +FLAGS (\\Deleted)")).await?;
    }
    if !ids.is_empty() {
        imap_command(&mut conn, "a6", "EXPUNGE").await?;
    }
    let _ = imap_command(&mut conn, "a7", "LOGOUT").await;
    Ok(frames)
}
async fn pop_fetch(config: &MailConfig) -> Result<Vec<Value>, String> {
    let mut conn = Conn::connect(&config.read).await?;
    let greeting = conn.read_line().await?;
    if !greeting.starts_with("+OK") {
        return Err(format!("pop greeting: {greeting}"));
    }
    for command in [
        format!("USER {}", config.user),
        format!("PASS {}", config.pass),
    ] {
        conn.write_line(&command).await?;
        let reply = conn.read_line().await?;
        if !reply.starts_with("+OK") {
            return Err(format!("pop {command}: {reply}"));
        }
    }
    conn.write_line("STAT").await?;
    let stat = conn.read_line().await?;
    let count: u64 = stat
        .split_whitespace()
        .nth(1)
        .and_then(|item| item.parse().ok())
        .ok_or_else(|| format!("pop stat: {stat}"))?;

    let mut frames = Vec::new();
    for id in 1..=count {
        conn.write_line(&format!("RETR {id}")).await?;
        let reply = conn.read_line().await?;
        if !reply.starts_with("+OK") {
            continue;
        }
        let mut lines = Vec::new();
        loop {
            let line = conn.read_line().await?;
            if line == "." {
                break;
            }
            lines.push(line);
        }
        let message = dot_unstuff(&lines);
        if let Some(value) = decode_message(message.as_bytes()) {
            frames.push(value);
        }
        conn.write_line(&format!("DELE {id}")).await?;
        let _ = conn.read_line().await?;
    }
    let _ = conn.write_line("QUIT").await;
    Ok(frames)
}

/// Reads every queued message in the configured mailbox.
pub async fn fetch_all(config: &MailConfig) -> Result<Vec<Value>, String> {
    match config.read_kind {
        ReadKind::Imap => imap_fetch(config).await,
        ReadKind::Pop => pop_fetch(config).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockMailbox;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn body_round_trip_wraps_long_payloads() {
        let payload = "x".repeat(500);
        let value = json!({ "type": "dl-chunk", "id": 1, "seq": 0, "data": payload });
        let body = encode_body(&value);
        let longest = body.lines().map(str::len).max().unwrap_or(0);
        assert!(longest <= LINE_WRAP);
        assert_eq!(decode_body(&body).unwrap(), value);
    }

    #[test]
    fn parses_read_schemes() {
        assert_eq!(
            parse_read("imap://127.0.0.1:143").unwrap(),
            (ReadKind::Imap, "127.0.0.1:143".to_string())
        );
        assert_eq!(
            parse_read("pop://127.0.0.1:110").unwrap(),
            (ReadKind::Pop, "127.0.0.1:110".to_string())
        );
        assert!(parse_read("smtp://127.0.0.1:25").is_err());
        assert!(parse_read("127.0.0.1:143").is_err());
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Runtime::new().expect("runtime")
    }

    fn with_mock<T>(kind: ReadKind, test: impl FnOnce(&MockMailbox, u16, u16) -> T) -> T {
        let runtime = runtime();
        let servers = runtime.block_on(MockMailbox::start()).expect("mock");
        let smtp = servers.smtp_port;
        let read = match kind {
            ReadKind::Imap => servers.imap_port,
            ReadKind::Pop => servers.pop_port,
        };
        std::thread::spawn(move || {
            runtime.block_on(async {
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        });
        test(&servers, smtp, read)
    }

    #[test]
    fn smtp_to_imap_round_trip() {
        with_mock(ReadKind::Imap, |_servers, smtp, imap| {
            let mailbox = MailConfig {
                smtp: format!("127.0.0.1:{smtp}"),
                read: format!("127.0.0.1:{imap}"),
                read_kind: ReadKind::Imap,
                user: "server@c2.local".into(),
                pass: "p".into(),
            };
            let frame = json!({ "type": "hello", "id": "a1", "token": "t" });
            let rt = runtime();
            rt.block_on(async {
                send(&mailbox, "a1@c2.local", "server@c2.local", &frame)
                    .await
                    .expect("send");
                tokio::time::sleep(Duration::from_millis(50)).await;
                let fetched = fetch_all(&mailbox).await.expect("fetch");
                assert_eq!(fetched, vec![frame.clone()]);
                let again = fetch_all(&mailbox).await.expect("fetch again");
                assert!(again.is_empty());
            });
        });
    }

    #[test]
    fn smtp_to_pop_round_trip() {
        with_mock(ReadKind::Pop, |_servers, smtp, pop| {
            let mailbox = MailConfig {
                smtp: format!("127.0.0.1:{smtp}"),
                read: format!("127.0.0.1:{pop}"),
                read_kind: ReadKind::Pop,
                user: "server@c2.local".into(),
                pass: "p".into(),
            };
            let frame = json!({ "type": "done", "task": 7, "state": "done" });
            let rt = runtime();
            rt.block_on(async {
                send(&mailbox, "a1@c2.local", "server@c2.local", &frame)
                    .await
                    .expect("send");
                tokio::time::sleep(Duration::from_millis(50)).await;
                let fetched = fetch_all(&mailbox).await.expect("fetch");
                assert_eq!(fetched, vec![frame.clone()]);
                let again = fetch_all(&mailbox).await.expect("fetch again");
                assert!(again.is_empty());
            });
        });
    }
}
