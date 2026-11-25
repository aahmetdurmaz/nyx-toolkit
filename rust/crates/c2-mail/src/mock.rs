//! In-process mock mail servers (SMTP, IMAP, POP3) used by tests.
//!
//! They understand just enough of each protocol for `c2-mail` clients:
//! SMTP delivery into per-recipient mailboxes, IMAP SEARCH/FETCH/STORE/
//! EXPUNGE, and POP3 STAT/RETR/DELE.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
pub struct Store {
    mailboxes: Mutex<HashMap<String, Vec<Vec<u8>>>>,
}

impl Store {
    pub fn deliver(&self, to: &str, message: Vec<u8>) {
        self.mailboxes
            .lock()
            .expect("mock store")
            .entry(to.to_ascii_lowercase())
            .or_default()
            .push(message);
    }

    pub fn count(&self, user: &str) -> usize {
        self.mailboxes
            .lock()
            .expect("mock store")
            .get(&user.to_ascii_lowercase())
            .map(Vec::len)
            .unwrap_or(0)
    }

    fn messages(&self, user: &str) -> Vec<Vec<u8>> {
        self.mailboxes
            .lock()
            .expect("mock store")
            .get(&user.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }

    fn remove(&self, user: &str, ids: &[usize]) {
        let mut boxes = self.mailboxes.lock().expect("mock store");
        if let Some(messages) = boxes.get_mut(&user.to_ascii_lowercase()) {
            let mut sorted: Vec<usize> = ids.to_vec();
            sorted.sort_unstable();
            for id in sorted.into_iter().rev() {
                if id >= 1 && id <= messages.len() {
                    messages.remove(id - 1);
                }
            }
        }
    }
}

pub struct MockMailbox {
    pub smtp_port: u16,
    pub imap_port: u16,
    pub pop_port: u16,
    pub store: Arc<Store>,
}

impl MockMailbox {
    pub async fn start() -> std::io::Result<Self> {
        let store = Arc::new(Store::default());
        let smtp = TcpListener::bind("127.0.0.1:0").await?;
        let imap = TcpListener::bind("127.0.0.1:0").await?;
        let pop = TcpListener::bind("127.0.0.1:0").await?;
        let (smtp_port, imap_port, pop_port) = (
            smtp.local_addr()?.port(),
            imap.local_addr()?.port(),
            pop.local_addr()?.port(),
        );

        for (listener, kind) in [(smtp, 1u8), (imap, 2), (pop, 3)] {
            let store = store.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let store = store.clone();
                    tokio::spawn(async move {
                        match kind {
                            1 => smtp_session(stream, store).await,
                            2 => imap_session(stream, store).await,
                            _ => pop_session(stream, store).await,
                        }
                    });
                }
            });
        }

        Ok(Self {
            smtp_port,
            imap_port,
            pop_port,
            store,
        })
    }
}

struct Lines {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl Lines {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut chunk = [0u8; 4096];
        let read = self.stream.read(&mut chunk).await?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    async fn line(&mut self) -> Option<String> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=pos).collect();
                return Some(
                    String::from_utf8_lossy(&line[..line.len() - 1])
                        .trim_end_matches('\r')
                        .to_string(),
                );
            }
            match self.fill().await {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        }
    }

    async fn write(&mut self, data: &[u8]) {
        let _ = self.stream.write_all(data).await;
    }
}

async fn smtp_session(stream: TcpStream, store: Arc<Store>) {
    let mut conn = Lines::new(stream);
    conn.write(b"220 mock smtp\r\n").await;
    let mut from = String::new();
    let mut to = String::new();
    while let Some(line) = conn.line().await {
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            conn.write(b"250-mock\r\n250 OK\r\n").await;
        } else if let Some(rest) = strip_command(&line, "MAIL FROM:") {
            from = clean_address(rest);
            conn.write(b"250 OK\r\n").await;
        } else if let Some(rest) = strip_command(&line, "RCPT TO:") {
            to = clean_address(rest);
            conn.write(b"250 OK\r\n").await;
        } else if upper == "DATA" {
            conn.write(b"354 go ahead\r\n").await;
            let mut message = Vec::new();
            while let Some(data_line) = conn.line().await {
                if data_line == "." {
                    break;
                }
                let body = data_line.strip_prefix('.').unwrap_or(&data_line);
                message.extend_from_slice(body.as_bytes());
                message.extend_from_slice(b"\r\n");
            }
            let header = format!("X-Envelope-From: {from}\r\n");
            let mut full = header.into_bytes();
            full.extend_from_slice(&message);
            store.deliver(&to, full);
            conn.write(b"250 accepted\r\n").await;
        } else if upper == "QUIT" {
            conn.write(b"221 bye\r\n").await;
            return;
        } else if upper == "RSET" {
            from.clear();
            to.clear();
            conn.write(b"250 OK\r\n").await;
        } else {
            conn.write(b"250 OK\r\n").await;
        }
    }
}

fn strip_command<'a>(line: &'a str, command: &str) -> Option<&'a str> {
    let upper = line.to_ascii_uppercase();
    if upper.starts_with(command) {
        Some(&line[command.len()..])
    } else {
        None
    }
}

fn clean_address(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_ascii_lowercase()
}

async fn imap_session(stream: TcpStream, store: Arc<Store>) {
    let mut conn = Lines::new(stream);
    conn.write(b"* OK mock imap ready\r\n").await;
    let mut user = String::new();
    while let Some(line) = conn.line().await {
        let mut parts = line.splitn(3, ' ');
        let tag = parts.next().unwrap_or("").to_string();
        let command = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("");
        match command.as_str() {
            "CAPABILITY" => {
                conn.write(b"* CAPABILITY IMAP4rev1\r\n").await;
                conn.write(format!("{tag} OK\r\n").as_bytes()).await;
            }
            "LOGIN" => {
                let mut args = rest.split_whitespace();
                user = args.next().unwrap_or("").trim_matches('"').to_string();
                conn.write(format!("{tag} OK logged in\r\n").as_bytes())
                    .await;
            }
            "SELECT" => {
                conn.write(b"* 1 EXISTS\r\n").await;
                conn.write(format!("{tag} OK selected\r\n").as_bytes())
                    .await;
            }
            "SEARCH" => {
                let messages = store.messages(&user);
                let ids: Vec<String> = (1..=messages.len()).map(|i| i.to_string()).collect();
                conn.write(format!("* SEARCH {}\r\n", ids.join(" ")).as_bytes())
                    .await;
                conn.write(format!("{tag} OK\r\n").as_bytes()).await;
            }
            "FETCH" => {
                let id: usize = rest
                    .split_whitespace()
                    .next()
                    .and_then(|item| item.parse().ok())
                    .unwrap_or(0);
                let message = store
                    .messages(&user)
                    .get(id.saturating_sub(1))
                    .cloned()
                    .unwrap_or_default();
                conn.write(format!("* {id} FETCH (BODY[] {{{}}}\r\n", message.len()).as_bytes())
                    .await;
                conn.write(&message).await;
                conn.write(b")\r\n").await;
                conn.write(format!("{tag} OK\r\n").as_bytes()).await;
            }
            "STORE" => {
                let id: usize = rest
                    .split_whitespace()
                    .next()
                    .and_then(|item| item.parse().ok())
                    .unwrap_or(0);
                store.remove(&user, &[id]);
                conn.write(format!("{tag} OK\r\n").as_bytes()).await;
            }
            "EXPUNGE" => {
                conn.write(b"* 1 EXPUNGE\r\n").await;
                conn.write(format!("{tag} OK\r\n").as_bytes()).await;
            }
            "LOGOUT" => {
                conn.write(b"* BYE\r\n").await;
                conn.write(format!("{tag} OK bye\r\n").as_bytes()).await;
                return;
            }
            _ => {
                conn.write(format!("{tag} OK\r\n").as_bytes()).await;
            }
        }
    }
}

async fn pop_session(stream: TcpStream, store: Arc<Store>) {
    let mut conn = Lines::new(stream);
    conn.write(b"+OK mock pop3 ready\r\n").await;
    let mut user = String::new();
    let mut deleted: Vec<usize> = Vec::new();
    while let Some(line) = conn.line().await {
        let mut parts = line.split_whitespace();
        let command = parts.next().unwrap_or("").to_ascii_uppercase();
        match command.as_str() {
            "USER" => {
                user = parts.next().unwrap_or("").to_string();
                conn.write(b"+OK\r\n").await;
            }
            "PASS" => {
                conn.write(b"+OK\r\n").await;
            }
            "STAT" => {
                let messages = store.messages(&user);
                let size: usize = messages.iter().map(Vec::len).sum();
                conn.write(format!("+OK {} {}\r\n", messages.len(), size).as_bytes())
                    .await;
            }
            "LIST" => {
                let messages = store.messages(&user);
                conn.write(b"+OK\r\n").await;
                for (index, message) in messages.iter().enumerate() {
                    conn.write(format!("{} {}\r\n", index + 1, message.len()).as_bytes())
                        .await;
                }
                conn.write(b".\r\n").await;
            }
            "RETR" => {
                let id: usize = parts.next().and_then(|item| item.parse().ok()).unwrap_or(0);
                let message = store
                    .messages(&user)
                    .get(id.saturating_sub(1))
                    .cloned()
                    .unwrap_or_default();
                conn.write(b"+OK\r\n").await;
                conn.write(&message).await;
                if !message.ends_with(b"\r\n") {
                    conn.write(b"\r\n").await;
                }
                conn.write(b".\r\n").await;
            }
            "DELE" => {
                let id: usize = parts.next().and_then(|item| item.parse().ok()).unwrap_or(0);
                deleted.push(id);
                conn.write(b"+OK\r\n").await;
            }
            "QUIT" => {
                for id in deleted.drain(..) {
                    store.remove(&user, &[id]);
                }
                conn.write(b"+OK bye\r\n").await;
                return;
            }
            _ => {
                conn.write(b"+OK\r\n").await;
            }
        }
    }
    for id in deleted {
        store.remove(&user, &[id]);
    }
}
