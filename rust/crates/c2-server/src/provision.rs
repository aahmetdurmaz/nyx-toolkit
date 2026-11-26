//! Agent provisioning: per-agent transport and endpoint configuration,
//! persisted in SQLite. An agent only ever learns the gateway address; the
//! gateway hands it this record on its first TCP connection.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

pub const TRANSPORTS: [&str; 5] = ["ws", "poll", "dns", "mail-imap", "mail-pop"];

/// Only the websocket channel carries a raw interactive PTY. Everything else
/// (poll, dns, mail) runs commands one line at a time: send a message, print
/// the answer that comes back.
pub fn transport_supports_pty(name: &str) -> bool {
    name.eq_ignore_ascii_case("ws")
}

pub fn is_transport(name: &str) -> bool {
    TRANSPORTS.contains(&name)
}

/// Accepts the short names operators actually type.
pub fn normalize_transport(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "ws" | "websocket" | "socket" => Some("ws"),
        "poll" | "http" | "http-poll" | "pull" => Some("poll"),
        "dns" | "udp" => Some("dns"),
        "mail" | "mail-imap" | "imap" => Some("mail-imap"),
        "mail-pop" | "pop" | "pop3" => Some("mail-pop"),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct Provisioned {
    pub id: String,
    pub transport: String,
    pub config: Option<Value>,
    pub updated_at: u64,
}

pub struct ProvisionStore {
    path: PathBuf,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

impl ProvisionStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let store = Self {
            path: path.to_path_buf(),
        };
        store
            .conn()?
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY,
                    transport TEXT NOT NULL,
                    config TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_tags (
                    id TEXT PRIMARY KEY,
                    tags TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );",
            )
            .map_err(|error| format!("db {}: {error}", path.display()))?;
        Ok(store)
    }

    fn conn(&self) -> Result<Connection, String> {
        Connection::open(&self.path).map_err(|error| format!("db {}: {error}", self.path.display()))
    }

    pub fn get(&self, id: &str) -> Option<Provisioned> {
        let conn = self.conn().ok()?;
        conn.query_row(
            "SELECT id, transport, config, updated_at FROM agents WHERE id = ?1",
            params![id],
            |row| {
                let config: Option<String> = row.get(2)?;
                Ok(Provisioned {
                    id: row.get(0)?,
                    transport: row.get(1)?,
                    config: config.and_then(|text| serde_json::from_str(&text).ok()),
                    updated_at: row.get(3)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn list(&self) -> Vec<Provisioned> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let Ok(mut statement) =
            conn.prepare("SELECT id, transport, config, updated_at FROM agents ORDER BY id")
        else {
            return Vec::new();
        };
        let rows = statement.query_map([], |row| {
            let config: Option<String> = row.get(2)?;
            Ok(Provisioned {
                id: row.get(0)?,
                transport: row.get(1)?,
                config: config.and_then(|text| serde_json::from_str(&text).ok()),
                updated_at: row.get(3)?,
            })
        });
        match rows {
            Ok(items) => items.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Stores (or updates) the desired transport. Clears any stored config so
    /// the gateway regenerates endpoints from the current server settings.
    pub fn set_transport(&self, id: &str, transport: &str) -> Result<(), String> {
        let now = now_ms();
        self.conn()?
            .execute(
                "INSERT INTO agents (id, transport, config, created_at, updated_at)
                 VALUES (?1, ?2, NULL, ?3, ?3)
                 ON CONFLICT(id) DO UPDATE SET transport = ?2, config = NULL, updated_at = ?3",
                params![id, transport, now],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Operator-assigned tags survive reconnects (the agent's hello only
    /// carries its `--tags` defaults).
    pub fn set_tags(&self, id: &str, tags: &[String]) -> Result<(), String> {
        let now = now_ms();
        let encoded = serde_json::to_string(tags).map_err(|error| error.to_string())?;
        self.conn()?
            .execute(
                "INSERT INTO agent_tags (id, tags, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET tags = ?2, updated_at = ?3",
                params![id, encoded, now],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn tags(&self, id: &str) -> Option<Vec<String>> {
        let conn = self.conn().ok()?;
        let text: Option<String> = conn
            .query_row(
                "SELECT tags FROM agent_tags WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten();
        text.and_then(|text| serde_json::from_str(&text).ok())
    }

    pub fn all_tags(&self) -> Vec<(String, Vec<String>)> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let Ok(mut statement) = conn.prepare("SELECT id, tags FROM agent_tags ORDER BY id")
        else {
            return Vec::new();
        };
        statement
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let tags: String = row.get(1)?;
                Ok((id, tags))
            })
            .map(|rows| {
                rows.filter_map(Result::ok)
                    .filter_map(|(id, tags)| {
                        serde_json::from_str::<Vec<String>>(&tags).ok().map(|tags| (id, tags))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn save_config(&self, id: &str, transport: &str, config: &Value) -> Result<(), String> {
        let now = now_ms();
        self.conn()?
            .execute(
                "INSERT INTO agents (id, transport, config, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(id) DO UPDATE SET transport = ?2, config = ?3, updated_at = ?4",
                params![id, transport, config.to_string(), now],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct MailSpec {
    pub smtp: String,
    /// Inbox endpoint handed to mail-imap agents.
    pub imap: Option<String>,
    /// Inbox endpoint handed to mail-pop agents.
    pub pop: Option<String>,
    pub pass: String,
    pub server_address: String,
}

/// Endpoints advertised to agents. `ip` is the address the agent reached the
/// gateway on, so the config always points back at the same host.
pub struct Endpoints<'a> {
    pub ip: String,
    pub http_port: u16,
    pub dns_port: Option<u16>,
    pub mail: Option<&'a MailSpec>,
    pub default_transport: &'a str,
}

/// Builds the per-agent config. A transport that this server cannot serve is
/// downgraded to `ws` so an agent is never handed a dead endpoint.
pub fn build_config(agent_id: &str, transport: &str, endpoints: &Endpoints<'_>) -> (String, Value) {
    let mut transport = transport.to_string();
    if transport == "dns" && endpoints.dns_port.is_none() {
        transport = "ws".to_string();
    }
    if transport.starts_with("mail") && endpoints.mail.is_none() {
        transport = "ws".to_string();
    }
    if transport == "mail-imap"
        && endpoints
            .mail
            .map(|mail| mail.imap.is_none())
            .unwrap_or(false)
    {
        transport = "ws".to_string();
    }
    if transport == "mail-pop"
        && endpoints
            .mail
            .map(|mail| mail.pop.is_none())
            .unwrap_or(false)
    {
        transport = "ws".to_string();
    }
    if !is_transport(&transport) {
        transport = endpoints.default_transport.to_string();
    }
    if !is_transport(&transport) {
        transport = "ws".to_string();
    }

    let ws_url = format!("ws://{}:{}", endpoints.ip, endpoints.http_port);
    let http_url = format!("http://{}:{}", endpoints.ip, endpoints.http_port);
    let dns_server = endpoints
        .dns_port
        .map(|port| format!("{}:{port}", endpoints.ip));
    let mail = endpoints.mail.and_then(|mail| {
        let read = if transport == "mail-pop" {
            mail.pop.clone()
        } else {
            mail.imap.clone()
        }?;
        let domain = mail
            .server_address
            .rsplit_once('@')
            .map(|(_, domain)| domain)
            .unwrap_or("local");
        let address = format!("{agent_id}@{domain}");
        Some(json!({
            "smtp": mail.smtp,
            "read": read,
            "user": address,
            "pass": mail.pass,
            "address": address,
            "serverAddress": mail.server_address,
        }))
    });

    let config = json!({
        "transport": transport,
        "wsUrl": ws_url,
        "httpUrl": http_url,
        "dnsServer": dns_server,
        "mail": mail,
        "download": {
            "chunkSize": 4096,
            "intervalMs": 100,
            "windowMs": 0,
            "compressLevel": 19,
            "compressBlock": 262_144,
            "compressDelayMs": 200,
        },
    });
    (transport, config)
}

/// The record returned to an agent: use the stored config when it exists,
/// otherwise generate and persist it so it is stable across reconnects.
pub fn provision(
    store: &ProvisionStore,
    agent_id: &str,
    endpoints: &Endpoints<'_>,
) -> (String, Value) {
    let stored = store.get(agent_id);
    let desired = stored
        .as_ref()
        .map(|row| row.transport.clone())
        .unwrap_or_else(|| endpoints.default_transport.to_string());
    // The endpoints are rebuilt on every gateway connection: the server may
    // have restarted on different ports, or the agent may reach it through a
    // different address. Only the requested transport is remembered.
    let (transport, config) = build_config(agent_id, &desired, endpoints);
    let _ = store.save_config(agent_id, &transport, &config);
    (transport, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let stamp = now_ms();
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("c2-prov-{}-{stamp}-{seq}.db", std::process::id()))
    }

    #[test]
    fn set_transport_persists_and_clears_config() {
        let path = temp_db();
        let store = ProvisionStore::open(&path).expect("open");
        assert!(store.get("a1").is_none());
        store.set_transport("a1", "dns").expect("set");
        let row = store.get("a1").expect("row");
        assert_eq!(row.transport, "dns");
        assert!(row.config.is_none());
        store
            .save_config("a1", "dns", &json!({ "transport": "dns" }))
            .expect("save");
        assert!(store.get("a1").unwrap().config.is_some());
        store.set_transport("a1", "poll").expect("reset");
        assert!(store.get("a1").unwrap().config.is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn provisioning_regenerates_missing_config_and_downgrades_dead_transports() {
        let path = temp_db();
        let store = ProvisionStore::open(&path).expect("open");
        store.set_transport("a1", "dns").expect("set");
        let endpoints = Endpoints {
            ip: "10.0.0.5".into(),
            http_port: 8080,
            dns_port: None,
            mail: None,
            default_transport: "ws",
        };
        let (transport, config) = provision(&store, "a1", &endpoints);
        assert_eq!(transport, "ws");
        assert_eq!(config["wsUrl"], "ws://10.0.0.5:8080");
        assert_eq!(config["dnsServer"], Value::Null);
        let (again, _) = provision(&store, "a1", &endpoints);
        assert_eq!(again, "ws");
        let _ = std::fs::remove_file(path);
    }
}
