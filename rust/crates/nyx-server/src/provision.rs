
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

pub const TRANSPORTS: [&str; 6] = ["ws", "tcp", "poll", "dns", "mail-imap", "mail-pop"];

pub fn transport_supports_pty(name: &str) -> bool {
    name.eq_ignore_ascii_case("ws") || name.eq_ignore_ascii_case("tcp")
}

pub fn is_transport(name: &str) -> bool {
    TRANSPORTS.contains(&name)
}

pub fn normalize_transport(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "ws" | "websocket" | "socket" => Some("ws"),
        "tcp" | "raw" | "raw-tcp" | "tcp-raw" => Some("tcp"),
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
                );
                CREATE TABLE IF NOT EXISTS agent_beacon (
                    id TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    interval_secs INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS agent_protocol (
                    id TEXT PRIMARY KEY,
                    protocol TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );",
            )
            .map_err(|error| format!("db {}: {error}", path.display()))?;
        Ok(store)
    }

    fn conn(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.path)
            .map_err(|error| format!("db {}: {error}", self.path.display()))?;
        let _ = conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        );
        Ok(conn)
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
        let Ok(mut statement) = conn.prepare("SELECT id, tags FROM agent_tags ORDER BY id") else {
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
                        serde_json::from_str::<Vec<String>>(&tags)
                            .ok()
                            .map(|tags| (id, tags))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn beacon(&self, agent: &str) -> (String, u64) {
        let Ok(conn) = self.conn() else {
            return ("periodic".to_string(), 60);
        };
        conn.query_row(
            "SELECT mode, interval_secs FROM agent_beacon WHERE id = ?1",
            params![agent],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64)),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_else(|| ("periodic".to_string(), 60))
    }

    pub fn set_beacon(&self, agent: &str, mode: &str, interval_secs: u64) -> Result<(), String> {
        let now = now_ms();
        self.conn()?
            .execute(
                "INSERT INTO agent_beacon (id, mode, interval_secs, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(id) DO UPDATE SET mode = ?2, interval_secs = ?3, updated_at = ?4",
                params![agent, mode, interval_secs as i64, now],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    /// Wire protocol for this agent: `nyx` (binary, default) or `json`.
    pub fn protocol(&self, agent: &str) -> String {
        let Ok(conn) = self.conn() else {
            return "nyx".to_string();
        };
        conn.query_row(
            "SELECT protocol FROM agent_protocol WHERE id = ?1",
            params![agent],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .filter(|value| value == "nyx" || value == "json")
        .unwrap_or_else(|| "nyx".to_string())
    }

    pub fn set_protocol(&self, agent: &str, protocol: &str) -> Result<(), String> {
        let now = now_ms();
        self.conn()?
            .execute(
                "INSERT INTO agent_protocol (id, protocol, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET protocol = ?2, updated_at = ?3",
                params![agent, protocol, now],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn remove(&self, id: &str) -> Result<(), String> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM agents WHERE id = ?1", params![id])
            .map_err(|error| error.to_string())?;
        conn.execute("DELETE FROM agent_tags WHERE id = ?1", params![id])
            .map_err(|error| error.to_string())?;
        conn.execute("DELETE FROM agent_beacon WHERE id = ?1", params![id])
            .map_err(|error| error.to_string())?;
        conn.execute("DELETE FROM agent_protocol WHERE id = ?1", params![id])
            .map_err(|error| error.to_string())?;
        Ok(())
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
    pub imap: Option<String>,
    pub pop: Option<String>,
    pub pass: String,
    pub server_address: String,
}

pub struct Endpoints<'a> {
    pub ip: String,
    pub http_port: u16,
    pub tcp_port: Option<u16>,
    pub tcp_only: bool,
    pub dns_port: Option<u16>,
    pub mail: Option<&'a MailSpec>,
    pub default_transport: &'a str,
    pub dns_suffix: &'a str,
    pub beacon_server: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DnsRoute {
    pub agent: String,
    pub label: String,
    pub key: [u8; 32],
    pub suffix: String,
}

pub fn route_from_config(agent: &str, config: &Value) -> Option<DnsRoute> {
    let label = config.get("dnsLabel")?.as_str()?.to_string();
    let key = nyx_protocol::seal::key_from_hex(config.get("dnsKey")?.as_str()?)?;
    let suffix = config
        .get("dnsSuffix")
        .and_then(Value::as_str)
        .unwrap_or(nyx_dns::DEFAULT_SUFFIX)
        .to_string();
    Some(DnsRoute {
        agent: agent.to_string(),
        label,
        key,
        suffix,
    })
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut buffer);
    let mut out = String::with_capacity(bytes * 2);
    for byte in &buffer {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn build_config(
    _agent_id: &str,
    transport: &str,
    endpoints: &Endpoints<'_>,
    previous: Option<&Value>,
) -> (String, Value) {
    let mut transport = transport.to_string();
    if endpoints.tcp_only && transport == "dns" {
        transport = "poll".to_string();
    }
    if transport == "tcp" && endpoints.tcp_port.is_none() {
        transport = "poll".to_string();
    }
    if transport == "dns" && endpoints.dns_port.is_none() {
        transport = "poll".to_string();
    }
    if transport.starts_with("mail") && endpoints.mail.is_none() {
        transport = "poll".to_string();
    }
    if transport == "mail-imap"
        && endpoints
            .mail
            .map(|mail| mail.imap.is_none())
            .unwrap_or(false)
    {
        transport = "poll".to_string();
    }
    if transport == "mail-pop"
        && endpoints
            .mail
            .map(|mail| mail.pop.is_none())
            .unwrap_or(false)
    {
        transport = "poll".to_string();
    }
    if !is_transport(&transport) {
        transport = endpoints.default_transport.to_string();
    }
    if endpoints.tcp_only && transport == "dns" {
        transport = "poll".to_string();
    }
    if !is_transport(&transport) {
        transport = "poll".to_string();
    }

    let transport_key = previous
        .and_then(|value| value.get("dnsKey"))
        .and_then(Value::as_str)
        .filter(|value| value.len() == 64)
        .map(str::to_string)
        .unwrap_or_else(|| random_hex(32));
    let label = previous
        .and_then(|value| value.get("dnsLabel"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| random_hex(8));

    // An origin carrying a scheme means the agent reached us through a
    // proxy/tunnel: keep the public URL and don't advertise raw UDP/TCP
    // endpoints that such a path cannot carry.
    let proxied = endpoints.ip.contains("://");
    let (ws_url, http_url) = if proxied {
        let origin = endpoints.ip.trim_end_matches('/').to_string();
        let ws = if let Some(rest) = origin.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = origin.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            origin.clone()
        };
        (ws, origin)
    } else {
        (
            format!("ws://{}:{}", endpoints.ip, endpoints.http_port),
            format!("http://{}:{}", endpoints.ip, endpoints.http_port),
        )
    };
    let tcp_server = if proxied {
        None
    } else {
        endpoints
            .tcp_port
            .map(|port| format!("{}:{port}", endpoints.ip))
    };
    let dns_server = if proxied {
        None
    } else {
        endpoints
            .dns_port
            .map(|port| format!("{}:{port}", endpoints.ip))
    };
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
        let address = format!("{label}@{domain}");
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
        "dnsLabel": label,
        "dnsKey": transport_key,
        "dnsSuffix": endpoints.dns_suffix,
        "wsUrl": ws_url,
        "httpUrl": http_url,
        "tcpServer": tcp_server,
        "tcpOnly": endpoints.tcp_only,
        "dnsServer": dns_server,
        "mail": mail,
        "protocol": "nyx",
        "beacon": {
            "mode": "periodic",
            "intervalSec": 60,
            "server": endpoints.beacon_server,
        },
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

pub fn apply_protocol(config: &mut Value, store: &ProvisionStore, agent_id: &str) {
    config["protocol"] = json!(store.protocol(agent_id));
}

pub fn apply_beacon(
    config: &mut Value,
    store: &ProvisionStore,
    agent_id: &str,
    endpoints: &Endpoints<'_>,
) {
    let (mode, interval) = store.beacon(agent_id);
    config["beacon"] = json!({
        "mode": mode,
        "intervalSec": interval,
        "server": endpoints.beacon_server,
    });
}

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
    let previous = stored.as_ref().and_then(|row| row.config.clone());
    let (transport, mut config) = build_config(agent_id, &desired, endpoints, previous.as_ref());
    apply_beacon(&mut config, store, agent_id, endpoints);
    apply_protocol(&mut config, store, agent_id);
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
        std::env::temp_dir().join(format!("nyx-prov-{}-{stamp}-{seq}.db", std::process::id()))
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
            tcp_port: None,
            tcp_only: false,
            dns_port: None,
            mail: None,
            default_transport: "ws",
            dns_suffix: nyx_dns::DEFAULT_SUFFIX,
            beacon_server: None,
        };
        let (transport, config) = provision(&store, "a1", &endpoints);
        assert_eq!(transport, "poll");
        assert_eq!(config["httpUrl"], "http://10.0.0.5:8080");
        assert_eq!(config["dnsServer"], Value::Null);
        let (again, _) = provision(&store, "a1", &endpoints);
        assert_eq!(again, "poll");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unknown_transport_uses_the_server_default() {
        let endpoints = Endpoints {
            ip: "10.0.0.5".into(),
            http_port: 8080,
            tcp_port: None,
            tcp_only: false,
            dns_port: None,
            mail: None,
            default_transport: "poll",
            dns_suffix: nyx_dns::DEFAULT_SUFFIX,
            beacon_server: None,
        };
        let (transport, config) = build_config("a2", "carrier-pigeon", &endpoints, None);
        assert_eq!(transport, "poll");
        assert_eq!(config["transport"], "poll");
    }
}
