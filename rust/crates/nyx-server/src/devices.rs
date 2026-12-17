//! Persistent store for agentless devices. Everything except the sealed
//! credential blob mirrors `nyx_registry::Device`; the registry holds the
//! live, in-memory copy the UI reads, this store is the source of truth that
//! survives a restart and is the only place the (encrypted) credentials live.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

use crate::crypto;

#[derive(Debug, Clone)]
pub struct StoredDevice {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub method: String,
    pub tags: Vec<String>,
    pub auth_sealed: String,
    pub created_at: u64,
}

pub struct DeviceStore {
    path: PathBuf,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

impl DeviceStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let store = Self {
            path: path.to_path_buf(),
        };
        store
            .conn()?
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS devices (
                    id TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    user TEXT NOT NULL,
                    method TEXT NOT NULL,
                    tags TEXT NOT NULL,
                    auth_sealed TEXT NOT NULL,
                    created_at INTEGER NOT NULL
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

    pub fn put(
        &self,
        id: &str,
        host: &str,
        port: u16,
        user: &str,
        method: &str,
        tags: &[String],
        auth_sealed: &str,
    ) -> Result<(), String> {
        let now = now_ms();
        let tags_json = serde_json::to_string(tags).map_err(|error| error.to_string())?;
        self.conn()?
            .execute(
                "INSERT INTO devices (id, host, port, user, method, tags, auth_sealed, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    host = ?2, port = ?3, user = ?4, method = ?5, tags = ?6, auth_sealed = ?7",
                params![id, host, port, user, method, tags_json, auth_sealed, now],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<StoredDevice> {
        self.conn().ok()?.query_row(
            "SELECT id, host, port, user, method, tags, auth_sealed, created_at
             FROM devices WHERE id = ?1",
            params![id],
            Self::row,
        ).optional().ok().flatten()
    }

    pub fn list(&self) -> Vec<StoredDevice> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let Ok(mut statement) = conn.prepare(
            "SELECT id, host, port, user, method, tags, auth_sealed, created_at
             FROM devices ORDER BY id",
        ) else {
            return Vec::new();
        };
        statement
            .query_map([], Self::row)
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    pub fn remove(&self, id: &str) -> Result<(), String> {
        self.conn()?
            .execute("DELETE FROM devices WHERE id = ?1", params![id])
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredDevice> {
        let tags_json: String = row.get(5)?;
        Ok(StoredDevice {
            id: row.get(0)?,
            host: row.get(1)?,
            port: row.get::<_, i64>(2)? as u16,
            user: row.get(3)?,
            method: row.get(4)?,
            tags: serde_json::from_str(&tags_json).unwrap_or_default(),
            auth_sealed: row.get(6)?,
            created_at: row.get(7)?,
        })
    }
}

impl StoredDevice {
    pub fn target(&self, key: &[u8; 32]) -> Result<nyx_connect::Target, String> {
        let auth = crypto::open_auth(key, &self.auth_sealed)?;
        Ok(nyx_connect::Target {
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            auth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_db() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "nyx-devices-{}-{}-{seq}.db",
            std::process::id(),
            now_ms()
        ))
    }

    #[test]
    fn put_list_and_remove_round_trip() {
        let path = temp_db();
        let store = DeviceStore::open(&path).expect("open");
        store
            .put("pi-1", "10.0.0.9", 22, "pi", "ssh", &["lab".into()], "sealed-blob")
            .expect("put");
        let stored = store.get("pi-1").expect("get");
        assert_eq!(stored.host, "10.0.0.9");
        assert_eq!(stored.port, 22);
        assert_eq!(stored.tags, vec!["lab".to_string()]);
        assert_eq!(store.list().len(), 1);
        store.remove("pi-1").expect("remove");
        assert!(store.get("pi-1").is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn put_is_an_upsert() {
        let path = temp_db();
        let store = DeviceStore::open(&path).expect("open");
        store
            .put("pi-1", "10.0.0.9", 22, "pi", "ssh", &[], "blob-a")
            .expect("put");
        store
            .put("pi-1", "10.0.0.10", 2222, "pi", "ssh", &[], "blob-b")
            .expect("put again");
        assert_eq!(store.list().len(), 1);
        let stored = store.get("pi-1").expect("get");
        assert_eq!(stored.host, "10.0.0.10");
        assert_eq!(stored.port, 2222);
        assert_eq!(stored.auth_sealed, "blob-b");
        let _ = std::fs::remove_file(&path);
    }
}
