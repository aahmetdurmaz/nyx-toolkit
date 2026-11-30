//! Enrollment and session tokens.
//!
//! An agent's first check-in carries a one-time **enrollment token** the
//! operator created by hand. In exchange the server mints a composite agent
//! id (`hostname-machineid-snowflake`) and a **session token**, the BLAKE3
//! digest of that id, which the agent presents on every later check-in.
//!
//! Sessions live in two places at once:
//!
//! * `moka`, keyed by `blake3(session token)`, with a per-entry TTL — every
//!   check-in is a single O(1) hash lookup in memory;
//! * `redb`, written and deleted in lockstep with the cache, so sessions
//!   survive a restart. On startup the unexpired records are loaded back into
//!   the cache and the expired ones are pruned.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use moka::sync::Cache;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

const SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("sessions");
const ENROLLMENTS: TableDefinition<&str, &[u8]> = TableDefinition::new("enrollments");

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

/// BLAKE3, hex encoded.
pub fn hash(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

/// The token an agent presents: `blake3(agent_id)`. Both sides can derive it;
/// only the server's records make it valid.
pub fn token_for(agent_id: &str) -> String {
    hash(agent_id)
}

/// `hostname-machineid-snowflake`, with the parts made id-safe.
pub fn compose_agent_id(hostname: &str, machine: &str, snowflake: u64) -> String {
    let clean = |text: &str| -> String {
        text.chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' {
                    ch
                } else {
                    '-'
                }
            })
            .collect()
    };
    format!(
        "{}-{}-{:016x}",
        clean(hostname).trim_matches('-'),
        clean(machine).trim_matches('-'),
        snowflake
    )
}

/// A live session. `ttl` is what moka uses to expire the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub agent: String,
    /// hostname + machine id, bound to the token.
    pub machine: String,
    pub expires_at: u64,
    pub ttl: Duration,
}

impl Session {
    fn remaining(&self) -> Duration {
        Duration::from_millis(self.expires_at.saturating_sub(now_ms()))
    }
}

#[derive(Serialize, Deserialize)]
struct SessionRecord {
    agent: String,
    machine: String,
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct EnrollmentRecord {
    expires_at: u64,
    /// `None` = unlimited.
    uses_left: Option<u32>,
}

struct EntryTtl;

impl moka::Expiry<String, Session> for EntryTtl {
    fn expire_after_create(
        &self,
        _key: &String,
        value: &Session,
        _now: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }

    fn expire_after_update(
        &self,
        _key: &String,
        value: &Session,
        _now: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

pub struct Sessions {
    path: PathBuf,
    cache: Cache<String, Session>,
    db: Arc<Database>,
}

fn db_error(error: impl std::fmt::Display) -> String {
    format!("session db: {error}")
}

impl Sessions {
    pub fn open(path: &Path, capacity: u64) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let db = Database::create(path).map_err(db_error)?;
        let cache = Cache::builder()
            .max_capacity(capacity.max(1024))
            .expire_after(EntryTtl)
            .build();
        let store = Self {
            path: path.to_path_buf(),
            cache,
            db: Arc::new(db),
        };
        store.ensure_tables()?;
        store.restore()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_tables(&self) -> Result<(), String> {
        let txn = self.db.begin_write().map_err(db_error)?;
        {
            let _ = txn.open_table(SESSIONS).map_err(db_error)?;
            let _ = txn.open_table(ENROLLMENTS).map_err(db_error)?;
        }
        txn.commit().map_err(db_error)
    }

    /// Rebuilds the hot cache from disk, dropping records whose TTL is gone.
    pub fn restore(&self) -> Result<usize, String> {
        let now = now_ms();
        let mut expired: Vec<String> = Vec::new();
        {
            let txn = self.db.begin_read().map_err(db_error)?;
            let table = txn.open_table(SESSIONS).map_err(db_error)?;
            let rows = table.iter().map_err(db_error)?;
            for row in rows {
                let (key, value) = row.map_err(db_error)?;
                let Ok(record) = serde_json::from_slice::<SessionRecord>(value.value()) else {
                    expired.push(key.value().to_string());
                    continue;
                };
                if record.expires_at <= now {
                    expired.push(key.value().to_string());
                    continue;
                }
                self.cache.insert(
                    key.value().to_string(),
                    Session {
                        agent: record.agent,
                        machine: record.machine,
                        expires_at: record.expires_at,
                        ttl: Duration::from_millis(record.expires_at - now),
                    },
                );
            }
        }
        if !expired.is_empty() {
            self.delete_sessions(&expired);
        }
        self.prune_enrollments(now);
        Ok(self.cache.entry_count() as usize)
    }

    fn delete_sessions(&self, keys: &[String]) {
        let Ok(txn) = self.db.begin_write() else {
            return;
        };
        {
            let Ok(mut table) = txn.open_table(SESSIONS) else {
                return;
            };
            for key in keys {
                let _ = table.remove(key.as_str());
            }
        }
        let _ = txn.commit();
    }

    fn prune_enrollments(&self, now: u64) {
        let mut expired = Vec::new();
        {
            let Ok(txn) = self.db.begin_read() else {
                return;
            };
            let Ok(table) = txn.open_table(ENROLLMENTS) else {
                return;
            };
            let Ok(rows) = table.iter() else {
                return;
            };
            for row in rows.flatten() {
                let (key, value) = row;
                let record = serde_json::from_slice::<EnrollmentRecord>(value.value());
                if record
                    .map(|record| record.expires_at <= now)
                    .unwrap_or(true)
                {
                    expired.push(key.value().to_string());
                }
            }
        }
        if expired.is_empty() {
            return;
        }
        let Ok(txn) = self.db.begin_write() else {
            return;
        };
        {
            let Ok(mut table) = txn.open_table(ENROLLMENTS) else {
                return;
            };
            for key in &expired {
                let _ = table.remove(key.as_str());
            }
        }
        let _ = txn.commit();
    }

    fn persist_session(&self, key: &str, session: &Session) -> Result<(), String> {
        let record = SessionRecord {
            agent: session.agent.clone(),
            machine: session.machine.clone(),
            expires_at: session.expires_at,
        };
        let bytes = serde_json::to_vec(&record).map_err(|error| error.to_string())?;
        let txn = self.db.begin_write().map_err(db_error)?;
        {
            let mut table = txn.open_table(SESSIONS).map_err(db_error)?;
            table
                .insert(key, bytes.as_slice())
                .map_err(|error| error.to_string())?;
        }
        txn.commit().map_err(db_error)
    }

    /// Stores an entry under an already-computed token hash.
    pub fn insert_hashed(
        &self,
        key: &str,
        agent: &str,
        machine: &str,
        ttl: Duration,
    ) -> Result<(), String> {
        let session = Session {
            agent: agent.to_string(),
            machine: machine.to_string(),
            expires_at: now_ms() + ttl.as_millis() as u64,
            ttl,
        };
        self.persist_session(key, &session)?;
        self.cache.insert(key.to_string(), session);
        Ok(())
    }

    /// Mints (or refreshes) the session for `agent` and returns the token.
    pub fn issue(&self, agent: &str, machine: &str, ttl: Duration) -> Result<String, String> {
        let token = token_for(agent);
        let key = hash(&token);
        let session = Session {
            agent: agent.to_string(),
            machine: machine.to_string(),
            expires_at: now_ms() + ttl.as_millis() as u64,
            ttl,
        };
        self.persist_session(&key, &session)?;
        self.cache.insert(key, session);
        Ok(token)
    }

    /// Hot-path check: one hash, one cache lookup.
    pub fn verify(&self, token: &str, machine: &str) -> Option<Session> {
        let key = hash(token);
        let session = self.cache.get(&key)?;
        if session.expires_at <= now_ms() {
            self.cache.invalidate(&key);
            return None;
        }
        if !session.machine.is_empty() && !machine.is_empty() && session.machine != machine {
            return None;
        }
        Some(session)
    }

    /// Sliding expiry: re-arm once less than half of the TTL is left.
    pub fn touch(&self, session: &Session) -> Option<Session> {
        if session.remaining() * 2 > session.ttl {
            return None;
        }
        let key = hash(&token_for(&session.agent));
        let fresh = Session {
            agent: session.agent.clone(),
            machine: session.machine.clone(),
            expires_at: now_ms() + session.ttl.as_millis() as u64,
            ttl: session.ttl,
        };
        if let Err(error) = self.persist_session(&key, &fresh) {
            tracing::warn!(agent = %session.agent, error = %error, "session refresh failed");
        }
        self.cache.insert(key, fresh.clone());
        Some(fresh)
    }

    pub fn list(&self) -> Vec<Session> {
        let now = now_ms();
        let mut sessions: Vec<Session> = self
            .cache
            .iter()
            .map(|(_, value)| value)
            .filter(|session| session.expires_at > now)
            .collect();
        sessions.sort_by(|left, right| left.agent.cmp(&right.agent));
        sessions
    }

    pub fn revoke_agent(&self, agent: &str) -> bool {
        let token = token_for(agent);
        self.revoke_token(&token)
    }

    pub fn revoke_token(&self, token: &str) -> bool {
        let key = hash(token);
        self.cache.invalidate(&key);
        let Ok(txn) = self.db.begin_write() else {
            return false;
        };
        let removed = {
            let Ok(mut table) = txn.open_table(SESSIONS) else {
                return false;
            };
            let existed = table.remove(key.as_str()).ok().flatten().is_some();
            existed
        };
        let _ = txn.commit();
        removed
    }

    /// Creates an enrollment token and returns its plaintext.
    pub fn create_enrollment(&self, ttl: Duration, uses: Option<u32>) -> Result<String, String> {
        let mut bytes = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
        let token = blake3::Hash::from(bytes).to_hex().to_string();
        self.register_enrollment(&token, ttl, uses)?;
        Ok(token)
    }

    /// Stores an already chosen enrollment token (automation, tests).
    pub fn register_enrollment(
        &self,
        token: &str,
        ttl: Duration,
        uses: Option<u32>,
    ) -> Result<(), String> {
        let token = token.trim();
        if token.is_empty() {
            return Err("empty enrollment token".to_string());
        }
        let key = hash(token);
        let record = EnrollmentRecord {
            expires_at: now_ms() + ttl.as_millis() as u64,
            uses_left: uses,
        };
        let encoded = serde_json::to_vec(&record).map_err(|error| error.to_string())?;
        let txn = self.db.begin_write().map_err(db_error)?;
        {
            let mut table = txn.open_table(ENROLLMENTS).map_err(db_error)?;
            table
                .insert(key.as_str(), encoded.as_slice())
                .map_err(|error| error.to_string())?;
        }
        txn.commit().map_err(db_error)?;
        Ok(())
    }

    /// True while the token could still authorize a first check-in. Used to
    /// gate the staged agent download; it consumes nothing.
    pub fn enrollment_valid(&self, token: &str) -> bool {
        let key = hash(token);
        let Ok(txn) = self.db.begin_read() else {
            return false;
        };
        let Ok(table) = txn.open_table(ENROLLMENTS) else {
            return false;
        };
        let Ok(Some(value)) = table.get(key.as_str()) else {
            return false;
        };
        let record: Result<EnrollmentRecord, _> = serde_json::from_slice(value.value());
        match record {
            Ok(record) => {
                record.expires_at > now_ms()
                    && record.uses_left.map(|left| left > 0).unwrap_or(true)
            }
            Err(_) => false,
        }
    }

    /// Consumes one use of an enrollment token.
    pub fn redeem_enrollment(&self, token: &str) -> Result<(), String> {
        let key = hash(token);
        let txn = self.db.begin_write().map_err(db_error)?;
        let outcome = {
            let mut table = txn.open_table(ENROLLMENTS).map_err(db_error)?;
            let existing: Option<Vec<u8>> = table
                .get(key.as_str())
                .map_err(|error| error.to_string())?
                .map(|value| value.value().to_vec());
            let Some(existing) = existing else {
                return Err("invalid enrollment token".to_string());
            };
            let mut record: EnrollmentRecord =
                serde_json::from_slice(&existing).map_err(|error| error.to_string())?;
            if record.expires_at <= now_ms() {
                let _ = table.remove(key.as_str());
                Err("enrollment token expired".to_string())
            } else {
                match record.uses_left {
                    Some(0) => Err("enrollment token used up".to_string()),
                    Some(1) => {
                        let _ = table.remove(key.as_str());
                        Ok(())
                    }
                    Some(left) => {
                        record.uses_left = Some(left - 1);
                        let encoded =
                            serde_json::to_vec(&record).map_err(|error| error.to_string())?;
                        table
                            .insert(key.as_str(), encoded.as_slice())
                            .map_err(|error| error.to_string())?;
                        Ok(())
                    }
                    None => Ok(()),
                }
            }
        };
        txn.commit().map_err(db_error)?;
        outcome
    }

    pub fn enrollment_count(&self) -> usize {
        let Ok(txn) = self.db.begin_read() else {
            return 0;
        };
        let Ok(table) = txn.open_table(ENROLLMENTS) else {
            return 0;
        };
        let count = table.iter().map(|rows| rows.count()).unwrap_or(0);
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "c2-sessions-{}-{}-{seq}.redb",
            std::process::id(),
            now_ms()
        ))
    }

    #[test]
    fn issue_verify_and_revoke() {
        let path = temp_db();
        let store = Sessions::open(&path, 1024).expect("open");
        let token = store
            .issue("host-abc-42", "host|board", Duration::from_secs(600))
            .expect("issue");
        assert_eq!(token, token_for("host-abc-42"));
        assert!(store.verify(&token, "host|board").is_some());
        assert!(store.verify(&token, "other|board").is_none());
        assert!(store.verify("nope", "host|board").is_none());

        assert!(store.revoke_token(&token));
        assert!(store.verify(&token, "host|board").is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn an_expired_session_falls_off_the_hot_path() {
        let path = temp_db();
        let store = Sessions::open(&path, 1024).expect("open");
        let token = store
            .issue("a1", "m", Duration::from_millis(30))
            .expect("issue");
        assert!(store.verify(&token, "m").is_some());
        std::thread::sleep(Duration::from_millis(150));
        assert!(store.verify(&token, "m").is_none());
        // The identity is still there, so a fresh token can be issued.
        let fresh = store
            .issue("a1", "m", Duration::from_secs(60))
            .expect("reissue");
        assert_eq!(fresh, token, "the token is derived from the agent id");
        assert!(store.verify(&fresh, "m").is_some());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn sessions_survive_a_restart() {
        let path = temp_db();
        let token = {
            let store = Sessions::open(&path, 1024).expect("open");
            store
                .issue("a1", "m", Duration::from_secs(600))
                .expect("issue")
        };
        {
            let store = Sessions::open(&path, 1024).expect("reopen");
            assert!(store.verify(&token, "m").is_some());
            store.revoke_agent("a1");
        }
        let store = Sessions::open(&path, 1024).expect("reopen");
        assert!(store.verify(&token, "m").is_none(), "revoke is durable");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn expired_sessions_are_not_restored() {
        let path = temp_db();
        {
            let store = Sessions::open(&path, 1024).expect("open");
            let key = hash(&token_for("old"));
            let session = Session {
                agent: "old".to_string(),
                machine: "m".to_string(),
                expires_at: now_ms().saturating_sub(1),
                ttl: Duration::from_millis(1),
            };
            store.persist_session(&key, &session).expect("persist");
        }
        let store = Sessions::open(&path, 1024).expect("reopen");
        assert!(store.verify(&token_for("old"), "m").is_none());
        assert!(store.list().is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn enrollment_tokens_are_single_use_by_default() {
        let path = temp_db();
        let store = Sessions::open(&path, 1024).expect("open");
        let token = store
            .create_enrollment(Duration::from_secs(60), Some(1))
            .expect("create");
        assert!(store.redeem_enrollment(&token).is_ok());
        assert!(store.redeem_enrollment(&token).is_err());
        assert!(store.redeem_enrollment("bogus").is_err());

        let reusable = store
            .create_enrollment(Duration::from_secs(60), Some(2))
            .expect("create");
        assert!(store.redeem_enrollment(&reusable).is_ok());
        assert!(store.redeem_enrollment(&reusable).is_ok());
        assert!(store.redeem_enrollment(&reusable).is_err());
        let _ = std::fs::remove_file(path);
    }
}
