//! Durable, Kafka-like message broker on top of SQLite.
//!
//! Topics are append-only sequences; every agent has its own cursor per
//! subscribed topic. Publishing never depends on the agent being online: an
//! agent that connects later receives everything published since its last
//! ack (at least once, deduplicated by message id on the agent side).
//!
//! Tables live in the same database file the server already uses.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

/// Kept per topic; older messages are pruned on publish.
pub const DEFAULT_RETENTION: i64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub seq: i64,
    pub id: String,
    pub payload: String,
    pub created_at: u64,
}

impl Message {
    /// Frame sent to agents.
    pub fn to_frame(&self) -> Value {
        let payload: Value = serde_json::from_str(&self.payload).unwrap_or(Value::Null);
        serde_json::json!({
            "type": "msg",
            "topic": self.topic,
            "seq": self.seq,
            "id": self.id,
            "payload": payload,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicInfo {
    pub topic: String,
    pub messages: i64,
    pub latest_seq: i64,
    pub subscribers: i64,
}

/// A message plus every agent's ack result.
pub type HistoryRow = (Message, Vec<(String, Option<String>)>);

pub struct Broker {
    path: PathBuf,
    retention: i64,
    lock: Mutex<()>,
    /// Agents whose inbox was empty at the last check. A poll on a quiet
    /// fleet then costs no SQLite round-trip; publish/ack/subscribe clear the
    /// entry so nothing is ever missed.
    empty: Mutex<HashSet<String>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

impl Broker {
    pub fn open(path: &Path) -> Result<Self, String> {
        Self::open_with_retention(path, DEFAULT_RETENTION)
    }

    pub fn open_with_retention(path: &Path, retention: i64) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let broker = Self {
            path: path.to_path_buf(),
            retention: retention.max(1),
            lock: Mutex::new(()),
            empty: Mutex::new(HashSet::new()),
        };
        broker
            .conn()?
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS broker_messages (
                    topic TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    id TEXT NOT NULL PRIMARY KEY,
                    payload TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS broker_messages_topic ON broker_messages(topic, seq);
                CREATE TABLE IF NOT EXISTS broker_subs (
                    agent TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    cursor INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (agent, topic)
                );
                CREATE TABLE IF NOT EXISTS broker_acks (
                    id TEXT NOT NULL,
                    agent TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    topic TEXT NOT NULL,
                    result TEXT,
                    acked_at INTEGER NOT NULL,
                    PRIMARY KEY (id, agent)
                );",
            )
            .map_err(|error| format!("broker db {}: {error}", path.display()))?;
        Ok(broker)
    }

    fn conn(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.path)
            .map_err(|error| format!("broker db {}: {error}", self.path.display()))?;
        // WAL keeps a burst of first-contact writes from serialising on the
        // rollback journal's fsyncs; NORMAL is safe with WAL, and the busy
        // timeout turns lock contention into a short wait instead of an error.
        let _ = conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;",
        );
        Ok(conn)
    }

    fn forget(&self, agent: &str) {
        if let Ok(mut set) = self.empty.lock() {
            set.remove(agent);
        }
    }

    /// Registers the agent and its default subscriptions: everything
    /// broadcast plus a private topic for direct messages.
    pub fn ensure_agent(&self, agent: &str) -> Result<(), String> {
        let conn = self.conn()?;
        for topic in ["broadcast", &format!("agent:{agent}")] {
            conn.execute(
                "INSERT OR IGNORE INTO broker_subs (agent, topic, cursor) VALUES (?1, ?2, 0)",
                params![agent, topic],
            )
            .map_err(|error| error.to_string())?;
        }
        self.forget(agent);
        Ok(())
    }

    pub fn subscribe(&self, agent: &str, topic: &str) -> Result<(), String> {
        self.conn()?
            .execute(
                "INSERT OR IGNORE INTO broker_subs (agent, topic, cursor) VALUES (?1, ?2, 0)",
                params![agent, topic],
            )
            .map_err(|error| error.to_string())?;
        self.forget(agent);
        Ok(())
    }

    pub fn unsubscribe(&self, agent: &str, topic: &str) -> Result<(), String> {
        self.conn()?
            .execute(
                "DELETE FROM broker_subs WHERE agent = ?1 AND topic = ?2",
                params![agent, topic],
            )
            .map_err(|error| error.to_string())?;
        Ok(())
    }

    pub fn subscriptions(&self, agent: &str) -> Vec<String> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let Ok(mut statement) =
            conn.prepare("SELECT topic FROM broker_subs WHERE agent = ?1 ORDER BY topic")
        else {
            return Vec::new();
        };
        statement
            .query_map(params![agent], |row| row.get::<_, String>(0))
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// Appends a message to a topic. Returns the stored message and the list
    /// of agents that should be woken up for delivery.
    pub fn publish(&self, topic: &str, payload: &str) -> Result<(Message, Vec<String>), String> {
        let _guard = self.lock.lock().expect("broker lock");
        let conn = self.conn()?;
        let latest: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM broker_messages WHERE topic = ?1",
                params![topic],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        let seq = latest + 1;
        let message = Message {
            topic: topic.to_string(),
            seq,
            id: format!("{topic}:{seq}"),
            payload: payload.to_string(),
            created_at: now_ms(),
        };
        conn.execute(
            "INSERT INTO broker_messages (topic, seq, id, payload, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                message.topic,
                message.seq,
                message.id,
                message.payload,
                message.created_at as i64
            ],
        )
        .map_err(|error| error.to_string())?;
        conn.execute(
            "DELETE FROM broker_messages WHERE topic = ?1 AND seq <= ?2",
            params![topic, seq - self.retention],
        )
        .map_err(|error| error.to_string())?;
        let subscribers = self.subscribers_with(&conn, topic);
        for subscriber in &subscribers {
            self.forget(subscriber);
        }
        Ok((message, subscribers))
    }

    fn subscribers_with(&self, conn: &Connection, topic: &str) -> Vec<String> {
        let Ok(mut statement) =
            conn.prepare("SELECT agent FROM broker_subs WHERE topic = ?1 ORDER BY agent")
        else {
            return Vec::new();
        };
        statement
            .query_map(params![topic], |row| row.get::<_, String>(0))
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    pub fn subscribers(&self, topic: &str) -> Vec<String> {
        match self.conn() {
            Ok(conn) => self.subscribers_with(&conn, topic),
            Err(_) => Vec::new(),
        }
    }

    /// Messages this agent has not acknowledged yet, oldest first.
    pub fn pending(&self, agent: &str, limit: usize) -> Vec<Message> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let Ok(mut statement) = conn.prepare(
            "SELECT m.topic, m.seq, m.id, m.payload, m.created_at
             FROM broker_messages m
             JOIN broker_subs s ON s.topic = m.topic
             WHERE s.agent = ?1 AND m.seq > s.cursor
             ORDER BY m.seq ASC
             LIMIT ?2",
        ) else {
            return Vec::new();
        };
        statement
            .query_map(params![agent, limit as i64], |row| {
                Ok(Message {
                    topic: row.get(0)?,
                    seq: row.get(1)?,
                    id: row.get(2)?,
                    payload: row.get(3)?,
                    created_at: row.get::<_, i64>(4)? as u64,
                })
            })
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// Same as [`pending`], but an inbox known to be empty skips SQLite.
    /// Idle poll traffic is the hot path; publishes and acks clear the cache.
    pub fn pending_fast(&self, agent: &str, limit: usize) -> Vec<Message> {
        if self
            .empty
            .lock()
            .map(|set| set.contains(agent))
            .unwrap_or(false)
        {
            return Vec::new();
        }
        let rows = self.pending(agent, limit);
        if rows.is_empty() {
            if let Ok(mut set) = self.empty.lock() {
                set.insert(agent.to_string());
            }
        }
        rows
    }

    #[cfg(test)]
    pub(crate) fn is_cached_empty(&self, agent: &str) -> bool {
        self.empty
            .lock()
            .map(|set| set.contains(agent))
            .unwrap_or(false)
    }

    /// Records the agent's result and advances its cursor for the topic.
    pub fn ack(
        &self,
        agent: &str,
        topic: &str,
        seq: i64,
        result: Option<&str>,
    ) -> Result<(), String> {
        let _guard = self.lock.lock().expect("broker lock");
        let conn = self.conn()?;
        let id: Option<String> = conn
            .query_row(
                "SELECT id FROM broker_messages WHERE topic = ?1 AND seq = ?2",
                params![topic, seq],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some(id) = id else {
            return Err("no such message".to_string());
        };
        conn.execute(
            "INSERT INTO broker_acks (id, agent, seq, topic, result, acked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id, agent) DO UPDATE SET result = ?5, acked_at = ?6",
            params![id, agent, seq, topic, result, now_ms() as i64],
        )
        .map_err(|error| error.to_string())?;
        conn.execute(
            "UPDATE broker_subs SET cursor = MAX(cursor, ?3) WHERE agent = ?1 AND topic = ?2",
            params![agent, topic, seq],
        )
        .map_err(|error| error.to_string())?;
        self.forget(agent);
        Ok(())
    }

    pub fn topics(&self) -> Vec<TopicInfo> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let Ok(mut statement) = conn.prepare(
            "SELECT m.topic, COUNT(*), MAX(m.seq),
                    (SELECT COUNT(*) FROM broker_subs s WHERE s.topic = m.topic)
             FROM broker_messages m GROUP BY m.topic ORDER BY m.topic",
        ) else {
            return Vec::new();
        };
        statement
            .query_map([], |row| {
                Ok(TopicInfo {
                    topic: row.get(0)?,
                    messages: row.get(1)?,
                    latest_seq: row.get(2)?,
                    subscribers: row.get(3)?,
                })
            })
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// Newest messages of a topic with every agent's ack result.
    pub fn history(&self, topic: &str, limit: usize) -> Vec<HistoryRow> {
        let Ok(conn) = self.conn() else {
            return Vec::new();
        };
        let messages: Vec<Message> = {
            let Ok(mut statement) = conn.prepare(
                "SELECT topic, seq, id, payload, created_at FROM broker_messages
                 WHERE topic = ?1 ORDER BY seq DESC LIMIT ?2",
            ) else {
                return Vec::new();
            };
            statement
                .query_map(params![topic, limit as i64], |row| {
                    Ok(Message {
                        topic: row.get(0)?,
                        seq: row.get(1)?,
                        id: row.get(2)?,
                        payload: row.get(3)?,
                        created_at: row.get::<_, i64>(4)? as u64,
                    })
                })
                .map(|rows| rows.filter_map(Result::ok).collect())
                .unwrap_or_default()
        };
        let mut out = Vec::new();
        for message in messages.into_iter().rev() {
            let acks: Vec<(String, Option<String>)> = {
                let Ok(mut statement) = conn
                    .prepare("SELECT agent, result FROM broker_acks WHERE id = ?1 ORDER BY agent")
                else {
                    continue;
                };
                statement
                    .query_map(params![message.id], |row| Ok((row.get(0)?, row.get(1)?)))
                    .map(|rows| rows.filter_map(Result::ok).collect())
                    .unwrap_or_default()
            };
            out.push((message, acks));
        }
        out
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
            "c2-broker-{}-{}-{seq}.db",
            std::process::id(),
            now_ms()
        ))
    }

    #[test]
    fn empty_cache_skips_sql_and_publish_invalidates_it() {
        let path = temp_db();
        let broker = Broker::open(&path).expect("open");
        broker.subscribe("a1", "ops").expect("subscribe");
        assert!(broker.pending_fast("a1", 16).is_empty());
        assert!(broker.is_cached_empty("a1"));
        broker.publish("ops", "{}").expect("publish");
        assert!(!broker.is_cached_empty("a1"));
        assert_eq!(broker.pending_fast("a1", 16).len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn messages_wait_for_an_offline_agent() {
        let path = temp_db();
        let broker = Broker::open(&path).expect("open");
        broker.ensure_agent("a1").expect("agent");
        let (message, subscribers) = broker
            .publish("agent:a1", "{\"cmd\":\"whoami\"}")
            .expect("publish");
        assert_eq!(message.seq, 1);
        assert_eq!(subscribers, vec!["a1".to_string()]);

        // the agent was "offline": nothing acked yet
        let pending = broker.pending("a1", 10);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].payload, "{\"cmd\":\"whoami\"}");

        broker
            .ack("a1", "agent:a1", 1, Some("{\"state\":\"done\"}"))
            .expect("ack");
        assert!(broker.pending("a1", 10).is_empty());
        assert_eq!(broker.history("agent:a1", 10)[0].1[0].0, "a1");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn broadcast_fans_out_with_independent_cursors() {
        let path = temp_db();
        let broker = Broker::open(&path).expect("open");
        broker.ensure_agent("a1").expect("agent");
        broker.ensure_agent("a2").expect("agent");
        let (_, subscribers) = broker
            .publish("broadcast", "{\"cmd\":\"hostname\"}")
            .expect("publish");
        assert_eq!(subscribers, vec!["a1".to_string(), "a2".to_string()]);
        broker
            .ack("a1", "broadcast", 1, Some("ok"))
            .expect("ack a1");
        assert!(broker.pending("a1", 10).is_empty());
        assert_eq!(broker.pending("a2", 10).len(), 1, "a2 keeps its own cursor");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn custom_topics_and_unsubscribe() {
        let path = temp_db();
        let broker = Broker::open(&path).expect("open");
        broker.ensure_agent("a1").expect("agent");
        broker.subscribe("a1", "ops").expect("sub");
        assert!(broker.subscriptions("a1").contains(&"ops".to_string()));
        broker.publish("ops", "{\"note\":\"hello\"}").expect("pub");
        assert_eq!(broker.pending("a1", 10).len(), 1);
        broker.unsubscribe("a1", "ops").expect("unsub");
        assert!(broker.pending("a1", 10).is_empty());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn retention_prunes_but_keeps_the_tail() {
        let path = temp_db();
        let broker = Broker::open_with_retention(&path, 3).expect("open");
        broker.ensure_agent("a1").expect("agent");
        for index in 0..6 {
            broker
                .publish("agent:a1", &format!("{{\"n\":{index}}}"))
                .expect("pub");
        }
        let pending = broker.pending("a1", 100);
        assert_eq!(pending.len(), 3);
        assert_eq!(pending.last().unwrap().seq, 6);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn subscriptions_survive_a_restart() {
        let path = temp_db();
        {
            let broker = Broker::open(&path).expect("open");
            broker.ensure_agent("a1").expect("agent");
            broker
                .publish("agent:a1", "{\"cmd\":\"echo hi\"}")
                .expect("pub");
        }
        {
            let broker = Broker::open(&path).expect("reopen");
            let pending = broker.pending("a1", 10);
            assert_eq!(pending.len(), 1, "message survived the restart");
        }
        let _ = std::fs::remove_file(path);
    }
}
