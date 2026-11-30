//! Durable identities: `agent_id -> static Noise public key`.
//!
//! No TTL. This row is the only thing that lets an agent that has been
//! offline for an arbitrary time authenticate again: its private key still
//! matches the public key stored here. Revocation is a flag on the same row
//! so it also survives forever.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

use crate::{session::now_ms, StoreError};

const IDENTITIES: TableDefinition<&str, &[u8]> = TableDefinition::new("identities");
const PUBKEYS: TableDefinition<&[u8], &str> = TableDefinition::new("pubkey_index");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub agent: String,
    pub pubkey: Vec<u8>,
    pub revoked: bool,
    pub registered_at: u64,
    /// BLAKE3 of the current per-agent data-channel bearer.
    pub channel_hash: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct Record {
    pubkey: Vec<u8>,
    revoked: bool,
    registered_at: u64,
    /// BLAKE3 of the data-channel bearer this agent was last issued.
    #[serde(default)]
    channel_hash: Option<Vec<u8>>,
}

fn backend(error: impl std::fmt::Display) -> StoreError {
    StoreError(format!("identity db: {error}"))
}

pub struct Identities {
    path: PathBuf,
    db: Arc<Database>,
}

impl Identities {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(backend)?;
            }
        }
        let db = Database::create(path).map_err(backend)?;
        let store = Self {
            path: path.to_path_buf(),
            db: Arc::new(db),
        };
        let txn = store.db.begin_write().map_err(backend)?;
        {
            let _ = txn.open_table(IDENTITIES).map_err(backend)?;
            let _ = txn.open_table(PUBKEYS).map_err(backend)?;
        }
        txn.commit().map_err(backend)?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Binds an agent id to a static public key. Rebinding an existing id to
    /// a different key is refused — that is an impersonation attempt, not an
    /// upgrade.
    pub fn register(&self, agent_id: &str, pubkey: &[u8]) -> Result<(), StoreError> {
        if agent_id.trim().is_empty() || pubkey.is_empty() {
            return Err(StoreError("identity: empty id or key".to_string()));
        }
        let txn = self.db.begin_write().map_err(backend)?;
        let outcome = {
            let mut table = txn.open_table(IDENTITIES).map_err(backend)?;
            let existing = table
                .get(agent_id)
                .map_err(backend)?
                .map(|value| value.value().to_vec());
            match existing {
                Some(bytes) => {
                    let record: Record = serde_json::from_slice(&bytes)
                        .map_err(|error| StoreError(error.to_string()))?;
                    if !crate_equal(&record.pubkey, pubkey) {
                        return Err(StoreError(
                            "identity: agent id already bound to another key".to_string(),
                        ));
                    }
                    Ok(())
                }
                None => {
                    let record = Record {
                        pubkey: pubkey.to_vec(),
                        revoked: false,
                        registered_at: now_ms(),
                        channel_hash: None,
                    };
                    let encoded = serde_json::to_vec(&record)
                        .map_err(|error| StoreError(error.to_string()))?;
                    table
                        .insert(agent_id, encoded.as_slice())
                        .map_err(backend)?;
                    drop(table);
                    let mut index = txn.open_table(PUBKEYS).map_err(backend)?;
                    index.insert(pubkey, agent_id).map_err(backend)?;
                    Ok(())
                }
            }
        };
        txn.commit().map_err(backend)?;
        outcome
    }

    pub fn lookup(&self, agent_id: &str) -> Option<Identity> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(IDENTITIES).ok()?;
        let value = table
            .get(agent_id)
            .ok()?
            .map(|value| value.value().to_vec())?;
        let record: Record = serde_json::from_slice(&value).ok()?;
        Some(Identity {
            agent: agent_id.to_string(),
            pubkey: record.pubkey,
            revoked: record.revoked,
            registered_at: record.registered_at,
            channel_hash: record.channel_hash,
        })
    }

    /// The reverse lookup the handshake uses: who owns this static key?
    pub fn by_pubkey(&self, pubkey: &[u8]) -> Option<Identity> {
        let txn = self.db.begin_read().ok()?;
        let index = txn.open_table(PUBKEYS).ok()?;
        let agent = index
            .get(pubkey)
            .ok()?
            .map(|value| value.value().to_string())?;
        self.lookup(&agent)
    }

    pub fn revoke(&self, agent_id: &str) -> bool {
        let txn = match self.db.begin_write() {
            Ok(txn) => txn,
            Err(_) => return false,
        };
        let changed = {
            let Ok(mut table) = txn.open_table(IDENTITIES) else {
                return false;
            };
            let existing = table
                .get(agent_id)
                .ok()
                .flatten()
                .map(|value| value.value().to_vec());
            match existing.and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok()) {
                Some(mut record) => {
                    if record.revoked {
                        false
                    } else {
                        record.revoked = true;
                        match serde_json::to_vec(&record) {
                            Ok(encoded) => {
                                let _ = table.insert(agent_id, encoded.as_slice());
                                true
                            }
                            Err(_) => false,
                        }
                    }
                }
                None => false,
            }
        };
        let _ = txn.commit();
        changed
    }

    /// Deletes the identity and its reverse index (uninstall). A later
    /// enrollment can bind the same id to a fresh key.
    pub fn remove(&self, agent_id: &str) -> bool {
        let Ok(txn) = self.db.begin_write() else {
            return false;
        };
        let pubkey = {
            let Ok(table) = txn.open_table(IDENTITIES) else {
                return false;
            };
            let existing = table
                .get(agent_id)
                .ok()
                .flatten()
                .map(|value| value.value().to_vec());
            match existing.and_then(|bytes| serde_json::from_slice::<Record>(&bytes).ok()) {
                Some(record) => record.pubkey,
                None => return false,
            }
        };
        if let Ok(mut index) = txn.open_table(PUBKEYS) {
            let _ = index.remove(pubkey.as_slice());
        }
        let removed = {
            let Ok(mut table) = txn.open_table(IDENTITIES) else {
                return false;
            };
            let existed = table.remove(agent_id).ok().flatten().is_some();
            existed
        };
        let _ = txn.commit();
        removed
    }

    /// Stores the hash of a freshly minted per-agent bearer. Only the hash
    /// is kept, exactly like session tokens.
    pub fn set_channel_token(&self, agent_id: &str, token: &str) -> Result<(), StoreError> {
        let hash = blake3::hash(token.as_bytes()).as_bytes().to_vec();
        let txn = self.db.begin_write().map_err(backend)?;
        let outcome = {
            let mut table = txn.open_table(IDENTITIES).map_err(backend)?;
            let existing = table
                .get(agent_id)
                .map_err(backend)?
                .map(|value| value.value().to_vec());
            let Some(bytes) = existing else {
                return Err(StoreError("identity: unknown agent".to_string()));
            };
            let mut record: Record =
                serde_json::from_slice(&bytes).map_err(|error| StoreError(error.to_string()))?;
            record.channel_hash = Some(hash);
            let encoded =
                serde_json::to_vec(&record).map_err(|error| StoreError(error.to_string()))?;
            table
                .insert(agent_id, encoded.as_slice())
                .map_err(backend)?;
            Ok(())
        };
        txn.commit().map_err(backend)?;
        outcome
    }

    /// Constant-time check of a per-agent bearer.
    pub fn verify_channel_token(&self, agent_id: &str, token: &str) -> bool {
        let Some(identity) = self.lookup(agent_id) else {
            return false;
        };
        let Some(expected) = identity.channel_hash else {
            return false;
        };
        let actual = blake3::hash(token.as_bytes());
        c2_noise::constant_time_eq(&expected, actual.as_bytes())
    }

    pub fn is_revoked(&self, agent_id: &str) -> bool {
        self.lookup(agent_id)
            .map(|row| row.revoked)
            .unwrap_or(false)
    }

    pub fn list(&self) -> Vec<Identity> {
        let Ok(txn) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(table) = txn.open_table(IDENTITIES) else {
            return Vec::new();
        };
        let Ok(rows) = table.iter() else {
            return Vec::new();
        };
        let mut out: Vec<Identity> = rows
            .flatten()
            .filter_map(|(key, value)| {
                let record: Record = serde_json::from_slice(value.value()).ok()?;
                Some(Identity {
                    agent: key.value().to_string(),
                    pubkey: record.pubkey,
                    revoked: record.revoked,
                    registered_at: record.registered_at,
                    channel_hash: record.channel_hash,
                })
            })
            .collect();
        out.sort_by(|left, right| left.agent.cmp(&right.agent));
        out
    }
}

/// Public keys are not secret, but they are compared in an authentication
/// path, so keep it branch-free.
fn crate_equal(left: &[u8], right: &[u8]) -> bool {
    c2_noise::constant_time_eq(left, right)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "c2-identity-{}-{}-{seq}.redb",
            std::process::id(),
            now_ms()
        ))
    }

    #[test]
    fn register_lookup_and_revoke_persist() {
        let path = temp_db();
        {
            let store = Identities::open(&path).expect("open");
            store.register("a1", b"key-one").expect("register");
            assert_eq!(store.lookup("a1").expect("row").pubkey, b"key-one");
            assert_eq!(store.by_pubkey(b"key-one").expect("rev").agent, "a1");
            assert!(!store.is_revoked("a1"));
            assert!(store.revoke("a1"));
            assert!(!store.revoke("a1"), "already revoked");
        }
        {
            let store = Identities::open(&path).expect("reopen");
            assert!(store.is_revoked("a1"));
            assert_eq!(store.list().len(), 1);
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rebinding_to_another_key_is_refused() {
        let path = temp_db();
        let store = Identities::open(&path).expect("open");
        store.register("a1", b"key-one").expect("register");
        assert!(store.register("a1", b"key-two").is_err());
        store.register("a1", b"key-one").expect("same key is fine");
        assert!(store.register("", b"key").is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn channel_tokens_are_per_agent_and_constant_time_checked() {
        let path = temp_db();
        let store = Identities::open(&path).expect("open");
        store.register("a1", b"key-one").expect("register");
        store.register("a2", b"key-two").expect("register");
        store.set_channel_token("a1", "token-a").expect("set");
        store.set_channel_token("a2", "token-b").expect("set");
        assert!(store.verify_channel_token("a1", "token-a"));
        assert!(store.verify_channel_token("a2", "token-b"));
        assert!(!store.verify_channel_token("a1", "token-b"));
        assert!(!store.verify_channel_token("a3", "token-a"));
        // rotation invalidates the old bearer
        store.set_channel_token("a1", "token-a2").expect("rotate");
        assert!(!store.verify_channel_token("a1", "token-a"));
        assert!(store.verify_channel_token("a1", "token-a2"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn remove_frees_the_id_for_a_new_key() {
        let path = temp_db();
        let store = Identities::open(&path).expect("open");
        store.register("a1", b"key-one").expect("register");
        assert!(store.remove("a1"));
        assert!(!store.remove("a1"));
        assert!(store.by_pubkey(b"key-one").is_none());
        store
            .register("a1", b"key-two")
            .expect("rebind after remove");
        assert_eq!(store.lookup("a1").expect("row").pubkey, b"key-two");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn only_agents_with_an_identity_are_found() {
        let path = temp_db();
        let store = Identities::open(&path).expect("open");
        assert!(store.by_pubkey(b"nobody").is_none());
        assert!(store.lookup("nobody").is_none());
        let _ = std::fs::remove_file(path);
    }
}
