//! The server's durable credential model.
//!
//! Two independent tiers:
//!
//! * **identity** — an agent's long-lived static Noise public key, stored in
//!   redb with no TTL. This is what lets an agent that has been offline for
//!   weeks re-authenticate: it still holds the private half.
//! * **session** — an ephemeral token proving "active right now". Kept in
//!   moka (hot, per-entry sliding TTL) and mirrored to redb so a restart does
//!   not invalidate the fleet.

pub mod identity;
pub mod session;
pub mod snowflake;

pub use identity::{Identities, Identity};
pub use session::{compose_agent_id, hash, token_for, Session, Sessions};
pub use snowflake::Snowflake;

use std::fmt;
use std::time::Duration;

/// Storage failures. Never carries token or key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<String> for StoreError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Hot-path session store. Implementations must hash the token before it
/// touches disk or a map key; raw tokens are never stored.
pub trait SessionStore {
    /// `token_hash` is `blake3(raw token)` in hexadecimal.
    fn insert(&self, token_hash: &str, agent_id: &str, ttl: Duration) -> Result<(), StoreError>;
    /// Returns the agent id for a live token and slides its TTL.
    fn validate(&self, token: &str) -> Option<String>;
    /// Drops every session of the agent from the cache and from disk.
    fn revoke(&self, agent_id: &str) -> usize;
    /// Reloads the non-expired rows from the durable mirror.
    fn load_on_start(&self) -> Result<usize, StoreError>;
}

/// Durable identity store: `agent_id -> static public key`.
pub trait IdentityStore {
    fn register(&self, agent_id: &str, pubkey: &[u8]) -> Result<(), StoreError>;
    fn lookup(&self, agent_id: &str) -> Option<Identity>;
    fn by_pubkey(&self, pubkey: &[u8]) -> Option<Identity>;
    fn revoke(&self, agent_id: &str) -> bool;
    fn is_revoked(&self, agent_id: &str) -> bool;
}

impl SessionStore for Sessions {
    fn insert(&self, token_hash: &str, agent_id: &str, ttl: Duration) -> Result<(), StoreError> {
        self.insert_hashed(token_hash, agent_id, "", ttl)
            .map_err(StoreError::from)
    }

    fn validate(&self, token: &str) -> Option<String> {
        let live = self.verify(token, "")?;
        self.touch(&live);
        Some(live.agent)
    }

    fn revoke(&self, agent_id: &str) -> usize {
        usize::from(self.revoke_agent(agent_id))
    }

    fn load_on_start(&self) -> Result<usize, StoreError> {
        self.restore().map_err(StoreError::from)
    }
}

impl IdentityStore for Identities {
    fn register(&self, agent_id: &str, pubkey: &[u8]) -> Result<(), StoreError> {
        Identities::register(self, agent_id, pubkey)
    }

    fn lookup(&self, agent_id: &str) -> Option<Identity> {
        Identities::lookup(self, agent_id)
    }

    fn by_pubkey(&self, pubkey: &[u8]) -> Option<Identity> {
        Identities::by_pubkey(self, pubkey)
    }

    fn revoke(&self, agent_id: &str) -> bool {
        Identities::revoke(self, agent_id)
    }

    fn is_revoked(&self, agent_id: &str) -> bool {
        Identities::is_revoked(self, agent_id)
    }
}
