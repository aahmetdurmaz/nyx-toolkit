










pub mod identity;
pub mod session;
pub mod snowflake;

pub use identity::{Identities, Identity};
pub use session::{compose_agent_id, hash, token_for, Session, Sessions};
pub use snowflake::Snowflake;

use std::fmt;
use std::time::Duration;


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



pub trait SessionStore {
    
    fn insert(&self, token_hash: &str, agent_id: &str, ttl: Duration) -> Result<(), StoreError>;
    
    fn validate(&self, token: &str) -> Option<String>;
    
    fn revoke(&self, agent_id: &str) -> usize;
    
    fn load_on_start(&self) -> Result<usize, StoreError>;
}


pub trait IdentityStore {
    fn register(&self, agent_id: &str, pubkey: &[u8]) -> Result<(), StoreError>;
    fn lookup(&self, agent_id: &str) -> Option<Identity>;
    fn by_pubkey(&self, pubkey: &[u8]) -> Option<Identity>;
    fn revoke(&self, agent_id: &str) -> bool;
    fn is_revoked(&self, agent_id: &str) -> bool;
}

impl SessionStore for Sessions {
    fn insert(&self, token_hash: &str, agent_id: &str, ttl: Duration) -> Result<(), StoreError> {
        self.insert_hashed(token_hash, agent_id, "", ttl).map_err(StoreError::from)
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