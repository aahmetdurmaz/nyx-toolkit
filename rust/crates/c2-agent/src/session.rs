//! The agent's check-in state: the id the server assigned and the session
//! token it must present next time. The enrollment token is never written
//! here — it only ever lives in the process that was started with it.

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentState {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    /// Per-agent data-channel bearer issued at check-in.
    #[serde(default)]
    pub token: Option<String>,
}

pub fn load(path: &Path) -> AgentState {
    let Ok(text) = std::fs::read_to_string(path) else {
        return AgentState::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

pub fn save(path: &Path, state: &AgentState) {
    if state.id.is_none() && state.session.is_none() && state.token.is_none() {
        return;
    }
    let Ok(text) = serde_json::to_string(state) else {
        return;
    };
    let temporary = path.with_extension("tmp");
    if std::fs::write(&temporary, text.as_bytes()).is_err() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600));
    }
    let _ = std::fs::rename(&temporary, path);
}
