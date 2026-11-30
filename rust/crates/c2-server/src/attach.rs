//! Ephemeral websocket attach.
//!
//! Poll agents are the default, but the operator may want a live terminal for
//! one of them. Attaching asks that agent to upgrade over the existing
//! `reconfigure` frame; detaching (or the TTL) sends it back to poll. The
//! provisioning record is never rewritten, so a deliberate `ws` choice
//! survives and a crashed server cannot strand an agent on a socket.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c2_registry::Transport;
use serde_json::{json, Value};

use crate::AppState;

/// One active attach, shared by every admin watching the same agent.
#[derive(Debug, Clone)]
pub struct Entry {
    pub refs: usize,
    pub started_ms: u64,
    pub last_ms: u64,
    /// Transport to return to when the last admin leaves.
    pub baseline: String,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The transport the provisioning record asks for, if there is one.
fn provisioned_transport(state: &AppState, agent: &str) -> Option<String> {
    state.provision.get(agent).map(|row| row.transport)
}

/// Builds a reconfigure frame for `transport` without touching the provision
/// record. The stored config already carries the endpoints the agent must
/// reach; a direct-mode agent (no record) gets one derived from the address it
/// polled from.
pub fn transport_frame(state: &AppState, agent: &str, transport: &str) -> Option<Value> {
    let config = if let Some(mut config) = state
        .provision
        .get(agent)
        .and_then(|row| row.config)
    {
        config["transport"] = json!(transport);
        config
    } else {
        let ip = state
            .agent_ips
            .lock()
            .ok()?
            .get(agent)
            .cloned()?;
        let port = state.http_port.load(Ordering::SeqCst);
        if port == 0 {
            return None;
        }
        json!({
            "transport": transport,
            "httpUrl": format!("http://{ip}:{port}"),
            "wsUrl": format!("ws://{ip}:{port}"),
        })
    };
    Some(json!({
        "type": c2_protocol::msg::RECONFIGURE,
        "transport": transport,
        "config": config,
    }))
}

fn push_transport(state: &AppState, agent: &str, transport: &str) {
    if let Some(frame) = transport_frame(state, agent, transport) {
        state.registry.enqueue_control(agent, frame.to_string());
    }
}

/// Asks the agent to open a websocket. `Ok(true)` means it already has one, or
/// that its baseline (`ws`, `dns`, `mail`) leaves nothing to upgrade. Every
/// admin that asks is counted, so the last detach is the one that downgrades.
pub fn begin(state: &Arc<AppState>, agent: &str) -> Result<bool, String> {
    let Some(viewed) = state.registry.get_agent(agent) else {
        return Err("unknown-agent".to_string());
    };
    // Direct-mode agents have no record; the transport they run is the
    // baseline. A deliberate ws provision needs no upgrade; dns/mail keep
    // their line console instead of silently changing transport.
    let target = provisioned_transport(state, agent)
        .unwrap_or_else(|| viewed.transport.as_str().to_string());
    if target != "poll" {
        return Ok(true);
    }
    let already = state.is_connected(agent) || viewed.transport == Transport::Ws;
    let now = now_ms();
    {
        let mut attaches = state.attaches.lock().expect("attaches");
        if let Some(entry) = attaches.get_mut(agent) {
            entry.refs += 1;
            entry.last_ms = now;
            return Ok(already);
        }
    }
    if already {
        // The upgrade finished before this admin arrived: count the ref so a
        // detach by the first admin does not drop the second one.
        state.attaches.lock().expect("attaches").insert(
            agent.to_string(),
            Entry {
                refs: 1,
                started_ms: now,
                last_ms: now,
                baseline: target,
            },
        );
        return Ok(true);
    }
    let frame =
        transport_frame(state, agent, "ws").ok_or_else(|| "agent-not-provisioned".to_string())?;
    state.attaches.lock().expect("attaches").insert(
        agent.to_string(),
        Entry {
            refs: 1,
            started_ms: now,
            last_ms: now,
            baseline: target,
        },
    );
    tracing::info!(agent = %agent, "attach requested (poll -> ws)");
    state.registry.enqueue_control(agent, frame.to_string());
    Ok(false)
}

/// Refreshes the idle clock while the operator or the shell is active.
pub fn touch(state: &AppState, agent: &str) {
    let now = now_ms();
    if let Some(entry) = state.attaches.lock().expect("attaches").get_mut(agent) {
        entry.last_ms = now;
    }
}

/// One admin left. Only the last one drops the agent back to its baseline.
pub fn leave(state: &Arc<AppState>, agent: &str) {
    let downgrade = {
        let mut attaches = state.attaches.lock().expect("attaches");
        match attaches.get_mut(agent) {
            Some(entry) if entry.refs > 1 => {
                entry.refs -= 1;
                None
            }
            Some(_) => attaches.remove(agent).map(|entry| entry.baseline),
            None => None,
        }
    };
    if let Some(target) = downgrade {
        tracing::info!(agent = %agent, transport = %target, "attach closed");
        push_transport(state, agent, &target);
    }
}

/// Drops attaches whose idle or absolute lifetime has run out.
pub fn sweep(state: &Arc<AppState>, now: u64) {
    let settings = state.poll.lock().expect("poll settings").clone();
    let expired: Vec<(String, String)> = {
        let attaches = state.attaches.lock().expect("attaches");
        attaches
            .iter()
            .filter(|(_, entry)| {
                now.saturating_sub(entry.last_ms) > settings.attach_ttl_secs * 1_000
                    || now.saturating_sub(entry.started_ms) > settings.attach_max_secs * 1_000
            })
            .map(|(agent, entry)| (agent.clone(), entry.baseline.clone()))
            .collect()
    };
    for (agent, target) in expired {
        state.attaches.lock().expect("attaches").remove(&agent);
        tracing::info!(agent = %agent, transport = %target, "attach expired");
        push_transport(state, &agent, &target);
    }
}

/// Waits for the agent to appear on its websocket.
pub async fn wait_connected(state: &Arc<AppState>, agent: &str, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if state.is_connected(agent) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A websocket hello from an agent whose baseline is not `ws` means the socket
/// is a leftover from a crashed server (or a finished attach): send it back.
/// Direct-mode agents (no record) keep whatever transport they were started
/// with.
pub fn reconcile(state: &Arc<AppState>, agent: &str) {
    if state.attaches.lock().expect("attaches").contains_key(agent) {
        return;
    }
    let Some(target) = provisioned_transport(state, agent) else {
        return;
    };
    if target == "ws" {
        return;
    }
    if state.is_connected(agent) {
        tracing::info!(agent = %agent, transport = %target, "reconciling stray ws back to the baseline");
        push_transport(state, agent, &target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use c2_registry::{Agent, Transport};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("c2-attach-{tag}-{}-{stamp}", std::process::id()))
    }

    fn test_state(tag: &str) -> Arc<AppState> {
        let dir = temp_dir(tag);
        std::fs::create_dir_all(&dir).expect("dir");
        let state = Arc::new(AppState::with_downloads(
            "fleet".to_string(),
            Arc::new(crate::admin_auth::AuthorizedKeys::empty()),
            dir.join("downloads"),
            dir.join("c2.db"),
            crate::StorePaths {
                sessions: dir.join("sessions.redb"),
                identities: dir.join("identities.redb"),
                noise_key: dir.join("server.key"),
            },
            "test",
        ));
        state.http_port.store(8080, Ordering::SeqCst);
        state
    }

    fn agent(id: &str, transport: Transport) -> Agent {
        Agent {
            id: id.to_string(),
            host: "h".into(),
            user: "u".into(),
            os: "linux".into(),
            tags: Vec::new(),
            transport,
            last_seen: 0,
            last_beacon: 0,
            connected: transport == Transport::Ws,
        }
    }

    fn provision_poll(state: &AppState, id: &str) {
        state
            .provision
            .save_config(
                id,
                "poll",
                &serde_json::json!({
                    "transport": "poll",
                    "httpUrl": "http://10.0.0.5:8080",
                    "wsUrl": "ws://10.0.0.5:8080",
                }),
            )
            .expect("save");
    }

    fn control_has(state: &AppState, id: &str, needle: &str) -> bool {
        state
            .registry
            .collect_work(id)
            .control
            .iter()
            .any(|frame| frame.contains(needle))
    }

    #[test]
    fn begin_upgrades_and_leave_restores_the_baseline() {
        let state = test_state("begin");
        assert_eq!(begin(&state, "ghost").unwrap_err(), "unknown-agent");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        provision_poll(&state, "a1");

        assert!(!begin(&state, "a1").expect("begin"));
        assert!(control_has(&state, "a1", "\"transport\":\"ws\""));

        // A second admin shares the upgrade: no second frame, refs go up.
        assert!(!begin(&state, "a1").expect("begin"));
        assert!(!control_has(&state, "a1", "\"transport\":\"ws\""));

        leave(&state, "a1");
        assert!(!control_has(&state, "a1", "\"transport\":\"poll\""));
        leave(&state, "a1");
        assert!(control_has(&state, "a1", "\"transport\":\"poll\""));
        assert!(state.attaches.lock().expect("attaches").get("a1").is_none());
    }

    #[test]
    fn sweep_detaches_stale_entries_only() {
        let state = test_state("sweep");
        for id in ["a1", "a2"] {
            state.registry.upsert_agent(agent(id, Transport::Poll));
            provision_poll(&state, id);
            begin(&state, id).expect("begin");
        }
        let now = now_ms();
        {
            let mut attaches = state.attaches.lock().expect("attaches");
            // a1 has been idle past the TTL; a2 is fresh.
            attaches.get_mut("a1").expect("a1").last_ms = now.saturating_sub(400_000);
            attaches.get_mut("a2").expect("a2").last_ms = now;
        }
        sweep(&state, now);
        assert!(state.attaches.lock().expect("attaches").get("a1").is_none());
        assert!(state.attaches.lock().expect("attaches").get("a2").is_some());
        assert!(control_has(&state, "a1", "\"transport\":\"poll\""));
    }

    #[test]
    fn reconcile_returns_a_bare_ws_agent_to_poll() {
        let state = test_state("reconcile");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        provision_poll(&state, "a1");
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        state
            .sockets
            .lock()
            .expect("sockets")
            .insert("a1".to_string(), crate::SocketEntry { conn_id: 1, tx });

        reconcile(&state, "a1");
        assert!(control_has(&state, "a1", "\"transport\":\"poll\""));

        // While an attach is active the same hello must not be downgraded.
        let state = test_state("reconcile-active");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        provision_poll(&state, "a1");
        begin(&state, "a1").expect("begin");
        assert!(!control_has(&state, "a1", "\"transport\":\"poll\""));
    }

    #[test]
    fn transport_frame_falls_back_to_the_peer_address() {
        let state = test_state("frame");
        state
            .agent_ips
            .lock()
            .expect("ips")
            .insert("a1".to_string(), "10.0.0.9".to_string());
        let frame = transport_frame(&state, "a1", "ws").expect("frame");
        assert_eq!(frame["config"]["wsUrl"], "ws://10.0.0.9:8080");
        assert_eq!(frame["config"]["transport"], "ws");
    }
}
