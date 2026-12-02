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
    /// A forward holds this attach: the idle TTL does not apply and the
    /// operator console cannot pull the agent off the websocket while a
    /// stream is live.
    pub pinned: bool,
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
    // A direct-mode agent (no provisioning record) knows its own startup
    // config; the server never saw those endpoints, so it names the baseline
    // and lets the agent re-apply what it was started with.
    if transport == "baseline" {
        return Some(json!({
            "type": c2_protocol::msg::RECONFIGURE,
            "transport": "baseline",
        }));
    }
    let config = if let Some(mut config) = state.provision.get(agent).and_then(|row| row.config) {
        config["transport"] = json!(transport);
        config
    } else {
        let ip = state.agent_ips.lock().ok()?.get(agent).cloned()?;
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
    let already = state.is_connected(agent) || viewed.transport == Transport::Ws;
    let now = now_ms();
    {
        // Count an existing entry first. A forward pins it, and a PTY attach
        // whose own baseline needs no upgrade must still hold a matching
        // reference so its later `leave` cannot drop the forward's pin.
        let mut attaches = state.attaches.lock().expect("attaches");
        if let Some(entry) = attaches.get_mut(agent) {
            entry.refs += 1;
            entry.last_ms = now;
            return Ok(already);
        }
    }
    if target != "poll" {
        return Ok(true);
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
                pinned: false,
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
            pinned: false,
        },
    );
    tracing::info!(agent = %agent, "attach requested (poll -> ws)");
    state.registry.enqueue_control(agent, frame.to_string());
    Ok(false)
}

/// Pins an attach for a forward. Unlike `begin`, a `dns`/`mail` baseline is
/// upgraded too: forward data only flows over the websocket. The provisioning
/// record is never rewritten, so the upgrade lasts exactly as long as the
/// forwards do. `Ok(true)` means the socket is already up.
pub fn begin_forward(state: &Arc<AppState>, agent: &str) -> Result<bool, String> {
    let Some(viewed) = state.registry.get_agent(agent) else {
        return Err("unknown-agent".to_string());
    };
    // A forward returns the agent to the transport it was provisioned (or
    // started) with once the last one stops.
    let baseline = provisioned_transport(state, agent)
        .unwrap_or_else(|| viewed.transport.as_str().to_string());
    let already = state.is_connected(agent) || viewed.transport == Transport::Ws;
    let now = now_ms();
    {
        let mut attaches = state.attaches.lock().expect("attaches");
        if let Some(entry) = attaches.get_mut(agent) {
            // Another admin or forward already holds the entry (and possibly
            // already queued the upgrade): share it and pin it.
            entry.refs += 1;
            entry.last_ms = now;
            entry.pinned = true;
            return Ok(already);
        }
    }
    let frame = if baseline == "ws" {
        None
    } else {
        Some(
            transport_frame(state, agent, "ws")
                .ok_or_else(|| "agent-not-provisioned".to_string())?,
        )
    };
    state.attaches.lock().expect("attaches").insert(
        agent.to_string(),
        Entry {
            refs: 1,
            started_ms: now,
            last_ms: now,
            baseline: baseline.clone(),
            pinned: true,
        },
    );
    if let Some(frame) = frame {
        tracing::info!(agent = %agent, baseline = %baseline, "forward attach pinned (-> ws)");
        state.registry.enqueue_control(agent, frame.to_string());
    } else {
        tracing::info!(agent = %agent, baseline = %baseline, "forward attach pinned");
    }
    Ok(already)
}

/// Refreshes the idle clock while the operator or the shell is active.
pub fn touch(state: &AppState, agent: &str) {
    let now = now_ms();
    if let Some(entry) = state.attaches.lock().expect("attaches").get_mut(agent) {
        entry.last_ms = now;
    }
}

/// One admin or forward left. Only the last reference drops the agent back to
/// its baseline.
pub fn leave(state: &AppState, agent: &str) {
    let closed = {
        let mut attaches = state.attaches.lock().expect("attaches");
        match attaches.get_mut(agent) {
            Some(entry) if entry.refs > 1 => {
                entry.refs -= 1;
                None
            }
            Some(_) => attaches.remove(agent),
            None => None,
        }
    };
    let Some(entry) = closed else {
        return;
    };
    if entry.baseline == "ws" && state.is_connected(agent) {
        // The agent already runs the transport it would be told to use; a
        // reconfigure here would needlessly bounce its websocket.
        tracing::debug!(agent = %agent, "attach closed; websocket stays");
        return;
    }
    tracing::info!(agent = %agent, transport = %entry.baseline, "attach closed");
    if matches!(entry.baseline.as_str(), "dns" | "mail") && state.provision.get(agent).is_none() {
        // Direct mode: the server never stored this agent's endpoints, so the
        // agent re-applies its startup config instead of a derived one.
        push_transport(state, agent, "baseline");
    } else {
        push_transport(state, agent, &entry.baseline);
    }
}

/// Drops attaches whose idle or absolute lifetime has run out.
///
/// A pinned (forward) attach ignores the idle TTL: the forward owns the
/// socket. The absolute cap still applies, but rolling the socket waits until
/// no stream is in flight, so a live transfer never breaks; the next sweep
/// retries.
pub fn sweep(state: &Arc<AppState>, now: u64) {
    let settings = state.poll.lock().expect("poll settings").clone();
    let ttl_ms = settings.attach_ttl_secs * 1_000;
    let max_ms = settings.attach_max_secs * 1_000;
    let mut expired: Vec<(String, String)> = Vec::new();
    let mut over_max: Vec<String> = Vec::new();
    {
        let attaches = state.attaches.lock().expect("attaches");
        for (agent, entry) in attaches.iter() {
            let idle = now.saturating_sub(entry.last_ms) > ttl_ms;
            let maxed = now.saturating_sub(entry.started_ms) > max_ms;
            if entry.pinned {
                if maxed {
                    over_max.push(agent.clone());
                }
            } else if idle || maxed {
                expired.push((agent.clone(), entry.baseline.clone()));
            }
        }
    }
    for (agent, target) in expired {
        state.attaches.lock().expect("attaches").remove(&agent);
        tracing::info!(agent = %agent, transport = %target, "attach expired");
        push_transport(state, &agent, &target);
    }
    for agent in over_max {
        if crate::port_forward::active_streams(state, &agent) > 0 {
            // Never break a live transfer; the next sweep tries again.
            continue;
        }
        let renewed = {
            let mut attaches = state.attaches.lock().expect("attaches");
            match attaches.get_mut(&agent) {
                Some(entry) if entry.pinned => {
                    entry.started_ms = now;
                    entry.last_ms = now;
                    true
                }
                _ => false,
            }
        };
        if renewed {
            tracing::info!(agent = %agent, "pinned attach rolled at its maximum lifetime");
            push_transport(state, &agent, "ws");
        }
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
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use tokio::sync::mpsc;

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

    fn provision_transport(state: &AppState, id: &str, transport: &str) {
        state
            .provision
            .save_config(
                id,
                transport,
                &serde_json::json!({
                    "transport": transport,
                    "httpUrl": "http://10.0.0.5:8080",
                    "wsUrl": "ws://10.0.0.5:8080",
                }),
            )
            .expect("save");
    }

    fn provision_poll(state: &AppState, id: &str) {
        provision_transport(state, id, "poll");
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
    fn begin_forward_upgrades_a_dns_agent_to_ws() {
        let state = test_state("fwd-dns");
        state.registry.upsert_agent(agent("a1", Transport::Dns));
        provision_transport(&state, "a1", "dns");

        assert!(!begin_forward(&state, "a1").expect("begin_forward"));
        assert!(control_has(&state, "a1", "\"transport\":\"ws\""));
        // The upgrade is temporary: the provisioning record keeps its dns
        // transport so a stop returns the agent to it.
        assert_eq!(state.provision.get("a1").expect("record").transport, "dns");
    }

    #[test]
    fn leaving_the_last_forward_restores_dns() {
        let state = test_state("fwd-dns-restore");
        state.registry.upsert_agent(agent("a1", Transport::Dns));
        provision_transport(&state, "a1", "dns");

        begin_forward(&state, "a1").expect("begin_forward");
        leave(&state, "a1");
        assert!(control_has(&state, "a1", "\"transport\":\"dns\""));
        assert!(state.attaches.lock().expect("attaches").get("a1").is_none());
    }

    #[test]
    fn pinned_attach_is_not_swept_while_idle() {
        let state = test_state("fwd-idle");
        state.registry.upsert_agent(agent("a1", Transport::Dns));
        provision_transport(&state, "a1", "dns");
        begin_forward(&state, "a1").expect("begin_forward");

        let now = now_ms();
        {
            let mut attaches = state.attaches.lock().expect("attaches");
            attaches.get_mut("a1").expect("pinned").last_ms = now.saturating_sub(400_000);
        }
        sweep(&state, now);
        assert!(
            state.attaches.lock().expect("attaches").get("a1").is_some(),
            "the idle sweep dropped a pinned attach"
        );
        // And it never queued a downgrade behind the forward's back.
        assert!(!control_has(&state, "a1", "\"transport\":\"dns\""));
    }

    #[tokio::test]
    async fn pinned_attach_defers_the_max_lifetime_while_streams_are_active() {
        let state = test_state("fwd-max");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        provision_poll(&state, "a1");
        // A fake websocket keeps the bridge from waiting on the agent.
        let (tx, _rx) = mpsc::channel(64);
        state
            .sockets
            .lock()
            .expect("sockets")
            .insert("a1".to_string(), crate::SocketEntry { conn_id: 1, tx });

        let info = crate::port_forward::start(
            &state,
            crate::port_forward::StartRequest {
                agent: "a1".to_string(),
                target_port: 9,
                listen_port: Some(0),
                target: None,
            },
        )
        .await
        .expect("forward");
        let addr: SocketAddr = info["listen"]
            .as_str()
            .expect("listen")
            .parse()
            .expect("listen addr");
        // Drain the upgrade frame queued by start().
        assert!(control_has(&state, "a1", "\"transport\":\"ws\""));

        let client = tokio::net::TcpStream::connect(addr).await.expect("client");
        for _ in 0..100 {
            if crate::port_forward::active_streams(&state, "a1") > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            crate::port_forward::active_streams(&state, "a1") > 0,
            "the bridge never registered the stream"
        );

        let now = now_ms();
        {
            let mut attaches = state.attaches.lock().expect("attaches");
            attaches.get_mut("a1").expect("pinned").started_ms = now.saturating_sub(100_000_000);
        }
        sweep(&state, now);
        assert!(
            state.attaches.lock().expect("attaches").get("a1").is_some(),
            "the maximum lifetime dropped a pinned attach with a live stream"
        );
        assert!(!control_has(&state, "a1", "\"transport\":\"ws\""));

        drop(client);
        for _ in 0..100 {
            if crate::port_forward::active_streams(&state, "a1") == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(crate::port_forward::active_streams(&state, "a1"), 0);

        sweep(&state, now);
        {
            let attaches = state.attaches.lock().expect("attaches");
            let entry = attaches.get("a1").expect("pinned entry");
            assert!(
                now.saturating_sub(entry.started_ms) < 1_000,
                "the maximum lifetime was not reset once the streams drained"
            );
        }
        assert!(control_has(&state, "a1", "\"transport\":\"ws\""));
    }

    #[test]
    fn direct_mode_dns_baseline_is_restored_with_the_baseline_frame() {
        let state = test_state("fwd-direct");
        state.registry.upsert_agent(agent("a1", Transport::Dns));
        state
            .agent_ips
            .lock()
            .expect("ips")
            .insert("a1".to_string(), "10.0.0.9".to_string());

        begin_forward(&state, "a1").expect("begin_forward");
        leave(&state, "a1");
        assert!(control_has(&state, "a1", "\"transport\":\"baseline\""));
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
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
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

    #[test]
    fn a_pty_detach_does_not_unpin_a_forward() {
        let state = test_state("pty-pin");
        state.registry.upsert_agent(agent("a1", Transport::Dns));
        state
            .provision
            .save_config(
                "a1",
                "dns",
                &serde_json::json!({
                    "transport": "dns",
                    "dnsServer": "127.0.0.1:5353",
                }),
            )
            .expect("save");

        begin_forward(&state, "a1").expect("forward pin");
        // The PTY attach needs no upgrade, but it must still hold a reference.
        begin(&state, "a1").expect("pty attach");
        leave(&state, "a1");

        let attaches = state.attaches.lock().expect("attaches");
        let entry = attaches.get("a1").expect("the forward pin was dropped");
        assert!(entry.pinned);
        assert_eq!(entry.refs, 1);
        drop(attaches);
        assert!(!control_has(&state, "a1", "\"transport\":\"dns\""));
    }
}
