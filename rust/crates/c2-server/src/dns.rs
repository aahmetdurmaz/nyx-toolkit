//! DNS TXT tunnel ingress.
//!
//! Two layers keep this channel from revealing the agent:
//!
//! * the wire carries an opaque, randomly generated routing label instead of
//!   the agent id, and the suffix is configurable;
//! * every frame (task, result, control, hello) is sealed with that agent's
//!   transport key — XChaCha20-Poly1305 with a fresh nonce — before it is
//!   split into base32 chunks. An on-path observer sees random-looking
//!   labels and ciphertext, nothing else.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use c2_dns::{build_response, parse_poll_name, parse_query, parse_send_name};
use c2_registry::{Agent, Transport};
use c2_transport::split_frame;
use serde_json::Value;
use tokio::net::UdpSocket;

use crate::provision::DnsRoute;
use crate::AppState;

const MAX_FRAME_CHUNKS: usize = 128;
const POLL_BATCH: usize = 5;
const TXT_CHUNK: usize = 150;

type InboundMap = HashMap<(String, String), (usize, Vec<Option<Vec<u8>>>)>;

#[derive(Default)]
struct Shared {
    outbound: Mutex<HashMap<String, VecDeque<String>>>,
    inbound: Mutex<InboundMap>,
    next_frame: AtomicU64,
}

fn route_frame(state: &AppState, agent: &str, value: &Value) {
    match value.get("type").and_then(Value::as_str) {
        Some("hello") => {
            if !state.hello_token_ok(
                agent,
                value.get("token").and_then(Value::as_str).unwrap_or(""),
            ) {
                return;
            }
            let tags = value
                .get("tags")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let tags = state.effective_tags(agent, tags);
            state.registry.upsert_agent(Agent {
                id: agent.to_string(),
                host: value
                    .get("host")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                user: value
                    .get("user")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                os: value
                    .get("os")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                tags,
                transport: Transport::Dns,
                last_seen: 0,
                last_beacon: 0,
                connected: false,
            });
            state.registry.set_transport(agent, Transport::Dns);
            state.register_messages(agent);
        }
        Some("done") => {
            let Some(task) = value.get("task").and_then(Value::as_u64) else {
                return;
            };
            let state_name = value
                .get("state")
                .and_then(Value::as_str)
                .and_then(c2_registry::TaskState::parse)
                .filter(|state| {
                    matches!(
                        state,
                        c2_registry::TaskState::Done
                            | c2_registry::TaskState::Error
                            | c2_registry::TaskState::Timeout
                    )
                })
                .unwrap_or(c2_registry::TaskState::Done);
            let exit_code = value.get("exitCode").and_then(Value::as_i64);
            let output = value.get("output").and_then(Value::as_str).unwrap_or("");
            state
                .registry
                .finish_task(task, state_name, exit_code, output);
        }
        Some("ack") => {
            state.ack_message(agent, value);
        }
        _ => {
            crate::downloads::route_frame(state, agent, value);
        }
    }
    state.registry.touch_agent(agent);
}

fn accept_fragment(
    shared: &Shared,
    state: &AppState,
    fragment: c2_dns::SendFragment,
    route: Option<&DnsRoute>,
) {
    let mut inbound = shared.inbound.lock().expect("dns inbound");
    let key = (fragment.agent.clone(), fragment.frame_id.clone());
    if fragment.total == 0 || fragment.total > MAX_FRAME_CHUNKS {
        inbound.remove(&key);
        return;
    }
    let entry = inbound
        .entry(key.clone())
        .or_insert_with(|| (fragment.total, vec![None; fragment.total]));
    if entry.0 != fragment.total {
        entry.0 = fragment.total;
        entry.1 = vec![None; fragment.total];
    }
    if let Some(slot) = entry.1.get_mut(fragment.seq) {
        *slot = Some(fragment.chunk);
    }
    if entry.1.iter().any(Option::is_none) {
        return;
    }
    let parts = std::mem::take(&mut entry.1);
    inbound.remove(&key);
    drop(inbound);

    let mut sealed = Vec::new();
    for bytes in parts.into_iter().flatten() {
        sealed.extend_from_slice(&bytes);
    }
    let (agent, payload) = match route {
        Some(route) => match c2_protocol::seal::open(&route.key, &sealed) {
            Some(plain) => (route.agent.clone(), plain),
            None => {
                tracing::debug!(label = %route.label, "dns frame failed to open");
                return;
            }
        },
        // Direct-mode agents (no provisioning) still speak plain frames.
        None => (fragment.agent.clone(), sealed),
    };
    if let Ok(value) = serde_json::from_slice::<Value>(&payload) {
        route_frame(state, &agent, &value);
    }
}

pub async fn start(state: Arc<AppState>, bind: &str, port: u16) -> std::io::Result<u16> {
    let socket = Arc::new(UdpSocket::bind((bind, port)).await?);
    let local_port = socket.local_addr()?.port();
    let shared = Arc::new(Shared::default());

    {
        let registry = state.registry.clone();
        let pump = shared.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let mut work = registry.subscribe_work();
            while let Ok(agent) = work.recv().await {
                let is_dns = registry
                    .get_agent(&agent)
                    .map(|value| value.transport == Transport::Dns)
                    .unwrap_or(false);
                if !is_dns {
                    continue;
                }
                let route = state.dns_route_by_agent(&agent);
                let mut frames: Vec<String> = Vec::new();
                while let Some(task) = registry.take(&agent) {
                    frames.push(
                        serde_json::json!({ "type": "task", "id": task.id, "cmd": task.cmd })
                            .to_string(),
                    );
                }
                frames.extend(registry.take_control(&agent));
                frames.extend(state.message_frames(&agent, 16));
                let mut queue = pump.outbound.lock().expect("dns outbound");
                let entry = queue.entry(agent.clone()).or_default();
                for frame in frames {
                    let bytes = match &route {
                        Some(route) => c2_protocol::seal::seal(&route.key, frame.as_bytes()),
                        None => frame.into_bytes(),
                    };
                    if bytes.is_empty() {
                        continue;
                    }
                    let id = format!(
                        "{:08x}",
                        pump.next_frame.fetch_add(1, Ordering::SeqCst) as u32
                    );
                    for line in split_frame(&id, &bytes, TXT_CHUNK) {
                        entry.push_back(line);
                    }
                }
            }
        });
    }

    tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        loop {
            let (size, peer) = match socket.recv_from(&mut buffer).await {
                Ok(value) => value,
                Err(_) => continue,
            };
            let allowed = {
                state
                    .access
                    .lock()
                    .expect("access")
                    .network_allows_addr(peer)
            };
            if !allowed {
                tracing::debug!(ip = %peer.ip(), "dns packet refused by firewall");
                continue;
            }
            let Some(query) = parse_query(&buffer[..size]) else {
                continue;
            };
            let suffix = state
                .dns_suffix
                .lock()
                .map(|value| value.clone())
                .unwrap_or_else(|_| c2_dns::DEFAULT_SUFFIX.to_string());
            if let Some(fragment) = parse_send_name(&query.name, &suffix) {
                let route = state.dns_route_by_label(&fragment.agent);
                accept_fragment(&shared, &state, fragment, route.as_ref());
                let reply = build_response(query.id, &query.name, &["ok"]);
                let _ = socket.send_to(&reply, peer).await;
                continue;
            }
            if let Some(label) = parse_poll_name(&query.name, &suffix) {
                let agent = state
                    .dns_route_by_label(&label)
                    .map(|route| route.agent)
                    .unwrap_or_else(|| label.clone());
                state.registry.touch_agent(&agent);
                let mut lines = Vec::new();
                {
                    let mut outbound = shared.outbound.lock().expect("dns outbound");
                    if let Some(queue) = outbound.get_mut(&agent) {
                        while lines.len() < POLL_BATCH {
                            match queue.pop_front() {
                                Some(line) => lines.push(line),
                                None => break,
                            }
                        }
                    }
                }
                let texts: Vec<&str> = lines.iter().map(String::as_str).collect();
                let reply = build_response(query.id, &query.name, &texts);
                let _ = socket.send_to(&reply, peer).await;
                continue;
            }
            let reply = build_response(query.id, &query.name, &[]);
            let _ = socket.send_to(&reply, peer).await;
        }
    });

    Ok(local_port)
}
