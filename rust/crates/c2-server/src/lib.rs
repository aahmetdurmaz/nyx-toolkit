//! Server: HTTP long-poll + WebSocket push on one port, plus the operator CLI.

pub mod access;
pub mod admin;
pub mod admin_auth;
pub mod api;
pub mod attach;
pub mod beacon;
pub mod config;
pub mod dns;
pub mod downloads;
pub mod gateway;
pub mod logging;
pub mod mail;
pub mod mesh;
pub mod pollplan;
pub mod provision;
pub mod run;
pub mod stage;
pub mod ws;

pub use c2_identity as session;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    HeaderMap, StatusCode,
};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use c2_noise::KeyStore;
use c2_registry::{Agent, Registry, Transport};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;

pub const MAX_BODY: usize = 64 * 1024;
pub const MAX_RESULT_BODY: usize = 16 * 1024 * 1024;

pub enum Outbound {
    Text(String),
    Ping,
    Close,
}

pub struct SocketEntry {
    pub conn_id: u64,
    pub tx: mpsc::UnboundedSender<Outbound>,
}

/// One admin connection that may be attached to an agent's PTY. Output is
/// queued per connection instead of going through a lossy broadcast, so a
/// slow terminal never drops or reorders bytes.
pub struct PtyAdmin {
    pub agent: Option<String>,
    /// True while the attachment is an interactive PTY (websocket agents).
    /// Line-mode attachments (poll/dns/mail) survive a transport swap.
    pub pty_mode: bool,
    pub tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Control frames for this admin connection (e.g. "PTY closed").
    pub events: mpsc::UnboundedSender<Value>,
}

pub struct AppState {
    pub registry: Arc<Registry>,
    pub token: String,
    pub admin_keys: Arc<admin_auth::AuthorizedKeys>,
    pub sockets: Mutex<HashMap<String, SocketEntry>>,
    pub next_conn: AtomicU64,
    pub pty_admins: Mutex<HashMap<u64, PtyAdmin>>,
    pub downloads: Arc<c2_download::DownloadStore>,
    pub provision: Arc<provision::ProvisionStore>,
    /// Address each agent last reached the provisioning gateway on.
    pub agent_ips: Mutex<HashMap<String, String>>,
    /// Endpoints handed out during provisioning (set once at startup).
    pub gateway_config: Mutex<Option<gateway::GatewayConfig>>,
    /// Bearer token for the REST API / web UI (None disables both).
    pub ui_token: Mutex<Option<String>>,
    /// Durable message broker (topics, per-agent cursors, acks).
    pub broker: Arc<c2_broker::Broker>,
    /// Operator-surface allow list and the network firewall.
    pub access: Mutex<access::AccessPolicy>,
    /// Enrollment + session tokens (moka hot cache, redb persistence).
    pub sessions: Arc<c2_identity::Sessions>,
    /// `agent_id -> static Noise public key`, TTL-less.
    pub identities: Arc<c2_identity::Identities>,
    pub snowflake: Mutex<c2_identity::Snowflake>,
    /// Server static Noise keypair and the campaign bound into the prologue.
    pub noise_keys: c2_noise::StaticKeys,
    pub prologue: Vec<u8>,
    /// Default lifetimes, in seconds (set once at startup).
    pub session_ttl: AtomicU64,
    pub enroll_ttl: AtomicU64,
    /// Address and port an agent should use; shown in the generated command.
    pub public_host: Mutex<String>,
    pub gateway_port: std::sync::atomic::AtomicU16,
    /// DNS tunnel routing: opaque label -> agent + per-agent key.
    pub dns_routes: Mutex<HashMap<String, provision::DnsRoute>>,
    pub dns_suffix: Mutex<String>,
    /// This node's mesh (None when no shared key is configured).
    pub mesh: Mutex<Option<Arc<mesh::Mesh>>>,
    /// Agent binary handed to `/stage/<token>` (None = staging disabled).
    pub agent_binary: Mutex<Option<std::path::PathBuf>>,
    /// Poll pacing, filled from `[poll]` / CLI at startup.
    pub poll: Mutex<crate::config::PollSection>,
    /// Current one-second poll counter (the load valve).
    pub poll_window: Mutex<(u64, u32)>,
    /// Port agents reach; the attach upgrade derives a ws URL from it.
    pub http_port: AtomicU16,
    /// Live websocket attaches (poll agent -> ephemeral ws).
    pub attaches: Mutex<HashMap<String, attach::Entry>>,
    /// Agents whose uninstall frame is queued: purge as soon as a poll
    /// collects it, since the identity must stay valid until then.
    pub uninstalling: Mutex<HashSet<String>>,
}

/// Durable file locations owned by the server.
#[derive(Clone)]
pub struct StorePaths {
    pub sessions: std::path::PathBuf,
    pub identities: std::path::PathBuf,
    pub noise_key: std::path::PathBuf,
}

impl AppState {
    pub fn new(token: String, admin_keys: Arc<admin_auth::AuthorizedKeys>) -> Self {
        Self::with_downloads(
            token,
            admin_keys,
            std::path::PathBuf::from("downloads"),
            std::path::PathBuf::from("c2.db"),
            StorePaths {
                sessions: std::path::PathBuf::from("c2-sessions.redb"),
                identities: std::path::PathBuf::from("c2-identities.redb"),
                noise_key: std::path::PathBuf::from("c2-server.key"),
            },
            "default",
        )
    }

    pub fn with_downloads(
        token: String,
        admin_keys: Arc<admin_auth::AuthorizedKeys>,
        downloads_dir: std::path::PathBuf,
        db_path: std::path::PathBuf,
        paths: StorePaths,
        campaign: &str,
    ) -> Self {
        let provision = provision::ProvisionStore::open(&db_path)
            .unwrap_or_else(|error| panic!("provision db: {error}"));
        let sessions = c2_identity::Sessions::open(&paths.sessions, 1_000_000)
            .unwrap_or_else(|error| panic!("session db: {error}"));
        let identities = c2_identity::Identities::open(&paths.identities)
            .unwrap_or_else(|error| panic!("identity db: {error}"));
        let noise_keys = c2_noise::FileKeyStore::new(paths.noise_key)
            .load_or_create()
            .unwrap_or_else(|error| panic!("noise key: {error}"));
        let db_path_for_broker = db_path.clone();
        Self {
            registry: Arc::new(Registry::new()),
            token,
            admin_keys,
            sockets: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(0),
            pty_admins: Mutex::new(HashMap::new()),
            downloads: Arc::new(c2_download::DownloadStore::new(downloads_dir)),
            provision: Arc::new(provision),
            agent_ips: Mutex::new(HashMap::new()),
            gateway_config: Mutex::new(None),
            ui_token: Mutex::new(None),
            broker: Arc::new(
                c2_broker::Broker::open(&db_path_for_broker)
                    .unwrap_or_else(|error| panic!("broker db: {error}")),
            ),
            access: Mutex::new(access::AccessPolicy::default()),
            sessions: Arc::new(sessions),
            identities: Arc::new(identities),
            snowflake: Mutex::new(c2_identity::Snowflake::new()),
            prologue: c2_noise::prologue(campaign),
            noise_keys,
            session_ttl: AtomicU64::new(12 * 60 * 60),
            enroll_ttl: AtomicU64::new(60 * 60),
            public_host: Mutex::new(String::new()),
            gateway_port: std::sync::atomic::AtomicU16::new(0),
            dns_routes: Mutex::new(HashMap::new()),
            dns_suffix: Mutex::new(c2_dns::DEFAULT_SUFFIX.to_string()),
            mesh: Mutex::new(None),
            agent_binary: Mutex::new(None),
            poll: Mutex::new(crate::config::PollSection::default()),
            poll_window: Mutex::new((0, 0)),
            http_port: AtomicU16::new(0),
            attaches: Mutex::new(HashMap::new()),
            uninstalling: Mutex::new(HashSet::new()),
        }
    }

    pub fn send_to_agent(&self, agent_id: &str, payload: &Value) -> bool {
        let sockets = self.sockets.lock().expect("sockets mutex");
        match sockets.get(agent_id) {
            Some(entry) => entry.tx.send(Outbound::Text(payload.to_string())).is_ok(),
            None => false,
        }
    }

    pub fn is_connected(&self, agent_id: &str) -> bool {
        self.sockets
            .lock()
            .expect("sockets mutex")
            .contains_key(agent_id)
    }

    /// Removes an agent from the fleet. A connected (or queued) agent also
    /// receives the self-delete frame; the server forgets it once the frame
    /// has gone out (a pull agent keeps its identity until then, otherwise it
    /// could not authenticate the poll that carries the frame).
    pub fn uninstall_agent(self: &Arc<Self>, agent: &str) -> bool {
        let known = self.registry.get_agent(agent).is_some() || self.provision.get(agent).is_some();
        let connected = self.is_connected(agent);
        let frame = json!({ "type": c2_protocol::msg::UNINSTALL });
        // Queue it for pull transports, and push it down a live socket even
        // if the socket map is stale. Either path deletes the agent's key.
        self.registry.enqueue_control(agent, frame.to_string());
        if connected {
            self.send_to_agent(agent, &frame);
        }
        self.uninstalling
            .lock()
            .expect("uninstalling")
            .insert(agent.to_string());
        tracing::info!(agent = %agent, "agent uninstalled");
        let state = self.clone();
        let agent = agent.to_string();
        // A live socket is delivered at once; a pull agent is purged as soon
        // as its next poll picks the frame up (see `poll`). This fallback
        // covers agents that never poll again.
        let delay = if connected { 5 } else { 45 };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(delay)).await;
            state.purge_agent(&agent);
        });
        known
    }

    /// Drops every server-side record of an agent.
    pub fn purge_agent(&self, agent: &str) {
        self.uninstalling
            .lock()
            .expect("uninstalling")
            .remove(agent);
        self.sessions.revoke_agent(agent);
        self.identities.remove(agent);
        if let Err(error) = self.provision.remove(agent) {
            tracing::warn!(agent = %agent, error = %error, "provision record removal failed");
        }
        if let Ok(mut route) = self.dns_routes.lock() {
            route.retain(|_, value| value.agent != agent);
        }
        self.registry.remove_agent(agent);
    }

    /// Refreshes the DNS route for one agent from its provisioning config.
    pub fn register_dns_route(&self, agent: &str, config: &Value) {
        let route = match provision::route_from_config(agent, config) {
            Some(route) => route,
            None => return,
        };
        if let Ok(mut routes) = self.dns_routes.lock() {
            routes.insert(route.label.clone(), route);
        }
    }

    pub fn dns_route_by_label(&self, label: &str) -> Option<provision::DnsRoute> {
        self.dns_routes
            .lock()
            .ok()
            .and_then(|routes| routes.get(label).cloned())
    }

    pub fn dns_route_by_agent(&self, agent: &str) -> Option<provision::DnsRoute> {
        self.dns_routes
            .lock()
            .ok()
            .and_then(|routes| routes.values().find(|route| route.agent == agent).cloned())
    }

    /// A hello is authentic with the fleet token (legacy/direct agents) or
    /// with that agent's own bearer issued at provisioning.
    pub fn hello_token_ok(&self, agent: &str, token: &str) -> bool {
        token == self.token || self.identities.verify_channel_token(agent, token)
    }

    /// Operator-assigned tags win over the ones the agent was started with.
    pub fn effective_tags(&self, agent: &str, hello_tags: Vec<String>) -> Vec<String> {
        match self.provision.tags(agent) {
            Some(tags) if !tags.is_empty() => tags,
            _ => hello_tags,
        }
    }

    /// Called whenever an agent registers on any transport: creates its
    /// default subscriptions and wakes the delivery loops so anything queued
    /// while it was offline goes out now.
    pub fn register_messages(&self, agent: &str) {
        if let Err(error) = self.broker.ensure_agent(agent) {
            tracing::warn!(agent = %agent, error = %error, "broker subscribe failed");
        }
        self.registry.wake(agent);
    }

    /// Pending broker frames for `agent` (bounded batch).
    pub fn message_frames(&self, agent: &str, limit: usize) -> Vec<String> {
        let pending = self.broker.pending(agent, limit);
        if !pending.is_empty() {
            tracing::debug!(agent = %agent, count = pending.len(), "delivering broker messages");
        }
        pending
            .iter()
            .map(|message| message.to_frame().to_string())
            .collect()
    }

    pub fn ack_message(&self, agent: &str, value: &Value) {
        let (Some(topic), Some(seq)) = (
            value.get("topic").and_then(Value::as_str),
            value.get("seq").and_then(Value::as_i64),
        ) else {
            return;
        };
        if value.get("state").and_then(Value::as_str) == Some("duplicate") {
            // At-least-once delivery: never overwrite a real result.
            return;
        }
        let result = json!({
            "state": value.get("state").cloned().unwrap_or(Value::Null),
            "exitCode": value.get("exitCode").cloned().unwrap_or(Value::Null),
            "output": value.get("output").cloned().unwrap_or(Value::Null),
        })
        .to_string();
        if let Err(error) = self.broker.ack(agent, topic, seq, Some(&result)) {
            tracing::warn!(agent = %agent, topic = %topic, seq, error = %error, "broker ack failed");
        }
        tracing::debug!(agent = %agent, topic = %topic, seq, "message acknowledged");
    }

    /// Publishes a payload and wakes every subscriber.
    pub fn publish_message(
        &self,
        topic: &str,
        payload: &str,
    ) -> Result<c2_broker::Message, String> {
        let (message, subscribers) = self.broker.publish(topic, payload)?;
        for agent in subscribers {
            self.registry.wake(&agent);
        }
        tracing::info!(topic = %topic, seq = message.seq, "message published");
        Ok(message)
    }

    pub fn next_conn_id(&self) -> u64 {
        self.next_conn.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn register_pty_admin(
        &self,
        conn_id: u64,
        tx: mpsc::UnboundedSender<Vec<u8>>,
        events: mpsc::UnboundedSender<Value>,
    ) {
        self.pty_admins.lock().expect("pty admins").insert(
            conn_id,
            PtyAdmin {
                agent: None,
                pty_mode: false,
                tx,
                events,
            },
        );
    }

    /// Tells every admin attached to `agent` which session mode the channel
    /// now supports: a live swap keeps the session, it just changes mode.
    pub fn set_session_mode(&self, agent: &str, transport: &str, pty: bool) {
        let mut admins = self.pty_admins.lock().expect("pty admins");
        for entry in admins.values_mut() {
            if entry.agent.as_deref() == Some(agent) && entry.pty_mode != pty {
                entry.pty_mode = pty;
                let mode = if pty { "pty" } else { "line" };
                let _ = entry.events.send(json!({
                    "type": "admin-session-mode",
                    "agent": agent,
                    "transport": transport,
                    "mode": mode,
                }));
                if pty && self.is_connected(agent) {
                    // Warm the shell so the operator can type immediately.
                    self.send_to_agent(agent, &json!({ "type": "pty-open" }));
                }
            }
        }
    }

    /// True when an admin is attached to `agent` in interactive mode.
    pub fn pty_attached(&self, agent: &str) -> bool {
        self.pty_admins
            .lock()
            .expect("pty admins")
            .values()
            .any(|entry| entry.pty_mode && entry.agent.as_deref() == Some(agent))
    }

    /// True when the agent's current transport can carry an interactive PTY
    /// (websocket only; poll/dns/mail run commands line by line).
    pub fn transport_supports_pty(&self, agent: &str) -> bool {
        let transport = self
            .registry
            .get_agent(agent)
            .map(|value| value.transport.as_str().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        provision::transport_supports_pty(&transport)
    }

    pub fn set_pty_agent(&self, conn_id: u64, agent: Option<String>) {
        let mut admins = self.pty_admins.lock().expect("pty admins");
        let pty_mode = agent
            .as_deref()
            .map(|agent| self.transport_supports_pty(agent))
            .unwrap_or(false);
        if let Some(entry) = admins.get_mut(&conn_id) {
            if entry.agent != agent || entry.pty_mode != pty_mode {
                tracing::debug!(
                    conn = conn_id,
                    agent = ?agent,
                    pty = pty_mode,
                    "session attachment updated"
                );
            }
            entry.agent = agent;
            entry.pty_mode = pty_mode;
        }
    }

    pub fn unregister_pty_admin(&self, conn_id: u64) {
        self.pty_admins.lock().expect("pty admins").remove(&conn_id);
    }

    /// Delivers PTY bytes to every admin currently attached to `agent`.
    pub fn send_pty(&self, agent: &str, bytes: &[u8]) {
        crate::attach::touch(self, agent);
        let admins = self.pty_admins.lock().expect("pty admins");
        let mut delivered = 0usize;
        for entry in admins.values() {
            if entry.agent.as_deref() == Some(agent) && entry.tx.send(bytes.to_vec()).is_ok() {
                delivered += 1;
            }
        }
        tracing::trace!(
            agent = %agent,
            bytes = bytes.len(),
            delivered,
            attached = ?admins
                .values()
                .filter_map(|entry| entry.agent.clone())
                .collect::<Vec<String>>(),
            "pty output forwarded"
        );
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn bad_request(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

fn ok() -> Response {
    Json(json!({ "ok": true })).into_response()
}

pub fn check_bearer(header: Option<&str>, token: &str) -> bool {
    match header {
        Some(value) if !token.is_empty() => value == format!("Bearer {token}"),
        _ => false,
    }
}

/// The fleet-wide token still works, but a provisioned agent presents its
/// own bearer together with its id: tokens are per agent, the server public
/// key is the only shared secret.
async fn auth(State(state): State<Arc<AppState>>, request: Request, next: Next) -> Response {
    let header = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    if check_bearer(header, &state.token) {
        return next.run(request).await;
    }
    let bearer = header.and_then(|value| value.strip_prefix("Bearer "));
    let agent = request
        .headers()
        .get("x-c2-agent")
        .and_then(|value| value.to_str().ok());
    if let (Some(token), Some(agent)) = (bearer, agent) {
        if state.identities.verify_channel_token(agent, token) {
            return next.run(request).await;
        }
    }
    unauthorized()
}

async fn health() -> Response {
    ok()
}

#[derive(Deserialize)]
struct PollQuery {
    agent: Option<String>,
}

async fn poll(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PollQuery>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(agent) = query.agent else {
        return bad_request("agent-required");
    };
    let settings = state.poll.lock().expect("poll settings").clone();
    state
        .agent_ips
        .lock()
        .expect("agent ips")
        .insert(agent.clone(), peer.ip().to_string());
    // The first poll carries the hello, so a poll-only agent is listed without
    // needing the separate heartbeat loop.
    if !body.is_empty() && state.registry.get_agent(&agent).is_none() {
        let hello = if header_is_nyx(&headers, CONTENT_TYPE) {
            c2_protocol::nyx::decode_bundle(&body)
                .ok()
                .and_then(|packets| packets.first().and_then(c2_protocol::nyx::Packet::to_value))
        } else {
            serde_json::from_slice::<Value>(&body).ok()
        };
        if let Some(hello) = hello {
            register_poll_agent(&state, &agent, &hello);
        }
    }
    // Inbound packets riding the poll request (results, pty output, acks) are
    // handled exactly like a `/result` post.
    if header_is_nyx(&headers, CONTENT_TYPE) && state.registry.get_agent(&agent).is_some() {
        if let Ok(packets) = c2_protocol::nyx::decode_bundle(&body) {
            for packet in packets {
                if packet.kind != c2_protocol::nyx::Kind::Json || !is_hello(&packet) {
                    let _ = process_nyx_packet(&state, &agent, &packet);
                }
            }
        }
    }
    state.registry.touch_agent(&agent);
    // A poll is proof the agent is on the pull transport, including right
    // after a live swap away from ws/dns/mail.
    state.registry.set_transport(&agent, Transport::Poll);
    // A client that ignores `nextMs` (an older agent) must not hammer us: the
    // claim holds the reply until its minimum spacing has passed.
    let wait = state.registry.claim_poll(&agent, settings.min_next_ms);
    if wait > 0 {
        tokio::time::sleep(Duration::from_millis(wait.min(settings.interval_ms()))).await;
    }
    let work = state.registry.collect_work(&agent);
    // An uninstall frame just left: the identity can be revoked now that the
    // agent has it in hand.
    if !work.is_empty()
        && state
            .uninstalling
            .lock()
            .expect("uninstalling")
            .contains(&agent)
    {
        let state = state.clone();
        let agent = agent.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            state.purge_agent(&agent);
        });
    }
    if !work.is_empty() {
        tracing::debug!(
            agent = %agent,
            tasks = work.tasks.len(),
            pty = work.pty_in.len(),
            control = work.control.len(),
            "poll delivered work"
        );
    }
    let tasks: Vec<Value> = work
        .tasks
        .iter()
        .filter_map(|id| state.registry.get_task(*id))
        .map(|task| json!({ "id": task.id, "cmd": task.cmd }))
        .collect();
    let control: Vec<Value> = work
        .control
        .iter()
        .filter_map(|frame| serde_json::from_str::<Value>(frame).ok())
        .collect();
    let messages: Vec<Value> = state
        .broker
        .pending_fast(&agent, 16)
        .iter()
        .map(c2_broker::Message::to_frame)
        .collect();
    let (schedule, section) = state.registry.schedule(
        &agent,
        settings.interval_ms(),
        settings.sections,
        settings.min_next_ms,
    );
    let rps = poll_tick(&state);
    let next = pollplan::reply_next(schedule, !work.is_empty(), &agent, &settings, rps);
    if header_is_nyx(&headers, CONTENT_TYPE) || header_is_nyx(&headers, ACCEPT) {
        use c2_protocol::nyx::Packet;
        let mut packets: Vec<Packet> = Vec::new();
        for task in &tasks {
            if let (Some(id), Some(cmd)) = (
                task.get("id").and_then(Value::as_u64),
                task.get("cmd").and_then(Value::as_str),
            ) {
                packets.push(Packet::task(id, cmd));
            }
        }
        for data in &work.pty_in {
            packets.push(Packet::from_value(
                &json!({ "type": c2_protocol::msg::PTY_IN, "data": data }),
            ));
        }
        packets.extend(control.iter().map(Packet::from_value));
        packets.extend(messages.iter().map(Packet::from_value));
        packets.push(Packet::from_value(&json!({
            "type": "plan",
            "nextMs": next,
            "section": section,
        })));
        return (
            [(CONTENT_TYPE, NYX_MIME)],
            c2_protocol::nyx::encode_bundle(&packets),
        )
            .into_response();
    }
    Json(json!({
        "tasks": tasks,
        "ptyIn": work.pty_in,
        "control": control,
        "messages": messages,
        "nextMs": next,
        "section": section,
    }))
    .into_response()
}

fn poll_tick(state: &Arc<AppState>) -> u32 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut window = state.poll_window.lock().expect("poll window");
    if window.0 != now {
        *window = (now, 0);
    }
    window.1 += 1;
    window.1
}

#[allow(clippy::result_large_err)]
async fn read_body(body: axum::body::Body, limit: usize) -> Result<Bytes, Response> {
    axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| bad_request("body-too-large"))
}

const NYX_MIME: &str = "application/x-nyx";

fn header_is_nyx(headers: &HeaderMap, name: axum::http::HeaderName) -> bool {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(NYX_MIME))
}

fn is_hello(packet: &c2_protocol::nyx::Packet) -> bool {
    packet
        .to_value()
        .and_then(|value| value.get("type").and_then(Value::as_str).map(str::to_owned))
        .as_deref()
        == Some(c2_protocol::msg::HELLO)
}

/// Routes one inbound nyx packet through the same handler the JSON `/result`
/// body uses, so both encodings share every rule.
#[allow(clippy::result_large_err)]
fn process_nyx_packet(
    state: &Arc<AppState>,
    agent: &str,
    packet: &c2_protocol::nyx::Packet,
) -> Result<(), Response> {
    use c2_protocol::nyx::Kind;
    if packet.kind == Kind::Ack {
        return Ok(());
    }
    let Some(mut value) = packet.to_value() else {
        return Err(bad_request("bad-packet"));
    };
    if packet.kind == Kind::PtyOut {
        value["kind"] = json!("pty-out");
    }
    value["agent"] = json!(agent);
    let response = process_result(state, agent, &value);
    if response.status().is_success() {
        Ok(())
    } else {
        Err(response)
    }
}

async fn result(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let body = match read_body(body, MAX_RESULT_BODY).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    if header_is_nyx(&headers, CONTENT_TYPE) {
        let Some(agent) = headers
            .get("x-c2-agent")
            .and_then(|value| value.to_str().ok())
        else {
            return bad_request("agent-required");
        };
        let Ok(packets) = c2_protocol::nyx::decode_bundle(&body) else {
            return bad_request("bad-packet");
        };
        for packet in &packets {
            if let Err(response) = process_nyx_packet(&state, agent, packet) {
                return response;
            }
        }
        return ok();
    }
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return bad_request("bad-json");
    };
    let Some(agent) = value.get("agent").and_then(Value::as_str) else {
        return bad_request("agent-required");
    };
    process_result(&state, agent, &value)
}

fn process_result(state: &Arc<AppState>, agent: &str, value: &Value) -> Response {
    if value.get("type").and_then(Value::as_str) == Some(c2_protocol::msg::ACK) {
        state.ack_message(agent, value);
        return ok();
    }

    if downloads::route_frame(state, agent, value) {
        return ok();
    }

    if value.get("kind").and_then(Value::as_str) == Some("pty-out") {
        let Some(data) = value.get("data").and_then(Value::as_str) else {
            return bad_request("data-required");
        };
        let Some(bytes) = c2_protocol::b64_decode(data) else {
            return bad_request("data-required");
        };
        state.send_pty(agent, &bytes);
        return ok();
    }

    let Some(task_id) = value.get("task").and_then(Value::as_u64) else {
        return bad_request("task-required");
    };
    let Some(state_name) = value.get("state").and_then(Value::as_str) else {
        return bad_request("state-invalid");
    };
    let Some(task_state) = c2_registry::TaskState::parse(state_name) else {
        return bad_request("state-invalid");
    };
    if !matches!(
        task_state,
        c2_registry::TaskState::Done
            | c2_registry::TaskState::Error
            | c2_registry::TaskState::Timeout
    ) {
        return bad_request("state-invalid");
    }
    let exit_code = value.get("exitCode").and_then(Value::as_i64);
    let output = value.get("output").and_then(Value::as_str).unwrap_or("");
    tracing::debug!(
        agent = %agent,
        task = task_id,
        state = %task_state.as_str(),
        exit = ?exit_code,
        bytes = output.len(),
        "task result"
    );
    state
        .registry
        .finish_task(task_id, task_state, exit_code, output);
    ok()
}

/// First-contact registration for a pull agent. Poll agents have no socket, so
/// their hello arrives either as a heartbeat body or as the body of their
/// first poll; both paths land here.
fn register_poll_agent(state: &Arc<AppState>, agent_id: &str, value: &Value) {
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
    let tags = state.effective_tags(agent_id, tags);
    state.registry.upsert_agent(Agent {
        id: agent_id.to_string(),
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
        transport: Transport::Poll,
        last_seen: 0,
        last_beacon: 0,
        connected: false,
    });
    state.registry.set_transport(agent_id, Transport::Poll);
    state.register_messages(agent_id);
}

async fn heartbeat(State(state): State<Arc<AppState>>, body: axum::body::Body) -> Response {
    let body = match read_body(body, MAX_BODY).await {
        Ok(bytes) => bytes,
        Err(response) => return response,
    };
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return bad_request("bad-json");
    };
    if let Some(agent_id) = value.get("agent").and_then(Value::as_str) {
        if state.registry.get_agent(agent_id).is_none() {
            register_poll_agent(&state, agent_id, &value);
        }
        state.registry.touch_agent(agent_id);
        // A heartbeat only ever comes from the pull transport.
        state.registry.set_transport(agent_id, Transport::Poll);
        state.register_messages(agent_id);
    }
    ok()
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not-found" }))).into_response()
}

async fn ws_upgrade(
    ws: axum::extract::WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> Response {
    ws.on_upgrade(move |socket| ws::handle_socket(socket, state))
}

fn forbidden(reason: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "forbidden", "reason": reason })),
    )
        .into_response()
}

/// In-process firewall for the agent-facing listener.
async fn network_guard(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let allowed = state
        .access
        .lock()
        .expect("access")
        .network_allows_addr(peer);
    if allowed {
        next.run(request).await
    } else {
        tracing::warn!(
            ip = %peer.ip(),
            path = %request.uri().path(),
            "connection refused by firewall"
        );
        forbidden("firewall")
    }
}

/// The UI is its own listener, so remote peers can only get in when the
/// operator opens it on purpose (or forwards it over ssh).
async fn ui_guard(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let allowed = state.access.lock().expect("access").ui_allows(peer.ip());
    if allowed {
        next.run(request).await
    } else {
        tracing::warn!(ip = %peer.ip(), path = %request.uri().path(), "ui access refused");
        forbidden("ui-loopback-only")
    }
}

/// Agent-facing listener: websocket, long-poll, results, admin channel.
pub fn app(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/health", get(health))
        .route("/poll", get(poll).post(poll))
        .route("/result", post(result))
        .route("/heartbeat", post(heartbeat))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth));

    Router::new()
        .route("/", get(ws_upgrade))
        .route("/admin", get(admin::upgrade))
        .route("/stage/{token}", get(crate::stage::download))
        .merge(protected)
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), network_guard))
        .with_state(state)
}

/// Operator listener: REST API and the web UI. Nothing else is mounted here,
/// so exposing this port never exposes the agent channel.
pub fn api_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/",
            axum::routing::get(|| async { axum::response::Redirect::permanent("/api/ui") }),
        )
        .route(
            "/ui",
            axum::routing::get(|| async { axum::response::Redirect::permanent("/api/ui") }),
        )
        .nest("/api", api::router())
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), ui_guard))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_requires_exact_match() {
        assert!(check_bearer(Some("Bearer secret"), "secret"));
        assert!(!check_bearer(Some("Bearer secret"), "other"));
        assert!(!check_bearer(None, "secret"));
        assert!(!check_bearer(Some("Bearer "), ""));
    }
}
