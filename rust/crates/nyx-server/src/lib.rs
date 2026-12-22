pub mod access;
pub mod admin;
pub mod admin_auth;
pub mod api;
pub mod attach;
pub mod beacon;
pub mod config;
pub mod crypto;
pub mod devices;
pub mod dns;
pub mod downloads;
pub mod gateway;
pub mod link;
pub mod logging;
pub mod mail;
pub mod mesh;
pub mod playbook;
pub mod pollplan;
pub mod provision;
pub mod run;
pub mod stage;
pub mod tcp;
pub mod transfer;
pub mod ws;

pub use nyx_identity as session;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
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
use nyx_noise::KeyStore;
use nyx_registry::{Agent, Registry, Transport};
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

pub struct PtyAdmin {
    pub agent: Option<String>,
    pub pty_mode: bool,
    pub tx: mpsc::UnboundedSender<Vec<u8>>,
    pub events: mpsc::UnboundedSender<Value>,
}

pub struct AppState {
    pub registry: Arc<Registry>,
    pub token: String,
    pub admin_keys: Arc<admin_auth::AuthorizedKeys>,
    pub sockets: Mutex<HashMap<String, SocketEntry>>,
    pub next_conn: AtomicU64,
    pub pty_admins: Mutex<HashMap<u64, PtyAdmin>>,
    pub downloads: Arc<nyx_download::DownloadStore>,
    pub provision: Arc<provision::ProvisionStore>,
    pub agent_ips: Mutex<HashMap<String, String>>,
    pub gateway_config: Mutex<Option<gateway::GatewayConfig>>,
    pub ui_token: Mutex<Option<String>>,
    pub broker: Arc<nyx_broker::Broker>,
    pub access: Mutex<access::AccessPolicy>,
    pub sessions: Arc<nyx_identity::Sessions>,
    pub identities: Arc<nyx_identity::Identities>,
    pub snowflake: Mutex<nyx_identity::Snowflake>,
    pub noise_keys: nyx_noise::StaticKeys,
    pub prologue: Vec<u8>,
    pub session_ttl: AtomicU64,
    pub enroll_ttl: AtomicU64,
    pub public_host: Mutex<String>,
    pub gateway_port: std::sync::atomic::AtomicU16,
    pub dns_routes: Mutex<HashMap<String, provision::DnsRoute>>,
    pub dns_suffix: Mutex<String>,
    pub mesh: Mutex<Option<Arc<mesh::Mesh>>>,
    pub agent_binary: Mutex<Option<std::path::PathBuf>>,
    pub auto_enroll: AtomicBool,
    pub auto_tokens: Mutex<HashMap<String, String>>,
    pub poll: Mutex<crate::config::PollSection>,
    pub poll_window: Mutex<(u64, u32)>,
    pub http_port: AtomicU16,
    pub attaches: Mutex<HashMap<String, attach::Entry>>,
    pub uninstalling: Mutex<HashSet<String>>,
    pub device_key: [u8; 32],
    pub device_store: Arc<devices::DeviceStore>,
    pub playbook_runs: Mutex<HashMap<u64, Arc<playbook::RunState>>>,
    pub next_run_id: AtomicU64,
    pub transfer: Mutex<crate::config::TransferSection>,
    pub screen_channels: Mutex<HashMap<String, Vec<mpsc::UnboundedSender<Arc<ScreenAu>>>>>,
    pub screen_accum: Mutex<HashMap<String, Vec<u8>>>,
}

#[derive(Default)]
pub struct ScreenAu {
    pub key: bool,
    pub bytes: Vec<u8>,
}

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
            std::path::PathBuf::from("nyx.db"),
            StorePaths {
                sessions: std::path::PathBuf::from("nyx-sessions.redb"),
                identities: std::path::PathBuf::from("nyx-identities.redb"),
                noise_key: std::path::PathBuf::from("nyx-server.key"),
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
        let sessions = nyx_identity::Sessions::open(&paths.sessions, 1_000_000)
            .unwrap_or_else(|error| panic!("session db: {error}"));
        let identities = nyx_identity::Identities::open(&paths.identities)
            .unwrap_or_else(|error| panic!("identity db: {error}"));
        let noise_keys = nyx_noise::FileKeyStore::new(paths.noise_key)
            .load_or_create()
            .unwrap_or_else(|error| panic!("noise key: {error}"));
        let db_path_for_broker = db_path.clone();
        let stem = db_path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("nyx")
            .to_string();
        let mut devices_db_path = db_path.clone();
        devices_db_path.set_file_name(format!("{stem}-devices.db"));
        let mut device_key_path = db_path.clone();
        device_key_path.set_file_name(format!("{stem}-device.key"));
        let device_key = crypto::DeviceKey::new(device_key_path)
            .load_or_create()
            .unwrap_or_else(|error| panic!("device key: {error}"));
        let device_store = devices::DeviceStore::open(&devices_db_path)
            .unwrap_or_else(|error| panic!("devices db: {error}"));
        Self {
            registry: Arc::new(Registry::new()),
            token,
            admin_keys,
            sockets: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(0),
            pty_admins: Mutex::new(HashMap::new()),
            downloads: Arc::new(nyx_download::DownloadStore::new(downloads_dir)),
            provision: Arc::new(provision),
            agent_ips: Mutex::new(HashMap::new()),
            gateway_config: Mutex::new(None),
            ui_token: Mutex::new(None),
            broker: Arc::new(
                nyx_broker::Broker::open(&db_path_for_broker)
                    .unwrap_or_else(|error| panic!("broker db: {error}")),
            ),
            access: Mutex::new(access::AccessPolicy::default()),
            sessions: Arc::new(sessions),
            identities: Arc::new(identities),
            snowflake: Mutex::new(nyx_identity::Snowflake::new()),
            prologue: nyx_noise::prologue(campaign),
            noise_keys,
            session_ttl: AtomicU64::new(12 * 60 * 60),
            enroll_ttl: AtomicU64::new(60 * 60),
            public_host: Mutex::new(String::new()),
            gateway_port: std::sync::atomic::AtomicU16::new(0),
            dns_routes: Mutex::new(HashMap::new()),
            dns_suffix: Mutex::new(nyx_dns::DEFAULT_SUFFIX.to_string()),
            mesh: Mutex::new(None),
            agent_binary: Mutex::new(None),
            auto_enroll: AtomicBool::new(false),
            auto_tokens: Mutex::new(HashMap::new()),
            poll: Mutex::new(crate::config::PollSection::default()),
            poll_window: Mutex::new((0, 0)),
            http_port: AtomicU16::new(0),
            attaches: Mutex::new(HashMap::new()),
            uninstalling: Mutex::new(HashSet::new()),
            device_key,
            device_store: Arc::new(device_store),
            playbook_runs: Mutex::new(HashMap::new()),
            next_run_id: AtomicU64::new(0),
            transfer: Mutex::new(crate::config::TransferSection::default()),
            screen_channels: Mutex::new(HashMap::new()),
            screen_accum: Mutex::new(HashMap::new()),
        }
    }

    pub fn push_screen_part(&self, agent: &str, last: bool, key: bool, bytes: Vec<u8>) {
        let mut accum = self.screen_accum.lock().expect("screen accum");
        let buf = accum.entry(agent.to_string()).or_default();
        buf.extend_from_slice(&bytes);
        if !last {
            return;
        }
        let au_bytes = std::mem::take(buf);
        drop(accum);
        let mut channels = self.screen_channels.lock().expect("screen channels");
        let listeners = channels.entry(agent.to_string()).or_default();
        let au = Arc::new(ScreenAu {
            key,
            bytes: au_bytes,
        });
        listeners.retain(|tx| tx.send(au.clone()).is_ok());
    }

    pub fn screen_subscribe(&self, agent: &str) -> mpsc::UnboundedReceiver<Arc<ScreenAu>> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut channels = self.screen_channels.lock().expect("screen channels");
        channels.entry(agent.to_string()).or_default().push(tx);
        rx
    }

    pub fn load_devices(&self) {
        for stored in self.device_store.list() {
            self.registry.upsert_device(nyx_registry::Device {
                id: stored.id,
                host: stored.host,
                port: stored.port,
                user: stored.user,
                method: stored.method,
                tags: stored.tags,
                status: nyx_registry::DeviceStatus::Unknown,
                last_error: None,
                last_checked: 0,
            });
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

    pub fn uninstall_agent(self: &Arc<Self>, agent: &str) -> bool {
        let known = self.registry.get_agent(agent).is_some() || self.provision.get(agent).is_some();
        let connected = self.is_connected(agent);
        let frame = json!({ "type": nyx_protocol::msg::UNINSTALL });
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
        let delay = if connected { 5 } else { 45 };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(delay)).await;
            state.purge_agent(&agent);
        });
        known
    }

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

    pub fn hello_token_ok(&self, agent: &str, token: &str) -> bool {
        token == self.token || self.identities.verify_channel_token(agent, token)
    }

    pub fn auto_enroll_enabled(&self) -> bool {
        self.auto_enroll.load(Ordering::Relaxed)
    }

    pub fn auto_token_ok(&self, agent: &str, token: &str, hello: &Value) -> bool {
        if !self.auto_enroll_enabled() {
            return false;
        }
        let Some(fingerprint) = nyx_protocol::auto_enroll::parse(token) else {
            return false;
        };
        let machineid = hello.get("machineid").and_then(Value::as_str).unwrap_or("");
        let host = hello.get("host").and_then(Value::as_str).unwrap_or("");
        let mac = hello.get("mac").and_then(Value::as_str).unwrap_or("");
        if machineid.is_empty() || host.is_empty() || mac.is_empty() {
            return false;
        }
        let expected = nyx_protocol::auto_enroll::fingerprint(machineid, host, mac);
        if !nyx_noise::constant_time_eq(expected.as_bytes(), fingerprint.as_bytes()) {
            return false;
        }
        if self.identities.is_revoked(agent) {
            return false;
        }
        self.auto_tokens
            .lock()
            .expect("auto tokens")
            .insert(agent.to_string(), token.to_string());
        if self.identities.lookup(agent).is_some() {
            let _ = self.identities.set_channel_token(agent, token);
        }
        true
    }

    fn auto_token_bound(&self, agent: &str, token: &str) -> bool {
        if !self.auto_enroll_enabled() {
            return false;
        }
        if nyx_protocol::auto_enroll::parse(token).is_none() {
            return false;
        }
        if self.identities.is_revoked(agent) {
            return false;
        }
        match self.auto_tokens.lock().expect("auto tokens").get(agent) {
            Some(recorded) => nyx_noise::constant_time_eq(recorded.as_bytes(), token.as_bytes()),
            None => false,
        }
    }

    pub fn effective_tags(&self, agent: &str, hello_tags: Vec<String>) -> Vec<String> {
        match self.provision.tags(agent) {
            Some(tags) if !tags.is_empty() => tags,
            _ => hello_tags,
        }
    }

    pub fn register_messages(&self, agent: &str) {
        if let Err(error) = self.broker.ensure_agent(agent) {
            tracing::warn!(agent = %agent, error = %error, "broker subscribe failed");
        }
        self.registry.wake(agent);
    }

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

    pub fn publish_message(
        &self,
        topic: &str,
        payload: &str,
    ) -> Result<nyx_broker::Message, String> {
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

    pub fn broadcast_to_admins(&self, value: Value) {
        let admins = self.pty_admins.lock().expect("pty admins");
        for entry in admins.values() {
            let _ = entry.events.send(value.clone());
        }
    }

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
                    self.send_to_agent(agent, &json!({ "type": "pty-open" }));
                }
            }
        }
    }

    pub fn pty_attached(&self, agent: &str) -> bool {
        self.pty_admins
            .lock()
            .expect("pty admins")
            .values()
            .any(|entry| entry.pty_mode && entry.agent.as_deref() == Some(agent))
    }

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
        .get("x-nyx-agent")
        .and_then(|value| value.to_str().ok());
    if let (Some(token), Some(agent)) = (bearer, agent) {
        if state.identities.verify_channel_token(agent, token) {
            return next.run(request).await;
        }
        if state.auto_token_bound(agent, token) {
            return next.run(request).await;
        }
        if state.auto_enroll_enabled()
            && nyx_protocol::auto_enroll::parse(token).is_some()
            && request.uri().path() == "/poll"
        {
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

pub fn agent_origin(peer: std::net::IpAddr, headers: &HeaderMap) -> String {
    let host = headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .and_then(|value| {
            let name = value
                .rsplit_once(':')
                .map(|(name, _)| name)
                .unwrap_or(value.as_str())
                .trim_matches(['[', ']'])
                .to_string();
            if name.is_empty() || name.eq_ignore_ascii_case("localhost") {
                return None;
            }
            match name.parse::<std::net::IpAddr>() {
                Ok(ip) if access::is_loopback(ip) => None,
                _ => Some(name),
            }
        });
    let Some(host) = host else {
        return peer.to_string();
    };
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| value == "https" || value == "http")
        .unwrap_or_else(|| "http".to_string());
    format!("{scheme}://{host}")
}

pub fn record_agent_endpoint(
    state: &AppState,
    agent: &str,
    peer: std::net::IpAddr,
    headers: &HeaderMap,
) {
    let origin = agent_origin(peer, headers);
    state
        .agent_ips
        .lock()
        .expect("agent ips")
        .insert(agent.to_string(), origin);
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
    record_agent_endpoint(&state, &agent, peer.ip(), &headers);
    if body.is_empty() {
        if let Some(token) = headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
        {
            if nyx_protocol::auto_enroll::parse(token).is_some()
                && !state.auto_token_bound(&agent, token)
            {
                return unauthorized();
            }
        }
    }
    if body.is_empty() && state.registry.get_agent(&agent).is_none() {
        if header_is_nyx(&headers, ACCEPT) {
            let packet = nyx_protocol::nyx::Packet::from_value(&json!({
                "type": "hello-required",
            }));
            return (
                [(CONTENT_TYPE, NYX_MIME)],
                nyx_protocol::nyx::encode_bundle(&[packet]),
            )
                .into_response();
        }
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "hello-required" })),
        )
            .into_response();
    }
    if !body.is_empty() && state.registry.get_agent(&agent).is_none() {
        let hello = if header_is_nyx(&headers, CONTENT_TYPE) {
            nyx_protocol::nyx::decode_bundle(&body)
                .ok()
                .and_then(|packets| {
                    packets
                        .first()
                        .and_then(nyx_protocol::nyx::Packet::to_value)
                })
        } else {
            serde_json::from_slice::<Value>(&body).ok()
        };
        if let Some(hello) = hello {
            register_poll_agent(&state, &agent, &hello);
        }
    }
    if header_is_nyx(&headers, CONTENT_TYPE) && state.registry.get_agent(&agent).is_some() {
        if let Ok(packets) = nyx_protocol::nyx::decode_bundle(&body) {
            for packet in packets {
                if packet.kind != nyx_protocol::nyx::Kind::Json || !is_hello(&packet) {
                    let _ = process_nyx_packet(&state, &agent, &packet);
                }
            }
        }
    }
    state.registry.touch_agent(&agent);
    state.registry.set_transport(&agent, Transport::Poll);
    let wait = state.registry.claim_poll(&agent, settings.min_next_ms);
    if wait > 0 {
        tokio::time::sleep(Duration::from_millis(wait.min(settings.interval_ms()))).await;
    }
    let work = state.registry.collect_work(&agent);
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
        .map(nyx_broker::Message::to_frame)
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
        use nyx_protocol::nyx::Packet;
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
                &json!({ "type": nyx_protocol::msg::PTY_IN, "data": data }),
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
            nyx_protocol::nyx::encode_bundle(&packets),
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

fn is_hello(packet: &nyx_protocol::nyx::Packet) -> bool {
    packet
        .to_value()
        .and_then(|value| value.get("type").and_then(Value::as_str).map(str::to_owned))
        .as_deref()
        == Some(nyx_protocol::msg::HELLO)
}

#[allow(clippy::result_large_err)]
fn process_nyx_packet(
    state: &Arc<AppState>,
    agent: &str,
    packet: &nyx_protocol::nyx::Packet,
) -> Result<(), Response> {
    use nyx_protocol::nyx::Kind;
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
            .get("x-nyx-agent")
            .and_then(|value| value.to_str().ok())
        else {
            return bad_request("agent-required");
        };
        let Ok(packets) = nyx_protocol::nyx::decode_bundle(&body) else {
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
    if value.get("type").and_then(Value::as_str) == Some(nyx_protocol::msg::ACK) {
        state.ack_message(agent, value);
        return ok();
    }

    if downloads::route_frame(state, agent, value) {
        return ok();
    }

    if value.get("type").and_then(Value::as_str) == Some(nyx_protocol::msg::LOG) {
        let level = value.get("level").and_then(Value::as_str).unwrap_or("info");
        let message = value.get("message").and_then(Value::as_str).unwrap_or("");
        state.registry.push_agent_log(agent, level, message);
        return ok();
    }

    if value.get("kind").and_then(Value::as_str) == Some("pty-out") {
        let Some(data) = value.get("data").and_then(Value::as_str) else {
            return bad_request("data-required");
        };
        let Some(bytes) = nyx_protocol::b64_decode(data) else {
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
    let Some(task_state) = nyx_registry::TaskState::parse(state_name) else {
        return bad_request("state-invalid");
    };
    if !matches!(
        task_state,
        nyx_registry::TaskState::Done
            | nyx_registry::TaskState::Error
            | nyx_registry::TaskState::Timeout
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

fn register_poll_agent(state: &Arc<AppState>, agent_id: &str, value: &Value) {
    let presented = value.get("token").and_then(Value::as_str).unwrap_or("");
    if nyx_protocol::auto_enroll::parse(presented).is_some()
        && !state.auto_token_ok(agent_id, presented, value)
    {
        tracing::warn!(agent = %agent_id, "poll hello with a bad auto-enroll token");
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
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let origin = agent_origin(peer.ip(), &headers);
    ws.on_upgrade(move |socket| ws::handle_socket(socket, state, origin))
}

fn forbidden(reason: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "forbidden", "reason": reason })),
    )
        .into_response()
}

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

pub fn app(state: Arc<AppState>) -> Router {
    let protected = Router::new()
        .route("/health", get(health))
        .route("/poll", get(poll).post(poll))
        .route("/result", post(result))
        .route("/heartbeat", post(heartbeat))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth));

    let admin = Router::new()
        .route("/", get(admin::upgrade))
        .route("/admin", get(admin::upgrade))
        .route("/health", get(health))
        .fallback(not_found);

    let api = Router::new()
        .nest("/api", api::router())
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), ui_guard));

    Router::new()
        .route("/", get(ws_upgrade))
        .route("/stage/{token}", get(crate::stage::download))
        .merge(protected)
        .nest("/admin", admin)
        .merge(api)
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), network_guard))
        .with_state(state)
}

pub fn admin_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(admin::upgrade))
        .route("/admin", get(admin::upgrade))
        .route("/health", get(health))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), network_guard))
        .with_state(state)
}

pub fn api_app(state: Arc<AppState>) -> Router {
    Router::new()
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

    fn temp_state(tag: &str) -> Arc<AppState> {
        let dir = std::env::temp_dir().join(format!(
            "nyx-auto-enroll-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let keys = admin_auth::AuthorizedKeys::parse(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB3F+HGLn8F8YC6nO7OL8JOBPvS2LVm/v1Ag943psdMj test",
        )
        .expect("keys");
        Arc::new(AppState::with_downloads(
            "fleet-token".to_string(),
            Arc::new(keys),
            dir.join("downloads"),
            dir.join("nyx.db"),
            StorePaths {
                sessions: dir.join("sessions.redb"),
                identities: dir.join("identities.redb"),
                noise_key: dir.join("server.key"),
            },
            "default",
        ))
    }

    #[test]
    fn auto_enroll_requires_the_flag_and_the_hardware_fingerprint() {
        let state = temp_state("ok");
        let hello = json!({
            "host": "host-1",
            "machineid": "mid-1",
            "mac": "aa:bb:cc:dd:ee:ff",
        });
        let token = nyx_protocol::auto_enroll::token("mid-1", "host-1", "aa:bb:cc:dd:ee:ff");
        assert!(!state.auto_token_ok("a1", &token, &hello));

        state.auto_enroll.store(true, Ordering::Relaxed);
        assert!(state.auto_token_ok("a1", &token, &hello));
        assert!(state.auto_token_bound("a1", &token));

        let wrong = nyx_protocol::auto_enroll::token("mid-2", "host-1", "aa:bb:cc:dd:ee:ff");
        assert!(!state.auto_token_ok("a2", &wrong, &hello));
        let other_mac = json!({"host": "host-1", "machineid": "mid-1", "mac": "11:22:33:44:55:66"});
        assert!(!state.auto_token_ok("a3", &token, &other_mac));
        assert!(!state.auto_token_ok("a4", "fleet-token", &hello));
        assert!(!state.auto_token_bound("a4", "fleet-token"));
    }
}
