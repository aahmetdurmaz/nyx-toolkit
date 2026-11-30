//! Server mesh.
//!
//! Nodes share one pre-shared key. A link is a TCP connection with a
//! PSK-authenticated hello, after which every frame is sealed with a key
//! derived from the two nonces — so the mesh is encrypted and authenticated
//! without certs.
//!
//! Over a link the nodes exchange agent snapshots (so any node's UI can show
//! the whole fleet), and forward operator commands and their results.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use c2_registry::{Agent, Registry};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::AppState;

const LINK_TIMEOUT: Duration = Duration::from_secs(10);
const SNAPSHOT_EVERY: Duration = Duration::from_secs(10);

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

fn random_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    c2_noise::hex(&bytes)
}

/// `blake3` keyed hash, used for the PSK proofs and the link key.
fn mac(secret: &[u8; 32], text: &str) -> String {
    blake3::keyed_hash(secret, text.as_bytes())
        .to_hex()
        .to_string()
}

fn derive_key(secret: &[u8; 32], client: &str, server: &str) -> [u8; 32] {
    let hash = blake3::keyed_hash(secret, format!("link|{client}|{server}").as_bytes());
    *hash.as_bytes()
}

#[derive(Clone, Debug)]
pub struct PeerView {
    pub node: String,
    pub gateway: String,
    pub ui: String,
    pub pubkey: String,
    pub agents: Vec<Value>,
    pub online: bool,
    pub last_seen: u64,
}

struct Pending {
    waiters: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    tx: mpsc::UnboundedSender<Value>,
}

pub struct Mesh {
    pub node: String,
    pub secret: [u8; 32],
    local_gateway: Mutex<String>,
    local_ui: Mutex<String>,
    local_pubkey: Mutex<String>,
    peers: Mutex<HashMap<String, PeerView>>,
    links: Mutex<HashMap<String, Arc<Pending>>>,
    next_request: AtomicU64,
}

pub struct MeshConfig {
    pub node: String,
    pub secret: String,
    pub listen_port: u16,
    pub peers: Vec<String>,
}

impl Mesh {
    pub fn secret_from(text: &str) -> Option<[u8; 32]> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        if text.len() == 64 {
            if let Some(key) = c2_protocol::seal::key_from_hex(text) {
                return Some(key);
            }
        }
        // Any other passphrase is hashed into a key.
        Some(*blake3::hash(text.as_bytes()).as_bytes())
    }

    pub fn new(
        config: &MeshConfig,
        secret: [u8; 32],
        gateway: String,
        ui: String,
        pubkey: String,
    ) -> Arc<Self> {
        Arc::new(Self {
            node: config.node.clone(),
            secret,
            local_gateway: Mutex::new(gateway),
            local_ui: Mutex::new(ui),
            local_pubkey: Mutex::new(pubkey),
            peers: Mutex::new(HashMap::new()),
            links: Mutex::new(HashMap::new()),
            next_request: AtomicU64::new(1),
        })
    }

    pub fn local_node(&self) -> String {
        self.node.clone()
    }

    pub fn local_gateway(&self) -> String {
        self.local_gateway
            .lock()
            .map(|value| value.clone())
            .unwrap_or_default()
    }

    pub fn local_ui(&self) -> String {
        self.local_ui
            .lock()
            .map(|value| value.clone())
            .unwrap_or_default()
    }

    pub fn local_pubkey(&self) -> String {
        self.local_pubkey
            .lock()
            .map(|value| value.clone())
            .unwrap_or_default()
    }

    pub fn set_local_endpoints(&self, gateway: String, ui: String) {
        if let Ok(mut value) = self.local_gateway.lock() {
            *value = gateway;
        }
        if let Ok(mut value) = self.local_ui.lock() {
            *value = ui;
        }
    }

    pub fn peers(&self) -> Vec<PeerView> {
        let mut peers: Vec<PeerView> = self
            .peers
            .lock()
            .map(|peers| peers.values().cloned().collect())
            .unwrap_or_default();
        peers.sort_by(|left, right| left.node.cmp(&right.node));
        peers
    }

    fn upsert_peer(&self, node: &str, gateway: &str, ui: &str, pubkey: &str) {
        if node == self.node {
            return;
        }
        let mut peers = match self.peers.lock() {
            Ok(peers) => peers,
            Err(_) => return,
        };
        let entry = peers.entry(node.to_string()).or_insert_with(|| PeerView {
            node: node.to_string(),
            gateway: String::new(),
            ui: String::new(),
            pubkey: String::new(),
            agents: Vec::new(),
            online: false,
            last_seen: 0,
        });
        if !gateway.is_empty() {
            entry.gateway = gateway.to_string();
        }
        if !ui.is_empty() {
            entry.ui = ui.to_string();
        }
        if !pubkey.is_empty() {
            entry.pubkey = pubkey.to_string();
        }
        entry.online = true;
        entry.last_seen = now_ms();
    }

    fn set_peer_agents(&self, node: &str, agents: Vec<Value>) {
        if let Ok(mut peers) = self.peers.lock() {
            if let Some(peer) = peers.get_mut(node) {
                peer.agents = agents;
                peer.online = true;
                peer.last_seen = now_ms();
            }
        }
    }

    fn mark_offline(&self, node: &str) {
        if let Ok(mut peers) = self.peers.lock() {
            if let Some(peer) = peers.get_mut(node) {
                peer.online = false;
            }
        }
        if let Ok(mut links) = self.links.lock() {
            links.remove(node);
        }
    }

    /// Agents of every peer plus this node, for the aggregated view.
    pub fn all_agents(&self, local: Vec<Value>) -> Value {
        let peers: Vec<Value> = self
            .peers()
            .into_iter()
            .map(|peer| {
                json!({
                    "node": peer.node,
                    "gateway": peer.gateway,
                    "ui": peer.ui,
                    "online": peer.online,
                    "agents": peer.agents,
                })
            })
            .collect();
        json!({
            "node": self.node,
            "agents": local,
            "peers": peers,
        })
    }

    /// Sends a command to the node that owns `agent` and returns its task id.
    pub async fn command(&self, node: &str, agent: &str, cmd: &str) -> Result<u64, String> {
        let reply = self
            .request(
                node,
                json!({ "type": "command", "agent": agent, "cmd": cmd }),
            )
            .await?;
        reply
            .get("task")
            .and_then(Value::as_u64)
            .ok_or_else(|| "peer did not return a task".to_string())
    }

    pub async fn task_status(&self, node: &str, task: u64) -> Result<Value, String> {
        let reply = self
            .request(node, json!({ "type": "status", "task": task }))
            .await?;
        Ok(reply)
    }

    /// Fire-and-forget message to a peer (download parts and similar).
    pub fn send(&self, node: &str, body: Value) -> bool {
        let link = match self.links.lock() {
            Ok(links) => links.get(node).cloned(),
            Err(_) => None,
        };
        match link {
            Some(link) => link.tx.send(body).is_ok(),
            None => false,
        }
    }

    async fn request(&self, node: &str, mut body: Value) -> Result<Value, String> {
        let link = self
            .links
            .lock()
            .map_err(|_| "mesh lock".to_string())?
            .get(node)
            .cloned()
            .ok_or_else(|| format!("peer {node} is not connected"))?;
        let id = self.next_request.fetch_add(1, Ordering::Relaxed);
        body["id"] = json!(id);
        let (tx, rx) = oneshot::channel();
        link.waiters
            .lock()
            .map_err(|_| "mesh lock".to_string())?
            .insert(id, tx);
        if link.tx.send(body).is_err() {
            return Err(format!("peer {node} link closed"));
        }
        match tokio::time::timeout(Duration::from_secs(20), rx).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(_)) => Err(format!("peer {node} dropped the request")),
            Err(_) => Err(format!("peer {node} timed out")),
        }
    }
}

fn local_snapshot(state: &Arc<AppState>) -> Vec<Value> {
    state
        .registry
        .list_agents()
        .iter()
        .map(|agent| {
            json!({
                "id": agent.id,
                "host": agent.host,
                "user": agent.user,
                "os": agent.os,
                "tags": agent.tags,
                "transport": agent.transport.as_str(),
                "online": !state.registry.is_agent_offline(&agent.id),
            })
        })
        .collect()
}

async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    key: &[u8; 32],
    value: &Value,
) -> Result<(), String> {
    let frame = c2_protocol::seal::seal(key, value.to_string().as_bytes());
    c2_noise::write_frame(writer, &frame)
        .await
        .map_err(|error| error.to_string())
}

async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    key: &[u8; 32],
) -> Result<Option<Value>, String> {
    let Some(frame) = c2_noise::read_frame(reader)
        .await
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let Some(plain) = c2_protocol::seal::open(key, &frame) else {
        return Err("mesh frame failed to open".to_string());
    };
    serde_json::from_slice(&plain)
        .map(Some)
        .map_err(|_| "mesh frame is not json".to_string())
}

/// Listens for inbound links; also the place a peer's requests are served.
pub async fn start_listener(
    mesh: Arc<Mesh>,
    state: Arc<AppState>,
    bind: &str,
    port: u16,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind((bind, port)).await?;
    let local = listener.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let allowed = match state.access.lock() {
                Ok(policy) => policy.network_allows_addr(peer),
                Err(_) => false,
            };
            if !allowed {
                tracing::warn!(ip = %peer.ip(), "mesh link refused by firewall");
                continue;
            }
            let mesh = mesh.clone();
            let state = state.clone();
            tokio::spawn(async move {
                if let Err(error) = serve_inbound(stream, mesh, state).await {
                    tracing::debug!(error = %error, "mesh link closed");
                }
            });
        }
    });
    Ok(local)
}

async fn serve_inbound(
    stream: TcpStream,
    mesh: Arc<Mesh>,
    state: Arc<AppState>,
) -> Result<(), String> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let hello = tokio::time::timeout(LINK_TIMEOUT, c2_noise::read_frame(&mut reader))
        .await
        .map_err(|_| "mesh hello timeout".to_string())?
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "mesh hello closed".to_string())?;
    let hello: Value = serde_json::from_slice(&hello).map_err(|_| "mesh hello json".to_string())?;
    if hello.get("type").and_then(Value::as_str) != Some("hello") {
        return Err("mesh hello type".to_string());
    }
    let node = hello
        .get("node")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let client_nonce = hello
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if node.is_empty() || client_nonce.is_empty() || node == mesh.node {
        return Err("mesh hello fields".to_string());
    }
    let server_nonce = random_nonce();
    let gateway = mesh.local_gateway();
    let ui = mesh.local_ui();
    let pubkey = mesh.local_pubkey();
    let _ = (&gateway, &ui, &pubkey);
    let reply = json!({
        "type": "hello-ok",
        "node": mesh.node,
        "nonce": server_nonce,
    });
    c2_noise::write_frame(&mut writer, reply.to_string().as_bytes())
        .await
        .map_err(|error| error.to_string())?;

    let key = derive_key(&mesh.secret, &client_nonce, &server_nonce);
    let Some(ready) = read_message(&mut reader, &key).await? else {
        return Err("mesh ready closed".to_string());
    };
    if ready.get("type").and_then(Value::as_str) != Some("ready") {
        return Err("mesh ready".to_string());
    }
    // The inbound hello is authenticated by the client proving it holds the
    // PSK in its first sealed frame.
    mesh.upsert_peer(&node, "", "", "");
    let ack = json!({ "type": "ready-ok" });
    write_message(&mut writer, &key, &ack).await?;
    tracing::info!(peer = %node, "mesh link up (inbound)");

    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let writer_task = {
        tokio::spawn(async move {
            while let Some(value) = rx.recv().await {
                if write_message(&mut writer, &key, &value).await.is_err() {
                    break;
                }
            }
        })
    };
    // This link can carry our requests too, so a one-way dial is enough for
    // both directions.
    let link = Arc::new(Pending {
        waiters: Mutex::new(HashMap::new()),
        tx: tx.clone(),
    });
    if let Ok(mut links) = mesh.links.lock() {
        links.entry(node.clone()).or_insert_with(|| link.clone());
    }
    // The inbound link carries our snapshot too, so a one-way dial is enough
    // to see each other.
    let snapshot_task = {
        let mesh = mesh.clone();
        let state = state.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                let snapshot = json!({
                    "type": "snapshot",
                    "agents": local_snapshot(&state),
                    "gateway": mesh.local_gateway(),
                    "ui": mesh.local_ui(),
                    "pubkey": mesh.local_pubkey(),
                });
                if tx.send(snapshot).is_err() {
                    break;
                }
                tokio::time::sleep(SNAPSHOT_EVERY).await;
            }
        })
    };

    let result = loop {
        let message = match read_message(&mut reader, &key).await {
            Ok(Some(value)) => value,
            _ => break Ok(()),
        };
        match handle_message(&mesh, &state, &node, message, &tx, &link.waiters).await {
            Ok(()) => {}
            Err(error) => break Err(error),
        }
    };
    snapshot_task.abort();
    writer_task.abort();
    mesh.mark_offline(&node);
    tracing::info!(peer = %node, "mesh link down (inbound)");
    result
}

async fn handle_message(
    mesh: &Mesh,
    state: &Arc<AppState>,
    node: &str,
    message: Value,
    out: &mpsc::UnboundedSender<Value>,
    waiters: &Mutex<HashMap<u64, oneshot::Sender<Value>>>,
) -> Result<(), String> {
    let kind = message.get("type").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").and_then(Value::as_u64).unwrap_or(0);
    // Answers to our own requests.
    if matches!(kind, "command-ack" | "status-result" | "error" | "pong") {
        if let Ok(mut waiters) = waiters.lock() {
            if let Some(waiter) = waiters.remove(&id) {
                let _ = waiter.send(message);
            }
        }
        return Ok(());
    }
    match kind {
        "snapshot" => {
            let agents = message
                .get("agents")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let gateway = message.get("gateway").and_then(Value::as_str).unwrap_or("");
            let ui = message.get("ui").and_then(Value::as_str).unwrap_or("");
            let pubkey = message.get("pubkey").and_then(Value::as_str).unwrap_or("");
            mesh.upsert_peer(node, gateway, ui, pubkey);
            mesh.set_peer_agents(node, agents);
        }
        "command" => {
            let agent = message.get("agent").and_then(Value::as_str).unwrap_or("");
            let cmd = message.get("cmd").and_then(Value::as_str).unwrap_or("");
            if state.registry.get_agent(agent).is_none() {
                let _ = out.send(json!({ "type": "error", "id": id, "error": "no-such-agent" }));
                return Ok(());
            }
            tracing::info!(peer = %node, agent = %agent, "mesh command");
            let task = state.registry.create_task(agent, cmd, None, 300_000);
            state.registry.enqueue(agent, task.id);
            state.registry.push_task(agent, task.id);
            let _ = out.send(json!({ "type": "command-ack", "id": id, "task": task.id }));
        }
        "status" => {
            let task_id = message.get("task").and_then(Value::as_u64).unwrap_or(0);
            let reply = match state.registry.get_task(task_id) {
                Some(task) => json!({
                    "type": "status-result",
                    "id": id,
                    "state": task.state.as_str(),
                    "exitCode": task.exit_code,
                    "output": task.output,
                }),
                None => json!({ "type": "error", "id": id, "error": "no-such-task" }),
            };
            let _ = out.send(reply);
        }
        "download-part" => {
            // A helper node forwarding a chunk stream to the head.
            if let Some(frame) = message.get("frame") {
                let id = frame.get("id").and_then(Value::as_u64).unwrap_or(0);
                if state.downloads.get(id).is_some() {
                    let agent = frame
                        .get("agent")
                        .and_then(Value::as_str)
                        .unwrap_or("mesh")
                        .to_string();
                    crate::downloads::route_frame(state, &agent, frame);
                }
            }
        }
        "ping" => {
            let _ = out.send(json!({ "type": "pong", "id": id }));
        }
        _ => {}
    }
    Ok(())
}

/// Keeps an outbound link to every configured peer alive.
pub fn start_dialer(mesh: Arc<Mesh>, state: Arc<AppState>, peers: Vec<String>) {
    for peer in peers {
        let mesh = mesh.clone();
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                match dial(&mesh, &state, &peer).await {
                    Ok(()) => {}
                    Err(error) => tracing::debug!(peer = %peer, error = %error, "mesh dial failed"),
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
    }
}

async fn dial(mesh: &Arc<Mesh>, state: &Arc<AppState>, addr: &str) -> Result<(), String> {
    let stream = tokio::time::timeout(LINK_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| "mesh connect timeout".to_string())?
        .map_err(|error| format!("mesh connect: {error}"))?;
    let (read_half, mut writer) = stream.into_split();
    let client_nonce = random_nonce();
    let hello = json!({ "type": "hello", "node": mesh.node, "nonce": client_nonce });
    c2_noise::write_frame(&mut writer, hello.to_string().as_bytes())
        .await
        .map_err(|error| error.to_string())?;

    let mut reader = BufReader::new(read_half);
    let reply = tokio::time::timeout(LINK_TIMEOUT, c2_noise::read_frame(&mut reader))
        .await
        .map_err(|_| "mesh hello-ok timeout".to_string())?
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "mesh hello-ok closed".to_string())?;
    let reply: Value =
        serde_json::from_slice(&reply).map_err(|_| "mesh hello-ok json".to_string())?;
    let node = reply
        .get("node")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let server_nonce = reply
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    // The responder proves possession of the PSK by opening our sealed
    // `ready` and answering with a valid sealed `ready-ok`; a relay without
    // the key cannot derive it from the two nonces.
    let key = derive_key(&mesh.secret, &client_nonce, &server_nonce);
    let ready = json!({ "type": "ready" });
    write_message(&mut writer, &key, &ready).await?;
    let ack = read_message(&mut reader, &key)
        .await?
        .ok_or_else(|| "mesh ready-ok closed".to_string())?;
    if ack.get("type").and_then(Value::as_str) != Some("ready-ok") {
        return Err("mesh ready-ok".to_string());
    }
    tracing::info!(peer = %node, addr, "mesh link up (outbound)");
    mesh.upsert_peer(&node, "", "", "");

    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let link = Arc::new(Pending {
        waiters: Mutex::new(HashMap::new()),
        tx: tx.clone(),
    });
    if let Ok(mut links) = mesh.links.lock() {
        links.insert(node.clone(), link.clone());
    }

    let writer_task = {
        tokio::spawn(async move {
            while let Some(value) = rx.recv().await {
                if write_message(&mut writer, &key, &value).await.is_err() {
                    break;
                }
            }
        })
    };

    // Snapshot pump; also refills the peer's agent list.
    let snapshot_task = {
        let mesh = mesh.clone();
        let state = state.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                let snapshot = json!({
                    "type": "snapshot",
                    "agents": local_snapshot(&state),
                    "gateway": mesh.local_gateway(),
                    "ui": mesh.local_ui(),
                    "pubkey": mesh.local_pubkey(),
                });
                if tx.send(snapshot).is_err() {
                    break;
                }
                tokio::time::sleep(SNAPSHOT_EVERY).await;
            }
        })
    };

    loop {
        let message = match read_message(&mut reader, &key).await {
            Ok(Some(value)) => value,
            _ => break,
        };
        if handle_message(mesh, state, &node, message, &tx, &link.waiters)
            .await
            .is_err()
        {
            break;
        }
    }
    snapshot_task.abort();
    writer_task.abort();
    mesh.mark_offline(&node);
    Err("mesh link closed".to_string())
}

/// Builds the mesh view for an agent: every node with its agents.
pub fn snapshot_value(mesh: &Mesh, registry: &Registry, state: &Arc<AppState>) -> Value {
    let agents: Vec<Value> = registry
        .list_agents()
        .iter()
        .map(|agent: &Agent| {
            json!({
                "id": agent.id,
                "host": agent.host,
                "user": agent.user,
                "os": agent.os,
                "tags": agent.tags,
                "transport": agent.transport.as_str(),
                "online": !registry.is_agent_offline(&agent.id),
            })
        })
        .collect();
    let _ = state;
    mesh.all_agents(agents)
}

/// Mesh nodes an agent should be able to reach, for its provisioning config.
pub fn nodes_for_agents(mesh: &Mesh) -> Vec<Value> {
    let mut nodes = vec![json!({
        "node": mesh.node,
        "gateway": mesh.local_gateway(),
        "pubkey": mesh.local_pubkey(),
    })];
    for peer in mesh.peers() {
        if peer.gateway.is_empty() || peer.pubkey.is_empty() {
            continue;
        }
        nodes.push(json!({
            "node": peer.node,
            "gateway": peer.gateway,
            "pubkey": peer.pubkey,
        }));
    }
    nodes
}

/// The credential another node accepts instead of an enrollment token.
pub fn credential(secret: &[u8; 32], agent: &str, pubkey_hex: &str) -> Value {
    let issued = now_ms();
    let proof = format!("credential|{agent}|{pubkey_hex}|{issued}");
    json!({
        "agent": agent,
        "pubkey": pubkey_hex,
        "issued": issued,
        "mac": mac(secret, &proof),
    })
}

/// Verifies a credential presented by an agent that enrolled elsewhere.
pub fn verify_credential(secret: &[u8; 32], value: &Value) -> Option<(String, String)> {
    let agent = value.get("agent")?.as_str()?.to_string();
    let pubkey = value.get("pubkey")?.as_str()?.to_string();
    let issued = value.get("issued")?.as_u64()?;
    let supplied = value.get("mac")?.as_str()?;
    let proof = format!("credential|{agent}|{pubkey}|{issued}");
    let expected = mac(secret, &proof);
    if !c2_noise::constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
        return None;
    }
    Some((agent, pubkey))
}
