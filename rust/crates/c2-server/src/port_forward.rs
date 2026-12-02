//! Server-side TCP port forwarding.
//!
//! The server binds a listener on `[forward] bind` and carries each accepted
//! client to the owning agent over its websocket. This module owns the forward
//! registry, the listener, the firewall gate and the byte bridge that moves
//! `fwd-data`/`fwd-ack` frames between a client socket and its agent.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use c2_protocol::msg;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use crate::AppState;

/// Raw bytes per `fwd-data` frame.
const CHUNK: usize = 16 * 1024;
/// Bytes a stream may carry ahead of the agent's acks.
const WINDOW_BYTES: usize = 1024 * 1024;
/// Server -> client channel depth for one stream.
const STREAM_QUEUE: usize = 64;
/// Total open streams across every forward.
const MAX_STREAMS: usize = 64;
/// Live forwards allowed at once (listeners, fds and firewall rules).
const MAX_FORWARDS: usize = 64;

/// Sending window backed by credits from the far end's `fwd-ack`.
pub struct Window {
    available: AtomicUsize,
    limit: usize,
    notify: tokio::sync::Notify,
}

impl Window {
    pub fn new(bytes: usize) -> Self {
        Self {
            available: AtomicUsize::new(bytes),
            limit: bytes,
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Waits until `n` bytes of window are free, then spends them.
    pub async fn take(&self, n: usize) {
        loop {
            let available = self.available.load(Ordering::SeqCst);
            if available >= n {
                if self
                    .available
                    .compare_exchange(
                        available,
                        available - n,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            self.notify.notified().await;
        }
    }

    /// Credits `n` bytes, never growing past the window size.
    pub fn give(&self, n: usize) {
        let mut available = self.available.load(Ordering::SeqCst);
        loop {
            let next = available.saturating_add(n).min(self.limit);
            match self.available.compare_exchange(
                available,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.notify.notify_one();
                    return;
                }
                Err(current) => available = current,
            }
        }
    }
}

/// One client connection being carried to its agent.
pub struct StreamEntry {
    /// Agent allowed to drive this stream; anything else is rejected.
    pub agent: String,
    /// Forward that accepted this stream, so `forward-stop` can close it.
    pub forward: u64,
    pub to_client: mpsc::Sender<Vec<u8>>,
    pub window: Arc<Window>,
    pub closed: Arc<AtomicBool>,
    /// Wakes both bridge halves when either end closes the stream.
    pub cancel: watch::Sender<bool>,
    /// Forward-level counter, decremented exactly once when the entry leaves
    /// the table (whichever side removes it first).
    active: Arc<AtomicUsize>,
}

/// One live forward: where the server listens, which agent owns it and how to
/// stop the accept loop.
pub struct ForwardEntry {
    pub id: u64,
    pub agent: String,
    pub listen: SocketAddr,
    /// Address the agent dials for every client connection.
    pub target: (String, u16),
    /// Open streams, mirrored from the stream table.
    pub active: Arc<AtomicUsize>,
    pub cancel: watch::Sender<bool>,
}

/// What the operator asked for. `listen_port: None` listens on the target
/// port; `Some(0)` picks an ephemeral port (tests and `listen=0`).
pub struct StartRequest {
    pub agent: String,
    pub target_port: u16,
    pub listen_port: Option<u16>,
    pub target: Option<(String, u16)>,
}

fn endpoint_text(target: &(String, u16)) -> String {
    format!("{}:{}", target.0, target.1)
}

fn state_name(state: &AppState, agent: &str) -> &'static str {
    if state.is_connected(agent) {
        "ready"
    } else {
        "waiting"
    }
}

/// The transport a forward returns its agent to once the last one stops: the
/// provisioning record wins, otherwise what the agent was observed running.
fn baseline_transport(state: &AppState, agent: &str) -> String {
    state
        .provision
        .get(agent)
        .map(|row| row.transport)
        .unwrap_or_else(|| {
            state
                .registry
                .get_agent(agent)
                .map(|viewed| viewed.transport.as_str().to_string())
                .unwrap_or_else(|| "poll".to_string())
        })
}

/// Binds the client-facing listener and records the forward. The accept loop
/// applies the firewall on each connection; until Task 4 it closes every
/// accepted socket.
pub async fn start(state: &Arc<AppState>, req: StartRequest) -> Result<Value, String> {
    if state.registry.get_agent(&req.agent).is_none() {
        return Err("unknown-agent".to_string());
    }
    if req.target_port == 0 {
        return Err("port-required".to_string());
    }
    if state.forwards.lock().expect("forwards").len() >= MAX_FORWARDS {
        return Err("forward-limit".to_string());
    }

    // The transport the agent returns to once the forward stops. A forward
    // only moves data over the websocket, so anything else is upgraded for
    // its lifetime; the response tells the operator about that switch.
    let baseline = baseline_transport(state, &req.agent);

    // No `listen` means "same port as the target", which is the documented
    // default; only an explicit 0 asks for an ephemeral port.
    let listen_port = req.listen_port.unwrap_or(req.target_port);
    let bind = state.forward_bind.lock().expect("forward bind").clone();
    let listener = if listen_port == 0 {
        // Tests and `listen=0` ask for an ephemeral port. The real address is
        // returned in the `listen` field.
        TcpListener::bind(("127.0.0.1", 0)).await
    } else {
        TcpListener::bind((bind.as_str(), listen_port)).await
    };
    let listener = match listener {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            return Err("port-in-use".to_string());
        }
        Err(error) => return Err(format!("bind-failed: {error}")),
    };
    let listen = listener
        .local_addr()
        .map_err(|error| format!("bind-failed: {error}"))?;

    let target = req
        .target
        .clone()
        .unwrap_or_else(|| ("127.0.0.1".to_string(), req.target_port));

    // Fail closed: a configured firewall that cannot admit the port must not
    // leave a listener the operator believes is protected.
    let firewall = state.access.lock().expect("access").firewall.clone();
    if let Err(error) = crate::access::open_port(&firewall, crate::access::Proto::Tcp, listen.port())
    {
        drop(listener);
        return Err(error);
    }

    // Pin the attach for the forward's whole life; a dns/mail baseline is
    // upgraded to ws. A failure only logs: the agent may already be on ws, or
    // still upgrading.
    if let Err(error) = crate::attach::begin_forward(state, &req.agent) {
        tracing::debug!(agent = %req.agent, error = %error, "forward attach deferred");
    }

    // Forward ids and stream ids share the global counter; they are separate
    // namespaces and never collide in a frame.
    let id = state.next_stream.fetch_add(1, Ordering::SeqCst) + 1;
    let (cancel, mut cancel_rx) = watch::channel(false);
    let active = Arc::new(AtomicUsize::new(0));
    let accept_state = state.clone();
    let accept_agent = req.agent.clone();
    let accept_target = target.clone();
    let accept_active = active.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_rx.changed() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            // Firewall first: an unlisted peer never reaches
                            // the agent and no frame is queued for it.
                            let allowed = accept_state
                                .access
                                .lock()
                                .expect("access")
                                .network_allows(peer.ip());
                            if allowed {
                                tokio::spawn(handle_client(
                                    accept_state.clone(),
                                    accept_agent.clone(),
                                    id,
                                    accept_target.clone(),
                                    stream,
                                    accept_active.clone(),
                                ));
                            } else {
                                tracing::debug!(peer = %peer, "forward connection refused by firewall");
                            }
                        }
                        Err(error) => {
                            tracing::debug!(error = %error, "forward accept failed");
                            break;
                        }
                    }
                }
            }
        }
    });

    state.forwards.lock().expect("forwards").insert(
        id,
        ForwardEntry {
            id,
            agent: req.agent.clone(),
            listen,
            target: target.clone(),
            active,
            cancel,
        },
    );
    let target_text = endpoint_text(&target);
    let agent_state = state_name(state, &req.agent);
    tracing::info!(id, agent = %req.agent, listen = %listen, target = %target_text, "forward listening");
    let mut info = json!({
        "id": id,
        "agent": req.agent,
        "listen": listen.to_string(),
        "target": target_text,
        "streams": 0,
        "state": agent_state,
    });
    if baseline != "ws" {
        info["transportChange"] = json!({
            "from": baseline,
            "to": "ws",
            "restore": true,
        });
        info["warning"] = json!(format!(
            "{} {} taşımasından geçici olarak WebSocket'e alınacak; forward durunca geri dönecek",
            req.agent, baseline
        ));
    }
    Ok(info)
}

/// A forward snapshot taken while the registry lock is held, so `list` does
/// not hold two locks at once.
struct ListRow {
    id: u64,
    agent: String,
    listen: SocketAddr,
    target: (String, u16),
    streams: usize,
}

/// Every live forward, shaped like the admin/API response.
pub fn list(state: &AppState) -> Vec<Value> {
    let rows: Vec<ListRow> = {
        let forwards = state.forwards.lock().expect("forwards");
        forwards
            .values()
            .map(|entry| ListRow {
                id: entry.id,
                agent: entry.agent.clone(),
                listen: entry.listen,
                target: entry.target.clone(),
                streams: entry.active.load(Ordering::SeqCst),
            })
            .collect()
    };
    rows.into_iter()
        .map(|row| {
            let agent_state = state_name(state, &row.agent);
            let baseline = baseline_transport(state, &row.agent);
            let mut info = json!({
                "id": row.id,
                "agent": row.agent,
                "listen": row.listen.to_string(),
                "target": endpoint_text(&row.target),
                "streams": row.streams,
                "state": agent_state,
            });
            if baseline != "ws" {
                info["transportChange"] = json!({
                    "from": baseline,
                    "to": "ws",
                    "restore": true,
                });
            }
            info
        })
        .collect()
}

/// Stops one forward: the accept loop is cancelled, the iptables rule (if
/// any) is removed and the attach reference is dropped.
pub fn stop(state: &AppState, id: u64) -> Result<Value, String> {
    let Some(entry) = state.forwards.lock().expect("forwards").remove(&id) else {
        return Err("unknown-forward".to_string());
    };
    let _ = entry.cancel.send(true);
    // Close the client connections this forward accepted: stopping a forward
    // must not leave live tunnels behind.
    let streams: Vec<u64> = state
        .streams
        .lock()
        .expect("streams")
        .iter()
        .filter(|(_, stream)| stream.forward == id)
        .map(|(stream_id, _)| *stream_id)
        .collect();
    for stream_id in streams {
        close_stream(state, stream_id, Some("forward-stopped"), true);
    }
    let firewall = state.access.lock().expect("access").firewall.clone();
    crate::access::close_port(&firewall, crate::access::Proto::Tcp, entry.listen.port());
    crate::attach::leave(state, &entry.agent);
    tracing::info!(id, agent = %entry.agent, "forward stopped");
    Ok(json!({ "ok": true, "id": id }))
}

/// Stops every forward (server shutdown, ahead of the iptables cleanup).
pub fn stop_all(state: &AppState) {
    let ids: Vec<u64> = state
        .forwards
        .lock()
        .expect("forwards")
        .keys()
        .copied()
        .collect();
    for id in ids {
        if let Err(error) = stop(state, id) {
            tracing::warn!(id, error = %error, "forward stop failed");
        }
    }
}

/// Stops every forward owned by `agent` (uninstall, revoke, transport change).
pub fn stop_for_agent(state: &AppState, agent: &str) {
    let ids: Vec<u64> = {
        let forwards = state.forwards.lock().expect("forwards");
        forwards
            .values()
            .filter(|entry| entry.agent == agent)
            .map(|entry| entry.id)
            .collect()
    };
    for id in ids {
        if let Err(error) = stop(state, id) {
            tracing::warn!(id, agent = %agent, error = %error, "forward stop failed");
        }
    }
}

/// Number of live streams owned by `agent` (used by attach's lifetime policy).
pub fn active_streams(state: &AppState, agent: &str) -> usize {
    state
        .streams
        .lock()
        .expect("streams")
        .values()
        .filter(|entry| entry.agent == agent)
        .count()
}

/// Removes a stream from the table once. The owner's counter drops exactly
/// once, whichever side gets here first; the other bridge half is woken by the
/// cancellation channel. `notify_agent` sends the peer `fwd-close` (a
/// client-initiated end must tear down the agent's target socket).
fn close_stream(state: &AppState, id: u64, reason: Option<&str>, notify_agent: bool) {
    let Some(entry) = state.streams.lock().expect("streams").remove(&id) else {
        return;
    };
    entry.closed.store(true, Ordering::SeqCst);
    let _ = entry.cancel.send(true);
    entry.active.fetch_sub(1, Ordering::SeqCst);
    if notify_agent {
        let mut frame = json!({ "type": msg::FWD_CLOSE, "id": id });
        if let Some(reason) = reason {
            frame["reason"] = json!(reason);
        }
        if !state.send_to_agent(&entry.agent, &frame) {
            // The socket's writer queue is full: park the close on the control
            // queue so drain delivers it instead of dropping it silently.
            state
                .registry
                .enqueue_control(&entry.agent, frame.to_string());
        }
    }
    tracing::debug!(stream = id, agent = %entry.agent, reason = ?reason, "forward stream closed");
}

/// Carries one accepted client socket to `agent`: registers the stream, asks
/// the agent to dial the fixed target and runs the two bridge halves until
/// either end closes.
async fn handle_client(
    state: Arc<AppState>,
    agent: String,
    forward: u64,
    target: (String, u16),
    stream: TcpStream,
    active: Arc<AtomicUsize>,
) {
    let id = state.next_stream.fetch_add(1, Ordering::SeqCst) + 1;
    let (to_client, mut to_client_rx) = mpsc::channel::<Vec<u8>>(STREAM_QUEUE);
    let window = Arc::new(Window::new(WINDOW_BYTES));
    let closed = Arc::new(AtomicBool::new(false));
    let (cancel, up_cancel) = watch::channel(false);
    let down_cancel = cancel.subscribe();
    // The cap and the insert are one critical section: two accepted clients
    // cannot both pass a stale length check.
    {
        let mut streams = state.streams.lock().expect("streams");
        if streams.len() >= MAX_STREAMS {
            tracing::debug!(agent = %agent, limit = MAX_STREAMS, "forward stream limit reached");
            return;
        }
        streams.insert(
            id,
            StreamEntry {
                agent: agent.clone(),
                forward,
                to_client,
                window: window.clone(),
                closed: closed.clone(),
                cancel,
                active: active.clone(),
            },
        );
    }
    active.fetch_add(1, Ordering::SeqCst);

    // The listener outlives the socket, so the agent is normally connected.
    // If it is not, wait out `connect_wait_secs` before dropping the client.
    if !state.is_connected(&agent) {
        let wait = state.forward_wait_secs.load(Ordering::SeqCst);
        if !crate::attach::wait_connected(&state, &agent, Duration::from_secs(wait.max(1))).await {
            tracing::debug!(agent = %agent, stream = id, "forward client dropped: agent unavailable");
            close_stream(&state, id, Some("agent-unavailable"), false);
            return;
        }
    }

    // A stop (or agent loss) while we waited already removed the stream; do
    // not dial the target for a forward that no longer exists.
    if !state.streams.lock().expect("streams").contains_key(&id) {
        tracing::debug!(agent = %agent, stream = id, "forward client dropped: stream already closed");
        return;
    }

    let open = json!({
        "type": msg::FWD_OPEN,
        "id": id,
        "host": target.0,
        "port": target.1,
    });
    if !state.send_to_agent(&agent, &open) {
        tracing::debug!(agent = %agent, stream = id, "forward client dropped: agent socket closed");
        close_stream(&state, id, Some("agent-unavailable"), false);
        return;
    }

    let (mut reader, mut writer) = tokio::io::split(stream);

    // client -> agent: read, wait for window credit, then emit `fwd-data`.
    let up_state = state.clone();
    let up_agent = agent.clone();
    let up_window = window.clone();
    let up_closed = closed.clone();
    let mut up_cancel = up_cancel;
    tokio::spawn(async move {
        let mut buffer = vec![0u8; CHUNK];
        loop {
            if up_closed.load(Ordering::SeqCst) {
                break;
            }
            let read = tokio::select! {
                _ = up_cancel.changed() => break,
                result = reader.read(&mut buffer) => result,
            };
            match read {
                Ok(0) => break,
                Ok(n) => {
                    let acquired = tokio::select! {
                        _ = up_cancel.changed() => false,
                        _ = up_window.take(n) => true,
                    };
                    if !acquired {
                        break;
                    }
                    let frame = json!({
                        "type": msg::FWD_DATA,
                        "id": id,
                        "data": c2_protocol::b64_encode(&buffer[..n]),
                    });
                    if !up_state.send_to_agent(&up_agent, &frame) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        close_stream(&up_state, id, Some("client-eof"), true);
    });

    // agent -> client: write queued bytes, then credit the agent's window.
    let down_state = state.clone();
    let down_agent = agent.clone();
    let mut down_cancel = down_cancel;
    tokio::spawn(async move {
        loop {
            let out = tokio::select! {
                _ = down_cancel.changed() => break,
                data = to_client_rx.recv() => data,
            };
            match out {
                Some(bytes) => {
                    // A slow client must not pin this task past a stop or an
                    // agent loss; cancel the write instead of awaiting it.
                    let written = tokio::select! {
                        _ = down_cancel.changed() => break,
                        result = writer.write_all(&bytes) => result,
                    };
                    if written.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                    let frame = json!({
                        "type": msg::FWD_ACK,
                        "id": id,
                        "n": bytes.len() as u64,
                    });
                    if !down_state.send_to_agent(&down_agent, &frame) {
                        break;
                    }
                }
                None => break,
            }
        }
        let _ = writer.shutdown().await;
        close_stream(&down_state, id, Some("agent-eof"), true);
    });
}

/// Routes one agent-originated forward frame. Frames from an agent that does
/// not own the stream are dropped, so one agent cannot inject into another's
/// flow.
pub fn route_frame(state: &AppState, agent: &str, value: &Value) {
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return;
    };
    let Some(id) = value.get("id").and_then(Value::as_u64) else {
        return;
    };

    let close_reason = {
        let streams = state.streams.lock().expect("streams");
        let Some(entry) = streams.get(&id) else {
            tracing::debug!(agent = %agent, stream = id, kind = %kind, "forward frame for an unknown stream");
            return;
        };
        if entry.agent != agent {
            tracing::warn!(
                agent = %agent,
                owner = %entry.agent,
                stream = id,
                kind = %kind,
                "forward frame rejected: owner mismatch"
            );
            return;
        }
        match kind {
            msg::FWD_OPENED => {
                // The agent reports the target is up; the stream is usable
                // with or without this frame, so it is only logged.
                tracing::debug!(agent = %agent, stream = id, "forward stream opened by agent");
                None
            }
            msg::FWD_DATA => {
                let Some(bytes) = value
                    .get("data")
                    .and_then(Value::as_str)
                    .and_then(c2_protocol::b64_decode)
                else {
                    return;
                };
                if entry.to_client.try_send(bytes).is_err() {
                    Some("queue-full")
                } else {
                    None
                }
            }
            msg::FWD_ACK => {
                let credit = value.get("n").and_then(Value::as_u64).unwrap_or(0);
                entry.window.give(credit as usize);
                None
            }
            msg::FWD_CLOSE => Some("agent-close"),
            msg::FWD_ERROR => {
                tracing::warn!(
                    agent = %agent,
                    stream = id,
                    error = ?value.get("error"),
                    "forward stream failed on the agent"
                );
                Some("agent-error")
            }
            _ => None,
        }
    };

    if let Some(reason) = close_reason {
        // A full queue or an agent error tears down the target socket; an
        // agent-initiated close needs no echo.
        let notify_agent = reason == "queue-full";
        close_stream(state, id, Some(reason), notify_agent);
    }
}

/// The agent's websocket is gone: close its streams. Listeners stay bound and
/// serve new connections once the agent reconnects.
pub fn agent_gone(state: &AppState, agent: &str) {
    let ids: Vec<u64> = {
        let streams = state.streams.lock().expect("streams");
        streams
            .iter()
            .filter(|(_, entry)| entry.agent == agent)
            .map(|(id, _)| *id)
            .collect()
    };
    for id in ids {
        close_stream(state, id, Some("agent-gone"), false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{Firewall, FirewallMode, Rules};
    use c2_protocol::{b64_decode, b64_encode, msg};
    use c2_registry::{Agent, Transport};
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("c2-forward-{tag}-{}-{stamp}", std::process::id()))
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
        *state.forward_bind.lock().expect("forward bind") = "127.0.0.1".to_string();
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

    fn request(agent: &str, listen_port: Option<u16>) -> StartRequest {
        StartRequest {
            agent: agent.to_string(),
            target_port: 3389,
            listen_port,
            target: None,
        }
    }

    fn listen_addr(info: &Value) -> SocketAddr {
        info.get("listen")
            .and_then(Value::as_str)
            .expect("listen")
            .parse()
            .expect("listen addr")
    }

    #[tokio::test]
    async fn start_binds_and_lists_a_forward() {
        let state = test_state("list");
        state.registry.upsert_agent(agent("a1", Transport::Poll));

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let addr = listen_addr(&info);
        assert!(addr.port() > 0, "ephemeral listen port was not returned");
        assert_eq!(info["agent"], "a1");
        assert_eq!(info["target"], "127.0.0.1:3389");

        let rows = list(&state);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["agent"], "a1");
        assert_eq!(rows[0]["listen"], addr.to_string());
        assert_eq!(rows[0]["target"], "127.0.0.1:3389");
        assert_eq!(rows[0]["streams"].as_u64(), Some(0));
        assert_eq!(rows[0]["state"], "waiting");

        stop(&state, info["id"].as_u64().expect("id")).expect("stop");
    }

    #[tokio::test]
    async fn second_forward_on_the_same_port_fails_with_port_in_use() {
        let state = test_state("in-use");
        state.registry.upsert_agent(agent("a1", Transport::Poll));

        let first = start(&state, request("a1", Some(0))).await.expect("first");
        let port = listen_addr(&first).port();

        let error = start(&state, request("a1", Some(port))).await.unwrap_err();
        assert_eq!(error, "port-in-use");
        assert_eq!(list(&state).len(), 1, "the failed forward was registered");

        stop(&state, first["id"].as_u64().expect("id")).expect("stop");
    }

    async fn free_port() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("free bind");
        listener.local_addr().expect("free addr").port()
    }

    #[tokio::test]
    async fn default_listen_port_is_the_target_port() {
        let state = test_state("default-listen");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        let target = free_port().await;

        let mut req = request("a1", None);
        req.target_port = target;
        let info = start(&state, req).await.expect("start");
        assert_eq!(
            listen_addr(&info).port(),
            target,
            "an omitted listen must reuse the target port"
        );

        stop(&state, info["id"].as_u64().expect("id")).expect("stop");
    }

    #[tokio::test]
    async fn forward_limit_is_enforced() {
        let state = test_state("forward-limit");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        for _ in 0..MAX_FORWARDS {
            let (cancel, _) = watch::channel(false);
            let id = state.next_stream.fetch_add(1, Ordering::SeqCst) + 1;
            state.forwards.lock().expect("forwards").insert(
                id,
                ForwardEntry {
                    id,
                    agent: "a1".to_string(),
                    listen: "127.0.0.1:0".parse().expect("addr"),
                    target: ("127.0.0.1".to_string(), 3389),
                    active: Arc::new(AtomicUsize::new(0)),
                    cancel,
                },
            );
        }
        let error = start(&state, request("a1", Some(0))).await.unwrap_err();
        assert_eq!(error, "forward-limit");
    }

    #[tokio::test]
    async fn stop_for_agent_releases_its_listeners() {
        let state = test_state("stop-agent");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let port = listen_addr(&info).port();

        stop_for_agent(&state, "a1");
        assert!(list(&state).is_empty());

        // The accept task drops the listener when it observes the cancel;
        // give it a moment before rebinding the same port.
        let mut again = Err("port-in-use".to_string());
        for _ in 0..50 {
            again = start(&state, request("a1", Some(port))).await;
            if again.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(again.is_ok(), "port was not released: {again:?}");
        stop(&state, again.unwrap()["id"].as_u64().expect("id")).expect("stop");
    }

    #[tokio::test]
    async fn unknown_agent_is_rejected() {
        let state = test_state("unknown");
        let error = start(&state, request("ghost", Some(0))).await.unwrap_err();
        assert_eq!(error, "unknown-agent");
        assert!(list(&state).is_empty(), "a listener was left behind");
    }

    #[tokio::test]
    async fn stop_closes_the_listener_and_forgets_the_forward() {
        let state = test_state("stop");
        state.registry.upsert_agent(agent("a1", Transport::Poll));

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let id = info["id"].as_u64().expect("id");
        let port = listen_addr(&info).port();

        stop(&state, id).expect("stop");
        assert!(list(&state).is_empty());

        // The accept task drops the listener when it sees the cancel. Give it
        // a moment, then the port must be bindable again.
        let mut rebound = None;
        for _ in 0..100 {
            match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                Ok(listener) => {
                    rebound = Some(listener);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
        assert!(rebound.is_some(), "port {port} was not released");
    }

    #[tokio::test]
    async fn native_firewall_rejects_a_non_allowlisted_peer() {
        let state = test_state("firewall");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        state.access.lock().expect("access").firewall = Firewall {
            mode: FirewallMode::Native,
            allow: Rules::parse(&["10.0.0.0/8"]).expect("rules"),
            allow_loopback: false,
            ..Firewall::default()
        };

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let addr = listen_addr(&info);

        let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut buffer = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buffer))
            .await
            .expect("accept loop never closed the socket");
        match read {
            Ok(0) => {}
            Err(_) => {}
            Ok(n) => panic!("expected EOF, read {n} byte(s) from a rejected peer"),
        }
        // A rejected client must not disturb the forward's registry entry.
        assert_eq!(list(&state).len(), 1);

        stop(&state, info["id"].as_u64().expect("id")).expect("stop");
    }

    /// Registers a fake agent websocket and returns the server->agent side so
    /// the test can play the agent.
    fn connected_agent(state: &Arc<AppState>, id: &str) -> mpsc::Receiver<crate::Outbound> {
        let (tx, rx) = mpsc::channel(64);
        state.sockets.lock().expect("sockets").insert(
            id.to_string(),
            crate::SocketEntry { conn_id: 1, tx },
        );
        rx
    }

    async fn next_frame(rx: &mut mpsc::Receiver<crate::Outbound>) -> Value {
        loop {
            let out = timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("timed out waiting for an agent frame")
                .expect("agent channel closed");
            if let crate::Outbound::Text(text) = out {
                return serde_json::from_str(&text).expect("frame json");
            }
        }
    }

    async fn frame_matching(
        rx: &mut mpsc::Receiver<crate::Outbound>,
        kind: &str,
    ) -> Value {
        loop {
            let frame = next_frame(rx).await;
            if frame.get("type").and_then(Value::as_str) == Some(kind) {
                return frame;
            }
        }
    }

    /// An echo server standing in for the service on the agent's host.
    async fn echo_server() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("echo bind");
        let port = listener.local_addr().expect("echo addr").port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.into_split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        (port, server)
    }

    #[tokio::test]
    async fn forwarding_moves_bytes_both_ways() {
        let state = test_state("bridge");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        let mut rx = connected_agent(&state, "a1");
        let (echo_port, _echo) = echo_server().await;

        let mut req = request("a1", Some(0));
        req.target = Some(("127.0.0.1".to_string(), echo_port));
        let info = start(&state, req).await.expect("start");
        let addr = listen_addr(&info);
        let id = info["id"].as_u64().expect("id");

        let mut client = TcpStream::connect(addr).await.expect("client connect");
        let open = frame_matching(&mut rx, msg::FWD_OPEN).await;
        let stream_id = open["id"].as_u64().expect("stream id");
        assert_eq!(open["host"], "127.0.0.1");
        assert_eq!(open["port"].as_u64(), Some(echo_port as u64));

        // Play the agent: dial the fixed target and echo its bytes back.
        let mut target = TcpStream::connect(("127.0.0.1", echo_port))
            .await
            .expect("target connect");
        route_frame(
            &state,
            "a1",
            &json!({ "type": msg::FWD_OPENED, "id": stream_id }),
        );

        client.write_all(b"merhaba").await.expect("client write");
        let data = frame_matching(&mut rx, msg::FWD_DATA).await;
        assert_eq!(data["id"].as_u64(), Some(stream_id));
        let payload = b64_decode(data["data"].as_str().expect("data")).expect("b64");
        assert_eq!(payload, b"merhaba");
        target.write_all(&payload).await.expect("target write");
        route_frame(
            &state,
            "a1",
            &json!({ "type": msg::FWD_ACK, "id": stream_id, "n": payload.len() as u64 }),
        );

        let mut echoed = vec![0u8; payload.len()];
        target.read_exact(&mut echoed).await.expect("target read");
        route_frame(
            &state,
            "a1",
            &json!({ "type": msg::FWD_DATA, "id": stream_id, "data": b64_encode(&echoed) }),
        );

        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(2), client.read_exact(&mut got))
            .await
            .expect("client read timed out")
            .expect("client read");
        assert_eq!(got, b"merhaba");
        assert_eq!(active_streams(&state, "a1"), 1);

        stop(&state, id).expect("stop");
    }

    #[tokio::test]
    async fn client_disconnect_closes_the_agent_stream() {
        let state = test_state("client-eof");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        let mut rx = connected_agent(&state, "a1");

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let addr = listen_addr(&info);
        let id = info["id"].as_u64().expect("id");

        let client = TcpStream::connect(addr).await.expect("client connect");
        let open = frame_matching(&mut rx, msg::FWD_OPEN).await;
        let stream_id = open["id"].as_u64().expect("stream id");

        // The client goes away without the agent ever opening the target.
        drop(client);

        let close = frame_matching(&mut rx, msg::FWD_CLOSE).await;
        assert_eq!(close["id"].as_u64(), Some(stream_id));

        for _ in 0..100 {
            if active_streams(&state, "a1") == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(active_streams(&state, "a1"), 0);

        stop(&state, id).expect("stop");
    }

    #[tokio::test]
    async fn stop_closes_open_streams() {
        let state = test_state("stop-streams");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        let mut rx = connected_agent(&state, "a1");

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let addr = listen_addr(&info);
        let id = info["id"].as_u64().expect("id");

        let mut client = TcpStream::connect(addr).await.expect("client connect");
        let open = frame_matching(&mut rx, msg::FWD_OPEN).await;
        let stream_id = open["id"].as_u64().expect("stream id");

        stop(&state, id).expect("stop");

        let mut buffer = [0u8; 4];
        let read = timeout(Duration::from_secs(2), client.read(&mut buffer)).await;
        assert!(
            matches!(read, Ok(Ok(0))),
            "client socket survived the forward stop: {read:?}"
        );
        assert_eq!(active_streams(&state, "a1"), 0);
        let close = frame_matching(&mut rx, msg::FWD_CLOSE).await;
        assert_eq!(close["id"].as_u64(), Some(stream_id));
    }

    #[tokio::test]
    async fn frames_from_a_different_agent_are_rejected() {
        let state = test_state("foreign");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        let mut rx = connected_agent(&state, "a1");

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let addr = listen_addr(&info);
        let id = info["id"].as_u64().expect("id");

        let mut client = TcpStream::connect(addr).await.expect("client connect");
        let open = frame_matching(&mut rx, msg::FWD_OPEN).await;
        let stream_id = open["id"].as_u64().expect("stream id");

        route_frame(
            &state,
            "a2",
            &json!({ "type": msg::FWD_DATA, "id": stream_id, "data": b64_encode(b"nope") }),
        );
        let mut early = [0u8; 4];
        let leaked = timeout(Duration::from_millis(250), client.read(&mut early)).await;
        assert!(leaked.is_err(), "another agent's data reached the client");
        assert_eq!(active_streams(&state, "a1"), 1, "the stream was closed");

        route_frame(
            &state,
            "a1",
            &json!({ "type": msg::FWD_DATA, "id": stream_id, "data": b64_encode(b"okay") }),
        );
        let mut got = [0u8; 4];
        timeout(Duration::from_secs(2), client.read_exact(&mut got))
            .await
            .expect("client read timed out")
            .expect("client read");
        assert_eq!(&got, b"okay");

        stop(&state, id).expect("stop");
    }

    #[tokio::test]
    async fn agent_gone_closes_open_streams() {
        let state = test_state("agent-gone");
        state.registry.upsert_agent(agent("a1", Transport::Ws));
        let mut rx = connected_agent(&state, "a1");

        let info = start(&state, request("a1", Some(0))).await.expect("start");
        let addr = listen_addr(&info);
        let id = info["id"].as_u64().expect("id");

        let mut first = TcpStream::connect(addr).await.expect("first connect");
        let _ = frame_matching(&mut rx, msg::FWD_OPEN).await;
        let mut second = TcpStream::connect(addr).await.expect("second connect");
        let _ = frame_matching(&mut rx, msg::FWD_OPEN).await;
        assert_eq!(active_streams(&state, "a1"), 2);

        agent_gone(&state, "a1");

        for client in [&mut first, &mut second] {
            let mut buffer = [0u8; 1];
            let read = timeout(Duration::from_secs(2), client.read(&mut buffer))
                .await
                .expect("client socket was not closed")
                .expect("client read");
            assert_eq!(read, 0, "expected EOF on the forwarded client");
        }
        assert_eq!(active_streams(&state, "a1"), 0);

        stop(&state, id).expect("stop");
    }
}
