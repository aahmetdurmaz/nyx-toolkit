//! WebSocket push transport, mirroring `server/ws.js`.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket};
use c2_protocol::{msg, nyx, validate};
use c2_registry::{Agent, TaskState, Transport};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio::time::{interval, sleep, MissedTickBehavior};

use crate::{AppState, Outbound, SocketEntry};

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const PING_EVERY: Duration = Duration::from_secs(15);
const OFFLINE_AFTER: Duration = Duration::from_secs(90);

pub async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Outbound>();
    let conn_id = state.next_conn_id();

    let mut agent_id: Option<String> = None;
    let mut hellod = false;
    let hello_deadline = sleep(HELLO_TIMEOUT);
    tokio::pin!(hello_deadline);
    let mut ping = interval(PING_EVERY);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut alive = true;
    let mut misses: u64 = 0;
    let mut work_rx = state.registry.subscribe_work();
    // Set once the agent speaks nyx packets (its hello arrives as a binary
    // message); every frame to it is then a packet too.
    let mut nyx = false;

    'conn: loop {
        tokio::select! {
            _ = &mut hello_deadline, if !hellod => break,

            _ = ping.tick(), if hellod => {
                if !alive {
                    misses += 1;
                    if misses * PING_EVERY.as_secs() >= OFFLINE_AFTER.as_secs() {
                        break;
                    }
                } else {
                    misses = 0;
                }
                alive = false;
                if sink.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }

            out = rx.recv() => {
                match out {
                    Some(Outbound::Text(text)) => {
                        if !push(&mut sink, nyx, text).await {
                            break;
                        }
                    }
                    Some(Outbound::Ping) => {
                        if sink.send(Message::Ping(Bytes::new())).await.is_err() {
                            break;
                        }
                    }
                    Some(Outbound::Close) | None => break,
                }
            }

            received = stream.next() => {
                let Some(Ok(message)) = received else { break };
                match message {
                    Message::Ping(payload) => {
                        let _ = sink.send(Message::Pong(payload)).await;
                    }
                    Message::Pong(_) => {
                        alive = true;
                        misses = 0;
                        if let Some(id) = &agent_id {
                            state.registry.touch_agent(id);
                        }
                    }
                    message @ (Message::Text(_) | Message::Binary(_)) => {
                        let values: Vec<Value> = match message {
                            Message::Binary(data) => {
                                nyx = true;
                                match nyx::decode_bundle(&data) {
                                    Ok(packets) => {
                                        packets.iter().filter_map(nyx::Packet::to_value).collect()
                                    }
                                    Err(_) => continue,
                                }
                            }
                            Message::Text(text) => {
                                serde_json::from_str::<Value>(text.as_str()).into_iter().collect()
                            }
                            _ => Vec::new(),
                        };
                        for value in values {
                        if let Err(error) = validate(&value) {
                            tracing::trace!(error = %error, "agent frame rejected by validation");
                            continue;
                        }
                        tracing::trace!("agent frame received");
                        match value.get("type").and_then(Value::as_str) {
                            Some(msg::HELLO) => {
                                if hellod {
                                    continue;
                                }
                                let id = value
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_string();
                                if id.is_empty() {
                                    break 'conn;
                                }
                                let presented = value
                                    .get("token")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default();
                                let shared = presented == state.token;
                                if !shared
                                    && !state
                                        .identities
                                        .verify_channel_token(&id, presented)
                                {
                                    tracing::warn!(agent = %id, "agent hello with a bad token");
                                    break 'conn;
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
                                let tags = state.effective_tags(&id, tags);
                                state.registry.upsert_agent(Agent {
                                    id: id.clone(),
                                    host: value.get("host").and_then(Value::as_str).unwrap_or("").to_string(),
                                    user: value.get("user").and_then(Value::as_str).unwrap_or("").to_string(),
                                    os: value.get("os").and_then(Value::as_str).unwrap_or("").to_string(),
                                    tags,
                                    transport: Transport::Ws,
                                    last_seen: 0,
                                    last_beacon: 0,
                                    connected: false,
                                });
                                state.registry.set_transport(&id, Transport::Ws);
                                state.registry.set_connected(&id, true);
                                state.sockets.lock().expect("sockets mutex").insert(
                                    id.clone(),
                                    SocketEntry { conn_id, tx: tx.clone() },
                                );
                                let hello_host = value
                                    .get("host")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let hello_user = value
                                    .get("user")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                tracing::info!(
                                    agent = %id,
                                    host = %hello_host,
                                    user = %hello_user,
                                    "agent connected (websocket)"
                                );
                                if state.pty_attached(&id) {
                                    // Someone is already watching this agent's
                                    // terminal: warm the shell up right away.
                                    let _ = push(
                                        &mut sink,
                                        nyx,
                                        json!({ "type": msg::PTY_OPEN }).to_string(),
                                    )
                                    .await;
                                }
                                agent_id = Some(id.clone());
                                hellod = true;
                                state.register_messages(&id);
                                // A ws hello from an agent whose baseline is
                                // poll is a leftover socket (crashed server,
                                // finished attach): send it back.
                                crate::attach::reconcile(&state, &id);
                                drain(&state, &id, &mut sink, nyx).await;
                            }
                            Some(msg::DONE) => {
                                let Some(id) = &agent_id else { continue };
                                let _ = id;
                                let Some(task_id) = value.get("task").and_then(Value::as_u64) else {
                                    continue;
                                };
                                let task_state = value
                                    .get("state")
                                    .and_then(Value::as_str)
                                    .and_then(TaskState::parse)
                                    .filter(|state| matches!(state, TaskState::Done | TaskState::Error | TaskState::Timeout))
                                    .unwrap_or(TaskState::Done);
                                let exit_code = value.get("exitCode").and_then(Value::as_i64);
                                let output = value.get("output").and_then(Value::as_str).unwrap_or("");
                                tracing::debug!(
                                    agent = %id,
                                    task = task_id,
                                    state = %task_state.as_str(),
                                    exit = ?exit_code,
                                    bytes = output.len(),
                                    "task result"
                                );
                                state.registry.finish_task(task_id, task_state, exit_code, output);
                            }
                            Some(msg::PTY_OUT) => {
                                let Some(id) = &agent_id else { continue };
                                let Some(data) = value.get("data").and_then(Value::as_str) else {
                                    continue;
                                };
                                if let Some(bytes) = c2_protocol::b64_decode(data) {
                                    state.send_pty(id, &bytes);
                                }
                            }
                            Some(msg::DL_BEGIN) | Some(msg::DL_CHUNK) | Some(msg::DL_END)
                            | Some(msg::DL_ERROR) => {
                                let Some(id) = &agent_id else { continue };
                                crate::downloads::route_frame(&state, id, &value);
                            }
                            Some(msg::ACK) => {
                                if let Some(id) = &agent_id {
                                    state.ack_message(id, &value);
                                }
                            }
                            Some(msg::MSG) | Some(msg::RECONFIGURE) | Some(msg::DOWNLOAD) => {}
                            Some(msg::PONG) => {
                                alive = true;
                                misses = 0;
                                if let Some(id) = &agent_id {
                                    state.registry.touch_agent(id);
                                }
                            }
                            _ => {}
                        }
                        }
                    }
                    Message::Close(_) => break,
                }
            }

            work = work_rx.recv() => {
                match work {
                    Ok(id) => {
                        if agent_id.as_deref() == Some(id.as_str()) {
                            drain(&state, &id, &mut sink, nyx).await;
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        if let Some(id) = agent_id.clone() {
                            drain(&state, &id, &mut sink, nyx).await;
                        }
                    }
                    Err(RecvError::Closed) => {}
                }
            }
        }
    }

    if let Some(id) = &agent_id {
        tracing::info!(agent = %id, "agent disconnected (websocket)");
    }
    if let Some(id) = agent_id {
        let mut sockets = state.sockets.lock().expect("sockets mutex");
        let is_current = sockets.get(&id).map(|entry| entry.conn_id) == Some(conn_id);
        if is_current {
            sockets.remove(&id);
            drop(sockets);
            state.registry.set_connected(&id, false);
            state.registry.expire_agent_tasks(&id);
        }
    }
    let _ = sink.send(Message::Close(None)).await;
}

async fn drain(
    state: &AppState,
    agent_id: &str,
    sink: &mut SplitSink<WebSocket, Message>,
    nyx: bool,
) {
    while let Some(task) = state.registry.take(agent_id) {
        tracing::debug!(agent = %agent_id, task = task.id, cmd = %task.cmd, "task sent");
        let frame = json!({ "type": msg::TASK, "id": task.id, "cmd": task.cmd }).to_string();
        if !push(sink, nyx, frame).await {
            return;
        }
    }
    for frame in state.registry.take_control(agent_id) {
        if !push(sink, nyx, frame).await {
            return;
        }
    }
    for frame in state.message_frames(agent_id, 16) {
        if !push(sink, nyx, frame).await {
            return;
        }
    }
    for data in state.registry.take_pty_in(agent_id) {
        tracing::debug!(agent = %agent_id, "flushing queued pty input");
        let frame = json!({ "type": msg::PTY_IN, "data": data }).to_string();
        if !push(sink, nyx, frame).await {
            return;
        }
    }
}

/// Sends one JSON-shaped frame, as a binary nyx packet when the peer speaks
/// nyx and as a text message otherwise. Returns false when the socket is gone.
async fn push(sink: &mut SplitSink<WebSocket, Message>, nyx: bool, frame: String) -> bool {
    let message = match nyx
        .then(|| serde_json::from_str::<Value>(&frame).ok())
        .flatten()
    {
        Some(value) => Message::Binary(nyx::Packet::from_value(&value).encode().into()),
        None => Message::Text(frame.into()),
    };
    sink.send(message).await.is_ok()
}
