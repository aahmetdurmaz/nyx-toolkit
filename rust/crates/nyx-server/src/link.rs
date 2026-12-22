use std::sync::Arc;
use std::time::Duration;

use nyx_protocol::{msg, nyx, validate};
use nyx_registry::{Agent, TaskState, Transport};
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio::time::{interval, sleep, MissedTickBehavior};

use crate::{AppState, Outbound};

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const PING_EVERY: Duration = Duration::from_secs(15);
const OFFLINE_AFTER: Duration = Duration::from_secs(90);

#[derive(Debug, Clone)]
pub enum Frame {
    Text(String),
    Binary(Vec<u8>),
    Ping,
    Pong,
    Close,
}

#[allow(async_fn_in_trait)]
pub trait LinkSink: Send {
    async fn send(&mut self, frame: Frame) -> std::io::Result<()>;
}

#[allow(async_fn_in_trait)]
pub trait LinkStream: Send {
    async fn recv(&mut self) -> std::io::Result<Option<Frame>>;
}

pub async fn serve<S, R>(
    state: Arc<AppState>,
    mut sink: S,
    mut stream: R,
    transport: Transport,
    origin: String,
) where
    S: LinkSink,
    R: LinkStream,
{
    let conn_id = state.next_conn_id();
    let (tx, mut rx) = mpsc::unbounded_channel::<Outbound>();

    let mut agent_id: Option<String> = None;
    let mut hellod = false;
    let hello_deadline = sleep(HELLO_TIMEOUT);
    tokio::pin!(hello_deadline);
    let mut ping = interval(PING_EVERY);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut alive = true;
    let mut misses: u64 = 0;
    let mut work_rx = state.registry.subscribe_work();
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
                if sink.send(Frame::Ping).await.is_err() {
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
                        if sink.send(Frame::Ping).await.is_err() {
                            break;
                        }
                    }
                    Some(Outbound::Close) | None => break,
                }
            }

            received = stream.recv() => {
                let Ok(Some(frame)) = received else { break };
                match frame {
                    Frame::Ping => {
                        let _ = sink.send(Frame::Pong).await;
                        continue;
                    }
                    Frame::Pong => {
                        alive = true;
                        misses = 0;
                        if let Some(id) = &agent_id {
                            state.registry.touch_agent(id);
                        }
                        continue;
                    }
                    Frame::Close => break,
                    frame @ (Frame::Text(_) | Frame::Binary(_)) => {
                        let values: Vec<Value> = match frame {
                            Frame::Binary(data) => {
                                nyx = true;
                                match nyx::decode_bundle(&data) {
                                    Ok(packets) => {
                                        packets.iter().filter_map(nyx::Packet::to_value).collect()
                                    }
                                    Err(_) => continue,
                                }
                            }
                            Frame::Text(text) => {
                                serde_json::from_str::<Value>(&text).into_iter().collect()
                            }
                            _ => Vec::new(),
                        };
                        for value in values {
                            if let Err(error) = validate(&value) {
                                tracing::trace!(error = %error, "agent frame rejected by validation");
                                continue;
                            }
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
                                        && !state.identities.verify_channel_token(&id, presented)
                                        && !state.auto_token_ok(&id, presented, &value)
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
                                        transport,
                                        last_seen: 0,
                                        last_beacon: 0,
                                        connected: false,
                                    });
                                    state.registry.set_transport(&id, transport);
                                    state.registry.set_connected(&id, true);
                                    state.sockets.lock().expect("sockets mutex").insert(
                                        id.clone(),
                                        crate::SocketEntry { conn_id, tx: tx.clone() },
                                    );
                                    let log_host = value.get("host").and_then(Value::as_str).unwrap_or("");
                                    let log_user = value.get("user").and_then(Value::as_str).unwrap_or("");
                                    tracing::info!(
                                        agent = %id,
                                        host = %log_host,
                                        user = %log_user,
                                        transport = %transport.as_str(),
                                        "agent connected"
                                    );
                                    if state.pty_attached(&id) {
                                        let _ = push(
                                            &mut sink,
                                            nyx,
                                            json!({ "type": msg::PTY_OPEN }).to_string(),
                                        )
                                        .await;
                                    }
                                    state
                                        .agent_ips
                                        .lock()
                                        .expect("agent ips")
                                        .insert(id.clone(), origin.clone());
                                    agent_id = Some(id.clone());
                                    hellod = true;
                                    state.register_messages(&id);
                                    crate::attach::reconcile(&state, &id);
                                    drain(&state, &id, &mut sink, nyx).await;
                                }
                                Some(msg::LOG) => {
                                    let Some(id) = &agent_id else { continue };
                                    let level = value.get("level").and_then(Value::as_str).unwrap_or("info");
                                    let message = value.get("message").and_then(Value::as_str).unwrap_or("");
                                    state.registry.push_agent_log(id, level, message);
                                }
                                Some(msg::DONE) => {
                                    let Some(id) = &agent_id else { continue };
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
                                    if let Some(bytes) = nyx_protocol::b64_decode(data) {
                                        state.send_pty(id, &bytes);
                                    }
                                }
                                Some(msg::SCREEN_MONITORS) => {
                                    let request = value.get("request").cloned().unwrap_or(Value::Null);
                                    let monitors = value.get("monitors").cloned().unwrap_or(json!([]));
                                    state.broadcast_to_admins(json!({
                                        "type": "admin-screen-monitors-result",
                                        "request": request,
                                        "agent": agent_id.clone().unwrap_or_default(),
                                        "monitors": monitors,
                                    }));
                                }
                                Some(msg::SCREEN_FRAME) => {
                                    let Some(id) = &agent_id else { continue };
                                    let Some(data) = value.get("data").and_then(Value::as_str) else {
                                        continue;
                                    };
                                    let last = value
                                        .get("last")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(true);
                                    let key = value
                                        .get("key")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false);
                                    if let Some(bytes) = nyx_protocol::b64_decode(data) {
                                        state.push_screen_part(id, last, key, bytes);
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
        tracing::info!(agent = %id, transport = %transport.as_str(), "agent disconnected");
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
    let _ = sink.send(Frame::Close).await;
}

async fn drain<S: LinkSink>(state: &AppState, agent_id: &str, sink: &mut S, nyx: bool) {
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

async fn push<S: LinkSink>(sink: &mut S, nyx: bool, frame: String) -> bool {
    let frame = match nyx
        .then(|| serde_json::from_str::<Value>(&frame).ok())
        .flatten()
    {
        Some(value) => Frame::Binary(nyx::Packet::from_value(&value).encode()),
        None => Frame::Text(frame),
    };
    sink.send(frame).await.is_ok()
}
