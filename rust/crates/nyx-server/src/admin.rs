
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use axum::extract::State;
use axum::extract::WebSocketUpgrade;
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::time::sleep;

use crate::admin_auth::{new_nonce, AuthorizedKeys};
use crate::AppState;

const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Quiet window used to merge agent-list change notifications before pushing
/// the (potentially multi-megabyte) fleet list to an admin client.
const FLEET_COALESCE: Duration = Duration::from_millis(400);

pub async fn upgrade(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    let keys = state.admin_keys.clone();
    ws.on_upgrade(move |socket| handle_socket(socket, state, keys))
}

async fn send(out: &mpsc::UnboundedSender<Message>, value: Value) -> bool {
    out.send(Message::Text(value.to_string().into())).is_ok()
}

pub async fn handle_socket(socket: WebSocket, state: Arc<AppState>, keys: Arc<AuthorizedKeys>) {
    let (sink, mut stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let writer = tokio::spawn(async move {
        let mut sink = sink;
        while let Some(message) = out_rx.recv().await {
            if sink.send(message).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    tracing::info!("admin connection opened");
    let nonce = new_nonce();
    let challenge = json!({
        "type": "admin-challenge",
        "nonce": STANDARD.encode(nonce),
    });
    if !send(&out_tx, challenge).await {
        return;
    }

    let conn_id = state.next_conn_id();
    let (pty_tx, mut pty_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    state.register_pty_admin(conn_id, pty_tx, event_tx);
    let mut changes = state.registry.subscribe_changes();
    let mut attached: Option<String> = None;
    // Forwarder task for the currently-attached screen stream, if any (see
    // `admin-screen-attach`/`admin-screen-detach` below). Replacing or
    // dropping this aborts the previous forwarder.
    let mut screen_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut screen_agent: Option<String> = None;
    let mut authed = false;
    let deadline = sleep(AUTH_TIMEOUT);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut deadline, if !authed => break,
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else {
                            continue;
                        };
                        if !authed {
                            if value.get("type").and_then(Value::as_str) != Some("admin-auth") {
                                continue;
                            }
                            let (Some(public_key), Some(signature)) = (
                                value.get("public_key").and_then(Value::as_str),
                                value.get("signature").and_then(Value::as_str),
                            ) else {
                                break;
                            };
                            if !keys.verify(public_key, signature, &nonce) {
                                tracing::warn!("admin login refused: key not authorized");
                                let _ = send(&out_tx, json!({ "type": "admin-auth-failed" })).await;
                                break;
                            }
                            authed = true;
                            let comment = public_key.split_whitespace().last().unwrap_or("-");
                            tracing::info!(key = %comment, "admin logged in");
                            if !send(&out_tx, json!({ "type": "admin-auth-ok" })).await {
                                break;
                            }
                            continue;
                        }
                        if !handle_request(
                            &state,
                            &value,
                            &mut attached,
                            &out_tx,
                            &mut screen_task,
                            &mut screen_agent,
                        )
                        .await
                        {
                            break;
                        }
                        state.set_pty_agent(conn_id, attached.clone());
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = out_tx.send(Message::Pong(payload));
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
            changed = changes.recv(), if authed => {
                if changed.is_err() {
                    // lagged or closed; keep going on lagged, break on closed
                    if matches!(changed, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        break;
                    }
                    continue;
                }
                // Coalesce bursts: a fleet connecting or flapping fires one
                // change per agent, and with 10k agents each list is >1 MB.
                // Wait for a quiet window (bounded, so continuous churn still
                // refreshes) and send the latest list once.
                let quiet = sleep(FLEET_COALESCE);
                tokio::pin!(quiet);
                let max_wait = sleep(FLEET_COALESCE * 4);
                tokio::pin!(max_wait);
                let mut closed = false;
                loop {
                    tokio::select! {
                        _ = &mut quiet => break,
                        _ = &mut max_wait => break,
                        more = changes.recv() => {
                            match more {
                                Ok(()) => quiet.as_mut().reset(tokio::time::Instant::now() + FLEET_COALESCE),
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                    closed = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if closed {
                    break;
                }
                let agents: Vec<Value> = state
                    .registry
                    .list_agents()
                    .into_iter()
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
                    .collect();
                if !send(&out_tx, json!({ "type": "admin-list-result", "request": Value::Null, "agents": agents })).await {
                    break;
                }
            }
            event = event_rx.recv() => {
                match event {
                    Some(value) => {
                        let kind = value
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if !send(&out_tx, value).await {
                            break;
                        }
                        if kind == "admin-pty-closed" {
                            attached = None;
                            state.set_pty_agent(conn_id, None);
                        } else if kind == "admin-session-mode" {
                            state.set_pty_agent(conn_id, attached.clone());
                        }
                    }
                    None => break,
                }
            }
            out = pty_rx.recv() => {
                match out {
                    Some(bytes) => {
                        let frame = json!({
                            "type": "admin-pty-out",
                            "data": STANDARD.encode(bytes),
                        });
                        let _ = out_tx.send(Message::Text(frame.to_string().into()));
                    }
                    None => break,
                }
            }
        }
    }

    state.unregister_pty_admin(conn_id);
    if let Some(agent) = attached.take() {
        crate::attach::leave(&state, &agent);
    }
    if let Some(task) = screen_task.take() {
        task.abort();
    }
    if let Some(agent) = screen_agent.take() {
        if state.is_connected(&agent) {
            state.send_to_agent(&agent, &json!({ "type": nyx_protocol::msg::SCREEN_STOP }));
        }
    }
    tracing::info!(authenticated = authed, "admin connection closed");
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
}

fn pushed_transport(state: &AppState, agent: &str) -> String {
    state
        .provision
        .get(agent)
        .map(|row| row.transport)
        .unwrap_or_else(|| "unknown".to_string())
}

pub fn push_reconfigure(
    state: &AppState,
    agent: &str,
    transport: &str,
    previous: Option<&Value>,
) -> bool {
    let gateway = state.gateway_config.lock().expect("gateway config").clone();
    let Some(gateway) = gateway else {
        return false;
    };
    let ip = state
        .agent_ips
        .lock()
        .expect("agent ips")
        .get(agent)
        .cloned()
        .or_else(|| {
            state
                .provision
                .get(agent)
                .and_then(|row| row.config)
                .and_then(|config| {
                    let http = config.get("httpUrl").and_then(Value::as_str)?;
                    let scheme_end = http.find("://").map(|index| index + 3).unwrap_or(0);
                    let scheme = &http[..scheme_end];
                    let rest = &http[scheme_end..];
                    let host = rest.split('/').next().unwrap_or(rest);
                    if scheme.contains("https") || scheme.contains("http") {
                        // Keep https/http proxy origins whole; ws-only excerpts
                        // are stripped down to the host part below.
                        let ws = config.get("wsUrl").and_then(Value::as_str).unwrap_or("");
                        if ws.starts_with("wss://") || http.starts_with("https://") {
                            return Some(http.trim_end_matches('/').to_string());
                        }
                    }
                    Some(host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host).to_string())
                })
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let proxied = ip.contains("://");
    let beacon_server = if proxied {
        None
    } else {
        gateway.beacon_port.map(|port| {
            format!(
                "{}:{port}",
                if ip.is_empty() {
                    "127.0.0.1"
                } else {
                    ip.as_str()
                }
            )
        })
    };
    let endpoints = crate::provision::Endpoints {
        ip,
        http_port: gateway.http_port,
        tcp_port: gateway.tcp_port,
        tcp_only: gateway.tcp_only,
        dns_port: gateway.dns_port,
        mail: gateway.mail.as_ref(),
        default_transport: &gateway.default_transport,
        dns_suffix: &gateway.dns_suffix,
        beacon_server,
    };
    let requested = transport;
    let (transport, mut config) =
        crate::provision::build_config(agent, requested, &endpoints, previous);
    crate::provision::apply_beacon(&mut config, &state.provision, agent, &endpoints);
    crate::provision::apply_protocol(&mut config, &state.provision, agent);
    if transport != requested {
        tracing::warn!(
            agent = %agent,
            requested = %requested,
            actual = %transport,
            "requested transport is not served here; falling back"
        );
    }
    let _ = state.provision.save_config(agent, &transport, &config);
    state.register_dns_route(agent, &config);
    state.set_session_mode(
        agent,
        &transport,
        crate::provision::transport_supports_pty(&transport),
    );
    let frame = json!({
        "type": nyx_protocol::msg::RECONFIGURE,
        "transport": transport,
        "config": config,
    });
    tracing::info!(agent = %agent, transport = %transport, "transport reconfigure pushed");
    state.registry.enqueue_control(agent, frame.to_string());
    state.registry.get_agent(agent).is_some() && !state.registry.is_agent_offline(agent)
}

async fn handle_request(
    state: &Arc<AppState>,
    value: &Value,
    attached: &mut Option<String>,
    out: &mpsc::UnboundedSender<Message>,
    screen_task: &mut Option<tokio::task::JoinHandle<()>>,
    screen_agent: &mut Option<String>,
) -> bool {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    let request = value.get("request").cloned().unwrap_or(Value::Null);
    tracing::debug!(request = %kind, "admin request");

    match kind {
        "admin-list" => {
            let agents: Vec<Value> = state
                .registry
                .list_agents()
                .into_iter()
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
                .collect();
            send(
                out,
                json!({ "type": "admin-list-result", "request": request, "agents": agents }),
            )
            .await
        }
        "admin-run" => {
            let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
            let cmd = value.get("cmd").and_then(Value::as_str).unwrap_or("");
            if state.registry.get_agent(agent).is_none() {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "no-such-agent" }),
                )
                .await;
            }
            tracing::debug!(agent = %agent, cmd = %cmd, "command (run)");
            let task = state.registry.create_task(agent, cmd, None, 300_000);
            state.registry.enqueue(agent, task.id);
            state.registry.push_task(agent, task.id);
            send(
                out,
                json!({ "type": "admin-run-result", "request": request, "task": task.id, "agent": agent }),
            )
            .await
        }
        "admin-batch" => {
            let cmd = value.get("cmd").and_then(Value::as_str).unwrap_or("");
            let target = value.get("target").and_then(Value::as_str).unwrap_or("all");
            let ids: Vec<String> = state
                .registry
                .list_agents()
                .into_iter()
                .filter(|agent| {
                    target == "all"
                        || value
                            .get("tag")
                            .and_then(Value::as_str)
                            .map(|tag| agent.tags.iter().any(|value| value == tag))
                            .unwrap_or(false)
                })
                .map(|agent| agent.id)
                .collect();
            if ids.is_empty() {
                return send(
                    out,
                    json!({ "type": "admin-batch-result", "request": request, "batch": Value::Null, "agents": 0 }),
                )
                .await;
            }
            tracing::debug!(target = %target, agents = ids.len(), cmd = %cmd, "command (batch)");
            let batch = state.registry.create_batch(&ids, cmd, 300_000);
            send(
                out,
                json!({
                    "type": "admin-batch-result",
                    "request": request,
                    "batch": batch.id,
                    "agents": ids.len(),
                }),
            )
            .await
        }
        "admin-task" => {
            let Some(task_id) = value.get("task").and_then(Value::as_u64) else {
                return true;
            };
            let row = state.registry.get_task(task_id);
            send(
                out,
                json!({
                    "type": "admin-task-result",
                    "request": request,
                    "task": task_id,
                    "state": row.as_ref().map(|task| task.state.as_str()),
                    "exitCode": row.as_ref().and_then(|task| task.exit_code),
                    "output": row.map(|task| task.output).unwrap_or_default(),
                }),
            )
            .await
        }
        "admin-batch-summary" => {
            let Some(batch_id) = value.get("batch").and_then(Value::as_u64) else {
                return true;
            };
            let rows: Vec<Value> = state
                .registry
                .batch_summary(batch_id)
                .into_iter()
                .map(|row| {
                    json!({
                        "agent": row.agent_id,
                        "state": row.state.as_str(),
                        "exitCode": row.exit_code,
                        "output": row.output,
                    })
                })
                .collect();
            send(
                out,
                json!({ "type": "admin-batch-summary-result", "request": request, "rows": rows }),
            )
            .await
        }
        "admin-download" => {
            let (Some(agent), Some(path)) = (
                value.get("agent").and_then(Value::as_str),
                value.get("path").and_then(Value::as_str),
            ) else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "agent-and-path-required" }),
                )
                .await;
            };
            if state.registry.get_agent(agent).is_none() {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "no-such-agent" }),
                )
                .await;
            }
            let params = nyx_download::DownloadParams::from_value(value);
            let info = crate::downloads::request(state, agent, path, params);
            send(
                out,
                json!({
                    "type": "admin-download-result",
                    "request": request,
                    "id": info.id,
                    "agent": info.agent,
                    "path": info.path,
                }),
            )
            .await
        }
        "admin-downloads" => {
            let items: Vec<Value> = state
                .downloads
                .list()
                .into_iter()
                .map(|info| info.to_value())
                .collect();
            send(
                out,
                json!({ "type": "admin-downloads-result", "request": request, "downloads": items }),
            )
            .await
        }
        "admin-download-status" => {
            let Some(id) = value.get("id").and_then(Value::as_u64) else {
                return true;
            };
            match state.downloads.get(id) {
                Some(info) => {
                    send(
                        out,
                        json!({ "type": "admin-download-status-result", "request": request, "download": info.to_value() }),
                    )
                    .await
                }
                None => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": "no-such-download" }),
                    )
                    .await
                }
            }
        }
        "admin-provision" => {
            let (Some(agent), Some(transport)) = (
                value.get("agent").and_then(Value::as_str),
                value.get("transport").and_then(Value::as_str),
            ) else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "agent-and-transport-required" }),
                )
                .await;
            };
            if agent == "all" {
                let targets: Vec<String> = state
                    .provision
                    .list()
                    .into_iter()
                    .map(|row| row.id)
                    .collect();
                let mut pushed = 0usize;
                for target in &targets {
                    let previous = state.provision.get(target).and_then(|row| row.config);
                    if crate::gateway::set_transport(&state.provision, target, transport).is_ok()
                        && push_reconfigure(state, target, transport, previous.as_ref())
                    {
                        pushed += 1;
                    }
                }
                tracing::info!(transport = %transport, agents = targets.len(), pushed, "bulk transport migration");
                return send(
                    out,
                    json!({
                        "type": "admin-provision-result",
                        "request": request,
                        "agent": "all",
                        "requested": transport,
                        "transport": transport,
                        "pushed": pushed > 0,
                        "agents": targets.len(),
                    }),
                )
                .await;
            }
            let previous = state.provision.get(agent).and_then(|row| row.config);
            match crate::gateway::set_transport(&state.provision, agent, transport) {
                Ok(()) => {
                    let pushed = push_reconfigure(state, agent, transport, previous.as_ref());
                    send(
                        out,
                        json!({
                            "type": "admin-provision-result",
                            "request": request,
                            "agent": agent,
                            "requested": transport,
                            "transport": pushed_transport(state, agent),
                            "pushed": pushed,
                        }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-devices" => {
            let devices: Vec<Value> = state
                .registry
                .list_devices()
                .iter()
                .map(crate::api::device_value)
                .collect();
            send(
                out,
                json!({ "type": "admin-devices-result", "request": request, "devices": devices }),
            )
            .await
        }
        "admin-device-add" => {
            let Ok(request_body) = serde_json::from_value::<crate::api::AddDeviceRequest>(
                value.get("device").cloned().unwrap_or(Value::Null),
            ) else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "bad-device-request" }),
                )
                .await;
            };
            match crate::api::add_device_internal(state, request_body).await {
                Ok(device) => {
                    send(
                        out,
                        json!({ "type": "admin-device-add-result", "request": request, "device": device }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-device-test" => {
            let device_id = value.get("device").and_then(Value::as_str).unwrap_or("");
            match crate::api::test_device_internal(state, device_id).await {
                Ok(device) => {
                    send(
                        out,
                        json!({ "type": "admin-device-test-result", "request": request, "device": device }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-device-rm" => {
            let device_id = value.get("device").and_then(Value::as_str).unwrap_or("");
            let _ = state.device_store.remove(device_id);
            state.registry.remove_device(device_id);
            send(
                out,
                json!({ "type": "admin-device-rm-result", "request": request, "device": device_id }),
            )
            .await
        }
        "admin-playbook-run" => {
            let yaml = value.get("yaml").and_then(Value::as_str).unwrap_or("");
            match crate::playbook::start(state, yaml) {
                Ok(run) => {
                    send(
                        out,
                        json!({ "type": "admin-playbook-run-result", "request": request, "run": run.snapshot() }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-playbook-status" => {
            let Some(run_id) = value.get("run").and_then(Value::as_u64) else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "run-required" }),
                )
                .await;
            };
            match crate::playbook::get(state, run_id) {
                Some(run) => {
                    send(
                        out,
                        json!({ "type": "admin-playbook-status-result", "request": request, "run": run.snapshot() }),
                    )
                    .await
                }
                None => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": "no-such-run" }),
                    )
                    .await
                }
            }
        }
        "admin-agent-logs" => {
            let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
            let lines: Vec<Value> = state
                .registry
                .agent_logs(agent)
                .into_iter()
                .map(|line| json!({ "ts": line.ts, "level": line.level, "message": line.message }))
                .collect();
            send(
                out,
                json!({ "type": "admin-agent-logs-result", "request": request, "agent": agent, "lines": lines }),
            )
            .await
        }
        "admin-publish" => {
            let (Some(topic), Some(payload)) = (
                value.get("topic").and_then(Value::as_str),
                value.get("payload").and_then(Value::as_str),
            ) else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "topic-and-payload-required" }),
                )
                .await;
            };
            match state.publish_message(topic, payload) {
                Ok(message) => {
                    send(
                        out,
                        json!({
                            "type": "admin-publish-result",
                            "request": request,
                            "topic": message.topic,
                            "seq": message.seq,
                            "id": message.id,
                        }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-topics" => {
            let topics: Vec<Value> = state
                .broker
                .topics()
                .into_iter()
                .map(|row| {
                    json!({
                        "topic": row.topic,
                        "messages": row.messages,
                        "latest": row.latest_seq,
                        "subscribers": row.subscribers,
                    })
                })
                .collect();
            send(
                out,
                json!({ "type": "admin-topics-result", "request": request, "topics": topics }),
            )
            .await
        }
        "admin-history" => {
            let Some(topic) = value.get("topic").and_then(Value::as_str) else {
                return true;
            };
            let limit = value.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
            let rows: Vec<Value> = state
                .broker
                .history(topic, limit)
                .into_iter()
                .map(|(message, acks)| {
                    json!({
                        "topic": message.topic,
                        "seq": message.seq,
                        "id": message.id,
                        "payload": message.payload,
                        "createdAt": message.created_at,
                        "acks": acks
                            .into_iter()
                            .map(|(agent, result)| json!({ "agent": agent, "result": result }))
                            .collect::<Vec<Value>>(),
                    })
                })
                .collect();
            send(
                out,
                json!({ "type": "admin-history-result", "request": request, "topic": topic, "rows": rows }),
            )
            .await
        }
        "admin-subscriptions" => {
            let Some(agent) = value.get("agent").and_then(Value::as_str) else {
                return true;
            };
            let topics = state.broker.subscriptions(agent);
            send(
                out,
                json!({ "type": "admin-subscriptions-result", "request": request, "agent": agent, "topics": topics }),
            )
            .await
        }
        "admin-subscribe" => {
            let (Some(agent), Some(topic)) = (
                value.get("agent").and_then(Value::as_str),
                value.get("topic").and_then(Value::as_str),
            ) else {
                return true;
            };
            let remove = value
                .get("remove")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let result = if remove {
                state.broker.unsubscribe(agent, topic)
            } else {
                state.broker.subscribe(agent, topic).map(|()| {
                    state.registry.wake(agent);
                })
            };
            match result {
                Ok(()) => {
                    send(
                        out,
                        json!({
                            "type": "admin-subscribe-result",
                            "request": request,
                            "agent": agent,
                            "topic": topic,
                            "subscribed": !remove,
                        }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-provisioning" => {
            let entries: Vec<Value> = state
                .provision
                .list()
                .into_iter()
                .map(|row| {
                    json!({
                        "agent": row.id,
                        "transport": row.transport,
                        "configured": row.config.is_some(),
                        "updatedAt": row.updated_at,
                    })
                })
                .collect();
            send(
                out,
                json!({ "type": "admin-provisioning-result", "request": request, "agents": entries }),
            )
            .await
        }
        "admin-enroll" => {
            let ttl = value
                .get("ttl")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| state.enroll_ttl.load(std::sync::atomic::Ordering::Relaxed));
            let uses = match value.get("uses").and_then(Value::as_u64) {
                Some(0) => None,
                Some(uses) => Some(uses as u32),
                None => Some(1),
            };
            match state
                .sessions
                .create_enrollment(Duration::from_secs(ttl), uses)
            {
                Ok(token) => {
                    tracing::info!(ttl, uses = ?uses, "enrollment token created");
                    send(
                        out,
                        json!({
                            "type": "admin-enroll-result",
                            "request": request,
                            "token": token,
                            "ttl": ttl,
                            "uses": uses,
                        }),
                    )
                    .await
                }
                Err(error) => {
                    send(
                        out,
                        json!({ "type": "admin-error", "request": request, "error": error }),
                    )
                    .await
                }
            }
        }
        "admin-sessions" => {
            let sessions: Vec<Value> = state
                .sessions
                .list()
                .into_iter()
                .map(|session| {
                    json!({
                        "agent": session.agent,
                        "machine": session.machine,
                        "expiresAt": session.expires_at,
                    })
                })
                .collect();
            send(
                out,
                json!({ "type": "admin-sessions-result", "request": request, "sessions": sessions }),
            )
            .await
        }
        "admin-uninstall" => {
            let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
            let removed = state.uninstall_agent(agent);
            send(
                out,
                json!({
                    "type": "admin-uninstall-result",
                    "request": request,
                    "agent": agent,
                    "removed": removed,
                }),
            )
            .await
        }
        "admin-revoke" => {
            let agent = value.get("agent").and_then(Value::as_str).unwrap_or("");
            let identity = state.identities.revoke(agent);
            let session = state.sessions.revoke_agent(agent);
            tracing::info!(agent = %agent, identity, session, "identity revoked");
            send(
                out,
                json!({
                    "type": "admin-revoke-result",
                    "request": request,
                    "agent": agent,
                    "revoked": identity || session,
                    "identity": identity,
                    "session": session,
                }),
            )
            .await
        }
        "admin-agent-config" => {
            let Some(agent) = value.get("agent").and_then(Value::as_str) else {
                return true;
            };
            let row = state.provision.get(agent);
            send(
                out,
                json!({
                    "type": "admin-agent-config-result",
                    "request": request,
                    "agent": agent,
                    "transport": row.as_ref().map(|row| row.transport.clone()),
                    "config": row.and_then(|row| row.config),
                }),
            )
            .await
        }
        "admin-attach" => {
            if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                tracing::info!(agent = %agent, "operator attached (use)");
            }
            let mut upgrade_error: Option<String> = None;
            if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                match crate::attach::begin(state, agent) {
                    Ok(false) => {
                        let settings = state.poll.lock().expect("poll settings").clone();
                        let timeout = Duration::from_millis(settings.interval_ms() * 2 + 1_000);
                        if !crate::attach::wait_connected(state, agent, timeout).await {
                            upgrade_error = Some("attach-timeout".to_string());
                        }
                    }
                    Ok(true) => {}
                    Err(error) => upgrade_error = Some(error),
                }
            }
            if let Some(error) = upgrade_error {
                send(
                    out,
                    json!({
                        "type": "admin-attach-result",
                        "request": request,
                        "agent": value.get("agent").cloned().unwrap_or(Value::Null),
                        "ok": false,
                        "error": error,
                    }),
                )
                .await;
                return true;
            }
            if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                *attached = Some(agent.to_string());
            }
            let viewed = value
                .get("agent")
                .and_then(Value::as_str)
                .and_then(|agent| state.registry.get_agent(agent));
            let host = viewed
                .as_ref()
                .map(|agent| agent.host.clone())
                .unwrap_or_default();
            let transport = viewed
                .map(|agent| agent.transport.as_str().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let mode = if crate::provision::transport_supports_pty(&transport) {
                if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                    state.set_session_mode(agent, &transport, true);
                    if state.is_connected(agent) {
                        state.send_to_agent(agent, &json!({ "type": nyx_protocol::msg::PTY_OPEN }));
                    }
                }
                "pty"
            } else {
                "line"
            };
            send(
                out,
                json!({
                    "type": "admin-attach-result",
                    "request": request,
                    "agent": value.get("agent").cloned().unwrap_or(Value::Null),
                    "host": host,
                    "ok": true,
                    "transport": transport,
                    "mode": mode,
                }),
            )
            .await
        }
        "admin-detach" => {
            if let Some(agent) = attached.as_deref() {
                tracing::info!(agent = %agent, "operator detached");
                crate::attach::leave(state, agent);
            }
            *attached = None;
            send(
                out,
                json!({ "type": "admin-detach-result", "request": request, "ok": true }),
            )
            .await
        }
        "admin-pty-in" => {
            let Some(agent) = value.get("agent").and_then(Value::as_str) else {
                return true;
            };
            crate::attach::touch(state, agent);
            let Some(data) = value.get("data").and_then(Value::as_str) else {
                return true;
            };
            if STANDARD.decode(data).is_err() {
                return true;
            }
            let provisioned_pty = state
                .provision
                .get(agent)
                .map(|row| crate::provision::transport_supports_pty(&row.transport))
                .unwrap_or(false);
            if !state.transport_supports_pty(agent) && !provisioned_pty {
                return true;
            }
            if state.is_connected(agent) {
                tracing::trace!(agent = %agent, bytes = data.len(), "pty input sent");
                state.send_to_agent(agent, &json!({ "type": "pty-in", "data": data }));
            } else {
                tracing::debug!(agent = %agent, bytes = data.len(), "pty input queued (agent not on a socket)");
                state.registry.push_pty_in(agent, data.to_string());
            }
            true
        }
        "admin-pty-resize" => {
            let (Some(agent), Some(cols), Some(rows)) = (
                value.get("agent").and_then(Value::as_str),
                value.get("cols").and_then(Value::as_u64),
                value.get("rows").and_then(Value::as_u64),
            ) else {
                return true;
            };
            if state.is_connected(agent) {
                state.send_to_agent(
                    agent,
                    &json!({ "type": "pty-resize", "cols": cols, "rows": rows }),
                );
            }
            true
        }
        "admin-screen-attach" => {
            let Some(agent) = value.get("agent").and_then(Value::as_str).map(str::to_string)
            else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "agent-required" }),
                )
                .await;
            };
            if state.registry.get_agent(&agent).is_none() {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "no-such-agent" }),
                )
                .await;
            }
            if let Some(task) = screen_task.take() {
                task.abort();
            }
            if let Some(previous) = screen_agent.take() {
                if previous != agent && state.is_connected(&previous) {
                    state.send_to_agent(
                        &previous,
                        &json!({ "type": nyx_protocol::msg::SCREEN_STOP }),
                    );
                }
            }
            let mut rx = state.screen_subscribe(&agent);
            // Bounded channel in front of the ws writer. `try_send` failing
            // means the network is behind: drop the whole current AU and
            // skip everything until the next keyframe, so the decoder never
            // sees a broken inter-frame chain (which is what left stale
            // cursor pixels on screen before).
            let (relay_tx, mut relay_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
            let writer_out = out.clone();
            tokio::spawn(async move {
                while let Some(bytes) = relay_rx.recv().await {
                    if writer_out.send(Message::Binary(bytes.into())).is_err() {
                        break;
                    }
                }
            });
            let handle = tokio::spawn(async move {
                let mut need_key = true;
                let mut dropped: u64 = 0;
                while let Some(au) = rx.recv().await {
                    if au.bytes.is_empty() {
                        continue;
                    }
                    if need_key {
                        if !au.key {
                            continue;
                        }
                        need_key = false;
                    }
                    match relay_tx.try_send(au.bytes.clone()) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            dropped += 1;
                            need_key = true;
                            tracing::debug!(
                                dropped,
                                "screen relay backpressure: dropping access units until the next key frame"
                            );
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
            });
            *screen_task = Some(handle);
            *screen_agent = Some(agent.clone());
            let monitor = value.get("monitor").and_then(Value::as_u64).unwrap_or(0);
            let mut start = json!({ "type": nyx_protocol::msg::SCREEN_START, "monitor": monitor });
            if let Some(encoder) = value.get("encoder").and_then(Value::as_str) {
                start["encoder"] = json!(encoder);
            }
            let started = state.is_connected(&agent) && state.send_to_agent(&agent, &start);
            let _ = &started;
            send(
                out,
                json!({
                    "type": "admin-screen-attach-result",
                    "request": request,
                    "agent": agent,
                    "ok": true,
                    "started": started,
                }),
            )
            .await
        }
        "admin-screen-monitors" => {
            let Some(agent) = value.get("agent").and_then(Value::as_str) else {
                return true;
            };
            if state.is_connected(agent) {
                let request = value.get("request").cloned().unwrap_or(Value::Null);
                let mut frame = json!({ "type": nyx_protocol::msg::SCREEN_MONITORS, "request": request });
                if let Some(encoder) = value.get("encoder").and_then(Value::as_str) {
                    frame["encoder"] = json!(encoder);
                }
                state.send_to_agent(agent, &frame);
            }
            true
        }
        "admin-screen-detach" => {
            if let Some(task) = screen_task.take() {
                task.abort();
            }
            if let Some(agent) = screen_agent.take() {
                if state.is_connected(&agent) {
                    state
                        .send_to_agent(&agent, &json!({ "type": nyx_protocol::msg::SCREEN_STOP }));
                }
            }
            send(
                out,
                json!({ "type": "admin-screen-detach-result", "request": request, "ok": true }),
            )
            .await
        }
        "admin-screen-input" => {
            let Some(agent) = screen_agent.clone() else {
                return true;
            };
            if !state.is_connected(&agent) {
                return true;
            }
            let mut frame = json!({ "type": nyx_protocol::msg::INPUT_EVENT });
            if let (Some(dest), Some(src)) = (frame.as_object_mut(), value.as_object()) {
                for key in ["kind", "x", "y", "button", "pressed", "code", "down", "dx", "dy", "text"] {
                    if let Some(field) = src.get(key) {
                        dest.insert(key.to_string(), field.clone());
                    }
                }
            }
            state.send_to_agent(&agent, &frame);
            true
        }
        "admin-reset" => {
            if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                if state.is_connected(agent) {
                    state.send_to_agent(agent, &json!({ "type": "pty-close" }));
                }
            }
            send(
                out,
                json!({ "type": "admin-reset-result", "request": request, "ok": true }),
            )
            .await
        }
        _ => {
            send(
                out,
                json!({ "type": "admin-error", "request": request, "error": "unknown-request" }),
            )
            .await
        }
    }
}
