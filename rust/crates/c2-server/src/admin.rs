//! Admin channel: SSH-key authenticated control socket on `/admin`.
//!
//! The operator CLI lives in the separate `c2-admin` binary; the server has
//! no local terminal.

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

pub async fn upgrade(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    let keys = state.admin_keys.clone();
    ws.on_upgrade(move |socket| handle_socket(socket, state, keys))
}

async fn send(out: &mpsc::UnboundedSender<Message>, value: Value) -> bool {
    out.send(Message::Text(value.to_string().into())).is_ok()
}

pub async fn handle_socket(socket: WebSocket, state: Arc<AppState>, keys: Arc<AuthorizedKeys>) {
    let (sink, mut stream) = socket.split();
    // A dedicated writer task keeps reads (input, auth) responsive even when
    // the terminal socket is absorbing a lot of PTY output.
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
    let mut attached: Option<String> = None;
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
                        if !handle_request(&state, &value, &mut attached, &out_tx).await {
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
                        // A mode notice keeps the session; only an explicit
                        // close ends the attachment.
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
        // A dropped connection is a detach too.
        crate::attach::leave(&state, &agent);
    }
    tracing::info!(authenticated = authed, "admin connection closed");
    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
}

/// What the provisioning record now says (the fallback may differ from the
/// requested transport).
fn pushed_transport(state: &AppState, agent: &str) -> String {
    state
        .provision
        .get(agent)
        .map(|row| row.transport)
        .unwrap_or_else(|| "unknown".to_string())
}

/// Sends the new transport to a live agent: the config is rebuilt from the
/// current server endpoints and delivered over whatever channel the agent is
/// already using. Returns false when the agent is not currently reachable
/// (the change then applies on its next gateway connection).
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
                    config
                        .get("wsUrl")
                        .and_then(Value::as_str)
                        .and_then(|url| url.rsplit_once(':').map(|(host, _)| host.to_string()))
                        .map(|host| host.trim_start_matches("ws://").to_string())
                })
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let beacon_server = gateway.beacon_port.map(|port| {
        format!(
            "{}:{port}",
            if ip.is_empty() {
                "127.0.0.1"
            } else {
                ip.as_str()
            }
        )
    });
    let endpoints = crate::provision::Endpoints {
        ip,
        http_port: gateway.http_port,
        dns_port: gateway.dns_port,
        mail: gateway.mail.as_ref(),
        default_transport: &gateway.default_transport,
        dns_suffix: &gateway.dns_suffix,
        beacon_server,
    };
    let requested = transport;
    let (transport, mut config) =
        crate::provision::build_config(agent, requested, &endpoints, previous);
    // A forward only runs over the websocket; an explicit move to another
    // transport ends its listeners instead of leaving a dead port behind.
    if !transport.eq_ignore_ascii_case("ws") {
        crate::port_forward::stop_for_agent(state, agent);
    }
    crate::provision::apply_beacon(&mut config, &state.provision, agent, &endpoints);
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
        "type": c2_protocol::msg::RECONFIGURE,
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
            let params = c2_download::DownloadParams::from_value(value);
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
            // Keep the per-agent secrets: read the old config before the
            // transport switch clears it.
            if agent == "all" {
                // Fleet-wide migration: rewrite every provisioning record and
                // push the new transport to whatever is live right now.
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
            crate::port_forward::stop_for_agent(state, agent);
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
            // A revoked agent may not keep a listener pointing at its host.
            crate::port_forward::stop_for_agent(state, agent);
            // Revocation removes the identity (so the static key can never
            // re-activate) and every live session.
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
            // Poll (and dns/mail) agents get a live socket on demand so the
            // operator has a real terminal; the upgrade travels over the
            // agent's poll reply.
            let mut upgrade_error: Option<String> = None;
            if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                // Always counted, even when the socket is already up: the
                // last detach is the one that downgrades.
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
                // Warm the shell up so the operator's first keystrokes land in
                // a running console.
                if let Some(agent) = value.get("agent").and_then(Value::as_str) {
                    state.set_session_mode(agent, &transport, true);
                    if state.is_connected(agent) {
                        state.send_to_agent(agent, &json!({ "type": c2_protocol::msg::PTY_OPEN }));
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
                // dns/mail/poll carry no PTY frames; the operator runs
                // commands line by line instead, so drop raw keystrokes.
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
        "admin-forward" => {
            let target_text = value.get("target").and_then(Value::as_str);
            let target = match target_text {
                Some(text) => match parse_host_port(text) {
                    Some(pair) => Some(pair),
                    None => {
                        return send(
                            out,
                            json!({ "type": "admin-error", "request": request, "error": "invalid-target" }),
                        )
                        .await;
                    }
                },
                None => None,
            };
            let req = crate::port_forward::StartRequest {
                agent: value
                    .get("agent")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                target_port: value
                    .get("port")
                    .and_then(Value::as_u64)
                    .filter(|port| *port <= u16::MAX as u64)
                    .unwrap_or(0) as u16,
                listen_port: value
                    .get("listen")
                    .and_then(Value::as_u64)
                    .filter(|port| *port <= u16::MAX as u64)
                    .map(|port| port as u16),
                target,
            };
            match crate::port_forward::start(state, req).await {
                Ok(info) => {
                    send(
                        out,
                        json!({ "type": "admin-forward-result", "request": request, "data": info }),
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
        "admin-forwards" => {
            let forwards = crate::port_forward::list(state);
            send(
                out,
                json!({ "type": "admin-forwards-result", "request": request, "forwards": forwards }),
            )
            .await
        }
        "admin-forward-stop" => {
            let Some(id) = value.get("id").and_then(Value::as_u64) else {
                return send(
                    out,
                    json!({ "type": "admin-error", "request": request, "error": "id-required" }),
                )
                .await;
            };
            match crate::port_forward::stop(state, id) {
                Ok(_) => {
                    send(
                        out,
                        json!({ "type": "admin-forward-stop-result", "request": request, "ok": true, "id": id }),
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
        _ => {
            send(
                out,
                json!({ "type": "admin-error", "request": request, "error": "unknown-request" }),
            )
            .await
        }
    }
}

/// Parses a `host:port` target. IPv6 literals must be bracketed; the v1
/// command line does not support the bare form.
pub(crate) fn parse_host_port(text: &str) -> Option<(String, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = port.parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use c2_registry::{Agent, Transport};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("c2-admin-{tag}-{}-{stamp}", std::process::id()))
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
        state.http_port.store(8080, std::sync::atomic::Ordering::SeqCst);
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

    async fn next_json(rx: &mut mpsc::UnboundedReceiver<Message>) -> Value {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("timed out waiting for an admin frame")
                .expect("admin channel closed");
            if let Message::Text(text) = message {
                return serde_json::from_str(text.as_str()).expect("frame json");
            }
        }
    }

    #[tokio::test]
    async fn admin_forward_starts_lists_and_stops() {
        let state = test_state("forward");
        state.registry.upsert_agent(agent("a1", Transport::Poll));
        // A fake agent socket keeps the forward's attach pinned to a live
        // connection; the test never drives any stream.
        let (agent_tx, _agent_rx) = mpsc::channel(64);
        state.sockets.lock().expect("sockets").insert(
            "a1".to_string(),
            crate::SocketEntry {
                conn_id: 1,
                tx: agent_tx,
            },
        );

        // Any free port stands in for the agent-side service.
        let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("target bind");
        let target_port = target.local_addr().expect("target addr").port();

        let (out, mut out_rx) = mpsc::unbounded_channel::<Message>();
        let mut attached = None;

        let start = json!({
            "type": "admin-forward",
            "request": 1,
            "agent": "a1",
            "port": target_port,
            "listen": 0,
        });
        assert!(handle_request(&state, &start, &mut attached, &out).await);
        let reply = next_json(&mut out_rx).await;
        assert_eq!(reply["type"], "admin-forward-result");
        let id = reply["data"]["id"].as_u64().expect("forward id");
        let listen = reply["data"]["listen"].as_str().expect("listen");
        let listen_port: u16 = listen
            .rsplit_once(':')
            .expect("host:port")
            .1
            .parse()
            .expect("listen port");
        assert!(listen_port > 0, "ephemeral listen port was not returned");

        let list = json!({ "type": "admin-forwards", "request": 2 });
        assert!(handle_request(&state, &list, &mut attached, &out).await);
        let reply = next_json(&mut out_rx).await;
        assert_eq!(reply["type"], "admin-forwards-result");
        assert_eq!(
            reply["forwards"].as_array().expect("forwards").len(),
            1,
            "the started forward is missing from the list"
        );
        assert_eq!(reply["forwards"][0]["id"].as_u64(), Some(id));

        let stop = json!({ "type": "admin-forward-stop", "request": 3, "id": id });
        assert!(handle_request(&state, &stop, &mut attached, &out).await);
        let reply = next_json(&mut out_rx).await;
        assert_eq!(reply["type"], "admin-forward-stop-result");
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["id"].as_u64(), Some(id));

        let list = json!({ "type": "admin-forwards", "request": 4 });
        assert!(handle_request(&state, &list, &mut attached, &out).await);
        let reply = next_json(&mut out_rx).await;
        assert_eq!(reply["type"], "admin-forwards-result");
        assert!(
            reply["forwards"].as_array().expect("forwards").is_empty(),
            "the forward survived its stop"
        );
    }
}
