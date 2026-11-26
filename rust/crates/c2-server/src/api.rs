//! REST API and the small operator web UI.
//!
//! Everything is plain JSON over HTTP with a bearer token (`--ui-token`).
//! The UI is a single static page; no build step, no framework runtime.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use c2_download::DownloadParams;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::AppState;

const INDEX: &str = include_str!("../ui/index.html");

fn unauthorized(message: &str) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "error": message }))).into_response()
}

fn bad_request(message: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message }))).into_response()
}

fn not_found(message: &str) -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": message }))).into_response()
}

/// Bearer check against `--ui-token`.
fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let expected = state.ui_token.lock().expect("ui token").clone();
    let Some(expected) = expected else {
        return false;
    };
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(|value| value == format!("Bearer {expected}"))
        .unwrap_or(false)
}

fn guard(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    if state.ui_token.lock().expect("ui token").is_none() {
        return Some(unauthorized(
            "api disabled: start the server with --ui-token",
        ));
    }
    if !authorized(state, headers) {
        return Some(unauthorized("bad token"));
    }
    None
}

fn agent_value(state: &AppState, agent: &c2_registry::Agent) -> Value {
    json!({
        "id": agent.id,
        "host": agent.host,
        "user": agent.user,
        "os": agent.os,
        "tags": agent.tags,
        "transport": agent.transport.as_str(),
        "online": !state.registry.is_agent_offline(&agent.id),
    })
}

async fn health(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    Json(json!({
        "ok": true,
        "agents": state.registry.list_agents().len(),
        "downloads": state.downloads.list().len(),
    }))
    .into_response()
}

async fn agents(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let items: Vec<Value> = state
        .registry
        .list_agents()
        .iter()
        .map(|agent| agent_value(&state, agent))
        .collect();
    Json(json!({ "agents": items })).into_response()
}

#[derive(Deserialize)]
struct RunRequest {
    cmd: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn run_agent(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<RunRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    if state.registry.get_agent(&agent_id).is_none() {
        return not_found("no such agent");
    }
    let task = state.registry.create_task(
        &agent_id,
        &request.cmd,
        None,
        request.timeout_ms.unwrap_or(300_000),
    );
    state.registry.enqueue(&agent_id, task.id);
    state.registry.push_task(&agent_id, task.id);
    tracing::debug!(agent = %agent_id, cmd = %request.cmd, "command (api)");
    Json(json!({ "task": task.id, "agent": agent_id })).into_response()
}

async fn task(
    State(state): State<Arc<AppState>>,
    Path(task_id): Path<u64>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    match state.registry.get_task(task_id) {
        Some(task) => Json(json!({
            "task": task.id,
            "agent": task.agent_id,
            "cmd": task.cmd,
            "state": task.state.as_str(),
            "exitCode": task.exit_code,
            "output": task.output,
        }))
        .into_response(),
        None => not_found("no such task"),
    }
}

#[derive(Deserialize)]
struct BatchRequest {
    cmd: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    tag: Option<String>,
}

async fn batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<BatchRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let target = request.target.unwrap_or_else(|| "all".to_string());
    let ids: Vec<String> = state
        .registry
        .list_agents()
        .into_iter()
        .filter(|agent| {
            target == "all"
                || request
                    .tag
                    .as_deref()
                    .map(|tag| agent.tags.iter().any(|value| value == tag))
                    .unwrap_or(false)
        })
        .map(|agent| agent.id)
        .collect();
    if ids.is_empty() {
        return Json(json!({ "batch": Value::Null, "agents": 0 })).into_response();
    }
    tracing::debug!(target = %target, agents = ids.len(), cmd = %request.cmd, "command (api batch)");
    let batch = state.registry.create_batch(&ids, &request.cmd, 300_000);
    Json(json!({ "batch": batch.id, "agents": ids.len() })).into_response()
}

async fn batch_summary(
    State(state): State<Arc<AppState>>,
    Path(batch_id): Path<u64>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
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
    Json(json!({ "batch": batch_id, "rows": rows })).into_response()
}

async fn downloads(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let items: Vec<Value> = state
        .downloads
        .list()
        .into_iter()
        .map(|info| info.to_value())
        .collect();
    Json(json!({ "downloads": items })).into_response()
}

#[derive(Deserialize)]
struct DownloadRequest {
    agent: String,
    path: String,
    #[serde(flatten)]
    params: Value,
}

async fn download_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<DownloadRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    if state.registry.get_agent(&request.agent).is_none() {
        return not_found("no such agent");
    }
    let params = DownloadParams::from_value(&request.params);
    let info = crate::downloads::request(&state, &request.agent, &request.path, params);
    Json(info.to_value()).into_response()
}

async fn download_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    match state.downloads.get(id) {
        Some(info) => Json(info.to_value()).into_response(),
        None => not_found("no such download"),
    }
}

async fn provisioning(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let items: Vec<Value> = state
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
    Json(json!({ "agents": items })).into_response()
}

#[derive(Deserialize)]
struct ReconfigureRequest {
    transport: String,
}

async fn reconfigure(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<ReconfigureRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    match crate::gateway::set_transport(&state.provision, &agent_id, &request.transport) {
        Ok(()) => {
            let pushed = crate::admin::push_reconfigure(&state, &agent_id, &request.transport);
            let transport = state
                .provision
                .get(&agent_id)
                .map(|row| row.transport)
                .unwrap_or_else(|| request.transport.clone());
            Json(json!({
                "agent": agent_id,
                "requested": request.transport,
                "transport": transport,
                "pushed": pushed,
            }))
            .into_response()
        }
        Err(error) => bad_request(&error),
    }
}

async fn topics(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let items: Vec<Value> = state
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
    Json(json!({ "topics": items })).into_response()
}

#[derive(Deserialize)]
struct PublishRequest {
    #[serde(default)]
    cmd: Option<String>,
    #[serde(default)]
    payload: Option<Value>,
}

async fn publish_topic(
    State(state): State<Arc<AppState>>,
    Path(topic): Path<String>,
    headers: HeaderMap,
    Json(request): Json<PublishRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let payload = match (request.cmd, request.payload) {
        (Some(cmd), _) => json!({ "cmd": cmd }).to_string(),
        (None, Some(value)) => value.to_string(),
        (None, None) => return bad_request("cmd or payload required"),
    };
    match state.publish_message(&topic, &payload) {
        Ok(message) => Json(json!({
            "topic": message.topic,
            "seq": message.seq,
            "id": message.id,
        }))
        .into_response(),
        Err(error) => bad_request(&error),
    }
}

async fn topic_messages(
    State(state): State<Arc<AppState>>,
    Path(topic): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let rows: Vec<Value> = state
        .broker
        .history(&topic, 50)
        .into_iter()
        .map(|(message, acks)| {
            json!({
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
    Json(json!({ "topic": topic, "messages": rows })).into_response()
}

#[derive(Deserialize)]
struct SubscribeRequest {
    topic: String,
}

async fn subscribe_agent(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<SubscribeRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    match state.broker.subscribe(&agent_id, &request.topic) {
        Ok(()) => {
            state.registry.wake(&agent_id);
            Json(json!({ "agent": agent_id, "topic": request.topic, "subscribed": true }))
                .into_response()
        }
        Err(error) => bad_request(&error),
    }
}

async fn agent_subscriptions(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let topics = state.broker.subscriptions(&agent_id);
    Json(json!({ "agent": agent_id, "topics": topics })).into_response()
}

#[derive(Deserialize, Default)]
struct EnrollRequest {
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    uses: Option<u32>,
}

async fn create_enrollment(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(request): Json<EnrollRequest>,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let ttl = request.ttl.unwrap_or_else(|| {
        state
            .enroll_ttl
            .load(std::sync::atomic::Ordering::Relaxed)
    });
    let uses = request.uses.or(Some(1)).filter(|uses| *uses > 0);
    match state
        .sessions
        .create_enrollment(std::time::Duration::from_secs(ttl), uses)
    {
        Ok(token) => {
            tracing::info!(ttl, uses = ?uses, "enrollment token created (api)");
            Json(json!({ "token": token, "ttl": ttl, "uses": uses })).into_response()
        }
        Err(error) => bad_request(&error),
    }
}

async fn list_sessions(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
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
    Json(json!({ "sessions": sessions })).into_response()
}

async fn revoke_identity(
    State(state): State<Arc<AppState>>,
    Path(agent): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let identity = state.identities.revoke(&agent);
    let session = state.sessions.revoke_agent(&agent);
    tracing::info!(agent = %agent, identity, session, "identity revoked (api)");
    Json(json!({
        "agent": agent,
        "revoked": identity || session,
        "identity": identity,
        "session": session,
    }))
    .into_response()
}

async fn list_identities(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let rows: Vec<Value> = state
        .identities
        .list()
        .into_iter()
        .map(|row| {
            json!({
                "agent": row.agent,
                "pubkey": c2_noise::hex(&row.pubkey),
                "revoked": row.revoked,
                "registeredAt": row.registered_at,
            })
        })
        .collect();
    Json(json!({ "identities": rows })).into_response()
}

async fn revoke_session(
    State(state): State<Arc<AppState>>,
    Path(agent): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Some(response) = guard(&state, &headers) {
        return response;
    }
    let revoked = state.sessions.revoke_agent(&agent);
    tracing::info!(agent = %agent, revoked, "session revoked (api)");
    Json(json!({ "agent": agent, "revoked": revoked })).into_response()
}

async fn ui() -> Response {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX).into_response()
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(health))
        .route("/agents", get(agents))
        .route("/agents/{id}/run", post(run_agent))
        .route("/agents/{id}/reconfigure", post(reconfigure))
        .route("/tasks/{id}", get(task))
        .route("/batch", post(batch))
        .route("/batches/{id}", get(batch_summary))
        .route("/downloads", get(downloads).post(download_start))
        .route("/downloads/{id}", get(download_status))
        .route("/provisioning", get(provisioning))
        .route("/topics", get(topics))
        .route("/topics/{topic}/publish", post(publish_topic))
        .route("/topics/{topic}/messages", get(topic_messages))
        .route("/agents/{id}/subscribe", post(subscribe_agent))
        .route("/agents/{id}/subscriptions", get(agent_subscriptions))
        .route("/enrollments", post(create_enrollment))
        .route("/sessions", get(list_sessions))
        .route("/sessions/{agent}", delete(revoke_session))
        .route("/identities", get(list_identities))
        .route("/agents/{id}/revoke", post(revoke_identity))
        .route("/ui", get(ui))
}
