//! Provisioning gateway: the only address an agent is configured with. On
//! the first TCP connection the agent sends a hello-like request and receives
//! its full transport configuration from the SQLite provisioning table.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::provision::{self, Endpoints, MailSpec, ProvisionStore};
use crate::session;
use crate::AppState;

const MAX_REQUEST: u64 = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct GatewayConfig {
    pub http_port: u16,
    pub dns_port: Option<u16>,
    pub mail: Option<MailSpec>,
    pub default_transport: String,
}

pub async fn start(
    state: Arc<AppState>,
    bind: &str,
    port: u16,
    config: GatewayConfig,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind((bind, port)).await?;
    let local = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let allowed = state
                .access
                .lock()
                .expect("access")
                .network_allows_addr(peer);
            if !allowed {
                tracing::warn!(ip = %peer.ip(), "gateway connection refused by firewall");
                continue;
            }
            let state = state.clone();
            let config = config.clone();
            tokio::spawn(async move {
                handle(stream, state, config).await;
            });
        }
    });

    Ok(local.port())
}

async fn handle(stream: tokio::net::TcpStream, state: Arc<AppState>, config: GatewayConfig) {
    // The address the agent actually reached (not the wildcard bind address).
    let ip = stream
        .local_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string());
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader).take(MAX_REQUEST);
    let mut line = String::new();
    let read = tokio::time::timeout(REQUEST_TIMEOUT, reader.read_line(&mut line)).await;
    if !matches!(read, Ok(Ok(_))) {
        return;
    }
    let Ok(request) = serde_json::from_str::<Value>(line.trim()) else {
        let _ = writer
            .write_all(b"{\"type\":\"provision-error\",\"error\":\"bad-json\"}\n")
            .await;
        return;
    };
    if request.get("type").and_then(Value::as_str) != Some("provision") {
        let _ = writer
            .write_all(b"{\"type\":\"provision-error\",\"error\":\"bad-type\"}\n")
            .await;
        return;
    }
    // Check-in authentication: a live session token, or the one-time
    // enrollment token for the very first connection.
    let host = request
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("agent")
        .to_string();
    let machineid = request
        .get("machineid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let binding = format!("{host}|{machineid}");
    let presented_session = request
        .get("session")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let presented_enroll = request
        .get("enroll")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let requested_id = request
        .get("id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string);

    let verified = presented_session
        .and_then(|token| state.sessions.verify(token, &binding).map(|live| (live, token)));

    let (agent_id, session_token) = if let Some((live, token)) = verified {
        state.sessions.touch(&live);
        (live.agent, token.to_string())
    } else {
        // No usable session: an enrollment token can (re)open the door.
        let Some(enroll) = presented_enroll else {
            let reason = if presented_session.is_some() {
                "session-invalid"
            } else {
                "enrollment-required"
            };
            tracing::warn!(ip = %ip, reason, "provision refused");
            deny(&mut writer, reason).await;
            return;
        };
        if let Err(error) = state.sessions.redeem_enrollment(enroll) {
            tracing::warn!(ip = %ip, error = %error, "provision refused: enrollment");
            deny(&mut writer, &error).await;
            return;
        }
        let agent_id = match requested_id {
            Some(id) => id,
            None => {
                let snowflake = state.snowflake.lock().expect("snowflake").next_id();
                session::compose_agent_id(&host, &machineid, snowflake)
            }
        };
        let ttl = Duration::from_secs(state.session_ttl.load(Ordering::Relaxed));
        match state.sessions.issue(&agent_id, &binding, ttl) {
            Ok(token) => {
                tracing::info!(agent = %agent_id, "agent enrolled");
                (agent_id, token)
            }
            Err(error) => {
                tracing::warn!(error = %error, "session issue failed");
                deny(&mut writer, "session-error").await;
                return;
            }
        }
    };

    state
        .agent_ips
        .lock()
        .expect("agent ips")
        .insert(agent_id.to_string(), ip.clone());
    let endpoints = Endpoints {
        ip: ip.clone(),
        http_port: config.http_port,
        dns_port: config.dns_port,
        mail: config.mail.as_ref(),
        default_transport: &config.default_transport,
    };
    let (transport, agent_config) =
        provision::provision(&state.provision, &agent_id, &endpoints);
    let peer_ip = ip.clone();
    tracing::info!(agent = %agent_id, transport = %transport, ip = %peer_ip, "agent provisioned");
    let reply = json!({
        "type": "provision",
        "agent": agent_id,
        "id": agent_id,
        // The agent keeps this (or its hash) and presents it next time.
        "session": session_token,
        "transport": transport,
        "config": agent_config,
    });
    let mut text = reply.to_string();
    text.push('\n');
    let _ = writer.write_all(text.as_bytes()).await;
    let _ = writer.flush().await;
}

async fn deny(writer: &mut tokio::net::tcp::OwnedWriteHalf, reason: &str) {
    let mut text = json!({ "type": "provision-error", "error": reason }).to_string();
    text.push('\n');
    let _ = writer.write_all(text.as_bytes()).await;
    let _ = writer.flush().await;
}

/// Shared with the admin channel: store a desired transport.
pub fn set_transport(
    store: &ProvisionStore,
    agent_id: &str,
    transport: &str,
) -> Result<(), String> {
    let Some(transport) = provision::normalize_transport(transport) else {
        return Err(format!(
            "unknown transport {transport} (ws, poll, dns, mail-imap, mail-pop)"
        ));
    };
    store.set_transport(agent_id, transport)
}
