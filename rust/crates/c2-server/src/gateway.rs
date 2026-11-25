//! Provisioning gateway: the only address an agent is configured with. On
//! the first TCP connection the agent sends a hello-like request and receives
//! its full transport configuration from the SQLite provisioning table.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use crate::provision::{self, Endpoints, MailSpec, ProvisionStore};
use crate::AppState;

const MAX_REQUEST: u64 = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct GatewayConfig {
    pub http_port: u16,
    pub dns_port: Option<u16>,
    pub mail: Option<MailSpec>,
    pub default_transport: String,
}

pub async fn start(state: Arc<AppState>, port: u16, config: GatewayConfig) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    let local = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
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
    if std::env::var("C2_GATEWAY_DEBUG").is_ok() {
        eprintln!("[gw {}] connection", now_ms());
    }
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
    if request.get("token").and_then(Value::as_str) != Some(state.token.as_str()) {
        let _ = writer
            .write_all(b"{\"type\":\"provision-error\",\"error\":\"unauthorized\"}\n")
            .await;
        return;
    }
    let Some(agent_id) = request.get("id").and_then(Value::as_str) else {
        let _ = writer
            .write_all(b"{\"type\":\"provision-error\",\"error\":\"id-required\"}\n")
            .await;
        return;
    };

    let endpoints = Endpoints {
        ip,
        http_port: config.http_port,
        dns_port: config.dns_port,
        mail: config.mail.as_ref(),
        default_transport: &config.default_transport,
    };
    if std::env::var("C2_GATEWAY_DEBUG").is_ok() {
        eprintln!("[gw {}] provision {agent_id}", now_ms());
    }
    let (transport, agent_config) = provision::provision(&state.provision, agent_id, &endpoints);
    let reply = json!({
        "type": "provision",
        "agent": agent_id,
        "transport": transport,
        "config": agent_config,
    });
    let mut text = reply.to_string();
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
    if !provision::is_transport(transport) {
        return Err(format!("unknown transport {transport}"));
    }
    store.set_transport(agent_id, transport)
}
