//! Provisioning gateway: the only address an agent is configured with.
//!
//! Every connection is a fresh Noise XK handshake (agent = initiator), so the
//! transport is encrypted, forward secret and authenticated in both
//! directions before a single provisioning byte is exchanged. Inside that
//! channel the agent sends one JSON request and gets one JSON reply.
//!
//! Check-in has three outcomes, all decided after the handshake:
//!
//! * a valid session token (moka hot path) — the fast path;
//! * no valid session but a known, non-revoked static key — re-activation:
//!   a fresh session token is minted;
//! * an unknown static key — only an enrollment token can register it.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncWrite, BufReader};
use tokio::net::TcpListener;

use crate::provision::{self, Endpoints, MailSpec, ProvisionStore};
use crate::session;
use crate::AppState;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct GatewayConfig {
    pub http_port: u16,
    pub dns_port: Option<u16>,
    pub beacon_port: Option<u16>,
    pub mail: Option<MailSpec>,
    pub default_transport: String,
    pub dns_suffix: String,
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
            let allowed = match state.access.lock() {
                Ok(policy) => policy.network_allows_addr(peer),
                // A poisoned policy lock must not silently open the port.
                Err(_) => false,
            };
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
    let local_ip = stream
        .local_addr()
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string());
    match tokio::time::timeout(
        REQUEST_TIMEOUT,
        converse(stream, &state, &config, &local_ip),
    )
    .await
    {
        Ok(Ok((agent, method))) => {
            tracing::debug!(agent = %agent, ip = %ip, auth = method, "check-in complete");
        }
        Ok(Err(error)) => {
            tracing::warn!(ip = %ip, error = %error, "check-in failed");
        }
        Err(_) => tracing::warn!(ip = %ip, "check-in timed out"),
    }
}

async fn converse(
    stream: tokio::net::TcpStream,
    state: &AppState,
    config: &GatewayConfig,
    local_ip: &str,
) -> Result<(String, &'static str), String> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    // ---- Noise XK: responder side ----
    let mut responder = c2_noise::Responder::new(&state.noise_keys, &state.prologue)
        .map_err(|error| format!("handshake init: {error}"))?;
    let first = c2_noise::read_frame(&mut reader)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "closed during handshake".to_string())?;
    responder
        .read(&first)
        .map_err(|error| format!("handshake message 1: {error}"))?;
    // Freshness challenge: the agent must echo these bytes in its request.
    // A captured request replayed in another handshake cannot satisfy it.
    let nonce = random_hex(16);
    let second = responder
        .write(nonce.as_bytes())
        .map_err(|error| format!("handshake message 2: {error}"))?;
    c2_noise::write_frame(&mut writer, &second)
        .await
        .map_err(|error| error.to_string())?;
    let third = c2_noise::read_frame(&mut reader)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "closed during handshake".to_string())?;
    responder
        .read(&third)
        .map_err(|error| format!("handshake message 3: {error}"))?;
    if !responder.is_finished() {
        return Err("handshake did not finish".to_string());
    }
    let peer_static = responder
        .remote_static()
        .ok_or_else(|| "handshake carried no static key".to_string())?;
    let mut transport = responder
        .into_transport()
        .map_err(|error| error.to_string())?;

    // ---- one encrypted request / reply ----
    let frame = c2_noise::read_frame(&mut reader)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "closed before request".to_string())?;
    let plain = transport
        .decrypt(&frame)
        .map_err(|error| format!("request: {error}"))?;
    let request: Value = serde_json::from_slice(&plain)
        .map_err(|_| "request is not json".to_string())?;
    let echoed = request
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !c2_noise::constant_time_eq(echoed.as_bytes(), nonce.as_bytes()) {
        tracing::warn!(ip = %local_ip, "provision refused: stale or replayed request");
        let reply = json!({ "type": "provision-error", "error": "replay" });
        encrypt_and_send(&mut transport, &mut writer, &reply).await?;
        return Err("refused: replay".to_string());
    }
    if request.get("type").and_then(Value::as_str) != Some("provision") {
        // Still answer inside the channel so the agent sees a reason.
        let reply = json!({ "type": "provision-error", "error": "bad-type" });
        return match encrypt_and_send(&mut transport, &mut writer, &reply).await {
            Ok(()) => Err("bad request type".to_string()),
            Err(error) => Err(error),
        };
    }

    let auth = match authorize(state, &request, &peer_static) {
        Ok(auth) => auth,
        Err(reason) => {
            let reply = json!({ "type": "provision-error", "error": reason });
            encrypt_and_send(&mut transport, &mut writer, &reply).await?;
            return Err(format!("refused: {reason}"));
        }
    };

    if let Ok(mut ips) = state.agent_ips.lock() {
        ips.insert(auth.agent.clone(), local_ip.to_string());
    }

    let endpoints = Endpoints {
        ip: local_ip.to_string(),
        http_port: config.http_port,
        dns_port: config.dns_port,
        mail: config.mail.as_ref(),
        default_transport: &config.default_transport,
        dns_suffix: &config.dns_suffix,
        beacon_server: config
            .beacon_port
            .map(|port| format!("{local_ip}:{port}")),
    };
    let (transport_name, agent_config) =
        provision::provision(&state.provision, &auth.agent, &endpoints);
    state.register_dns_route(&auth.agent, &agent_config);
    tracing::info!(
        agent = %auth.agent,
        transport = %transport_name,
        auth = auth.method,
        "agent provisioned"
    );
    // Every check-in mints a fresh per-agent bearer for the data channel:
    // the session token is derived from the agent id (so any node accepts
    // it), while the bearer is per node and the agent must learn the one
    // this node will check on its next hello.
    let channel_token = {
        // In a mesh the bearer is derived from the mesh key, so every node
        // computes and stores the same value: the agent's hello stays valid
        // whichever node it moves to. A lone node keeps a random bearer.
        let token = match state.mesh.lock().expect("mesh").clone() {
            Some(mesh) => blake3::keyed_hash(
                &mesh.secret,
                format!("channel|{}", auth.agent).as_bytes(),
            )
            .to_hex()
            .to_string(),
            None => random_hex(32),
        };
        match state.identities.set_channel_token(&auth.agent, &token) {
            Ok(()) => Some(token),
            Err(error) => {
                tracing::warn!(agent = %auth.agent, error = %error, "channel token store failed");
                let reply = json!({ "type": "provision-error", "error": "token-store" });
                encrypt_and_send(&mut transport, &mut writer, &reply).await?;
                return Err("token store failed".to_string());
            }
        }
    };
    let mut reply = json!({
        "type": "provision",
        "agent": auth.agent,
        "id": auth.agent,
        "session": auth.session,
        "transport": transport_name,
        "config": agent_config,
    });
    if let Some(token) = &channel_token {
        reply["token"] = json!(token);
    }
    if let Some(mesh) = state.mesh.lock().expect("mesh").clone() {
        reply["config"]["node"] = json!(mesh.node);
        reply["config"]["meshNodes"] = json!(crate::mesh::nodes_for_agents(&mesh));
        reply["config"]["meshCredential"] = crate::mesh::credential(
            &mesh.secret,
            &auth.agent,
            &c2_noise::hex(&peer_static),
        );
    }
    encrypt_and_send(&mut transport, &mut writer, &reply).await?;
    Ok((auth.agent, auth.method))
}

/// Verifies a credential issued by another mesh node.
fn mesh_credential(state: &AppState, value: &Value) -> Option<(String, String)> {
    let mesh = state.mesh.lock().ok()?.clone()?;
    crate::mesh::verify_credential(&mesh.secret, value)
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut buffer);
    c2_noise::hex(&buffer)
}

async fn encrypt_and_send<W: AsyncWrite + Unpin>(
    transport: &mut c2_noise::Transport,
    writer: &mut W,
    value: &Value,
) -> Result<(), String> {
    let frame = transport
        .encrypt(value.to_string().as_bytes())
        .map_err(|error| error.to_string())?;
    c2_noise::write_frame(writer, &frame)
        .await
        .map_err(|error| error.to_string())
}

struct Authorized {
    agent: String,
    session: String,
    method: &'static str,
}

/// Decides who this is. The handshake has already proved possession of the
/// static private key behind `peer_static`; what is left is deciding whether
/// that key is allowed in, and minting/validating its session.
fn authorize(state: &AppState, request: &Value, peer_static: &[u8]) -> Result<Authorized, String> {
    let host = request
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("agent");
    let machineid = request
        .get("machineid")
        .and_then(Value::as_str)
        .unwrap_or("");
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
    let ttl = Duration::from_secs(state.session_ttl.load(Ordering::Relaxed));

    let identity = state.identities.by_pubkey(peer_static);

    // Flow B: a live session. The token must belong to the key that is
    // talking to us right now, so a stolen token is useless without the key.
    if let Some(token) = presented_session {
        if let Some(live) = state.sessions.verify(token, &binding) {
            match &identity {
                Some(row) if row.agent == live.agent && !row.revoked => {
                    state.sessions.touch(&live);
                    return Ok(Authorized {
                        agent: live.agent,
                        session: token.to_string(),
                        method: "session",
                    });
                }
                Some(row) if row.revoked => {
                    state.sessions.revoke_agent(&live.agent);
                    return Err("identity-revoked".to_string());
                }
                _ => return Err("identity-mismatch".to_string()),
            }
        }
    }

    match identity {
        // Flow D: revocation beats a valid handshake.
        Some(row) if row.revoked => {
            state.sessions.revoke_agent(&row.agent);
            Err("identity-revoked".to_string())
        }
        // Flow C: the key is known and healthy — mint a fresh session.
        Some(row) => {
            let token = state.sessions.issue(&row.agent, &binding, ttl)?;
            tracing::info!(agent = %row.agent, "agent re-activated");
            Ok(Authorized {
                agent: row.agent,
                session: token,
                method: "re-activation",
            })
        }
        // Flow A': unknown key but a valid mesh credential — it enrolled on
        // another node and the shared key vouches for it.
        None => {
            if let Some((agent, pubkey)) = request
                .get("mesh")
                .and_then(|value| mesh_credential(state, value))
            {
                if !c2_noise::constant_time_eq(pubkey.as_bytes(), c2_noise::hex(peer_static).as_bytes())
                {
                    return Err("mesh-credential-key-mismatch".to_string());
                }
                if state.identities.is_revoked(&agent) {
                    return Err("identity-revoked".to_string());
                }
                if state.identities.lookup(&agent).is_none() {
                    state
                        .identities
                        .register(&agent, peer_static)
                        .map_err(|error| error.to_string())?;
                }
                let token = state.sessions.issue(&agent, &binding, ttl)?;
                tracing::info!(agent = %agent, "agent adopted over the mesh");
                return Ok(Authorized {
                    agent,
                    session: token,
                    method: "mesh",
                });
            }
            let Some(enroll) = presented_enroll else {
                let reason = if presented_session.is_some() {
                    "session-invalid"
                } else {
                    "enrollment-required"
                };
                return Err(reason.to_string());
            };
            state.sessions.redeem_enrollment(enroll)?;
            let agent_id = match requested_id {
                Some(id) => {
                    if let Some(existing) = state.identities.lookup(&id) {
                        if !c2_noise::constant_time_eq(&existing.pubkey, peer_static) {
                            return Err("identity-conflict".to_string());
                        }
                    }
                    id
                }
                None => {
                    let snowflake = match state.snowflake.lock() {
                        Ok(mut generator) => generator.next_id(),
                        Err(_) => return Err("id-generator-unavailable".to_string()),
                    };
                    session::compose_agent_id(host, machineid, snowflake)
                }
            };
            state
                .identities
                .register(&agent_id, peer_static)
                .map_err(|error| error.to_string())?;
            let token = state.sessions.issue(&agent_id, &binding, ttl)?;
            tracing::info!(agent = %agent_id, "agent enrolled");
            Ok(Authorized {
                agent: agent_id,
                session: token,
                method: "enrollment",
            })
        }
    }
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
