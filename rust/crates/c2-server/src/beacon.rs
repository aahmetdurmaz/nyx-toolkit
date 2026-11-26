









use std::sync::Arc;

use tokio::net::UdpSocket;

use crate::AppState;



pub const MAX_AGE_MS: u64 = 5 * 60 * 1000;

pub async fn start(state: Arc<AppState>, bind: &str, port: u16) -> std::io::Result<u16> {
    let socket = UdpSocket::bind((bind, port)).await?;
    let local = socket.local_addr()?.port();
    tokio::spawn(async move {
        let mut buffer = [0u8; 512];
        loop {
            let (size, peer) = match socket.recv_from(&mut buffer).await {
                Ok(value) => value,
                Err(_) => continue,
            };
            let allowed = match state.access.lock() {
                Ok(policy) => policy.network_allows_addr(peer),
                Err(_) => false,
            };
            if !allowed {
                tracing::debug!(ip = %peer.ip(), "beacon refused by firewall");
                continue;
            }
            let packet = &buffer[..size];
            
            let routes: Vec<_> = match state.dns_routes.lock() {
                Ok(routes) => routes.values().cloned().collect(),
                Err(_) => continue,
            };
            let mut opened = None;
            for route in &routes {
                if let Some((label, millis)) = c2_protocol::beacon::open(&route.key, packet) {
                    if label == route.label {
                        opened = Some((route.clone(), millis));
                    }
                    break;
                }
            }
            let Some((route, sent)) = opened else {
                tracing::debug!(ip = %peer.ip(), "beacon did not open");
                continue;
            };
            let now_ms = now_seconds().saturating_mul(1000);
            if sent > now_ms + MAX_AGE_MS || now_ms.saturating_sub(sent) > MAX_AGE_MS {
                tracing::debug!(label = %route.label, "stale beacon");
                continue;
            }
            if state.registry.get_agent(&route.agent).is_none() {
                
                
                let transport = state
                    .provision
                    .get(&route.agent)
                    .map(|row| c2_registry::Transport::parse(&row.transport))
                    .unwrap_or(c2_registry::Transport::Unknown);
                state.registry.upsert_agent(c2_registry::Agent {
                    id: route.agent.clone(),
                    host: String::new(),
                    user: String::new(),
                    os: String::new(),
                    tags: state.provision.tags(&route.agent).unwrap_or_default(),
                    transport,
                    last_seen: 0,
                    last_beacon: 0,
                    connected: false,
                });
                state.register_messages(&route.agent);
            }
            state.registry.touch_beacon(&route.agent);
            tracing::debug!(agent = %route.agent, ip = %peer.ip(), "beacon");
        }
    });
    Ok(local)
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}
