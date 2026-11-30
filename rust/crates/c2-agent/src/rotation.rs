//! Stealth channel rotation.
//!
//! In stealth mode the agent should not answer from the same address
//! forever: at a random moment it re-provisions another mesh node, swaps the
//! hello credentials to that node's session and bearer, and moves the active
//! transport there. Beacons already pick nodes at random; this moves the
//! actual command/response channel as well.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::{hello_value, set_hello, try_provision, Event, NoiseIdentity, Runtime};

pub(crate) async fn run(rt: Arc<Runtime>, identity: Arc<NoiseIdentity>) {
    loop {
        let (stealth, interval) = {
            let beacons = rt.beacons.lock().expect("beacon settings");
            (
                beacons.iter().any(|settings| settings.stealth()),
                beacons
                    .first()
                    .map(|settings| settings.interval.as_secs().max(5))
                    .unwrap_or(60),
            )
        };
        if !stealth {
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        }
        // Two to five intervals, uniform: the swap itself has no rhythm.
        let factor = 2 + rand::random::<u64>() % 4;
        tokio::time::sleep(Duration::from_secs(interval * factor)).await;
        if !rt.connected.load(std::sync::atomic::Ordering::SeqCst) {
            continue;
        }
        let current = rt
            .current_node
            .lock()
            .map(|node| node.clone())
            .unwrap_or_default();
        let plan = {
            let plans = match rt.node_plans.lock() {
                Ok(plans) => plans,
                Err(_) => continue,
            };
            let candidates: Vec<_> = plans
                .iter()
                .filter(|plan| plan.node != current && !plan.gateway.is_empty())
                .cloned()
                .collect();
            if candidates.is_empty() {
                continue;
            }
            candidates[(rand::random::<u32>() as usize) % candidates.len()].clone()
        };
        let credential = rt
            .mesh_credential
            .lock()
            .ok()
            .and_then(|value| value.clone());
        let hello = hello_value(&rt);
        let reply = match try_provision(
            &plan.gateway,
            &hello,
            None,
            credential.as_ref(),
            &identity.keys,
            &plan.pin,
            &identity.campaign,
        )
        .await
        {
            Ok(reply) => reply,
            Err(error) => {
                tracing::debug!(node = %plan.node, error = %error, "rotation check-in failed");
                continue;
            }
        };
        let Some(config) = reply.get("config").cloned() else {
            continue;
        };
        let mut updated = hello_value(&rt);
        if let Some(session) = reply.get("session") {
            updated["session"] = session.clone();
        }
        // The session token is derived from the agent id, so any node that
        // knows the agent accepts it and mints nothing; the data-channel
        // bearer is per node, so fall back to the one this plan holds.
        let token = reply
            .get("token")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| plan.token.clone());
        updated["token"] = json!(token);
        if let Some(id) = reply.get("id") {
            updated["id"] = id.clone();
        }
        set_hello(&rt, updated);
        if let Ok(mut plans) = rt.node_plans.lock() {
            if let Some(entry) = plans.iter_mut().find(|entry| entry.node == plan.node) {
                entry.config = config.clone();
                entry.http_url = config
                    .get("httpUrl")
                    .and_then(Value::as_str)
                    .unwrap_or(&entry.http_url)
                    .to_string();
                if let Some(token) = reply.get("token").and_then(Value::as_str) {
                    entry.token = token.to_string();
                }
                if let Some(session) = reply.get("session").and_then(Value::as_str) {
                    entry.session = Some(session.to_string());
                }
            }
        }
        if let Ok(mut node) = rt.current_node.lock() {
            *node = plan.node.clone();
        }
        let _ = rt
            .events
            .send(Event::Reconfigure(json!({ "config": config })));
        tracing::debug!(node = %plan.node, "stealth channel rotated");
    }
}
