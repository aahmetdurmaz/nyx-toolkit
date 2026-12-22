use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nyx_mail::MailConfig;
use nyx_registry::{Agent, TaskState, Transport};
use serde_json::Value;

use crate::AppState;

const POLL_EVERY: Duration = Duration::from_secs(2);

type Mailboxes = Arc<Mutex<HashMap<String, String>>>;

pub async fn start(state: Arc<AppState>, config: MailConfig, address: String) {
    let mailboxes: Mailboxes = Arc::new(Mutex::new(HashMap::new()));
    start_ingest(state.clone(), config.clone(), mailboxes.clone());
    start_outbound(state, config, address, mailboxes);
}

fn route_frame(state: &AppState, mailboxes: &Mailboxes, value: &Value) {
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return;
    };
    if kind == nyx_protocol::msg::HELLO {
        let Some(id) = value.get("id").and_then(Value::as_str) else {
            return;
        };
        let token = value.get("token").and_then(Value::as_str).unwrap_or("");
        if !state.hello_token_ok(id, token) && !state.auto_token_ok(id, token, value) {
            return;
        }
        if let Some(mailbox) = value.get("mailbox").and_then(Value::as_str) {
            if !mailbox.is_empty() {
                mailboxes
                    .lock()
                    .expect("mailboxes")
                    .insert(id.to_string(), mailbox.to_string());
            }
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
        let tags = state.effective_tags(id, tags);
        state.registry.upsert_agent(Agent {
            id: id.to_string(),
            host: value
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            user: value
                .get("user")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            os: value
                .get("os")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            tags,
            transport: Transport::Mail,
            last_seen: 0,
            last_beacon: 0,
            connected: false,
        });
        state.registry.set_transport(id, Transport::Mail);
        state.registry.touch_agent(id);
        state.register_messages(id);
        return;
    }

    let Some(agent) = value.get("agent").and_then(Value::as_str) else {
        return;
    };
    if kind == nyx_protocol::msg::LOG {
        let level = value.get("level").and_then(Value::as_str).unwrap_or("info");
        let message = value.get("message").and_then(Value::as_str).unwrap_or("");
        state.registry.push_agent_log(agent, level, message);
        return;
    }
    if kind == nyx_protocol::msg::DONE {
        let Some(task) = value.get("task").and_then(Value::as_u64) else {
            return;
        };
        let task_state = value
            .get("state")
            .and_then(Value::as_str)
            .and_then(TaskState::parse)
            .filter(|state| {
                matches!(
                    state,
                    TaskState::Done | TaskState::Error | TaskState::Timeout
                )
            })
            .unwrap_or(TaskState::Done);
        let exit_code = value.get("exitCode").and_then(Value::as_i64);
        let output = value.get("output").and_then(Value::as_str).unwrap_or("");
        state
            .registry
            .finish_task(task, task_state, exit_code, output);
    } else if kind == nyx_protocol::msg::ACK {
        state.ack_message(agent, value);
    } else {
        crate::downloads::route_frame(state, agent, value);
    }
    state.registry.touch_agent(agent);
}

fn start_ingest(state: Arc<AppState>, config: MailConfig, mailboxes: Mailboxes) {
    tokio::spawn(async move {
        loop {
            if let Ok(values) = nyx_mail::fetch_all(&config).await {
                for value in values {
                    route_frame(&state, &mailboxes, &value);
                }
            }
            tokio::time::sleep(POLL_EVERY).await;
        }
    });
}

fn start_outbound(state: Arc<AppState>, config: MailConfig, address: String, mailboxes: Mailboxes) {
    tokio::spawn(async move {
        let mut work = state.registry.subscribe_work();
        while let Ok(agent_id) = work.recv().await {
            let agent = state.registry.get_agent(&agent_id);
            let is_mail = agent
                .map(|value| value.transport == Transport::Mail)
                .unwrap_or(false);
            if !is_mail {
                continue;
            }
            let mailbox = mailboxes.lock().expect("mailboxes").get(&agent_id).cloned();
            let Some(mailbox) = mailbox else { continue };

            let mut frames: Vec<Value> = Vec::new();
            while let Some(task) = state.registry.take(&agent_id) {
                frames.push(serde_json::json!({
                    "type": nyx_protocol::msg::TASK,
                    "id": task.id,
                    "cmd": task.cmd,
                }));
            }
            for frame in state.registry.take_control(&agent_id) {
                if let Ok(value) = serde_json::from_str::<Value>(&frame) {
                    frames.push(value);
                }
            }
            for frame in state.message_frames(&agent_id, 16) {
                if let Ok(value) = serde_json::from_str::<Value>(&frame) {
                    frames.push(value);
                }
            }
            for frame in frames {
                if nyx_mail::send(&config, &address, &mailbox, &frame)
                    .await
                    .is_err()
                {
                    let retry = frame
                        .get("type")
                        .and_then(Value::as_str)
                        .map(|kind| kind != nyx_protocol::msg::TASK)
                        .unwrap_or(false);
                    if retry {
                        state.registry.enqueue_control(&agent_id, frame.to_string());
                    }
                }
            }
        }
    });
}
