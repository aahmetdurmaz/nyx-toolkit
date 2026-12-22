use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Empty,
    List,
    Attach,
    Detach,
    Run { cmd: String },
    All { cmd: String },
    Tag { tag: String, cmd: String },
    Batch(Option<u64>),
    Download { path: String, opts: Vec<(String, String)> },
    Downloads,
    DownloadStatus(u64),
    Provision { all: bool, transport: String },
    Provisioning,
    Config,
    Enroll { ttl: Option<u64>, uses: Option<u32> },
    Sessions,
    Revoke,
    Uninstall,
    Reset,
    Publish { topic: String, body: String },
    Topics,
    History { topic: String, limit: usize },
    Subscribe { topic: String, remove: bool },
    Subscriptions,
    Devices,
    DeviceAdd(String),
    DeviceTest(String),
    DeviceRm(String),
    PlaybookRun(String),
    PlaybookStatus(u64),
    AgentLogs,
    Screen,
    Help,
    Unknown(String),
}

pub fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in line.trim().chars() {
        if ch == '"' {
            quoted = !quoted;
            continue;
        }
        if !quoted && ch.is_whitespace() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

pub fn parse_command(line: &str) -> Parsed {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Parsed::Empty;
    }
    let tokens = tokenize(trimmed);
    let Some((head, rest)) = tokens.split_first() else {
        return Parsed::Empty;
    };
    match head.as_str() {
        "list" | "ls" | "refresh" => Parsed::List,
        "attach" | "use" => Parsed::Attach,
        "detach" => Parsed::Detach,
        "run" if !rest.is_empty() => Parsed::Run {
            cmd: rest.join(" "),
        },
        "all" if !rest.is_empty() => Parsed::All {
            cmd: rest.join(" "),
        },
        "tag" if rest.len() >= 2 => Parsed::Tag {
            tag: rest[0].clone(),
            cmd: rest[1..].join(" "),
        },
        "batch" => Parsed::Batch(rest.first().and_then(|value| value.parse().ok())),
        "download" if !rest.is_empty() => Parsed::Download {
            path: rest[0].clone(),
            opts: rest[1..]
                .iter()
                .filter_map(|item| {
                    item.split_once('=')
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                })
                .collect(),
        },
        "downloads" => Parsed::Downloads,
        "download-status" if rest.len() == 1 => {
            Parsed::DownloadStatus(rest[0].parse().unwrap_or(0))
        }
        "provision" if rest.first().map(String::as_str) == Some("all") && rest.len() >= 2 => {
            Parsed::Provision {
                all: true,
                transport: rest[1..].join(" ").trim_start_matches("transport=").to_string(),
            }
        }
        "provision" if !rest.is_empty() => Parsed::Provision {
            all: false,
            transport: rest.join(" ").trim_start_matches("transport=").to_string(),
        },
        "provisioning" => Parsed::Provisioning,
        "config" => Parsed::Config,
        "enroll" => Parsed::Enroll {
            ttl: rest.first().and_then(|value| value.parse().ok()),
            uses: rest.get(1).and_then(|value| value.parse().ok()),
        },
        "sessions" => Parsed::Sessions,
        "revoke" => Parsed::Revoke,
        "uninstall" => Parsed::Uninstall,
        "reset" => Parsed::Reset,
        "pub" | "publish" if rest.len() >= 2 => Parsed::Publish {
            topic: rest[0].clone(),
            body: rest[1..].join(" "),
        },
        "topics" => Parsed::Topics,
        "history" if !rest.is_empty() => Parsed::History {
            topic: rest[0].clone(),
            limit: rest
                .get(1)
                .and_then(|value| value.parse().ok())
                .unwrap_or(20),
        },
        "sub" if rest.len() == 1 => Parsed::Subscribe {
            topic: rest[0].clone(),
            remove: false,
        },
        "unsub" if rest.len() == 1 => Parsed::Subscribe {
            topic: rest[0].clone(),
            remove: true,
        },
        "subs" => Parsed::Subscriptions,
        "devices" => Parsed::Devices,
        "device-add" if rest.len() == 1 => Parsed::DeviceAdd(rest[0].clone()),
        "device-test" if rest.len() == 1 => Parsed::DeviceTest(rest[0].clone()),
        "device-rm" if rest.len() == 1 => Parsed::DeviceRm(rest[0].clone()),
        "playbook" if rest.len() == 1 => Parsed::PlaybookRun(rest[0].clone()),
        "playbook-status" if rest.len() == 1 => {
            Parsed::PlaybookStatus(rest[0].parse().unwrap_or(0))
        }
        "logs" | "agent-logs" => Parsed::AgentLogs,
        "screen" => Parsed::Screen,
        "help" | "?" => Parsed::Help,
        _ => Parsed::Unknown(trimmed.to_string()),
    }
}

pub fn download_params(opts: &[(String, String)]) -> Value {
    let mut map = serde_json::Map::new();
    for (key, value) in opts {
        let target = match key.as_str() {
            "chunk" | "chunkSize" => "chunkSize",
            "interval" | "intervalMs" => "intervalMs",
            "window" | "windowMs" => "windowMs",
            "level" | "compressLevel" => "compressLevel",
            "block" | "compressBlock" => "compressBlock",
            "delay" | "compressDelayMs" => "compressDelayMs",
            _ => continue,
        };
        if let Ok(number) = value.parse::<u64>() {
            map.insert(target.to_string(), serde_json::json!(number));
        }
    }
    Value::Object(map)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn number(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

fn pretty(value: &Value) -> Vec<String> {
    serde_json::to_string_pretty(value)
        .unwrap_or_else(|_| value.to_string())
        .lines()
        .map(str::to_string)
        .collect()
}

fn rows_lines(rows: &[Value]) -> Vec<String> {
    rows.iter()
        .map(|row| {
            let agent = text(row, "agent");
            let state = text(row, "state");
            let code = row
                .get("exitCode")
                .and_then(Value::as_i64)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_string());
            let output = text(row, "output");
            let first_line: String = output
                .trim()
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(120)
                .collect();
            format!("  {agent}  {state}  exit={code}  {first_line}")
        })
        .collect()
}

fn downloads_lines(items: &[Value]) -> Vec<String> {
    if items.is_empty() {
        return vec!["no downloads".to_string()];
    }
    let mut lines = vec![
        "id  agent               state      chunks        pct        orig        comp  name".to_string(),
    ];
    for item in items {
        let id = number(item, "id").unwrap_or(0);
        let agent = text(item, "agent");
        let state = text(item, "state");
        let received = number(item, "chunksReceived").unwrap_or(0);
        let total = number(item, "chunksTotal").unwrap_or(0);
        let orig = number(item, "originalSize")
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        let comp = number(item, "compressedSize")
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        let name = text(item, "name");
        let pct = if state == "done" {
            100
        } else {
            (received * 100).checked_div(total).unwrap_or(0)
        };
        lines.push(format!(
            "{:<3} {:<19} {:<10} {:>5}/{:<5} {:>4}% {:>10} {:>10}  {name}",
            id, agent, state, received, total, pct, orig, comp
        ));
        if let Some(saved) = item.get("savedPath").and_then(Value::as_str) {
            lines.push(format!("    saved: {saved}"));
        }
        if let Some(error) = item.get("error").and_then(Value::as_str) {
            lines.push(format!("    error: {error}"));
        }
    }
    lines
}

pub fn format_result(value: &Value) -> (String, Vec<String>) {
    let kind = text(value, "type");
    match kind {
        "admin-batch-result" => match number(value, "batch") {
            Some(batch) => (
                "batch".to_string(),
                vec![format!(
                    "batch {batch} ({} agents)",
                    number(value, "agents").unwrap_or(0)
                )],
            ),
            None => ("batch".to_string(), vec!["no agents matched".to_string()]),
        },
        "admin-batch-summary-result" => {
            let rows = value
                .get("rows")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if rows.is_empty() {
                ("batch summary".to_string(), vec!["no rows".to_string()])
            } else {
                ("batch summary".to_string(), rows_lines(&rows))
            }
        }
        "admin-download-result" => (
            "download".to_string(),
            vec![
                format!(
                    "download {} -> {}: {}",
                    number(value, "id").unwrap_or(0),
                    text(value, "agent"),
                    text(value, "path")
                ),
                "  track with: downloads | download-status <id>".to_string(),
            ],
        ),
        "admin-downloads-result" => {
            let items = value
                .get("downloads")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            ("downloads".to_string(), downloads_lines(&items))
        }
        "admin-download-status-result" => {
            let item = value.get("download").cloned().unwrap_or(Value::Null);
            ("download status".to_string(), downloads_lines(&[item]))
        }
        "admin-provision-result" => {
            let transport = text(value, "transport");
            let lines = if let Some(count) = number(value, "agents") {
                vec![format!("provisioned {count} agents -> {transport}")]
            } else {
                let pushed = value
                    .get("pushed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let note = if pushed {
                    "pushed to the live agent"
                } else {
                    "stored; applies on the next gateway connect"
                };
                vec![format!(
                    "provisioned {} -> {transport} ({note})",
                    text(value, "agent")
                )]
            };
            ("provision".to_string(), lines)
        }
        "admin-provisioning-result" => {
            let entries = value
                .get("agents")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut lines = vec![
                "agent                transport   configured  updated".to_string(),
            ];
            for entry in &entries {
                lines.push(format!(
                    "{:<20} {:<11} {:<11} {}",
                    text(entry, "agent"),
                    text(entry, "transport"),
                    if entry.get("configured").and_then(Value::as_bool).unwrap_or(false) {
                        "yes"
                    } else {
                        "no"
                    },
                    number(entry, "updatedAt").unwrap_or(0)
                ));
            }
            if entries.is_empty() {
                lines = vec!["no provisioning records".to_string()];
            }
            ("provisioning".to_string(), lines)
        }
        "admin-agent-config-result" => {
            let agent = text(value, "agent");
            let transport = text(value, "transport");
            let mut lines = Vec::new();
            match value.get("config") {
                Some(config) if !config.is_null() => {
                    lines.push(format!("config {agent} ({transport})"));
                    lines.extend(pretty(config));
                }
                _ => lines.push(format!(
                    "config {agent}: not provisioned yet (transport {transport})"
                )),
            }
            ("config".to_string(), lines)
        }
        "admin-enroll-result" => {
            let uses = match number(value, "uses") {
                Some(uses) => uses.to_string(),
                None => "unlimited".to_string(),
            };
            (
                "enrollment token".to_string(),
                vec![
                    format!("enrollment token: {}", text(value, "token")),
                    format!(
                        "  ttl: {}s   uses: {uses}",
                        number(value, "ttl").unwrap_or(0)
                    ),
                    format!("  agent: --enroll {}", text(value, "token")),
                ],
            )
        }
        "admin-sessions-result" => {
            let sessions = value
                .get("sessions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if sessions.is_empty() {
                return ("sessions".to_string(), vec!["no live sessions".to_string()]);
            }
            let lines = sessions
                .iter()
                .map(|session| {
                    format!(
                        "{}  {}  expires {}",
                        text(session, "agent"),
                        text(session, "machine"),
                        number(session, "expiresAt").unwrap_or(0)
                    )
                })
                .collect();
            ("sessions".to_string(), lines)
        }
        "admin-topics-result" => {
            let topics = value
                .get("topics")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if topics.is_empty() {
                return ("topics".to_string(), vec!["no topics".to_string()]);
            }
            let mut lines =
                vec!["topic                          messages  latest  subscribers".to_string()];
            for topic in &topics {
                lines.push(format!(
                    "{:<30} {:>8} {:>7} {:>12}",
                    text(topic, "topic"),
                    number(topic, "messages").unwrap_or(0),
                    number(topic, "latest").unwrap_or(0),
                    number(topic, "subscribers").unwrap_or(0)
                ));
            }
            ("topics".to_string(), lines)
        }
        "admin-history-result" => {
            let rows = value
                .get("rows")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if rows.is_empty() {
                return (
                    format!("history: {}", text(value, "topic")),
                    vec!["no messages".to_string()],
                );
            }
            let mut lines = Vec::new();
            for row in &rows {
                let payload = text(row, "payload");
                let preview: String = payload.chars().take(100).collect();
                lines.push(format!(
                    "{}#{}  {preview}",
                    text(row, "topic"),
                    number(row, "seq").unwrap_or(0)
                ));
                if let Some(acks) = row.get("acks").and_then(Value::as_array) {
                    for ack in acks {
                        let result = text(ack, "result");
                        let mut state = "-".to_string();
                        let mut output = String::new();
                        if let Ok(parsed) = serde_json::from_str::<Value>(result) {
                            state = parsed
                                .get("state")
                                .and_then(Value::as_str)
                                .unwrap_or("-")
                                .to_string();
                            output = parsed
                                .get("output")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .trim()
                                .lines()
                                .next()
                                .unwrap_or("")
                                .chars()
                                .take(80)
                                .collect();
                        }
                        lines.push(format!("    {}: {state} {output}", text(ack, "agent")));
                    }
                }
            }
            (format!("history: {}", text(value, "topic")), lines)
        }
        "admin-publish-result" => (
            "publish".to_string(),
            vec![format!(
                "published {}#{}",
                text(value, "topic"),
                number(value, "seq").unwrap_or(0)
            )],
        ),
        "admin-subscribe-result" => {
            let verb = if value
                .get("subscribed")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "subscribed"
            } else {
                "unsubscribed"
            };
            (
                "subscriptions".to_string(),
                vec![format!(
                    "{} {verb} {}",
                    text(value, "agent"),
                    text(value, "topic")
                )],
            )
        }
        "admin-subscriptions-result" => {
            let names: Vec<String> = value
                .get("topics")
                .and_then(Value::as_array)
                .map(|topics| {
                    topics
                        .iter()
                        .filter_map(|topic| topic.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (
                "subscriptions".to_string(),
                vec![format!("{}: {}", text(value, "agent"), names.join(", "))],
            )
        }
        "admin-devices-result" => (
            "devices".to_string(),
            pretty(value.get("devices").unwrap_or(&Value::Null)),
        ),
        "admin-device-add-result" | "admin-device-test-result" => (
            "device".to_string(),
            pretty(value.get("device").unwrap_or(&Value::Null)),
        ),
        "admin-uninstall-result" => {
            let agent = text(value, "agent");
            let removed = value.get("removed").and_then(Value::as_bool).unwrap_or(false);
            let line = if removed {
                format!("agent uninstalled: {agent}")
            } else {
                format!("no such agent: {agent}")
            };
            ("uninstall".to_string(), vec![line])
        }
        "admin-revoke-result" => {
            let agent = text(value, "agent");
            let revoked = value.get("revoked").and_then(Value::as_bool).unwrap_or(false);
            let line = if revoked {
                format!("revoked: {agent}")
            } else {
                format!("no live session for {agent}")
            };
            ("revoke".to_string(), vec![line])
        }
        "admin-device-rm-result" => (
            "device".to_string(),
            vec![format!("removed {}", text(value, "device"))],
        ),
        "admin-reset-result" => (
            "reset".to_string(),
            vec![format!(
                "reset {} ok={}",
                text(value, "agent"),
                value.get("ok").and_then(Value::as_bool).unwrap_or(false)
            )],
        ),
        "admin-attach-result" => (
            "attach".to_string(),
            vec![format!(
                "attached to {} ({})",
                text(value, "agent"),
                text(value, "mode")
            )],
        ),
        "admin-detach-result" => ("detach".to_string(), vec!["detached".to_string()]),
        "admin-playbook-status-result" => {
            let run = value.get("run").cloned().unwrap_or(Value::Null);
            ("playbook".to_string(), pretty(&run))
        }
        _ => ("result".to_string(), pretty(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_palette_commands() {
        assert_eq!(parse_command(""), Parsed::Empty);
        assert_eq!(parse_command("list"), Parsed::List);
        assert_eq!(parse_command("attach"), Parsed::Attach);
        assert_eq!(
            parse_command("run \"hostname\""),
            Parsed::Run {
                cmd: "hostname".into()
            }
        );
        assert_eq!(
            parse_command("all \"hostname\""),
            Parsed::All {
                cmd: "hostname".into()
            }
        );
        assert_eq!(
            parse_command("tag web \"uptime\""),
            Parsed::Tag {
                tag: "web".into(),
                cmd: "uptime".into()
            }
        );
        assert_eq!(
            parse_command("download C:\\tmp\\a.txt chunk=64 level=3"),
            Parsed::Download {
                path: "C:\\tmp\\a.txt".into(),
                opts: vec![("chunk".into(), "64".into()), ("level".into(), "3".into())],
            }
        );
        assert_eq!(parse_command("batch 7"), Parsed::Batch(Some(7)));
        assert_eq!(parse_command("batch"), Parsed::Batch(None));
        assert_eq!(parse_command("download-status 4"), Parsed::DownloadStatus(4));
        assert_eq!(
            parse_command("provision ws"),
            Parsed::Provision {
                all: false,
                transport: "ws".into()
            }
        );
        assert_eq!(
            parse_command("provision all poll"),
            Parsed::Provision {
                all: true,
                transport: "poll".into()
            }
        );
        assert_eq!(parse_command("enroll 60 2"), Parsed::Enroll { ttl: Some(60), uses: Some(2) });
        assert_eq!(
            parse_command("pub ops uptime"),
            Parsed::Publish {
                topic: "ops".into(),
                body: "uptime".into()
            }
        );
        assert_eq!(
            parse_command("sub ops"),
            Parsed::Subscribe { topic: "ops".into(), remove: false }
        );
        assert_eq!(
            parse_command("unsub ops"),
            Parsed::Subscribe { topic: "ops".into(), remove: true }
        );
        assert_eq!(parse_command("help"), Parsed::Help);
        assert!(matches!(parse_command("nope"), Parsed::Unknown(_)));
    }

    #[test]
    fn formats_batch_rows_and_downloads() {
        let value = json!({
            "type": "admin-batch-summary-result",
            "rows": [
                {"agent": "a1", "state": "done", "exitCode": 0, "output": "MARK\nsecond"}
            ]
        });
        let (title, lines) = format_result(&value);
        assert_eq!(title, "batch summary");
        assert!(lines[0].contains("a1"));
        assert!(lines[0].contains("exit=0"));
        assert!(lines[0].contains("MARK"));

        let value = json!({
            "type": "admin-downloads-result",
            "downloads": [{"id": 1, "agent": "a1", "state": "done", "chunksReceived": 4, "chunksTotal": 4, "name": "f.txt"}]
        });
        let (_, lines) = format_result(&value);
        assert!(lines[0].contains("chunks"));
        assert!(lines[1].contains("f.txt"));
        assert!(lines[1].contains("100%"));
    }
}
