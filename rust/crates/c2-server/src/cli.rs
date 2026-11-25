//! Operator terminal: command parsing, line/raw input, session attach.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use c2_protocol::msg;
use c2_registry::TaskState;
use crossterm::terminal;
use serde_json::json;
use tokio::sync::mpsc;

use crate::AppState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Empty,
    List,
    Use(String),
    Run { target: String, cmd: String },
    All { cmd: String },
    Tag { tag: String, cmd: String },
    Batch(u64),
    Directive { name: String, args: Vec<String> },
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
    if let Some(rest) = trimmed.strip_prefix('.') {
        let mut parts = rest.split_whitespace();
        let name = parts.next().unwrap_or("").to_string();
        let args = parts.map(str::to_string).collect();
        return Parsed::Directive { name, args };
    }

    let tokens = tokenize(trimmed);
    let Some((head, rest)) = tokens.split_first() else {
        return Parsed::Empty;
    };
    match head.as_str() {
        "list" => Parsed::List,
        "use" if rest.len() == 1 => Parsed::Use(rest[0].clone()),
        "run" if rest.len() >= 2 => Parsed::Run {
            target: rest[0].clone(),
            cmd: rest[1..].join(" "),
        },
        "all" if !rest.is_empty() => Parsed::All {
            cmd: rest.join(" "),
        },
        "tag" if rest.len() >= 2 => Parsed::Tag {
            tag: rest[0].clone(),
            cmd: rest[1..].join(" "),
        },
        "batch" if rest.len() == 1 => Parsed::Batch(rest[0].parse().unwrap_or(0)),
        _ => Parsed::Unknown(trimmed.to_string()),
    }
}

enum InputEvent {
    Line(String),
    Bytes(Vec<u8>),
    Detach,
}

fn write_out(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

fn prompt(is_tty: bool) {
    if is_tty {
        write_out(b"c2> ");
    }
}

fn strip_win32_input_mode(bytes: &[u8]) -> Vec<u8> {
    const NEEDLE: &[u8] = b"\x1b[?9001h";
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(NEEDLE) {
            index += NEEDLE.len();
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    out
}

fn spawn_reader(tx: mpsc::UnboundedSender<InputEvent>, is_tty: bool, in_session: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut handle = stdin.lock();
        let mut buffer = [0u8; 256];
        let mut line: Vec<u8> = Vec::new();
        loop {
            let count = match handle.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let chunk = &buffer[..count];

            if in_session.load(Ordering::SeqCst) {
                if let Some(pos) = chunk.iter().position(|byte| *byte == 0x1d) {
                    if pos > 0 {
                        let _ = tx.send(InputEvent::Bytes(chunk[..pos].to_vec()));
                    }
                    let _ = tx.send(InputEvent::Detach);
                    continue;
                }
                let _ = tx.send(InputEvent::Bytes(chunk.to_vec()));
                continue;
            }

            for byte in chunk {
                match byte {
                    b'\r' | b'\n' => {
                        let taken = std::mem::take(&mut line);
                        if is_tty {
                            write_out(b"\r\n");
                        }
                        let _ = tx.send(InputEvent::Line(
                            String::from_utf8_lossy(&taken).into_owned(),
                        ));
                    }
                    0x7f | 0x08 => {
                        line.pop();
                        if is_tty {
                            write_out(b"\x08 \x08");
                        }
                    }
                    0x03 => { /* parity: Ctrl+C at the prompt does nothing */ }
                    other if *other >= 0x20 => {
                        line.push(*other);
                        if is_tty {
                            write_out(&[*other]);
                        }
                    }
                    _ => {}
                }
            }
        }
    });
}

fn b64(bytes: &[u8]) -> String {
    c2_protocol::b64_encode(bytes)
}

fn send_pty_in(state: &AppState, agent_id: &str, bytes: &[u8]) {
    let encoded = b64(bytes);
    if state.is_connected(agent_id) {
        state.send_to_agent(agent_id, &json!({ "type": msg::PTY_IN, "data": encoded }));
    } else {
        state.registry.push_pty_in(agent_id, encoded);
    }
}

fn send_resize(state: &AppState, agent_id: &str) {
    if !state.is_connected(agent_id) {
        return;
    }
    if let Ok((cols, rows)) = terminal::size() {
        state.send_to_agent(
            agent_id,
            &json!({ "type": msg::PTY_RESIZE, "cols": cols, "rows": rows }),
        );
    }
}

fn resolve_agent(state: &AppState, target: &str) -> Option<c2_registry::Agent> {
    let agents = state.registry.list_agents();
    if let Ok(index) = target.parse::<usize>() {
        return agents.get(index.saturating_sub(1)).cloned();
    }
    agents
        .into_iter()
        .find(|agent| agent.id == target || agent.host == target)
}

fn print_list(state: &AppState) {
    let agents = state.registry.list_agents();
    if agents.is_empty() {
        write_out(b"no agents\n");
        return;
    }
    write_out(b"#  id                 host                 user        transport  state    tags\n");
    for (index, agent) in agents.iter().enumerate() {
        let state_name = if state.registry.is_agent_offline(&agent.id) {
            "offline"
        } else {
            "online"
        };
        let line = format!(
            "{:<2} {:<18} {:<20} {:<11} {:<10} {:<8} {}\n",
            index + 1,
            agent.id,
            agent.host,
            agent.user,
            agent.transport.as_str(),
            state_name,
            agent.tags.join(",")
        );
        write_out(line.as_bytes());
    }
}

fn print_batch(state: &AppState, batch_id: u64) {
    let summary = state.registry.batch_summary(batch_id);
    if summary.is_empty() {
        write_out(format!("batch {batch_id}: not found\n").as_bytes());
        return;
    }
    write_out(format!("batch {batch_id}:\n").as_bytes());
    for row in summary {
        let code = row
            .exit_code
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".to_string());
        let first_line = row.output.trim().lines().next().unwrap_or("");
        let first_line: String = first_line.chars().take(120).collect();
        write_out(
            format!(
                "  {}  {}  exit={}  {}\n",
                row.agent_id,
                row.state.as_str(),
                code,
                first_line
            )
            .as_bytes(),
        );
    }
}

fn show_help() {
    write_out(
        b"commands: list | use <n> | run <n> \"<cmd>\" | all \"<cmd>\" | tag <tag> \"<cmd>\" | batch <id>\n\
directives: .help .exit .reset <n>\n",
    );
}

pub async fn run(state: Arc<AppState>) {
    let is_tty = crossterm::tty::IsTty::is_tty(&std::io::stdin());
    if is_tty {
        let _ = terminal::enable_raw_mode();
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<InputEvent>();
    let in_session = Arc::new(AtomicBool::new(false));
    spawn_reader(tx.clone(), is_tty, in_session.clone());

    let mut session: Option<String> = None;
    let mut pty_rx = state.pty_out.subscribe();
    let mut resize = tokio::time::interval(Duration::from_millis(500));

    prompt(is_tty);

    loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Some(InputEvent::Line(line)) => {
                        if handle_line(&state, &line, &mut session, is_tty, &in_session) {
                            break;
                        }
                    }
                    Some(InputEvent::Bytes(bytes)) => {
                        if let Some(agent_id) = &session {
                            send_pty_in(&state, agent_id, &bytes);
                        }
                    }
                    Some(InputEvent::Detach) => {
                        if let Some(agent_id) = session.take() {
                            in_session.store(false, Ordering::SeqCst);
                            write_out(format!("\n-- detached from {} --\n", agent_id).as_bytes());
                        }
                        prompt(is_tty);
                    }
                    None => break,
                }
            }
            out = pty_rx.recv() => {
                if let Ok((agent_id, bytes)) = out {
                    if session.as_deref() == Some(agent_id.as_str()) {
                        let filtered = strip_win32_input_mode(&bytes);
                        write_out(&filtered);
                    }
                }
            }
            _ = resize.tick(), if session.is_some() => {
                if let Some(agent_id) = &session {
                    send_resize(&state, agent_id);
                }
            }
        }
    }

    if is_tty {
        let _ = terminal::disable_raw_mode();
    }
    write_out(b"\n");
}

fn handle_line(
    state: &AppState,
    line: &str,
    session: &mut Option<String>,
    is_tty: bool,
    in_session: &AtomicBool,
) -> bool {
    if let Some(agent_id) = session.clone() {
        if line.trim() == ".exit" {
            session.take();
            in_session.store(false, Ordering::SeqCst);
            write_out(format!("\n-- detached from {} --\n", agent_id).as_bytes());
            prompt(is_tty);
            return false;
        }
        // Non-TTY sessions feed the remote shell line by line, like the
        // Node CLI; Enter is CR inside a ConPTY.
        send_pty_in(state, &agent_id, format!("{line}\r").as_bytes());
        return false;
    }

    match parse_command(line) {
        Parsed::Empty => prompt(is_tty),
        Parsed::List => {
            print_list(state);
            prompt(is_tty);
        }
        Parsed::Use(target) => {
            match resolve_agent(state, &target) {
                Some(agent) => {
                    session.replace(agent.id.clone());
                    in_session.store(is_tty, Ordering::SeqCst);
                    if is_tty {
                        write_out(
                            format!(
                                "-- attached to {} ({}). Ctrl+] to detach --\n",
                                agent.id, agent.host
                            )
                            .as_bytes(),
                        );
                        send_resize(state, &agent.id);
                    } else {
                        write_out(b"-- no tty: type lines, .exit to detach --\n");
                    }
                }
                None => write_out(format!("no such agent: {}\n", target).as_bytes()),
            }
            if session.is_none() {
                prompt(is_tty);
            }
        }
        Parsed::Run { target, cmd } => {
            match resolve_agent(state, &target) {
                Some(agent) => {
                    let task = state.registry.create_task(&agent.id, &cmd, None, 300_000);
                    state.registry.enqueue(&agent.id, task.id);
                    state.registry.push_task(&agent.id, task.id);
                    write_out(format!("task {} -> {}\n", task.id, agent.id).as_bytes());
                }
                None => write_out(format!("no such agent: {}\n", target).as_bytes()),
            }
            prompt(is_tty);
        }
        Parsed::All { cmd } => {
            let ids: Vec<String> = state
                .registry
                .list_agents()
                .into_iter()
                .map(|agent| agent.id)
                .collect();
            if ids.is_empty() {
                write_out(b"no agents\n");
            } else {
                let batch = state.registry.create_batch(&ids, &cmd, 300_000);
                write_out(format!("batch {} ({} agents)\n", batch.id, ids.len()).as_bytes());
            }
            prompt(is_tty);
        }
        Parsed::Tag { tag, cmd } => {
            let ids: Vec<String> = state
                .registry
                .list_agents()
                .into_iter()
                .filter(|agent| agent.tags.iter().any(|value| value == &tag))
                .map(|agent| agent.id)
                .collect();
            if ids.is_empty() {
                write_out(format!("no agents tagged {}\n", tag).as_bytes());
            } else {
                let batch = state.registry.create_batch(&ids, &cmd, 300_000);
                write_out(format!("batch {} ({} agents)\n", batch.id, ids.len()).as_bytes());
            }
            prompt(is_tty);
        }
        Parsed::Batch(batch_id) => {
            print_batch(state, batch_id);
            prompt(is_tty);
        }
        Parsed::Directive { name, args } => match name.as_str() {
            "exit" | "quit" => return true,
            "help" => {
                show_help();
                prompt(is_tty);
            }
            "reset" => {
                let target = args.first().map(String::as_str).unwrap_or("");
                match resolve_agent(state, target) {
                    Some(agent) => {
                        if state.is_connected(&agent.id) {
                            state.send_to_agent(&agent.id, &json!({ "type": msg::PTY_CLOSE }));
                        }
                        write_out(format!("reset requested for {}\n", agent.id).as_bytes());
                    }
                    None => write_out(b"usage: .reset <n>\n"),
                }
                prompt(is_tty);
            }
            _ => {
                show_help();
                prompt(is_tty);
            }
        },
        Parsed::Unknown(raw) => {
            write_out(format!("unknown command: {}\n", raw).as_bytes());
            prompt(is_tty);
        }
    }
    false
}

#[allow(dead_code)]
fn _state_name(state: TaskState) -> &'static str {
    state.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands_like_the_node_cli() {
        assert_eq!(parse_command(""), Parsed::Empty);
        assert_eq!(
            parse_command(".exit"),
            Parsed::Directive {
                name: "exit".into(),
                args: vec![]
            }
        );
        assert_eq!(parse_command("list"), Parsed::List);
        assert_eq!(parse_command("use 2"), Parsed::Use("2".into()));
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
            parse_command("run 3 \"ipconfig\""),
            Parsed::Run {
                target: "3".into(),
                cmd: "ipconfig".into()
            }
        );
        assert_eq!(parse_command("batch 7"), Parsed::Batch(7));
    }

    #[test]
    fn strips_win32_input_mode_sequence() {
        assert_eq!(strip_win32_input_mode(b"a\x1b[?9001hb"), b"ab".to_vec());
    }
}
