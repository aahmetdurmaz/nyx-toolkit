mod app;
mod palette;
mod ui;

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::Parser;
use crossterm::event::{self, Event as CEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::{cursor, execute};
use ed25519_dalek::Signer;
use futures_util::{SinkExt, StreamExt};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use serde_json::{json, Value};
use ssh_key::private::KeypairData;
use ssh_key::PrivateKey;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use app::{AgentRow, App, InputMode, MonitorRow, Screen};
use palette::Parsed;

#[derive(Parser, Debug)]
#[command(about = "nyx interactive terminal console")]
struct Args {
    #[arg(long, default_value = "ws://127.0.0.1:8080")]
    server: String,
    #[arg(long)]
    identity: Option<PathBuf>,
    #[arg(long)]
    once: bool,
}

fn default_identity() -> Option<PathBuf> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .ok()?;
    Some(PathBuf::from(home).join(".ssh").join("id_ed25519"))
}

fn signing_key(path: &std::path::Path) -> Result<(ed25519_dalek::SigningKey, String), String> {
    let private = PrivateKey::read_openssh_file(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if private.is_encrypted() {
        return Err("encrypted SSH keys are not supported (use a passphrase-free key)".into());
    }
    let seed = match private.key_data() {
        KeypairData::Ed25519(pair) => pair.private.to_bytes(),
        _ => return Err("only ed25519 keys are supported".into()),
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = private
        .public_key()
        .to_openssh()
        .map_err(|e| e.to_string())?;
    Ok((key, public))
}

async fn connect_and_auth(
    server: &str,
    signing: &ed25519_dalek::SigningKey,
    public: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    String,
> {
    let url = format!(
        "{}/admin",
        server.trim_end_matches('/').replace("http", "ws")
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let challenge = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .map_err(|_| "no challenge from server".to_string())?
        .ok_or_else(|| "connection closed".to_string())?
        .map_err(|e| e.to_string())?;
    let Message::Text(text) = challenge else {
        return Err("unexpected response".into());
    };
    let value: Value = serde_json::from_str(text.as_str()).map_err(|e| e.to_string())?;
    let nonce = value
        .get("nonce")
        .and_then(Value::as_str)
        .and_then(|t| STANDARD.decode(t).ok())
        .ok_or_else(|| "challenge missing".to_string())?;
    let signature = STANDARD.encode(signing.sign(&nonce).to_bytes());
    socket
        .send(Message::Text(
            json!({ "type": "admin-auth", "public_key": public, "signature": signature })
                .to_string()
                .into(),
        ))
        .await
        .map_err(|e| e.to_string())?;
    let reply = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .map_err(|_| "no auth reply".to_string())?
        .ok_or_else(|| "connection closed".to_string())?
        .map_err(|e| e.to_string())?;
    let Message::Text(text) = reply else {
        return Err("unexpected response".into());
    };
    let value: Value = serde_json::from_str(text.as_str()).map_err(|e| e.to_string())?;
    match value.get("type").and_then(Value::as_str) {
        Some("admin-auth-ok") => Ok(socket),
        _ => Err("SSH key not authorized".into()),
    }
}

#[derive(Debug)]
enum Incoming {
    Agents(Vec<AgentRow>),
    RunResult {
        task: u64,
        agent: String,
    },
    TaskResult {
        task: u64,
        state: String,
        exit_code: Option<i64>,
        output: String,
    },
    BatchResult {
        batch: Option<u64>,
        agents: u64,
    },
    AttachResult {
        agent: String,
        ok: bool,
        mode: String,
        host: String,
        transport: String,
        error: String,
    },
    DetachResult,
    PtyOut(Vec<u8>),
    PtyClosed(String),
    Logs {
        agent: String,
        lines: Vec<String>,
    },
    Playbook(String),
    Monitors {
        agent: String,
        monitors: Vec<MonitorRow>,
    },
    SessionMode {
        agent: String,
        transport: String,
        mode: String,
    },
    PaletteResult {
        kind: String,
        value: serde_json::Value,
    },
    Error(String),
    Closed,
}

enum Input {
    Key(KeyEvent),
    Resize,
}

fn spawn_input(tx: mpsc::UnboundedSender<Input>) {
    std::thread::spawn(move || loop {
        match event::poll(Duration::from_millis(200)) {
            Ok(true) => match event::read() {
                Ok(CEvent::Key(key)) => {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if tx.send(Input::Key(key)).is_err() {
                        break;
                    }
                }
                Ok(CEvent::Resize(_, _)) => {
                    let _ = tx.send(Input::Resize);
                }
                _ => {}
            },
            Ok(false) => {}
            Err(_) => break,
        }
    });
}

async fn run_once(args: &Args) -> i32 {
    let identity = args
        .identity
        .clone()
        .or_else(default_identity)
        .unwrap_or_else(|| PathBuf::from("id_ed25519"));
    let (signing, public) = match signing_key(&identity) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let mut socket = match connect_and_auth(&args.server, &signing, &public).await {
        Ok(s) => s,
        Err(error) => {
            eprintln!("{error}");
            return 1;
        }
    };
    let _ = socket
        .send(Message::Text(
            json!({ "type": "admin-list", "request": 1 })
                .to_string()
                .into(),
        ))
        .await;
    while let Some(Ok(Message::Text(text))) = socket.next().await {
        if let Ok(value) = serde_json::from_str::<Value>(text.as_str()) {
            if value.get("type").and_then(Value::as_str) == Some("admin-list-result") {
                let agents = value
                    .get("agents")
                    .cloned()
                    .unwrap_or(Value::Array(Vec::new()));
                println!(
                    "{}",
                    serde_json::to_string(&agents).unwrap_or_else(|_| "[]".into())
                );
                return 0;
            }
        }
    }
    1
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if args.once || !crossterm::tty::IsTty::is_tty(&std::io::stdout()) {
        std::process::exit(run_once(&args).await);
    }
    if let Err(error) = run_tui(args).await {
        let _ = disable_raw_mode();
        let mut out = std::io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, cursor::Show);
        let _ = writeln!(out, "nyx-tui: {error}");
        std::process::exit(1);
    }
}

#[derive(serde::Deserialize)]
struct ListResult {
    #[serde(default)]
    agents: Vec<AgentRow>,
}

fn parse_incoming(text: &str) -> Option<Incoming> {
    if text.starts_with("{\"type\":\"admin-list-result\"") {
        if let Ok(list) = serde_json::from_str::<ListResult>(text) {
            return Some(Incoming::Agents(list.agents));
        }
    }
    let value: Value = serde_json::from_str(text).ok()?;
    let msg = match value.get("type").and_then(Value::as_str)? {
        "admin-list-result" => {
            let agents: Vec<AgentRow> = serde_json::from_value(
                value
                    .get("agents")
                    .cloned()
                    .unwrap_or(Value::Array(Vec::new())),
            )
            .unwrap_or_default();
            Incoming::Agents(agents)
        }
        "admin-run-result" => Incoming::RunResult {
            task: value.get("task").and_then(Value::as_u64).unwrap_or(0),
            agent: value
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "admin-task-result" => Incoming::TaskResult {
            task: value.get("task").and_then(Value::as_u64).unwrap_or(0),
            state: value
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            exit_code: value.get("exitCode").and_then(Value::as_i64),
            output: value
                .get("output")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "admin-detach-result" => Incoming::DetachResult,
        "admin-batch-summary-result" => Incoming::PaletteResult {
            kind: "admin-batch-summary-result".to_string(),
            value,
        },
        "admin-batch-result" => Incoming::BatchResult {
            batch: value.get("batch").and_then(Value::as_u64),
            agents: value.get("agents").and_then(Value::as_u64).unwrap_or(0),
        },
        "admin-attach-result" => Incoming::AttachResult {
            agent: value
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            ok: value.get("ok").and_then(Value::as_bool).unwrap_or(false),
            mode: value
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("pty")
                .to_string(),
            host: value
                .get("host")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            transport: value
                .get("transport")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            error: value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        },
        "admin-pty-out" => {
            let bytes = value
                .get("data")
                .and_then(Value::as_str)
                .and_then(|t| STANDARD.decode(t).ok())
                .unwrap_or_default();
            Incoming::PtyOut(bytes)
        }
        "admin-pty-closed" => Incoming::PtyClosed(
            value
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        ),
        "admin-agent-logs-result" => Incoming::Logs {
            agent: value
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            lines: value
                .get("lines")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|l| {
                            format!(
                                "{} {} {}",
                                l.get("ts").and_then(Value::as_u64).unwrap_or(0),
                                l.get("level").and_then(Value::as_str).unwrap_or(""),
                                l.get("message").and_then(Value::as_str).unwrap_or("")
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
        },
        "admin-screen-monitors-result" => {
            let monitors: Vec<MonitorRow> = serde_json::from_value(
                value
                    .get("monitors")
                    .cloned()
                    .unwrap_or(Value::Array(Vec::new())),
            )
            .unwrap_or_default();
            Incoming::Monitors {
                agent: value
                    .get("agent")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                monitors,
            }
        }
        "admin-session-mode" => Incoming::SessionMode {
            agent: value
                .get("agent")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            transport: value
                .get("transport")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            mode: value
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("line")
                .to_string(),
        },
        "admin-download-result"
        | "admin-downloads-result"
        | "admin-download-status-result"
        | "admin-provision-result"
        | "admin-provisioning-result"
        | "admin-agent-config-result"
        | "admin-enroll-result"
        | "admin-sessions-result"
        | "admin-topics-result"
        | "admin-history-result"
        | "admin-publish-result"
        | "admin-subscribe-result"
        | "admin-subscriptions-result"
        | "admin-devices-result"
        | "admin-device-add-result"
        | "admin-device-test-result"
        | "admin-device-rm-result"
        | "admin-uninstall-result"
        | "admin-revoke-result"
        | "admin-reset-result" => Incoming::PaletteResult {
            kind: value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            value,
        },
        "admin-playbook-run-result" | "admin-playbook-status-result" => {
            let run = value.get("run").cloned().unwrap_or(Value::Null);
            let mut text = String::new();
            if let Some(cells) = run.get("cells").and_then(Value::as_array) {
                for cell in cells {
                    let host = cell.get("host").and_then(Value::as_str).unwrap_or("?");
                    let task = cell.get("taskName").and_then(Value::as_str).unwrap_or("");
                    let state = cell.get("state").and_then(Value::as_str).unwrap_or("");
                    let output = cell.get("output").and_then(Value::as_str).unwrap_or("");
                    text.push_str(&format!("{host:<16} {task:<20} {state:<8}\n"));
                    for l in output.lines().take(8) {
                        text.push_str(&format!("    {l}\n"));
                    }
                }
            }
            if text.is_empty() {
                text = serde_json::to_string_pretty(&run).unwrap_or_default();
            }
            Incoming::Playbook(text)
        }
        _ => {
            let err = value.get("error").and_then(Value::as_str)?;
            Incoming::Error(err.to_string())
        }
    };
    Some(msg)
}

async fn run_tui(args: Args) -> Result<(), String> {
    let identity = args
        .identity
        .clone()
        .or_else(default_identity)
        .unwrap_or_else(|| PathBuf::from("id_ed25519"));
    let (signing, public) = signing_key(&identity)?;
    let socket = connect_and_auth(&args.server, &signing, &public).await?;
    let (mut sink, mut stream) = socket.split();

    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Incoming>();
    tokio::spawn(async move {
        while let Some(next) = stream.next().await {
            let msg = match next {
                Ok(Message::Binary(bytes)) => Some(Incoming::PtyOut(bytes.to_vec())),
                Ok(Message::Text(text)) => parse_incoming(text.as_str()),
                Ok(Message::Close(_)) | Err(_) => break,
                _ => None,
            };
            if let Some(msg) = msg {
                if in_tx.send(msg).is_err() {
                    break;
                }
            }
        }
        let _ = in_tx.send(Incoming::Closed);
    });

    enable_raw_mode().map_err(|e| e.to_string())?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen, cursor::Hide).map_err(|e| e.to_string())?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout)).map_err(|e| e.to_string())?;

    SERVER.with(|s| *s.borrow_mut() = args.server.clone());
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Input>();
    spawn_input(input_tx);

    let mut app = App::new();
    app.splash_at = Some(std::time::Instant::now());
    let mut request_id: u64 = 1;
    app.status = "loading agents…".into();
    let _ = send(
        &mut sink,
        &json!({ "type": "admin-list", "request": request_id }),
    )
    .await;
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    let mut frame_tick = tokio::time::interval(Duration::from_millis(16));
    frame_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sent_resize: Option<(u16, u16)> = None;

    let result = async {
        loop {
            terminal.draw(|f| ui::draw(f, &mut app)).map_err(|e| e.to_string())?;
            if let Screen::Attach { agent, mode, .. } = &app.screen {
                if !mode.eq_ignore_ascii_case("line") {
                    if let Some(term) = &app.pty_term {
                        let size = (term.cols, term.rows);
                        if sent_resize != Some(size) && term.cols > 0 && term.rows > 0 {
                            sent_resize = Some(size);
                            let frame = json!({
                                "type": "admin-pty-resize",
                                "agent": agent,
                                "cols": term.cols,
                                "rows": term.rows,
                            });
                            let _ = send(&mut sink, &frame).await;
                        }
                    }
                }
            } else {
                sent_resize = None;
            }
            if app.quit {
                return Ok(());
            }
            tokio::select! {
                _ = frame_tick.tick() => {
                    in_rx_drain(&mut app, &mut in_rx);
                    if !app.pty_in.is_empty() {
                        flush_pty_in(&mut app, &mut sink).await;
                    }
                    if matches!(app.screen, Screen::Attach { .. }) {
                        terminal.draw(|f| ui::draw(f, &mut app)).map_err(|e| e.to_string())?;
                    }
                }
                _ = tick.tick() => {
                    if app.show_splash {
                        if let Some(at) = app.splash_at {
                            if at.elapsed() >= std::time::Duration::from_millis(1600) {
                                app.show_splash = false;
                            }
                        }
                    }
                    for &(task, _, _) in app.pending.clone().iter() {
                        request_id += 1;
                        let frame = json!({ "type": "admin-task", "task": task, "request": request_id });
                        if send(&mut sink, &frame).await.is_err() {
                            return Err("connection lost".to_string());
                        }
                    }
                }
                some = input_rx.recv() => {
                    let Some(input) = some else { continue };
                    match input {
                        Input::Resize => {}
                        Input::Key(key) => {
                            if handle_key(&mut app, key, &mut sink, &mut request_id).await.is_err() {
                                return Err("connection lost".to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    .await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen, cursor::Show);
    let _ = terminal.show_cursor();
    result
}

fn in_rx_drain(app: &mut App, in_rx: &mut mpsc::UnboundedReceiver<Incoming>) {
    while let Ok(msg) = in_rx.try_recv() {
        handle_incoming(app, msg);
    }
}

async fn flush_pty_in(
    app: &mut App,
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
) {
    if app.pty_in.is_empty() {
        return;
    }
    let Screen::Attach { agent, mode, .. } = &app.screen else {
        app.pty_in.clear();
        return;
    };
    if mode.eq_ignore_ascii_case("line") {
        app.pty_in.clear();
        return;
    }
    let bytes = std::mem::take(&mut app.pty_in);
    let _ = send(
        sink,
        &json!({
            "type": "admin-pty-in",
            "agent": agent,
            "data": STANDARD.encode(&bytes),
        }),
    )
    .await;
}

async fn send(
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    frame: &Value,
) -> Result<(), ()> {
    sink.send(Message::Text(frame.to_string().into()))
        .await
        .map_err(|_| ())
}

async fn refresh_typed(
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    request_id: &mut u64,
    app: &mut App,
) -> Result<(), ()> {
    *request_id += 1;
    app.status = "refreshing…".into();
    send(
        sink,
        &json!({ "type": "admin-list", "request": *request_id }),
    )
    .await
}

fn handle_incoming(app: &mut App, msg: Incoming) {
    match msg {
        Incoming::Agents(agents) => {
            app.set_agents(agents);
            app.connected = true;
            app.status = format!("{} agents loaded", app.agents.len());
        }
        Incoming::RunResult { task, agent } => {
            let cmd = app
                .outputs
                .iter()
                .rev()
                .find(|o| o.agent == agent && !o.done)
                .map(|o| o.cmd.clone())
                .unwrap_or_default();
            app.pending.push((task, agent, cmd));
        }
        Incoming::TaskResult {
            task,
            state,
            exit_code,
            output,
        } => {
            if let Some(pos) = app.pending.iter().position(|(t, _, _)| *t == task) {
                let (_, agent, cmd) = app.pending[pos].clone();
                let terminal = matches!(state.as_str(), "done" | "error" | "timeout" | "unknown");
                app.record_output(agent, cmd, output, exit_code, terminal);
                if terminal {
                    app.pending.remove(pos);
                }
            }
        }
        Incoming::AttachResult {
            agent,
            ok,
            mode,
            host,
            transport,
            error,
        } => {
            app.attach_pending = None;
            if ok {
                let mode = if mode.eq_ignore_ascii_case("line") {
                    "line".to_string()
                } else {
                    "pty".to_string()
                };
                app.screen = Screen::Attach {
                    agent: agent.clone(),
                    mode: mode.clone(),
                    text: String::new(),
                };
                app.pty_in.clear();
                if mode == "line" {
                    app.pty_term = None;
                } else {
                    app.open_term();
                }
                app.line_input.clear();
                if mode == "line" {
                    app.status = format!("attached to {agent} ({host}) [{transport}]: line mode — type commands, /detach to leave");
                } else {
                    app.status = format!("attached to {agent} ({host}) [{transport}]: pty mode — Ctrl+] to detach");
                }
            } else {
                app.status = format!("attach to {agent} failed: {error}");
            }
        }
        Incoming::DetachResult => {
            let was_attach = matches!(app.screen, Screen::Attach { .. });
            if was_attach {
                app.screen = Screen::Main;
                app.pty_term = None;
                app.pty_in.clear();
            }
        }
        Incoming::SessionMode {
            agent,
            transport,
            mode,
        } => {
            if let Screen::Attach { agent: current, mode: current_mode, .. } = &mut app.screen {
                if *current == agent {
                    let line = mode.eq_ignore_ascii_case("line");
                    let next = if line { "line" } else { "pty" };
                    if current_mode != next {
                        *current_mode = next.to_string();
                        app.line_input.clear();
                        app.pty_in.clear();
                        if line {
                            app.pty_term = None;
                        } else {
                            app.open_term();
                        }
                        app.status = if line {
                            format!("{agent} ({transport}): channel changed — line mode (each line is a command)")
                        } else {
                            format!("{agent} ({transport}): channel changed — interactive pty mode")
                        };
                    }
                }
            }
        }
        Incoming::PaletteResult { kind, value } => {
            let (title, lines) = palette::format_result(&value);
            if kind == "admin-batch-summary-result" {
                let rows = value
                    .get("rows")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for row in &rows {
                    let agent = row
                        .get("agent")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let state = row.get("state").and_then(Value::as_str).unwrap_or("");
                    let exit = row.get("exitCode").and_then(Value::as_i64);
                    let output = row.get("output").and_then(Value::as_str).unwrap_or("");
                    let done = matches!(state, "done" | "error" | "timeout" | "unknown");
                    app.record_output(agent, format!("batch {}", app.last_batch.unwrap_or(0)), output.to_string(), exit, done);
                }
                app.status = format!("batch summary: {} rows", rows.len());
                return;
            }
            app.screen = Screen::Text { title, lines, scroll: 0 };
        }
        Incoming::PtyOut(bytes) => app.push_pty(&bytes),
        Incoming::PtyClosed(agent) => {
            if matches!(&app.screen, Screen::Attach { agent: a, .. } if *a == agent) {
                app.screen = Screen::Main;
                app.pty_term = None;
                app.pty_in.clear();
                app.status = format!("session with {agent} closed");
            }
        }
        Incoming::Logs { agent, lines } => {
            app.screen = Screen::Logs { agent, lines };
        }
        Incoming::Playbook(text) => {
            app.screen = Screen::Playbook { text };
        }
        Incoming::Monitors { agent, monitors } => {
            let agent = if agent.is_empty() {
                app.current_agent()
                    .map(|a| a.id.clone())
                    .unwrap_or_default()
            } else {
                agent
            };
            app.screen = Screen::Monitors {
                agent,
                monitors,
                encoder: String::new(),
            };
        }
        Incoming::Error(error) => {
            app.status = format!("error: {error}");
        }
        Incoming::BatchResult { batch, agents } => {
            app.last_batch = batch;
            app.status = match batch {
                Some(b) => format!("batch {b} → {agents} agents"),
                None => "no agents matched".into(),
            };
        }
        Incoming::Closed => {
            app.connected = false;
            app.status = "server connection closed — press q".into();
        }
    }
}

async fn handle_key(
    app: &mut App,
    key: KeyEvent,
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    request_id: &mut u64,
) -> Result<(), ()> {
    if app.show_splash {
        app.show_splash = false;
        return Ok(());
    }
    match &app.screen {
        Screen::Logs { .. } | Screen::Playbook { .. } => {
            app.screen = Screen::Main;
            return Ok(());
        }
        Screen::Text { .. } => {
            match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    if let Screen::Text { scroll, .. } = &mut app.screen {
                        *scroll = scroll.saturating_add(1);
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    if let Screen::Text { scroll, .. } = &mut app.screen {
                        *scroll = scroll.saturating_sub(1);
                    }
                }
                KeyCode::Char('g') => {
                    if let Screen::Text { scroll, .. } = &mut app.screen {
                        *scroll = 0;
                    }
                }
                KeyCode::Char('G') => {
                    if let Screen::Text { scroll, .. } = &mut app.screen {
                        *scroll = usize::MAX / 2;
                    }
                }
                _ => app.screen = Screen::Main,
            }
            return Ok(());
        }
        Screen::Monitors {
            agent,
            monitors,
            encoder,
        } => {
            let agent = agent.clone();
            let monitors = monitors.clone();
            let current_encoder = encoder.clone();
            if key.code == KeyCode::Char('e') {
                let next = match current_encoder.as_str() {
                    "native" => "x264",
                    _ => "native",
                };
                request_id_inc(request_id);
                let _ = send(
                    sink,
                    &json!({ "type": "admin-screen-monitors", "agent": agent, "request": *request_id, "encoder": next }),
                )
                .await;
                app.screen = Screen::Monitors {
                    agent,
                    monitors: Vec::new(),
                    encoder: next.to_string(),
                };
                app.status = format!("encoder: {next}");
                return Ok(());
            }
            let selected: Vec<u64> = match key.code {
                KeyCode::Esc | KeyCode::Char('q') => Vec::new(),
                KeyCode::Char('a') | KeyCode::Char('A') => {
                    monitors.iter().map(|m| m.index).collect()
                }
                KeyCode::Char(ch) if ch.is_ascii_digit() && ch != '0' => {
                    let idx = ch as usize - '1' as usize;
                    monitors.get(idx).map(|m| vec![m.index]).unwrap_or_default()
                }
                _ => return Ok(()),
            };
            if selected.is_empty() && !matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                return Ok(());
            }
            app.screen = Screen::Main;
            if !selected.is_empty() {
                let server = app_server().await;
                let exe_dir = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()));
                let name = if cfg!(windows) {
                    "nyx-view.exe"
                } else {
                    "nyx-view"
                };
                let view = exe_dir
                    .as_ref()
                    .and_then(|d| d.parent().map(|t| t.join("release").join(name)))
                    .filter(|p| p.exists())
                    .or_else(|| {
                        exe_dir
                            .as_ref()
                            .map(|d| d.join(name))
                            .filter(|p| p.exists())
                    })
                    .unwrap_or_else(|| std::path::PathBuf::from(name));
                let mut opened = 0;
                for monitor in &selected {
                    let mut cmd = std::process::Command::new(&view);
                    cmd.args([
                        "--server",
                        &server,
                        "--agent",
                        &agent,
                        "--monitor",
                        &monitor.to_string(),
                    ]);
                    if !current_encoder.is_empty() {
                        cmd.args(["--encoder", &current_encoder]);
                    }
                    if cmd.spawn().is_ok() {
                        opened += 1;
                    }
                }
                app.status = if opened == 0 {
                    "nyx-view not found".into()
                } else {
                    format!("launched {opened} nyx-view window(s) for {agent}")
                };
            }
            return Ok(());
        }
        Screen::Attach { agent, mode, .. } => {
            let agent = agent.clone();
            let line_mode = mode.eq_ignore_ascii_case("line");
            // Ctrl+] (the documented chord) detaches; Ctrl+C is forwarded to the
            // remote shell in pty mode so interrupts work.
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char(']') | KeyCode::Char('5'))
            {
                let _ = send(sink, &json!({ "type": "admin-detach" })).await;
                app.screen = Screen::Main;
                app.line_input.clear();
                app.pty_term = None;
                app.pty_in.clear();
                app.status = format!("detached from {agent}");
                return Ok(());
            }
            if line_mode {
                match key.code {
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        app.line_input.clear();
                    }
                    KeyCode::Esc => {
                        app.screen = Screen::Main;
                        app.line_input.clear();
                        let _ = send(sink, &json!({ "type": "admin-detach" })).await;
                        app.status = format!("detached from {agent}");
                    }
                    KeyCode::Backspace => {
                        app.line_input.pop();
                    }
                    KeyCode::Enter => {
                        let line = std::mem::take(&mut app.line_input);
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            return Ok(());
                        }
                        if matches!(trimmed, "exit" | "quit" | "detach" | "/detach" | ".exit") {
                            app.screen = Screen::Main;
                            let _ = send(sink, &json!({ "type": "admin-detach" })).await;
                            app.status = format!("detached from {agent}");
                            return Ok(());
                        }
                        if trimmed.starts_with('/') {
                            let line = trimmed.trim_start_matches('/').to_string();
                            let parsed = palette::parse_command(&line);
                            match parsed {
                                Parsed::Detach => {
                                    app.screen = Screen::Main;
                                    let _ = send(sink, &json!({ "type": "admin-detach" })).await;
                                    app.status = format!("detached from {agent}");
                                    return Ok(());
                                }
                                Parsed::List => {
                                    request_id_inc(request_id);
                                    let _ = send(
                                        sink,
                                        &json!({ "type": "admin-list", "request": *request_id }),
                                    )
                                    .await;
                                    app.line_input.clear();
                                    return Ok(());
                                }
                                other => {
                                    let target = agent.clone();
                                    let _ = send_palette(app, &other, vec![target], sink, request_id).await;
                                    app.line_input.clear();
                                    return Ok(());
                                }
                            }
                        }
                        request_id_inc(request_id);
                        let _ = send(
                            sink,
                            &json!({
                                "type": "admin-run",
                                "agent": agent,
                                "cmd": line,
                                "request": *request_id,
                            }),
                        )
                        .await;
                    }
                    KeyCode::Char(c) => {
                        if !key.modifiers.contains(KeyModifiers::CONTROL) {
                            app.line_input.push(c);
                        }
                    }
                    _ => {}
                }
                return Ok(());
            }
            if key.modifiers.contains(KeyModifiers::ALT) {
                // Alt+key arrives as ESC <key> in xterm-style terminals.
                if let KeyCode::Char(c) = key.code {
                    if app.pty_in.len() + 8 > 8192 {
                        flush_pty_in(app, sink).await;
                    }
                    app.pty_in.push(0x1b);
                    app.pty_in.push(c as u8);
                    return Ok(());
                }
            }
            if let Some(term) = app.pty_term.as_mut() {
                match key.code {
                    KeyCode::PageUp if key.modifiers.contains(KeyModifiers::SHIFT) => {
                        term.scroll((term.rows as isize).saturating_sub(1).max(1));
                        return Ok(());
                    }
                    KeyCode::PageDown if key.modifiers.contains(KeyModifiers::SHIFT) => {
                        term.scroll(-(term.rows as isize).saturating_sub(1).max(1));
                        return Ok(());
                    }
                    _ => {}
                }
                // Typing always brings the view back to the live screen.
                term.scroll_to_bottom();
            }
            let app_cursor = app
                .pty_term
                .as_ref()
                .map(|term| term.screen().application_cursor())
                .unwrap_or(false);
            let bytes: Vec<u8> = match key.code {
                KeyCode::Char(c) => {
                    if key.modifiers.contains(KeyModifiers::CONTROL) {
                        let ctrl = (c as u8) & 0x1f;
                        vec![ctrl]
                    } else {
                        c.to_string().into_bytes()
                    }
                }
                KeyCode::Enter => vec![b'\r'],
                KeyCode::Backspace => vec![0x7f],
                KeyCode::Tab => vec![b'\t'],
                KeyCode::Esc => vec![0x1b],
                KeyCode::Up => if app_cursor { b"\x1bOA".to_vec() } else { b"\x1b[A".to_vec() },
                KeyCode::Down => if app_cursor { b"\x1bOB".to_vec() } else { b"\x1b[B".to_vec() },
                KeyCode::Right => if app_cursor { b"\x1bOC".to_vec() } else { b"\x1b[C".to_vec() },
                KeyCode::Left => if app_cursor { b"\x1bOD".to_vec() } else { b"\x1b[D".to_vec() },
                KeyCode::Home => b"\x1b[H".to_vec(),
                KeyCode::End => b"\x1b[F".to_vec(),
                KeyCode::PageUp => b"\x1b[5~".to_vec(),
                KeyCode::PageDown => b"\x1b[6~".to_vec(),
                KeyCode::Insert => b"\x1b[2~".to_vec(),
                KeyCode::Delete => b"\x1b[3~".to_vec(),
                KeyCode::F(n) => {
                    let seq = match n {
                        1 => "\x1bOP".to_string(),
                        2 => "\x1bOQ".to_string(),
                        3 => "\x1bOR".to_string(),
                        4 => "\x1bOS".to_string(),
                        5 => "\x1b[15~".to_string(),
                        6 => "\x1b[17~".to_string(),
                        7 => "\x1b[18~".to_string(),
                        8 => "\x1b[19~".to_string(),
                        9 => "\x1b[20~".to_string(),
                        10 => "\x1b[21~".to_string(),
                        11 => "\x1b[23~".to_string(),
                        12 => "\x1b[24~".to_string(),
                        _ => return Ok(()),
                    };
                    seq.into_bytes()
                }
                _ => return Ok(()),
            };
            if app.pty_in.len() + bytes.len() > 8192 {
                flush_pty_in(app, sink).await;
            }
            app.pty_in.extend_from_slice(&bytes);
            return Ok(());
        }
        Screen::Main => {}
    }

    match app.mode.clone() {
        InputMode::Help => {
            app.mode = InputMode::Normal;
            return Ok(());
        }
        InputMode::Confirm(action) => {
            app.mode = InputMode::Normal;
            if matches!(key.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                send_confirmed(app, &action, sink, request_id).await;
            } else {
                app.status = "cancelled".into();
            }
            return Ok(());
        }
        InputMode::Palette(_) => {
            handle_palette_key(app, key, sink, request_id).await;
            return Ok(());
        }
        InputMode::Search(_) | InputMode::Command(_) | InputMode::TagFilter(_) => {
            if let Err(error) = handle_prompt_key(app, key, sink, request_id).await {
                app.status = error;
                app.mode = InputMode::Normal;
            }
            return Ok(());
        }
        InputMode::Normal => {}
    }

    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.quit = true;
        return Ok(());
    }
    match key.code {
        KeyCode::Char('q') => app.quit = true,
        KeyCode::Char('?') => app.mode = InputMode::Help,
        KeyCode::Char('j') | KeyCode::Down => app.move_cursor(1),
        KeyCode::Char('k') | KeyCode::Up => app.move_cursor(-1),
        KeyCode::Char('g') => app.move_cursor(-(app.visible.len() as isize)),
        KeyCode::Char('G') => app.move_cursor(app.visible.len() as isize),
        KeyCode::Char(' ') => app.toggle_select_current(),
        KeyCode::Char('a') | KeyCode::Enter => {
            if let Some(agent) = app.current_agent() {
                let agent = agent.id.clone();
                if app.attach_pending.is_none() {
                    request_id_inc(request_id);
                    app.attach_pending = Some(agent.clone());
                    app.status = format!("attaching to {agent}…");
                    let _ = send(
                        sink,
                        &json!({ "type": "admin-attach", "agent": agent, "request": *request_id }),
                    )
                    .await;
                }
            }
        }
        KeyCode::Char('l') => {
            if let Some(agent) = app.current_agent() {
                let agent = agent.id.clone();
                request_id_inc(request_id);
                let _ = send(
                    sink,
                    &json!({ "type": "admin-agent-logs", "agent": agent, "request": *request_id }),
                )
                .await;
                app.screen = Screen::Logs {
                    agent,
                    lines: vec!["loading…".into()],
                };
            }
        }
        KeyCode::Char('p') => {
            let targets = app.target_ids();
            if targets.is_empty() {
                app.status = "no agent selected for playbook".into();
            } else {
                let mut yaml = String::from("name: quick\nhosts:\n");
                for t in &targets {
                    yaml.push_str(&format!("  - {t}\n"));
                }
                yaml.push_str("tasks:\n  - name: uptime\n    shell: uptime\n");
                request_id_inc(request_id);
                let _ = send(
                    sink,
                    &json!({ "type": "admin-playbook-run", "yaml": yaml, "request": *request_id }),
                )
                .await;
                app.screen = Screen::Playbook {
                    text: "running…".into(),
                };
            }
        }
        KeyCode::Char('s') => {
            if let Some(agent) = app.current_agent() {
                let agent = agent.id.clone();
                request_id_inc(request_id);
                let encoder = app.screen_encoder.clone();
                let mut req = json!({ "type": "admin-screen-monitors", "agent": agent, "request": *request_id });
                if !encoder.is_empty() {
                    req["encoder"] = json!(encoder);
                }
                let _ = send(sink, &req).await;
                app.screen = Screen::Monitors {
                    agent,
                    monitors: Vec::new(),
                    encoder,
                };
                app.status = "asking agent for displays…".into();
            }
        }
        KeyCode::Char('u') => {
            if let Some(agent) = app.current_agent() {
                app.mode = InputMode::Confirm(format!("uninstall {}", agent.id));
            }
        }
        KeyCode::Char('v') => {
            if let Some(agent) = app.current_agent() {
                app.mode = InputMode::Confirm(format!("revoke identity of {}", agent.id));
            }
        }
        KeyCode::Char('x') => {
            if let Some(agent) = app.current_agent() {
                app.mode = InputMode::Confirm(format!("reset session of {}", agent.id));
            }
        }
        KeyCode::Esc => app.selected.clear(),
        KeyCode::Char('c') => app.mode = InputMode::Command(String::new()),
        KeyCode::Char('/') => app.mode = InputMode::Search(app.search.clone()),
        KeyCode::Char('t') => app.mode = InputMode::TagFilter(String::new()),
        KeyCode::Char(':') => {
            app.mode = InputMode::Palette(String::new());
            app.status = "palette: type a command (? for help)".into();
        }
        KeyCode::Char('n') => {
            if !app.search.is_empty() {
                app.move_cursor(1);
            }
        }
        KeyCode::Char('N') => {
            if !app.search.is_empty() {
                app.move_cursor(-1);
            }
        }
        KeyCode::Char('r') => {
            let _ = refresh_typed(sink, request_id, app).await;
        }
        _ => {}
    }
    Ok(())
}

async fn send_confirmed(
    app: &mut App,
    action: &str,
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    request_id: &mut u64,
) {
    let Some(agent) = app.current_agent().map(|a| a.id.clone()) else {
        return;
    };
    let kind = if action.starts_with("uninstall") {
        "admin-uninstall"
    } else if action.starts_with("revoke") {
        "admin-revoke"
    } else {
        "admin-reset"
    };
    request_id_inc(request_id);
    let _ = send(
        sink,
        &json!({ "type": kind, "agent": agent, "request": *request_id }),
    )
    .await;
    app.status = format!("{} {}", kind.trim_start_matches("admin-"), agent);
}

type Sink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    Message,
>;

async fn palette_send(sink: &mut Sink, frame: &Value) -> Result<(), ()> {
    sink.send(Message::Text(frame.to_string().into()))
        .await
        .map_err(|_| ())
}

async fn handle_palette_key(
    app: &mut App,
    key: KeyEvent,
    sink: &mut Sink,
    request_id: &mut u64,
) {
    if key.code == KeyCode::Esc {
        app.mode = InputMode::Normal;
        app.status = "palette cancelled".into();
        return;
    }
    if key.code == KeyCode::Enter {
        let text = match std::mem::replace(&mut app.mode, InputMode::Normal) {
            InputMode::Palette(text) => text,
            _ => return,
        };
        let parsed = palette::parse_command(&text);
        let targets = app.palette_targets();
        let _ = send_palette(app, &parsed, targets, sink, request_id).await;
        return;
    }
    match &mut app.mode {
        InputMode::Palette(text) => match key.code {
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char(ch) => {
                if !key.modifiers.contains(KeyModifiers::CONTROL) {
                    text.push(ch);
                }
            }
            _ => {}
        },
        _ => {}
    }
}

pub fn palette_help() -> Vec<String> {
    vec![
        "Palette commands (type after `:`) — targets are the selected agents, or the cursor agent".to_string(),
        "".to_string(),
        "  list                      refresh the agent list".to_string(),
        "  attach / detach           open or close a session with the target".to_string(),
        "  run \"<cmd>\"              run on each target individually".to_string(),
        "  all \"<cmd>\"              run as one batch across every agent".to_string(),
        "  tag <name> \"<cmd>\"       run as a batch on agents carrying a tag".to_string(),
        "  batch [id]                show the batch summary (defaults to the last batch)".to_string(),
        "  download <path> [k=v ...]  pull a file from the target (chunk= interval= level= ...)".to_string(),
        "  downloads                 list downloads".to_string(),
        "  download-status <id>      show one download".to_string(),
        "  provision [all] <tr>      set transport (ws|poll|dns|mail-imap|mail-pop|tcp)".to_string(),
        "  provisioning              provisioning records".to_string(),
        "  config                    show the target's provisioned config".to_string(),
        "  enroll [ttl] [uses]       create an enrollment token".to_string(),
        "  sessions                  live sessions".to_string(),
        "  revoke / uninstall / reset  target destructive actions".to_string(),
        "  topics                    broker topics".to_string(),
        "  pub <topic> <cmd|json>    publish a message".to_string(),
        "  history <topic> [n]       recent messages for a topic".to_string(),
        "  sub <topic> / unsub <topic>  subscribe or unsubscribe the target".to_string(),
        "  subs                      the target's subscriptions".to_string(),
        "  devices                   list devices".to_string(),
        "  device-add <json>         add a device".to_string(),
        "  device-test <id>          test a device".to_string(),
        "  device-rm <id>            remove a device".to_string(),
        "  playbook <file.yaml>      run a playbook from a YAML file".to_string(),
        "  playbook-status <run>     show a playbook run".to_string(),
        "  logs                      show the target's logs".to_string(),
        "  screen                    open the native screen viewer".to_string(),
        "  help                      this list".to_string(),
    ]
}

async fn send_palette(
    app: &mut App,
    parsed: &Parsed,
    targets: Vec<String>,
    sink: &mut Sink,
    request_id: &mut u64,
) -> Result<(), ()> {
    let single = targets.first().cloned();
    match parsed {
        Parsed::Empty => {
            app.status = "palette: empty".into();
        }
        Parsed::Help => {
            app.screen = Screen::Text {
                title: "palette help".into(),
                lines: palette_help(),
                scroll: 0,
            };
        }
        Parsed::List => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-list", "request": *request_id })).await?;
            app.status = "refreshing agent list".into();
        }
        Parsed::Attach => {
            if let Some(agent) = single {
                if app.attach_pending.is_none() {
                    *request_id += 1;
                    app.attach_pending = Some(agent.clone());
                    app.status = format!("attaching to {agent}…");
                    palette_send(sink, &json!({ "type": "admin-attach", "agent": agent, "request": *request_id })).await?;
                }
            } else {
                app.status = "attach: no agent selected".into();
            }
        }
        Parsed::Detach => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-detach", "request": *request_id })).await?;
            app.screen = Screen::Main;
            app.line_input.clear();
            app.status = "detaching".into();
        }
        Parsed::Run { cmd } => {
            if targets.is_empty() {
                app.status = "run: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(
                        sink,
                        &json!({ "type": "admin-run", "agent": agent, "cmd": cmd, "request": *request_id }),
                    )
                    .await?;
                    app.record_output(agent.clone(), cmd.clone(), String::new(), None, false);
                }
                app.status = format!("sent `{cmd}` to {} agent(s)", targets.len());
            }
        }
        Parsed::All { cmd } => {
            *request_id += 1;
            palette_send(
                sink,
                &json!({ "type": "admin-batch", "target": "all", "cmd": cmd, "request": *request_id }),
            )
            .await?;
            app.status = format!("sending `{cmd}` to all agents…");
        }
        Parsed::Tag { tag, cmd } => {
            *request_id += 1;
            palette_send(
                sink,
                &json!({ "type": "admin-batch", "target": "tag", "tag": tag, "cmd": cmd, "request": *request_id }),
            )
            .await?;
            app.status = format!("sending `{cmd}` to tag `{tag}`…");
        }
        Parsed::Batch(id) => {
            let batch = id.or(app.last_batch);
            match batch {
                Some(batch) => {
                    *request_id += 1;
                    palette_send(
                        sink,
                        &json!({ "type": "admin-batch-summary", "batch": batch, "request": *request_id }),
                    )
                    .await?;
                    app.status = format!("batch {batch} summary…");
                }
                None => app.status = "batch: no batch id (run `all` first or give an id)".into(),
            }
        }
        Parsed::Download { path, opts } => {
            if targets.is_empty() {
                app.status = "download: no agent selected".into();
            } else {
                let params = palette::download_params(opts);
                for agent in &targets {
                    *request_id += 1;
                    let mut frame = json!({
                        "type": "admin-download",
                        "agent": agent,
                        "path": path,
                        "request": *request_id,
                    });
                    if let Value::Object(extra) = params.clone() {
                        if let Some(object) = frame.as_object_mut() {
                            object.extend(extra);
                        }
                    }
                    palette_send(sink, &frame).await?;
                }
                app.status = format!("requested download of `{path}` from {} agent(s)", targets.len());
            }
        }
        Parsed::Downloads => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-downloads", "request": *request_id })).await?;
            app.status = "listing downloads".into();
        }
        Parsed::DownloadStatus(id) => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-download-status", "id": id, "request": *request_id })).await?;
            app.status = format!("download {id}");
        }
        Parsed::Provision { all, transport } => {
            if *all {
                *request_id += 1;
                palette_send(
                    sink,
                    &json!({ "type": "admin-provision", "agent": "all", "transport": transport, "request": *request_id }),
                )
                .await?;
                app.status = format!("provisioning all agents -> {transport}");
            } else if targets.is_empty() {
                app.status = "provision: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(
                        sink,
                        &json!({ "type": "admin-provision", "agent": agent, "transport": transport, "request": *request_id }),
                    )
                    .await?;
                }
                app.status = format!("provisioning {} agent(s) -> {transport}", targets.len());
            }
        }
        Parsed::Provisioning => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-provisioning", "request": *request_id })).await?;
            app.status = "listing provisioning records".into();
        }
        Parsed::Config => {
            if let Some(agent) = single {
                *request_id += 1;
                palette_send(sink, &json!({ "type": "admin-agent-config", "agent": agent, "request": *request_id })).await?;
                app.status = format!("config of {agent}");
            } else {
                app.status = "config: no agent selected".into();
            }
        }
        Parsed::Enroll { ttl, uses } => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-enroll", "ttl": ttl, "uses": uses, "request": *request_id })).await?;
            app.status = "creating enrollment token…".into();
        }
        Parsed::Sessions => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-sessions", "request": *request_id })).await?;
            app.status = "listing sessions".into();
        }
        Parsed::Revoke => {
            if targets.is_empty() {
                app.status = "revoke: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(sink, &json!({ "type": "admin-revoke", "agent": agent, "request": *request_id })).await?;
                }
                app.status = format!("revoking {} agent(s)", targets.len());
            }
        }
        Parsed::Uninstall => {
            if targets.is_empty() {
                app.status = "uninstall: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(sink, &json!({ "type": "admin-uninstall", "agent": agent, "request": *request_id })).await?;
                }
                app.status = format!("uninstalling {} agent(s)", targets.len());
            }
        }
        Parsed::Reset => {
            if targets.is_empty() {
                app.status = "reset: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(sink, &json!({ "type": "admin-reset", "agent": agent, "request": *request_id })).await?;
                }
                app.status = format!("resetting {} agent(s)", targets.len());
            }
        }
        Parsed::Publish { topic, body } => {
            let payload = if let Ok(value) = serde_json::from_str::<Value>(body) {
                value
            } else {
                json!({ "cmd": body })
            };
            *request_id += 1;
            palette_send(
                sink,
                &json!({ "type": "admin-publish", "topic": topic, "payload": payload.to_string(), "request": *request_id }),
            )
            .await?;
            app.status = format!("publishing to {topic}");
        }
        Parsed::Topics => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-topics", "request": *request_id })).await?;
            app.status = "listing topics".into();
        }
        Parsed::History { topic, limit } => {
            *request_id += 1;
            palette_send(
                sink,
                &json!({ "type": "admin-history", "topic": topic, "limit": limit, "request": *request_id }),
            )
            .await?;
            app.status = format!("history of {topic}");
        }
        Parsed::Subscribe { topic, remove } => {
            if targets.is_empty() {
                app.status = "subscribe: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(
                        sink,
                        &json!({ "type": "admin-subscribe", "agent": agent, "topic": topic, "remove": remove, "request": *request_id }),
                    )
                    .await?;
                }
                app.status = format!("{} {} agent(s) {} {topic}", if *remove { "unsubscribing" } else { "subscribing" }, targets.len(), if *remove { "from" } else { "to" });
            }
        }
        Parsed::Subscriptions => {
            if targets.is_empty() {
                app.status = "subs: no agent selected".into();
            } else {
                for agent in &targets {
                    *request_id += 1;
                    palette_send(sink, &json!({ "type": "admin-subscriptions", "agent": agent, "request": *request_id })).await?;
                }
                app.status = format!("subscriptions of {} agent(s)", targets.len());
            }
        }
        Parsed::Devices => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-devices", "request": *request_id })).await?;
            app.status = "listing devices".into();
        }
        Parsed::DeviceAdd(spec) => match serde_json::from_str::<Value>(spec) {
            Ok(device) => {
                *request_id += 1;
                palette_send(sink, &json!({ "type": "admin-device-add", "device": device, "request": *request_id })).await?;
                app.status = "adding device".into();
            }
            Err(error) => {
                app.status = format!("device-json: {error}");
            }
        },
        Parsed::DeviceTest(id) => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-device-test", "device": id, "request": *request_id })).await?;
            app.status = format!("testing device {id}");
        }
        Parsed::DeviceRm(id) => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-device-rm", "device": id, "request": *request_id })).await?;
            app.status = format!("removing device {id}");
        }
        Parsed::PlaybookRun(path) => match std::fs::read_to_string(path) {
            Ok(yaml) => {
                *request_id += 1;
                palette_send(sink, &json!({ "type": "admin-playbook-run", "yaml": yaml, "request": *request_id })).await?;
                app.screen = Screen::Playbook {
                    text: "running…".into(),
                };
            }
            Err(error) => {
                app.status = format!("{path}: {error}");
            }
        },
        Parsed::PlaybookStatus(run_id) => {
            *request_id += 1;
            palette_send(sink, &json!({ "type": "admin-playbook-status", "run": run_id, "request": *request_id })).await?;
            app.status = format!("playbook run {run_id}");
        }
        Parsed::AgentLogs => {
            if let Some(agent) = single {
                *request_id += 1;
                palette_send(sink, &json!({ "type": "admin-agent-logs", "agent": agent, "request": *request_id })).await?;
                app.screen = Screen::Logs {
                    agent,
                    lines: vec!["loading…".into()],
                };
            } else {
                app.status = "logs: no agent selected".into();
            }
        }
        Parsed::Screen => {
            if let Some(agent) = single {
                let encoder = app.screen_encoder.clone();
                *request_id += 1;
                let mut req = json!({ "type": "admin-screen-monitors", "agent": agent, "request": *request_id });
                if !encoder.is_empty() {
                    req["encoder"] = json!(encoder);
                }
                palette_send(sink, &req).await?;
                app.screen = Screen::Monitors {
                    agent,
                    monitors: Vec::new(),
                    encoder,
                };
                app.status = "asking agent for displays…".into();
            } else {
                app.status = "screen: no agent selected".into();
            }
        }
        Parsed::Unknown(raw) => {
            app.status = format!("unknown command: {raw}");
        }
    }
    Ok(())
}

async fn app_server() -> String {
    SERVER.with(|s| s.borrow().clone())
}

thread_local! {
    static SERVER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

async fn handle_prompt_key(
    app: &mut App,
    key: KeyEvent,
    sink: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >,
    request_id: &mut u64,
) -> Result<(), String> {
    if key.code == KeyCode::Esc {
        app.mode = InputMode::Normal;
        return Ok(());
    }
    if key.code == KeyCode::Enter {
        match app.mode.clone() {
            InputMode::Search(_) => app.submit_search(),
            InputMode::TagFilter(text) => {
                app.tag_filter = if text.trim().is_empty() {
                    None
                } else {
                    Some(text.trim().to_string())
                };
                app.mode = InputMode::Normal;
                app.recompute_visible();
            }
            InputMode::Command(_) => {
                if let Some((cmd, targets)) = app.submit_command() {
                    for agent in targets {
                        request_id_inc(request_id);
                        let frame = json!({
                            "type": "admin-run",
                            "agent": agent,
                            "cmd": cmd,
                            "request": *request_id,
                        });
                        send(sink, &frame)
                            .await
                            .map_err(|_| "connection lost".to_string())?;
                        app.record_output(agent.clone(), cmd.clone(), String::new(), None, false);
                    }
                    app.status = format!("sent `{cmd}`");
                }
            }
            _ => {}
        }
        return Ok(());
    }
    let backspace = key.code == KeyCode::Backspace;
    match &mut app.mode {
        InputMode::Search(text) | InputMode::Command(text) | InputMode::TagFilter(text) => {
            if backspace {
                text.pop();
            } else if let KeyCode::Char(ch) = key.code {
                text.push(ch);
            }
            if let InputMode::Search(text) = &app.mode {
                let live = text.clone();
                let mode = app.mode.clone();
                app.mode = InputMode::Normal;
                app.search = live;
                app.recompute_visible();
                app.mode = mode;
            }
        }
        _ => {}
    }
    Ok(())
}

fn request_id_inc(request_id: &mut u64) {
    *request_id += 1;
}
