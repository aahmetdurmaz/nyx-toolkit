//! nyx remote desktop viewer.
//!
//! Connects to the nyx-server admin WebSocket (same ed25519 SSH-key auth as
//! `nyx-admin` / `nyx-tui`), attaches to one agent's screen stream, decodes
//! the H.264 Annex-B access units with an `ffmpeg` child process and shows
//! them in an egui window. Mouse, keyboard and clipboard-paste input is sent
//! back to the agent as `admin-screen-input` events, which the server relays
//! to the agent as `input-event`; the agent injects them with `SendInput`.
//!
//! Without `--seconds` it opens the window. With `--seconds N` it runs the
//! old headless mode: collects N seconds of H.264 to `--out` and prints
//! measured fps / bitrate (useful for benchmarks and smoke tests).

use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::Parser;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use ssh_key::private::KeypairData;
use ssh_key::PrivateKey;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

#[derive(Parser, Debug)]
#[command(about = "nyx remote desktop viewer (window + input) — headless with --seconds")]
struct Args {
    /// Admin WebSocket base, e.g. ws://127.0.0.1:31340
    #[arg(long, default_value = "ws://127.0.0.1:31340")]
    server: String,
    /// Agent id to attach to.
    #[arg(long)]
    agent: String,
    /// Ed25519 OpenSSH private key authorized on the server's admin_keys.
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Headless mode: collect this many seconds, report stats and exit.
    #[arg(long)]
    seconds: Option<u64>,
    /// Headless mode: where to write the raw Annex-B H.264 byte stream.
    #[arg(long, default_value = "nyx-view-capture.h264")]
    out: PathBuf,
    /// Which display of the agent to view (0-based index, default 0).
    #[arg(long, default_value_t = 0)]
    monitor: u64,
    /// List the agent's displays and exit.
    #[arg(long)]
    list_monitors: bool,
    /// Capture/encode backend on the agent: `x264` (default, ~58 fps, ~56%
    /// CPU), `native` (DXGI duplication + hardware MFT, ~4% CPU, ~18 fps),
    /// `amf`, `qsv` or `auto`.
    #[arg(long)]
    encoder: Option<String>,
    /// Try GPU decoding first (d3d11va), falling back to software if it
    /// fails to start. Off by default: on this ffmpeg build hardware decode
    /// plus hwdownload measured slower than software decode.
    #[arg(long)]
    hwdec: bool,
    /// Headless mode: send one mouse-move to normalized fraction x,y (0..1) to
    /// exercise the input path end to end.
    #[arg(long, num_args = 2, value_names = ["X", "Y"])]
    probe_input: Option<Vec<f64>>,
    /// Headless mode: type this text into the agent (after `--probe-input`).
    #[arg(long)]
    probe_text: Option<String>,
    /// Headless mode: click at the normalized position (0..1) after moving.
    #[arg(long)]
    probe_click: bool,
}

fn default_identity() -> Option<PathBuf> {
    let home = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")).ok()?;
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
        _ => return Err("only ed25519 SSH keys are supported".into()),
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = private.public_key().to_openssh().map_err(|e| e.to_string())?;
    Ok((key, public))
}

type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
type Sink = futures_util::stream::SplitSink<Socket, Message>;

/// Shared with the UI thread: latest decoded RGBA frame + its size.
struct SharedFrame {
    frame: Mutex<Option<(usize, usize, Vec<egui::Color32>)>>,
    dirty: AtomicBool,
    status: Mutex<String>,
}

impl SharedFrame {
    fn new() -> Self {
        Self {
            frame: Mutex::new(None),
            dirty: AtomicBool::new(false),
            status: Mutex::new("connecting…".into()),
        }
    }
    fn set_status(&self, text: impl Into<String>) {
        *self.status.lock().unwrap() = text.into();
    }
}

fn main() {
    let args = Args::parse();
    let identity = args.identity.clone().or_else(default_identity).unwrap_or_else(|| PathBuf::from("id_ed25519"));
    let (signing, public) = match signing_key(&identity) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!("nyx-view: {error}");
            std::process::exit(1);
        }
    };
    if args.list_monitors {
        let rt = tokio::runtime::Runtime::new().expect("tokio");
        rt.block_on(async move {
            match list_monitors(args, signing, public).await {
                Ok(()) => {}
                Err(error) => {
                    eprintln!("nyx-view: {error}");
                    std::process::exit(1);
                }
            }
        });
        return;
    }
    if let Some(seconds) = args.seconds {
        let rt = tokio::runtime::Runtime::new().expect("tokio");
        rt.block_on(async move {
            if let Err(error) = headless(args, signing, public, seconds).await {
                eprintln!("nyx-view: {error}");
                std::process::exit(1);
            }
        });
    } else if let Err(error) = windowed(args, signing, public) {
        eprintln!("nyx-view: {error}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Connection: auth + attach, shared by both modes.
// ---------------------------------------------------------------------------

async fn authenticate(
    server: &str,
    signing: &ed25519_dalek::SigningKey,
    public: &str,
) -> Result<(Sink, futures_util::stream::SplitStream<Socket>), String> {
    let url = format!("{}/admin", server.trim_end_matches('/').replace("http", "ws"));
    let (socket, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let (mut sink, mut stream) = socket.split();

    let challenge = next_text(&mut stream).await?;
    let nonce = challenge
        .get("nonce")
        .and_then(Value::as_str)
        .and_then(|text| STANDARD.decode(text).ok())
        .ok_or("challenge missing nonce")?;
    let signature = STANDARD.encode(ed25519_dalek::Signer::sign(signing, &nonce).to_bytes());
    sink.send(Message::Text(
        json!({ "type": "admin-auth", "public_key": public, "signature": signature }).to_string().into(),
    ))
    .await
    .map_err(|error| error.to_string())?;
    let reply = next_text(&mut stream).await?;
    if reply.get("type").and_then(Value::as_str) != Some("admin-auth-ok") {
        return Err("server rejected this SSH key (add it to admin_keys)".into());
    }
    Ok((sink, stream))
}

async fn connect(
    server: &str,
    signing: &ed25519_dalek::SigningKey,
    public: &str,
    agent: &str,
    monitor: u64,
    encoder: Option<&str>,
) -> Result<(Sink, futures_util::stream::SplitStream<Socket>), String> {
    let (mut sink, stream) = authenticate(server, signing, public).await?;
    let mut attach = json!({ "type": "admin-screen-attach", "agent": agent, "monitor": monitor });
    if let Some(encoder) = encoder {
        attach["encoder"] = json!(encoder);
    }
    sink.send(Message::Text(attach.to_string().into()))
        .await
        .map_err(|error| error.to_string())?;
    Ok((sink, stream))
}

async fn list_monitors(
    args: Args,
    signing: ed25519_dalek::SigningKey,
    public: String,
) -> Result<(), String> {
    let (mut sink, mut stream) = authenticate(&args.server, &signing, &public).await?;
    let mut monitors_req = json!({ "type": "admin-screen-monitors", "agent": args.agent, "request": 1 });
    if let Some(encoder) = &args.encoder {
        monitors_req["encoder"] = json!(encoder);
    }
    sink.send(Message::Text(monitors_req.to_string().into()))
    .await
    .map_err(|error| error.to_string())?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let next = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| "timed out waiting for monitor list".to_string())?;
        let Some(Ok(Message::Text(text))) = next else { break };
        let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else { continue };
        if value.get("type").and_then(Value::as_str) == Some("admin-screen-monitors-result") {
            println!("{}", serde_json::to_string_pretty(&value.get("monitors").cloned().unwrap_or(Value::Null)).unwrap_or_default());
            return Ok(());
        }
    }
    Err("no monitor list from agent (is it online?)".into())
}

async fn next_text<S>(stream: &mut S) -> Result<Value, String>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let message = tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .map_err(|_| "timed out waiting for server".to_string())?
        .ok_or("connection closed")?
        .map_err(|error| error.to_string())?;
    let Message::Text(text) = message else {
        return Err("unexpected (non-text) reply".into());
    };
    serde_json::from_str::<Value>(text.as_str()).map_err(|error| error.to_string())
}

// ---------------------------------------------------------------------------
// Headless stats mode (old behaviour)
// ---------------------------------------------------------------------------

async fn headless(
    args: Args,
    signing: ed25519_dalek::SigningKey,
    public: String,
    seconds: u64,
) -> Result<(), String> {
    let (mut sink, mut stream) = connect(&args.server, &signing, &public, &args.agent, args.monitor, args.encoder.as_deref()).await?;
    if let Some(xy) = &args.probe_input {
        let x = (xy.first().copied().unwrap_or(0.5).clamp(0.0, 1.0) * 65535.0) as u32;
        let y = (xy.get(1).copied().unwrap_or(0.5).clamp(0.0, 1.0) * 65535.0) as u32;
        let _ = sink
            .send(Message::Text(
                json!({ "type": "admin-screen-input", "kind": "mouse-move", "x": x, "y": y }).to_string().into(),
            ))
            .await;
        eprintln!("nyx-view: probe mouse-move -> {x},{y}");
        if args.probe_click {
            for down in [true, false] {
                let _ = sink
                    .send(Message::Text(
                        json!({ "type": "admin-screen-input", "kind": "mouse-button", "button": 0, "down": down })
                            .to_string()
                            .into(),
                    ))
                    .await;
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            eprintln!("nyx-view: probe click");
        }
        if let Some(text) = &args.probe_text {
            let _ = sink
                .send(Message::Text(
                    json!({ "type": "admin-screen-input", "kind": "key", "text": text }).to_string().into(),
                ))
                .await;
            eprintln!("nyx-view: probe text {text:?}");
        }
    }
    let mut file = std::fs::File::create(&args.out)
        .map_err(|error| format!("{}: {error}", args.out.display()))?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let start = Instant::now();
    let mut first_frame_at: Option<Instant> = None;
    let mut aus: u64 = 0;
    let mut bytes_total: u64 = 0;
    let mut key_frames: u64 = 0;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let next = tokio::time::timeout(remaining, stream.next()).await;
        let Ok(Some(Ok(message))) = next else { break };
        match message {
            Message::Text(text) => {
                if let Ok(value) = serde_json::from_str::<Value>(text.as_str()) {
                    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
                    if kind == "admin-screen-attach-result" || kind == "admin-error" {
                        eprintln!("nyx-view: {value}");
                    }
                }
            }
            Message::Binary(bytes) => {
                if first_frame_at.is_none() {
                    first_frame_at = Some(Instant::now());
                    eprintln!("nyx-view: first access unit after {:.2}s", start.elapsed().as_secs_f64());
                }
                aus += 1;
                bytes_total += bytes.len() as u64;
                if contains_idr(&bytes) {
                    key_frames += 1;
                }
                let _ = file.write_all(&bytes);
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    let _ = file.flush();

    let elapsed = start.elapsed().as_secs_f64().max(0.001);
    println!("--- nyx-view session stats ---");
    println!("agent:            {}", args.agent);
    println!("duration:         {elapsed:.2}s");
    println!("access units:     {aus} ({key_frames} key)");
    println!("bytes received:   {bytes_total}");
    println!("measured fps:     {:.2}", aus as f64 / elapsed);
    println!("measured bitrate: {:.1} kbps", (bytes_total as f64 * 8.0 / 1000.0) / elapsed);
    if let Some(first) = first_frame_at {
        println!("attach -> first frame: {:.2}s", first.duration_since(start).as_secs_f64());
    } else {
        println!("no access units received (agent likely never started capturing)");
    }
    println!("raw H.264 written to: {}", args.out.display());

    let _ = sink
        .send(Message::Text(json!({ "type": "admin-screen-detach" }).to_string().into()))
        .await;
    Ok(())
}

fn contains_idr(data: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < data.len() {
        let (nal_at, step) = if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            (i + 3, 3)
        } else if i + 4 < data.len() && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 0 && data[i + 3] == 1 {
            (i + 4, 4)
        } else {
            i += 1;
            continue;
        };
        if nal_at < data.len() && (data[nal_at] & 0x1f) == 5 {
            return true;
        }
        i += step;
    }
    false
}

// ---------------------------------------------------------------------------
// Windowed mode
// ---------------------------------------------------------------------------

fn windowed(args: Args, signing: ed25519_dalek::SigningKey, public: String) -> Result<(), String> {
    let shared = Arc::new(SharedFrame::new());
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<Value>();
    let closed = Arc::new(AtomicBool::new(false));
    let server = args.server.clone();
    let agent = args.agent.clone();
    let monitor = args.monitor;
    let encoder = args.encoder.clone();
    let (attached_tx, attached_rx) = std::sync::mpsc::channel::<Result<(), String>>();

    // Network + decoder thread.
    {
        let shared = shared.clone();
        let closed = closed.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio");
            let result = rt.block_on(async {
                let (mut sink, mut stream) = connect(&server, &signing, &public, &agent, monitor, encoder.as_deref()).await?;
                let _ = attached_tx.send(Ok(()));
                shared.set_status(format!("connected: {agent}"));

                // Decoder subprocess: Annex-B H.264 on stdin -> RGBA frames on stdout.
                let mut decoder_args: Vec<&str> = vec![
                    "-hide_banner",
                    "-loglevel", "info",
                    "-fflags", "nobuffer",
                    "-flags", "low_delay",
                    "-probesize", "32",
                    "-analyzeduration", "0",
                ];
                if args.hwdec {
                    decoder_args.extend(["-hwaccel", "d3d11va"]);
                }
                decoder_args.extend([
                    "-threads", "2",
                    "-f", "h264",
                    "-i", "pipe:0",
                    "-threads", "2",
                    "-f", "rawvideo",
                    "-pix_fmt", "rgba",
                    "pipe:1",
                ]);
                let mut decoder = Command::new("ffmpeg")
                    .args(&decoder_args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|error| format!("ffmpeg: {error}"))?;
                let mut dec_in = decoder.stdin.take().expect("decoder stdin");
                let mut dec_out = decoder.stdout.take().expect("decoder stdout");
                let dec_err = decoder.stderr.take().expect("decoder stderr");

                // Parse the stream dimensions out of ffmpeg's stderr banner.
                let size_arc: Arc<Mutex<Option<(usize, usize)>>> = Arc::new(Mutex::new(None));
                {
                    let size_arc = size_arc.clone();
                    std::thread::spawn(move || {
                        let mut reader = std::io::BufReader::new(dec_err);
                        let mut line = String::new();
                        while reader.read_line(&mut line).unwrap_or(0) > 0 {
                            if let Some(size) = parse_h264_size(&line) {
                                *size_arc.lock().unwrap() = Some(size);
                            }
                            line.clear();
                        }
                    });
                }
                // Frame reader: raw RGBA frames to the shared slot.
                {
                    let shared = shared.clone();
                    let size_arc = size_arc.clone();
                    let closed_reader = closed.clone();
                    std::thread::spawn(move || loop {
                        let Some((w, h)) = *size_arc.lock().unwrap() else {
                            std::thread::sleep(Duration::from_millis(20));
                            if closed_reader.load(Ordering::Relaxed) {
                                break;
                            }
                            continue;
                        };
                        // Allocate as Color32 up front (4-byte aligned) and
                        // read ffmpeg's RGBA bytes straight into it: ffmpeg
                        // emits alpha=255, which is exactly egui's
                        // premultiplied Color32 layout, so no per-pixel
                        // conversion is needed later.
                        let mut buf = vec![egui::Color32::TRANSPARENT; w * h];
                        if dec_out.read_exact(bytemuck::cast_slice_mut(&mut buf)).is_err() {
                            break;
                        }
                        *shared.frame.lock().unwrap() = Some((w, h, buf));
                        shared.dirty.store(true, Ordering::Relaxed);
                        if closed_reader.load(Ordering::Relaxed) {
                            break;
                        }
                    });
                }

                // Main loop: pump video -> decoder, pump input -> server.
                let mut frames = 0u64;
                let mut bytes_total = 0u64;
                let started = Instant::now();
                loop {
                    tokio::select! {
                        maybe = stream.next() => {
                            let Some(Ok(message)) = maybe else { break };
                            match message {
                                Message::Binary(bytes) => {
                                    frames += 1;
                                    bytes_total += bytes.len() as u64;
                                    let _ = dec_in.write_all(&bytes);
                                    let _ = dec_in.flush();
                                    if frames % 60 == 0 {
                                        let secs = started.elapsed().as_secs_f64().max(0.001);
                                        shared.set_status(format!(
                                            "{agent}  {:.1} fps  {:.0} kbps",
                                            frames as f64 / secs,
                                            bytes_total as f64 * 8.0 / 1000.0 / secs
                                        ));
                                    }
                                }
                                Message::Text(text) => {
                                    if let Ok(value) = serde_json::from_str::<Value>(text.as_str()) {
                                        if value.get("type").and_then(Value::as_str) == Some("admin-error") {
                                            shared.set_status(format!("server error: {value}"));
                                        }
                                    }
                                }
                                Message::Close(_) => break,
                                _ => {}
                            }
                        }
                        Some(event) = input_rx.recv() => {
                            let _ = sink.send(Message::Text(event.to_string().into())).await;
                        }
                        else => break,
                    }
                }
                let _ = sink
                    .send(Message::Text(json!({ "type": "admin-screen-detach" }).to_string().into()))
                    .await;
                Ok::<(), String>(())
            });
            if let Err(error) = result {
                let _ = attached_tx.send(Err(error.clone()));
                shared.set_status(format!("disconnected: {error}"));
            }
            closed.store(true, Ordering::Relaxed);
        });
    }

    // Wait for the first connection attempt so auth errors surface before the window opens.
    match attached_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err("timed out connecting to server".into()),
    }

    run_egui(shared, input_tx, closed)
}

fn parse_h264_size(line: &str) -> Option<(usize, usize)> {
    // e.g. "  Stream #0:0: Video: h264 (High), yuv420p(tv, bt709), 1280x720, 30 fps, ..."
    let line = line.split("Video:").nth(1)?;
    for token in line.split(|c: char| c == ',' || c == ' ') {
        let token = token.trim();
        if let Some((w, h)) = token.split_once('x') {
            if let (Ok(w), Ok(h)) = (w.parse::<usize>(), h.parse::<usize>()) {
                if w >= 16 && h >= 16 && w <= 8192 && h <= 8192 {
                    return Some((w, h));
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// egui app: shows frames, captures mouse/keyboard, sends `admin-screen-input`
// ---------------------------------------------------------------------------

struct ViewerApp {
    shared: Arc<SharedFrame>,
    input: mpsc::UnboundedSender<Value>,
    closed: Arc<AtomicBool>,
    texture: Option<egui::TextureHandle>,
    rect: egui::Rect,
    frame_size: egui::Vec2,
    last_pointer: Option<egui::Pos2>,
    left_down: bool,
    middle_down: bool,
    right_down: bool,
}

fn run_egui(
    shared: Arc<SharedFrame>,
    input: mpsc::UnboundedSender<Value>,
    closed: Arc<AtomicBool>,
) -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 760.0])
            .with_title("nyx-view"),
        ..Default::default()
    };
    let app = ViewerApp {
        shared,
        input,
        closed,
        texture: None,
        rect: egui::Rect::NOTHING,
        frame_size: egui::vec2(1280.0, 720.0),
        last_pointer: None,
        left_down: false,
        middle_down: false,
        right_down: false,
    };
    eframe::run_native(
        "nyx-view",
        options,
        Box::new(move |_cc| Ok(Box::new(app))),
    )
    .map_err(|error| format!("window: {error}"))
}

impl ViewerApp {
    fn send(&self, value: Value) {
        let _ = self.input.send(value);
    }

    fn norm(&self, pos: egui::Pos2) -> Option<(u32, u32)> {
        if self.rect.width() <= 0.0 || self.rect.height() <= 0.0 {
            return None;
        }
        let x = ((pos.x - self.rect.left()) / self.rect.width()).clamp(0.0, 1.0);
        let y = ((pos.y - self.rect.top()) / self.rect.height()).clamp(0.0, 1.0);
        Some(((x * 65535.0) as u32, (y * 65535.0) as u32))
    }
}

impl eframe::App for ViewerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Repaint when a new frame is due; sleep when idle.
        if self.closed.load(Ordering::Relaxed) || !self.shared.dirty.load(Ordering::Relaxed) {
            ctx.request_repaint_after(Duration::from_millis(40));
        } else {
            ctx.request_repaint();
        }

        // --- draw the latest frame ---
        // Only touch the big buffer when a new frame arrived since the last
        // repaint; cloning 38 MB per repaint was the viewer's main CPU cost.
        let fresh = if self.shared.dirty.swap(false, Ordering::Relaxed) {
            self.shared.frame.lock().unwrap().take()
        } else {
            None
        };
        if let Some((w, h, rgba)) = fresh {
            self.frame_size = egui::vec2(w as f32, h as f32);
            let image = egui::ColorImage {
                size: [w, h],
                source_size: egui::vec2(w as f32, h as f32),
                pixels: rgba,
            };
            match &mut self.texture {
                Some(tex) => tex.set(image, egui::TextureOptions::NEAREST),
                None => {
                    self.texture = Some(ctx.load_texture("screen", image, egui::TextureOptions::NEAREST));
                }
            }
        }
        let shown_size = self.frame_size;

        let area = ui.available_rect_before_wrap();
        let scale = (area.width() / shown_size.x).min(area.height() / shown_size.y).max(0.01);
        let size = shown_size * scale;
        let rect = egui::Rect::from_min_size(
            egui::pos2(area.center().x - size.x / 2.0, area.center().y - size.y / 2.0),
            size,
        );
        self.rect = rect;

        let painter = ui.painter_at(area);
        if let Some(tex) = &self.texture {
            painter.image(
                tex.id(),
                rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
        }

        // Status overlay (top-left).
        let status = self.shared.status.lock().unwrap().clone();
        painter.text(
            area.left_top() + egui::vec2(8.0, 8.0),
            egui::Align2::LEFT_TOP,
            status,
            egui::FontId::monospace(13.0),
            egui::Color32::from_rgb(0, 229, 255),
        );

        // --- input: mouse ---
        let response = ui.interact(rect, egui::Id::new("screen"), egui::Sense::click_and_drag());
        let _ = response;
        let pointer = ui.input(|i| i.pointer.latest_pos());
        if let Some(pos) = pointer {
            if self.last_pointer.map(|p| p.distance(pos) > 0.3).unwrap_or(true) {
                self.last_pointer = Some(pos);
                if let Some((x, y)) = self.norm(pos) {
                    self.send(json!({ "type": "admin-screen-input", "kind": "mouse-move", "x": x, "y": y }));
                }
            }
        }
        let (left, middle, right) = ui.input(|i| {
            (i.pointer.primary_down(), i.pointer.middle_down(), i.pointer.secondary_down())
        });
        let norm_now = pointer.and_then(|p| self.norm(p));
        let states = [self.left_down, self.middle_down, self.right_down];
        let flags = [left, middle, right];
        for button in 0..3usize {
            if states[button] != flags[button] {
                match button {
                    0 => self.left_down = flags[button],
                    1 => self.middle_down = flags[button],
                    _ => self.right_down = flags[button],
                }
                self.send(json!({ "type": "admin-screen-input", "kind": "mouse-button", "button": button, "down": flags[button] }));
                if let Some(pos) = norm_now {
                    self.send(json!({ "type": "admin-screen-input", "kind": "mouse-move", "x": pos.0, "y": pos.1 }));
                }
            }
        }
        let (scroll_y, scroll_x) = ui.input(|i| (i.smooth_scroll_delta.y, i.smooth_scroll_delta.x));
        if scroll_y.abs() > 0.1 || scroll_x.abs() > 0.1 {
            let dy = if scroll_y > 0.1 { 120 } else if scroll_y < -0.1 { -120 } else { 0 };
            let dx = if scroll_x > 0.1 { 120 } else if scroll_x < -0.1 { -120 } else { 0 };
            self.send(json!({ "type": "admin-screen-input", "kind": "mouse-wheel", "dy": dy, "dx": dx }));
        }

        // --- input: keyboard ---
        // Only handle key/paste events when the pointer is over our window content
        // (egui already only delivers events to the focused window).
        let events = ui.input(|i| i.events.clone());
        for event in events {
            match event {
                egui::Event::Text(text) => {
                    if !text.is_empty() {
                        self.send(json!({ "type": "admin-screen-input", "kind": "key", "text": text }));
                    }
                }
                egui::Event::Key { key, pressed, .. } => {
                    if let Some(vk) = egui_key_to_vk(key) {
                        self.send(json!({ "type": "admin-screen-input", "kind": "key", "code": vk, "down": pressed }));
                    }
                }
                egui::Event::Paste(text) => {
                    if !text.is_empty() {
                        self.send(json!({ "type": "admin-screen-input", "kind": "key", "text": text }));
                    }
                }
                _ => {}
            }
        }
    }
}

/// Map egui keys that are *not* printable text (special keys, modifiers,
/// function keys) to Windows virtual-key codes. Printable characters are
/// delivered through `Event::Text` instead so they aren't typed twice.
fn egui_key_to_vk(key: egui::Key) -> Option<u16> {
    use egui::Key::*;
    Some(match key {
        Enter => 0x0D,
        Backspace => 0x08,
        Tab => 0x09,
        Escape => 0x1B,
        Space => 0x20,
        Delete => 0x2E,
        Insert => 0x2D,
        Home => 0x24,
        End => 0x23,
        PageUp => 0x21,
        PageDown => 0x22,
        ArrowLeft => 0x25,
        ArrowUp => 0x26,
        ArrowRight => 0x27,
        ArrowDown => 0x28,
        F1 => 0x70, F2 => 0x71, F3 => 0x72, F4 => 0x73,
        F5 => 0x74, F6 => 0x75, F7 => 0x76, F8 => 0x77,
        F9 => 0x78, F10 => 0x79, F11 => 0x7A, F12 => 0x7B,
        _ => return None,
    })
}


