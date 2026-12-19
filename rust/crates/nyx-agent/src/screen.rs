use std::process::Stdio;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use nyx_protocol::msg;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

use crate::Runtime;

const MAX_CHUNK: usize = 16 * 1024;

pub struct ScreenSession {
    child: Option<Child>,
    monitor: u64,
    encoder: String,
    stop: Option<Arc<std::sync::atomic::AtomicBool>>,
}

fn spawn_capture_command(monitor: u64, requested: Option<&str>) -> std::io::Result<Child> {
    let _ = (monitor, requested);
    #[cfg(target_os = "linux")]
    {
        let fps: u32 = std::env::var("NYX_SCREEN_FPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|f: &u32| (5..=60).contains(f))
            .unwrap_or(12);
        let gop = (fps * 2).to_string();
        let x264_params = format!("x264-params=aud=1:bframes=0:keyint={gop}");
        Command::new("wf-recorder")
            .args([
                "-f",
                "pipe:1",
                "-m",
                "h264",
                "-c",
                "libx264",
                "-r",
                &fps.to_string(),
                "-D",
                "-p",
                "preset=ultrafast",
                "-p",
                "tune=zerolatency",
                "-p",
                &x264_params,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
    }
    #[cfg(target_os = "windows")]
    {
        let fps: u32 = std::env::var("NYX_SCREEN_FPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|f: &u32| (5..=60).contains(f))
            .unwrap_or(60);
        let gop = (fps * 2).to_string();
        let filter = format!(
            "ddagrab=output_idx={monitor}:framerate={fps}:dup_frames=false,hwdownload,format=bgra,format=nv12[v]"
        );
        let amf = vec![
            "-c:v",
            "h264_amf",
            "-usage",
            "ultralowlatency",
            "-quality",
            "speed",
            "-g",
            &gop,
        ];
        let qsv = vec![
            "-c:v",
            "h264_qsv",
            "-preset",
            "veryfast",
            "-look_ahead",
            "0",
            "-g",
            &gop,
            "-aud",
            "1",
        ];
        let x264 = vec![
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-bf",
            "0",
            "-g",
            &gop,
            "-x264-params",
            "aud=1",
        ];
        let preference = requested
            .map(str::to_string)
            .or_else(|| std::env::var("NYX_SCREEN_ENCODER").ok())
            .unwrap_or_else(|| "x264".into());
        let encoder = match preference.to_ascii_lowercase().as_str() {
            "amf" if probe_encoder(&filter, &amf) => amf,
            "qsv" if probe_encoder(&filter, &qsv) => qsv,
            "x264" => x264,
            "auto" => [&amf, &qsv]
                .into_iter()
                .find(|enc| probe_encoder(&filter, enc))
                .cloned()
                .unwrap_or(x264),
            _ => x264,
        };
        let mut args: Vec<String> = vec![
            "-hide_banner".into(),
            "-loglevel".into(),
            "error".into(),
            "-filter_complex".into(),
            filter,
            "-map".into(),
            "[v]".into(),
        ];
        args.extend(encoder.iter().map(|s| s.to_string()));
        args.extend(["-f".into(), "h264".into(), "pipe:1".into()]);
        tracing::info!(encoder = %encoder[1], "screen capture encoder selected");
        Command::new("ffmpeg")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(std::io::Error::other(
            "screen capture is not implemented on this platform",
        ))
    }
}

#[cfg(target_os = "windows")]
fn probe_encoder(filter: &str, encoder: &[&str]) -> bool {
    if encoder[1] == "libx264" {
        return true;
    }
    let mut args: Vec<&str> = vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-filter_complex",
        filter,
        "-map",
        "[v]",
        "-frames:v",
        "3",
    ];
    args.extend_from_slice(encoder);
    args.extend(["-f", "null", "-"]);
    std::process::Command::new("ffmpeg")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

pub(crate) async fn start(rt: &Arc<Runtime>, monitor: u64, requested: Option<String>) {
    let requested = requested.as_deref();
    {
        let guard = rt.screen.lock().await;
        if let Some(session) = guard.as_ref() {
            if session.monitor == monitor && session.encoder == requested.unwrap_or("default") {
                tracing::debug!("screen-start ignored: a session is already running");
                return;
            }
        }
    }
    stop(rt).await;

    #[cfg(target_os = "windows")]
    {
        let choice = requested
            .map(str::to_string)
            .or_else(|| std::env::var("NYX_SCREEN_ENCODER").ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if choice == "native" {
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            *rt.screen.lock().await = Some(ScreenSession {
                child: None,
                monitor,
                encoder: "native".into(),
                stop: Some(stop.clone()),
            });
            tracing::info!(
                monitor,
                "native screen capture starting (WGC + MediaFoundation)"
            );
            let rt2 = rt.clone();
            tokio::task::spawn_blocking(move || native_loop(rt2, monitor, stop));
            return;
        }
    }

    let mut child = match spawn_capture_command(monitor, requested) {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(error = %error, "screen capture failed to start");
            return;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        tracing::warn!("screen capture process has no stdout pipe");
        return;
    };
    *rt.screen.lock().await = Some(ScreenSession {
        child: Some(child),
        monitor,
        encoder: requested.unwrap_or("x264").to_string(),
        stop: None,
    });
    tracing::info!("screen capture started");
    let rt2 = rt.clone();
    tokio::spawn(async move { read_loop(rt2, stdout).await });
}

pub(crate) async fn stop(rt: &Arc<Runtime>) {
    if let Some(mut session) = rt.screen.lock().await.take() {
        if let Some(stop) = session.stop.take() {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(child) = session.child.as_mut() {
            let _ = child.kill().await;
        }
        tracing::info!("screen capture stopped");
    }
}

#[cfg(target_os = "windows")]
fn native_loop(rt: Arc<Runtime>, monitor: u64, stop: Arc<std::sync::atomic::AtomicBool>) {
    crate::screen_win::native_loop(rt, monitor, stop);
}

pub(crate) fn send_au_raw(rt: &Runtime, seq: u64, key: bool, au: &[u8]) {
    if au.is_empty() {
        return;
    }
    let parts: Vec<&[u8]> = au.chunks(MAX_CHUNK).collect();
    let total = parts.len();
    for (part, bytes) in parts.into_iter().enumerate() {
        let value = json!({
            "type": msg::SCREEN_FRAME,
            "seq": seq,
            "part": part as u64,
            "last": part + 1 == total,
            "key": key,
            "data": STANDARD.encode(bytes),
        });
        if let Some(tx) = rt.out.lock().expect("out mutex").clone() {
            let _ = tx.send(value);
        } else {
            return;
        }
    }
}

async fn read_loop(rt: Arc<Runtime>, mut stdout: tokio::process::ChildStdout) {
    let mut chunk = [0u8; 64 * 1024];
    let mut au = Vec::<u8>::new();
    let mut au_seq: u64 = 0;
    loop {
        let read = match stdout.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        au.extend_from_slice(&chunk[..read]);

        loop {
            let search_from = aud_len_at(&au).unwrap_or(0).max(1);
            match find_aud(&au, search_from) {
                Some(next_start) => {
                    let completed: Vec<u8> = au.drain(..next_start).collect();
                    au_seq += 1;
                    send_au(&rt, au_seq, &completed);
                }
                None => break,
            }
        }
    }
    tracing::info!("screen capture process exited");
    *rt.screen.lock().await = None;
}

fn aud_len_at(data: &[u8]) -> Option<usize> {
    if data.len() >= 5 && data[0..3] == [0, 0, 1] && (data[3] & 0x1f) == 9 {
        return Some(4);
    }
    if data.len() >= 6 && data[0..4] == [0, 0, 0, 1] && (data[4] & 0x1f) == 9 {
        return Some(5);
    }
    None
}

fn find_aud(data: &[u8], from: usize) -> Option<usize> {
    if data.len() < from + 5 {
        return None;
    }
    let mut i = from;
    while i + 4 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 && (data[i + 3] & 0x1f) == 9 {
                return Some(i);
            }
            if data[i + 2] == 0
                && i + 5 < data.len()
                && data[i + 3] == 1
                && (data[i + 4] & 0x1f) == 9
            {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn is_keyframe(au: &[u8]) -> bool {
    let mut i = 0;
    while i + 3 < au.len() {
        let (nal_at, start_len) = if au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 1 {
            (i + 3, 3)
        } else if i + 4 < au.len()
            && au[i] == 0
            && au[i + 1] == 0
            && au[i + 2] == 0
            && au[i + 3] == 1
        {
            (i + 4, 4)
        } else {
            i += 1;
            continue;
        };
        if nal_at < au.len() && (au[nal_at] & 0x1f) == 5 {
            return true;
        }
        i += start_len;
    }
    false
}

fn send_au(rt: &Runtime, seq: u64, au: &[u8]) {
    if au.is_empty() {
        return;
    }
    let key = is_keyframe(au);
    let parts: Vec<&[u8]> = au.chunks(MAX_CHUNK).collect();
    let total = parts.len();
    for (part, bytes) in parts.into_iter().enumerate() {
        let value = json!({
            "type": msg::SCREEN_FRAME,
            "seq": seq,
            "part": part as u64,
            "last": part + 1 == total,
            "key": key,
            "data": STANDARD.encode(bytes),
        });
        if let Some(tx) = rt.out.lock().expect("out mutex").clone() {
            let _ = tx.send(value);
        } else {
            return;
        }
    }
}

pub fn inject(value: &Value) {
    let kind = value.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "mouse-move" => {
            let x = value
                .get("x")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(65535) as u32;
            let y = value
                .get("y")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .min(65535) as u32;
            platform::mouse_move(x, y);
        }
        "mouse-button" => {
            let button = value.get("button").and_then(Value::as_u64).unwrap_or(0) as u8;
            let down = value
                .get("down")
                .and_then(Value::as_bool)
                .or_else(|| value.get("pressed").and_then(Value::as_bool))
                .unwrap_or(false);
            platform::mouse_button(button, down);
        }
        "mouse-wheel" => {
            let dy = value.get("dy").and_then(Value::as_i64).unwrap_or(0) as i32;
            let dx = value.get("dx").and_then(Value::as_i64).unwrap_or(0) as i32;
            platform::mouse_wheel(dx, dy);
        }
        "key" => {
            if let Some(text) = value.get("text").and_then(Value::as_str) {
                platform::text(text);
            } else {
                let code = value.get("code").and_then(Value::as_u64).unwrap_or(0) as u16;
                let down = value
                    .get("down")
                    .and_then(Value::as_bool)
                    .or_else(|| value.get("pressed").and_then(Value::as_bool))
                    .unwrap_or(false);
                platform::key(code, down);
            }
        }
        _ => tracing::debug!(kind = %kind, "unknown input-event kind"),
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
        KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
        MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
        MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY,
    };

    fn send(input: INPUT) {
        unsafe {
            SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
        }
    }

    fn mouse(flags: u32, dx: i32, dy: i32, mouse_data: u32) -> INPUT {
        INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: mouse_data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    pub fn mouse_move(x: u32, y: u32) {
        let input = mouse(
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
            x as i32,
            y as i32,
            0,
        );
        send(input);
    }

    pub fn mouse_button(button: u8, down: bool) {
        let flag = match (button, down) {
            (0, true) => MOUSEEVENTF_LEFTDOWN,
            (0, false) => MOUSEEVENTF_LEFTUP,
            (1, true) => MOUSEEVENTF_MIDDLEDOWN,
            (1, false) => MOUSEEVENTF_MIDDLEUP,
            (2, true) => MOUSEEVENTF_RIGHTDOWN,
            (2, false) => MOUSEEVENTF_RIGHTUP,
            _ => return,
        };
        send(mouse(flag, 0, 0, 0));
    }

    pub fn mouse_wheel(dx: i32, dy: i32) {
        if dy != 0 {
            send(mouse(MOUSEEVENTF_WHEEL, 0, 0, dy as u32));
        }
        if dx != 0 {
            send(mouse(MOUSEEVENTF_HWHEEL, 0, 0, dx as u32));
        }
    }

    fn key_input(vk: u16, scan: u16, flags: u32) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }

    pub fn key(code: u16, down: bool) {
        let flags = if down { 0 } else { KEYEVENTF_KEYUP };
        send(key_input(code as VIRTUAL_KEY, 0, flags));
    }

    pub fn text(text: &str) {
        for unit in text.encode_utf16() {
            send(key_input(0, unit, KEYEVENTF_UNICODE));
            send(key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    pub fn mouse_move(x: u32, y: u32) {
        crate::input_linux::mouse_move(x, y)
    }
    pub fn mouse_button(button: u8, down: bool) {
        crate::input_linux::mouse_button(button, down)
    }
    pub fn mouse_wheel(dx: i32, dy: i32) {
        crate::input_linux::mouse_wheel(dx, dy)
    }
    pub fn key(code: u16, down: bool) {
        crate::input_linux::key(code, down)
    }
    pub fn text(text: &str) {
        crate::input_linux::text(text)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod platform {
    pub fn mouse_move(_x: u32, _y: u32) {}
    pub fn mouse_button(_button: u8, _down: bool) {}
    pub fn mouse_wheel(_dx: i32, _dy: i32) {}
    pub fn key(_code: u16, _down: bool) {}
    pub fn text(_text: &str) {}
}

pub(crate) async fn probe_monitors(encoder: Option<&str>) -> Vec<Value> {
    #[cfg(target_os = "windows")]
    {
        let native = encoder
            .map(|v| v.eq_ignore_ascii_case("native"))
            .or_else(|| {
                std::env::var("NYX_SCREEN_ENCODER")
                    .ok()
                    .map(|v| v.eq_ignore_ascii_case("native"))
            })
            .unwrap_or(false);
        if native {
            return crate::screen_win::probe_monitors();
        }
        let mut found = Vec::new();
        for index in 0..8u64 {
            let output = Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel", "info",
                    "-filter_complex",
                    &format!("ddagrab=output_idx={index}:framerate=1,hwdownload,format=bgra,format=nv12[v]"),
                    "-map", "[v]",
                    "-frames:v", "1",
                    "-f", "null", "-",
                ])
                .stdin(Stdio::null())
                .output()
                .await;
            let Ok(output) = output else { continue };
            if !output.status.success() {
                continue;
            }
            let log = String::from_utf8_lossy(&output.stderr);
            let (width, height) = parse_video_size(&log).unwrap_or((0, 0));
            found.push(json!({
                "index": index,
                "name": format!("display {index}"),
                "width": width,
                "height": height,
                "primary": index == 0,
            }));
        }
        if found.is_empty() {
            found.push(
                json!({ "index": 0, "name": "desktop", "width": 0, "height": 0, "primary": true }),
            );
        }
        found
    }
    #[cfg(not(target_os = "windows"))]
    {
        vec![json!({ "index": 0, "name": "display", "width": 0, "height": 0, "primary": true })]
    }
}

#[cfg(target_os = "windows")]
fn parse_video_size(log: &str) -> Option<(u64, u64)> {
    for line in log.lines() {
        if !line.contains("Video:") {
            continue;
        }
        for token in line.split(|c: char| c == ',' || c == ' ') {
            if let Some((w, h)) = token.trim().split_once('x') {
                if let (Ok(w), Ok(h)) = (w.parse::<u64>(), h.parse::<u64>()) {
                    if w >= 16 && h >= 16 && w <= 16384 && h <= 16384 {
                        return Some((w, h));
                    }
                }
            }
        }
    }
    None
}
