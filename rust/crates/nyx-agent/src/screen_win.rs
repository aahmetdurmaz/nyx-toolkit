//! Native Windows screen capture: DXGI Desktop Duplication -> D3D11
//! VideoProcessor (BGRA->NV12 on the GPU) -> 3 MB CPU readback -> kessel-video
//! hardware MediaFoundation H.264 MFT -> Annex-B access units. The hardware
//! cursor is blitted into the NV12 frame on the CPU.
use std::time::{Duration, Instant};

use kessel_video::{
    no_wake, system, EncodeOptions, EncoderConfig, ImplPreference, PixelFormat, Planes,
    SystemConfig, VideoBackend, VideoError, VideoFrame,
};
use win_native_media::convert::Bgra2Nv12;
use windows::Win32::Graphics::Dxgi::{
    DXGI_OUTDUPL_POINTER_SHAPE_INFO, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR,
    DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR, DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME,
};
use windows_capture::dxgi_duplication_api::{DxgiDuplicationApi, Error as DupError};
use windows_capture::monitor::Monitor;

use crate::Runtime;

struct CursorShape {
    info: DXGI_OUTDUPL_POINTER_SHAPE_INFO,
    data: Vec<u8>,
}

impl CursorShape {
    fn empty() -> Self {
        Self { info: DXGI_OUTDUPL_POINTER_SHAPE_INFO::default(), data: Vec::new() }
    }
}

/// Blit the hardware cursor bitmap into a tight NV12 buffer at (px, py)
/// (top-left, already hotspot-adjusted).
fn blit_cursor(nv12: &mut [u8], w: u32, h: u32, shape: &CursorShape, px: i32, py: i32) {
    let info = &shape.info;
    if shape.data.is_empty() || info.Width == 0 || info.Height == 0 {
        return;
    }
    let (wu, hu) = (w as i32, h as i32);
    let kind = info.Type as i32;
    let pitch = info.Pitch as usize;
    for cy in 0..info.Height as i32 {
        let y = py + cy;
        if y < 0 || y >= hu {
            continue;
        }
        for cx in 0..info.Width as i32 {
            let x = px + cx;
            if x < 0 || x >= wu {
                continue;
            }
            let (r, g, b, a) = match kind {
                k if k == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR.0 as i32
                    || k == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR.0 => {
                    let off = cy as usize * pitch + cx as usize * 4;
                    if off + 4 > shape.data.len() {
                        continue;
                    }
                    let px = &shape.data[off..off + 4];
                    (px[2], px[1], px[0], px[3])
                }
                k if k == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME.0 as i32 => {
                    // 1bpp: first half is AND mask, second half is XOR mask.
                    let and_row = cy as usize;
                    let xor_row = and_row + (info.Height as usize) / 2;
                    let byte = (cx as usize) / 8;
                    let bit = 7 - ((cx as usize) % 8);
                    let get = |row: usize| -> bool {
                        let off = row * pitch + byte;
                        off < shape.data.len() && (shape.data[off] >> bit) & 1 == 1
                    };
                    let and_bit = get(and_row);
                    let xor_bit = get(xor_row);
                    match (and_bit, xor_bit) {
                        (true, false) => continue,            // transparent
                        (true, true) => (0, 0, 0, 255),       // black
                        (false, false) => (255, 255, 255, 255), // white
                        (false, true) => continue,            // inverted: skip (rare)
                    }
                }
                _ => continue,
            };
            if a == 0 {
                continue;
            }
            let yv = (0.299 * r as f32 + 0.587 * g as f32 + 0.114 * b as f32) as u8;
            let idx = y as usize * w as usize + x as usize;
            if a == 255 {
                nv12[idx] = yv;
            } else {
                let af = a as f32 / 255.0;
                nv12[idx] = (nv12[idx] as f32 * (1.0 - af) + yv as f32 * af) as u8;
            }
            // chroma: write only on even coordinates (4:2:0 subsampling)
            if x % 2 == 0 && y % 2 == 0 {
                let uv_u = (-0.169 * r as f32 - 0.331 * g as f32 + 0.5 * b as f32 + 128.0) as u8;
                let uv_v = (0.5 * r as f32 - 0.419 * g as f32 - 0.081 * b as f32 + 128.0) as u8;
                let uv_base = (w * h) as usize;
                let uv_idx = uv_base + (y as usize / 2) * w as usize + (x as usize / 2) * 2;
                if uv_idx + 1 < nv12.len() {
                    if a == 255 {
                        nv12[uv_idx] = uv_u;
                        nv12[uv_idx + 1] = uv_v;
                    } else {
                        let af = a as f32 / 255.0;
                        nv12[uv_idx] = (nv12[uv_idx] as f32 * (1.0 - af) + uv_u as f32 * af) as u8;
                        nv12[uv_idx + 1] = (nv12[uv_idx + 1] as f32 * (1.0 - af) + uv_v as f32 * af) as u8;
                    }
                }
            }
        }
    }
}


/// Build the description of the agent's displays for `screen-monitors`.
pub(crate) fn probe_monitors() -> Vec<serde_json::Value> {
    use serde_json::json;
    let mut found = Vec::new();
    for index in 0..8usize {
        let Ok(monitor) = Monitor::from_index(index) else { continue };
        let (name, width, height) = (
            monitor.name().unwrap_or_else(|_| format!("display {index}")),
            monitor.width().unwrap_or(0),
            monitor.height().unwrap_or(0),
        );
        found.push(json!({
            "index": index,
            "name": name,
            "width": width,
            "height": height,
            "primary": index == 0,
        }));
    }
    if found.is_empty() {
        found.push(json!({ "index": 0, "name": "desktop", "width": 0, "height": 0, "primary": true }));
    }
    found
}

pub(crate) fn native_loop(
    rt: std::sync::Arc<Runtime>,
    monitor: u64,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let run = || -> Result<(), String> {
        let mon = Monitor::from_index(monitor as usize).map_err(|e| format!("monitor: {e:?}"))?;
        let (w, h) = (mon.width().unwrap_or(1920), mon.height().unwrap_or(1080));
        let mut dup = DxgiDuplicationApi::new(mon).map_err(|e| format!("duplication: {e:?}"))?;
        let backend = system(SystemConfig::default()).map_err(|e| format!("kessel backend: {e:?}"))?;
        let fps: u32 = std::env::var("NYX_SCREEN_FPS").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
        let bitrate: u32 = std::env::var("NYX_SCREEN_BITRATE").ok().and_then(|v| v.parse().ok()).unwrap_or(8_000_000);
        let mut config = EncoderConfig::h264(w, h, fps, bitrate);
        config.keyframe_interval = Some(fps * 2);
        config.implementation = ImplPreference::HardwareOnly;
        let mut encoder = backend.encoder(config, no_wake()).map_err(|e| format!("hardware encoder: {e:?}"))?;
        tracing::info!(%w, %h, fps, bitrate, implementation = ?encoder.implementation(), "native screen capture started (DXGI duplication + hardware H.264 MFT)");
        let mut converter: Option<Bgra2Nv12> = None;
        let mut shape = CursorShape::empty();
        let mut last_texture = None;
        let mut last_visible = false;
        let mut last_pos = (-1i32, -1i32);
        let mut last_emit = Instant::now() - Duration::from_secs(1);
        let min_interval = Duration::from_micros(1_000_000 / fps.max(1) as u64);
        let start = Instant::now();
        let mut au_seq = 0u64;
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            let frame = match dup.acquire_next_frame(26) {
                Ok(frame) => frame,
                Err(DupError::Timeout) => continue,
                Err(DupError::AccessLost) => {
                    dup = dup.recreate().map_err(|e| format!("recreate: {e:?}"))?;
                    continue;
                }
                Err(e) => return Err(format!("acquire: {e:?}")),
            };
            let info = *frame.frame_info();
            if info.PointerShapeBufferSize > 0 {
                let mut buf = vec![0u8; info.PointerShapeBufferSize as usize];
                let mut required = 0u32;
                let mut shape_info = DXGI_OUTDUPL_POINTER_SHAPE_INFO::default();
                let r = unsafe {
                    frame.duplication().GetFramePointerShape(
                        buf.len() as u32,
                        buf.as_mut_ptr() as *mut core::ffi::c_void,
                        &mut required,
                        &mut shape_info,
                    )
                };
                if r.is_ok() {
                    shape = CursorShape { info: shape_info, data: buf };
                }
            }
            let visible = info.PointerPosition.Visible.as_bool();
            let pos = (info.PointerPosition.Position.x, info.PointerPosition.Position.y);
            let image_updated = info.LastPresentTime != 0;
            let pointer_changed = visible != last_visible || pos != last_pos;
            if image_updated {
                last_texture = Some(frame.texture().clone());
            }
            let device = frame.device().clone();
            drop(frame);
            if !image_updated && !pointer_changed {
                continue;
            }
            if last_emit.elapsed() < min_interval {
                continue;
            }
            let Some(src) = last_texture.clone() else { continue };
            last_visible = visible;
            last_pos = pos;
            last_emit = Instant::now();
            let ts = start.elapsed();
            let conv = converter.get_or_insert_with(|| Bgra2Nv12::new(&device, w, h).expect("converter"));
            let mut nv12 = match conv.convert_to_cpu(&src) {
                Ok(nv12) => nv12,
                Err(error) => {
                    tracing::warn!(%error, "native capture: convert failed");
                    continue;
                }
            };
            if visible && !shape.data.is_empty() {
                blit_cursor(&mut nv12, w, h, &shape, pos.0 - shape.info.HotSpot.x, pos.1 - shape.info.HotSpot.y);
            }
            let planes = match Planes::tight(PixelFormat::Nv12, w, h, nv12) {
                Ok(planes) => planes,
                Err(error) => {
                    tracing::warn!(%error, "native capture: planes failed");
                    continue;
                }
            };
            let frame = match VideoFrame::from_planes(planes, w, h, ts.as_micros() as u64) {
                Ok(frame) => frame,
                Err(error) => {
                    tracing::warn!(%error, "native capture: frame failed");
                    continue;
                }
            };
            let mut drained = Vec::new();
            while let Some(result) = encoder.poll() {
                drained.push(result);
            }
            for result in drained {
                match result {
                    Ok(au) => {
                        au_seq += 1;
                        crate::screen::send_au_raw(&rt, au_seq, au.keyframe, &au.data);
                    }
                    Err(error) => tracing::warn!(%error, "native encoder poll failed"),
                }
            }
            match encoder.submit(&frame, EncodeOptions::default()) {
                Ok(()) => {}
                Err(VideoError::Busy) => {}
                Err(error) => tracing::warn!(%error, "native encoder submit failed"),
            }
        }
        drop(dup);
        backend.shutdown();
        Ok(())
    };
    if let Err(error) = run() {
        tracing::warn!(%error, "native screen capture failed; falling back to ffmpeg");
    }
    tracing::info!("native screen capture exited");
}
