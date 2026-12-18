//! Linux screen-control input injection.
//!
//! Backend is picked once, at first use, from the environment:
//! - **Wayland** (wlroots compositors: labwc, sway, wayfire, ...) when
//!   `WAYLAND_DISPLAY` is set: `zwlr_virtual_pointer_v1` for mouse,
//!   `zwp_virtual_keyboard_v1` for keys (keymap from xkbcommon, keys via
//!   evdev codes, text via xkbcommon keysym lookup).
//! - **X11** when `DISPLAY` is set: XTEST through `x11rb`.
//!
//! Coordinates are normalized 0..=65535, same as the Windows SendInput path.

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::AsFd;
    use std::sync::{Mutex, OnceLock};

    use wayland_client::globals::{registry_queue_init, GlobalListContents};
    use wayland_client::protocol::wl_keyboard::WlKeyboard;
    use wayland_client::protocol::wl_output::{Mode as WlMode, WlOutput};
    use wayland_client::protocol::wl_pointer::{Axis, AxisSource, ButtonState};
    use wayland_client::protocol::wl_seat::WlSeat;
    use wayland_client::protocol::wl_surface::WlSurface;
    use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
    use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1;
    use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1;

    // Generated virtual-keyboard protocol (zwp_virtual_keyboard_unstable_v1,
    // what wlroots compositors like labwc advertise).
    mod vk {
        #![allow(dead_code, non_camel_case_types, unused_unsafe, unused_variables)]
        #![allow(non_upper_case_globals, non_snake_case, unused_imports, missing_docs)]
        pub mod client {
            use wayland_client;
            use wayland_client::protocol::*;

            pub mod __interfaces {
                use wayland_client::protocol::__interfaces::*;
                wayland_scanner::generate_interfaces!("protocols/wlr-virtual-keyboard-unstable-v1.xml");
            }
            use self::__interfaces::*;
            wayland_scanner::generate_client_code!("protocols/wlr-virtual-keyboard-unstable-v1.xml");
        }
    }
    use vk::client::zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1;
    use vk::client::zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1;

    /// Wayland event timestamps are in milliseconds of an arbitrary epoch
    /// (compositors use CLOCK_MONOTONIC via `wl_display` timings); passing
    /// wall-clock millis gets events dropped by some compositors. Use
    /// CLOCK_MONOTONIC to match what wlroots/labwc expect.
    fn now_ms() -> u32 {
        unsafe {
            let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
            (ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000) as u32
        }
    }

    struct State {
        manager: Option<ZwlrVirtualPointerManagerV1>,
        pointer: Option<ZwlrVirtualPointerV1>,
        vk_manager: Option<ZwpVirtualKeyboardManagerV1>,
        keyboard: Option<ZwpVirtualKeyboardV1>,
        seat: Option<WlSeat>,
        outputs: Vec<WlOutput>,
        extent: (u32, u32),
        /// Last known cursor position in output pixels (we track it ourselves
        /// because `zwlr_virtual_pointer_v1` only moves relatively in practice;
        /// wlroots' absolute motion does not land where it should on labwc).
        pos: Option<(f64, f64)>,
    }

    impl Dispatch<ZwlrVirtualPointerManagerV1, ()> for State {
        fn event(
            _: &mut Self,
            _: &ZwlrVirtualPointerManagerV1,
            _: <ZwlrVirtualPointerManagerV1 as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<ZwlrVirtualPointerV1, ()> for State {
        fn event(
            _: &mut Self,
            _: &ZwlrVirtualPointerV1,
            _: <ZwlrVirtualPointerV1 as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<ZwpVirtualKeyboardManagerV1, ()> for State {
        fn event(
            _: &mut Self,
            _: &ZwpVirtualKeyboardManagerV1,
            _: <ZwpVirtualKeyboardManagerV1 as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<ZwpVirtualKeyboardV1, ()> for State {
        fn event(
            _: &mut Self,
            _: &ZwpVirtualKeyboardV1,
            _: <ZwpVirtualKeyboardV1 as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<WlSeat, ()> for State {
        fn event(
            _: &mut Self,
            _: &WlSeat,
            _: <WlSeat as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<wayland_client::protocol::wl_registry::WlRegistry, GlobalListContents> for State {
        fn event(
            _: &mut Self,
            _: &wayland_client::protocol::wl_registry::WlRegistry,
            _: <wayland_client::protocol::wl_registry::WlRegistry as Proxy>::Event,
            _: &GlobalListContents,
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<WlSurface, ()> for State {
        fn event(
            _: &mut Self,
            _: &WlSurface,
            _: <WlSurface as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<WlKeyboard, ()> for State {
        fn event(
            _: &mut Self,
            _: &WlKeyboard,
            _: <WlKeyboard as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {}
    }
    impl Dispatch<WlOutput, ()> for State {
        fn event(
            state: &mut Self,
            _: &WlOutput,
            event: <WlOutput as Proxy>::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {
            if let wayland_client::protocol::wl_output::Event::Mode {
                flags: wayland_client::WEnum::Value(WlMode::Current),
                width,
                height,
                ..
            } = event
            {
                // compositors may report the mode before/after scale; keep the
                // largest mode we see (the logical output extent).
                let w = width.max(0) as u32;
                let h = height.max(0) as u32;
                if (w as u64 * h as u64) > (state.extent.0 as u64 * state.extent.1 as u64) {
                    state.extent = (w, h);
                }
            }
        }
    }

    // xkbcommon's State/Keymap hold raw pointers and are !Send; the whole
    // Injector is guarded by a Mutex and only touched from one thread at a
    // time, so Send is sound here.
    unsafe impl Send for Wayland {}

    struct Wayland {
        conn: Connection,
        queue: wayland_client::EventQueue<State>,
        state: State,
        xkb: xkbcommon::xkb::State,
        xkb_keymap: xkbcommon::xkb::Keymap,
    }

    impl Wayland {
        fn open() -> Option<Self> {
            let conn = Connection::connect_to_env().ok()?;
            let (globals, mut queue) = registry_queue_init::<State>(&conn).ok()?;
            let qh = queue.handle();
            let outputs: Vec<WlOutput> = globals
                .contents()
                .clone_list()
                .into_iter()
                .filter(|g| g.interface == "wl_output")
                .filter_map(|g| globals.bind::<WlOutput, _, _>(&qh, 1..=g.version.min(4), ()).ok())
                .collect();
            let state = State {
                manager: globals.bind::<ZwlrVirtualPointerManagerV1, _, _>(&qh, 1..=2, ()).ok(),
                pointer: None,
                vk_manager: globals.bind::<ZwpVirtualKeyboardManagerV1, _, _>(&qh, 1..=1, ()).ok(),
                keyboard: None,
                seat: globals.bind::<WlSeat, _, _>(&qh, 1..=7, ()).ok(),
                outputs,
                extent: (0, 0),
                pos: None,
            };
            let keymap = xkbcommon::xkb::Keymap::new_from_names(
                &xkbcommon::xkb::Context::new(xkbcommon::xkb::CONTEXT_NO_FLAGS),
                &"", &"", &"us", &"", None, xkbcommon::xkb::KEYMAP_COMPILE_NO_FLAGS,
            )?;
            let xkb = xkbcommon::xkb::State::new(&keymap);
            let mut wl = Wayland {
                conn,
                queue,
                state,
                xkb,
                xkb_keymap: keymap,
            };
            // Create virtual pointer (seat is optional in the protocol).
            // Pass the seat explicitly: labwc only routes pointer input from
            // a seat-bound virtual pointer to clients (a seat-less one moves
            // the scan-out cursor but is never delivered).
            if let Some(manager) = wl.state.manager.clone() {
                let pointer = manager.create_virtual_pointer(wl.state.seat.as_ref(), &qh, ());
                wl.state.pointer = Some(pointer);
            }
            // Create virtual keyboard and push the keymap.
            if let (Some(mgr), Some(seat)) = (wl.state.vk_manager.clone(), wl.state.seat.clone()) {
                let keyboard = mgr.create_virtual_keyboard(&seat, &qh, ());
                let mut keymap = wl.xkb_keymap.get_as_string(xkbcommon::xkb::KEYMAP_FORMAT_TEXT_V1).into_bytes();
                // zwp_virtual_keyboard_v1 expects the keymap to include its NUL
                // terminator and `size` to count it.
                keymap.push(0);
                let path = "/tmp/nyx-vk-keymap.xkb";
                std::fs::write(path, &keymap).ok()?;
                let file = std::fs::File::open(path).ok()?;
                keyboard.keymap(xkbcommon::xkb::KEYMAP_FORMAT_TEXT_V1.into(), file.as_fd(), keymap.len() as u32);
                wl.state.keyboard = Some(keyboard);
            }
            tracing::info!(
                pointer = wl.state.pointer.is_some(),
                keyboard = wl.state.keyboard.is_some(),
                "input injection: wayland devices created"
            );
            wl.queue.roundtrip(&mut wl.state).ok()?;
            wl.queue.roundtrip(&mut wl.state).ok()?;
            tracing::info!(
                pointer = wl.state.pointer.is_some(),
                keyboard = wl.state.keyboard.is_some(),
                extent = ?wl.state.extent,
                "input injection: wayland devices ready"
            );
            Some(wl)
        }

        fn flush(&mut self) {
            let _ = self.conn.flush();
        }

        fn mouse_move(&mut self, x: u32, y: u32) {
            let Some(pointer) = self.state.pointer.clone() else { return };
            let (w, h) = match self.state.extent {
                (w, h) if w > 0 && h > 0 => (w as f64, h as f64),
                _ => (1920.0, 1080.0),
            };
            let tx = (x as f64 / 65535.0) * w;
            let ty = (y as f64 / 65535.0) * h;
            let (dx, dy) = match self.state.pos {
                Some((px, py)) => (tx - px, ty - py),
                None => {
                    // First move: shove the cursor far past the top-left so the
                    // compositor clamps it to (0,0), then move to the target.
                    // A roundtrip in between makes sure the compositor has
                    // processed the clamp before the absolute-ish move lands.
                    pointer.motion(now_ms(), -100_000.0, -100_000.0);
                    pointer.frame();
                    self.flush();
                    let _ = self.queue.roundtrip(&mut self.state);
                    (tx, ty)
                }
            };
            tracing::debug!(dx, dy, tx, ty, "wayland pointer motion");
            if dx.abs() < 0.75 && dy.abs() < 0.75 {
                // A zero-length motion is a no-op for the compositor: the
                // cursor never enters a newly mapped surface (and a click or
                // hover at the same spot as last time would be lost). Split
                // the (near-zero) delta into two non-zero motions that still
                // sum to the requested position, producing a real 1px-aware
                // motion event at the target.
                pointer.motion(now_ms(), dx - 1.0, dy - 0.5);
                pointer.motion(now_ms(), 1.0, 0.5);
            } else {
                pointer.motion(now_ms(), dx, dy);
            }
            pointer.frame();
            self.flush();
            self.state.pos = Some((tx, ty));
        }

        fn mouse_button(&mut self, button: u8, down: bool) {
            let Some(pointer) = self.state.pointer.clone() else { return };
            // wl_pointer button codes are evdev: 0x110 left, 0x111 right, 0x112 middle.
            let code = match button {
                0 => 0x110,
                1 => 0x112,
                2 => 0x111,
                _ => return,
            };
            pointer.button(now_ms(), code, if down { ButtonState::Pressed } else { ButtonState::Released });
            pointer.frame();
            self.flush();
        }

        fn mouse_wheel(&mut self, dx: i32, dy: i32) {
            let Some(pointer) = self.state.pointer.clone() else { return };
            pointer.axis_source(AxisSource::Wheel);
            // wl_pointer axis is in surface-space units; 15 per notch is
            // close to a typical desktop scroll step.
            if dy != 0 {
                let v = (dy as f64 / 120.0) * 15.0;
                pointer.axis(now_ms(), Axis::VerticalScroll, v);
            }
            if dx != 0 {
                let v = (dx as f64 / 120.0) * 15.0;
                pointer.axis(now_ms(), Axis::HorizontalScroll, v);
            }
            pointer.frame();
            self.flush();
        }

        /// `code` is a Windows virtual-key code (sent by the viewer). Map it to
        /// a Linux evdev keycode (X11-style keycode = evdev + 8).
        fn key(&mut self, code: u16, down: bool) {
            let Some(keyboard) = self.state.keyboard.clone() else { return };
            let evdev = vk_to_evdev(code);
            if evdev == 0 {
                return;
            }
            keyboard.key(now_ms(), evdev, if down { 1 } else { 0 });
            self.flush();
        }

        /// Type unicode text: look up a key + shift level that produces the
        /// character in the xkb keymap and press that.
        fn text(&mut self, text: &str) {
            for ch in text.chars() {
                let found = find_key_for_char(&self.xkb_keymap, ch);
                if let Some((xkb_keycode, level)) = found {
                    let Some(keyboard) = self.state.keyboard.clone() else { return };
                    // xkbcommon keycodes are evdev + 8; the protocol wants evdev.
                    let evdev = xkb_keycode.saturating_sub(8);
                    // Level 1 = Shift, level 2/3 = AltGr (evdev 100 = right alt).
                    let shift = level & 1 == 1;
                    let altgr = level >= 2;
                    if shift {
                        keyboard.key(now_ms(), 42, 1); // Left Shift
                    }
                    if altgr {
                        keyboard.key(now_ms(), 100, 1); // Right Alt / AltGr
                    }
                    keyboard.key(now_ms(), evdev, 1);
                    keyboard.key(now_ms(), evdev, 0);
                    if altgr {
                        keyboard.key(now_ms(), 100, 0);
                    }
                    if shift {
                        keyboard.key(now_ms(), 42, 0);
                    }
                    self.flush();
                }
            }
        }
    }

    /// Windows VK -> Linux evdev keycode (without the +8 X11 offset).
    fn vk_to_evdev(vk: u16) -> u32 {
        match vk {
            0x08 => 14,  // Backspace
            0x09 => 15,  // Tab
            0x0D => 28,  // Enter
            0x1B => 1,   // Esc
            0x20 => 57,  // Space
            0x21 => 104, // PageUp
            0x22 => 109, // PageDown
            0x23 => 107, // End
            0x24 => 102, // Home
            0x25 => 105, // Left
            0x26 => 103, // Up
            0x27 => 106, // Right
            0x28 => 108, // Down
            0x2D => 110, // Insert
            0x2E => 111, // Delete
            0x70..=0x7B => 59 + (vk - 0x70) as u32, // F1..F12
            _ => 0,
        }
    }

    /// Find the xkb keycode and shift level that produce `ch` in layout 0.
    /// `State::key_get_syms` only returns the symbols for the *current* level
    /// (level 0 on a fresh state), so shifted/AltGr characters are looked up
    /// against the keymap by level instead.
    fn find_key_for_char(
        keymap: &xkbcommon::xkb::Keymap,
        ch: char,
    ) -> Option<(u32, u32)> {
        let sym = xkbcommon::xkb::utf32_to_keysym(ch as u32);
        for kc in 8u32..=255 {
            let keycode = xkbcommon::xkb::Keycode::new(kc);
            for level in 0u32..=3 {
                let syms = keymap.key_get_syms_by_level(keycode, 0, level);
                if syms.first() == Some(&sym) {
                    return Some((kc, level));
                }
            }
        }
        None
    }

    struct X11 {
        conn: x11rb::rust_connection::RustConnection,
        root: u32,
        width: u32,
        height: u32,
    }

    impl X11 {
        fn open() -> Option<Self> {
            use x11rb::connection::Connection;
            let (conn, screen) = x11rb::connect(None).ok()?;
            // XTEST presence check
            {
                use x11rb::protocol::xproto::ConnectionExt as _;
                let ext = conn.query_extension(b"XTEST").ok()?.reply().ok()?;
                if !ext.present {
                    return None;
                }
            }
            let screen = &conn.setup().roots[screen];
            Some(Self {
                root: screen.root,
                width: screen.width_in_pixels as u32,
                height: screen.height_in_pixels as u32,
                conn,
            })
        }
        fn mouse_move(&mut self, x: u32, y: u32) {
            use x11rb::connection::Connection;
            use x11rb::protocol::xtest::ConnectionExt as _;
            let px = (x as u64 * self.width as u64 / 65535) as i16;
            let py = (y as u64 * self.height as u64 / 65535) as i16;
            let _ = self.conn.xtest_fake_input(x11rb::protocol::xproto::MOTION_NOTIFY_EVENT, 0, 0, self.root, px, py, 0);
            let _ = self.conn.flush();
        }
        fn mouse_button(&mut self, button: u8, down: bool) {
            use x11rb::connection::Connection;
            use x11rb::protocol::xtest::ConnectionExt as _;
            use x11rb::protocol::xproto::{BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT};
            let b = match button { 0 => 1u8, 1 => 2, 2 => 3, _ => return };
            let kind = if down { BUTTON_PRESS_EVENT } else { BUTTON_RELEASE_EVENT };
            let _ = self.conn.xtest_fake_input(kind, b, 0, self.root, 0, 0, 0);
            let _ = self.conn.flush();
        }
        fn mouse_wheel(&mut self, dx: i32, dy: i32) {
            use x11rb::connection::Connection;
            use x11rb::protocol::xtest::ConnectionExt as _;
            use x11rb::protocol::xproto::{BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT};
            let vb = if dy > 0 { 4u8 } else if dy < 0 { 5 } else { 0 };
            let vn = (dy.abs() as f64 / 120.0).ceil() as usize;
            for _ in 0..vn.min(20) {
                let _ = self.conn.xtest_fake_input(BUTTON_PRESS_EVENT, vb, 0, self.root, 0, 0, 0);
                let _ = self.conn.xtest_fake_input(BUTTON_RELEASE_EVENT, vb, 0, self.root, 0, 0, 0);
            }
            let hb = if dx > 0 { 7u8 } else if dx < 0 { 6 } else { 0 };
            let hn = (dx.abs() as f64 / 120.0).ceil() as usize;
            for _ in 0..hn.min(20) {
                let _ = self.conn.xtest_fake_input(BUTTON_PRESS_EVENT, hb, 0, self.root, 0, 0, 0);
                let _ = self.conn.xtest_fake_input(BUTTON_RELEASE_EVENT, hb, 0, self.root, 0, 0, 0);
            }
            let _ = self.conn.flush();
        }
        fn key(&mut self, code: u16, down: bool) {
            use x11rb::connection::Connection;
            use x11rb::protocol::xtest::ConnectionExt as _;
            use x11rb::protocol::xproto::{KEY_PRESS_EVENT, KEY_RELEASE_EVENT};
            let evdev = vk_to_evdev(code);
            if evdev == 0 {
                return;
            }
            // X11 keycodes are evdev + 8.
            let kc = (evdev + 8) as u8;
            let kind = if down { KEY_PRESS_EVENT } else { KEY_RELEASE_EVENT };
            let _ = self.conn.xtest_fake_input(kind, kc, 0, self.root, 0, 0, 0);
            let _ = self.conn.flush();
        }
        fn text(&mut self, text: &str) {
            // US layout: map characters to X keycodes (evdev + 8) + shift flag.
            use x11rb::connection::Connection;
            use x11rb::protocol::xtest::ConnectionExt as _;
            use x11rb::protocol::xproto::{KEY_PRESS_EVENT, KEY_RELEASE_EVENT};
            const SHIFT: u8 = 50; // evdev 42 (left shift)
            for ch in text.chars() {
                let (kc, shift) = match ch {
                    'a'..='z' => (ch as u8 - b'a' + 38, false),
                    'A'..='Z' => (ch as u8 - b'A' + 38, true),
                    '1'..='9' => (ch as u8 - b'1' + 10, false),
                    '0' => (19, false),
                    ' ' => (65, false),
                    '-' => (20, false),
                    '_' => (20, true),
                    '=' => (21, false),
                    '+' => (21, true),
                    '[' => (34, false),
                    '{' => (34, true),
                    ']' => (35, false),
                    '}' => (35, true),
                    '\\' => (51, false),
                    '|' => (51, true),
                    ';' => (47, false),
                    ':' => (47, true),
                    '\'' => (48, false),
                    '"' => (48, true),
                    '`' => (49, false),
                    '~' => (49, true),
                    ',' => (59, false),
                    '<' => (59, true),
                    '.' => (60, false),
                    '>' => (60, true),
                    '/' => (61, false),
                    '?' => (61, true),
                    '!' => (10, true),
                    '@' => (11, true),
                    '#' => (12, true),
                    '$' => (13, true),
                    '%' => (14, true),
                    '^' => (15, true),
                    '&' => (16, true),
                    '*' => (17, true),
                    '(' => (18, true),
                    ')' => (19, true),
                    '\n' => (36, false), // evdev 28 Enter
                    '\t' => (23, false), // evdev 15 Tab
                    _ => continue,
                };
                if shift {
                    let _ = self.conn.xtest_fake_input(KEY_PRESS_EVENT, SHIFT, 0, self.root, 0, 0, 0);
                }
                let _ = self.conn.xtest_fake_input(KEY_PRESS_EVENT, kc, 0, self.root, 0, 0, 0);
                let _ = self.conn.xtest_fake_input(KEY_RELEASE_EVENT, kc, 0, self.root, 0, 0, 0);
                if shift {
                    let _ = self.conn.xtest_fake_input(KEY_RELEASE_EVENT, SHIFT, 0, self.root, 0, 0, 0);
                }
            }
            let _ = self.conn.flush();
        }
    }

    /// XTEST events only reach XWayland/plain-X11 clients, while wlroots
    /// virtual devices reach Wayland-native clients. On a Wayland session with
    /// XWayland (`DISPLAY` set) labwc does not forward the virtual pointer's
    /// clicks/keys to XWayland surfaces, so both are driven together: each
    /// event can only be seen by its own kind of client.
    struct Injector {
        wayland: Option<Wayland>,
        x11: Option<X11>,
    }

    static INJECTOR: OnceLock<Mutex<Injector>> = OnceLock::new();

    fn get() -> &'static Mutex<Injector> {
        INJECTOR.get_or_init(|| {
            let wayland = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                match Wayland::open() {
                    Some(w) => {
                        tracing::info!("input injection: wayland (wlr virtual pointer/keyboard)");
                        Some(w)
                    }
                    None => {
                        tracing::warn!("input injection: wayland backend unavailable");
                        None
                    }
                }
            } else {
                None
            };
            let x11 = if wayland.is_none() || std::env::var_os("DISPLAY").is_some() {
                if std::env::var_os("DISPLAY").is_some() {
                    match X11::open() {
                        Some(x) => {
                            tracing::info!("input injection: X11 (XTEST){}", if wayland.is_some() { " alongside wayland (XWayland)" } else { "" });
                            Some(x)
                        }
                        None => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if wayland.is_none() && x11.is_none() {
                tracing::warn!("input injection: no WAYLAND_DISPLAY or DISPLAY set");
            }
            Mutex::new(Injector { wayland, x11 })
        })
    }

    pub fn mouse_move(x: u32, y: u32) {
        if let Ok(mut g) = get().lock() {
            if let Some(w) = &mut g.wayland {
                w.mouse_move(x, y);
            }
            if let Some(x11) = &mut g.x11 {
                x11.mouse_move(x, y);
            }
        }
    }
    pub fn mouse_button(button: u8, down: bool) {
        if let Ok(mut g) = get().lock() {
            if let Some(w) = &mut g.wayland {
                w.mouse_button(button, down);
            }
            if let Some(x11) = &mut g.x11 {
                x11.mouse_button(button, down);
            }
        }
    }
    pub fn mouse_wheel(dx: i32, dy: i32) {
        if let Ok(mut g) = get().lock() {
            if let Some(w) = &mut g.wayland {
                w.mouse_wheel(dx, dy);
            }
            if let Some(x11) = &mut g.x11 {
                x11.mouse_wheel(dx, dy);
            }
        }
    }
    pub fn key(code: u16, down: bool) {
        if let Ok(mut g) = get().lock() {
            if let Some(w) = &mut g.wayland {
                w.key(code, down);
            }
            if let Some(x11) = &mut g.x11 {
                x11.key(code, down);
            }
        }
    }
    pub fn text(text: &str) {
        if let Ok(mut g) = get().lock() {
            if let Some(w) = &mut g.wayland {
                w.text(text);
            }
            if let Some(x11) = &mut g.x11 {
                x11.text(text);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub fn mouse_move(_x: u32, _y: u32) {}
    pub fn mouse_button(_b: u8, _d: bool) {}
    pub fn mouse_wheel(_dx: i32, _dy: i32) {}
    pub fn key(_c: u16, _d: bool) {}
    pub fn text(_t: &str) {}
}

pub use imp::{key, mouse_button, mouse_move, mouse_wheel, text};
