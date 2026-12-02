//! Agent-side TCP port forwarding.
//!
//! A forward is opened by the server with `fwd-open`; this module dials the
//! fixed target, reports `fwd-opened`, and carries the target socket's bytes
//! back over `fwd-data`/`fwd-ack`/`fwd-close`. Stream frames go straight to the
//! transport (`rt.out`), never through the result outbox: they must stay
//! ordered and lossless.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use c2_protocol::{b64_encode, msg};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::Runtime;

/// Raw bytes per `fwd-data` frame.
const CHUNK: usize = 16 * 1024;
/// Bytes a stream may carry ahead of the server's acks.
const WINDOW_BYTES: usize = 1024 * 1024;
/// Frames buffered for the target before the stream is dropped.
const WRITER_QUEUE: usize = 64;
/// How long a target dial may take before the stream fails.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the target readers re-check for a stream close.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Sending window backed by credits from the server's `fwd-ack`.
struct Window {
    available: AtomicUsize,
    limit: usize,
    notify: tokio::sync::Notify,
}

impl Window {
    fn new(bytes: usize) -> Self {
        Self {
            available: AtomicUsize::new(bytes),
            limit: bytes,
            notify: tokio::sync::Notify::new(),
        }
    }

    /// Waits until `n` bytes of window are free, then spends them.
    async fn take(&self, n: usize) {
        loop {
            let available = self.available.load(Ordering::SeqCst);
            if available >= n {
                if self
                    .available
                    .compare_exchange(
                        available,
                        available - n,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            self.notify.notified().await;
        }
    }

    /// Credits `n` bytes, never growing past the window size.
    fn give(&self, n: usize) {
        let mut available = self.available.load(Ordering::SeqCst);
        loop {
            let next = available.saturating_add(n).min(self.limit);
            match self.available.compare_exchange(
                available,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.notify.notify_one();
                    return;
                }
                Err(current) => available = current,
            }
        }
    }

    #[cfg(test)]
    fn available(&self) -> usize {
        self.available.load(Ordering::SeqCst)
    }
}

/// One live forward stream: the queue feeding the target socket, the send
/// window, and the flag every task watches to stop.
pub(crate) struct ForwardStream {
    writer: mpsc::Sender<Vec<u8>>,
    window: Arc<Window>,
    closed: Arc<AtomicBool>,
}

/// Sends a forward frame straight to the active transport. Returns false when
/// no transport is attached, which tears the stream down.
fn send_frame(rt: &Runtime, frame: Value) -> bool {
    match rt.out.lock().expect("out mutex").clone() {
        Some(tx) => tx.send(frame).is_ok(),
        None => false,
    }
}

/// Removes a stream exactly once. The winner tells the server the stream is
/// over; a stream already removed by `close` does not echo the frame.
async fn finish(rt: &Runtime, id: u64) -> bool {
    let Some(entry) = rt.forwards.lock().await.remove(&id) else {
        return false;
    };
    entry.closed.store(true, Ordering::SeqCst);
    send_frame(rt, json!({ "type": msg::FWD_CLOSE, "id": id }));
    true
}

/// Fails a stream that never reached its target.
async fn fail(rt: &Runtime, id: u64, error: String) {
    let Some(entry) = rt.forwards.lock().await.remove(&id) else {
        return;
    };
    entry.closed.store(true, Ordering::SeqCst);
    tracing::debug!(stream = id, error = %error, "forward target failed");
    send_frame(
        rt,
        json!({ "type": msg::FWD_ERROR, "id": id, "error": error }),
    );
}

/// Starts one forward. The registry entry is inserted before the first await
/// that can race a `fwd-data`: the caller runs on the event loop, so data for
/// this id is queued by the reader task while the target dials.
pub(crate) async fn open(rt: &Arc<Runtime>, id: u64, host: String, port: u16) {
    let (writer, writer_rx) = mpsc::channel::<Vec<u8>>(WRITER_QUEUE);
    let window = Arc::new(Window::new(WINDOW_BYTES));
    let closed = Arc::new(AtomicBool::new(false));
    rt.forwards.lock().await.insert(
        id,
        ForwardStream {
            writer,
            window: window.clone(),
            closed: closed.clone(),
        },
    );

    let rt = rt.clone();
    tokio::spawn(async move {
        let connected = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((host.as_str(), port)),
        )
        .await;
        let stream = match connected {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                fail(&rt, id, error.to_string()).await;
                return;
            }
            Err(_) => {
                fail(&rt, id, "connect-timeout".to_string()).await;
                return;
            }
        };
        // The client may have gone away while the dial was in flight.
        if closed.load(Ordering::SeqCst) {
            return;
        }
        if !send_frame(&rt, json!({ "type": msg::FWD_OPENED, "id": id })) {
            finish(&rt, id).await;
            return;
        }
        let (read_half, write_half) = stream.into_split();
        tokio::spawn(write_target(
            rt.clone(),
            id,
            write_half,
            writer_rx,
            closed.clone(),
        ));
        read_target(rt.clone(), id, read_half, window, closed).await;
    });
}

/// Waits for window credit, waking periodically so a close cannot strand the
/// task on a stream that will never be acked.
async fn take_credit(window: &Window, n: usize, closed: &AtomicBool) -> bool {
    loop {
        if closed.load(Ordering::SeqCst) {
            return false;
        }
        tokio::select! {
            _ = window.take(n) => return true,
            _ = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

/// target -> server: read a chunk, wait for credit, emit `fwd-data`.
async fn read_target(
    rt: Arc<Runtime>,
    id: u64,
    mut reader: OwnedReadHalf,
    window: Arc<Window>,
    closed: Arc<AtomicBool>,
) {
    let mut buffer = vec![0u8; CHUNK];
    loop {
        if closed.load(Ordering::SeqCst) {
            return;
        }
        let read = tokio::select! {
            _ = tokio::time::sleep(POLL_INTERVAL) => continue,
            result = reader.read(&mut buffer) => result,
        };
        match read {
            Ok(0) => break,
            Ok(n) => {
                if !take_credit(&window, n, &closed).await {
                    return;
                }
                let frame = json!({
                    "type": msg::FWD_DATA,
                    "id": id,
                    "data": b64_encode(&buffer[..n]),
                });
                if !send_frame(&rt, frame) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    finish(&rt, id).await;
}

/// server -> target: write queued chunks, then credit the server's window.
async fn write_target(
    rt: Arc<Runtime>,
    id: u64,
    mut writer: OwnedWriteHalf,
    mut rx: mpsc::Receiver<Vec<u8>>,
    closed: Arc<AtomicBool>,
) {
    while let Some(bytes) = rx.recv().await {
        if closed.load(Ordering::SeqCst) {
            break;
        }
        if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
            break;
        }
        let frame = json!({
            "type": msg::FWD_ACK,
            "id": id,
            "n": bytes.len() as u64,
        });
        if !send_frame(&rt, frame) {
            break;
        }
    }
    let _ = writer.shutdown().await;
    finish(&rt, id).await;
}

/// Queues bytes from the server for the target. A full queue drops the stream
/// rather than growing without bound.
pub(crate) async fn write(rt: &Arc<Runtime>, id: u64, data: Vec<u8>) {
    let full = {
        let forwards = rt.forwards.lock().await;
        let Some(entry) = forwards.get(&id) else {
            tracing::debug!(stream = id, "fwd-data for an unknown stream");
            return;
        };
        if entry.closed.load(Ordering::SeqCst) {
            return;
        }
        entry.writer.try_send(data).is_err()
    };
    if full {
        tracing::debug!(stream = id, "forward queue full, closing the stream");
        // Tell the server the stream is over; a silent local drop would leave
        // the client socket registered and its upload window exhausted.
        finish(rt, id).await;
    }
}

/// Credits the send window with the bytes the server delivered.
pub(crate) async fn ack(rt: &Runtime, id: u64, n: u64) {
    let forwards = rt.forwards.lock().await;
    if let Some(entry) = forwards.get(&id) {
        entry.window.give(n as usize);
    }
}

/// Closes one stream. Dropping the sender ends the writer task, which shuts
/// the target socket down.
pub(crate) async fn close(rt: &Arc<Runtime>, id: u64) {
    if let Some(entry) = rt.forwards.lock().await.remove(&id) {
        entry.closed.store(true, Ordering::SeqCst);
        tracing::debug!(stream = id, "forward stream closed");
    }
}

/// Closes every stream (the transport is leaving ws).
pub(crate) async fn close_all(rt: &Arc<Runtime>) {
    let mut forwards = rt.forwards.lock().await;
    let ids: Vec<u64> = forwards.keys().copied().collect();
    for id in ids {
        if let Some(entry) = forwards.remove(&id) {
            entry.closed.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Event, Runtime};
    use c2_protocol::{b64_decode, msg};
    use serde_json::{json, Value};
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    fn test_runtime() -> (Arc<Runtime>, mpsc::UnboundedReceiver<Value>) {
        let (events, _events_rx) = mpsc::unbounded_channel::<Event>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Value>();
        let send: crate::outbox::SendFn = Arc::new(|_| Box::pin(async { Ok(()) }));
        let outbox = crate::outbox::Outbox::spawn(send, Duration::from_millis(5));
        let runtime = Runtime {
            token: String::new(),
            agent_id: "a1".to_string(),
            hello: Mutex::new(json!({})),
            events,
            out: Arc::new(Mutex::new(Some(out_tx))),
            connected: Arc::new(AtomicBool::new(true)),
            ws_pending: Arc::new(AtomicBool::new(false)),
            poll_cancel: Arc::new(AtomicBool::new(false)),
            epoch: Arc::new(AtomicU64::new(0)),
            batch: tokio::sync::Mutex::new(crate::shell_batch::BatchShell::new()),
            pty: tokio::sync::Mutex::new(None),
            outbox,
            download_cap: Arc::new(AtomicUsize::new(usize::MAX)),
            seen_messages: Mutex::new(HashSet::new()),
            state_path: std::env::temp_dir().join("c2-agent-forward-test.state"),
            key_path: std::env::temp_dir().join("c2-agent-forward-test.key"),
            beacons: Mutex::new(Vec::new()),
            node_plans: Mutex::new(Vec::new()),
            current_node: Mutex::new(String::new()),
            mesh_credential: Mutex::new(None),
            forwards: tokio::sync::Mutex::new(HashMap::new()),
        };
        (Arc::new(runtime), out_rx)
    }

    async fn next_frame(rx: &mut mpsc::UnboundedReceiver<Value>) -> Value {
        timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for an agent frame")
            .expect("agent out channel closed")
    }

    async fn frame_matching(rx: &mut mpsc::UnboundedReceiver<Value>, kind: &str) -> Value {
        loop {
            let frame = next_frame(rx).await;
            if frame.get("type").and_then(Value::as_str) == Some(kind) {
                return frame;
            }
        }
    }

    /// An echo service on `127.0.0.1:0`, standing in for the remote service.
    async fn echo_server() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("echo bind");
        let port = listener.local_addr().expect("echo addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.into_split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        (port, accepted, handle)
    }

    async fn wait_accepted(accepted: &AtomicUsize) {
        for _ in 0..200 {
            if accepted.load(Ordering::SeqCst) > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the forward never dialed the target");
    }

    #[tokio::test]
    async fn open_connects_and_emits_fwd_opened() {
        let (rt, mut out) = test_runtime();
        let (port, accepted, _echo) = echo_server().await;

        open(&rt, 1, "127.0.0.1".to_string(), port).await;

        let opened = frame_matching(&mut out, msg::FWD_OPENED).await;
        assert_eq!(opened["id"].as_u64(), Some(1));
        wait_accepted(&accepted).await;
    }

    #[tokio::test]
    async fn data_round_trips_and_is_acked() {
        let (rt, mut out) = test_runtime();
        let (port, _accepted, _echo) = echo_server().await;

        open(&rt, 1, "127.0.0.1".to_string(), port).await;
        let _opened = frame_matching(&mut out, msg::FWD_OPENED).await;

        write(&rt, 1, b"merhaba".to_vec()).await;

        // The writer acks what it delivered to the target; the echo response
        // comes back as fwd-data. Either can land first.
        let mut ack_frame = None;
        let mut data = None;
        for _ in 0..2 {
            let frame = next_frame(&mut out).await;
            match frame.get("type").and_then(Value::as_str) {
                Some(msg::FWD_ACK) => ack_frame = Some(frame),
                Some(msg::FWD_DATA) => data = Some(frame),
                _ => {}
            }
        }
        let ack_frame = ack_frame.expect("no fwd-ack after writing to the target");
        assert_eq!(ack_frame["id"].as_u64(), Some(1));
        assert_eq!(ack_frame["n"].as_u64(), Some(7));

        let data = data.expect("the echo never came back as fwd-data");
        assert_eq!(data["id"].as_u64(), Some(1));
        let echoed = b64_decode(data["data"].as_str().expect("data")).expect("base64");
        assert_eq!(echoed, b"merhaba");

        // Reading the echo spent window credits; the server's ack restores them.
        let spent = {
            let forwards = rt.forwards.lock().await;
            forwards.get(&1).expect("stream").window.available()
        };
        assert_eq!(spent, WINDOW_BYTES - 7);
        ack(&rt, 1, 7).await;
        let restored = {
            let forwards = rt.forwards.lock().await;
            forwards.get(&1).expect("stream").window.available()
        };
        assert_eq!(restored, WINDOW_BYTES);
    }

    #[tokio::test]
    async fn a_full_queue_closes_the_stream_and_tells_the_server() {
        let (rt, mut out) = test_runtime();
        // Room for one frame and no consumer: the second write finds it full.
        let (writer, _rx) = mpsc::channel::<Vec<u8>>(1);
        rt.forwards.lock().await.insert(
            7,
            ForwardStream {
                writer,
                window: Arc::new(Window::new(WINDOW_BYTES)),
                closed: Arc::new(AtomicBool::new(false)),
            },
        );

        write(&rt, 7, b"one".to_vec()).await;
        write(&rt, 7, b"two".to_vec()).await;

        let frame = timeout(Duration::from_secs(2), out.recv())
            .await
            .expect("close frame timed out")
            .expect("out channel");
        assert_eq!(frame["type"], msg::FWD_CLOSE);
        assert_eq!(frame["id"].as_u64(), Some(7));
        assert!(rt.forwards.lock().await.get(&7).is_none());
    }

    #[tokio::test]
    async fn unreachable_target_emits_fwd_error() {
        let (rt, mut out) = test_runtime();
        // Bind then release a port so nothing listens on it.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);

        open(&rt, 7, "127.0.0.1".to_string(), port).await;

        let error = frame_matching(&mut out, msg::FWD_ERROR).await;
        assert_eq!(error["id"].as_u64(), Some(7));
        assert!(
            error["error"].as_str().is_some_and(|text| !text.is_empty()),
            "fwd-error carried no message"
        );
        for _ in 0..100 {
            if rt.forwards.lock().await.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the failed stream was left in the registry");
    }

    #[tokio::test]
    async fn close_removes_the_stream() {
        let (rt, mut out) = test_runtime();
        let (port, _accepted, _echo) = echo_server().await;

        open(&rt, 3, "127.0.0.1".to_string(), port).await;
        let _opened = frame_matching(&mut out, msg::FWD_OPENED).await;
        close(&rt, 3).await;
        assert!(rt.forwards.lock().await.get(&3).is_none());
    }
}
