use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::link::{Frame, LinkSink, LinkStream};
use crate::AppState;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

const KIND_TEXT: u8 = 0;
const KIND_BINARY: u8 = 1;
const KIND_PING: u8 = 2;
const KIND_PONG: u8 = 3;
const KIND_CLOSE: u8 = 4;

type Cipher = Arc<Mutex<nyx_noise::Transport>>;

pub async fn start(
    state: Arc<AppState>,
    bind: &str,
    port: u16,
    explicit: bool,
) -> std::io::Result<u16> {
    let listener = match TcpListener::bind((bind, port)).await {
        Ok(listener) => listener,
        Err(_) if !explicit && port != 0 => TcpListener::bind((bind, 0)).await?,
        Err(error) => return Err(error),
    };
    let local = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let allowed = match state.access.lock() {
                Ok(policy) => policy.network_allows_addr(peer),
                Err(_) => false,
            };
            if !allowed {
                tracing::warn!(ip = %peer.ip(), "tcp link refused by firewall");
                continue;
            }
            let state = state.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(&state, stream)).await {
                    Ok(Ok((sink, source))) => {
                        let origin = peer.ip().to_string();
                        crate::link::serve(
                            state,
                            sink,
                            source,
                            nyx_registry::Transport::Tcp,
                            origin,
                        )
                        .await;
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(ip = %peer.ip(), error = %error, "tcp handshake failed")
                    }
                    Err(_) => tracing::warn!(ip = %peer.ip(), "tcp handshake timed out"),
                }
            });
        }
    });
    Ok(local.port())
}

async fn handshake(
    state: &Arc<AppState>,
    stream: TcpStream,
) -> Result<(TcpSink, TcpSource), String> {
    stream
        .set_nodelay(true)
        .map_err(|error| error.to_string())?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = tokio::io::BufReader::new(read_half);

    let mut responder = nyx_noise::Responder::new(&state.noise_keys, &state.prologue)
        .map_err(|error| format!("handshake init: {error}"))?;
    let first = nyx_noise::read_frame(&mut reader)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "closed during handshake".to_string())?;
    responder
        .read(&first)
        .map_err(|error| format!("handshake message 1: {error}"))?;
    let second = responder
        .write(&[])
        .map_err(|error| format!("handshake message 2: {error}"))?;
    nyx_noise::write_frame(&mut write_half, &second)
        .await
        .map_err(|error| error.to_string())?;
    let third = nyx_noise::read_frame(&mut reader)
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "closed during handshake".to_string())?;
    responder
        .read(&third)
        .map_err(|error| format!("handshake message 3: {error}"))?;
    if !responder.is_finished() {
        return Err("handshake did not finish".to_string());
    }
    let transport = responder
        .into_transport()
        .map_err(|error| error.to_string())?;
    let cipher: Cipher = Arc::new(Mutex::new(transport));

    let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, in_rx) = mpsc::unbounded_channel::<Frame>();

    tokio::spawn(write_loop(write_half, out_rx, cipher.clone()));
    tokio::spawn(read_loop(reader, in_tx, cipher));

    Ok((TcpSink { tx: out_tx }, TcpSource { rx: in_rx }))
}

pub struct TcpSink {
    tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl LinkSink for TcpSink {
    async fn send(&mut self, frame: Frame) -> std::io::Result<()> {
        let payload = match frame {
            Frame::Text(text) => {
                let mut out = Vec::with_capacity(text.len() + 1);
                out.push(KIND_TEXT);
                out.extend_from_slice(text.as_bytes());
                out
            }
            Frame::Binary(data) => {
                let mut out = Vec::with_capacity(data.len() + 1);
                out.push(KIND_BINARY);
                out.extend_from_slice(&data);
                out
            }
            Frame::Ping => vec![KIND_PING],
            Frame::Pong => vec![KIND_PONG],
            Frame::Close => vec![KIND_CLOSE],
        };
        self.tx
            .send(payload)
            .map_err(|_| std::io::Error::other("tcp writer closed"))
    }
}

pub struct TcpSource {
    rx: mpsc::UnboundedReceiver<Frame>,
}

impl LinkStream for TcpSource {
    async fn recv(&mut self) -> std::io::Result<Option<Frame>> {
        Ok(self.rx.recv().await)
    }
}

async fn write_loop<W: AsyncWrite + Unpin + Send + 'static>(
    mut writer: W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    cipher: Cipher,
) {
    while let Some(payload) = rx.recv().await {
        let sealed = {
            let mut cipher = cipher.lock().expect("noise cipher");
            match cipher.encrypt(&payload) {
                Ok(sealed) => sealed,
                Err(_) => break,
            }
        };
        if nyx_noise::write_frame(&mut writer, &sealed).await.is_err() {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

async fn read_loop<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    tx: mpsc::UnboundedSender<Frame>,
    cipher: Cipher,
) {
    loop {
        let sealed = match nyx_noise::read_frame(&mut reader).await {
            Ok(Some(sealed)) => sealed,
            _ => break,
        };
        let plain = {
            let mut cipher = cipher.lock().expect("noise cipher");
            match cipher.decrypt(&sealed) {
                Ok(plain) => plain,
                Err(_) => break,
            }
        };
        let Some((&kind, body)) = plain.split_first() else {
            continue;
        };
        let frame = match kind {
            KIND_TEXT => match String::from_utf8(body.to_vec()) {
                Ok(text) => Frame::Text(text),
                Err(_) => continue,
            },
            KIND_BINARY => Frame::Binary(body.to_vec()),
            KIND_PING => Frame::Ping,
            KIND_PONG => Frame::Pong,
            KIND_CLOSE => {
                let _ = tx.send(Frame::Close);
                break;
            }
            _ => continue,
        };
        if tx.send(frame).is_err() {
            break;
        }
    }
}
