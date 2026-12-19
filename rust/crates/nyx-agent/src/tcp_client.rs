use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nyx_protocol::nyx;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{hello_value, nyx_for, route_incoming, Event, NoiseIdentity, Runtime};

const KIND_TEXT: u8 = 0;
const KIND_BINARY: u8 = 1;
const KIND_PING: u8 = 2;
const KIND_PONG: u8 = 3;
const KIND_CLOSE: u8 = 4;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) fn spawn(
    rt: Arc<Runtime>,
    server: String,
    identity: Arc<NoiseIdentity>,
    epoch: u64,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tracing::debug!(server = %server, "tcp link connecting");
        match connect(&server, &identity).await {
            Ok((writer_half, reader_half, transport)) => {
                run_session(rt.clone(), writer_half, reader_half, transport, epoch).await;
            }
            Err(error) => {
                tracing::debug!(server = %server, error = %error, "tcp link failed");
            }
        }
        rt.connected.store(false, Ordering::SeqCst);
        if rt.epoch.load(Ordering::SeqCst) == epoch {
            let _ = rt.events.send(Event::Down);
        }
    })
}

type Cipher = Arc<Mutex<nyx_noise::Transport>>;

async fn connect(
    server: &str,
    identity: &NoiseIdentity,
) -> Result<
    (
        tokio::net::tcp::OwnedWriteHalf,
        tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
        Cipher,
    ),
    String,
> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(server))
        .await
        .map_err(|_| format!("connect timeout {server}"))?
        .map_err(|error| format!("connect {server}: {error}"))?;
    stream
        .set_nodelay(true)
        .map_err(|error| error.to_string())?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = tokio::io::BufReader::new(read_half);

    let prologue = nyx_noise::prologue(&identity.campaign);
    let mut initiator = nyx_noise::Initiator::new(&identity.pinned, &identity.keys, &prologue)
        .map_err(|error| error.to_string())?;
    let first = initiator.write(&[]).map_err(|error| error.to_string())?;
    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        nyx_noise::write_frame(&mut write_half, &first),
    )
    .await
    .map_err(|_| "handshake timeout".to_string())?
    .map_err(|error| error.to_string())?;
    let second = tokio::time::timeout(HANDSHAKE_TIMEOUT, nyx_noise::read_frame(&mut reader))
        .await
        .map_err(|_| "handshake timeout".to_string())?
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "server closed during handshake".to_string())?;
    initiator
        .read(&second)
        .map_err(|error| format!("handshake: {error}"))?;
    let third = initiator.write(&[]).map_err(|error| error.to_string())?;
    nyx_noise::write_frame(&mut write_half, &third)
        .await
        .map_err(|error| error.to_string())?;
    if !initiator.is_finished() {
        return Err("handshake did not finish".to_string());
    }
    let transport = initiator
        .into_transport()
        .map_err(|error| error.to_string())?;
    Ok((write_half, reader, Arc::new(Mutex::new(transport))))
}

async fn run_session(
    rt: Arc<Runtime>,
    mut write_half: tokio::net::tcp::OwnedWriteHalf,
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    cipher: Cipher,
    epoch: u64,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    *rt.out.lock().expect("out mutex") = Some(tx);
    rt.connected.store(true, Ordering::SeqCst);

    let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<(u8, Vec<u8>)>();

    let writer_cipher = cipher.clone();
    let writer = tokio::spawn(async move {
        while let Some(payload) = write_rx.recv().await {
            let sealed = {
                let mut cipher = writer_cipher.lock().expect("noise cipher");
                match cipher.encrypt(&payload) {
                    Ok(sealed) => sealed,
                    Err(_) => break,
                }
            };
            if nyx_noise::write_frame(&mut write_half, &sealed)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = write_half.shutdown().await;
    });

    let reader_cipher = cipher.clone();
    let reader = tokio::spawn(async move {
        let mut reader = reader;
        loop {
            let sealed = match nyx_noise::read_frame(&mut reader).await {
                Ok(Some(sealed)) => sealed,
                _ => break,
            };
            let plain = {
                let mut cipher = reader_cipher.lock().expect("noise cipher");
                match cipher.decrypt(&sealed) {
                    Ok(plain) => plain,
                    Err(_) => break,
                }
            };
            let Some((&kind, body)) = plain.split_first() else {
                continue;
            };
            if in_tx.send((kind, body.to_vec())).is_err() {
                break;
            }
        }
    });

    let binary = nyx_for(&rt);
    let hello = hello_value(&rt);
    let hello_payload = if binary {
        let mut out = Vec::new();
        out.push(KIND_BINARY);
        out.extend_from_slice(&nyx::Packet::from_value(&hello).encode());
        out
    } else {
        let mut out = Vec::new();
        out.push(KIND_TEXT);
        out.extend_from_slice(hello.to_string().as_bytes());
        out
    };
    if write_tx.send(hello_payload).is_err() {
        rt.connected.store(false, Ordering::SeqCst);
        if rt.epoch.load(Ordering::SeqCst) == epoch {
            let _ = rt.events.send(Event::Down);
        }
        return;
    }
    tracing::debug!("tcp link connected, hello sent");
    if rt.epoch.load(Ordering::SeqCst) == epoch {
        let _ = rt.events.send(Event::Up);
    }

    loop {
        tokio::select! {
            outgoing = rx.recv() => {
                match outgoing {
                    Some(value) => {
                        let mut out = Vec::new();
                        if binary {
                            out.push(KIND_BINARY);
                            out.extend_from_slice(&nyx::Packet::from_value(&value).encode());
                        } else {
                            out.push(KIND_TEXT);
                            out.extend_from_slice(value.to_string().as_bytes());
                        }
                        if write_tx.send(out).is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = in_rx.recv() => {
                let Some((kind, body)) = incoming else { break };
                match kind {
                    KIND_TEXT => {
                        if let Ok(value) = serde_json::from_slice::<Value>(&body) {
                            route_incoming(&rt, &value);
                        }
                    }
                    KIND_BINARY => {
                        if let Ok(packets) = nyx::decode_bundle(&body) {
                            for value in packets.iter().filter_map(nyx::Packet::to_value) {
                                route_incoming(&rt, &value);
                            }
                        }
                    }
                    KIND_PING => {
                        let _ = write_tx.send(vec![KIND_PONG]);
                    }
                    KIND_PONG => {}
                    KIND_CLOSE => break,
                    _ => {}
                }
            }
        }
    }

    drop(write_tx);
    drop(rx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    reader.abort();
    rt.connected.store(false, Ordering::SeqCst);
    *rt.out.lock().expect("out mutex") = None;
    if rt.epoch.load(Ordering::SeqCst) == epoch {
        let _ = rt.events.send(Event::Down);
    }
}

#[allow(dead_code)]
fn _assert_async<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(_w: W, _r: R) {}
