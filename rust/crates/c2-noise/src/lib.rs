//! Noise XK between the agent (initiator) and the server (responder).
//!
//! The server's static public key is pinned in the agent, so a rogue server
//! cannot answer a handshake. The agent's static key is transmitted inside
//! the handshake and the server checks it against its identity table. All
//! authentication is done by the DH operations of the pattern: there is no
//! separate nonce or signature challenge, and the fresh ephemeral keys give
//! replay resistance and forward secrecy.
//!
//! Every message on the wire is one length-prefixed frame (u32 BE).

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PATTERN: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2s";
pub const PROTOCOL_VERSION: u8 = 1;
pub const KEY_LEN: usize = 32;
/// Largest frame we accept from the peer.
pub const MAX_FRAME: usize = 64 * 1024;
/// Both sides rekey their cipher states every this many messages.
pub const REKEY_AFTER: u64 = 1024;

#[derive(Debug)]
pub enum NoiseError {
    /// The peer speaks a different version, campaign or pattern.
    Prologue,
    /// A handshake or transport message failed to authenticate.
    Rejected(&'static str),
    Io(String),
    Key(String),
}

impl fmt::Display for NoiseError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prologue => write!(out, "prologue mismatch"),
            Self::Rejected(reason) => write!(out, "noise rejected: {reason}"),
            Self::Io(reason) => write!(out, "noise io: {reason}"),
            Self::Key(reason) => write!(out, "noise key: {reason}"),
        }
    }
}

impl std::error::Error for NoiseError {}

impl From<io::Error> for NoiseError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<snow::Error> for NoiseError {
    fn from(_error: snow::Error) -> Self {
        // snow's error text is not helpful to an attacker and can include
        // state details; keep it out of logs and the wire.
        Self::Rejected("handshake")
    }
}

/// Compares secrets without an early exit.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Version + campaign id. Both sides derive it from configuration, so a
/// build pointed at another campaign cannot complete the handshake.
pub fn prologue(campaign: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + campaign.len());
    out.extend_from_slice(b"c2-noise");
    out.push(PROTOCOL_VERSION);
    out.extend_from_slice(campaign.trim().as_bytes());
    out
}

#[derive(Clone)]
pub struct StaticKeys {
    pub private: [u8; KEY_LEN],
    pub public: [u8; KEY_LEN],
}

impl StaticKeys {
    pub fn generate() -> Result<Self, NoiseError> {
        let params = PATTERN
            .parse()
            .map_err(|_| NoiseError::Key("pattern".to_string()))?;
        let keypair = Builder::new(params)
            .generate_keypair()
            .map_err(|_| NoiseError::Key("generate".to_string()))?;
        let private: [u8; KEY_LEN] = keypair
            .private
            .as_slice()
            .try_into()
            .map_err(|_| NoiseError::Key("private length".to_string()))?;
        let public: [u8; KEY_LEN] = keypair
            .public
            .as_slice()
            .try_into()
            .map_err(|_| NoiseError::Key("public length".to_string()))?;
        Ok(Self { private, public })
    }

    pub fn public_hex(&self) -> String {
        hex(&self.public)
    }

    pub fn from_hex(private_hex: &str, public_hex: &str) -> Result<Self, NoiseError> {
        Ok(Self {
            private: unhex(private_hex)?,
            public: unhex(public_hex)?,
        })
    }
}

impl fmt::Debug for StaticKeys {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never let a private key into a log line.
        write!(out, "StaticKeys(pub={})", self.public_hex())
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub fn unhex(text: &str) -> Result<[u8; KEY_LEN], NoiseError> {
    let text = text.trim();
    if text.len() != KEY_LEN * 2 {
        return Err(NoiseError::Key("hex length".to_string()));
    }
    let mut out = [0u8; KEY_LEN];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| NoiseError::Key("hex characters".to_string()))?;
        out[index] = u8::from_str_radix(pair, 16)
            .map_err(|_| NoiseError::Key("hex characters".to_string()))?;
    }
    Ok(out)
}

/// Where the long-lived static private key lives.
///
/// The file backend stores `private_hex:public_hex` with 0600 permissions.
/// This is the weakest link in the model: anyone who can read the file can
/// impersonate the agent until the identity is revoked. On Windows the same
/// trait should be implemented over DPAPI (`CryptProtectData`) and on Linux
/// over a TPM-backed key; the interface is deliberately narrow so that swap
/// does not touch the handshake code.
pub trait KeyStore: Send + Sync {
    fn load(&self) -> Result<Option<StaticKeys>, NoiseError>;
    fn store(&self, keys: &StaticKeys) -> Result<(), NoiseError>;
    fn load_or_create(&self) -> Result<StaticKeys, NoiseError> {
        if let Some(keys) = self.load()? {
            return Ok(keys);
        }
        let keys = StaticKeys::generate()?;
        self.store(&keys)?;
        Ok(keys)
    }
}

#[derive(Clone)]
pub struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<StaticKeys>, NoiseError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(NoiseError::Io(error.to_string())),
        };
        let (private, public) = text
            .trim()
            .split_once(':')
            .ok_or_else(|| NoiseError::Key("key file format".to_string()))?;
        StaticKeys::from_hex(private, public).map(Some)
    }

    fn store(&self, keys: &StaticKeys) -> Result<(), NoiseError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| NoiseError::Io(error.to_string()))?;
            }
        }
        let text = format!("{}:{}\n", hex(&keys.private), keys.public_hex());
        std::fs::write(&self.path, text.as_bytes())
            .map_err(|error| NoiseError::Io(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| NoiseError::Io(error.to_string()))?;
        }
        Ok(())
    }
}

/// Agent side of XK. The remote static key is pinned, never learned.
pub struct Initiator {
    state: HandshakeState,
}

impl Initiator {
    pub fn new(
        server_public: &[u8; KEY_LEN],
        local: &StaticKeys,
        prologue: &[u8],
    ) -> Result<Self, NoiseError> {
        let params = PATTERN
            .parse()
            .map_err(|_| NoiseError::Key("pattern".to_string()))?;
        let state = Builder::new(params)
            .local_private_key(&local.private)
            .remote_public_key(server_public)
            .prologue(prologue)
            .build_initiator()?;
        Ok(Self { state })
    }

    pub fn write(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buffer = vec![0u8; MAX_FRAME];
        let len = self.state.write_message(payload, &mut buffer)?;
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn read(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buffer = vec![0u8; MAX_FRAME];
        let len = self.state.read_message(message, &mut buffer)?;
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// The server's static key we actually completed the handshake with.
    pub fn remote_static(&self) -> Option<[u8; KEY_LEN]> {
        self.state
            .get_remote_static()
            .and_then(|bytes| bytes.try_into().ok())
    }

    pub fn into_transport(self) -> Result<Transport, NoiseError> {
        Ok(Transport {
            state: self.state.into_transport_mode()?,
            max_plain: MAX_FRAME - 16,
        })
    }
}

/// Server side of XK.
pub struct Responder {
    state: HandshakeState,
}

impl Responder {
    pub fn new(local: &StaticKeys, prologue: &[u8]) -> Result<Self, NoiseError> {
        let params = PATTERN
            .parse()
            .map_err(|_| NoiseError::Key("pattern".to_string()))?;
        let state = Builder::new(params)
            .local_private_key(&local.private)
            .prologue(prologue)
            .build_responder()?;
        Ok(Self { state })
    }

    pub fn read(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buffer = vec![0u8; MAX_FRAME];
        let len = self.state.read_message(message, &mut buffer)?;
        // An oversized decrypted payload is a protocol violation.
        if len > MAX_FRAME {
            return Err(NoiseError::Rejected("frame-too-large"));
        }
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn write(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buffer = vec![0u8; MAX_FRAME];
        let len = self.state.write_message(payload, &mut buffer)?;
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Available once the initiator's `s` token has been processed (msg 3).
    pub fn remote_static(&self) -> Option<[u8; KEY_LEN]> {
        self.state
            .get_remote_static()
            .and_then(|bytes| bytes.try_into().ok())
    }

    pub fn into_transport(self) -> Result<Transport, NoiseError> {
        Ok(Transport {
            state: self.state.into_transport_mode()?,
            max_plain: MAX_FRAME - 16,
        })
    }
}

/// Post-handshake cipher states. Encryption is symmetric in pacing: both
/// sides rekey their sending cipher every `REKEY_AFTER` messages and their
/// receiving cipher at the same counts.
pub struct Transport {
    state: TransportState,
    max_plain: usize,
}

impl Transport {
    pub fn encrypt(&mut self, plain: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if plain.len() > self.max_plain {
            return Err(NoiseError::Rejected("frame-too-large"));
        }
        // Rekey before message number REKEY_AFTER + 1 on each direction.
        if self.state.sending_nonce() > 0
            && self.state.sending_nonce().is_multiple_of(REKEY_AFTER)
        {
            self.state.rekey_outgoing();
        }
        let mut buffer = vec![0u8; plain.len() + 16];
        let len = self.state.write_message(plain, &mut buffer)?;
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn decrypt(&mut self, cipher: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if self.state.receiving_nonce() > 0
            && self.state.receiving_nonce().is_multiple_of(REKEY_AFTER)
        {
            self.state.rekey_incoming();
        }
        let mut buffer = vec![0u8; cipher.len()];
        let len = self.state.read_message(cipher, &mut buffer)?;
        buffer.truncate(len);
        Ok(buffer)
    }

    pub fn sending_nonce(&self) -> u64 {
        self.state.sending_nonce()
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), NoiseError> {
    if payload.len() > MAX_FRAME {
        return Err(NoiseError::Rejected("frame-too-large"));
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one frame; `Ok(None)` when the peer closed cleanly.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NoiseError> {
    let mut length = [0u8; 4];
    match reader.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(NoiseError::Io(error.to_string())),
    }
    let size = u32::from_be_bytes(length) as usize;
    if size > MAX_FRAME {
        return Err(NoiseError::Rejected("frame-too-large"));
    }
    let mut payload = vec![0u8; size];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paired() -> (StaticKeys, StaticKeys) {
        (
            StaticKeys::generate().expect("server"),
            StaticKeys::generate().expect("agent"),
        )
    }

    fn handshake(
        server: &StaticKeys,
        agent: &StaticKeys,
        campaign: &str,
    ) -> Result<(Transport, Transport), NoiseError> {
        let prologue = prologue(campaign);
        let mut initiator = Initiator::new(&server.public, agent, &prologue)?;
        let mut responder = Responder::new(server, &prologue)?;
        let m1 = initiator.write(&[])?;
        responder.read(&m1)?;
        let m2 = responder.write(&[])?;
        initiator.read(&m2)?;
        let m3 = initiator.write(&[])?;
        responder.read(&m3)?;
        assert!(initiator.is_finished() && responder.is_finished());
        assert_eq!(responder.remote_static().expect("static"), agent.public);
        Ok((initiator.into_transport()?, responder.into_transport()?))
    }

    #[test]
    fn round_trip_and_transport() {
        let (server, agent) = paired();
        let (mut client, mut server_side) = handshake(&server, &agent, "thesis").expect("handshake");
        let frame = client.encrypt(b"hello").expect("encrypt");
        assert_ne!(frame, b"hello");
        let plain = server_side.decrypt(&frame).expect("decrypt");
        assert_eq!(plain, b"hello");
        let back = server_side.encrypt(b"world").expect("encrypt");
        assert_eq!(client.decrypt(&back).expect("decrypt"), b"world");
    }

    #[test]
    fn wrong_server_key_is_refused() {
        let (server, agent) = paired();
        let (rogue, _) = paired();
        let prologue = prologue("thesis");
        // The agent pins `rogue`, the real server answers.
        let mut initiator = Initiator::new(&rogue.public, &agent, &prologue).expect("init");
        let mut responder = Responder::new(&server, &prologue).expect("resp");
        let m1 = initiator.write(&[]).expect("m1");
        // The first message is already keyed with `es`, so a responder that
        // does not own the pinned static key rejects it immediately.
        assert!(responder.read(&m1).is_err());
    }

    #[test]
    fn prologue_mismatch_is_refused() {
        let (server, agent) = paired();
        let mut a = Initiator::new(&server.public, &agent, &prologue("campaign-a")).expect("init");
        let mut b = Responder::new(&server, &prologue("campaign-b")).expect("resp");
        let m1 = a.write(&[]).expect("m1");
        assert!(b.read(&m1).is_err());
    }

    #[test]
    fn replayed_handshake_is_refused() {
        let (server, agent) = paired();
        let prologue = prologue("thesis");
        let mut initiator = Initiator::new(&server.public, &agent, &prologue).expect("init");
        let mut responder = Responder::new(&server, &prologue).expect("resp");
        let m1 = initiator.write(&[]).expect("m1");
        responder.read(&m1).expect("s m1");
        let m2 = responder.write(&[]).expect("m2");
        initiator.read(&m2).expect("a m2");
        let m3 = initiator.write(&[]).expect("m3");
        responder.read(&m3).expect("s m3");

        // Replaying the captured third message into a fresh handshake fails:
        // the responder's fresh ephemeral key changed the transcript.
        let mut second = Responder::new(&server, &prologue).expect("resp2");
        assert!(second.read(&m3).is_err());
    }

    #[test]
    fn replay_of_a_transport_frame_is_refused() {
        let (server, agent) = paired();
        let prologue = prologue("thesis");
        let mut initiator = Initiator::new(&server.public, &agent, &prologue).expect("init");
        let mut responder = Responder::new(&server, &prologue).expect("resp");
        let m1 = initiator.write(&[]).expect("m1");
        responder.read(&m1).expect("s m1");
        let m2 = responder.write(&[]).expect("m2");
        initiator.read(&m2).expect("a m2");
        let m3 = initiator.write(&[]).expect("m3");
        responder.read(&m3).expect("s m3");
        let mut a = initiator.into_transport().expect("a transport");
        let mut b = responder.into_transport().expect("b transport");
        let frame = a.encrypt(b"command").expect("encrypt");
        assert_eq!(b.decrypt(&frame).expect("first"), b"command");
        assert!(b.decrypt(&frame).is_err(), "nonce already used");
    }

    #[test]
    fn rekey_keeps_both_sides_in_sync() {
        let (server, agent) = paired();
        let (mut client, mut server_side) = handshake(&server, &agent, "thesis").expect("handshake");
        for index in 0..(REKEY_AFTER + 8) {
            let text = format!("client-{index}");
            let frame = client.encrypt(text.as_bytes()).expect("encrypt");
            assert_eq!(
                server_side.decrypt(&frame).expect("decrypt"),
                text.as_bytes()
            );
        }
        for index in 0..(REKEY_AFTER + 8) {
            let text = format!("server-{index}");
            let frame = server_side.encrypt(text.as_bytes()).expect("encrypt");
            assert_eq!(
                client.decrypt(&frame).expect("decrypt"),
                text.as_bytes()
            );
        }
    }

    #[test]
    fn keys_survive_the_file_store() {
        let path = std::env::temp_dir().join(format!("c2-noise-key-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = FileKeyStore::new(&path);
        let first = store.load_or_create().expect("create");
        let second = store.load_or_create().expect("load");
        assert!(constant_time_eq(&first.public, &second.public));
        assert!(constant_time_eq(&first.private, &second.private));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [7u8; KEY_LEN];
        assert_eq!(unhex(&hex(&bytes)).expect("unhex"), bytes);
        assert!(unhex("zz").is_err());
    }
}