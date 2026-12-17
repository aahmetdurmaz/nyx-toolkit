//! At-rest encryption for agentless device credentials.
//!
//! The server keeps a single random 256-bit key on disk (same pattern as
//! `nyx_noise::FileKeyStore`: hex text, 0600 permissions on unix) and uses
//! AES-256-GCM to seal each credential blob with a fresh random nonce. The
//! key never leaves this process; it is not derived from anything else, so
//! losing the key file means losing the stored credentials, not a security
//! hole.

use std::path::PathBuf;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;

pub struct DeviceKey {
    path: PathBuf,
}

impl DeviceKey {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load_or_create(&self) -> Result<[u8; 32], String> {
        if let Some(key) = self.load()? {
            return Ok(key);
        }
        let mut key = [0u8; 32];
        use rand_core::{OsRng, RngCore};
        OsRng.fill_bytes(&mut key);
        self.store(&key)?;
        Ok(key)
    }

    fn load(&self) -> Result<Option<[u8; 32]>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", self.path.display())),
        };
        let bytes = hex_decode(text.trim())?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| "device key file: wrong length".to_string())
    }

    fn store(&self, key: &[u8; 32]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
        }
        std::fs::write(&self.path, hex_encode(key))
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("device key file: odd length".to_string());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|error| error.to_string()))
        .collect()
}

/// Seal `plaintext` with `key`, returning a base64 blob of `nonce || ciphertext`.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<String, String> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce_bytes = [0u8; 12];
    use rand_core::{OsRng, RngCore};
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| "encrypt failed".to_string())?;
    let mut blob = nonce_bytes.to_vec();
    blob.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(blob))
}

/// Reverse of [`seal`].
pub fn open(key: &[u8; 32], blob: &str) -> Result<Vec<u8>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .map_err(|error| error.to_string())?;
    if bytes.len() < 12 {
        return Err("ciphertext too short".to_string());
    }
    let (nonce_bytes, ciphertext) = bytes.split_at(12);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| "decrypt failed".to_string())
}

/// Convenience helpers for sealing/opening `nyx_connect::Auth` as JSON.
pub fn seal_auth(key: &[u8; 32], auth: &nyx_connect::Auth) -> Result<String, String> {
    let json = serde_json::to_vec(auth).map_err(|error| error.to_string())?;
    seal(key, &json)
}

pub fn open_auth(key: &[u8; 32], blob: &str) -> Result<nyx_connect::Auth, String> {
    let bytes = open(key, blob)?;
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip() {
        let key = [7u8; 32];
        let blob = seal(&key, b"hunter2").expect("seal");
        assert_eq!(open(&key, &blob).expect("open"), b"hunter2");
    }

    #[test]
    fn wrong_key_fails_to_open() {
        let key = [7u8; 32];
        let other = [9u8; 32];
        let blob = seal(&key, b"hunter2").expect("seal");
        assert!(open(&other, &blob).is_err());
    }

    #[test]
    fn device_key_survives_the_file_store() {
        let path = std::env::temp_dir().join(format!("nyx-device-key-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = DeviceKey::new(&path);
        let first = store.load_or_create().expect("create");
        let second = store.load_or_create().expect("load");
        assert_eq!(first, second);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn auth_round_trips_as_sealed_json() {
        let key = [3u8; 32];
        let auth = nyx_connect::Auth::Password {
            password: "s3cret".to_string(),
        };
        let blob = seal_auth(&key, &auth).expect("seal");
        let back = open_auth(&key, &blob).expect("open");
        matches!(back, nyx_connect::Auth::Password { password } if password == "s3cret");
    }
}
