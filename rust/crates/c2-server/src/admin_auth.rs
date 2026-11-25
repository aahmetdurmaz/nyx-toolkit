//! SSH-key authentication for admin clients: challenge-response over ed25519.

use std::path::Path;

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use ssh_key::public::KeyData;
use ssh_key::PublicKey;

#[derive(Clone)]
pub struct AuthorizedKeys {
    keys: Vec<[u8; 32]>,
}

impl AuthorizedKeys {
    /// No keys: every admin connection is refused (used by tests).
    pub fn empty() -> Self {
        Self { keys: Vec::new() }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key = PublicKey::from_openssh(line)
                .map_err(|error| format!("line {}: {error}", index + 1))?;
            match key.key_data() {
                KeyData::Ed25519(public) => keys.push(*public.as_ref()),
                _ => {
                    return Err(format!(
                        "line {}: yalnizca ed25519 anahtarlari destekleniyor",
                        index + 1
                    ))
                }
            }
        }
        if keys.is_empty() {
            return Err("yetkili anahtar listesi bos".to_string());
        }
        Ok(Self { keys })
    }

    /// Verifies that `public_key` is authorized and that `signature_b64` is a
    /// valid ed25519 signature of `nonce`.
    pub fn verify(&self, public_key: &str, signature_b64: &str, nonce: &[u8]) -> bool {
        let Ok(key) = PublicKey::from_openssh(public_key) else {
            return false;
        };
        let KeyData::Ed25519(public) = key.key_data() else {
            return false;
        };
        if !self
            .keys
            .iter()
            .any(|authorized| authorized == public.as_ref())
        {
            return false;
        }
        let Ok(verifying) = VerifyingKey::from_bytes(public.as_ref()) else {
            return false;
        };
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(signature_b64) else {
            return false;
        };
        let Ok(array) = <[u8; 64]>::try_from(bytes.as_slice()) else {
            return false;
        };
        verifying
            .verify_strict(nonce, &Signature::from_bytes(&array))
            .is_ok()
    }
}

pub fn new_nonce() -> [u8; 32] {
    use rand_core::{OsRng, RngCore};
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use ssh_key::private::KeypairData;
    use ssh_key::{Algorithm, PrivateKey};

    fn keypair() -> (PrivateKey, ed25519_dalek::SigningKey, String) {
        let mut rng = rand_core::OsRng;
        let private = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("keygen");
        let public = private.public_key().to_openssh().expect("pub");
        let seed = match private.key_data() {
            KeypairData::Ed25519(pair) => pair.private.to_bytes(),
            _ => panic!("ed25519 bekleniyordu"),
        };
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        (private, signing, public)
    }

    fn sign(signing: &ed25519_dalek::SigningKey, nonce: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(signing.sign(nonce).to_bytes())
    }

    #[test]
    fn accepts_an_authorized_key_signature() {
        let (_, signing, public) = keypair();
        let keys = AuthorizedKeys::parse(&public).expect("parse");
        let nonce = b"challenge-bytes";
        assert!(keys.verify(&public, &sign(&signing, nonce), nonce));
    }

    #[test]
    fn rejects_unknown_keys_and_bad_signatures() {
        let (_, signing, public) = keypair();
        let (_, other_signing, other_public) = keypair();
        let keys = AuthorizedKeys::parse(&public).expect("parse");
        let nonce = b"challenge-bytes";

        assert!(!keys.verify(&other_public, &sign(&other_signing, nonce), nonce));
        assert!(!keys.verify(&public, &sign(&signing, b"other"), nonce));
        assert!(!keys.verify(&public, "not-base64", nonce));
        assert!(!keys.verify("garbage", &sign(&signing, nonce), nonce));
    }

    #[test]
    fn rejects_empty_or_invalid_lists() {
        assert!(AuthorizedKeys::parse("").is_err());
        assert!(AuthorizedKeys::parse("# only comments\n").is_err());
        assert!(AuthorizedKeys::parse("ssh-rsa AAAA").is_err());
    }

    #[test]
    fn nonce_is_random_and_sized() {
        let a = new_nonce();
        let b = new_nonce();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}
