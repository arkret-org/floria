//! Shared base64(nonce || ciphertext) envelope. Callers own key derivation and AAD.
use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngExt;
use zeroize::Zeroizing;

pub(crate) const NONCE_LEN: usize = 12;

#[derive(Clone)]
pub(crate) struct Envelope(ChaCha20Poly1305);

impl Envelope {
    pub(crate) fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self(ChaCha20Poly1305::new((&*key).into()))
    }

    pub(crate) fn seal(&self, msg: &[u8], aad: &[u8]) -> Result<String> {
        let nonce = Nonce::from(rand::rng().random::<[u8; NONCE_LEN]>());
        let encrypted = self
            .0
            .encrypt(&nonce, Payload { msg, aad })
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        let mut bytes = Vec::with_capacity(nonce.len() + encrypted.len());
        bytes.extend_from_slice(&nonce);
        bytes.extend_from_slice(&encrypted);
        Ok(STANDARD.encode(bytes))
    }

    pub(crate) fn open(&self, wire: &str, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = STANDARD.decode(wire).context("invalid base64 envelope")?;
        let (nonce, msg) = bytes
            .split_first_chunk::<NONCE_LEN>()
            .context("truncated envelope")?;
        self.0
            .decrypt(nonce.into(), Payload { msg, aad })
            .map(Zeroizing::new)
            .map_err(|_| anyhow::anyhow!("decryption failed"))
    }
}

#[test]
fn rejects_wrong_domain_and_truncated_nonce() {
    let cipher = Envelope::new(Zeroizing::new([9; 32]));
    let wire = cipher.seal(b"test", b"a").unwrap();
    assert_eq!(&**cipher.open(&wire, b"a").unwrap(), b"test");
    assert!(cipher.open(&wire, b"b").is_err());
    assert!(cipher.open("AAAA", b"a").is_err());
}
