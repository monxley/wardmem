use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::constants::{CELL_SIZE, HTTP_REQ_DST, HTTP_RESP_DST, X25519_LEN};
use super::rng;
use crate::error::{Error, Result};

pub const HTTP_REQ_LEN: usize = X25519_LEN + 12 + CELL_SIZE + 16;
pub const HTTP_RESP_LEN: usize = 12 + CELL_SIZE + 16;

pub fn seal_request(server_pk: &[u8; 32], cell: &[u8]) -> Result<Vec<u8>> {
    if cell.len() != CELL_SIZE {
        return Err(Error::Message("cell length mismatch".to_string()));
    }
    let eph_bytes = rng::random_bytes::<32>()?;
    let eph = StaticSecret::from(eph_bytes);
    let eph_pk = PublicKey::from(&eph);
    let shared = eph.diffie_hellman(&PublicKey::from(*server_pk));
    if !shared.was_contributory() {
        return Err(Error::Message(
            "non-contributory X25519 shared secret".to_string(),
        ));
    }
    let req_key = derive_key(shared.as_bytes(), HTTP_REQ_DST);
    let nonce_bytes = rng::random_bytes::<12>()?;
    let cipher = ChaCha20Poly1305::new_from_slice(&req_key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), cell)
        .map_err(|_| Error::Message("envelope encrypt failed".to_string()))?;
    let mut out = Vec::with_capacity(HTTP_REQ_LEN);
    out.extend_from_slice(eph_pk.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    let mut eph_bytes = eph_bytes;
    eph_bytes.zeroize();
    Ok(out)
}

pub fn open_request(server_sk: &[u8; 32], envelope: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    if envelope.len() != HTTP_REQ_LEN {
        return Err(Error::Message("invalid envelope".to_string()));
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&envelope[..32]);
    let nonce = &envelope[32..44];
    let ciphertext = &envelope[44..];
    let secret = StaticSecret::from(*server_sk);
    let shared = secret.diffie_hellman(&PublicKey::from(eph_pk));
    if !shared.was_contributory() {
        return Err(Error::Message(
            "non-contributory X25519 shared secret".to_string(),
        ));
    }
    let req_key = derive_key(shared.as_bytes(), HTTP_REQ_DST);
    let cipher = ChaCha20Poly1305::new_from_slice(&req_key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let cell = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| Error::Message("envelope decrypt failed".to_string()))?;
    Ok((cell, *shared.as_bytes()))
}

pub fn seal_response(shared: &[u8; 32], cell: &[u8]) -> Result<Vec<u8>> {
    if cell.len() != CELL_SIZE {
        return Err(Error::Message("cell length mismatch".to_string()));
    }
    let key = derive_key(shared, HTTP_RESP_DST);
    let nonce_bytes = rng::random_bytes::<12>()?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), cell)
        .map_err(|_| Error::Message("envelope encrypt failed".to_string()))?;
    let mut out = Vec::with_capacity(HTTP_RESP_LEN);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_response(server_pk: &[u8; 32], eph_sk: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() != HTTP_RESP_LEN {
        return Err(Error::Message("invalid response envelope".to_string()));
    }
    let secret = StaticSecret::from(*eph_sk);
    let shared = secret.diffie_hellman(&PublicKey::from(*server_pk));
    if !shared.was_contributory() {
        return Err(Error::Message(
            "non-contributory X25519 shared secret".to_string(),
        ));
    }
    open_response_shared(shared.as_bytes(), envelope)
}

pub fn open_response_shared(shared: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() != HTTP_RESP_LEN {
        return Err(Error::Message("invalid response envelope".to_string()));
    }
    let key = derive_key(shared, HTTP_RESP_DST);
    let nonce = &envelope[..12];
    let ciphertext = &envelope[12..];
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| Error::Message("envelope decrypt failed".to_string()))
}

fn derive_key(shared: &[u8], dst: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(dst);
    hasher.update(shared);
    *hasher.finalize().as_bytes()
}

/// Client helper that keeps the ephemeral secret for response decryption.
pub struct HttpCall {
    pub envelope: Vec<u8>,
    eph_sk: [u8; 32],
    server_pk: [u8; 32],
}

impl Drop for HttpCall {
    fn drop(&mut self) {
        self.eph_sk.zeroize();
    }
}

impl HttpCall {
    pub fn new(server_pk: &[u8; 32], cell: &[u8]) -> Result<Self> {
        let eph_sk = rng::random_bytes::<32>()?;
        let eph = StaticSecret::from(eph_sk);
        let eph_pk = PublicKey::from(&eph);
        let shared = eph.diffie_hellman(&PublicKey::from(*server_pk));
        if !shared.was_contributory() {
            return Err(Error::Message(
                "non-contributory X25519 shared secret".to_string(),
            ));
        }
        let req_key = derive_key(shared.as_bytes(), HTTP_REQ_DST);
        let nonce_bytes = rng::random_bytes::<12>()?;
        let cipher = ChaCha20Poly1305::new_from_slice(&req_key)
            .map_err(|_| Error::Message("invalid aead key".to_string()))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), cell)
            .map_err(|_| Error::Message("envelope encrypt failed".to_string()))?;
        let mut envelope = Vec::with_capacity(HTTP_REQ_LEN);
        envelope.extend_from_slice(eph_pk.as_bytes());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        Ok(Self {
            envelope,
            eph_sk,
            server_pk: *server_pk,
        })
    }

    pub fn open_response(&self, envelope: &[u8]) -> Result<Vec<u8>> {
        open_response(&self.server_pk, &self.eph_sk, envelope)
    }
}
