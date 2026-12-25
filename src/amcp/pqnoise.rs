//! Hybrid X25519 + ML-KEM-768 handshake (`PQNoise`) for AMCP/2 and delta-sync.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{
    Ciphertext, DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768, TryKeyInit,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::constants::{
    AMCP_VER_PQ, MLKEM768_CT_LEN, MLKEM768_DK_SEED_LEN, MLKEM768_EK_LEN, PQNOISE_MAGIC,
    SUITE_PQNOISE,
};
use super::rng;
use crate::error::{Error, Result};

const INIT_LEN: usize = 4 + 1 + 2 + 32 + MLKEM768_EK_LEN;
const RESP_LEN: usize = MLKEM768_CT_LEN;
const PQ_REQ_DST: &[u8] = b"wardmem-pqnoise-req";
const PQ_RESP_DST: &[u8] = b"wardmem-pqnoise-resp";
const PQ_SESSION_DST: &[u8] = b"wardmem-pqnoise-session";

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqKeypair {
    pub seed: [u8; MLKEM768_DK_SEED_LEN],
    #[zeroize(skip)]
    pub ek_bytes: Vec<u8>,
}

impl PqKeypair {
    pub fn from_seed(seed: [u8; MLKEM768_DK_SEED_LEN]) -> Self {
        let dk = DecapsulationKey768::from_seed(seed.into());
        let ek = dk.encapsulation_key();
        Self {
            seed,
            ek_bytes: ek.to_bytes().as_slice().to_vec(),
        }
    }

    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; MLKEM768_DK_SEED_LEN];
        rng::fill(&mut seed)?;
        Ok(Self::from_seed(seed))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub send: [u8; 32],
    pub recv: [u8; 32],
    #[zeroize(skip)]
    pub transcript: [u8; 32],
}

pub fn negotiate(ver: u8, suite_id: u16) -> Result<()> {
    match (ver, suite_id) {
        (1, 1) => Ok(()),
        (AMCP_VER_PQ, SUITE_PQNOISE) => Ok(()),
        _ => Err(Error::Message("unsupported protocol suite".to_string())),
    }
}

pub fn is_pqnoise_preamble(frame: &[u8]) -> bool {
    frame.len() >= 4 && &frame[..4] == PQNOISE_MAGIC
}

pub async fn initiator_handshake(
    stream: &mut TcpStream,
    server_x25519: &[u8; 32],
    server_mlkem_ek: &[u8],
) -> Result<SessionKeys> {
    if server_mlkem_ek.len() != MLKEM768_EK_LEN {
        return Err(Error::Message("invalid ML-KEM public key".to_string()));
    }
    let mut eph_bytes = rng::random_bytes::<32>()?;
    let eph = StaticSecret::from(eph_bytes);
    let eph_pk = PublicKey::from(&eph);
    let client_kem = PqKeypair::generate()?;
    let mut init = Vec::with_capacity(INIT_LEN);
    init.extend_from_slice(PQNOISE_MAGIC);
    init.push(AMCP_VER_PQ);
    init.extend_from_slice(&SUITE_PQNOISE.to_be_bytes());
    init.extend_from_slice(eph_pk.as_bytes());
    init.extend_from_slice(&client_kem.ek_bytes);
    write_frame(stream, &init).await?;

    let resp = read_frame(stream).await?;
    if resp.len() != RESP_LEN + 1 + 2 {
        eph_bytes.zeroize();
        return Err(Error::Message("invalid PQNoise response".to_string()));
    }
    negotiate(resp[0], u16::from_be_bytes([resp[1], resp[2]]))?;
    let ct = ciphertext_from_slice(&resp[3..])?;
    let dk = DecapsulationKey768::from_seed(client_kem.seed.into());
    let ss_k = dk.decapsulate(&ct);
    let ss_x = dh_checked(&eph, &PublicKey::from(*server_x25519))?;
    let ek = EncapsulationKey768::new_from_slice(server_mlkem_ek)
        .map_err(|_| Error::Message("invalid server ML-KEM key".to_string()))?;
    let (server_ct, ss_server) = ek.encapsulate();
    write_frame(stream, server_ct.as_slice()).await?;
    let transcript = transcript_hash(&[
        PQNOISE_MAGIC,
        &[AMCP_VER_PQ],
        &SUITE_PQNOISE.to_be_bytes(),
        eph_pk.as_bytes(),
        &client_kem.ek_bytes,
        server_x25519,
        server_mlkem_ek,
        &resp[..3],
        ct.as_slice(),
        server_ct.as_slice(),
    ]);
    eph_bytes.zeroize();
    Ok(derive_session(
        ss_x.as_bytes(),
        ss_k.as_slice(),
        ss_server.as_slice(),
        &transcript,
        true,
    ))
}

pub async fn responder_handshake(
    stream: &mut TcpStream,
    first: &[u8],
    server_x25519_sk: &[u8; 32],
    server_mlkem_seed: &[u8; MLKEM768_DK_SEED_LEN],
) -> Result<SessionKeys> {
    if first.len() != INIT_LEN || !is_pqnoise_preamble(first) {
        return Err(Error::Message("invalid PQNoise initiator".to_string()));
    }
    negotiate(first[4], u16::from_be_bytes([first[5], first[6]]))?;
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&first[7..39]);
    let client_ek = EncapsulationKey768::new_from_slice(&first[39..])
        .map_err(|_| Error::Message("invalid client ML-KEM key".to_string()))?;
    let (ct, ss_k) = client_ek.encapsulate();
    let mut resp = Vec::with_capacity(3 + MLKEM768_CT_LEN);
    resp.push(AMCP_VER_PQ);
    resp.extend_from_slice(&SUITE_PQNOISE.to_be_bytes());
    resp.extend_from_slice(ct.as_slice());
    write_frame(stream, &resp).await?;

    let server_ct_bytes = read_frame(stream).await?;
    let server_ct = ciphertext_from_slice(&server_ct_bytes)?;
    let server_dk = DecapsulationKey768::from_seed((*server_mlkem_seed).into());
    let ss_server = server_dk.decapsulate(&server_ct);
    let secret = StaticSecret::from(*server_x25519_sk);
    let ss_x = dh_checked(&secret, &PublicKey::from(eph_pk))?;
    let server_pk = PublicKey::from(&secret).to_bytes();
    let server_kem = PqKeypair::from_seed(*server_mlkem_seed);
    let transcript = transcript_hash(&[
        PQNOISE_MAGIC,
        &[AMCP_VER_PQ],
        &SUITE_PQNOISE.to_be_bytes(),
        &eph_pk,
        &first[39..],
        &server_pk,
        &server_kem.ek_bytes,
        &resp[..3],
        ct.as_slice(),
        server_ct.as_slice(),
    ]);
    Ok(derive_session(
        ss_x.as_bytes(),
        ss_k.as_slice(),
        ss_server.as_slice(),
        &transcript,
        false,
    ))
}

pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce_bytes = rng::random_bytes::<12>()?;
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| Error::Message("pqnoise encrypt failed".to_string()))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open(key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() < 12 + 16 {
        return Err(Error::Message("invalid pqnoise envelope".to_string()));
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Message("invalid aead key".to_string()))?;
    cipher
        .decrypt(Nonce::from_slice(&envelope[..12]), &envelope[12..])
        .map_err(|_| Error::Message("pqnoise decrypt failed".to_string()))
}

pub async fn write_sealed(stream: &mut TcpStream, key: &[u8; 32], plaintext: &[u8]) -> Result<()> {
    let sealed = seal(key, plaintext)?;
    write_frame(stream, &sealed).await
}

pub async fn read_sealed(stream: &mut TcpStream, key: &[u8; 32]) -> Result<Vec<u8>> {
    let frame = read_frame(stream).await?;
    open(key, &frame)
}

pub fn pq_http_seal(
    server_x25519: &[u8; 32],
    server_mlkem_ek: &[u8],
    cell: &[u8],
) -> Result<(Vec<u8>, SessionKeys)> {
    let mut eph_bytes = rng::random_bytes::<32>()?;
    let eph = StaticSecret::from(eph_bytes);
    let eph_pk = PublicKey::from(&eph);
    let ek = EncapsulationKey768::new_from_slice(server_mlkem_ek)
        .map_err(|_| Error::Message("invalid server ML-KEM key".to_string()))?;
    let (ct, ss_k) = ek.encapsulate();
    let ss_x = dh_checked(&eph, &PublicKey::from(*server_x25519))?;
    let transcript = transcript_hash(&[
        PQNOISE_MAGIC,
        &[AMCP_VER_PQ],
        &SUITE_PQNOISE.to_be_bytes(),
        eph_pk.as_bytes(),
        ct.as_slice(),
        server_x25519,
        server_mlkem_ek,
    ]);
    let keys = derive_session(
        ss_x.as_bytes(),
        ss_k.as_slice(),
        ss_k.as_slice(),
        &transcript,
        true,
    );
    let sealed = seal(&keys.send, cell)?;
    let mut out = Vec::new();
    out.extend_from_slice(PQNOISE_MAGIC);
    out.push(AMCP_VER_PQ);
    out.extend_from_slice(&SUITE_PQNOISE.to_be_bytes());
    out.extend_from_slice(eph_pk.as_bytes());
    out.extend_from_slice(ct.as_slice());
    out.extend_from_slice(&sealed);
    eph_bytes.zeroize();
    Ok((out, keys))
}

pub fn pq_http_open(
    server_x25519_sk: &[u8; 32],
    server_mlkem_seed: &[u8; MLKEM768_DK_SEED_LEN],
    envelope: &[u8],
) -> Result<(Vec<u8>, SessionKeys)> {
    if envelope.len() < 4 + 1 + 2 + 32 + MLKEM768_CT_LEN + 12 + 16 {
        return Err(Error::Message("invalid PQNoise HTTP envelope".to_string()));
    }
    if !is_pqnoise_preamble(envelope) {
        return Err(Error::Message("missing PQNoise preamble".to_string()));
    }
    negotiate(envelope[4], u16::from_be_bytes([envelope[5], envelope[6]]))?;
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&envelope[7..39]);
    let ct = ciphertext_from_slice(&envelope[39..39 + MLKEM768_CT_LEN])?;
    let dk = DecapsulationKey768::from_seed((*server_mlkem_seed).into());
    let ss_k = dk.decapsulate(&ct);
    let secret = StaticSecret::from(*server_x25519_sk);
    let ss_x = dh_checked(&secret, &PublicKey::from(eph_pk))?;
    let server_pk = PublicKey::from(&secret).to_bytes();
    let server_kem = PqKeypair::from_seed(*server_mlkem_seed);
    let transcript = transcript_hash(&[
        PQNOISE_MAGIC,
        &[AMCP_VER_PQ],
        &SUITE_PQNOISE.to_be_bytes(),
        &eph_pk,
        ct.as_slice(),
        &server_pk,
        &server_kem.ek_bytes,
    ]);
    let keys = derive_session(
        ss_x.as_bytes(),
        ss_k.as_slice(),
        ss_k.as_slice(),
        &transcript,
        false,
    );
    let cell = open(&keys.recv, &envelope[39 + MLKEM768_CT_LEN..])?;
    Ok((cell, keys))
}

fn derive_session(
    ss_x: &[u8],
    ss_client: &[u8],
    ss_server: &[u8],
    transcript: &[u8; 32],
    initiator: bool,
) -> SessionKeys {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PQ_SESSION_DST);
    hasher.update(ss_x);
    hasher.update(ss_client);
    hasher.update(ss_server);
    hasher.update(transcript);
    let mut okm = [0u8; 64];
    hasher.finalize_xof().fill(&mut okm);
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    k1.copy_from_slice(&okm[..32]);
    k2.copy_from_slice(&okm[32..]);
    okm.zeroize();
    let _ = (PQ_REQ_DST, PQ_RESP_DST);
    if initiator {
        SessionKeys {
            send: k1,
            recv: k2,
            transcript: *transcript,
        }
    } else {
        SessionKeys {
            send: k2,
            recv: k1,
            transcript: *transcript,
        }
    }
}

fn transcript_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wardmem-pqnoise-transcript");
    for part in parts {
        hasher.update(&(part.len() as u32).to_be_bytes());
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

fn dh_checked(secret: &StaticSecret, public: &PublicKey) -> Result<x25519_dalek::SharedSecret> {
    let shared = secret.diffie_hellman(public);
    if !shared.was_contributory() {
        return Err(Error::Message(
            "non-contributory X25519 shared secret".to_string(),
        ));
    }
    Ok(shared)
}

#[cfg(test)]
pub(crate) fn reject_non_contributory(peer_pk: &[u8; 32], local_sk: &[u8; 32]) -> Result<()> {
    let secret = StaticSecret::from(*local_sk);
    dh_checked(&secret, &PublicKey::from(*peer_pk)).map(|_| ())
}

fn ciphertext_from_slice(bytes: &[u8]) -> Result<Ciphertext<MlKem768>> {
    Ciphertext::<MlKem768>::try_from(bytes)
        .map_err(|_| Error::Message("invalid ML-KEM ciphertext".to_string()))
}

async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    if payload.len() > 65535 {
        return Err(Error::Message("pqnoise frame too large".to_string()));
    }
    stream
        .write_all(&(payload.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 65535 {
        return Err(Error::Message("invalid pqnoise frame".to_string()));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_negotiation_rejects_unknown() {
        assert!(negotiate(1, 1).is_ok());
        assert!(negotiate(2, 2).is_ok());
        assert!(negotiate(1, 2).is_err());
        assert!(negotiate(9, 9).is_err());
    }

    #[test]
    fn hybrid_http_roundtrip_and_zeroize_drop() {
        let server_sk = [7u8; 32];
        let server_pk = PublicKey::from(&StaticSecret::from(server_sk)).to_bytes();
        let kem = PqKeypair::generate().unwrap();
        let cell = vec![3u8; 64];
        let (envelope, client_keys) = pq_http_seal(&server_pk, &kem.ek_bytes, &cell).unwrap();
        let (opened, server_keys) = pq_http_open(&server_sk, &kem.seed, &envelope).unwrap();
        assert_eq!(opened, cell);
        let reply = seal(&server_keys.send, b"pong").unwrap();
        assert_eq!(open(&client_keys.recv, &reply).unwrap(), b"pong");
        drop(client_keys);
        drop(server_keys);
        drop(kem);
    }

    #[test]
    fn session_keys_bind_handshake_transcript() {
        let ss_x = [1u8; 32];
        let ss_client = [2u8; 32];
        let ss_server = [3u8; 32];
        let transcript_a = [4u8; 32];
        let transcript_b = [5u8; 32];
        let keys_a = derive_session(&ss_x, &ss_client, &ss_server, &transcript_a, true);
        let keys_b = derive_session(&ss_x, &ss_client, &ss_server, &transcript_b, true);
        assert_ne!(keys_a.send, keys_b.send);
        assert_ne!(keys_a.recv, keys_b.recv);
        let keys_a2 = derive_session(&ss_x, &ss_client, &ss_server, &transcript_a, true);
        assert_eq!(keys_a.send, keys_a2.send);
        assert_eq!(keys_a.recv, keys_a2.recv);
    }

    #[test]
    fn non_contributory_x25519_is_rejected() {
        let zero_pk = [0u8; 32];
        let err = reject_non_contributory(&zero_pk, &[9u8; 32]).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("contribut"));
    }
}
