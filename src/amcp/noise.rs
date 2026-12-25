use snow::{Builder, HandshakeState, TransportState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::constants::{NOISE_IK, NOISE_NK};
use crate::error::{Error, Result};

const MAX_NOISE: usize = 65535;

pub fn ik_initiator(local_sk: &[u8; 32], remote_pk: &[u8; 32]) -> Result<HandshakeState> {
    Builder::new(NOISE_IK.parse().map_err(noise_err)?)
        .local_private_key(local_sk)
        .remote_public_key(remote_pk)
        .build_initiator()
        .map_err(noise_err)
}

pub fn ik_responder(local_sk: &[u8; 32]) -> Result<HandshakeState> {
    Builder::new(NOISE_IK.parse().map_err(noise_err)?)
        .local_private_key(local_sk)
        .build_responder()
        .map_err(noise_err)
}

pub fn nk_initiator(remote_pk: &[u8; 32]) -> Result<HandshakeState> {
    Builder::new(NOISE_NK.parse().map_err(noise_err)?)
        .remote_public_key(remote_pk)
        .build_initiator()
        .map_err(noise_err)
}

pub fn nk_responder(local_sk: &[u8; 32]) -> Result<HandshakeState> {
    Builder::new(NOISE_NK.parse().map_err(noise_err)?)
        .local_private_key(local_sk)
        .build_responder()
        .map_err(noise_err)
}

pub async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_NOISE {
        return Err(Error::Message("noise frame too large".to_string()));
    }
    stream
        .write_all(&(payload.len() as u16).to_be_bytes())
        .await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NOISE {
        return Err(Error::Message("invalid noise frame".to_string()));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn handshake_write(
    hs: &mut HandshakeState,
    stream: &mut TcpStream,
    payload: &[u8],
) -> Result<()> {
    let mut out = vec![0u8; MAX_NOISE];
    let n = hs.write_message(payload, &mut out).map_err(noise_err)?;
    write_frame(stream, &out[..n]).await
}

pub async fn handshake_read(hs: &mut HandshakeState, stream: &mut TcpStream) -> Result<Vec<u8>> {
    let frame = read_frame(stream).await?;
    let mut payload = vec![0u8; MAX_NOISE];
    let n = hs.read_message(&frame, &mut payload).map_err(noise_err)?;
    payload.truncate(n);
    Ok(payload)
}

pub async fn transport_write(
    ts: &mut TransportState,
    stream: &mut TcpStream,
    payload: &[u8],
) -> Result<()> {
    let mut out = vec![0u8; payload.len() + 16];
    let n = ts.write_message(payload, &mut out).map_err(noise_err)?;
    write_frame(stream, &out[..n]).await
}

pub async fn transport_read(ts: &mut TransportState, stream: &mut TcpStream) -> Result<Vec<u8>> {
    let frame = read_frame(stream).await?;
    let mut payload = vec![0u8; frame.len()];
    let n = ts.read_message(&frame, &mut payload).map_err(noise_err)?;
    payload.truncate(n);
    Ok(payload)
}

fn noise_err(err: snow::Error) -> Error {
    Error::Message(format!("noise: {err}"))
}
