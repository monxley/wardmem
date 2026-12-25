use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use tokio::net::{TcpListener, TcpStream};

use super::cell::default_seal;
use super::constants::CELL_SIZE;
use super::engine::AmcpEngine;
use super::envelope::{open_request, seal_response, HTTP_REQ_LEN};
use super::messages::AmcpResponse;
use super::noise::{
    handshake_read, handshake_write, ik_responder, nk_responder, transport_read, transport_write,
};
use crate::error::{Error, Result};

pub async fn serve_amcp(
    engine: Arc<AmcpEngine>,
    http_bind: SocketAddr,
    noise_bind: SocketAddr,
) -> Result<()> {
    if !http_bind.ip().is_loopback() || !noise_bind.ip().is_loopback() {
        return Err(Error::Message(
            "refusing non-loopback AMCP bind address".to_string(),
        ));
    }
    let http_engine = engine.clone();
    let noise_engine = engine.clone();
    let http = tokio::spawn(async move { serve_http(http_engine, http_bind).await });
    let noise = tokio::spawn(async move { serve_noise(noise_engine, noise_bind).await });
    tokio::select! {
        res = http => res.map_err(|err| Error::Message(err.to_string()))?,
        res = noise => res.map_err(|err| Error::Message(err.to_string()))?,
    }
}

async fn serve_http(engine: Arc<AmcpEngine>, bind: SocketAddr) -> Result<()> {
    let app = Router::new()
        .route("/amcp", post(handle_http))
        .route("/metrics", get(handle_metrics))
        .route("/health", get(handle_health))
        .with_state(engine);
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    axum::serve(listener, app)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}

async fn handle_metrics(State(engine): State<Arc<AmcpEngine>>) -> impl IntoResponse {
    let store = engine.store.lock().await;
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        crate::metrics::render(Some(&store)),
    )
}

async fn handle_health() -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        "{\"ok\":true,\"status\":\"ok\",\"version\":\"0.4.0\"}",
    )
}

async fn handle_http(State(engine): State<Arc<AmcpEngine>>, body: Bytes) -> impl IntoResponse {
    if crate::amcp::pqnoise::is_pqnoise_preamble(&body) {
        return handle_http_pq(engine, body).await;
    }
    if body.len() != HTTP_REQ_LEN {
        return StatusCode::NO_CONTENT.into_response();
    }
    let (server_sk, _) = engine.server_keys().await;
    let Ok((cell, shared)) = open_request(&server_sk, &body) else {
        return StatusCode::NO_CONTENT.into_response();
    };
    if cell.len() != CELL_SIZE {
        return StatusCode::NO_CONTENT.into_response();
    }
    let response_cell = match engine.handle_cell(&cell, None).await {
        Ok(cell) => cell,
        Err(_) => match default_seal(&AmcpResponse::error()) {
            Ok(cell) => cell,
            Err(_) => return StatusCode::NO_CONTENT.into_response(),
        },
    };
    match seal_response(&shared, &response_cell) {
        Ok(envelope) => (
            StatusCode::OK,
            [("content-type", "application/amcp")],
            envelope,
        )
            .into_response(),
        Err(_) => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn handle_http_pq(engine: Arc<AmcpEngine>, body: Bytes) -> axum::response::Response {
    let (server_sk, _, mlkem_seed, _) = engine.pq_keys().await;
    let Ok((cell, keys)) = crate::amcp::pqnoise::pq_http_open(&server_sk, &mlkem_seed, &body)
    else {
        return StatusCode::NO_CONTENT.into_response();
    };
    if cell.len() != CELL_SIZE {
        return StatusCode::NO_CONTENT.into_response();
    }
    let response_cell = match engine.handle_cell(&cell, None).await {
        Ok(cell) => cell,
        Err(_) => match default_seal(&AmcpResponse::error()) {
            Ok(cell) => cell,
            Err(_) => return StatusCode::NO_CONTENT.into_response(),
        },
    };
    match crate::amcp::pqnoise::seal(&keys.send, &response_cell) {
        Ok(envelope) => (
            StatusCode::OK,
            [("content-type", "application/amcp-pq")],
            envelope,
        )
            .into_response(),
        Err(_) => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn serve_noise(engine: Arc<AmcpEngine>, bind: SocketAddr) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|err| Error::Message(err.to_string()))?;
        let engine = engine.clone();
        tokio::spawn(async move {
            let _ = handle_noise(engine, stream).await;
        });
    }
}

async fn handle_noise(engine: Arc<AmcpEngine>, mut stream: TcpStream) -> Result<()> {
    let (server_sk, _) = engine.server_keys().await;
    let first = match super::noise::read_frame(&mut stream).await {
        Ok(frame) => frame,
        Err(_) => return Ok(()),
    };
    // NK empty handshake is 48 bytes; IK empty handshake is 80 bytes.
    // PQNoise initiator frames start with magic `PQN2`.
    if crate::amcp::pqnoise::is_pqnoise_preamble(&first) {
        let _ = try_pq(&engine, &mut stream, &first).await;
        return Ok(());
    }
    match first.len() {
        48 => {
            let _ = try_nk(&engine, &mut stream, &server_sk, &first).await;
        }
        80 => {
            let _ = try_ik(&engine, &mut stream, &server_sk, &first).await;
        }
        _ => {}
    }
    Ok(())
}

async fn try_pq(engine: &AmcpEngine, stream: &mut TcpStream, first: &[u8]) -> Result<()> {
    let (server_sk, _, mlkem_seed, _) = engine.pq_keys().await;
    let keys =
        crate::amcp::pqnoise::responder_handshake(stream, first, &server_sk, &mlkem_seed).await?;
    let cell = crate::amcp::pqnoise::read_sealed(stream, &keys.recv).await?;
    let response = engine.handle_cell(&cell, None).await?;
    crate::amcp::pqnoise::write_sealed(stream, &keys.send, &response).await
}

async fn try_nk(
    engine: &AmcpEngine,
    stream: &mut TcpStream,
    server_sk: &[u8; 32],
    first: &[u8],
) -> Result<()> {
    let mut hs = nk_responder(server_sk)?;
    let mut payload = vec![0u8; 65535];
    hs.read_message(first, &mut payload)
        .map_err(|err| Error::Message(err.to_string()))?;
    handshake_write(&mut hs, stream, &[]).await?;
    let mut ts = hs
        .into_transport_mode()
        .map_err(|err| Error::Message(err.to_string()))?;
    let cell = transport_read(&mut ts, stream).await?;
    let response = engine.handle_cell(&cell, None).await?;
    transport_write(&mut ts, stream, &response).await
}

async fn try_ik(
    engine: &AmcpEngine,
    stream: &mut TcpStream,
    server_sk: &[u8; 32],
    first: &[u8],
) -> Result<()> {
    let mut hs = ik_responder(server_sk)?;
    let mut payload = vec![0u8; 65535];
    hs.read_message(first, &mut payload)
        .map_err(|err| Error::Message(err.to_string()))?;
    handshake_write(&mut hs, stream, &[]).await?;
    let remote = hs
        .get_remote_static()
        .ok_or_else(|| Error::Message("missing client static".to_string()))?;
    let client_pk: [u8; 32] = remote
        .try_into()
        .map_err(|_| Error::Message("invalid client static".to_string()))?;
    let mut ts = hs
        .into_transport_mode()
        .map_err(|err| Error::Message(err.to_string()))?;
    let cell = transport_read(&mut ts, stream).await?;
    let response = engine.handle_cell(&cell, Some(client_pk)).await?;
    transport_write(&mut ts, stream, &response).await
}

// silence unused import warnings if handshake helpers stay for IK mint over TCP later
#[allow(dead_code)]
async fn unused_handshake(stream: &mut TcpStream) {
    let _ = handshake_read;
    let _ = stream;
}
