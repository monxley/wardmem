use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::constants::CELL_SIZE;
use super::envelope::{HttpCall, HTTP_RESP_LEN};
use super::noise::{
    handshake_read, handshake_write, nk_initiator, transport_read, transport_write,
};
use crate::error::{Error, Result};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport-independent AMCP/1 roundtrip. Future AMCP/2 suites (PQNoise,
/// OHTTP, Tor) implement the same trait without changing Spend cells.
pub trait AmcpTransport: Send + Sync {
    fn roundtrip<'a>(&'a self, cell: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>>;
}

#[derive(Clone)]
pub struct HttpAmcpTransport {
    pub url: String,
    pub server_pk: [u8; 32],
}

impl HttpAmcpTransport {
    pub fn new(url: String, server_pk: [u8; 32]) -> Result<Self> {
        Ok(Self { url, server_pk })
    }
}

impl AmcpTransport for HttpAmcpTransport {
    fn roundtrip<'a>(&'a self, cell: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            if cell.len() != CELL_SIZE {
                return Err(Error::Message("cell length mismatch".to_string()));
            }
            let call = HttpCall::new(&self.server_pk, cell)?;
            let bytes = http_post_amcp(&self.url, &call.envelope).await?;
            call.open_response(&bytes)
        })
    }
}

async fn http_post_amcp(url: &str, body: &[u8]) -> Result<Vec<u8>> {
    let (host, port, path) = parse_http_url(url)?;
    let mut stream = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/amcp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(Error::Message("amcp transport dropped".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break split;
        }
        if buf.len() > 8192 {
            return Err(Error::Message("invalid http response".to_string()));
        }
    };
    let header = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
    if !header.starts_with("HTTP/1.1 200") && !header.starts_with("HTTP/1.0 200") {
        return Err(Error::Message("amcp transport dropped".to_string()));
    }
    let mut payload = buf[header_end + 4..].to_vec();
    while payload.len() < HTTP_RESP_LEN {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        payload.extend_from_slice(&tmp[..n]);
    }
    if payload.len() != HTTP_RESP_LEN {
        return Err(Error::Message("invalid amcp response length".to_string()));
    }
    Ok(payload)
}

fn parse_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        Error::Message("AMCP HTTP transport requires http:// loopback or relay URL".to_string())
    })?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, "amcp"));
    let path = if path.is_empty() {
        "/amcp".to_string()
    } else {
        format!("/{path}")
    };
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        let port: u16 = port
            .parse()
            .map_err(|_| Error::Message("invalid http port".to_string()))?;
        (host.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path))
}

#[derive(Clone)]
pub struct NoiseSpendTransport {
    pub addr: String,
    pub server_pk: [u8; 32],
}

impl AmcpTransport for NoiseSpendTransport {
    fn roundtrip<'a>(&'a self, cell: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            let mut stream = TcpStream::connect(&self.addr)
                .await
                .map_err(|err| Error::Message(err.to_string()))?;
            let mut hs = nk_initiator(&self.server_pk)?;
            handshake_write(&mut hs, &mut stream, &[]).await?;
            handshake_read(&mut hs, &mut stream).await?;
            let mut ts = hs
                .into_transport_mode()
                .map_err(|err| Error::Message(err.to_string()))?;
            transport_write(&mut ts, &mut stream, cell).await?;
            transport_read(&mut ts, &mut stream).await
        })
    }
}

pub type SharedTransport = Arc<dyn AmcpTransport>;
