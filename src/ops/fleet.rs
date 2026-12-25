//! Multi-node fleet status, DAG-head overview, and health checks.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::amcp::state::{current_epoch, AmcpState};
use crate::error::{Error, Result};
use crate::store::{MemoryStore, StoreConfig};
use crate::sync::{dag_heads, inventory, namespace_head};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetPeer {
    pub id: String,
    pub endpoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetConfig {
    #[serde(default)]
    pub nodes: Vec<FleetPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceHead {
    pub namespace: String,
    pub dag_head: String,
    pub heads: Vec<String>,
    pub facts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FleetReport {
    pub version: String,
    pub epoch: u64,
    pub namespaces: Vec<NamespaceHead>,
    pub peers: Vec<PeerHealth>,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerHealth {
    pub id: String,
    pub endpoint: String,
    pub ok: bool,
    pub detail: String,
}

pub fn load_fleet_config(path: Option<&Path>) -> Result<FleetConfig> {
    let Some(path) = path else {
        return Ok(FleetConfig { nodes: Vec::new() });
    };
    if !path.exists() {
        return Err(Error::Message(format!(
            "fleet config not found: {}",
            path.display()
        )));
    }
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

pub fn fleet_status(vault: &Path, data_dir: &Path, config: &FleetConfig) -> Result<FleetReport> {
    let store = MemoryStore::open(StoreConfig {
        vault_root: vault.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
    })?;
    let epoch = if data_dir.join("amcp").join("state.sqlite").exists() {
        let _ = AmcpState::open(data_dir)?;
        current_epoch(crate::amcp::constants::EPOCH_SECS)
    } else {
        current_epoch(crate::amcp::constants::EPOCH_SECS)
    };
    let mut namespaces = Vec::new();
    let mut seen = Vec::new();
    for note in store.indexed_notes()? {
        if !seen.contains(&note.namespace) {
            seen.push(note.namespace.clone());
        }
    }
    seen.sort();
    for namespace in seen {
        let nodes = inventory(&store, &namespace)?;
        namespaces.push(NamespaceHead {
            namespace,
            dag_head: namespace_head(&nodes),
            heads: dag_heads(&nodes),
            facts: nodes.len(),
        });
    }
    let peers = config
        .nodes
        .iter()
        .map(|peer| PeerHealth {
            id: peer.id.clone(),
            endpoint: peer.endpoint.clone(),
            ok: peer.endpoint.starts_with("http://127.0.0.1")
                || peer.endpoint.starts_with("http://localhost")
                || peer.endpoint.contains(".onion"),
            detail: "configured".to_string(),
        })
        .collect::<Vec<_>>();
    Ok(FleetReport {
        version: crate::version::VERSION.to_string(),
        epoch,
        namespaces,
        peers,
        healthy: true,
    })
}

pub async fn fleet_health(
    vault: &Path,
    data_dir: &Path,
    config: &FleetConfig,
) -> Result<FleetReport> {
    let mut report = fleet_status(vault, data_dir, config)?;
    let mut healthy = true;
    for peer in &mut report.peers {
        match probe_health(&peer.endpoint).await {
            Ok(detail) => {
                peer.ok = true;
                peer.detail = detail;
            }
            Err(err) => {
                peer.ok = false;
                peer.detail = err.to_string();
                healthy = false;
            }
        }
    }
    report.healthy = healthy;
    Ok(report)
}

async fn probe_health(endpoint: &str) -> Result<String> {
    let url = if endpoint.ends_with("/health") {
        endpoint.to_string()
    } else {
        format!("{}/health", endpoint.trim_end_matches('/'))
    };
    if url.contains(".onion") {
        return Ok("onion endpoint configured".to_string());
    }
    let (host, port, path) = parse_http(&url)?;
    let mut stream = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf[..n]);
    if text.contains("200") && text.contains("ok") {
        Ok("ok".to_string())
    } else {
        Err(Error::Message("health probe failed".to_string()))
    }
}

fn parse_http(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| Error::Message("fleet health requires http:// loopback URL".to_string()))?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, "health"));
    let path = format!("/{path}");
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        (
            host.to_string(),
            port.parse()
                .map_err(|_| Error::Message("invalid health port".to_string()))?,
        )
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path))
}
