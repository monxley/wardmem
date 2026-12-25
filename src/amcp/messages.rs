use serde::{Deserialize, Serialize};

use super::voprf::DleqProof;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmcpRequest {
    pub op: String,
    #[serde(default)]
    pub ns: String,
    #[serde(default)]
    pub cap: String,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub invite: Option<String>,
    #[serde(default)]
    pub client_pk: Option<Vec<u8>>,
    #[serde(default)]
    pub mint_mac: Option<Vec<u8>>,
    #[serde(default)]
    pub blinded: Vec<Vec<u8>>,
    #[serde(default)]
    pub token: Option<Vec<u8>>,
    #[serde(default)]
    pub unblinded: Option<Vec<u8>>,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub idempotency_key: Option<Vec<u8>>,
}

impl AmcpRequest {
    pub fn new(op: &str) -> Self {
        Self {
            op: op.to_string(),
            ns: String::new(),
            cap: String::new(),
            epoch: 0,
            invite: None,
            client_pk: None,
            mint_mac: None,
            blinded: Vec::new(),
            token: None,
            unblinded: None,
            tool: None,
            query: None,
            id: None,
            title: None,
            body: None,
            tags: Vec::new(),
            limit: None,
            idempotency_key: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHitWire {
    pub id: String,
    pub namespace: String,
    pub title: String,
    pub snippet: String,
    pub trust_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmcpResponse {
    pub status: String,
    #[serde(default)]
    pub pk: Option<Vec<u8>>,
    #[serde(default)]
    pub evaluated: Vec<Vec<u8>>,
    #[serde(default)]
    pub proof: Option<DleqProof>,
    #[serde(default)]
    pub hits: Vec<SearchHitWire>,
    #[serde(default)]
    pub note: Option<NoteWire>,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub server_pk: Option<Vec<u8>>,
    #[serde(default)]
    pub http_endpoint: Option<String>,
    #[serde(default)]
    pub noise_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteWire {
    pub id: String,
    pub namespace: String,
    pub title: String,
    pub body: String,
    pub trust_level: String,
}

impl AmcpResponse {
    pub fn status(status: &str) -> Self {
        Self {
            status: status.to_string(),
            pk: None,
            evaluated: Vec::new(),
            proof: None,
            hits: Vec::new(),
            note: None,
            epoch: 0,
            server_pk: None,
            http_endpoint: None,
            noise_endpoint: None,
        }
    }

    pub fn error() -> Self {
        Self::status(super::constants::STATUS_ERROR)
    }

    pub fn queued() -> Self {
        Self::status(super::constants::STATUS_OK_QUEUED)
    }
}
