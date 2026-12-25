#![allow(dead_code)]

use std::path::PathBuf;

use tempfile::TempDir;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, TrustLevel};

pub struct TestEnv {
    pub _tmp: TempDir,
    pub vault: PathBuf,
    pub data: PathBuf,
    pub store: MemoryStore,
}

impl TestEnv {
    pub fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let vault = tmp.path().join("vault");
        let data = tmp.path().join("data");
        let store = MemoryStore::open(StoreConfig {
            vault_root: vault.clone(),
            data_dir: data.clone(),
        })
        .expect("open store");
        Self {
            _tmp: tmp,
            vault,
            data,
            store,
        }
    }
}

pub fn draft_write(namespace: &str, title: &str, body: &str) -> WriteRequest {
    let mut req = WriteRequest::new(namespace, title, body);
    req.origin_kind = OriginKind::Agent;
    req.trust_level = Some(TrustLevel::AgentDraft);
    req.agent = Some("test-agent".to_string());
    req
}
