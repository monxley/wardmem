//! v0.5 runtime policy: quarantine-first namespaces, limits, and thresholds.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::guard::anomaly::DEFAULT_ANOMALY_THRESHOLD;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Optional per-client write restrictions. Omission allows every origin.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub allowed_origin_kinds: std::collections::BTreeMap<String, Vec<crate::OriginKind>>,
    #[serde(default)]
    pub quarantine_first_namespaces: Vec<String>,
    #[serde(default = "default_fidelity")]
    pub consolidation_fidelity_min: f64,
    #[serde(default = "default_anomaly")]
    pub anomaly_threshold: f64,
    #[serde(default = "default_leakage")]
    pub leakage_threshold: f64,
    #[serde(default)]
    pub metrics_token_hash: Option<String>,
    #[serde(default = "default_rate")]
    pub rate_limit_per_minute: u32,
    #[serde(default = "default_external_agent_rate")]
    pub external_agent_rate_limit_per_minute: u32,
    #[serde(default = "default_external_agent_read_rate")]
    pub external_agent_read_rate_limit_per_minute: u32,
    #[serde(default = "default_payload")]
    pub max_payload_bytes: usize,
    #[serde(default = "default_breaker")]
    pub circuit_breaker_threshold: u32,
    /// Maximum serialized JSON characters in one MCP tool result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_max_result_chars: Option<usize>,
}

fn default_fidelity() -> f64 {
    0.90
}
fn default_anomaly() -> f64 {
    DEFAULT_ANOMALY_THRESHOLD
}
fn default_leakage() -> f64 {
    0.02
}
fn default_external_agent_rate() -> u32 {
    30
}
fn default_external_agent_read_rate() -> u32 {
    60
}
fn default_rate() -> u32 {
    120
}
fn default_payload() -> usize {
    65_536
}
fn default_breaker() -> u32 {
    8
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allowed_origin_kinds: Default::default(),
            quarantine_first_namespaces: Vec::new(),
            consolidation_fidelity_min: default_fidelity(),
            anomaly_threshold: default_anomaly(),
            leakage_threshold: default_leakage(),
            metrics_token_hash: None,
            rate_limit_per_minute: default_rate(),
            external_agent_rate_limit_per_minute: default_external_agent_rate(),
            external_agent_read_rate_limit_per_minute: default_external_agent_read_rate(),
            max_payload_bytes: default_payload(),
            circuit_breaker_threshold: default_breaker(),
            mcp_max_result_chars: None,
        }
    }
}

impl PolicyConfig {
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("wardmem.json")
    }

    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = Self::path(data_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        fs::create_dir_all(data_dir)?;
        fs::write(Self::path(data_dir), serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn quarantine_first(&self, namespace: &str) -> bool {
        self.quarantine_first_namespaces
            .iter()
            .any(|item| item == namespace)
    }
}
