use std::path::PathBuf;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("yaml error: {0}")]
    Yaml(#[from] yaml_serde::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("invalid namespace '{0}': expected [a-z0-9-]+")]
    InvalidNamespace(String),

    #[error("path escapes vault root: {0}")]
    PathEscape(PathBuf),

    #[error("note not found: {0}")]
    NotFound(String),

    #[error("stale expected_hash for note {id}: expected {expected}, actual {actual}")]
    StaleHash {
        id: String,
        expected: String,
        actual: String,
    },

    #[error("invalid trust_level '{0}'")]
    InvalidTrust(String),

    #[error("invalid origin_kind '{0}'")]
    InvalidOrigin(String),

    #[error("invalid hash '{0}'")]
    InvalidHash(String),

    #[error("audit log is corrupt at seq {seq}: {reason}")]
    AuditCorrupt { seq: u64, reason: String },

    #[error("unauthorized")]
    Unauthorized,

    #[error("unauthorized: {reason}; allowed_namespaces={allowed_namespaces:?}; allowed_origin_kinds={allowed_origin_kinds:?}")]
    UnauthorizedPolicy {
        reason: &'static str,
        allowed_namespaces: Vec<String>,
        allowed_origin_kinds: Vec<String>,
    },

    #[error("write rejected by guard: {}", rule_ids.join(","))]
    GuardRejected { rule_ids: Vec<String> },

    #[error("{0}")]
    Message(String),
}
