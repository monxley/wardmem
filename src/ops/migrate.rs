//! Safe schema/index/format migration across v0.1 → v0.4 stores.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{Error, Result};
use crate::store::{MemoryStore, StoreConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreVersion {
    Empty,
    V01,
    V02,
    V03,
    V04,
    V05,
    V06,
}

impl StoreVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::V01 => "0.1",
            Self::V02 => "0.2",
            Self::V03 => "0.3",
            Self::V04 => "0.4",
            Self::V05 => "0.5",
            Self::V06 => "0.6",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrateReport {
    pub from: String,
    pub to: String,
    pub dry_run: bool,
    pub backup_ok: bool,
    pub notes: usize,
    pub actions: Vec<String>,
}

pub fn detect_version(data_dir: &Path) -> StoreVersion {
    if data_dir.join("schema_version").exists() {
        if let Ok(text) = fs::read_to_string(data_dir.join("schema_version")) {
            if text.trim().starts_with("0.6") {
                return StoreVersion::V06;
            }
            if text.trim().starts_with("0.5") {
                return StoreVersion::V05;
            }
            if text.trim().starts_with("0.4") {
                return StoreVersion::V04;
            }
        }
    }
    if data_dir.join("ns").is_dir() {
        return StoreVersion::V03;
    }
    if data_dir.join("amcp").join("state.sqlite").exists() {
        return StoreVersion::V02;
    }
    if data_dir.join("index.sqlite").exists() || data_dir.join("audit.jsonl").exists() {
        return StoreVersion::V01;
    }
    StoreVersion::Empty
}

pub fn backup_looks_complete(backup_dir: &Path, vault: &Path, data_dir: &Path) -> bool {
    if !backup_dir.is_dir() {
        return false;
    }
    let vault_ok = !vault.exists()
        || backup_dir.join("vault").exists()
        || backup_dir.join("VAULT").exists()
        || has_markdown(backup_dir);
    let data_ok = !data_dir.exists()
        || backup_dir.join("data").exists()
        || backup_dir.join("index.sqlite").exists()
        || backup_dir.join("audit.jsonl").exists();
    vault_ok && data_ok
}

fn has_markdown(root: &Path) -> bool {
    WalkDir::new(root)
        .into_iter()
        .filter_map(|e| e.ok())
        .any(|e| {
            e.path().extension().and_then(|s| s.to_str()) == Some("md")
                && !e.path().components().any(|part| {
                    matches!(
                        part.as_os_str().to_str(),
                        Some(".staging" | ".staging-quarantine")
                    )
                })
        })
}

pub fn migrate_store(
    vault: &Path,
    data_dir: &Path,
    dry_run: bool,
    backup_dir: Option<&Path>,
) -> Result<MigrateReport> {
    let from = detect_version(data_dir);
    let mut actions = Vec::new();
    match from {
        StoreVersion::Empty => actions.push("initialize empty store as v0.4".to_string()),
        StoreVersion::V01 => {
            actions.push("rebuild FTS5 index from Markdown".to_string());
            actions.push("add v0.2 AMCP state directory".to_string());
            actions.push("add v0.3 namespace indexes and DAG columns".to_string());
            actions.push("write v0.4 schema_version and sync directory".to_string());
        }
        StoreVersion::V02 => {
            actions.push("add v0.3 namespace indexes and DAG columns".to_string());
            actions.push("write v0.4 schema_version and sync directory".to_string());
        }
        StoreVersion::V03 => {
            actions.push("ensure DAG columns and namespace indexes".to_string());
            actions.push("write v0.4 schema_version and sync directory".to_string());
        }
        StoreVersion::V04 => {
            actions.push("write v0.5 schema_version and policy defaults".to_string());
        }
        StoreVersion::V05 => {
            actions.push(
                "write v0.6 schema_version, tombstone ledger, and persisted baselines".to_string(),
            );
        }
        StoreVersion::V06 => actions.push("store already at v0.6; verify indexes".to_string()),
    }

    let backup_ok = match backup_dir {
        Some(dir) => backup_looks_complete(dir, vault, data_dir),
        None => dry_run,
    };
    if !dry_run && backup_dir.is_some() && !backup_ok {
        return Err(Error::Message(
            "backup check failed: backup directory is missing vault or data copies".to_string(),
        ));
    }
    if !dry_run
        && backup_dir.is_none()
        && from != StoreVersion::Empty
        && from != StoreVersion::V04
        && from != StoreVersion::V05
        && from != StoreVersion::V06
    {
        return Err(Error::Message(
            "refusing to migrate without --backup-dir (use --dry-run to preview)".to_string(),
        ));
    }

    let mut notes = 0usize;
    if !dry_run {
        fs::create_dir_all(vault)?;
        fs::create_dir_all(data_dir)?;
        let mut store = MemoryStore::open(StoreConfig {
            vault_root: vault.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        })?;
        notes = store.reindex()?;
        fs::create_dir_all(data_dir.join("amcp"))?;
        fs::create_dir_all(data_dir.join("ns"))?;
        fs::create_dir_all(data_dir.join("sync"))?;
        fs::write(
            data_dir.join("schema_version"),
            format!("{}\n", crate::version::VERSION),
        )?;
    } else if vault.exists() {
        notes = WalkDir::new(vault)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path().extension().and_then(|s| s.to_str()) == Some("md")
                    && !e.path().components().any(|part| {
                        matches!(
                            part.as_os_str().to_str(),
                            Some(".staging" | ".staging-quarantine")
                        )
                    })
            })
            .count();
    }

    Ok(MigrateReport {
        from: from.as_str().to_string(),
        to: "0.6".to_string(),
        dry_run,
        backup_ok,
        notes,
        actions,
    })
}

pub fn default_backup_hint(data_dir: &Path) -> PathBuf {
    data_dir.join("backup-v04")
}
