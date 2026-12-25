//! Atomic vault+data backup archive with BLAKE3 integrity verification.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{Error, Result};
use crate::hash::blake3_hex;

const MAGIC: &[u8] = b"WARDMEM-BACKUP-1\n";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub version: String,
    pub files: Vec<BackupFile>,
    pub archive_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupFile {
    pub path: String,
    pub hash: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupReport {
    pub archive: String,
    pub files: usize,
    pub archive_hash: String,
    pub verified: bool,
}

pub fn create_backup(vault: &Path, data_dir: &Path, archive: &Path) -> Result<BackupReport> {
    let mut files = Vec::new();
    collect_tree(vault, "vault", &mut files)?;
    collect_tree(data_dir, "data", &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    if let Some(parent) = archive.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = archive.with_extension("wmbak.tmp");
    let mut hasher = blake3::Hasher::new();
    {
        let mut out = File::create(&tmp)?;
        out.write_all(MAGIC)?;
        hasher.update(MAGIC);
        let mut manifest_files = Vec::new();
        let mut payloads = Vec::new();
        for (rel, abs) in &files {
            let bytes = fs::read(abs)?;
            let hash = blake3_hex(&bytes);
            manifest_files.push(BackupFile {
                path: rel.clone(),
                hash,
                bytes: bytes.len() as u64,
            });
            payloads.push(bytes);
        }
        let manifest = BackupManifest {
            version: crate::version::VERSION.to_string(),
            files: manifest_files,
            archive_hash: String::new(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let len = (manifest_bytes.len() as u64).to_le_bytes();
        out.write_all(&len)?;
        hasher.update(&len);
        out.write_all(&manifest_bytes)?;
        hasher.update(&manifest_bytes);
        for payload in &payloads {
            let len = (payload.len() as u64).to_le_bytes();
            out.write_all(&len)?;
            hasher.update(&len);
            out.write_all(payload)?;
            hasher.update(payload);
        }
        let digest = format!("blake3:{}", hasher.finalize().to_hex());
        out.write_all(digest.as_bytes())?;
        out.write_all(b"\n")?;
        out.sync_all()?;
    }
    fs::rename(&tmp, archive)?;
    let verified = verify_backup(archive)?;
    Ok(BackupReport {
        archive: archive.display().to_string(),
        files: files.len(),
        archive_hash: verified.archive_hash,
        verified: verified.verified,
    })
}

pub fn verify_backup(archive: &Path) -> Result<BackupReport> {
    let mut handle = File::open(archive)?;
    let mut magic = vec![0u8; MAGIC.len()];
    handle.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(Error::Message("backup magic mismatch".to_string()));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&magic);
    let mut len_buf = [0u8; 8];
    handle.read_exact(&mut len_buf)?;
    hasher.update(&len_buf);
    let manifest_len = u64::from_le_bytes(len_buf) as usize;
    let mut manifest_bytes = vec![0u8; manifest_len];
    handle.read_exact(&mut manifest_bytes)?;
    hasher.update(&manifest_bytes);
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)?;
    for expected in &manifest.files {
        handle.read_exact(&mut len_buf)?;
        hasher.update(&len_buf);
        let payload_len = u64::from_le_bytes(len_buf) as usize;
        let mut payload = vec![0u8; payload_len];
        handle.read_exact(&mut payload)?;
        hasher.update(&payload);
        let actual = blake3_hex(&payload);
        if actual != expected.hash || payload.len() as u64 != expected.bytes {
            return Err(Error::Message(format!(
                "backup file hash mismatch: {}",
                expected.path
            )));
        }
    }
    let digest = format!("blake3:{}", hasher.finalize().to_hex());
    let mut trailer = String::new();
    handle.read_to_string(&mut trailer)?;
    if trailer.trim() != digest {
        return Err(Error::Message("backup archive hash mismatch".to_string()));
    }
    Ok(BackupReport {
        archive: archive.display().to_string(),
        files: manifest.files.len(),
        archive_hash: digest,
        verified: true,
    })
}

fn collect_tree(root: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
        out.push((
            format!("{prefix}/{}", rel.to_string_lossy()),
            path.to_path_buf(),
        ));
    }
    Ok(())
}
