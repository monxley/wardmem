//! Atomic vault+data backup archive with BLAKE3 integrity verification.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rusqlite::backup::Backup;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{Error, Result};
use crate::fsutil::{open_private_write, set_private};
use crate::hash::blake3_hex;

const MAGIC: &[u8] = b"WARDMEM-BACKUP-1\n";
const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_FILES: usize = 100_000;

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
    let staging = tempfile_dir()?;
    let staged_data = staging.join("data");
    fs::create_dir_all(&staged_data)?;
    snapshot_sqlite_tree(data_dir, &staged_data)?;

    let mut files = Vec::new();
    collect_tree(vault, "vault", &mut files)?;
    collect_tree(&staged_data, "data", &mut files)?;
    // Non-sqlite files from the live data dir (tokens, audit, policy, keys).
    collect_nonsqlite(data_dir, "data", &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files.dedup_by(|a, b| a.0 == b.0);

    if files.len() > MAX_FILES {
        let _ = fs::remove_dir_all(&staging);
        return Err(Error::Message(
            "backup file count exceeds limit".to_string(),
        ));
    }

    if let Some(parent) = archive.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = archive.with_extension("wmbak.tmp");
    let mut hasher = blake3::Hasher::new();
    {
        let mut out = open_private_write(&tmp)?;
        out.write_all(MAGIC)?;
        hasher.update(MAGIC);
        let mut manifest_files = Vec::new();
        let mut payloads = Vec::new();
        let mut total = 0u64;
        for (rel, abs) in &files {
            let bytes = fs::read(abs)?;
            if bytes.len() as u64 > MAX_ENTRY_BYTES {
                let _ = fs::remove_dir_all(&staging);
                return Err(Error::Message(format!(
                    "backup entry exceeds size limit: {rel}"
                )));
            }
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_ARCHIVE_BYTES {
                let _ = fs::remove_dir_all(&staging);
                return Err(Error::Message(
                    "backup archive exceeds size limit".to_string(),
                ));
            }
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
    set_private(archive)?;
    let _ = fs::remove_dir_all(&staging);
    let verified = verify_backup(archive)?;
    Ok(BackupReport {
        archive: archive.display().to_string(),
        files: files.len(),
        archive_hash: verified.archive_hash,
        verified: verified.verified,
    })
}

pub fn verify_backup(archive: &Path) -> Result<BackupReport> {
    let meta = fs::metadata(archive)?;
    if meta.len() > MAX_ARCHIVE_BYTES {
        return Err(Error::Message(
            "backup archive exceeds size limit".to_string(),
        ));
    }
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
    let manifest_len = u64::from_le_bytes(len_buf);
    if manifest_len as usize > MAX_MANIFEST_BYTES {
        return Err(Error::Message(
            "backup manifest exceeds size limit".to_string(),
        ));
    }
    let mut manifest_bytes = vec![0u8; manifest_len as usize];
    handle.read_exact(&mut manifest_bytes)?;
    hasher.update(&manifest_bytes);
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.files.len() > MAX_FILES {
        return Err(Error::Message(
            "backup file count exceeds limit".to_string(),
        ));
    }
    for expected in &manifest.files {
        handle.read_exact(&mut len_buf)?;
        hasher.update(&len_buf);
        let payload_len = u64::from_le_bytes(len_buf);
        if payload_len > MAX_ENTRY_BYTES {
            return Err(Error::Message(format!(
                "backup entry exceeds size limit: {}",
                expected.path
            )));
        }
        let mut payload = vec![0u8; payload_len as usize];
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

fn tempfile_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "wardmem-backup-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn is_sqlite_path(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    name.ends_with(".sqlite")
        || name.ends_with(".sqlite-wal")
        || name.ends_with(".sqlite-shm")
        || name.ends_with(".db")
        || name.ends_with(".db-wal")
        || name.ends_with(".db-shm")
}

fn snapshot_sqlite_tree(src_root: &Path, dest_root: &Path) -> Result<()> {
    if !src_root.exists() {
        return Ok(());
    }
    for entry in WalkDir::new(src_root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !(name.ends_with(".sqlite") || name.ends_with(".db")) {
            continue;
        }
        let rel = path
            .strip_prefix(src_root)
            .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
        let dest = dest_root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        snapshot_sqlite(path, &dest)?;
    }
    Ok(())
}

fn snapshot_sqlite(src: &Path, dest: &Path) -> Result<()> {
    let src_conn = Connection::open(src)?;
    let mut dest_conn = Connection::open(dest)?;
    {
        let backup = Backup::new(&src_conn, &mut dest_conn)?;
        backup.run_to_completion(64, std::time::Duration::from_millis(5), None)?;
    }
    dest_conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(dest_conn);
    set_private(dest)?;
    Ok(())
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
        if path.components().any(|part| {
            matches!(
                part.as_os_str().to_str(),
                Some(".staging" | ".staging-quarantine")
            )
        }) {
            continue;
        }
        if prefix == "data" && is_sqlite_path(path) && !path.starts_with(root) {
            continue;
        }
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

fn collect_nonsqlite(root: &Path, prefix: &str, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    if !root.exists() {
        return Ok(());
    }
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.components().any(|part| {
            matches!(
                part.as_os_str().to_str(),
                Some(".staging" | ".staging-quarantine")
            )
        }) {
            continue;
        }
        if is_sqlite_path(path) {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
        let key = format!("{prefix}/{}", rel.to_string_lossy());
        if out.iter().any(|(existing, _)| existing == &key) {
            continue;
        }
        out.push((key, path.to_path_buf()));
    }
    Ok(())
}
