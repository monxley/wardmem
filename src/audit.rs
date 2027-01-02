use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fsutil::{set_private, FileLock};
use crate::hash::{genesis_hash, hash_chain};
use crate::types::TrustLevel;
use crate::vault::Note;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: String,
    pub op: String,
    pub id: String,
    pub namespace: String,
    pub client_id: String,
    pub trust_level: String,
    pub content_hash: String,
    pub prev_hash: String,
    pub entry_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub seq: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub ok: bool,
    pub entries: u64,
    pub head_hash: String,
    pub failure: Option<VerifyFailure>,
}

#[derive(Debug, Clone)]
pub struct AuditAppend<'a> {
    pub ts: &'a str,
    pub op: &'a str,
    pub id: &'a str,
    pub namespace: &'a str,
    pub client_id: &'a str,
    pub trust_level: TrustLevel,
    pub content_hash: &'a str,
    pub rule_ids: &'a [String],
}

#[derive(Debug, Clone, Default)]
struct TailState {
    seq: u64,
    head_hash: String,
    offset: u64,
}

#[derive(Debug)]
pub struct AuditLog {
    path: PathBuf,
    tail: Mutex<TailState>,
}

impl Clone for AuditLog {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            tail: Mutex::new(self.tail.lock().map(|g| g.clone()).unwrap_or_default()),
        }
    }
}

impl AuditLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            fs::write(&path, b"")?;
        }
        set_private(&path)?;
        let log = Self {
            path,
            tail: Mutex::new(TailState {
                seq: 0,
                head_hash: genesis_hash(),
                offset: 0,
            }),
        };
        log.refresh_tail()?;
        Ok(log)
    }

    pub fn open_readonly(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if !path.exists() {
            return Err(crate::error::Error::Message(format!(
                "audit log is missing: {}",
                path.display()
            )));
        }
        let log = Self {
            path,
            tail: Mutex::new(TailState {
                seq: 0,
                head_hash: genesis_hash(),
                offset: 0,
            }),
        };
        log.refresh_tail()?;
        Ok(log)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        self.path.with_extension("jsonl.lock")
    }

    fn refresh_tail(&self) -> Result<TailState> {
        let meta = fs::metadata(&self.path)?;
        let size = meta.len();
        let mut tail = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        if tail.offset == size && (tail.seq > 0 || size == 0) {
            return Ok(tail.clone());
        }
        let entries = read_all_unlocked(&self.path)?;
        tail.seq = entries.last().map(|e| e.seq).unwrap_or(0);
        tail.head_hash = entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(genesis_hash);
        tail.offset = size;
        Ok(tail.clone())
    }

    pub fn read_all(&self) -> Result<Vec<AuditEntry>> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        read_all_unlocked(&self.path)
    }

    pub(crate) fn visible_after(
        &self,
        cursor: u64,
        limit: usize,
        visible: impl Fn(&AuditEntry) -> bool,
    ) -> Result<Vec<AuditEntry>> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        let page = read_filtered(&self.path, limit, |entry| {
            entry.seq > cursor && visible(entry)
        })?;
        // The append-only journal is already ordered by sequence.
        for pair in page.windows(2) {
            if pair[0].seq >= pair[1].seq {
                return Err(Error::AuditCorrupt {
                    seq: pair[1].seq,
                    reason: "non-increasing sequence".into(),
                });
            }
        }
        Ok(page)
    }

    pub fn last_hash(&self) -> Result<String> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        Ok(self.refresh_tail()?.head_hash)
    }

    pub fn last_seq(&self) -> Result<u64> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        Ok(self.refresh_tail()?.seq)
    }

    pub fn entry_by_hash(&self, hash: &str) -> Result<Option<AuditEntry>> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        let mut found = None;
        for entry in read_all_unlocked(&self.path)? {
            if crate::acl::constant_time_eq(hash.as_bytes(), entry.entry_hash.as_bytes()) {
                found = Some(entry);
            }
        }
        Ok(found)
    }

    pub fn append_if_absent(&self, draft: AuditAppend<'_>) -> Result<AuditEntry> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        if let Some(existing) = read_all_unlocked(&self.path)?.into_iter().find(|entry| {
            entry.op == draft.op
                && entry.id == draft.id
                && entry.ts == draft.ts
                && entry.content_hash == draft.content_hash
        }) {
            return Ok(existing);
        }
        self.append_unlocked(draft)
    }

    pub fn entry_by_seq(&self, seq: u64) -> Result<Option<AuditEntry>> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        if seq == 0 {
            return Ok(None);
        }
        let last = self.refresh_tail()?.seq;
        if seq > last {
            return Ok(None);
        }
        Ok(read_all_unlocked(&self.path)?
            .into_iter()
            .find(|entry| entry.seq == seq))
    }

    pub fn append(&self, draft: AuditAppend<'_>) -> Result<AuditEntry> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        self.append_unlocked(draft)
    }

    fn append_unlocked(&self, draft: AuditAppend<'_>) -> Result<AuditEntry> {
        let tail = self.refresh_tail()?;
        let seq = tail.seq + 1;
        let prev_hash = tail.head_hash;

        let mut entry = AuditEntry {
            seq,
            ts: draft.ts.to_string(),
            op: draft.op.to_string(),
            id: draft.id.to_string(),
            namespace: draft.namespace.to_string(),
            client_id: draft.client_id.to_string(),
            trust_level: draft.trust_level.as_str().to_string(),
            content_hash: draft.content_hash.to_string(),
            prev_hash: prev_hash.clone(),
            entry_hash: String::new(),
            rule_ids: draft.rule_ids.to_vec(),
        };
        entry.entry_hash = hash_chain(&prev_hash, &canonical_record(&entry)?);

        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        serde_json::to_writer(&mut file, &entry)?;
        file.write_all(b"\n")?;
        file.flush()?;
        file.sync_all()?;
        set_private(&self.path)?;

        let mut cached = self.tail.lock().unwrap_or_else(|e| e.into_inner());
        cached.seq = entry.seq;
        cached.head_hash = entry.entry_hash.clone();
        cached.offset = file.seek(SeekFrom::End(0)).unwrap_or(cached.offset);
        Ok(entry)
    }
}

fn read_all_unlocked(path: &Path) -> Result<Vec<AuditEntry>> {
    read_filtered(path, usize::MAX, |_| true)
}

fn read_filtered(
    path: &Path,
    limit: usize,
    include: impl Fn(&AuditEntry) -> bool,
) -> Result<Vec<AuditEntry>> {
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| Error::AuditCorrupt {
            seq: (idx as u64) + 1,
            reason: format!("invalid json: {e}"),
        })?;
        if include(&entry) {
            entries.push(entry);
            if entries.len() == limit {
                break;
            }
        }
    }
    Ok(entries)
}

pub fn canonical_record(entry: &AuditEntry) -> Result<Vec<u8>> {
    let mut value = serde_json::json!({
        "seq": entry.seq,
        "ts": entry.ts,
        "op": entry.op,
        "id": entry.id,
        "namespace": entry.namespace,
        "client_id": entry.client_id,
        "trust_level": entry.trust_level,
        "content_hash": entry.content_hash,
        "prev_hash": entry.prev_hash,
    });
    if !entry.rule_ids.is_empty() {
        if let Some(obj) = value.as_object_mut() {
            obj.insert(
                "rule_ids".to_string(),
                serde_json::to_value(&entry.rule_ids)?,
            );
        }
    }
    Ok(serde_json::to_vec(&value)?)
}

pub fn verify_journal(entries: &[AuditEntry]) -> VerifyReport {
    let mut expected_prev = genesis_hash();
    for (idx, entry) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if entry.seq != expected_seq {
            return fail(
                entries,
                entry.seq,
                format!(
                    "unexpected sequence number: found {}, expected {expected_seq}",
                    entry.seq
                ),
            );
        }
        if entry.prev_hash != expected_prev {
            return fail(
                entries,
                entry.seq,
                "broken hash chain: prev_hash does not match previous entry_hash".to_string(),
            );
        }
        match canonical_record(entry) {
            Ok(canonical) => {
                let expected_hash = hash_chain(&entry.prev_hash, &canonical);
                if entry.entry_hash != expected_hash {
                    return fail(
                        entries,
                        entry.seq,
                        "broken hash chain: entry_hash mismatch".to_string(),
                    );
                }
            }
            Err(err) => {
                return fail(entries, entry.seq, err.to_string());
            }
        }
        expected_prev = entry.entry_hash.clone();
    }

    VerifyReport {
        ok: true,
        entries: entries.len() as u64,
        head_hash: entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(genesis_hash),
        failure: None,
    }
}

fn latest_by_id(entries: &[AuditEntry]) -> std::collections::HashMap<String, &AuditEntry> {
    let mut latest = std::collections::HashMap::new();
    for entry in entries {
        if entry.id.is_empty() {
            continue;
        }
        latest.insert(entry.id.clone(), entry);
    }
    latest
}

fn expects_live_file(op: &str) -> bool {
    matches!(
        op,
        "write" | "supersede" | "sync" | "promote" | "consolidate" | "revoke" | "retract"
    )
}

pub fn verify_notes(entries: &[AuditEntry], notes: &[(String, Note)]) -> VerifyReport {
    let journal = verify_journal(entries);
    if !journal.ok {
        return journal;
    }

    let latest = latest_by_id(entries);
    let mut seen = std::collections::HashSet::new();

    for (id, note) in notes {
        seen.insert(id.clone());
        let Some(entry) = latest.get(id) else {
            return fail(
                entries,
                0,
                format!("injected markdown file for id {id} has no audit record"),
            );
        };
        match note.content_hash() {
            Ok(actual) => {
                if actual != entry.content_hash {
                    return fail(
                        entries,
                        entry.seq,
                        format!("note {id} content hash mismatch: file was modified"),
                    );
                }
                if let Some(stored) = note.get_str("hash") {
                    if stored != actual {
                        return fail(
                            entries,
                            entry.seq,
                            format!("note {id} frontmatter hash mismatch: file was modified"),
                        );
                    }
                }
            }
            Err(err) => {
                return fail(entries, entry.seq, err.to_string());
            }
        }
    }

    for (id, entry) in &latest {
        if expects_live_file(&entry.op) && !seen.contains(id) {
            return fail(
                entries,
                entry.seq,
                format!("missing markdown file for audited id {id}"),
            );
        }
    }

    journal
}

fn fail(entries: &[AuditEntry], seq: u64, reason: String) -> VerifyReport {
    VerifyReport {
        ok: false,
        entries: entries.len() as u64,
        head_hash: entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(genesis_hash),
        failure: Some(VerifyFailure { seq, reason }),
    }
}
