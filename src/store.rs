use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use ulid::Ulid;
use walkdir::WalkDir;

use crate::audit::{verify_notes, AuditLog, VerifyReport};
use crate::error::{Error, Result};
use crate::hash::canonical_note_hash;
use crate::index::{indexed_from_note, remove_db_files, Index, SearchHit, SearchQuery};
use crate::path::{
    note_relative_path, resolve_in_vault, revision_filename, slugify, validate_namespace,
};
use crate::types::{default_trust_for_origin, OriginKind, TrustLevel};
use crate::vault::{read_note, write_note, Note};

#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub vault_root: PathBuf,
    pub data_dir: PathBuf,
}

impl StoreConfig {
    pub fn audit_path(&self) -> PathBuf {
        self.data_dir.join("audit.jsonl")
    }

    pub fn index_path(&self) -> PathBuf {
        self.data_dir.join("index.sqlite")
    }
}

#[derive(Debug, Clone)]
pub struct WriteRequest {
    pub namespace: String,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub date: Option<String>,
    pub agent: Option<String>,
    pub origin_kind: OriginKind,
    pub source_agent: Option<String>,
    pub source_ref: Option<String>,
    pub trust_level: Option<TrustLevel>,
    pub supersedes: Option<String>,
    pub expected_hash: Option<String>,
    pub valid_from: Option<String>,
    pub client_id: String,
    pub extra: yaml_serde::Mapping,
}

impl WriteRequest {
    pub fn new(
        namespace: impl Into<String>,
        title: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            title: title.into(),
            body: body.into(),
            tags: Vec::new(),
            date: None,
            agent: None,
            origin_kind: OriginKind::ExternalAgent,
            source_agent: None,
            source_ref: None,
            trust_level: None,
            supersedes: None,
            expected_hash: None,
            valid_from: None,
            client_id: "local".to_string(),
            extra: yaml_serde::Mapping::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WriteResult {
    pub id: String,
    pub path: PathBuf,
    pub hash: String,
    pub trust_level: TrustLevel,
    pub revision: u32,
}

pub struct MemoryStore {
    config: StoreConfig,
    audit: AuditLog,
    index: Index,
}

impl MemoryStore {
    pub fn open(config: StoreConfig) -> Result<Self> {
        fs::create_dir_all(&config.vault_root)?;
        fs::create_dir_all(&config.data_dir)?;
        let audit = AuditLog::open(config.audit_path())?;
        let index = Index::open(config.index_path())?;
        Ok(Self {
            config,
            audit,
            index,
        })
    }

    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    pub fn write(&mut self, req: WriteRequest) -> Result<WriteResult> {
        validate_namespace(&req.namespace)?;

        let mut revision = 1u32;
        let mut supersedes = req.supersedes.clone();
        if let Some(prev_id) = &req.supersedes {
            let previous = self.load_note_by_id(prev_id)?;
            let actual = previous.get_str("hash").unwrap_or(previous.content_hash()?);
            if let Some(expected) = &req.expected_hash {
                if expected != &actual {
                    return Err(Error::StaleHash {
                        id: prev_id.clone(),
                        expected: expected.clone(),
                        actual,
                    });
                }
            }
            revision = previous.revision() + 1;
        } else if let Some(expected) = &req.expected_hash {
            return Err(Error::StaleHash {
                id: String::new(),
                expected: expected.clone(),
                actual: String::new(),
            });
        }

        let trust = default_trust_for_origin(req.origin_kind, req.trust_level);
        let id = Ulid::generate().to_string();
        let now = Utc::now().to_rfc3339();
        let date = req
            .date
            .clone()
            .unwrap_or_else(|| Utc::now().format("%Y-%m-%d").to_string());
        let valid_from = req.valid_from.clone().unwrap_or_else(|| now.clone());

        let mut note = Note {
            path: None,
            has_frontmatter: true,
            raw: req.extra.clone(),
            body: ensure_body(&req.title, &req.body),
        };
        note.set_str("id", id.clone());
        note.set_str("namespace", req.namespace.clone());
        note.set_str("title", req.title.clone());
        note.set_tags(&req.tags);
        note.set_str("date", date.clone());
        if let Some(agent) = &req.agent {
            note.set_str("agent", agent.clone());
        }
        note.set_str("trust_level", trust.as_str());
        note.set_str("origin_kind", req.origin_kind.as_str());
        if let Some(source_agent) = req.source_agent.clone().or(req.agent.clone()) {
            note.set_str("source_agent", source_agent);
        }
        match &req.source_ref {
            Some(value) => note.set_str("source_ref", value.clone()),
            None => note.set_null("source_ref"),
        }
        match &supersedes {
            Some(value) => note.set_str("supersedes", value.clone()),
            None => note.set_null("supersedes"),
        }
        note.set_str("valid_from", valid_from.clone());
        note.set_null("valid_to");
        note.set_u32("revision", revision);

        // Hash the on-disk representation so verify recomputes the same digest.
        let preview = Note::parse(&note.render()?)?;
        let hash = canonical_note_hash(&preview.raw, &preview.body)?;
        note.set_str("hash", hash.clone());
        let prev_hash = self
            .audit
            .read_all()?
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(crate::hash::genesis_hash);
        note.set_str("prev_hash", prev_hash);

        let filename = unique_filename(
            &self.config.vault_root,
            &req.namespace,
            &date,
            &slugify(&req.title),
            revision,
        )?;
        let relative = note_relative_path(&req.namespace, &filename)?;
        write_note(&self.config.vault_root, &relative, &note)?;

        let op = if supersedes.is_some() {
            "supersede"
        } else {
            "write"
        };
        self.audit.append(crate::audit::AuditAppend {
            ts: &now,
            op,
            id: &id,
            namespace: &req.namespace,
            client_id: &req.client_id,
            trust_level: trust,
            content_hash: &hash,
        })?;

        let indexed = indexed_from_note(&note, &relative.to_string_lossy(), &id)?;
        self.index.upsert_note(&indexed)?;
        if let Some(prev_id) = supersedes.take() {
            self.index.set_valid_to(&prev_id, &valid_from)?;
        }

        Ok(WriteResult {
            id,
            path: relative,
            hash,
            trust_level: trust,
            revision,
        })
    }

    pub fn get(&self, id: &str) -> Result<Note> {
        self.load_note_by_id(id)
    }

    pub fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>> {
        self.index.search(query)
    }

    pub fn reindex(&mut self) -> Result<usize> {
        drop_index(&mut self.index, &self.config.index_path())?;
        self.index = Index::open(self.config.index_path())?;
        self.index.clear()?;

        let mut count = 0usize;
        for entry in WalkDir::new(&self.config.vault_root)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            let relative = path
                .strip_prefix(fs::canonicalize(&self.config.vault_root)?)
                .or_else(|_| path.strip_prefix(&self.config.vault_root))
                .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
            let _ = resolve_in_vault(&self.config.vault_root, relative)?;
            let note = read_note(&self.config.vault_root, relative)?;
            let fallback_id = fallback_id(relative);
            let indexed = indexed_from_note(&note, &relative.to_string_lossy(), &fallback_id)?;
            self.index.upsert_note(&indexed)?;
            count += 1;
        }
        self.index.apply_supersede_windows()?;
        Ok(count)
    }

    pub fn verify(&self) -> Result<VerifyReport> {
        let entries = self.audit.read_all()?;
        let mut notes = Vec::new();
        for entry in WalkDir::new(&self.config.vault_root)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            let relative = path
                .strip_prefix(&self.config.vault_root)
                .or_else(|_| {
                    path.strip_prefix(fs::canonicalize(&self.config.vault_root).unwrap_or_default())
                })
                .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
            let note = read_note(&self.config.vault_root, relative)?;
            if let Some(id) = note.id() {
                notes.push((id, note));
            }
        }
        Ok(verify_notes(&entries, &notes))
    }

    pub fn audit_path(&self) -> &Path {
        self.audit.path()
    }

    pub fn index_path(&self) -> &Path {
        self.index.path()
    }

    fn load_note_by_id(&self, id: &str) -> Result<Note> {
        if let Some(indexed) = self.index.get(id)? {
            return read_note(&self.config.vault_root, Path::new(&indexed.path));
        }
        for entry in WalkDir::new(&self.config.vault_root)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            if let Ok(relative) = path.strip_prefix(&self.config.vault_root) {
                if let Ok(note) = read_note(&self.config.vault_root, relative) {
                    if note.id().as_deref() == Some(id) {
                        return Ok(note);
                    }
                }
            }
        }
        Err(Error::NotFound(id.to_string()))
    }
}

fn ensure_body(title: &str, body: &str) -> String {
    if body.trim_start().starts_with('#') {
        body.to_string()
    } else {
        format!("# {title}\n\n{body}")
    }
}

fn unique_filename(
    vault_root: &Path,
    namespace: &str,
    date: &str,
    slug: &str,
    revision: u32,
) -> Result<String> {
    let mut candidate = revision_filename(date, slug, revision);
    let mut n = revision;
    loop {
        let relative = note_relative_path(namespace, &candidate)?;
        let path = resolve_in_vault(vault_root, &relative)?;
        if !path.exists() {
            return Ok(candidate);
        }
        n += 1;
        candidate = revision_filename(date, slug, n);
    }
}

fn fallback_id(relative: &Path) -> String {
    let digest = blake3::hash(relative.to_string_lossy().as_bytes());
    format!("path-{}", &digest.to_hex()[..26])
}

fn drop_index(index: &mut Index, path: &Path) -> Result<()> {
    // Close the current connection before deleting WAL files.
    let placeholder = Index::open(path.with_extension("sqlite.rebuild-tmp"))?;
    let old = std::mem::replace(index, placeholder);
    drop(old);
    remove_db_files(path)?;
    let tmp = path.with_extension("sqlite.rebuild-tmp");
    remove_db_files(&tmp)?;
    Ok(())
}
