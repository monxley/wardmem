use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ulid::Ulid;
use walkdir::WalkDir;

use crate::acl::{authorize_namespace, require, Capability, Principal, TokenStore};
use crate::audit::{verify_notes, AuditEntry, AuditLog, VerifyReport};
use crate::clock::{now_rfc3339, today_utc};
use crate::error::{Error, Result};
use crate::guard::{scan_text, GuardMode};
use crate::hash::canonical_note_hash;
use crate::index::{indexed_from_note, remove_db_files, Index, SearchHit, SearchQuery};
use crate::path::{
    note_relative_path, resolve_in_vault, revision_filename, slugify, validate_namespace,
};
use crate::policy::assign_trust;
use crate::types::{OriginKind, TrustLevel};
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
    pub write_verified: bool,
    pub force_trust: Option<TrustLevel>,
    pub audit_op: Option<String>,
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
            write_verified: false,
            force_trust: None,
            audit_op: None,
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
    pub warnings: Vec<String>,
}

pub struct MemoryStore {
    config: StoreConfig,
    audit: AuditLog,
    index: Index,
    tokens: TokenStore,
    guard_mode: GuardMode,
}

impl MemoryStore {
    pub fn open(config: StoreConfig) -> Result<Self> {
        fs::create_dir_all(&config.vault_root)?;
        fs::create_dir_all(&config.data_dir)?;
        let audit = AuditLog::open(config.audit_path())?;
        let index = Index::open(config.index_path())?;
        let tokens = TokenStore::open(config.data_dir.join("tokens.json"))?;
        Ok(Self {
            config,
            audit,
            index,
            tokens,
            guard_mode: GuardMode::Reject,
        })
    }

    pub fn set_guard_mode(&mut self, mode: GuardMode) {
        self.guard_mode = mode;
    }

    pub fn guard_mode(&self) -> GuardMode {
        self.guard_mode
    }

    pub fn log_reject_secret(
        &mut self,
        namespace: &str,
        client_id: &str,
        rule_ids: &[String],
    ) -> Result<()> {
        let now = now_rfc3339();
        self.audit.append(crate::audit::AuditAppend {
            ts: &now,
            op: "reject_secret",
            id: "",
            namespace,
            client_id,
            trust_level: TrustLevel::Quarantined,
            content_hash: "",
            rule_ids,
        })?;
        Ok(())
    }

    pub fn tokens_mut(&mut self) -> &mut TokenStore {
        &mut self.tokens
    }

    pub fn authenticate(&self, token: &str) -> Result<Principal> {
        self.tokens.authenticate(token)
    }

    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    pub fn write(&mut self, req: WriteRequest) -> Result<WriteResult> {
        self.write_as(&Principal::local_owner(), req)
    }

    pub fn propose(&mut self, principal: &Principal, req: WriteRequest) -> Result<WriteResult> {
        require(principal, Capability::Propose)?;
        let mut req = req;
        req.write_verified = false;
        self.write_as(principal, req)
    }

    pub fn write_verified(
        &mut self,
        principal: &Principal,
        req: WriteRequest,
    ) -> Result<WriteResult> {
        require(principal, Capability::WriteVerified)?;
        let mut req = req;
        req.write_verified = true;
        self.write_as(principal, req)
    }

    fn write_as(&mut self, principal: &Principal, mut req: WriteRequest) -> Result<WriteResult> {
        validate_namespace(&req.namespace)?;
        authorize_namespace(principal, Some(&req.namespace))?;
        if req.write_verified {
            require(principal, Capability::WriteVerified)?;
        } else if !principal.has(Capability::Propose) && !principal.has(Capability::WriteVerified) {
            return Err(Error::Unauthorized);
        }
        req.client_id = principal.client_id.clone();

        let mut report = scan_text(&format!("{}\n{}", req.title, req.body), self.guard_mode);
        if report.has_secrets() {
            if self.guard_mode == GuardMode::Reject {
                let rule_ids = report.secret_rule_ids();
                let now = now_rfc3339();
                let _ = self.audit.append(crate::audit::AuditAppend {
                    ts: &now,
                    op: "reject_secret",
                    id: "",
                    namespace: &req.namespace,
                    client_id: &principal.client_id,
                    trust_level: TrustLevel::Quarantined,
                    content_hash: "",
                    rule_ids: &rule_ids,
                });
                return Err(Error::GuardRejected { rule_ids });
            }
            req.body = crate::guard::secrets::redact_secrets(&req.body);
            req.title = crate::guard::secrets::redact_secrets(&req.title);
            report = scan_text(&format!("{}\n{}", req.title, req.body), self.guard_mode);
        }

        let mut revision = 1u32;
        let mut supersedes = req.supersedes.clone();
        if let Some(prev_id) = &req.supersedes {
            let previous = match self.load_note_by_id(prev_id) {
                Ok(note) => note,
                Err(Error::NotFound(_)) if !principal_is_wildcard(principal) => {
                    return Err(Error::Unauthorized);
                }
                Err(err) => return Err(err),
            };
            let previous_namespace = previous.namespace().unwrap_or_default();
            if previous_namespace != req.namespace
                || !principal.allows_namespace(&previous_namespace)
            {
                return Err(Error::Unauthorized);
            }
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

        let injection = report.has_heuristics();
        let trust = if let Some(forced) = req.force_trust {
            forced
        } else {
            assign_trust(req.origin_kind, principal, req.write_verified, injection)
        };
        let warnings = report.heuristic_rule_ids();
        let id = Ulid::generate().to_string();
        let now = now_rfc3339();
        let date = req.date.clone().unwrap_or_else(today_utc);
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

        let op = if let Some(op) = req.audit_op.as_deref() {
            op
        } else if supersedes.is_some() {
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
            rule_ids: &warnings,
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
            warnings,
        })
    }

    pub fn get(&self, id: &str) -> Result<Note> {
        self.load_note_by_id(id)
    }

    pub fn get_as(&self, principal: &Principal, id: &str) -> Result<Note> {
        require(principal, Capability::Read)?;
        let note = self.load_note_by_id(id).map_err(|_| Error::Unauthorized)?;
        let namespace = note.namespace().unwrap_or_default();
        if !principal.allows_namespace(&namespace) {
            return Err(Error::Unauthorized);
        }
        if note.trust_level() == TrustLevel::Quarantined && !principal.has(Capability::Promote) {
            return Err(Error::Unauthorized);
        }
        Ok(note)
    }

    pub fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>> {
        self.index.search(query)
    }

    pub fn search_as(&self, principal: &Principal, query: SearchQuery) -> Result<Vec<SearchHit>> {
        self.search_as_deadline(principal, query, None)
    }

    pub fn search_as_deadline(
        &self,
        principal: &Principal,
        query: SearchQuery,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<SearchHit>> {
        require(principal, Capability::Read)?;
        authorize_namespace(principal, query.namespace.as_deref())?;
        if query.include_quarantined && !principal.has(Capability::Promote) {
            return Err(Error::Unauthorized);
        }
        let allowed = if principal_is_wildcard(principal) {
            None
        } else {
            Some(principal.namespaces.as_slice())
        };
        let hits = self
            .index
            .search_scoped_deadline(&query, allowed, deadline)?;
        Ok(hits
            .into_iter()
            .filter(|hit| principal.allows_namespace(&hit.namespace))
            .collect())
    }

    pub fn history_as(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        since_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>> {
        self.history_as_filtered(principal, None, namespace, since_seq, limit)
    }

    pub fn history_as_filtered(
        &self,
        principal: &Principal,
        id: Option<&str>,
        namespace: Option<&str>,
        since_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>> {
        require(principal, Capability::Read)?;
        authorize_namespace(principal, namespace)?;
        let mut entries = self.audit.read_all()?;
        entries.retain(|entry| {
            principal.allows_namespace(&entry.namespace)
                && namespace.map(|ns| entry.namespace == ns).unwrap_or(true)
                && id.map(|wanted| entry.id == wanted).unwrap_or(true)
                && since_seq.map(|seq| entry.seq >= seq).unwrap_or(true)
        });
        let limit = limit.max(1);
        if entries.len() > limit {
            entries.truncate(limit);
        }
        Ok(entries)
    }

    pub fn indexed_as(&self, principal: &Principal, id: &str) -> Result<crate::index::IndexedNote> {
        require(principal, Capability::Read)?;
        let indexed = self.index.get(id)?.ok_or(Error::Unauthorized)?;
        if !principal.allows_namespace(&indexed.namespace) {
            return Err(Error::Unauthorized);
        }
        Ok(indexed)
    }

    pub fn export_namespace(
        &self,
        principal: &Principal,
        namespace: &str,
        out_dir: &Path,
        export_root: &Path,
    ) -> Result<usize> {
        require(principal, Capability::Promote)?;
        if !principal_is_wildcard(principal) {
            return Err(Error::Unauthorized);
        }
        authorize_namespace(principal, Some(namespace))?;
        validate_namespace(namespace)?;
        if out_dir.is_absolute() {
            return Err(Error::PathEscape(out_dir.to_path_buf()));
        }
        for component in out_dir.components() {
            match component {
                std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_) => {
                    return Err(Error::PathEscape(out_dir.to_path_buf()));
                }
                std::path::Component::CurDir | std::path::Component::Normal(_) => {}
            }
        }

        fs::create_dir_all(export_root)?;
        let dest = resolve_in_vault(export_root, out_dir)?;
        fs::create_dir_all(&dest)?;
        let dest = resolve_in_vault(export_root, out_dir)?;

        let ns_dir = resolve_in_vault(&self.config.vault_root, Path::new(namespace))?;
        if !ns_dir.exists() {
            return Ok(0);
        }
        let vault_root = fs::canonicalize(&self.config.vault_root)?;

        let mut count = 0usize;
        for entry in WalkDir::new(&ns_dir)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                let resolved = fs::canonicalize(path)?;
                if !resolved.starts_with(&vault_root) {
                    return Err(Error::PathEscape(path.to_path_buf()));
                }
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            if path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            let source_rel = path
                .strip_prefix(&vault_root)
                .or_else(|_| path.strip_prefix(&self.config.vault_root))
                .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
            let _ = resolve_in_vault(&self.config.vault_root, source_rel)?;
            let relative = path
                .strip_prefix(&ns_dir)
                .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
            let dest_rel = out_dir.join(relative);
            let target = resolve_in_vault(export_root, &dest_rel)?;
            if let Some(parent_rel) = dest_rel.parent() {
                if !parent_rel.as_os_str().is_empty() {
                    let _ = resolve_in_vault(export_root, parent_rel)?;
                    fs::create_dir_all(target.parent().unwrap_or(&dest))?;
                }
            }
            let target = resolve_in_vault(export_root, &dest_rel)?;
            fs::copy(path, &target)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn verify_as(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
    ) -> Result<VerifyReport> {
        require(principal, Capability::Read)?;
        authorize_namespace(principal, namespace)?;
        self.verify_scoped(principal, namespace)
    }

    pub fn promote(
        &mut self,
        principal: &Principal,
        id: &str,
        to: TrustLevel,
        _reason: &str,
    ) -> Result<WriteResult> {
        require(principal, Capability::Promote)?;
        if !matches!(to, TrustLevel::AgentDraft | TrustLevel::Verified) {
            return Err(Error::Unauthorized);
        }
        let note = self.get_as_for_promote(principal, id)?;
        let mut req = WriteRequest::new(
            note.namespace().unwrap_or_else(|| "default".to_string()),
            note.title(),
            note.body.clone(),
        );
        req.origin_kind = OriginKind::Owner;
        req.supersedes = Some(id.to_string());
        req.expected_hash = note.get_str("hash");
        req.write_verified = to == TrustLevel::Verified;
        req.tags = note.tags();
        req.force_trust = Some(to);
        self.write_as(principal, req)
    }

    pub fn revoke(&mut self, principal: &Principal, id: &str, _reason: &str) -> Result<()> {
        require(principal, Capability::Promote)?;
        let note = self.get_as_for_promote(principal, id)?;
        let namespace = note.namespace().unwrap_or_default();
        authorize_namespace(principal, Some(&namespace))?;
        let now = now_rfc3339();
        self.index.set_valid_to(id, &now)?;
        let hash = note.get_str("hash").unwrap_or_default();
        self.audit.append(crate::audit::AuditAppend {
            ts: &now,
            op: "revoke",
            id,
            namespace: &namespace,
            client_id: &principal.client_id,
            trust_level: note.trust_level(),
            content_hash: &hash,
            rule_ids: &[],
        })?;
        Ok(())
    }

    fn get_as_for_promote(&self, principal: &Principal, id: &str) -> Result<Note> {
        let note = self.load_note_by_id(id).map_err(|_| Error::Unauthorized)?;
        let namespace = note.namespace().unwrap_or_default();
        if !principal.allows_namespace(&namespace) {
            return Err(Error::Unauthorized);
        }
        Ok(note)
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
        let warnings = self.index.apply_supersede_windows()?;
        for warning in &warnings {
            eprintln!("{warning}");
        }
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
        let mut report = verify_notes(&entries, &notes);
        if report.ok {
            let warnings = cross_namespace_supersede_warnings(&notes, |_| true, true);
            if let Some(reason) = warnings.into_iter().next() {
                report.ok = false;
                report.failure = Some(crate::audit::VerifyFailure { seq: 0, reason });
            }
        }
        Ok(report)
    }

    fn verify_scoped(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
    ) -> Result<VerifyReport> {
        let entries = self.audit.read_all()?;
        let journal = crate::audit::verify_journal(&entries);
        let visible_entries = entries
            .iter()
            .filter(|entry| entry_visible(principal, namespace, &entry.namespace))
            .count() as u64;

        if !journal.ok {
            let visible = journal
                .failure
                .as_ref()
                .and_then(|failure| entries.iter().find(|entry| entry.seq == failure.seq))
                .map(|entry| entry_visible(principal, namespace, &entry.namespace))
                .unwrap_or(false);
            if !visible {
                return Ok(generic_verify_failure(visible_entries, &journal.head_hash));
            }
            return Ok(VerifyReport {
                entries: visible_entries,
                ..journal
            });
        }

        let notes = self.load_all_notes()?;
        for (id, note) in &notes {
            let note_ns = note.namespace().unwrap_or_default();
            let Some(entry) = entries.iter().rev().find(|e| e.id == *id) else {
                continue;
            };
            let mismatch = match note.content_hash() {
                Ok(actual) => {
                    actual != entry.content_hash
                        || note
                            .get_str("hash")
                            .map(|stored| stored != actual)
                            .unwrap_or(false)
                }
                Err(_) => true,
            };
            if !mismatch {
                continue;
            }
            if entry_visible(principal, namespace, &note_ns) {
                return Ok(VerifyReport {
                    ok: false,
                    entries: visible_entries,
                    head_hash: journal.head_hash,
                    failure: Some(crate::audit::VerifyFailure {
                        seq: entry.seq,
                        reason: format!("note {id} content hash mismatch: file was modified"),
                    }),
                });
            }
            return Ok(generic_verify_failure(visible_entries, &journal.head_hash));
        }

        let warnings = cross_namespace_supersede_warnings(
            &notes,
            |note_ns| entry_visible(principal, namespace, note_ns),
            principal_is_wildcard(principal) && namespace.is_none(),
        );
        if let Some(reason) = warnings.into_iter().next() {
            return Ok(VerifyReport {
                ok: false,
                entries: visible_entries,
                head_hash: journal.head_hash,
                failure: Some(crate::audit::VerifyFailure { seq: 0, reason }),
            });
        }

        Ok(VerifyReport {
            ok: true,
            entries: visible_entries,
            head_hash: journal.head_hash,
            failure: None,
        })
    }

    fn load_all_notes(&self) -> Result<Vec<(String, Note)>> {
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
        Ok(notes)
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

fn principal_is_wildcard(principal: &Principal) -> bool {
    principal.namespaces.iter().any(|ns| ns == "*")
}

fn note_namespace(note: &Note) -> String {
    note.namespace().unwrap_or_else(|| "default".to_string())
}

fn cross_namespace_supersede_warnings(
    notes: &[(String, Note)],
    visible: impl Fn(&str) -> bool,
    include_foreign_namespace: bool,
) -> Vec<String> {
    let by_id: HashMap<&str, &Note> = notes.iter().map(|(id, note)| (id.as_str(), note)).collect();
    let mut warnings = Vec::new();
    for (id, note) in notes {
        let Some(prev_id) = note.get_str("supersedes") else {
            continue;
        };
        let Some(prev) = by_id.get(prev_id.as_str()) else {
            continue;
        };
        let note_ns = note_namespace(note);
        let prev_ns = note_namespace(prev);
        if note_ns == prev_ns {
            continue;
        }
        if !visible(&note_ns) {
            continue;
        }
        let prev_namespace = if include_foreign_namespace {
            Some(prev_ns.as_str())
        } else {
            None
        };
        warnings.push(crate::index::cross_namespace_supersede_warning(
            id,
            &note_ns,
            &prev_id,
            prev_namespace,
        ));
    }
    warnings
}

fn entry_visible(principal: &Principal, requested: Option<&str>, namespace: &str) -> bool {
    principal.allows_namespace(namespace) && requested.map(|ns| ns == namespace).unwrap_or(true)
}

fn generic_verify_failure(entries: u64, head_hash: &str) -> VerifyReport {
    VerifyReport {
        ok: false,
        entries,
        head_hash: head_hash.to_string(),
        failure: Some(crate::audit::VerifyFailure {
            seq: 0,
            reason: "audit chain integrity failed".to_string(),
        }),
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
