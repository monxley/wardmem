use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ulid::Ulid;
use walkdir::WalkDir;

use crate::acl::{authorize_namespace, require, Capability, Principal, Role, TokenStore};
use crate::audit::{verify_notes, AuditEntry, AuditLog, VerifyReport};
use crate::clock::{now_rfc3339, today_utc};
use crate::engine::trust::{apply_verify, consolidation_gate, TrustVector};
use crate::engine::{
    activation, belief_key, dag_hash, dag_hash_matches, derived_closure, fact_visible_as_of,
    hybrid_fuse, pack_budgeted, parse_parent_hashes, record_now_unix, resolve_belief, unix_seconds,
    AuthorityWrite, BeliefDecision, HybridCandidate, PackCandidate,
};
use crate::error::{Error, Result};
use crate::guard::anomaly::{supersedes_anomalies, EntryFeatures, NamespaceBaseline};
use crate::guard::{scan_text, GuardMode};
use crate::hash::canonical_note_hash;
use crate::index::{
    indexed_from_note, namespace_index_path, remove_db_files, Index, NamespaceIndexes, SearchHit,
    SearchQuery,
};
use crate::ops::config::PolicyConfig;
use crate::ops::limits::{check_payload, CircuitBreaker, RateLimiter};
use crate::path::{
    note_relative_path, resolve_in_namespace, resolve_in_vault, revision_filename, slugify,
    validate_namespace,
};
use crate::policy::assign_trust;
use crate::types::{taint_for_origin, Authority, BeliefState, MemoryPhase};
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

    pub fn namespace_index_path(&self, namespace: &str) -> PathBuf {
        namespace_index_path(&self.data_dir, namespace)
    }
}

#[derive(Debug, Clone)]
pub struct WriteRequest {
    pub author: Option<String>,
    pub purpose: Option<String>,
    pub local_time: Option<String>,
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
    pub valid_to: Option<String>,
    pub recorded_at: Option<String>,
    pub parent_hashes: Vec<String>,
    pub entity: Option<String>,
    pub attribute: Option<String>,
    pub authority: Option<Authority>,
    pub source_kind: Option<String>,
    pub taint: Option<bool>,
    pub derived_from: Vec<String>,
    pub phase: Option<MemoryPhase>,
    pub pinned: bool,
    pub summary: Option<String>,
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
            author: None,
            purpose: None,
            local_time: None,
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
            valid_to: None,
            recorded_at: None,
            parent_hashes: Vec::new(),
            entity: None,
            attribute: None,
            authority: None,
            source_kind: None,
            taint: None,
            derived_from: Vec::new(),
            phase: None,
            pinned: false,
            summary: None,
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
    pub anomaly_score: Option<f64>,
    pub idempotent: bool,
    pub belief_state: String,
}

#[derive(Debug, Clone, Default)]
pub struct IntegritySnapshot {
    pub index_vault_drift: std::collections::BTreeMap<String, u64>,
    pub orphan_revisions: std::collections::BTreeMap<String, u64>,
    pub churn_ratio_1h: std::collections::BTreeMap<String, f64>,
}

pub struct MemoryStore {
    config: StoreConfig,
    audit: AuditLog,
    index: Index,
    ns_indexes: NamespaceIndexes,
    tokens: TokenStore,
    guard_mode: GuardMode,
    policy: PolicyConfig,
    limiter: RateLimiter,
    read_limiter: std::sync::Mutex<RateLimiter>,
    breaker: CircuitBreaker,
    baselines: HashMap<String, NamespaceBaseline>,
    sync_trust: HashMap<String, TrustLevel>,
    #[cfg(feature = "test-hooks")]
    split_fail_after_atom: Option<usize>,
    #[cfg(feature = "test-hooks")]
    audit_fail_flush: bool,
    #[cfg(feature = "test-hooks")]
    split_crash_after_commit: bool,
}

impl MemoryStore {
    pub fn open(config: StoreConfig) -> Result<Self> {
        fs::create_dir_all(&config.vault_root)?;
        fs::create_dir_all(&config.data_dir)?;
        let audit = AuditLog::open(config.audit_path())?;
        let index = Index::open(config.index_path())?;
        let ns_indexes = NamespaceIndexes::open(&config.data_dir)?;
        let tokens = TokenStore::open(config.data_dir.join("tokens.json"))?;
        let policy = PolicyConfig::load(&config.data_dir)?;
        let sync_trust = load_sync_trust(&config.data_dir)?;
        crate::fsutil::set_private(&config.audit_path())?;
        crate::fsutil::set_private(&config.index_path())?;
        let mut baselines = HashMap::new();
        if let Ok(stored) = index.load_baselines() {
            for (ns, payload) in stored {
                if let Ok(baseline) = serde_json::from_str::<NamespaceBaseline>(&payload) {
                    baselines.insert(ns, baseline);
                }
            }
        }
        migrate_legacy_snapshots(&config.data_dir)?;
        let store = Self {
            config,
            audit,
            index,
            ns_indexes,
            tokens,
            guard_mode: GuardMode::Reject,
            policy,
            limiter: RateLimiter::default(),
            read_limiter: Default::default(),
            breaker: CircuitBreaker::default(),
            baselines,
            sync_trust,
            #[cfg(feature = "test-hooks")]
            split_fail_after_atom: None,
            #[cfg(feature = "test-hooks")]
            audit_fail_flush: false,
            #[cfg(feature = "test-hooks")]
            split_crash_after_commit: false,
        };
        store.recover_staging()?;
        store.flush_audit_outbox()?;
        Ok(store)
    }

    /// Open an existing vault without creating files, recovering staging, or flushing the outbox.
    pub fn open_readonly(config: StoreConfig) -> Result<Self> {
        if !config.vault_root.exists() || !config.data_dir.exists() {
            return Err(Error::Message(
                "vault or data directory is missing".to_string(),
            ));
        }
        let audit = AuditLog::open_readonly(config.audit_path())?;
        let index = Index::open_readonly(config.index_path())?;
        let tokens = TokenStore::open(config.data_dir.join("tokens.json"))?;
        let policy = PolicyConfig::load(&config.data_dir)?;
        let sync_trust = load_sync_trust(&config.data_dir)?;
        let mut baselines = HashMap::new();
        if let Ok(stored) = index.load_baselines() {
            for (ns, payload) in stored {
                if let Ok(baseline) = serde_json::from_str::<NamespaceBaseline>(&payload) {
                    baselines.insert(ns, baseline);
                }
            }
        }
        Ok(Self {
            config: config.clone(),
            audit,
            index,
            ns_indexes: NamespaceIndexes::empty(&config.data_dir),
            tokens,
            guard_mode: GuardMode::Reject,
            policy,
            limiter: RateLimiter::default(),
            read_limiter: Default::default(),
            breaker: CircuitBreaker::default(),
            baselines,
            sync_trust,
            #[cfg(feature = "test-hooks")]
            split_fail_after_atom: None,
            #[cfg(feature = "test-hooks")]
            audit_fail_flush: false,
            #[cfg(feature = "test-hooks")]
            split_crash_after_commit: false,
        })
    }

    pub fn staging_leftovers(&self) -> Result<Vec<String>> {
        let mut leftovers = Vec::new();
        let staging = self.config.vault_root.join(".staging");
        if staging.is_dir() {
            for entry in fs::read_dir(&staging)? {
                let entry = entry?;
                leftovers.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        leftovers.sort();
        Ok(leftovers)
    }

    #[cfg(feature = "test-hooks")]
    pub fn set_split_fail_after_atom(&mut self, value: Option<usize>) {
        self.split_fail_after_atom = value;
    }

    #[cfg(feature = "test-hooks")]
    pub fn set_audit_fail_flush(&mut self, value: bool) {
        self.audit_fail_flush = value;
    }

    #[cfg(feature = "test-hooks")]
    pub fn set_split_crash_after_commit(&mut self, value: bool) {
        self.split_crash_after_commit = value;
    }

    pub fn reload_runtime(&mut self) -> Result<()> {
        self.tokens.reload()?;
        self.policy = PolicyConfig::load(&self.config.data_dir)?;
        Ok(())
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: PolicyConfig) -> Result<()> {
        policy.save(&self.config.data_dir)?;
        self.policy = policy;
        Ok(())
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
        req.force_trust = req
            .force_trust
            .filter(|level| *level == TrustLevel::Quarantined);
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
        req.force_trust = req
            .force_trust
            .filter(|level| *level == TrustLevel::Quarantined);
        self.write_as(principal, req)
    }

    fn admit_write(&mut self, req: AdmitWrite<'_>) -> Result<crate::guard::GuardReport> {
        let AdmitWrite {
            principal,
            namespace,
            title,
            body,
            author,
            purpose,
            local_time,
            source_ref,
        } = req;
        crate::index::validate_attribution(author, purpose, local_time)?;
        if source_ref.is_some_and(|value| value.len() > 512) {
            return Err(Error::Message(
                "source_ref must be at most 512 bytes".to_string(),
            ));
        }
        if author.is_some_and(|value| value.len() > 512) {
            return Err(Error::Message(
                "author must be at most 512 bytes".to_string(),
            ));
        }
        if purpose.is_some_and(|value| value.len() > 512) {
            return Err(Error::Message(
                "purpose must be at most 512 bytes".to_string(),
            ));
        }
        check_payload(title, body, self.policy.max_payload_bytes)?;
        let mut limit = self.policy.rate_limit_per_minute;
        if principal.role == Role::ExternalAgent {
            let external = self.policy.external_agent_rate_limit_per_minute;
            if limit == 0 || (external != 0 && external < limit) {
                limit = external;
            }
        }
        self.limiter.check(&principal.client_id, limit)?;
        if self.breaker.is_open(namespace) && !principal_is_owner(principal) {
            crate::metrics::global().inc_acl_denied();
            self.breaker
                .record_reject(namespace, self.policy.circuit_breaker_threshold);
            return Err(Error::Unauthorized);
        }
        let mut report = scan_text(&format!("{title}\n{body}"), self.guard_mode);
        if report.has_secrets() {
            if self.guard_mode == GuardMode::Reject {
                let rule_ids = report.secret_rule_ids();
                let now = now_rfc3339();
                let _ = self.audit.append(crate::audit::AuditAppend {
                    ts: &now,
                    op: "reject_secret",
                    id: "",
                    namespace,
                    client_id: &principal.client_id,
                    trust_level: TrustLevel::Quarantined,
                    content_hash: "",
                    rule_ids: &rule_ids,
                });
                return Err(Error::GuardRejected { rule_ids });
            }
            *body = crate::guard::secrets::redact_secrets(body);
            *title = crate::guard::secrets::redact_secrets(title);
            report = scan_text(&format!("{title}\n{body}"), self.guard_mode);
        }
        Ok(report)
    }

    fn score_write(&mut self, req: ScoreWrite<'_>) -> ScoredWrite {
        let ScoreWrite {
            principal,
            origin,
            namespace,
            title,
            body,
            tags,
            write_verified,
            force_trust,
            taint,
            entity,
        } = req;
        let injection = scan_text(&format!("{title}\n{body}"), self.guard_mode).has_heuristics();
        let mut trust = if let Some(forced) = force_trust {
            forced
        } else {
            assign_trust(origin, principal, write_verified, injection)
        };
        let owner = principal_is_owner(principal);
        let mut anomaly_score = None;
        let mut observation = None;
        let score_anomaly = !owner && (!write_verified || origin != OriginKind::Owner);
        let taint_flag = taint.unwrap_or_else(|| taint_for_origin(origin));
        if score_anomaly {
            let baseline = self.baselines.get(namespace).cloned().unwrap_or_default();
            let features = EntryFeatures::from_note(
                title,
                body,
                tags,
                origin,
                entity,
                taint_flag,
                &baseline.entities,
            );
            let scored = crate::guard::anomaly::score_entry(
                &features,
                &baseline,
                self.policy.anomaly_threshold,
            );
            anomaly_score = Some(scored.score);
            if scored.flagged {
                trust = TrustLevel::Quarantined;
                crate::metrics::global().inc_anomaly_reject();
                self.breaker
                    .record_reject(namespace, self.policy.circuit_breaker_threshold);
            } else {
                observation = Some(features);
            }
        }
        let quarantine_first = self.policy.quarantine_first(namespace)
            && !owner
            && !principal.has(Capability::Promote);
        let belief = if trust == TrustLevel::Quarantined {
            BeliefState::Quarantined
        } else if principal.role == Role::Agent || quarantine_first {
            BeliefState::Proposed
        } else {
            BeliefState::Active
        };
        ScoredWrite {
            trust,
            belief,
            anomaly_score,
            observation,
            taint: taint_flag,
        }
    }

    fn write_as(&mut self, principal: &Principal, mut req: WriteRequest) -> Result<WriteResult> {
        self.check_policy(principal, Some(&req.namespace), Some(req.origin_kind))?;
        crate::index::validate_attribution(
            req.author.as_deref(),
            req.purpose.as_deref(),
            req.local_time.as_deref(),
        )?;
        if req.write_verified {
            require(principal, Capability::WriteVerified)?;
        } else if !principal.has(Capability::Propose) && !principal.has(Capability::WriteVerified) {
            return Err(Error::Unauthorized);
        }
        req.client_id = principal.client_id.clone();
        let namespace = req.namespace.clone();
        let author = req.author.clone();
        let purpose = req.purpose.clone();
        let local_time = req.local_time.clone();
        let source_ref = req.source_ref.clone();
        let report = self.admit_write(AdmitWrite {
            principal,
            namespace: &namespace,
            title: &mut req.title,
            body: &mut req.body,
            author: author.as_deref(),
            purpose: purpose.as_deref(),
            local_time: local_time.as_deref(),
            source_ref: source_ref.as_deref(),
        })?;

        let mut revision = 1u32;
        let supersedes = req.supersedes.clone();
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

        let scored = self.score_write(ScoreWrite {
            principal,
            origin: req.origin_kind,
            namespace: &req.namespace,
            title: &req.title,
            body: &req.body,
            tags: &req.tags,
            write_verified: req.write_verified,
            force_trust: req.force_trust,
            taint: req.taint,
            entity: req.entity.as_deref(),
        });
        let trust = scored.trust;
        let owner = principal_is_owner(principal);
        let anomaly_score = scored.anomaly_score;
        let observation = scored.observation;
        let mut belief_state = scored.belief;

        // A retry can only reuse a note with the same authorization outcome.
        if req.supersedes.is_none() {
            if let Some(existing) = self.find_idempotent(&req, trust, belief_state)? {
                return Ok(existing);
            }
        }
        if let Some(features) = observation {
            self.baselines
                .entry(req.namespace.clone())
                .or_default()
                .observe(&features);
            if let Ok(payload) = serde_json::to_string(
                self.baselines
                    .get(&req.namespace)
                    .unwrap_or(&NamespaceBaseline::default()),
            ) {
                let _ = self.index.save_baseline(&req.namespace, &payload);
            }
        }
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
        for (key, value) in [
            ("author", &req.author),
            ("purpose", &req.purpose),
            ("local_time", &req.local_time),
        ] {
            if let Some(value) = value {
                note.set_str(key, value.clone());
            }
        }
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
        match &req.valid_to {
            Some(value) => note.set_str("valid_to", value.clone()),
            None => note.set_null("valid_to"),
        }
        note.set_u32("revision", revision);

        let recorded_at = req.recorded_at.clone().unwrap_or_else(|| now.clone());
        note.set_str("recorded_at", recorded_at.clone());
        let mut parent_hashes = parse_parent_hashes(&req.parent_hashes);
        if let Some(prev_id) = &supersedes {
            if let Ok(previous) = self.load_note_by_id(prev_id) {
                if let Some(prev_hash) = previous.get_str("hash") {
                    parent_hashes.push(prev_hash);
                }
                if let Some(prev_dag) = previous.get_str("dag_hash") {
                    parent_hashes.push(prev_dag);
                }
            }
        }
        if let Ok(existing) = self.index.all_notes() {
            if let Some(head) = existing
                .iter()
                .filter(|item| item.namespace == req.namespace)
                .filter_map(|item| item.dag_hash.clone())
                .next_back()
            {
                parent_hashes.push(head);
            }
        }
        parent_hashes = parse_parent_hashes(&parent_hashes);
        note.set_list("parent_hashes", &parent_hashes);

        let authority = req.authority.unwrap_or_else(|| {
            Authority::from_write(trust, req.origin_kind, owner || req.write_verified)
        });
        note.set_str("authority", authority.as_str());
        let source_kind = req
            .source_kind
            .clone()
            .unwrap_or_else(|| req.origin_kind.as_str().to_string());
        note.set_str("source_kind", source_kind);
        let taint = req
            .taint
            .unwrap_or_else(|| taint_for_origin(req.origin_kind));
        note.set_bool("taint", taint);
        note.set_list("derived_from", &req.derived_from);
        if let Some(entity) = &req.entity {
            note.set_str("entity", entity.clone());
        }
        if let Some(attribute) = &req.attribute {
            note.set_str("attribute", attribute.clone());
        }
        let pinned = req.pinned
            || req.phase == Some(MemoryPhase::Pinned)
            || req
                .tags
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case("pinned"));
        let phase = if pinned {
            MemoryPhase::Pinned
        } else {
            req.phase.unwrap_or(MemoryPhase::Episodic)
        };
        note.set_str("phase", phase.as_str());
        note.set_bool("pinned", pinned);
        if let Some(summary) = &req.summary {
            note.set_str("summary", summary.clone());
        }

        let mut trust_vector = TrustVector::from_trust_level(trust);
        if taint {
            trust_vector = crate::engine::taint::apply_untrusted_taint(
                trust_vector,
                req.origin_kind.as_str(),
                true,
            );
        }
        if trust == TrustLevel::Verified {
            trust_vector = apply_verify(trust_vector, 1.0);
        }
        note.set_str(
            "trust_vector",
            format!(
                "{:.6},{:.6},{:.6},{:.6}",
                trust_vector.p[0], trust_vector.p[1], trust_vector.p[2], trust_vector.p[3]
            ),
        );
        if let Some(score) = anomaly_score {
            note.set_str("anomaly_score", format!("{score:.6}"));
        }
        note.set_str(
            "content_fp",
            content_fingerprint(&req.namespace, &req.title, &req.body),
        );
        let mut conflict_peers = Vec::new();
        let mut implicit_revokes = Vec::new();
        if let (Some(entity), Some(attribute)) = (&req.entity, &req.attribute) {
            let incoming = AuthorityWrite {
                id: id.clone(),
                value: req.body.clone(),
                authority,
            };
            let existing = self.live_beliefs(&req.namespace, entity, attribute)?;
            match resolve_belief(&existing, &incoming) {
                BeliefDecision::Accept => {}
                BeliefDecision::Revise { superseded } => {
                    for prev in superseded {
                        // Explicit replacements are evaluated at the reader's trust threshold.
                        if supersedes.as_ref() == Some(&prev)
                            || belief_state != BeliefState::Active
                            || req.valid_to.is_some()
                        {
                            continue;
                        }
                        implicit_revokes.push(prev);
                    }
                }
                BeliefDecision::KeepExisting => {}
                BeliefDecision::Conflict { .. } if belief_state != BeliefState::Active => {}
                BeliefDecision::Conflict { peers } => {
                    belief_state = BeliefState::Conflict;
                    conflict_peers = peers;
                }
            }
        }
        note.set_str("belief_state", belief_state.as_str());

        // Hash the on-disk representation so verify recomputes the same digest.
        let preview = Note::parse(&note.render()?)?;
        let hash = canonical_note_hash(&preview.raw, &preview.body)?;
        note.set_str("hash", hash.clone());
        let dag = dag_hash(
            &hash,
            &parent_hashes,
            &recorded_at,
            &valid_from,
            req.valid_to.as_deref(),
        );
        note.set_str("dag_hash", dag);
        let prev_hash = self.audit.last_hash()?;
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
        let indexed = indexed_from_note(&note, &relative.to_string_lossy(), &id)?;
        self.index.with_immediate(|index| {
            index.upsert_note(&indexed)?;
            index.record_write_label_ns(
                unix_seconds(&recorded_at),
                req.origin_kind.as_str(),
                &req.namespace,
            )?;
            for prev in &implicit_revokes {
                index.set_valid_to(prev, &valid_from)?;
            }
            Ok(())
        })?;
        {
            let ns = self.ns_indexes.ensure(&req.namespace)?;
            ns.upsert_note(&indexed)?;
            ns.record_write_label_ns(
                unix_seconds(&recorded_at),
                req.origin_kind.as_str(),
                &req.namespace,
            )?;
            for prev in &implicit_revokes {
                let _ = ns.set_valid_to(prev, &valid_from);
            }
        }
        let _ = self.index.checkpoint_wal();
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
        for prev in &implicit_revokes {
            let prev_hash = self
                .index
                .get(prev)?
                .map(|note| note.hash)
                .unwrap_or_default();
            self.audit.append(crate::audit::AuditAppend {
                ts: &now,
                op: "revoke",
                id: prev,
                namespace: &req.namespace,
                client_id: &req.client_id,
                trust_level: trust,
                content_hash: &prev_hash,
                rule_ids: &[],
            })?;
        }
        if let Some(prev_id) = supersedes.filter(|_| {
            belief_state == BeliefState::Active
                && trust != TrustLevel::Quarantined
                && req.valid_to.is_none()
        }) {
            self.index.set_superseded_at(&prev_id, &valid_from)?;
            if let Some(ns) = self.ns_indexes.get_mut(&req.namespace) {
                ns.set_superseded_at(&prev_id, &valid_from)?;
            }
        }
        if !conflict_peers.is_empty() {
            for peer in &conflict_peers {
                self.index
                    .set_belief_state(peer, BeliefState::Conflict.as_str())?;
                if let Some(ns) = self.ns_indexes.get_mut(&req.namespace) {
                    ns.set_belief_state(peer, BeliefState::Conflict.as_str())?;
                }
            }
            if let (Some(entity), Some(attribute)) = (&req.entity, &req.attribute) {
                let key = belief_key(&req.namespace, entity, attribute);
                self.index
                    .set_belief_winner(&key, None, BeliefState::Conflict.as_str())?;
            }
        } else if let (Some(entity), Some(attribute)) = (&req.entity, &req.attribute) {
            let key = belief_key(&req.namespace, entity, attribute);
            self.index
                .set_belief_winner(&key, Some(&id), belief_state.as_str())?;
        }

        Ok(WriteResult {
            id,
            path: relative,
            hash,
            trust_level: trust,
            revision,
            warnings,
            anomaly_score,
            idempotent: false,
            belief_state: belief_state.as_str().to_string(),
        })
    }

    pub fn get(&self, id: &str) -> Result<Note> {
        let mut note = self.load_note_by_id(id)?;
        self.redact_note_for_read(&mut note);
        Ok(note)
    }

    fn rule_json_for_read(
        &self,
        namespace: &str,
        note: &crate::index::IndexedNote,
        priority: i64,
    ) -> serde_json::Value {
        let mut value = crate::digest::rule_json(namespace, note, priority);
        if self.guard_mode == GuardMode::Redact {
            if let Some(body) = value.get("body").and_then(|v| v.as_str()) {
                value["body"] = serde_json::json!(crate::guard::secrets::redact_secrets(body));
            }
            if let Some(title) = value.get("title").and_then(|v| v.as_str()) {
                value["title"] = serde_json::json!(crate::guard::secrets::redact_secrets(title));
            }
        }
        value
    }

    fn redact_note_for_read(&self, note: &mut Note) {
        if self.guard_mode != GuardMode::Redact {
            return;
        }
        note.body = crate::guard::secrets::redact_secrets(&note.body);
        let title = crate::guard::secrets::redact_secrets(&note.title());
        note.set_str("title", title);
    }

    fn redact_delta_for_read(&self, value: &mut serde_json::Value) {
        if self.guard_mode != GuardMode::Redact {
            return;
        }
        for key in ["added", "changed", "rules"] {
            if let Some(items) = value.get_mut(key).and_then(|v| v.as_array_mut()) {
                for item in items {
                    if let Some(body) = item.get("body").and_then(|v| v.as_str()) {
                        item["body"] =
                            serde_json::json!(crate::guard::secrets::redact_secrets(body));
                    }
                    if let Some(title) = item.get("title").and_then(|v| v.as_str()) {
                        item["title"] =
                            serde_json::json!(crate::guard::secrets::redact_secrets(title));
                    }
                }
            }
        }
    }

    fn load_note_authorized(&self, principal: &Principal, id: &str) -> Result<Note> {
        self.check_read_limit(principal)?;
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

    pub fn get_as(&self, principal: &Principal, id: &str) -> Result<Note> {
        let mut note = self.load_note_authorized(principal, id)?;
        self.redact_note_for_read(&mut note);
        let _ = self.index.record_access(id, record_now_unix());
        if let Some(ns) = note.namespace() {
            if let Some(index) = self.ns_indexes.get(&ns) {
                let _ = index.record_access(id, record_now_unix());
            }
        }
        Ok(note)
    }

    fn check_policy(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        origin: Option<OriginKind>,
    ) -> Result<()> {
        let origins = self.policy.allowed_origin_kinds.get(&principal.client_id);
        let reason = if namespace.is_some_and(|ns| !principal.allows_namespace(ns)) {
            "namespace denied"
        } else if origins
            .zip(origin)
            .is_some_and(|(allowed, value)| !allowed.contains(&value))
        {
            "origin_kind denied"
        } else {
            if let Some(ns) = namespace {
                validate_namespace(ns)?;
            }
            return Ok(());
        };
        let mut allowed_namespaces = principal.namespaces.clone();
        allowed_namespaces.sort();
        allowed_namespaces.dedup();
        let mut allowed_origin_kinds = origins.map_or_else(
            || vec!["*".to_owned()],
            |values| {
                values
                    .iter()
                    .map(|value| value.as_str().to_owned())
                    .collect::<Vec<_>>()
            },
        );
        allowed_origin_kinds.sort();
        allowed_origin_kinds.dedup();
        Err(Error::UnauthorizedPolicy {
            reason,
            allowed_namespaces,
            allowed_origin_kinds,
        })
    }

    pub fn active_rules_snapshot(
        &self,
        principal: &Principal,
        namespace: &str,
        min_trust: Option<&str>,
    ) -> Result<(String, usize, Vec<serde_json::Value>)> {
        use std::cmp::Reverse;
        self.check_read_limit(principal)?;
        self.check_policy(principal, Some(namespace), None)?;
        let min_trust_raw = min_trust.unwrap_or("agent_draft");
        let min_trust = TrustLevel::parse(min_trust_raw)?;
        let query = SearchQuery {
            namespace: Some(namespace.to_owned()),
            min_trust,
            ..Default::default()
        };
        let mut notes = self
            .index
            .candidates(&query)?
            .into_iter()
            .filter(|n| {
                n.belief_state == "ACTIVE"
                    && n.trust_level != TrustLevel::Quarantined
                    && n.trust_level.meets_min(min_trust)
            })
            .map(|n| {
                let priority = crate::digest::rule_priority(&n);
                (n, priority)
            })
            .collect::<Vec<_>>();
        notes.sort_by(|(a, pa), (b, pb)| {
            (
                Reverse(a.pinned),
                Reverse(pa),
                Reverse(&a.recorded_at),
                &a.id,
            )
                .cmp(&(
                    Reverse(b.pinned),
                    Reverse(pb),
                    Reverse(&b.recorded_at),
                    &b.id,
                ))
        });
        let total_active = notes.len();
        let rules_version = crate::digest::hash_slice(
            namespace,
            min_trust_raw,
            crate::digest::DIGEST_VERSION_LIMIT,
            "full",
            &notes,
        );
        self.remember_snapshot(
            &rules_version,
            crate::digest::VersionSnapshot {
                namespace: namespace.to_owned(),
                min_trust: min_trust_raw.to_owned(),
                limit: crate::digest::DIGEST_VERSION_LIMIT,
                mode: "full".into(),
                members: notes
                    .iter()
                    .map(|(n, priority)| crate::digest::RuleMember::from_note(n, *priority))
                    .collect(),
            },
        )?;
        let rules = notes
            .iter()
            .map(|(n, priority)| self.rule_json_for_read(namespace, n, *priority))
            .collect::<Vec<_>>();
        Ok((rules_version, total_active, rules))
    }

    pub fn active_rules_digest_with(
        &self,
        principal: &Principal,
        request: crate::digest::DigestRequest<'_>,
    ) -> Result<serde_json::Value> {
        use serde_json::json;
        use std::cmp::Reverse;
        let namespace = request.namespace;
        require(principal, Capability::Read)?;
        self.check_read_limit(principal)?;
        self.check_policy(principal, Some(namespace), None)?;
        let min_trust_raw = request.min_trust.unwrap_or("agent_draft");
        let min_trust = TrustLevel::parse(min_trust_raw)?;
        let query = SearchQuery {
            namespace: Some(namespace.to_owned()),
            min_trust,
            ..Default::default()
        };
        let mut notes = self
            .index
            .candidates(&query)?
            .into_iter()
            .filter(|n| {
                n.belief_state == "ACTIVE"
                    && n.trust_level != TrustLevel::Quarantined
                    && n.trust_level.meets_min(min_trust)
            })
            .map(|n| {
                let priority = crate::digest::rule_priority(&n);
                (n, priority)
            })
            .collect::<Vec<_>>();
        notes.sort_by(|(a, pa), (b, pb)| {
            (
                Reverse(a.pinned),
                Reverse(pa),
                Reverse(&a.recorded_at),
                &a.id,
            )
                .cmp(&(
                    Reverse(b.pinned),
                    Reverse(pb),
                    Reverse(&b.recorded_at),
                    &b.id,
                ))
        });
        let total_active = notes.len();
        let slice_limit = request.limit.unwrap_or(50).clamp(1, 200);
        let slice = notes;
        let _ = request.cursor;

        if request.mode == Some("core") {
            return self.hard_rules_core(principal, namespace, min_trust, min_trust_raw, &request);
        }

        let rules_version = crate::digest::hash_slice(
            namespace,
            min_trust_raw,
            crate::digest::DIGEST_VERSION_LIMIT,
            "full",
            &slice,
        );

        if request
            .if_version
            .is_some_and(|version| crate::digest::versions_equal(version, &rules_version))
        {
            return Ok(crate::digest::not_modified(&rules_version));
        }

        for (note, _) in &slice {
            let _ = self.index.record_access(&note.id, record_now_unix());
        }

        self.remember_snapshot(
            &rules_version,
            crate::digest::VersionSnapshot {
                namespace: namespace.to_owned(),
                min_trust: min_trust_raw.to_owned(),
                limit: crate::digest::DIGEST_VERSION_LIMIT,
                mode: "full".into(),
                members: slice
                    .iter()
                    .map(|(n, priority)| crate::digest::RuleMember::from_note(n, *priority))
                    .collect(),
            },
        )?;

        if let Some(since) = request.since_version {
            return self.rules_delta(
                namespace,
                since,
                &rules_version,
                DeltaSlice {
                    min_trust: min_trust_raw,
                    total_active,
                    notes: &slice,
                    mode: "full",
                },
            );
        }

        let rules = slice
            .iter()
            .take(slice_limit)
            .map(|(n, priority)| self.rule_json_for_read(namespace, n, *priority))
            .collect::<Vec<_>>();
        Ok(json!({
            "namespace": namespace,
            "rules_version": rules_version,
            "total_active": total_active, "count": rules.len(), "rules": rules,
        }))
    }

    pub fn active_rules_digest(
        &self,
        principal: &Principal,
        namespace: &str,
        min_trust: Option<&str>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        self.active_rules_digest_with(
            principal,
            crate::digest::DigestRequest {
                namespace,
                min_trust,
                limit,
                ..Default::default()
            },
        )
    }

    fn remember_snapshot(
        &self,
        version: &str,
        snapshot: crate::digest::VersionSnapshot,
    ) -> Result<()> {
        self.index.store_snapshot(version, &snapshot)
    }

    fn hard_rules_core(
        &self,
        principal: &Principal,
        namespace: &str,
        min_trust: TrustLevel,
        min_trust_raw: &str,
        request: &crate::digest::DigestRequest<'_>,
    ) -> Result<serde_json::Value> {
        let query = SearchQuery {
            namespace: Some(namespace.to_owned()),
            min_trust,
            ..Default::default()
        };
        let mut notes = self
            .index
            .candidates(&query)?
            .into_iter()
            .filter(|n| {
                principal.allows_namespace(&n.namespace)
                    && n.belief_state == "ACTIVE"
                    && n.trust_level != TrustLevel::Quarantined
                    && n.trust_level.meets_min(min_trust)
                    && crate::digest::is_hard_rule(n)
            })
            .collect::<Vec<_>>();
        notes.sort_by(|a, b| {
            (
                std::cmp::Reverse(a.pinned),
                std::cmp::Reverse(crate::digest::rule_priority(a)),
                std::cmp::Reverse(&a.recorded_at),
                &a.id,
            )
                .cmp(&(
                    std::cmp::Reverse(b.pinned),
                    std::cmp::Reverse(crate::digest::rule_priority(b)),
                    std::cmp::Reverse(&b.recorded_at),
                    &b.id,
                ))
        });
        let mut core = Vec::new();
        let mut members = Vec::new();
        for note in notes {
            let summary = self
                .load_note_by_id(&note.id)
                .ok()
                .and_then(|loaded| loaded.get_str("summary"));
            let priority = crate::digest::rule_priority(&note);
            members.push(crate::digest::RuleMember::from_note(&note, priority));
            core.push(crate::digest::CoreRule {
                id: note.id.clone(),
                title: note.title.clone(),
                summary: crate::digest::note_summary(&note, summary.as_deref()),
                hash: note.hash.clone(),
            });
        }
        let rules_version = crate::digest::hash_core(namespace, min_trust_raw, &core);
        if request
            .if_version
            .is_some_and(|version| crate::digest::versions_equal(version, &rules_version))
        {
            return Ok(crate::digest::not_modified(&rules_version));
        }
        self.remember_snapshot(
            &rules_version,
            crate::digest::VersionSnapshot {
                namespace: namespace.to_owned(),
                min_trust: min_trust_raw.to_owned(),
                limit: 0,
                mode: "core".into(),
                members,
            },
        )?;
        if let Some(since) = request.since_version {
            if !crate::digest::versions_equal(since, &rules_version)
                && self.index.load_snapshot(since)?.is_none()
            {
                let mut value = crate::digest::build_core(
                    namespace,
                    &rules_version,
                    &core,
                    crate::digest::CORE_TOKEN_BUDGET,
                )?;
                value["full_resync"] = serde_json::json!(true);
                return Ok(value);
            }
        }
        crate::digest::build_core(
            namespace,
            &rules_version,
            &core,
            crate::digest::CORE_TOKEN_BUDGET,
        )
    }

    fn rules_delta(
        &self,
        namespace: &str,
        since_version: &str,
        rules_version: &str,
        slice: DeltaSlice<'_>,
    ) -> Result<serde_json::Value> {
        let previous = self.index.load_snapshot(since_version)?;
        let Some(previous) = previous else {
            let rules = slice
                .notes
                .iter()
                .map(|(n, priority)| self.rule_json_for_read(namespace, n, *priority))
                .collect::<Vec<_>>();
            let mut value =
                crate::digest::full_resync(namespace, rules_version, slice.total_active, rules);
            self.redact_delta_for_read(&mut value);
            return Ok(value);
        };
        if previous.namespace != namespace
            || previous.min_trust != slice.min_trust
            || previous.mode != slice.mode
        {
            let rules = slice
                .notes
                .iter()
                .map(|(n, priority)| self.rule_json_for_read(namespace, n, *priority))
                .collect::<Vec<_>>();
            let mut value =
                crate::digest::full_resync(namespace, rules_version, slice.total_active, rules);
            self.redact_delta_for_read(&mut value);
            return Ok(value);
        }
        let mut removals = HashMap::new();
        let current_ids: std::collections::HashSet<&str> =
            slice.notes.iter().map(|(n, _)| n.id.as_str()).collect();
        for member in &previous.members {
            if current_ids.contains(member.id.as_str()) {
                continue;
            }
            let note = self.index.get(&member.id)?;
            let successor = self.index.has_active_successor(namespace, &member.id)?;
            removals.insert(
                member.id.clone(),
                crate::digest::classify_removal(note.as_ref(), successor),
            );
        }
        let mut value = crate::digest::build_delta(
            namespace,
            since_version,
            rules_version,
            &previous,
            slice.notes,
            &removals,
        );
        self.redact_delta_for_read(&mut value);
        Ok(value)
    }

    fn check_read_limit(&self, principal: &Principal) -> Result<()> {
        require(principal, Capability::Read)?;
        if principal.role == Role::ExternalAgent {
            self.read_limiter
                .lock()
                .map_err(|_| Error::Message("read limiter unavailable".into()))?
                .check(
                    &principal.client_id,
                    self.policy.external_agent_read_rate_limit_per_minute,
                )?;
        }
        Ok(())
    }

    pub fn changes_since(
        &self,
        principal: &Principal,
        cursor: Option<&str>,
        namespace: Option<&str>,
        limit: Option<usize>,
    ) -> Result<serde_json::Value> {
        use serde_json::json;
        self.flush_audit_outbox()?;
        self.check_read_limit(principal)?;
        self.check_policy(principal, namespace, None)?;
        let limit = limit.unwrap_or(50).clamp(1, 200);
        let start_seq = match self.resolve_change_cursor(principal, namespace, cursor)? {
            Some(seq) => seq,
            None => return Ok(full_resync_required()),
        };
        let history = self.audit.read_all()?;
        let mut entries = self.audit.visible_after(start_seq, limit + 1, |entry| {
            change_feed_visible(principal, namespace, entry, &history)
        })?;
        let has_more = entries.len() > limit;
        entries.truncate(limit);
        let next_cursor = if let Some(last) = entries.last() {
            last.entry_hash.clone()
        } else if let Some(token) = cursor {
            token.to_string()
        } else {
            crate::hash::genesis_hash()
        };
        let mut changes = Vec::with_capacity(entries.len());
        for entry in entries {
            let tombstone = matches!(entry.op.as_str(), "retract" | "revoke");
            if tombstone {
                changes.push(json!({
                    "op": entry.op,
                    "id": entry.id,
                    "namespace": entry.namespace,
                    "recorded_at": entry.ts,
                    "cursor": entry.entry_hash,
                }));
                continue;
            }
            let note = self
                .index
                .get(&entry.id)?
                .filter(|n| n.namespace == entry.namespace);
            let n = note.as_ref();
            changes.push(json!({
                "op": entry.op, "id": entry.id, "namespace": entry.namespace,
                "cursor": entry.entry_hash,
                "title": n.map(|v| &v.title),
                "recorded_at": n.and_then(|v| v.recorded_at.as_ref()).unwrap_or(&entry.ts),
                "hash": entry.content_hash, "trust_level": entry.trust_level,
                "supersedes": n.and_then(|v| v.supersedes.as_ref()),
                "author": n.and_then(|v| v.author.as_ref()),
                "purpose": n.and_then(|v| v.purpose.as_ref()),
                "local_time": n.and_then(|v| v.local_time.as_ref()),
            }));
        }
        Ok(json!({
            "cursor": cursor,
            "next_cursor": next_cursor,
            "has_more": has_more,
            "changes": changes,
        }))
    }

    fn resolve_change_cursor(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<Option<u64>> {
        let Some(cursor) = cursor.filter(|value| !value.is_empty()) else {
            return Ok(Some(0));
        };
        let genesis = crate::hash::genesis_hash();
        if crate::acl::constant_time_eq(cursor.as_bytes(), genesis.as_bytes()) {
            return Ok(Some(0));
        }
        let Some(entry) = self.audit.entry_by_hash(cursor)? else {
            return Ok(None);
        };
        if !crate::acl::constant_time_eq(cursor.as_bytes(), entry.entry_hash.as_bytes()) {
            return Ok(None);
        }
        let history = self.audit.read_all()?;
        if !change_feed_visible(principal, namespace, &entry, &history) {
            return Ok(None);
        }
        Ok(Some(entry.seq))
    }

    fn flush_audit_outbox(&self) -> Result<()> {
        #[cfg(feature = "test-hooks")]
        if self.audit_fail_flush {
            return Err(Error::Message("injected audit failure".into()));
        }
        for event in self.index.pending_outbox()? {
            let trust = TrustLevel::parse(&event.trust_level)?;
            self.audit.append_if_absent(crate::audit::AuditAppend {
                ts: &event.ts,
                op: &event.op,
                id: &event.id,
                namespace: &event.namespace,
                client_id: &event.client_id,
                trust_level: trust,
                content_hash: &event.content_hash,
                rule_ids: &event.rule_ids,
            })?;
            self.index.delete_outbox(&event.event_id)?;
        }
        Ok(())
    }

    fn recover_staging(&self) -> Result<()> {
        let staging = self.config.vault_root.join(".staging");
        if !staging.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(&staging)? {
            let entry = entry?;
            let dir = entry.path();
            if dir.extension().and_then(|ext| ext.to_str()) == Some("lock") {
                continue;
            }
            if !dir.is_dir() {
                continue;
            }
            let txid = dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("")
                .to_string();
            if txid == "quarantine" {
                continue;
            }
            let lock_path = staging.join(format!("{txid}.lock"));
            let Some(lock) = crate::fsutil::FileLock::try_exclusive(&lock_path)? else {
                continue;
            };
            let _ = self.recover_staging_dir(&dir);
            let unresolved = self
                .index
                .split_tx_rows(&txid)?
                .into_iter()
                .any(|(_, _, path)| !self.config.vault_root.join(&path).is_file());
            if unresolved {
                let _ = lock.unlink_held(&lock_path);
                continue;
            }
            let _ = fs::remove_dir_all(&dir);
            let _ = self.index.clear_split_tx(&txid);
            let _ = lock.unlink_held(&lock_path);
        }
        if let Ok(entries) = fs::read_dir(&staging) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("lock") {
                    continue;
                }
                let Some(txid) = path.file_stem().and_then(|name| name.to_str()) else {
                    continue;
                };
                if staging.join(txid).exists() {
                    continue;
                }
                let Some(lock) = crate::fsutil::FileLock::try_exclusive(&path)? else {
                    continue;
                };
                if self.index.split_tx_rows(txid)?.is_empty() {
                    let _ = lock.unlink_held(&path);
                } else {
                    drop(lock);
                }
            }
        }
        self.reconcile_missing_split_txs()?;
        Ok(())
    }

    fn quarantine_dir(&self) -> PathBuf {
        self.config.vault_root.join(".staging-quarantine")
    }

    fn quarantine_file(&self, source: &Path, name: &str) -> Result<()> {
        if !source.is_file() {
            return Ok(());
        }
        let quarantine = self.quarantine_dir();
        fs::create_dir_all(&quarantine)?;
        let dest = quarantine.join(name);
        if dest.exists() {
            return Ok(());
        }
        fs::rename(source, dest)?;
        Ok(())
    }

    fn reconcile_missing_split_txs(&self) -> Result<()> {
        let staging = self.config.vault_root.join(".staging");
        for txid in self.index.split_tx_ids()? {
            if staging.join(&txid).is_dir() {
                continue;
            }
            for (id, hash, path) in self.index.split_tx_rows(&txid)? {
                let dest = self.config.vault_root.join(&path);
                if dest.is_file() {
                    let matches = read_note(&self.config.vault_root, Path::new(&path))
                        .ok()
                        .and_then(|note| note.content_hash().ok())
                        .is_some_and(|computed| computed == hash);
                    if matches {
                        continue;
                    }
                    self.quarantine_file(&dest, &format!("{txid}-{id}.md"))?;
                    continue;
                }
                if let Some(found) = self.find_note_file(&id)? {
                    self.quarantine_file(&found, &format!("{txid}-{id}.md"))?;
                }
            }
        }
        Ok(())
    }

    fn find_note_file(&self, id: &str) -> Result<Option<PathBuf>> {
        for entry in WalkDir::new(&self.config.vault_root)
            .into_iter()
            .filter_map(|entry| entry.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("md") {
                continue;
            }
            let Ok(relative) = path.strip_prefix(&self.config.vault_root) else {
                continue;
            };
            if is_staging_relative(relative) {
                continue;
            }
            if let Ok(note) = read_note(&self.config.vault_root, relative) {
                if note.id().as_deref() == Some(id) {
                    return Ok(Some(path.to_path_buf()));
                }
            }
        }
        Ok(None)
    }

    fn recover_staging_dir(&self, dir: &Path) -> Result<()> {
        let manifest_path = dir.join("manifest.json");
        let Ok(raw) = fs::read_to_string(&manifest_path) else {
            return Ok(());
        };
        let files = match parse_staging_manifest(&raw) {
            Ok(files) => files,
            Err(_) => return Ok(()),
        };
        let txid = dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_string();
        for (staged, file) in files {
            if staged.contains('/') || staged.contains('\\') || staged == ".lock" {
                continue;
            }
            let staged_path = dir.join(&staged);
            if !staged_path.is_file() {
                continue;
            }
            if fs::symlink_metadata(&staged_path)
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            let staged_rel = Path::new(".staging").join(&txid).join(&staged);
            let Ok(note) = read_note(&self.config.vault_root, &staged_rel) else {
                let _ = fs::remove_file(&staged_path);
                continue;
            };
            let Ok(computed) = note.content_hash() else {
                let _ = fs::remove_file(&staged_path);
                continue;
            };
            let Some(id) = note.id() else {
                let _ = fs::remove_file(&staged_path);
                continue;
            };
            let Some((recorded_hash, recorded_path)) = self.index.split_tx_note(&txid, &id)? else {
                let _ = fs::remove_file(&staged_path);
                continue;
            };
            let index_path = self.index.get(&id)?.map(|row| row.path);
            let dest_ok = file.dest == recorded_path
                && index_path.as_deref() == Some(recorded_path.as_str())
                && computed == recorded_hash;
            if !dest_ok {
                // A committed split whose staged bytes no longer match the
                // recorded hash is evidence of tampering. Keep the file for
                // inspection and let verify report it.
                let _ = self.quarantine_file(&staged_path, &format!("{txid}-{staged}"));
                continue;
            }
            let dest_path = resolve_in_vault(&self.config.vault_root, Path::new(&recorded_path))?;
            if !dest_path.exists() {
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::rename(&staged_path, &dest_path)?;
            }
        }
        Ok(())
    }

    pub fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>> {
        self.hybrid_search(query, None, None)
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
        self.check_read_limit(principal)?;
        self.check_policy(principal, query.namespace.as_deref(), None)?;
        if query.include_quarantined && !principal.has(Capability::Promote) {
            return Err(Error::Unauthorized);
        }
        let allowed = if principal_is_wildcard(principal) {
            None
        } else {
            Some(principal.namespaces.as_slice())
        };
        let hits = self.hybrid_search(&query, allowed, deadline)?;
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
        self.check_read_limit(principal)?;
        authorize_namespace(principal, namespace)?;
        self.read_history_entries(principal, id, namespace, since_seq, limit)
    }

    fn read_history_entries(
        &self,
        principal: &Principal,
        id: Option<&str>,
        namespace: Option<&str>,
        since_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>> {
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
        if !principal_is_owner(principal) {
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
        if principal.role == Role::ExternalAgent {
            return Err(Error::Unauthorized);
        }
        let mut report = self.verify_scoped(principal, namespace)?;
        if !principal_is_owner(principal) {
            report.head_hash = self.scoped_head_hash(principal, namespace)?;
        }
        let notes = self.load_all_notes()?;
        let mut edges = Vec::new();
        for (id, note) in &notes {
            let ns = note.namespace().unwrap_or_default();
            if !entry_visible(principal, namespace, &ns) {
                continue;
            }
            if let Some(prev) = note.get_str("supersedes") {
                edges.push((id.clone(), prev));
            }
            if let Some(raw) = note.get_str("trust_vector") {
                if parse_trust_vector(&raw).is_none() {
                    report.ok = false;
                    report.failure = Some(crate::audit::VerifyFailure {
                        seq: 0,
                        reason: format!("trust vector invariant failed for {id}"),
                    });
                }
            }
        }
        let issues = supersedes_anomalies(&edges);
        if let Some(reason) = issues.into_iter().next() {
            report.ok = false;
            report.failure = Some(crate::audit::VerifyFailure { seq: 0, reason });
        }
        Ok(report)
    }

    pub fn conflicts_as(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
    ) -> Result<Vec<(String, String)>> {
        let mut items = self.conflicts()?;
        items.retain(|(key, _)| conflict_visible(principal, namespace, key, self));
        Ok(items)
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
        req.author = note.get_str("author");
        req.purpose = note.get_str("purpose");
        req.local_time = note.get_str("local_time");
        req.summary = note.get_str("summary");
        req.force_trust = Some(to);
        self.write_as(principal, req).map_err(|err| match err {
            Error::UnauthorizedPolicy { .. } => Error::Unauthorized,
            other => other,
        })
    }

    pub fn revoke(&mut self, principal: &Principal, id: &str, _reason: &str) -> Result<()> {
        require(principal, Capability::Promote)?;
        let note = self.get_as_for_promote(principal, id)?;
        let namespace = note.namespace().unwrap_or_default();
        authorize_namespace(principal, Some(&namespace))?;
        let now = now_rfc3339();
        self.index
            .with_immediate(|index| index.set_valid_to(id, &now))?;
        if let Some(ns) = self.ns_indexes.get_mut(&namespace) {
            ns.set_valid_to(id, &now)?;
        }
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
        append_tombstone(
            &self.config.data_dir,
            Tombstone {
                id: id.to_string(),
                namespace: namespace.clone(),
                kind: "revoke".to_string(),
                valid_to: now,
                belief_state: note
                    .get_str("belief_state")
                    .unwrap_or_else(|| "ACTIVE".to_string()),
                trust_level: note.trust_level().as_str().to_string(),
            },
        )?;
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
        self.flush_audit_outbox()?;
        self.recover_staging()?;
        drop_index(&mut self.index, &self.config.index_path())?;
        self.index = Index::open(self.config.index_path())?;
        self.index.clear()?;
        self.ns_indexes.drop_all()?;
        self.ns_indexes = NamespaceIndexes::open(&self.config.data_dir)?;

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
            if is_staging_relative(relative) {
                continue;
            }
            let _ = resolve_in_vault(&self.config.vault_root, relative)?;
            let note = read_note(&self.config.vault_root, relative)?;
            let fallback_id = fallback_id(relative);
            let mut indexed = indexed_from_note(&note, &relative.to_string_lossy(), &fallback_id)?;
            self.apply_sync_trust_overlay(&mut indexed);
            apply_tombstone_overlay(&self.config.data_dir, &mut indexed)?;
            self.index.upsert_note(&indexed)?;
            if !indexed.namespace.is_empty() {
                let ns = self.ns_indexes.ensure(&indexed.namespace)?;
                ns.upsert_note(&indexed)?;
            }
            count += 1;
        }
        let warnings = self.index.apply_supersede_windows()?;
        for warning in &warnings {
            eprintln!("{warning}");
        }
        for name in self.ns_indexes.namespaces() {
            if let Some(ns) = self.ns_indexes.get_mut(&name) {
                let _ = ns.apply_supersede_windows()?;
            }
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
            if is_staging_relative(relative) {
                continue;
            }
            let note = read_note(&self.config.vault_root, relative)?;
            if let Some(id) = note.id() {
                notes.push((id, note));
            } else {
                return Ok(crate::audit::VerifyReport {
                    ok: false,
                    entries: entries.len() as u64,
                    head_hash: crate::audit::verify_journal(&entries).head_hash,
                    failure: Some(crate::audit::VerifyFailure {
                        seq: 0,
                        reason: format!("markdown file {} is missing an id", relative.display()),
                    }),
                });
            }
        }
        let quarantine = self.quarantine_dir();
        if quarantine.is_dir() {
            let held = fs::read_dir(&quarantine)
                .map(|entries| entries.flatten().count())
                .unwrap_or(0);
            if held > 0 {
                return Ok(crate::audit::VerifyReport {
                    ok: false,
                    entries: entries.len() as u64,
                    head_hash: crate::audit::verify_journal(&entries).head_hash,
                    failure: Some(crate::audit::VerifyFailure {
                        seq: 0,
                        reason: format!("staging quarantine holds {held} tampered split file(s)"),
                    }),
                });
            }
        }
        if let Ok(txids) = self.index.split_tx_ids() {
            let staging = self.config.vault_root.join(".staging");
            if txids.iter().any(|txid| !staging.join(txid).is_dir()) {
                return Ok(crate::audit::VerifyReport {
                    ok: false,
                    entries: entries.len() as u64,
                    head_hash: crate::audit::verify_journal(&entries).head_hash,
                    failure: Some(crate::audit::VerifyFailure {
                        seq: 0,
                        reason: "split transaction folder is missing".to_string(),
                    }),
                });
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
        if report.ok {
            for (_, note) in &notes {
                if note.id().is_none() {
                    report.ok = false;
                    report.failure = Some(crate::audit::VerifyFailure {
                        seq: 0,
                        reason: "markdown file is missing an id".to_string(),
                    });
                    break;
                }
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
        let fs_report = verify_notes(&entries, &notes);
        if !fs_report.ok {
            let visible = fs_report
                .failure
                .as_ref()
                .map(|failure| {
                    entries
                        .iter()
                        .find(|entry| entry.seq == failure.seq)
                        .map(|entry| entry_visible(principal, namespace, &entry.namespace))
                        .unwrap_or(true)
                })
                .unwrap_or(false);
            if visible {
                return Ok(VerifyReport {
                    entries: visible_entries,
                    ..fs_report
                });
            }
            return Ok(generic_verify_failure(visible_entries, &journal.head_hash));
        }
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
            if is_staging_relative(relative) {
                continue;
            }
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

    fn live_beliefs(
        &self,
        namespace: &str,
        entity: &str,
        attribute: &str,
    ) -> Result<Vec<AuthorityWrite>> {
        let mut out = Vec::new();
        for note in self.index.all_notes()? {
            if note.namespace != namespace {
                continue;
            }
            if note.entity.as_deref() != Some(entity)
                || note.attribute.as_deref() != Some(attribute)
            {
                continue;
            }
            if note.valid_to.is_some()
                || note.superseded_at.is_some()
                || note.belief_state == BeliefState::Retracted.as_str()
                || note.trust_level == TrustLevel::Quarantined
            {
                continue;
            }
            out.push(AuthorityWrite {
                id: note.id,
                value: note.body,
                authority: Authority::parse(&note.authority).unwrap_or(Authority::SingleAgent),
            });
        }
        Ok(out)
    }

    fn hybrid_search(
        &self,
        query: &SearchQuery,
        allowed_namespaces: Option<&[String]>,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<SearchHit>> {
        let mut fts_query = query.clone();
        fts_query.limit = 50;
        let fts_hits =
            self.index
                .search_scoped_deadline(&fts_query, allowed_namespaces, deadline)?;
        if fts_hits.is_empty() && query.query.trim().is_empty() {
            return Ok(Vec::new());
        }

        let as_of = query
            .as_of
            .clone()
            .unwrap_or_else(crate::clock::now_rfc3339);
        let notes = self.scoped_notes(query, allowed_namespaces)?;
        let docs: Vec<(String, String)> = notes
            .iter()
            .map(|note| (note.id.clone(), format!("{} {}", note.title, note.body)))
            .collect();
        let sketches = self.index.sketches().unwrap_or_default();
        let vector_ids = crate::engine::retrieve::vector_recall_with_sketches(
            &query.query,
            &docs,
            crate::engine::retrieve::default_vector_threshold(),
            &sketches,
        );
        let vector_rank =
            crate::engine::retrieve::vector_ranks_with_sketches(&query.query, &docs, &sketches);

        let mut candidate_ids: Vec<String> = fts_hits.iter().map(|hit| hit.id.clone()).collect();
        for id in vector_ids {
            if !candidate_ids.contains(&id) {
                candidate_ids.push(id);
            }
        }
        if candidate_ids.is_empty() {
            return Ok(Vec::new());
        }

        let edges = self.index.graph_edges()?;
        let ppr = crate::engine::retrieve::personalized_pagerank(&candidate_ids, &edges, 2);
        let now = record_now_unix();
        let fts_rank: HashMap<String, usize> = fts_hits
            .iter()
            .enumerate()
            .map(|(idx, hit)| (hit.id.clone(), idx + 1))
            .collect();

        let mut candidates = Vec::new();
        for id in &candidate_ids {
            let Some(note) = notes.iter().find(|note| note.id == *id) else {
                continue;
            };
            // The index has already checked closure and supersession for this query.
            if !fact_visible_as_of(note.valid_from.as_deref(), None, &as_of) {
                continue;
            }
            if !query.include_quarantined
                && (note.trust_level == TrustLevel::Quarantined
                    || note.belief_state == BeliefState::Quarantined.as_str())
            {
                continue;
            }
            if !note.trust_level.meets_min(query.min_trust) {
                continue;
            }
            if note.belief_state == BeliefState::Retracted.as_str() {
                continue;
            }
            let phase = if note.pinned {
                MemoryPhase::Pinned
            } else {
                MemoryPhase::parse(&note.phase)
            };
            let accesses = self.index.accesses(&note.id).unwrap_or_default();
            candidates.push(HybridCandidate {
                id: note.id.clone(),
                title: note.title.clone(),
                body: note.body.clone(),
                fts_rank: fts_rank.get(&note.id).copied(),
                ppr_score: ppr.get(&note.id).copied().unwrap_or(0.0),
                vector_rank: vector_rank.get(&note.id).copied(),
                activation: activation(&accesses, now, phase),
            });
        }
        let ranked = hybrid_fuse(&candidates);
        let mut hits = Vec::new();
        for item in ranked.into_iter().take(query.limit.clamp(1, 50)) {
            if let Some(note) = notes.iter().find(|note| note.id == item.id) {
                let _ = self.index.record_access(&note.id, now);
                hits.push(SearchHit {
                    id: note.id.clone(),
                    namespace: note.namespace.clone(),
                    snippet: snippet_from_note(
                        &if self.guard_mode == GuardMode::Redact {
                            crate::guard::secrets::redact_secrets(&note.body)
                        } else {
                            note.body.clone()
                        },
                        &query.query,
                    ),
                    title: if self.guard_mode == GuardMode::Redact {
                        crate::guard::secrets::redact_secrets(&note.title)
                    } else {
                        note.title.clone()
                    },
                    trust_level: note.trust_level,
                    score: item.score,
                    valid_from: note.valid_from.clone(),
                    valid_to: query.result_end(note.valid_to.clone(), note.superseded_at.clone()),
                    author: note.author.clone(),
                    purpose: note.purpose.clone(),
                    local_time: note.local_time.clone(),
                });
            }
        }
        Ok(hits)
    }

    fn scoped_notes(
        &self,
        query: &SearchQuery,
        allowed_namespaces: Option<&[String]>,
    ) -> Result<Vec<crate::index::IndexedNote>> {
        let mut notes = self.index.candidates(query)?;
        if let Some(allowed) = allowed_namespaces {
            notes.retain(|note| allowed.iter().any(|ns| ns == "*" || ns == &note.namespace));
        }
        Ok(notes)
    }

    pub fn get_as_of(&self, principal: &Principal, id: &str, as_of: Option<&str>) -> Result<Note> {
        let note = self.get_as(principal, id)?;
        let Some(as_of) = as_of else {
            return Ok(note);
        };
        let indexed = self.index.get(id)?;
        if let Some(indexed) = indexed {
            if !fact_visible_as_of(
                indexed.valid_from.as_deref(),
                indexed
                    .valid_to
                    .as_deref()
                    .or(indexed.superseded_at.as_deref()),
                as_of,
            ) {
                return Err(Error::NotFound(id.to_string()));
            }
        }
        Ok(note)
    }

    pub fn history_as_of(
        &self,
        principal: &Principal,
        id: Option<&str>,
        namespace: Option<&str>,
        since_seq: Option<u64>,
        limit: usize,
        as_of: Option<&str>,
    ) -> Result<Vec<AuditEntry>> {
        self.check_read_limit(principal)?;
        authorize_namespace(principal, namespace)?;
        if let Some(id) = id {
            self.indexed_as(principal, id)?;
        }
        let mut entries = self.read_history_entries(principal, id, namespace, since_seq, limit)?;
        if let Some(as_of) = as_of {
            let as_of = crate::clock::normalize_timestamp(as_of);
            entries.retain(|entry| crate::clock::normalize_timestamp(&entry.ts) <= as_of);
        }
        Ok(entries)
    }

    pub fn retract(
        &mut self,
        principal: &Principal,
        id: &str,
        _reason: &str,
    ) -> Result<crate::engine::RetractReport> {
        require(principal, Capability::Promote)?;
        let note = self.get_as_for_promote(principal, id)?;
        let namespace = note.namespace().unwrap_or_default();
        authorize_namespace(principal, Some(&namespace))?;
        let graph = self.index.derived_map()?;
        let closed = derived_closure(id, &graph);
        let now = now_rfc3339();
        let mut retracted = Vec::new();
        let mut quarantined = Vec::new();
        for target in &closed {
            if let Ok(target_note) = self.load_note_by_id(target) {
                let target_ns = target_note.namespace().unwrap_or_default();
                if target_ns != namespace {
                    continue;
                }
                self.index.with_immediate(|index| {
                    index.set_valid_to(target, &now)?;
                    index.set_belief_state(target, BeliefState::Retracted.as_str())?;
                    index.set_trust_level(target, TrustLevel::Quarantined)?;
                    Ok(())
                })?;
                if let Some(ns) = self.ns_indexes.get_mut(&namespace) {
                    ns.with_immediate(|index| {
                        index.set_valid_to(target, &now)?;
                        index.set_belief_state(target, BeliefState::Retracted.as_str())?;
                        index.set_trust_level(target, TrustLevel::Quarantined)?;
                        Ok(())
                    })?;
                }
                let hash = target_note.get_str("hash").unwrap_or_default();
                self.audit.append(crate::audit::AuditAppend {
                    ts: &now,
                    op: "retract",
                    id: target,
                    namespace: &namespace,
                    client_id: &principal.client_id,
                    trust_level: TrustLevel::Quarantined,
                    content_hash: &hash,
                    rule_ids: &[],
                })?;
                append_tombstone(
                    &self.config.data_dir,
                    Tombstone {
                        id: target.clone(),
                        namespace: namespace.clone(),
                        kind: "retract".to_string(),
                        valid_to: now.clone(),
                        belief_state: BeliefState::Retracted.as_str().to_string(),
                        trust_level: TrustLevel::Quarantined.as_str().to_string(),
                    },
                )?;
                retracted.push(target.clone());
                quarantined.push(target.clone());
            }
        }
        Ok(crate::engine::RetractReport {
            root: id.to_string(),
            retracted,
            quarantined,
        })
    }

    pub fn pack_as(
        &self,
        principal: &Principal,
        query: &str,
        namespace: Option<&str>,
        budget_tokens: usize,
    ) -> Result<crate::engine::PackResult> {
        self.pack_as_filtered(principal, query, namespace, budget_tokens, None, None)
    }

    pub fn pack_as_filtered(
        &self,
        principal: &Principal,
        query: &str,
        namespace: Option<&str>,
        budget_tokens: usize,
        tags: Option<&[String]>,
        role: Option<&str>,
    ) -> Result<crate::engine::PackResult> {
        require(principal, Capability::Read)?;
        authorize_namespace(principal, namespace)?;
        let hits = self.search_as(
            principal,
            SearchQuery {
                query: query.to_string(),
                namespace: namespace.map(ToOwned::to_owned),
                min_trust: TrustLevel::AgentDraft,
                include_quarantined: false,
                as_of: None,
                limit: 50,
                ..Default::default()
            },
        )?;
        let mut candidates = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let now = record_now_unix();
        for hit in hits {
            if !principal.allows_namespace(&hit.namespace) {
                crate::metrics::global().inc_acl_violation_blocked();
                continue;
            }
            let indexed = self.index.get(&hit.id)?;
            if indexed
                .as_ref()
                .map(|note| note.belief_state == BeliefState::Proposed.as_str())
                .unwrap_or(false)
            {
                continue;
            }
            if let Some(note) = indexed.as_ref() {
                if !pack_tags_match(note, tags, role) {
                    continue;
                }
            }
            let Some(indexed) = indexed else {
                return Err(Error::NotFound(hit.id.clone()));
            };
            let note = self.load_note_by_id(&hit.id)?;
            seen.insert(hit.id.clone());
            candidates.push(pack_candidate(
                &self.index,
                &indexed,
                note.body,
                hit.score.max(0.01),
                now,
            )?);
        }
        self.append_hard_pack_candidates(principal, namespace, now, &mut seen, &mut candidates)?;
        let packed = pack_budgeted(query, budget_tokens, &candidates);
        for fact in &packed.facts {
            let indexed = self.index.get(&fact.id)?;
            let allowed = indexed
                .as_ref()
                .map(|note| principal.allows_namespace(&note.namespace))
                .unwrap_or(false);
            if !allowed {
                crate::metrics::global().inc_acl_violation_blocked();
                return Err(Error::Unauthorized);
            }
            if let Some(note) = indexed {
                for tag in note.tags.split_whitespace() {
                    if tag.contains('/') && !principal.allows_namespace(tag) {
                        crate::metrics::global().inc_acl_violation_blocked();
                        return Err(Error::Unauthorized);
                    }
                }
                let _ = self.index.record_access(&fact.id, now);
            }
        }
        Ok(packed)
    }

    fn append_hard_pack_candidates(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        now: f64,
        seen: &mut std::collections::HashSet<String>,
        candidates: &mut Vec<PackCandidate>,
    ) -> Result<()> {
        let query = SearchQuery {
            namespace: namespace.map(ToOwned::to_owned),
            min_trust: TrustLevel::AgentDraft,
            ..Default::default()
        };
        for note in self.index.candidates(&query)? {
            if !principal.allows_namespace(&note.namespace) {
                continue;
            }
            if note.belief_state != "ACTIVE"
                || note.trust_level == TrustLevel::Quarantined
                || !crate::digest::is_hard_rule(&note)
            {
                continue;
            }
            if !seen.insert(note.id.clone()) {
                if let Some(existing) = candidates.iter_mut().find(|item| item.id == note.id) {
                    existing.hard = true;
                }
                continue;
            }
            candidates.push(pack_candidate(
                &self.index,
                &note,
                note.body.clone(),
                0.01,
                now,
            )?);
        }
        Ok(())
    }

    pub fn split_note(
        &mut self,
        principal: &Principal,
        id: &str,
        purpose: Option<&str>,
    ) -> Result<serde_json::Value> {
        require(principal, Capability::WriteVerified)?;
        let original = self.load_note_authorized(principal, id)?;
        let namespace = original
            .namespace()
            .unwrap_or_else(|| "default".to_string());
        authorize_namespace(principal, Some(&namespace))?;
        self.check_policy(principal, Some(&namespace), Some(original.origin_kind()))?;
        if self
            .index
            .get(id)?
            .is_some_and(|row| row.superseded_at.is_some())
            || self.index.has_active_successor(&namespace, id)?
        {
            return Err(Error::Message(
                "split_note refused because the source note is already split".into(),
            ));
        }
        let original_hash = original.get_str("hash").unwrap_or(original.content_hash()?);
        let original_body = original.body.clone();
        let origin = original.origin_kind();
        let facts = crate::digest::split_atomic_facts(&original_body);
        if facts.len() < 2 {
            return Err(Error::Message(
                "split_note needs at least two atomic facts".into(),
            ));
        }
        let actual = original.content_hash()?;
        if original_hash != actual
            && original.get_str("hash").as_deref() != Some(original_hash.as_str())
        {
            return Err(Error::StaleHash {
                id: id.to_string(),
                expected: original_hash.clone(),
                actual,
            });
        }
        let author = original.get_str("author");
        let source_ref = original.get_str("source_ref");
        let split_purpose = purpose
            .map(ToOwned::to_owned)
            .or_else(|| original.get_str("purpose"));
        let original_taint = original.get_bool("taint");
        let mut planned = Vec::new();
        let mut observations = Vec::new();
        for (idx, fact) in facts.iter().enumerate() {
            let mut title = format!("{} ({})", original.title(), idx + 1);
            let mut body = fact.clone();
            self.admit_write(AdmitWrite {
                principal,
                namespace: &namespace,
                title: &mut title,
                body: &mut body,
                author: author.as_deref(),
                purpose: split_purpose.as_deref(),
                local_time: None,
                source_ref: source_ref.as_deref(),
            })?;
            let tags = original.tags();
            let scored = self.score_write(ScoreWrite {
                principal,
                origin,
                namespace: &namespace,
                title: &title,
                body: &body,
                tags: &tags,
                write_verified: true,
                force_trust: None,
                taint: Some(original_taint),
                entity: None,
            });
            if scored.trust == TrustLevel::Quarantined || scored.belief == BeliefState::Quarantined
            {
                return Err(Error::Message(
                    "split_note refused because an atom would be quarantined".into(),
                ));
            }
            planned.push((
                title,
                body.clone(),
                Some(body.chars().take(160).collect::<String>()),
                scored.trust,
                scored.belief,
                scored.taint,
            ));
            if let Some(features) = scored.observation {
                observations.push(features);
            }
        }
        let mut successor_title = format!("{} (split)", original.title());
        let mut successor_body = format!(
            "Split into atomic facts: {}",
            (1..=facts.len())
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        self.admit_write(AdmitWrite {
            principal,
            namespace: &namespace,
            title: &mut successor_title,
            body: &mut successor_body,
            author: author.as_deref(),
            purpose: split_purpose.as_deref(),
            local_time: None,
            source_ref: source_ref.as_deref(),
        })?;
        let successor_tags = original.tags();
        let successor_scored = self.score_write(ScoreWrite {
            principal,
            origin,
            namespace: &namespace,
            title: &successor_title,
            body: &successor_body,
            tags: &successor_tags,
            write_verified: true,
            force_trust: None,
            taint: Some(original_taint),
            entity: None,
        });
        if successor_scored.trust == TrustLevel::Quarantined
            || successor_scored.belief == BeliefState::Quarantined
        {
            return Err(Error::Message(
                "split_note refused because the successor would be quarantined".into(),
            ));
        }
        if let Some(features) = successor_scored.observation {
            observations.push(features);
        }

        let txid = Ulid::generate().to_string();
        let staging_root = self.config.vault_root.join(".staging");
        fs::create_dir_all(&staging_root)?;
        let _staging_lock =
            crate::fsutil::FileLock::exclusive(&staging_root.join(format!("{txid}.lock")))?;
        let staging_dir = staging_root.join(&txid);
        fs::create_dir_all(&staging_dir)?;
        let staged = (|| {
            let mut prepared = Vec::new();
            for (idx, (title, body, summary, trust, belief, taint)) in
                planned.into_iter().enumerate()
            {
                #[cfg(not(feature = "test-hooks"))]
                let _ = idx;
                #[cfg(feature = "test-hooks")]
                if self.split_fail_after_atom == Some(idx) {
                    return Err(Error::Message("injected split failure".into()));
                }
                prepared.push(self.stage_split_note(
                    SplitStage {
                        original: &original,
                        namespace: &namespace,
                        origin,
                        title,
                        body,
                        summary,
                        purpose,
                        supersedes: None,
                        expected_hash: Some(original_hash.clone()),
                        taint,
                    },
                    &staging_dir,
                    trust,
                    belief,
                )?);
            }
            #[cfg(feature = "test-hooks")]
            if self.split_fail_after_atom == Some(prepared.len()) {
                return Err(Error::Message("injected split failure".into()));
            }
            let atom_ids: Vec<String> = prepared.iter().map(|item| item.id.clone()).collect();
            let successor = self.stage_split_note(
                SplitStage {
                    original: &original,
                    namespace: &namespace,
                    origin,
                    title: successor_title,
                    body: successor_body,
                    summary: Some(format!("{} atomic facts", atom_ids.len())),
                    purpose,
                    supersedes: Some(id.to_string()),
                    expected_hash: Some(original_hash.clone()),
                    taint: successor_scored.taint,
                },
                &staging_dir,
                successor_scored.trust,
                successor_scored.belief,
            )?;
            write_staging_manifest(&staging_dir, false, &prepared, &successor)?;
            Ok((prepared, successor, atom_ids))
        })();
        let (prepared, successor, atom_ids) = match staged {
            Ok(value) => value,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(err);
            }
        };

        let current = self.load_note_by_id(id)?;
        if current.content_hash()? != original.content_hash()? || current.body != original_body {
            let _ = fs::remove_dir_all(&staging_dir);
            let _ = _staging_lock.unlink_held(&staging_root.join(format!("{txid}.lock")));
            return Err(Error::Message(
                "split_note source changed before commit".into(),
            ));
        }
        let commit = self.index.with_immediate(|index| {
            for item in prepared.iter().chain(std::iter::once(&successor)) {
                index.upsert_note(&item.indexed)?;
                index.enqueue_outbox(&crate::index::OutboxEvent {
                    event_id: item.id.clone(),
                    ts: item.valid_from.clone(),
                    op: if item.supersedes.is_some() {
                        "supersede".into()
                    } else {
                        "write".into()
                    },
                    id: item.id.clone(),
                    namespace: namespace.clone(),
                    client_id: principal.client_id.clone(),
                    trust_level: item.trust.as_str().to_string(),
                    content_hash: item.hash.clone(),
                    rule_ids: Vec::new(),
                    txid: txid.clone(),
                })?;
                index.record_split_tx(&txid, &item.id, &item.hash, &item.dest_relative)?;
            }
            index.set_superseded_at(id, &successor.valid_from)?;
            Ok(())
        });
        if let Err(err) = commit {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
        write_staging_manifest(&staging_dir, true, &prepared, &successor)?;
        #[cfg(feature = "test-hooks")]
        if self.split_crash_after_commit {
            return Err(Error::Message("injected crash after commit".into()));
        }
        if let Ok(ns) = self.ns_indexes.ensure(&namespace) {
            ns.with_immediate(|index| {
                for item in prepared.iter().chain(std::iter::once(&successor)) {
                    index.upsert_note(&item.indexed)?;
                }
                index.set_superseded_at(id, &successor.valid_from)?;
                Ok(())
            })?;
        }
        for item in prepared.iter().chain(std::iter::once(&successor)) {
            let dest = resolve_in_vault(&self.config.vault_root, Path::new(&item.dest_relative))?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(staging_dir.join(&item.staged_name), &dest)?;
        }
        let _ = fs::remove_dir_all(&staging_dir);
        self.index.clear_split_tx(&txid)?;
        let _ = _staging_lock.unlink_held(&staging_root.join(format!("{txid}.lock")));
        for features in observations {
            self.baselines
                .entry(namespace.clone())
                .or_default()
                .observe(&features);
        }
        if let Ok(payload) = serde_json::to_string(
            self.baselines
                .get(&namespace)
                .unwrap_or(&NamespaceBaseline::default()),
        ) {
            let _ = self.index.save_baseline(&namespace, &payload);
        }
        self.flush_audit_outbox()?;
        Ok(serde_json::json!({
            "original_id": id,
            "successor_id": successor.id,
            "atom_ids": atom_ids,
            "original_unchanged": true,
        }))
    }

    fn stage_split_note(
        &self,
        stage: SplitStage<'_>,
        staging_dir: &Path,
        trust: TrustLevel,
        belief: BeliefState,
    ) -> Result<StagedNote> {
        if let Some(prev) = &stage.supersedes {
            let previous = self.load_note_by_id(prev)?;
            let actual = previous.get_str("hash").unwrap_or(previous.content_hash()?);
            if stage.expected_hash.as_deref() != Some(actual.as_str()) {
                return Err(Error::StaleHash {
                    id: prev.clone(),
                    expected: stage.expected_hash.unwrap_or_default(),
                    actual,
                });
            }
        }
        let id = Ulid::generate().to_string();
        let now = now_rfc3339();
        let mut note = Note {
            path: None,
            has_frontmatter: true,
            raw: yaml_serde::Mapping::new(),
            body: ensure_body(&stage.title, &stage.body),
        };
        note.set_str("id", id.clone());
        note.set_str("namespace", stage.namespace);
        note.set_str("title", stage.title.clone());
        note.set_tags(&stage.original.tags());
        note.set_str("trust_level", trust.as_str());
        note.set_str("origin_kind", stage.origin.as_str());
        note.set_bool("taint", stage.taint);
        if let Some(author) = stage.original.get_str("author") {
            note.set_str("author", author);
        }
        if let Some(source_ref) = stage.original.get_str("source_ref") {
            note.set_str("source_ref", source_ref);
        }
        note.set_str("belief_state", belief.as_str());
        note.set_str("valid_from", now.clone());
        note.set_str("recorded_at", now.clone());
        note.set_list("derived_from", &[stage.original.id().unwrap_or_default()]);
        if let Some(summary) = stage.summary {
            note.set_str("summary", summary);
        }
        if let Some(purpose) = stage
            .purpose
            .or(stage.original.get_str("purpose").as_deref())
        {
            note.set_str("purpose", purpose);
        }
        if let Some(prev) = &stage.supersedes {
            note.set_str("supersedes", prev.clone());
        }
        let preview = Note::parse(&note.render()?)?;
        let hash = canonical_note_hash(&preview.raw, &preview.body)?;
        note.set_str("hash", hash.clone());
        let filename = unique_filename(
            &self.config.vault_root,
            stage.namespace,
            &today_utc(),
            &slugify(&stage.title),
            1,
        )?;
        let relative = note_relative_path(stage.namespace, &filename)?;
        let staged_name = filename.clone();
        let staged_rel = Path::new(".staging")
            .join(staging_dir.file_name().unwrap_or_default())
            .join(&staged_name);
        write_note(&self.config.vault_root, &staged_rel, &note)?;
        let indexed = indexed_from_note(&note, &relative.to_string_lossy(), &id)?;
        Ok(StagedNote {
            id,
            hash,
            trust,
            valid_from: now,
            supersedes: stage.supersedes,
            staged_name,
            dest_relative: relative.to_string_lossy().to_string(),
            indexed,
        })
    }

    pub fn conflicts(&self) -> Result<Vec<(String, String)>> {
        self.index.conflicts()
    }

    pub fn indexed_notes(&self) -> Result<Vec<crate::index::IndexedNote>> {
        self.index.all_notes()
    }

    pub fn integrity_snapshot(&self, principal: Option<&Principal>) -> Result<IntegritySnapshot> {
        let notes = self.index.all_notes()?;
        let mut index_vault_drift = std::collections::BTreeMap::new();
        let mut live_by_ns: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for note in &notes {
            if principal
                .map(|item| !item.allows_namespace(&note.namespace))
                .unwrap_or(false)
            {
                continue;
            }
            *live_by_ns.entry(note.namespace.clone()).or_insert(0) += 1;
            let path = self.config.vault_root.join(&note.path);
            if !path.exists() {
                *index_vault_drift.entry(note.namespace.clone()).or_insert(0) += 1;
            }
        }
        let mut orphan_revisions = std::collections::BTreeMap::new();
        let indexed_paths: std::collections::HashSet<String> =
            notes.iter().map(|note| note.path.clone()).collect();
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
            let Ok(relative) = path.strip_prefix(&self.config.vault_root) else {
                continue;
            };
            if is_staging_relative(relative) {
                continue;
            }
            let rel = relative.to_string_lossy().to_string();
            if indexed_paths.contains(&rel) {
                continue;
            }
            let ns = relative
                .iter()
                .next()
                .and_then(|part| part.to_str())
                .unwrap_or("default")
                .to_string();
            if principal
                .map(|item| !item.allows_namespace(&ns))
                .unwrap_or(false)
            {
                continue;
            }
            *orphan_revisions.entry(ns).or_insert(0) += 1;
        }
        let now = record_now_unix();
        let mut churn_ratio_1h = std::collections::BTreeMap::new();
        let entries = self.audit.read_all()?;
        let mut writes_1h: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for entry in entries {
            if principal
                .map(|item| !item.allows_namespace(&entry.namespace))
                .unwrap_or(false)
            {
                continue;
            }
            let ts = unix_seconds(&entry.ts);
            if now - ts <= 3600.0 {
                *writes_1h.entry(entry.namespace.clone()).or_insert(0) += 1;
            }
        }
        for (ns, live) in live_by_ns {
            let writes = writes_1h.get(&ns).copied().unwrap_or(0) as f64;
            let denom = (live as f64).max(1.0);
            churn_ratio_1h.insert(ns, writes / denom);
        }
        Ok(IntegritySnapshot {
            index_vault_drift,
            orphan_revisions,
            churn_ratio_1h,
        })
    }

    pub fn note_markdown(&self, id: &str) -> Result<String> {
        let note = self.load_note_by_id(id)?;
        if let Some(path) = &note.path {
            return Ok(fs::read_to_string(path)?);
        }
        note.render()
    }

    pub fn apply_synced_markdown(
        &mut self,
        namespace: &str,
        relative: &Path,
        markdown: &str,
    ) -> Result<()> {
        self.apply_synced_markdown_checked(namespace, relative, markdown, None)
    }

    pub(crate) fn apply_synced_markdown_checked(
        &mut self,
        namespace: &str,
        relative: &Path,
        markdown: &str,
        expected_dag: Option<&str>,
    ) -> Result<()> {
        validate_namespace(namespace)?;
        let dest = resolve_in_namespace(&self.config.vault_root, namespace, relative)?;
        let parsed = crate::vault::Note::parse(markdown)?;
        if parsed.namespace().as_deref() != Some(namespace) {
            return Err(Error::Message("synced note namespace mismatch".to_string()));
        }
        verify_synced_hashes(&parsed, expected_dag)?;
        let title = parsed.title();
        let report = scan_text(&format!("{}\n{}", title, parsed.body), self.guard_mode);
        if report.has_secrets() {
            let rule_ids = report.secret_rule_ids();
            let now = now_rfc3339();
            let _ = self.audit.append(crate::audit::AuditAppend {
                ts: &now,
                op: "reject_secret",
                id: parsed.id().as_deref().unwrap_or(""),
                namespace,
                client_id: "sync",
                trust_level: TrustLevel::Quarantined,
                content_hash: "",
                rule_ids: &rule_ids,
            });
            return Err(Error::GuardRejected { rule_ids });
        }
        let local_trust = if report.has_heuristics() || self.policy.quarantine_first(namespace) {
            TrustLevel::Quarantined
        } else {
            TrustLevel::AgentDraft
        };

        let mut write_relative = relative.to_path_buf();
        if dest.exists() {
            let existing = fs::read_to_string(&dest)?;
            if existing != markdown {
                let date = parsed.get_str("date").unwrap_or_else(today_utc);
                let revision = parsed.revision().saturating_add(1);
                let filename = unique_filename(
                    &self.config.vault_root,
                    namespace,
                    &date,
                    &slugify(&title),
                    revision,
                )?;
                write_relative = note_relative_path(namespace, &filename)?;
            }
        }
        let write_dest = resolve_in_namespace(&self.config.vault_root, namespace, &write_relative)?;
        if !write_dest.exists() {
            if let Some(parent) = write_dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&write_dest, markdown)?;
        }

        let fallback = write_relative
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("note")
            .to_string();
        let mut indexed = indexed_from_note(&parsed, &write_relative.to_string_lossy(), &fallback)?;
        indexed.trust_level = local_trust;
        if let Some(id) = parsed.id() {
            self.sync_trust.insert(id, local_trust);
            save_sync_trust(&self.config.data_dir, &self.sync_trust)?;
        }
        self.index.upsert_note(&indexed)?;
        if !indexed.namespace.is_empty() {
            let ns = self.ns_indexes.ensure(&indexed.namespace)?;
            ns.upsert_note(&indexed)?;
        }
        let now = now_rfc3339();
        let hash = indexed.hash.clone();
        let id = indexed.id.clone();
        self.audit.append(crate::audit::AuditAppend {
            ts: &now,
            op: "sync",
            id: &id,
            namespace,
            client_id: "sync",
            trust_level: local_trust,
            content_hash: &hash,
            rule_ids: &report.heuristic_rule_ids(),
        })?;
        Ok(())
    }

    pub fn drift_flagged(&self) -> Result<bool> {
        let now = record_now_unix();
        let split = now - 86_400.0;
        let recent = self.index.write_label_counts_ns(None, Some(split), None)?;
        let baseline = self.index.write_label_counts_ns(None, None, Some(split))?;
        Ok(crate::engine::detect_kl_drift("*", &recent, &baseline, 0.35).flagged)
    }

    pub fn consolidate(
        &mut self,
        namespace: Option<&str>,
        check_drift: bool,
    ) -> Result<(
        crate::engine::ConsolidateReport,
        Option<crate::engine::DriftReport>,
    )> {
        let ns = namespace.unwrap_or("default");
        if let Some(namespace) = namespace {
            validate_namespace(namespace)?;
        }
        let now = record_now_unix();
        let notes = self.index.all_notes()?;
        let mut facts = Vec::new();
        for note in notes.iter().filter(|note| {
            namespace
                .map(|wanted| note.namespace == wanted)
                .unwrap_or(true)
        }) {
            let phase = if note.pinned {
                MemoryPhase::Pinned
            } else {
                MemoryPhase::parse(&note.phase)
            };
            let accesses = self.index.accesses(&note.id)?;
            let mut trust = crate::engine::trust::TrustVector::from_trust_level(note.trust_level);
            if let Some(recorded) = &note.recorded_at {
                let elapsed_hours = ((now - unix_seconds(recorded)).max(0.0)) / 3600.0;
                trust = crate::engine::temporal::apply_temporal_aging(
                    trust,
                    elapsed_hours,
                    note.pinned,
                );
            }
            let _ = trust;
            facts.push(crate::engine::consolidate::ConsolidateFact {
                id: note.id.clone(),
                title: note.title.clone(),
                body: note.body.clone(),
                phase,
                activation: activation(&accesses, now, phase),
                pinned: note.pinned,
            });
        }
        let before_trust = self.namespace_trust_vectors(namespace)?;
        let pinned_before = self.pinned_hashes(namespace)?;
        let belief_before: Vec<(String, String)> = notes
            .iter()
            .filter(|note| {
                namespace
                    .map(|wanted| note.namespace == wanted)
                    .unwrap_or(true)
            })
            .map(|note| (note.id.clone(), note.belief_state.clone()))
            .collect();
        let groups = crate::engine::consolidate::low_activation_groups(
            &facts,
            crate::engine::consolidate::CONSOLIDATION_ACTIVATION_MAX,
        );
        let mut semantic_ids = Vec::new();
        for group in &groups {
            let members: Vec<&crate::engine::consolidate::ConsolidateFact> = facts
                .iter()
                .filter(|fact| group.contains(&fact.id))
                .collect();
            let (title, body) = crate::engine::consolidate::extractive_snippet_summary(&members);
            let mut req = WriteRequest::new(
                namespace.unwrap_or_else(|| {
                    notes
                        .iter()
                        .find(|note| group.contains(&note.id))
                        .map(|note| note.namespace.as_str())
                        .unwrap_or(ns)
                }),
                title,
                body,
            );
            req.origin_kind = OriginKind::Owner;
            req.write_verified = true;
            req.force_trust = Some(TrustLevel::Verified);
            req.phase = Some(MemoryPhase::Semantic);
            req.derived_from = group.clone();
            req.audit_op = Some("consolidate".to_string());
            let written = self.write(req)?;
            semantic_ids.push(written.id);
            for id in group {
                self.index
                    .set_belief_state(id, BeliefState::Consolidated.as_str())?;
            }
        }
        let after_trust = self.namespace_trust_vectors_excluding(namespace, &semantic_ids)?;
        let pinned_after = self.pinned_hashes(namespace)?;
        let pinned_altered = pinned_before != pinned_after;
        let (gate_ok, _) = consolidation_gate(
            &before_trust,
            &after_trust,
            pinned_altered,
            self.policy.consolidation_fidelity_min,
        );
        if !gate_ok {
            for (id, state) in &belief_before {
                self.index.set_belief_state(id, state)?;
            }
            for id in &semantic_ids {
                self.index
                    .set_belief_state(id, BeliefState::Retracted.as_str())?;
                self.index.set_trust_level(id, TrustLevel::Quarantined)?;
            }
            semantic_ids.clear();
        }
        let report = crate::engine::consolidate_namespace(
            namespace.unwrap_or("*"),
            groups.len(),
            semantic_ids.len(),
            semantic_ids,
        );
        let drift = if check_drift {
            let labels = self.index.write_label_counts(None, None)?;
            let split = now - 86_400.0;
            let recent = self
                .index
                .write_label_counts_ns(namespace, Some(split), None)?;
            let baseline = self
                .index
                .write_label_counts_ns(namespace, None, Some(split))?;
            let _ = labels;
            #[cfg(feature = "psd-drift")]
            {
                let mut bins = vec![0.0; crate::engine::psd::PSD_DIM];
                for (idx, value) in recent.values().enumerate() {
                    if idx < bins.len() {
                        bins[idx] = *value as f64;
                    }
                }
                let snap = crate::engine::psd::DensitySnapshot::from_histogram(&bins);
                let _ = snap.trace();
            }
            Some(crate::engine::detect_kl_drift(
                namespace.unwrap_or("*"),
                &recent,
                &baseline,
                0.35,
            ))
        } else {
            None
        };
        Ok((report, drift))
    }

    pub fn note_activation(&self, id: &str) -> Result<f64> {
        let note = self
            .index
            .get(id)?
            .ok_or_else(|| Error::NotFound(id.to_string()))?;
        let phase = if note.pinned {
            MemoryPhase::Pinned
        } else {
            MemoryPhase::parse(&note.phase)
        };
        let accesses = self.index.accesses(id)?;
        Ok(activation(&accesses, record_now_unix(), phase))
    }

    fn load_note_by_id(&self, id: &str) -> Result<Note> {
        if let Some(indexed) = self.index.get(id)? {
            let mut note = read_note(&self.config.vault_root, Path::new(&indexed.path))?;
            self.overlay_note_trust(id, &mut note);
            return Ok(note);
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
                if is_staging_relative(relative) {
                    continue;
                }
                if let Ok(mut note) = read_note(&self.config.vault_root, relative) {
                    if note.id().as_deref() == Some(id) {
                        self.overlay_note_trust(id, &mut note);
                        return Ok(note);
                    }
                }
            }
        }
        Err(Error::NotFound(id.to_string()))
    }

    fn apply_sync_trust_overlay(&self, indexed: &mut crate::index::IndexedNote) {
        if let Some(trust) = self.sync_trust.get(&indexed.id) {
            indexed.trust_level = *trust;
        }
    }

    fn overlay_note_trust(&self, id: &str, note: &mut Note) {
        if let Some(trust) = self.sync_trust.get(id) {
            note.set_str("trust_level", trust.as_str());
        }
    }

    fn find_idempotent(
        &self,
        req: &WriteRequest,
        trust: TrustLevel,
        state: BeliefState,
    ) -> Result<Option<WriteResult>> {
        let namespace = &req.namespace;
        let fingerprint = content_fingerprint(namespace, &req.title, &req.body);
        for note in self.index.candidates(&SearchQuery {
            namespace: Some(namespace.clone()),
            ..Default::default()
        })? {
            if note.trust_level != trust
                || (note.belief_state != state.as_str()
                    && !(state == BeliefState::Active
                        && note.belief_state == BeliefState::Conflict.as_str()))
                || note.origin_kind != req.origin_kind.as_str()
                || note.author != req.author
                || note.purpose != req.purpose
                || note.local_time != req.local_time
            {
                continue;
            }
            let loaded = self.load_note_by_id(&note.id)?;
            let stored = loaded.get_str("content_fp").unwrap_or_else(|| {
                content_fingerprint(
                    namespace,
                    &note.title,
                    &strip_generated_heading(&note.title, &note.body),
                )
            });
            if stored == fingerprint {
                return Ok(Some(WriteResult {
                    id: note.id,
                    path: PathBuf::from(note.path),
                    hash: note.hash,
                    trust_level: note.trust_level,
                    revision: note.revision,
                    warnings: Vec::new(),
                    anomaly_score: loaded
                        .get_str("anomaly_score")
                        .and_then(|value| value.parse().ok()),
                    idempotent: true,
                    belief_state: note.belief_state,
                }));
            }
        }
        Ok(None)
    }

    fn namespace_trust_vectors(&self, namespace: Option<&str>) -> Result<Vec<TrustVector>> {
        self.namespace_trust_vectors_excluding(namespace, &[])
    }

    fn namespace_trust_vectors_excluding(
        &self,
        namespace: Option<&str>,
        exclude: &[String],
    ) -> Result<Vec<TrustVector>> {
        let mut out = Vec::new();
        for note in self.index.all_notes()? {
            if exclude.iter().any(|id| id == &note.id) {
                continue;
            }
            if namespace
                .map(|wanted| note.namespace == wanted)
                .unwrap_or(true)
            {
                out.push(TrustVector::from_trust_level(note.trust_level));
            }
        }
        Ok(out)
    }

    fn pinned_hashes(&self, namespace: Option<&str>) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        for note in self.index.all_notes()? {
            if note.pinned
                && namespace
                    .map(|wanted| note.namespace == wanted)
                    .unwrap_or(true)
            {
                out.push((note.id, note.hash));
            }
        }
        out.sort();
        Ok(out)
    }

    fn scoped_head_hash(&self, principal: &Principal, namespace: Option<&str>) -> Result<String> {
        let entries = self.audit.read_all()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"wardmem-scoped-head");
        for entry in entries {
            if principal.allows_namespace(&entry.namespace)
                && namespace
                    .map(|wanted| entry.namespace == wanted)
                    .unwrap_or(true)
            {
                hasher.update(entry.entry_hash.as_bytes());
            }
        }
        Ok(format!("blake3:{}", hasher.finalize().to_hex()))
    }
}

fn principal_is_owner(principal: &Principal) -> bool {
    principal.role == Role::Owner
        && principal_is_wildcard(principal)
        && principal.has(Capability::Promote)
}

fn strip_generated_heading(title: &str, body: &str) -> String {
    let prefix = format!("# {title}\n\n");
    body.strip_prefix(&prefix).unwrap_or(body).to_string()
}

fn content_fingerprint(namespace: &str, title: &str, body: &str) -> String {
    let normalized = format!(
        "{}\n{}\n{}",
        namespace.trim(),
        title.split_whitespace().collect::<Vec<_>>().join(" "),
        body.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    crate::hash::blake3_hex(normalized.as_bytes())
}

fn parse_trust_vector(raw: &str) -> Option<TrustVector> {
    let parts: Vec<f64> = raw
        .split(',')
        .filter_map(|item| item.trim().parse().ok())
        .collect();
    if parts.len() != 4 {
        return None;
    }
    let vector = TrustVector::new(parts[0], parts[1], parts[2], parts[3]);
    if vector.is_simplex() {
        Some(vector)
    } else {
        None
    }
}

fn conflict_visible(
    principal: &Principal,
    namespace: Option<&str>,
    key: &str,
    store: &MemoryStore,
) -> bool {
    if let Some((ns, _, _)) = key.split_once('\u{1f}').and_then(|(ns, rest)| {
        rest.split_once('\u{1f}')
            .map(|(entity, attr)| (ns, entity, attr))
    }) {
        return principal.allows_namespace(ns)
            && namespace.map(|wanted| wanted == ns).unwrap_or(true);
    }
    store
        .index
        .get(key)
        .ok()
        .flatten()
        .map(|note| {
            principal.allows_namespace(&note.namespace)
                && namespace
                    .map(|wanted| wanted == note.namespace)
                    .unwrap_or(true)
        })
        .unwrap_or(principal_is_owner(principal))
}

fn snippet_from_note(body: &str, query: &str) -> String {
    let flat = body.replace('\n', " ");
    crate::index::snippet_with_context(&flat, query, 40, 120)
}

fn verify_synced_hashes(note: &Note, expected_dag: Option<&str>) -> Result<()> {
    let actual = note.content_hash()?;
    if let Some(claimed) = note.get_str("hash") {
        if claimed != actual {
            return Err(Error::Message("synced content_hash mismatch".to_string()));
        }
    } else {
        return Err(Error::Message(
            "synced note is missing content hash".to_string(),
        ));
    }
    let parents = parse_parent_hashes(&note.get_list("parent_hashes"));
    let recorded_at = note
        .get_str("recorded_at")
        .or_else(|| note.get_str("valid_from"))
        .or_else(|| note.get_str("date"))
        .unwrap_or_default();
    let valid_from = note
        .get_str("valid_from")
        .or_else(|| note.get_str("date"))
        .unwrap_or_else(|| recorded_at.clone());
    let valid_to = note.get_str("valid_to");
    let computed = dag_hash(
        &actual,
        &parents,
        &recorded_at,
        &valid_from,
        valid_to.as_deref(),
    );
    if let Some(claimed) = note.get_str("dag_hash") {
        if !dag_hash_matches(
            &claimed,
            &actual,
            &parents,
            &recorded_at,
            &valid_from,
            valid_to.as_deref(),
        ) {
            return Err(Error::Message("synced dag_hash mismatch".to_string()));
        }
    } else {
        return Err(Error::Message(
            "synced note is missing dag_hash".to_string(),
        ));
    }
    if let Some(expected) = expected_dag {
        if expected != computed
            && !dag_hash_matches(
                expected,
                &actual,
                &parents,
                &recorded_at,
                &valid_from,
                valid_to.as_deref(),
            )
        {
            return Err(Error::Message("synced dag_hash mismatch".to_string()));
        }
    }
    Ok(())
}

fn sync_trust_path(data_dir: &Path) -> PathBuf {
    data_dir.join("sync-trust.json")
}

fn load_sync_trust(data_dir: &Path) -> Result<HashMap<String, TrustLevel>> {
    let path = sync_trust_path(data_dir);
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(HashMap::new());
    }
    let parsed: HashMap<String, String> = serde_json::from_str(&raw)?;
    let mut out = HashMap::new();
    for (id, trust) in parsed {
        out.insert(id, TrustLevel::parse(&trust)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Tombstone {
    id: String,
    namespace: String,
    kind: String,
    valid_to: String,
    belief_state: String,
    trust_level: String,
}

fn tombstone_path(data_dir: &Path) -> PathBuf {
    data_dir.join("tombstones.json")
}

fn load_tombstones(data_dir: &Path) -> Result<Vec<Tombstone>> {
    let path = tombstone_path(data_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    Ok(serde_json::from_str(&raw)?)
}

fn append_tombstone(data_dir: &Path, stone: Tombstone) -> Result<()> {
    let mut stones = load_tombstones(data_dir)?;
    stones.retain(|item| item.id != stone.id);
    stones.push(stone);
    fs::write(
        tombstone_path(data_dir),
        serde_json::to_vec_pretty(&stones)?,
    )?;
    crate::fsutil::set_private(&tombstone_path(data_dir))?;
    Ok(())
}

fn apply_tombstone_overlay(data_dir: &Path, indexed: &mut crate::index::IndexedNote) -> Result<()> {
    for stone in load_tombstones(data_dir)? {
        if stone.id != indexed.id {
            continue;
        }
        indexed.valid_to = Some(stone.valid_to.clone());
        indexed.belief_state = stone.belief_state.clone();
        if let Ok(trust) = TrustLevel::parse(&stone.trust_level) {
            indexed.trust_level = trust;
        }
    }
    Ok(())
}

fn save_sync_trust(data_dir: &Path, overlay: &HashMap<String, TrustLevel>) -> Result<()> {
    let mut serializable = HashMap::new();
    for (id, trust) in overlay {
        serializable.insert(id.clone(), trust.as_str().to_string());
    }
    fs::write(
        sync_trust_path(data_dir),
        serde_json::to_vec_pretty(&serializable)?,
    )?;
    Ok(())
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

struct SplitStage<'a> {
    original: &'a Note,
    namespace: &'a str,
    origin: OriginKind,
    title: String,
    body: String,
    summary: Option<String>,
    purpose: Option<&'a str>,
    supersedes: Option<String>,
    expected_hash: Option<String>,
    taint: bool,
}

struct AdmitWrite<'a> {
    principal: &'a Principal,
    namespace: &'a str,
    title: &'a mut String,
    body: &'a mut String,
    author: Option<&'a str>,
    purpose: Option<&'a str>,
    local_time: Option<&'a str>,
    source_ref: Option<&'a str>,
}

struct ScoreWrite<'a> {
    principal: &'a Principal,
    origin: OriginKind,
    namespace: &'a str,
    title: &'a str,
    body: &'a str,
    tags: &'a [String],
    write_verified: bool,
    force_trust: Option<TrustLevel>,
    taint: Option<bool>,
    entity: Option<&'a str>,
}

struct ScoredWrite {
    trust: TrustLevel,
    belief: BeliefState,
    anomaly_score: Option<f64>,
    observation: Option<EntryFeatures>,
    taint: bool,
}

struct StagedNote {
    id: String,
    hash: String,
    trust: TrustLevel,
    valid_from: String,
    supersedes: Option<String>,
    staged_name: String,
    dest_relative: String,
    indexed: crate::index::IndexedNote,
}

struct DeltaSlice<'a> {
    min_trust: &'a str,
    total_active: usize,
    notes: &'a [(crate::index::IndexedNote, i64)],
    mode: &'a str,
}

fn change_visible(principal: &Principal, entry: &crate::audit::AuditEntry) -> bool {
    if principal.has(Capability::Promote) {
        return true;
    }
    entry.trust_level != TrustLevel::Quarantined.as_str()
}

fn is_tombstone_op(op: &str) -> bool {
    matches!(op, "retract" | "revoke")
}

fn change_feed_visible(
    principal: &Principal,
    namespace: Option<&str>,
    entry: &crate::audit::AuditEntry,
    history: &[crate::audit::AuditEntry],
) -> bool {
    if !entry_visible(principal, namespace, &entry.namespace) {
        return false;
    }
    if is_tombstone_op(&entry.op) {
        return history.iter().any(|prior| {
            prior.seq < entry.seq
                && prior.id == entry.id
                && entry_visible(principal, namespace, &prior.namespace)
                && change_visible(principal, prior)
                && !is_tombstone_op(&prior.op)
        });
    }
    change_visible(principal, entry)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StagingFile {
    dest: String,
    id: String,
    hash: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StagingManifest {
    committed: bool,
    files: HashMap<String, StagingFile>,
}

fn parse_staging_manifest(raw: &str) -> Result<HashMap<String, StagingFile>> {
    if let Ok(manifest) = serde_json::from_str::<StagingManifest>(raw) {
        return Ok(manifest.files);
    }
    Err(Error::Message("invalid staging manifest".into()))
}

fn write_staging_manifest(
    staging_dir: &Path,
    committed: bool,
    prepared: &[StagedNote],
    successor: &StagedNote,
) -> Result<()> {
    let mut files = HashMap::new();
    for item in prepared.iter().chain(std::iter::once(successor)) {
        files.insert(
            item.staged_name.clone(),
            StagingFile {
                dest: item.dest_relative.clone(),
                id: item.id.clone(),
                hash: item.hash.clone(),
            },
        );
    }
    fs::write(
        staging_dir.join("manifest.json"),
        serde_json::to_vec(&StagingManifest { committed, files })?,
    )?;
    Ok(())
}

fn is_staging_relative(relative: &Path) -> bool {
    relative.components().next().is_some_and(|part| {
        matches!(
            part.as_os_str().to_str(),
            Some(".staging" | ".staging-quarantine")
        )
    })
}

fn full_resync_required() -> serde_json::Value {
    serde_json::json!({
        "full_resync_required": true,
        "changes": [],
        "has_more": false,
    })
}

fn migrate_legacy_snapshots(data_dir: &Path) -> Result<()> {
    let path = data_dir.join("rules_versions.json");
    if path.exists() {
        let migrated = data_dir.join("rules_versions.json.migrated");
        fs::rename(&path, migrated)?;
    }
    Ok(())
}

fn pack_tags_match(
    note: &crate::index::IndexedNote,
    tags: Option<&[String]>,
    role: Option<&str>,
) -> bool {
    if let Some(wanted) = tags {
        if !wanted.is_empty()
            && !wanted.iter().any(|tag| {
                note.tag_list
                    .iter()
                    .any(|have| have.eq_ignore_ascii_case(tag))
            })
        {
            return false;
        }
    }
    if let Some(role) = role {
        let role_tag = format!("role:{role}");
        let has_role_tags = note
            .tag_list
            .iter()
            .any(|tag| tag.to_ascii_lowercase().starts_with("role:"));
        if has_role_tags
            && !note
                .tag_list
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case(&role_tag) || tag.eq_ignore_ascii_case(role))
        {
            return false;
        }
    }
    true
}

fn pack_candidate(
    index: &Index,
    note: &crate::index::IndexedNote,
    body: String,
    relevance: f64,
    now: f64,
) -> Result<PackCandidate> {
    let recorded = note.recorded_at.as_deref().map(unix_seconds).unwrap_or(now);
    let age_days = ((now - recorded).max(0.0)) / 86_400.0;
    let usage = index.access_count(&note.id).unwrap_or(0);
    let priority = crate::digest::rule_priority(note) as f64;
    let mut importance = 1.0 + priority.max(0.0);
    if note.pinned {
        importance += 4.0;
    }
    if crate::digest::is_hard_rule(note) {
        importance += 8.0;
    }
    if note.trust_level == TrustLevel::Verified {
        importance += 0.5;
    }
    Ok(PackCandidate {
        id: note.id.clone(),
        title: note.title.clone(),
        body,
        relevance,
        importance,
        age_days,
        usage,
        hard: crate::digest::is_hard_rule(note),
    })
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
