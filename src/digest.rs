//! Active-rule digest, delta sync, and the hard-rule core.
//!
//! `rules_version` is a BLAKE3 digest of an ordered slice, not a sequence
//! number. Delta sync therefore stores a version→membership snapshot and diffs
//! membership by id plus the hashed tuple (hash, trust, priority, pinned). A
//! client that applies the delta cannot keep a superseded, retracted, or
//! revoked rule: those ids leave the current slice and are listed explicitly.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::acl::constant_time_eq;
use crate::engine::estimate_tokens;
use crate::error::{Error, Result};
use crate::index::IndexedNote;

/// Default hard-core budget in tokens (~1.5k). Uses the same chars/4 estimator
/// as `memory_pack`.
pub const CORE_TOKEN_BUDGET: usize = 1500;

/// Marker appended when a hard-rule summary is shortened to stay inside budget.
pub const CORE_TRUNCATION_MARKER: &str = " [truncated]";

pub const SNAPSHOT_KEEP_PER_NAMESPACE: usize = 64;

#[derive(Debug, Clone, Default)]
pub struct DigestRequest<'a> {
    pub namespace: &'a str,
    pub min_trust: Option<&'a str>,
    pub limit: Option<usize>,
    pub if_version: Option<&'a str>,
    pub since_version: Option<&'a str>,
    pub mode: Option<&'a str>,
    /// Reserved for a later size-cap pager. Accepted so clients can round-trip
    /// `next_cursor` once that hotfix lands; ignored until then.
    pub cursor: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleMember {
    pub id: String,
    pub hash: String,
    pub trust_level: String,
    pub priority: i64,
    pub pinned: bool,
}

impl RuleMember {
    pub fn from_note(note: &IndexedNote, priority: i64) -> Self {
        Self {
            id: note.id.clone(),
            hash: note.hash.clone(),
            trust_level: note.trust_level.as_str().to_string(),
            priority,
            pinned: note.pinned,
        }
    }

    pub fn matches(&self, note: &IndexedNote, priority: i64) -> bool {
        self.hash == note.hash
            && self.trust_level == note.trust_level.as_str()
            && self.priority == priority
            && self.pinned == note.pinned
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionSnapshot {
    pub namespace: String,
    pub min_trust: String,
    pub limit: usize,
    pub mode: String,
    pub members: Vec<RuleMember>,
}

pub fn versions_equal(left: &str, right: &str) -> bool {
    constant_time_eq(left.as_bytes(), right.as_bytes())
}

pub fn rule_priority(note: &IndexedNote) -> i64 {
    note.tag_list
        .iter()
        .filter_map(|t| t.strip_prefix("priority:")?.parse::<i64>().ok())
        .max()
        .unwrap_or_default()
}

pub fn is_hard_rule(note: &IndexedNote) -> bool {
    let tagged_hard = note
        .tag_list
        .iter()
        .any(|tag| tag.eq_ignore_ascii_case("hard"));
    let pinned_priority = note.pinned
        && note
            .tag_list
            .iter()
            .any(|tag| tag.to_ascii_lowercase().starts_with("priority:"));
    tagged_hard || pinned_priority
}

pub fn note_summary(note: &IndexedNote, summary: Option<&str>) -> String {
    if let Some(summary) = summary.map(str::trim).filter(|s| !s.is_empty()) {
        return summary.to_string();
    }
    note.body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .or_else(|| {
            note.body
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
        })
        .unwrap_or(note.title.as_str())
        .chars()
        .take(160)
        .collect()
}

pub fn rule_json(namespace: &str, note: &IndexedNote, priority: i64) -> Value {
    json!({
        "namespace": namespace, "id": note.id, "title": note.title, "body": note.body,
        "tags": note.tag_list, "priority": priority, "pinned": note.pinned,
        "recorded_at": note.recorded_at, "trust_level": note.trust_level,
        "hash": note.hash, "supersedes": note.supersedes,
        "author": note.author, "purpose": note.purpose, "local_time": note.local_time,
    })
}

fn hash_field(hasher: &mut blake3::Hasher, field: &str) {
    hasher.update(&(field.len() as u64).to_le_bytes());
    hasher.update(field.as_bytes());
}

/// Canonical page-size marker for the shared full-slice version.
/// The digest version covers every matching rule, not one page, so full,
/// summary, and delta responses issue the same `rules_version`.
pub const DIGEST_VERSION_LIMIT: usize = 50;

pub fn hash_slice(
    namespace: &str,
    min_trust: &str,
    limit: usize,
    mode: &str,
    notes: &[(IndexedNote, i64)],
) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("wardmem.active_rules_digest.v1");
    for field in [namespace, min_trust, &limit.to_string(), mode] {
        hash_field(&mut hasher, field);
    }
    for (n, priority) in notes {
        for field in [
            namespace,
            &n.id,
            &n.hash,
            &priority.to_string(),
            n.recorded_at.as_deref().unwrap_or_default(),
            n.trust_level.as_str(),
            if n.pinned { "1" } else { "0" },
        ] {
            hash_field(&mut hasher, field);
        }
    }
    format!("blake3:{}", hasher.finalize().to_hex())
}

pub fn hash_core(namespace: &str, min_trust: &str, rules: &[CoreRule]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("wardmem.active_rules_digest.v1");
    for field in [namespace, min_trust, "core"] {
        hash_field(&mut hasher, field);
    }
    for rule in rules {
        for field in [
            namespace,
            rule.id.as_str(),
            rule.hash.as_str(),
            rule.title.as_str(),
            rule.summary.as_str(),
        ] {
            hash_field(&mut hasher, field);
        }
    }
    format!("blake3:{}", hasher.finalize().to_hex())
}

pub fn not_modified(rules_version: &str) -> Value {
    json!({
        "not_modified": true,
        "rules_version": rules_version,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalKind {
    Superseded,
    Retracted,
    Revoked,
    Removed,
}

pub fn classify_removal(note: Option<&IndexedNote>, has_active_successor: bool) -> RemovalKind {
    let Some(note) = note else {
        return RemovalKind::Revoked;
    };
    if note.belief_state == "RETRACTED" {
        return RemovalKind::Retracted;
    }
    if note.valid_to.is_some() {
        return RemovalKind::Revoked;
    }
    if has_active_successor || note.superseded_at.is_some() {
        return RemovalKind::Superseded;
    }
    RemovalKind::Removed
}

pub struct DeltaParts {
    pub added: Vec<Value>,
    pub changed: Vec<Value>,
    pub superseded: Vec<String>,
    pub retracted: Vec<String>,
    pub revoked: Vec<String>,
    pub removed: Vec<String>,
}

pub fn build_delta(
    namespace: &str,
    since_version: &str,
    rules_version: &str,
    previous: &VersionSnapshot,
    current: &[(IndexedNote, i64)],
    removals: &HashMap<String, RemovalKind>,
) -> Value {
    let current_ids: HashSet<&str> = current.iter().map(|(n, _)| n.id.as_str()).collect();
    let previous_map: HashMap<&str, &RuleMember> = previous
        .members
        .iter()
        .map(|m| (m.id.as_str(), m))
        .collect();

    let mut added = Vec::new();
    let mut changed = Vec::new();
    for (note, priority) in current {
        match previous_map.get(note.id.as_str()) {
            None => added.push(rule_json(namespace, note, *priority)),
            Some(previous) if !previous.matches(note, *priority) => {
                changed.push(rule_json(namespace, note, *priority));
            }
            Some(_) => {}
        }
    }

    let mut superseded = Vec::new();
    let mut retracted = Vec::new();
    let mut revoked = Vec::new();
    let mut removed = Vec::new();
    for member in &previous.members {
        if current_ids.contains(member.id.as_str()) {
            continue;
        }
        match removals
            .get(&member.id)
            .copied()
            .unwrap_or(RemovalKind::Removed)
        {
            RemovalKind::Superseded => superseded.push(member.id.clone()),
            RemovalKind::Retracted => retracted.push(member.id.clone()),
            RemovalKind::Revoked => revoked.push(member.id.clone()),
            RemovalKind::Removed => removed.push(member.id.clone()),
        }
    }

    json!({
        "namespace": namespace,
        "since_version": since_version,
        "rules_version": rules_version,
        "added": added,
        "changed": changed,
        "superseded": superseded,
        "retracted": retracted,
        "revoked": revoked,
        "removed": removed,
        "truncated": false,
        "next_cursor": Value::Null,
    })
}

pub fn full_resync(
    namespace: &str,
    rules_version: &str,
    total_active: usize,
    rules: Vec<Value>,
) -> Value {
    json!({
        "namespace": namespace,
        "rules_version": rules_version,
        "total_active": total_active,
        "count": rules.len(),
        "rules": rules,
        "full_resync": true,
        "truncated": false,
        "next_cursor": Value::Null,
    })
}

pub struct CoreRule {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub hash: String,
}

pub fn build_core(
    namespace: &str,
    rules_version: &str,
    rules: &[CoreRule],
    budget_tokens: usize,
) -> Result<Value> {
    let budget = budget_tokens.max(1);
    let id_list_tokens: usize = rules
        .iter()
        .map(|rule| estimate_tokens(&format!("{} {}", rule.id, rule.title)))
        .sum();
    if id_list_tokens > budget {
        let names: Vec<String> = rules
            .iter()
            .map(|rule| format!("{} ({})", rule.id, rule.title))
            .collect();
        return Err(Error::Message(format!(
            "hard-rule core exceeds {budget} token budget even as id+title; overflow: {}",
            names.join(", ")
        )));
    }

    let mut used = 0usize;
    let mut emitted = Vec::new();
    let mut overflow = Vec::new();
    let mut truncated = false;

    for rule in rules {
        let full = format!("{} {}", rule.title, rule.summary);
        let cost = estimate_tokens(&full);
        if used + cost <= budget {
            used += cost;
            emitted.push(json!({
                "id": rule.id,
                "title": rule.title,
                "summary": rule.summary,
                "hash": rule.hash,
            }));
            continue;
        }
        truncated = true;
        let remain = budget.saturating_sub(used);
        let min_line = format!("{} {}", rule.id, rule.title);
        let min_cost = estimate_tokens(&min_line);
        if remain >= min_cost && min_cost > 0 {
            let marker_cost = estimate_tokens(CORE_TRUNCATION_MARKER);
            let summary = if remain > min_cost + marker_cost {
                shorten_summary(&rule.summary, remain.saturating_sub(min_cost + marker_cost))
            } else {
                String::new()
            };
            let summary = if summary.is_empty() {
                CORE_TRUNCATION_MARKER.trim().to_string()
            } else {
                format!("{summary}{CORE_TRUNCATION_MARKER}")
            };
            let line = format!("{} {} {}", rule.id, rule.title, summary);
            used += estimate_tokens(&line);
            emitted.push(json!({
                "id": rule.id,
                "title": rule.title,
                "summary": summary,
                "hash": rule.hash,
                "truncated": true,
            }));
        } else {
            overflow.push(json!({
                "id": rule.id,
                "title": rule.title,
            }));
            emitted.push(json!({
                "id": rule.id,
                "title": rule.title,
                "summary": CORE_TRUNCATION_MARKER.trim(),
                "hash": rule.hash,
                "truncated": true,
            }));
        }
    }

    let mut value = json!({
        "namespace": namespace,
        "mode": "core",
        "rules_version": rules_version,
        "budget_tokens": budget,
        "used_tokens": used,
        "count": emitted.len(),
        "hard_rule_count": rules.len(),
        "rules": emitted,
        "truncated": truncated || !overflow.is_empty(),
        "next_cursor": Value::Null,
    });
    if !overflow.is_empty() {
        let names: Vec<String> = overflow
            .iter()
            .filter_map(|item| {
                Some(format!(
                    "{} ({})",
                    item.get("id")?.as_str()?,
                    item.get("title")?.as_str()?
                ))
            })
            .collect();
        value["overflow"] = json!(overflow);
        value["warning"] = json!(format!(
            "hard-rule core exceeded {budget} token budget; overflow: {}",
            names.join(", ")
        ));
    } else if truncated {
        value["warning"] = json!(format!(
            "hard-rule core summaries truncated to fit {budget} token budget"
        ));
    }
    Ok(value)
}

fn shorten_summary(summary: &str, token_budget: usize) -> String {
    if token_budget == 0 {
        return String::new();
    }
    let max_chars = token_budget.saturating_mul(4);
    summary.chars().take(max_chars).collect()
}

pub fn split_atomic_facts(body: &str) -> Vec<String> {
    let mut facts = Vec::new();
    let mut current = String::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !current.trim().is_empty() {
                facts.push(current.trim().to_string());
                current.clear();
            }
            continue;
        }
        if trimmed.starts_with('#') && !current.trim().is_empty() {
            facts.push(current.trim().to_string());
            current.clear();
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(line);
    }
    if !current.trim().is_empty() {
        facts.push(current.trim().to_string());
    }
    facts
        .into_iter()
        .filter(|fact| {
            fact.lines()
                .any(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_keeps_paragraphs_as_atomic_facts() {
        let facts = split_atomic_facts("# Title\n\nFirst fact.\n\nSecond fact.\n");
        assert_eq!(facts, vec!["First fact.", "Second fact."]);
    }

    #[test]
    fn empty_slice_versions_include_namespace_and_limit() {
        let a = hash_slice("alpha", "agent_draft", 50, "full", &[]);
        let b = hash_slice("beta", "agent_draft", 50, "full", &[]);
        let c = hash_slice("alpha", "agent_draft", 10, "full", &[]);
        let d = hash_slice("alpha", "verified", 50, "full", &[]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    #[test]
    fn core_never_omits_a_hard_rule_id() {
        let rules = vec![
            CoreRule {
                id: "a".into(),
                title: "Spend".into(),
                summary: "no spend".into(),
                hash: "h1".into(),
            },
            CoreRule {
                id: "b".into(),
                title: "DNS".into(),
                summary: "x".repeat(4000),
                hash: "h2".into(),
            },
        ];
        let value = build_core("rules", "blake3:test", &rules, 40).unwrap();
        let ids: Vec<_> = value["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| rule["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids, vec!["a", "b"]);
        assert_eq!(value["hard_rule_count"], 2);
    }
}
