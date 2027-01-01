//! Active-rule digest, delta sync, and the hard-rule core.
//!
//! `rules_version` is a BLAKE3 digest of an ordered slice, not a sequence
//! number. Delta sync therefore stores a version→membership snapshot (plus the
//! audit watermark observed when that version was issued) and diffs membership
//! by id and content hash. A client that applies the delta cannot keep a
//! superseded, retracted, or revoked rule: those ids leave the current slice
//! and are listed explicitly.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::engine::estimate_tokens;
use crate::error::{Error, Result};
use crate::index::IndexedNote;

/// Default hard-core budget in tokens (~1.5k). Uses the same chars/4 estimator
/// as `memory_pack`.
pub const CORE_TOKEN_BUDGET: usize = 1500;

/// Marker appended when a hard-rule summary is shortened to stay inside budget.
pub const CORE_TRUNCATION_MARKER: &str = " [truncated]";

const SNAPSHOT_KEEP: usize = 64;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMember {
    pub id: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionSnapshot {
    pub namespace: String,
    pub min_trust: String,
    pub limit: usize,
    pub watermark: u64,
    pub members: Vec<RuleMember>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SnapshotFile {
    versions: BTreeMap<String, VersionSnapshot>,
}

pub fn snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join("rules_versions.json")
}

pub fn load_snapshots(data_dir: &Path) -> Result<BTreeMap<String, VersionSnapshot>> {
    let path = snapshot_path(data_dir);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let file: SnapshotFile = serde_json::from_str(&raw)?;
    Ok(file.versions)
}

pub fn store_snapshot(data_dir: &Path, version: &str, snapshot: VersionSnapshot) -> Result<()> {
    let mut versions = load_snapshots(data_dir)?;
    versions.insert(version.to_string(), snapshot);
    if versions.len() > SNAPSHOT_KEEP {
        let drop = versions.len() - SNAPSHOT_KEEP;
        let keys: Vec<String> = versions.keys().take(drop).cloned().collect();
        for key in keys {
            versions.remove(&key);
        }
    }
    let path = snapshot_path(data_dir);
    fs::write(
        &path,
        serde_json::to_vec_pretty(&SnapshotFile { versions })?,
    )?;
    crate::fsutil::set_private(&path)?;
    Ok(())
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

pub fn hash_slice(namespace: &str, notes: &[(IndexedNote, i64)]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("wardmem.active_rules_digest.v1");
    for (n, priority) in notes {
        for field in [
            namespace,
            &n.id,
            &n.hash,
            &priority.to_string(),
            n.recorded_at.as_deref().unwrap_or_default(),
            n.trust_level.as_str(),
        ] {
            hasher.update(&(field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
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
    watermark: u64,
    previous: &VersionSnapshot,
    current: &[(IndexedNote, i64)],
    removals: &HashMap<String, RemovalKind>,
) -> Value {
    let current_ids: HashSet<&str> = current.iter().map(|(n, _)| n.id.as_str()).collect();
    let previous_map: HashMap<&str, &str> = previous
        .members
        .iter()
        .map(|m| (m.id.as_str(), m.hash.as_str()))
        .collect();

    let mut added = Vec::new();
    let mut changed = Vec::new();
    for (note, priority) in current {
        match previous_map.get(note.id.as_str()) {
            None => added.push(rule_json(namespace, note, *priority)),
            Some(old_hash) if *old_hash != note.hash => {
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
        "watermark": watermark,
        "previous_watermark": previous.watermark,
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
