use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::activation::activation;
use super::info::{bhattacharyya_fidelity, note_distribution, trace_distance};
use crate::types::MemoryPhase;

/// Near-duplicate when fidelity is high and trace distance is low.
pub const DEDUP_FIDELITY_MIN: f64 = 0.92;
pub const DEDUP_TRACE_MAX: f64 = 0.18;

#[derive(Debug, Clone)]
pub struct ConsolidateFact {
    pub id: String,
    pub title: String,
    pub body: String,
    pub phase: MemoryPhase,
    pub activation: f64,
    pub pinned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConsolidateReport {
    pub namespace: String,
    pub groups: usize,
    pub summarized: usize,
    pub retained_audit: bool,
    pub semantic_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DriftReport {
    pub namespace: String,
    pub kl_divergence: f64,
    pub flagged: bool,
    pub recent_writes: usize,
    pub baseline_writes: usize,
}

pub fn low_activation_groups(facts: &[ConsolidateFact], threshold: f64) -> Vec<Vec<String>> {
    let mut episodic: Vec<&ConsolidateFact> = facts
        .iter()
        .filter(|fact| {
            !fact.pinned && fact.phase != MemoryPhase::Pinned && fact.activation < threshold
        })
        .collect();
    episodic.sort_by(|a, b| a.id.cmp(&b.id));
    let mut used = vec![false; episodic.len()];
    let mut groups = Vec::new();
    for i in 0..episodic.len() {
        if used[i] {
            continue;
        }
        let mut group = vec![episodic[i].id.clone()];
        used[i] = true;
        let left = note_distribution(&episodic[i].title, &episodic[i].body, &[], None);
        for j in (i + 1)..episodic.len() {
            if used[j] {
                continue;
            }
            let right = note_distribution(&episodic[j].title, &episodic[j].body, &[], None);
            let fidelity = bhattacharyya_fidelity(&left, &right);
            let distance = trace_distance(&left, &right);
            if fidelity >= DEDUP_FIDELITY_MIN && distance <= DEDUP_TRACE_MAX {
                used[j] = true;
                group.push(episodic[j].id.clone());
            }
        }
        if group.len() >= 2 {
            groups.push(group);
        }
    }
    groups
}

pub fn mdl_summary(facts: &[&ConsolidateFact]) -> (String, String) {
    let title = facts
        .first()
        .map(|fact| format!("Consolidated: {}", fact.title))
        .unwrap_or_else(|| "Consolidated memory".to_string());
    let mut lines = Vec::new();
    for fact in facts {
        let snippet: String = fact.body.chars().take(120).collect();
        lines.push(format!("- {} ({})", snippet.replace('\n', " "), fact.id));
    }
    (title, lines.join("\n"))
}

pub fn score_activation(access_unix: &[f64], now: f64, phase: MemoryPhase) -> f64 {
    activation(access_unix, now, phase)
}

/// KL(P||Q) over categorical write labels with add-one smoothing.
pub fn kl_divergence(recent: &HashMap<String, usize>, baseline: &HashMap<String, usize>) -> f64 {
    let mut keys: Vec<String> = recent.keys().chain(baseline.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    if keys.is_empty() {
        return 0.0;
    }
    let recent_total: usize = recent.values().sum::<usize>() + keys.len();
    let baseline_total: usize = baseline.values().sum::<usize>() + keys.len();
    let mut kl = 0.0;
    for key in keys {
        let p = (*recent.get(&key).unwrap_or(&0) + 1) as f64 / recent_total as f64;
        let q = (*baseline.get(&key).unwrap_or(&0) + 1) as f64 / baseline_total as f64;
        kl += p * (p / q).ln();
    }
    kl
}

pub fn detect_kl_drift(
    namespace: &str,
    recent: &HashMap<String, usize>,
    baseline: &HashMap<String, usize>,
    threshold: f64,
) -> DriftReport {
    let kl = kl_divergence(recent, baseline);
    DriftReport {
        namespace: namespace.to_string(),
        kl_divergence: kl,
        flagged: kl > threshold && recent.values().sum::<usize>() >= 3,
        recent_writes: recent.values().sum(),
        baseline_writes: baseline.values().sum(),
    }
}

pub fn consolidate_namespace(
    namespace: &str,
    groups: usize,
    summarized: usize,
    semantic_ids: Vec<String>,
) -> ConsolidateReport {
    ConsolidateReport {
        namespace: namespace.to_string(),
        groups,
        summarized,
        retained_audit: true,
        semantic_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kl_flags_sudden_distribution_shift() {
        let mut baseline = HashMap::new();
        baseline.insert("agent".to_string(), 20);
        let mut recent = HashMap::new();
        recent.insert("web".to_string(), 12);
        let report = detect_kl_drift("notes", &recent, &baseline, 0.3);
        assert!(report.kl_divergence > 0.3);
        assert!(report.flagged);
    }

    #[test]
    fn similar_low_activation_facts_group() {
        let facts = vec![
            ConsolidateFact {
                id: "a".into(),
                title: "Standup".into(),
                body: "daily standup notes about vault memory".into(),
                phase: MemoryPhase::Episodic,
                activation: -2.0,
                pinned: false,
            },
            ConsolidateFact {
                id: "b".into(),
                title: "Standup".into(),
                body: "daily standup notes about vault memory again".into(),
                phase: MemoryPhase::Episodic,
                activation: -2.1,
                pinned: false,
            },
        ];
        let groups = low_activation_groups(&facts, -0.5);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
    }
}
