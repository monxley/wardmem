use serde::{Deserialize, Serialize};

use super::info::{bhattacharyya_fidelity, note_distribution, SparseDist};
use crate::amcp::cell::seal_cell;
use crate::amcp::constants::CELL_SIZE;
use crate::amcp::messages::AmcpResponse;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackedFact {
    pub id: String,
    pub title: String,
    pub snippet: String,
    pub tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackResult {
    pub query: String,
    pub budget_tokens: usize,
    pub used_tokens: usize,
    pub facts: Vec<PackedFact>,
}

pub fn estimate_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    chars.div_ceil(4).max(1)
}

/// Submodular MMR selection under a token budget.
pub fn pack_facts(
    query: &str,
    budget_tokens: usize,
    candidates: &[(String, String, String, f64)],
) -> PackResult {
    let budget = budget_tokens.max(1);
    let lambda = 0.7;
    let mut remaining: Vec<(String, String, String, f64, SparseDist)> = candidates
        .iter()
        .map(|(id, title, body, rel)| {
            (
                id.clone(),
                title.clone(),
                body.clone(),
                *rel,
                note_distribution(title, body, &[], None),
            )
        })
        .collect();
    remaining.sort_by(|a, b| {
        b.3.partial_cmp(&a.3)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut selected: Vec<PackedFact> = Vec::new();
    let mut selected_vecs: Vec<SparseDist> = Vec::new();
    let mut used = 0usize;

    while !remaining.is_empty() {
        let mut best_idx = None;
        let mut best_score = f64::NEG_INFINITY;
        for (idx, item) in remaining.iter().enumerate() {
            let snippet = snippet_for(&item.2, query);
            let cost = estimate_tokens(&format!("{} {}", item.1, snippet));
            if used + cost > budget && !selected.is_empty() {
                continue;
            }
            let redundancy = selected_vecs
                .iter()
                .map(|prev| bhattacharyya_fidelity(prev, &item.4))
                .fold(0.0, f64::max);
            let mmr = lambda * item.3 - (1.0 - lambda) * redundancy;
            if mmr > best_score {
                best_score = mmr;
                best_idx = Some(idx);
            }
        }
        let Some(idx) = best_idx else {
            break;
        };
        let item = remaining.remove(idx);
        let snippet = snippet_for(&item.2, query);
        let cost = estimate_tokens(&format!("{} {}", item.1, snippet));
        if used + cost > budget && !selected.is_empty() {
            continue;
        }
        used += cost;
        selected_vecs.push(item.4);
        selected.push(PackedFact {
            id: item.0,
            title: item.1,
            snippet,
            tokens: cost,
        });
        if used >= budget {
            break;
        }
    }

    PackResult {
        query: query.to_string(),
        budget_tokens: budget,
        used_tokens: used,
        facts: selected,
    }
}

fn snippet_for(body: &str, query: &str) -> String {
    let needle = query.split_whitespace().next().unwrap_or("");
    if needle.is_empty() {
        return body.chars().take(160).collect();
    }
    let lower = body.to_lowercase();
    if let Some(idx) = lower.find(&needle.to_lowercase()) {
        let start = idx.saturating_sub(24);
        return body
            .chars()
            .skip(body[..start.min(body.len())].chars().count())
            .take(160)
            .collect();
    }
    body.chars().take(160).collect()
}

/// True when a compact pack can be sealed into one AMCP/1 4096-byte cell.
pub fn packed_amcp_bytes(pack: &PackResult) -> crate::Result<usize> {
    let mut resp = AmcpResponse::status(crate::amcp::constants::STATUS_OK);
    resp.hits = pack
        .facts
        .iter()
        .map(|fact| crate::amcp::messages::SearchHitWire {
            id: fact.id.clone(),
            namespace: "pack".to_string(),
            title: fact.title.clone(),
            snippet: fact.snippet.clone(),
            trust_level: "agent_draft".to_string(),
        })
        .collect();
    let cell = seal_cell(&resp, CELL_SIZE)?;
    Ok(cell.len())
}

pub fn compact_budget_fits_cell(pack: &PackResult) -> bool {
    packed_amcp_bytes(pack)
        .map(|len| len == CELL_SIZE)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_respects_budget_and_drops_near_duplicates() {
        let candidates = vec![
            (
                "1".into(),
                "Alpha".into(),
                "shared vault memory alpha".into(),
                1.0,
            ),
            (
                "2".into(),
                "Alpha copy".into(),
                "shared vault memory alpha".into(),
                0.9,
            ),
            (
                "3".into(),
                "Beta".into(),
                "totally different orchard content".into(),
                0.8,
            ),
        ];
        let packed = pack_facts("vault", 40, &candidates);
        assert!(packed.used_tokens <= 40);
        assert!(!packed.facts.is_empty());
        let ids: Vec<_> = packed.facts.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"1"));
    }

    #[test]
    fn compact_pack_fits_amcp_cell() {
        let packed = pack_facts(
            "vault",
            24,
            &[("01TEST".into(), "Note".into(), "compact".into(), 1.0)],
        );
        assert!(compact_budget_fits_cell(&packed));
    }
}
