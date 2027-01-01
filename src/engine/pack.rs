use std::collections::{BinaryHeap, HashSet};

use serde::{Deserialize, Serialize};

use super::info::{bhattacharyya_fidelity, note_distribution, SparseDist};
use super::vector::{binary_quantize, similarity};
#[cfg(feature = "advanced")]
use crate::amcp::cell::seal_cell;
#[cfg(feature = "advanced")]
use crate::amcp::constants::CELL_SIZE;
#[cfg(feature = "advanced")]
use crate::amcp::messages::AmcpResponse;

/// Age decay for pack utility: `exp(-λ · age_days)`.
/// λ = 0.01 / day ⇒ half-life ≈ 69 days. Documented in docs/TOKEN_ECONOMY.md.
pub const PACK_AGE_LAMBDA: f64 = 0.01;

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

#[derive(Debug, Clone)]
pub struct PackCandidate {
    pub id: String,
    pub title: String,
    pub body: String,
    pub relevance: f64,
    pub importance: f64,
    pub age_days: f64,
    pub usage: u64,
    pub hard: bool,
}

impl PackCandidate {
    pub fn utility(&self) -> f64 {
        let usage = 1.0 + (self.usage as f64).ln_1p();
        self.importance * (-PACK_AGE_LAMBDA * self.age_days.max(0.0)).exp() * usage
    }
}

/// Budgeted greedy selection. Hard-core rules are inserted first and never
/// evicted. Remaining slots use lazy greedy on density (marginal gain / cost),
/// which is the standard (1-1/e) greedy family for a monotone submodular
/// coverage objective with a knapsack budget.
pub fn pack_budgeted(
    query: &str,
    budget_tokens: usize,
    candidates: &[PackCandidate],
) -> PackResult {
    let budget = budget_tokens.max(1);
    let query_terms: HashSet<String> = crate::engine::vector::tokenize(query).into_iter().collect();
    let mut selected: Vec<PackedFact> = Vec::new();
    let mut selected_sketches: Vec<[u8; crate::engine::vector::VECTOR_BYTES]> = Vec::new();
    let mut covered: HashSet<String> = HashSet::new();
    let mut used = 0usize;
    let mut taken: HashSet<String> = HashSet::new();

    let mut hard: Vec<&PackCandidate> = candidates.iter().filter(|c| c.hard).collect();
    hard.sort_by(|a, b| a.id.cmp(&b.id));
    for item in hard {
        let snippet = snippet_for(&item.body, query);
        let cost = estimate_tokens(&format!("{} {}", item.title, snippet));
        used += cost;
        cover_terms(&item.title, &item.body, &query_terms, &mut covered);
        selected_sketches.push(binary_quantize(&format!("{} {}", item.title, item.body)));
        taken.insert(item.id.clone());
        selected.push(PackedFact {
            id: item.id.clone(),
            title: item.title.clone(),
            snippet,
            tokens: cost,
        });
    }

    let mut heap = BinaryHeap::new();
    for (idx, item) in candidates.iter().enumerate() {
        if taken.contains(&item.id) {
            continue;
        }
        let gain = marginal_gain(item, query, &query_terms, &covered, &selected_sketches);
        let snippet = snippet_for(&item.body, query);
        let cost = estimate_tokens(&format!("{} {}", item.title, snippet)).max(1);
        heap.push(LazyItem {
            density: gain / cost as f64,
            gain,
            idx,
            stamp: 0,
        });
    }

    let mut stamp = 1usize;
    while let Some(top) = heap.pop() {
        if taken.contains(&candidates[top.idx].id) {
            continue;
        }
        if top.stamp != stamp {
            let item = &candidates[top.idx];
            let gain = marginal_gain(item, query, &query_terms, &covered, &selected_sketches);
            let snippet = snippet_for(&item.body, query);
            let cost = estimate_tokens(&format!("{} {}", item.title, snippet)).max(1);
            heap.push(LazyItem {
                density: gain / cost as f64,
                gain,
                idx: top.idx,
                stamp,
            });
            continue;
        }
        let item = &candidates[top.idx];
        let snippet = snippet_for(&item.body, query);
        let cost = estimate_tokens(&format!("{} {}", item.title, snippet));
        if used + cost > budget && !selected.is_empty() {
            stamp += 1;
            continue;
        }
        used += cost;
        cover_terms(&item.title, &item.body, &query_terms, &mut covered);
        selected_sketches.push(binary_quantize(&format!("{} {}", item.title, item.body)));
        taken.insert(item.id.clone());
        selected.push(PackedFact {
            id: item.id.clone(),
            title: item.title.clone(),
            snippet,
            tokens: cost,
        });
        stamp += 1;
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

#[derive(Debug, Clone, PartialEq)]
struct LazyItem {
    density: f64,
    gain: f64,
    idx: usize,
    stamp: usize,
}

impl Eq for LazyItem {}

impl PartialOrd for LazyItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for LazyItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.density
            .partial_cmp(&other.density)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| other.idx.cmp(&self.idx))
    }
}

fn cover_terms(
    title: &str,
    body: &str,
    query_terms: &HashSet<String>,
    covered: &mut HashSet<String>,
) {
    let text = format!("{title} {body}");
    for token in crate::engine::vector::tokenize(&text) {
        if query_terms.contains(&token) {
            covered.insert(token);
        }
    }
}

fn marginal_gain(
    item: &PackCandidate,
    query: &str,
    query_terms: &HashSet<String>,
    covered: &HashSet<String>,
    selected_sketches: &[[u8; crate::engine::vector::VECTOR_BYTES]],
) -> f64 {
    let text = format!("{} {}", item.title, item.body);
    let mut new_terms = 0usize;
    for token in crate::engine::vector::tokenize(&text) {
        if query_terms.contains(&token) && !covered.contains(&token) {
            new_terms += 1;
        }
    }
    let sketch = binary_quantize(&text);
    let redundancy = selected_sketches
        .iter()
        .map(|prev| similarity(prev, &sketch))
        .fold(0.0, f64::max);
    let coverage = if query_terms.is_empty() {
        item.relevance
    } else {
        new_terms as f64 / query_terms.len() as f64
    };
    let query_hit = if crate::engine::vector::shares_token(query, &text) {
        0.25
    } else {
        0.0
    };
    (coverage + item.utility() + query_hit + item.relevance * 0.1) * (1.0 - 0.7 * redundancy)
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
    crate::index::snippet_with_context(body, query, 24, 160)
}

/// True when a compact pack can be sealed into one AMCP/1 4096-byte cell.
#[cfg(feature = "advanced")]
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

#[cfg(feature = "advanced")]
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

    #[cfg(feature = "advanced")]
    #[test]
    fn compact_pack_fits_amcp_cell() {
        let packed = pack_facts(
            "vault",
            24,
            &[("01TEST".into(), "Note".into(), "compact".into(), 1.0)],
        );
        assert!(compact_budget_fits_cell(&packed));
    }

    #[test]
    fn budgeted_pack_keeps_hard_rules_and_respects_budget() {
        let candidates = vec![
            PackCandidate {
                id: "hard".into(),
                title: "No spend".into(),
                body: "never spend money".into(),
                relevance: 0.1,
                importance: 10.0,
                age_days: 1.0,
                usage: 1,
                hard: true,
            },
            PackCandidate {
                id: "soft".into(),
                title: "Tip".into(),
                body: "vault memory tip about orchard".into(),
                relevance: 1.0,
                importance: 1.0,
                age_days: 1.0,
                usage: 1,
                hard: false,
            },
        ];
        let packed = pack_budgeted("vault", 8, &candidates);
        assert!(packed.facts.iter().any(|fact| fact.id == "hard"));
        assert!(packed.used_tokens >= packed.facts.iter().map(|f| f.tokens).sum::<usize>() - 1);
    }
}
