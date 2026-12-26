use std::collections::{HashMap, HashSet};

use super::vector::{binary_quantize, hamming_distance, shares_token, VECTOR_BITS};

pub const RRF_K: f64 = 60.0;
pub const W_FTS: f64 = 1.0;
pub const W_PPR: f64 = 0.7;
pub const W_VEC: f64 = 0.55;
pub const W_ACT: f64 = 0.25;

#[derive(Debug, Clone)]
pub struct HybridCandidate {
    pub id: String,
    pub title: String,
    pub body: String,
    pub fts_rank: Option<usize>,
    pub ppr_score: f64,
    pub vector_rank: Option<usize>,
    pub activation: f64,
}

#[derive(Debug, Clone)]
pub struct RankedId {
    pub id: String,
    pub score: f64,
}

/// Weighted Reciprocal Rank Fusion over FTS, PPR, binary vectors, and ACT-R.
pub fn hybrid_fuse(candidates: &[HybridCandidate]) -> Vec<RankedId> {
    let mut ppr_order: Vec<&HybridCandidate> = candidates.iter().collect();
    ppr_order.sort_by(|a, b| {
        b.ppr_score
            .partial_cmp(&a.ppr_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    let ppr_rank: HashMap<&str, usize> = ppr_order
        .iter()
        .enumerate()
        .map(|(idx, item)| (item.id.as_str(), idx + 1))
        .collect();

    let mut act_order: Vec<&HybridCandidate> = candidates.iter().collect();
    act_order.sort_by(|a, b| {
        b.activation
            .partial_cmp(&a.activation)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    let act_rank: HashMap<&str, usize> = act_order
        .iter()
        .enumerate()
        .map(|(idx, item)| (item.id.as_str(), idx + 1))
        .collect();

    let mut ranked = Vec::new();
    for item in candidates {
        let mut score = 0.0;
        if let Some(rank) = item.fts_rank {
            score += W_FTS / (RRF_K + rank as f64);
        }
        if item.ppr_score > 0.0 {
            let rank = ppr_rank
                .get(item.id.as_str())
                .copied()
                .unwrap_or(candidates.len());
            score += W_PPR / (RRF_K + rank as f64);
        }
        if let Some(rank) = item.vector_rank {
            score += W_VEC / (RRF_K + rank as f64);
        }
        let rank = act_rank
            .get(item.id.as_str())
            .copied()
            .unwrap_or(candidates.len());
        score += W_ACT / (RRF_K + rank as f64);
        ranked.push(RankedId {
            id: item.id.clone(),
            score,
        });
    }
    ranked.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked
}

/// 1–2 hop Personalized PageRank from seed ids.
pub fn personalized_pagerank(
    seeds: &[String],
    edges: &[(String, String)],
    hops: usize,
) -> HashMap<String, f64> {
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    for (from, to) in edges {
        adj.entry(from.clone()).or_default().push(to.clone());
        adj.entry(to.clone()).or_default().push(from.clone());
    }
    let mut scores: HashMap<String, f64> = HashMap::new();
    if seeds.is_empty() {
        return scores;
    }
    let seed_mass = 1.0 / seeds.len() as f64;
    for seed in seeds {
        scores.insert(seed.clone(), seed_mass);
    }
    let damping = 0.85;
    let iterations = hops.clamp(1, 2) + 2;
    for _ in 0..iterations {
        let mut next: HashMap<String, f64> = HashMap::new();
        for seed in seeds {
            *next.entry(seed.clone()).or_insert(0.0) += (1.0 - damping) * seed_mass;
        }
        for (node, mass) in &scores {
            let neighbors = adj.get(node).cloned().unwrap_or_default();
            if neighbors.is_empty() {
                *next.entry(node.clone()).or_insert(0.0) += damping * mass;
                continue;
            }
            let share = damping * mass / neighbors.len() as f64;
            for neighbor in neighbors {
                *next.entry(neighbor).or_insert(0.0) += share;
            }
        }
        scores = next;
    }
    scores
}

pub fn vector_ranks(query: &str, docs: &[(String, String)]) -> HashMap<String, usize> {
    vector_ranks_with_sketches(query, docs, &HashMap::new())
}

pub fn vector_ranks_with_sketches(
    query: &str,
    docs: &[(String, String)],
    sketches: &HashMap<String, [u8; crate::engine::vector::VECTOR_BYTES]>,
) -> HashMap<String, usize> {
    let q = binary_quantize(query);
    let mut scored: Vec<(String, u32)> = docs
        .iter()
        .map(|(id, text)| {
            let sketch = sketches
                .get(id)
                .copied()
                .unwrap_or_else(|| binary_quantize(text));
            (id.clone(), hamming_distance(&q, &sketch))
        })
        .collect();
    scored.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    scored
        .into_iter()
        .enumerate()
        .map(|(idx, (id, _))| (id, idx + 1))
        .collect()
}

pub fn vector_recall(query: &str, docs: &[(String, String)], max_distance: u32) -> HashSet<String> {
    vector_recall_with_sketches(query, docs, max_distance, &HashMap::new())
}

pub fn vector_recall_with_sketches(
    query: &str,
    docs: &[(String, String)],
    max_distance: u32,
    sketches: &HashMap<String, [u8; crate::engine::vector::VECTOR_BYTES]>,
) -> HashSet<String> {
    let q = binary_quantize(query);
    docs.iter()
        .filter(|(id, text)| {
            let sketch = sketches
                .get(id)
                .copied()
                .unwrap_or_else(|| binary_quantize(text));
            shares_token(query, text) && hamming_distance(&q, &sketch) <= max_distance
        })
        .map(|(id, _)| id.clone())
        .collect()
}

pub fn default_vector_threshold() -> u32 {
    // After the unbiased SimHash tie-break, Hamming mass concentrates nearer
    // VECTOR_BITS/2 for unrelated pairs. Keep a slightly tighter gate than v0.5.
    (VECTOR_BITS as u32) / 4
}

/// Near-duplicate retrieval filter using Bhattacharyya fidelity.
pub fn near_duplicate(
    left_title: &str,
    left_body: &str,
    right_title: &str,
    right_body: &str,
) -> bool {
    let left = crate::engine::info::note_distribution(left_title, left_body, &[], None);
    let right = crate::engine::info::note_distribution(right_title, right_body, &[], None);
    crate::engine::info::bhattacharyya_fidelity(&left, &right) >= 0.92
        && crate::engine::info::trace_distance(&left, &right) <= 0.18
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrf_prefers_items_ranked_by_multiple_layers() {
        let ranked = hybrid_fuse(&[
            HybridCandidate {
                id: "a".into(),
                title: "a".into(),
                body: "a".into(),
                fts_rank: Some(1),
                ppr_score: 0.9,
                vector_rank: Some(1),
                activation: 1.0,
            },
            HybridCandidate {
                id: "b".into(),
                title: "b".into(),
                body: "b".into(),
                fts_rank: Some(2),
                ppr_score: 0.1,
                vector_rank: Some(4),
                activation: 0.1,
            },
        ]);
        assert_eq!(ranked[0].id, "a");
    }

    #[test]
    fn ppr_reaches_two_hop_neighbor() {
        let scores = personalized_pagerank(
            &["a".into()],
            &[("a".into(), "b".into()), ("b".into(), "c".into())],
            2,
        );
        assert!(scores.get("c").copied().unwrap_or(0.0) > 0.0);
    }
}
