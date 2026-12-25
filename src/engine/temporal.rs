use crate::clock::normalize_timestamp;
use crate::hash::blake3_hex;

/// BLAKE3 Merkle-DAG node hash over content, parents, and both clocks.
pub fn dag_hash(
    content_hash: &str,
    parent_hashes: &[String],
    recorded_at: &str,
    valid_from: &str,
    valid_to: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wardmem-dag-v3");
    hasher.update(content_hash.as_bytes());
    let mut parents = parent_hashes.to_vec();
    parents.sort();
    parents.dedup();
    for parent in parents {
        hasher.update(parent.as_bytes());
    }
    hasher.update(normalize_timestamp(recorded_at).as_bytes());
    hasher.update(normalize_timestamp(valid_from).as_bytes());
    if let Some(valid_to) = valid_to {
        hasher.update(normalize_timestamp(valid_to).as_bytes());
    }
    format!("blake3:{}", hasher.finalize().to_hex())
}

pub fn parse_parent_hashes(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = values
        .iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && v != "null")
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Valid-time visibility. Transaction time is applied separately so v0.1 `as_of`
/// queries keep treating `as_of` as valid time.
pub fn fact_visible_as_of(valid_from: Option<&str>, valid_to: Option<&str>, as_of: &str) -> bool {
    let as_of = normalize_timestamp(as_of);
    if let Some(from) = valid_from {
        if normalize_timestamp(from) > as_of {
            return false;
        }
    }
    if let Some(to) = valid_to {
        if normalize_timestamp(to) <= as_of {
            return false;
        }
    }
    true
}

pub fn recorded_visible_as_of(recorded_at: Option<&str>, as_of_tx: &str) -> bool {
    let Some(recorded_at) = recorded_at else {
        return true;
    };
    normalize_timestamp(recorded_at) <= normalize_timestamp(as_of_tx)
}

/// Aging uses elapsed hours as a depolarizing parameter toward `stale`.
pub fn aging_lambda(elapsed_hours: f64) -> f64 {
    (1.0 - (-elapsed_hours.max(0.0) / 168.0).exp()).clamp(0.0, 0.95)
}

pub fn apply_temporal_aging(
    trust: crate::engine::trust::TrustVector,
    elapsed_hours: f64,
    pinned: bool,
) -> crate::engine::trust::TrustVector {
    if pinned {
        return trust;
    }
    crate::engine::trust::apply_aging(trust, aging_lambda(elapsed_hours))
}

pub fn merkle_root(hashes: &[String]) -> String {
    if hashes.is_empty() {
        return blake3_hex(b"wardmem-dag-empty");
    }
    let mut level = hashes.to_vec();
    level.sort();
    while level.len() > 1 {
        let mut next = Vec::new();
        for chunk in level.chunks(2) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"wardmem-merkle");
            hasher.update(chunk[0].as_bytes());
            hasher.update(chunk.get(1).unwrap_or(&chunk[0]).as_bytes());
            next.push(format!("blake3:{}", hasher.finalize().to_hex()));
        }
        level = next;
    }
    level.remove(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dag_hash_changes_when_parents_change() {
        let a = dag_hash(
            "blake3:aa",
            &[],
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            None,
        );
        let b = dag_hash(
            "blake3:aa",
            &["blake3:parent".to_string()],
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            None,
        );
        assert_ne!(a, b);
        assert!(a.starts_with("blake3:"));
    }

    #[test]
    fn valid_window_is_half_open() {
        assert!(fact_visible_as_of(
            Some("2026-01-01T00:00:00Z"),
            Some("2026-06-01T00:00:00Z"),
            "2026-03-01T00:00:00Z"
        ));
        assert!(!fact_visible_as_of(
            Some("2026-01-01T00:00:00Z"),
            Some("2026-06-01T00:00:00Z"),
            "2026-06-01T00:00:00Z"
        ));
    }
}
