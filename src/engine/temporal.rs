use crate::clock::normalize_timestamp;
use crate::hash::blake3_hex;

const DAG_DST: &[u8] = b"wardmem-dag-v4";
const DAG_DST_V3: &[u8] = b"wardmem-dag-v3";
const MERKLE_LEAF: u8 = 0x00;
const MERKLE_NODE: u8 = 0x01;

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u32).to_be_bytes());
    hasher.update(bytes);
}

/// BLAKE3 Merkle-DAG node hash over content, parents, and both clocks.
/// Each field is length-prefixed so concatenation cannot alias.
pub fn dag_hash(
    content_hash: &str,
    parent_hashes: &[String],
    recorded_at: &str,
    valid_from: &str,
    valid_to: Option<&str>,
) -> String {
    dag_hash_v4(
        content_hash,
        parent_hashes,
        recorded_at,
        valid_from,
        valid_to,
    )
}

pub fn dag_hash_v4(
    content_hash: &str,
    parent_hashes: &[String],
    recorded_at: &str,
    valid_from: &str,
    valid_to: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DAG_DST);
    update_len_prefixed(&mut hasher, content_hash.as_bytes());
    let mut parents = parent_hashes.to_vec();
    parents.sort();
    parents.dedup();
    hasher.update(&(parents.len() as u32).to_be_bytes());
    for parent in parents {
        update_len_prefixed(&mut hasher, parent.as_bytes());
    }
    let recorded = normalize_timestamp(recorded_at);
    let from = normalize_timestamp(valid_from);
    update_len_prefixed(&mut hasher, recorded.as_bytes());
    update_len_prefixed(&mut hasher, from.as_bytes());
    match valid_to {
        Some(valid_to) => {
            hasher.update(&[1u8]);
            let to = normalize_timestamp(valid_to);
            update_len_prefixed(&mut hasher, to.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    format!("blake3:{}", hasher.finalize().to_hex())
}

/// Pre-v0.6 concatenation hash, accepted only when verifying historical notes.
pub fn dag_hash_legacy_v3(
    content_hash: &str,
    parent_hashes: &[String],
    recorded_at: &str,
    valid_from: &str,
    valid_to: Option<&str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DAG_DST_V3);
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

pub fn dag_hash_matches(
    claimed: &str,
    content_hash: &str,
    parent_hashes: &[String],
    recorded_at: &str,
    valid_from: &str,
    valid_to: Option<&str>,
) -> bool {
    claimed
        == dag_hash_v4(
            content_hash,
            parent_hashes,
            recorded_at,
            valid_from,
            valid_to,
        )
        || claimed
            == dag_hash_legacy_v3(
                content_hash,
                parent_hashes,
                recorded_at,
                valid_from,
                valid_to,
            )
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

fn decode_hash32(value: &str) -> [u8; 32] {
    if let Some(hex) = value.strip_prefix("blake3:") {
        if hex.len() == 64 {
            if let Ok(bytes) = decode_hex32(hex) {
                return bytes;
            }
        }
    }
    *blake3::hash(value.as_bytes()).as_bytes()
}

fn decode_hex32(hex: &str) -> std::result::Result<[u8; 32], ()> {
    if hex.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
}

fn merkle_leaf(raw: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[MERKLE_LEAF]);
    hasher.update(raw);
    *hasher.finalize().as_bytes()
}

fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[MERKLE_NODE]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

fn largest_power_of_two_lt(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn merkle_tree_hash(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => *blake3::hash(b"wardmem-dag-empty").as_bytes(),
        1 => merkle_leaf(&leaves[0]),
        n => {
            let split = largest_power_of_two_lt(n);
            let left = merkle_tree_hash(&leaves[..split]);
            let right = merkle_tree_hash(&leaves[split..]);
            merkle_node(&left, &right)
        }
    }
}

/// RFC 6962 Merkle Tree Hash: largest power-of-two split, no odd-leaf duplication.
pub fn merkle_root(hashes: &[String]) -> String {
    if hashes.is_empty() {
        return blake3_hex(b"wardmem-dag-empty");
    }
    let mut leaves: Vec<[u8; 32]> = hashes.iter().map(|h| decode_hash32(h)).collect();
    leaves.sort();
    format!("blake3:{}", hex32(&merkle_tree_hash(&leaves)))
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    fn dag_hash_length_prefix_blocks_concatenation_alias() {
        let a = dag_hash(
            "blake3:ab",
            &["cd".to_string()],
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            None,
        );
        let b = dag_hash(
            "blake3:a",
            &["bcd".to_string()],
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            None,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn merkle_odd_leaf_is_not_duplicated() {
        let three = merkle_root(&[
            "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
        ]);
        let duplicated = merkle_root(&[
            "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
            "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
        ]);
        assert_ne!(three, duplicated);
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
