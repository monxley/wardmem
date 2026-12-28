use yaml_serde::{Mapping, Value};

use crate::error::Result;
use crate::vault::KNOWN_KEYS;

pub fn blake3_hex(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

pub fn genesis_hash() -> String {
    blake3_hex(&[0u8; 32])
}

pub fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Canonical bytes: frontmatter without `hash`/`prev_hash`, keys in a fixed
/// order, then remaining keys sorted, then the LF-normalized body.
pub fn canonical_note_bytes(frontmatter: &Mapping, body: &str) -> Result<Vec<u8>> {
    let mut keys: Vec<String> = frontmatter
        .keys()
        .filter_map(|k| k.as_str().map(ToOwned::to_owned))
        .filter(|k| k != "hash" && k != "prev_hash" && k != "dag_hash")
        .collect();

    // These keys used to be custom metadata. Preserve their original hash order.
    let position = |key: &str| match key {
        "author" | "purpose" | "local_time" => None,
        _ => KNOWN_KEYS.iter().position(|k| *k == key),
    };
    keys.sort_by(|a, b| {
        let ai = position(a);
        let bi = position(b);
        match (ai, bi) {
            (Some(i), Some(j)) => i.cmp(&j),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.cmp(b),
        }
    });
    keys.dedup();

    let mut out = String::new();
    for key in keys {
        let value = frontmatter
            .get(Value::String(key.clone()))
            .cloned()
            .unwrap_or(Value::Null);
        out.push_str(&key);
        out.push(':');
        out.push_str(&canonical_value(&value)?);
        out.push('\n');
    }
    out.push_str("---\n");
    out.push_str(&normalize_newlines(body));
    Ok(out.into_bytes())
}

pub fn canonical_note_hash(frontmatter: &Mapping, body: &str) -> Result<String> {
    Ok(blake3_hex(&canonical_note_bytes(frontmatter, body)?))
}

fn canonical_value(value: &Value) -> Result<String> {
    Ok(serde_json::to_string(&yaml_to_json(value))?)
}

fn yaml_to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                serde_json::Value::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(serde_json::Value::Number)
                    .unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::String(n.to_string())
            }
        }
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Sequence(items) => {
            serde_json::Value::Array(items.iter().map(yaml_to_json).collect())
        }
        Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            let mut keys: Vec<String> = map
                .keys()
                .filter_map(|k| k.as_str().map(ToOwned::to_owned))
                .collect();
            keys.sort();
            for key in keys {
                if let Some(v) = map.get(Value::String(key.clone())) {
                    obj.insert(key, yaml_to_json(v));
                }
            }
            serde_json::Value::Object(obj)
        }
        Value::Tagged(tagged) => yaml_to_json(&tagged.value),
    }
}

pub fn hash_chain(prev_hash: &str, canonical_record: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical_record);
    format!("blake3:{}", hasher.finalize().to_hex())
}
