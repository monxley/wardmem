//! MCP tool-result size cap, opaque paging cursors, and oversized-item handling.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::ops::config::PolicyConfig;

pub const DEFAULT_MAX_RESULT_CHARS: usize = 24_000;
pub const ENV_MAX_RESULT_CHARS: &str = "WARDMEM_MCP_MAX_RESULT_CHARS";

const CURSOR_PREFIX: &str = "wm1.";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PageCursor {
    #[serde(rename = "t")]
    pub tool: String,
    #[serde(rename = "o")]
    pub offset: usize,
    #[serde(default, rename = "v", skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, rename = "f", skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

pub fn serialized_chars(value: &Value) -> usize {
    value.to_string().chars().count()
}

pub fn serialized_text_chars(text: &str) -> usize {
    text.chars().count()
}

pub fn resolve_max_result_chars(cli: Option<usize>, policy: &PolicyConfig) -> usize {
    if let Some(cli) = cli {
        return cli.max(1);
    }
    if let Ok(raw) = std::env::var(ENV_MAX_RESULT_CHARS) {
        if let Ok(parsed) = raw.parse::<usize>() {
            return parsed.max(1);
        }
    }
    policy
        .mcp_max_result_chars
        .unwrap_or(DEFAULT_MAX_RESULT_CHARS)
        .max(1)
}

pub fn encode_cursor(cursor: &PageCursor) -> String {
    let bytes = serde_json::to_vec(cursor).unwrap_or_else(|_| b"{}".to_vec());
    format!("{CURSOR_PREFIX}{}", b64url_encode(&bytes))
}

pub fn decode_cursor(raw: &str) -> Result<PageCursor, String> {
    let Some(encoded) = raw.strip_prefix(CURSOR_PREFIX) else {
        return Err("invalid cursor".to_string());
    };
    let bytes = b64url_decode(encoded).ok_or_else(|| "invalid cursor".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "invalid cursor".to_string())
}

pub fn fingerprint(parts: &[&str]) -> String {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

pub fn stale_cursor_payload(rules_version: Option<&str>, message: &str) -> Value {
    let mut payload = json!({
        "stale_cursor": true,
        "truncated": false,
        "message": message,
    });
    if let Some(version) = rules_version {
        payload["rules_version"] = json!(version);
    }
    payload
}

pub fn summary_fields_requested(fields: Option<&str>) -> bool {
    matches!(fields.map(str::trim), Some("summary"))
}

pub fn compact_rule(rule: &Value) -> Value {
    json!({
        "id": rule.get("id").cloned().unwrap_or(Value::Null),
        "title": rule.get("title").cloned().unwrap_or(Value::Null),
        "tags": rule.get("tags").cloned().unwrap_or(json!([])),
        "priority": rule.get("priority").cloned().unwrap_or(json!(0)),
        "hash": rule.get("hash").cloned().unwrap_or(Value::Null),
        "trust_level": rule.get("trust_level").cloned().unwrap_or(Value::Null),
    })
}

#[derive(Clone, Copy)]
pub struct PageSpec<'a> {
    pub list_key: &'a str,
    pub offset: usize,
    pub max_items: usize,
    pub cap: usize,
    pub tool: &'a str,
    pub version: Option<&'a str>,
    pub fingerprint: Option<&'a str>,
}

pub fn page_list(envelope: Map<String, Value>, items: &[Value], spec: PageSpec<'_>) -> Value {
    let list_key = spec.list_key;
    let offset = spec.offset;
    let max_items = spec.max_items;
    let cap = spec.cap;
    let offset = offset.min(items.len());
    let remaining = &items[offset..];
    let mut taken: Vec<Value> = Vec::new();
    let max_items = max_items.max(1);

    for item in remaining {
        if taken.len() >= max_items {
            break;
        }
        let mut candidate = taken.clone();
        candidate.push(item.clone());
        let next_offset = offset + candidate.len();
        let more = next_offset < items.len();
        let page = build_page(
            envelope.clone(),
            list_key,
            &candidate,
            more,
            spec,
            next_offset,
        );
        if serialized_chars(&page) <= cap {
            taken = candidate;
            continue;
        }
        if taken.is_empty() {
            let mut shrunk = shrink_item_to_fit(
                envelope.clone(),
                item,
                spec,
                offset + 1,
                offset + 1 < items.len(),
            );
            let probe = build_page(
                envelope.clone(),
                list_key,
                std::slice::from_ref(&shrunk),
                offset + 1 < items.len(),
                spec,
                offset + 1,
            );
            if serialized_chars(&probe) > cap {
                shrunk = minimal_item(item);
                mark_oversized(&mut shrunk);
            }
            taken.push(shrunk);
        }
        break;
    }

    let next_offset = offset + taken.len();
    let more = next_offset < items.len();
    let mut page = build_page(envelope, list_key, &taken, more, spec, next_offset);
    enforce_cap(&mut page, cap);
    page
}

pub fn enforce_cap(value: &mut Value, cap: usize) {
    if serialized_chars(value) <= cap {
        return;
    }
    shrink_value_strings(value, cap);
    if serialized_chars(value) <= cap {
        return;
    }
    if let Some(obj) = value.as_object_mut() {
        for key in ["rules", "hits", "facts", "entries", "changes", "conflicts"] {
            loop {
                let too_big = serialized_chars(&Value::Object(obj.clone())) > cap;
                let len = obj
                    .get(key)
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                if !too_big || len <= 1 {
                    break;
                }
                if let Some(items) = obj.get_mut(key).and_then(Value::as_array_mut) {
                    items.pop();
                } else {
                    break;
                }
            }
        }
    }
    if serialized_chars(value) <= cap {
        if let Some(obj) = value.as_object_mut() {
            obj.insert("truncated".to_string(), json!(true));
        }
        return;
    }
    *value = json!({
        "truncated": true,
        "oversized": true,
        "message": "result exceeded the MCP size cap; retry with a cursor, fields=summary, or memory_get offset/length",
    });
    if serialized_chars(value) > cap {
        *value = json!({"truncated": true, "oversized": true});
    }
}

pub fn chunk_body(body: &str, offset: usize, length: Option<usize>) -> (String, usize, usize) {
    let chars: Vec<char> = body.chars().collect();
    let total = chars.len();
    let start = offset.min(total);
    let end = match length {
        Some(len) => start.saturating_add(len).min(total),
        None => total,
    };
    (chars[start..end].iter().collect(), start, total)
}

pub fn fit_note_payload(
    mut payload: Value,
    cap: usize,
    offset: usize,
    length: Option<usize>,
) -> Value {
    let body = payload
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (chunk, start, total) = chunk_body(&body, offset, length);
    payload["body"] = json!(chunk.clone());
    payload["body_offset"] = json!(start);
    payload["body_total"] = json!(total);
    let complete = start == 0 && start + chunk.chars().count() >= total && length.is_none();
    if serialized_chars(&payload) <= cap && (complete || length.is_some() || offset > 0) {
        if start + chunk.chars().count() < total {
            payload["truncated"] = json!(true);
            payload["oversized"] = json!(true);
        }
        return payload;
    }
    if serialized_chars(&payload) <= cap {
        return payload;
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("frontmatter");
        obj.remove("supersedes_chain");
    }
    if serialized_chars(&payload) <= cap {
        if start + chunk.chars().count() < total || !complete {
            payload["truncated"] = json!(true);
            payload["oversized"] = json!(true);
        }
        return payload;
    }
    payload["oversized"] = json!(true);
    payload["truncated"] = json!(true);
    let mut lo = 0usize;
    let mut hi = chunk.chars().count();
    let chars: Vec<char> = chunk.chars().collect();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let slice: String = chars[..mid].iter().collect();
        payload["body"] = json!(slice);
        if serialized_chars(&payload) <= cap {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    payload["body"] = json!(chars[..lo].iter().collect::<String>());
    enforce_cap(&mut payload, cap);
    payload
}

fn build_page(
    mut envelope: Map<String, Value>,
    list_key: &str,
    items: &[Value],
    more: bool,
    spec: PageSpec<'_>,
    next_offset: usize,
) -> Value {
    envelope.insert(list_key.to_string(), Value::Array(items.to_vec()));
    envelope.insert("count".to_string(), json!(items.len()));
    envelope.insert("truncated".to_string(), json!(more));
    if more {
        envelope.insert(
            "next_cursor".to_string(),
            json!(encode_cursor(&PageCursor {
                tool: spec.tool.to_string(),
                offset: next_offset,
                version: spec.version.map(ToOwned::to_owned),
                fingerprint: spec.fingerprint.map(ToOwned::to_owned),
            })),
        );
    } else {
        envelope.remove("next_cursor");
    }
    Value::Object(envelope)
}

fn shrink_item_to_fit(
    envelope: Map<String, Value>,
    item: &Value,
    spec: PageSpec<'_>,
    next_offset: usize,
    more: bool,
) -> Value {
    let list_key = spec.list_key;
    let cap = spec.cap;
    let mut shrunk = item.clone();
    mark_oversized(&mut shrunk);
    let body_key = if shrunk.get("body").and_then(Value::as_str).is_some() {
        "body"
    } else if shrunk.get("snippet").and_then(Value::as_str).is_some() {
        "snippet"
    } else {
        "title"
    };
    let original = shrunk
        .get(body_key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let chars: Vec<char> = original.chars().collect();
    if body_key == "body" {
        shrunk["body_total"] = json!(chars.len());
        shrunk["body_offset"] = json!(0);
    }
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        shrunk[body_key] = json!(chars[..mid].iter().collect::<String>());
        let page = build_page(
            envelope.clone(),
            list_key,
            std::slice::from_ref(&shrunk),
            more,
            spec,
            next_offset,
        );
        if serialized_chars(&page) <= cap {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    shrunk[body_key] = json!(chars[..lo].iter().collect::<String>());
    shrunk
}

fn minimal_item(item: &Value) -> Value {
    json!({
        "id": item.get("id").cloned().unwrap_or(Value::Null),
        "title": item.get("title").cloned().unwrap_or(Value::Null),
        "hash": item.get("hash").cloned().unwrap_or(Value::Null),
        "trust_level": item.get("trust_level").cloned().unwrap_or(Value::Null),
        "body": "",
        "body_offset": 0,
        "body_total": item.get("body").and_then(Value::as_str).map(|body| body.chars().count()).unwrap_or(0),
        "oversized": true,
        "truncated": true,
    })
}

fn mark_oversized(item: &mut Value) {
    if let Some(obj) = item.as_object_mut() {
        obj.insert("oversized".to_string(), json!(true));
        obj.insert("truncated".to_string(), json!(true));
    }
}

fn shrink_value_strings(value: &mut Value, cap: usize) {
    if serialized_chars(value) <= cap {
        return;
    }
    match value {
        Value::String(text) => {
            let mut chars: Vec<char> = text.chars().collect();
            while !chars.is_empty()
                && serialized_chars(&Value::String(chars.iter().collect())) > cap
            {
                chars.pop();
            }
            *text = chars.into_iter().collect();
        }
        Value::Array(items) => {
            while items.len() > 1 && serialized_chars(&Value::Array(items.clone())) > cap {
                items.pop();
            }
            if let Some(last) = items.last_mut() {
                shrink_value_strings(last, cap.saturating_sub(32));
            }
        }
        Value::Object(map) => {
            if let Some(body) = map.get_mut("body") {
                shrink_value_strings(body, cap / 2);
            }
            if serialized_chars(&Value::Object(map.clone())) <= cap {
                return;
            }
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if serialized_chars(&Value::Object(map.clone())) <= cap {
                    break;
                }
                if let Some(child) = map.get_mut(&key) {
                    shrink_value_strings(child, cap.saturating_sub(64));
                }
            }
        }
        _ => {}
    }
}

fn b64url_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    fn val(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let a = val(bytes[i])?;
        let b = val(*bytes.get(i + 1)?)?;
        out.push((a << 2) | (b >> 4));
        if i + 2 < bytes.len() {
            let c = val(bytes[i + 2])?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if i + 3 < bytes.len() {
                let d = val(bytes[i + 3])?;
                out.push(((c & 0x03) << 6) | d);
            }
        }
        i += 4;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip_is_opaque() {
        let cursor = PageCursor {
            tool: "active_rules_digest".into(),
            offset: 7,
            version: Some("blake3:abc".into()),
            fingerprint: Some("fp".into()),
        };
        let encoded = encode_cursor(&cursor);
        assert!(encoded.starts_with("wm1."));
        assert_eq!(decode_cursor(&encoded).unwrap(), cursor);
        assert!(decode_cursor("nope").is_err());
    }

    #[test]
    fn page_list_never_exceeds_cap_and_marks_oversized() {
        let items: Vec<Value> = (0..6)
            .map(|i| json!({"id": i, "body": "x".repeat(80)}))
            .collect();
        let mut envelope = Map::new();
        envelope.insert("namespace".into(), json!("rules"));
        let page = page_list(
            envelope,
            &items,
            PageSpec {
                list_key: "rules",
                offset: 0,
                max_items: 50,
                cap: 220,
                tool: "active_rules_digest",
                version: Some("v1"),
                fingerprint: None,
            },
        );
        assert!(serialized_chars(&page) <= 220, "{}", page);
        assert_eq!(page["truncated"], true);
        assert!(page["next_cursor"].as_str().is_some());
        let first = &page["rules"][0];
        if first["oversized"] == true {
            assert!(first["body"].as_str().unwrap().len() < 80);
        }
    }
}
