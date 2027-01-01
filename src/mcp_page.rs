//! MCP tool-result size cap, opaque paging cursors, and oversized-item handling.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::error::{Error, Result};
use crate::ops::config::PolicyConfig;

pub const DEFAULT_MAX_RESULT_BYTES: usize = 24_000;
pub const MIN_MAX_RESULT_BYTES: usize = 2_048;
pub const MAX_MAX_RESULT_BYTES: usize = 200_000;
pub const ENV_MAX_RESULT_BYTES: &str = "WARDMEM_MCP_MAX_RESULT_BYTES";

const CURSOR_PREFIX: &str = "wm1.";
const PROTECTED_KEYS: &[&str] = &[
    "next_cursor",
    "rules_version",
    "total_active",
    "total",
    "count",
    "id",
    "hash",
    "truncated",
    "oversized",
    "stale_cursor",
    "body_offset",
    "body_total",
    "cursor",
    "has_more",
];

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

pub const MAX_REQUEST_ID_BYTES: usize = 128;
pub const WIRE_ENVELOPE_RESERVE: usize = 256;

/// UTF-8 bytes of the JSON-RPC `tools/call` response line that carries `value`.
pub fn wire_response_bytes(value: &Value, request_id: &Value) -> usize {
    let text = value.to_string();
    let line = json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "resultType": "complete",
            "content": [{"type": "text", "text": text}],
            "isError": false
        }
    });
    serde_json::to_vec(&line)
        .map(|bytes| bytes.len() + 1 + WIRE_ENVELOPE_RESERVE)
        .unwrap_or(usize::MAX)
}

pub fn request_id_json(id: &impl Serialize) -> Value {
    serde_json::to_value(id).unwrap_or(Value::Null)
}

pub fn request_id_too_long(id: &Value) -> bool {
    serde_json::to_vec(id)
        .map(|bytes| bytes.len() > MAX_REQUEST_ID_BYTES)
        .unwrap_or(true)
}

pub fn resolve_max_result_bytes(cli: Option<usize>, policy: &PolicyConfig) -> Result<usize> {
    let value = if let Some(cli) = cli {
        cli
    } else if let Ok(raw) = std::env::var(ENV_MAX_RESULT_BYTES) {
        raw.parse::<usize>().map_err(|_| {
            Error::Message(format!(
                "invalid {ENV_MAX_RESULT_BYTES}: expected an integer byte count"
            ))
        })?
    } else {
        policy
            .mcp_max_result_bytes
            .unwrap_or(DEFAULT_MAX_RESULT_BYTES)
    };
    if !(MIN_MAX_RESULT_BYTES..=MAX_MAX_RESULT_BYTES).contains(&value) {
        return Err(Error::Message(format!(
            "mcp max result bytes must be between {MIN_MAX_RESULT_BYTES} and {MAX_MAX_RESULT_BYTES}"
        )));
    }
    Ok(value)
}

pub fn encode_cursor(cursor: &PageCursor) -> String {
    let bytes = serde_json::to_vec(cursor).unwrap_or_else(|_| b"{}".to_vec());
    format!("{CURSOR_PREFIX}{}", b64url_encode(&bytes))
}

pub fn decode_cursor(raw: &str) -> Result<PageCursor> {
    let Some(encoded) = raw.strip_prefix(CURSOR_PREFIX) else {
        return Err(Error::Message("invalid cursor".to_string()));
    };
    let bytes =
        b64url_decode(encoded).ok_or_else(|| Error::Message("invalid cursor".to_string()))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Message("invalid cursor".to_string()))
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
    pub request_id: &'a Value,
}

pub fn page_list(envelope: Map<String, Value>, items: &[Value], spec: PageSpec<'_>) -> Value {
    let offset = spec.offset.min(items.len());
    let remaining = &items[offset..];
    let max_items = spec.max_items.max(1).min(remaining.len());

    let mut fit = 0usize;
    if max_items > 0 {
        let mut lo = 0usize;
        let mut hi = max_items;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let next_offset = offset + mid;
            let more = next_offset < items.len();
            let page = build_page(
                envelope.clone(),
                spec.list_key,
                &remaining[..mid],
                more,
                spec,
                next_offset,
            );
            if wire_response_bytes(&page, spec.request_id) <= spec.cap {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        fit = lo;
    }

    let mut taken: Vec<Value> = remaining[..fit].to_vec();
    if taken.is_empty() && !remaining.is_empty() {
        let next_offset = offset + 1;
        let more = next_offset < items.len();
        taken.push(shrink_item_to_fit(
            envelope.clone(),
            &remaining[0],
            spec,
            next_offset,
            more,
        ));
    }

    let next_offset = offset + taken.len();
    let more = next_offset < items.len();
    let mut page = build_page(envelope, spec.list_key, &taken, more, spec, next_offset);
    enforce_cap(&mut page, spec.cap, spec.request_id);
    page
}

pub fn enforce_cap(value: &mut Value, cap: usize, request_id: &Value) {
    if wire_response_bytes(value, request_id) <= cap {
        return;
    }
    shrink_unprotected_strings(value, cap, request_id);
    if wire_response_bytes(value, request_id) <= cap {
        return;
    }
    // Paginated lists are not truncated here: dropping items without
    // rewriting next_cursor would skip rules. page_list already sized them.
    shrink_unprotected_strings(value, cap, request_id);
    if wire_response_bytes(value, request_id) <= cap {
        return;
    }
    *value = compact_overflow(value, cap, request_id);
}

fn compact_overflow(original: &Value, cap: usize, request_id: &Value) -> Value {
    let mut compact = json!({
        "error": "response exceeds mcp_max_result_bytes",
        "truncated": true,
    });
    if let Some(version) = original.get("rules_version").cloned() {
        let mut probe = compact.clone();
        probe["rules_version"] = version.clone();
        if wire_response_bytes(&probe, request_id) <= cap {
            compact = probe;
        }
    }
    if let Some(cursor) = original.get("next_cursor").cloned() {
        let mut probe = compact.clone();
        probe["next_cursor"] = cursor;
        if wire_response_bytes(&probe, request_id) <= cap {
            compact = probe;
        }
    }
    compact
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
    request_id: &Value,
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
    let incomplete = start + chunk.chars().count() < total || !complete;
    if incomplete || wire_response_bytes(&payload, request_id) > cap {
        payload["truncated"] = json!(incomplete || wire_response_bytes(&payload, request_id) > cap);
        payload["oversized"] = json!(incomplete || wire_response_bytes(&payload, request_id) > cap);
    }
    if wire_response_bytes(&payload, request_id) <= cap {
        return payload;
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("frontmatter");
        obj.remove("supersedes_chain");
    }
    payload["truncated"] = json!(true);
    payload["oversized"] = json!(true);
    if wire_response_bytes(&payload, request_id) <= cap {
        return payload;
    }
    let chars: Vec<char> = chunk.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        payload["body"] = json!(chars[..mid].iter().collect::<String>());
        if wire_response_bytes(&payload, request_id) <= cap {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    payload["body"] = json!(chars[..lo].iter().collect::<String>());
    if wire_response_bytes(&payload, request_id) > cap {
        if let Some(title) = payload.get("title").and_then(Value::as_str) {
            let title_chars: Vec<char> = title.chars().collect();
            let mut tlo = 0usize;
            let mut thi = title_chars.len();
            while tlo < thi {
                let mid = (tlo + thi).div_ceil(2);
                payload["title"] = json!(title_chars[..mid].iter().collect::<String>());
                if wire_response_bytes(&payload, request_id) <= cap {
                    tlo = mid;
                } else {
                    thi = mid - 1;
                }
            }
            payload["title"] = json!(title_chars[..tlo].iter().collect::<String>());
        }
    }
    enforce_cap(&mut payload, cap, request_id);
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
    let mut shrunk = item.clone();
    mark_oversized(&mut shrunk);
    if let Some(body) = shrunk.get("body").and_then(Value::as_str) {
        shrunk["body_total"] = json!(body.chars().count());
        shrunk["body_offset"] = json!(0);
    }
    for key in ["body", "snippet", "title"] {
        if shrunk.get(key).and_then(Value::as_str).is_some() {
            binary_shrink_field(&mut shrunk, key, &envelope, spec, next_offset, more);
        }
        let page = build_page(
            envelope.clone(),
            spec.list_key,
            std::slice::from_ref(&shrunk),
            more,
            spec,
            next_offset,
        );
        if wire_response_bytes(&page, spec.request_id) <= spec.cap {
            return shrunk;
        }
    }
    if let Some(tags) = shrunk.get("tags").and_then(Value::as_array).cloned() {
        let mut lo = 0usize;
        let mut hi = tags.len();
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            shrunk["tags"] = json!(tags[..mid].to_vec());
            let page = build_page(
                envelope.clone(),
                spec.list_key,
                std::slice::from_ref(&shrunk),
                more,
                spec,
                next_offset,
            );
            if wire_response_bytes(&page, spec.request_id) <= spec.cap {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        shrunk["tags"] = json!(tags[..lo].to_vec());
    }
    shrunk
}

fn binary_shrink_field(
    item: &mut Value,
    key: &str,
    envelope: &Map<String, Value>,
    spec: PageSpec<'_>,
    next_offset: usize,
    more: bool,
) {
    let original = item
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let chars: Vec<char> = original.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        item[key] = json!(chars[..mid].iter().collect::<String>());
        let page = build_page(
            envelope.clone(),
            spec.list_key,
            std::slice::from_ref(item),
            more,
            spec,
            next_offset,
        );
        if wire_response_bytes(&page, spec.request_id) <= spec.cap {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    item[key] = json!(chars[..lo].iter().collect::<String>());
}

fn mark_oversized(item: &mut Value) {
    if let Some(obj) = item.as_object_mut() {
        obj.insert("oversized".to_string(), json!(true));
        obj.insert("truncated".to_string(), json!(true));
    }
}

fn shrink_unprotected_strings(value: &mut Value, cap: usize, request_id: &Value) {
    if wire_response_bytes(value, request_id) <= cap {
        return;
    }
    let paths = unprotected_string_paths(value, &mut Vec::new());
    for path in paths {
        if wire_response_bytes(value, request_id) <= cap {
            return;
        }
        shrink_string_at(value, &path, cap, request_id);
    }
}

fn unprotected_string_paths(value: &Value, prefix: &mut Vec<PathSeg>) -> Vec<Vec<PathSeg>> {
    let mut out = Vec::new();
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if PROTECTED_KEYS.contains(&key.as_str()) {
                    continue;
                }
                prefix.push(PathSeg::Key(key.clone()));
                out.extend(unprotected_string_paths(child, prefix));
                prefix.pop();
            }
        }
        Value::Array(items) => {
            for (idx, child) in items.iter().enumerate() {
                prefix.push(PathSeg::Index(idx));
                out.extend(unprotected_string_paths(child, prefix));
                prefix.pop();
            }
        }
        Value::String(_) => out.push(prefix.clone()),
        _ => {}
    }
    out
}

#[derive(Clone)]
enum PathSeg {
    Key(String),
    Index(usize),
}

fn shrink_string_at(root: &mut Value, path: &[PathSeg], cap: usize, request_id: &Value) {
    let Some(original) = string_at(root, path).map(str::to_string) else {
        return;
    };
    let chars: Vec<char> = original.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        set_string_at(root, path, chars[..mid].iter().collect());
        if wire_response_bytes(root, request_id) <= cap {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    set_string_at(root, path, chars[..lo].iter().collect());
}

fn string_at<'a>(root: &'a Value, path: &[PathSeg]) -> Option<&'a str> {
    let mut current = root;
    for seg in path {
        current = match seg {
            PathSeg::Key(key) => current.get(key)?,
            PathSeg::Index(idx) => current.get(*idx)?,
        };
    }
    current.as_str()
}

fn set_string_at(root: &mut Value, path: &[PathSeg], value: String) {
    let mut current = root;
    for seg in path {
        current = match seg {
            PathSeg::Key(key) => match current.get_mut(key) {
                Some(next) => next,
                None => return,
            },
            PathSeg::Index(idx) => match current.get_mut(*idx) {
                Some(next) => next,
                None => return,
            },
        };
    }
    *current = Value::String(value);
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
    fn page_list_never_exceeds_wire_cap_and_keeps_cursor() {
        let items: Vec<Value> = (0..6)
            .map(|i| json!({"id": format!("id{i}"), "hash": "h", "title": "t".repeat(40), "body": "x".repeat(400)}))
            .collect();
        let mut envelope = Map::new();
        envelope.insert("namespace".into(), json!("rules"));
        envelope.insert("rules_version".into(), json!("v1"));
        envelope.insert("total_active".into(), json!(6));
        let page = page_list(
            envelope,
            &items,
            PageSpec {
                list_key: "rules",
                offset: 0,
                max_items: 50,
                cap: 2048,
                tool: "active_rules_digest",
                version: Some("v1"),
                fingerprint: Some("fp"),
                request_id: &json!(1),
            },
        );
        assert!(wire_response_bytes(&page, &json!(1)) <= 2048, "{}", page);
        assert_eq!(page["truncated"], true);
        assert!(page["next_cursor"].as_str().is_some());
        assert_eq!(page["rules_version"], "v1");
        assert!(!page["rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn long_title_does_not_wipe_the_page() {
        let items = vec![
            json!({"id": "a", "hash": "h1", "title": "T".repeat(5000), "body": "one"}),
            json!({"id": "b", "hash": "h2", "title": "second", "body": "two"}),
        ];
        let mut envelope = Map::new();
        envelope.insert("rules_version".into(), json!("v1"));
        envelope.insert("total_active".into(), json!(2));
        let page = page_list(
            envelope,
            &items,
            PageSpec {
                list_key: "rules",
                offset: 0,
                max_items: 50,
                cap: 2048,
                tool: "active_rules_digest",
                version: Some("v1"),
                fingerprint: Some("fp"),
                request_id: &json!(1),
            },
        );
        assert!(wire_response_bytes(&page, &json!(1)) <= 2048, "{}", page);
        assert_eq!(page["rules"][0]["id"], "a");
        assert_eq!(page["rules_version"], "v1");
        assert_eq!(page["total_active"], 2);
        assert!(page["next_cursor"].as_str().is_some());
    }
}
