use std::collections::BTreeSet;

use serde_json::{json, Value};
use tempfile::TempDir;

#[path = "common/stdio.rs"]
mod stdio;
use stdio::StdioClient;

const DEFAULT_CAP: usize = 24_000;

fn spawn(tmp: &TempDir, extra: &[&str], vars: &[(&str, &str)]) -> StdioClient {
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let export_root = tmp.path().join("export");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&export_root).unwrap();
    let mut args = vec!["--owner"];
    args.extend_from_slice(extra);
    StdioClient::spawn(&vault, &data, &export_root, &args, vars)
}

fn write_rule(
    client: &mut StdioClient,
    ns: &str,
    title: &str,
    body: &str,
    tags: &[&str],
) -> String {
    let written = client.call(
        "memory_write",
        json!({
            "namespace": ns,
            "title": title,
            "body": body,
            "origin_kind": "agent",
            "tags": tags,
        }),
    );
    written["id"].as_str().expect("id").to_string()
}

fn wire_len(line: &str) -> usize {
    line.trim_end_matches(['\r', '\n']).len()
}

fn page_digest(
    client: &mut StdioClient,
    ns: &str,
    extra: Value,
    cap: usize,
) -> (Vec<Value>, Vec<String>) {
    let mut args = extra;
    if !args.is_object() {
        args = json!({});
    }
    args["namespace"] = json!(ns);
    let mut rules = Vec::new();
    let mut texts = Vec::new();
    let mut seen_cursors = BTreeSet::new();
    loop {
        let (text, line) = client.call_wire("active_rules_digest", args.clone());
        assert!(
            wire_len(&line) <= cap,
            "digest page exceeded cap {cap}: {} wire bytes",
            wire_len(&line)
        );
        assert!(
            !text.is_empty(),
            "digest page was empty; empty is not proof that no rules exist"
        );
        let page: Value = serde_json::from_str(&text).expect("digest json");
        assert_ne!(page["stale_cursor"], true, "{page}");
        if let Some(items) = page["rules"].as_array() {
            rules.extend(items.iter().cloned());
        }
        texts.push(text);
        match page.get("next_cursor").and_then(Value::as_str) {
            Some(cursor) if !cursor.is_empty() => {
                assert!(
                    seen_cursors.insert(cursor.to_string()),
                    "cursor loop: {cursor}"
                );
                args["cursor"] = json!(cursor);
            }
            _ => break,
        }
        assert!(texts.len() < 10_000, "paging did not terminate");
    }
    (rules, texts)
}

#[test]
fn digest_without_limit_pages_under_the_default_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    let mut expected = Vec::new();
    for i in 0..53 {
        let body = format!("rule-body-{i}-{}", "x".repeat(1_200));
        expected.push(write_rule(
            &mut client,
            "rules",
            &format!("rule {i}"),
            &body,
            &[&format!("priority:{}", i % 7)],
        ));
    }
    let (first, first_line) =
        client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(
        wire_len(&first_line) <= DEFAULT_CAP,
        "unbounded digest was {} wire bytes",
        wire_len(&first_line)
    );
    assert!(!first.is_empty());
    let first_json: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(first_json["truncated"], true);
    assert!(first_json["next_cursor"].as_str().is_some());
    assert_eq!(first_json["total_active"], 53);

    let (rules, _) = page_digest(&mut client, "rules", json!({}), DEFAULT_CAP);
    let got: BTreeSet<_> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    let want: BTreeSet<_> = expected.into_iter().collect();
    assert_eq!(got, want);
    assert_eq!(rules.len(), 53);
}

#[test]
fn full_paging_reconstructs_digest_order_and_whole_slice_version() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let mut ids = Vec::new();
    for i in 0..12 {
        ids.push(write_rule(
            &mut client,
            "rules",
            &format!("ordered {i}"),
            &format!("body {i} {}", "y".repeat(80)),
            &[&format!("priority:{}", 12 - i)],
        ));
    }
    let (summary_rules, summary_texts) = page_digest(
        &mut client,
        "rules",
        json!({"fields": "summary", "limit": 200}),
        2048,
    );
    let expected_ids: Vec<_> = summary_rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    let version =
        serde_json::from_str::<Value>(&summary_texts[0]).unwrap()["rules_version"].clone();
    assert_eq!(expected_ids.len(), 12);

    let (rules, texts) = page_digest(&mut client, "rules", json!({"limit": 5}), 2048);
    assert!(
        texts.len() > 1,
        "expected multiple pages, got {}",
        texts.len()
    );
    let got_ids: Vec<_> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got_ids, expected_ids);
    for text in &texts {
        let page: Value = serde_json::from_str(text).unwrap();
        assert_eq!(page["rules_version"], version);
        assert_eq!(page["total_active"], 12);
    }
    let _ = ids;
}

#[test]
fn stale_cursor_detects_rule_changes_between_pages() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    for i in 0..8 {
        write_rule(
            &mut client,
            "rules",
            &format!("stale {i}"),
            &format!("stale-body {i} {}", "z".repeat(90)),
            &[],
        );
    }
    let (first_text, first_line) = client.call_wire(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 3}),
    );
    assert!(wire_len(&first_line) <= 2048);
    let first: Value = serde_json::from_str(&first_text).unwrap();
    let cursor = first["next_cursor"]
        .as_str()
        .expect("next_cursor")
        .to_string();
    let old_version = first["rules_version"].as_str().unwrap().to_string();

    write_rule(
        &mut client,
        "rules",
        "changed",
        "new rule after first page",
        &[],
    );

    let (stale_text, stale_line) = client.call_wire(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 3, "cursor": cursor}),
    );
    assert!(wire_len(&stale_line) <= 2048);
    let stale: Value = serde_json::from_str(&stale_text).unwrap();
    assert_eq!(stale["stale_cursor"], true, "{stale}");
    let new_version = stale["rules_version"].as_str().expect("new rules_version");
    assert_ne!(new_version, old_version);
    assert!(stale["rules"]
        .as_array()
        .map(|r| r.is_empty())
        .unwrap_or(true));
}

#[test]
fn oversized_rule_is_returned_truncated_and_fetchable_by_id() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    write_rule(&mut client, "rules", "small", "tiny body", &["priority:1"]);
    let huge = "H".repeat(4_000);
    let huge_id = write_rule(&mut client, "rules", "huge", &huge, &["priority:9"]);

    let (rules, _) = page_digest(&mut client, "rules", json!({}), 2048);
    let oversized = rules
        .iter()
        .find(|rule| rule["id"] == huge_id)
        .expect("oversized rule must not be dropped");
    assert_eq!(oversized["oversized"], true, "{oversized}");
    let truncated_body = oversized["body"].as_str().unwrap();
    assert!(truncated_body.chars().count() < 4_000);

    let mut assembled = String::new();
    let mut offset = 0usize;
    loop {
        let (text, line) = client.call_wire(
            "memory_get",
            json!({"id": huge_id, "offset": offset, "length": 400}),
        );
        assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));
        let chunk: Value = serde_json::from_str(&text).unwrap();
        let body = chunk["body"].as_str().unwrap();
        assembled.push_str(body);
        let total = chunk["body_total"].as_u64().unwrap() as usize;
        offset += body.chars().count();
        if offset >= total {
            break;
        }
        assert!(offset < 10_000);
    }
    assert!(
        assembled.contains(&huge),
        "assembled body missing original payload"
    );
    assert!(
        assembled.starts_with(truncated_body) || truncated_body.is_empty(),
        "truncated digest body is not a prefix of the full note"
    );

    let small = rules.iter().find(|rule| rule["title"] == "small").unwrap();
    assert_ne!(small["oversized"], true);
}

#[test]
fn compact_summary_omits_bodies_and_lists_cheaply() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    let id = write_rule(
        &mut client,
        "rules",
        "compact title",
        &"body-".repeat(400),
        &["priority:4", "ops"],
    );
    let digest = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "fields": "summary"}),
    );
    let rule = &digest["rules"][0];
    assert_eq!(rule["id"], id);
    assert_eq!(rule["title"], "compact title");
    assert_eq!(rule["priority"], 4);
    assert_eq!(rule["trust_level"], "verified");
    assert!(rule["hash"].as_str().unwrap().len() > 8);
    assert!(rule["tags"].as_array().unwrap().iter().any(|t| t == "ops"));
    assert!(rule.get("body").is_none(), "{rule}");
    assert!(!digest.to_string().contains("body-body-body"));

    let search = client.call(
        "memory_search",
        json!({"query": "body", "namespace": "rules", "fields": "summary"}),
    );
    let hit = &search["hits"][0];
    assert_eq!(hit["id"], id);
    assert!(hit.get("snippet").is_none(), "{hit}");
    assert!(hit["hash"].as_str().is_some());

    let packed = client.call(
        "memory_pack",
        json!({"query": "body", "budget_tokens": 200, "namespace": "rules", "fields": "summary"}),
    );
    let fact = &packed["facts"][0];
    assert_eq!(fact["id"], id);
    assert!(fact.get("snippet").is_none(), "{fact}");
}

#[test]
fn cap_never_exceeded_for_random_rule_sizes() {
    for cap in [2048usize, 2400, 4000, 8000] {
        let tmp = TempDir::new().unwrap();
        let cap_flag = cap.to_string();
        let mut client = spawn(&tmp, &["--mcp-max-result-bytes", &cap_flag], &[]);
        let mut rng = cap as u64 * 17 + 3;
        let mut next = || {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng
        };
        let count = 8 + (next() as usize % 9);
        let mut expected = BTreeSet::new();
        for i in 0..count {
            let body_len = 30 + (next() as usize % 900);
            expected.insert(write_rule(
                &mut client,
                "rules",
                &format!("rand {i}"),
                &char::from(b'a' + (i as u8 % 26))
                    .to_string()
                    .repeat(body_len),
                &[],
            ));
        }
        let (rules, texts) = page_digest(&mut client, "rules", json!({"limit": 50}), cap);
        for text in texts {
            assert!(!text.is_empty());
        }
        let got: BTreeSet<_> = rules
            .iter()
            .map(|rule| rule["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got, expected);
    }
}

#[test]
fn stdio_subprocess_pages_a_sixty_kilobyte_namespace() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    let mut expected = BTreeSet::new();
    let mut total_body = 0usize;
    for i in 0..40 {
        let body = format!("ns60k-{i}-{}", "m".repeat(1_600));
        total_body += body.len();
        expected.insert(write_rule(
            &mut client,
            "rules",
            &format!("sixty {i}"),
            &body,
            &[],
        ));
    }
    assert!(total_body > 60_000, "namespace body bytes {total_body}");

    let (unbounded, unbounded_line) =
        client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(!unbounded.is_empty());
    assert!(
        wire_len(&unbounded_line) <= DEFAULT_CAP,
        "60k namespace digest was {} wire bytes",
        wire_len(&unbounded_line)
    );
    let first: Value = serde_json::from_str(&unbounded).unwrap();
    assert!(first["rules"].as_array().unwrap().len() < 40);
    assert_eq!(first["truncated"], true);

    let (rules, _) = page_digest(&mut client, "rules", json!({}), DEFAULT_CAP);
    let got: BTreeSet<_> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn list_tools_describe_paging_and_empty_results() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    let listed = client.list_tools();
    let tools = listed["result"]["tools"].as_array().unwrap();
    for name in [
        "active_rules_digest",
        "memory_search",
        "memory_pack",
        "changes_since",
        "memory_history",
        "memory_get",
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        let description = tool["description"].as_str().unwrap().to_lowercase();
        assert!(
            description.contains("next_cursor") || description.contains("offset"),
            "{name} description missing paging guidance: {description}"
        );
        assert!(
            description.contains("empty") || description.contains("absent"),
            "{name} description must say empty is not proof of no rules: {description}"
        );
    }
}

#[test]
fn search_history_changes_and_pack_respect_the_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    for i in 0..15 {
        write_rule(
            &mut client,
            "notes",
            &format!("note {i}"),
            &format!("searchable marker {}", "s".repeat(120)),
            &[],
        );
    }
    for (tool, args) in [
        (
            "memory_search",
            json!({"query": "marker", "namespace": "notes", "limit": 15}),
        ),
        ("memory_history", json!({"namespace": "notes", "limit": 50})),
        ("changes_since", json!({"namespace": "notes", "limit": 50})),
        (
            "memory_pack",
            json!({"query": "marker", "budget_tokens": 400, "namespace": "notes"}),
        ),
    ] {
        let mut page_args = args.clone();
        let mut pages = 0;
        loop {
            let (text, line) = client.call_wire(tool, page_args.clone());
            assert!(
                wire_len(&line) <= 2048,
                "{tool} exceeded cap: {}",
                wire_len(&line)
            );
            assert!(!text.is_empty(), "{tool} returned empty text");
            let page: Value = serde_json::from_str(&text).unwrap();
            pages += 1;
            if page["has_more"] == false {
                break;
            }
            let cursor = page.get("next_cursor").cloned().filter(|value| {
                if value.is_null() {
                    return false;
                }
                if let Some(text) = value.as_str() {
                    return !text.is_empty();
                }
                page["has_more"] == true || page["truncated"] == true
            });
            match cursor {
                Some(cursor) => {
                    page_args["cursor"] = cursor;
                }
                None => break,
            }
            assert!(pages < 100, "{tool} paging did not terminate");
        }
    }
}

#[test]
fn env_and_config_can_set_the_result_cap() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("wardmem.json"),
        r#"{"mcp_max_result_bytes": 2048}"#,
    )
    .unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    for i in 0..10 {
        write_rule(
            &mut client,
            "rules",
            &format!("cfg {i}"),
            &"c".repeat(200),
            &[],
        );
    }
    let (_text, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));

    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[("WARDMEM_MCP_MAX_RESULT_BYTES", "2200")]);
    for i in 0..10 {
        write_rule(
            &mut client,
            "rules",
            &format!("env {i}"),
            &"e".repeat(200),
            &[],
        );
    }
    let (_text, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(wire_len(&line) <= 2200, "{}", wire_len(&line));
}

fn b64url(bytes: &[u8]) -> String {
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

fn forge_cursor(json: &str) -> String {
    format!("wm1.{}", b64url(json.as_bytes()))
}

fn decode_cursor_json(cursor: &str) -> Value {
    let encoded = cursor.strip_prefix("wm1.").unwrap();
    fn val(byte: u8) -> u8 {
        match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => 0,
        }
    }
    let raw = encoded.as_bytes();
    let mut bytes = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let a = val(raw[i]);
        let b = val(raw[i + 1]);
        bytes.push((a << 2) | (b >> 4));
        if i + 2 < raw.len() {
            let c = val(raw[i + 2]);
            bytes.push(((b & 0x0f) << 4) | (c >> 2));
            if i + 3 < raw.len() {
                let d = val(raw[i + 3]);
                bytes.push(((c & 0x03) << 6) | d);
            }
        }
        i += 4;
    }
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn cyrillic_and_emoji_stay_within_wire_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let mut expected = BTreeSet::new();
    for i in 0..8 {
        expected.insert(write_rule(
            &mut client,
            "rules",
            &format!("правило {i}"),
            &format!("{}{}", "я".repeat(80), "😀".repeat(20)),
            &[],
        ));
    }
    let (rules, _) = page_digest(&mut client, "rules", json!({}), 2048);
    let got: BTreeSet<_> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn quotes_and_control_chars_keep_wire_line_under_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let body = format!("{}{}", "\"quoted\"\\path".repeat(40), "\u{0001}".repeat(40));
    write_rule(&mut client, "rules", "escaped", &body, &[]);
    write_rule(&mut client, "rules", "escaped-two", &body, &[]);
    let (_text, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(
        wire_len(&line) <= 2048,
        "wire line {} exceeded cap",
        wire_len(&line)
    );
    let summary = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "fields": "summary"}),
    );
    let id = summary["rules"][0]["id"].as_str().unwrap().to_string();
    let (_got, get_line) = client.call_wire("memory_get", json!({"id": id}));
    assert!(wire_len(&get_line) <= 2048, "{}", wire_len(&get_line));
}

#[test]
fn long_title_keeps_next_cursor_and_paging_reaches_every_rule() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let mut expected = BTreeSet::new();
    for i in 0..5 {
        expected.insert(write_rule(
            &mut client,
            "rules",
            &format!("later {i}"),
            "later body",
            &[],
        ));
    }
    let long_title = "T".repeat(3000);
    let note = format!(
        "---\nid: long-title-rule\nnamespace: rules\ntitle: {long_title}\ntrust_level: verified\nbelief_state: ACTIVE\ntags: [priority:9]\norigin_kind: owner\n---\nshort body\n"
    );
    std::fs::create_dir_all(tmp.path().join("vault").join("rules")).unwrap();
    std::fs::write(
        tmp.path().join("vault").join("rules").join("long-title.md"),
        note,
    )
    .unwrap();
    client.call("memory_reindex", json!({}));
    expected.insert("long-title-rule".to_string());
    let (first, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(wire_len(&line) <= 2048);
    let page: Value = serde_json::from_str(&first).unwrap();
    assert!(!page["rules"].as_array().unwrap().is_empty(), "{page}");
    assert!(page["next_cursor"].as_str().is_some(), "{page}");
    assert!(page["rules_version"].as_str().is_some());
    assert_eq!(page["total_active"], 6);
    let (rules, _) = page_digest(&mut client, "rules", json!({}), 2048);
    let got: BTreeSet<_> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn memory_get_offset_length_stays_under_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let id = write_rule(&mut client, "rules", "chunked", &"Z".repeat(3000), &[]);
    let (text, line) =
        client.call_wire("memory_get", json!({"id": id, "offset": 0, "length": 200}));
    assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));
    let chunk: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(chunk["id"], id);
    assert!(chunk["body"].as_str().is_some());
    assert!(chunk["body_total"].as_u64().unwrap() > 200);
}

#[test]
fn cap_clamp_boundary_and_out_of_range_config_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    write_rule(&mut client, "rules", "ok", "body", &[]);
    let (_text, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    assert!(wire_len(&line) <= 2048);

    for bad in ["1", "2047", "200001"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_wardmem"))
            .args([
                "serve",
                "--owner",
                "--mcp-max-result-bytes",
                bad,
                "--vault",
                tmp.path().join("vault").to_str().unwrap(),
                "--data-dir",
                tmp.path().join("data-bad").to_str().unwrap(),
                "--transport",
                "stdio",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success(), "cap {bad} should fail startup");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("mcp max result bytes"),
            "unexpected stderr for {bad}: {stderr}"
        );
    }
}

#[test]
fn cursor_missing_version_or_fingerprint_is_invalid() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    for i in 0..6 {
        write_rule(
            &mut client,
            "rules",
            &format!("c {i}"),
            &"body ".repeat(40),
            &[],
        );
    }
    let first = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 2}),
    );
    let version = first["rules_version"].as_str().unwrap();
    let missing_v = forge_cursor(r#"{"t":"active_rules_digest","o":1,"f":"abc"}"#);
    let missing_f = forge_cursor(&format!(
        r#"{{"t":"active_rules_digest","o":1,"v":"{version}"}}"#
    ));
    for cursor in [missing_v, missing_f, String::new()] {
        let result = client.call(
            "active_rules_digest",
            json!({"namespace": "rules", "cursor": cursor}),
        );
        assert!(result.to_string().contains("invalid cursor"), "{result}");
    }
}

#[test]
fn cursor_offset_past_end_is_invalid() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    for i in 0..8 {
        write_rule(
            &mut client,
            "rules",
            &format!("only {i}"),
            &"one ".repeat(80),
            &[],
        );
    }
    let first = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 2}),
    );
    let real = first["next_cursor"].as_str().expect("next_cursor");
    let mut decoded = decode_cursor_json(real);
    decoded["o"] = json!(99);
    let cursor = forge_cursor(&decoded.to_string());
    let result = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 2, "cursor": cursor}),
    );
    assert!(result.to_string().contains("invalid cursor"), "{result}");
}

#[test]
fn memory_get_chunks_deny_foreign_and_quarantine() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let export_root = tmp.path().join("export");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&export_root).unwrap();
    let mut owner = StdioClient::spawn(&vault, &data, &export_root, &["--owner"], &[]);
    let foreign = write_rule(&mut owner, "other", "foreign", &"F".repeat(100), &[]);
    let quarantined = owner.call(
        "memory_propose",
        json!({
            "namespace": "default",
            "title": "held",
            "body": "Q".repeat(100),
            "origin_kind": "web",
            "source_ref": "https://example.invalid/q"
        }),
    );
    let qid = quarantined["id"].as_str().unwrap().to_string();

    let mut agent = StdioClient::spawn(
        &vault,
        &data,
        &export_root,
        &["--stdio-namespace", "default"],
        &[],
    );
    let foreign_get = agent.call(
        "memory_get",
        json!({"id": foreign, "offset": 0, "length": 10}),
    );
    assert!(
        foreign_get.to_string().contains("unauthorized"),
        "{foreign_get}"
    );
    let held_get = agent.call("memory_get", json!({"id": qid, "offset": 0, "length": 10}));
    assert!(held_get.to_string().contains("unauthorized"), "{held_get}");
}

#[test]
fn property_random_notes_never_exceed_wire_cap_and_reconstruct() {
    let tmp = TempDir::new().unwrap();
    let cap = 2800usize;
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2800"], &[]);
    let mut rng = 0xBADC0FFE_u64;
    let mut next = || {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        rng
    };
    let samples = ["ascii", "яяя", "😀😀", "\"\\\u{0001}"];
    let mut expected = BTreeSet::new();
    for i in 0..12 {
        let sample = samples[(next() as usize) % samples.len()];
        let title_len = 4 + (next() as usize % 40);
        let body_len = 8 + (next() as usize % 60);
        expected.insert(write_rule(
            &mut client,
            "rules",
            &sample.repeat(title_len),
            &sample.repeat(body_len),
            &[],
        ));
        let _ = i;
    }
    let (rules, _) = page_digest(&mut client, "rules", json!({"limit": 50}), cap);
    let got: BTreeSet<_> = rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn default_cap_pages_a_davyd_rules_like_namespace() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    for i in 0..53 {
        write_rule(
            &mut client,
            "rules",
            &format!("davyd rule {i}"),
            &format!("rule text {i} {}", "body ".repeat(80)),
            &[&format!("priority:{}", i % 5)],
        );
    }
    let (_text, line) = client.call_wire(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 20}),
    );
    let size = wire_len(&line);
    eprintln!("davyd-rules-like digest limit=20 wire bytes: {size}");
    assert!(size <= DEFAULT_CAP, "{size}");
    assert!(size > 0);
}

fn write_raw_rule(tmp: &TempDir, id: &str, title: &str, body: &str, author: &str, purpose: &str) {
    let dir = tmp.path().join("vault").join("rules");
    std::fs::create_dir_all(&dir).unwrap();
    let note = format!(
        "---\nid: {id}\nnamespace: rules\ntitle: {title}\ntrust_level: verified\nbelief_state: ACTIVE\nauthor: {author}\npurpose: {purpose}\norigin_kind: owner\n---\n{body}\n"
    );
    let file_stem = if id.len() > 80 {
        format!("raw-{}", id.len())
    } else {
        id.to_string()
    };
    std::fs::write(dir.join(format!("{file_stem}.md")), note).unwrap();
}

#[test]
fn long_purpose_and_author_are_shrunk_under_wire_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    write_raw_rule(
        &tmp,
        "meta-long",
        "meta",
        "body",
        &"A".repeat(1000),
        &"P".repeat(1800),
    );
    client.call("memory_reindex", json!({}));
    let (text, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    let size = wire_len(&line);
    eprintln!("T7a wire bytes: {size}");
    assert!(size <= 2048, "T7a wire {size}");
    let page: Value = serde_json::from_str(&text).unwrap();
    assert!(page["rules"].as_array().is_some(), "{page}");
    assert!(!page["rules"].as_array().unwrap().is_empty(), "{page}");
}

#[test]
fn unshrinkable_id_returns_compact_error_under_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let long_id = "i".repeat(2000);
    write_raw_rule(&tmp, &long_id, "wide", "body", "ann", "review");
    client.call("memory_reindex", json!({}));
    let (text, line) = client.call_wire("active_rules_digest", json!({"namespace": "rules"}));
    let size = wire_len(&line);
    eprintln!("T7b wire bytes: {size}");
    assert!(size <= 2048, "T7b wire {size}");
    assert!(!text.is_empty());
    let page: Value = serde_json::from_str(&text).unwrap_or(json!({"raw": text}));
    assert!(
        page["rules"]
            .as_array()
            .map(|r| !r.is_empty())
            .unwrap_or(false)
            || page["error"].as_str() == Some("response exceeds mcp_max_result_bytes")
            || page["truncated"] == true,
        "{page}"
    );
}

#[test]
fn string_uuid_request_id_stays_under_wire_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    for i in 0..6 {
        write_rule(
            &mut client,
            "rules",
            &format!("uuid {i}"),
            &"body ".repeat(40),
            &[],
        );
    }
    let uuid = "550e8400-e29b-41d4-a716-446655440000";
    let (text, line) = client.call_wire_with_id(
        json!(uuid),
        "active_rules_digest",
        json!({"namespace": "rules"}),
    );
    let size = wire_len(&line);
    eprintln!("UUID request id wire bytes: {size}");
    assert!(size <= 2048, "UUID wire {size}");
    assert!(!text.is_empty());
}

#[test]
fn write_rejects_source_ref_over_512_bytes() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[]);
    let result = client.call(
        "memory_write",
        json!({
            "namespace": "rules",
            "title": "ref",
            "body": "body",
            "origin_kind": "agent",
            "source_ref": "s".repeat(513),
        }),
    );
    assert!(
        result
            .to_string()
            .contains("source_ref must be at most 512 bytes"),
        "{result}"
    );
}

#[test]
fn property_wire_cap_holds_for_meta_fields_and_string_ids() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    write_raw_rule(
        &tmp,
        "prop-meta",
        "meta title",
        &"quote\"and\u{0001}".repeat(20),
        &"author-".repeat(20),
        &"purpose-".repeat(30),
    );
    client.call("memory_reindex", json!({}));
    let (_text, line) = client.call_wire_with_id(
        json!("a1b2c3d4-e5f6-7890-abcd-ef1234567890"),
        "active_rules_digest",
        json!({"namespace": "rules"}),
    );
    assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));
}

#[test]
fn large_delta_pages_under_cap_without_loss() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let mut ids = Vec::new();
    for i in 0..8 {
        ids.push(write_rule(
            &mut client,
            "rules",
            &format!("rule {i}"),
            &format!("body {i} {}", "z".repeat(120)),
            &[],
        ));
    }
    let first = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 50, "since_version": "blake3:missing"}),
    );
    let version = first["rules_version"].as_str().unwrap().to_string();
    for (i, id) in ids.iter().enumerate() {
        client.call(
            "memory_write",
            json!({
                "namespace": "rules",
                "title": format!("rule {i} updated"),
                "body": format!("changed {i} {}", "q".repeat(160)),
                "origin_kind": "agent",
                "supersedes": id,
            }),
        );
    }
    let mut cursor = None;
    let mut seen = BTreeSet::new();
    let mut pages = 0;
    loop {
        let mut args = json!({
            "namespace": "rules",
            "since_version": version,
            "limit": 50,
        });
        if let Some(cursor) = &cursor {
            args["cursor"] = json!(cursor);
        }
        let (text, line) = client.call_wire("active_rules_digest", args);
        assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));
        let page: Value = serde_json::from_str(&text).unwrap();
        pages += 1;
        for key in ["added", "changed"] {
            if let Some(items) = page[key].as_array() {
                for item in items {
                    seen.insert(item["id"].as_str().unwrap().to_string());
                }
            }
        }
        if page["next_cursor"].is_null() || page["next_cursor"].as_str() == Some("") {
            break;
        }
        cursor = page["next_cursor"].as_str().map(ToOwned::to_owned);
        assert!(pages < 40, "delta paging did not terminate");
    }
    assert!(pages > 1, "expected a large delta to page");
    assert_eq!(seen.len(), 8);
}

#[test]
fn oversized_change_stays_under_cap() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let written = client.call(
        "memory_write",
        json!({
            "namespace": "rules",
            "title": "oversized change",
            "body": "short",
            "origin_kind": "agent",
        }),
    );
    let id = written["id"].as_str().expect("id").to_string();
    let conn = rusqlite::Connection::open(tmp.path().join("data/index.sqlite")).unwrap();
    conn.execute(
        "UPDATE notes SET title=?1 WHERE id=?2",
        rusqlite::params!["T".repeat(4000), id],
    )
    .unwrap();
    let (text, line) = client.call_wire("changes_since", json!({"namespace": "rules"}));
    assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));
    let page: Value = serde_json::from_str(&text).expect("changes json");
    let changes = page["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["id"], id);
    assert!(
        page["truncated"] == true
            || changes[0]["truncated"] == true
            || changes[0]["oversized"] == true
            || page.get("error").is_some(),
        "{page}"
    );
    let next = page["next_cursor"].as_str().unwrap_or("");
    assert!(!next.is_empty(), "{page}");
    let (again, again_line) = client.call_wire(
        "changes_since",
        json!({"namespace": "rules", "cursor": next}),
    );
    assert!(wire_len(&again_line) <= 2048, "{}", wire_len(&again_line));
    let follow: Value = serde_json::from_str(&again).unwrap();
    let repeated = follow["changes"]
        .as_array()
        .map(|items| items.iter().any(|item| item["id"] == id))
        .unwrap_or(false);
    assert!(!repeated, "{follow}");
}

#[test]
fn delta_tombstones_survive_paging() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &["--mcp-max-result-bytes", "2048"], &[]);
    let mut ids = Vec::new();
    for i in 0..40 {
        ids.push(write_rule(
            &mut client,
            "rules",
            &format!("rule {i}"),
            &format!("body {i} {}", "z".repeat(80)),
            &[],
        ));
    }
    let first = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 50, "since_version": "blake3:missing"}),
    );
    let version = first["rules_version"].as_str().unwrap().to_string();
    for id in &ids {
        client.call("memory_retract", json!({"id": id, "reason": "gone"}));
    }
    let mut cursor = None;
    let mut retracted = BTreeSet::new();
    let mut pages = 0;
    loop {
        let mut args = json!({"namespace": "rules", "since_version": version, "limit": 50});
        if let Some(cursor) = &cursor {
            args["cursor"] = json!(cursor);
        }
        let (text, line) = client.call_wire("active_rules_digest", args);
        assert!(wire_len(&line) <= 2048, "{}", wire_len(&line));
        let page: Value = serde_json::from_str(&text).unwrap();
        pages += 1;
        if let Some(items) = page["retracted"].as_array() {
            for id in items {
                retracted.insert(id.as_str().unwrap().to_string());
            }
        }
        match page.get("next_cursor").and_then(Value::as_str) {
            Some(next) if !next.is_empty() => cursor = Some(next.to_string()),
            _ => break,
        }
        assert!(pages < 40);
    }
    assert!(pages >= 3, "expected at least 3 pages, got {pages}");
    assert_eq!(retracted.len(), 40);
}
