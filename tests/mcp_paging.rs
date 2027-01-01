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

fn serialized_len(text: &str) -> usize {
    text.chars().count()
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
        let text = client.call_text("active_rules_digest", args.clone());
        assert!(
            serialized_len(&text) <= cap,
            "digest page exceeded cap {cap}: {} chars",
            serialized_len(&text)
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
    let first = client.call_text("active_rules_digest", json!({"namespace": "rules"}));
    assert!(
        serialized_len(&first) <= DEFAULT_CAP,
        "unbounded digest was {} chars",
        serialized_len(&first)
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
    let mut client = spawn(&tmp, &["--mcp-max-result-chars", "1800"], &[]);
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
        1800,
    );
    let expected_ids: Vec<_> = summary_rules
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    let version =
        serde_json::from_str::<Value>(&summary_texts[0]).unwrap()["rules_version"].clone();
    assert_eq!(expected_ids.len(), 12);

    let (rules, texts) = page_digest(&mut client, "rules", json!({"limit": 5}), 1800);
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
    let mut client = spawn(&tmp, &["--mcp-max-result-chars", "1600"], &[]);
    for i in 0..8 {
        write_rule(
            &mut client,
            "rules",
            &format!("stale {i}"),
            &format!("stale-body {i} {}", "z".repeat(90)),
            &[],
        );
    }
    let first_text = client.call_text(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 3}),
    );
    assert!(serialized_len(&first_text) <= 1600);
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

    let stale_text = client.call_text(
        "active_rules_digest",
        json!({"namespace": "rules", "limit": 3, "cursor": cursor}),
    );
    assert!(serialized_len(&stale_text) <= 1600);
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
    let mut client = spawn(&tmp, &["--mcp-max-result-chars", "1500"], &[]);
    write_rule(&mut client, "rules", "small", "tiny body", &["priority:1"]);
    let huge = "H".repeat(4_000);
    let huge_id = write_rule(&mut client, "rules", "huge", &huge, &["priority:9"]);

    let (rules, _) = page_digest(&mut client, "rules", json!({}), 1500);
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
        let text = client.call_text(
            "memory_get",
            json!({"id": huge_id, "offset": offset, "length": 400}),
        );
        assert!(serialized_len(&text) <= 1500, "{}", serialized_len(&text));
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
    for cap in [900usize, 1500, 2400, 4000, 8000] {
        let tmp = TempDir::new().unwrap();
        let cap_flag = cap.to_string();
        let mut client = spawn(&tmp, &["--mcp-max-result-chars", &cap_flag], &[]);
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
            assert!(serialized_len(&text) <= cap);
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

    let unbounded = client.call_text("active_rules_digest", json!({"namespace": "rules"}));
    assert!(!unbounded.is_empty());
    assert!(
        serialized_len(&unbounded) <= DEFAULT_CAP,
        "60k namespace digest was {} chars",
        serialized_len(&unbounded)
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
    let mut client = spawn(&tmp, &["--mcp-max-result-chars", "1200"], &[]);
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
            let text = client.call_text(tool, page_args.clone());
            assert!(
                serialized_len(&text) <= 1200,
                "{tool} exceeded cap: {}",
                serialized_len(&text)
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
        r#"{"mcp_max_result_chars": 1100}"#,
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
    let text = client.call_text("active_rules_digest", json!({"namespace": "rules"}));
    assert!(serialized_len(&text) <= 1100, "{}", serialized_len(&text));

    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp, &[], &[("WARDMEM_MCP_MAX_RESULT_CHARS", "1300")]);
    for i in 0..10 {
        write_rule(
            &mut client,
            "rules",
            &format!("env {i}"),
            &"e".repeat(200),
            &[],
        );
    }
    let text = client.call_text("active_rules_digest", json!({"namespace": "rules"}));
    assert!(serialized_len(&text) <= 1300, "{}", serialized_len(&text));
}
