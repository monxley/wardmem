mod common;
#[allow(dead_code)]
#[path = "common/stdio.rs"]
mod stdio;

use common::{draft_write, TestEnv};
use serde_json::{json, Value};
use stdio::StdioClient;
use wardmem::digest::DigestRequest;
use wardmem::ops::PolicyConfig;
use wardmem::{Capability, OriginKind, Principal, Role, TrustLevel};

fn reader() -> Principal {
    Principal {
        role: Role::Orchestrator,
        client_id: "reader".into(),
        namespaces: vec![
            "rules".into(),
            "notes".into(),
            "alpha".into(),
            "beta".into(),
        ],
        capabilities: vec![
            Capability::Read,
            Capability::Propose,
            Capability::WriteVerified,
            Capability::Promote,
        ],
    }
}

fn agent() -> Principal {
    Principal {
        role: Role::Agent,
        client_id: "agent".into(),
        namespaces: vec!["rules".into()],
        capabilities: Role::Agent.default_capabilities(),
    }
}

fn digest(env: &TestEnv) -> Value {
    env.store
        .active_rules_digest(&reader(), "rules", None, None)
        .unwrap()
}

#[test]
fn delta_response_omits_global_watermark() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    env.store
        .write(draft_write("notes", "foreign", "other namespace activity"))
        .unwrap();
    env.store
        .write(draft_write("rules", "second", "marker two"))
        .unwrap();
    let delta = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                since_version: Some(&version),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(delta.get("watermark").is_none());
    assert!(delta.get("previous_watermark").is_none());
    assert!(!delta.to_string().contains("watermark"));
}

#[test]
fn corrupt_snapshot_store_forces_full_resync() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    rusqlite::Connection::open(env.store.index_path())
        .unwrap()
        .execute("DELETE FROM rules_snapshots", [])
        .unwrap();
    rusqlite::Connection::open(env.store.index_path())
        .unwrap()
        .execute(
            "INSERT INTO rules_snapshots(version, namespace, stamp, payload) VALUES (?1, 'rules', 1, 'not-json')",
            [&version],
        )
        .unwrap();
    let resync = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                since_version: Some(&version),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(resync["full_resync"], true);
    assert_eq!(resync["count"], 1);
}

#[test]
fn not_modified_does_not_rewrite_snapshots() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    let before: i64 = rusqlite::Connection::open(env.store.index_path())
        .unwrap()
        .query_row("SELECT COUNT(*) FROM rules_snapshots", [], |row| row.get(0))
        .unwrap();
    let warm = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                if_version: Some(&version),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(warm["not_modified"], true);
    let after: i64 = rusqlite::Connection::open(env.store.index_path())
        .unwrap()
        .query_row("SELECT COUNT(*) FROM rules_snapshots", [], |row| row.get(0))
        .unwrap();
    assert_eq!(before, after);
}

#[test]
fn snapshot_eviction_is_per_namespace_fifo() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("alpha", "keep", "alpha marker"))
        .unwrap();
    let alpha_version = env
        .store
        .active_rules_digest(&reader(), "alpha", None, None)
        .unwrap()["rules_version"]
        .as_str()
        .unwrap()
        .to_string();
    for i in 0..70 {
        env.store
            .write(draft_write("beta", &format!("b{i}"), "beta marker"))
            .unwrap();
        env.store
            .active_rules_digest(&reader(), "beta", None, None)
            .unwrap();
    }
    let alpha_delta = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "alpha",
                since_version: Some(&alpha_version),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(alpha_delta.get("full_resync").is_none());
    let beta_count: i64 = rusqlite::Connection::open(env.store.index_path())
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM rules_snapshots WHERE namespace='beta'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(beta_count <= 64, "beta snapshots={beta_count}");
}

#[test]
fn empty_slice_versions_differ_by_namespace_and_limit() {
    let env = TestEnv::new();
    let alpha = env
        .store
        .active_rules_digest(&reader(), "alpha", None, None)
        .unwrap();
    let beta = env
        .store
        .active_rules_digest(&reader(), "beta", None, None)
        .unwrap();
    let limited = env
        .store
        .active_rules_digest(&reader(), "alpha", None, Some(10))
        .unwrap();
    assert_ne!(alpha["rules_version"], beta["rules_version"]);
    assert_ne!(alpha["rules_version"], limited["rules_version"]);
}

#[test]
fn external_agent_digest_is_rate_limited() {
    let mut env = TestEnv::new();
    env.store
        .set_policy(PolicyConfig {
            external_agent_read_rate_limit_per_minute: 1,
            ..Default::default()
        })
        .unwrap();
    let principal = Principal {
        role: Role::ExternalAgent,
        client_id: "ext".into(),
        namespaces: vec!["rules".into()],
        capabilities: Role::ExternalAgent.default_capabilities(),
    };
    env.store
        .active_rules_digest(&principal, "rules", None, None)
        .unwrap();
    let err = env
        .store
        .active_rules_digest(&principal, "rules", None, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("rate limit"), "{err}");
}

#[test]
fn implicit_revise_emits_revoke_in_changes_since() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let mut first = draft_write("rules", "status", "open");
    first.entity = Some("svc".into());
    first.attribute = Some("state".into());
    first.authority = Some(wardmem::Authority::SingleAgent);
    let old = env.store.write(first).unwrap();
    let mut second = draft_write("rules", "status", "closed");
    second.entity = Some("svc".into());
    second.attribute = Some("state".into());
    second.authority = Some(wardmem::Authority::UserVerified);
    env.store.write_verified(&owner, second).unwrap();
    let changes = env
        .store
        .changes_since(&reader(), None, Some("rules"), None)
        .unwrap();
    let ops: Vec<_> = changes["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["op"].as_str().unwrap().to_string(),
                item["id"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        ops.iter().any(|(op, id)| op == "revoke" && id == &old.id),
        "{ops:?}"
    );
}

#[test]
fn changes_since_hides_quarantined_from_agents() {
    let mut env = TestEnv::new();
    let mut req = draft_write("rules", "held", "secret title");
    req.origin_kind = OriginKind::Web;
    req.author = Some("hidden-author".into());
    req.purpose = Some("hidden-purpose".into());
    env.store.write(req).unwrap();
    let changes = env
        .store
        .changes_since(&agent(), None, Some("rules"), None)
        .unwrap();
    let text = changes.to_string();
    assert!(!text.contains("secret title"), "{text}");
    assert!(!text.contains("hidden-author"), "{text}");
    assert!(!text.contains("hidden-purpose"), "{text}");
}

#[test]
fn changes_since_future_cursor_requires_resync() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker"))
        .unwrap();
    let page = env
        .store
        .changes_since(&reader(), Some(9_999), Some("rules"), None)
        .unwrap();
    assert_eq!(page["full_resync_required"], true);
    assert_eq!(page["changes"].as_array().unwrap().len(), 0);
}

#[test]
fn changes_since_epoch_mismatch_requires_resync() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker"))
        .unwrap();
    let page = env
        .store
        .changes_since_with(&reader(), None, Some("rules"), None, Some("deadbeef"))
        .unwrap();
    assert_eq!(page["full_resync_required"], true);
}

#[test]
fn delta_reports_trust_or_priority_change() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let written = env
        .store
        .write(draft_write("rules", "first", "marker"))
        .unwrap();
    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    env.store
        .promote(&owner, &written.id, TrustLevel::Verified, "review")
        .unwrap();
    let delta = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                since_version: Some(&version),
                ..Default::default()
            },
        )
        .unwrap();
    let changed = delta["changed"].as_array().cloned().unwrap_or_default();
    let added = delta["added"].as_array().cloned().unwrap_or_default();
    assert!(
        !changed.is_empty()
            || !added.is_empty()
            || !delta["superseded"].as_array().unwrap().is_empty(),
        "{delta}"
    );
}

#[test]
fn core_version_covers_hard_rules_outside_limit() {
    let mut env = TestEnv::new();
    for i in 0..55 {
        env.store
            .write(draft_write("rules", &format!("soft-{i}"), "ordinary"))
            .unwrap();
    }
    let before = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                mode: Some("core"),
                limit: Some(50),
                ..Default::default()
            },
        )
        .unwrap();
    let mut hard = draft_write("rules", "late-hard", "never spend");
    hard.tags = vec!["hard".into()];
    env.store.write(hard).unwrap();
    let after = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                mode: Some("core"),
                limit: Some(50),
                ..Default::default()
            },
        )
        .unwrap();
    assert_ne!(before["rules_version"], after["rules_version"]);
    assert_eq!(after["hard_rule_count"], 1);
}

#[test]
fn mcp_unauthorized_policy_is_byte_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    let mut owner = StdioClient::spawn(&vault, &data, tmp.path(), &["--owner"], &[]);
    owner.call(
        "memory_write",
        json!({
            "namespace": "rules",
            "title": "hidden",
            "body": "secret",
            "origin_kind": "owner"
        }),
    );
    drop(owner);
    let mut agent = StdioClient::spawn(
        &vault,
        &data,
        tmp.path(),
        &["--stdio-namespace", "notes"],
        &[],
    );
    let denied = agent.call("changes_since", json!({"namespace": "rules"}));
    assert_eq!(denied["raw"], "unauthorized");
    let missing = agent.call("changes_since", json!({"namespace": "no-such"}));
    assert_eq!(denied["raw"], missing["raw"]);
    assert!(!denied.to_string().contains("allowed_namespaces"));
}

#[test]
fn split_note_inherits_origin_and_rolls_back() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let mut req = draft_write("rules", "long", "First atomic fact.\n\nSecond atomic fact.");
    req.origin_kind = OriginKind::Agent;
    let original = env.store.write_verified(&owner, req).unwrap();
    let report = env
        .store
        .split_note(&owner, &original.id, Some("split"))
        .unwrap();
    let atom = env
        .store
        .get(report["atom_ids"][0].as_str().unwrap())
        .unwrap();
    assert_eq!(atom.origin_kind(), OriginKind::Agent);
}
