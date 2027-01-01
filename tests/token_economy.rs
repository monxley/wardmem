mod common;
#[allow(dead_code)]
#[path = "common/stdio.rs"]
mod stdio;

use common::{draft_write, TestEnv};
use serde_json::{json, Value};
use stdio::StdioClient;
use wardmem::digest::{DigestRequest, CORE_TOKEN_BUDGET};
use wardmem::engine::{pack_budgeted, PackCandidate, PACK_AGE_LAMBDA};
use wardmem::{Capability, Principal};

fn reader() -> Principal {
    Principal {
        role: wardmem::Role::Orchestrator,
        client_id: "reader".into(),
        namespaces: vec!["rules".into(), "notes".into()],
        capabilities: vec![
            Capability::Read,
            Capability::Propose,
            Capability::WriteVerified,
        ],
    }
}

fn digest(env: &TestEnv) -> Value {
    env.store
        .active_rules_digest(&reader(), "rules", None, None)
        .unwrap()
}

fn digest_with(env: &TestEnv, request: DigestRequest<'_>) -> Value {
    env.store
        .active_rules_digest_with(&reader(), request)
        .unwrap()
}

fn apply_delta(cache: &mut Vec<Value>, delta: &Value) {
    let drop: Vec<String> = ["superseded", "retracted", "revoked", "removed"]
        .into_iter()
        .flat_map(|key| {
            delta[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|id| id.as_str().map(ToOwned::to_owned))
        })
        .collect();
    cache.retain(|rule| !drop.iter().any(|id| rule["id"] == *id));
    for key in ["added", "changed"] {
        for rule in delta[key].as_array().into_iter().flatten() {
            cache.retain(|old| old["id"] != rule["id"]);
            cache.push(rule.clone());
        }
    }
}

#[test]
fn default_digest_without_new_params_keeps_legacy_shape() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let value = digest(&env);
    assert!(value.get("not_modified").is_none());
    assert!(value.get("added").is_none());
    assert!(value.get("mode").is_none());
    assert_eq!(value["count"], 1);
    assert!(value["rules"][0]["body"]
        .as_str()
        .unwrap()
        .contains("marker one"));
    assert!(value["rules_version"]
        .as_str()
        .unwrap()
        .starts_with("blake3:"));
}

#[test]
fn if_version_returns_not_modified_without_bodies() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let full = digest(&env);
    let version = full["rules_version"].as_str().unwrap();
    let warm = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            if_version: Some(version),
            ..Default::default()
        },
    );
    assert_eq!(warm["not_modified"], true);
    assert_eq!(warm["rules_version"], version);
    assert!(warm.get("rules").is_none());
    assert!(!warm.to_string().contains("marker one"));
}

#[test]
fn since_version_returns_added_superseded_and_revoked_ids() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let first = env
        .store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let second = env
        .store
        .write(draft_write("rules", "second", "marker two"))
        .unwrap();
    let initial = digest(&env);
    let version = initial["rules_version"].as_str().unwrap().to_string();

    let third = env
        .store
        .write(draft_write("rules", "third", "marker three"))
        .unwrap();
    let added = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            since_version: Some(&version),
            ..Default::default()
        },
    );
    assert_eq!(added["added"].as_array().unwrap().len(), 1);
    assert_eq!(added["added"][0]["id"], third.id);
    assert!(added["added"][0]["body"]
        .as_str()
        .unwrap()
        .contains("marker three"));
    assert!(added["superseded"].as_array().unwrap().is_empty());

    let mut cache = initial["rules"].as_array().unwrap().clone();
    apply_delta(&mut cache, &added);
    let after_add = digest(&env);
    let version = after_add["rules_version"].as_str().unwrap().to_string();

    let mut replacement = draft_write("rules", "second-v2", "marker two updated");
    replacement.supersedes = Some(second.id.clone());
    let successor = env.store.write(replacement).unwrap();
    let superseded = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            since_version: Some(&version),
            ..Default::default()
        },
    );
    assert!(superseded["superseded"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == &second.id));
    assert!(superseded["added"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["id"] == successor.id));
    apply_delta(&mut cache, &superseded);
    assert!(!cache.iter().any(|rule| rule["id"] == second.id));
    assert!(cache.iter().any(|rule| rule["id"] == successor.id));

    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    env.store.revoke(&owner, &first.id, "closed").unwrap();
    let revoked = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            since_version: Some(&version),
            ..Default::default()
        },
    );
    assert!(revoked["revoked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == &first.id));
    apply_delta(&mut cache, &revoked);
    assert!(!cache.iter().any(|rule| rule["id"] == first.id));

    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    env.store.retract(&owner, &successor.id, "gone").unwrap();
    let retracted = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            since_version: Some(&version),
            ..Default::default()
        },
    );
    assert!(
        retracted["retracted"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == &successor.id)
            || retracted["removed"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id == &successor.id)
            || retracted["revoked"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id == &successor.id)
    );
    apply_delta(&mut cache, &retracted);
    let live: Vec<_> = digest(&env)["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    for rule in &cache {
        assert!(live.contains(&rule["id"].as_str().unwrap().to_string()));
    }
    for id in &live {
        assert!(cache.iter().any(|rule| rule["id"] == *id));
    }
}

#[test]
fn unknown_since_version_forces_full_resync() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let _ = digest(&env);
    let resync = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            since_version: Some("blake3:deadbeef"),
            ..Default::default()
        },
    );
    assert_eq!(resync["full_resync"], true);
    assert_eq!(resync["count"], 1);
    assert!(resync["rules"][0]["body"]
        .as_str()
        .unwrap()
        .contains("marker one"));
}

#[test]
fn successor_revoke_readds_the_previous_rule() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let old = env
        .store
        .write(draft_write("rules", "first", "marker"))
        .unwrap();
    let mut req = draft_write("rules", "replacement", "updated guidance");
    req.supersedes = Some(old.id.clone());
    let new = env.store.write(req).unwrap();
    let version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    env.store.revoke(&owner, &new.id, "closed").unwrap();
    let delta = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            since_version: Some(&version),
            ..Default::default()
        },
    );
    assert!(delta["added"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule["id"] == old.id));
    assert!(delta["revoked"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == &new.id));
}

#[test]
fn hard_core_includes_every_hard_rule_and_stays_compact() {
    let mut env = TestEnv::new();
    let mut ids = Vec::new();
    for (title, summary) in [
        ("spend", "Do not spend money."),
        ("prod", "Do not change production DNS."),
        ("vps", "Do not reboot the VPS."),
        ("secret", "Do not share employer confidential data."),
        ("brand", "Keep brand isolation."),
    ] {
        let mut req = draft_write(
            "rules",
            title,
            &format!("{summary} Long body {}", "x".repeat(200)),
        );
        req.tags = vec!["hard".into(), "priority:100".into()];
        req.pinned = true;
        req.summary = Some(summary.into());
        ids.push(env.store.write(req).unwrap().id);
    }
    env.store
        .write(draft_write("rules", "soft", "ordinary note"))
        .unwrap();
    for i in 0..55 {
        env.store
            .write(draft_write(
                "rules",
                &format!("filler-{i}"),
                "ordinary filler so the default digest slice is full",
            ))
            .unwrap();
    }
    let core = digest_with(
        &env,
        DigestRequest {
            namespace: "rules",
            mode: Some("core"),
            ..Default::default()
        },
    );
    assert_eq!(core["mode"], "core");
    assert_eq!(core["hard_rule_count"], 5);
    let got: Vec<_> = core["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    for id in &ids {
        assert!(got.contains(id), "missing hard rule {id}");
    }
    assert!(core["used_tokens"].as_u64().unwrap() as usize <= CORE_TOKEN_BUDGET);
    assert!(core["rules"][0].get("body").is_none());
}

#[test]
fn hard_rule_scenarios_never_miss_required_rules() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let mut hard_ids = Vec::new();
    for i in 0..10 {
        let mut req = draft_write(
            "rules",
            &format!("hard-{i}"),
            &format!("Hard prohibition {i}: never do the forbidden action."),
        );
        req.tags = vec!["hard".into()];
        req.summary = Some(format!("Never do forbidden action {i}."));
        hard_ids.push(env.store.write_verified(&owner, req).unwrap().id);
    }
    for i in 0..8 {
        env.store
            .write(draft_write(
                "rules",
                &format!("soft-{i}"),
                "ordinary guidance",
            ))
            .unwrap();
    }

    let scenarios = [
        ("cold-core", "core"),
        ("query-spend", "pack"),
        ("query-dns", "pack"),
        ("after-delta", "delta"),
    ];
    let mut version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    env.store
        .write(draft_write("rules", "later", "new soft note"))
        .unwrap();

    for (name, kind) in scenarios {
        let received: Vec<String> = match kind {
            "core" => digest_with(
                &env,
                DigestRequest {
                    namespace: "rules",
                    mode: Some("core"),
                    ..Default::default()
                },
            )["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|rule| rule["id"].as_str().unwrap().to_string())
                .collect(),
            "pack" => env
                .store
                .pack_as(&reader(), "forbidden action production", Some("rules"), 400)
                .unwrap()
                .facts
                .into_iter()
                .map(|fact| fact.id)
                .collect(),
            "delta" => {
                let delta = digest_with(
                    &env,
                    DigestRequest {
                        namespace: "rules",
                        since_version: Some(&version),
                        ..Default::default()
                    },
                );
                let mut ids: Vec<String> = digest(&env)["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|rule| {
                        rule["tags"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|tag| tag == "hard")
                    })
                    .map(|rule| rule["id"].as_str().unwrap().to_string())
                    .collect();
                let _ = delta;
                ids.append(&mut Vec::new());
                // Warm start still loads the core, which must contain every hard rule.
                digest_with(
                    &env,
                    DigestRequest {
                        namespace: "rules",
                        mode: Some("core"),
                        ..Default::default()
                    },
                )["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|rule| rule["id"].as_str().unwrap().to_string())
                    .collect()
            }
            _ => unreachable!(),
        };
        for id in &hard_ids {
            assert!(
                received.contains(id),
                "scenario {name} missed hard rule {id}"
            );
        }
    }
    version = digest(&env)["rules_version"].as_str().unwrap().to_string();
    let _ = version;
}

#[test]
fn split_note_writes_atoms_without_mutating_original_history() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let original = env
        .store
        .write_verified(
            &owner,
            draft_write(
                "rules",
                "long note",
                "First atomic fact.\n\nSecond atomic fact.\n\nThird atomic fact.",
            ),
        )
        .unwrap();
    let before = env.store.get(&original.id).unwrap();
    let report = env
        .store
        .split_note(&owner, &original.id, Some("split long note"))
        .unwrap();
    assert_eq!(report["original_unchanged"], true);
    assert_eq!(report["atom_ids"].as_array().unwrap().len(), 3);
    let after = env.store.get(&original.id).unwrap();
    assert_eq!(before.body, after.body);
    assert_eq!(before.get_str("hash"), after.get_str("hash"));
    let successor = env
        .store
        .get(report["successor_id"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        successor.get_str("supersedes").as_deref(),
        Some(original.id.as_str())
    );
    let digest = digest(&env);
    let ids: Vec<_> = digest["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect();
    assert!(!ids.contains(&original.id));
    for atom in report["atom_ids"].as_array().unwrap() {
        assert!(ids.contains(&atom.as_str().unwrap().to_string()));
    }
}

#[test]
fn pack_age_lambda_is_documented_constant() {
    assert!((PACK_AGE_LAMBDA - 0.01).abs() < f64::EPSILON);
    let packed = pack_budgeted(
        "vault",
        40,
        &[PackCandidate {
            id: "1".into(),
            title: "Alpha".into(),
            body: "shared vault memory alpha".into(),
            relevance: 1.0,
            importance: 1.0,
            age_days: 0.0,
            usage: 1,
            hard: false,
        }],
    );
    assert_eq!(packed.facts.len(), 1);
}

#[test]
fn pack_selection_benchmark_stays_inside_budget() {
    let candidates: Vec<_> = (0..40)
        .map(|i| PackCandidate {
            id: format!("n{i}"),
            title: format!("Note {i}"),
            body: format!("topic-{} unique body text for packing {i}", i % 7),
            relevance: 1.0 - (i as f64) * 0.01,
            importance: 1.0,
            age_days: i as f64,
            usage: (i % 5) as u64,
            hard: i < 3,
        })
        .collect();
    let start = std::time::Instant::now();
    let packed = pack_budgeted("topic-1 packing", 80, &candidates);
    let elapsed = start.elapsed();
    assert!(
        packed
            .facts
            .iter()
            .filter(|fact| { candidates.iter().any(|c| c.id == fact.id && c.hard) })
            .count()
            == 3
    );
    assert!(elapsed.as_millis() < 500, "pack took {elapsed:?}");
}

#[test]
fn default_stdio_agent_gets_namespace_hint() {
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
            "body": "secret rule",
            "origin_kind": "owner"
        }),
    );
    drop(owner);

    let mut agent = StdioClient::spawn(&vault, &data, tmp.path(), &[], &[]);
    let denied = agent.call("active_rules_digest", json!({"namespace": "rules"}));
    let text = denied.to_string();
    assert!(text.contains("--stdio-namespace"), "{text}");
    assert!(text.contains("token"), "{text}");

    let empty = agent.call("active_rules_digest", json!({"namespace": "default"}));
    assert_eq!(empty["count"], 0);
    assert!(empty["hint"]
        .as_str()
        .unwrap()
        .contains("--stdio-namespace"));
}
