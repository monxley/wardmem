mod common;
use common::{draft_write, TestEnv};
use serde_json::Value;
use wardmem::{index::Index, Capability, Error, OriginKind, Principal, SearchQuery, TrustLevel};

fn reader() -> Principal {
    Principal {
        role: wardmem::Role::Orchestrator,
        client_id: "reader".into(),
        namespaces: vec!["rules".into(), "notes".into(), "rules".into()],
        capabilities: vec![
            Capability::Read,
            Capability::Propose,
            Capability::WriteVerified,
        ],
    }
}

fn query() -> SearchQuery {
    SearchQuery {
        query: "marker".into(),
        namespace: Some("rules".into()),
        ..Default::default()
    }
}

fn digest(env: &TestEnv) -> Value {
    env.store
        .active_rules_digest(&reader(), "rules", None, None)
        .unwrap()
}

#[test]
fn digest_hashes_only_the_ordered_visible_slice() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let mut req = draft_write("rules", "first", "marker one");
    req.pinned = true;
    req.tags = vec!["priority:-2".into()];
    let first = env.store.write_verified(&owner, req).unwrap();
    let initial = digest(&env);
    let mut req = draft_write("rules", "second", "marker two");
    req.tags = vec!["priority:10".into()];
    let second = env.store.write(req).unwrap();
    let third = env
        .store
        .write(draft_write("rules", "third", "marker three"))
        .unwrap();
    let full = digest(&env);
    assert_eq!(full["count"], 3);
    assert_eq!(full["rules"][0]["id"], first.id);
    assert_eq!(full["rules"][1]["id"], second.id);
    assert_eq!(full["rules"][2]["id"], third.id);
    assert_ne!(initial["rules_version"], full["rules_version"]);
    let mut hasher = blake3::Hasher::new_derive_key("wardmem.active_rules_digest.v1");
    for field in ["rules", "agent_draft", "50", "full"] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    for rule in full["rules"].as_array().unwrap() {
        for key in [
            "namespace",
            "id",
            "hash",
            "priority",
            "recorded_at",
            "trust_level",
        ] {
            let value = &rule[key];
            let field = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            hasher.update(&(field.len() as u64).to_le_bytes());
            hasher.update(field.as_bytes());
        }
        let pinned = if rule["pinned"].as_bool().unwrap_or(false) {
            "1"
        } else {
            "0"
        };
        hasher.update(&(pinned.len() as u64).to_le_bytes());
        hasher.update(pinned.as_bytes());
    }
    assert_eq!(
        full["rules_version"],
        format!("blake3:{}", hasher.finalize().to_hex())
    );
    let limited = env
        .store
        .active_rules_digest(&reader(), "rules", None, Some(0))
        .unwrap();
    assert_eq!(limited["total_active"], 3);
    assert_eq!(limited["count"], 1);
    assert_ne!(limited["rules_version"], initial["rules_version"]);
    let verified = env
        .store
        .active_rules_digest(&reader(), "rules", Some("verified"), None)
        .unwrap();
    assert_eq!(verified["count"], 1);
    assert_eq!(verified["rules"][0]["id"], first.id);
    assert_ne!(verified["rules_version"], initial["rules_version"]);
    env.store
        .write(draft_write("team-b", "foreign", "marker four"))
        .unwrap();
    let mut req = draft_write("rules", "held", "marker five");
    req.origin_kind = OriginKind::Web;
    env.store.write(req).unwrap();
    assert_eq!(digest(&env), full);
    env.store.revoke(&owner, &second.id, "closed").unwrap();
    assert_eq!(digest(&env)["count"], 2);
    env.store.reindex().unwrap();
    assert_eq!(digest(&env)["count"], 2);
}

#[test]
fn successor_visibility_depends_on_trust_not_the_search_terms() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let old = env
        .store
        .write_verified(&owner, draft_write("rules", "first", "marker"))
        .unwrap();
    let mut req = draft_write("rules", "replacement", "updated guidance");
    req.supersedes = Some(old.id.clone());
    let new = env.store.write(req).unwrap();
    for _ in 0..2 {
        let index = Index::open(env.store.index_path()).unwrap();
        for (include, min_trust, visible) in [
            (None, TrustLevel::AgentDraft, false),
            (Some(true), TrustLevel::AgentDraft, true),
            (Some(false), TrustLevel::Verified, true),
        ] {
            let q = SearchQuery {
                include_superseded: include,
                min_trust,
                ..query()
            };
            for hits in [index.search(&q).unwrap(), env.store.search(&q).unwrap()] {
                assert_eq!(hits.iter().any(|hit| hit.id == old.id), visible);
            }
        }
        assert_eq!(digest(&env)["rules"][0]["id"], new.id);
        assert_eq!(
            env.store
                .active_rules_digest(&reader(), "rules", Some("verified"), None)
                .unwrap()["rules"][0]["id"],
            old.id
        );
        drop(index);
        env.store.reindex().unwrap();
    }
    let before = digest(&env);
    let conn = rusqlite::Connection::open(env.store.index_path()).unwrap();
    conn.execute("UPDATE notes SET hash='changed' WHERE id=?1", [&old.id])
        .unwrap();
    assert_eq!(digest(&env), before);
    env.store.revoke(&owner, &new.id, "closed").unwrap();
    assert_eq!(digest(&env)["rules"][0]["id"], old.id);
}

#[test]
fn inactive_or_foreign_successors_cannot_hide_a_rule() {
    let mut env = TestEnv::new();
    let old = env
        .store
        .write(draft_write("rules", "first", "marker"))
        .unwrap();
    env.store.reindex().unwrap();
    let initial = digest(&env);
    for (i, state) in [
        "PROPOSED",
        "RETRACTED",
        "QUARANTINED",
        "CONFLICT",
        "CONSOLIDATED",
        "ACTIVE",
        "ACTIVE",
    ]
    .iter()
    .enumerate()
    {
        let ns = if i == 5 { "team-b" } else { "rules" };
        let trust = if i == 6 { "quarantined" } else { "verified" };
        std::fs::write(env.vault.join(format!("case-{i}.md")),format!("---\nid: case-{i}\nnamespace: {ns}\ntitle: replacement\ntrust_level: {trust}\nbelief_state: {state}\nsupersedes: {}\nvalid_from: 2020-01-01\n---\nupdated\n",old.id)).unwrap();
    }
    env.store.reindex().unwrap();
    assert_eq!(digest(&env), initial);
    assert!(env
        .store
        .search(&query())
        .unwrap()
        .iter()
        .any(|hit| hit.id == old.id));
}

#[test]
fn pagination_never_advances_to_hidden_activity() {
    let mut env = TestEnv::new();
    for (i, ns) in ["rules", "team-b", "notes", "team-b"].iter().enumerate() {
        env.store
            .write(draft_write(ns, &format!("note {i}"), "marker"))
            .unwrap();
    }
    let page = |cursor: Option<&str>, ns| {
        env.store
            .changes_since(&reader(), cursor, ns, Some(0))
            .unwrap()
    };
    let first = page(None, None);
    assert_eq!(first["changes"].as_array().unwrap().len(), 1);
    let first_cursor = first["next_cursor"].as_str().unwrap().to_string();
    assert!(first_cursor.parse::<u64>().is_err());
    assert_eq!(first["has_more"], true);
    let last = page(Some(&first_cursor), None);
    assert!(!last["changes"][0]["id"].as_str().unwrap().is_empty());
    let last_cursor = last["next_cursor"].as_str().unwrap().to_string();
    assert_eq!(last["has_more"], false);
    assert_eq!(page(Some(&last_cursor), None)["next_cursor"], last_cursor);
    assert_eq!(
        page(Some(&first_cursor), Some("rules"))["changes"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(page(Some("ffff"), None)["full_resync_required"], true);
    let all = env
        .store
        .changes_since(&reader(), None, None, None)
        .unwrap();
    assert!(all["changes"][0].get("seq").is_none());
    assert_eq!(all["changes"].as_array().unwrap().len(), 2);
    assert!(!all.to_string().contains("team-b"));
}

#[test]
fn policy_errors_are_personalized_before_storage_access() {
    let mut env = TestEnv::new();
    let p = reader();
    let foreign = env
        .store
        .write(draft_write("team-b", "foreign", "marker"))
        .unwrap();
    assert_eq!(
        env.store.get_as(&p, &foreign.id).unwrap_err().to_string(),
        "unauthorized"
    );
    let mut policy = env.store.policy().clone();
    policy.allowed_origin_kinds.insert(
        p.client_id.clone(),
        vec![OriginKind::Agent, OriginKind::Agent],
    );
    env.store.set_policy(policy).unwrap();
    std::fs::write(env.store.audit_path(), "invalid").unwrap();
    rusqlite::Connection::open(env.store.index_path())
        .unwrap()
        .execute("DROP TABLE notes", [])
        .unwrap();
    let denied = |ns: &str| {
        env.store
            .active_rules_digest(&p, ns, None, None)
            .unwrap_err()
            .to_string()
    };
    let expected = denied("team-b");
    assert!(expected.contains(r#"allowed_namespaces=["notes", "rules"]"#));
    assert!(expected.contains(r#"allowed_origin_kinds=["agent"]"#));
    assert_eq!(expected, denied("missing"));
    for ns in ["team-b", "missing"] {
        assert_eq!(
            env.store
                .changes_since(&p, None, Some(ns), None)
                .unwrap_err()
                .to_string(),
            expected
        );
        assert_eq!(
            env.store
                .search_as(
                    &p,
                    SearchQuery {
                        namespace: Some(ns.into()),
                        ..query()
                    }
                )
                .unwrap_err()
                .to_string(),
            expected
        );
        assert_eq!(
            env.store
                .propose(&p, draft_write(ns, "test", "marker"))
                .unwrap_err()
                .to_string(),
            expected
        );
        assert_eq!(
            env.store
                .write_verified(&p, draft_write(ns, "test", "marker"))
                .unwrap_err()
                .to_string(),
            expected
        );
    }
    let mut req = draft_write("rules", "test", "marker");
    req.origin_kind = OriginKind::Owner;
    let err = env.store.propose(&p, req).unwrap_err().to_string();
    assert!(
        err.contains("origin_kind denied") && err.contains(r#"allowed_origin_kinds=["agent"]"#)
    );
    let blocked = Principal {
        capabilities: vec![],
        ..p
    };
    assert!(matches!(
        env.store.changes_since(&blocked, None, None, None),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        env.store.active_rules_digest(&blocked, "rules", None, None),
        Err(Error::Unauthorized)
    ));
}

#[test]
fn legacy_index_migrates_idempotently_without_losing_rows() {
    let env = TestEnv::new();
    let path = env.data.join("legacy.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE notes(id TEXT PRIMARY KEY, namespace TEXT, path TEXT, title TEXT, body TEXT, tags TEXT, trust_level TEXT, origin_kind TEXT, source_agent TEXT, source_ref TEXT, hash TEXT, supersedes TEXT, valid_from TEXT, valid_to TEXT, revision INTEGER);
    INSERT INTO notes VALUES('old','rules','old.md','old','marker','','agent_draft','agent',NULL,NULL,'hash',NULL,NULL,NULL,1);").unwrap();
    drop(conn);
    for _ in 0..2 {
        let old = Index::open(&path).unwrap().get("old").unwrap().unwrap();
        assert_eq!(
            (old.author, old.purpose, old.local_time),
            (None, None, None)
        );
    }
}

#[test]
fn attribution_roundtrips_and_never_replaces_the_authenticated_client() {
    let mut env = TestEnv::new();
    let mut req = draft_write("rules", "policy", "marker");
    req.author = Some("alice: # ---".into());
    req.purpose = Some(r"literal %_\: [notes]".into());
    req.local_time = Some("2026-01-02T03:04:05".into());
    let p = reader();
    let written = env.store.propose(&p, req.clone()).unwrap();
    let audit = env
        .store
        .history_as_filtered(&p, Some(&written.id), None, None, 5)
        .unwrap();
    assert_eq!(audit[0].client_id, p.client_id);
    env.store.reindex().unwrap();
    let loaded = env.store.get_as(&p, &written.id).unwrap();
    assert_eq!(loaded.get_str("author"), req.author);
    assert_eq!(loaded.get_str("purpose"), req.purpose);
    assert_eq!(loaded.get_str("local_time"), req.local_time);
    let mut q = SearchQuery {
        author: req.author.clone(),
        purpose: Some(r"%_\".into()),
        ..query()
    };
    let hits = env.store.search(&q).unwrap();
    assert_eq!(hits[0].author, req.author);
    assert_eq!(hits[0].purpose, req.purpose);
    assert_eq!(hits[0].local_time, req.local_time);
    q.purpose = Some("%x".into());
    assert!(env.store.search(&q).unwrap().is_empty());
    q.author = Some("bob".into());
    q.purpose = None;
    assert!(env.store.search(&q).unwrap().is_empty());
    for text in ["\n---", "\0", "\r", "\u{1}"] {
        q.author = Some(text.into());
        assert!(env.store.search(&q).is_err());
        req.author = Some(text.into());
        assert!(env.store.propose(&p, req.clone()).is_err());
    }
    assert!(env
        .store
        .search(&SearchQuery {
            purpose: Some("x".repeat(257)),
            ..query()
        })
        .is_err());
}

#[test]
fn large_pages_have_a_hard_upper_bound() {
    let mut env = TestEnv::new();
    let mut policy = env.store.policy().clone();
    policy.rate_limit_per_minute = 0;
    env.store.set_policy(policy).unwrap();
    let mut previous = None;
    for i in 0..201 {
        let mut req = draft_write("rules", &format!("rule {i}"), "marker");
        req.supersedes = previous;
        previous = Some(env.store.write(req).unwrap().id);
    }
    let page = env
        .store
        .changes_since(&reader(), None, None, Some(usize::MAX))
        .unwrap();
    assert_eq!(page["changes"].as_array().unwrap().len(), 200);
    assert!(page["next_cursor"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .is_err());
    assert_eq!(page["has_more"], true);
    let conn = rusqlite::Connection::open(env.store.index_path()).unwrap();
    conn.execute("UPDATE notes SET supersedes=NULL", [])
        .unwrap();
    let rules = env
        .store
        .active_rules_digest(&reader(), "rules", None, Some(usize::MAX))
        .unwrap();
    assert_eq!(rules["total_active"], 201);
    assert_eq!(rules["count"], 200);
    assert_eq!(digest(&env)["count"], 50);
}
