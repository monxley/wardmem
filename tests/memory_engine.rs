mod common;

use std::collections::HashMap;
use std::fs;

use wardmem::engine::{activation, detect_kl_drift, pack_facts};
#[cfg(feature = "advanced")]
use wardmem::engine::{compact_budget_fits_cell, packed_amcp_bytes};
use wardmem::index::SearchQuery;
use wardmem::store::WriteRequest;
use wardmem::{namespace_index_path, Authority, BeliefState, MemoryPhase, OriginKind, TrustLevel};

use common::draft_write;

fn search(env: &common::TestEnv, query: &str, as_of: Option<&str>) -> Vec<wardmem::SearchHit> {
    env.store
        .search(&SearchQuery {
            query: query.to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: as_of.map(ToOwned::to_owned),
            limit: 10,
            ..Default::default()
        })
        .unwrap()
}

#[test]
fn writes_carry_bitemporal_clocks_and_blake3_dag_parents() {
    let mut env = common::TestEnv::new();
    let mut first = draft_write("team-a", "Clock", "first temporal fact");
    first.valid_from = Some("2026-01-01T00:00:00Z".to_string());
    let written = env.store.write(first).unwrap();
    let note = env.store.get(&written.id).unwrap();
    assert!(note.get_str("recorded_at").is_some());
    assert!(note.get_str("dag_hash").unwrap().starts_with("blake3:"));
    assert_eq!(
        note.get_str("valid_from").as_deref(),
        Some("2026-01-01T00:00:00Z")
    );

    let mut second = draft_write("team-a", "Clock", "second temporal fact");
    second.supersedes = Some(written.id.clone());
    second.expected_hash = Some(written.hash.clone());
    second.valid_from = Some("2026-06-01T00:00:00Z".to_string());
    let next = env.store.write(second).unwrap();
    let child = env.store.get(&next.id).unwrap();
    let parents = child.get_list("parent_hashes");
    assert!(
        parents.iter().any(|hash| hash == &written.hash),
        "child DAG parents should include the previous content hash: {parents:?}"
    );
}

#[test]
fn as_of_search_get_and_history_do_not_mutate_historical_files() {
    let mut env = common::TestEnv::new();
    let mut first = draft_write("team-a", "Window", "historical orchard claim");
    first.valid_from = Some("2026-01-01T00:00:00Z".to_string());
    let old = env.store.write(first).unwrap();
    let old_path = env.vault.join(&old.path);
    let old_bytes = fs::read(&old_path).unwrap();

    let mut second = draft_write("team-a", "Window", "current orchard claim");
    second.supersedes = Some(old.id.clone());
    second.expected_hash = Some(old.hash.clone());
    second.valid_from = Some("2026-06-01T00:00:00Z".to_string());
    env.store.write(second).unwrap();

    assert_eq!(fs::read(&old_path).unwrap(), old_bytes);

    let historical = search(&env, "orchard", Some("2026-03-01T00:00:00Z"));
    assert!(historical.iter().any(|hit| hit.id == old.id));

    let owner = wardmem::acl::Principal::local_owner();
    let got = env
        .store
        .get_as_of(&owner, &old.id, Some("2026-03-01T00:00:00Z"))
        .unwrap();
    assert_eq!(got.id().as_deref(), Some(old.id.as_str()));
    assert!(env
        .store
        .get_as_of(&owner, &old.id, Some("2026-07-01T00:00:00Z"))
        .is_err());

    let history = env
        .store
        .history_as_of(
            &owner,
            None,
            Some("team-a"),
            None,
            50,
            Some("2099-01-01T00:00:00Z"),
        )
        .unwrap();
    assert!(!history.is_empty());
}

#[test]
fn equal_authority_disagreement_marks_conflict_without_overwrite() {
    let mut env = common::TestEnv::new();
    let mut first = draft_write("team-a", "Color", "blue");
    first.entity = Some("widget".to_string());
    first.attribute = Some("color".to_string());
    first.authority = Some(Authority::SingleAgent);
    let a = env.store.write(first).unwrap();

    let mut second = draft_write("team-a", "Color", "green");
    second.entity = Some("widget".to_string());
    second.attribute = Some("color".to_string());
    second.authority = Some(Authority::SingleAgent);
    let b = env.store.write(second.clone()).unwrap();
    assert_eq!(b.belief_state, "CONFLICT");
    let retry = env.store.write(second).unwrap();
    assert!(retry.idempotent);
    assert_eq!(retry.id, b.id);
    assert_eq!(env.store.indexed_notes().unwrap().len(), 2);

    let note_a = env.store.get(&a.id).unwrap();
    let note_b = env.store.get(&b.id).unwrap();
    assert!(note_a.body.contains("blue"));
    assert!(note_b.body.contains("green"));
    let indexed_a = env.store.index_path();
    let _ = indexed_a;
    let conflicts = env.store.conflicts().unwrap();
    assert!(
        conflicts.iter().any(|(_, state)| state == "CONFLICT"),
        "expected CONFLICT, got {conflicts:?}"
    );
    let owner = wardmem::acl::Principal::local_owner();
    let report = env.store.verify_as(&owner, Some("team-a")).unwrap();
    assert!(report.ok);
    assert!(!env.store.conflicts().unwrap().is_empty());
}

#[test]
fn higher_authority_revises_lower_authority() {
    let mut env = common::TestEnv::new();
    let mut first = draft_write("team-a", "Plan", "ship friday");
    first.entity = Some("release".to_string());
    first.attribute = Some("plan".to_string());
    first.authority = Some(Authority::SingleAgent);
    let low = env.store.write(first).unwrap();

    let mut second = draft_write("team-a", "Plan", "ship monday");
    second.entity = Some("release".to_string());
    second.attribute = Some("plan".to_string());
    second.authority = Some(Authority::UserVerified);
    env.store.write(second).unwrap();

    let indexed = env
        .store
        .search(&SearchQuery {
            query: "monday".to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(indexed.iter().any(|hit| hit.title == "Plan"));
    let old = env
        .store
        .indexed_as(&wardmem::acl::Principal::local_owner(), &low.id)
        .unwrap();
    assert!(old.valid_to.is_some());
}

#[test]
fn retract_tombstones_transitive_derived_descendants() {
    let mut env = common::TestEnv::new();
    let mut root = draft_write("team-a", "Source", "untrusted web claim tokenxyz");
    root.origin_kind = OriginKind::Web;
    root.taint = Some(true);
    let root = env.store.write(root).unwrap();

    let mut child = draft_write("team-a", "Derived", "derived from web tokenxyz");
    child.derived_from = vec![root.id.clone()];
    let child = env.store.write(child).unwrap();

    let mut grand = draft_write("team-a", "Grand", "second hop tokenxyz");
    grand.derived_from = vec![child.id.clone()];
    let grand = env.store.write(grand).unwrap();

    let owner = wardmem::acl::Principal::local_owner();
    let report = env
        .store
        .retract(&owner, &root.id, "poisoned source")
        .unwrap();
    assert!(report.retracted.contains(&root.id));
    assert!(report.retracted.contains(&child.id));
    assert!(report.retracted.contains(&grand.id));

    let hits = env
        .store
        .search(&SearchQuery {
            query: "tokenxyz".to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::Quarantined,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(
        hits.is_empty(),
        "retracted facts must leave current search: {hits:?}"
    );
}

#[test]
fn hybrid_search_and_pack_respect_budget_and_amcp_cell() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write(
            "team-a",
            "Hybrid",
            "hybrid retrieval vault token for packing",
        ))
        .unwrap();
    env.store
        .write(draft_write(
            "team-a",
            "Hybrid copy",
            "hybrid retrieval vault token for packing again",
        ))
        .unwrap();
    let hits = search(&env, "hybrid", None);
    assert!(!hits.is_empty());

    let owner = wardmem::acl::Principal::local_owner();
    let packed = env
        .store
        .pack_as(&owner, "hybrid", Some("team-a"), 32)
        .unwrap();
    assert!(packed.used_tokens <= 32);
    assert!(!packed.facts.is_empty());
    #[cfg(feature = "advanced")]
    {
        assert_eq!(packed_amcp_bytes(&packed).unwrap(), 4096);
        assert!(compact_budget_fits_cell(&packed));
    }

    let ns_path = namespace_index_path(&env.data, "team-a");
    assert!(ns_path.exists(), "per-namespace index missing: {ns_path:?}");
    assert!(env.data.join("ns/team-a/index.sqlite").exists());
}

#[test]
fn pinned_activation_does_not_decay_like_episodic_facts() {
    let now = 2_000_000.0;
    let pinned = activation(&[now - 50_000.0], now, MemoryPhase::Pinned);
    let episodic = activation(&[now - 50_000.0], now, MemoryPhase::Episodic);
    assert!(pinned > episodic);

    let mut env = common::TestEnv::new();
    let mut pinned_req = draft_write("team-a", "Rule", "always use loopback bind");
    pinned_req.pinned = true;
    pinned_req.phase = Some(MemoryPhase::Pinned);
    let pinned_note = env.store.write(pinned_req).unwrap();
    let episodic_note = env
        .store
        .write(draft_write("team-a", "Episode", "temporary scratch fact"))
        .unwrap();
    let pinned_act = env.store.note_activation(&pinned_note.id).unwrap();
    let episodic_act = env.store.note_activation(&episodic_note.id).unwrap();
    assert!(pinned_act.is_finite());
    assert!(episodic_act.is_finite());
}

#[test]
fn consolidate_keeps_audit_history_and_kl_drift_flags_shift() {
    let mut env = common::TestEnv::new();
    for i in 0..3 {
        env.store
            .write(draft_write(
                "team-a",
                "Standup",
                &format!("daily standup notes about vault memory {i}"),
            ))
            .unwrap();
    }
    let before = env
        .store
        .history_as(
            &wardmem::acl::Principal::local_owner(),
            Some("team-a"),
            None,
            200,
        )
        .unwrap();
    let (report, _) = env.store.consolidate(Some("team-a"), false).unwrap();
    assert!(report.retained_audit);
    let after = env
        .store
        .history_as(
            &wardmem::acl::Principal::local_owner(),
            Some("team-a"),
            None,
            200,
        )
        .unwrap();
    assert!(after.len() >= before.len());

    let mut baseline = HashMap::new();
    baseline.insert("agent".to_string(), 30);
    let mut recent = HashMap::new();
    recent.insert("web".to_string(), 15);
    let drift = detect_kl_drift("team-a", &recent, &baseline, 0.3);
    assert!(drift.flagged);

    let packed = pack_facts(
        "vault",
        20,
        &[("id".into(), "T".into(), "vault".into(), 1.0)],
    );
    assert!(packed.used_tokens <= 20);
    let _ = BeliefState::Conflict;
}

#[test]
fn namespace_indexes_are_filesystem_isolated() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("alpha", "A", "alpha isolation token"))
        .unwrap();
    env.store
        .write(draft_write("beta", "B", "beta isolation token"))
        .unwrap();
    let alpha = fs::read(namespace_index_path(&env.data, "alpha")).unwrap();
    let beta_path = namespace_index_path(&env.data, "beta");
    assert!(beta_path.exists());
    assert_ne!(namespace_index_path(&env.data, "alpha"), beta_path);
    let _ = alpha;
    let hits = env
        .store
        .search(&SearchQuery {
            query: "isolation".to_string(),
            namespace: Some("alpha".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(hits.iter().all(|hit| hit.namespace == "alpha"));
}

#[test]
fn write_request_accepts_engine_fields() {
    let mut req = WriteRequest::new("team-a", "T", "body");
    req.entity = Some("e".into());
    req.attribute = Some("a".into());
    req.derived_from = vec!["parent".into()];
    assert_eq!(req.entity.as_deref(), Some("e"));
}
