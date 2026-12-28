mod common;

use std::fs;

use wardmem::index::SearchQuery;
use wardmem::store::WriteRequest;
use wardmem::{Error, OriginKind, TrustLevel};

use common::draft_write;

#[test]
fn stale_expected_hash_is_rejected() {
    let mut env = common::TestEnv::new();
    let first = env
        .store
        .write(draft_write("team-a", "Decision", "version one"))
        .unwrap();

    let mut req = draft_write("team-a", "Decision", "version two");
    req.supersedes = Some(first.id.clone());
    req.expected_hash = Some("blake3:deadbeef".to_string());
    let err = env.store.write(req).unwrap_err();
    match err {
        Error::StaleHash { id, .. } => assert_eq!(id, first.id),
        other => panic!("expected stale hash, got {other}"),
    }
}

#[test]
fn supersedes_sets_valid_to_in_index_and_keeps_old_file() {
    let mut env = common::TestEnv::new();
    let mut first_req = draft_write("team-a", "Decision", "historical claim alpha");
    first_req.valid_from = Some("2026-01-01T00:00:00Z".to_string());
    let first = env.store.write(first_req).unwrap();
    let old_path = env.vault.join(&first.path);
    let old_bytes = fs::read(&old_path).unwrap();

    let mut second_req = draft_write("team-a", "Decision", "current claim beta");
    second_req.supersedes = Some(first.id.clone());
    second_req.expected_hash = Some(first.hash.clone());
    second_req.valid_from = Some("2026-06-01T00:00:00Z".to_string());
    let second = env.store.write(second_req).unwrap();

    assert_eq!(fs::read(&old_path).unwrap(), old_bytes);
    assert!(env.vault.join(&second.path).exists());
    assert_ne!(first.path, second.path);

    let current = env
        .store
        .search(&SearchQuery {
            query: "claim".to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: Some("2026-07-01T00:00:00Z".to_string()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    let current_ids: Vec<_> = current.iter().map(|h| h.id.as_str()).collect();
    assert!(current_ids.contains(&second.id.as_str()));
    assert!(!current_ids.contains(&first.id.as_str()));

    let historical = env
        .store
        .search(&SearchQuery {
            query: "claim".to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: Some("2026-03-01T00:00:00Z".to_string()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    let historical_ids: Vec<_> = historical.iter().map(|h| h.id.as_str()).collect();
    assert!(historical_ids.contains(&first.id.as_str()));
    assert!(!historical_ids.contains(&second.id.as_str()));
}

#[test]
fn as_of_returns_historical_version_after_reindex() {
    let mut env = common::TestEnv::new();
    let mut first_req = draft_write("team-a", "Window", "old window text");
    first_req.valid_from = Some("2026-01-01T00:00:00Z".to_string());
    let first = env.store.write(first_req).unwrap();

    let mut second = WriteRequest::new("team-a", "Window", "new window text");
    second.origin_kind = OriginKind::Agent;
    second.trust_level = Some(TrustLevel::AgentDraft);
    second.supersedes = Some(first.id.clone());
    second.expected_hash = Some(first.hash.clone());
    second.valid_from = Some("2026-06-01T00:00:00Z".to_string());
    env.store.write(second).unwrap();

    env.store.reindex().unwrap();
    let historical = env
        .store
        .search(&SearchQuery {
            query: "window".to_string(),
            namespace: None,
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: Some("2026-02-01T00:00:00Z".to_string()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(historical.len(), 1);
    assert_eq!(historical[0].id, first.id);
}
