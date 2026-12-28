mod common;

use wardmem::index::SearchQuery;
use wardmem::store::WriteRequest;
use wardmem::{OriginKind, TrustLevel};

use common::draft_write;

#[test]
fn quarantined_notes_are_hidden_unless_explicitly_requested() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("team-a", "Trusted", "visible pineapple token"))
        .unwrap();

    let mut quarantined = WriteRequest::new("team-a", "Untrusted", "hidden pineapple token");
    quarantined.origin_kind = OriginKind::Web;
    quarantined.source_ref = Some("https://example.invalid/page".to_string());
    let hidden = env.store.write(quarantined).unwrap();
    assert_eq!(hidden.trust_level, TrustLevel::Quarantined);

    let default_hits = env
        .store
        .search(&SearchQuery {
            query: "pineapple".to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(default_hits.len(), 1);
    assert_ne!(default_hits[0].id, hidden.id);

    let included = env
        .store
        .search(&SearchQuery {
            query: "pineapple".to_string(),
            namespace: Some("team-a".to_string()),
            min_trust: TrustLevel::Quarantined,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(included.len(), 2);
}

#[test]
fn namespace_filter_isolates_results() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("alpha", "A", "shared kiwi token"))
        .unwrap();
    env.store
        .write(draft_write("beta", "B", "shared kiwi token"))
        .unwrap();

    let hits = env
        .store
        .search(&SearchQuery {
            query: "kiwi".to_string(),
            namespace: Some("alpha".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].namespace, "alpha");
}
