mod common;

use wardmem::index::{remove_db_files, SearchQuery};
use wardmem::TrustLevel;

use common::draft_write;

#[test]
fn deleting_sqlite_and_reindex_yields_identical_search_results() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write(
            "borisoff",
            "Memory note",
            "shared vault memory for agents",
        ))
        .unwrap();
    env.store
        .write(draft_write(
            "borisoff",
            "Other note",
            "shared vault index rebuild",
        ))
        .unwrap();

    let query = SearchQuery {
        query: "vault".to_string(),
        namespace: Some("borisoff".to_string()),
        min_trust: TrustLevel::AgentDraft,
        include_quarantined: false,
        as_of: None,
        limit: 10,
    };
    let before = env.store.search(&query).unwrap();
    assert!(!before.is_empty());

    let index_path = env.store.index_path().to_path_buf();
    drop(env.store);
    remove_db_files(&index_path).unwrap();

    let mut store = wardmem::MemoryStore::open(wardmem::StoreConfig {
        vault_root: env.vault.clone(),
        data_dir: env.data.clone(),
    })
    .unwrap();
    store.reindex().unwrap();
    let after = store.search(&query).unwrap();

    let before_ids: Vec<_> = before.iter().map(|h| h.id.clone()).collect();
    let after_ids: Vec<_> = after.iter().map(|h| h.id.clone()).collect();
    assert_eq!(before_ids, after_ids);
    let before_titles: Vec<_> = before.iter().map(|h| h.title.clone()).collect();
    let after_titles: Vec<_> = after.iter().map(|h| h.title.clone()).collect();
    assert_eq!(before_titles, after_titles);
}
