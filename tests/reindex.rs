mod common;

use std::fs;
use std::path::Path;

use wardmem::index::{remove_db_files, SearchQuery};
use wardmem::store::{MemoryStore, StoreConfig};
use wardmem::TrustLevel;

use common::draft_write;

#[test]
fn deleting_sqlite_and_reindex_yields_identical_search_results() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write(
            "team-a",
            "Memory note",
            "shared vault memory for agents",
        ))
        .unwrap();
    env.store
        .write(draft_write(
            "team-a",
            "Other note",
            "shared vault index rebuild",
        ))
        .unwrap();

    let query = SearchQuery {
        query: "vault".to_string(),
        namespace: Some("team-a".to_string()),
        min_trust: TrustLevel::AgentDraft,
        include_quarantined: false,
        as_of: None,
        limit: 10,
        ..Default::default()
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

#[test]
fn reindex_does_not_close_valid_to_across_namespaces() {
    let tmp = tempfile::TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    write_note_file(
        &vault,
        DiskNote {
            namespace: "ns-b",
            filename: "foreign.md",
            id: "note-b",
            title: "Foreign",
            body: "foreignkeep window token",
            supersedes: None,
            valid_from: "2026-01-01T00:00:00Z",
        },
    );
    write_note_file(
        &vault,
        DiskNote {
            namespace: "ns-a",
            filename: "attacker.md",
            id: "note-a",
            title: "Attacker",
            body: "cross namespace supersede attempt",
            supersedes: Some("note-b"),
            valid_from: "2026-06-01T00:00:00Z",
        },
    );

    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir: data,
    })
    .unwrap();
    store.reindex().unwrap();

    let hits = store
        .search(&SearchQuery {
            query: "foreignkeep".to_string(),
            namespace: Some("ns-b".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: Some("2026-07-01T00:00:00Z".to_string()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "note-b");
    assert!(
        hits[0].valid_to.is_none(),
        "cross-namespace supersedes closed valid_to: {:?}",
        hits[0].valid_to
    );

    let report = store.verify().unwrap();
    assert!(
        !report.ok,
        "verify should fail for unaudited or mismatched notes"
    );
    let reason = report.failure.expect("mismatch diagnostic").reason;
    assert!(
        reason.contains("cross-namespace supersedes")
            || reason.contains("injected markdown")
            || reason.contains("no audit"),
        "missing mismatch warning: {reason}"
    );
}

#[test]
fn reindex_closes_valid_to_for_same_namespace_supersedes() {
    let tmp = tempfile::TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    write_note_file(
        &vault,
        DiskNote {
            namespace: "ns-a",
            filename: "old.md",
            id: "note-old",
            title: "Window",
            body: "samewindow old claim",
            supersedes: None,
            valid_from: "2026-01-01T00:00:00Z",
        },
    );
    write_note_file(
        &vault,
        DiskNote {
            namespace: "ns-a",
            filename: "new.md",
            id: "note-new",
            title: "Window",
            body: "samewindow new claim",
            supersedes: Some("note-old"),
            valid_from: "2026-06-01T00:00:00Z",
        },
    );

    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir: data,
    })
    .unwrap();
    store.reindex().unwrap();

    let current = store
        .search(&SearchQuery {
            query: "samewindow".to_string(),
            namespace: Some("ns-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: Some("2026-07-01T00:00:00Z".to_string()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    let current_ids: Vec<_> = current.iter().map(|hit| hit.id.as_str()).collect();
    assert!(current_ids.contains(&"note-new"));
    assert!(!current_ids.contains(&"note-old"));

    let historical = store
        .search(&SearchQuery {
            query: "samewindow".to_string(),
            namespace: Some("ns-a".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: Some("2026-03-01T00:00:00Z".to_string()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(historical.len(), 1);
    assert_eq!(historical[0].id, "note-old");
    assert_eq!(
        historical[0].valid_to.as_deref(),
        Some("2026-06-01T00:00:00Z")
    );

    let report = store.verify().unwrap();
    assert!(
        !report.ok,
        "unaudited markdown must fail verify after filesystem reconciliation: {report:?}"
    );
}

struct DiskNote<'a> {
    namespace: &'a str,
    filename: &'a str,
    id: &'a str,
    title: &'a str,
    body: &'a str,
    supersedes: Option<&'a str>,
    valid_from: &'a str,
}

fn write_note_file(vault: &Path, note: DiskNote<'_>) {
    let supersedes_yaml = match note.supersedes {
        Some(prev) => prev.to_string(),
        None => "null".to_string(),
    };
    let DiskNote {
        namespace,
        filename,
        id,
        title,
        body,
        valid_from,
        ..
    } = note;
    let text = format!(
        "---\nid: {id}\nnamespace: {namespace}\ntitle: {title}\ntrust_level: agent_draft\norigin_kind: agent\nsupersedes: {supersedes_yaml}\nvalid_from: {valid_from}\nvalid_to: null\nrevision: 1\n---\n# {title}\n\n{body}\n"
    );
    fs::create_dir_all(vault.join(namespace)).unwrap();
    fs::write(vault.join(namespace).join(filename), text).unwrap();
}
