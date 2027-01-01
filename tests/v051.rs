mod common;

#[cfg(all(feature = "sync", feature = "advanced"))]
use std::net::TcpListener;
use std::path::Path;
#[cfg(all(feature = "sync", feature = "advanced"))]
use std::time::Duration;

use tempfile::TempDir;
use wardmem::acl::Principal;
use wardmem::index::SearchQuery;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
#[cfg(feature = "sync")]
use wardmem::sync::{self, DagMeta};
use wardmem::{OriginKind, TrustLevel};

use common::draft_write;

#[cfg(all(feature = "sync", feature = "advanced"))]
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn search(store: &MemoryStore, namespace: &str, query: &str) -> Vec<wardmem::SearchHit> {
    store
        .search(&SearchQuery {
            query: query.to_string(),
            namespace: Some(namespace.to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .expect("search")
}

fn owner_write(namespace: &str, title: &str, body: &str) -> WriteRequest {
    let mut req = WriteRequest::new(namespace, title, body);
    req.origin_kind = OriginKind::Owner;
    req.write_verified = true;
    req.trust_level = Some(TrustLevel::Verified);
    req
}

fn open_store(vault: &Path, data: &Path) -> MemoryStore {
    MemoryStore::open(StoreConfig {
        vault_root: vault.to_path_buf(),
        data_dir: data.to_path_buf(),
    })
    .unwrap()
}

#[test]
fn cyrillic_search_with_odd_ascii_prefix_does_not_panic() {
    let mut env = common::TestEnv::new();
    let body = format!(
        "x{} МАРКЕР and trailing context so the snippet window walks backward across multibyte letters.",
        "я".repeat(30)
    );
    env.store
        .write(draft_write("team-a", "Cyrillic odd prefix", &body))
        .unwrap();
    let hits = search(&env.store, "team-a", "МАРКЕР");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.contains("МАРКЕР") || hits[0].snippet.contains("маркер"));
    assert!(std::str::from_utf8(hits[0].snippet.as_bytes()).is_ok());
}

#[test]
fn search_and_pack_survive_emoji_and_length_changing_case_fold() {
    let mut env = common::TestEnv::new();
    let samples = [
        (
            "Emoji window",
            format!(
                "odd{} 🚀 rocketmarker then more context after the emoji so packing still builds a snippet.",
                "a".repeat(23)
            ),
            "rocketmarker",
        ),
        (
            "Dotted capital",
            "prefix İnventory and more trailing context after the match so truncation still happens around a length-changing lowercase.".to_string(),
            "İnventory",
        ),
        (
            "Sharp s",
            "prefix Straße and more trailing context after the match so truncation still happens around a length-changing lowercase.".to_string(),
            "Straße",
        ),
    ];
    for (title, body, _) in &samples {
        env.store.write(draft_write("team-a", title, body)).unwrap();
    }
    for (title, _, query) in &samples {
        let hits = search(&env.store, "team-a", query);
        assert!(
            hits.iter().any(|hit| hit.title == *title),
            "missing search hit for {title} / {query}"
        );
        let packed = env
            .store
            .pack_as(&Principal::local_owner(), query, Some("team-a"), 400)
            .unwrap();
        assert!(
            packed.facts.iter().any(|fact| fact.title == *title) || !packed.facts.is_empty(),
            "pack_as produced no facts for {title} / {query}"
        );
        for fact in &packed.facts {
            assert!(std::str::from_utf8(fact.snippet.as_bytes()).is_ok());
        }
    }
}

#[test]
fn pack_as_cyrillic_odd_ascii_prefix_does_not_panic() {
    let mut env = common::TestEnv::new();
    let body = format!(
        "x{} ПАКЕТ and trailing context so pack snippet extraction walks backward across multibyte letters.",
        "я".repeat(20)
    );
    env.store
        .write(draft_write("team-a", "Pack cyrillic", &body))
        .unwrap();
    let packed = env
        .store
        .pack_as(&Principal::local_owner(), "ПАКЕТ", Some("team-a"), 400)
        .unwrap();
    assert!(!packed.facts.is_empty());
    assert!(packed.facts[0].snippet.contains("ПАКЕТ") || packed.facts[0].snippet.contains("пакет"));
}

#[test]
fn apply_synced_markdown_rejects_tampered_body_and_forged_verified() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = open_store(&vault_a, &data_a);
    let written = store_a
        .write(owner_write(
            "team-a",
            "Verified origin",
            "original verified body",
        ))
        .unwrap();
    let markdown = store_a.note_markdown(&written.id).unwrap();
    assert!(
        markdown.contains("trust_level: verified") || markdown.contains("trust_level:verified")
    );

    let mut store_b = open_store(&vault_b, &data_b);
    let tampered = markdown.replace("original verified body", "tampered remote body");
    let err = store_b
        .apply_synced_markdown("team-a", &written.path, &tampered)
        .unwrap_err();
    assert!(
        err.to_string().to_lowercase().contains("hash"),
        "tampered body must fail hash verification, got {err}"
    );

    store_b
        .apply_synced_markdown("team-a", &written.path, &markdown)
        .unwrap();
    let indexed = store_b
        .indexed_notes()
        .unwrap()
        .into_iter()
        .find(|note| note.id == written.id)
        .expect("synced note indexed");
    assert_ne!(
        indexed.trust_level,
        TrustLevel::Verified,
        "remote peer must not self-assert verified"
    );
    assert!(
        matches!(
            indexed.trust_level,
            TrustLevel::Quarantined | TrustLevel::AgentDraft
        ),
        "synced trust must be quarantined or agent_draft, got {:?}",
        indexed.trust_level
    );

    let audit = std::fs::read_to_string(data_b.join("audit.jsonl")).unwrap();
    assert!(
        audit.contains("\"op\":\"sync\"") || audit.contains("\"op\": \"sync\""),
        "sync apply must append an audit entry, got {audit}"
    );
}

#[test]
fn apply_synced_markdown_rejects_cross_namespace_and_parent_paths() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = open_store(&vault_a, &data_a);
    let written = store_a
        .write(draft_write("team-a", "Planted", "cross namespace body"))
        .unwrap();
    let markdown = store_a.note_markdown(&written.id).unwrap();
    let mut store_b = open_store(&vault_b, &data_b);

    let cross = store_b
        .apply_synced_markdown("team-a", Path::new("other-ns/planted.md"), &markdown)
        .unwrap_err();
    assert!(
        cross.to_string().to_lowercase().contains("namespace")
            || cross.to_string().to_lowercase().contains("path"),
        "cross-namespace path must be rejected, got {cross}"
    );
    assert!(!vault_b.join("other-ns/planted.md").exists());

    let parent = store_b
        .apply_synced_markdown("team-a", Path::new("team-a/../escape.md"), &markdown)
        .unwrap_err();
    assert!(
        parent.to_string().to_lowercase().contains("path")
            || parent.to_string().to_lowercase().contains("escape"),
        "parent path must be rejected, got {parent}"
    );

    let absolute = store_b
        .apply_synced_markdown("team-a", Path::new("/tmp/abs.md"), &markdown)
        .unwrap_err();
    assert!(
        absolute.to_string().to_lowercase().contains("path")
            || absolute.to_string().to_lowercase().contains("escape")
            || absolute.to_string().to_lowercase().contains("absolute"),
        "absolute path must be rejected, got {absolute}"
    );
}

#[test]
fn apply_synced_markdown_does_not_overwrite_local_note() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = open_store(&vault_a, &data_a);
    let remote = store_a
        .write(draft_write("team-a", "Collision", "remote collision body"))
        .unwrap();
    let remote_md = store_a.note_markdown(&remote.id).unwrap();

    let mut store_b = open_store(&vault_b, &data_b);
    let local = store_b
        .write(draft_write("team-a", "Collision", "local collision body"))
        .unwrap();
    let local_before = std::fs::read_to_string(vault_b.join(&local.path)).unwrap();

    store_b
        .apply_synced_markdown("team-a", &local.path, &remote_md)
        .unwrap();
    let local_after = std::fs::read_to_string(vault_b.join(&local.path)).unwrap();
    assert_eq!(
        local_before, local_after,
        "sync must not silently overwrite an existing local note"
    );
    let notes = store_b.indexed_notes().unwrap();
    assert!(
        notes
            .iter()
            .any(|note| note.body.contains("local collision body")),
        "local note body must remain"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.body.contains("remote collision body") || note.id == remote.id),
        "remote collision must be recorded as a revision or conflict"
    );
}

#[cfg(feature = "sync")]
#[test]
fn apply_synced_nodes_rejects_bad_dag_hash_missing_parent_and_cycles() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = open_store(&vault_a, &data_a);
    let written = store_a
        .write(draft_write("notes", "Dag node", "dag body"))
        .unwrap();
    let markdown = store_a.note_markdown(&written.id).unwrap();
    let indexed = store_a
        .indexed_notes()
        .unwrap()
        .into_iter()
        .find(|note| note.id == written.id)
        .unwrap();
    let mut store_b = open_store(&vault_b, &data_b);

    let bad_hash = sync::apply_synced_nodes(
        &mut store_b,
        "notes",
        &[(
            DagMeta {
                id: written.id.clone(),
                dag_hash: "blake3:deadbeef".into(),
                parent_hashes: indexed.parent_hashes.clone(),
                path: written.path.to_string_lossy().to_string(),
            },
            markdown.clone(),
        )],
    )
    .unwrap_err();
    assert!(
        bad_hash.to_string().to_lowercase().contains("hash"),
        "mismatched dag_hash must be rejected, got {bad_hash}"
    );

    let missing_parent = sync::apply_synced_nodes(
        &mut store_b,
        "notes",
        &[(
            DagMeta {
                id: written.id.clone(),
                dag_hash: indexed.dag_hash.clone().unwrap(),
                parent_hashes: vec!["blake3:missing-parent".into()],
                path: written.path.to_string_lossy().to_string(),
            },
            markdown.clone(),
        )],
    )
    .unwrap_err();
    assert!(
        missing_parent.to_string().to_lowercase().contains("parent"),
        "missing parent must be rejected, got {missing_parent}"
    );

    let cycle = sync::apply_synced_nodes(
        &mut store_b,
        "notes",
        &[
            (
                DagMeta {
                    id: "cycle-a".into(),
                    dag_hash: "blake3:cycle-a".into(),
                    parent_hashes: vec!["blake3:cycle-b".into()],
                    path: "notes/cycle-a.md".into(),
                },
                markdown.clone(),
            ),
            (
                DagMeta {
                    id: "cycle-b".into(),
                    dag_hash: "blake3:cycle-b".into(),
                    parent_hashes: vec!["blake3:cycle-a".into()],
                    path: "notes/cycle-b.md".into(),
                },
                markdown,
            ),
        ],
    )
    .unwrap_err();
    assert!(
        cycle.to_string().to_lowercase().contains("cycle")
            || cycle.to_string().to_lowercase().contains("hash")
            || cycle.to_string().to_lowercase().contains("parent"),
        "DAG cycle must be rejected, got {cycle}"
    );
}

#[cfg(all(feature = "sync", feature = "advanced"))]
#[tokio::test]
async fn pq_listener_rejects_sync1_downgrade() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = open_store(&vault_a, &data_a);
    store_a
        .write(draft_write("notes", "Pq note", "pq sync body"))
        .unwrap();
    let key = sync::load_or_create_key(&data_a, "notes").unwrap();
    std::fs::create_dir_all(data_b.join("sync")).unwrap();
    std::fs::write(sync::key_path(&data_b, "notes"), key).unwrap();

    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let listen_store = open_store(&vault_a, &data_a);
    tokio::spawn(async move {
        let addr = bind.parse().unwrap();
        let _ = sync::listen(listen_store, data_a, "notes".into(), addr, true).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut store_b = open_store(&vault_b, &data_b);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        sync::pull(
            &mut store_b,
            &data_b,
            "notes",
            format!("127.0.0.1:{port}").parse().unwrap(),
            false,
        ),
    )
    .await
    .expect("sync timed out");
    assert!(
        result.is_err(),
        "PQ listener must reject a non-PQ SYNC1 client"
    );
}

#[cfg(all(feature = "sync", feature = "advanced"))]
#[tokio::test]
async fn pq_sync_roundtrip_still_copies_notes() {
    let tmp = TempDir::new().unwrap();
    let vault_a = tmp.path().join("vault-a");
    let data_a = tmp.path().join("data-a");
    let vault_b = tmp.path().join("vault-b");
    let data_b = tmp.path().join("data-b");
    let mut store_a = open_store(&vault_a, &data_a);
    store_a
        .write(draft_write(
            "notes",
            "Pq roundtrip",
            "pq-roundtrip-body-must-arrive",
        ))
        .unwrap();
    let key = sync::load_or_create_key(&data_a, "notes").unwrap();
    std::fs::create_dir_all(data_b.join("sync")).unwrap();
    std::fs::write(sync::key_path(&data_b, "notes"), key).unwrap();

    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let listen_store = open_store(&vault_a, &data_a);
    tokio::spawn(async move {
        let addr = bind.parse().unwrap();
        let _ = sync::listen(listen_store, data_a, "notes".into(), addr, true).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut store_b = open_store(&vault_b, &data_b);
    let report = tokio::time::timeout(
        Duration::from_secs(8),
        sync::pull(
            &mut store_b,
            &data_b,
            "notes",
            format!("127.0.0.1:{port}").parse().unwrap(),
            true,
        ),
    )
    .await
    .expect("pq sync timed out")
    .unwrap();
    assert!(report.pulled >= 1);
    let notes = store_b.indexed_notes().unwrap();
    assert!(notes
        .iter()
        .any(|n| n.body.contains("pq-roundtrip-body-must-arrive")));
}
