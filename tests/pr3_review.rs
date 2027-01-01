use std::fs;
use std::os::unix::fs::symlink;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use wardmem::acl::Principal;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{is_loopback_host, is_loopback_origin, Error, OriginKind, TrustLevel};

fn open_env() -> (TempDir, MemoryStore) {
    let tmp = TempDir::new().unwrap();
    let store = MemoryStore::open(StoreConfig {
        vault_root: tmp.path().join("vault"),
        data_dir: tmp.path().join("data"),
    })
    .unwrap();
    (tmp, store)
}

fn draft(namespace: &str, title: &str, body: &str) -> WriteRequest {
    let mut req = WriteRequest::new(namespace, title, body);
    req.origin_kind = OriginKind::Agent;
    req.trust_level = Some(TrustLevel::AgentDraft);
    req
}

#[test]
fn export_rejects_absolute_out_dir_without_creating_it() {
    let (tmp, mut store) = open_env();
    store.write(draft("alpha", "Note", "export body")).unwrap();
    let export_root = tmp.path().join("export");
    fs::create_dir_all(&export_root).unwrap();
    let outside = tmp.path().join("outside-abs");
    let err = store
        .export_namespace(&Principal::local_owner(), "alpha", &outside, &export_root)
        .unwrap_err();
    assert!(matches!(err, Error::PathEscape(_)));
    assert!(!outside.exists());
}

#[test]
fn export_rejects_symlink_inside_export_root() {
    let (tmp, mut store) = open_env();
    store.write(draft("alpha", "Note", "export body")).unwrap();
    let export_root = tmp.path().join("export");
    fs::create_dir_all(&export_root).unwrap();
    let outside = tmp.path().join("leaked");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, export_root.join("escape")).unwrap();
    let err = store
        .export_namespace(
            &Principal::local_owner(),
            "alpha",
            std::path::Path::new("escape"),
            &export_root,
        )
        .unwrap_err();
    assert!(matches!(err, Error::PathEscape(_)));
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
}

#[test]
fn export_rejects_symlinked_source_escaping_vault() {
    let (tmp, mut store) = open_env();
    store.write(draft("alpha", "Note", "export body")).unwrap();
    let vault = tmp.path().join("vault");
    let outside = tmp.path().join("secret.md");
    fs::write(&outside, "leaked external file\n").unwrap();
    symlink(&outside, vault.join("alpha").join("escape.md")).unwrap();
    let export_root = tmp.path().join("export");
    fs::create_dir_all(&export_root).unwrap();
    let err = store
        .export_namespace(
            &Principal::local_owner(),
            "alpha",
            std::path::Path::new("notes"),
            &export_root,
        )
        .unwrap_err();
    assert!(matches!(err, Error::PathEscape(_)));
    let exported = export_root.join("notes");
    if exported.exists() {
        let leaked = fs::read_to_string(exported.join("escape.md")).unwrap_or_default();
        assert!(!leaked.contains("leaked external file"));
    }
}

#[test]
fn loopback_host_and_origin_validation() {
    assert!(is_loopback_host("127.0.0.1:8765"));
    assert!(is_loopback_host("localhost:3000"));
    assert!(is_loopback_host("[::1]:8765"));
    assert!(is_loopback_origin("http://127.0.0.1:8765"));
    assert!(is_loopback_origin("http://localhost:3000"));
    assert!(is_loopback_origin("http://[::1]:8765"));

    assert!(!is_loopback_origin("http://localhost:1234@evil.com"));
    assert!(!is_loopback_origin("http://[::1]:8080@evil.com"));
    assert!(!is_loopback_origin("http://127.0.0.1.evil.com"));
    assert!(!is_loopback_origin("127.0.0.1"));
    assert!(!is_loopback_host("localhost:8080@evil.com"));
    assert!(!is_loopback_host("127.0.0.1:notaport"));
}

#[test]
fn history_filters_id_before_limit() {
    let (_tmp, mut store) = open_env();
    let older = store
        .write(draft("alpha", "Older", "older history note"))
        .unwrap();
    for idx in 0..8 {
        store
            .write(draft(
                "alpha",
                &format!("Newer {idx}"),
                "newer history note",
            ))
            .unwrap();
    }
    let owner = Principal::local_owner();
    let entries = store
        .history_as_filtered(&owner, Some(&older.id), None, None, 5)
        .unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|entry| entry.id == older.id));

    store
        .tokens_mut()
        .add_token(
            "beta-token",
            "beta",
            vec!["beta".to_string()],
            vec![wardmem::Capability::Read],
            None,
        )
        .unwrap();
    let beta = store.authenticate("beta-token").unwrap();
    let foreign = store
        .history_as_filtered(&beta, Some(&older.id), None, None, 5)
        .unwrap();
    assert!(foreign.is_empty());
}

#[test]
fn cyclic_supersedes_chain_returns_promptly() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let export_root = tmp.path().join("export");
    fs::create_dir_all(vault.join("alpha")).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&export_root).unwrap();

    let note_a = r#"---
id: note-a
namespace: alpha
title: A
trust_level: verified
origin_kind: owner
supersedes: note-b
revision: 1
---
# A
cycle a
"#;
    let note_b = r#"---
id: note-b
namespace: alpha
title: B
trust_level: verified
origin_kind: owner
supersedes: note-a
revision: 1
---
# B
cycle b
"#;
    fs::write(vault.join("alpha").join("a.md"), note_a).unwrap();
    fs::write(vault.join("alpha").join("b.md"), note_b).unwrap();

    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    store.reindex().unwrap();
    drop(store);

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_wardmem"))
        .args([
            "serve",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--transport",
            "stdio",
            "--stdio-namespace",
            "alpha",
            "--export-root",
            export_root.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    use std::io::{BufRead, Write};
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc":"2.0","id":1,"method":"initialize",
            "params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
    )
    .unwrap();
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"memory_get","arguments":{"id":"note-a","include_history":true}}
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let started = Instant::now();
    let response;
    loop {
        line.clear();
        stdout.read_line(&mut line).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        if value.get("id") == Some(&serde_json::json!(2)) {
            response = line;
            break;
        }
        if started.elapsed() > Duration::from_secs(5) {
            panic!("cyclic supersedes hung");
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(response.contains("note-a") || response.contains("supersedes_chain"));
}
