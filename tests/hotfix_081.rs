mod common;
#[allow(dead_code)]
#[path = "common/stdio.rs"]
mod stdio;

use std::fs;
use std::process::Command;

use common::{draft_write, TestEnv};
use serde_json::{json, Value};
use stdio::StdioClient;
use tempfile::TempDir;
use wardmem::digest::DigestRequest;
use wardmem::{Capability, Principal};

fn reader() -> Principal {
    Principal {
        role: wardmem::Role::Orchestrator,
        client_id: "reader".into(),
        namespaces: vec!["rules".into()],
        capabilities: vec![
            Capability::Read,
            Capability::Propose,
            Capability::WriteVerified,
        ],
    }
}

fn spawn(tmp: &TempDir) -> StdioClient {
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let export_root = tmp.path().join("export");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&export_root).unwrap();
    StdioClient::spawn(&vault, &data, &export_root, &["--owner"], &[])
}

fn write_rule(client: &mut StdioClient, title: &str, body: &str) {
    client.call(
        "memory_write",
        json!({
            "namespace": "rules",
            "title": title,
            "body": body,
            "origin_kind": "agent",
        }),
    );
}

#[test]
fn normal_digest_version_is_accepted_by_if_version_and_since_version() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp);
    write_rule(&mut client, "first", "marker one");
    write_rule(&mut client, "second", "marker two");

    let normal = client.call("active_rules_digest", json!({"namespace": "rules"}));
    let version = normal["rules_version"].as_str().unwrap().to_string();
    let summary = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "fields": "summary"}),
    );
    assert_eq!(summary["rules_version"], version);

    let warm = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "if_version": version}),
    );
    assert_eq!(warm["not_modified"], true);
    assert_eq!(warm["rules_version"], version);
    assert!(warm.get("rules").is_none());

    let delta = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "since_version": version}),
    );
    assert!(delta.get("full_resync").is_none(), "{delta}");
    assert_eq!(delta["rules_version"], version);
    assert_eq!(delta["added"].as_array().unwrap().len(), 0);
    assert_eq!(delta["changed"].as_array().unwrap().len(), 0);
    assert_eq!(delta["superseded"].as_array().unwrap().len(), 0);
    assert_eq!(delta["retracted"].as_array().unwrap().len(), 0);
    assert_eq!(delta["revoked"].as_array().unwrap().len(), 0);
    assert_eq!(delta["removed"].as_array().unwrap().len(), 0);

    eprintln!(
        "delta-bytes normal={} if_version={} since_version={}",
        normal.to_string().len(),
        warm.to_string().len(),
        delta.to_string().len()
    );
}

#[test]
fn full_resync_pages_every_rule_past_the_default_limit() {
    let tmp = TempDir::new().unwrap();
    let mut client = spawn(&tmp);
    for i in 0..53 {
        write_rule(
            &mut client,
            &format!("rule {i}"),
            &format!("body {i} {}", "z".repeat(40)),
        );
    }
    let first = client.call(
        "active_rules_digest",
        json!({"namespace": "rules", "since_version": "blake3:missing"}),
    );
    assert_eq!(first["full_resync"], true);
    assert_eq!(first["total_active"], 53);
    assert_eq!(first["truncated"], true);
    let mut seen = first["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert!(seen.len() <= 50, "first page held {}", seen.len());
    let mut cursor = first["next_cursor"].as_str().map(ToOwned::to_owned);
    assert!(cursor.is_some(), "{first}");
    let mut pages = 1;
    while let Some(next) = cursor {
        let page = client.call(
            "active_rules_digest",
            json!({
                "namespace": "rules",
                "since_version": "blake3:missing",
                "cursor": next,
            }),
        );
        pages += 1;
        for rule in page["rules"].as_array().unwrap() {
            seen.push(rule["id"].as_str().unwrap().to_string());
        }
        cursor = page["next_cursor"].as_str().map(ToOwned::to_owned);
        assert!(pages < 10);
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 53);
    eprintln!(
        "delta-bytes full_resync_first_page={}",
        first.to_string().len()
    );
}

#[test]
fn doctor_does_not_create_a_missing_vault() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let output = Command::new(env!("CARGO_BIN_EXE_wardmem"))
        .args([
            "doctor",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("create them or start wardmem serve"),
        "{stdout}"
    );
    assert!(!vault.exists());
    assert!(!data.exists());
}

#[test]
fn redact_mode_masks_a_secret_already_on_disk() {
    let mut env = TestEnv::new();
    let secret = "AKIAIOSFODNN7EXAMPLE";
    let dir = env.vault.join("rules");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("leaked.md"),
        format!(
            "---\nid: leaked-secret\nnamespace: rules\ntitle: Leaked\ntrust_level: agent_draft\norigin_kind: agent\nsupersedes: null\nvalid_from: 2027-01-02T00:00:00Z\nvalid_to: null\nrevision: 1\n---\n# Leaked\n\naws key {secret}\n"
        ),
    )
    .unwrap();
    env.store.reindex().unwrap();
    env.store.set_guard_mode(wardmem::guard::GuardMode::Redact);
    let note = env.store.get("leaked-secret").unwrap();
    assert!(!note.body.contains(secret), "{}", note.body);
    assert!(note.body.contains("[REDACTED]"));
    let digest = env
        .store
        .active_rules_digest(&reader(), "rules", None, None)
        .unwrap();
    let rendered = digest.to_string();
    assert!(!rendered.contains(secret), "{rendered}");
}

#[test]
fn redact_split_of_on_disk_secret_commits_once() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz1234";
    let original = env
        .store
        .write_verified(
            &owner,
            draft_write("rules", "long", "First atomic fact.\n\nSecond atomic fact."),
        )
        .unwrap();
    let path = env.vault.join(&original.path);
    let text = fs::read_to_string(&path).unwrap();
    let text = text.replace(
        "Second atomic fact.",
        &format!("Second atomic fact. {secret}"),
    );
    fs::write(&path, text).unwrap();
    env.store.reindex().unwrap();
    env.store.set_guard_mode(wardmem::guard::GuardMode::Redact);

    let report = env
        .store
        .split_note(&owner, &original.id, Some("split"))
        .unwrap();
    let notes = env.store.indexed_notes().unwrap();
    assert_eq!(notes.len(), 4, "{notes:?}");
    for id in report["atom_ids"].as_array().unwrap() {
        let note = env.store.get(id.as_str().unwrap()).unwrap();
        assert!(!note.body.contains(secret), "{}", note.body);
    }
    let successor = report["successor_id"].as_str().unwrap();
    let successor_note = env.store.get(successor).unwrap();
    assert!(
        !successor_note.body.contains(secret),
        "{}",
        successor_note.body
    );

    let retry = env.store.split_note(&owner, &original.id, Some("split"));
    assert!(retry.is_err(), "{retry:?}");
    assert_eq!(env.store.indexed_notes().unwrap().len(), 4);
}

#[test]
fn quarantine_survives_two_reopens() {
    let env = TestEnv::new();
    let quarantine = env.vault.join(".staging-quarantine");
    fs::create_dir_all(&quarantine).unwrap();
    fs::write(quarantine.join("held.md"), "tampered").unwrap();
    for _ in 0..2 {
        let _store = wardmem::store::MemoryStore::open(wardmem::store::StoreConfig {
            vault_root: env.vault.clone(),
            data_dir: env.data.clone(),
        })
        .unwrap();
        assert!(quarantine.join("held.md").exists());
    }
}

#[cfg(feature = "test-hooks")]
#[test]
fn missing_split_folder_is_reported_and_not_deleted() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let original = env
        .store
        .write_verified(
            &owner,
            draft_write("rules", "long", "First atomic fact.\n\nSecond atomic fact."),
        )
        .unwrap();
    env.store.set_split_crash_after_commit(true);
    let _ = env.store.split_note(&owner, &original.id, Some("split"));
    let staging = env.vault.join(".staging");
    let tx_dir = staging
        .read_dir()
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("staging dir");
    let staged = tx_dir
        .read_dir()
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("md"))
        .expect("staged note");
    let kept = env.vault.join("rules").join("orphan-atom.md");
    fs::create_dir_all(kept.parent().unwrap()).unwrap();
    fs::rename(&staged, &kept).unwrap();
    fs::remove_dir_all(&tx_dir).unwrap();

    let vault = env.vault.clone();
    let data = env.data.clone();
    env.store = wardmem::store::MemoryStore::open(wardmem::store::StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    assert!(
        !kept.exists()
            || vault
                .join(".staging-quarantine")
                .read_dir()
                .unwrap()
                .count()
                >= 1
    );
    let quarantined = vault
        .join(".staging-quarantine")
        .read_dir()
        .map(|entries| entries.flatten().count())
        .unwrap_or(0);
    assert!(quarantined >= 1, "found file was not quarantined");
    let rows: i64 = rusqlite::Connection::open(data.join("index.sqlite"))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM split_tx_notes", [], |row| row.get(0))
        .unwrap();
    assert!(rows > 0, "split rows were cleared");
    let report = env.store.verify().unwrap();
    assert!(!report.ok);
}

#[test]
fn doctor_reports_staging_without_deleting_it() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "Doctor", "doctor body"))
        .unwrap();
    let crashed = env.vault.join(".staging").join("01CRASHEDTX");
    fs::create_dir_all(&crashed).unwrap();
    fs::write(crashed.join("atom.md"), "leftover").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_wardmem"))
        .args([
            "doctor",
            "--vault",
            env.vault.to_str().unwrap(),
            "--data-dir",
            env.data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("staging leftovers"), "{stdout}");
    assert!(crashed.join("atom.md").exists());
}

#[test]
fn split_note_updates_anomaly_baselines() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let original = env
        .store
        .write_verified(
            &owner,
            draft_write("rules", "long", "First atomic fact.\n\nSecond atomic fact."),
        )
        .unwrap();
    let baseline = |env: &TestEnv| -> String {
        rusqlite::Connection::open(env.data.join("index.sqlite"))
            .unwrap()
            .query_row(
                "SELECT payload FROM anomaly_baselines WHERE namespace='rules'",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| String::new())
    };
    let before = baseline(&env);
    env.store
        .split_note(&reader(), &original.id, Some("split"))
        .unwrap();
    let after = baseline(&env);
    assert_ne!(before, after, "split_note left the baseline unchanged");
}

#[cfg(feature = "test-hooks")]
#[test]
fn crash_recovery_clears_staging_lock_and_split_rows() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let original = env
        .store
        .write_verified(
            &owner,
            draft_write("rules", "long", "First atomic fact.\n\nSecond atomic fact."),
        )
        .unwrap();
    env.store.set_split_crash_after_commit(true);
    let _ = env.store.split_note(&owner, &original.id, Some("split"));
    let staging = env.vault.join(".staging");
    assert!(staging
        .read_dir()
        .unwrap()
        .flatten()
        .any(|entry| { entry.path().extension().and_then(|ext| ext.to_str()) == Some("lock") }));
    let vault = env.vault.clone();
    let data = env.data.clone();
    env.store = wardmem::store::MemoryStore::open(wardmem::store::StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    let leftover_locks = staging
        .read_dir()
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    entry.path().extension().and_then(|ext| ext.to_str()) == Some("lock")
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(leftover_locks, 0);
    let rows: i64 = rusqlite::Connection::open(data.join("index.sqlite"))
        .unwrap()
        .query_row("SELECT COUNT(*) FROM split_tx_notes", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

#[cfg(feature = "test-hooks")]
#[test]
fn tampered_committed_staging_is_quarantined_and_verify_fails() {
    let mut env = TestEnv::new();
    let owner = Principal::local_owner();
    let original = env
        .store
        .write_verified(
            &owner,
            draft_write("rules", "long", "First atomic fact.\n\nSecond atomic fact."),
        )
        .unwrap();
    env.store.set_split_crash_after_commit(true);
    let _ = env.store.split_note(&owner, &original.id, Some("split"));
    let staging = env.vault.join(".staging");
    let tx_dir = staging
        .read_dir()
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("staging dir");
    let staged = tx_dir
        .read_dir()
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("md"))
        .expect("staged note");
    let mut text = fs::read_to_string(&staged).unwrap();
    text.push_str("\ntampered\n");
    fs::write(&staged, text).unwrap();

    let vault = env.vault.clone();
    let data = env.data.clone();
    env.store = wardmem::store::MemoryStore::open(wardmem::store::StoreConfig {
        vault_root: vault.clone(),
        data_dir: data,
    })
    .unwrap();
    let quarantine = vault.join(".staging-quarantine");
    let held = quarantine
        .read_dir()
        .map(|entries| entries.flatten().count())
        .unwrap_or(0);
    assert!(held >= 1, "tampered staging was not quarantined");
    let report = env.store.verify().unwrap();
    assert!(!report.ok);
    let reason = report
        .failure
        .map(|failure| failure.reason)
        .unwrap_or_default();
    assert!(reason.contains("staging quarantine"), "{reason}");
}

#[test]
fn store_digest_version_matches_delta_version() {
    let mut env = TestEnv::new();
    env.store
        .write(draft_write("rules", "first", "marker one"))
        .unwrap();
    let normal = env
        .store
        .active_rules_snapshot(&reader(), "rules", None)
        .unwrap();
    let delta = env
        .store
        .active_rules_digest_with(
            &reader(),
            DigestRequest {
                namespace: "rules",
                since_version: Some(&normal.0),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(delta.get("full_resync").is_none(), "{delta}");
    let _: Value = delta;
}
