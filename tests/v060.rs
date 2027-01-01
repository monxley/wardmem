mod common;

use std::fs;
use std::process::Command;

use wardmem::engine::vector::binary_quantize;
use wardmem::engine::{dag_hash, merkle_root};
use wardmem::ops::{create_backup, doctor, verify_backup};
use wardmem::store::{MemoryStore, StoreConfig};
use wardmem::TrustLevel;

use common::draft_write;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

#[test]
fn version_flag_reports_070() {
    let output = Command::new(bin()).arg("--version").output().unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0.7.1"), "{stdout}");
}

#[test]
fn reindex_preserves_revoke_and_retract_tombstones() {
    let mut env = common::TestEnv::new();
    let keep = env
        .store
        .write(draft_write("notes", "Keep", "keep this note"))
        .unwrap();
    let revoked = env
        .store
        .write(draft_write("notes", "Revoke me", "revoke tombstone body"))
        .unwrap();
    let retracted = env
        .store
        .write(draft_write("notes", "Retract me", "retract tombstone body"))
        .unwrap();
    env.store
        .revoke(
            &wardmem::acl::Principal::local_owner(),
            &revoked.id,
            "obsolete",
        )
        .unwrap();
    env.store
        .retract(
            &wardmem::acl::Principal::local_owner(),
            &retracted.id,
            "poisoned",
        )
        .unwrap();
    env.store.reindex().unwrap();
    let hits = env
        .store
        .search(&wardmem::index::SearchQuery {
            query: "tombstone".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::Quarantined,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<_> = hits.iter().map(|hit| hit.id.as_str()).collect();
    assert!(!ids.contains(&revoked.id.as_str()), "{ids:?}");
    assert!(!ids.contains(&retracted.id.as_str()), "{ids:?}");
    let kept = env.store.get(&keep.id).unwrap();
    assert_eq!(kept.title(), "Keep");
}

#[test]
fn verify_fails_on_deleted_or_injected_markdown() {
    let mut env = common::TestEnv::new();
    let written = env
        .store
        .write(draft_write("notes", "Live", "live markdown body"))
        .unwrap();
    assert!(env.store.verify().unwrap().ok);

    let path = env.vault.join(&written.path);
    fs::remove_file(&path).unwrap();
    let deleted = env.store.verify().unwrap();
    assert!(!deleted.ok, "{deleted:?}");

    fs::write(
        env.vault.join("notes").join("injected.md"),
        "---\nid: injected-id\nnamespace: notes\ntitle: Injected\ntrust_level: verified\norigin_kind: owner\nrevision: 1\n---\n# Injected\n\ninjected body\n",
    )
    .unwrap();
    let injected = env.store.verify().unwrap();
    assert!(!injected.ok, "{injected:?}");
}

#[test]
fn backup_uses_private_mode_and_verifies() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("notes", "Backup", "backup body"))
        .unwrap();
    let archive = env.data.join("vault.wmbak");
    let report = create_backup(&env.vault, &env.data, &archive).unwrap();
    assert!(report.verified);
    assert!(verify_backup(&archive).unwrap().verified);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&archive).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn doctor_json_reports_health() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("notes", "Doctor", "doctor body"))
        .unwrap();
    let report = doctor(&env.vault, &env.data).unwrap();
    assert!(report.ok, "{report:?}");
    let output = Command::new(bin())
        .args([
            "doctor",
            "--vault",
            env.vault.to_str().unwrap(),
            "--data-dir",
            env.data.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("doctor/v1"), "{stdout}");
    assert!(stdout.contains("0.7.1"), "{stdout}");
}

#[test]
fn merkle_and_dag_hash_are_domain_separated() {
    let root_a = merkle_root(&[
        "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into(),
    ]);
    let root_b = merkle_root(&[
        "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
    ]);
    assert_ne!(root_a, root_b);
    let hash = dag_hash(
        "blake3:aa",
        &[],
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
        None,
    );
    assert!(hash.starts_with("blake3:"));
}

#[test]
fn one_token_simhash_roundtrip_distance_is_zero() {
    let sketch = binary_quantize("token");
    assert_eq!(wardmem::engine::hamming_distance(&sketch, &sketch), 0);
}

#[test]
fn token_revoke_and_rotate_cli() {
    let tmp = tempfile::TempDir::new().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let add = Command::new(bin())
        .args([
            "token",
            "add",
            "--data-dir",
            data.to_str().unwrap(),
            "--client-id",
            "cli-client",
            "--namespace",
            "notes",
            "--capability",
            "read",
        ])
        .output()
        .unwrap();
    assert!(add.status.success(), "{:?}", add);
    let rotate = Command::new(bin())
        .args([
            "token",
            "rotate",
            "--data-dir",
            data.to_str().unwrap(),
            "--client-id",
            "cli-client",
            "--namespace",
            "notes",
            "--capability",
            "read",
        ])
        .output()
        .unwrap();
    assert!(rotate.status.success(), "{:?}", rotate);
    let revoke = Command::new(bin())
        .args([
            "token",
            "revoke",
            "--data-dir",
            data.to_str().unwrap(),
            "--client-id",
            "cli-client",
        ])
        .output()
        .unwrap();
    assert!(revoke.status.success(), "{:?}", revoke);
}

#[cfg(all(feature = "privacy", feature = "advanced"))]
#[test]
fn serve_privacy_flags_are_accepted() {
    let privacy = wardmem::privacy::ServePrivacy::parse(
        &["alpha=http://127.0.0.1:8780/ohttp".to_string()],
        Some("127.0.0.1:9050"),
        1.0,
        true,
        true,
    )
    .unwrap();
    assert!(privacy.pqnoise);
    assert_eq!(privacy.ohttp_relays.len(), 1);
}

#[test]
fn open_store_roundtrip() {
    let tmp = tempfile::TempDir::new().unwrap();
    let store = MemoryStore::open(StoreConfig {
        vault_root: tmp.path().join("vault"),
        data_dir: tmp.path().join("data"),
    })
    .unwrap();
    assert!(store.verify().unwrap().ok);
}
