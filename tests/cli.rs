use std::fs;
use std::process::Command;

use tempfile::TempDir;
use wardmem::acl::Capability;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, TrustLevel};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

#[test]
fn token_add_hashes_secret_and_cli_promote_revoke_verify_reindex() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    fs::create_dir_all(&vault).unwrap();
    fs::create_dir_all(&data).unwrap();

    let output = Command::new(bin())
        .args([
            "token",
            "add",
            "--data-dir",
            data.to_str().unwrap(),
            "--client-id",
            "cli-client",
            "--namespace",
            "borisoff",
            "--capability",
            "read",
            "--capability",
            "propose",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output);
    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(!token.is_empty());
    let stored = fs::read_to_string(data.join("tokens.json")).unwrap();
    assert!(!stored.contains(&token));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(data.join("tokens.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    let mut req = WriteRequest::new("borisoff", "CLI note", "cli promote body");
    req.origin_kind = OriginKind::Agent;
    req.trust_level = Some(TrustLevel::AgentDraft);
    let written = store.write(req).unwrap();
    drop(store);

    let promote = Command::new(bin())
        .args([
            "promote",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--id",
            &written.id,
            "--to",
            "verified",
            "--reason",
            "cli",
        ])
        .output()
        .unwrap();
    assert!(promote.status.success(), "{:?}", promote);
    let promoted_id = String::from_utf8_lossy(&promote.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    let verify = Command::new(bin())
        .args([
            "verify",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(verify.status.success(), "{:?}", verify);

    let reindex = Command::new(bin())
        .args([
            "reindex",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(reindex.status.success(), "{:?}", reindex);

    let revoke = Command::new(bin())
        .args([
            "revoke",
            "--vault",
            vault.to_str().unwrap(),
            "--data-dir",
            data.to_str().unwrap(),
            "--id",
            &promoted_id,
            "--reason",
            "done",
        ])
        .output()
        .unwrap();
    assert!(revoke.status.success(), "{:?}", revoke);

    let _ = Capability::Read;
}
