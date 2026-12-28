use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use wardmem::store::{MemoryStore, StoreConfig};
use wardmem::vault::read_note;
use wardmem::TrustLevel;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wardmem")
}

fn write_file(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn import_cmd(src: &Path, vault: &Path, data: &Path) -> Command {
    let mut cmd = Command::new(bin());
    cmd.args([
        "import-obsidian",
        "--src",
        src.to_str().unwrap(),
        "--vault",
        vault.to_str().unwrap(),
        "--data-dir",
        data.to_str().unwrap(),
        "--namespace",
        "notes",
    ]);
    cmd
}

fn hash_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    fn walk(dir: &Path, root: &Path, files: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(&path, root, files);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                files.push((rel, fs::read(&path).unwrap()));
            }
        }
    }
    walk(root, root, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

#[test]
fn import_plain_markdown_and_preserves_unknown_yaml_keys() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("obsidian");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    write_file(
        &src.join("plain.md"),
        "# Plain title\n\nhello from a note without frontmatter\n",
    );
    write_file(
        &src.join("yaml.md"),
        "---\ntags:\n  - team-a\ndate: 2026-12-25\nagent: research-agent\ncustom_owner_field: keep-me\n---\n\n# YAML title\n\nbody with [[Wiki|alias]]\n",
    );
    let before = hash_tree(&src);

    let output = import_cmd(&src, &vault, &data).output().unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        hash_tree(&src),
        before,
        "source vault must stay byte-identical"
    );

    let store = MemoryStore::open(StoreConfig {
        vault_root: vault.clone(),
        data_dir: data.clone(),
    })
    .unwrap();
    let hits = store
        .search(&wardmem::SearchQuery {
            query: "alias".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    let yaml_note = store.get(&hits[0].id).unwrap();
    assert_eq!(
        yaml_note.get_str("custom_owner_field").as_deref(),
        Some("keep-me")
    );
    assert_eq!(
        yaml_note.get_str("agent").as_deref(),
        Some("research-agent")
    );
    assert_eq!(yaml_note.tags(), vec!["team-a".to_string()]);
    assert_eq!(yaml_note.trust_level(), TrustLevel::AgentDraft);
    assert_eq!(yaml_note.origin_kind().as_str(), "imported");
    assert!(yaml_note.body.contains("[[Wiki|alias]]"));

    let plain_hits = store
        .search(&wardmem::SearchQuery {
            query: "without".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(plain_hits.len(), 1);
    let report = store.verify().unwrap();
    assert!(report.ok, "{:?}", report.failure);
    assert!(report.entries >= 2);

    let audit = fs::read_to_string(data.join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"op\":\"import\""));
}

#[test]
fn import_rejects_secrets_without_echoing_values() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("obsidian");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let secret = "AKIAIOSFODNN7EXAMPLE";
    write_file(
        &src.join("clean.md"),
        "# Clean\n\nno secrets here, just apples\n",
    );
    write_file(
        &src.join("leaky.md"),
        &format!("# Leak\n\naws key {secret} must not be stored\n"),
    );

    let output = import_cmd(&src, &vault, &data).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains(secret) && !stderr.contains(secret),
        "secret value leaked: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("WM-SEC-AKIA") || stderr.contains("WM-SEC-AKIA"),
        "expected rule id, stdout={stdout} stderr={stderr}"
    );

    let store = MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir: data.clone(),
    })
    .unwrap();
    let leaked = store
        .search(&wardmem::SearchQuery {
            query: "apples".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(leaked.len(), 1);
    let audit = fs::read_to_string(data.join("audit.jsonl")).unwrap();
    assert!(!audit.contains(secret));
    assert!(audit.contains("reject_secret") || stdout.contains("skipped"));
}

#[test]
fn import_skips_hidden_dirs_and_rejects_escaping_symlinks() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("obsidian");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    write_file(&src.join("keep.md"), "# Keep\n\nvisible note mango\n");
    write_file(
        &src.join(".obsidian").join("config.md"),
        "# Hidden\n\nshould not import papaya\n",
    );
    write_file(
        &src.join(".git").join("note.md"),
        "# Git\n\nshould not import papaya\n",
    );
    write_file(
        &src.join(".trash").join("old.md"),
        "# Trash\n\nshould not import papaya\n",
    );

    let outside = tmp.path().join("outside.md");
    write_file(&outside, "# Outside\n\nescaped coconut\n");
    fs::create_dir_all(&src).unwrap();
    symlink(&outside, src.join("escape.md")).unwrap();

    let output = import_cmd(&src, &vault, &data).output().unwrap();
    assert!(
        !output.status.success(),
        "escaping symlink must be rejected, stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Hidden directories must still be skipped even when a later symlink fails:
    // re-run without the escaping link into a fresh vault.
    fs::remove_file(src.join("escape.md")).unwrap();
    let vault = tmp.path().join("vault-ok");
    let data = tmp.path().join("data-ok");
    let output = import_cmd(&src, &vault, &data).output().unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let store = MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir: data,
    })
    .unwrap();
    let mango = store
        .search(&wardmem::SearchQuery {
            query: "mango".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(mango.len(), 1);
    let papaya = store
        .search(&wardmem::SearchQuery {
            query: "papaya".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert!(papaya.is_empty());
}

#[test]
fn import_dry_run_writes_nothing() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("obsidian");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    write_file(&src.join("plain.md"), "# Dry\n\ndry run body walnut\n");
    write_file(&src.join("secret.md"), "# Secret\n\nAKIAIOSFODNN7EXAMPLE\n");

    let output = import_cmd(&src, &vault, &data)
        .arg("--dry-run")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(!stdout.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!stderr.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(stdout.contains("WM-SEC-AKIA") || stderr.contains("WM-SEC-AKIA"));
    assert!(
        !vault.exists() || fs::read_dir(&vault).unwrap().next().is_none(),
        "dry-run must not write vault notes"
    );
    assert!(
        !data.join("audit.jsonl").exists(),
        "dry-run must not write the audit log"
    );
    assert!(
        !data.join("index.sqlite").exists(),
        "dry-run must not write the sqlite index"
    );
}

#[test]
fn import_trust_verified_requires_explicit_flag() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("obsidian");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    write_file(&src.join("plain.md"), "# Trust\n\nverified flag plum\n");

    let output = import_cmd(&src, &vault, &data)
        .args(["--trust", "verified"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut notes = Vec::new();
    for entry in fs::read_dir(vault.join("notes")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            let rel = path.strip_prefix(&vault).unwrap();
            notes.push(read_note(&vault, rel).unwrap());
        }
    }
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].trust_level(), TrustLevel::Verified);
}

#[test]
fn import_redact_masks_secrets_without_echoing_them() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("obsidian");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let secret = "AKIAIOSFODNN7EXAMPLE";
    write_file(
        &src.join("leaky.md"),
        &format!("# Leak\n\naws key {secret} in a note about oranges\n"),
    );

    let output = import_cmd(&src, &vault, &data)
        .arg("--redact")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout} stderr={stderr}");
    assert!(!stdout.contains(secret) && !stderr.contains(secret));

    let store = MemoryStore::open(StoreConfig {
        vault_root: vault.clone(),
        data_dir: data,
    })
    .unwrap();
    let hits = store
        .search(&wardmem::SearchQuery {
            query: "oranges".to_string(),
            namespace: Some("notes".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: true,
            as_of: None,
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    let note = store.get(&hits[0].id).unwrap();
    assert!(!note.body.contains(secret));
    assert!(note.body.contains("[REDACTED]"));
}
