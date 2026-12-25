mod common;

use std::fs;
use std::os::unix::fs::symlink;

use wardmem::path::resolve_in_vault;
use wardmem::vault::read_note;
use wardmem::Error;

#[test]
fn parent_dir_traversal_is_rejected() {
    let env = common::TestEnv::new();
    let err = resolve_in_vault(&env.vault, std::path::Path::new("../secret.md")).unwrap_err();
    match err {
        Error::PathEscape(_) => {}
        other => panic!("expected path escape, got {other}"),
    }
}

#[test]
fn symlink_escaping_vault_root_is_rejected() {
    let env = common::TestEnv::new();
    let outside = env._tmp.path().join("outside.md");
    fs::write(&outside, "secret outside vault\n").unwrap();
    fs::create_dir_all(&env.vault).unwrap();
    let link = env.vault.join("escape.md");
    symlink(&outside, &link).unwrap();

    let err = resolve_in_vault(&env.vault, std::path::Path::new("escape.md")).unwrap_err();
    match err {
        Error::PathEscape(_) => {}
        other => panic!("expected path escape, got {other}"),
    }

    let err = read_note(&env.vault, std::path::Path::new("escape.md")).unwrap_err();
    match err {
        Error::PathEscape(_) => {}
        other => panic!("expected path escape on read, got {other}"),
    }
}
