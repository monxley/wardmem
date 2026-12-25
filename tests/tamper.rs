mod common;

use std::fs;

use common::draft_write;

#[test]
fn verify_detects_single_byte_note_modification() {
    let mut env = common::TestEnv::new();
    let written = env
        .store
        .write(draft_write("borisoff", "Tamper note", "original body text"))
        .unwrap();
    let report = env.store.verify().unwrap();
    assert!(report.ok, "{report:?}");

    let path = env.vault.join(&written.path);
    let mut bytes = fs::read(&path).unwrap();
    let idx = bytes.len() - 2;
    bytes[idx] ^= 0x01;
    fs::write(&path, bytes).unwrap();

    let report = env.store.verify().unwrap();
    assert!(!report.ok);
    let failure = report.failure.expect("failure");
    assert_eq!(failure.seq, 1);
    assert!(
        failure.reason.contains("modified") || failure.reason.contains("hash"),
        "{}",
        failure.reason
    );
}

#[test]
fn verify_detects_reordered_audit_lines() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("borisoff", "One", "alpha token"))
        .unwrap();
    env.store
        .write(draft_write("borisoff", "Two", "beta token"))
        .unwrap();
    env.store
        .write(draft_write("borisoff", "Three", "gamma token"))
        .unwrap();

    let audit = env.data.join("audit.jsonl");
    let text = fs::read_to_string(&audit).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.swap(1, 2);
    fs::write(&audit, format!("{}\n", lines.join("\n"))).unwrap();

    let report = env.store.verify().unwrap();
    assert!(!report.ok);
    let failure = report.failure.expect("failure");
    assert_eq!(failure.seq, 3);
}

#[test]
fn verify_detects_deleted_audit_line() {
    let mut env = common::TestEnv::new();
    env.store
        .write(draft_write("borisoff", "One", "alpha token"))
        .unwrap();
    env.store
        .write(draft_write("borisoff", "Two", "beta token"))
        .unwrap();
    env.store
        .write(draft_write("borisoff", "Three", "gamma token"))
        .unwrap();

    let audit = env.data.join("audit.jsonl");
    let text = fs::read_to_string(&audit).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let kept = [lines[0], lines[2]].join("\n");
    fs::write(&audit, format!("{kept}\n")).unwrap();

    let report = env.store.verify().unwrap();
    assert!(!report.ok);
    let failure = report.failure.expect("failure");
    assert_eq!(failure.seq, 3);
}
