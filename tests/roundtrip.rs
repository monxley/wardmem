mod common;

use std::fs;

use wardmem::path::resolve_in_vault;
use wardmem::vault::{read_note, Note};

#[test]
fn frontmatter_roundtrip_preserves_unknown_keys_tags_date_agent_and_wikilinks() {
    let raw = r#"---
tags:
  - borisoff
  - решение
date: 2026-12-25
agent: research-agent
custom_owner_field: keep-me
id: 01JK3Q9V6M7Y3Z8N2P4R5T6W7X
namespace: borisoff
title: Короткий заголовок
trust_level: agent_draft
origin_kind: agent
---

# Короткий заголовок

Текст заметки. Связь с [[Решения/_индекс]] и [[Решения/foo|алиас]].
"#;

    let note = Note::parse(raw).expect("parse");
    assert!(note.has_frontmatter);
    assert_eq!(
        note.tags(),
        vec!["borisoff".to_string(), "решение".to_string()]
    );
    assert_eq!(note.get_str("date").as_deref(), Some("2026-12-25"));
    assert_eq!(note.get_str("agent").as_deref(), Some("research-agent"));
    assert_eq!(
        note.get_str("custom_owner_field").as_deref(),
        Some("keep-me")
    );
    assert!(note.body.contains("[[Решения/_индекс]]"));
    assert!(note.body.contains("[[Решения/foo|алиас]]"));

    let rendered = note.render().expect("render");
    let again = Note::parse(&rendered).expect("reparse");
    assert_eq!(again.tags(), note.tags());
    assert_eq!(again.get_str("date"), note.get_str("date"));
    assert_eq!(again.get_str("agent"), note.get_str("agent"));
    assert_eq!(
        again.get_str("custom_owner_field").as_deref(),
        Some("keep-me")
    );
    assert!(again.body.contains("[[Решения/_индекс]]"));
    assert!(again.body.contains("[[Решения/foo|алиас]]"));
}

#[test]
fn plain_markdown_without_frontmatter_is_accepted_and_read_does_not_mutate() {
    let env = common::TestEnv::new();
    let relative = std::path::Path::new("inbox/plain.md");
    let path = resolve_in_vault(&env.vault, relative).expect("path");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "# Plain note\n\nSee [[Команда/_индекс|команда]].\n";
    fs::write(&path, original).unwrap();

    let note = read_note(&env.vault, relative).expect("read");
    assert!(!note.has_frontmatter);
    assert_eq!(note.body, original);
    assert!(note.body.contains("[[Команда/_индекс|команда]]"));

    let after = fs::read_to_string(&path).unwrap();
    assert_eq!(after, original);

    let rendered = note.render().expect("render plain");
    assert_eq!(rendered, original);
}
