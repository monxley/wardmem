use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;
use yaml_serde::Value;

use crate::error::{Error, Result};
use crate::guard::{scan_text, GuardMode};
use crate::path::validate_namespace;
use crate::store::{MemoryStore, WriteRequest};
use crate::types::{OriginKind, TrustLevel};
use crate::vault::{Note, KNOWN_KEYS};

#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub src: PathBuf,
    pub namespace: String,
    pub dry_run: bool,
    pub trust: TrustLevel,
    pub redact: bool,
}

#[derive(Debug, Clone)]
pub struct ImportSkip {
    pub path: String,
    pub rule_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped: Vec<ImportSkip>,
    pub dry_run: bool,
}

pub fn import_obsidian(
    store: Option<&mut MemoryStore>,
    options: &ImportOptions,
) -> Result<ImportReport> {
    validate_namespace(&options.namespace)?;
    if !matches!(options.trust, TrustLevel::AgentDraft | TrustLevel::Verified) {
        return Err(Error::Message(
            "import trust must be agent_draft or verified".to_string(),
        ));
    }
    if !options.src.is_dir() {
        return Err(Error::Message(format!(
            "obsidian source is not a directory: {}",
            options.src.display()
        )));
    }

    let files = collect_markdown(&options.src)?;
    let mut report = ImportReport {
        imported: 0,
        skipped: Vec::new(),
        dry_run: options.dry_run,
    };

    let mode = if options.redact {
        GuardMode::Redact
    } else {
        store
            .as_ref()
            .map(|s| s.guard_mode())
            .unwrap_or(GuardMode::Reject)
    };

    let mut store = store;
    for relative in files {
        let source_path = options.src.join(&relative);
        let bytes_before = fs::read(&source_path)?;
        let text = String::from_utf8(bytes_before.clone()).map_err(|err| {
            Error::Message(format!(
                "note {} is not valid UTF-8: {err}",
                relative.display()
            ))
        })?;
        let bytes_after = fs::read(&source_path)?;
        if bytes_before != bytes_after {
            return Err(Error::Message(
                "reading a source note mutated the original file".to_string(),
            ));
        }

        let note = Note::parse(&text)?;
        let title = {
            let parsed = note.title();
            if parsed.is_empty() {
                relative
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("note")
                    .to_string()
            } else {
                parsed
            }
        };

        let scan_target = format!("{title}\n{}\n{text}", note.body);
        let mut scan = scan_text(&scan_target, mode);
        let rel = relative.to_string_lossy().replace('\\', "/");
        if scan.has_secrets() && mode == GuardMode::Reject {
            let rule_ids = scan.secret_rule_ids();
            if let Some(store) = store.as_mut() {
                store.log_reject_secret(&options.namespace, "local-owner", &rule_ids)?;
            }
            report.skipped.push(ImportSkip {
                path: rel,
                rule_ids,
            });
            continue;
        }

        if options.dry_run {
            report.imported += 1;
            continue;
        }

        let Some(store) = store.as_mut() else {
            return Err(Error::Message(
                "import requires an open store unless --dry-run is set".to_string(),
            ));
        };

        let mut body = note.body.clone();
        let mut extra = extra_frontmatter(&note);
        let mut tags = note.tags();
        let mut import_title = title;
        if scan.has_secrets() && mode == GuardMode::Redact {
            import_title = crate::guard::secrets::redact_secrets(&import_title);
            body = crate::guard::secrets::redact_secrets(&body);
            redact_mapping(&mut extra);
            tags = tags
                .into_iter()
                .map(|tag| crate::guard::secrets::redact_secrets(&tag))
                .collect();
            scan = scan_text(&format!("{import_title}\n{body}"), mode);
            if scan.has_secrets() {
                let rule_ids = scan.secret_rule_ids();
                store.log_reject_secret(&options.namespace, "local-owner", &rule_ids)?;
                report.skipped.push(ImportSkip {
                    path: rel,
                    rule_ids,
                });
                continue;
            }
        }

        let mut req = WriteRequest::new(&options.namespace, import_title, body);
        req.origin_kind = OriginKind::Imported;
        req.source_ref = Some(rel);
        req.tags = tags;
        req.date = note.get_str("date");
        req.agent = note.get_str("agent");
        req.extra = extra;
        req.audit_op = Some("import".to_string());
        req.force_trust = Some(if scan.has_heuristics() {
            TrustLevel::Quarantined
        } else {
            options.trust
        });
        req.write_verified = options.trust == TrustLevel::Verified;
        store.write(req)?;
        report.imported += 1;
    }

    Ok(report)
}

fn extra_frontmatter(note: &Note) -> yaml_serde::Mapping {
    let mut extra = yaml_serde::Mapping::new();
    for (key, value) in note.raw.iter() {
        let Some(name) = key.as_str() else {
            continue;
        };
        if KNOWN_KEYS.contains(&name) {
            continue;
        }
        extra.insert(key.clone(), value.clone());
    }
    extra
}

fn redact_mapping(map: &mut yaml_serde::Mapping) {
    let keys: Vec<Value> = map.keys().cloned().collect();
    for key in keys {
        if let Some(value) = map.get_mut(&key) {
            redact_value(value);
        }
    }
}

fn redact_value(value: &mut Value) {
    match value {
        Value::String(text) => {
            *text = crate::guard::secrets::redact_secrets(text);
        }
        Value::Sequence(items) => {
            for item in items {
                redact_value(item);
            }
        }
        Value::Mapping(map) => redact_mapping(map),
        Value::Tagged(tagged) => redact_value(&mut tagged.value),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn collect_markdown(src: &Path) -> Result<Vec<PathBuf>> {
    let root = fs::canonicalize(src)?;
    let mut files = Vec::new();
    let walker = WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            !entry.file_name().to_string_lossy().starts_with('.')
        });

    for entry in walker {
        let entry = entry.map_err(|err| Error::Message(err.to_string()))?;
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            let resolved =
                fs::canonicalize(path).map_err(|_| Error::PathEscape(path.to_path_buf()))?;
            if !resolved.starts_with(&root) {
                return Err(Error::PathEscape(path.to_path_buf()));
            }
            let resolved_meta = fs::symlink_metadata(&resolved)?;
            if !resolved_meta.file_type().is_file() {
                continue;
            }
            if resolved.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
        } else if !meta.file_type().is_file()
            || path.extension().and_then(|s| s.to_str()) != Some("md")
        {
            continue;
        }

        let relative = path
            .strip_prefix(&root)
            .map_err(|_| Error::PathEscape(path.to_path_buf()))?;
        files.push(relative.to_path_buf());
    }
    files.sort();
    Ok(files)
}
