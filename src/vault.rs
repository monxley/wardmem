use std::fs;
use std::path::Path;

use yaml_serde::{Mapping, Value};

use crate::error::{Error, Result};
use crate::hash::canonical_note_hash;
use crate::path::resolve_in_vault;
use crate::types::{OriginKind, TrustLevel};

pub const KNOWN_KEYS: &[&str] = &[
    "id",
    "namespace",
    "title",
    "tags",
    "author",
    "purpose",
    "local_time",
    "date",
    "agent",
    "trust_level",
    "origin_kind",
    "source_agent",
    "source_ref",
    "supersedes",
    "valid_from",
    "valid_to",
    "revision",
    "hash",
    "prev_hash",
    "recorded_at",
    "parent_hashes",
    "dag_hash",
    "entity",
    "attribute",
    "authority",
    "belief_state",
    "source_kind",
    "taint",
    "derived_from",
    "phase",
    "pinned",
    "summary",
    "trust_vector",
    "anomaly_score",
    "content_fp",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub path: Option<std::path::PathBuf>,
    pub has_frontmatter: bool,
    pub raw: Mapping,
    pub body: String,
}

impl Note {
    pub fn parse(text: &str) -> Result<Self> {
        let normalized = text.strip_prefix('\u{feff}').unwrap_or(text);
        if let Some((yaml, body)) = split_frontmatter(normalized) {
            let value: Value = if yaml.trim().is_empty() {
                Value::Mapping(Mapping::new())
            } else {
                yaml_serde::from_str(yaml)?
            };
            let raw = match value {
                Value::Mapping(map) => map,
                Value::Null => Mapping::new(),
                other => {
                    return Err(Error::Message(format!(
                        "frontmatter must be a YAML mapping, got {other:?}"
                    )));
                }
            };
            Ok(Self {
                path: None,
                has_frontmatter: true,
                raw,
                body: body.to_string(),
            })
        } else {
            Ok(Self {
                path: None,
                has_frontmatter: false,
                raw: Mapping::new(),
                body: normalized.to_string(),
            })
        }
    }

    pub fn render(&self) -> Result<String> {
        if !self.has_frontmatter && self.raw.is_empty() {
            return Ok(self.body.clone());
        }
        let yaml = yaml_serde::to_string(&Value::Mapping(self.raw.clone()))?;
        let yaml = yaml.trim_start_matches("---\n").trim_end();
        let mut out = String::from("---\n");
        out.push_str(yaml);
        out.push('\n');
        out.push_str("---\n");
        out.push_str(&self.body);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }

    pub fn get_str(&self, key: &str) -> Option<String> {
        match self.raw.get(Value::String(key.to_string())) {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            Some(Value::Bool(b)) => Some(b.to_string()),
            Some(Value::Null) | None => None,
            Some(other) => yaml_serde::to_string(other)
                .ok()
                .map(|s| s.trim().to_string()),
        }
    }

    pub fn set_str(&mut self, key: &str, value: impl Into<String>) {
        self.has_frontmatter = true;
        self.raw
            .insert(Value::String(key.to_string()), Value::String(value.into()));
    }

    pub fn set_null(&mut self, key: &str) {
        self.has_frontmatter = true;
        self.raw.insert(Value::String(key.to_string()), Value::Null);
    }

    pub fn set_u32(&mut self, key: &str, value: u32) {
        self.has_frontmatter = true;
        self.raw
            .insert(Value::String(key.to_string()), Value::Number(value.into()));
    }

    pub fn set_tags(&mut self, tags: &[String]) {
        self.set_list("tags", tags);
    }

    pub fn set_list(&mut self, key: &str, values: &[String]) {
        self.has_frontmatter = true;
        let seq = values
            .iter()
            .map(|t| Value::String(t.clone()))
            .collect::<Vec<_>>();
        self.raw
            .insert(Value::String(key.to_string()), Value::Sequence(seq));
    }

    pub fn get_list(&self, key: &str) -> Vec<String> {
        match self.raw.get(Value::String(key.to_string())) {
            Some(Value::Sequence(items)) => items
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect(),
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    pub fn set_bool(&mut self, key: &str, value: bool) {
        self.has_frontmatter = true;
        self.raw
            .insert(Value::String(key.to_string()), Value::Bool(value));
    }

    pub fn get_bool(&self, key: &str) -> bool {
        match self.raw.get(Value::String(key.to_string())) {
            Some(Value::Bool(v)) => *v,
            Some(Value::String(s)) => matches!(s.as_str(), "true" | "1" | "yes"),
            _ => false,
        }
    }

    pub fn tags(&self) -> Vec<String> {
        match self.raw.get(Value::String("tags".to_string())) {
            Some(Value::Sequence(items)) => items
                .iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    pub fn id(&self) -> Option<String> {
        self.get_str("id")
    }

    pub fn namespace(&self) -> Option<String> {
        self.get_str("namespace")
    }

    pub fn title(&self) -> String {
        if let Some(title) = self.get_str("title") {
            return title;
        }
        for line in self.body.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("# ") {
                return rest.trim().to_string();
            }
        }
        String::new()
    }

    pub fn trust_level(&self) -> TrustLevel {
        self.get_str("trust_level")
            .and_then(|s| TrustLevel::parse(&s).ok())
            .unwrap_or(TrustLevel::AgentDraft)
    }

    pub fn origin_kind(&self) -> OriginKind {
        self.get_str("origin_kind")
            .and_then(|s| OriginKind::parse(&s).ok())
            .unwrap_or(OriginKind::Owner)
    }

    pub fn revision(&self) -> u32 {
        self.get_str("revision")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1)
    }

    pub fn content_hash(&self) -> Result<String> {
        canonical_note_hash(&self.raw, &self.body)
    }

    pub fn extra_keys(&self) -> Vec<String> {
        self.raw
            .keys()
            .filter_map(|k| k.as_str().map(ToOwned::to_owned))
            .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
            .collect()
    }
}

pub fn split_frontmatter(text: &str) -> Option<(&str, &str)> {
    let rest = if let Some(rest) = text.strip_prefix("---\n") {
        rest
    } else if let Some(rest) = text.strip_prefix("---\r\n") {
        rest
    } else {
        return None;
    };

    let mut search_from = 0;
    while let Some(rel) = rest[search_from..].find("\n---") {
        let idx = search_from + rel;
        let after = &rest[idx + 4..];
        if after.is_empty() || after.starts_with('\n') || after.starts_with("\r\n") {
            let yaml = &rest[..idx];
            let body = if let Some(body) = after.strip_prefix("\r\n") {
                body
            } else if let Some(body) = after.strip_prefix('\n') {
                body
            } else {
                after
            };
            return Some((yaml, body));
        }
        search_from = idx + 4;
    }
    None
}

pub fn read_note(vault_root: &Path, relative: &Path) -> Result<Note> {
    let path = resolve_in_vault(vault_root, relative)?;
    let bytes_before = fs::read(&path)?;
    let text = String::from_utf8(bytes_before.clone())
        .map_err(|e| Error::Message(format!("note is not valid UTF-8: {e}")))?;
    let mut note = Note::parse(&text)?;
    note.path = Some(path.clone());
    let bytes_after = fs::read(&path)?;
    if bytes_before != bytes_after {
        return Err(Error::Message(
            "reading a note mutated the original file".to_string(),
        ));
    }
    Ok(note)
}

pub fn write_note(vault_root: &Path, relative: &Path, note: &Note) -> Result<()> {
    let path = resolve_in_vault(vault_root, relative)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        return Err(Error::Message(format!(
            "refusing to overwrite existing version file {}",
            path.display()
        )));
    }
    fs::write(&path, note.render()?)?;
    Ok(())
}

pub fn extract_wikilinks(body: &str) -> Vec<(String, Option<String>)> {
    let mut links = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            let Some(after_open) = body.get(i + 2..) else {
                i += 1;
                continue;
            };
            if let Some(end) = after_open.find("]]") {
                let inner = &after_open[..end];
                if let Some((target, alias)) = inner.split_once('|') {
                    links.push((target.to_string(), Some(alias.to_string())));
                } else {
                    links.push((inner.to_string(), None));
                }
                i += 2 + end + 2;
                continue;
            }
        }
        i += 1;
    }
    links
}
