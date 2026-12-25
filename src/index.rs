use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

use crate::clock::{normalize_timestamp, now_rfc3339};
use crate::error::Result;
use crate::types::TrustLevel;
use crate::vault::{extract_wikilinks, Note};

#[derive(Debug, Clone)]
pub struct IndexedNote {
    pub id: String,
    pub namespace: String,
    pub path: String,
    pub title: String,
    pub body: String,
    pub tags: String,
    pub trust_level: TrustLevel,
    pub origin_kind: String,
    pub source_agent: Option<String>,
    pub source_ref: Option<String>,
    pub hash: String,
    pub supersedes: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub revision: u32,
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub query: String,
    pub namespace: Option<String>,
    pub min_trust: TrustLevel,
    pub include_quarantined: bool,
    pub as_of: Option<String>,
    pub limit: usize,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            query: String::new(),
            namespace: None,
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    pub id: String,
    pub namespace: String,
    pub title: String,
    pub snippet: String,
    pub trust_level: TrustLevel,
    pub score: f64,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

pub struct Index {
    path: PathBuf,
    conn: Connection,
}

impl Index {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let mut index = Self { path, conn };
        index.init_schema()?;
        Ok(index)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn recreate(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        remove_db_files(&path)?;
        Self::open(path)
    }

    fn init_schema(&mut self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS notes (
                id TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                path TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                tags TEXT NOT NULL,
                trust_level TEXT NOT NULL,
                origin_kind TEXT NOT NULL,
                source_agent TEXT,
                source_ref TEXT,
                hash TEXT NOT NULL,
                supersedes TEXT,
                valid_from TEXT,
                valid_to TEXT,
                revision INTEGER NOT NULL
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(
                id UNINDEXED,
                namespace UNINDEXED,
                title,
                body,
                tags,
                tokenize = 'unicode61'
            );
            CREATE TABLE IF NOT EXISTS links (
                from_id TEXT NOT NULL,
                target TEXT NOT NULL,
                alias TEXT
            );
            "#,
        )?;
        Ok(())
    }

    pub fn clear(&mut self) -> Result<()> {
        self.conn
            .execute_batch("DELETE FROM notes; DELETE FROM notes_fts; DELETE FROM links;")?;
        Ok(())
    }

    pub fn upsert_note(&mut self, note: &IndexedNote) -> Result<()> {
        self.conn
            .execute("DELETE FROM notes WHERE id = ?1", params![note.id])?;
        self.conn
            .execute("DELETE FROM notes_fts WHERE id = ?1", params![note.id])?;
        self.conn
            .execute("DELETE FROM links WHERE from_id = ?1", params![note.id])?;

        self.conn.execute(
            r#"
            INSERT INTO notes (
                id, namespace, path, title, body, tags, trust_level, origin_kind,
                source_agent, source_ref, hash, supersedes, valid_from, valid_to, revision
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            "#,
            params![
                note.id,
                note.namespace,
                note.path,
                note.title,
                note.body,
                note.tags,
                note.trust_level.as_str(),
                note.origin_kind,
                note.source_agent,
                note.source_ref,
                note.hash,
                note.supersedes,
                note.valid_from,
                note.valid_to,
                note.revision,
            ],
        )?;
        self.conn.execute(
            "INSERT INTO notes_fts (id, namespace, title, body, tags) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![note.id, note.namespace, note.title, note.body, note.tags],
        )?;
        for (target, alias) in extract_wikilinks(&note.body) {
            self.conn.execute(
                "INSERT INTO links (from_id, target, alias) VALUES (?1, ?2, ?3)",
                params![note.id, target, alias],
            )?;
        }
        Ok(())
    }

    pub fn set_valid_to(&mut self, id: &str, valid_to: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE notes SET valid_to = ?1 WHERE id = ?2",
            params![normalize_timestamp(valid_to), id],
        )?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<IndexedNote>> {
        self.conn
            .query_row(
                r#"
                SELECT id, namespace, path, title, body, tags, trust_level, origin_kind,
                       source_agent, source_ref, hash, supersedes, valid_from, valid_to, revision
                FROM notes WHERE id = ?1
                "#,
                params![id],
                row_to_note,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn all_notes(&self) -> Result<Vec<IndexedNote>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT id, namespace, path, title, body, tags, trust_level, origin_kind,
                   source_agent, source_ref, hash, supersedes, valid_from, valid_to, revision
            FROM notes
            "#,
        )?;
        let rows = stmt.query_map([], row_to_note)?;
        let mut notes = Vec::new();
        for row in rows {
            notes.push(row?);
        }
        Ok(notes)
    }

    pub fn apply_supersede_windows(&mut self) -> Result<Vec<String>> {
        let notes = self.all_notes()?;
        let by_id: HashMap<&str, &IndexedNote> =
            notes.iter().map(|note| (note.id.as_str(), note)).collect();
        let mut warnings = Vec::new();
        for note in &notes {
            let Some(prev_id) = &note.supersedes else {
                continue;
            };
            let Some(valid_from) = &note.valid_from else {
                continue;
            };
            let Some(prev) = by_id.get(prev_id.as_str()) else {
                continue;
            };
            if prev.namespace != note.namespace {
                warnings.push(cross_namespace_supersede_warning(
                    &note.id,
                    &note.namespace,
                    prev_id,
                    Some(&prev.namespace),
                ));
                continue;
            }
            self.set_valid_to(prev_id, valid_from)?;
        }
        Ok(warnings)
    }

    pub fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>> {
        self.search_scoped(query, None)
    }

    pub fn search_scoped(
        &self,
        query: &SearchQuery,
        allowed_namespaces: Option<&[String]>,
    ) -> Result<Vec<SearchHit>> {
        self.search_scoped_deadline(query, allowed_namespaces, None)
    }

    pub fn search_scoped_deadline(
        &self,
        query: &SearchQuery,
        allowed_namespaces: Option<&[String]>,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<SearchHit>> {
        let fts = fts_query(&query.query);
        if fts.is_empty() {
            return Ok(Vec::new());
        }
        let limit = query.limit.clamp(1, 50) as i64;
        let as_of = normalize_timestamp(query.as_of.as_deref().unwrap_or(&now_rfc3339()));
        let min_rank = trust_rank(query.min_trust);
        let include_quarantined = if query.include_quarantined { 1 } else { 0 };

        let scoped: Vec<String> = allowed_namespaces
            .unwrap_or(&[])
            .iter()
            .filter(|ns| ns.as_str() != "*")
            .cloned()
            .collect();
        let restrict = allowed_namespaces.is_some()
            && !allowed_namespaces.unwrap_or(&[]).iter().any(|ns| ns == "*");
        if restrict && scoped.is_empty() {
            return Ok(Vec::new());
        }

        let mut sql = String::from(
            r#"
            SELECT n.id, n.namespace, n.title, n.body, n.trust_level, n.valid_from, n.valid_to,
                   bm25(notes_fts) AS score
            FROM notes_fts
            JOIN notes n ON n.id = notes_fts.id
            WHERE notes_fts MATCH ?1
              AND (n.valid_from IS NULL OR n.valid_from <= ?2)
              AND (n.valid_to IS NULL OR n.valid_to > ?2)
              AND (?3 = 1 OR n.trust_level != 'quarantined')
              AND (
                    CASE n.trust_level
                        WHEN 'verified' THEN 2
                        WHEN 'agent_draft' THEN 1
                        ELSE 0
                    END
                  ) >= ?4
            "#,
        );
        let mut next_idx = 5;
        if query.namespace.is_some() {
            sql.push_str(&format!(" AND n.namespace = ?{next_idx}"));
            next_idx += 1;
        }
        if restrict {
            let placeholders: Vec<String> = (0..scoped.len())
                .map(|i| format!("?{}", next_idx + i))
                .collect();
            sql.push_str(&format!(
                " AND n.namespace IN ({})",
                placeholders.join(", ")
            ));
            next_idx += scoped.len();
        }
        sql.push_str(&format!(" ORDER BY score ASC, n.id ASC LIMIT ?{next_idx}"));

        let interrupt = deadline.map(|deadline| {
            let handle = self.conn.get_interrupt_handle();
            let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done_flag = done.clone();
            let waiter = std::thread::spawn(move || {
                while !done_flag.load(std::sync::atomic::Ordering::Relaxed) {
                    if std::time::Instant::now() >= deadline {
                        handle.interrupt();
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            });
            (done, waiter)
        });
        let search_result = (|| {
            let mut stmt = self.conn.prepare(&sql)?;
            let mut hits = Vec::new();
            let mut values: Vec<rusqlite::types::Value> = vec![
                fts.into(),
                as_of.into(),
                include_quarantined.into(),
                min_rank.into(),
            ];
            if let Some(ns) = &query.namespace {
                values.push(ns.clone().into());
            }
            if restrict {
                for ns in &scoped {
                    values.push(ns.clone().into());
                }
            }
            values.push(limit.into());

            let mut rows = stmt.query(rusqlite::params_from_iter(values))?;
            loop {
                match rows.next() {
                    Ok(Some(row)) => {
                        let body: String = row.get(3)?;
                        let trust_raw: String = row.get(4)?;
                        let trust_level =
                            TrustLevel::parse(&trust_raw).unwrap_or(TrustLevel::Quarantined);
                        hits.push(SearchHit {
                            id: row.get(0)?,
                            namespace: row.get(1)?,
                            title: row.get(2)?,
                            snippet: snippet(&body, &query.query),
                            trust_level,
                            score: row.get(7)?,
                            valid_from: row.get(5)?,
                            valid_to: row.get(6)?,
                        });
                    }
                    Ok(None) => break,
                    Err(err) if is_sqlite_interrupt(&err) => break,
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(hits)
        })();
        if let Some((done, waiter)) = interrupt {
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = waiter.join();
        }
        search_result
    }
}

fn is_sqlite_interrupt(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::OperationInterrupted
    )
}

pub fn cross_namespace_supersede_warning(
    note_id: &str,
    note_namespace: &str,
    prev_id: &str,
    prev_namespace: Option<&str>,
) -> String {
    match prev_namespace {
        Some(prev_namespace) => format!(
            "warning: cross-namespace supersedes ignored: note {note_id} in namespace {note_namespace} cannot supersede {prev_id} in namespace {prev_namespace}; valid_to was not updated"
        ),
        None => format!(
            "warning: cross-namespace supersedes ignored: note {note_id} in namespace {note_namespace} references {prev_id} outside its namespace; valid_to was not updated"
        ),
    }
}

pub fn indexed_from_note(
    note: &Note,
    relative_path: &str,
    fallback_id: &str,
) -> Result<IndexedNote> {
    let id = note.id().unwrap_or_else(|| fallback_id.to_string());
    let namespace = note.namespace().unwrap_or_else(|| {
        relative_path
            .split('/')
            .next()
            .unwrap_or("default")
            .to_string()
    });
    let hash = match note.get_str("hash") {
        Some(h) => h,
        None => note.content_hash()?,
    };
    Ok(IndexedNote {
        id,
        namespace,
        path: relative_path.to_string(),
        title: note.title(),
        body: note.body.clone(),
        tags: note.tags().join(" "),
        trust_level: note.trust_level(),
        origin_kind: note.origin_kind().as_str().to_string(),
        source_agent: note
            .get_str("source_agent")
            .or_else(|| note.get_str("agent")),
        source_ref: note.get_str("source_ref"),
        hash,
        supersedes: note.get_str("supersedes"),
        valid_from: note
            .get_str("valid_from")
            .or_else(|| note.get_str("date"))
            .map(|ts| normalize_timestamp(&ts)),
        valid_to: note.get_str("valid_to").map(|ts| normalize_timestamp(&ts)),
        revision: note.revision(),
    })
}

fn row_to_note(row: &rusqlite::Row<'_>) -> rusqlite::Result<IndexedNote> {
    let trust_raw: String = row.get(6)?;
    Ok(IndexedNote {
        id: row.get(0)?,
        namespace: row.get(1)?,
        path: row.get(2)?,
        title: row.get(3)?,
        body: row.get(4)?,
        tags: row.get(5)?,
        trust_level: TrustLevel::parse(&trust_raw).unwrap_or(TrustLevel::Quarantined),
        origin_kind: row.get(7)?,
        source_agent: row.get(8)?,
        source_ref: row.get(9)?,
        hash: row.get(10)?,
        supersedes: row.get(11)?,
        valid_from: row.get(12)?,
        valid_to: row.get(13)?,
        revision: row.get::<_, i64>(14)? as u32,
    })
}

fn trust_rank(level: TrustLevel) -> i64 {
    match level {
        TrustLevel::Quarantined => 0,
        TrustLevel::AgentDraft => 1,
        TrustLevel::Verified => 2,
    }
}

fn fts_query(query: &str) -> String {
    query
        .split_whitespace()
        .map(|token| {
            let cleaned: String = token.chars().filter(|c| *c != '"').collect();
            format!("\"{cleaned}\"")
        })
        .filter(|t| t != "\"\"")
        .collect::<Vec<_>>()
        .join(" ")
}

fn snippet(body: &str, query: &str) -> String {
    let needle = query.split_whitespace().next().unwrap_or("").to_lowercase();
    if needle.is_empty() {
        return take_chars_prefix(body, 120);
    }
    if let Some((match_start, match_end)) = find_ci_range(body, &needle) {
        let start = byte_index_before_chars(body, match_start, 40);
        let end = byte_index_after_chars(body, match_end, 80);
        body[start..end].replace('\n', " ")
    } else {
        take_chars_prefix(body, 120)
    }
}

fn take_chars_prefix(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Case-insensitive match that returns a byte range in `haystack`.
///
/// `str::to_lowercase` can change both byte length and char count (`İ` → `i̇`),
/// so offsets from the lowercased copy are mapped back onto original char
/// boundaries before slicing.
fn find_ci_range(haystack: &str, needle_lower: &str) -> Option<(usize, usize)> {
    let lower = haystack.to_lowercase();
    let idx = lower.find(needle_lower)?;
    let start = map_lower_offset_to_original(haystack, &lower, idx, false);
    let end = map_lower_offset_to_original(haystack, &lower, idx + needle_lower.len(), true);
    Some((start, end.max(start)))
}

fn map_lower_offset_to_original(
    original: &str,
    lowered: &str,
    lower_offset: usize,
    ceil: bool,
) -> usize {
    if original.len() == lowered.len() {
        let clamped = lower_offset.min(original.len());
        return if ceil {
            ceil_char_boundary(original, clamped)
        } else {
            floor_char_boundary(original, clamped)
        };
    }

    let mut produced = 0usize;
    for (byte_idx, ch) in original.char_indices() {
        if produced == lower_offset {
            return byte_idx;
        }
        let added: usize = ch.to_lowercase().map(char::len_utf8).sum();
        if produced + added > lower_offset {
            return if ceil {
                byte_idx + ch.len_utf8()
            } else {
                byte_idx
            };
        }
        produced += added;
    }
    original.len()
}

fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn byte_index_before_chars(s: &str, byte_idx: usize, n_chars: usize) -> usize {
    let boundary = floor_char_boundary(s, byte_idx);
    if n_chars == 0 {
        return boundary;
    }
    s[..boundary]
        .char_indices()
        .rev()
        .nth(n_chars - 1)
        .map(|(i, _)| i)
        .unwrap_or(0)
}

fn byte_index_after_chars(s: &str, byte_idx: usize, n_chars: usize) -> usize {
    let boundary = ceil_char_boundary(s, byte_idx);
    s[boundary..]
        .char_indices()
        .nth(n_chars)
        .map(|(i, _)| boundary + i)
        .unwrap_or(s.len())
}

pub fn remove_db_files(path: &Path) -> Result<()> {
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            path.to_path_buf()
        } else {
            PathBuf::from(format!("{}{suffix}", path.display()))
        };
        if candidate.exists() {
            std::fs::remove_file(candidate)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::snippet;

    fn assert_snippet_from_body(body: &str, query: &str) -> String {
        let snippet = snippet(body, query);
        let flat_body = body.replace('\n', " ");
        assert!(
            flat_body.contains(&snippet),
            "snippet {snippet:?} is not a contiguous slice of the body"
        );
        snippet
    }

    #[test]
    fn snippet_truncation_is_utf8_safe_on_cyrillic() {
        let body = "Контекст до совпадения. Единая точка общения запрет переключения. Хвост после совпадения чтобы сниппет обрезался по байтам и раньше паниковал.";
        let query = "Единая точка общения запрет переключения";
        let snippet = assert_snippet_from_body(body, query);
        assert!(snippet.contains("Единая"));
    }

    #[test]
    fn snippet_handles_long_russian_and_mixed_scripts() {
        let samples = [
            (
                "Единая точка общения запрет переключения каналов и повторных уведомлений в одном месте.",
                "Единая точка общения запрет переключения",
            ),
            (
                "Язык общения и часовой пояс владельца: русский, Europe/Moscow, без автопереключения.",
                "Язык общения и часовой пояс владельца",
            ),
            (
                "Mixed 🚀 заметка with emoji, CJK 日本語, and punctuation «ёлочки» — плюс хвост после совпадения чтобы окно сниппета пересекло многобайтовые символы.",
                "заметка",
            ),
        ];
        for (body, query) in samples {
            let snippet = assert_snippet_from_body(body, query);
            assert!(!snippet.is_empty());
        }
    }

    #[test]
    fn snippet_fallback_prefix_is_char_safe() {
        let body = "Язык общения и часовой пояс владельца. ".repeat(8);
        let snippet = snippet(&body, "отсутствующийтокен");
        assert_eq!(snippet.chars().count(), 120);
        assert!(body.starts_with(&snippet));
    }

    #[test]
    fn snippet_maps_case_folding_that_changes_utf8_length() {
        let body = "prefix İstanbul and more trailing context after the match so truncation still happens around a length-changing lowercase.";
        let snippet = snippet(body, "İstanbul");
        assert!(snippet.contains("İstanbul") || snippet.to_lowercase().contains("i"));
        let flat = body.replace('\n', " ");
        assert!(flat.contains(&snippet));
    }
}
