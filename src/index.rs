use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

use crate::clock::{normalize_timestamp, now_rfc3339};
use crate::error::Result;
use crate::types::TrustLevel;
use crate::vault::{extract_wikilinks, Note};

#[derive(Debug, Clone)]
pub struct IndexedNote {
    pub author: Option<String>,
    pub purpose: Option<String>,
    pub local_time: Option<String>,
    pub id: String,
    pub namespace: String,
    pub path: String,
    pub title: String,
    pub body: String,
    pub tags: String,
    pub tag_list: Vec<String>,
    pub trust_level: TrustLevel,
    pub origin_kind: String,
    pub source_agent: Option<String>,
    pub source_ref: Option<String>,
    pub hash: String,
    pub supersedes: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub revision: u32,
    pub recorded_at: Option<String>,
    pub parent_hashes: Vec<String>,
    pub dag_hash: Option<String>,
    pub entity: Option<String>,
    pub attribute: Option<String>,
    pub authority: String,
    pub belief_state: String,
    pub source_kind: String,
    pub taint: bool,
    pub derived_from: Vec<String>,
    pub phase: String,
    pub pinned: bool,
    pub superseded_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub include_superseded: Option<bool>,
    pub author: Option<String>,
    pub purpose: Option<String>,
    pub query: String,
    pub namespace: Option<String>,
    pub min_trust: TrustLevel,
    pub include_quarantined: bool,
    pub as_of: Option<String>,
    pub limit: usize,
}

impl SearchQuery {
    pub(crate) fn result_end(
        &self,
        closed: Option<String>,
        historical: Option<String>,
    ) -> Option<String> {
        if self.as_of.is_some() || self.include_superseded.unwrap_or(false) {
            closed.or(historical)
        } else {
            closed
        }
    }
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            include_superseded: None,
            author: None,
            purpose: None,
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
    pub author: Option<String>,
    pub purpose: Option<String>,
    pub local_time: Option<String>,
    pub id: String,
    pub namespace: String,
    pub title: String,
    pub snippet: String,
    pub trust_level: TrustLevel,
    pub score: f64,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OutboxEvent {
    pub event_id: String,
    pub ts: String,
    pub op: String,
    pub id: String,
    pub namespace: String,
    pub client_id: String,
    pub trust_level: String,
    pub content_hash: String,
    pub rule_ids: Vec<String>,
    pub txid: String,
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
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        crate::fsutil::set_private(&path)?;
        let mut index = Self { path, conn };
        index.init_schema()?;
        index.checkpoint_wal()?;
        Ok(index)
    }

    pub fn open_readonly(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if !path.exists() {
            return Err(crate::error::Error::Message(format!(
                "index is missing: {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        Ok(Self { path, conn })
    }

    pub fn checkpoint_wal(&self) -> Result<()> {
        self.conn.pragma_update(None, "wal_checkpoint", "PASSIVE")?;
        crate::fsutil::set_private(&self.path)?;
        crate::fsutil::set_private(&self.path.with_extension("sqlite-wal"))?;
        crate::fsutil::set_private(&PathBuf::from(format!("{}-wal", self.path.display())))?;
        crate::fsutil::set_private(&PathBuf::from(format!("{}-shm", self.path.display())))?;
        Ok(())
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
                revision INTEGER NOT NULL,
                recorded_at TEXT,
                parent_hashes TEXT,
                dag_hash TEXT,
                entity TEXT,
                attribute TEXT,
                authority TEXT,
                belief_state TEXT,
                source_kind TEXT,
                taint INTEGER NOT NULL DEFAULT 0,
                derived_from TEXT,
                phase TEXT,
                pinned INTEGER NOT NULL DEFAULT 0,
                author TEXT,
                purpose TEXT,
                local_time TEXT,
                superseded_at TEXT,
                tag_list TEXT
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
            CREATE TABLE IF NOT EXISTS vectors (
                id TEXT PRIMARY KEY,
                sketch BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS accesses (
                id TEXT NOT NULL,
                ts_unix REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS derived (
                child_id TEXT NOT NULL,
                parent_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS beliefs (
                belief_key TEXT PRIMARY KEY,
                winner_id TEXT,
                state TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS write_labels (
                ts_unix REAL NOT NULL,
                label TEXT NOT NULL,
                namespace TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS anomaly_baselines (
                namespace TEXT PRIMARY KEY,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rules_snapshots (
                version TEXT PRIMARY KEY,
                namespace TEXT NOT NULL,
                stamp INTEGER NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS rules_snapshots_ns
                ON rules_snapshots(namespace, stamp);
            CREATE TABLE IF NOT EXISTS audit_outbox (
                event_id TEXT PRIMARY KEY,
                ts TEXT NOT NULL,
                op TEXT NOT NULL,
                id TEXT NOT NULL,
                namespace TEXT NOT NULL,
                client_id TEXT NOT NULL,
                trust_level TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                rule_ids TEXT NOT NULL,
                txid TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS split_tx_notes (
                txid TEXT NOT NULL,
                id TEXT NOT NULL,
                hash TEXT NOT NULL,
                path TEXT NOT NULL,
                PRIMARY KEY (txid, id)
            );
            "#,
        )?;
        self.migrate_note_columns()?;
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS notes_successor ON notes(namespace,supersedes)",
            [],
        )?;
        self.migrate_write_label_namespace()?;
        let mut stmt = self.conn.prepare("PRAGMA table_info(audit_outbox)")?;
        let cols = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        drop(stmt);
        if !cols.iter().any(|col| col == "txid") {
            self.conn.execute(
                "ALTER TABLE audit_outbox ADD COLUMN txid TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        Ok(())
    }

    fn migrate_write_label_namespace(&self) -> Result<()> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(write_labels)")?;
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(|c| c.ok())
            .collect();
        if !cols.iter().any(|c| c == "namespace") {
            self.conn.execute(
                "ALTER TABLE write_labels ADD COLUMN namespace TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        Ok(())
    }

    fn migrate_note_columns(&self) -> Result<()> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(notes)")?;
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(|c| c.ok())
            .collect();
        let extras = [
            ("author", "TEXT"),
            ("tag_list", "TEXT"),
            ("purpose", "TEXT"),
            ("local_time", "TEXT"),
            ("superseded_at", "TEXT"),
            ("recorded_at", "TEXT"),
            ("parent_hashes", "TEXT"),
            ("dag_hash", "TEXT"),
            ("entity", "TEXT"),
            ("attribute", "TEXT"),
            ("authority", "TEXT"),
            ("belief_state", "TEXT"),
            ("source_kind", "TEXT"),
            ("taint", "INTEGER NOT NULL DEFAULT 0"),
            ("derived_from", "TEXT"),
            ("phase", "TEXT"),
            ("pinned", "INTEGER NOT NULL DEFAULT 0"),
        ];
        for (name, ty) in extras {
            if !cols.iter().any(|c| c == name) {
                self.conn
                    .execute(&format!("ALTER TABLE notes ADD COLUMN {name} {ty}"), [])?;
            }
        }
        Ok(())
    }

    pub fn clear(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "DELETE FROM notes; DELETE FROM notes_fts; DELETE FROM links;
             DELETE FROM vectors; DELETE FROM accesses; DELETE FROM derived;
             DELETE FROM beliefs; DELETE FROM write_labels;
             DELETE FROM anomaly_baselines; DELETE FROM rules_snapshots;",
        )?;
        Ok(())
    }

    pub fn upsert_note(&mut self, note: &IndexedNote) -> Result<()> {
        self.conn
            .execute("DELETE FROM notes WHERE id = ?1", params![note.id])?;
        self.conn
            .execute("DELETE FROM notes_fts WHERE id = ?1", params![note.id])?;
        self.conn
            .execute("DELETE FROM links WHERE from_id = ?1", params![note.id])?;
        self.conn
            .execute("DELETE FROM vectors WHERE id = ?1", params![note.id])?;
        self.conn
            .execute("DELETE FROM derived WHERE child_id = ?1", params![note.id])?;

        self.conn.execute(
            r#"
            INSERT INTO notes (
                id, namespace, path, title, body, tags, trust_level, origin_kind,
                source_agent, source_ref, hash, supersedes, valid_from, valid_to, revision,
                recorded_at, parent_hashes, dag_hash, entity, attribute, authority,
                belief_state, source_kind, taint, derived_from, phase, pinned,
                author, purpose, local_time, tag_list
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                      ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31)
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
                note.recorded_at,
                encode_list(&note.parent_hashes),
                note.dag_hash,
                note.entity,
                note.attribute,
                note.authority,
                note.belief_state,
                note.source_kind,
                if note.taint { 1 } else { 0 },
                encode_list(&note.derived_from),
                note.phase,
                if note.pinned { 1 } else { 0 },
                note.author,
                note.purpose,
                note.local_time,
                encode_list(&note.tag_list),
            ],
        )?;
        let sketch = crate::engine::binary_quantize(&format!("{} {}", note.title, note.body));
        self.conn.execute(
            "INSERT INTO vectors (id, sketch) VALUES (?1, ?2)",
            params![note.id, sketch.as_slice()],
        )?;
        for parent in &note.derived_from {
            self.conn.execute(
                "INSERT INTO derived (child_id, parent_id) VALUES (?1, ?2)",
                params![note.id, parent],
            )?;
        }
        if let Some(recorded) = &note.recorded_at {
            let ts = crate::engine::unix_seconds(recorded);
            let exists: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM accesses WHERE id = ?1 AND ts_unix = ?2",
                params![note.id, ts],
                |row| row.get(0),
            )?;
            if exists == 0 {
                self.conn.execute(
                    "INSERT INTO accesses (id, ts_unix) VALUES (?1, ?2)",
                    params![note.id, ts],
                )?;
            }
        }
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

    // Derived historical boundaries must never become unconditional revocations.
    pub(crate) fn set_superseded_at(&self, id: &str, ts: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE notes SET superseded_at=?1 WHERE id=?2 AND (superseded_at IS NULL OR superseded_at>?1)",
            params![normalize_timestamp(ts),id],
        )?;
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
                       source_agent, source_ref, hash, supersedes, valid_from, valid_to, revision,
                       recorded_at, parent_hashes, dag_hash, entity, attribute, authority,
                       belief_state, source_kind, taint, derived_from, phase, pinned,
                author, purpose, local_time, tag_list, superseded_at
                FROM notes WHERE id = ?1
                "#,
                params![id],
                row_to_note,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn all_notes(&self) -> Result<Vec<IndexedNote>> {
        self.select_notes("", [])
    }

    pub(crate) fn candidates(&self, query: &SearchQuery) -> Result<Vec<IndexedNote>> {
        let mut filter = String::from(
            " WHERE (?1 IS NULL OR n.namespace=?1)
              AND (?2 IS NULL OR n.author=?2)
              AND (?3 IS NULL OR instr(n.purpose,?3)>0)",
        );
        if !query.include_superseded.unwrap_or(false) {
            filter.push_str(" AND (n.valid_to IS NULL OR (?5 IS NOT NULL AND n.valid_to > ?5))");
            filter.push_str(NO_SUCCESSOR);
            return self.select_notes(
                &filter,
                params![
                    query.namespace,
                    query.author,
                    query.purpose,
                    trust_rank(query.min_trust),
                    query.as_of.as_deref().map(normalize_timestamp)
                ],
            );
        }
        self.select_notes(
            &filter,
            params![query.namespace, query.author, query.purpose],
        )
    }

    fn select_notes(
        &self,
        filter: &str,
        bindings: impl rusqlite::Params,
    ) -> Result<Vec<IndexedNote>> {
        let mut stmt = self.conn.prepare(&format!(
            r#"
            SELECT id, namespace, path, title, body, tags, trust_level, origin_kind,
                   source_agent, source_ref, hash, supersedes, valid_from, valid_to, revision,
                   recorded_at, parent_hashes, dag_hash, entity, attribute, authority,
                   belief_state, source_kind, taint, derived_from, phase, pinned,
                author, purpose, local_time, tag_list, superseded_at
            FROM notes n {filter}
            "#
        ))?;
        let rows = stmt.query_map(bindings, row_to_note)?;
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
            if note.belief_state == "ACTIVE"
                && note.trust_level != TrustLevel::Quarantined
                && note.valid_to.is_none()
            {
                self.set_superseded_at(prev_id, valid_from)?;
            }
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
        validate_attribution(query.author.as_deref(), query.purpose.as_deref(), None)?;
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
                   bm25(notes_fts) AS score, n.author, n.purpose, n.local_time, n.superseded_at
            FROM notes_fts
            JOIN notes n ON n.id = notes_fts.id
            WHERE notes_fts MATCH ?1
              AND (n.valid_from IS NULL OR n.valid_from <= ?2)
              AND (?6 OR n.valid_to IS NULL OR (?5 IS NOT NULL AND n.valid_to > ?5))
              AND (?7 IS NULL OR n.author=?7)
              AND (?8 IS NULL OR instr(n.purpose,?8)>0)
              AND (?3 = 1 OR (n.trust_level != 'quarantined' AND COALESCE(n.belief_state,'ACTIVE') != 'QUARANTINED'))
              AND COALESCE(n.belief_state,'ACTIVE') != 'RETRACTED'
              AND (
                    CASE n.trust_level
                        WHEN 'verified' THEN 2
                        WHEN 'agent_draft' THEN 1
                        ELSE 0
                    END
                  ) >= ?4
            "#,
        );
        if !query.include_superseded.unwrap_or(false) {
            sql.push_str(NO_SUCCESSOR);
        }
        let mut next_idx = 9;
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
                query.as_of.as_deref().map(normalize_timestamp).into(),
                i64::from(query.include_superseded.unwrap_or(false)).into(),
                query.author.clone().into(),
                query.purpose.clone().into(),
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
                            valid_to: query.result_end(row.get(6)?, row.get(11)?),
                            author: row.get(8)?,
                            purpose: row.get(9)?,
                            local_time: row.get(10)?,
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

    pub fn set_belief_state(&mut self, id: &str, state: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE notes SET belief_state = ?1 WHERE id = ?2",
            params![state, id],
        )?;
        Ok(())
    }

    pub fn set_trust_level(&mut self, id: &str, trust: TrustLevel) -> Result<()> {
        self.conn.execute(
            "UPDATE notes SET trust_level = ?1 WHERE id = ?2",
            params![trust.as_str(), id],
        )?;
        Ok(())
    }

    pub fn record_access(&self, id: &str, ts_unix: f64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO accesses (id, ts_unix) VALUES (?1, ?2)",
            params![id, ts_unix],
        )?;
        Ok(())
    }

    pub fn sketches(&self) -> Result<HashMap<String, [u8; crate::engine::vector::VECTOR_BYTES]>> {
        let mut stmt = self.conn.prepare("SELECT id, sketch FROM vectors")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (id, blob) = row?;
            if blob.len() == crate::engine::vector::VECTOR_BYTES {
                let mut sketch = [0u8; crate::engine::vector::VECTOR_BYTES];
                sketch.copy_from_slice(&blob);
                out.insert(id, sketch);
            }
        }
        Ok(out)
    }

    pub fn save_baseline(&self, namespace: &str, payload: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO anomaly_baselines (namespace, payload) VALUES (?1, ?2)",
            params![namespace, payload],
        )?;
        Ok(())
    }

    pub fn load_baselines(&self) -> Result<HashMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT namespace, payload FROM anomaly_baselines")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (ns, payload) = row?;
            out.insert(ns, payload);
        }
        Ok(out)
    }

    pub fn with_immediate<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match f(self) {
            Ok(value) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(value)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn snapshot_exists(&self, version: &str) -> Result<bool> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM rules_snapshots WHERE version=?1",
                params![version],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn load_snapshot(&self, version: &str) -> Result<Option<crate::digest::VersionSnapshot>> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload FROM rules_snapshots WHERE version=?1",
                params![version],
                |row| row.get(0),
            )
            .optional()?;
        match payload {
            Some(raw) => Ok(serde_json::from_str(&raw).ok()),
            None => Ok(None),
        }
    }

    pub fn store_snapshot(
        &self,
        version: &str,
        snapshot: &crate::digest::VersionSnapshot,
    ) -> Result<()> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| {
            if self.snapshot_exists(version)? {
                return Ok(());
            }
            let stamp: i64 = self.conn.query_row(
                "SELECT COALESCE(MAX(stamp), 0) + 1 FROM rules_snapshots WHERE namespace=?1",
                params![snapshot.namespace],
                |row| row.get(0),
            )?;
            self.conn.execute(
                "INSERT OR IGNORE INTO rules_snapshots (version, namespace, stamp, payload) VALUES (?1, ?2, ?3, ?4)",
                params![
                    version,
                    snapshot.namespace,
                    stamp,
                    serde_json::to_string(snapshot)?
                ],
            )?;
            let keep = crate::digest::SNAPSHOT_KEEP_PER_NAMESPACE as i64;
            self.conn.execute(
                "DELETE FROM rules_snapshots WHERE namespace=?1 AND stamp <= (
                    SELECT COALESCE(MAX(stamp), 0) - ?2 FROM rules_snapshots WHERE namespace=?1
                )",
                params![snapshot.namespace, keep],
            )?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    pub fn enqueue_outbox(&self, event: &OutboxEvent) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO audit_outbox
             (event_id, ts, op, id, namespace, client_id, trust_level, content_hash, rule_ids, txid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.event_id,
                event.ts,
                event.op,
                event.id,
                event.namespace,
                event.client_id,
                event.trust_level,
                event.content_hash,
                serde_json::to_string(&event.rule_ids)?,
                event.txid
            ],
        )?;
        Ok(())
    }

    pub fn pending_outbox(&self) -> Result<Vec<OutboxEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT event_id, ts, op, id, namespace, client_id, trust_level, content_hash, rule_ids, txid
             FROM audit_outbox ORDER BY rowid",
        )?;
        let rows = stmt.query_map([], |row| {
            let rule_ids: String = row.get(8)?;
            Ok(OutboxEvent {
                event_id: row.get(0)?,
                ts: row.get(1)?,
                op: row.get(2)?,
                id: row.get(3)?,
                namespace: row.get(4)?,
                client_id: row.get(5)?,
                trust_level: row.get(6)?,
                content_hash: row.get(7)?,
                rule_ids: serde_json::from_str(&rule_ids).unwrap_or_default(),
                txid: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_split_tx(&self, txid: &str, id: &str, hash: &str, path: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO split_tx_notes (txid, id, hash, path) VALUES (?1, ?2, ?3, ?4)",
            params![txid, id, hash, path],
        )?;
        Ok(())
    }

    pub fn split_tx_note(&self, txid: &str, id: &str) -> Result<Option<(String, String)>> {
        let row = self
            .conn
            .query_row(
                "SELECT hash, path FROM split_tx_notes WHERE txid=?1 AND id=?2",
                params![txid, id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    pub fn split_tx_ids(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT txid FROM split_tx_notes ORDER BY txid")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn split_tx_rows(&self, txid: &str) -> Result<Vec<(String, String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, hash, path FROM split_tx_notes WHERE txid=?1")?;
        let rows = stmt.query_map(params![txid], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn clear_split_tx(&self, txid: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM split_tx_notes WHERE txid=?1", params![txid])?;
        Ok(())
    }

    pub fn delete_outbox(&self, event_id: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM audit_outbox WHERE event_id=?1",
            params![event_id],
        )?;
        Ok(())
    }

    pub fn snapshot_count(&self, namespace: &str) -> Result<u64> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM rules_snapshots WHERE namespace=?1",
            params![namespace],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    pub fn access_count(&self, id: &str) -> Result<u64> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM accesses WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    pub fn has_active_successor(&self, namespace: &str, id: &str) -> Result<bool> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM notes WHERE namespace=?1 AND supersedes=?2
                 AND COALESCE(belief_state,'ACTIVE')='ACTIVE' AND valid_to IS NULL
                 LIMIT 1",
                params![namespace, id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn accesses(&self, id: &str) -> Result<Vec<f64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT ts_unix FROM accesses WHERE id = ?1 ORDER BY ts_unix ASC")?;
        let rows = stmt.query_map(params![id], |row| row.get::<_, f64>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn record_write_label(&mut self, ts_unix: f64, label: &str) -> Result<()> {
        self.record_write_label_ns(ts_unix, label, "")
    }

    pub fn record_write_label_ns(
        &mut self,
        ts_unix: f64,
        label: &str,
        namespace: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO write_labels (ts_unix, label, namespace) VALUES (?1, ?2, ?3)",
            params![ts_unix, label, namespace],
        )?;
        Ok(())
    }

    pub fn write_label_counts(
        &self,
        since_unix: Option<f64>,
        until_unix: Option<f64>,
    ) -> Result<std::collections::HashMap<String, usize>> {
        self.write_label_counts_ns(None, since_unix, until_unix)
    }

    pub fn write_label_counts_ns(
        &self,
        namespace: Option<&str>,
        since_unix: Option<f64>,
        until_unix: Option<f64>,
    ) -> Result<std::collections::HashMap<String, usize>> {
        let mut stmt = self
            .conn
            .prepare("SELECT label, ts_unix, namespace FROM write_labels")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, String>(2).unwrap_or_default(),
            ))
        })?;
        let mut counts = std::collections::HashMap::new();
        for row in rows {
            let (label, ts, ns) = row?;
            if namespace
                .map(|wanted| ns == wanted || ns.is_empty())
                .unwrap_or(true)
                && since_unix.map(|s| ts >= s).unwrap_or(true)
                && until_unix.map(|u| ts < u).unwrap_or(true)
            {
                *counts.entry(label).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }

    pub fn graph_edges(&self) -> Result<Vec<(String, String)>> {
        let notes = self.all_notes()?;
        let by_title: HashMap<String, String> = notes
            .iter()
            .map(|note| (note.title.to_lowercase(), note.id.clone()))
            .collect();
        let mut edges = Vec::new();
        let mut stmt = self.conn.prepare("SELECT from_id, target FROM links")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (from, target) = row?;
            if let Some(to) = by_title.get(&target.to_lowercase()) {
                edges.push((from, to.clone()));
            } else if notes.iter().any(|note| note.id == target) {
                edges.push((from, target));
            }
        }
        for note in &notes {
            if let Some(prev) = &note.supersedes {
                edges.push((note.id.clone(), prev.clone()));
            }
            for parent in &note.derived_from {
                edges.push((note.id.clone(), parent.clone()));
            }
            if let (Some(entity), Some(_)) = (&note.entity, &note.attribute) {
                for other in &notes {
                    if other.id != note.id && other.entity.as_ref() == Some(entity) {
                        edges.push((note.id.clone(), other.id.clone()));
                    }
                }
            }
        }
        Ok(edges)
    }

    pub fn derived_map(&self) -> Result<HashMap<String, Vec<String>>> {
        let mut map = HashMap::new();
        for note in self.all_notes()? {
            map.insert(note.id, note.derived_from);
        }
        Ok(map)
    }

    pub fn set_belief_winner(
        &mut self,
        key: &str,
        winner: Option<&str>,
        state: &str,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO beliefs (belief_key, winner_id, state) VALUES (?1, ?2, ?3)",
            params![key, winner, state],
        )?;
        Ok(())
    }

    pub fn conflicts(&self) -> Result<Vec<(String, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT belief_key, state FROM beliefs WHERE state = 'CONFLICT'")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT id, belief_state FROM notes WHERE belief_state = 'CONFLICT'")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

/// Per-namespace SQLite files under `data_dir/ns/<namespace>/index.sqlite`.
pub fn namespace_index_path(data_dir: &Path, namespace: &str) -> PathBuf {
    data_dir.join("ns").join(namespace).join("index.sqlite")
}

pub struct NamespaceIndexes {
    data_dir: PathBuf,
    indexes: HashMap<String, Index>,
}

impl NamespaceIndexes {
    pub fn empty(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            indexes: HashMap::new(),
        }
    }

    pub fn open(data_dir: impl Into<PathBuf>) -> Result<Self> {
        let data_dir = data_dir.into();
        let mut indexes = HashMap::new();
        let ns_root = data_dir.join("ns");
        if ns_root.exists() {
            for entry in std::fs::read_dir(&ns_root)? {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let path = namespace_index_path(&data_dir, &name);
                if path.exists() {
                    indexes.insert(name, Index::open(path)?);
                }
            }
        }
        Ok(Self { data_dir, indexes })
    }

    pub fn ensure(&mut self, namespace: &str) -> Result<&mut Index> {
        if !self.indexes.contains_key(namespace) {
            let path = namespace_index_path(&self.data_dir, namespace);
            self.indexes
                .insert(namespace.to_string(), Index::open(path)?);
        }
        Ok(self.indexes.get_mut(namespace).expect("namespace index"))
    }

    pub fn get(&self, namespace: &str) -> Option<&Index> {
        self.indexes.get(namespace)
    }

    pub fn get_mut(&mut self, namespace: &str) -> Option<&mut Index> {
        self.indexes.get_mut(namespace)
    }

    pub fn namespaces(&self) -> Vec<String> {
        let mut names: Vec<String> = self.indexes.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn clear_all(&mut self) -> Result<()> {
        for index in self.indexes.values_mut() {
            index.clear()?;
        }
        Ok(())
    }

    pub fn drop_all(&mut self) -> Result<()> {
        let names = self.namespaces();
        self.indexes.clear();
        for name in names {
            remove_db_files(&namespace_index_path(&self.data_dir, &name))?;
        }
        Ok(())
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
        author: note.get_str("author"),
        purpose: note.get_str("purpose"),
        local_time: note.get_str("local_time"),
        superseded_at: None,
        tags: note.tags().join(" "),
        tag_list: note.tags(),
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
        recorded_at: note
            .get_str("recorded_at")
            .or_else(|| note.get_str("valid_from"))
            .or_else(|| note.get_str("date"))
            .map(|ts| normalize_timestamp(&ts)),
        parent_hashes: note.get_list("parent_hashes"),
        dag_hash: note.get_str("dag_hash"),
        entity: note.get_str("entity"),
        attribute: note.get_str("attribute"),
        authority: note
            .get_str("authority")
            .unwrap_or_else(|| "single_agent".to_string()),
        belief_state: note
            .get_str("belief_state")
            .unwrap_or_else(|| "ACTIVE".to_string()),
        source_kind: note
            .get_str("source_kind")
            .unwrap_or_else(|| note.origin_kind().as_str().to_string()),
        taint: note.get_bool("taint") || note.origin_kind().forces_quarantine(),
        derived_from: note.get_list("derived_from"),
        phase: note
            .get_str("phase")
            .unwrap_or_else(|| "episodic".to_string()),
        pinned: note.get_bool("pinned")
            || note.get_str("phase").as_deref() == Some("pinned")
            || note
                .tags()
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case("pinned")),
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
        superseded_at: row.get(31)?,
        tag_list: match row.get::<_, Option<String>>(30)? {
            Some(raw) => decode_list(Some(raw)),
            None => row
                .get::<_, String>(5)?
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
        },
        author: row.get(27)?,
        purpose: row.get(28)?,
        local_time: row.get(29)?,
        trust_level: TrustLevel::parse(&trust_raw).unwrap_or(TrustLevel::Quarantined),
        origin_kind: row.get(7)?,
        source_agent: row.get(8)?,
        source_ref: row.get(9)?,
        hash: row.get(10)?,
        supersedes: row.get(11)?,
        valid_from: row.get(12)?,
        valid_to: row.get(13)?,
        revision: row.get::<_, i64>(14)? as u32,
        recorded_at: row.get::<_, Option<String>>(15).unwrap_or(None),
        parent_hashes: decode_list(row.get::<_, Option<String>>(16).unwrap_or(None)),
        dag_hash: row.get::<_, Option<String>>(17).unwrap_or(None),
        entity: row.get::<_, Option<String>>(18).unwrap_or(None),
        attribute: row.get::<_, Option<String>>(19).unwrap_or(None),
        authority: row
            .get::<_, Option<String>>(20)
            .unwrap_or(None)
            .unwrap_or_else(|| "single_agent".to_string()),
        belief_state: row
            .get::<_, Option<String>>(21)
            .unwrap_or(None)
            .unwrap_or_else(|| "ACTIVE".to_string()),
        source_kind: row
            .get::<_, Option<String>>(22)
            .unwrap_or(None)
            .unwrap_or_else(|| "agent".to_string()),
        taint: row.get::<_, Option<i64>>(23).unwrap_or(None).unwrap_or(0) != 0,
        derived_from: decode_list(row.get::<_, Option<String>>(24).unwrap_or(None)),
        phase: row
            .get::<_, Option<String>>(25)
            .unwrap_or(None)
            .unwrap_or_else(|| "episodic".to_string()),
        pinned: row.get::<_, Option<i64>>(26).unwrap_or(None).unwrap_or(0) != 0,
    })
}

fn encode_list(values: &[String]) -> String {
    serde_json::to_string(values).unwrap_or_else(|_| "[]".to_string())
}

fn decode_list(raw: Option<String>) -> Vec<String> {
    raw.and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default()
}

// Both full-text and vector retrieval use the same trust-scoped anti-join.
const NO_SUCCESSOR: &str = " AND NOT EXISTS (
    SELECT 1 FROM notes b WHERE b.namespace=n.namespace AND b.supersedes=n.id
    AND (?5 IS NULL OR b.valid_from IS NULL OR b.valid_from<=?5)
    AND b.id<>n.id AND COALESCE(b.belief_state,'ACTIVE')='ACTIVE' AND b.valid_to IS NULL
    AND (b.trust_level='verified' OR (b.trust_level='agent_draft' AND ?4<=1)))";

pub(crate) fn validate_attribution(
    author: Option<&str>,
    purpose: Option<&str>,
    local_time: Option<&str>,
) -> Result<()> {
    for (name, value, max) in [
        ("author", author, 64),
        ("purpose", purpose, 256),
        ("local_time", local_time, 40),
    ] {
        if value.is_some_and(|s| s.len() > max || s.chars().any(char::is_control)) {
            return Err(crate::Error::Message(format!(
                "{name} must be at most {max} bytes with no control characters"
            )));
        }
    }
    Ok(())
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
    snippet_with_context(body, query, 40, 120)
}

/// Char-boundary-safe snippet around the first case-insensitive query token.
pub(crate) fn snippet_with_context(
    body: &str,
    query: &str,
    before_chars: usize,
    max_chars: usize,
) -> String {
    let needle = query.split_whitespace().next().unwrap_or("").to_lowercase();
    if needle.is_empty() {
        return take_chars_prefix(body, max_chars);
    }
    if let Some((match_start, match_end)) = find_ci_range(body, &needle) {
        let start = byte_index_before_chars(body, match_start, before_chars);
        let matched = body[match_start..match_end].chars().count();
        let after = max_chars.saturating_sub(before_chars.saturating_add(matched));
        let end = byte_index_after_chars(body, match_end, after.max(1));
        let slice = body[start..end].replace('\n', " ");
        if slice.chars().count() > max_chars {
            take_chars_prefix(&slice, max_chars)
        } else {
            slice
        }
    } else {
        take_chars_prefix(body, max_chars)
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

    #[test]
    fn attribution_limits_count_bytes_and_reject_controls() {
        use super::validate_attribution as validate;
        assert!(validate(
            Some(&"é".repeat(32)),
            Some(&"x".repeat(256)),
            Some(&"x".repeat(40))
        )
        .is_ok());
        assert!(validate(Some(&"é".repeat(33)), None, None).is_err());
        assert!(validate(None, Some(&"x".repeat(257)), None).is_err());
        assert!(validate(None, None, Some(&"x".repeat(41))).is_err());
        for text in ["\n---", "\0", "\r", "\t", "\u{7f}", "\u{85}"] {
            assert!(validate(Some(text), None, None).is_err());
            assert!(validate(None, Some(text), None).is_err());
            assert!(validate(None, None, Some(text)).is_err());
        }
    }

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
                "Язык общения и часовой пояс владельца: русский, местное время, без автопереключения.",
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
        let body = "prefix İnventory and more trailing context after the match so truncation still happens around a length-changing lowercase.";
        let snippet = snippet(body, "İnventory");
        assert!(snippet.contains("İnventory") || snippet.to_lowercase().contains("i"));
        let flat = body.replace('\n', " ");
        assert!(flat.contains(&snippet));
    }
}
