use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{
    tool, tool_handler, tool_router, ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::acl::{Capability, Principal, Role};
use crate::error::Error;
use crate::index::SearchQuery;
use crate::mcp_page::{
    compact_rule, decode_cursor, enforce_cap, fingerprint, fit_note_payload, page_list,
    request_id_json, request_id_too_long, resolve_max_result_bytes, stale_cursor_payload,
    summary_fields_requested, PageSpec,
};
use crate::store::{MemoryStore, WriteRequest};
use crate::types::{OriginKind, TrustLevel};
use crate::vault::Note;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    Stdio,
    Http,
}

#[derive(Clone)]
pub struct WardmemServer {
    store: Arc<Mutex<MemoryStore>>,
    principal: Option<Principal>,
    transport: TransportKind,
    export_root: Option<PathBuf>,
    max_result_bytes: usize,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

impl WardmemServer {
    pub fn stdio(
        store: Arc<Mutex<MemoryStore>>,
        principal: Principal,
        export_root: Option<PathBuf>,
    ) -> Self {
        Self::stdio_with_cap(
            store,
            principal,
            export_root,
            crate::mcp_page::DEFAULT_MAX_RESULT_BYTES,
        )
    }

    pub fn stdio_with_cap(
        store: Arc<Mutex<MemoryStore>>,
        principal: Principal,
        export_root: Option<PathBuf>,
        max_result_bytes: usize,
    ) -> Self {
        Self {
            store,
            principal: Some(principal),
            transport: TransportKind::Stdio,
            export_root,
            max_result_bytes,
            tool_router: Self::tool_router(),
        }
    }

    pub fn http(store: Arc<Mutex<MemoryStore>>, export_root: Option<PathBuf>) -> Self {
        Self::http_with_cap(
            store,
            export_root,
            crate::mcp_page::DEFAULT_MAX_RESULT_BYTES,
        )
    }

    pub fn http_with_cap(
        store: Arc<Mutex<MemoryStore>>,
        export_root: Option<PathBuf>,
        max_result_bytes: usize,
    ) -> Self {
        Self {
            store,
            principal: None,
            transport: TransportKind::Http,
            export_root,
            max_result_bytes,
            tool_router: Self::tool_router(),
        }
    }

    fn result_cap(&self) -> usize {
        self.max_result_bytes
    }

    fn ok_capped(
        &self,
        mut value: Value,
        ctx: &RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let request_id = request_id_json(&ctx.id);
        enforce_cap(&mut value, self.max_result_bytes, &request_id);
        ok_json(value)
    }

    async fn principal_for(&self, ctx: &RequestContext<RoleServer>) -> Result<Principal, McpError> {
        let request_id = request_id_json(&ctx.id);
        if request_id_too_long(&request_id) {
            return Err(McpError::invalid_params(
                "request id must be at most 128 bytes",
                None,
            ));
        }
        if let Some(principal) = &self.principal {
            return Ok(principal.clone());
        }
        let token = bearer_from_context(ctx).ok_or_else(mcp_unauthorized)?;
        let store = self.store.lock().await;
        store.authenticate(&token).map_err(|_| mcp_unauthorized())
    }

    fn require_stdio_owner(&self, principal: &Principal) -> Result<(), McpError> {
        if self.transport != TransportKind::Stdio {
            return Err(mcp_unauthorized());
        }
        if principal.role == Role::Owner
            && principal.namespaces.iter().any(|ns| ns == "*")
            && principal.has(Capability::Promote)
        {
            Ok(())
        } else {
            Err(mcp_unauthorized())
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DigestArgs {
    namespace: String,
    min_trust: Option<String>,
    limit: Option<usize>,
    if_version: Option<String>,
    since_version: Option<String>,
    mode: Option<String>,
    cursor: Option<String>,
    fields: Option<String>,
}
#[derive(Debug, Deserialize, JsonSchema)]
struct ChangesArgs {
    namespace: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}
#[derive(Debug, Deserialize, JsonSchema)]
struct SearchArgs {
    include_superseded: Option<bool>,
    author: Option<String>,
    purpose: Option<String>,
    query: String,
    namespace: Option<String>,
    min_trust: Option<String>,
    as_of: Option<String>,
    limit: Option<usize>,
    include_quarantined: Option<bool>,
    cursor: Option<String>,
    fields: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GetArgs {
    id: String,
    include_history: Option<bool>,
    as_of: Option<String>,
    offset: Option<usize>,
    length: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct WriteArgs {
    author: Option<String>,
    purpose: Option<String>,
    local_time: Option<String>,
    namespace: String,
    title: String,
    body: String,
    tags: Option<Vec<String>>,
    origin_kind: String,
    source_ref: Option<String>,
    supersedes: Option<String>,
    expected_hash: Option<String>,
    summary: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PromoteArgs {
    id: String,
    to: String,
    reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct RevokeArgs {
    id: String,
    reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct HistoryArgs {
    id: Option<String>,
    namespace: Option<String>,
    since_seq: Option<u64>,
    limit: Option<usize>,
    as_of: Option<String>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct RetractArgs {
    id: String,
    reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PackArgs {
    query: String,
    budget_tokens: usize,
    namespace: Option<String>,
    cursor: Option<String>,
    fields: Option<String>,
    limit: Option<usize>,
    tags: Option<Vec<String>>,
    role: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SplitArgs {
    id: String,
    purpose: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct VerifyArgs {
    namespace: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ExportArgs {
    namespace: String,
    out_dir: String,
}

#[tool_router]
impl WardmemServer {
    #[tool(
        description = "Return ordered active rules and a version digest for the whole matching slice. Results are paged to stay under the MCP result-size cap. Follow next_cursor until it is absent. An empty or absent result is not proof that no rules exist. Pass fields=summary to list id, title, tags, priority, hash, and trust without bodies, then fetch bodies with memory_get. If stale_cursor is true, restart from the first page. Minimum trust defaults to agent_draft. Limit is the maximum rules per page (default 50, 1-200). Optional if_version returns not_modified; since_version returns a membership delta; mode=core returns the hard-rule core.",
        annotations(read_only_hint = true)
    )]
    async fn active_rules_digest(
        &self,
        Parameters(args): Parameters<DigestArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let cap = self.result_cap();
        let request_id = request_id_json(&ctx.id);
        if args.if_version.is_some() || args.since_version.is_some() || args.mode.is_some() {
            let mut value = match self.store.lock().await.active_rules_digest_with(
                &principal,
                crate::digest::DigestRequest {
                    namespace: &args.namespace,
                    min_trust: args.min_trust.as_deref(),
                    limit: args.limit,
                    if_version: args.if_version.as_deref(),
                    since_version: args.since_version.as_deref(),
                    mode: args.mode.as_deref(),
                    cursor: args.cursor.as_deref(),
                },
            ) {
                Ok(value) => value,
                Err(err) => {
                    return self.tool_error_with_hint(&principal, Some(&args.namespace), err)
                }
            };
            self.attach_stdio_hint(&principal, &args.namespace, &mut value);
            let page_limit = args.limit.unwrap_or(50).clamp(1, 200);
            match page_digest_payload(value, args.cursor.as_deref(), page_limit, cap, &request_id) {
                Ok(page) => return self.ok_capped(page, &ctx),
                Err(PageCursorError::Stale) => {
                    return self.ok_capped(
                        stale_cursor_payload(
                            None,
                            "rules changed since this cursor was issued; restart from the first page",
                        ),
                        &ctx,
                    );
                }
                Err(PageCursorError::Invalid) => {
                    return tool_store_error(Error::Message("invalid cursor".to_string()));
                }
            }
        }
        let snapshot = {
            let store = self.store.lock().await;
            store.active_rules_snapshot(&principal, &args.namespace, args.min_trust.as_deref())
        };
        let (rules_version, total_active, mut rules) = match snapshot {
            Ok(value) => value,
            Err(err) => return self.tool_error_with_hint(&principal, Some(&args.namespace), err),
        };
        if summary_fields_requested(args.fields.as_deref()) {
            rules = rules.iter().map(compact_rule).collect();
        }
        let page_limit = args.limit.unwrap_or(50).clamp(1, 200);
        let fp = fingerprint(&[
            &args.namespace,
            args.min_trust.as_deref().unwrap_or("agent_draft"),
            args.fields.as_deref().unwrap_or("full"),
            &page_limit.to_string(),
        ]);
        let offset =
            match parse_page_cursor(
                args.cursor.as_deref(),
                "active_rules_digest",
                Some(&rules_version),
                Some(&fp),
                rules.len(),
            ) {
                Ok(offset) => offset,
                Err(PageCursorError::Stale) => {
                    return self.ok_capped(stale_cursor_payload(
                    Some(&rules_version),
                    "rules changed since this cursor was issued; restart from the first page",
                ), &ctx);
                }
                Err(PageCursorError::Invalid) => {
                    return tool_store_error(Error::Message("invalid cursor".to_string()));
                }
            };
        let mut envelope = serde_json::Map::new();
        envelope.insert("namespace".into(), json!(args.namespace));
        envelope.insert("rules_version".into(), json!(rules_version.clone()));
        envelope.insert("total_active".into(), json!(total_active));
        let page = page_list(
            envelope,
            &rules,
            PageSpec {
                list_key: "rules",
                offset,
                max_items: page_limit,
                cap,
                tool: "active_rules_digest",
                version: Some(&rules_version),
                fingerprint: Some(&fp),
                request_id: &request_id,
            },
        );
        let mut page = page;
        self.attach_stdio_hint(&principal, &args.namespace, &mut page);
        self.ok_capped(page, &ctx)
    }

    #[tool(
        description = "List visible audit changes after an opaque cursor (the previous next_cursor, an audit entry hash). Results are paged to stay under the MCP result-size cap. Follow next_cursor until has_more is false. An empty or absent result is not proof that no changes exist. A missing, invisible, or forged cursor returns full_resync_required. Limit defaults to 50 (1-200).",
        annotations(read_only_hint = true)
    )]
    async fn changes_since(
        &self,
        Parameters(args): Parameters<ChangesArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let cap = self.result_cap();
        let value = {
            let store = self.store.lock().await;
            store.changes_since(
                &principal,
                args.cursor.as_deref(),
                args.namespace.as_deref(),
                args.limit,
            )
        };
        match value {
            Ok(mut value) => {
                let request_id = request_id_json(&ctx.id);
                cap_changes_page(&mut value, cap, &request_id);
                self.ok_capped(value, &ctx)
            }
            Err(err) => self.tool_error_with_hint(&principal, args.namespace.as_deref(), err),
        }
    }

    #[tool(
        description = "Search current notes by default. Filter by exact author and literal purpose substring. Set include_superseded to include closed versions. Results are paged to stay under the MCP result-size cap. Follow next_cursor until it is absent. An empty or absent result is not proof that no matching notes exist. If stale_cursor is true, restart from the first page. Pass fields=summary to list id, title, tags, priority, hash, and trust without snippets.",
        annotations(read_only_hint = true)
    )]
    async fn memory_search(
        &self,
        Parameters(args): Parameters<SearchArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let min_trust = match args.min_trust.as_deref() {
            Some(value) => TrustLevel::parse(value).map_err(mcp_store_error)?,
            None => TrustLevel::AgentDraft,
        };
        let page_limit = args.limit.unwrap_or(10).clamp(1, 50);
        let cap = self.result_cap();
        let request_id = request_id_json(&ctx.id);
        let store = self.store.lock().await;
        match store.search_as(
            &principal,
            SearchQuery {
                query: args.query.clone(),
                include_superseded: args.include_superseded,
                author: args.author.clone(),
                purpose: args.purpose.clone(),
                namespace: args.namespace.clone(),
                min_trust,
                include_quarantined: args.include_quarantined.unwrap_or(false),
                as_of: args.as_of.clone(),
                limit: 50,
            },
        ) {
            Ok(hits) => {
                let mut payload = hits_json(&hits);
                for (idx, hit) in hits.iter().enumerate() {
                    if let Ok(indexed) = store.indexed_as(&principal, &hit.id) {
                        payload[idx]["belief_state"] = json!(indexed.belief_state);
                        payload[idx]["recorded_at"] = json!(indexed.recorded_at);
                        payload[idx]["authority"] = json!(indexed.authority);
                        payload[idx]["hash"] = json!(indexed.hash);
                        payload[idx]["tags"] = json!(indexed.tag_list);
                        payload[idx]["priority"] = json!(priority_from_tags(&indexed.tag_list));
                    }
                }
                if summary_fields_requested(args.fields.as_deref()) {
                    payload = payload.iter().map(compact_rule).collect();
                }
                let ids: Vec<String> = payload
                    .iter()
                    .filter_map(|hit| hit.get("id").and_then(Value::as_str).map(ToOwned::to_owned))
                    .collect();
                let include_superseded = args
                    .include_superseded
                    .map(|value| value.to_string())
                    .unwrap_or_default();
                let include_quarantined = args.include_quarantined.unwrap_or(false).to_string();
                let fp = fingerprint(&[
                    &args.query,
                    args.namespace.as_deref().unwrap_or(""),
                    args.min_trust.as_deref().unwrap_or("agent_draft"),
                    args.fields.as_deref().unwrap_or("full"),
                    &include_superseded,
                    &include_quarantined,
                    args.author.as_deref().unwrap_or(""),
                    args.purpose.as_deref().unwrap_or(""),
                    args.as_of.as_deref().unwrap_or(""),
                    &page_limit.to_string(),
                    &ids.join(","),
                ]);
                let offset = match parse_page_cursor(
                    args.cursor.as_deref(),
                    "memory_search",
                    None,
                    Some(&fp),
                    payload.len(),
                ) {
                    Ok(offset) => offset,
                    Err(PageCursorError::Stale) => {
                        return self
                            .ok_capped(stale_cursor_payload(
                                None,
                                "search results changed since this cursor was issued; restart from the first page",
                            ), &ctx);
                    }
                    Err(PageCursorError::Invalid) => {
                        return tool_store_error(Error::Message("invalid cursor".to_string()));
                    }
                };
                drop(store);
                let mut envelope = serde_json::Map::new();
                envelope.insert("total".into(), json!(payload.len()));
                let page = page_list(
                    envelope.clone(),
                    &payload,
                    PageSpec {
                        list_key: "hits",
                        offset,
                        max_items: page_limit,
                        cap,
                        tool: "memory_search",
                        version: None,
                        fingerprint: Some(&fp),
                        request_id: &request_id,
                    },
                );
                let _ = &mut envelope;
                self.ok_capped(page, &ctx)
            }
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Get a memory note, frontmatter, provenance, and optional supersedes chain. If the note body is larger than the MCP result-size cap, the body is truncated and oversized is true. Fetch the rest with offset and length. An empty or absent result is not proof that the note does not exist.",
        annotations(read_only_hint = true)
    )]
    async fn memory_get(
        &self,
        Parameters(args): Parameters<GetArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let cap = self.result_cap();
        let store = self.store.lock().await;
        let note = match store.get_as_of(&principal, &args.id, args.as_of.as_deref()) {
            Ok(note) => note,
            Err(err) => return tool_store_error(err),
        };
        let mut payload = note_json(&note);
        if args.include_history.unwrap_or(false) {
            let mut chain = Vec::new();
            let mut visited = HashSet::new();
            if let Some(id) = note.id() {
                visited.insert(id);
            }
            let mut current = note.get_str("supersedes");
            let mut depth = 0usize;
            while let Some(prev_id) = current {
                if depth >= 1000 || !visited.insert(prev_id.clone()) {
                    break;
                }
                depth += 1;
                match store.get_as(&principal, &prev_id) {
                    Ok(prev) => {
                        chain.push(json!({
                            "id": prev.id(),
                            "namespace": prev.namespace(),
                            "trust_level": prev.trust_level().as_str(),
                            "hash": prev.get_str("hash"),
                        }));
                        current = prev.get_str("supersedes");
                    }
                    Err(_) => break,
                }
            }
            payload["supersedes_chain"] = json!(chain);
        }
        drop(store);
        let request_id = request_id_json(&ctx.id);
        let fitted = fit_note_payload(
            payload,
            cap,
            args.offset.unwrap_or(0),
            args.length,
            &request_id,
        );
        self.ok_capped(fitted, &ctx)
    }

    #[tool(
        description = "Propose a memory note; untrusted origins are quarantined",
        annotations(read_only_hint = false)
    )]
    async fn memory_propose(
        &self,
        Parameters(args): Parameters<WriteArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.write_tool(args, ctx, false).await
    }

    #[tool(
        description = "Write a verified memory note",
        annotations(read_only_hint = false)
    )]
    async fn memory_write(
        &self,
        Parameters(args): Parameters<WriteArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.write_tool(args, ctx, true).await
    }

    #[tool(
        description = "Promote a note to agent_draft or verified",
        annotations(read_only_hint = false)
    )]
    async fn memory_promote(
        &self,
        Parameters(args): Parameters<PromoteArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let to = TrustLevel::parse(&args.to).map_err(mcp_store_error)?;
        let mut store = self.store.lock().await;
        match store.promote(&principal, &args.id, to, &args.reason) {
            Ok(result) => self.ok_capped(
                json!({
                    "id": result.id,
                    "trust_level": result.trust_level.as_str(),
                    "hash": result.hash,
                }),
                &ctx,
            ),
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Revoke a note by setting valid_to without deleting the file",
        annotations(read_only_hint = false)
    )]
    async fn memory_revoke(
        &self,
        Parameters(args): Parameters<RevokeArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let mut store = self.store.lock().await;
        match store.revoke(&principal, &args.id, &args.reason) {
            Ok(()) => {
                let valid_to = store
                    .indexed_as(&principal, &args.id)
                    .ok()
                    .and_then(|note| note.valid_to);
                self.ok_capped(json!({ "id": args.id, "valid_to": valid_to }), &ctx)
            }
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Return audit journal metadata without note bodies. Results are paged to stay under the MCP result-size cap. Follow next_cursor until it is absent. An empty or absent result is not proof that no history exists. If stale_cursor is true, restart from the first page.",
        annotations(read_only_hint = true)
    )]
    async fn memory_history(
        &self,
        Parameters(args): Parameters<HistoryArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let page_limit = args.limit.unwrap_or(50).clamp(1, 200);
        let cap = self.result_cap();
        let request_id = request_id_json(&ctx.id);
        let fp = fingerprint(&[
            args.id.as_deref().unwrap_or(""),
            args.namespace.as_deref().unwrap_or(""),
            &args.since_seq.unwrap_or(0).to_string(),
            args.as_of.as_deref().unwrap_or(""),
            &page_limit.to_string(),
        ]);
        let store = self.store.lock().await;
        match store.history_as_of(
            &principal,
            args.id.as_deref(),
            args.namespace.as_deref(),
            args.since_seq,
            200,
            args.as_of.as_deref(),
        ) {
            Ok(entries) => {
                let items: Vec<Value> = entries
                    .iter()
                    .map(|entry| {
                        json!({
                            "seq": entry.seq,
                            "ts": entry.ts,
                            "op": entry.op,
                            "id": entry.id,
                            "namespace": entry.namespace,
                            "client_id": entry.client_id,
                            "trust_level": entry.trust_level,
                            "content_hash": entry.content_hash,
                            "rule_ids": entry.rule_ids,
                        })
                    })
                    .collect();
                drop(store);
                let offset = match parse_page_cursor(
                    args.cursor.as_deref(),
                    "memory_history",
                    None,
                    Some(&fp),
                    items.len(),
                ) {
                    Ok(offset) => offset,
                    Err(PageCursorError::Stale) => {
                        return self.ok_capped(stale_cursor_payload(
                            None,
                            "history cursor does not match this query; restart from the first page",
                        ), &ctx);
                    }
                    Err(PageCursorError::Invalid) => {
                        return tool_store_error(Error::Message("invalid cursor".to_string()));
                    }
                };
                let mut envelope = serde_json::Map::new();
                envelope.insert("total".into(), json!(items.len()));
                let page = page_list(
                    envelope,
                    &items,
                    PageSpec {
                        list_key: "entries",
                        offset,
                        max_items: page_limit,
                        cap,
                        tool: "memory_history",
                        version: None,
                        fingerprint: Some(&fp),
                        request_id: &request_id,
                    },
                );
                self.ok_capped(page, &ctx)
            }
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Verify the audit hash chain and note hashes",
        annotations(read_only_hint = true)
    )]
    async fn memory_verify(
        &self,
        Parameters(args): Parameters<VerifyArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let store = self.store.lock().await;
        match store.verify_as(&principal, args.namespace.as_deref()) {
            Ok(report) => {
                let conflicts = store
                    .conflicts_as(&principal, args.namespace.as_deref())
                    .unwrap_or_default();
                self.ok_capped(
                    json!({
                        "ok": report.ok && conflicts.is_empty(),
                        "entries": report.entries,
                        "head_hash": report.head_hash,
                        "conflicts": conflicts.iter().map(|(key, state)| json!({
                            "key": key,
                            "state": state,
                        })).collect::<Vec<_>>(),
                        "failure": report.failure.map(|failure| json!({
                            "seq": failure.seq,
                            "reason": failure.reason,
                        })),
                    }),
                    &ctx,
                )
            }
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Export a namespace as Markdown; owner stdio only",
        annotations(read_only_hint = false)
    )]
    async fn memory_export_md(
        &self,
        Parameters(args): Parameters<ExportArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        self.require_stdio_owner(&principal)?;
        let Some(export_root) = &self.export_root else {
            return tool_store_error(Error::Message("export root is not configured".to_string()));
        };
        let store = self.store.lock().await;
        match store.export_namespace(
            &principal,
            &args.namespace,
            PathBuf::from(&args.out_dir).as_path(),
            export_root,
        ) {
            Ok(count) => self.ok_capped(json!({ "files": count }), &ctx),
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Pack highest-utility non-redundant facts into a token budget. Results are paged to stay under the MCP result-size cap. Follow next_cursor until it is absent. An empty or absent result is not proof that no facts exist. If stale_cursor is true, restart from the first page. Pass fields=summary to list id, title, tags, priority, hash, and trust without snippets.",
        annotations(read_only_hint = true)
    )]
    async fn memory_pack(
        &self,
        Parameters(args): Parameters<PackArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let cap = self.result_cap();
        let page_limit = args.limit.unwrap_or(50).clamp(1, 200);
        let request_id = request_id_json(&ctx.id);
        let store = self.store.lock().await;
        match store.pack_as_filtered(
            &principal,
            &args.query,
            args.namespace.as_deref(),
            args.budget_tokens,
            args.tags.as_deref(),
            args.role.as_deref(),
        ) {
            Ok(packed) => {
                let mut facts = Vec::new();
                for fact in &packed.facts {
                    let mut item = json!(fact);
                    if let Ok(indexed) = store.indexed_as(&principal, &fact.id) {
                        item["tags"] = json!(indexed.tag_list);
                        item["priority"] = json!(priority_from_tags(&indexed.tag_list));
                        item["hash"] = json!(indexed.hash);
                        item["trust_level"] = json!(indexed.trust_level.as_str());
                    }
                    if summary_fields_requested(args.fields.as_deref()) {
                        item = compact_rule(&item);
                    }
                    facts.push(item);
                }
                let ids: Vec<String> = packed.facts.iter().map(|fact| fact.id.clone()).collect();
                let fp = fingerprint(&[
                    &args.query,
                    args.namespace.as_deref().unwrap_or(""),
                    &args.budget_tokens.to_string(),
                    args.fields.as_deref().unwrap_or("full"),
                    &page_limit.to_string(),
                    &ids.join(","),
                ]);
                let offset = match parse_page_cursor(
                    args.cursor.as_deref(),
                    "memory_pack",
                    None,
                    Some(&fp),
                    facts.len(),
                ) {
                    Ok(offset) => offset,
                    Err(PageCursorError::Stale) => {
                        return self
                            .ok_capped(stale_cursor_payload(
                                None,
                                "packed facts changed since this cursor was issued; restart from the first page",
                            ), &ctx);
                    }
                    Err(PageCursorError::Invalid) => {
                        return tool_store_error(Error::Message("invalid cursor".to_string()));
                    }
                };
                drop(store);
                let mut envelope = serde_json::Map::new();
                envelope.insert("query".into(), json!(packed.query));
                envelope.insert("budget_tokens".into(), json!(packed.budget_tokens));
                envelope.insert("used_tokens".into(), json!(packed.used_tokens));
                let page = page_list(
                    envelope,
                    &facts,
                    PageSpec {
                        list_key: "facts",
                        offset,
                        max_items: page_limit,
                        cap,
                        tool: "memory_pack",
                        version: None,
                        fingerprint: Some(&fp),
                        request_id: &request_id,
                    },
                );
                self.ok_capped(page, &ctx)
            }
            Err(err) => self.tool_error_with_hint(&principal, args.namespace.as_deref(), err),
        }
    }

    #[tool(
        description = "Split a long note into atomic facts linked by derived_from, then supersede the original with an index note. Existing history is not mutated.",
        annotations(read_only_hint = false)
    )]
    async fn split_note(
        &self,
        Parameters(args): Parameters<SplitArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let mut store = self.store.lock().await;
        match store.split_note(&principal, &args.id, args.purpose.as_deref()) {
            Ok(value) => {
                let cap = self.result_cap();
                let request_id = request_id_json(&ctx.id);
                let mut value = value;
                enforce_cap(&mut value, cap, &request_id);
                self.ok_capped(value, &ctx)
            }
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Retract a fact and transitively quarantine derived descendants",
        annotations(read_only_hint = false)
    )]
    async fn memory_retract(
        &self,
        Parameters(args): Parameters<RetractArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let mut store = self.store.lock().await;
        match store.retract(&principal, &args.id, &args.reason) {
            Ok(report) => self.ok_capped(json!(report), &ctx),
            Err(err) => tool_store_error(err),
        }
    }

    #[tool(
        description = "Rebuild the SQLite FTS5 index from the Markdown vault; owner stdio only",
        annotations(read_only_hint = false)
    )]
    async fn memory_reindex(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        self.require_stdio_owner(&principal)?;
        let mut store = self.store.lock().await;
        match store.reindex() {
            Ok(count) => self.ok_capped(json!({ "notes": count }), &ctx),
            Err(err) => tool_store_error(err),
        }
    }
}

impl WardmemServer {
    async fn write_tool(
        &self,
        args: WriteArgs,
        ctx: RequestContext<RoleServer>,
        verified: bool,
    ) -> Result<CallToolResult, McpError> {
        let principal = self.principal_for(&ctx).await?;
        let origin = OriginKind::parse(&args.origin_kind).map_err(mcp_store_error)?;
        let mut req = WriteRequest::new(args.namespace, args.title, args.body);
        req.author = args.author;
        req.purpose = args.purpose;
        req.local_time = args.local_time;
        req.tags = args.tags.unwrap_or_default();
        req.origin_kind = origin;
        req.source_ref = args.source_ref;
        req.supersedes = args.supersedes;
        req.expected_hash = args.expected_hash;
        req.summary = args.summary;
        let mut store = self.store.lock().await;
        let result = if verified {
            store.write_verified(&principal, req)
        } else {
            store.propose(&principal, req)
        };
        match result {
            Ok(written) => self.ok_capped(
                json!({
                    "id": written.id,
                    "trust_level": written.trust_level.as_str(),
                    "hash": written.hash,
                    "warnings": written.warnings,
                    "anomaly_score": written.anomaly_score,
                    "idempotent": written.idempotent,
                    "belief_state": written.belief_state,
                }),
                &ctx,
            ),
            Err(err) => tool_store_error(err),
        }
    }
}

#[tool_handler]
impl ServerHandler for WardmemServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("wardmem security-first local-first memory".to_string())
    }
}

pub async fn serve_stdio(
    store: MemoryStore,
    principal: Principal,
    export_root: Option<PathBuf>,
) -> crate::Result<()> {
    serve_stdio_with_privacy(
        store,
        principal,
        export_root,
        crate::privacy::ServePrivacy::default(),
    )
    .await
}

pub async fn serve_stdio_with_privacy(
    store: MemoryStore,
    principal: Principal,
    export_root: Option<PathBuf>,
    privacy: crate::privacy::ServePrivacy,
) -> crate::Result<()> {
    serve_stdio_with_privacy_and_cap(store, principal, export_root, privacy, None).await
}

pub async fn serve_stdio_with_privacy_and_cap(
    store: MemoryStore,
    principal: Principal,
    export_root: Option<PathBuf>,
    privacy: crate::privacy::ServePrivacy,
    cli_max_result_bytes: Option<usize>,
) -> crate::Result<()> {
    let _ = privacy;
    let max_result_bytes = resolve_max_result_bytes(cli_max_result_bytes, store.policy())?;
    let server = WardmemServer::stdio_with_cap(
        Arc::new(Mutex::new(store)),
        principal,
        export_root,
        max_result_bytes,
    );
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    service
        .waiting()
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}

pub fn parse_bind(bind: &str) -> crate::Result<SocketAddr> {
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| Error::Message(format!("invalid bind address {bind}")))?;
    if !addr.ip().is_loopback() {
        return Err(Error::Message(
            "refusing non-loopback bind address".to_string(),
        ));
    }
    Ok(addr)
}

#[derive(Clone)]
struct HttpGuardState {
    store: Arc<Mutex<MemoryStore>>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct HttpAllowlist {
    pub hosts: Vec<String>,
    pub origins: Vec<String>,
}

impl HttpAllowlist {
    pub fn parse(hosts: &[String], origins: &[String]) -> crate::Result<Self> {
        let mut parsed_hosts = Vec::new();
        for host in hosts {
            parsed_hosts.push(parse_allowed_host(host)?);
        }
        let mut parsed_origins = Vec::new();
        for origin in origins {
            parsed_origins.push(parse_allowed_origin(origin)?);
        }
        Ok(Self {
            hosts: parsed_hosts,
            origins: parsed_origins,
        })
    }
}

pub async fn serve_http(
    store: MemoryStore,
    bind: SocketAddr,
    export_root: Option<PathBuf>,
    allowlist: HttpAllowlist,
) -> crate::Result<()> {
    serve_http_with_privacy(
        store,
        bind,
        export_root,
        allowlist,
        crate::privacy::ServePrivacy::default(),
    )
    .await
}

pub async fn serve_http_with_privacy(
    store: MemoryStore,
    bind: SocketAddr,
    export_root: Option<PathBuf>,
    allowlist: HttpAllowlist,
    privacy: crate::privacy::ServePrivacy,
) -> crate::Result<()> {
    serve_http_with_privacy_and_cap(store, bind, export_root, allowlist, privacy, None).await
}

pub async fn serve_http_with_privacy_and_cap(
    store: MemoryStore,
    bind: SocketAddr,
    export_root: Option<PathBuf>,
    allowlist: HttpAllowlist,
    privacy: crate::privacy::ServePrivacy,
    cli_max_result_bytes: Option<usize>,
) -> crate::Result<()> {
    if !bind.ip().is_loopback() {
        return Err(Error::Message(
            "refusing non-loopback bind address".to_string(),
        ));
    }
    let max_result_bytes = resolve_max_result_bytes(cli_max_result_bytes, store.policy())?;
    let store = Arc::new(Mutex::new(store));
    let factory_store = store.clone();
    let factory_root = export_root.clone();
    let mut allowed_hosts = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    allowed_hosts.extend(allowlist.hosts.iter().cloned());
    let config = StreamableHttpServerConfig::default().with_allowed_hosts(allowed_hosts);
    let shutdown_token = config.cancellation_token.clone();
    let service = StreamableHttpService::new(
        move || {
            Ok(WardmemServer::http_with_cap(
                factory_store.clone(),
                factory_root.clone(),
                max_result_bytes,
            ))
        },
        LocalSessionManager::default().into(),
        config,
    );
    let state = HttpGuardState {
        store,
        allowed_hosts: allowlist.hosts,
        allowed_origins: allowlist.origins,
    };
    let metrics_store = state.store.clone();
    let app = Router::new()
        .route_service("/mcp", service)
        .route(
            "/metrics",
            axum::routing::get({
                let metrics_store = metrics_store.clone();
                move |headers: HeaderMap| {
                    let metrics_store = metrics_store.clone();
                    async move {
                        let store = metrics_store.lock().await;
                        let principal = bearer_from_headers(&headers)
                            .and_then(|token| store.authenticate(&token).ok());
                        crate::metrics::render_scoped(Some(&store), principal.as_ref())
                    }
                }
            }),
        )
        .route(
            "/health",
            axum::routing::get({
                let privacy = privacy.clone();
                move || {
                    let privacy = privacy.clone();
                    async move { crate::version::health_json_with_privacy(&privacy) }
                }
            }),
        )
        .layer(middleware::from_fn_with_state(state.clone(), guard_http));
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    let reload_store = metrics_store.clone();
    tokio::spawn(async move {
        watch_sighup(reload_store).await;
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            wait_for_shutdown_signal().await;
            shutdown_token.cancel();
        })
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}

async fn watch_sighup(store: Arc<Mutex<MemoryStore>>) {
    #[cfg(unix)]
    {
        if let Ok(mut stream) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            loop {
                stream.recv().await;
                let mut guard = store.lock().await;
                let _ = guard.reload_runtime();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = store;
        std::future::pending::<()>().await;
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn guard_http(
    State(state): State<HttpGuardState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if let Err(response) = validate_host_origin(
        request.headers(),
        &state.allowed_hosts,
        &state.allowed_origins,
    ) {
        return response;
    }
    let path = request.uri().path();
    if path == "/health" {
        return next.run(request).await;
    }
    if path == "/metrics" {
        return metrics_guard(&state, request, next).await;
    }
    let token = bearer_from_headers(request.headers());
    let Some(token) = token else {
        return unauthorized_response();
    };
    let auth = {
        let store = state.store.lock().await;
        store.authenticate(&token)
    };
    if auth.is_err() {
        return unauthorized_response();
    }
    next.run(request).await
}

fn validate_host_origin(
    headers: &HeaderMap,
    allowed_hosts: &[String],
    allowed_origins: &[String],
) -> Result<(), Response> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !host_is_permitted(host, allowed_hosts) {
        return Err(forbidden_response());
    }
    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        if !origin_is_permitted(origin, allowed_origins) {
            return Err(forbidden_response());
        }
    }
    Ok(())
}

fn host_is_permitted(host: &str, allowed_hosts: &[String]) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    allowed_hosts
        .iter()
        .any(|allowed| host_matches_allowed(host, allowed))
}

fn origin_is_permitted(origin: &str, allowed_origins: &[String]) -> bool {
    if is_loopback_origin(origin) {
        return true;
    }
    allowed_origins
        .iter()
        .any(|allowed| origin.eq_ignore_ascii_case(allowed))
}

fn host_matches_allowed(request_host: &str, allowed: &str) -> bool {
    if request_host.eq_ignore_ascii_case(allowed) {
        return true;
    }
    if allowed.contains(':') {
        return false;
    }
    request_host
        .rsplit_once(':')
        .map(|(name, port)| name.eq_ignore_ascii_case(allowed) && valid_port(port))
        .unwrap_or(false)
}

pub fn parse_allowed_host(host: &str) -> crate::Result<String> {
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '\\' | '/' | '?' | '#' | '*' | ','))
    {
        return Err(Error::Message(format!("invalid allowed host {host}")));
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((name, after)) = rest.split_once(']') else {
            return Err(Error::Message(format!("invalid allowed host {host}")));
        };
        if name.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(Error::Message(format!("invalid allowed host {host}")));
        }
        if after.is_empty() {
            return Ok(host.to_ascii_lowercase());
        }
        if after.strip_prefix(':').is_some_and(valid_port) {
            return Ok(host.to_ascii_lowercase());
        }
        return Err(Error::Message(format!("invalid allowed host {host}")));
    }
    if host.matches(':').count() > 1 {
        return Err(Error::Message(format!("invalid allowed host {host}")));
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
    {
        return Err(Error::Message(format!("invalid allowed host {host}")));
    }
    if let Some(port) = port {
        if !valid_port(port) {
            return Err(Error::Message(format!("invalid allowed host {host}")));
        }
    }
    Ok(host.to_ascii_lowercase())
}

pub fn parse_allowed_origin(origin: &str) -> crate::Result<String> {
    if origin.eq_ignore_ascii_case("null")
        || origin
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '*' | ','))
    {
        return Err(Error::Message(format!("invalid allowed origin {origin}")));
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return Err(Error::Message(format!("invalid allowed origin {origin}")));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(Error::Message(format!("invalid allowed origin {origin}")));
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(Error::Message(format!("invalid allowed origin {origin}")));
    }
    parse_allowed_host(authority)?;
    Ok(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

pub fn is_loopback_host(host: &str) -> bool {
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '\\' | '/' | '?' | '#'))
    {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((name, after)) = rest.split_once(']') else {
            return false;
        };
        if name != "::1" {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        return after.strip_prefix(':').is_some_and(valid_port);
    }
    if host.matches(':').count() > 1 {
        return false;
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let name_ok = name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost");
    name_ok && port.map(valid_port).unwrap_or(true)
}

pub fn is_loopback_origin(origin: &str) -> bool {
    if origin.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return false;
    }
    is_loopback_host(authority)
}

fn valid_port(port: &str) -> bool {
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    port.parse::<u16>().ok().is_some_and(|value| value >= 1)
}

fn bearer_from_headers(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(ToOwned::to_owned)
}

fn bearer_from_context(ctx: &RequestContext<RoleServer>) -> Option<String> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| bearer_from_headers(&parts.headers))
}

async fn metrics_guard(state: &HttpGuardState, request: Request<Body>, next: Next) -> Response {
    let token = bearer_from_headers(request.headers());
    let policy_hash = {
        let store = state.store.lock().await;
        store.policy().metrics_token_hash.clone()
    };
    if let Some(expected) = policy_hash {
        let Some(token) = token.as_deref() else {
            return unauthorized_response();
        };
        let hashed = crate::acl::hash_token(token);
        let metrics_ok = crate::acl::constant_time_eq(hashed.as_bytes(), expected.as_bytes());
        let agent_ok = {
            let store = state.store.lock().await;
            store.authenticate(token).is_ok()
        };
        if !metrics_ok && !agent_ok {
            return unauthorized_response();
        }
        return next.run(request).await;
    }
    if let Some(token) = token {
        let auth = {
            let store = state.store.lock().await;
            store.authenticate(&token)
        };
        if auth.is_err() {
            return unauthorized_response();
        }
    }
    next.run(request).await
}

fn unauthorized_response() -> Response {
    (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
}

fn forbidden_response() -> Response {
    (StatusCode::FORBIDDEN, "forbidden").into_response()
}

fn mcp_unauthorized() -> McpError {
    McpError::invalid_params("unauthorized", None)
}

fn mcp_store_error(err: Error) -> McpError {
    McpError::invalid_params(public_error(&err), None)
}

fn tool_store_error(err: Error) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::error(vec![ContentBlock::text(
        public_error(&err),
    )]))
}

impl WardmemServer {
    fn default_stdio_agent(&self, principal: &Principal) -> bool {
        self.transport == TransportKind::Stdio
            && principal.role == Role::Agent
            && principal.namespaces == ["default"]
    }

    fn stdio_namespace_hint(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
    ) -> Option<String> {
        if !self.default_stdio_agent(principal) {
            return None;
        }
        let ns = namespace.unwrap_or("<ns>");
        Some(format!(
            "This stdio Agent can see only the default namespace. Use `--stdio-namespace {ns}` or connect with a token."
        ))
    }

    fn attach_stdio_hint(&self, principal: &Principal, namespace: &str, value: &mut Value) {
        let empty = value
            .get("count")
            .and_then(Value::as_u64)
            .is_some_and(|count| count == 0)
            || value
                .get("rules")
                .and_then(Value::as_array)
                .is_some_and(|rules| rules.is_empty());
        if empty {
            if let Some(hint) = self.stdio_namespace_hint(principal, Some(namespace)) {
                value["hint"] = json!(hint);
            }
        }
    }

    fn tool_error_with_hint(
        &self,
        principal: &Principal,
        namespace: Option<&str>,
        err: Error,
    ) -> Result<CallToolResult, McpError> {
        let mut message = public_error(&err);
        if matches!(err, Error::UnauthorizedPolicy { .. } | Error::Unauthorized) {
            if let Some(hint) = self.stdio_namespace_hint(principal, namespace) {
                message = format!("{message}. {hint}");
            }
        }
        Ok(CallToolResult::error(vec![ContentBlock::text(message)]))
    }
}

fn public_error(err: &Error) -> String {
    match err {
        Error::Unauthorized | Error::UnauthorizedPolicy { .. } | Error::NotFound(_) => {
            "unauthorized".to_string()
        }
        Error::GuardRejected { rule_ids } => {
            format!("write rejected by guard: {}", rule_ids.join(","))
        }
        Error::PathEscape(_) => "path rejected".to_string(),
        Error::Io(_)
        | Error::Sqlite(_)
        | Error::Yaml(_)
        | Error::Json(_)
        | Error::AuditCorrupt { .. } => "internal error".to_string(),
        Error::InvalidNamespace(_)
        | Error::InvalidTrust(_)
        | Error::InvalidOrigin(_)
        | Error::InvalidHash(_)
        | Error::StaleHash { .. }
        | Error::Message(_) => err.to_string(),
    }
}

fn ok_json(value: Value) -> Result<CallToolResult, McpError> {
    Ok(CallToolResult::success(vec![ContentBlock::text(
        value.to_string(),
    )]))
}

#[derive(Debug)]
enum PageCursorError {
    Invalid,
    Stale,
}

fn page_digest_payload(
    mut value: Value,
    cursor: Option<&str>,
    limit: usize,
    cap: usize,
    request_id: &Value,
) -> Result<Value, PageCursorError> {
    if value.get("not_modified") == Some(&json!(true)) {
        enforce_cap(&mut value, cap, request_id);
        return Ok(value);
    }
    let version = value
        .get("rules_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if let Some(rules) = value.get("rules").and_then(Value::as_array).cloned() {
        let offset = parse_page_cursor(
            cursor,
            "active_rules_digest",
            Some(&version),
            None,
            rules.len(),
        )?;
        let mut envelope = value.as_object().cloned().unwrap_or_default();
        envelope.remove("rules");
        envelope.remove("count");
        return Ok(page_list(
            envelope,
            &rules,
            PageSpec {
                list_key: "rules",
                offset,
                max_items: limit,
                cap,
                tool: "active_rules_digest",
                version: Some(&version),
                fingerprint: None,
                request_id,
            },
        ));
    }
    let mut items = Vec::new();
    for key in ["superseded", "retracted", "revoked", "removed"] {
        if let Some(ids) = value.get(key).and_then(Value::as_array) {
            for id in ids {
                items.push(json!({"list": key, "id": id}));
            }
        }
    }
    for key in ["added", "changed"] {
        if let Some(rules) = value.get(key).and_then(Value::as_array) {
            for rule in rules {
                let mut item = rule.clone();
                item["list"] = json!(key);
                items.push(item);
            }
        }
    }
    if items.is_empty() {
        enforce_cap(&mut value, cap, request_id);
        return Ok(value);
    }
    let offset = parse_page_cursor(
        cursor,
        "active_rules_digest_delta",
        Some(&version),
        None,
        items.len(),
    )?;
    let mut envelope = value.as_object().cloned().unwrap_or_default();
    for key in [
        "added",
        "changed",
        "superseded",
        "retracted",
        "revoked",
        "removed",
    ] {
        envelope.insert(key.into(), json!([]));
    }
    let page = page_list(
        envelope,
        &items,
        PageSpec {
            list_key: "items",
            offset,
            max_items: limit,
            cap,
            tool: "active_rules_digest_delta",
            version: Some(&version),
            fingerprint: None,
            request_id,
        },
    );
    let mut page = page;
    let taken = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(obj) = page.as_object_mut() {
        obj.remove("items");
        for item in taken {
            let list = item
                .get("list")
                .and_then(Value::as_str)
                .unwrap_or("added")
                .to_string();
            let mut item = item;
            if let Some(map) = item.as_object_mut() {
                map.remove("list");
            }
            let entry = if matches!(
                list.as_str(),
                "superseded" | "retracted" | "revoked" | "removed"
            ) {
                item.get("id").cloned().unwrap_or(item)
            } else {
                item
            };
            if let Some(arr) = obj.get_mut(&list).and_then(Value::as_array_mut) {
                arr.push(entry);
            }
        }
    }
    enforce_cap(&mut page, cap, request_id);
    Ok(page)
}

fn parse_page_cursor(
    raw: Option<&str>,
    tool: &str,
    version: Option<&str>,
    fingerprint: Option<&str>,
    item_count: usize,
) -> Result<usize, PageCursorError> {
    let Some(raw) = raw else {
        return Ok(0);
    };
    if raw.is_empty() {
        return Err(PageCursorError::Invalid);
    }
    let cursor = decode_cursor(raw).map_err(|_| PageCursorError::Invalid)?;
    if cursor.tool != tool {
        return Err(PageCursorError::Invalid);
    }
    match (version, cursor.version.as_deref()) {
        (Some(expected), Some(actual)) if expected == actual => {}
        (Some(_), Some(_)) => return Err(PageCursorError::Stale),
        (Some(_), None) => return Err(PageCursorError::Invalid),
        (None, _) => {}
    }
    match (fingerprint, cursor.fingerprint.as_deref()) {
        (Some(expected), Some(actual)) if expected == actual => {}
        (Some(_), Some(_)) => return Err(PageCursorError::Stale),
        (Some(_), None) => return Err(PageCursorError::Invalid),
        (None, _) => {}
    }
    if cursor.offset > item_count {
        return Err(PageCursorError::Invalid);
    }
    Ok(cursor.offset)
}

fn priority_from_tags(tags: &[String]) -> i64 {
    tags.iter()
        .filter_map(|tag| tag.strip_prefix("priority:")?.parse::<i64>().ok())
        .max()
        .unwrap_or_default()
}

fn cap_changes_page(value: &mut Value, cap: usize, request_id: &Value) {
    let Some(changes) = value.get("changes").and_then(Value::as_array).cloned() else {
        enforce_cap(value, cap, request_id);
        return;
    };
    if crate::mcp_page::wire_response_bytes(value, request_id) <= cap {
        if value.get("truncated").is_none() {
            value["truncated"] = json!(false);
        }
        return;
    }
    let original_cursor = value
        .get("cursor")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut kept = Vec::new();
    for change in &changes {
        let mut candidate = kept.clone();
        candidate.push(change.clone());
        let mut probe = value.clone();
        probe["changes"] = json!(candidate.clone());
        probe["truncated"] = json!(true);
        probe["has_more"] = json!(true);
        let next = candidate
            .last()
            .and_then(|item| item.get("cursor").and_then(Value::as_str))
            .unwrap_or(original_cursor.as_str());
        probe["next_cursor"] = json!(next);
        probe["count"] = json!(candidate.len());
        if crate::mcp_page::wire_response_bytes(&probe, request_id) <= cap {
            kept = candidate;
        } else if kept.is_empty() {
            let mut shrunk = change.clone();
            shrunk["oversized"] = json!(true);
            shrunk["truncated"] = json!(true);
            if let Some(title) = shrunk.get("title").and_then(Value::as_str) {
                let chars: Vec<char> = title.chars().collect();
                let mut lo = 0usize;
                let mut hi = chars.len();
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    shrunk["title"] = json!(chars[..mid].iter().collect::<String>());
                    probe["changes"] = json!([shrunk.clone()]);
                    probe["next_cursor"] = json!(shrunk
                        .get("cursor")
                        .and_then(Value::as_str)
                        .unwrap_or(original_cursor.as_str()));
                    if crate::mcp_page::wire_response_bytes(&probe, request_id) <= cap {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                shrunk["title"] = json!(chars[..lo].iter().collect::<String>());
            }
            kept.push(shrunk);
            break;
        } else {
            break;
        }
    }
    let dropped = kept.len() < changes.len();
    value["changes"] = json!(kept.clone());
    if dropped {
        value["truncated"] = json!(true);
        value["has_more"] = json!(true);
        let next = kept
            .last()
            .and_then(|change| change.get("cursor").and_then(Value::as_str))
            .unwrap_or(original_cursor.as_str());
        value["next_cursor"] = json!(next);
    } else if value.get("truncated").is_none() {
        value["truncated"] = json!(value.get("has_more") == Some(&json!(true)));
    }
    enforce_cap(value, cap, request_id);
}

fn hits_json(hits: &[crate::index::SearchHit]) -> Vec<Value> {
    hits.iter()
        .map(|hit| {
            json!({
                "id": hit.id,
                "namespace": hit.namespace,
                "title": hit.title,
                "snippet": hit.snippet,
                "author": hit.author,
                "purpose": hit.purpose,
                "local_time": hit.local_time,
                "trust_level": hit.trust_level.as_str(),
                "score": hit.score,
                "valid_from": hit.valid_from,
                "valid_to": hit.valid_to,
            })
        })
        .collect()
}

fn note_json(note: &Note) -> Value {
    json!({
        "id": note.id(),
        "namespace": note.namespace(),
        "title": note.title(),
        "body": note.body,
        "tags": note.tags(),
        "author": note.get_str("author"),
        "purpose": note.get_str("purpose"),
        "local_time": note.get_str("local_time"),
        "trust_level": note.trust_level().as_str(),
        "origin_kind": note.origin_kind().as_str(),
        "source_agent": note.get_str("source_agent").or_else(|| note.get_str("agent")),
        "source_ref": note.get_str("source_ref"),
        "supersedes": note.get_str("supersedes"),
        "hash": note.get_str("hash"),
        "recorded_at": note.get_str("recorded_at"),
        "parent_hashes": note.get_list("parent_hashes"),
        "dag_hash": note.get_str("dag_hash"),
        "authority": note.get_str("authority"),
        "belief_state": note.get_str("belief_state"),
        "taint": note.get_bool("taint"),
        "derived_from": note.get_list("derived_from"),
        "phase": note.get_str("phase"),
        "frontmatter": frontmatter_json(note),
    })
}

fn frontmatter_json(note: &Note) -> Value {
    let mut map = serde_json::Map::new();
    for (key, value) in note.raw.iter() {
        if let Some(key) = key.as_str() {
            if key == "prev_hash" {
                continue;
            }
            map.insert(key.to_string(), yaml_to_json(value));
        }
    }
    Value::Object(map)
}

fn yaml_to_json(value: &yaml_serde::Value) -> Value {
    match value {
        yaml_serde::Value::Null => Value::Null,
        yaml_serde::Value::Bool(v) => Value::Bool(*v),
        yaml_serde::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(f) = n.as_f64() {
                json!(f)
            } else {
                json!(n.to_string())
            }
        }
        yaml_serde::Value::String(s) => Value::String(s.clone()),
        yaml_serde::Value::Sequence(items) => {
            Value::Array(items.iter().map(yaml_to_json).collect())
        }
        yaml_serde::Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            for (k, v) in map.iter() {
                if let Some(key) = k.as_str() {
                    obj.insert(key.to_string(), yaml_to_json(v));
                }
            }
            Value::Object(obj)
        }
        yaml_serde::Value::Tagged(tagged) => yaml_to_json(&tagged.value),
    }
}

pub fn generate_token() -> crate::Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| Error::Message(err.to_string()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn parse_capability(value: &str) -> crate::Result<Capability> {
    match value {
        "read" => Ok(Capability::Read),
        "propose" => Ok(Capability::Propose),
        "write_verified" => Ok(Capability::WriteVerified),
        "promote" => Ok(Capability::Promote),
        other => Err(Error::Message(format!("unknown capability {other}"))),
    }
}

pub fn parse_guard_mode(value: &str) -> crate::Result<crate::guard::GuardMode> {
    match value {
        "reject" => Ok(crate::guard::GuardMode::Reject),
        "redact" => Ok(crate::guard::GuardMode::Redact),
        other => Err(Error::Message(format!("unknown guard mode {other}"))),
    }
}
