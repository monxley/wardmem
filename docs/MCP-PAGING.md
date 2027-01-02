# MCP result paging for agents

Some MCP hosts drop a tool result when the serialized JSON is large. The drop can look like an empty success: no text and no error. Treat that as a transport failure, not as an empty vault.

wardmem 0.7.1 caps every MCP tool result. The default cap is 24,000 UTF-8 bytes of the serialized JSON-RPC response line. Override it with `--mcp-max-result-bytes`, `WARDMEM_MCP_MAX_RESULT_BYTES`, or `mcp_max_result_bytes` in `wardmem.json`. The allowed range is 2,048 to 200,000 bytes.

## How to read a full list

1. Call the tool. If `limit` is omitted, the server still returns only what fits under the cap.
2. If the response contains `next_cursor`, call the same tool again with that cursor and the same filters.
3. Stop when `next_cursor` is absent. For `changes_since`, also stop when `has_more` is false.
4. If `stale_cursor` is true, discard the pages collected so far and restart from the first page. `active_rules_digest` includes the new `rules_version`.
5. If an item has `oversized: true`, its body or snippet was truncated. Fetch the full note with `memory_get` and walk `offset` / `length` until `body_offset + body length` reaches `body_total`.

An empty page, a missing `rules` array, or a host-dropped result is not proof that no rules exist. Check `total_active` on `active_rules_digest` and keep paging.

## Compact listing

Pass `fields: "summary"` to `active_rules_digest`, `memory_search`, or `memory_pack` to receive only `id`, `title`, `tags`, `priority`, `hash`, and trust. Then fetch bodies by id.

## Paging tokens

- Digest, search, pack, and history cursors are opaque strings. Pass them back unchanged as `cursor`.
- `changes_since` cursors are opaque audit entry hashes. Pass `next_cursor` back unchanged. A missing, invisible, or forged cursor returns `full_resync_required`.
- `rules_version` on every digest page describes the whole matching slice, not the current page.
- Do not mix pages from different `rules_version` values.

## Client checklist

- Follow `next_cursor` until it is absent.
- Restart on `stale_cursor`.
- Fetch oversized bodies with `memory_get`.
- Do not treat an empty host result as “no rules”.
