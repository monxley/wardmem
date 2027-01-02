# Changelog

## [0.8.1] - 2027-01-02

- `active_rules_digest` uses one `rules_version` for the full digest, the summary digest, and delta responses. A version from a normal digest is accepted by `if_version` and `since_version`.
- `full_resync` returns the whole matching slice and pages with `next_cursor` and `truncated: true` when the default limit or the result cap cannot hold every rule.
- `wardmem doctor` does not create a missing vault or data directory. It reports a hint and exits 2 until those directories exist.
- `docs/MCP-PAGING.md` documents `changes_since` cursors as opaque audit entry hashes.
- Crash recovery removes staging lock files and `split_tx_notes` rows. `split_note` updates anomaly baselines. A staged file tampered after commit is moved to `.staging-quarantine/`, and `verify` reports that quarantine. Redact mode masks a secret that was already on disk.
- `split_note` reads the raw source note. Read masking applies only to caller-visible results. The source hash is checked before commit, and a retry after a successful split writes nothing.
- Doctor opens the vault read-only, does not run staging recovery, and reports staging leftovers without deleting them.
- A missing split transaction folder leaves `split_tx_notes` in place, quarantines any file that can still be found, and makes `verify` fail.

### Known limitations (planned for 0.8.2)

- If a split transaction directory is renamed after the commit, recovery deletes its files instead of moving them to quarantine, because the txid is taken from the directory name. The `split_tx_notes` rows remain and `verify` reports an error. Integrity is not broken, but the evidence is lost.
- `unlink_held` does not check that the (dev, ino) of the path matches the held file descriptor before unlinking. With unique ULID txids the practical risk is low.

## [0.8.0] - 2027-01-02

### BREAKING

- Default install is **core** only. `cargo install wardmem` no longer includes sync, AMCP, Tor/OHTTP, or ML-KEM/Noise. Restore the previous surface with `cargo install wardmem --features sync,privacy,advanced` or `--all-features`. Commands and flags of a missing feature exit with an error and do not silently downgrade.
- `changes_since` cursors are audit entry hashes, not integer sequence numbers. Clients must store and return the opaque `next_cursor`.

### Added

- Cargo features: default `core` (local vault, stdio and loopback HTTP MCP, roles/ACL, quarantine, audit, FTS), plus optional `sync`, `privacy`, and `advanced`. A core binary returns a rebuild hint naming the missing feature. GitHub Release binaries are built with `--all-features`.
- `active_rules_digest` accepts `if_version` and `since_version`. `mode: "core"` returns a budgeted hard-rule digest (`hard` tag, or pinned plus `priority:N`) that never silently drops a hard rule.
- `memory_pack` selects facts under a token budget with lazy greedy coverage, SimHash redundancy, age decay (`λ = 0.01` / day), and usage counts. Hard-core rules stay in the pack.
- Optional note `summary`, and `split_note` to write atomic facts through the same pre-write checks as `write_verified`.
- Delta, core, and `changes_since` MCP results page under the 0.7.1 result-size cap.
- Default stdio Agents get a hint to pass `--stdio-namespace` or a token when a digest is empty or the namespace is hidden.
- Startup pattern in `docs/TOKEN_ECONOMY.md`. Measure with `scripts/token_economy.py`.

### Security

- Digest snapshots stay per namespace. Delta responses omit the global audit watermark. External Agent digest reads share the read rate limit.
- Implicit belief revisions emit `revoke` audit events. Quarantined `changes_since` rows stay hidden from roles without promote. Retract and revoke tombstones are returned only when the caller previously saw that id.
- `split_note` stages files under `vault/.staging`, commits the index and audit outbox together, and recovers a staged file only when the staged content hash and destination match the transaction record.
- MCP note responses omit `prev_hash`. Authorization errors stay `unauthorized`.

## [0.7.1] - 2027-01-02

Correctness hotfix: large MCP tool results are dropped by some hosts, so agents that read rules through an MCP connector can receive an empty result and act without those rules.

- Cap every MCP tool result at 24,000 UTF-8 bytes of the serialized JSON-RPC response. Configure the cap with `--mcp-max-result-bytes`, `WARDMEM_MCP_MAX_RESULT_BYTES`, or `mcp_max_result_bytes` in `wardmem.json`. CLI overrides the environment variable, which overrides the config file. Values outside 2,048–200,000 bytes fail at startup.
- Page list-returning tools at item boundaries. Responses include `truncated` and, when more items remain, `next_cursor`. Follow `next_cursor` until it is absent. An empty or absent result is not proof that no rules exist.
- `active_rules_digest` keeps `rules_version` for the whole matching slice, not the current page. If rules change between pages, the next call returns `stale_cursor: true` and the new `rules_version`; restart from the first page.
- A single item larger than the cap is returned with a truncated body and `oversized: true`. Fetch the full body with `memory_get` using `offset` and `length`.
- `fields: "summary"` on `active_rules_digest`, `memory_search`, and `memory_pack` returns `id`, `title`, `tags`, `priority`, `hash`, and trust only.
- If `limit` is omitted, the size cap still applies and remaining items are available through paging.
- The cap counts the serialized JSON-RPC response, including the request id and protocol envelope extras. Responses that still cannot fit return a compact truncated error instead of exceeding the cap.
- `source_ref`, `author`, and `purpose` are limited on write (`source_ref` and `author` to 512 bytes, `purpose` to 256 bytes with no control characters).

### Known limitations

- `memory_get` `offset`/`length` chunk the note body only. A title or tag list longer than the cap cannot be read in full through that parameter.
- Library constructors `stdio_with_cap` and `http_with_cap` do not clamp the byte cap; `serve` rejects values outside 2,048–200,000.
- Cursor MAC and `client_id` binding are planned for 0.7.2.

## [0.7.0] - 2027-01-02

Security-hardening release: unauthenticated stdio is Agent, five explicit roles, and fail-closed elevation.

### BREAKING

- No-token stdio now runs as **Agent** on namespace `default`. In v0.6.x the same session was the local owner.
- `WARDMEM_STDIO_ROLE` cannot grant `owner` or `orchestrator`. Those roles require CLI flags (`--owner`, `--trust-local-owner`, `--stdio-role owner`, or `--stdio-role orchestrator`).
- Legacy `tokens.json` entries without `role` get a role derived from their capabilities:
  - `promote` + `write_verified` + namespace `*` → Owner
  - `promote` or `write_verified` → Orchestrator
  - `propose` → Agent
  - otherwise → Auditor

  This can narrow rights. For example, a token with `read` + `propose` becomes Agent, and its proposals go to `PROPOSED` instead of `ACTIVE`.

### Migration

Keep previous automated-writer behaviour by issuing an Orchestrator token with the same namespaces and without `promote`:

```bash
wardmem token rotate --data-dir ./data --client-id writer \
  --namespace notes --role orchestrator \
  --capability read --capability propose --capability write_verified
```

Equivalent stored grant after rotation (plaintext tokens are never written to disk):

```json
{
  "role": "orchestrator",
  "client_id": "writer",
  "namespaces": ["notes"],
  "capabilities": ["read", "propose", "write_verified"]
}
```

Opt into Owner for a trusted local stdio session:

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --owner
```

`--owner` prints `WARNING: unauthenticated stdio is running with Owner privileges` on stderr.

Widen or replace the default Agent namespace list with `--stdio-namespace` (repeatable) or `WARDMEM_STDIO_NAMESPACES`:

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --stdio-namespace foo
```

See [`docs/ROLES.md`](docs/ROLES.md) before upgrading automated writers.

### Other changes

- Add five roles: Owner, Orchestrator, Agent, External Agent, and Auditor. `--stdio-role` accepts any role. `WARDMEM_STDIO_ROLE` accepts only `agent`, `external_agent`, and `auditor`.
- Document the permission matrix and token migration in [`docs/ROLES.md`](docs/ROLES.md).
- External Agent sessions require named namespaces and default to 30 quarantined writes and 60 search, change, or history requests per minute.
- Retrying a conflicting active write now returns the original note (idempotency fix).
- `memory_propose` and `memory_write` ignore `force_trust` unless the forced level is `quarantined`.
- Add `--role` to `token add` and `token rotate`.

The crate version is `0.7.0`, matching the `v0.7.0` git tag. `wardmem --version` reports `wardmem 0.7.0`.

## 0.6.1

Rule-retrieval, change-tracking, and policy-ergonomics release on top of v0.6.0.

- Add `active_rules_digest` MCP tool and CLI/engine support for compact, up-to-date active rule digests.
- Add `changes_since` incremental feed to poll newly written, promoted, superseded, or revoked entries since a timestamp or cursor.
- Filter superseded entries out of default search results while keeping full history accessible on demand.
- Add actionable policy hints on permission denials without leaking foreign namespaces.
- Enforce structured attribution (`author`, timestamp, and purpose) across writes and proposals.

The crate version is `0.6.1`, matching the `v0.6.1` git tag. `wardmem --version` reports `wardmem 0.6.1`.

## 0.6.0

Correctness, cryptography, operations, and retrieval-math release.

- Preserve `revoke`/`retract` tombstones across `reindex` with a durable ledger in `data/tombstones.json`.
- Reconcile live Markdown files against the audit chain so deleted or injected `.md` files fail `verify`.
- Wire `serve` privacy flags (`--ohttp-relay`, `--tor-socks`, `--poisson-mean`, `--poisson-zero-ms`, `--pqnoise`) into the live stdio/HTTP/AMCP path.
- Serialize `audit.jsonl` appends with `flock` and `fsync`, and track the journal tail instead of rereading the whole file.
- Read persisted 384-bit sketches from the `vectors` table during hybrid search.
- Snapshot SQLite with the Online Backup API, enforce archive size limits, and write backups as `0600`.
- Add token revoke/rotate, `SIGHUP` reload, circuit-breaker cooldown, `wardmem doctor --json`, and a hardened systemd unit.
- Replace odd-leaf Merkle duplication with RFC 6962 splitting and domain-separated leaf/node hashes; length-prefix `dag_hash` fields.
- Bind PQNoise sequence numbers and AAD, bind the real handshake transcript, enforce contributory X25519, strict Ed25519 `SYNC1` author signatures, and mint-MAC replay protection.
- Use an unbiased SimHash tie-break, record ACT-R accesses on reads, persist anomaly baselines, keep `quarantined` absorbing until owner promote, and score KL drift per namespace.

Detection limits: anomaly scores, KL drift, and SimHash distances are classical heuristics. They do not prove intent, identity, or semantic truth. A low score is not a safety certificate. Empty or tiny namespaces stay on a conservative untrusted prior until at least two baseline samples exist. `--features psd-drift` adds an optional density snapshot and is unused in the default build.

## 0.5.2

Bugfix release for the loopback HTTP MCP server and the optional SSH-tunnel stdio bridge.

- Add `contrib/wardmem_bridge.py`, a self-healing stdio-to-HTTP MCP bridge over a loopback SSH tunnel. Config lives under `--config-dir` / `WARDMEM_CONFIG_DIR` / `~/.config/wardmem`. The bridge discards ssh stderr, reaps exited tunnel processes, restarts on a fresh local port with capped backoff, and re-initializes the MCP session after HTTP 404 or a transport reconnect.
- Retry read-only and idempotent MCP methods once after recovery. Mutating `tools/call` methods are not retried unless `--retry-mutations` is set; the bridge reconnects and returns a structured error so the next call can succeed cleanly.
- Shut down `wardmem serve --transport http` on `SIGTERM` / `SIGINT` with graceful connection drain and MCP session cancellation. After a restart, a stale `Mcp-Session-Id` returns HTTP 404 and a fresh `initialize` succeeds.
- Cover the bridge with `contrib/wardmem_bridge_test.py` and run that test in CI.

## 0.5.1

Security, correctness, and reliability hotfix: hash-verified namespace-confined sync, local trust downgrade for remote notes, PQNoise-bound sync sessions, UTF-8-safe snippets, independent sketches, and mixed-state PSD entropy.
