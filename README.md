**English** · [Русский](README.ru.md)

# wardmem

Security-first, local-first shared memory for AI agents.

Markdown notes stay the source of truth. SQLite FTS5 is a rebuildable index. Every write is recorded in an append-only BLAKE3 hash-chained audit log. Untrusted writes can be stored as `quarantined` until an owner promotes them.

`wardmem` sits next to [`wardgate`](https://github.com/monxley/wardgate) (MCP gateway with policy and signed audit) and [`skill-gate`](https://github.com/monxley/skill-gate) (static scanner for third-party skills, including prompt injection).

## Status

**v0.4.0** adds E2EE delta-sync, hybrid post-quantum transport, anonymous relays, and fleet operations on top of v0.3. v0.1 Markdown / `stdio` / loopback HTTP, v0.2 AMCP/1 (`4096`-byte cells, VOPRF, Noise_NK), and v0.3 Memory Engine stay backward compatible.

- Markdown notes with YAML frontmatter and a rebuildable SQLite FTS5 index
- Secret/PII, prompt-injection, and Unicode write guards
- Hashed token ACL with namespace isolation
- MCP tools over `stdio` and loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `import-obsidian`, `token add`, `promote`, `revoke`, `retract`, `consolidate`, `sync`, `migrate`, `fleet`
- Remote HTTPS only behind a TLS reverse proxy; see [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)
- **v0.2 AMCP/1:** anonymous unlinkable MCP — `serve --transport amcp`, `invite`, `connect`, `bridge`, `delegate`. See [`docs/AMCP-1.md`](docs/AMCP-1.md)
- **v0.3 Memory Engine:** bi-temporal BLAKE3 Merkle-DAG, MV-CRDT/AGM, taint/`retract`, 3-layer hybrid retrieval + `memory_pack`, ACT-R/`PINNED`/MDL. See [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md)
- **v0.4:** E2EE `wardmem sync`, `epoch_lag = 1`, PQNoise (`X25519 + ML-KEM-768`), multi-provider OHTTP, Tor `.onion` v3, Poisson cover traffic, `migrate`, `fleet`, Prometheus `/metrics`

Timestamps use [`jiff`](https://crates.io/crates/jiff). Direct and optional `chrono` dependencies were removed so [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) no longer matches this lockfile. The advisory lists no patched `chrono` release.

## Requirements

- Rust **1.89** or newer
- MCP SDK: `rmcp` **3.17.0** (`rust-version` 1.88)
- No system SQLite install: `rusqlite` is built with the `bundled` feature, including FTS5
- Pure-Rust crypto only (no OpenSSL)

## Build and test

```bash
cargo build --locked
cargo test --locked
cargo fmt --check
cargo clippy --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
```

## Architecture (v0.1–v0.4)

| Layer | What it does |
|---|---|
| v0.1 vault | Markdown source of truth, FTS5 index, BLAKE3 audit chain, write guards, namespace ACL, MCP `stdio`/loopback HTTP |
| v0.2 AMCP/1 | Fixed 4096-byte cells, Ristretto255 VOPRF, Privacy Pass style tokens, Noise_NK spend, Noise_IK mint |
| v0.3 engine | Bi-temporal DAG (`dag_hash` / `parent_hashes`), MV-CRDT, hybrid RRF, `memory_pack`, ACT-R, `consolidate` |
| v0.4 sync/ops | E2EE DAG delta-sync, PQNoise suite negotiation, OHTTP/Tor transports, Poisson multiplexer, migrate/fleet/metrics |

Untrusted relays see only ciphertext. Metrics export counters and gauges, never note bodies, tokens, or keys.

## CLI

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --export-root ./export
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
wardmem verify --vault ./vault --data-dir ./data
wardmem reindex --vault ./vault --data-dir ./data
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability propose
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
wardmem retract --vault ./vault --data-dir ./data --id <id> --reason poisoned
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
wardmem serve --vault ./vault --data-dir ./data --transport amcp --bind 127.0.0.1:8765
wardmem invite --data-dir ./data --namespace notes --cap read --ttl 10m
wardmem connect 'wardmem://pair?...' --for cursor --store "$HOME/.wardmem/amcp"
wardmem bridge --profile cursor --store "$HOME/.wardmem/amcp"
wardmem delegate --store "$HOME/.wardmem/amcp" --profile cursor --count 3 --cap read
wardmem migrate --vault ./vault --data-dir ./data --dry-run
wardmem migrate --vault ./vault --data-dir ./data --backup-dir ./backup
wardmem sync --vault ./vault --data-dir ./data --namespace notes --keygen
wardmem sync --vault ./vault --data-dir ./data --namespace notes --listen 127.0.0.1:8770
wardmem sync --vault ./vault --data-dir ./data --namespace notes --peer 127.0.0.1:8770
wardmem fleet --vault ./vault --data-dir ./data
wardmem fleet --vault ./vault --data-dir ./data --health --config ./fleet.json
```

`token add` reads a token from `--token-env`, stdin, or generates one and prints it once. Plaintext tokens are never stored.

`stdio` authenticates as the local owner unless `--token-env` is set. Loopback HTTP requires a Bearer token and rejects non-loopback binds. Public Host/Origin values are accepted only when listed with `--allowed-host` / `--allowed-origin`.

`import-obsidian` walks the source vault with `follow_links(false)`, skips hidden directories, rejects escaping symlinks, runs the write guard, and leaves source files unchanged. Default trust is `agent_draft`. `--trust verified` is owner-only. `--dry-run` reports counts and skipped rule IDs without writing.

## MCP tools

| Tool | Capability | `readOnlyHint` |
|---|---|---|
| `memory_search` | `read` | true |
| `memory_get` | `read` | true |
| `memory_pack` | `read` | true |
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_retract` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` | true |
| `memory_export_md` | owner, `stdio` only | false |
| `memory_reindex` | owner, `stdio` only | false |

`memory_search`, `memory_get`, and `memory_history` accept `as_of` for point-in-time reads.

## Quickstart

```bash
mkdir -p vault data export
wardmem serve --vault ./vault --data-dir ./data --transport stdio --export-root ./export
```

Point an MCP client at that process. For loopback HTTP:

```bash
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability write_verified --capability promote
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
```

Use the printed token as `Authorization: Bearer <YOUR_TOKEN>`.

## End-to-end examples

All values below are synthetic placeholders (`127.0.0.1`, `example.com`, `<YOUR_TOKEN>`, fake hashes). Do not paste real keys or production addresses.

### Write, search `as_of`, pack, retract

Start the local MCP server, then send JSON-RPC on `stdio` (or Streamable HTTP `/mcp` with `Authorization: Bearer <YOUR_TOKEN>`):

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_write","arguments":{"namespace":"notes","title":"Standup 2026-03-01","body":"Ship the notes index and keep Markdown as source of truth.","origin_kind":"owner"}}}
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory_search","arguments":{"query":"notes index","namespace":"notes","as_of":"2026-03-01T12:00:00Z","limit":5}}}
```

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_pack","arguments":{"query":"notes index","namespace":"notes","budget_tokens":256}}}
```

```json
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"memory_retract","arguments":{"id":"01JEXAMPLE0000000000000000","reason":"untrusted paste from https://docs.example.com/untrusted"}}}
```

HTTP form of the same search:

```bash
curl -sS http://127.0.0.1:8765/mcp \
  -H "Authorization: Bearer <YOUR_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"memory_search","arguments":{"query":"notes index","namespace":"notes","as_of":"2026-03-01T12:00:00Z"}}}'
```

### Migrate a store

```bash
cp -a vault backup/vault
cp -a data backup/data
wardmem migrate --vault ./vault --data-dir ./data --dry-run
wardmem migrate --vault ./vault --data-dir ./data --backup-dir ./backup
```

Sample dry-run output:

```text
migrate from=0.3 to=0.4 dry_run=true backup_ok=true notes=2
action ensure DAG columns and namespace indexes
action write v0.4 schema_version and sync directory
```

### E2EE namespace sync

Node A and node B share the same 32-byte namespace key file (`data/sync/notes.key`, mode `0600`). Relays and packet captures see only ChaCha20-Poly1305 frames.

```bash
# Node A
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --keygen
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --listen 127.0.0.1:8770

# Copy data-a/sync/notes.key to data-b/sync/notes.key over a trusted channel, then on node B:
wardmem sync --vault ./vault-b --data-dir ./data-b --namespace notes --peer 127.0.0.1:8770
```

Sample pull output:

```text
synced namespace=notes pulled=1 pushed=0 lag=0 local_head=blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Optional PQNoise on the sync link:

```bash
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --listen 127.0.0.1:8770 --pqnoise
wardmem sync --vault ./vault-b --data-dir ./data-b --namespace notes --peer 127.0.0.1:8770 --pqnoise
```

### Fleet overview

`fleet.json`:

```json
{
  "nodes": [
    {"id": "node-a", "endpoint": "http://127.0.0.1:8765"},
    {"id": "node-b", "endpoint": "http://127.0.0.1:8767"}
  ]
}
```

```bash
wardmem fleet --vault ./vault --data-dir ./data --config ./fleet.json
wardmem fleet --vault ./vault --data-dir ./data --config ./fleet.json --health
curl -sS http://127.0.0.1:8765/health
```

Sample status (hashes truncated):

```json
{
  "version": "0.4.0",
  "epoch": 2970000,
  "namespaces": [
    {
      "namespace": "notes",
      "dag_head": "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "heads": ["blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
      "facts": 2
    }
  ],
  "peers": [
    {"id": "node-a", "endpoint": "http://127.0.0.1:8765", "ok": true, "detail": "configured"}
  ],
  "healthy": true
}
```

### Prometheus `/metrics`

```bash
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
curl -sS http://127.0.0.1:8765/metrics
```

AMCP loopback also serves `/metrics` and `/health` on `--bind`. Sample scrape (counters only):

```text
# HELP wardmem_cells_total AMCP and sync cells handled
# TYPE wardmem_cells_total counter
wardmem_cells_total 12
# HELP wardmem_cover_cells_total Poisson cover cells emitted
# TYPE wardmem_cover_cells_total counter
wardmem_cover_cells_total 4
# HELP wardmem_voprf_burn_total Successful VOPRF token burns
# TYPE wardmem_voprf_burn_total counter
wardmem_voprf_burn_total 3
# HELP wardmem_voprf_reject_total Rejected VOPRF spends or mints
# TYPE wardmem_voprf_reject_total counter
wardmem_voprf_reject_total 0
# HELP wardmem_slot_latency_ms Average AMCP slot latency in milliseconds
# TYPE wardmem_slot_latency_ms gauge
wardmem_slot_latency_ms 50
# HELP wardmem_dag_size Number of indexed DAG facts
# TYPE wardmem_dag_size gauge
wardmem_dag_size 2
# HELP wardmem_conflict_count Outstanding MV-CRDT conflicts
# TYPE wardmem_conflict_count gauge
wardmem_conflict_count 0
# HELP wardmem_drift_flagged 1 when KL-drift is flagged
# TYPE wardmem_drift_flagged gauge
wardmem_drift_flagged 0
# HELP wardmem_sync_lag Missing remote DAG nodes after last reconciliation
# TYPE wardmem_sync_lag gauge
wardmem_sync_lag 0
```

### AMCP, OHTTP relays, Tor, Poisson cover

```bash
wardmem serve --vault ./vault --data-dir ./data --transport amcp \
  --bind 127.0.0.1:8765 --noise-bind 127.0.0.1:8766 \
  --ohttp-relay alpha=http://127.0.0.1:8780/ohttp \
  --ohttp-relay beta=https://relay.example.com/ohttp \
  --tor-socks 127.0.0.1:9050 \
  --poisson-mean 1.0
```

Tests use `--poisson-zero-ms` so the multiplexer emits immediately. Cover cells and real cells are both 4096 bytes.

## Security model

| Threat | Mitigation |
|---|---|
| Stolen Markdown or SQLite files | Local-first vault; tokens stored as hashes |
| Prompt injection / secret writes | Write guards; quarantine until promote |
| Namespace leak across clients | Hashed token ACL |
| Network observer linking MCP calls | AMCP/1 4096-byte cells, VOPRF, Noise_NK |
| Untrusted sync relay | E2EE ChaCha20-Poly1305; relay sees ciphertext |
| Epoch-boundary false rejects | `epoch_lag = 1` |
| Harvest-now-decrypt-later on the handshake | PQNoise `X25519 + ML-KEM-768`, keys zeroized on drop |
| Client IP / relay correlation | Multi-provider OHTTP list and Tor `.onion` v3 SOCKS5 |
| Traffic analysis of idle vs busy links | Poisson multiplexer, default 1 cell/s |
| Metrics scraping | Counters and gauges only; no note text |

Keep `wardmem` on loopback. Publish OHTTP or a Tor hidden service in front of `127.0.0.1:8765`. Do not bind AMCP or sync to a public interface.

## v0.2 — AMCP/1 anonymous unlinkable MCP

Local clients keep talking ordinary `stdio` MCP to `wardmem bridge`. Every network hop is a fixed **4096-byte** cell. Spend uses a Ristretto255 VOPRF, Privacy Pass style single-use tokens, and Noise_NK with no client static key. See [`docs/AMCP-1.md`](docs/AMCP-1.md).

## v0.3 — Memory Engine

Each fact carries valid time and transaction time plus causal `parent_hashes`. `dag_hash` is a BLAKE3 digest over content, parents, and both clocks. Search fuses FTS5/BM25, Personalized PageRank, and optional 48-byte sketches with weighted RRF. See [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md).

## v0.4 — Sync, PQNoise, relays, operations

- `wardmem sync` reconciles namespace DAG heads and transfers only missing nodes as ciphertext.
- PQNoise is negotiated with `ver = 2`, `suite_id = 2`. AMCP/1 clients keep `ver = 1`, `suite_id = 1`.
- OHTTP relay lists and Tor SOCKS5 are configuration, not a public bind.
- `wardmem migrate` walks v0.1 → v0.4 with `--dry-run` and a backup check.
- `wardmem fleet` reports epoch, DAG heads, and optional peer health.

## Benchmarks

Reproducible smoke numbers live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
cargo run --locked --example bench -- 1000
cargo run --locked --example bench -- 10000
```

## Layout

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP, /metrics
src/main.rs         full CLI
src/engine/         v0.3 Memory Engine
src/amcp/           v0.2 AMCP/1 + v0.4 PQNoise / OHTTP / Tor / Poisson
src/sync/           v0.4 E2EE DAG delta-sync
src/ops/            migrate + fleet
src/metrics.rs      Prometheus counters
src/import.rs       Obsidian import
src/store.rs        authenticated vault operations
src/guard/          secret/PII, injection, Unicode heuristics
src/acl.rs          hashed tokens and capabilities
docs/RFC-v0.1.md    approved architecture RFC
docs/AMCP-1.md      AMCP/1 anonymous unlinkable MCP
docs/MEMORY-ENGINE.md  v0.3 bi-temporal engine
docs/REMOTE_HTTPS.md reverse-proxy deployment
examples/           Caddyfile, systemd unit, wardgate policy, bench
```

## Roadmap

### v0.1 (complete on `main`)

| Item | Scope | Status |
|---|---|---|
| PR1 · [#1](https://github.com/monxley/wardmem/pull/1) | Vault core, FTS5 index, BLAKE3 audit chain | Merged |
| PR2 · [#2](https://github.com/monxley/wardmem/pull/2) | Write guards, trust policy, namespace ACL | Merged |
| PR3 · [#3](https://github.com/monxley/wardmem/pull/3) | `rmcp` MCP server (stdio + loopback HTTP), full CLI | Merged |
| PR4 · [#5](https://github.com/monxley/wardmem/pull/5) | Obsidian import, remote HTTPS allowlists, chrono removal | Merged |
| Security hardening · [#4](https://github.com/monxley/wardmem/pull/4), [#6](https://github.com/monxley/wardmem/pull/6) | 16 vetted security audit skills under `.cursor/skills/`; same-namespace check in `apply_supersede_windows` | Merged |
| Docs · [#9](https://github.com/monxley/wardmem/pull/9) | Russian README and language switchers | Merged |

### v0.2 (complete on `main`)

| Item | Scope | Status |
|---|---|---|
| AMCP/1 · [#12](https://github.com/monxley/wardmem/pull/12) | Anonymous unlinkable MCP, 4096-byte cells, VOPRF, Noise_NK | Merged |

### v0.3 (complete on `main`)

| Item | Scope | Status |
|---|---|---|
| Memory Engine · [#13](https://github.com/monxley/wardmem/pull/13) | Bi-temporal Merkle-DAG, MV-CRDT/AGM, taint/retract, hybrid RRF + `memory_pack`, ACT-R/MDL | Merged |

### v0.4 (this change)

| Item | Scope | Status |
|---|---|---|
| Sync, PQNoise, OHTTP/Tor, ops | E2EE DAG delta-sync, `epoch_lag = 1`, hybrid PQ handshake, relays, migrate/fleet/`/metrics` | In review |

Architecture details: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md), [`docs/AMCP-1.md`](docs/AMCP-1.md), [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
