**English** · [Русский](README.ru.md)

# wardmem

Security-first, local-first shared memory for AI agents.

Markdown notes stay the source of truth. SQLite FTS5 is a rebuildable index. Every write is recorded in an append-only BLAKE3 hash-chained audit log. Untrusted writes can be stored as `quarantined` until an owner promotes them.

`wardmem` sits next to [`wardgate`](https://github.com/monxley/wardgate) (MCP gateway with policy and signed audit) and [`skill-gate`](https://github.com/monxley/skill-gate) (static scanner for third-party skills, including prompt injection).

## Status

**v0.3 Memory Engine** is implemented on top of v0.2 AMCP/1. v0.1 Markdown / `stdio` / loopback HTTP and v0.2 AMCP/1 (`4096`-byte cells, VOPRF, Noise_NK) stay backward compatible.

- Markdown notes with YAML frontmatter and a rebuildable SQLite FTS5 index
- Secret/PII, prompt-injection, and Unicode write guards
- Hashed token ACL with namespace isolation
- MCP tools over `stdio` and loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `import-obsidian`, `token add`, `promote`, `revoke`, `retract`, `consolidate`
- Remote HTTPS only behind a TLS reverse proxy; see [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)
- **v0.2 AMCP/1:** anonymous unlinkable MCP — `serve --transport amcp`, `invite`, `connect`, `bridge`, `delegate`. See [`docs/AMCP-1.md`](docs/AMCP-1.md)
- **v0.3 Memory Engine:** bi-temporal BLAKE3 Merkle-DAG, MV-CRDT/AGM, taint/`retract`, 3-layer hybrid retrieval + `memory_pack`, ACT-R/`PINNED`/MDL. See [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md)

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

## CLI

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --export-root ./export
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
wardmem verify --vault ./vault --data-dir ./data
wardmem reindex --vault ./vault --data-dir ./data
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace borisoff --capability read --capability propose
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
wardmem retract --vault ./vault --data-dir ./data --id <id> --reason poisoned
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
wardmem serve --vault ./vault --data-dir ./data --transport amcp --bind 127.0.0.1:8765
wardmem invite --data-dir ./data --namespace notes --cap read --ttl 10m
wardmem connect 'wardmem://pair?...' --for cursor --store "$HOME/.wardmem/amcp"
wardmem bridge --profile cursor --store "$HOME/.wardmem/amcp"
wardmem delegate --store "$HOME/.wardmem/amcp" --profile cursor --count 3 --cap read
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

## v0.2 — AMCP/1 anonymous unlinkable MCP

Local clients keep talking ordinary `stdio` MCP to `wardmem bridge`. Every network hop is a fixed **4096-byte** cell. Spend uses a Ristretto255 VOPRF, Privacy Pass style single-use tokens, and Noise_NK with no client static key. See [`docs/AMCP-1.md`](docs/AMCP-1.md).

## v0.3 — Memory Engine

### Bi-temporal BLAKE3 Merkle-DAG

Each fact carries valid time (`valid_from`, optional `valid_to`) and transaction time (`recorded_at`), plus causal `parent_hashes`. `dag_hash` is a BLAKE3 digest over content, parents, and both clocks. Point-in-time `as_of` queries never rewrite historical Markdown.

### MV-CRDT and AGM belief revision

Facts that share an entity/attribute key form a multi-value register. Authority is a lattice: `user_verified > signed_external > multi_agent_quorum > single_agent`. Equal-authority disagreements are stored as `CONFLICT` and surfaced by search, get, and `memory_verify`.

### Taint tracking and transitive retraction

Untrusted web/email/prompt inputs set `taint`. `memory_retract` walks `derived_from`, then tombstones and quarantines the root and every descendant. Audit history stays append-only.

### 3-layer hybrid retrieval and `memory_pack`

Each namespace owns `data/ns/<namespace>/index.sqlite` in WAL mode. Search fuses FTS5/BM25, 1–2 hop Personalized PageRank, and optional 48-byte 1-bit sketches (Hamming/`popcnt`, local BLAKE3 projection, no embedding server) with weighted Reciprocal Rank Fusion. `memory_pack(query, budget_tokens)` uses MMR to fit a non-redundant pack into the token budget and, when compact, into one 4 KiB AMCP/1 cell.

### ACT-R decay, PINNED, consolidate, KL-drift

Activation is \(B_i = \ln \sum_j t_j^{-d}\) with \(d = 0.5\) for ordinary facts and \(d = 0\) for `PINNED` durable facts. `wardmem consolidate` writes MDL summaries of redundant low-activation episodic facts without deleting audit history. `--check-drift` flags a sudden per-namespace write-distribution shift via KL divergence.

## Benchmarks

Reproducible smoke numbers live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
cargo run --locked --example bench -- 1000
cargo run --locked --example bench -- 10000
```

## Layout

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP
src/main.rs         full CLI
src/engine/         v0.3 Memory Engine
src/amcp/           v0.2 AMCP/1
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
| PR1 · [#1](https://github.com/monxley/wardmem/pull/1) | Vault core, FTS5 index, BLAKE3 audit chain | ✅ Merged |
| PR2 · [#2](https://github.com/monxley/wardmem/pull/2) | Write guards, trust policy, namespace ACL | ✅ Merged |
| PR3 · [#3](https://github.com/monxley/wardmem/pull/3) | `rmcp` MCP server (stdio + loopback HTTP), full CLI | ✅ Merged |
| PR4 · [#5](https://github.com/monxley/wardmem/pull/5) | Obsidian import, remote HTTPS allowlists, chrono removal | ✅ Merged |
| Security hardening · [#4](https://github.com/monxley/wardmem/pull/4), [#6](https://github.com/monxley/wardmem/pull/6) | 16 vetted security audit skills under `.cursor/skills/`; same-namespace check in `apply_supersede_windows` | ✅ Merged |
| Docs · [#9](https://github.com/monxley/wardmem/pull/9) | Russian README and language switchers | ✅ Merged |

### v0.2 (complete on `main`)

| Item | Scope | Status |
|---|---|---|
| AMCP/1 · [#12](https://github.com/monxley/wardmem/pull/12) | Anonymous unlinkable MCP, 4096-byte cells, VOPRF, Noise_NK | ✅ Merged |

### v0.3 (this change)

| Item | Scope | Status |
|---|---|---|
| Memory Engine | Bi-temporal Merkle-DAG, MV-CRDT/AGM, taint/retract, hybrid RRF + `memory_pack`, ACT-R/MDL | In review |

Architecture details: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md), [`docs/AMCP-1.md`](docs/AMCP-1.md), [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
