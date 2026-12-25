# wardmem

Security-first, local-first shared memory for AI agents.

Markdown notes stay the source of truth. SQLite FTS5 is a rebuildable index. Every write is recorded in an append-only BLAKE3 hash-chained audit log. Untrusted writes can be stored as `quarantined` until an owner promotes them.

`wardmem` sits next to [`wardgate`](https://github.com/monxley/wardgate) (MCP gateway with policy and signed audit) and [`skill-gate`](https://github.com/monxley/skill-gate) (static scanner for third-party skills, including prompt injection).

## Status

**PR1 in progress.** This crate currently provides the vault core:

- Markdown notes with YAML frontmatter, unknown-key preservation, and plain Markdown without frontmatter
- Path safety against `..` traversal and symlinks that escape the vault root
- Canonical BLAKE3 note hashes and `audit.jsonl` with sequence numbers and a hash chain
- `verify` for modified notes, reordered or missing journal lines, and broken chains
- SQLite WAL + FTS5 BM25 search, `reindex`, `supersedes` / `valid_from` / `valid_to`, `expected_hash`, and `as_of`
- Default search hides `quarantined` notes unless `include_quarantined` is set

Not in PR1: write-time secret/PII/injection guards and namespace ACL (PR2), MCP `stdio`/HTTP server (PR3), remote HTTPS and Obsidian import (PR4). Local vectors are deferred to v0.2; the default build is FTS5-only and does not pull ONNX Runtime.

Default write trust for external/remote agents is `quarantined` until `memory_promote`. Types and frontmatter already carry `trust_level`, `origin_kind`, `source_agent`, `source_ref`, `namespace`, `expected_hash`, `supersedes`, `valid_from`, and `valid_to`.

## Requirements

- Rust **1.89** or newer (MSRV matches `rusqlite` 0.44)
- No system SQLite install: `rusqlite` is built with the `bundled` feature, including FTS5

## Build and test

```bash
cargo build --locked
cargo test --locked
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
```

CLI for the PR1 core:

```bash
cargo run --locked -- reindex --vault ./vault --data-dir ./data
cargo run --locked -- verify --vault ./vault --data-dir ./data
cargo run --locked -- search --vault ./vault --data-dir ./data --query "memory"
```

## Layout

```text
src/lib.rs          library crate used by later MCP/CLI work
src/main.rs         PR1 CLI: reindex, verify, search
src/vault.rs        Markdown + YAML frontmatter
src/path.rs         vault path safety
src/hash.rs         canonical BLAKE3 note hashes
src/audit.rs        append-only audit.jsonl + verify
src/index.rs        SQLite WAL + FTS5
src/store.rs        write, search, reindex, versioning
docs/RFC-v0.1.md    approved architecture RFC
```

Vault files live under `<vault>/<namespace>/`. The audit journal and SQLite index live in a separate data directory so Obsidian sync does not touch them.

## Roadmap

| PR | Scope |
|---|---|
| PR1 | Vault, frontmatter, FTS5, hash-chained audit |
| PR2 | Secret/PII/injection guards, trust rules, namespace ACL |
| PR3 | MCP server (`rmcp`), stdio + loopback HTTP, full CLI |
| PR4 | Remote HTTPS Bearer, Obsidian import, smoke/benchmark |

Architecture details: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
