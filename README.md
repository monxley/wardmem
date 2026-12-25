# wardmem

Security-first, local-first shared memory for AI agents.

Markdown notes stay the source of truth. SQLite FTS5 is a rebuildable index. Every write is recorded in an append-only BLAKE3 hash-chained audit log. Untrusted writes can be stored as `quarantined` until an owner promotes them.

`wardmem` sits next to [`wardgate`](https://github.com/monxley/wardgate) (MCP gateway with policy and signed audit) and [`skill-gate`](https://github.com/monxley/skill-gate) (static scanner for third-party skills, including prompt injection).

## Status

**PR2 in progress.** The crate now includes the PR1 vault core plus write guards and namespace ACL:

- Markdown notes with YAML frontmatter, unknown-key preservation, and plain Markdown without frontmatter
- Path safety against `..` traversal and symlinks that escape the vault root
- Canonical BLAKE3 note hashes and `audit.jsonl` with sequence numbers and a hash chain
- SQLite WAL + FTS5 BM25 search, `reindex`, versioning, and `as_of` queries
- Secret/PII write guard (`reject` by default, optional `redact`) that never echoes matched values
- Prompt-injection and Unicode heuristics ported from skill-gate (`SG-INJ-001..004`, `SG-UNI-001..003`)
- Trust/`origin_kind` policy: `web`, `email`, and `external_agent` always quarantine
- Hashed token ACL: `client_id`, namespaces, capabilities, optional expiry, constant-time lookup

Not in PR2: MCP `stdio`/HTTP server (PR3), remote HTTPS and Obsidian import (PR4). Local vectors are deferred to v0.2; the default build is FTS5-only and does not pull ONNX Runtime.

## Requirements

- Rust **1.89** or newer (MSRV matches `rusqlite` 0.44)
- No system SQLite install: `rusqlite` is built with the `bundled` feature, including FTS5

## Build and test

```bash
cargo build --locked
cargo test --locked
cargo fmt --check
cargo clippy --locked -- -D warnings
cargo clippy --all-targets --locked -- -D warnings
```

CLI for the current core:

```bash
cargo run --locked -- reindex --vault ./vault --data-dir ./data
cargo run --locked -- verify --vault ./vault --data-dir ./data
cargo run --locked -- search --vault ./vault --data-dir ./data --query "memory"
```

## Layout

```text
src/lib.rs          library crate used by later MCP/CLI work
src/main.rs         CLI: reindex, verify, search
src/vault.rs        Markdown + YAML frontmatter
src/path.rs         vault path safety
src/hash.rs         canonical BLAKE3 note hashes
src/audit.rs        append-only audit.jsonl + verify
src/index.rs        SQLite WAL + FTS5
src/store.rs        write, search, reindex, versioning, ACL entry points
src/guard/          secret/PII, injection, and Unicode heuristics
src/acl.rs          hashed tokens and capabilities
src/policy.rs       trust and origin_kind assignment
docs/RFC-v0.1.md    approved architecture RFC
```

Vault files live under `<vault>/<namespace>/`. The audit journal, SQLite index, and hashed token file live in a separate data directory so Obsidian sync does not touch them.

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
