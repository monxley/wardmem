# wardmem

Security-first, local-first shared memory for AI agents.

Markdown notes stay the source of truth. SQLite FTS5 is a rebuildable index. Every write is recorded in an append-only BLAKE3 hash-chained audit log. Untrusted writes can be stored as `quarantined` until an owner promotes them.

`wardmem` sits next to [`wardgate`](https://github.com/monxley/wardgate) (MCP gateway with policy and signed audit) and [`skill-gate`](https://github.com/monxley/skill-gate) (static scanner for third-party skills, including prompt injection).

## Status

**PR3 in progress.** The crate now includes the vault core, write guards, namespace ACL, an `rmcp` MCP server, and the full CLI.

- Markdown notes with YAML frontmatter and a rebuildable SQLite FTS5 index
- Secret/PII, prompt-injection, and Unicode write guards
- Hashed token ACL with namespace isolation
- MCP tools over `stdio` and loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `token add`, `promote`, `revoke`

Not in PR3: remote HTTPS Bearer behind a TLS reverse proxy, and Obsidian import (PR4). Local vectors are deferred to v0.2. Default build is FTS5-only.

## Requirements

- Rust **1.89** or newer
- MCP SDK: `rmcp` **3.17.0** (`rust-version` 1.88)
- No system SQLite install: `rusqlite` is built with the `bundled` feature, including FTS5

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
wardmem token add --data-dir ./data --client-id local --namespace borisoff --capability read --capability propose
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
```

`token add` reads a token from `--token-env`, stdin, or generates one and prints it once. Plaintext tokens are never stored.

`stdio` authenticates as the local owner unless `--token-env` is set. Loopback HTTP requires a Bearer token and rejects non-loopback binds, hosts, and origins.

## MCP tools

| Tool | Capability | `readOnlyHint` |
|---|---|---|
| `memory_search` | `read` | true |
| `memory_get` | `read` | true |
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` | true |
| `memory_export_md` | owner, `stdio` only | false |
| `memory_reindex` | owner, `stdio` only | false |

## Layout

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP
src/main.rs         full CLI
src/store.rs        authenticated vault operations
src/guard/          secret/PII, injection, Unicode heuristics
src/acl.rs          hashed tokens and capabilities
docs/RFC-v0.1.md    approved architecture RFC
```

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
