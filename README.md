**English** · [Русский](README.ru.md)

# wardmem

Security-first, local-first shared memory for AI agents.

Markdown notes stay the source of truth. SQLite FTS5 is a rebuildable index. Every write is recorded in an append-only BLAKE3 hash-chained audit log. Untrusted writes can be stored as `quarantined` until an owner promotes them.

`wardmem` sits next to [`wardgate`](https://github.com/monxley/wardgate) (MCP gateway with policy and signed audit) and [`skill-gate`](https://github.com/monxley/skill-gate) (static scanner for third-party skills, including prompt injection).

## Status

**v0.1 is complete on `main`**. v0.2 adds **AMCP/1** (Anonymous Unlinkable MCP): local `stdio` MCP stays the client interface, and every network request uses a fixed 4096-byte unlinkable cell. See [`docs/AMCP-1.md`](docs/AMCP-1.md).

- Markdown notes with YAML frontmatter and a rebuildable SQLite FTS5 index
- Secret/PII, prompt-injection, and Unicode write guards
- Hashed token ACL with namespace isolation
- MCP tools over `stdio` and loopback Streamable HTTP
- CLI: `serve`, `verify`, `reindex`, `import-obsidian`, `token add`, `promote`, `revoke`
- Remote HTTPS only behind a TLS reverse proxy; see [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)
- AMCP/1: `serve --transport amcp`, `invite`, `connect`, `bridge`, `delegate`

Local vectors are deferred to v0.2. Default build is FTS5-only.

Timestamps use [`jiff`](https://crates.io/crates/jiff). Direct and optional `chrono` dependencies were removed so [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) no longer matches this lockfile. The advisory lists no patched `chrono` release.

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
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace borisoff --capability read --capability propose
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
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
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` | true |
| `memory_export_md` | owner, `stdio` only | false |
| `memory_reindex` | owner, `stdio` only | false |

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
src/import.rs       Obsidian import
src/store.rs        authenticated vault operations
src/guard/          secret/PII, injection, Unicode heuristics
src/acl.rs          hashed tokens and capabilities
docs/RFC-v0.1.md    approved architecture RFC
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

### Next: v0.1.0 release and v0.2

These items are **planned** and not implemented yet.

**v0.1.0 release**

- Git tag for the completed v0.1 tree on `main`
- Reproducible release binaries and checksums for Linux x86_64 and aarch64
- VPS deployment guide: `systemd` bound to `127.0.0.1`, with optional Caddy HTTPS in front

Loopback `systemd` and Caddy examples already live in [`examples/wardmem.service`](examples/wardmem.service), [`examples/Caddyfile`](examples/Caddyfile), and [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md). The tagged release, published binaries, and a complete VPS guide are still planned.

**v0.2**

- AMCP/1 anonymous unlinkable MCP (`docs/AMCP-1.md`)
- Local embeddings / vector search and hybrid FTS5 + vector ranking remain planned
- Optional CLI/MCP seed import and export tooling with namespace isolation checks
- Tighter `wardgate` policy presets and audit verification docs
- Scheduled backup/restore verification

Architecture details: [`docs/RFC-v0.1.md`](docs/RFC-v0.1.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
