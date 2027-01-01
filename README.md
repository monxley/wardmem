**English** · [Русский](README.ru.md)

# wardmem

**Security-first, local-first shared memory for AI agents.** Notes stay plain Markdown you can read and edit. Every write lands in a BLAKE3 hash-chained audit log, secrets are rejected on write, and notes from untrusted sources wait in quarantine until you promote them.

[![CI](https://github.com/monxley/wardmem/actions/workflows/ci.yml/badge.svg)](https://github.com/monxley/wardmem/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/monxley/wardmem)](https://github.com/monxley/wardmem/releases/latest)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/monxley/wardmem)

## Minimal setup in 2 minutes

Install a release binary and check it against `SHA256SUMS`, or build the default **core** feature set with Cargo.

```bash
# Linux x86_64. Other assets: wardmem-linux-x86_64-musl, wardmem-linux-aarch64,
# wardmem-macos-arm64, wardmem-macos-x86_64, wardmem-windows-x86_64.exe
tag=v0.8.0
asset=wardmem-linux-x86_64
curl -fsSLO "https://github.com/monxley/wardmem/releases/download/${tag}/${asset}"
curl -fsSLO "https://github.com/monxley/wardmem/releases/download/${tag}/SHA256SUMS"
grep "  ${asset}\$" SHA256SUMS | sha256sum -c -
chmod +x "$asset"
sudo install -m 0755 "$asset" /usr/local/bin/wardmem
```

```bash
cargo install wardmem --locked
```

`cargo install wardmem --locked` builds **core** only: local vault, stdio and loopback HTTP MCP, roles/ACL, quarantine, audit log, and FTS search. GitHub Release binaries are built with `--all-features`. From git (Rust 1.89+): `cargo install --git https://github.com/monxley/wardmem --locked`.

`wardmem --version` reports `wardmem 0.8.0`.

Point your MCP client (Cline or any client that uses an `mcpServers` block) at stdio:

```json
{
  "mcpServers": {
    "wardmem": {
      "command": "wardmem",
      "args": [
        "serve",
        "--vault", "/home/you/.wardmem/vault",
        "--data-dir", "/home/you/.wardmem/data",
        "--transport", "stdio"
      ]
    }
  }
}
```

Use absolute paths. If the client cannot find `wardmem`, set `command` to the full binary path (`~/.cargo/bin/wardmem` after `cargo install`). The server creates missing vault and data directories.

Without a token, stdio starts as **Agent** on namespace `default`. Agent can read and `memory_propose`; proposed notes wait for review. Widen the namespace list with repeated `--stdio-namespace notes`. Opt into Owner with `--owner` only for a trusted local administrator; that session prints a warning on stderr. Role details: [`docs/ROLES.md`](docs/ROLES.md).

## Verified v0.7.0 behaviour

Clean-install stdio checks from [`scripts/release-smoke-0.7.0.sh`](scripts/release-smoke-0.7.0.sh). No token: Agent on `default`, `memory_propose` lands as `PROPOSED`, and `memory_write` is refused. `--owner` prints a stderr warning and writes `ACTIVE`. `WARDMEM_STDIO_ROLE=owner` fails at startup.

![No-token stdio Agent session: memory_propose returns PROPOSED and memory_write is unauthorized](docs/assets/wardmem-v070-agent-propose.png)

No-token Agent session: a read on `default` works, `memory_propose` returns `belief_state: PROPOSED`, and `memory_write` is `unauthorized`.

![Owner stdio session: stderr WARNING and memory_write returns ACTIVE verified](docs/assets/wardmem-v070-owner-write.png)

`--owner` session: stderr shows `WARNING: unauthenticated stdio is running with Owner privileges`, and `memory_write` returns `belief_state: ACTIVE` with `trust_level: verified`.

![WARDMEM_STDIO_ROLE=owner and orchestrator fail at startup](docs/assets/wardmem-v070-env-role-error.png)

`WARDMEM_STDIO_ROLE=owner` and `WARDMEM_STDIO_ROLE=orchestrator` both exit 1 with a clear error. Owner and Orchestrator require CLI flags.

```bash
mkdir -p "$HOME/.wardmem/vault" "$HOME/.wardmem/data"
wardmem verify --vault "$HOME/.wardmem/vault" --data-dir "$HOME/.wardmem/data"
```

A successful verify prints `ok entries=… head_hash=blake3:…`.

![wardmem demo: write, search, secret rejected, owner injection stored with a warning, untrusted note quarantined, audit chain verified](docs/assets/wardmem-demo.gif)

The recording is a live MCP stdio demo: write, search, secret rejection, an owner injection stored with a warning, an untrusted note quarantined, and the audit chain verified. An owner paste that matches an injection heuristic is stored as `verified` with warning `SG-INJ-001`. The same class of untrusted write is quarantined when the origin is `web`.

## Advanced

Optional Cargo features stay in the tree. A core build returns a clear error if you invoke a command that was not compiled in.

| Feature | What it enables | Extra crates |
|---|---|---|
| `core` (default) | Local vault, stdio + loopback HTTP MCP, roles/ACL, quarantine, BLAKE3 audit, FTS5 | none beyond the core server |
| `sync` | E2EE namespace delta-sync (`wardmem sync`, `wardmem fleet`) | `chacha20poly1305`, `ciborium`, `ed25519-dalek` |
| `privacy` | Tor SOCKS5, OHTTP relay lists, Poisson multiplexer | in-tree; no extra crates |
| `advanced` | AMCP/1 and PQNoise / ML-KEM-768 (`--transport amcp`, `--pqnoise`, `invite`, `bridge`, `quarantine-reset`) | `ml-kem`, `snow`, `curve25519-dalek`, `sha2`, `x25519-dalek`, plus shared sync crypto crates |
| `psd-drift` | Optional density snapshot | none |

**BREAKING:** cryptography and networking moved behind Cargo features. `cargo install wardmem` now installs `core` only, without sync, AMCP, Tor/OHTTP or ML-KEM/Noise. To restore the previous behaviour, use `cargo install wardmem --features sync,privacy,advanced` or `--all-features`. Commands and flags of missing features exit with an error; there is no silent downgrade.

| Command or flag | Feature |
|---|---|
| `wardmem sync`, `wardmem fleet` | `sync` |
| `--ohttp-relay`, `--tor-socks`, `--poisson-mean`, `--poisson-zero-ms` | `privacy` |
| `--transport amcp`, `invite`, `connect`, `bridge`, `delegate`, `quarantine-reset`, `--pqnoise` | `advanced` |

```bash
cargo install wardmem --locked --features sync
cargo install wardmem --locked --features sync,privacy,advanced
cargo build --locked --all-features
```

A loopback HTTP deployment with Bearer tokens and roles needs **core only**. Add `sync` only if that host replicates namespaces. Tor, OHTTP, the multiplexer, AMCP, and PQNoise are unused on that path.

- Roles and token migration: [`docs/ROLES.md`](docs/ROLES.md)
- Audit chain: `wardmem verify --vault ./vault --data-dir ./data`
- Sync, privacy, and PQNoise examples stay in the sections below.

### Other install notes

macOS: use `wardmem-macos-arm64` or `wardmem-macos-x86_64` and `shasum -a 256 -c -`. Windows: download `wardmem-windows-x86_64.exe` and compare `(Get-FileHash …).Hash` with `SHA256SUMS`. `wardmem --version` reports `wardmem 0.8.0`.

## Why wardmem

- Markdown is the source of truth. SQLite FTS5 is a rebuildable index.
- Trust levels are `verified`, `agent_draft`, and `quarantined`. Search hides quarantined notes unless you ask for them.
- Origins `web`, `email`, and `external_agent` are stored as `quarantined` until an Owner or Orchestrator promotes them.
- Default write guards reject secrets and PII (`WM-SEC-*`). Injection and Unicode heuristics add warning IDs such as `SG-INJ-001`.
- Every accepted write, rejection, promote, revoke, and retract is appended to a BLAKE3 hash-chained `audit.jsonl`.
- Namespace ACL uses hashed tokens. Loopback HTTP requires a Bearer token.

## How wardmem compares

| | Storage | Runs | Focus |
|---|---|---|---|
| **wardmem** | Markdown files + rebuildable SQLite FTS5 index | Local binary, MCP over stdio or loopback HTTP | Trust levels, quarantine for untrusted origins, secret rejection on write, injection/Unicode warnings, BLAKE3 hash-chained audit log, namespace ACL |
| [basic-memory](https://github.com/basicmachines-co/basic-memory) | Markdown files | Local-first, optional cloud | Shared knowledge base for people and assistants |
| [MCP memory server](https://github.com/modelcontextprotocol/servers/tree/main/src/memory) | Local knowledge graph (entities, relations, observations) | Local, npm | Reference implementation of agent memory |
| [mem0](https://github.com/mem0ai/mem0) | Memory layer with library, self-hosted server, and managed platform | Library / server / cloud | Drop-in memory for apps and agents |
| [Letta](https://github.com/letta-ai/letta-code) | Stateful agent runtime with memory | Local CLI, App Server, or hosted apps | Building agents that keep and update their own memory |

wardmem keeps agent memory as plain files on the local machine, records who wrote what, and holds untrusted writes until an Owner or Orchestrator promotes them.

## Status

**v0.8.0** splits the default install to **core** and adds digest delta sync, a hard-rule core, a budgeted `memory_pack`, and `split_note`. `changes_since` cursors are opaque audit entry hashes. See [`docs/TOKEN_ECONOMY.md`](docs/TOKEN_ECONOMY.md).

**v0.7.1** caps MCP tool results and pages large lists so hosts that drop oversized payloads still deliver rules. Agents must follow `next_cursor` until it is absent. An empty or absent result is not proof that no rules exist. See [paging for agents](docs/MCP-PAGING.md).

**v0.7.0** introduces [five roles](docs/ROLES.md) and makes Agent the stdio default. Existing tokens inherit a role from their grants. Review automated writers before upgrading.

**v0.6.1** added `active_rules_digest`, `changes_since`, default hiding of superseded notes, policy hints on permission denials, and structured `author` / `purpose` / `local_time` attribution. It stays compatible with v0.1 Markdown / `stdio` / loopback HTTP, v0.2 AMCP/1, v0.3 Memory Engine, v0.4 sync/ops, v0.5 metrics, and v0.6.0 correctness work. Historical `dag_hash` values written by v0.3–v0.5 remain accepted on verify and sync.

Release notes: [`CHANGELOG.md`](CHANGELOG.md).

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
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked --no-default-features --features core
cargo test --locked --features sync
cargo test --locked --features privacy
cargo test --locked --features advanced
cargo test --locked --all-features
cargo test --locked --features psd-drift
```

## Architecture (v0.1–v0.5)

| Layer | What it does |
|---|---|
| v0.1 vault | Markdown source of truth, FTS5 index, BLAKE3 audit chain, write guards, namespace ACL, MCP `stdio`/loopback HTTP |
| v0.2 AMCP/1 | Fixed 4096-byte cells, Ristretto255 VOPRF, Privacy Pass style tokens, Noise_NK spend, Noise_IK mint |
| v0.3 engine | Bi-temporal DAG (`dag_hash` / `parent_hashes`), MV-CRDT, hybrid RRF, `memory_pack`, ACT-R, `consolidate` |
| v0.4 sync/ops | E2EE DAG delta-sync, PQNoise suite negotiation, OHTTP/Tor transports, Poisson multiplexer, migrate/fleet/metrics |
| v0.5 metrics/ops | Sparse term distributions, Bhattacharyya \(F\) and L1 trace distance \(T\), trust channels, anomaly quarantine, ACL post-filter, backup/leakage audit |

Untrusted relays see only ciphertext. Metrics export counters and gauges, never note bodies, tokens, or keys.

## CLI

```bash
wardmem serve --vault ./vault --data-dir ./data --transport stdio --owner --export-root ./export
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
wardmem verify --vault ./vault --data-dir ./data
wardmem reindex --vault ./vault --data-dir ./data
wardmem import-obsidian --src ./obsidian --vault ./vault --data-dir ./data --namespace notes
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability propose
wardmem token rotate --data-dir ./data --client-id local --namespace notes --capability read --capability propose
wardmem token revoke --data-dir ./data --client-id local
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
wardmem revoke --vault ./vault --data-dir ./data --id <id> --reason obsolete
wardmem retract --vault ./vault --data-dir ./data --id <id> --reason poisoned
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
wardmem serve --vault ./vault --data-dir ./data --transport amcp --bind 127.0.0.1:8765
wardmem invite --data-dir ./data --namespace notes --cap read --ttl 10m
wardmem connect 'wardmem://pair?...' --for default --store "$HOME/.wardmem/amcp"
wardmem bridge --profile default --store "$HOME/.wardmem/amcp"
wardmem delegate --store "$HOME/.wardmem/amcp" --profile default --count 3 --cap read
wardmem migrate --vault ./vault --data-dir ./data --dry-run
wardmem migrate --vault ./vault --data-dir ./data --backup-dir ./backup
wardmem sync --vault ./vault --data-dir ./data --namespace notes --keygen
wardmem sync --vault ./vault --data-dir ./data --namespace notes --listen 127.0.0.1:8770
wardmem sync --vault ./vault --data-dir ./data --namespace notes --peer 127.0.0.1:8770
wardmem fleet --vault ./vault --data-dir ./data
wardmem fleet --vault ./vault --data-dir ./data --health --config ./fleet.json
wardmem --version
wardmem audit-leakage --vault ./vault --data-dir ./data --threshold 0.02
wardmem backup --vault ./vault --data-dir ./data --out ./wardmem.wmbak --verify
wardmem doctor --vault ./vault --data-dir ./data --json
wardmem verify --vault ./vault --data-dir ./data --json
```

`token add` reads a token from `--token-env`, stdin, or generates one and prints it once. Plaintext tokens are never stored.

For a trusted Owner session, append `--owner` to `args`. The server warns on stderr. See [roles and migration](docs/ROLES.md). Loopback HTTP requires a Bearer token and rejects non-loopback binds. Public Host/Origin values are accepted only when listed with `--allowed-host` / `--allowed-origin`.

`import-obsidian` walks the source vault with `follow_links(false)`, skips hidden directories, rejects escaping symlinks, runs the write guard, and leaves source files unchanged. Default trust is `agent_draft`. `--trust verified` is owner-only. `--dry-run` reports counts and skipped rule IDs without writing.

## MCP tools

| Tool | Capability | `readOnlyHint` |
|---|---|---|
| `memory_search` | `read` | true |
| `active_rules_digest` | `read` | true |
| `changes_since` | `read` | true |
| `memory_get` | `read` | true |
| `memory_pack` | `read` | true |
| `memory_propose` | `propose` | false |
| `memory_write` | `write_verified` | false |
| `memory_promote` | `promote` | false |
| `memory_revoke` | `promote` | false |
| `memory_retract` | `promote` | false |
| `memory_history` | `read` | true |
| `memory_verify` | `read` except `external_agent` | true |
| `memory_export_md` | owner, `stdio` only | false |
| `memory_reindex` | owner, `stdio` only | false |
| `split_note` | `write_verified` | false |

`memory_search`, `memory_get`, and `memory_history` accept `as_of` for point-in-time reads.

`active_rules_digest` requires a namespace. It returns active rules ordered by pin, highest integer `priority:N` tag (default 0), recording time, then ID. `rules_version` covers the whole matching slice. Minimum trust defaults to `agent_draft`, as in search. Each page holds at most 50 rules by default (`limit` 1–200) and never exceeds the MCP result-size cap. Follow `next_cursor` until it is absent. Optional `if_version` returns `not_modified` when the slice is unchanged. Optional `since_version` returns added or changed bodies plus superseded, retracted, and revoked ids. `mode: "core"` returns the hard-rule core. See [`docs/TOKEN_ECONOMY.md`](docs/TOKEN_ECONOMY.md).

`changes_since` accepts an optional namespace and an opaque cursor (the previous `next_cursor`, an audit entry hash). Pass back `next_cursor` for the same scope. It advances only to the last visible change. A missing, invisible, or forged cursor returns `full_resync_required`. Both tools clamp `limit` to 1–200 and default to 50. The size cap can return fewer items than `limit`; keep paging while `has_more` is true or `next_cursor` is present.

Paging details for agents: [`docs/MCP-PAGING.md`](docs/MCP-PAGING.md).

Current search hides closed notes and notes replaced by an active rule meeting the requested trust threshold in the same namespace. Use `include_superseded: true` to include older versions. Search matches `author` exactly and `purpose` as a literal substring.

Writes and proposals accept optional `author`, `purpose`, and `local_time` strings of up to 64, 256, and 40 UTF-8 bytes respectively. Control characters are rejected. Supply local time in ISO 8601 format with an optional offset. Attribution never changes the authenticated client ID. To restrict write origins per client, set `"allowed_origin_kinds": {"team-a": ["agent"]}` in `wardmem.json`. Omitted clients retain the default origin policy.

## Loopback HTTP

```bash
wardmem token add --data-dir ./data --client-id local --namespace notes --capability read --capability write_verified --capability promote
wardmem serve --vault ./vault --data-dir ./data --transport http --bind 127.0.0.1:8765
```

Use the printed token as `Authorization: Bearer <YOUR_TOKEN>`.

### SSH-tunnel MCP bridge

Keep `wardmem serve --transport http` on loopback. A local MCP client can speak stdio to `contrib/wardmem_bridge.py`, which opens a restricted SSH forward to `127.0.0.1:8765` on the memory host.

Store secrets with mode `0600`:

```text
~/.config/wardmem/tunnel.conf
~/.config/wardmem/default-agent.token
~/.config/wardmem/tunnel_ed25519
```

`~/.config/wardmem/tunnel.conf`:

```json
{
  "ssh_key": "~/.config/wardmem/tunnel_ed25519",
  "ssh_user": "wardmem-tunnel",
  "ssh_host": "memory-host.example.com",
  "remote_host": "127.0.0.1",
  "remote_port": 8765,
  "mcp_path": "/mcp"
}
```

```bash
python3 contrib/wardmem_bridge.py --profile default --config-dir ~/.config/wardmem
```

Override the directory with `--config-dir` or `WARDMEM_CONFIG_DIR`, and the profile with `--profile` or `WARDMEM_PROFILE`. The bridge never prints tokens, keys, or host addresses. After a tunnel drop it restarts ssh, re-initializes the MCP session, retries read-only calls once, and refuses to blindly retry mutating tools such as `memory_write`.

## Earlier live transcripts

The header GIF is the stdio demo above. Older throwaway-stand transcripts remain in `docs/assets/`:

- v0.5.0: [`docs/assets/wardmem-v050-live-demo.txt`](docs/assets/wardmem-v050-live-demo.txt)
- v0.4.0: [`docs/assets/wardmem-v040-live-demo.txt`](docs/assets/wardmem-v040-live-demo.txt)

## End-to-end examples

All values below are synthetic placeholders (`127.0.0.1`, `example.com`, `<YOUR_TOKEN>`, fake hashes). Do not paste real keys or production addresses.

### Write, search `as_of`, pack, retract

Start the local MCP server with `--stdio-role orchestrator --stdio-namespace notes`, then send JSON-RPC on `stdio` (or Streamable HTTP `/mcp` with `Authorization: Bearer <YOUR_TOKEN>`):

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

### E2EE namespace sync

Node A and node B share the same 32-byte namespace key file (`data/sync/notes.key`, mode `0600`). Relays and packet captures see only ChaCha20-Poly1305 frames.

```bash
# Node A
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --keygen
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --listen 127.0.0.1:8770

# Copy data-a/sync/notes.key to data-b/sync/notes.key over a trusted channel, then on node B:
wardmem sync --vault ./vault-b --data-dir ./data-b --namespace notes --peer 127.0.0.1:8770
```

Optional PQNoise on the sync link:

```bash
wardmem sync --vault ./vault-a --data-dir ./data-a --namespace notes --listen 127.0.0.1:8770 --pqnoise
wardmem sync --vault ./vault-b --data-dir ./data-b --namespace notes --peer 127.0.0.1:8770 --pqnoise
```

## Security model

| Threat | What wardmem actually does |
|---|---|
| Stolen Markdown or SQLite files | Local-first vault; tokens stored as hashes |
| Secret or PII in a write | Default `--guard-mode reject` refuses the write (`write rejected by guard: WM-SEC-…`) and records `reject_secret` in the audit log |
| Injection or Unicode heuristic match | Adds warning IDs such as `SG-INJ-001`. An owner `memory_write` can still store the note as `verified` with those warnings. A non-owner propose/write with a heuristic match is stored as `quarantined` |
| Untrusted origin (`web`, `email`, `external_agent`) | Stored as `quarantined` / `QUARANTINED` until an Owner or Orchestrator promotes the note |
| Namespace leak across clients | Hashed token ACL |
| Network observer linking MCP calls | AMCP/1 4096-byte cells, VOPRF, Noise_NK |
| Untrusted sync relay | E2EE ChaCha20-Poly1305 with monotonic `seq` and AAD `(seq \|\| direction \|\| version)`; relay sees ciphertext |
| Forged or cross-namespace sync nodes | Recomputed `content_hash` / `dag_hash`, parent/cycle checks, namespace path confinement, no silent overwrite |
| Remote peer self-asserting `verified` | Synced notes are stored as `quarantined` or `agent_draft` until a local promote; write guards still run |
| Epoch-boundary false rejects | `epoch_lag = 1` |
| Harvest-now-decrypt-later on the handshake | PQNoise `X25519 + ML-KEM-768` mixed into sync session keys and bound to the handshake transcript; keys zeroized on drop |
| PQNoise downgrade | A PQ listener rejects classical `SYNC1` clients |
| Client IP / relay correlation | Multi-provider OHTTP list and Tor `.onion` v3 SOCKS5 |
| Traffic analysis of idle vs busy links | Poisson multiplexer, default 1 cell/s |
| Metrics scraping | Counters and gauges only; no note text |
| Namespace probe via error text | Uniform `unauthorized` for restricted and missing ids |
| Cross-namespace pack leak | Post-filter assert plus `wardmem_acl_violation_blocked_total` |
| Poisoned propose | Trace-distance anomaly score can route a non-owner note to quarantine |

Keep `wardmem` on loopback. Publish OHTTP or a Tor hidden service in front of `127.0.0.1:8765`. Do not bind AMCP or sync to a public interface.

## Trust, quarantine, and promote

```bash
wardmem promote --vault ./vault --data-dir ./data --id <id> --to verified --reason reviewed
```

Quarantined notes stay out of default search. `include_quarantined: true` requires the `promote` capability. Owner promote is the operator that leaves the quarantined absorbing state.

Policy lives in `data/wardmem.json`:

```json
{
  "quarantine_first_namespaces": ["protected"],
  "consolidation_fidelity_min": 0.90,
  "anomaly_threshold": 0.55,
  "leakage_threshold": 0.02
}
```

## Later architecture notes

- **v0.2 AMCP/1:** anonymous unlinkable MCP. See [`docs/AMCP-1.md`](docs/AMCP-1.md)
- **v0.3 Memory Engine:** bi-temporal BLAKE3 Merkle-DAG, hybrid retrieval, `memory_pack`. See [`docs/MEMORY-ENGINE.md`](docs/MEMORY-ENGINE.md)
- **Token economy:** delta sync, hard-rule core, and budgeted pack. See [`docs/TOKEN_ECONOMY.md`](docs/TOKEN_ECONOMY.md)
- **v0.4–v0.6:** E2EE sync, PQNoise, migrate/fleet/metrics, tombstone-preserving reindex, RFC 6962 Merkle trees. See [`CHANGELOG.md`](CHANGELOG.md)
- Remote HTTPS only behind a TLS reverse proxy: [`docs/REMOTE_HTTPS.md`](docs/REMOTE_HTTPS.md)

## Benchmarks

Reproducible smoke numbers live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

```bash
cargo run --locked --example bench -- 1000
cargo run --locked --example bench -- 10000
```

## Limitations

- Write heuristics are pattern matches. They do not prove intent, identity, or that a note is safe to follow. A missing warning is not a safety certificate.
- An owner stdio session can store a note that matches an injection heuristic. The write succeeds with a warning such as `SG-INJ-001`.
- Anomaly scores, KL drift, and SimHash distances are classical heuristics. Empty or tiny namespaces stay on a conservative untrusted prior until at least two baseline samples exist.
- Published smoke numbers in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) include a 10,000-note write of 116015 ms on the machine used for that run. Search stayed well under 1 ms in the same table. Treat those figures as one-run measurements.
- `cargo install wardmem --locked` builds the default `core` feature set. Release binaries ship with `--all-features`.
- The install commands target the `v0.8.0` release assets.

## Layout

```text
src/mcp.rs          rmcp server, stdio + loopback HTTP, /metrics
src/mcp_page.rs     MCP result-size cap, paging cursors, oversized items
contrib/            self-healing SSH-tunnel MCP bridge and tests
src/main.rs         full CLI
src/engine/         v0.3 Memory Engine + v0.5 information metrics / trust channels
src/amcp/           v0.2 AMCP/1 + v0.4 PQNoise / OHTTP / Tor / Poisson
src/sync/           v0.4 E2EE DAG delta-sync
src/ops/            migrate + fleet + backup + leakage audit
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
server.json         MCP Registry metadata
```

## Links

- Source: [github.com/monxley/wardmem](https://github.com/monxley/wardmem)
- MCP Registry name: `mcp-name: io.github.monxley/wardmem`
- Related local tools: [`wardgate`](https://github.com/monxley/wardgate), [`skill-gate`](https://github.com/monxley/skill-gate)

## License

Apache-2.0. See [`LICENSE`](LICENSE).
