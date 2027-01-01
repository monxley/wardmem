# Roles and stdio access in 0.7.0

## Start with Agent

Cline and other MCP clients can keep their existing stdio command. Without a token or a role setting, the server grants `agent`. Agent can read and propose only in `default`. Auditor and Orchestrator also start in `default`. Owner defaults to `*`. To replace the namespace list, repeat `--stdio-namespace` or set `WARDMEM_STDIO_NAMESPACES=notes,team-a`. Use `--stdio-namespace "*"` for all namespaces except when running as External Agent. Command-line values take precedence over the corresponding environment variable.

```sh
wardmem serve --vault ./vault --data-dir ./data --transport stdio
wardmem serve --vault ./vault --data-dir ./data --stdio-namespace notes --stdio-namespace team-a
wardmem serve --vault ./vault --data-dir ./data --stdio-role external_agent --stdio-namespace shared
```

The stdio role guards against prompt injection through MCP tools. It provides no OS-level isolation from a local process with direct filesystem access to the vault or data directory.

Use `--stdio-role` with any role below. Without a CLI role or Owner flag, `WARDMEM_STDIO_ROLE` accepts only `agent`, `external_agent` or `auditor`. Owner and Orchestrator require CLI flags. Unknown names fail at startup. For a trusted local administrator, choose one of these equivalent commands.

```sh
wardmem serve --vault ./vault --data-dir ./data --owner
wardmem serve --vault ./vault --data-dir ./data --trust-local-owner
wardmem serve --vault ./vault --data-dir ./data --stdio-role owner
```

Unauthenticated Owner sessions print a `WARNING:` to stderr. Stdout carries only JSON-RPC. Combining `--owner` with a different role fails. With `--token-env`, remove all stdio role and namespace options and their environment variables. The token determines access.

## Default permissions

| Operation | owner | orchestrator | agent | external_agent | auditor |
| --- | --- | --- | --- | --- | --- |
| Search, get, pack, active rules | Allowed | Allowed | Allowed | Shared only | Allowed |
| `memory_history`, `changes_since` | Allowed | Allowed | Allowed | Shared only | Allowed |
| `memory_verify` | Global head | Scoped | Scoped | Denied | Scoped |
| `memory_propose` | ACTIVE draft | ACTIVE draft | PROPOSED | QUARANTINED | Denied |
| `memory_write` | ACTIVE verified | ACTIVE verified | Denied | Denied | Denied |
| Read quarantined notes, promote, revoke, retract | Allowed | Allowed | Denied | Denied | Denied |
| `memory_export_md`, `memory_reindex` | Stdio only | Denied | Denied | Denied | Denied |
| Bypass open circuit breaker | Allowed | Denied | Denied | Denied | Denied |

Namespace restrictions and token capabilities still apply. Global Owner privileges require wildcard scope and `promote`. Export also requires a configured `--export-root`. Scoped verification hashes only visible audit entries, even for an orchestrator with wildcard access.

An ordinary Agent proposal has trust `agent_draft` and waits for review. Untrusted origins, injection indicators or anomalies can send it to quarantine. Existing write guards can reject unsafe input. An Owner or Orchestrator can review the returned ID and call `memory_promote` with a reason and a target of `agent_draft` or `verified`.

External agents need at least one named namespace. The server rejects `*` even alongside named namespaces. Every accepted external proposal has trust `quarantined` and state `QUARANTINED`. Per client per minute, the defaults are 30 writes and 60 reads shared across `memory_search`, `changes_since` and `memory_history`. In `wardmem.json`, setting `external_agent_rate_limit_per_minute = 0` disables the external write limit and `external_agent_read_rate_limit_per_minute = 0` disables the read limit. A stricter general write limit still applies.

## Issue and rotate tokens

Set the named environment variables through your secret manager. Use a fresh value for rotation. Rotation replaces the client's prior tokens.

```sh
wardmem token add --data-dir ./data --client-id reviewer --namespace notes --role orchestrator --token-env REVIEW_TOKEN
wardmem serve --vault ./vault --data-dir ./data --token-env REVIEW_TOKEN
wardmem token rotate --data-dir ./data --client-id reviewer --namespace notes --role auditor --token-env NEW_REVIEW_TOKEN
wardmem token add --data-dir ./data --client-id partner --namespace shared --role external_agent --capability read --token-env PARTNER_TOKEN
```

With `--role`, omitted capabilities default to the full role. Owner and Orchestrator have `read`, `propose`, `write_verified` and `promote`. Agent and External Agent have `read` and `propose`. Auditor has `read`. Repeat `--capability` to grant a subset. Exceeding the role fails. Without `--role`, at least one capability is required.

## Migration from 0.6.x

1. Switch automatic writers from `memory_write` to `memory_propose`. Check `belief_state` and queue pending IDs for review. For trusted automation that must publish directly, issue a namespace-limited Orchestrator token.
2. Add `--owner` only to trusted administrative stdio commands that need the former full access. Keep ordinary Cline sessions on the default role.
3. Existing `tokens.json` files need no rewrite. For records without a role, the first matching rule below applies. Existing capabilities are preserved without adding grants.

| Stored grants | Inferred role |
| --- | --- |
| Both `promote` and `write_verified`, plus namespace `*` | Owner |
| Either `promote` or `write_verified` | Orchestrator |
| `propose` | Agent |
| Otherwise | Auditor |

Rotate tokens with an explicit role to distinguish a wildcard Orchestrator from an Owner or to enforce external quarantine.
