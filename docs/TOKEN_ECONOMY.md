# Token economy

Agents pay for every rule body they load at start. This document describes the
0.8.0 startup path: keep a `rules_version`, fetch a hard-rule core, pack only
what the current task needs, and apply deltas on later starts.

MCP responses stay under the 0.7.1 result-size cap. Delta, core, and
`changes_since` pages set `truncated` and `next_cursor` when more items remain.
Follow `next_cursor` until it is absent. An empty page is not proof that no
rules or changes exist.

## Tokenizer

Token counts in this document and in `scripts/token_economy.py` use the same
approximation as `memory_pack`: `ceil(chars / 4)`, minimum 1. That is a
standard character-based stand-in for a BPE tokenizer. It is not a model
tokenizer.

## Agent startup pattern

1. Call `active_rules_digest` with `mode: "core"` for the rules namespace.
   Keep every returned hard rule in context.
2. Call `memory_pack` with the task query and a token budget. Hard-core rules
   are inserted first and are never evicted.
3. Store `rules_version` from the digest. Full and core modes use separate
   versions over exactly what they return.
4. On the next start, call `active_rules_digest` with `if_version` set to the
   stored value. If the response is `{"not_modified": true, "rules_version": ...}`,
   reuse the cached rules and skip bodies.
5. If the version changed, call again with `since_version` set to the stored
   value. Apply the delta:
   - drop every id in `superseded`, `retracted`, `revoked`, and `removed`
   - upsert every rule in `added` and `changed`
   - store the new `rules_version`
6. If the server returns `full_resync: true`, replace the cache with `rules`.
   That happens when the stored version is unknown (first run after upgrade,
   snapshot eviction, or a different `min_trust`). The version covers the whole
   matching slice, so a normal digest, a summary digest, and a delta response
   issue the same `rules_version`.

Old clients that omit the new parameters still receive the legacy digest:
`namespace`, `rules_version`, `total_active`, `count`, and `rules` with bodies.

## Why the delta is correct

`rules_version` is a BLAKE3 digest of the ordered visible slice
(`wardmem.active_rules_digest.v1`). It is not a sequence number, so the server
cannot subtract versions arithmetically.

When a digest is issued, the server stores a per-namespace snapshot:

- the slice membership (`id`, content `hash`, trust, priority, pinned)
- `namespace`, `min_trust`, `limit`, and mode

The version hash starts with that header, so an empty slice is unique per
namespace, trust floor, and limit. Snapshots live in SQLite and evict FIFO
inside one namespace only. Delta responses do not include a global audit
watermark.

`since_version` looks up that snapshot and recomputes the current slice with
the same filters. The delta is a membership diff:

| Change | Client action |
|---|---|
| id absent before, present now | `added` (body included) |
| same id, different hash | `changed` (body included) |
| id left because an active successor exists | `superseded` |
| id left because `retract` marked `RETRACTED` | `retracted` |
| id left because `revoke` closed `valid_to` | `revoked` |
| id left the limited slice for another reason | `removed` |

A client that drops those ids cannot keep a stale rule. If a successor is later
revoked, the previous rule re-enters the slice and appears in `added`. Limit
and trust are part of the snapshot key: a mismatched `since_version` forces
`full_resync` instead of a partial apply.

The watermark is diagnostic. Correctness comes from the membership snapshot,
not from replaying audit ops, because a write can land in the vault without
entering the limited digest slice.

## Hard-rule core

A rule is hard when it is tagged `hard`, or when it is pinned and carries a
`priority:N` tag. `mode: "core"` returns id, title, optional `summary` (or the
first body line), and hash. The default budget is 1500 tokens.

The core never silently drops a hard rule. If a summary does not fit, the
server shortens it and appends ` [truncated]`. If even id+title for every hard
rule cannot fit, the call returns an error that names the overflow. If some
summaries overflow after ids are kept, the response includes `overflow` and a
`warning` that names those rules.

## `memory_pack`

Selection is lazy greedy on density (marginal gain / token cost). Coverage of
query terms is monotone submodular; SimHash similarity penalises redundancy.
Utility is:

```
importance × exp(-λ · age_days) × (1 + ln(1 + usage))
```

`λ = 0.01` per day (half-life about 69 days), exported as
`wardmem::engine::PACK_AGE_LAMBDA`. Usage counts come from the existing
`accesses` table and increase when a note is returned by get, search, digest,
or pack. Optional `tags` and `role` (`role:<name>` tags) filter soft notes.
Hard-core rules stay in the pack even when they do not match the query.

## Splitting long notes

`split_note` writes one new note per atomic paragraph, each with
`derived_from` pointing at the original, then writes a successor that
`supersedes` the original and lists the atom ids. The original Markdown file
and its audit history stay unchanged. Each atom goes through the same guard,
anomaly, and quarantine checks as `write_verified`. If any atom would be
quarantined or rejected, the whole split fails and no atom is indexed. Files
are written under `vault/.staging` until the index commit, then renamed into
place. Vault scanners ignore `.staging`.

## Default stdio Agent hint

Unauthenticated stdio starts as Agent in `default` only. If that principal
asks for a namespace it cannot see, or receives an empty digest, the response
includes a hint to use `--stdio-namespace <ns>` or connect with a token.

## Measurement

```bash
cargo build --locked
python3 scripts/token_economy.py
```

The script builds a synthetic set shaped like a live rules load (53 rules near
67k characters, 39 rules near 159k characters including one 18k note, about 10
hard rules) and reports cold start (core + pack) and warm start
(`not_modified` or a one-rule delta) against a full digest.

Measured on that synthetic set with `ceil(chars/4)`:

| Namespace | Full digest | Cold core+pack | Warm `not_modified` | Warm delta |
|---|---|---|---|---|
| 53 rules | 21541 tokens | 1348 tokens | 28 tokens | 188 tokens |
| 39 rules + 18k note | 43262 tokens | 1342 tokens | 28 tokens | 187 tokens |

Hard-rule scenario tests in `tests/token_economy.rs` require every tagged hard
rule to appear in core, pack, and the warm-start core reload.
