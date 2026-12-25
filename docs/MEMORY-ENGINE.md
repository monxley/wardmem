# Memory Engine (v0.3)

v0.3 adds a bi-temporal, conflict-aware memory engine on top of the v0.1 Markdown vault and the v0.2 AMCP/1 transport. Markdown files remain append-only. Historical truth is never rewritten in place.

## Bi-temporal BLAKE3 Merkle-DAG

Every fact stores:

- **Valid time:** `valid_from`, optional `valid_to`
- **Transaction time:** `recorded_at`
- **Causal parents:** `parent_hashes`
- **Node digest:** `dag_hash = BLAKE3(content_hash || parents || clocks)`

`as_of` on `memory_search`, `memory_get`, and `memory_history` is a valid-time query, matching v0.1. Optional transaction-time filtering uses `recorded_at`. Supersede and retract close windows in the SQLite index only; the original Markdown bytes stay unchanged.

## MV-CRDT and AGM revision

Facts that share `(namespace, entity, attribute)` form a multi-value register. Authority is a lattice:

`user_verified > signed_external > multi_agent_quorum > single_agent`

- Higher authority revises lower authority.
- Lower authority cannot overwrite a higher-authority winner.
- Equal authority with disagreeing values stores **both** facts and marks `CONFLICT`.
- `memory_verify` reports outstanding conflicts.

## Taint and `retract(u)`

Untrusted origins (`web`, `email`, `external_agent`, prompt-like inputs) set `taint`. Derived facts list parents in `derived_from`. `memory_retract` computes the transitive closure, then tombstones and quarantines the root and every descendant in one operation. Audit history is appended, not deleted.

## 3-layer hybrid retrieval and `memory_pack`

Each namespace has its own `data/ns/<namespace>/index.sqlite` in WAL mode. The legacy `data/index.sqlite` remains for rebuild compatibility.

Retrieval fuses three ranked lists with weighted Reciprocal Rank Fusion:

1. SQLite FTS5 / BM25
2. 1–2 hop Personalized PageRank over wikilinks, supersede, entity, and `derived_from` edges
3. Optional 1-bit binary sketches (384 bits / 48 bytes) ranked by Hamming distance (`popcnt`). The default projection is a deterministic local BLAKE3 feature hash; no embedding server is required.

`memory_pack(query, budget_tokens)` selects a non-redundant subset with Maximal Marginal Relevance and stays inside the token budget. A compact pack seals into one AMCP/1 4096-byte cell.

## ACT-R decay, PINNED, consolidate, KL-drift

Base-level activation is \(B_i = \ln \sum_j t_j^{-d}\):

- ordinary facts: \(d = 0.5\)
- `PINNED` facts (user rules, identities, secrets-free invariants): \(d = 0\)

```bash
wardmem consolidate --vault ./vault --data-dir ./data --namespace notes --check-drift
```

Consolidation writes compact semantic summaries for redundant low-activation episodic facts. Source notes and the audit chain stay in place. `--check-drift` compares recent vs baseline write-label distributions with KL divergence and flags a sudden shift.
