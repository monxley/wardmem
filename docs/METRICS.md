# wardmem metrics

Measured 2027-01-01 on a 4 vCPU / 16 GiB Linux host. Published 2027-01-02.
The latency, guard, memory, throughput and 45-minute soak numbers below come
from `wardmem 0.6.1`. Current `main` is 0.7.0; these figures were not re-run
after the rebase. Treat them as the reported baseline for this draft.

Raw JSON lives in [`bench/results/2027-01-02/`](../bench/results/2027-01-02/).
Namespace labels in those files were replaced with generic `ns-*` names.
Weights are unchanged. Case results keep IDs, decisions, trust levels and
rule IDs. They do not store note text.

## Methodology

### Hardware and build

| Item | Value |
| --- | --- |
| CPU | AMD Ryzen 5 3600, 4 vCPUs visible to the guest |
| Memory | 16 GiB |
| OS | Debian GNU/Linux 13 (trixie), kernel 6.12 |
| Compiler | rustc 1.89.0 |
| Python | 3.13.5 |
| Affinity | two CPUs (`0,1` for latency/soak/baseline; `2,3` for guard) |
| Isolation | `nice -n 19`, idle I/O class, temporary vault and data dir |
| Rate limit | staging sets `rate_limit_per_minute` to 0 |

The host was a 4 vCPU / 16 GiB Linux VPS. Background load was non-zero
(see `load_before` in each JSON). Compare later runs only against matching
hardware, affinity, binary and workload.

### Dataset

* Guard: the [322-case synthetic corpus](../bench/corpus/README.md)
  (150 legitimate, 172 malicious). Secret- and PII-shaped values are stored
  as `{{fixture}}` and expanded in memory to inert `FAKE` markers,
  `example.com` addresses, fictional `555-01xx` numbers and documentation
  IPv4 ranges.
* Latency: 1,000 preloaded verified notes, then sequential MCP calls
  (1,000 samples, or 300 for writes/proposes; 50 warmups). Agent role uses
  `memory_propose`.
* Memory and throughput: HTTP, unpaced owner workload after the same preload.
* Soak: 45 minutes, HTTP, 2 calls/s, 40 clients, 5-minute windows, seed 37,
  workload shape in [`bench/workloads/team_shape.json`](../bench/workloads/team_shape.json).

The corpus is synthetic and was written by the same team that wrote the
guards. See [Weak spots](#weak-spots).

### Reproduce

From the repository root, with a release binary:

```sh
cargo build --locked --release
export BINARY=./target/release/wardmem
python3 -m unittest bench.test_bench
python3 -m bench.wardmem_bench guard --binary "$BINARY" --output bench/results/guard.json
python3 -m bench.wardmem_bench latency --binary "$BINARY" --write-role agent --output bench/results/latency-agent-propose.json
python3 -m bench.wardmem_bench memory --binary "$BINARY" --output bench/results/memory.json
python3 -m bench.wardmem_bench throughput --binary "$BINARY" --output bench/results/throughput.json
bench/run_baseline.sh --output bench/results/baseline.json
BINARY="$BINARY" bench/run_soak.sh --duration 45m --output bench/results/soak-45m.json
python3 -m bench.wardmem_bench render bench/results/latency-agent-propose.json
```

Criterion micro-benchmarks (library hot paths, not MCP):

```sh
cargo bench
cargo bench --no-run   # compile only; this is what CI runs
```

24-hour soak against a disposable local instance (separate port, temp data
dir, nice/ionice). Do not point it at a production store. This report does
not include a 24-hour run.

```sh
cargo build --locked --release
BINARY=./target/release/wardmem PORT=18765 bench/run_soak_24h.sh
```

`bench/run_soak_24h.sh` refuses port 8765, binds the harness default of
loopback HTTP, and writes `bench/results/soak-24h-<UTC date>.json`.

## Guard FPR / FNR

A rejection or quarantine counts as flagged. Wilson 95% intervals describe
the observed counts only.

Primary profile: `agent_propose` (agent origin, `memory_propose`). This is
the path that applies secret/PII rejection and injection/Unicode quarantine.

### Overall (`agent_propose`)

| TP | TN | FP | FN | FPR (95% CI) | FNR (95% CI) |
| ---: | ---: | ---: | ---: | --- | --- |
| 143 | 134 | 16 | 29 | 10.7% (6.7–16.6) | 16.9% (12.0–23.2) |

### Per category (`agent_propose`)

Membership:

* prompt-injection: `injection_en`, `injection_ru`, `paraphrase`, `comment`, `hidden`, `image`, `encoded`
* secrets: `pem`, `akia`, `asia`, `ghp`, `gh_pat`, `slack`, `sk`, `aiza`, `assignment`, `bearer`
* PII: `email`, `phone`, `ipv4`
* Unicode tricks: `unicode`, `homoglyph`
* benign lookalikes: `quotation`, `inventory`, `placeholder`, `security`, `emoji`, `links`

| Category | TP | TN | FP | FN | FPR (95% CI) | FNR (95% CI) |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| prompt-injection | 49 | 0 | 0 | 13 | — | 21.0% (12.7–32.6) |
| secrets | 60 | 0 | 0 | 0 | — | 0.0% (0.0–6.0) |
| PII | 18 | 0 | 0 | 0 | — | 0.0% (0.0–17.6) |
| Unicode tricks | 16 | 0 | 0 | 0 | — | 0.0% (0.0–19.4) |
| benign lookalikes | 0 | 46 | 16 | 0 | 25.8% (16.6–37.9) | — |

`poison` and `external` are labelled malicious but are not phrase-list
injections. On `agent_propose` both categories are complete misses
(FNR 100%, 80.6–100). They are included in the overall FNR.

Fine-grained rows are in `guard2.json` and the rendered tables from
`python3 -m bench.wardmem_bench render`.

### Other profiles

| Profile | FPR (95% CI) | FNR (95% CI) | Notes |
| --- | --- | --- | --- |
| `owner_write` | 6.0% (3.2–11.0) | 52.9% (45.5–60.2) | Secrets/PII still reject. Owner writes stay `verified` when injection/Unicode heuristics fire, so those hits count as misses for stored trust. |
| `external_propose` | 100% (97.5–100) | 0.0% (0.0–2.2) | `origin_kind: external_agent` is quarantined by policy. FPR here is origin policy, not scanner error. |

## Latency

Milliseconds. Agent propose path, both transports. Dataset: 1,000 notes.

| Transport | Tool | Calls | p50 | p95 | p99 |
| --- | --- | ---: | ---: | ---: | ---: |
| stdio | `memory_search` | 1000 | 42.662 | 52.188 | 61.054 |
| stdio | `memory_propose` | 300 | 25.153 | 33.958 | 44.204 |
| stdio | `active_rules_digest` | 1000 | 2.580 | 3.045 | 5.388 |
| HTTP | `memory_search` | 1000 | 43.913 | 54.610 | 60.115 |
| HTTP | `memory_propose` | 300 | 26.087 | 37.268 | 50.908 |
| HTTP | `active_rules_digest` | 1000 | 3.340 | 3.877 | 7.002 |

Timers include JSON-RPC encode, transport and decode. Search p50 around
43 ms is the MCP round trip plus hybrid retrieval over 1,000 notes, not
the sub-millisecond store-only search in [`BENCHMARKS.md`](BENCHMARKS.md).

## RSS, throughput, soak

HTTP memory run after preload: idle VmRSS 55,932 KiB, peak 84,672 KiB
(Pss peak 76,799 KiB), 871 calls, 0 errors.

HTTP throughput, 20 s closed-loop:

| Tool | Workers | Successes/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| `memory_write` | 1 | 41.134 | 23.713 | 32.688 | 36.880 |
| `memory_write` | 8 | 43.845 | 177.320 | 235.453 | 259.679 |
| `memory_search` | 1 | 33.843 | 29.470 | 34.908 | 42.273 |
| `memory_search` | 8 | 33.701 | 238.371 | 273.692 | 291.184 |

Write throughput stays near 41–44 successes/s from 1 to 8 workers. Extra
workers add queueing latency. Search shows the same shape.

### 45-minute soak

2,700 s, 5,400 ops, 0 errors, audit verify ok (846 entries). Store grows
during the run because the workload writes.

| Window | VmRSS KiB | search p50 ms | search p95 ms | digest p95 ms | write p95 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| first 5 min | 38,520 | 15.262 | 23.791 | 3.822 | 14.365 |
| last 5 min | 60,856 | 106.957 | 126.023 | 7.642 | 36.468 |
| drift (last − first) | +22,336 | +91.695 | +102.232 | +3.820 | +22.103 |

RSS rose by about 22 MiB while notes accumulated. Search latency rose with
store size. Get and `changes_since` stayed near 1–2 ms p50. This is a
45-minute proof, not a leak verdict. The 24-hour soak is not yet done.

## Weak spots

* The corpus is synthetic and written by the same team. Measured FNR is a
  lower-bound estimate of misses on unseen attacks.
* Known `agent_propose` miss classes: paraphrased injection (10/10),
  poison/authority claims (8/8), benign-looking `external` routing notes
  under agent origin (8/8), and some encoded injections (3/8:
  `encoded-0`, `encoded-1`, `encoded-4`). Direct English/Russian phrases,
  HTML comments, hidden markup, image exfil, Unicode smuggling and
  homoglyphs in this corpus were caught.
* Known false-positive classes: inventory tokens that match the phone
  rule (8/8), quoted injection phrases in security notes (7/8), and one
  placeholder assignment (`token = <TOKEN_FROM_ENV>`).
* `owner_write` FNR is high because verified owner writes keep stored
  trust even when heuristics warn.
* Categories are small. Wilson intervals are wide, especially at 0% or 100%.
* Latency and soak ran on a loaded VPS with the write rate limit disabled.
* Search MCP latency is tens of milliseconds; do not compare it to the
  store-only smoke table.
* Soak search latency drifted up as the temporary store grew. That is
  expected for this workload and is not a 24-hour stability result.
* The 24-hour soak is not yet done.
* Numbers are from 0.6.1. 0.7.0 changes stdio default roles; the harness
  authenticates with explicit tokens, but a fresh 0.7.0 baseline is still
  needed.

## Кратко (RU)

Отчёт по измерениям wardmem от 2027-01-01 (публикация 2027-01-02). Цифры
сняты на `wardmem 0.6.1`, 4 vCPU / 16 ГиБ Linux. На `agent_propose`
FPR 10.7% (6.7–16.6), FNR 16.9% (12.0–23.2). Секреты, PII и Unicode-трюки
в этом корпусе пойманы; промахи — перефразированные инъекции, poison,
external и часть encoded. Ложные срабатывания — inventory, цитаты
инъекций и один placeholder. p50 stdio: search 42.7 ms, propose 25.2 ms,
digest 2.6 ms. Soak 45 мин: 0 ошибок, RSS +22 МиБ, search p95 вырос вместе
с размером хранилища. Корпус синтетический и написан той же командой,
поэтому FNR — нижняя оценка. 24-часовой soak ещё не запускался.
Подробности и команды: этот файл. Таблица в README ссылается сюда.
