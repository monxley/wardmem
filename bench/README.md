# Wardmem MCP benchmarks

Run from the repository root on Linux with Python 3.13 and an existing release binary. The harness uses only the standard library. The wrappers never build the server. For store-level measurements see `examples/bench.rs`.

## Reproduce a baseline

```sh
export BINARY=./target/release/wardmem
python3 -m unittest bench.test_bench
bench/run_baseline.sh
python3 -m bench.wardmem_bench render "bench/results/baseline-$(date -u +%F).json"
```

The wrappers apply nice level 19, idle I/O priority and affinity to the first two available CPUs. Set `CPUS=1` for one. The default paths use the UTC start date. Use a fresh `--output` filename on repeat runs. Existing reports and sample streams are protected from overwrite.

Individual runs can use the module directly.

```sh
python3 -m bench.wardmem_bench guard --binary "$BINARY"
python3 -m bench.wardmem_bench latency --binary "$BINARY" --samples 50 --writes 20 --warmup 5 --dataset 100 --changes
python3 -m bench.wardmem_bench memory --binary "$BINARY" --duration 20s
python3 -m bench.wardmem_bench throughput --binary "$BINARY" --levels 1,2,4,8 --duration 20s
```

Baseline combines four independent runs. Guard uses stdio. Latency uses both transports by default. Memory and throughput default to HTTP. Pass `--transport stdio` for a socket-free baseline. Compare runs with matching hardware, affinity, workload, binary and background load. Dataset creation and handshakes are outside timed intervals.

## Isolation and identity

Each stage creates a temporary vault and data directory, refuses resolved paths inside `/var/lib/wardmem`, and removes the tree after stopping its processes. HTTP binds only to 127.0.0.1, chooses a free port by default and refuses 8765. It waits for health, bypasses proxies, disables redirects, authenticates every MCP request and reuses the negotiated session ID. Do not supply production settings. Staging sets `rate_limit_per_minute` to zero, including during preload and guard evaluation. Other policy defaults remain active.

The harness registers fresh random credentials through the CLI environment option, repeating the namespace and capability flags. Owners have wildcard access plus read, propose, write_verified and promote. Agents have read and propose on the staged namespaces only. Stdio always authenticates explicitly, independent of changes to its implicit role. `--token-env NAME` chooses the variable name used in child processes. Its value is generated locally. Additional serve options can be repeated, for example `--serve-arg=--guard-mode --serve-arg=reject`. Path, bind, transport and identity flags are reserved. Keep extra arguments non-sensitive. Reports record the count of extra arguments only.

## Measurements

* **Guard** runs all [322 cases](corpus/README.md) under three profiles. Agent proposals use agent origin, owner writes use owner origin and external proposals use external_agent origin. Separate namespaces per case isolate the rejection breaker. Profile-specific titles prevent duplicate writes. A guard rejection or quarantined trust or belief counts as flagged. Verified, agent_draft and proposed count as accepted even with warnings. Other errors and unknown responses are counted separately and excluded from rates. TP and FP are flagged malicious and legitimate cases. FN and TN are accepted malicious and legitimate cases. FPR = FP / (FP + TN) and FNR = FN / (FN + TP). Each available rate includes a Wilson 95% interval. Null indicates no eligible cases. The JSON includes every case and indexes mistakes by ID. External origin alone can force quarantine, so these metrics include policy effects.
* **Latency** preloads 1,000 verified notes round-robin across up to 32 namespaces. Each tool gets 50 warmups and 1,000 sequential measurements, or 300 for writes. Reads follow writes on that store. Search, digest and optional changes use limit 10. Get selects a seeded ID. Scoped verify includes server integrity work. For latency and throughput, `--write-role agent` selects memory_propose because the agent lacks verified-write permission. Results name the actual tool.
* **Timing** uses a monotonic clock around the RPC including encoding, transport and decoding. Synthetic input creation is outside the timer. Errors include failed calls, duplicate writes and negative integrity results. Percentiles use inclusive linear interpolation over successful calls. Raw latency arrays contain null for errors. Warmup errors are separate.
* **Memory** records server VmRSS from process status and Rss and Pss from smaps_rollup in KiB after preload and every half second during an unpaced owner workload. Peaks are sampled maxima and can miss brief spikes. Missing counters indicate unavailable process information.
* **Throughput** starts a fresh store per tool and worker count. Closed-loop workers start together and issue calls for 20 seconds, finishing outstanding work. Successful calls divided by elapsed time include drain time. HTTP uses one session per worker. Stdio serializes workers on one connection and includes queue time. Use HTTP to measure concurrent sessions.

## Soak

```sh
BINARY=./target/release/wardmem bench/run_soak.sh --duration 45m --rate 2 --clients 40
nohup bench/run_soak.sh --duration 8h --output bench/results/night.json >bench/results/night.log 2>&1 &
```

### 24-hour soak

`bench/run_soak_24h.sh` runs a 24-hour soak against a disposable local instance. It builds on `run_soak.sh`: nice level 19, idle I/O priority, affinity to at most two CPUs, a temporary vault and data directory, and loopback HTTP on a separate port (default `18765`). Port 8765 is refused. The harness never opens `/var/lib/wardmem`. Do not point the script at a production store. This repository documents the command; the 24-hour run itself is not part of the published 45-minute proof.

```sh
cargo build --locked --release
BINARY=./target/release/wardmem PORT=18765 bench/run_soak_24h.sh
# optional: OUTPUT=bench/results/soak-24h.json CPUS=1 BINARY=./target/release/wardmem bench/run_soak_24h.sh
```

Stop with SIGTERM on the wrapper PID. The harness finishes the current window and verifies the temporary store.

The service example caps CPU time at 1.5 cores in addition to the wrapper priorities and affinity. Send SIGTERM to the wrapper PID, or stop the service, to finish the current window and verify the store. Allow enough time for in-flight calls and final verification.

A seeded scheduler selects logical agents at a global target rate with one outstanding call. It falls behind under saturation without building a backlog. HTTP gives agents distinct sessions and routes verified writes through an owner session. Stdio shares one authenticated owner process with simulated authors, so agent ACL effects differ. The default preload is 70 notes with at least one per namespace. Edit a copy of [the workload](workloads/team_shape.json) and pass `--shape PATH` to change namespace weights, MCP operation weights or ascending quantile and byte-size pairs. English and Russian sentences are sampled to a linearly interpolated size, trimming partial UTF-8 characters.

Each window (default `--window 5m`) appends a flushed line to the adjacent `.samples.jsonl` file. Final JSON includes the windows, counts and the result of offline CLI verification after shutdown. The Markdown report shows last minus first window drift for RSS and common tool p95s. Short windows and rare operations give noisy comparisons.

## Result format

[Schema version 1](results/schema.json) defines the common envelope. The writer and renderer check required keys, kind and version. The Git revision identifies the current checkout and may differ from a supplied binary. Environment captures CPU, affinity, memory, OS, kernel, compiler, Python and initial load. Configuration includes selected measurement options and the workload. Results hold the requested metrics or the four sections of a baseline. Use `python3 -m bench.wardmem_bench render FILE.json --output FILE.md` to render any kind.

## Reading the guard results

* `agent_propose` is the profile that exercises every write guard: the secret and PII
  scanner (reject in `--guard-mode reject`), injection and Unicode heuristics
  (quarantine) and the anomaly score for non-owner writers.
* `owner_write` uses `memory_write` with an owner token. Secrets and PII are still
  rejected, but a verified owner write keeps `trust_level: verified` even when
  injection or Unicode heuristics fire; the rule IDs only appear in `warnings`.
  Heuristic hits are therefore counted as misses for this profile, which reflects
  what is stored, not what was detected.
* `external_propose` sends every case with `origin_kind: external_agent`, which is
  quarantined by policy regardless of content. Its FPR of 100% is the designed
  quarantine-by-origin behaviour, not a content-scanner error.
* Each case is written to its own namespace, so the per-namespace anomaly baseline
  stays cold (fewer than two samples). Anomaly scoring therefore runs on its
  untrusted prior only.

## Baseline

Published measurement JSON is under [`results/2027-01-02/`](results/2027-01-02/).
The public write-up is [`docs/METRICS.md`](../docs/METRICS.md). Namespace labels
in the committed JSON use generic `ns-*` names; weights match the original run.
