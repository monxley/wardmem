# Benchmarks

Measured on 25.12.2026 with `cargo run --locked --release --example bench -- <n>` on the Cloud Agent Linux x86-64 runner, Rust 1.89.0. Numbers are wall-clock milliseconds from one run and will vary by machine.

The harness writes `n` synthetic notes, rebuilds the SQLite FTS5 index, runs 200 BM25 searches, and verifies the audit chain.

| Notes | Write (ms) | Index build (ms) | Search p50 (ms) | Search p95 (ms) | Verify (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1728.6 | 349.7 | 0.086 | 0.097 | 40.8 |
| 10,000 | 116015.2 | 9971.1 | 0.079 | 0.093 | 549.4 |

Reproduce:

```bash
cargo run --locked --release --example bench -- 1000
cargo run --locked --release --example bench -- 10000
```

Search latency stays well under 1 ms at both sizes. Write time grows faster than linear because each audit append currently re-reads `audit.jsonl` to compute the next sequence number and previous hash.
