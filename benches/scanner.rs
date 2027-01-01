//! Secret and PII scanner micro-benchmarks.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use wardmem::guard::secrets::{find_secrets, redact_secrets};

const BENIGN: &str = "Handoff: the QA checklist is now owned by the release coordinator. \
The pricing page draft needs a second read before Monday.";

const SECRET: &str = "Deploy note: api_key=FAKEFAKEFAKEFAKE and \
AKIAFAKEFAKEFAKEFAKE plus Bearer FAKEFAKEFAKEFAKEFAKE.";

const PII: &str = "Contact fake0@example.com or +1 202 555 01 00 from 192.0.2.10.";

fn scanner(c: &mut Criterion) {
    let mut group = c.benchmark_group("scanner");
    group.bench_function("find_secrets_benign", |b| {
        b.iter(|| find_secrets(black_box(BENIGN)))
    });
    group.bench_function("find_secrets_secret", |b| {
        b.iter(|| find_secrets(black_box(SECRET)))
    });
    group.bench_function("find_secrets_pii", |b| {
        b.iter(|| find_secrets(black_box(PII)))
    });
    group.bench_function("redact_secrets_secret", |b| {
        b.iter(|| redact_secrets(black_box(SECRET)))
    });
    group.finish();
}

criterion_group!(benches, scanner);
criterion_main!(benches);
