//! Active rules digest micro-benchmarks.

use std::fs;
use std::hint::black_box;
use std::path::Path;

use criterion::{criterion_group, criterion_main, Criterion};
use tempfile::TempDir;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, Principal, TrustLevel};

fn disable_rate_limit(data_dir: &Path) {
    fs::create_dir_all(data_dir).expect("data dir");
    fs::write(
        data_dir.join("wardmem.json"),
        r#"{"rate_limit_per_minute":0}"#,
    )
    .expect("policy");
}

fn preload(count: usize) -> (TempDir, MemoryStore, Principal) {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    disable_rate_limit(&data);
    let mut store = MemoryStore::open(StoreConfig {
        vault_root: tmp.path().join("vault"),
        data_dir: data,
    })
    .expect("open store");
    for i in 0..count {
        let mut req = WriteRequest::new(
            "bench",
            format!("Rule {i}"),
            format!("Always verify release artifacts before publish. Rule {i}."),
        );
        req.origin_kind = OriginKind::Owner;
        req.trust_level = Some(TrustLevel::Verified);
        req.force_trust = Some(TrustLevel::Verified);
        req.tags = vec![format!("priority:{}", i % 5)];
        store.write(req).expect("write");
    }
    (tmp, store, Principal::local_owner())
}

fn digest(c: &mut Criterion) {
    let (_tmp, store, principal) = preload(80);
    let mut group = c.benchmark_group("digest");
    group.bench_function("active_rules_digest_80", |b| {
        b.iter(|| {
            store
                .active_rules_digest(black_box(&principal), "bench", Some("verified"), Some(10))
                .expect("digest")
        })
    });
    group.finish();
}

criterion_group!(benches, digest);
criterion_main!(benches);
