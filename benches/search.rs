//! Store search micro-benchmarks over a synthetic preload.

use std::fs;
use std::hint::black_box;
use std::path::Path;

use criterion::{criterion_group, criterion_main, Criterion};
use tempfile::TempDir;
use wardmem::index::SearchQuery;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, TrustLevel};

fn disable_rate_limit(data_dir: &Path) {
    fs::create_dir_all(data_dir).expect("data dir");
    fs::write(
        data_dir.join("wardmem.json"),
        r#"{"rate_limit_per_minute":0}"#,
    )
    .expect("policy");
}

fn preload(count: usize) -> (TempDir, MemoryStore) {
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
            format!("Note {i}"),
            format!("synthetic body token{i} sharedterm wardmem search bench"),
        );
        req.origin_kind = OriginKind::Owner;
        req.trust_level = Some(TrustLevel::Verified);
        req.force_trust = Some(TrustLevel::Verified);
        store.write(req).expect("write");
    }
    (tmp, store)
}

fn search(c: &mut Criterion) {
    let (_tmp, store) = preload(200);
    let mut group = c.benchmark_group("search");
    group.bench_function("memory_search_200", |b| {
        b.iter(|| {
            let query = SearchQuery {
                query: black_box("sharedterm").to_string(),
                namespace: Some("bench".to_string()),
                limit: 10,
                ..SearchQuery::default()
            };
            store.search(&query).expect("search")
        })
    });
    group.finish();
}

criterion_group!(benches, search);
criterion_main!(benches);
