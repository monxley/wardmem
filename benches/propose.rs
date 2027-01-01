//! Agent propose pipeline micro-benchmarks.

use std::fs;
use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use tempfile::TempDir;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, Principal, Role};

fn open_store() -> (TempDir, MemoryStore, Principal) {
    let tmp = TempDir::new().expect("tempdir");
    let data = tmp.path().join("data");
    fs::create_dir_all(&data).expect("data dir");
    fs::write(data.join("wardmem.json"), r#"{"rate_limit_per_minute":0}"#).expect("policy");
    let store = MemoryStore::open(StoreConfig {
        vault_root: tmp.path().join("vault"),
        data_dir: data,
    })
    .expect("open store");
    let principal =
        Principal::for_local_stdio(Role::Agent, vec!["bench".to_string()]).expect("agent");
    (tmp, store, principal)
}

fn propose_request(i: u64) -> WriteRequest {
    let mut req = WriteRequest::new(
        "bench",
        format!("Propose {i}"),
        format!("synthetic propose body {i} sharedterm"),
    );
    req.origin_kind = OriginKind::Agent;
    req.agent = Some("bench-agent".to_string());
    req
}

fn propose(c: &mut Criterion) {
    let mut group = c.benchmark_group("propose");
    group.bench_function("memory_propose_fresh", |b| {
        b.iter_batched(
            open_store,
            |(_tmp, mut store, principal)| {
                let result = store
                    .propose(&principal, propose_request(black_box(1)))
                    .expect("propose");
                black_box(result)
            },
            BatchSize::SmallInput,
        )
    });
    group.finish();
}

criterion_group!(benches, propose);
criterion_main!(benches);
