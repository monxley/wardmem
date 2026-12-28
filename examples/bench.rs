//! Reproducible smoke benchmark for index build, BM25 search, and verify.
//!
//! ```bash
//! cargo run --locked --example bench -- 1000
//! cargo run --locked --example bench -- 10000
//! ```

use std::env;
use std::time::Instant;

use tempfile::TempDir;
use wardmem::index::SearchQuery;
use wardmem::store::{MemoryStore, StoreConfig, WriteRequest};
use wardmem::{OriginKind, TrustLevel};

fn main() {
    let count: usize = env::args()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .unwrap_or(1000);
    let tmp = TempDir::new().expect("tempdir");
    let vault = tmp.path().join("vault");
    let data = tmp.path().join("data");
    let mut store = MemoryStore::open(StoreConfig {
        vault_root: vault,
        data_dir: data,
    })
    .expect("open store");

    let write_started = Instant::now();
    for i in 0..count {
        let mut req = WriteRequest::new(
            "bench",
            format!("Note {i}"),
            format!("synthetic body token{i} sharedterm wardmem benchmark"),
        );
        req.origin_kind = OriginKind::Owner;
        req.trust_level = Some(TrustLevel::AgentDraft);
        req.force_trust = Some(TrustLevel::AgentDraft);
        store.write(req).expect("write");
    }
    let write_ms = write_started.elapsed().as_secs_f64() * 1000.0;

    let reindex_started = Instant::now();
    let indexed = store.reindex().expect("reindex");
    let reindex_ms = reindex_started.elapsed().as_secs_f64() * 1000.0;

    let mut samples = Vec::with_capacity(200);
    for i in 0..200 {
        let query = SearchQuery {
            query: format!("token{}", i % count),
            namespace: Some("bench".to_string()),
            min_trust: TrustLevel::AgentDraft,
            include_quarantined: false,
            as_of: None,
            limit: 10,
            ..Default::default()
        };
        let started = Instant::now();
        let hits = store.search(&query).expect("search");
        samples.push(started.elapsed().as_secs_f64() * 1000.0);
        assert!(!hits.is_empty(), "expected a hit for token{}", i % count);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&samples, 0.50);
    let p95 = percentile(&samples, 0.95);

    let verify_started = Instant::now();
    let report = store.verify().expect("verify");
    let verify_ms = verify_started.elapsed().as_secs_f64() * 1000.0;
    assert!(report.ok, "verify failed: {:?}", report.failure);

    println!("notes={count}");
    println!("indexed={indexed}");
    println!("write_ms={write_ms:.1}");
    println!("index_build_ms={reindex_ms:.1}");
    println!("search_p50_ms={p50:.3}");
    println!("search_p95_ms={p95:.3}");
    println!("verify_ms={verify_ms:.1}");
    println!("verify_ok={}", report.ok);
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
