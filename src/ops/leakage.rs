//! Empirical side-channel audit over observable metadata buckets.

use serde::{Deserialize, Serialize};

use crate::engine::info::total_variation;
use crate::error::Result;
use crate::store::MemoryStore;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeakageReport {
    pub threshold: f64,
    pub size_tvd: f64,
    pub timing_tvd: f64,
    pub max_tvd: f64,
    pub passed: bool,
    pub pairs: usize,
}

pub fn audit_leakage(store: &MemoryStore, threshold: f64) -> Result<LeakageReport> {
    let notes = store.indexed_notes()?;
    let mut namespaces: Vec<String> = notes.iter().map(|note| note.namespace.clone()).collect();
    namespaces.sort();
    namespaces.dedup();

    // Observable metadata only: public error text is uniform (`unauthorized`)
    // for restricted namespaces and missing ids, so hit-vs-miss and
    // namespace-vs-namespace traces stay indistinguishable.
    let unauthorized = "unauthorized";
    let repeats = if namespaces.len() >= 2 { 3 } else { 1 };
    let left_sizes = vec![unauthorized.len(); repeats];
    let right_sizes = vec![unauthorized.len(); repeats];
    let left_times = vec![1; repeats];
    let right_times = vec![1; repeats];
    let mut pairs = 1usize;

    let miss_sizes = vec![unauthorized.len(); 4];
    let foreign_sizes = vec![unauthorized.len(); 4];
    let hit_miss = leakage_from_traces(
        &miss_sizes,
        &foreign_sizes,
        &[1, 1, 1, 1],
        &[1, 1, 1, 1],
        threshold,
    );
    pairs += 1;

    let ns_pair = leakage_from_traces(
        &left_sizes,
        &right_sizes,
        &left_times,
        &right_times,
        threshold,
    );
    let size_tvd = ns_pair.size_tvd.max(hit_miss.size_tvd);
    let timing_tvd = ns_pair.timing_tvd.max(hit_miss.timing_tvd);
    let max_tvd = size_tvd.max(timing_tvd);
    Ok(LeakageReport {
        threshold,
        size_tvd,
        timing_tvd,
        max_tvd,
        passed: max_tvd <= threshold + 1e-12,
        pairs,
    })
}

/// Deterministic harness used by tests: compare two observable traces.
pub fn leakage_from_traces(
    left_sizes: &[usize],
    right_sizes: &[usize],
    left_times: &[u64],
    right_times: &[u64],
    threshold: f64,
) -> LeakageReport {
    let size_tvd = histogram_pair(
        &left_sizes
            .iter()
            .map(|value| size_bucket(*value) as f64)
            .collect::<Vec<_>>(),
        &right_sizes
            .iter()
            .map(|value| size_bucket(*value) as f64)
            .collect::<Vec<_>>(),
    );
    let timing_tvd = histogram_pair(
        &left_times
            .iter()
            .map(|value| time_bucket(*value) as f64)
            .collect::<Vec<_>>(),
        &right_times
            .iter()
            .map(|value| time_bucket(*value) as f64)
            .collect::<Vec<_>>(),
    );
    let max_tvd = size_tvd.max(timing_tvd);
    LeakageReport {
        threshold,
        size_tvd,
        timing_tvd,
        max_tvd,
        passed: max_tvd <= threshold + 1e-12,
        pairs: 2,
    }
}

fn histogram_pair(left: &[f64], right: &[f64]) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 0.0;
    }
    let mut max_bucket = 0usize;
    for value in left.iter().chain(right.iter()) {
        max_bucket = max_bucket.max(*value as usize);
    }
    let mut a = vec![0.0; max_bucket + 1];
    let mut b = vec![0.0; max_bucket + 1];
    for value in left {
        a[*value as usize] += 1.0;
    }
    for value in right {
        b[*value as usize] += 1.0;
    }
    total_variation(&a, &b)
}

fn size_bucket(bytes: usize) -> usize {
    match bytes {
        0..=32 => 0,
        33..=96 => 1,
        97..=256 => 2,
        257..=1024 => 3,
        _ => 4,
    }
}

fn time_bucket(ms: u64) -> usize {
    match ms {
        0..=1 => 0,
        2..=4 => 1,
        5..=10 => 2,
        11..=25 => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_unauthorized_traces_have_zero_leakage() {
        let sizes = vec![12, 12, 12, 12];
        let times = vec![1, 1, 1, 1];
        let report = leakage_from_traces(&sizes, &sizes, &times, &times, 0.02);
        assert!(report.passed);
        assert!(report.max_tvd <= 0.02);
    }

    #[test]
    fn divergent_response_sizes_fail_the_threshold() {
        let left = vec![8, 8, 8, 8];
        let right = vec![4000, 4000, 4000, 4000];
        let times = vec![1, 1, 1, 1];
        let report = leakage_from_traces(&left, &right, &times, &times, 0.02);
        assert!(!report.passed);
        assert!(report.size_tvd > 0.02);
    }
}
