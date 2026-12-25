//! Prometheus metrics with counters only — no note bodies, tokens, or keys.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::store::MemoryStore;

static METRICS: OnceLock<Metrics> = OnceLock::new();

#[derive(Debug, Default)]
pub struct Metrics {
    pub cells_total: AtomicU64,
    pub cells_cover: AtomicU64,
    pub voprf_burn: AtomicU64,
    pub voprf_reject: AtomicU64,
    pub slot_latency_ms_sum: AtomicU64,
    pub slot_latency_count: AtomicU64,
    pub sync_lag: AtomicU64,
    pub sync_ok: AtomicU64,
    pub sync_fail: AtomicU64,
}

impl Metrics {
    pub fn inc_cells(&self) {
        self.cells_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_cover(&self) {
        self.cells_cover.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_voprf_burn(&self) {
        self.voprf_burn.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_voprf_reject(&self) {
        self.voprf_reject.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe_slot_ms(&self, ms: u64) {
        self.slot_latency_ms_sum.fetch_add(ms, Ordering::Relaxed);
        self.slot_latency_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_sync_lag(&self, lag: u64) {
        self.sync_lag.store(lag, Ordering::Relaxed);
    }

    pub fn inc_sync_ok(&self) {
        self.sync_ok.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_sync_fail(&self) {
        self.sync_fail.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn global() -> &'static Metrics {
    METRICS.get_or_init(Metrics::default)
}

pub fn render(store: Option<&MemoryStore>) -> String {
    let metrics = global();
    let mut dag_size = 0u64;
    let mut conflicts = 0u64;
    let mut drift = 0u64;
    if let Some(store) = store {
        if let Ok(notes) = store.indexed_notes() {
            dag_size = notes.len() as u64;
        }
        if let Ok(items) = store.conflicts() {
            conflicts = items.len() as u64;
        }
        if store.drift_flagged().unwrap_or(false) {
            drift = 1;
        }
    }
    let slot_count = metrics.slot_latency_count.load(Ordering::Relaxed);
    let slot_sum = metrics.slot_latency_ms_sum.load(Ordering::Relaxed);
    let slot_avg = slot_sum.checked_div(slot_count).unwrap_or(0);
    format!(
        "\
# HELP wardmem_cells_total AMCP and sync cells handled
# TYPE wardmem_cells_total counter
wardmem_cells_total {}
# HELP wardmem_cover_cells_total Poisson cover cells emitted
# TYPE wardmem_cover_cells_total counter
wardmem_cover_cells_total {}
# HELP wardmem_voprf_burn_total Successful VOPRF token burns
# TYPE wardmem_voprf_burn_total counter
wardmem_voprf_burn_total {}
# HELP wardmem_voprf_reject_total Rejected VOPRF spends or mints
# TYPE wardmem_voprf_reject_total counter
wardmem_voprf_reject_total {}
# HELP wardmem_slot_latency_ms Average AMCP slot latency in milliseconds
# TYPE wardmem_slot_latency_ms gauge
wardmem_slot_latency_ms {}
# HELP wardmem_dag_size Number of indexed DAG facts
# TYPE wardmem_dag_size gauge
wardmem_dag_size {}
# HELP wardmem_conflict_count Outstanding MV-CRDT conflicts
# TYPE wardmem_conflict_count gauge
wardmem_conflict_count {}
# HELP wardmem_drift_flagged 1 when KL-drift is flagged
# TYPE wardmem_drift_flagged gauge
wardmem_drift_flagged {}
# HELP wardmem_sync_lag Missing remote DAG nodes after last reconciliation
# TYPE wardmem_sync_lag gauge
wardmem_sync_lag {}
# HELP wardmem_sync_ok_total Successful namespace sync sessions
# TYPE wardmem_sync_ok_total counter
wardmem_sync_ok_total {}
# HELP wardmem_sync_fail_total Failed namespace sync sessions
# TYPE wardmem_sync_fail_total counter
wardmem_sync_fail_total {}
",
        metrics.cells_total.load(Ordering::Relaxed),
        metrics.cells_cover.load(Ordering::Relaxed),
        metrics.voprf_burn.load(Ordering::Relaxed),
        metrics.voprf_reject.load(Ordering::Relaxed),
        slot_avg,
        dag_size,
        conflicts,
        drift,
        metrics.sync_lag.load(Ordering::Relaxed),
        metrics.sync_ok.load(Ordering::Relaxed),
        metrics.sync_fail.load(Ordering::Relaxed),
    )
}

pub fn contains_sensitive(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    lowered.contains("begin private")
        || lowered.contains("client_sk")
        || lowered.contains("noise_secret")
        || lowered.contains("mlkem_seed")
}
