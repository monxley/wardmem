//! Prometheus metrics with counters only — no note bodies, tokens, or keys.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::acl::Principal;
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
    pub acl_violation_blocked: AtomicU64,
    pub acl_denied: AtomicU64,
    pub anomaly_reject: AtomicU64,
    pub owner_rule_touched: AtomicU64,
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

    pub fn inc_acl_violation_blocked(&self) {
        self.acl_violation_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_acl_denied(&self) {
        self.acl_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_anomaly_reject(&self) {
        self.anomaly_reject.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_owner_rule_touched(&self) {
        self.owner_rule_touched.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn global() -> &'static Metrics {
    METRICS.get_or_init(Metrics::default)
}

pub fn render(store: Option<&MemoryStore>) -> String {
    render_scoped(store, None)
}

pub fn render_scoped(store: Option<&MemoryStore>, principal: Option<&Principal>) -> String {
    let metrics = global();
    let mut dag_size = 0u64;
    let mut conflicts = 0u64;
    let mut drift = 0u64;
    let mut notes_by_state: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut index_vault_drift: BTreeMap<String, u64> = BTreeMap::new();
    let mut orphan_revisions: BTreeMap<String, u64> = BTreeMap::new();
    let mut churn: BTreeMap<String, f64> = BTreeMap::new();
    if let Some(store) = store {
        if let Ok(notes) = store.indexed_notes() {
            dag_size = notes
                .iter()
                .filter(|note| visible(principal, &note.namespace))
                .count() as u64;
            for note in notes
                .iter()
                .filter(|note| visible(principal, &note.namespace))
            {
                *notes_by_state
                    .entry((note.namespace.clone(), note.belief_state.clone()))
                    .or_insert(0) += 1;
            }
        }
        if let Ok(items) = match principal {
            Some(principal) => store.conflicts_as(principal, None),
            None => store.conflicts(),
        } {
            conflicts = items.len() as u64;
        }
        if store.drift_flagged().unwrap_or(false) {
            drift = 1;
        }
        if let Ok(snapshot) = store.integrity_snapshot(principal) {
            index_vault_drift = snapshot.index_vault_drift;
            orphan_revisions = snapshot.orphan_revisions;
            churn = snapshot.churn_ratio_1h;
        }
    }
    let slot_count = metrics.slot_latency_count.load(Ordering::Relaxed);
    let slot_sum = metrics.slot_latency_ms_sum.load(Ordering::Relaxed);
    let slot_avg = slot_sum.checked_div(slot_count).unwrap_or(0);
    let mut out = format!(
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
# HELP wardmem_acl_violation_blocked_total Pack or verify ACL leaks blocked
# TYPE wardmem_acl_violation_blocked_total counter
wardmem_acl_violation_blocked_total {}
# HELP wardmem_owner_rule_touched_total Owner-rule writes observed
# TYPE wardmem_owner_rule_touched_total counter
wardmem_owner_rule_touched_total {}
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
        metrics.acl_violation_blocked.load(Ordering::Relaxed),
        metrics.owner_rule_touched.load(Ordering::Relaxed),
    );
    out.push_str("# HELP wardmem_notes_by_state Notes grouped by namespace and belief state\n");
    out.push_str("# TYPE wardmem_notes_by_state gauge\n");
    for ((ns, state), count) in notes_by_state {
        out.push_str(&format!(
            "wardmem_notes_by_state{{ns=\"{ns}\",state=\"{state}\"}} {count}\n"
        ));
    }
    out.push_str("# HELP wardmem_index_vault_drift Index rows missing a vault file\n");
    out.push_str("# TYPE wardmem_index_vault_drift gauge\n");
    for (ns, count) in index_vault_drift {
        out.push_str(&format!(
            "wardmem_index_vault_drift{{ns=\"{ns}\"}} {count}\n"
        ));
    }
    out.push_str("# HELP wardmem_orphan_revisions_total Vault revisions missing from the index\n");
    out.push_str("# TYPE wardmem_orphan_revisions_total gauge\n");
    for (ns, count) in orphan_revisions {
        out.push_str(&format!(
            "wardmem_orphan_revisions_total{{ns=\"{ns}\"}} {count}\n"
        ));
    }
    out.push_str("# HELP wardmem_churn_ratio_1h Writes over live notes in the last hour\n");
    out.push_str("# TYPE wardmem_churn_ratio_1h gauge\n");
    for (ns, ratio) in churn {
        out.push_str(&format!(
            "wardmem_churn_ratio_1h{{ns=\"{ns}\"}} {ratio:.6}\n"
        ));
    }
    out
}

fn visible(principal: Option<&Principal>, namespace: &str) -> bool {
    principal
        .map(|item| item.allows_namespace(namespace))
        .unwrap_or(true)
}

pub fn contains_sensitive(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    lowered.contains("begin private")
        || lowered.contains("client_sk")
        || lowered.contains("noise_secret")
        || lowered.contains("mlkem_seed")
}
