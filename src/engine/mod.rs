//! v0.3 Memory Engine: bi-temporal DAG, MV-CRDT, taint/retract, hybrid retrieval, ACT-R.
//! v0.5 adds classical information metrics, stochastic trust channels, and optional PSD drift.

pub mod activation;
pub mod consolidate;
pub mod crdt;
pub mod info;
pub mod pack;
#[cfg(feature = "psd-drift")]
pub mod psd;
pub mod retrieve;
pub mod taint;
pub mod temporal;
pub mod trust;
pub mod vector;

pub use activation::{activation, record_now_unix, unix_seconds};
pub use consolidate::{consolidate_namespace, detect_kl_drift, ConsolidateReport, DriftReport};
pub use crdt::{belief_key, resolve_belief, AuthorityWrite, BeliefDecision};
pub use info::{
    bhattacharyya_fidelity, fuchs_van_de_graaf_holds, note_distribution, trace_distance, SparseDist,
};
#[cfg(feature = "advanced")]
pub use pack::{compact_budget_fits_cell, packed_amcp_bytes};
pub use pack::{
    estimate_tokens, pack_budgeted, pack_facts, PackCandidate, PackResult, PackedFact,
    PACK_AGE_LAMBDA,
};
pub use retrieve::{hybrid_fuse, HybridCandidate, RRF_K};
pub use taint::{derived_closure, RetractReport};
pub use temporal::merkle_root;
pub use temporal::{dag_hash, dag_hash_matches, fact_visible_as_of, parse_parent_hashes};
pub use trust::{consolidation_gate, TrustVector};
pub use vector::{binary_quantize, hamming_distance, VECTOR_BITS, VECTOR_BYTES};
