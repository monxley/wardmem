//! v0.3 Memory Engine: bi-temporal DAG, MV-CRDT, taint/retract, hybrid retrieval, ACT-R.

pub mod activation;
pub mod consolidate;
pub mod crdt;
pub mod pack;
pub mod retrieve;
pub mod taint;
pub mod temporal;
pub mod vector;

pub use activation::{activation, record_now_unix, unix_seconds};
pub use consolidate::{consolidate_namespace, detect_kl_drift, ConsolidateReport, DriftReport};
pub use crdt::{belief_key, resolve_belief, AuthorityWrite, BeliefDecision};
pub use pack::{
    compact_budget_fits_cell, estimate_tokens, pack_facts, packed_amcp_bytes, PackResult,
    PackedFact,
};
pub use retrieve::{hybrid_fuse, HybridCandidate, RRF_K};
pub use taint::{derived_closure, RetractReport};
pub use temporal::{dag_hash, fact_visible_as_of, parse_parent_hashes};
pub use vector::{binary_quantize, hamming_distance, VECTOR_BITS, VECTOR_BYTES};
