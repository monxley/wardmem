//! wardmem vault core: Markdown source of truth, FTS5 index, BLAKE3 audit chain.

pub mod acl;
pub mod amcp;
pub mod audit;
pub mod clock;
pub mod digest;
pub mod engine;
pub mod error;
pub mod fsutil;
pub mod guard;
pub mod hash;
pub mod import;
pub mod index;
pub mod mcp;
pub mod mcp_page;
pub mod metrics;
pub mod ops;
pub mod path;
pub mod policy;
pub mod privacy;
pub mod store;
pub mod sync;
pub mod types;
pub mod vault;
pub mod version;

pub use acl::{Capability, Principal, Role, TokenStore};
pub use audit::{AuditEntry, AuditLog, VerifyFailure, VerifyReport};
pub use engine::{ConsolidateReport, DriftReport, PackResult, RetractReport};
pub use error::{Error, Result};
pub use guard::{Finding, GuardMode};
pub use import::{import_obsidian, ImportOptions, ImportReport, ImportSkip};
pub use index::{namespace_index_path, SearchHit, SearchQuery};
pub use mcp::{is_loopback_host, is_loopback_origin, parse_allowed_host, parse_allowed_origin};
pub use store::{MemoryStore, StoreConfig, WriteRequest, WriteResult};
pub use types::{Authority, BeliefState, MemoryPhase, OriginKind, TrustLevel};
pub use vault::Note;
