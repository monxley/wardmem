//! wardmem vault core: Markdown source of truth, FTS5 index, BLAKE3 audit chain.

pub mod audit;
pub mod error;
pub mod hash;
pub mod index;
pub mod path;
pub mod store;
pub mod types;
pub mod vault;

pub use audit::{AuditEntry, AuditLog, VerifyFailure, VerifyReport};
pub use error::{Error, Result};
pub use index::{SearchHit, SearchQuery};
pub use store::{MemoryStore, StoreConfig, WriteRequest, WriteResult};
pub use types::{OriginKind, TrustLevel};
pub use vault::Note;
