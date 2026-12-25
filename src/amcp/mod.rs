//! AMCP/1: Anonymous Unlinkable MCP.

pub mod bridge;
pub mod cell;
pub mod cli;
pub mod client;
pub mod constants;
pub mod creds;
pub mod engine;
pub mod envelope;
pub mod messages;
pub mod noise;
pub mod ohttp;
pub mod poisson;
pub mod pqnoise;
pub mod rng;
pub mod server;
pub mod state;
pub mod tor;
pub mod transport;
pub mod voprf;

pub use bridge::serve_bridge;
pub use constants::{CELL_SIZE, EPOCH_SECS, READ_QUOTA_PER_EPOCH, RESPONSE_SLOT_MS};
pub use creds::{
    ensure_store_dir, generate_client_static, load_profile, save_profile, validate_store_dir,
};
pub use engine::{AmcpConfig, AmcpEngine};
pub use server::serve_amcp;
pub use state::AmcpState;
pub use transport::AmcpTransport;
