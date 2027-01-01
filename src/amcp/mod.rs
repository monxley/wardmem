//! AMCP/1 and related privacy transports.
//!
//! Protocol modules compile with `advanced`. Tor, OHTTP, and the Poisson
//! multiplexer compile with `privacy`. Shared constants and RNG stay available
//! whenever either feature is enabled.

#[cfg(feature = "advanced")]
pub mod bridge;
#[cfg(feature = "advanced")]
pub mod cell;
#[cfg(feature = "advanced")]
pub mod cli;
#[cfg(feature = "advanced")]
pub mod client;
pub mod constants;
#[cfg(feature = "advanced")]
pub mod creds;
#[cfg(feature = "advanced")]
pub mod engine;
#[cfg(feature = "advanced")]
pub mod envelope;
#[cfg(feature = "advanced")]
pub mod messages;
#[cfg(feature = "advanced")]
pub mod noise;
#[cfg(feature = "privacy")]
pub mod ohttp;
#[cfg(feature = "privacy")]
pub mod poisson;
#[cfg(feature = "advanced")]
pub mod pqnoise;
pub mod rng;
#[cfg(feature = "advanced")]
pub mod server;
#[cfg(feature = "advanced")]
pub mod state;
#[cfg(feature = "privacy")]
pub mod tor;
#[cfg(feature = "advanced")]
pub mod transport;
#[cfg(feature = "advanced")]
pub mod voprf;

#[cfg(feature = "advanced")]
pub use bridge::serve_bridge;
#[cfg(feature = "advanced")]
pub use constants::{CELL_SIZE, EPOCH_SECS, READ_QUOTA_PER_EPOCH, RESPONSE_SLOT_MS};
#[cfg(feature = "advanced")]
pub use creds::{
    ensure_store_dir, generate_client_static, load_profile, save_profile, validate_store_dir,
};
#[cfg(feature = "advanced")]
pub use engine::{AmcpConfig, AmcpEngine};
#[cfg(feature = "advanced")]
pub use server::serve_amcp;
#[cfg(feature = "advanced")]
pub use state::AmcpState;
#[cfg(feature = "advanced")]
pub use transport::AmcpTransport;
