//! Operations: migrate, fleet, backup, leakage audit, and runtime policy.

pub mod backup;
pub mod config;
pub mod doctor;
#[cfg(feature = "sync")]
pub mod fleet;
pub mod jsonout;
pub mod leakage;
pub mod limits;
pub mod migrate;

pub use backup::{create_backup, verify_backup, BackupReport};
pub use config::PolicyConfig;
pub use doctor::{doctor, DoctorReport};
#[cfg(feature = "sync")]
pub use fleet::{fleet_health, fleet_status, load_fleet_config, FleetReport};
pub use jsonout::{envelope, print_json, MetricsBlock};
pub use leakage::{audit_leakage, leakage_from_traces, LeakageReport};
pub use migrate::{migrate_store, MigrateReport};
