//! Crate version reported by `--version`, `/health`, fleet, and migrate.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn health_json() -> String {
    format!("{{\"ok\":true,\"status\":\"ok\",\"version\":\"{VERSION}\"}}")
}
