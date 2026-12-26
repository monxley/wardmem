//! Crate version reported by `--version`, `/health`, fleet, and migrate.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn health_json() -> String {
    format!("{{\"ok\":true,\"status\":\"ok\",\"version\":\"{VERSION}\"}}")
}

pub fn health_json_with_privacy(privacy: &crate::privacy::ServePrivacy) -> String {
    serde_json::json!({
        "ok": true,
        "status": "ok",
        "version": VERSION,
        "privacy": {
            "pqnoise": privacy.pqnoise,
            "ohttp_relays": privacy.ohttp_relays.len(),
            "tor_socks": privacy.tor_socks.is_some(),
            "poisson_mean": privacy.poisson_mean,
            "poisson_zero_ms": privacy.poisson_zero_ms,
        }
    })
    .to_string()
}
