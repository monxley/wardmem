//! Lightweight `<tool>/v1` JSON envelope for CLI subcommands.

use serde::Serialize;
use serde_json::{json, Value};

use crate::version::VERSION;

#[derive(Debug, Clone, Serialize)]
pub struct MetricsBlock {
    pub entropy_norm: f64,
    pub kl_surprise: f64,
    pub risk: f64,
    pub labels: Vec<String>,
    pub trust: f64,
    pub metric_version: String,
}

impl Default for MetricsBlock {
    fn default() -> Self {
        Self {
            entropy_norm: 0.0,
            kl_surprise: 0.0,
            risk: 0.0,
            labels: Vec::new(),
            trust: 1.0,
            metric_version: "wardmem-metrics/v1".to_string(),
        }
    }
}

pub fn envelope(tool: &str, verdict: &str, metrics: Value, extra: Value) -> Value {
    json!({
        "schema": format!("{tool}/v1"),
        "tool": tool,
        "version": VERSION,
        "verdict": verdict,
        "status": verdict,
        "metrics": metrics,
        "result": extra,
    })
}

pub fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
    );
}
