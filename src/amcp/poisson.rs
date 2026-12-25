//! Constant-rate Poisson multiplexer for 4096-byte AMCP/sync cells.

use std::time::Duration;

use super::constants::CELL_SIZE;
use super::rng;
use crate::error::{Error, Result};
use crate::metrics;

#[derive(Clone, Debug)]
pub struct PoissonConfig {
    /// Mean emission rate in cells per second. Default `1.0`.
    pub mean_cells_per_sec: f64,
    /// When true, wait `0 ms` between cells (test / deterministic mode).
    pub deterministic_zero_ms: bool,
}

impl Default for PoissonConfig {
    fn default() -> Self {
        Self {
            mean_cells_per_sec: 1.0,
            deterministic_zero_ms: false,
        }
    }
}

impl PoissonConfig {
    pub fn test_mode() -> Self {
        Self {
            mean_cells_per_sec: 1.0,
            deterministic_zero_ms: true,
        }
    }
}

pub fn cover_cell() -> Result<Vec<u8>> {
    let mut cell = vec![0u8; CELL_SIZE];
    rng::fill(&mut cell)?;
    Ok(cell)
}

pub fn is_uniform_cell(cell: &[u8]) -> bool {
    cell.len() == CELL_SIZE
}

pub fn next_interval(config: &PoissonConfig) -> Result<Duration> {
    if config.deterministic_zero_ms || config.mean_cells_per_sec <= 0.0 {
        return Ok(Duration::from_millis(0));
    }
    let mut raw = [0u8; 8];
    rng::fill(&mut raw)?;
    let mut unit = (u64::from_le_bytes(raw) as f64) / (u64::MAX as f64);
    if unit <= f64::EPSILON {
        unit = f64::EPSILON;
    }
    let seconds = -unit.ln() / config.mean_cells_per_sec;
    Ok(Duration::from_secs_f64(seconds.max(0.0)))
}

/// Emit one multiplexed cell: a real payload if queued, otherwise an indistinguishable cover cell.
pub fn multiplex(real: Option<Vec<u8>>) -> Result<(Vec<u8>, bool)> {
    match real {
        Some(cell) => {
            if cell.len() != CELL_SIZE {
                return Err(Error::Message(
                    "multiplexed cell length mismatch".to_string(),
                ));
            }
            metrics::global().inc_cells();
            Ok((cell, false))
        }
        None => {
            let cell = cover_cell()?;
            metrics::global().inc_cover();
            Ok((cell, true))
        }
    }
}

pub async fn pace(config: &PoissonConfig) -> Result<()> {
    let wait = next_interval(config)?;
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover_and_real_cells_are_identical_length() {
        let real = vec![7u8; CELL_SIZE];
        let (a, cover_a) = multiplex(Some(real.clone())).unwrap();
        let (b, cover_b) = multiplex(None).unwrap();
        assert!(!cover_a);
        assert!(cover_b);
        assert!(is_uniform_cell(&a));
        assert!(is_uniform_cell(&b));
        assert_eq!(a.len(), b.len());
        assert_ne!(b, real);
    }

    #[test]
    fn deterministic_mode_is_zero_wait() {
        let wait = next_interval(&PoissonConfig::test_mode()).unwrap();
        assert_eq!(wait, Duration::from_millis(0));
    }
}
