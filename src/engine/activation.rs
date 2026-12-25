use crate::clock::normalize_timestamp;
use crate::types::MemoryPhase;

/// ACT-R base-level activation \(B_i = \ln \sum_j t_j^{-d}\).
///
/// `d = 0.5` for ordinary facts and `d = 0` for `PINNED` facts.
pub fn activation(access_unix: &[f64], now_unix: f64, phase: MemoryPhase) -> f64 {
    let d = phase.decay();
    let mut times = access_unix.to_vec();
    if times.is_empty() {
        times.push(now_unix);
    }
    let mut sum = 0.0;
    for presented in times {
        let age = (now_unix - presented).max(1.0);
        sum += age.powf(-d);
    }
    if sum <= 0.0 {
        f64::NEG_INFINITY
    } else {
        sum.ln()
    }
}

pub fn unix_seconds(ts: &str) -> f64 {
    let normalized = normalize_timestamp(ts);
    normalized
        .parse::<jiff::Timestamp>()
        .map(|t| t.as_second() as f64)
        .unwrap_or(0.0)
}

pub fn record_now_unix() -> f64 {
    jiff::Timestamp::now().as_second() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_facts_do_not_decay_with_age() {
        let now = 1_000_000.0;
        let old = activation(&[now - 10_000.0], now, MemoryPhase::Pinned);
        let recent = activation(&[now - 10.0], now, MemoryPhase::Pinned);
        assert!((old - recent).abs() < 1e-9);
        assert!((old - 0.0).abs() < 1e-9); // ln(1) = 0 for a single presentation
    }

    #[test]
    fn ordinary_facts_decay_as_age_grows() {
        let now = 1_000_000.0;
        let recent = activation(&[now - 10.0], now, MemoryPhase::Episodic);
        let old = activation(&[now - 10_000.0], now, MemoryPhase::Episodic);
        assert!(recent > old);
    }

    #[test]
    fn repeated_presentations_raise_activation() {
        let now = 1_000_000.0;
        let once = activation(&[now - 50.0], now, MemoryPhase::Episodic);
        let twice = activation(&[now - 50.0, now - 10.0], now, MemoryPhase::Episodic);
        assert!(twice > once);
    }
}
