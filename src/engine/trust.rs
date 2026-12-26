//! Stochastic trust channel over the 4-state vector
//! `p = [verified, draft, stale, quarantined]` with \(\sum p_i = 1\), \(p_i \ge 0\).
//!
//! Aging is a depolarizing channel toward `stale`. Untrusted taint is a reset
//! channel toward `quarantined`. Independent verification is a reinforcement
//! operator toward `verified`. Every map is a column-stochastic 4×4 matrix.

use super::info::{bhattacharyya_fidelity, fuchs_van_de_graaf_holds, trace_distance, SparseDist};

pub const TRUST_DIM: usize = 4;
pub const VERIFIED: usize = 0;
pub const DRAFT: usize = 1;
pub const STALE: usize = 2;
pub const QUARANTINED: usize = 3;

const EPS: f64 = 1e-12;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TrustVector {
    pub p: [f64; TRUST_DIM],
}

impl TrustVector {
    pub fn new(verified: f64, draft: f64, stale: f64, quarantined: f64) -> Self {
        let mut vector = Self {
            p: [verified, draft, stale, quarantined],
        };
        vector.normalize();
        vector
    }

    pub fn from_trust_level(level: crate::types::TrustLevel) -> Self {
        match level {
            crate::types::TrustLevel::Verified => Self::new(1.0, 0.0, 0.0, 0.0),
            crate::types::TrustLevel::AgentDraft => Self::new(0.0, 1.0, 0.0, 0.0),
            crate::types::TrustLevel::Quarantined => Self::new(0.0, 0.0, 0.0, 1.0),
        }
    }

    pub fn normalize(&mut self) {
        for value in &mut self.p {
            if *value < 0.0 {
                *value = 0.0;
            }
        }
        let total: f64 = self.p.iter().sum();
        if total <= EPS {
            self.p = [0.0, 0.0, 0.0, 1.0];
            return;
        }
        for value in &mut self.p {
            *value /= total;
        }
    }

    pub fn sum(&self) -> f64 {
        self.p.iter().sum()
    }

    pub fn is_simplex(&self) -> bool {
        self.p.iter().all(|value| *value >= -1e-12) && (self.sum() - 1.0).abs() < 1e-9
    }

    pub fn as_dist(&self) -> SparseDist {
        let mut dist = SparseDist::new();
        dist.add("verified", self.p[VERIFIED]);
        dist.add("draft", self.p[DRAFT]);
        dist.add("stale", self.p[STALE]);
        dist.add("quarantined", self.p[QUARANTINED]);
        dist.normalize();
        dist
    }

    pub fn fidelity(self, other: Self) -> f64 {
        bhattacharyya_fidelity(&self.as_dist(), &other.as_dist())
    }

    pub fn distance(self, other: Self) -> f64 {
        trace_distance(&self.as_dist(), &other.as_dist())
    }
}

/// Column-stochastic 4×4 channel. `apply` preserves the simplex.
#[derive(Debug, Clone, Copy)]
pub struct Channel {
    /// `m[row][col]` so `p'_i = sum_j m[i][j] p_j`.
    pub m: [[f64; TRUST_DIM]; TRUST_DIM],
}

impl Channel {
    pub fn apply(self, input: TrustVector) -> TrustVector {
        let mut out = [0.0; TRUST_DIM];
        for (i, slot) in out.iter_mut().enumerate() {
            for (j, pj) in input.p.iter().enumerate() {
                *slot += self.m[i][j] * *pj;
            }
        }
        let mut vector = TrustVector { p: out };
        vector.normalize();
        vector
    }

    pub fn is_stochastic(self) -> bool {
        for col in 0..TRUST_DIM {
            let mut sum = 0.0;
            for row in 0..TRUST_DIM {
                if self.m[row][col] < -1e-12 {
                    return false;
                }
                sum += self.m[row][col];
            }
            if (sum - 1.0).abs() > 1e-9 {
                return false;
            }
        }
        true
    }
}

/// Depolarizing aging toward `stale`. `lambda` in `[0, 1]`.
pub fn aging_channel(lambda: f64) -> Channel {
    let l = lambda.clamp(0.0, 1.0);
    let stay = 1.0 - l;
    Channel {
        m: [
            [stay, 0.0, 0.0, 0.0],
            [0.0, stay, 0.0, 0.0],
            [l, l, 1.0, l],
            [0.0, 0.0, 0.0, stay],
        ],
    }
}

/// Reset channel toward `quarantined`. `eta` in `[0, 1]`.
pub fn taint_channel(eta: f64) -> Channel {
    let e = eta.clamp(0.0, 1.0);
    let stay = 1.0 - e;
    Channel {
        m: [
            [stay, 0.0, 0.0, 0.0],
            [0.0, stay, 0.0, 0.0],
            [0.0, 0.0, stay, 0.0],
            [e, e, e, 1.0],
        ],
    }
}

/// Reinforcement toward `verified`. `gamma` in `[0, 1]`.
pub fn verify_channel(gamma: f64) -> Channel {
    let g = gamma.clamp(0.0, 1.0);
    let stay = 1.0 - g;
    Channel {
        m: [
            [1.0, g, g, g],
            [0.0, stay, 0.0, 0.0],
            [0.0, 0.0, stay, 0.0],
            [0.0, 0.0, 0.0, stay],
        ],
    }
}

fn is_quarantine_absorbed(input: TrustVector) -> bool {
    input.p[QUARANTINED] >= 1.0 - 1e-9
}

pub fn apply_aging(input: TrustVector, lambda: f64) -> TrustVector {
    if is_quarantine_absorbed(input) {
        return input;
    }
    aging_channel(lambda).apply(input)
}

pub fn apply_taint(input: TrustVector, eta: f64) -> TrustVector {
    taint_channel(eta).apply(input)
}

pub fn apply_verify(input: TrustVector, gamma: f64) -> TrustVector {
    if is_quarantine_absorbed(input) {
        return input;
    }
    verify_channel(gamma).apply(input)
}

/// Owner promote is the only operator that may leave the quarantined absorbing state.
pub fn apply_owner_release(input: TrustVector) -> TrustVector {
    let _ = input;
    TrustVector::from_trust_level(crate::types::TrustLevel::Verified)
}

/// Mean fidelity of paired namespace trust distributions.
pub fn namespace_fidelity(before: &[TrustVector], after: &[TrustVector]) -> f64 {
    if before.is_empty() && after.is_empty() {
        return 1.0;
    }
    let left = aggregate(before);
    let right = aggregate(after);
    left.fidelity(right)
}

pub fn aggregate(vectors: &[TrustVector]) -> TrustVector {
    if vectors.is_empty() {
        return TrustVector::new(0.0, 0.0, 0.0, 1.0);
    }
    let mut acc = [0.0; TRUST_DIM];
    for vector in vectors {
        for (slot, value) in acc.iter_mut().zip(vector.p.iter()) {
            *slot += *value;
        }
    }
    TrustVector::new(acc[0], acc[1], acc[2], acc[3])
}

pub fn consolidation_gate(
    before: &[TrustVector],
    after: &[TrustVector],
    pinned_altered: bool,
    threshold: f64,
) -> (bool, f64) {
    let fidelity = namespace_fidelity(before, after);
    let distance = aggregate(before).distance(aggregate(after));
    debug_assert!(fuchs_van_de_graaf_holds(fidelity, distance) || before.is_empty());
    let ok = !pinned_altered && fidelity + 1e-12 >= threshold;
    (ok, fidelity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_are_stochastic_and_preserve_simplex() {
        for channel in [aging_channel(0.3), taint_channel(0.8), verify_channel(0.6)] {
            assert!(channel.is_stochastic());
            let out = channel.apply(TrustVector::from_trust_level(
                crate::types::TrustLevel::Verified,
            ));
            assert!(out.is_simplex());
        }
    }

    #[test]
    fn aging_moves_mass_toward_stale() {
        let start = TrustVector::from_trust_level(crate::types::TrustLevel::Verified);
        let aged = apply_aging(start, 0.4);
        assert!(aged.p[STALE] > start.p[STALE]);
        assert!(aged.p[VERIFIED] < start.p[VERIFIED]);
        assert!(aged.is_simplex());
    }

    #[test]
    fn taint_resets_toward_quarantined() {
        let start = TrustVector::from_trust_level(crate::types::TrustLevel::AgentDraft);
        let tainted = apply_taint(start, 1.0);
        assert!((tainted.p[QUARANTINED] - 1.0).abs() < 1e-12);
    }

    #[test]
    fn verify_reinforces_verified() {
        let start = TrustVector::from_trust_level(crate::types::TrustLevel::AgentDraft);
        let verified = apply_verify(start, 1.0);
        assert!((verified.p[VERIFIED] - 1.0).abs() < 1e-12);
    }

    #[test]
    fn quarantined_is_absorbing_until_owner_release() {
        let start = TrustVector::from_trust_level(crate::types::TrustLevel::Quarantined);
        let aged = apply_aging(start, 0.9);
        let verified = apply_verify(start, 1.0);
        assert!((aged.p[QUARANTINED] - 1.0).abs() < 1e-12);
        assert!((verified.p[QUARANTINED] - 1.0).abs() < 1e-12);
        let released = apply_owner_release(start);
        assert!((released.p[VERIFIED] - 1.0).abs() < 1e-12);
    }

    #[test]
    fn aging_is_monotone_in_stale_mass() {
        let start = TrustVector::from_trust_level(crate::types::TrustLevel::Verified);
        let a = apply_aging(start, 0.2);
        let b = apply_aging(start, 0.5);
        assert!(b.p[STALE] + 1e-12 >= a.p[STALE]);
    }

    #[test]
    fn consolidation_gate_rolls_back_on_low_fidelity_or_pinned() {
        let before = [TrustVector::from_trust_level(
            crate::types::TrustLevel::Verified,
        )];
        let after_ok = [TrustVector::from_trust_level(
            crate::types::TrustLevel::Verified,
        )];
        let after_bad = [TrustVector::from_trust_level(
            crate::types::TrustLevel::Quarantined,
        )];
        let (ok, fidelity) = consolidation_gate(&before, &after_ok, false, 0.90);
        assert!(ok);
        assert!(fidelity > 0.99);
        let (ok, _) = consolidation_gate(&before, &after_bad, false, 0.90);
        assert!(!ok);
        let (ok, _) = consolidation_gate(&before, &after_ok, true, 0.90);
        assert!(!ok);
    }
}
