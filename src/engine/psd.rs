//! Optional 32×32 real symmetric PSD snapshot for namespace drift.
//!
//! Compiled only with `--features psd-drift`. Default builds stay unchanged.
//! Eigenvalues come from a cyclic Jacobi sweep; no BLAS crate is used.

pub const PSD_DIM: usize = 32;

#[derive(Debug, Clone)]
pub struct DensitySnapshot {
    pub rho: [[f64; PSD_DIM]; PSD_DIM],
}

impl DensitySnapshot {
    pub fn from_histogram(bins: &[f64]) -> Self {
        let mut hist = [0.0; PSD_DIM];
        let mut total = 0.0;
        for (idx, value) in bins.iter().take(PSD_DIM).enumerate() {
            hist[idx] = value.max(0.0);
            total += hist[idx];
        }
        if total <= 0.0 {
            hist[0] = 1.0;
            total = 1.0;
        }
        for value in &mut hist {
            *value /= total;
        }
        // Mixed state diag(p): eigenvalues are the histogram masses, so a
        // non-degenerate distribution has non-zero von Neumann entropy.
        let mut rho = [[0.0; PSD_DIM]; PSD_DIM];
        for i in 0..PSD_DIM {
            rho[i][i] = hist[i];
        }
        Self { rho }
    }

    pub fn trace(&self) -> f64 {
        (0..PSD_DIM).map(|i| self.rho[i][i]).sum()
    }

    pub fn eigenvalues(&self) -> [f64; PSD_DIM] {
        jacobi_eigenvalues(self.rho)
    }

    pub fn von_neumann_entropy(&self) -> f64 {
        let mut entropy = 0.0;
        for lambda in self.eigenvalues() {
            if lambda > 1e-15 {
                entropy -= lambda * lambda.ln();
            }
        }
        entropy
    }

    pub fn is_psd(&self) -> bool {
        self.eigenvalues().iter().all(|lambda| *lambda >= -1e-8)
    }
}

pub fn trace_distance(left: &DensitySnapshot, right: &DensitySnapshot) -> f64 {
    let mut diff = [[0.0; PSD_DIM]; PSD_DIM];
    for (i, row) in diff.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = left.rho[i][j] - right.rho[i][j];
        }
    }
    let values = jacobi_eigenvalues(diff);
    0.5 * values.iter().map(|lambda| lambda.abs()).sum::<f64>()
}

fn jacobi_eigenvalues(mut a: [[f64; PSD_DIM]; PSD_DIM]) -> [f64; PSD_DIM] {
    const MAX_SWEEPS: usize = 64;
    for _ in 0..MAX_SWEEPS {
        let mut max = 0.0;
        for p in 0..PSD_DIM {
            for q in (p + 1)..PSD_DIM {
                let apq = a[p][q];
                let value = apq.abs();
                if value > max {
                    max = value;
                }
                if value < 1e-15 {
                    continue;
                }
                jacobi_rotate(&mut a, p, q);
            }
        }
        if max < 1e-14 {
            break;
        }
    }
    let mut values = [0.0; PSD_DIM];
    for (i, slot) in values.iter_mut().enumerate() {
        *slot = a[i][i];
    }
    values
}

fn jacobi_rotate(a: &mut [[f64; PSD_DIM]; PSD_DIM], p: usize, q: usize) {
    let app = a[p][p];
    let aqq = a[q][q];
    let apq = a[p][q];
    if apq.abs() < 1e-18 {
        return;
    }
    let tau = (aqq - app) / (2.0 * apq);
    let t = if tau >= 0.0 {
        1.0 / (tau + (1.0 + tau * tau).sqrt())
    } else {
        -1.0 / (-tau + (1.0 + tau * tau).sqrt())
    };
    let c = 1.0 / (1.0 + t * t).sqrt();
    let s = t * c;
    a[p][p] = app - t * apq;
    a[q][q] = aqq + t * apq;
    a[p][q] = 0.0;
    a[q][p] = 0.0;
    for k in 0..PSD_DIM {
        if k == p || k == q {
            continue;
        }
        let akp = a[k][p];
        let akq = a[k][q];
        a[k][p] = c * akp - s * akq;
        a[p][k] = a[k][p];
        a[k][q] = s * akp + c * akq;
        a[q][k] = a[k][q];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_psd_with_unit_trace() {
        let snap = DensitySnapshot::from_histogram(&[1.0, 2.0, 3.0, 4.0]);
        assert!((snap.trace() - 1.0).abs() < 1e-9);
        assert!(snap.is_psd());
        assert!(snap.von_neumann_entropy() >= -1e-12);
    }

    #[test]
    fn identical_snapshots_have_zero_trace_distance() {
        let a = DensitySnapshot::from_histogram(&[4.0, 1.0, 1.0]);
        let b = DensitySnapshot::from_histogram(&[4.0, 1.0, 1.0]);
        assert!(trace_distance(&a, &b) < 1e-9);
    }

    #[test]
    fn disjoint_snapshots_are_far() {
        let mut left = [0.0; PSD_DIM];
        let mut right = [0.0; PSD_DIM];
        left[0] = 1.0;
        right[1] = 1.0;
        let a = DensitySnapshot::from_histogram(&left);
        let b = DensitySnapshot::from_histogram(&right);
        assert!(trace_distance(&a, &b) > 0.9);
    }

    #[test]
    fn uniform_and_mixed_histograms_have_nonzero_von_neumann_entropy() {
        let uniform = DensitySnapshot::from_histogram(&[1.0; PSD_DIM]);
        let entropy = uniform.von_neumann_entropy();
        assert!(
            entropy > 1.0,
            "uniform mixed state must have substantial entropy, got {entropy}"
        );
        let mixed = DensitySnapshot::from_histogram(&[8.0, 4.0, 2.0, 1.0, 1.0]);
        assert!(
            mixed.von_neumann_entropy() > 0.5,
            "mixed histogram entropy must be non-zero, got {}",
            mixed.von_neumann_entropy()
        );
        let pure = DensitySnapshot::from_histogram(&[1.0]);
        assert!(pure.von_neumann_entropy() < 1e-9);
    }

    #[test]
    fn jacobi_detects_drift_between_distinct_mixed_states() {
        let a = DensitySnapshot::from_histogram(&[10.0, 1.0, 1.0, 1.0]);
        let b = DensitySnapshot::from_histogram(&[1.0, 1.0, 1.0, 10.0]);
        assert!(trace_distance(&a, &b) > 0.2);
        assert!(a.von_neumann_entropy() > 0.0);
        assert!(b.von_neumann_entropy() > 0.0);
    }
}
