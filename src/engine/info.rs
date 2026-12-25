//! Classical information metrics over sparse categorical distributions.
//!
//! Every distribution is normalized so that \(\sum_i p_i = 1\). Distances are
//! the Bhattacharyya fidelity \(F(p,q)=\sum_i\sqrt{p_i q_i}\) and the L1 trace
//! distance \(T(p,q)=\frac12\sum_i|p_i-q_i|\). Both are checked against the
//! Fuchs–van de Graaf bounds \(1-F\le T\le\sqrt{1-F^2}\).

use std::collections::BTreeMap;

use super::vector::tokenize;

const EPS: f64 = 1e-12;

/// Sparse probability distribution over string keys. Always stored normalized.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SparseDist {
    mass: BTreeMap<String, f64>,
}

impl SparseDist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_counts(counts: &BTreeMap<String, f64>) -> Self {
        let mut dist = Self {
            mass: counts
                .iter()
                .filter(|(_, value)| **value > 0.0)
                .map(|(key, value)| (key.clone(), *value))
                .collect(),
        };
        dist.normalize();
        dist
    }

    pub fn add(&mut self, key: impl Into<String>, weight: f64) {
        if weight <= 0.0 {
            return;
        }
        *self.mass.entry(key.into()).or_insert(0.0) += weight;
    }

    pub fn mass_set(&mut self, key: &str, weight: f64) {
        if weight <= 0.0 {
            self.mass.remove(key);
            return;
        }
        self.mass.insert(key.to_string(), weight);
    }

    pub fn normalize(&mut self) {
        let total: f64 = self.mass.values().sum();
        if total <= EPS {
            self.mass.clear();
            return;
        }
        for value in self.mass.values_mut() {
            *value /= total;
        }
        self.mass.retain(|_, value| *value > EPS);
    }

    pub fn get(&self, key: &str) -> f64 {
        self.mass.get(key).copied().unwrap_or(0.0)
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.mass.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.mass.is_empty()
    }

    pub fn sum(&self) -> f64 {
        self.mass.values().sum()
    }

    pub fn entropy(&self) -> f64 {
        let mut h = 0.0;
        for value in self.mass.values() {
            if *value > EPS {
                h -= value * value.ln();
            }
        }
        h
    }
}

/// Term / tag / entity distribution for a note. Length-invariant after normalize.
pub fn note_distribution(
    title: &str,
    body: &str,
    tags: &[String],
    entity: Option<&str>,
) -> SparseDist {
    let mut dist = SparseDist::new();
    for token in tokenize(&format!("{title} {body}")) {
        dist.add(format!("t:{token}"), 1.0);
    }
    // Binary presence keeps the distribution length-invariant.
    let keys: Vec<String> = dist.keys().cloned().collect();
    for key in keys {
        dist.mass_set(&key, 1.0);
    }
    for tag in tags {
        let folded = tag.trim().to_lowercase();
        if !folded.is_empty() {
            dist.mass_set(&format!("g:{folded}"), 2.0);
        }
    }
    if let Some(entity) = entity {
        let folded = entity.trim().to_lowercase();
        if !folded.is_empty() {
            dist.mass_set(&format!("e:{folded}"), 3.0);
        }
    }
    dist.normalize();
    dist
}

/// Bhattacharyya fidelity \(F(p,q)=\sum_i\sqrt{p_i q_i}\).
pub fn bhattacharyya_fidelity(left: &SparseDist, right: &SparseDist) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 1.0;
    }
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let mut fidelity = 0.0;
    for key in left.keys() {
        let p = left.get(key);
        let q = right.get(key);
        if p > 0.0 && q > 0.0 {
            fidelity += (p * q).sqrt();
        }
    }
    fidelity.clamp(0.0, 1.0)
}

/// L1 trace distance \(T(p,q)=\frac12\sum_i|p_i-q_i|\).
pub fn trace_distance(left: &SparseDist, right: &SparseDist) -> f64 {
    if left.is_empty() && right.is_empty() {
        return 0.0;
    }
    let mut keys: Vec<&String> = left.keys().chain(right.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut acc = 0.0;
    for key in keys {
        acc += (left.get(key) - right.get(key)).abs();
    }
    (0.5 * acc).clamp(0.0, 1.0)
}

/// Fuchs–van de Graaf: \(1-F \le T \le \sqrt{1-F^2}\).
pub fn fuchs_van_de_graaf_holds(fidelity: f64, distance: f64) -> bool {
    let f = fidelity.clamp(0.0, 1.0);
    let t = distance.clamp(0.0, 1.0);
    let lower = 1.0 - f;
    let upper = (1.0 - f * f).max(0.0).sqrt();
    t + 1e-9 >= lower && t <= upper + 1e-9
}

pub fn metrics_pair(left: &SparseDist, right: &SparseDist) -> (f64, f64) {
    let fidelity = bhattacharyya_fidelity(left, right);
    let distance = trace_distance(left, right);
    (fidelity, distance)
}

/// Total variation distance between two empirical histograms of equal support.
pub fn total_variation(left: &[f64], right: &[f64]) -> f64 {
    let n = left.len().max(right.len());
    if n == 0 {
        return 0.0;
    }
    let mut a = vec![0.0; n];
    let mut b = vec![0.0; n];
    for (idx, value) in left.iter().enumerate() {
        a[idx] = *value;
    }
    for (idx, value) in right.iter().enumerate() {
        b[idx] = *value;
    }
    let sa: f64 = a.iter().sum();
    let sb: f64 = b.iter().sum();
    if sa <= EPS && sb <= EPS {
        return 0.0;
    }
    if sa > EPS {
        for value in &mut a {
            *value /= sa;
        }
    }
    if sb > EPS {
        for value in &mut b {
            *value /= sb;
        }
    }
    0.5 * a
        .iter()
        .zip(b.iter())
        .map(|(x, y)| (x - y).abs())
        .sum::<f64>()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dist(pairs: &[(&str, f64)]) -> SparseDist {
        let mut counts = BTreeMap::new();
        for (key, value) in pairs {
            counts.insert((*key).to_string(), *value);
        }
        SparseDist::from_counts(&counts)
    }

    #[test]
    fn distributions_are_normalized() {
        let p = dist(&[("a", 2.0), ("b", 2.0)]);
        assert!((p.sum() - 1.0).abs() < 1e-12);
        assert!((p.get("a") - 0.5).abs() < 1e-12);
    }

    #[test]
    fn identical_distributions_have_unit_fidelity() {
        let p = dist(&[("vault", 3.0), ("memory", 1.0)]);
        let (f, t) = metrics_pair(&p, &p);
        assert!((f - 1.0).abs() < 1e-12);
        assert!(t.abs() < 1e-12);
        assert!(fuchs_van_de_graaf_holds(f, t));
    }

    #[test]
    fn disjoint_distributions_have_unit_trace_distance() {
        let p = dist(&[("alpha", 1.0)]);
        let q = dist(&[("beta", 1.0)]);
        let (f, t) = metrics_pair(&p, &q);
        assert!(f.abs() < 1e-12);
        assert!((t - 1.0).abs() < 1e-12);
        assert!(fuchs_van_de_graaf_holds(f, t));
    }

    #[test]
    fn fuchs_van_de_graaf_holds_on_overlap() {
        let p = dist(&[("a", 0.7), ("b", 0.3)]);
        let q = dist(&[("a", 0.4), ("c", 0.6)]);
        let (f, t) = metrics_pair(&p, &q);
        assert!(fuchs_van_de_graaf_holds(f, t), "F={f} T={t}");
        assert!(t + 1e-12 >= 1.0 - f);
        assert!(t <= (1.0 - f * f).sqrt() + 1e-12);
    }

    #[test]
    fn note_distribution_is_length_invariant() {
        let short = note_distribution("Standup", "vault memory notes", &[], None);
        let long = note_distribution(
            "Standup",
            "vault memory notes vault memory notes vault memory notes",
            &[],
            None,
        );
        let (f, t) = metrics_pair(&short, &long);
        assert!(f > 0.99, "F={f}");
        assert!(t < 0.02, "T={t}");
        assert!(fuchs_van_de_graaf_holds(f, t));
    }
}
