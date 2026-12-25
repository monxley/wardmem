use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetractReport {
    pub root: String,
    pub retracted: Vec<String>,
    pub quarantined: Vec<String>,
}

/// Transitive closure of facts that list any reached id in `derived_from`.
pub fn derived_closure(root: &str, derived_from: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    for (id, parents) in derived_from {
        for parent in parents {
            children
                .entry(parent.as_str())
                .or_default()
                .push(id.as_str());
        }
    }
    let mut seen = HashSet::new();
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root.to_string());
    seen.insert(root.to_string());
    while let Some(current) = queue.pop_front() {
        order.push(current.clone());
        if let Some(next) = children.get(current.as_str()) {
            for child in next {
                if seen.insert((*child).to_string()) {
                    queue.push_back((*child).to_string());
                }
            }
        }
    }
    order
}

pub fn is_untrusted_source(source_kind: &str, taint: bool) -> bool {
    taint
        || matches!(
            source_kind,
            "web" | "email" | "external_agent" | "prompt" | "untrusted"
        )
}

/// Untrusted taint applies the reset channel toward `quarantined`.
pub fn apply_untrusted_taint(
    trust: crate::engine::trust::TrustVector,
    source_kind: &str,
    taint: bool,
) -> crate::engine::trust::TrustVector {
    if is_untrusted_source(source_kind, taint) {
        crate::engine::trust::apply_taint(trust, 1.0)
    } else {
        trust
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closure_walks_derived_from_descendants() {
        let mut graph = HashMap::new();
        graph.insert("b".to_string(), vec!["a".to_string()]);
        graph.insert("c".to_string(), vec!["b".to_string()]);
        graph.insert("d".to_string(), vec!["x".to_string()]);
        let closed = derived_closure("a", &graph);
        assert_eq!(closed, vec!["a", "b", "c"]);
    }
}
