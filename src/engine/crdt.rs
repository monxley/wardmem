use crate::types::{Authority, BeliefState};

#[derive(Debug, Clone)]
pub struct AuthorityWrite {
    pub id: String,
    pub value: String,
    pub authority: Authority,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeliefDecision {
    Accept,
    Revise { superseded: Vec<String> },
    KeepExisting,
    Conflict { peers: Vec<String> },
}

pub fn belief_key(namespace: &str, entity: &str, attribute: &str) -> String {
    format!("{namespace}\u{1f}{entity}\u{1f}{attribute}")
}

/// AGM-style revision over an MV-CRDT register.
///
/// Higher authority revises lower authority. Equal authority with a disagreeing
/// value stores both sides and returns `Conflict`. Lower authority never
/// overwrites a higher-authority winner.
pub fn resolve_belief(existing: &[AuthorityWrite], incoming: &AuthorityWrite) -> BeliefDecision {
    let live: Vec<&AuthorityWrite> = existing.iter().collect();
    if live.is_empty() {
        return BeliefDecision::Accept;
    }
    let max_auth = live
        .iter()
        .map(|item| item.authority)
        .max()
        .unwrap_or(Authority::SingleAgent);
    if incoming.authority > max_auth {
        return BeliefDecision::Revise {
            superseded: live.iter().map(|item| item.id.clone()).collect(),
        };
    }
    if incoming.authority < max_auth {
        return BeliefDecision::KeepExisting;
    }
    let same_value = live.iter().all(|item| item.value == incoming.value);
    if same_value {
        return BeliefDecision::Accept;
    }
    let mut peers: Vec<String> = live
        .iter()
        .filter(|item| item.authority == incoming.authority && item.value != incoming.value)
        .map(|item| item.id.clone())
        .collect();
    if peers.is_empty() {
        BeliefDecision::Accept
    } else {
        peers.push(incoming.id.clone());
        peers.sort();
        peers.dedup();
        BeliefDecision::Conflict { peers }
    }
}

pub fn belief_state_for(decision: &BeliefDecision) -> BeliefState {
    match decision {
        BeliefDecision::Conflict { .. } => BeliefState::Conflict,
        BeliefDecision::Accept | BeliefDecision::Revise { .. } | BeliefDecision::KeepExisting => {
            BeliefState::Active
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(id: &str, value: &str, authority: Authority) -> AuthorityWrite {
        AuthorityWrite {
            id: id.to_string(),
            value: value.to_string(),
            authority,
        }
    }

    #[test]
    fn higher_authority_revises() {
        let existing = vec![write("a", "blue", Authority::SingleAgent)];
        let incoming = write("b", "green", Authority::UserVerified);
        assert_eq!(
            resolve_belief(&existing, &incoming),
            BeliefDecision::Revise {
                superseded: vec!["a".to_string()]
            }
        );
    }

    #[test]
    fn equal_authority_disagreement_is_conflict() {
        let existing = vec![write("a", "blue", Authority::SingleAgent)];
        let incoming = write("b", "green", Authority::SingleAgent);
        match resolve_belief(&existing, &incoming) {
            BeliefDecision::Conflict { peers } => {
                assert!(peers.contains(&"a".to_string()));
                assert!(peers.contains(&"b".to_string()));
            }
            other => panic!("expected conflict, got {other:?}"),
        }
    }

    #[test]
    fn lower_authority_does_not_overwrite() {
        let existing = vec![write("a", "blue", Authority::UserVerified)];
        let incoming = write("b", "green", Authority::SingleAgent);
        assert_eq!(
            resolve_belief(&existing, &incoming),
            BeliefDecision::KeepExisting
        );
    }

    #[test]
    fn lattice_order_matches_spec() {
        assert!(Authority::UserVerified > Authority::SignedExternal);
        assert!(Authority::SignedExternal > Authority::MultiAgentQuorum);
        assert!(Authority::MultiAgentQuorum > Authority::SingleAgent);
    }
}
