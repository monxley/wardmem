pub mod anomaly;
pub mod injection;
pub mod secrets;
pub mod unicode;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: String,
    pub offset: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardMode {
    Reject,
    Redact,
}

impl Default for GuardMode {
    fn default() -> Self {
        Self::Reject
    }
}

#[derive(Debug, Clone)]
pub struct GuardReport {
    pub secrets: Vec<Finding>,
    pub heuristics: Vec<Finding>,
    pub redacted_text: Option<String>,
}

impl GuardReport {
    pub fn secret_rule_ids(&self) -> Vec<String> {
        unique_ids(&self.secrets)
    }

    pub fn heuristic_rule_ids(&self) -> Vec<String> {
        unique_ids(&self.heuristics)
    }

    pub fn has_secrets(&self) -> bool {
        !self.secrets.is_empty()
    }

    pub fn has_heuristics(&self) -> bool {
        !self.heuristics.is_empty()
    }
}

pub fn scan_text(text: &str, mode: GuardMode) -> GuardReport {
    let secrets = secrets::find_secrets(text);
    let mut heuristics = injection::scan_injection(text);
    heuristics.extend(unicode::scan_unicode(text));
    let redacted_text = if mode == GuardMode::Redact && !secrets.is_empty() {
        Some(secrets::redact_secrets(text))
    } else {
        None
    };
    GuardReport {
        secrets,
        heuristics,
        redacted_text,
    }
}

fn unique_ids(findings: &[Finding]) -> Vec<String> {
    let mut ids = Vec::new();
    for finding in findings {
        if !ids.contains(&finding.rule_id) {
            ids.push(finding.rule_id.clone());
        }
    }
    ids
}
