use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;

use super::Finding;

struct SecretRule {
    rule_id: &'static str,
    category: &'static str,
    pattern: &'static str,
    dotall: bool,
}

const RULES: &[SecretRule] = &[
    SecretRule {
        rule_id: "WM-SEC-PEM",
        category: "secret",
        pattern: r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
        dotall: true,
    },
    SecretRule {
        rule_id: "WM-SEC-AKIA",
        category: "secret",
        pattern: r"\bAKIA[0-9A-Z]{16}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-ASIA",
        category: "secret",
        pattern: r"\bASIA[0-9A-Z]{16}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-GHP",
        category: "secret",
        pattern: r"\bghp_[A-Za-z0-9]{20,}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-GH_PAT",
        category: "secret",
        pattern: r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-SLACK",
        category: "secret",
        pattern: r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-SK",
        category: "secret",
        pattern: r"\bsk-[A-Za-z0-9]{20,}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-AIZA",
        category: "secret",
        pattern: r"\bAIza[0-9A-Za-z\-_]{20,}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-ASSIGN",
        category: "secret",
        pattern: r#"(?i)\b(api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['"]?[^\s'"]{8,}"#,
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-SEC-BEARER",
        category: "secret",
        pattern: r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-PII-EMAIL",
        category: "pii",
        pattern: r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-PII-PHONE",
        category: "pii",
        pattern: r"(?:\+\d{1,3}[\s\-]?)?(?:\(?\d{3}\)?[\s\-]?)\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b|\+\d{10,15}\b",
        dotall: false,
    },
    SecretRule {
        rule_id: "WM-PII-IPV4",
        category: "pii",
        pattern: r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        dotall: false,
    },
];

#[derive(Clone, Copy)]
struct SecretRuleMeta {
    rule_id: &'static str,
    category: &'static str,
}

fn compiled() -> &'static [(SecretRuleMeta, Regex)] {
    static COMPILED: OnceLock<Vec<(SecretRuleMeta, Regex)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        RULES
            .iter()
            .map(|rule| {
                let regex = RegexBuilder::new(rule.pattern)
                    .dot_matches_new_line(rule.dotall)
                    .build()
                    .expect("secret regex");
                (
                    SecretRuleMeta {
                        rule_id: rule.rule_id,
                        category: rule.category,
                    },
                    regex,
                )
            })
            .collect()
    })
}

pub fn find_secrets(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (meta, regex) in compiled() {
        for found in regex.find_iter(text) {
            findings.push(Finding {
                rule_id: meta.rule_id.to_string(),
                category: meta.category.to_string(),
                offset: Some(found.start()),
            });
        }
    }
    findings
}

pub fn redact_secrets(text: &str) -> String {
    let mut redacted = text.to_string();
    for (_, regex) in compiled() {
        redacted = regex.replace_all(&redacted, "[REDACTED]").into_owned();
    }
    redacted
}
