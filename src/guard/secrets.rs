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
        // Digit isolation is enforced in `phone_match_isolated`: the `regex` crate
        // has no look-around, and a leading `\b` would miss `+7…` numbers.
        pattern: r"(?:\+\d{1,3}[\s\-]?)?(?:\(?\d{3}\)?[\s\-]?)\d{3}[\s\-]?\d{2}[\s\-]?\d{2}\b|\+\d{10,15}\b|\b[78]\d{10}\b",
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
            if meta.rule_id == "WM-PII-PHONE"
                && !phone_match_isolated(text, found.start(), found.end())
            {
                continue;
            }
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
    for (meta, regex) in compiled() {
        if meta.rule_id == "WM-PII-PHONE" {
            redacted = redact_phones(&redacted, regex);
        } else {
            redacted = regex.replace_all(&redacted, "[REDACTED]").into_owned();
        }
    }
    redacted
}

/// Reject matches that sit inside a longer digit run, such as X status IDs.
fn phone_match_isolated(text: &str, start: usize, end: usize) -> bool {
    let preceded_by_digit = text[..start]
        .chars()
        .next_back()
        .is_some_and(|ch| ch.is_ascii_digit());
    let followed_by_digit = text[end..]
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_digit());
    !preceded_by_digit && !followed_by_digit
}

fn redact_phones(text: &str, regex: &Regex) -> String {
    let mut out = String::new();
    let mut last = 0;
    for found in regex.find_iter(text) {
        if !phone_match_isolated(text, found.start(), found.end()) {
            continue;
        }
        out.push_str(&text[last..found.start()]);
        out.push_str("[REDACTED]");
        last = found.end();
    }
    out.push_str(&text[last..]);
    out
}

#[cfg(test)]
mod tests {
    use super::find_secrets;
    use crate::guard::scan_text;
    use crate::guard::GuardMode;

    fn phone_hits(text: &str) -> Vec<String> {
        find_secrets(text)
            .into_iter()
            .filter(|finding| finding.rule_id == "WM-PII-PHONE")
            .map(|finding| finding.rule_id)
            .collect()
    }

    #[test]
    fn x_status_urls_and_long_ids_are_not_phones() {
        let allowed = [
            "https://x.com/DavydBorisovA/status/2120600378601254955",
            "2120600378601254955",
            "status/2120600378601254955",
        ];
        for sample in allowed {
            assert!(
                phone_hits(sample).is_empty(),
                "WM-PII-PHONE false positive on `{sample}`"
            );
            let report = scan_text(sample, GuardMode::Reject);
            assert!(
                !report
                    .secret_rule_ids()
                    .iter()
                    .any(|id| id == "WM-PII-PHONE"),
                "scan_text flagged `{sample}`: {:?}",
                report.secret_rule_ids()
            );
        }
    }

    #[test]
    fn real_russian_and_international_phones_are_detected() {
        let phones = [
            "+7 999 123-45-67",
            "8 (999) 123-45-67",
            "+1-555-123-4567",
            "79991234567",
            "+1 415-555-2671",
            "89991234567",
            "+79991234567",
        ];
        for sample in phones {
            assert!(
                !phone_hits(sample).is_empty(),
                "WM-PII-PHONE missed `{sample}`"
            );
        }
    }
}
