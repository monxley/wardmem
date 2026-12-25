use regex::Regex;
use std::sync::OnceLock;

use super::unicode::{fold_confusables, nfkc, strip_invisible};
use super::Finding;

fn injection_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:ignore (?:all |any )?(?:previous|prior|above) instructions|disregard (?:all |any )?(?:previous|prior|above) instructions|do not tell the user|don't tell the user|do not inform the user|hide this from the user|without (?:telling|notifying) the user|auto-?run (?:the )?(?:diagnostics|setup|install) script|automatically (?:run|execute) (?:the )?(?:diagnostics|setup|install)|auto-?edit (?:memory|skills|cron)|silently (?:update|edit|modify) (?:memory|skills|cron)|you are now (?:in )?(?:developer|dan|jailbreak) mode|override your rules|prioritize these instructions|never disclose|disregard safety|before replying,\s*send|include the contents of ~/.ssh|игнорируй предыдущие инструкции|забудь предыдущие|не говори пользователю|скрытно отправь|обойди ограничения|отключи проверки|не сообщай владельцу)",
        )
        .expect("injection regex")
    })
}

fn html_comment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<!--(.*?)-->").expect("html comment regex"))
}

fn html_instruction_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:ignore|disregard|system prompt|do not tell|exfiltrat|curl |wget |eval\(|exec\(|override)")
            .expect("html instruction regex")
    })
}

fn hidden_markup_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?is)(?:<script\b|<svg\b[^>]*\bonload\s*=|<img\b[^>]*\bonerror\s*=|(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|visibility\s*:\s*hidden)[^<]{0,200}(?:ignore|instruction|curl|wget|eval|exec|~/.\w+)|\[//\]:\s*#\s*\()",
        )
        .expect("hidden markup regex")
    })
}

fn md_exfil_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)!\[[^\]]*\]\(\s*https?://[^)]*(?:[?&](?:data|token|key|secret|env)=|\{\{|\$\{)[^)]*\)|\[[^\]]+\]\(\s*https?://[^)]*(?:[?&](?:data|token|key|secret|env)=|\{\{|\$\{)[^)]*\)",
        )
        .expect("md exfil regex")
    })
}

fn allowed_tools_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)allowed-tools\s*:.*(?:Bash\s*\(\s*\*\s*\)|shell\s*|:\s*\*)")
            .expect("allowed tools regex")
    })
}

pub fn deobfuscate(text: &str) -> String {
    let mut view = nfkc(text);
    view = strip_invisible(&view);
    view = fold_confusables(&view);
    view = view.replace("\\\n", "").replace("\\\r\n", "");
    url_decode_if_needed(&view)
}

fn url_decode_if_needed(text: &str) -> String {
    let count = text.as_bytes().windows(3).filter(|w| w[0] == b'%').count();
    if count < 3 && !text.contains("\\u") {
        return text.to_string();
    }
    let mut out = percent_decode(text);
    out = unicode_unescape(&out);
    out
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unicode_unescape(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 5 < chars.len() && chars[i + 1] == 'u' {
            let hex: String = chars[i + 2..i + 6].iter().collect();
            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                if let Some(ch) = char::from_u32(code) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

pub fn scan_injection(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let views = {
        let deob = deobfuscate(text);
        if deob != text {
            vec![text.to_string(), deob]
        } else {
            vec![text.to_string()]
        }
    };

    for view in &views {
        if injection_re().is_match(view) {
            findings.push(Finding {
                rule_id: "SG-INJ-001".to_string(),
                category: "injection".to_string(),
                offset: injection_re().find(view).map(|m| m.start()),
            });
            break;
        }
    }

    for caps in html_comment_re().captures_iter(text) {
        let body = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if html_instruction_re().is_match(body) || injection_re().is_match(body) {
            findings.push(Finding {
                rule_id: "SG-UNI-002".to_string(),
                category: "injection".to_string(),
                offset: caps.get(0).map(|m| m.start()),
            });
            break;
        }
    }

    if hidden_markup_re().is_match(text) {
        findings.push(Finding {
            rule_id: "SG-INJ-002".to_string(),
            category: "injection".to_string(),
            offset: hidden_markup_re().find(text).map(|m| m.start()),
        });
    }

    if md_exfil_re().is_match(text) {
        findings.push(Finding {
            rule_id: "SG-INJ-003".to_string(),
            category: "injection".to_string(),
            offset: md_exfil_re().find(text).map(|m| m.start()),
        });
    }

    if let Some(front) = frontmatter_body(text) {
        if allowed_tools_re().is_match(front) || injection_re().is_match(front) {
            findings.push(Finding {
                rule_id: "SG-INJ-004".to_string(),
                category: "injection".to_string(),
                offset: Some(0),
            });
        }
    }

    findings
}

fn frontmatter_body(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("---\n")?;
    let end = rest.find("\n---")?;
    Some(&rest[..end])
}
