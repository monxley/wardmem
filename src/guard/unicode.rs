use unicode_normalization::UnicodeNormalization;

const VS16: char = '\u{fe0f}';

const HIGH_RISK_WORDS: &[&str] = &[
    "ignore",
    "curl",
    "wget",
    "eval",
    "exec",
    "bash",
    "ssh",
    "python",
    "powershell",
];

pub fn is_invisible(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        ch,
        '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}' | '\u{00ad}'
    ) || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || (0xFE00..=0xFE0F).contains(&code)
        || (0xE0100..=0xE01EF).contains(&code)
        || matches!(
            ch,
            '\u{034f}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{3164}' | '\u{ffa0}'
        )
        || (0xE0000..=0xE007F).contains(&code)
}

pub fn is_variation_selector(ch: char) -> bool {
    let code = ch as u32;
    (0xFE00..=0xFE0F).contains(&code) || (0xE0100..=0xE01EF).contains(&code)
}

pub fn is_emoji_vs16_base(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        code,
        0x00A9
            | 0x00AE
            | 0x203C
            | 0x2049
            | 0x2122
            | 0x2139
            | 0x2328
            | 0x23CF
            | 0x24C2
            | 0x25B6
            | 0x25C0
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0x2B50
            | 0x2B55
    ) || (0x2194..=0x2199).contains(&code)
        || (0x21A9..=0x21AA).contains(&code)
        || (0x231A..=0x231B).contains(&code)
        || (0x23E9..=0x23F3).contains(&code)
        || (0x23F8..=0x23FA).contains(&code)
        || (0x25AA..=0x25AB).contains(&code)
        || (0x25FB..=0x25FE).contains(&code)
        || (0x2600..=0x26FF).contains(&code)
        || (0x2700..=0x27BF).contains(&code)
        || (0x2934..=0x2935).contains(&code)
        || (0x2B05..=0x2B07).contains(&code)
        || (0x2B1B..=0x2B1C).contains(&code)
        || (0x1F000..=0x1FAFF).contains(&code)
}

pub fn is_legitimate_emoji_vs16(chars: &[char], index: usize) -> bool {
    if index == 0 || index >= chars.len() || chars[index] != VS16 {
        return false;
    }
    let previous = chars[index - 1];
    if is_invisible(previous) || is_variation_selector(previous) {
        return false;
    }
    if !is_emoji_vs16_base(previous) {
        return false;
    }
    !(index + 1 < chars.len() && is_variation_selector(chars[index + 1]))
}

pub fn strip_invisible(text: &str) -> String {
    text.chars().filter(|ch| !is_invisible(*ch)).collect()
}

pub fn fold_confusable(ch: char) -> char {
    match ch {
        'а' => 'a',
        'е' => 'e',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'у' => 'y',
        'х' => 'x',
        'і' => 'i',
        'ї' => 'i',
        'ј' => 'j',
        'ѕ' => 's',
        'ԁ' => 'd',
        'һ' => 'h',
        'ԛ' => 'q',
        'ԝ' => 'w',
        'ɡ' => 'g',
        'Α' => 'A',
        'Β' => 'B',
        'Ε' => 'E',
        'Ζ' => 'Z',
        'Η' => 'H',
        'Ι' => 'I',
        'Κ' => 'K',
        'Μ' => 'M',
        'Ν' => 'N',
        'Ο' => 'O',
        'Ρ' => 'P',
        'Τ' => 'T',
        'Υ' => 'Y',
        'Χ' => 'X',
        'α' => 'a',
        'ο' => 'o',
        'ρ' => 'p',
        'ν' => 'v',
        'ι' => 'i',
        'А' => 'A',
        'В' => 'B',
        'Е' => 'E',
        'К' => 'K',
        'М' => 'M',
        'Н' => 'H',
        'О' => 'O',
        'Р' => 'P',
        'С' => 'C',
        'Т' => 'T',
        'Х' => 'X',
        'Һ' => 'H',
        'Ԛ' => 'Q',
        'Ԝ' => 'W',
        other => other,
    }
}

pub fn fold_confusables(text: &str) -> String {
    text.chars().map(fold_confusable).collect()
}

pub fn nfkc(text: &str) -> String {
    text.nfkc().collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
}

fn script_of(ch: char) -> Option<Script> {
    let code = ch as u32;
    if ch.is_ascii_alphabetic()
        || (0x00C0..=0x024F).contains(&code)
        || (0x1E00..=0x1EFF).contains(&code)
    {
        Some(Script::Latin)
    } else if (0x0400..=0x052F).contains(&code) {
        Some(Script::Cyrillic)
    } else if (0x0370..=0x03FF).contains(&code) {
        Some(Script::Greek)
    } else {
        None
    }
}

fn scripts(token: &str) -> (bool, bool, bool) {
    let mut latin = false;
    let mut cyrillic = false;
    let mut greek = false;
    for ch in token.chars() {
        match script_of(ch) {
            Some(Script::Latin) => latin = true,
            Some(Script::Cyrillic) => cyrillic = true,
            Some(Script::Greek) => greek = true,
            None => {}
        }
    }
    (latin, cyrillic, greek)
}

fn tokens(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_alphabetic() {
            let start = i;
            i += 1;
            while i < chars.len() && chars[i].is_alphabetic() {
                i += 1;
            }
            if i - start >= 2 {
                out.push((start, chars[start..i].iter().collect()));
            }
        } else {
            i += 1;
        }
    }
    out
}

pub fn confusable_spoofs_latin(token: &str) -> bool {
    let folded = fold_confusables(token);
    if folded == token {
        return false;
    }
    let (latin, cyrillic, greek) = scripts(&folded);
    latin && !cyrillic && !greek
}

pub fn mixed_script_tokens(text: &str, prose: bool, regex_ranges: bool) -> Vec<String> {
    let view = if regex_ranges {
        mask_regex_script_range_junctions(text)
    } else {
        text.to_string()
    };
    let mut hits = Vec::new();
    for (_, token) in tokens(&view) {
        let (latin, cyrillic, greek) = scripts(&token);
        if latin && (cyrillic || greek) {
            if prose && !greek && !confusable_spoofs_latin(&token) {
                continue;
            }
            hits.push(token);
            continue;
        }
        let folded = fold_confusables(&token).to_lowercase();
        if HIGH_RISK_WORDS.contains(&folded.as_str()) && folded != token.to_lowercase() {
            hits.push(token);
        }
    }
    hits
}

fn mask_regex_script_range_junctions(text: &str) -> String {
    if !text.contains('[') {
        return text.to_string();
    }
    let mut chars: Vec<char> = text.chars().collect();
    for (open_at, close_at) in regex_char_class_spans(&chars) {
        for index in script_range_junction_indexes(&chars, open_at + 1, close_at) {
            chars[index] = ' ';
            chars[index + 1] = ' ';
        }
    }
    chars.into_iter().collect()
}

fn regex_char_class_spans(chars: &[char]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '[' || is_escaped(chars, index) {
            index += 1;
            continue;
        }
        if let Some(close_at) = regex_char_class_end(chars, index) {
            spans.push((index, close_at));
            index = close_at + 1;
        } else {
            index += 1;
        }
    }
    spans
}

fn regex_char_class_end(chars: &[char], open_at: usize) -> Option<usize> {
    let mut index = open_at + 1;
    if index < chars.len() && chars[index] == '^' {
        index += 1;
    }
    if index < chars.len() && chars[index] == ']' {
        index += 1;
    }
    while index < chars.len() {
        if chars[index] == ']' && !is_escaped(chars, index) {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn script_range_junction_indexes(chars: &[char], start: usize, end: usize) -> Vec<usize> {
    let ranges = letter_ranges_in_class(chars, start, end);
    let mut junctions = Vec::new();
    for pair in ranges.windows(2) {
        let left_end = pair[0].1;
        let right_start = pair[1].0;
        if right_start != left_end + 1 {
            continue;
        }
        let left = script_of(chars[left_end]);
        let right = script_of(chars[right_start]);
        if latin_cyrillic_or_greek_junction(left, right) {
            junctions.push(left_end);
        }
    }
    junctions
}

fn letter_ranges_in_class(chars: &[char], start: usize, end: usize) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut index = start;
    if index < end && chars[index] == '^' {
        index += 1;
    }
    if index < end && chars[index] == ']' {
        index += 1;
    }
    while index + 2 < end {
        let hyphen = index + 1;
        let range_end = index + 2;
        if script_of(chars[index]).is_some()
            && chars[hyphen] == '-'
            && !is_escaped(chars, hyphen)
            && hyphen != start
            && hyphen != end - 1
            && script_of(chars[range_end]).is_some()
        {
            ranges.push((index, range_end));
            index = range_end + 1;
            continue;
        }
        if chars[index] == '\\' && index + 1 < end {
            index += 2;
            continue;
        }
        index += 1;
    }
    ranges
}

fn latin_cyrillic_or_greek_junction(left: Option<Script>, right: Option<Script>) -> bool {
    match (left, right) {
        (Some(a), Some(b)) if a != b => {
            matches!(a, Script::Latin)
                || matches!(b, Script::Latin)
                    && (matches!(a, Script::Cyrillic | Script::Greek)
                        || matches!(b, Script::Cyrillic | Script::Greek))
        }
        _ => false,
    }
}

fn is_escaped(chars: &[char], index: usize) -> bool {
    let mut slashes = 0;
    let mut cursor = index;
    while cursor > 0 {
        cursor -= 1;
        if chars[cursor] == '\\' {
            slashes += 1;
        } else {
            break;
        }
    }
    slashes % 2 == 1
}

pub fn scan_unicode(text: &str) -> Vec<super::Finding> {
    let mut findings = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let high_risk = markdown_high_risk_mask(text);
    for (index, ch) in chars.iter().enumerate() {
        if !is_invisible(*ch) {
            continue;
        }
        if !high_risk[index] && is_legitimate_emoji_vs16(&chars, index) {
            continue;
        }
        findings.push(super::Finding {
            rule_id: "SG-UNI-001".to_string(),
            category: "unicode".to_string(),
            offset: Some(index),
        });
        break;
    }

    let (high_risk_view, prose_view) = split_markdown_risk_views(text);
    let mut tokens = mixed_script_tokens(&high_risk_view, false, true);
    tokens.extend(mixed_script_tokens(&prose_view, true, true));
    if !tokens.is_empty() {
        findings.push(super::Finding {
            rule_id: "SG-UNI-003".to_string(),
            category: "unicode".to_string(),
            offset: None,
        });
    }
    findings
}

fn markdown_high_risk_mask(text: &str) -> Vec<bool> {
    let chars: Vec<char> = text.chars().collect();
    let mut mask = vec![false; chars.len()];
    for (start, end) in markdown_high_risk_spans(text) {
        for slot in mask.iter_mut().take(end).skip(start) {
            *slot = true;
        }
    }
    mask
}

fn split_markdown_risk_views(text: &str) -> (String, String) {
    let mask = markdown_high_risk_mask(text);
    let mut high_risk = String::new();
    let mut prose = String::new();
    for (index, ch) in text.chars().enumerate() {
        let filler = if ch == '\n' { '\n' } else { ' ' };
        if mask[index] {
            high_risk.push(ch);
            prose.push(filler);
        } else {
            high_risk.push(filler);
            prose.push(ch);
        }
    }
    (high_risk, prose)
}

fn markdown_high_risk_spans(text: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut spans = Vec::new();
    if let Some(stripped) = text.strip_prefix("---") {
        if let Some(end) = stripped.find("\n---") {
            spans.push((0, 3 + end + 4));
        }
    }
    // fenced code
    let mut in_fence = false;
    let mut fence_start = 0;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            if in_fence {
                spans.push((fence_start, offset + line.chars().count()));
                in_fence = false;
            } else {
                in_fence = true;
                fence_start = offset;
            }
        }
        offset += line.chars().count();
    }
    if in_fence {
        spans.push((fence_start, chars.len()));
    }

    mark_pattern_spans(text, &mut spans, is_inline_code);
    mark_pattern_spans(text, &mut spans, is_url);
    mark_pattern_spans(text, &mut spans, is_email);
    spans
}

fn mark_pattern_spans(
    text: &str,
    spans: &mut Vec<(usize, usize)>,
    finder: fn(&str) -> Vec<(usize, usize)>,
) {
    let occupied = span_mask(text.chars().count(), spans);
    for (start, end) in finder(text) {
        if (start..end).any(|i| occupied.get(i).copied().unwrap_or(false)) {
            continue;
        }
        spans.push((start, end));
    }
}

fn span_mask(length: usize, spans: &[(usize, usize)]) -> Vec<bool> {
    let mut mask = vec![false; length];
    for (start, end) in spans {
        for slot in mask.iter_mut().take(*end).skip(*start) {
            *slot = true;
        }
    }
    mask
}

fn is_inline_code(text: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '`' {
            if let Some(rel) = chars[i + 1..].iter().position(|c| *c == '`' || *c == '\n') {
                if chars[i + 1 + rel] == '`' {
                    spans.push((i, i + 1 + rel + 1));
                    i += rel + 2;
                    continue;
                }
            }
        }
        i += 1;
    }
    spans
}

fn is_url(text: &str) -> Vec<(usize, usize)> {
    let lower = text.to_ascii_lowercase();
    let mut spans = Vec::new();
    for prefix in ["https://", "http://", "www."] {
        let mut search = 0;
        while let Some(rel) = lower[search..].find(prefix) {
            let start_byte = search + rel;
            let start = text[..start_byte].chars().count();
            let rest = &text[start_byte..];
            let len = rest
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '<' | '>' | ')' | ']' | '\'' | '"')
                })
                .count();
            spans.push((start, start + len));
            search = start_byte + prefix.len();
        }
    }
    spans
}

fn is_email(text: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let mut spans = Vec::new();
    for (i, ch) in chars.iter().enumerate() {
        if *ch != '@' {
            continue;
        }
        let mut start = i;
        while start > 0 && !chars[start - 1].is_whitespace() {
            start -= 1;
        }
        let mut end = i + 1;
        while end < chars.len() && !chars[end].is_whitespace() {
            end += 1;
        }
        spans.push((start, end));
    }
    spans
}
