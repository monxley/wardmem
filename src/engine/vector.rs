/// 384-bit / 48-byte binary sketch. Hamming distance uses `count_ones`.
pub const VECTOR_BITS: usize = 384;
pub const VECTOR_BYTES: usize = 48;

pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            current.extend(ch.to_lowercase());
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Deterministic local feature hashing into a 1-bit sketch. No embedding server.
pub fn binary_quantize(text: &str) -> [u8; VECTOR_BYTES] {
    let mut acc = [0i16; VECTOR_BITS];
    for token in tokenize(text) {
        let digest = blake3::hash(token.as_bytes());
        let bytes = digest.as_bytes();
        for i in 0..VECTOR_BITS {
            let bit = (bytes[i % 32] >> (i % 8)) & 1;
            if bit == 1 {
                acc[i] = acc[i].saturating_add(1);
            } else {
                acc[i] = acc[i].saturating_sub(1);
            }
        }
        // Mix a second independent projection so short texts still spread.
        let digest2 = blake3::keyed_hash(&[7u8; 32], token.as_bytes());
        let bytes2 = digest2.as_bytes();
        for i in 0..VECTOR_BITS {
            let bit = (bytes2[(i + 3) % 32] >> ((i + 1) % 8)) & 1;
            if bit == 1 {
                acc[i] = acc[i].saturating_add(1);
            } else {
                acc[i] = acc[i].saturating_sub(1);
            }
        }
    }
    let mut out = [0u8; VECTOR_BYTES];
    for (i, value) in acc.iter().enumerate() {
        if *value >= 0 {
            out[i / 8] |= 1 << (i % 8);
        }
    }
    out
}

pub fn hamming_distance(a: &[u8], b: &[u8]) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum()
}

pub fn similarity(a: &[u8], b: &[u8]) -> f64 {
    let dist = hamming_distance(a, b) as f64;
    1.0 - (dist / VECTOR_BITS as f64)
}

pub fn shares_token(query: &str, text: &str) -> bool {
    let q = tokenize(query);
    if q.is_empty() {
        return false;
    }
    let hay = tokenize(text);
    q.iter().any(|token| hay.iter().any(|other| other == token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sketch_is_48_bytes_and_deterministic() {
        let a = binary_quantize("shared vault memory");
        let b = binary_quantize("shared vault memory");
        assert_eq!(a.len(), VECTOR_BYTES);
        assert_eq!(a, b);
        assert_eq!(hamming_distance(&a, &b), 0);
    }

    #[test]
    fn unrelated_texts_are_farther_than_identical() {
        let a = binary_quantize("alpha beta gamma unique-token-aaa");
        let b = binary_quantize("alpha beta gamma unique-token-aaa");
        let c = binary_quantize("совершенно другой текст про оплату");
        assert!(hamming_distance(&a, &c) > hamming_distance(&a, &b));
    }
}
