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
        let mut bytes = [0u8; VECTOR_BYTES];
        let mut hasher = blake3::Hasher::new();
        hasher.update(token.as_bytes());
        hasher.finalize_xof().fill(&mut bytes);
        for i in 0..VECTOR_BITS {
            let bit = (bytes[i / 8] >> (i % 8)) & 1;
            if bit == 1 {
                acc[i] = acc[i].saturating_add(1);
            } else {
                acc[i] = acc[i].saturating_sub(1);
            }
        }
        // Mix a second independent projection so short texts still spread.
        let mut bytes2 = [0u8; VECTOR_BYTES];
        let mut hasher2 = blake3::Hasher::new_keyed(&[7u8; 32]);
        hasher2.update(token.as_bytes());
        hasher2.finalize_xof().fill(&mut bytes2);
        for i in 0..VECTOR_BITS {
            let bit = (bytes2[i / 8] >> (i % 8)) & 1;
            if bit == 1 {
                acc[i] = acc[i].saturating_add(1);
            } else {
                acc[i] = acc[i].saturating_sub(1);
            }
        }
    }
    let mut out = [0u8; VECTOR_BYTES];
    // Unbiased tie-break: acc[i] == 0 uses an independent hash bit instead of
    // always emitting 1 (which biased 1-token sketches toward ~75% ones).
    let mut tie = [0u8; VECTOR_BYTES];
    let mut tie_hasher = blake3::Hasher::new();
    tie_hasher.update(b"wardmem-simhash-tie-v6");
    tie_hasher.update(text.as_bytes());
    tie_hasher.finalize_xof().fill(&mut tie);
    for (i, value) in acc.iter().enumerate() {
        let bit = if *value > 0 {
            1
        } else if *value < 0 {
            0
        } else {
            (tie[i / 8] >> (i % 8)) & 1
        };
        if bit == 1 {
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

    #[test]
    fn binary_quantize_bits_are_independent_and_not_32_periodic() {
        let sketch = binary_quantize("independent-bit-token-wardmem-v051");
        let mut bits = [0u8; VECTOR_BITS];
        for i in 0..VECTOR_BITS {
            bits[i] = (sketch[i / 8] >> (i % 8)) & 1;
        }
        let mut periodic = true;
        for i in 32..VECTOR_BITS {
            if bits[i] != bits[i % 32] {
                periodic = false;
                break;
            }
        }
        assert!(
            !periodic,
            "384-bit sketch must not repeat the same 32 bits twelve times"
        );
        let ones = bits.iter().filter(|bit| **bit == 1).count();
        assert!(
            ones > 40 && ones < 344,
            "sketch bits look degenerate: {ones} ones"
        );
    }

    #[test]
    fn one_token_sketch_is_not_ones_biased() {
        let sketch = binary_quantize("solo");
        let mut ones = 0usize;
        for i in 0..VECTOR_BITS {
            ones += ((sketch[i / 8] >> (i % 8)) & 1) as usize;
        }
        let ratio = ones as f64 / VECTOR_BITS as f64;
        assert!(
            (0.35..0.65).contains(&ratio),
            "1-token sketch 1-bit ratio {ratio} is biased"
        );
        assert_eq!(hamming_distance(&sketch, &sketch), 0);
    }
}
