//! Shannon entropy over candidate tokens.

/// Shannon entropy in bits per character.
///
/// Returns `0.0` for an empty string. A random base64 token sits near 5-6 bits
/// per character; English prose sits near 4; repeated filler sits near 1.
pub fn shannon(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut len = 0u32;
    for byte in text.bytes() {
        counts[byte as usize] += 1;
        len += 1;
    }
    let total = f64::from(len);
    let mut entropy = 0.0;
    for count in counts {
        if count == 0 {
            continue;
        }
        let probability = f64::from(count) / total;
        entropy -= probability * probability.log2();
    }
    entropy
}

/// Characters that can appear in a base64, hex or URL-safe token.
pub fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'_')
}

/// Split text into candidate tokens of at least `min_len` token characters.
pub fn candidate_tokens(text: &str, min_len: usize) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut start = None;
    for (index, byte) in bytes.iter().enumerate() {
        if is_token_byte(*byte) {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(begin) = start.take() {
            if index - begin >= min_len {
                tokens.push(&text[begin..index]);
            }
        }
    }
    if let Some(begin) = start {
        if bytes.len() - begin >= min_len {
            tokens.push(&text[begin..]);
        }
    }
    tokens
}

/// Whether a token looks like a machine-generated secret rather than a word,
/// path or identifier: long, mixed character classes, high entropy.
pub fn looks_random(token: &str, min_len: usize, threshold: f64) -> bool {
    if token.len() < min_len {
        return false;
    }
    // Hex digests (git SHAs, checksums, content hashes) top out at 4 bits per
    // character and are never credentials on their own.
    if token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    for byte in token.bytes() {
        has_lower |= byte.is_ascii_lowercase();
        has_upper |= byte.is_ascii_uppercase();
        has_digit |= byte.is_ascii_digit();
    }
    let classes = u32::from(has_lower) + u32::from(has_upper) + u32::from(has_digit);
    if classes < 3 {
        return false;
    }
    shannon(token) >= threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_empty_and_repeated_text() {
        assert!(shannon("").abs() < f64::EPSILON);
        assert!(shannon("aaaaaaaa") < 0.01);
    }

    #[test]
    fn entropy_ranks_random_higher_than_words() {
        let random = shannon("Zx9Qm2Lp7Rt4Vb8Nc3Kd6Wf1"); // envshield:allow
        let words = shannon("thisisapasswordphrase");
        assert!(random > words);
        assert!(random > 4.0);
    }

    #[test]
    fn extracts_candidate_tokens() {
        let tokens = candidate_tokens("key=abc123DEFghi456jkl and more", 12);
        assert_eq!(tokens, ["abc123DEFghi456jkl"]);
    }

    #[test]
    fn random_looking_tokens_need_three_character_classes() {
        assert!(looks_random("Zx9Qm2Lp7Rt4Vb8Nc3Kd6Wf1", 20, 4.0)); // envshield:allow
        assert!(!looks_random("abcdefghijklmnopqrstuvwx", 20, 4.0));
        assert!(!looks_random("SHORT9Aa", 20, 4.0));
    }
}
