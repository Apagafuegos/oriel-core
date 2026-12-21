//! Parser and generator for Apple/W3C `passwordrules` attributes.
//!
//! The grammar is the one Apple documents for `passwordrules`: a
//! semicolon-separated list of `key: value` directives. The scanner here is
//! deliberately bracket-aware, because a custom class such as `[a;b,c]` may
//! contain the separator characters as literals.

use zeroize::Zeroize;

use super::{
    DEFAULT_SYMBOLS, DIGITS, GeneratorError, LOWERCASE, MAX_PASSWORD_LENGTH, SecretString,
    UPPERCASE, extend_dedup, random_index, shuffle,
};

/// Parsed `passwordrules` constraints.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PasswordRules {
    /// Minimum accepted length, if specified.
    pub min_length: Option<usize>,
    /// Maximum accepted length, if specified.
    pub max_length: Option<usize>,
    /// Maximum run of identical characters, if specified.
    pub max_consecutive: Option<usize>,
    /// Each entry is a non-empty ASCII byte set the password must draw from.
    pub required: Vec<Vec<u8>>,
    /// The union of all `allowed:` directives, or `None` when none appeared.
    pub allowed: Option<Vec<u8>>,
}

/// The 31 non-space ASCII punctuation characters used by the `special` class.
const SPECIAL: &[u8] = b"-~!@#$%^&*_+=`|(){}[:;\"'<>,.?]";

/// Parse an Apple/W3C `passwordrules` string.
///
/// Unknown keys are ignored for forward compatibility. Repeated `minlength`
/// keeps the maximum, repeated `maxlength` and `max-consecutive` keep the
/// minimum, and repeated `required`/`allowed` directives are unioned.
///
/// # Errors
///
/// Returns [`GeneratorError::InvalidRules`] for malformed syntax and
/// [`GeneratorError::UnsatisfiableRules`] for contradictory numbers.
pub fn parse_password_rules(input: &str) -> Result<PasswordRules, GeneratorError> {
    let mut rules = PasswordRules::default();

    for raw in split_directives(input) {
        let directive = raw.trim();
        if directive.is_empty() {
            continue;
        }
        let (key, value) = directive
            .split_once(':')
            .ok_or(GeneratorError::InvalidRules)?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();

        match key.as_str() {
            "minlength" => {
                let parsed = parse_usize(value)?;
                if parsed == 0 || parsed > MAX_PASSWORD_LENGTH {
                    return Err(GeneratorError::InvalidRules);
                }
                rules.min_length = Some(rules.min_length.map_or(parsed, |m| m.max(parsed)));
            }
            "maxlength" => {
                let parsed = parse_usize(value)?;
                if parsed == 0 {
                    return Err(GeneratorError::UnsatisfiableRules);
                }
                rules.max_length = Some(rules.max_length.map_or(parsed, |m| m.min(parsed)));
            }
            "max-consecutive" => {
                let parsed = parse_usize(value)?;
                if parsed == 0 {
                    return Err(GeneratorError::UnsatisfiableRules);
                }
                rules.max_consecutive =
                    Some(rules.max_consecutive.map_or(parsed, |m| m.min(parsed)));
            }
            "required" => {
                rules.required.push(parse_class_list(value)?);
            }
            "allowed" => {
                let set = parse_class_list(value)?;
                match &mut rules.allowed {
                    Some(existing) => extend_dedup(existing, &set),
                    None => rules.allowed = Some(set),
                }
            }
            _ => {}
        }
    }

    Ok(rules)
}

/// Generate a password that satisfies `rules`.
///
/// # Errors
///
/// Returns a [`GeneratorError`] when the rules are contradictory, the effective
/// pool is empty, or no attempt can satisfy every constraint.
pub fn generate_from_password_rules(rules: &PasswordRules) -> Result<SecretString, GeneratorError> {
    let min = rules.min_length.unwrap_or(1);
    let max = rules
        .max_length
        .unwrap_or(MAX_PASSWORD_LENGTH)
        .min(MAX_PASSWORD_LENGTH);
    if min == 0 || min > MAX_PASSWORD_LENGTH {
        return Err(GeneratorError::InvalidLength);
    }
    if min > max {
        return Err(GeneratorError::UnsatisfiableRules);
    }

    let target_len = 20usize.clamp(min, max);
    if rules.required.len() > target_len {
        return Err(GeneratorError::UnsatisfiableRules);
    }
    if rules.max_consecutive == Some(0) {
        return Err(GeneratorError::UnsatisfiableRules);
    }

    let mut effective_pool: Vec<u8> = Vec::new();
    if let Some(allowed) = &rules.allowed {
        extend_dedup(&mut effective_pool, allowed);
    } else {
        for class in [LOWERCASE, UPPERCASE, DIGITS, DEFAULT_SYMBOLS] {
            extend_dedup(&mut effective_pool, class);
        }
    }
    for group in &rules.required {
        extend_dedup(&mut effective_pool, group);
    }
    if effective_pool.is_empty() {
        return Err(GeneratorError::EmptyCharacterSet);
    }

    if let Some(limit) = rules.max_consecutive
        && effective_pool.len() == 1
        && target_len > limit
    {
        return Err(GeneratorError::UnsatisfiableRules);
    }

    for _ in 0..64 {
        match attempt_password(
            &effective_pool,
            &rules.required,
            target_len,
            rules.max_consecutive,
        ) {
            Ok(bytes) => {
                return match String::from_utf8(bytes) {
                    Ok(text) => Ok(SecretString::new(text)),
                    Err(error) => {
                        let mut bytes = error.into_bytes();
                        bytes.zeroize();
                        Err(GeneratorError::EmptyCharacterSet)
                    }
                };
            }
            Err(GeneratorError::RngFailed) => return Err(GeneratorError::RngFailed),
            Err(_) => continue,
        }
    }

    Err(GeneratorError::UnsatisfiableRules)
}

/// Build one candidate that satisfies every required group and `max_consecutive`.
fn attempt_password(
    pool: &[u8],
    required: &[Vec<u8>],
    target_len: usize,
    max_consecutive: Option<usize>,
) -> Result<Vec<u8>, GeneratorError> {
    // Fast, unbiased path when there is no consecutive-character restriction:
    // draw one byte from each required group, fill the rest from `pool`, then
    // Fisher-Yates shuffle so required bytes are uniformly distributed.
    if max_consecutive.is_none() {
        let mut out: Vec<u8> = Vec::with_capacity(target_len);
        for group in required {
            if group.is_empty() {
                out.zeroize();
                return Err(GeneratorError::UnsatisfiableRules);
            }
            out.push(group[random_index(group.len())?]);
        }
        for _ in required.len()..target_len {
            out.push(pool[random_index(pool.len())?]);
        }
        shuffle(&mut out)?;
        return Ok(out);
    }

    let mut out: Vec<u8> = Vec::with_capacity(target_len);
    let mut unsatisfied: Vec<usize> = (0..required.len()).collect();

    while out.len() < target_len {
        let remaining_slots = target_len - out.len();
        let forbidden = forbidden_byte(&out, max_consecutive);
        // Reserve a required group with probability `unsatisfied.len() / remaining_slots`
        // (guaranteed 1.0 when `unsatisfied.len() == remaining_slots`) so required
        // classes are distributed uniformly across all positions rather than
        // clustering at the end of the password.
        let pick_required =
            !unsatisfied.is_empty() && random_index(remaining_slots)? < unsatisfied.len();

        let source: &[u8] = if pick_required {
            let group_slot = random_index(unsatisfied.len())?;
            &required[unsatisfied[group_slot]]
        } else {
            pool
        };

        let candidates: Vec<u8> = source
            .iter()
            .copied()
            .filter(|byte| Some(*byte) != forbidden)
            .collect();
        if candidates.is_empty() {
            out.zeroize();
            return Err(GeneratorError::UnsatisfiableRules);
        }

        let index = random_index(candidates.len())?;
        let byte = candidates[index];
        out.push(byte);
        unsatisfied.retain(|&group| !required[group].contains(&byte));
    }

    for group in required {
        if !group.iter().any(|byte| out.contains(byte)) {
            out.zeroize();
            return Err(GeneratorError::UnsatisfiableRules);
        }
    }
    if let Some(limit) = max_consecutive
        && has_run(&out, limit)
    {
        out.zeroize();
        return Err(GeneratorError::UnsatisfiableRules);
    }

    Ok(out)
}

/// The byte that would violate `max_consecutive`, if the tail is already a run.
fn forbidden_byte(out: &[u8], max_consecutive: Option<usize>) -> Option<u8> {
    let limit = max_consecutive?;
    if limit == 0 || out.len() < limit {
        return None;
    }
    let last = *out.last()?;
    if out[out.len() - limit..].iter().all(|&byte| byte == last) {
        Some(last)
    } else {
        None
    }
}

fn has_run(bytes: &[u8], limit: usize) -> bool {
    if limit == 0 {
        return false;
    }
    let mut run = 1usize;
    for pair in bytes.windows(2) {
        if pair[0] == pair[1] {
            run += 1;
            if run > limit {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

/// Split on `;` while treating bracketed custom classes and escapes as opaque.
fn split_directives(input: &str) -> Vec<String> {
    split_top_level(input, ';')
}

fn split_top_level(input: &str, separator: char) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_brackets = false;
    let mut escaped = false;

    for character in input.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' => {
                current.push(character);
                escaped = true;
            }
            '[' => {
                in_brackets = true;
                current.push(character);
            }
            ']' => {
                in_brackets = false;
                current.push(character);
            }
            _ if character == separator && !in_brackets => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
    }
    parts.push(current);
    parts
}

fn parse_usize(value: &str) -> Result<usize, GeneratorError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GeneratorError::InvalidRules);
    }
    value
        .parse::<usize>()
        .map_err(|_| GeneratorError::InvalidRules)
}

fn parse_class_list(value: &str) -> Result<Vec<u8>, GeneratorError> {
    let mut union: Vec<u8> = Vec::new();
    for part in split_top_level(value, ',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let bytes = parse_class(part)?;
        extend_dedup(&mut union, &bytes);
    }
    if union.is_empty() {
        return Err(GeneratorError::InvalidRules);
    }
    Ok(union)
}

fn parse_class(part: &str) -> Result<Vec<u8>, GeneratorError> {
    if part.starts_with('[') {
        return parse_bracket_class(part);
    }
    match part.to_ascii_lowercase().as_str() {
        "lower" => Ok(range(b'a', b'z')),
        "upper" => Ok(range(b'A', b'Z')),
        "digit" => Ok(range(b'0', b'9')),
        "special" => Ok(SPECIAL.to_vec()),
        "ascii-printable" | "unicode" => Ok(range(0x21, 0x7E)),
        _ => Err(GeneratorError::InvalidRules),
    }
}

fn parse_bracket_class(part: &str) -> Result<Vec<u8>, GeneratorError> {
    let inner = part
        .strip_prefix('[')
        .ok_or(GeneratorError::InvalidRules)?
        .strip_suffix(']')
        .ok_or(GeneratorError::InvalidRules)?;

    let mut bytes: Vec<u8> = Vec::new();
    let mut chars = inner.chars();
    while let Some(character) = chars.next() {
        let byte = match character {
            '\\' => match chars.next() {
                Some(']') => b']',
                Some('\\') => b'\\',
                _ => return Err(GeneratorError::InvalidRules),
            },
            ']' => return Err(GeneratorError::InvalidRules),
            _ => {
                let code = character as u32;
                if !(0x21..=0x7E).contains(&code) {
                    return Err(GeneratorError::InvalidRules);
                }
                code as u8
            }
        };
        if !bytes.contains(&byte) {
            bytes.push(byte);
        }
    }
    if bytes.is_empty() {
        return Err(GeneratorError::InvalidRules);
    }
    Ok(bytes)
}

fn range(start: u8, end: u8) -> Vec<u8> {
    (start..=end).collect()
}
