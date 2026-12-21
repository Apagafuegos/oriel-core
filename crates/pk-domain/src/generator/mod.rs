//! Random password, diceware passphrase, and Apple/W3C `passwordrules`
//! generation.
//!
//! Every random decision goes through [`pk_crypto::keys::fill_random`] and an
//! unbiased rejection sampler over `u64`; the modulo-biased shortcut is never
//! used. Generated passwords are shuffled with Fisher-Yates so the mandatory
//! `min_*` characters do not cluster at the front, and intermediate byte
//! buffers are zeroized before the secret is returned.

mod rules;
#[cfg(test)]
mod tests;
mod wordlist;

use pk_crypto::keys::fill_random;
use thiserror::Error;
use zeroize::Zeroize;

use crate::secret::SecretString;

pub use rules::{PasswordRules, generate_from_password_rules, parse_password_rules};
pub use wordlist::EFF_WORDLIST_LEN;
#[allow(unused_imports)]
pub(crate) use wordlist::eff_word_rank;

/// Maximum generated password length in characters.
pub const MAX_PASSWORD_LENGTH: usize = 256;

/// Maximum number of words in a generated passphrase.
pub const MAX_PASSPHRASE_WORDS: usize = 32;

/// Maximum separator length in bytes for a generated passphrase.
pub const MAX_SEPARATOR_BYTES: usize = 16;

/// Lowercase ASCII pool (ambiguous filter removes `l`).
pub const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

/// Uppercase ASCII pool (ambiguous filter removes `I` and `O`).
pub const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// Digit pool (ambiguous filter removes `0` and `1`).
pub const DIGITS: &[u8] = b"0123456789";

/// Default symbol pool (ambiguous filter removes `|` if present).
pub const DEFAULT_SYMBOLS: &[u8] = b"!@#$%^&*";

/// Errors from password, passphrase, and `passwordrules` generation.
///
/// No variant carries secret material, so an error can be logged or displayed
/// freely.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GeneratorError {
    /// A length was outside the supported range.
    #[error("length outside the supported range")]
    InvalidLength,
    /// No character class was enabled or the effective pool is empty.
    #[error("empty character set")]
    EmptyCharacterSet,
    /// A mandatory minimum count exceeds the requested length, or applies to a
    /// disabled class.
    #[error("minimum count exceeds length")]
    MinCountExceedsLength,
    /// The custom symbol set is empty or contains a non-printable character.
    #[error("invalid custom symbols")]
    InvalidCustomSymbols,
    /// The passphrase separator is longer than [`MAX_SEPARATOR_BYTES`].
    #[error("invalid separator")]
    InvalidSeparator,
    /// The `passwordrules` input is malformed.
    #[error("invalid password rules")]
    InvalidRules,
    /// The `passwordrules` input is well-formed but cannot be satisfied.
    #[error("unsatisfiable password rules")]
    UnsatisfiableRules,
    /// The OS CSPRNG failed.
    #[error("random number generation failed")]
    RngFailed,
}

/// Options for [`generate_password`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    /// Total number of characters.
    pub length: usize,
    /// Include lowercase ASCII letters.
    pub lowercase: bool,
    /// Include uppercase ASCII letters.
    pub uppercase: bool,
    /// Include digits.
    pub digits: bool,
    /// Include symbols.
    pub symbols: bool,
    /// Drop characters that are easily confused (`l`, `I`, `1`, `O`, `0`, `|`).
    pub exclude_ambiguous: bool,
    /// Minimum number of lowercase letters.
    pub min_lowercase: usize,
    /// Minimum number of uppercase letters.
    pub min_uppercase: usize,
    /// Minimum number of digits.
    pub min_digits: usize,
    /// Minimum number of symbols.
    pub min_symbols: usize,
    /// Replace the default symbol pool with this exact set.
    pub custom_symbols: Option<String>,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            min_lowercase: 1,
            min_uppercase: 1,
            min_digits: 1,
            min_symbols: 1,
            custom_symbols: None,
        }
    }
}

/// Options for [`generate_passphrase`] and [`passphrase_entropy_bits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    /// Number of words.
    pub words: usize,
    /// Separator inserted between words.
    pub separator: String,
    /// Uppercase the first letter of every word.
    pub capitalize: bool,
    /// Append a single digit to one randomly chosen word.
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: "-".to_owned(),
            capitalize: false,
            include_number: false,
        }
    }
}

/// Generate a random password from `options`.
///
/// # Errors
///
/// Returns a [`GeneratorError`] when the requested length, minimum counts,
/// custom symbol set, or enabled classes cannot produce a password.
pub fn generate_password(options: &PasswordOptions) -> Result<SecretString, GeneratorError> {
    if options.length == 0 || options.length > MAX_PASSWORD_LENGTH {
        return Err(GeneratorError::InvalidLength);
    }

    let mut classes: Vec<(usize, Vec<u8>)> = Vec::new();
    if options.lowercase {
        classes.push((
            options.min_lowercase,
            filtered(LOWERCASE, options.exclude_ambiguous),
        ));
    }
    if options.uppercase {
        classes.push((
            options.min_uppercase,
            filtered(UPPERCASE, options.exclude_ambiguous),
        ));
    }
    if options.digits {
        classes.push((
            options.min_digits,
            filtered(DIGITS, options.exclude_ambiguous),
        ));
    }
    if options.symbols {
        let pool = match &options.custom_symbols {
            Some(custom) => custom_symbols(custom, options.exclude_ambiguous)?,
            None => filtered(DEFAULT_SYMBOLS, options.exclude_ambiguous),
        };
        classes.push((options.min_symbols, pool));
    }

    if (options.min_lowercase > 0 && !options.lowercase)
        || (options.min_uppercase > 0 && !options.uppercase)
        || (options.min_digits > 0 && !options.digits)
        || (options.min_symbols > 0 && !options.symbols)
    {
        return Err(GeneratorError::MinCountExceedsLength);
    }

    let mut sum_min: usize = 0;
    for &(min, _) in &classes {
        sum_min = sum_min
            .checked_add(min)
            .ok_or(GeneratorError::MinCountExceedsLength)?;
    }
    if sum_min > options.length {
        return Err(GeneratorError::MinCountExceedsLength);
    }
    if classes.is_empty() {
        return Err(GeneratorError::EmptyCharacterSet);
    }

    let mut combined: Vec<u8> = Vec::new();
    for (_, pool) in &classes {
        extend_dedup(&mut combined, pool);
    }
    if combined.is_empty() {
        return Err(GeneratorError::EmptyCharacterSet);
    }

    let mut bytes: Vec<u8> = Vec::with_capacity(options.length);
    for (min, pool) in &classes {
        for _ in 0..*min {
            let index = random_index(pool.len())?;
            bytes.push(pool[index]);
        }
    }
    for _ in sum_min..options.length {
        let index = random_index(combined.len())?;
        bytes.push(combined[index]);
    }
    shuffle(&mut bytes)?;

    match String::from_utf8(bytes) {
        Ok(text) => Ok(SecretString::new(text)),
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.zeroize();
            Err(GeneratorError::EmptyCharacterSet)
        }
    }
}

/// Generate a diceware passphrase from the EFF Large Wordlist.
///
/// # Errors
///
/// Returns a [`GeneratorError`] when the word count or separator is invalid or
/// the OS CSPRNG fails.
pub fn generate_passphrase(options: &PassphraseOptions) -> Result<SecretString, GeneratorError> {
    validate_passphrase(options)?;

    let words = wordlist::eff_words();
    let mut selected: Vec<String> = Vec::with_capacity(options.words);
    for _ in 0..options.words {
        let index = random_index(words.len())?;
        let mut word = words[index].to_owned();
        if options.capitalize
            && let Some(first) = word.get_mut(0..1)
        {
            first.make_ascii_uppercase();
        }
        selected.push(word);
    }

    if options.include_number {
        let index = random_index(options.words)?;
        let digit = b'0' + random_index(10)? as u8;
        if let Some(word) = selected.get_mut(index) {
            word.push(char::from(digit));
        }
    }

    let joined = selected.join(&options.separator);
    for word in &mut selected {
        word.zeroize();
    }
    Ok(SecretString::new(joined))
}

/// Shannon entropy of a passphrase configuration, in bits.
///
/// # Errors
///
/// Returns a [`GeneratorError`] when the word count or separator is invalid.
pub fn passphrase_entropy_bits(options: &PassphraseOptions) -> Result<f64, GeneratorError> {
    validate_passphrase(options)?;

    let word_bits = (options.words as f64) * (EFF_WORDLIST_LEN as f64).log2();
    let number_bits = if options.include_number {
        ((options.words as f64) * 10.0).log2()
    } else {
        0.0
    };
    Ok(word_bits + number_bits)
}

fn validate_passphrase(options: &PassphraseOptions) -> Result<(), GeneratorError> {
    if options.words == 0 || options.words > MAX_PASSPHRASE_WORDS {
        return Err(GeneratorError::InvalidLength);
    }
    if options.separator.len() > MAX_SEPARATOR_BYTES {
        return Err(GeneratorError::InvalidSeparator);
    }
    Ok(())
}

/// Returns `true` for characters that are easy to confuse in common fonts.
const fn is_ambiguous(byte: u8) -> bool {
    matches!(byte, b'l' | b'I' | b'1' | b'O' | b'0' | b'|')
}

fn filtered(pool: &[u8], exclude_ambiguous: bool) -> Vec<u8> {
    pool.iter()
        .copied()
        .filter(|byte| !exclude_ambiguous || !is_ambiguous(*byte))
        .collect()
}

fn custom_symbols(custom: &str, exclude_ambiguous: bool) -> Result<Vec<u8>, GeneratorError> {
    if custom.is_empty() {
        return Err(GeneratorError::InvalidCustomSymbols);
    }
    let mut bytes: Vec<u8> = Vec::new();
    for &byte in custom.as_bytes() {
        if !(0x21..=0x7E).contains(&byte) {
            return Err(GeneratorError::InvalidCustomSymbols);
        }
        if !bytes.contains(&byte) {
            bytes.push(byte);
        }
    }
    if exclude_ambiguous {
        bytes.retain(|byte| !is_ambiguous(*byte));
    }
    if bytes.is_empty() {
        return Err(GeneratorError::InvalidCustomSymbols);
    }
    Ok(bytes)
}

pub(crate) fn extend_dedup(target: &mut Vec<u8>, source: &[u8]) {
    for &byte in source {
        if !target.contains(&byte) {
            target.push(byte);
        }
    }
}

/// Draw a uniform index in `0..bound` using unbiased rejection sampling.
pub(crate) fn random_index(bound: usize) -> Result<usize, GeneratorError> {
    if bound == 0 {
        return Err(GeneratorError::EmptyCharacterSet);
    }
    if bound == 1 {
        return Ok(0);
    }
    let bound = bound as u64;
    let limit = u64::MAX - (u64::MAX % bound);
    loop {
        let mut raw = [0u8; 8];
        fill_random(&mut raw).map_err(|_| GeneratorError::RngFailed)?;
        let value = u64::from_le_bytes(raw);
        raw.zeroize();
        if value < limit {
            return Ok((value % bound) as usize);
        }
    }
}

fn shuffle(bytes: &mut [u8]) -> Result<(), GeneratorError> {
    for index in (1..bytes.len()).rev() {
        let swap_with = random_index(index + 1)?;
        bytes.swap(index, swap_with);
    }
    Ok(())
}
