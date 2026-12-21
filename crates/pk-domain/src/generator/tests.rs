#![allow(clippy::unwrap_used)]

//! Wordlist integrity, generator distribution, and `passwordrules` behavior.

use sha2::{Digest, Sha256};

use super::rules::{generate_from_password_rules, parse_password_rules};
use super::wordlist::{EFF_WORDLIST_LEN, eff_word_rank, eff_words};
use super::*;

const EFF_WORDLIST_SHA256: &str =
    "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522";

const EFF_WORDLIST_TEXT: &str = include_str!("../../data/eff_large_wordlist.txt");

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn has_three_consecutive(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|window| window[0] == window[1] && window[1] == window[2])
}

#[test]
fn eff_wordlist_integrity() {
    let words = eff_words();
    assert_eq!(words.len(), EFF_WORDLIST_LEN);
    assert_eq!(words[0], "abacus");
    assert_eq!(words[EFF_WORDLIST_LEN - 1], "zoom");

    for word in words {
        assert!(!word.is_empty());
        assert!(
            word.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
            "unexpected word: {word}"
        );
    }
    for pair in words.windows(2) {
        assert!(
            pair[0] < pair[1],
            "not strictly sorted: {} / {}",
            pair[0],
            pair[1]
        );
    }

    let digest: [u8; 32] = Sha256::digest(EFF_WORDLIST_TEXT.as_bytes()).into();
    assert_eq!(hex(&digest), EFF_WORDLIST_SHA256);

    assert_eq!(eff_word_rank("abacus"), Some(1));
    assert_eq!(eff_word_rank("zoom"), Some(7776));
    assert_eq!(eff_word_rank("notaword"), None);
}

#[test]
fn generate_password_default_options() {
    let password = generate_password(&PasswordOptions::default()).unwrap();
    let text = password.expose();
    assert_eq!(text.len(), 20);
    assert!(text.bytes().any(|byte| byte.is_ascii_lowercase()));
    assert!(text.bytes().any(|byte| byte.is_ascii_uppercase()));
    assert!(text.bytes().any(|byte| byte.is_ascii_digit()));
    assert!(text.bytes().any(|byte| DEFAULT_SYMBOLS.contains(&byte)));
}

#[test]
fn generate_password_custom_lengths() {
    for length in [1usize, 16, 64, 256] {
        let options = PasswordOptions {
            length,
            min_lowercase: 0,
            min_uppercase: 0,
            min_digits: 0,
            min_symbols: 0,
            ..PasswordOptions::default()
        };
        let password = generate_password(&options).unwrap();
        assert_eq!(password.expose().len(), length);
    }
}

#[test]
fn generate_password_exclude_ambiguous() {
    let options = PasswordOptions {
        length: 64,
        exclude_ambiguous: true,
        ..PasswordOptions::default()
    };
    for _ in 0..50 {
        let password = generate_password(&options).unwrap();
        assert!(
            !password
                .expose()
                .bytes()
                .any(|byte| matches!(byte, b'l' | b'I' | b'1' | b'O' | b'0' | b'|')),
            "ambiguous character emitted"
        );
    }
}

#[test]
fn generate_password_custom_symbols() {
    let options = PasswordOptions {
        length: 30,
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: true,
        min_lowercase: 0,
        min_uppercase: 0,
        min_digits: 0,
        min_symbols: 0,
        custom_symbols: Some("~+".to_owned()),
        ..PasswordOptions::default()
    };
    let password = generate_password(&options).unwrap();
    assert!(password.expose().bytes().all(|byte| b"~+".contains(&byte)));
}

#[test]
fn generate_password_enforces_minimums() {
    let options = PasswordOptions {
        length: 20,
        min_lowercase: 5,
        min_uppercase: 3,
        min_digits: 2,
        min_symbols: 4,
        ..PasswordOptions::default()
    };
    for _ in 0..30 {
        let password = generate_password(&options).unwrap();
        let text = password.expose();
        assert_eq!(text.len(), 20);
        assert!(text.bytes().filter(|b| b.is_ascii_lowercase()).count() >= 5);
        assert!(text.bytes().filter(|b| b.is_ascii_uppercase()).count() >= 3);
        assert!(text.bytes().filter(|b| b.is_ascii_digit()).count() >= 2);
        assert!(text.bytes().filter(|b| DEFAULT_SYMBOLS.contains(b)).count() >= 4);
    }
}

#[test]
fn generate_password_rejects_invalid_options() {
    let too_short = PasswordOptions {
        length: 0,
        ..PasswordOptions::default()
    };
    assert_eq!(
        generate_password(&too_short).unwrap_err(),
        GeneratorError::InvalidLength
    );

    let too_long = PasswordOptions {
        length: 257,
        ..PasswordOptions::default()
    };
    assert_eq!(
        generate_password(&too_long).unwrap_err(),
        GeneratorError::InvalidLength
    );

    let no_classes = PasswordOptions {
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: false,
        min_lowercase: 0,
        min_uppercase: 0,
        min_digits: 0,
        min_symbols: 0,
        ..PasswordOptions::default()
    };
    assert_eq!(
        generate_password(&no_classes).unwrap_err(),
        GeneratorError::EmptyCharacterSet
    );

    let min_over_length = PasswordOptions {
        length: 5,
        min_lowercase: 6,
        ..PasswordOptions::default()
    };
    assert_eq!(
        generate_password(&min_over_length).unwrap_err(),
        GeneratorError::MinCountExceedsLength
    );

    let symbols_disabled = PasswordOptions {
        symbols: false,
        min_symbols: 1,
        ..PasswordOptions::default()
    };
    assert_eq!(
        generate_password(&symbols_disabled).unwrap_err(),
        GeneratorError::MinCountExceedsLength
    );

    for invalid in ["", "a b", "\u{e9}"] {
        let options = PasswordOptions {
            custom_symbols: Some(invalid.to_owned()),
            ..PasswordOptions::default()
        };
        assert_eq!(
            generate_password(&options).unwrap_err(),
            GeneratorError::InvalidCustomSymbols,
            "custom symbols {invalid:?}"
        );
    }
}

#[test]
fn generate_passphrase_default() {
    // Use a non-hyphen separator when splitting words because four EFF words
    // contain internal hyphens (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`).
    let default_options = PassphraseOptions::default();
    assert_eq!(default_options.separator, "-");
    let default_phrase = generate_passphrase(&default_options).unwrap();
    assert!(default_phrase.expose().contains('-'));

    let space_options = PassphraseOptions {
        separator: " ".to_owned(),
        ..default_options
    };
    let passphrase = generate_passphrase(&space_options).unwrap();
    let words: Vec<&str> = passphrase.expose().split(' ').collect();
    assert_eq!(words.len(), 5);
    for word in words {
        assert!(eff_words().contains(&word), "unknown word: {word}");
    }
}

#[test]
fn generate_passphrase_capitalize() {
    let options = PassphraseOptions {
        separator: " ".to_owned(),
        capitalize: true,
        ..PassphraseOptions::default()
    };
    let passphrase = generate_passphrase(&options).unwrap();
    for word in passphrase.expose().split(' ') {
        let mut chars = word.chars();
        let first = chars.next().unwrap();
        assert!(first.is_ascii_uppercase());
        assert!(chars.all(|c| c.is_ascii_lowercase() || c == '-'));
        assert!(eff_words().contains(&word.to_ascii_lowercase().as_str()));
    }
}

#[test]
fn generate_passphrase_include_number() {
    let options = PassphraseOptions {
        separator: " ".to_owned(),
        include_number: true,
        ..PassphraseOptions::default()
    };
    let passphrase = generate_passphrase(&options).unwrap();
    let words: Vec<&str> = passphrase.expose().split(' ').collect();
    assert_eq!(words.len(), 5);
    let numbered = words
        .iter()
        .filter(|word| word.bytes().last().is_some_and(|b| b.is_ascii_digit()))
        .count();
    assert_eq!(numbered, 1);
}

#[test]
fn generate_passphrase_custom_separator() {
    let options = PassphraseOptions {
        separator: "::".to_owned(),
        words: 4,
        ..PassphraseOptions::default()
    };
    let passphrase = generate_passphrase(&options).unwrap();
    let words: Vec<&str> = passphrase.expose().split("::").collect();
    assert_eq!(words.len(), 4);
}

#[test]
fn passphrase_entropy_bits_calculation() {
    let bits = passphrase_entropy_bits(&PassphraseOptions::default()).unwrap();
    assert!((bits - 64.624).abs() < 0.01, "entropy was {bits}");

    let with_number = passphrase_entropy_bits(&PassphraseOptions {
        include_number: true,
        ..PassphraseOptions::default()
    })
    .unwrap();
    assert!(with_number > bits);
}

#[test]
fn generate_passphrase_rejects_invalid_options() {
    for words in [0usize, 33] {
        let options = PassphraseOptions {
            words,
            ..PassphraseOptions::default()
        };
        assert_eq!(
            generate_passphrase(&options).unwrap_err(),
            GeneratorError::InvalidLength
        );
    }

    let long_separator = PassphraseOptions {
        separator: "x".repeat(17),
        ..PassphraseOptions::default()
    };
    assert_eq!(
        generate_passphrase(&long_separator).unwrap_err(),
        GeneratorError::InvalidSeparator
    );
}

#[test]
fn password_rules_spec_example() {
    let rules =
        parse_password_rules("minlength: 12; maxlength: 20; required: digit; allowed: [-_]")
            .unwrap();
    let password = generate_from_password_rules(&rules).unwrap();
    let text = password.expose();
    assert!((12..=20).contains(&text.len()));
    assert!(text.bytes().any(|byte| byte.is_ascii_digit()));
    assert!(
        text.bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-' || byte == b'_')
    );
}

#[test]
fn password_rules_complex_apple_rules() {
    let rules = parse_password_rules(
        "minlength: 14; maxlength: 18; max-consecutive: 2; required: upper; required: lower; \
         required: digit; required: [-_!@];",
    )
    .unwrap();
    for _ in 0..50 {
        let password = generate_from_password_rules(&rules).unwrap();
        let text = password.expose();
        assert!((14..=18).contains(&text.len()));
        assert!(text.bytes().any(|byte| byte.is_ascii_uppercase()));
        assert!(text.bytes().any(|byte| byte.is_ascii_lowercase()));
        assert!(text.bytes().any(|byte| byte.is_ascii_digit()));
        assert!(text.bytes().any(|byte| b"-_!@".contains(&byte)));
        assert!(!has_three_consecutive(text.as_bytes()), "run in {text}");
    }
}

#[test]
fn password_rules_bracket_literals() {
    let rules = parse_password_rules("minlength: 10; allowed: [a;b,c]; required: [;]").unwrap();
    let password = generate_from_password_rules(&rules).unwrap();
    let text = password.expose();
    assert!(text.contains(';'));
    assert!(text.bytes().all(|byte| b"a;b,c".contains(&byte)));
}

#[test]
fn password_rules_escapes_in_brackets() {
    let rules = parse_password_rules("allowed: [\\]\\\\]; minlength: 4; maxlength: 4").unwrap();
    assert_eq!(rules.allowed.as_deref(), Some(&b"]\\"[..]));
}

#[test]
fn password_rules_max_consecutive_alternates() {
    let rules =
        parse_password_rules("allowed: [ab]; minlength: 10; maxlength: 10; max-consecutive: 1")
            .unwrap();
    for _ in 0..20 {
        let password = generate_from_password_rules(&rules).unwrap();
        let text = password.expose();
        assert_eq!(text.len(), 10);
        for window in text.as_bytes().windows(2) {
            assert_ne!(window[0], window[1]);
        }
    }
}

#[test]
fn password_rules_rejects_unsatisfiable() {
    let min_over_max = parse_password_rules("minlength: 20; maxlength: 10").unwrap();
    assert_eq!(
        generate_from_password_rules(&min_over_max).unwrap_err(),
        GeneratorError::UnsatisfiableRules
    );

    assert_eq!(
        parse_password_rules("max-consecutive: 0").unwrap_err(),
        GeneratorError::UnsatisfiableRules
    );

    let single_char =
        parse_password_rules("allowed: [a]; minlength: 2; maxlength: 2; max-consecutive: 1")
            .unwrap();
    assert_eq!(
        generate_from_password_rules(&single_char).unwrap_err(),
        GeneratorError::UnsatisfiableRules
    );

    let too_many_required = parse_password_rules(
        "minlength: 2; maxlength: 2; required: lower; required: upper; required: digit",
    )
    .unwrap();
    assert_eq!(
        generate_from_password_rules(&too_many_required).unwrap_err(),
        GeneratorError::UnsatisfiableRules
    );
}

#[test]
fn password_rules_rejects_malformed() {
    assert_eq!(
        parse_password_rules("required: [abc").unwrap_err(),
        GeneratorError::InvalidRules
    );
    assert_eq!(
        parse_password_rules("allowed: []").unwrap_err(),
        GeneratorError::InvalidRules
    );
    assert_eq!(
        parse_password_rules("required: foo").unwrap_err(),
        GeneratorError::InvalidRules
    );
    assert_eq!(
        parse_password_rules("allowed: [a]b[c]").unwrap_err(),
        GeneratorError::InvalidRules
    );
}
