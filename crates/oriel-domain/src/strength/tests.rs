#![allow(clippy::unwrap_used)]

//! Strength-analyzer behavior: common-password, pattern, date, user-input, and
//! passphrase integration plus UTF-8 and redaction safety.

use super::*;
use crate::generator::{
    PassphraseOptions, PasswordOptions, generate_passphrase, generate_password,
};

fn report(password: &str) -> StrengthReport {
    estimate_strength(password, &[])
}

#[test]
fn empty_password_is_very_weak() {
    let report = estimate_strength("", &[]);
    assert_eq!(report.score, StrengthScore::VeryWeak);
    assert!((report.guesses - 1.0).abs() < f64::EPSILON);
    assert_eq!(report.feedback.warning, Some(StrengthWarning::Empty));
    assert!(!report.feedback.suggestions.is_empty());
}

#[test]
fn common_passwords_are_weak_with_warning() {
    for password in [
        "password", "123456", "qwerty", "letmein", "admin", "iloveyou", "dragon",
    ] {
        let report = report(password);
        assert!(
            report.score <= StrengthScore::Weak,
            "{password} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
        assert!(
            report.feedback.warning.is_some(),
            "{password} produced no warning"
        );
    }
}

#[test]
fn l33t_case_and_reversed_variants_stay_weak() {
    for password in ["P@ssw0rd", "drowssap", "P@55w0rd!"] {
        let report = report(password);
        assert!(
            report.score <= StrengthScore::Weak,
            "{password} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
    }
}

#[test]
fn user_inputs_lower_the_estimate() {
    let with = estimate_strength("KestrelVault2026", &["kestrel", "vault"]);
    let without = estimate_strength("KestrelVault2026", &[]);
    assert!(
        with.guesses < without.guesses,
        "with user inputs {} !< without {}",
        with.guesses,
        without.guesses
    );
    assert!(
        with.feedback.warning == Some(StrengthWarning::MatchesUserInput)
            || with
                .feedback
                .suggestions
                .contains(&StrengthSuggestion::AvoidPersonalInfo)
    );
}

#[test]
fn email_user_inputs_are_split_on_delimiters() {
    let with = estimate_strength("alice_acme99", &["alice.smith@acme.example"]);
    let without = estimate_strength("alice_acme99", &[]);
    assert!(
        with.guesses < without.guesses,
        "with user inputs {} !< without {}",
        with.guesses,
        without.guesses
    );
    assert!(
        with.feedback.warning == Some(StrengthWarning::MatchesUserInput)
            || with
                .feedback
                .suggestions
                .contains(&StrengthSuggestion::AvoidPersonalInfo)
    );
}

#[test]
fn l33t_user_inputs_are_detected() {
    let with = estimate_strength("@l1c32026", &["alice"]);
    assert!(
        with.feedback.warning == Some(StrengthWarning::MatchesUserInput)
            || with
                .feedback
                .suggestions
                .contains(&StrengthSuggestion::AvoidPersonalInfo)
    );
}

#[test]
fn keyboard_patterns_are_weak() {
    for password in ["qwertyuiop", "asdfghjkl", "1qaz2wsx", "zxcvbnm"] {
        let report = report(password);
        assert!(
            report.score <= StrengthScore::Weak,
            "{password} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
        // These strings are also entries of `COMMON_PASSWORDS`, and the cheaper
        // dictionary match wins the optimal partition, so either a keyboard or a
        // common-password warning is correct here.
        assert!(
            report.feedback.warning.is_some(),
            "{password} produced no warning"
        );
    }
    // A keyboard pattern that is not itself a common password must be reported
    // as a straight row.
    let straight = report("lkjhgfds");
    assert!(matches!(
        straight.feedback.warning,
        Some(StrengthWarning::StraightRowOfKeys | StrengthWarning::ShortKeyboardPattern)
    ));
}

#[test]
fn repeats_are_weak() {
    for password in ["aaaaaaaaaa", "abcabcabcabc"] {
        let report = report(password);
        assert!(
            report.score <= StrengthScore::Weak,
            "{password} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
    }
}

#[test]
fn sequences_are_weak() {
    for password in ["abcdefghij", "9876543210"] {
        let report = report(password);
        assert!(
            report.score <= StrengthScore::Weak,
            "{password} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
    }
}

#[test]
fn dates_and_years_are_weak() {
    for password in ["19940512", "2024-01-15", "1999"] {
        let report = report(password);
        assert!(
            report.score <= StrengthScore::Weak,
            "{password} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
    }
}

#[test]
fn eff_words_are_ranked_uniformly() {
    let first = report("abacus");
    let last = report("zoom");
    assert!(
        (first.guesses - last.guesses).abs() < f64::EPSILON,
        "abacus {} vs zoom {}",
        first.guesses,
        last.guesses
    );
    assert!(first.score <= StrengthScore::Weak);
    assert!(last.score <= StrengthScore::Weak);
}

#[test]
fn two_eff_words_are_fair() {
    let report = report("abacus-zoom");
    assert_eq!(
        report.score,
        StrengthScore::Fair,
        "guesses {}",
        report.guesses
    );
}

#[test]
fn generated_passphrase_is_very_strong() {
    let password = generate_passphrase(&PassphraseOptions::default()).unwrap();
    let report = estimate_strength(password.expose(), &[]);
    assert_eq!(
        report.score,
        StrengthScore::VeryStrong,
        "guesses {}",
        report.guesses
    );
    assert_eq!(report.feedback.warning, None);
    assert!(report.feedback.suggestions.is_empty());
}

#[test]
fn generated_password_is_very_strong() {
    let password = generate_password(&PasswordOptions::default()).unwrap();
    let report = estimate_strength(password.expose(), &[]);
    assert_eq!(
        report.score,
        StrengthScore::VeryStrong,
        "guesses {}",
        report.guesses
    );
    assert!(report.feedback.suggestions.is_empty());
}

#[test]
fn very_long_password_stays_finite() {
    let password = "a".repeat(10_000);
    let report = estimate_strength(&password, &[]);
    assert!(report.guesses.is_finite());
    assert!(report.guesses >= 1.0);
    assert!(report.guesses <= 1e300);
    assert!(report.guesses_log10.is_finite());
}

#[test]
fn multibyte_and_emoji_passwords_do_not_panic() {
    let report = report("café-日本語-🔐-2026");
    assert!(report.guesses.is_finite());
    assert!(report.guesses_log10.is_finite());
}

#[test]
fn debug_output_never_contains_the_password() {
    let password = "Zx9$Qm#7Lp@2Vk";
    let report = estimate_strength(password, &["Zx9"]);
    let debug = format!("{report:?}");
    assert!(!debug.contains(password));
    for chunk in ["Zx9$", "Qm#7", "Lp@2Vk"] {
        assert!(!debug.contains(chunk), "leaked {chunk} in {debug}");
    }
}

#[test]
fn crack_times_are_monotonic() {
    let report = report("Tr0ub4dor&3-correct-horse");
    let times = report.crack_times;
    assert!(times.online_throttled_secs > times.online_unthrottled_secs);
    assert!(times.online_unthrottled_secs > times.offline_slow_hash_secs);
    assert!(times.offline_slow_hash_secs > times.offline_fast_hash_secs);
}

#[test]
fn long_digit_run_before_date_separator_does_not_overflow() {
    let report = report("999999999999-01-01");
    assert!(report.guesses.is_finite());
    assert!(report.guesses_log10.is_finite());
}

#[test]
fn keypad_spatial_patterns_are_detected() {
    for pattern in ["7410", "8520", "9632"] {
        let report = report(pattern);
        assert!(
            report.score <= StrengthScore::Weak,
            "{pattern} scored {:?} with {} guesses",
            report.score,
            report.guesses
        );
        assert!(matches!(
            report.feedback.warning,
            Some(StrengthWarning::StraightRowOfKeys | StrengthWarning::ShortKeyboardPattern)
        ));
    }
}

#[test]
fn lowercase_l33t_does_not_suggest_capitalization() {
    let report = report("p@55w0rd");
    assert!(report.score <= StrengthScore::Weak);
    assert!(
        report
            .feedback
            .suggestions
            .contains(&StrengthSuggestion::PredictableSubstitutionsDoNotHelp)
    );
    assert!(
        !report
            .feedback
            .suggestions
            .contains(&StrengthSuggestion::CapitalizationDoesNotHelpMuch)
    );
}
