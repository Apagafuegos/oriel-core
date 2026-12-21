//! zxcvbn-algorithm password strength estimation.
//!
//! The analyzer is pure Rust with no external dependencies and no wall-clock
//! reads, so it compiles for `wasm32` and gives identical results on every
//! platform. It is a compact re-implementation of the zxcvbn idea: enumerate
//! dictionary, spatial, repeat, sequence, and date matches, then find the
//! cheapest non-overlapping partition of the password with a dynamic program.
//!
//! Passwords are always indexed by `char`, so multibyte UTF-8 and emoji never
//! panic. The returned [`StrengthReport`] contains only numbers and enums — it
//! never holds any substring of the password.
#![allow(clippy::needless_range_loop)]

mod dict;
mod matchers;
#[cfg(test)]
mod tests;

use dict::{DictKind, UserDict};
use matchers::{
    MAX_DP_CHARS, MAX_GUESSES, Match, MatchKind, bruteforce_guesses, date_matches,
    dictionary_matches, repeat_matches, sequence_matches, spatial_matches,
};

/// Coarse strength bucket derived from the estimated guess count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum StrengthScore {
    /// Fewer than `1e3` guesses.
    VeryWeak = 0,
    /// Fewer than `1e6` guesses.
    Weak = 1,
    /// Fewer than `1e8` guesses.
    Fair = 2,
    /// Fewer than `1e10` guesses.
    Strong = 3,
    /// At least `1e10` guesses.
    VeryStrong = 4,
}

impl StrengthScore {
    /// The score as a plain `u8`, for serialization boundaries.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Estimated wall-clock time to crack, in seconds, under four attacker models.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CrackTimes {
    /// Online attack behind a rate limiter of 100 guesses per hour.
    pub online_throttled_secs: f64,
    /// Online attack without throttling, 10 guesses per second.
    pub online_unthrottled_secs: f64,
    /// Offline attack against a slow hash, `1e4` guesses per second.
    pub offline_slow_hash_secs: f64,
    /// Offline attack against a fast hash, `1e10` guesses per second.
    pub offline_fast_hash_secs: f64,
}

/// The single most salient problem found in a weak password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthWarning {
    /// The password is empty.
    Empty,
    /// Matches one of the ten most common passwords.
    TopTenCommonPassword,
    /// Matches one of the hundred most common passwords.
    TopHundredCommonPassword,
    /// Matches a common password.
    CommonPassword,
    /// Is a l33t, reversed, or case variant of a common password.
    SimilarToCommonPassword,
    /// Contains one of the caller-supplied user inputs.
    MatchesUserInput,
    /// Is a straight row of adjacent keys.
    StraightRowOfKeys,
    /// Is a short or zig-zag keyboard pattern.
    ShortKeyboardPattern,
    /// Repeats one character, like `aaa`.
    RepeatsLikeAaa,
    /// Repeats a block, like `abcabc`.
    RepeatsLikeAbcAbc,
    /// Is an ascending or descending sequence, like `abc`.
    SequenceLikeAbc,
    /// Is a recent year.
    RecentYear,
    /// Is a date.
    Date,
    /// Is a single dictionary word.
    SingleWord,
}

/// An actionable improvement for a weak password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthSuggestion {
    /// Add more words to a passphrase.
    AddAnotherWord,
    /// Do not use names, emails, or other personal information.
    AvoidPersonalInfo,
    /// Do not use common words or passwords.
    AvoidCommonWords,
    /// Avoid repeated characters or blocks.
    AvoidRepeatedChars,
    /// Avoid predictable sequences.
    AvoidSequences,
    /// Avoid dates and years.
    AvoidDatesAndYears,
    /// Use a longer keyboard pattern.
    UseLongerKeyboardPattern,
    /// Capitalization barely increases the search space.
    CapitalizationDoesNotHelpMuch,
    /// Predictable l33t substitutions barely help.
    PredictableSubstitutionsDoNotHelp,
    /// Reversed words are barely harder to guess.
    ReversedWordsAreNotMuchHarder,
}

/// Warning and suggestions for a password that is not already strong.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StrengthFeedback {
    /// The dominant problem, when one was identified.
    pub warning: Option<StrengthWarning>,
    /// Deduplicated improvements, most relevant first.
    pub suggestions: Vec<StrengthSuggestion>,
}

/// The full result of [`estimate_strength`].
///
/// Contains only numeric estimates and enum values; no field ever holds the
/// password or any substring of it.
#[derive(Debug, Clone, PartialEq)]
pub struct StrengthReport {
    /// Coarse strength bucket.
    pub score: StrengthScore,
    /// Estimated number of guesses needed.
    pub guesses: f64,
    /// Base-10 logarithm of [`Self::guesses`].
    pub guesses_log10: f64,
    /// Time-to-crack estimates under four attacker models.
    pub crack_times: CrackTimes,
    /// Warning and suggestions, empty when the password is strong.
    pub feedback: StrengthFeedback,
}

/// Estimate the strength of `password`, optionally penalizing `user_inputs`
/// such as names, emails, or site domains.
#[must_use]
pub fn estimate_strength(password: &str, user_inputs: &[&str]) -> StrengthReport {
    if password.is_empty() {
        return StrengthReport {
            score: StrengthScore::VeryWeak,
            guesses: 1.0,
            guesses_log10: 0.0,
            crack_times: crack_times(1.0),
            feedback: StrengthFeedback {
                warning: Some(StrengthWarning::Empty),
                suggestions: vec![StrengthSuggestion::AddAnotherWord],
            },
        };
    }

    let chars: Vec<char> = password.chars().collect();
    let head_len = chars.len().min(MAX_DP_CHARS);
    let head = &chars[..head_len];
    let user_dict = UserDict::from_inputs(user_inputs);

    let mut matches: Vec<Match> = Vec::new();
    matches.extend(dictionary_matches(head, &user_dict));
    matches.extend(spatial_matches(head));
    matches.extend(repeat_matches(head));
    matches.extend(sequence_matches(head));
    matches.extend(date_matches(head));

    let n = head.len();
    let mut by_end: Vec<Vec<usize>> = vec![Vec::new(); n + 1];
    for (index, candidate) in matches.iter().enumerate() {
        if candidate.end <= n {
            by_end[candidate.end].push(index);
        }
    }

    let mut dp = vec![f64::INFINITY; n + 1];
    let mut from = vec![0_usize; n + 1];
    let mut via: Vec<Option<usize>> = vec![None; n + 1];
    dp[0] = 1.0;

    for end in 1..=n {
        let mut best = f64::INFINITY;
        let mut best_start = 0;
        let mut best_via = None;
        for &index in &by_end[end] {
            let candidate = &matches[index];
            if candidate.start >= end {
                continue;
            }
            let previous = dp[candidate.start];
            if previous.is_finite() {
                let combined = previous * candidate.guesses;
                if combined < best {
                    best = combined;
                    best_start = candidate.start;
                    best_via = Some(index);
                }
            }
        }
        for start in 0..end {
            let previous = dp[start];
            if !previous.is_finite() {
                continue;
            }
            let combined = previous * bruteforce_guesses(&head[start..end]);
            if combined < best {
                best = combined;
                best_start = start;
                best_via = None;
            }
        }
        dp[end] = best.clamp(1.0, MAX_GUESSES);
        from[end] = best_start;
        via[end] = best_via;
    }

    let mut guesses = dp[n];
    if chars.len() > MAX_DP_CHARS {
        guesses = (guesses * bruteforce_guesses(&chars[MAX_DP_CHARS..])).clamp(1.0, MAX_GUESSES);
    }

    let mut path: Vec<Option<usize>> = Vec::new();
    let mut end = n;
    while end > 0 {
        path.push(via[end]);
        end = from[end];
    }

    let score = score_for(guesses);
    let feedback = if score >= StrengthScore::Strong {
        StrengthFeedback::default()
    } else {
        build_feedback(&path, &matches)
    };

    StrengthReport {
        score,
        guesses,
        guesses_log10: guesses.log10(),
        crack_times: crack_times(guesses),
        feedback,
    }
}

fn score_for(guesses: f64) -> StrengthScore {
    if guesses < 1e3 {
        StrengthScore::VeryWeak
    } else if guesses < 1e6 {
        StrengthScore::Weak
    } else if guesses < 1e8 {
        StrengthScore::Fair
    } else if guesses < 1e10 {
        StrengthScore::Strong
    } else {
        StrengthScore::VeryStrong
    }
}

fn crack_times(guesses: f64) -> CrackTimes {
    CrackTimes {
        online_throttled_secs: guesses / (100.0 / 3600.0),
        online_unthrottled_secs: guesses / 10.0,
        offline_slow_hash_secs: guesses / 1e4,
        offline_fast_hash_secs: guesses / 1e10,
    }
}

fn build_feedback(path: &[Option<usize>], matches: &[Match]) -> StrengthFeedback {
    let dominant = path
        .iter()
        .flatten()
        .map(|&index| &matches[index])
        .max_by(|a, b| {
            (a.end - a.start)
                .cmp(&(b.end - b.start))
                .then_with(|| a.guesses.total_cmp(&b.guesses))
        });

    let mut warning = None;
    let mut suggestions = Vec::new();

    if let Some(dominant) = dominant {
        match &dominant.kind {
            MatchKind::Dictionary {
                kind,
                rank,
                reversed,
                l33t,
                uppercase,
            } => {
                match kind {
                    DictKind::UserInput => {
                        warning = Some(StrengthWarning::MatchesUserInput);
                        suggestions.push(StrengthSuggestion::AvoidPersonalInfo);
                    }
                    DictKind::CommonPassword => {
                        warning = Some(if *rank <= 10 {
                            StrengthWarning::TopTenCommonPassword
                        } else if *rank <= 100 {
                            StrengthWarning::TopHundredCommonPassword
                        } else {
                            StrengthWarning::CommonPassword
                        });
                        suggestions.push(StrengthSuggestion::AvoidCommonWords);
                    }
                    DictKind::EnglishWord => {
                        warning = Some(StrengthWarning::SingleWord);
                    }
                }
                suggestions.push(StrengthSuggestion::AddAnotherWord);
                if (*l33t || *reversed) && *kind != DictKind::UserInput {
                    warning = Some(StrengthWarning::SimilarToCommonPassword);
                }
                if *l33t {
                    suggestions.push(StrengthSuggestion::PredictableSubstitutionsDoNotHelp);
                }
                if *reversed {
                    suggestions.push(StrengthSuggestion::ReversedWordsAreNotMuchHarder);
                }
                if *uppercase > 1.0 {
                    suggestions.push(StrengthSuggestion::CapitalizationDoesNotHelpMuch);
                }
            }
            MatchKind::Spatial { turns } => {
                warning = Some(if *turns <= 1 {
                    StrengthWarning::StraightRowOfKeys
                } else {
                    StrengthWarning::ShortKeyboardPattern
                });
                suggestions.push(StrengthSuggestion::UseLongerKeyboardPattern);
            }
            MatchKind::Repeat { base_len } => {
                warning = Some(if *base_len == 1 {
                    StrengthWarning::RepeatsLikeAaa
                } else {
                    StrengthWarning::RepeatsLikeAbcAbc
                });
                suggestions.push(StrengthSuggestion::AvoidRepeatedChars);
            }
            MatchKind::Sequence => {
                warning = Some(StrengthWarning::SequenceLikeAbc);
                suggestions.push(StrengthSuggestion::AvoidSequences);
            }
            MatchKind::Year => {
                warning = Some(StrengthWarning::RecentYear);
                suggestions.push(StrengthSuggestion::AvoidDatesAndYears);
            }
            MatchKind::Date => {
                warning = Some(StrengthWarning::Date);
                suggestions.push(StrengthSuggestion::AvoidDatesAndYears);
            }
        }
    }

    let mut unique = Vec::new();
    for suggestion in suggestions {
        if !unique.contains(&suggestion) {
            unique.push(suggestion);
        }
    }
    if warning.is_none() && unique.is_empty() {
        unique.push(StrengthSuggestion::AddAnotherWord);
    }

    StrengthFeedback {
        warning,
        suggestions: unique,
    }
}
