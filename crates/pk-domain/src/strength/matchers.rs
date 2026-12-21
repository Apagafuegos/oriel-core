//! Candidate-match generators for the zxcvbn-style strength analyzer.
//!
//! Every matcher works on `&[char]` so multibyte UTF-8 and emoji passwords are
//! indexed by character, never by byte offset. All matchers are pure and
//! bounded: callers pass at most [`MAX_DP_CHARS`] characters.
#![allow(clippy::needless_range_loop)]

use crate::strength::dict::{
    DictKind, UserDict, has_l33t, l33t_substitutions, l33t_variants, lookup_word,
    uppercase_variations,
};

/// Maximum number of characters fed to the dynamic-programming solver.
pub(crate) const MAX_DP_CHARS: usize = 128;

/// Upper clamp for every guess estimate, keeping all arithmetic finite.
pub(crate) const MAX_GUESSES: f64 = 1e300;

/// Fixed reference year; never read from the wall clock.
pub(crate) const REFERENCE_YEAR: i32 = 2026;

/// Maximum substring length probed against the user/common dictionaries.
const MAX_DICT_LEN: usize = 32;

/// Minimum and maximum substring length probed against the EFF wordlist.
const MIN_WORD_LEN: usize = 3;
const MAX_WORD_LEN: usize = 24;

/// Minimum substring length probed against the user/common dictionaries.
const MIN_DICT_LEN: usize = 2;

/// A candidate match over a `&[char]` slice; `end` is exclusive.
#[derive(Debug, Clone)]
pub(crate) struct Match {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) kind: MatchKind,
    pub(crate) guesses: f64,
}

/// Classification and per-kind detail of a [`Match`].
#[derive(Debug, Clone)]
pub(crate) enum MatchKind {
    Dictionary {
        kind: DictKind,
        rank: usize,
        reversed: bool,
        l33t: bool,
        uppercase: f64,
    },
    Spatial {
        turns: usize,
    },
    Repeat {
        base_len: usize,
    },
    Sequence,
    Year,
    Date,
}

/// Enumerate dictionary matches: direct, reversed, and l33t-decoded.
///
/// A match may additionally consume one trailing separator character for free,
/// which keeps passphrase separators from inflating a two-word estimate.
pub(crate) fn dictionary_matches(chars: &[char], user_dict: &UserDict) -> Vec<Match> {
    let n = chars.len();
    let mut out = Vec::new();
    for start in 0..n {
        let max_len = (n - start).min(MAX_DICT_LEN);
        for len in MIN_DICT_LEN..=max_len {
            let end = start + len;
            let slice = &chars[start..end];
            let lower: String = slice.iter().flat_map(|c| c.to_lowercase()).collect();
            let uppercase = uppercase_variations(slice);

            if let Some((kind, rank)) = lookup_word(&lower, user_dict)
                && (kind != DictKind::EnglishWord || (MIN_WORD_LEN..=MAX_WORD_LEN).contains(&len))
            {
                push_dict(
                    &mut out, chars, start, end, kind, rank, false, false, uppercase, 1.0,
                );
            }

            if len >= 4 {
                let reversed: String = lower.chars().rev().collect();
                if let Some((kind, rank)) = lookup_word(&reversed, user_dict)
                    && (kind != DictKind::EnglishWord
                        || (MIN_WORD_LEN..=MAX_WORD_LEN).contains(&len))
                {
                    push_dict(
                        &mut out, chars, start, end, kind, rank, true, false, uppercase, 1.0,
                    );
                }
            }

            if len <= MAX_WORD_LEN && has_l33t(&lower) {
                let substitutions = l33t_substitutions(&lower);
                let factor = 2.0_f64.powi(substitutions as i32);
                for variant in l33t_variants(&lower) {
                    if variant == lower {
                        continue;
                    }
                    if let Some((kind, rank)) = lookup_word(&variant, user_dict) {
                        push_dict(
                            &mut out, chars, start, end, kind, rank, false, true, uppercase, factor,
                        );
                        break;
                    }
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn push_dict(
    out: &mut Vec<Match>,
    chars: &[char],
    start: usize,
    end: usize,
    kind: DictKind,
    rank: usize,
    reversed: bool,
    l33t: bool,
    uppercase: f64,
    l33t_factor: f64,
) {
    let base = rank as f64;
    let reversal = if reversed { 2.0 } else { 1.0 };
    let guesses = (base * uppercase * l33t_factor * reversal).clamp(1.0, MAX_GUESSES);
    out.push(Match {
        start,
        end,
        kind: MatchKind::Dictionary {
            kind,
            rank,
            reversed,
            l33t,
            uppercase,
        },
        guesses,
    });
    // Consume a single trailing separator for free so `word-word` scores as two
    // words rather than two words plus an expensive symbol.
    if end < chars.len() && !chars[end].is_alphanumeric() {
        out.push(Match {
            start,
            end: end + 1,
            kind: MatchKind::Dictionary {
                kind,
                rank,
                reversed,
                l33t,
                uppercase,
            },
            guesses,
        });
    }
}

/// Enumerate runs of adjacent keys on the QWERTY and numeric-keypad graphs.
pub(crate) fn spatial_matches(chars: &[char]) -> Vec<Match> {
    let mut out = Vec::new();
    for graph in [0_u8, 1] {
        spatial_matches_for_graph(chars, graph, &mut out);
    }
    out
}

fn spatial_matches_for_graph(chars: &[char], graph: u8, out: &mut Vec<Match>) {
    let n = chars.len();
    for start in 0..n {
        let Some(mut prev_pos) = spatial_pos_in_graph(chars[start], graph) else {
            continue;
        };
        let mut prev_dir = (0_i32, 0_i32);
        let mut turns = 0_usize;
        let mut shifted = usize::from(graph == 0 && is_shifted(chars[start]));
        for end in start + 1..n {
            let current = chars[end];
            let Some(curr_pos) = spatial_pos_in_graph(current, graph) else {
                break;
            };
            let Some(dir) = pos_adjacent(graph, prev_pos, curr_pos) else {
                break;
            };
            if dir != prev_dir {
                turns += 1;
                prev_dir = dir;
            }
            if graph == 0 && is_shifted(current) {
                shifted += 1;
            }
            prev_pos = curr_pos;
            let len = end - start + 1;
            if len >= 3 {
                let turns = turns.max(1);
                out.push(Match {
                    start,
                    end: end + 1,
                    kind: MatchKind::Spatial { turns },
                    guesses: spatial_guesses(graph, len, turns, shifted),
                });
            }
        }
    }
}

/// A character's `(row, column)` on one of the spatial graphs.
type Pos = (usize, usize);

const QWERTY_ROWS: [&str; 4] = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
];
const KEYPAD_ROWS: [&str; 4] = ["789", "456", "123", "0"];

fn normalize_key(c: char) -> char {
    match c {
        '~' => '`',
        '!' => '1',
        '@' => '2',
        '#' => '3',
        '$' => '4',
        '%' => '5',
        '^' => '6',
        '&' => '7',
        '*' => '8',
        '(' => '9',
        ')' => '0',
        '_' => '-',
        '+' => '=',
        '{' => '[',
        '}' => ']',
        '|' => '\\',
        ':' => ';',
        '"' => '\'',
        '<' => ',',
        '>' => '.',
        '?' => '/',
        other => other.to_ascii_lowercase(),
    }
}

/// Position of a key within a specific spatial graph (`0` = QWERTY, `1` = keypad).
fn spatial_pos_in_graph(c: char, graph: u8) -> Option<Pos> {
    if graph == 0 {
        let key = normalize_key(c);
        for (row, line) in QWERTY_ROWS.iter().enumerate() {
            if let Some(col) = line.chars().position(|k| k == key) {
                return Some((row, col));
            }
        }
    } else if c.is_ascii_digit() {
        for (row, line) in KEYPAD_ROWS.iter().enumerate() {
            if let Some(col) = line.chars().position(|k| k == c) {
                return Some((row, col));
            }
        }
    }
    None
}

fn is_shifted(c: char) -> bool {
    c.is_ascii_uppercase() || normalize_key(c) != c
}

/// Direction delta when two positions are adjacent on `graph`.
fn pos_adjacent(graph: u8, (row_a, col_a): Pos, (row_b, col_b): Pos) -> Option<(i32, i32)> {
    let drow = row_b as i32 - row_a as i32;
    let dcol = col_b as i32 - col_a as i32;
    let adjacent = match graph {
        0 => {
            (drow == 0 && dcol.abs() == 1)
                || (drow == 1 && matches!(dcol, -1 | 0))
                || (drow == -1 && matches!(dcol, 0 | 1))
        }
        _ => {
            (drow == 0 && dcol.abs() == 1)
                || (dcol == 0 && drow.abs() == 1)
                // Keypad `0` sits beneath `1` and `2` on standard layouts.
                || (row_a == 2 && row_b == 3 && matches!(col_a, 0 | 1) && col_b == 0)
                || (row_a == 3 && row_b == 2 && col_a == 0 && matches!(col_b, 0 | 1))
        }
    };
    adjacent.then_some((drow, dcol))
}

fn spatial_guesses(graph: u8, len: usize, turns: usize, shifted: usize) -> f64 {
    let (starting, degree): (f64, f64) = if graph == 0 {
        (94.0, 4.596)
    } else {
        (15.0, 5.07)
    };
    let mut guesses = 0.0;
    for i in 2..=len {
        let possible_turns = turns.min(i - 1);
        for j in 1..=possible_turns {
            guesses += binomial(i - 1, j - 1) * starting * degree.powi(j as i32);
        }
    }
    if shifted > 0 {
        let factor = if shifted == 1 && turns <= 2 {
            2.0
        } else {
            let mut sum = 0.0;
            for k in 0..=shifted.min(5) {
                sum += binomial(shifted, k);
            }
            sum.max(1.0)
        };
        guesses *= factor;
    }
    guesses.clamp(1.0, MAX_GUESSES)
}

fn binomial(n: usize, k: usize) -> f64 {
    if k > n {
        return 0.0;
    }
    let k = k.min(n - k);
    let mut result = 1.0;
    for i in 0..k {
        result = result * (n - i) as f64 / (i + 1) as f64;
    }
    result
}

/// Detect single-character and multi-character repeats such as `aaaa` and
/// `abcabcabc`.
pub(crate) fn repeat_matches(chars: &[char]) -> Vec<Match> {
    let n = chars.len();
    let mut out = Vec::new();
    for start in 0..n {
        for unit_len in 1..=16.min(n - start) {
            let unit = &chars[start..start + unit_len];
            let mut repeats = 1;
            loop {
                let next_start = start + repeats * unit_len;
                let next_end = next_start + unit_len;
                if next_end <= n && chars[next_start..next_end] == *unit {
                    repeats += 1;
                } else {
                    break;
                }
            }
            let total = repeats * unit_len;
            let valid = if unit_len == 1 {
                repeats >= 3
            } else {
                repeats >= 2 && total >= 4
            };
            if !valid {
                continue;
            }
            let base = if unit_len == 1 {
                char_cardinality(unit[0])
            } else {
                bruteforce_guesses(unit)
            };
            out.push(Match {
                start,
                end: start + total,
                kind: MatchKind::Repeat { base_len: unit_len },
                guesses: (base * repeats as f64).clamp(1.0, MAX_GUESSES),
            });
        }
    }
    out
}

/// Detect ascending or descending ASCII runs such as `abcdef` and `987654`.
pub(crate) fn sequence_matches(chars: &[char]) -> Vec<Match> {
    let n = chars.len();
    let mut out = Vec::new();
    for start in 0..n {
        for ascending in [true, false] {
            let step = if ascending { 1_i32 } else { -1_i32 };
            let mut end = start + 1;
            while end < n {
                let prev = chars[end - 1];
                let current = chars[end];
                let adjacent = same_class(prev, current)
                    && (current as i32 - prev as i32) == step
                    && is_ascii_class(prev);
                if !adjacent {
                    break;
                }
                end += 1;
            }
            let len = end - start;
            if len < 3 {
                continue;
            }
            let base = if matches!(chars[start], 'a' | 'A' | '0' | '1' | '9' | 'z' | 'Z') {
                4.0
            } else if chars[start].is_ascii_digit() {
                10.0
            } else {
                26.0
            };
            let mut guesses = base * len as f64;
            if !ascending {
                guesses *= 2.0;
            }
            out.push(Match {
                start,
                end,
                kind: MatchKind::Sequence,
                guesses: guesses.clamp(1.0, MAX_GUESSES),
            });
        }
    }
    out
}

/// Detect standalone years, separated dates, and compact numeric dates.
pub(crate) fn date_matches(chars: &[char]) -> Vec<Match> {
    let n = chars.len();
    let mut out = Vec::new();

    for start in 0..n.saturating_sub(3) {
        if (start..start + 4).all(|i| chars[i].is_ascii_digit()) {
            let year = digits_to_int(&chars[start..start + 4]);
            if (1900..=2050).contains(&year) {
                out.push(Match {
                    start,
                    end: start + 4,
                    kind: MatchKind::Year,
                    guesses: year_guesses(year),
                });
            }
        }
    }

    for start in 0..n {
        if !chars[start].is_ascii_digit() {
            continue;
        }
        let Some((first, after_first)) = digit_run(chars, start) else {
            continue;
        };
        if !is_date_separator(chars.get(after_first).copied()) {
            continue;
        }
        let Some((second, after_second)) = digit_run(chars, after_first + 1) else {
            continue;
        };
        if !is_date_separator(chars.get(after_second).copied()) {
            continue;
        }
        let Some((third, end)) = digit_run(chars, after_second + 1) else {
            continue;
        };
        if let Some(year) = resolve_date(first, second, third) {
            out.push(Match {
                start,
                end,
                kind: MatchKind::Date,
                guesses: (365.0 * year_space(year) * 4.0).clamp(1.0, MAX_GUESSES),
            });
        }
    }

    for start in 0..n {
        for len in [6_usize, 8] {
            let end = start + len;
            if end > n || !(start..end).all(|i| chars[i].is_ascii_digit()) {
                continue;
            }
            let digits = &chars[start..end];
            if let Some(year) = resolve_compact(digits) {
                out.push(Match {
                    start,
                    end,
                    kind: MatchKind::Date,
                    guesses: (365.0 * year_space(year)).clamp(1.0, MAX_GUESSES),
                });
            }
        }
    }

    out
}

fn digit_run(chars: &[char], start: usize) -> Option<(&[char], usize)> {
    let mut end = start;
    while end < chars.len() && chars[end].is_ascii_digit() {
        end += 1;
    }
    if end == start {
        None
    } else {
        Some((&chars[start..end], end))
    }
}

fn is_date_separator(c: Option<char>) -> bool {
    matches!(c, Some('-' | '/' | '.' | '_' | ' '))
}

fn digits_to_int(digits: &[char]) -> i32 {
    digits.iter().fold(0_i32, |acc, c| {
        acc.saturating_mul(10)
            .saturating_add(*c as i32 - '0' as i32)
    })
}

fn year_space(year: i32) -> f64 {
    (year - REFERENCE_YEAR).abs().max(20) as f64
}

fn year_guesses(year: i32) -> f64 {
    year_space(year).clamp(1.0, MAX_GUESSES)
}

fn valid_year(year: i32) -> bool {
    (1900..=2050).contains(&year)
}

fn valid_month(month: i32) -> bool {
    (1..=12).contains(&month)
}

fn valid_day(day: i32) -> bool {
    (1..=31).contains(&day)
}

fn two_digit_year(value: i32) -> i32 {
    if value <= 50 {
        2000 + value
    } else {
        1900 + value
    }
}

fn resolve_date(first: &[char], second: &[char], third: &[char]) -> Option<i32> {
    if first.len() > 4 || second.len() > 2 || third.len() > 4 {
        return None;
    }
    let a = digits_to_int(first);
    let b = digits_to_int(second);
    let c = digits_to_int(third);
    if first.len() == 4 && valid_year(a) {
        if valid_month(b) && valid_day(c) {
            return Some(a);
        }
        if valid_month(c) && valid_day(b) {
            return Some(a);
        }
        return None;
    }
    if third.len() == 4 && valid_year(c) {
        if (valid_month(a) && valid_day(b)) || (valid_month(b) && valid_day(a)) {
            return Some(c);
        }
        return None;
    }
    if first.len() == 2 && second.len() == 2 && third.len() == 2 {
        let year = two_digit_year(a);
        if valid_month(b) && valid_day(c) {
            return Some(year);
        }
        let year = two_digit_year(c);
        if valid_month(a) && valid_day(b) {
            return Some(year);
        }
    }
    None
}

fn resolve_compact(digits: &[char]) -> Option<i32> {
    match digits.len() {
        8 => {
            let y = digits_to_int(&digits[0..4]);
            let m = digits_to_int(&digits[4..6]);
            let d = digits_to_int(&digits[6..8]);
            if valid_year(y) && valid_month(m) && valid_day(d) {
                return Some(y);
            }
            let d = digits_to_int(&digits[0..2]);
            let m = digits_to_int(&digits[2..4]);
            let y = digits_to_int(&digits[4..8]);
            if valid_year(y) && valid_month(m) && valid_day(d) {
                return Some(y);
            }
            let m = digits_to_int(&digits[0..2]);
            let d = digits_to_int(&digits[2..4]);
            if valid_year(y) && valid_month(m) && valid_day(d) {
                return Some(y);
            }
            None
        }
        6 => {
            let y = two_digit_year(digits_to_int(&digits[0..2]));
            let m = digits_to_int(&digits[2..4]);
            let d = digits_to_int(&digits[4..6]);
            if valid_month(m) && valid_day(d) {
                return Some(y);
            }
            let d = digits_to_int(&digits[0..2]);
            let m = digits_to_int(&digits[2..4]);
            let y = two_digit_year(digits_to_int(&digits[4..6]));
            if valid_month(m) && valid_day(d) {
                return Some(y);
            }
            None
        }
        _ => None,
    }
}

/// Guess cost of brute-forcing `slice` at its character-class cardinality.
pub(crate) fn bruteforce_guesses(slice: &[char]) -> f64 {
    if slice.is_empty() {
        return 1.0;
    }
    let mut cardinality: f64 = 0.0;
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    let mut other = false;
    for c in slice {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if c.is_ascii() {
            symbol = true;
        } else {
            other = true;
        }
    }
    if lower {
        cardinality += 26.0;
    }
    if upper {
        cardinality += 26.0;
    }
    if digit {
        cardinality += 10.0;
    }
    if symbol {
        cardinality += 33.0;
    }
    if other {
        cardinality += 100.0;
    }
    if cardinality == 0.0 {
        cardinality = 1.0;
    }
    cardinality.powi(slice.len() as i32).clamp(1.0, MAX_GUESSES)
}

fn char_cardinality(c: char) -> f64 {
    if c.is_ascii_lowercase() || c.is_ascii_uppercase() {
        26.0
    } else if c.is_ascii_digit() {
        10.0
    } else if c.is_ascii() {
        33.0
    } else {
        100.0
    }
}

fn is_ascii_class(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn same_class(a: char, b: char) -> bool {
    (a.is_ascii_lowercase() && b.is_ascii_lowercase())
        || (a.is_ascii_uppercase() && b.is_ascii_uppercase())
        || (a.is_ascii_digit() && b.is_ascii_digit())
}
