//! Embedded EFF Large Wordlist used for diceware passphrases.
//!
//! The file is committed verbatim next to this crate and never modified at
//! runtime; the slice returned by [`eff_words`] is initialized once and shared
//! for the lifetime of the process.

use std::sync::OnceLock;

/// Number of entries in the EFF Large Wordlist.
pub const EFF_WORDLIST_LEN: usize = 7_776;

/// Raw wordlist text, embedded at compile time.
const EFF_LARGE_WORDLIST: &str = include_str!("../../data/eff_large_wordlist.txt");

static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// The EFF Large Wordlist, sorted ascending, with blank lines removed.
pub(crate) fn eff_words() -> &'static [&'static str] {
    WORDS.get_or_init(|| {
        EFF_LARGE_WORDLIST
            .split('\n')
            .filter(|line| !line.is_empty())
            .collect()
    })
}

/// One-based rank of `word` in the EFF Large Wordlist.
///
/// Words are strictly sorted, so this is a binary search. Returns `None` when
/// the word is not part of the list. The strength analyzer (task 3.3c) reuses
/// this to estimate how many words a passphrase actually draws from.
#[allow(dead_code)]
pub(crate) fn eff_word_rank(word: &str) -> Option<usize> {
    eff_words().binary_search(&word).ok().map(|index| index + 1)
}
