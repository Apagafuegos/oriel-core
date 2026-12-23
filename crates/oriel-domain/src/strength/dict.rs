//! Static and user-derived dictionaries plus l33t/case variation helpers for
//! the zxcvbn-style strength analyzer.
//!
//! Nothing in this module allocates per-character state that outlives a call,
//! and no function ever stores or returns password material beyond the bounded
//! substring it was handed.

/// Dictionary a candidate substring was matched against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DictKind {
    /// A token derived from the caller-supplied `user_inputs`.
    UserInput,
    /// An entry of [`COMMON_PASSWORDS`].
    CommonPassword,
    /// An entry of the embedded EFF Large Wordlist.
    EnglishWord,
}

/// Uniform guess cost for an EFF Large Wordlist entry.
///
/// The EFF list is stored alphabetically, not by frequency, so using the
/// alphabetical index would unfairly price `"abacus"` (index 0) far below
/// `"zoom"` (index 7775). Every EFF word therefore costs the median rank
/// `7_776 / 2 = 3_888` guesses.
pub(crate) const ENGLISH_WORD_GUESSES: usize = 3_888;

/// Most-common breached passwords in rank order (index 0 is rank 1).
///
/// All entries are lowercase ASCII so lookups can compare a pre-lowercased
/// substring directly.
pub(crate) const COMMON_PASSWORDS: &[&str] = &[
    "123456",
    "password",
    "12345678",
    "qwerty",
    "123456789",
    "12345",
    "1234",
    "111111",
    "1234567",
    "dragon",
    "123123",
    "baseball",
    "abc123",
    "football",
    "monkey",
    "letmein",
    "696969",
    "shadow",
    "master",
    "666666",
    "qwertyuiop",
    "123321",
    "mustang",
    "1234567890",
    "michael",
    "654321",
    "superman",
    "1qaz2wsx",
    "7777777",
    "121212",
    "000000",
    "qazwsx",
    "123qwe",
    "killer",
    "trustno1",
    "jordan",
    "jennifer",
    "zxcvbnm",
    "asdfgh",
    "hunter",
    "buster",
    "soccer",
    "harley",
    "batman",
    "andrew",
    "tigger",
    "sunshine",
    "iloveyou",
    "2000",
    "charlie",
    "robert",
    "thomas",
    "hockey",
    "ranger",
    "daniel",
    "starwars",
    "klaster",
    "112233",
    "george",
    "computer",
    "michelle",
    "jessica",
    "pepper",
    "1111",
    "zxcvbn",
    "555555",
    "11111111",
    "131313",
    "freedom",
    "777777",
    "pass",
    "maggie",
    "159753",
    "aaaaaa",
    "ginger",
    "princess",
    "joshua",
    "cheese",
    "amanda",
    "summer",
    "love",
    "ashley",
    "nicole",
    "chelsea",
    "biteme",
    "matthew",
    "access",
    "yankees",
    "987654321",
    "dallas",
    "austin",
    "thunder",
    "taylor",
    "matrix",
    "admin",
    "welcome",
    "login",
    "secret",
    "qwerty123",
    "passw0rd",
    "password1",
    "password123",
    "p@ssword",
    "p@ssw0rd",
    "changeme",
    "root",
    "toor",
    "guest",
    "default",
    "test",
    "testing",
    "qwerty1",
    "asdfghjkl",
    "correct",
    "horse",
    "battery",
    "staple",
    "spring",
    "winter",
    "autumn",
    "monday",
    "friday",
    "january",
    "december",
    "coffee",
    "banana",
    "orange",
    "purple",
    "silver",
    "golden",
    "google",
    "amazon",
    "github",
    "apple",
    "microsoft",
    "bitcoin",
    "crypto",
    "vault",
    "keeper",
    "manager",
    "internet",
    "samsung",
    "linux",
    "ubuntu",
    "windows",
    "android",
    "iphone",
    "laptop",
    "desktop",
    "keyboard",
    "router",
    "server",
    "network",
    "firewall",
    "gateway",
    "binary",
    "cipher",
    "matrix1",
    "gandalf",
    "hogwarts",
    "pokemon",
    "pikachu",
    "naruto",
    "goku",
    "mario",
    "zelda",
    "minecraft",
    "roblox",
    "fortnite",
    "overwatch",
    "skyrim",
    "portal",
    "tetris",
    "pacman",
    "dragon1",
    "dragon123",
    "monkey1",
    "monkey123",
    "football1",
    "baseball1",
    "soccer1",
    "hockey1",
    "basketball",
    "swimming",
    "running",
    "cycling",
    "camping",
    "fishing",
    "hunting",
    "champion",
    "winner",
    "victory",
    "trophy",
    "kingdom",
    "empire",
    "hercules",
    "achilles",
    "apollo",
    "athena",
    "poseidon",
    "hades",
    "zeus",
    "operator",
    "postgres",
    "mysql",
    "mongodb",
    "docker",
    "jenkins",
    "gitlab",
    "slack",
    "discord",
    "facebook",
    "instagram",
    "twitter",
    "linkedin",
    "youtube",
    "netflix",
    "spotify",
    "paypal",
    "yahoo",
    "gmail",
    "outlook",
    "1q2w3e4r",
    "1q2w3e",
    "q1w2e3r4",
    "qazxsw",
    "1234qwer",
    "qwer1234",
    "abc12345",
    "a1b2c3",
    "pass123",
    "secret1",
    "admin123",
    "root123",
    "test123",
    "demo",
    "temp",
    "temp123",
    "user",
    "user123",
    "master1",
    "shadow1",
    "michael1",
    "jordan23",
    "superman1",
    "trustno1!",
    "whatever",
    "nothing",
    "something",
    "letmein1",
    "welcome1",
    "welcome123",
    "qwertyui",
    "asdf",
    "zxcvb",
    "poiuyt",
    "lkjhgf",
    "mnbvcx",
    "987654",
    "456789",
    "321654",
    "147258",
    "159357",
    "2580",
    "0000",
    "9999",
    "8888",
    "7777",
    "6666",
    "5555",
    "4444",
    "3333",
    "2222",
    "111",
    "222",
    "333",
    "444",
    "555",
    "666",
    "777",
    "888",
    "999",
    "000",
];

/// Lowercase tokens derived from the caller's `user_inputs`.
#[derive(Debug, Clone, Default)]
pub(crate) struct UserDict {
    tokens: Vec<String>,
}

impl UserDict {
    /// Build a ranked token list from raw user inputs.
    ///
    /// Each input is lowercased as a whole and additionally split on every
    /// non-alphanumeric delimiter so `"alice.smith@acme.example"` yields
    /// `alice`, `smith`, `acme`, and `example`. Tokens shorter than three
    /// characters are dropped and duplicates keep their first rank.
    pub(crate) fn from_inputs(inputs: &[&str]) -> Self {
        let mut tokens: Vec<String> = Vec::new();
        for input in inputs {
            let lowered = input.to_lowercase();
            push_token(&mut tokens, &lowered);
            for token in lowered.split(|c: char| !c.is_alphanumeric()) {
                push_token(&mut tokens, token);
            }
        }
        Self { tokens }
    }

    /// One-based rank of `word`, or `None` when it is not a user token.
    pub(crate) fn rank(&self, word: &str) -> Option<usize> {
        self.tokens
            .iter()
            .position(|token| token == word)
            .map(|index| index + 1)
    }
}

fn push_token(tokens: &mut Vec<String>, token: &str) {
    if token.chars().count() >= 3 && !tokens.iter().any(|existing| existing == token) {
        tokens.push(token.to_owned());
    }
}

/// Resolve a lowercased substring against the user, common, and EFF
/// dictionaries, in that priority order.
///
/// Returns the dictionary kind and a one-based rank; EFF words always report
/// [`ENGLISH_WORD_GUESSES`] so alphabetical position cannot leak into scoring.
pub(crate) fn lookup_word(word_lower: &str, user_dict: &UserDict) -> Option<(DictKind, usize)> {
    if let Some(rank) = user_dict.rank(word_lower) {
        return Some((DictKind::UserInput, rank));
    }
    if let Some(index) = COMMON_PASSWORDS
        .iter()
        .position(|entry| *entry == word_lower)
    {
        return Some((DictKind::CommonPassword, index + 1));
    }
    if crate::generator::eff_word_rank(word_lower).is_some() {
        return Some((DictKind::EnglishWord, ENGLISH_WORD_GUESSES));
    }
    None
}

/// Substitution options for a l33t character; empty when the character is not
/// a l33t substitution.
fn l33t_options(c: char) -> &'static [char] {
    match c {
        '@' | '4' => &['a'],
        '8' => &['b'],
        '3' => &['e'],
        '!' => &['i'],
        '1' => &['i', 'l'],
        '0' => &['o'],
        '$' | '5' => &['s'],
        '7' | '+' => &['t'],
        '2' => &['z'],
        _ => &[],
    }
}

/// Whether `word` contains at least one l33t substitution character.
pub(crate) fn has_l33t(word: &str) -> bool {
    word.chars().any(|c| !l33t_options(c).is_empty())
}

/// Number of l33t substitution characters in `word`, capped at ten.
pub(crate) fn l33t_substitutions(word: &str) -> usize {
    word.chars()
        .filter(|c| !l33t_options(*c).is_empty())
        .count()
        .min(10)
}

/// Decode every bounded l33t variant of `word`.
///
/// At most eight variants are produced so a pathological input cannot blow up
/// the matcher; `'1'` is the only character with two readings.
pub(crate) fn l33t_variants(word: &str) -> Vec<String> {
    const MAX_VARIANTS: usize = 8;
    let mut variants: Vec<String> = vec![String::new()];
    for c in word.chars() {
        let options = l33t_options(c);
        if options.is_empty() {
            for variant in &mut variants {
                variant.push(c);
            }
            continue;
        }
        let mut next: Vec<String> = Vec::new();
        'outer: for base in &variants {
            for &option in options {
                let mut candidate = base.clone();
                candidate.push(option);
                next.push(candidate);
                if next.len() >= MAX_VARIANTS {
                    break 'outer;
                }
            }
        }
        variants = next;
    }
    variants
}

/// zxcvbn-style uppercase variation factor for a matched substring.
///
/// All-lowercase (or letter-free) text scores `1.0`, all-uppercase and
/// capitalized text score `2.0`, and genuinely mixed case scores the binomial
/// sum `sum_{k=1..=min(U, L)} C(U + L, k)`.
pub(crate) fn uppercase_variations(chars: &[char]) -> f64 {
    let upper = chars.iter().filter(|c| c.is_uppercase()).count();
    let lower = chars.iter().filter(|c| c.is_lowercase()).count();
    if upper == 0 {
        return 1.0;
    }
    if lower == 0 {
        return 2.0;
    }
    if upper == 1 && chars.first().is_some_and(|c| c.is_uppercase()) {
        return 2.0;
    }
    let total = upper + lower;
    let mut sum = 0.0;
    let mut binomial = 1.0;
    for k in 1..=upper.min(lower) {
        binomial = binomial * (total - k + 1) as f64 / k as f64;
        sum += binomial;
    }
    sum.max(2.0)
}
