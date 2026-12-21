//! Bitwarden's six URI match rules, applied to one target URL at a time.
//!
//! Everything here is a pure function of its arguments: no I/O, no clocks, no
//! mutable global state.

use regex::RegexBuilder;

use super::EquivalentDomains;
use super::domain::{ParsedUri, parse_uri, registrable_domain};
use crate::models::{LoginUri, UriMatchRule};

/// Longest stored pattern accepted by the `Regex` rule. Longer patterns are a
/// non-match rather than a compile attempt.
const MAX_REGEX_PATTERN_BYTES: usize = 4096;

/// Compiled-size cap handed to the `regex` engine for both the main program and
/// its lazy DFA, in bytes.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// `DomainMatchBlacklist` in Bitwarden: `script.google.com` serves arbitrary
/// user content, so a saved `google.com` login must never autofill there.
const DOMAIN_MATCH_BLACKLIST_DOMAIN: &str = "google.com";
const DOMAIN_MATCH_BLACKLIST_HOST: &str = "script.google.com";

/// One stored URI that matched a target URL, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UriMatch {
    /// Index of the matching entry in the `item_uris` slice.
    pub uri_index: usize,
    /// The rule that matched.
    pub rule: UriMatchRule,
    /// `true` when the stored URI is `https` and the target is `http`.
    pub scheme_downgrade: bool,
    /// `true` when the target host equals the stored URI's host.
    pub exact_host_match: bool,
}

/// The result of matching one target URL against a login's stored URIs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UriMatchOutcome {
    pub matched: bool,
    /// Every stored URI that matched, in input order.
    pub matches: Vec<UriMatch>,
}

impl UriMatchOutcome {
    /// The best match: prefer a non-downgrade exact-host match, then any
    /// non-downgrade match, then the first. `None` when nothing matched.
    pub fn best(&self) -> Option<&UriMatch> {
        if let Some(found) = self
            .matches
            .iter()
            .find(|candidate| !candidate.scheme_downgrade && candidate.exact_host_match)
        {
            return Some(found);
        }
        if let Some(found) = self
            .matches
            .iter()
            .find(|candidate| !candidate.scheme_downgrade)
        {
            return Some(found);
        }
        self.matches.first()
    }
}

/// Match `target_url` against every stored URI of a login.
pub fn match_uris(
    target_url: &str,
    item_uris: &[LoginUri],
    default_rule: UriMatchRule,
    equivalent_domains: &EquivalentDomains,
) -> UriMatchOutcome {
    let Some(target) = parse_uri(target_url) else {
        return UriMatchOutcome::default();
    };

    let mut outcome = UriMatchOutcome::default();
    for (uri_index, item_uri) in item_uris.iter().enumerate() {
        let rule = item_uri
            .match_rule
            .clone()
            .unwrap_or_else(|| default_rule.clone());
        let Some(saved) = parse_uri(&item_uri.uri) else {
            continue;
        };
        if !rule_matches(
            &rule,
            &target,
            &saved,
            &item_uri.uri,
            target_url,
            equivalent_domains,
        ) {
            continue;
        }
        outcome.matches.push(UriMatch {
            uri_index,
            rule,
            scheme_downgrade: is_scheme_downgrade(&target, &saved),
            exact_host_match: is_exact_host_match(&target, &saved),
        });
    }
    outcome.matched = !outcome.matches.is_empty();
    outcome
}

/// Whether `rule` matches the already-parsed target against the saved URI.
fn rule_matches(
    rule: &UriMatchRule,
    target: &ParsedUri,
    saved: &ParsedUri,
    saved_raw: &str,
    target_url: &str,
    equivalent_domains: &EquivalentDomains,
) -> bool {
    match rule {
        UriMatchRule::Never | UriMatchRule::Other(_) => false,
        UriMatchRule::BaseDomain => matches_base_domain(target, saved, equivalent_domains),
        UriMatchRule::Host => matches_host(target, saved),
        UriMatchRule::StartsWith => target_url.starts_with(saved_raw.trim()),
        UriMatchRule::Exact => target_url == saved_raw.trim(),
        UriMatchRule::Regex => matches_regex(saved_raw.trim(), target_url),
    }
}

/// `BaseDomain`: registrable-domain equality, widened by equivalent domains.
fn matches_base_domain(
    target: &ParsedUri,
    saved: &ParsedUri,
    equivalent_domains: &EquivalentDomains,
) -> bool {
    // `androidapp://` has no host, so fall back to package-name equality. This
    // only narrows matching, which keeps the default rule usable on Android.
    if let Some(saved_package) = saved.android_package.as_deref() {
        return target.android_package.as_deref() == Some(saved_package);
    }

    let (Some(target_host), Some(saved_host)) = (target.host.as_deref(), saved.host.as_deref())
    else {
        return false;
    };
    let (Some(target_domain), Some(saved_domain)) = (
        registrable_domain(target_host),
        registrable_domain(saved_host),
    ) else {
        return false;
    };

    if saved_domain == DOMAIN_MATCH_BLACKLIST_DOMAIN && target_host == DOMAIN_MATCH_BLACKLIST_HOST {
        return false;
    }

    if target_domain == saved_domain {
        return true;
    }
    equivalent_domains
        .equivalents_of(&saved_domain)
        .iter()
        .any(|equivalent| equivalent == &target_domain)
}

/// `Host`: the full host (and explicit port) must be equal.
fn matches_host(target: &ParsedUri, saved: &ParsedUri) -> bool {
    match (
        target.android_package.as_deref(),
        saved.android_package.as_deref(),
    ) {
        (Some(target_package), Some(saved_package)) => return target_package == saved_package,
        (Some(_), None) | (None, Some(_)) => return false,
        (None, None) => {}
    }

    match (target.host.as_deref(), saved.host.as_deref()) {
        (Some(target_host), Some(saved_host)) => {
            target_host == saved_host && target.port == saved.port
        }
        _ => false,
    }
}

/// `Regex`: case-insensitive search anywhere in the target. An invalid or
/// unsupported pattern is a non-match, exactly like Bitwarden's invalid-regex
/// case, and never panics.
fn matches_regex(pattern: &str, target_url: &str) -> bool {
    if pattern.len() > MAX_REGEX_PATTERN_BYTES {
        return false;
    }
    let Ok(regex) = RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
    else {
        return false;
    };
    regex.is_match(target_url)
}

/// `true` when the stored URI is `https` and the target is `http`.
fn is_scheme_downgrade(target: &ParsedUri, saved: &ParsedUri) -> bool {
    saved.scheme.as_deref() == Some("https") && target.scheme.as_deref() == Some("http")
}

/// `true` when the target host equals the stored URI's host, comparing Android
/// package names when both sides are `androidapp://` URIs.
fn is_exact_host_match(target: &ParsedUri, saved: &ParsedUri) -> bool {
    if let (Some(target_package), Some(saved_package)) = (
        target.android_package.as_deref(),
        saved.android_package.as_deref(),
    ) {
        return target_package == saved_package;
    }
    matches!(
        (target.host.as_deref(), saved.host.as_deref()),
        (Some(target_host), Some(saved_host)) if target_host == saved_host
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login_uri(uri: &str, rule: Option<UriMatchRule>) -> LoginUri {
        LoginUri {
            uri: uri.to_owned(),
            match_rule: rule,
            ..LoginUri::default()
        }
    }

    fn matched(target: &str, saved: &str, rule: UriMatchRule) -> bool {
        let uris = [login_uri(saved, Some(rule))];
        match_uris(
            target,
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        )
        .matched
    }

    fn base_domain_matches(target: &str, saved: &str) -> bool {
        matched(target, saved, UriMatchRule::BaseDomain)
    }

    // --- BaseDomain --------------------------------------------------------

    #[test]
    fn base_domain_same_domain_matches() {
        assert!(base_domain_matches(
            "https://example.com/login",
            "https://example.com"
        ));
    }

    #[test]
    fn base_domain_subdomain_matches() {
        assert!(base_domain_matches(
            "https://app.example.com",
            "https://example.com"
        ));
        assert!(base_domain_matches(
            "https://example.com",
            "https://app.example.com"
        ));
    }

    #[test]
    fn base_domain_different_domain_does_not_match() {
        assert!(!base_domain_matches(
            "https://example.com",
            "https://example.org"
        ));
    }

    #[test]
    fn base_domain_respects_private_suffixes() {
        assert!(!base_domain_matches(
            "https://bob.github.io",
            "https://alice.github.io"
        ));
    }

    #[test]
    fn base_domain_widens_through_equivalent_domains() {
        assert!(base_domain_matches(
            "https://google.com",
            "https://youtube.com"
        ));
    }

    #[test]
    fn base_domain_blacklists_script_google_com() {
        assert!(!base_domain_matches(
            "https://script.google.com",
            "https://google.com"
        ));
        assert!(base_domain_matches(
            "https://google.com",
            "https://google.com"
        ));
    }

    #[test]
    fn base_domain_public_suffix_never_matches() {
        assert!(!base_domain_matches(
            "https://s3.amazonaws.com",
            "https://s3.amazonaws.com"
        ));
    }

    #[test]
    fn base_domain_bare_host_against_subdomain() {
        assert!(base_domain_matches(
            "https://app.example.com",
            "https://example.com"
        ));
    }

    // --- Host --------------------------------------------------------------

    #[test]
    fn host_exact_host_matches() {
        assert!(matched(
            "https://example.com/login",
            "https://example.com",
            UriMatchRule::Host
        ));
    }

    #[test]
    fn host_subdomain_does_not_match() {
        assert!(!matched(
            "https://app.example.com",
            "https://example.com",
            UriMatchRule::Host
        ));
    }

    #[test]
    fn host_port_must_match() {
        assert!(!matched(
            "https://example.com:8443",
            "https://example.com",
            UriMatchRule::Host
        ));
    }

    #[test]
    fn host_default_port_is_normalised() {
        assert!(matched(
            "https://example.com",
            "https://example.com:443",
            UriMatchRule::Host
        ));
    }

    // --- StartsWith --------------------------------------------------------

    #[test]
    fn starts_with_prefix_matches() {
        assert!(matched(
            "https://example.com/login",
            "https://example.com",
            UriMatchRule::StartsWith
        ));
    }

    #[test]
    fn starts_with_is_case_sensitive() {
        assert!(!matched(
            "https://Example.com",
            "https://example.com",
            UriMatchRule::StartsWith
        ));
    }

    // --- Exact -------------------------------------------------------------

    #[test]
    fn exact_identical_string_matches() {
        assert!(matched(
            "https://example.com/login",
            "https://example.com/login",
            UriMatchRule::Exact
        ));
    }

    #[test]
    fn exact_prefix_does_not_match() {
        assert!(!matched(
            "https://example.com/login",
            "https://example.com",
            UriMatchRule::Exact
        ));
    }

    // --- Regex -------------------------------------------------------------

    #[test]
    fn regex_is_case_insensitive() {
        assert!(matched(
            "https://EXAMPLE.com/login",
            r"^https://example\.com/",
            UriMatchRule::Regex
        ));
    }

    #[test]
    fn regex_invalid_pattern_does_not_match_or_panic() {
        assert!(!matched(
            "https://example.com",
            r"^(unclosed",
            UriMatchRule::Regex
        ));
    }

    #[test]
    fn regex_look_around_does_not_match() {
        assert!(!matched(
            "https://example.com",
            r"(?=example)https://",
            UriMatchRule::Regex
        ));
    }

    #[test]
    fn regex_back_reference_does_not_match() {
        assert!(!matched(
            "https://example.com",
            r"(example)\1",
            UriMatchRule::Regex
        ));
    }

    #[test]
    fn regex_catastrophic_pattern_terminates() {
        let target = format!("{}b", "a".repeat(100_000));
        assert!(!matched(&target, r"(a+)+$", UriMatchRule::Regex));
    }

    /// A pattern of exactly `total` bytes that also matches
    /// `https://example.com`, so only the length guard can reject it.
    fn matching_pattern_of_len(total: usize) -> String {
        let prefix = "https://example\\.com|";
        format!("{prefix}{}", "a".repeat(total - prefix.len()))
    }

    #[test]
    fn regex_oversized_pattern_does_not_match() {
        // Over the cap it is refused without compiling, even though it would
        // match if it were compiled.
        let pattern = matching_pattern_of_len(MAX_REGEX_PATTERN_BYTES + 1);
        assert!(!matched(
            "https://example.com",
            &pattern,
            UriMatchRule::Regex
        ));
    }

    #[test]
    fn regex_pattern_at_the_cap_still_matches() {
        // Exactly at the cap it is accepted, so the guard is not off by one.
        let pattern = matching_pattern_of_len(MAX_REGEX_PATTERN_BYTES);
        assert!(matched(
            "https://example.com",
            &pattern,
            UriMatchRule::Regex
        ));
    }

    // --- Never / Other -----------------------------------------------------

    #[test]
    fn never_rule_never_matches() {
        assert!(!matched(
            "https://example.com",
            "https://example.com",
            UriMatchRule::Never
        ));
    }

    #[test]
    fn unknown_rule_never_matches() {
        assert!(!matched(
            "https://example.com",
            "https://example.com",
            UriMatchRule::Other("something".to_owned())
        ));
    }

    #[test]
    fn never_and_unknown_rules_are_not_reported() {
        let uris = [
            login_uri("https://example.com", Some(UriMatchRule::Never)),
            login_uri(
                "https://example.com",
                Some(UriMatchRule::Other("something".to_owned())),
            ),
        ];
        let outcome = match_uris(
            "https://example.com",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        assert!(!outcome.matched);
        assert!(outcome.matches.is_empty());
    }

    // --- androidapp:// -----------------------------------------------------

    #[test]
    fn android_host_matches_same_package() {
        assert!(matched(
            "androidapp://com.example.app",
            "androidapp://com.example.app",
            UriMatchRule::Host
        ));
    }

    #[test]
    fn android_base_domain_matches_same_package() {
        assert!(matched(
            "androidapp://com.example.app",
            "androidapp://com.example.app",
            UriMatchRule::BaseDomain
        ));
    }

    #[test]
    fn android_different_package_does_not_match() {
        assert!(!matched(
            "androidapp://com.example.other",
            "androidapp://com.example.app",
            UriMatchRule::BaseDomain
        ));
        assert!(!matched(
            "androidapp://com.example.other",
            "androidapp://com.example.app",
            UriMatchRule::Host
        ));
    }

    #[test]
    fn android_does_not_match_http() {
        assert!(!matched(
            "https://example.com",
            "androidapp://com.example.app",
            UriMatchRule::BaseDomain
        ));
        assert!(!matched(
            "androidapp://com.example.app",
            "https://example.com",
            UriMatchRule::BaseDomain
        ));
    }

    #[test]
    fn android_does_not_match_http_under_host() {
        // The `Host` rule must refuse a mixed pair too, otherwise a login saved
        // for an Android app would be offered on every website.
        assert!(!matched(
            "https://example.com",
            "androidapp://com.example.app",
            UriMatchRule::Host
        ));
        assert!(!matched(
            "androidapp://com.example.app",
            "https://example.com",
            UriMatchRule::Host
        ));
    }

    // --- Flags -------------------------------------------------------------

    fn only_match(target: &str, saved: &str, rule: UriMatchRule) -> UriMatch {
        let uris = [login_uri(saved, Some(rule))];
        let outcome = match_uris(
            target,
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        match outcome.matches.into_iter().next() {
            Some(found) => found,
            None => panic!("expected a match for {target:?} against {saved:?}"),
        }
    }

    #[test]
    fn scheme_downgrade_is_flagged() {
        let found = only_match(
            "http://example.com",
            "https://example.com",
            UriMatchRule::Host,
        );
        assert!(found.scheme_downgrade);
    }

    #[test]
    fn same_scheme_is_not_a_downgrade() {
        let found = only_match(
            "https://example.com",
            "https://example.com",
            UriMatchRule::Host,
        );
        assert!(!found.scheme_downgrade);
    }

    #[test]
    fn scheme_less_saved_uri_is_not_a_downgrade() {
        let found = only_match("http://example.com", "example.com", UriMatchRule::Host);
        assert!(!found.scheme_downgrade);
    }

    #[test]
    fn exact_host_match_flag_tracks_the_host() {
        let found = only_match(
            "https://example.com",
            "https://example.com",
            UriMatchRule::BaseDomain,
        );
        assert!(found.exact_host_match);

        let subdomain = only_match(
            "https://app.example.com",
            "https://example.com",
            UriMatchRule::BaseDomain,
        );
        assert!(!subdomain.exact_host_match);
    }

    #[test]
    fn android_exact_host_match_compares_packages() {
        let found = only_match(
            "androidapp://com.example.app",
            "androidapp://com.example.app",
            UriMatchRule::Host,
        );
        assert!(found.exact_host_match);
    }

    // --- Ordering and best() ----------------------------------------------

    #[test]
    fn matches_are_returned_in_input_order() {
        let uris = [
            login_uri("https://example.com/a", Some(UriMatchRule::StartsWith)),
            login_uri("https://example.com/a", Some(UriMatchRule::Exact)),
        ];
        let outcome = match_uris(
            "https://example.com/a",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        assert!(outcome.matched);
        let indices: Vec<usize> = outcome.matches.iter().map(|m| m.uri_index).collect();
        assert_eq!(indices, vec![0, 1]);
    }

    #[test]
    fn best_prefers_non_downgrade_exact_host() {
        let uris = [
            login_uri("https://example.com", Some(UriMatchRule::BaseDomain)),
            login_uri("http://example.com", Some(UriMatchRule::Host)),
            login_uri("https://example.com", Some(UriMatchRule::Host)),
        ];
        let outcome = match_uris(
            "http://example.com",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        let best = match outcome.best() {
            Some(found) => found,
            None => panic!("expected a best match"),
        };
        assert_eq!(best.uri_index, 1);
    }

    #[test]
    fn best_is_none_without_matches() {
        let uris = [login_uri("https://example.com", Some(UriMatchRule::Never))];
        let outcome = match_uris(
            "https://other.example",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        assert!(outcome.best().is_none());
    }

    #[test]
    fn best_falls_back_to_the_first_match() {
        let uris = [login_uri("https://example.com", Some(UriMatchRule::Host))];
        let outcome = match_uris(
            "http://example.com",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        let best = match outcome.best() {
            Some(found) => found,
            None => panic!("expected a best match"),
        };
        assert_eq!(best.uri_index, 0);
        assert!(best.scheme_downgrade);
    }

    #[test]
    fn best_prefers_a_non_downgrade_over_an_earlier_downgrade() {
        // Neither match is an exact-host match, so the middle rule applies: a
        // safe match must still beat an earlier downgrade.
        let uris = [
            login_uri("https://example.com", Some(UriMatchRule::BaseDomain)),
            login_uri("http://example.com", Some(UriMatchRule::BaseDomain)),
        ];
        let outcome = match_uris(
            "http://app.example.com",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        assert_eq!(outcome.matches.len(), 2);
        let best = match outcome.best() {
            Some(found) => found,
            None => panic!("expected a best match"),
        };
        assert_eq!(best.uri_index, 1);
        assert!(!best.scheme_downgrade);
        assert!(!best.exact_host_match);
    }

    // --- Default rule and empty target ------------------------------------

    #[test]
    fn default_rule_applies_when_entry_has_none() {
        let uris = [login_uri("https://example.com", None)];
        let exact = match_uris(
            "https://example.com/login",
            &uris,
            UriMatchRule::Exact,
            &EquivalentDomains::builtin(),
        );
        assert!(!exact.matched);

        let base_domain = match_uris(
            "https://example.com/login",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        assert!(base_domain.matched);
    }

    #[test]
    fn empty_target_returns_no_matches() {
        let uris = [login_uri(
            "https://example.com",
            Some(UriMatchRule::BaseDomain),
        )];
        let outcome = match_uris(
            "   ",
            &uris,
            UriMatchRule::BaseDomain,
            &EquivalentDomains::builtin(),
        );
        assert!(!outcome.matched);
        assert!(outcome.matches.is_empty());
    }

    #[test]
    fn unparseable_stored_uri_cannot_match() {
        // A whitespace-only entry must not match under *any* rule: `StartsWith`
        // and `Regex` would otherwise match every target, since the empty string
        // is a prefix of everything and the empty pattern matches anything.
        for rule in [
            UriMatchRule::BaseDomain,
            UriMatchRule::Host,
            UriMatchRule::StartsWith,
            UriMatchRule::Exact,
            UriMatchRule::Regex,
        ] {
            let uris = [login_uri("   ", Some(rule.clone()))];
            let outcome = match_uris(
                "https://example.com",
                &uris,
                UriMatchRule::BaseDomain,
                &EquivalentDomains::builtin(),
            );
            assert!(!outcome.matched, "{rule:?}");
        }
    }
}
