//! Public suffix lookup.
//!
//! The rules are those of the `psl` crate, which compiles them to nearly a
//! megabyte of code, a third of the WebAssembly module. So here they
//! are a sorted text that is searched in place. The tests compare both for every
//! rule, so an update of the crate fails until `scripts/update-suffixes.sh` has run.
//! The list is Mozilla's Public Suffix List, under the MPL 2.0.

use core::cmp::Ordering;

/// One rule per line, in byte order, with `*.` and `!` as the list writes them.
static RULES: &str = include_str!("suffixes.txt");

/// The registrable domain of `name`, or `None` if `name` is a public suffix or
/// has an empty label where the registrable one should be.
pub(super) fn registrable(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let suffix = public_suffix(name);
    if suffix.is_empty() || name.len() < suffix.len() + 2 {
        return None;
    }
    let rest = &name[..name.len() - suffix.len() - 1];
    let label = rest.rfind('.').map_or(0, |dot| dot + 1);
    Some(&name[label..])
}

/// The longest suffix of `name` that a rule matches, or its last label if none does.
fn public_suffix(name: &str) -> &str {
    let mut candidate = name;
    loop {
        let Some((_, parent)) = candidate.split_once('.') else {
            return candidate;
        };
        if contains("!", candidate) {
            return parent;
        }
        if contains("", candidate) || contains("*.", parent) {
            return candidate;
        }
        candidate = parent;
    }
}

/// Whether the rule `marker` + `domain` is in the list.
fn contains(marker: &str, domain: &str) -> bool {
    let (mut low, mut high) = (0, RULES.len());
    while low < high {
        // Widen the middle to the line it is in. A newline is never part of a
        // character, so the cuts are on character boundaries.
        let middle = low + (high - low) / 2;
        let bytes = RULES.as_bytes();
        let start = bytes[low..middle]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(low, |at| low + at + 1);
        let end = bytes[middle..high]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(high, |at| middle + at);
        let wanted = marker.bytes().chain(domain.bytes());
        match bytes[start..end].iter().copied().cmp(wanted) {
            Ordering::Equal => return true,
            Ordering::Less => low = end + 1,
            Ordering::Greater => high = start,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_same(name: &str) {
        assert_eq!(registrable(name), psl::domain_str(name), "{name:?}");
    }

    /// Whether `name` is a suffix by a wildcard only and has longer rules below it,
    /// like `mtls.run.app` with `*.run.app` and `*.mtls.run.app`.
    ///
    /// The crate overlooks the wildcard there and calls `run.app` part of a site that
    /// anyone can have. By the algorithm of the list, the name is a public suffix.
    fn is_overlooked_wildcard(name: &str) -> bool {
        let below = format!(".{name}");
        !contains("", name)
            && name
                .split_once('.')
                .is_some_and(|(_, parent)| contains("*.", parent))
            && RULES.lines().any(|rule| rule.ends_with(&below))
    }

    #[test]
    fn rules_are_in_the_order_the_search_needs() {
        let rules: Vec<&str> = RULES.lines().collect();
        assert!(rules.len() > 10_000);
        assert!(rules.windows(2).all(|pair| pair[0] < pair[1]));
        for rule in rules {
            assert!(contains("", rule), "{rule}");
        }
    }

    #[test]
    fn every_rule_gives_the_answer_of_the_psl_crate() {
        let mut seen = std::collections::HashSet::new();
        for rule in RULES.lines() {
            let mut rest = Some(rule.trim_start_matches("*.").trim_start_matches('!'));
            // The rule itself, every parent of it, and names below and beside each.
            while let Some(name) = rest {
                rest = name.split_once('.').map(|(_, parent)| parent);
                if !seen.insert(name) {
                    continue;
                }
                if registrable(name) != psl::domain_str(name) {
                    assert!(is_overlooked_wildcard(name), "{name}");
                    assert_eq!(registrable(name), None, "{name}");
                }
                for below in ["a", "a.b", "a.b.c", "www", "x--y", ""] {
                    assert_same(&format!("{below}.{name}"));
                }
                assert_same(&format!("a{name}"));
                assert_same(&format!("a.b{name}"));
                assert_same(&format!("a.{name}x"));
                assert_same(&format!("a.b.{name}."));
            }
        }
    }

    #[test]
    fn malformed_names_give_the_answer_of_the_psl_crate() {
        for name in [
            "",
            ".",
            "..",
            "a",
            "a.",
            ".a",
            "a..com",
            "a.b..com",
            ".com",
            "..com",
            "a..ck",
            ".ck",
            "www.ck",
            "a.www.ck",
            "*.ck",
            "a.*.ck",
            "!www.ck",
            "a.!www.ck",
            "a.b.c.d.e.f.g",
            "\n",
            "com\nnet",
            "a.com\nnet",
            "é.com",
            "a.é",
            "A.COM",
        ] {
            assert_same(name);
        }
        // The crate says `a.` here, which is no domain at all.
        assert_eq!(registrable("a.."), None);
    }

    #[test]
    fn a_wildcard_applies_to_a_name_with_longer_rules_below_it() {
        assert_eq!(registrable("mtls.run.app"), None);
        assert_eq!(registrable("site.a.run.app"), Some("site.a.run.app"));
        assert_eq!(registrable("x.site.a.run.app"), Some("site.a.run.app"));
        assert_eq!(registrable("www.ck"), Some("www.ck"));
    }
}
