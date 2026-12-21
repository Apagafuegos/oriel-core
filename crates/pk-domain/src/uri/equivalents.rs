//! Bitwarden built-in and custom equivalent domains.

use std::collections::{BTreeSet, HashMap};

use url::Host;

use super::domain::registrable_domain;

/// Bitwarden's 22 global equivalent-domain groups.
///
/// Transcribed verbatim from `bitwarden/server`,
/// `src/Core/Utilities/StaticStore.cs` at commit
/// `c325331c1e6f0c2b61afe7cbf18305c138d3b201`.
const BUILTIN_GROUPS: &[(&str, &[&str])] = &[
    ("Google", &["youtube.com", "google.com", "gmail.com"]),
    ("Apple", &["apple.com", "icloud.com"]),
    ("Merrill", &["mymerrill.com", "ml.com", "merrilledge.com"]),
    (
        "Microsoft",
        &[
            "bing.com",
            "hotmail.com",
            "live.com",
            "microsoft.com",
            "msn.com",
            "passport.net",
            "windows.com",
            "microsoftonline.com",
            "office.com",
            "office365.com",
            "microsoftstore.com",
            "xbox.com",
            "azure.com",
            "windowsazure.com",
            "cloud.microsoft",
        ],
    ),
    ("PayPal", &["paypal.com", "paypal-search.com"]),
    (
        "Amazon",
        &[
            "amazon.com",
            "amazon.com.be",
            "amazon.ae",
            "amazon.ca",
            "amazon.co.uk",
            "amazon.com.au",
            "amazon.com.br",
            "amazon.com.mx",
            "amazon.com.tr",
            "amazon.de",
            "amazon.es",
            "amazon.fr",
            "amazon.in",
            "amazon.it",
            "amazon.nl",
            "amazon.pl",
            "amazon.sa",
            "amazon.se",
            "amazon.sg",
        ],
    ),
    ("Comcast", &["comcast.com", "comcast.net", "xfinity.com"]),
    (
        "Alibaba",
        &["alibaba.com", "aliexpress.com", "aliyun.com", "net.cn"],
    ),
    ("Autodesk", &["autodesk.com", "tinkercad.com"]),
    ("Facebook", &["facebook.com", "messenger.com"]),
    (
        "Disney",
        &[
            "disneymoviesanywhere.com",
            "go.com",
            "disney.com",
            "dadt.com",
            "disneyplus.com",
        ],
    ),
    ("Turbotax", &["turbotax.com", "intuit.com"]),
    (
        "Ebay",
        &[
            "ebay.com",
            "ebay.at",
            "ebay.be",
            "ebay.ca",
            "ebay.ch",
            "ebay.cn",
            "ebay.co.jp",
            "ebay.co.th",
            "ebay.co.uk",
            "ebay.com.au",
            "ebay.com.hk",
            "ebay.com.my",
            "ebay.com.sg",
            "ebay.com.tw",
            "ebay.de",
            "ebay.es",
            "ebay.fr",
            "ebay.ie",
            "ebay.in",
            "ebay.it",
            "ebay.nl",
            "ebay.ph",
            "ebay.pl",
        ],
    ),
    (
        "MorganStanley",
        &[
            "morganstanley.com",
            "morganstanleyclientserv.com",
            "stockplanconnect.com",
            "ms.com",
        ],
    ),
    (
        "Airbnb",
        &[
            "airbnb.at",
            "airbnb.be",
            "airbnb.ca",
            "airbnb.ch",
            "airbnb.cl",
            "airbnb.co.cr",
            "airbnb.co.id",
            "airbnb.co.in",
            "airbnb.co.kr",
            "airbnb.co.nz",
            "airbnb.co.uk",
            "airbnb.co.ve",
            "airbnb.com",
            "airbnb.com.ar",
            "airbnb.com.au",
            "airbnb.com.bo",
            "airbnb.com.br",
            "airbnb.com.bz",
            "airbnb.com.co",
            "airbnb.com.ec",
            "airbnb.com.gt",
            "airbnb.com.hk",
            "airbnb.com.hn",
            "airbnb.com.mt",
            "airbnb.com.my",
            "airbnb.com.ni",
            "airbnb.com.pa",
            "airbnb.com.pe",
            "airbnb.com.py",
            "airbnb.com.sg",
            "airbnb.com.sv",
            "airbnb.com.tr",
            "airbnb.com.tw",
            "airbnb.cz",
            "airbnb.de",
            "airbnb.dk",
            "airbnb.es",
            "airbnb.fi",
            "airbnb.fr",
            "airbnb.gr",
            "airbnb.gy",
            "airbnb.hu",
            "airbnb.ie",
            "airbnb.is",
            "airbnb.it",
            "airbnb.jp",
            "airbnb.mx",
            "airbnb.nl",
            "airbnb.no",
            "airbnb.pl",
            "airbnb.pt",
            "airbnb.ru",
            "airbnb.se",
        ],
    ),
    (
        "StackExchange",
        &[
            "stackexchange.com",
            "superuser.com",
            "stackoverflow.com",
            "serverfault.com",
            "mathoverflow.net",
            "askubuntu.com",
            "stackapps.com",
        ],
    ),
    ("Docusign", &["docusign.com", "docusign.net"]),
    ("Ubiquiti", &["ubnt.com", "ui.com"]),
    (
        "Yandex",
        &[
            "yandex.com",
            "ya.ru",
            "yandex.az",
            "yandex.by",
            "yandex.co.il",
            "yandex.com.am",
            "yandex.com.ge",
            "yandex.com.tr",
            "yandex.ee",
            "yandex.fi",
            "yandex.fr",
            "yandex.kg",
            "yandex.kz",
            "yandex.lt",
            "yandex.lv",
            "yandex.md",
            "yandex.pl",
            "yandex.ru",
            "yandex.tj",
            "yandex.tm",
            "yandex.ua",
            "yandex.uz",
        ],
    ),
    ("Proton", &["proton.me", "protonmail.com", "protonvpn.com"]),
    (
        "Atlassian",
        &[
            "atlassian.com",
            "bitbucket.org",
            "trello.com",
            "statuspage.io",
            "atlassian.net",
            "jira.com",
        ],
    ),
    ("Twitter", &["twitter.com", "x.com"]),
];

/// Normalise a group member: its registrable domain when it has one, otherwise
/// a best-effort punycode/lowercase form of the member itself.
fn normalise_member(member: &str) -> String {
    if let Some(domain) = registrable_domain(member) {
        return domain;
    }
    let trimmed = member.trim();
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let lowered = without_dot.to_ascii_lowercase();
    match Host::parse(&lowered) {
        Ok(Host::Domain(domain)) => domain,
        _ => lowered,
    }
}

/// Bitwarden equivalent-domain groups, queried by normalised registrable domain.
///
/// Transitivity holds only within a single group: being in one group never
/// widens another group's result set.
#[derive(Clone, Debug, Default)]
pub struct EquivalentDomains {
    groups: Vec<Vec<String>>,
    index: HashMap<String, Vec<usize>>,
}

impl EquivalentDomains {
    /// No groups: every lookup returns just the domain itself.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The built-in Bitwarden global equivalent domains only.
    pub fn builtin() -> Self {
        Self::with_custom(std::iter::empty::<Vec<String>>())
    }

    /// Built-in groups plus caller-supplied custom groups.
    pub fn with_custom(custom: impl IntoIterator<Item = Vec<String>>) -> Self {
        let mut domains = Self::default();
        for (_name, members) in BUILTIN_GROUPS {
            domains.add_group(members.iter().map(|member| normalise_member(member)));
        }
        for group in custom {
            domains.add_group(group.into_iter().map(|member| normalise_member(&member)));
        }
        domains
    }

    /// The domain itself plus every domain in the same group, normalised
    /// (punycode, lowercase) and sorted. Always contains `domain`'s normalised
    /// form when `domain` is non-empty.
    pub fn equivalents_of(&self, domain: &str) -> Vec<String> {
        let key = normalise_member(domain);
        let mut equivalents: BTreeSet<String> = BTreeSet::new();
        if !key.is_empty() {
            equivalents.insert(key.clone());
        }
        if let Some(indices) = self.index.get(&key) {
            for &index in indices {
                if let Some(group) = self.groups.get(index) {
                    equivalents.extend(group.iter().cloned());
                }
            }
        }
        equivalents.into_iter().collect()
    }

    fn add_group(&mut self, members: impl IntoIterator<Item = String>) {
        let members: Vec<String> = members.into_iter().filter(|m| !m.is_empty()).collect();
        if members.is_empty() {
            return;
        }
        let group_index = self.groups.len();
        let group: Vec<String> = members
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for member in &group {
            self.index
                .entry(member.clone())
                .or_default()
                .push(group_index);
        }
        self.groups.push(group);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_returns_only_the_domain() {
        let domains = EquivalentDomains::empty();
        assert_eq!(
            domains.equivalents_of("example.com"),
            vec!["example.com".to_owned()]
        );
        // A domain that *is* in a built-in group shows that `empty()` really
        // carries no groups; the case above cannot, because no built-in group
        // contains `example.com`.
        assert_eq!(
            domains.equivalents_of("google.com"),
            vec!["google.com".to_owned()]
        );
    }

    #[test]
    fn builtin_google_group_is_transitive() {
        let domains = EquivalentDomains::builtin();
        let equivalents = domains.equivalents_of("youtube.com");
        assert!(equivalents.contains(&"google.com".to_owned()));
        assert!(equivalents.contains(&"gmail.com".to_owned()));
        assert!(equivalents.contains(&"youtube.com".to_owned()));
    }

    #[test]
    fn subdomains_normalise_into_their_group() {
        let domains = EquivalentDomains::builtin();
        assert!(
            domains
                .equivalents_of("script.google.com")
                .contains(&"google.com".to_owned())
        );
    }

    /// The built-in groups after normalisation, sorted and comma-joined.
    ///
    /// Transcribed from Bitwarden's `StaticStore.cs` and independently
    /// cross-checked with `tldts` (`allowPrivateDomains: true`), the library
    /// Bitwarden itself uses. It is deliberately *not* derived from
    /// `BUILTIN_GROUPS`, so it fails if a domain is added, removed, reordered or
    /// re-cased in the table — something a self-referential check cannot see.
    ///
    /// Regenerate only from upstream: take `tldts`'s `parse(host).domain`,
    /// falling back to the lowercased host, then sort and join with `,`.
    const EXPECTED_NORMALISED_GROUPS: &[(&str, &str)] = &[
        ("Google", "gmail.com,google.com,youtube.com"),
        ("Apple", "apple.com,icloud.com"),
        ("Merrill", "merrilledge.com,ml.com,mymerrill.com"),
        (
            "Microsoft",
            "azure.com,bing.com,cloud.microsoft,hotmail.com,live.com,microsoft.com,microsoftonline.com,microsoftstore.com,msn.com,office.com,office365.com,passport.net,windows.com,windowsazure.com,xbox.com",
        ),
        ("PayPal", "paypal-search.com,paypal.com"),
        (
            "Amazon",
            "amazon.ae,amazon.ca,amazon.co.uk,amazon.com,amazon.com.au,amazon.com.br,amazon.com.mx,amazon.com.tr,amazon.de,amazon.es,amazon.fr,amazon.in,amazon.it,amazon.nl,amazon.pl,amazon.sa,amazon.se,amazon.sg,com.be",
        ),
        ("Comcast", "comcast.com,comcast.net,xfinity.com"),
        ("Alibaba", "alibaba.com,aliexpress.com,aliyun.com,net.cn"),
        ("Autodesk", "autodesk.com,tinkercad.com"),
        ("Facebook", "facebook.com,messenger.com"),
        (
            "Disney",
            "dadt.com,disney.com,disneymoviesanywhere.com,disneyplus.com,go.com",
        ),
        ("Turbotax", "intuit.com,turbotax.com"),
        (
            "Ebay",
            "ebay.at,ebay.be,ebay.ca,ebay.ch,ebay.cn,ebay.co.jp,ebay.co.th,ebay.co.uk,ebay.com,ebay.com.au,ebay.com.hk,ebay.com.my,ebay.com.sg,ebay.com.tw,ebay.de,ebay.es,ebay.fr,ebay.ie,ebay.in,ebay.it,ebay.nl,ebay.ph,ebay.pl",
        ),
        (
            "MorganStanley",
            "morganstanley.com,morganstanleyclientserv.com,ms.com,stockplanconnect.com",
        ),
        (
            "Airbnb",
            "airbnb.at,airbnb.be,airbnb.ca,airbnb.ch,airbnb.cl,airbnb.co.cr,airbnb.co.id,airbnb.co.in,airbnb.co.kr,airbnb.co.nz,airbnb.co.uk,airbnb.co.ve,airbnb.com,airbnb.com.ar,airbnb.com.au,airbnb.com.bo,airbnb.com.br,airbnb.com.bz,airbnb.com.co,airbnb.com.ec,airbnb.com.gt,airbnb.com.hk,airbnb.com.hn,airbnb.com.mt,airbnb.com.my,airbnb.com.ni,airbnb.com.pa,airbnb.com.pe,airbnb.com.py,airbnb.com.sg,airbnb.com.sv,airbnb.com.tr,airbnb.com.tw,airbnb.cz,airbnb.de,airbnb.dk,airbnb.es,airbnb.fi,airbnb.fr,airbnb.gr,airbnb.gy,airbnb.hu,airbnb.ie,airbnb.is,airbnb.it,airbnb.jp,airbnb.mx,airbnb.nl,airbnb.no,airbnb.pl,airbnb.pt,airbnb.ru,airbnb.se",
        ),
        (
            "StackExchange",
            "askubuntu.com,mathoverflow.net,serverfault.com,stackapps.com,stackexchange.com,stackoverflow.com,superuser.com",
        ),
        ("Docusign", "docusign.com,docusign.net"),
        ("Ubiquiti", "ubnt.com,ui.com"),
        (
            "Yandex",
            "ya.ru,yandex.az,yandex.by,yandex.co.il,yandex.com,yandex.com.am,yandex.com.ge,yandex.com.tr,yandex.ee,yandex.fi,yandex.fr,yandex.kg,yandex.kz,yandex.lt,yandex.lv,yandex.md,yandex.pl,yandex.ru,yandex.tj,yandex.tm,yandex.ua,yandex.uz",
        ),
        ("Proton", "proton.me,protonmail.com,protonvpn.com"),
        (
            "Atlassian",
            "atlassian.com,atlassian.net,bitbucket.org,jira.com,statuspage.io,trello.com",
        ),
        ("Twitter", "twitter.com,x.com"),
    ];

    #[test]
    fn builtin_groups_match_the_pinned_bitwarden_table() {
        assert_eq!(BUILTIN_GROUPS.len(), 22, "group count changed");
        assert_eq!(BUILTIN_GROUPS.len(), EXPECTED_NORMALISED_GROUPS.len());
        let member_count: usize = BUILTIN_GROUPS.iter().map(|(_, m)| m.len()).sum();
        assert_eq!(member_count, 186, "total domain count changed");

        for ((name, raw), (expected_name, expected)) in
            BUILTIN_GROUPS.iter().zip(EXPECTED_NORMALISED_GROUPS)
        {
            assert_eq!(name, expected_name, "group order changed");
            let mut normalised: Vec<String> =
                raw.iter().map(|member| normalise_member(member)).collect();
            normalised.sort();
            normalised.dedup();
            assert_eq!(normalised.join(","), *expected, "{name}");
        }
    }

    #[test]
    fn custom_groups_do_not_widen_builtin_groups() {
        let domains = EquivalentDomains::with_custom([vec![
            "gmail.com".to_owned(),
            "example.com".to_owned(),
        ]]);

        let google = domains.equivalents_of("google.com");
        assert!(google.contains(&"gmail.com".to_owned()));
        assert!(!google.contains(&"example.com".to_owned()));

        let example = domains.equivalents_of("example.com");
        assert!(example.contains(&"gmail.com".to_owned()));
        assert!(!example.contains(&"google.com".to_owned()));
    }

    #[test]
    fn a_domain_in_two_groups_gets_both() {
        // `gmail.com` belongs to the built-in Google group *and* to a custom
        // group. Every group containing the domain must contribute, not just
        // the first one found.
        let domains = EquivalentDomains::with_custom([vec![
            "gmail.com".to_owned(),
            "example.com".to_owned(),
        ]]);

        let gmail = domains.equivalents_of("gmail.com");
        assert!(gmail.contains(&"google.com".to_owned()));
        assert!(gmail.contains(&"youtube.com".to_owned()));
        assert!(gmail.contains(&"example.com".to_owned()));
    }

    #[test]
    fn lookups_are_case_insensitive() {
        let domains = EquivalentDomains::builtin();
        assert!(
            domains
                .equivalents_of("YouTube.COM")
                .contains(&"google.com".to_owned())
        );
    }
}
