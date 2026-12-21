//! URI parsing and registrable-domain (eTLD+1) extraction.

use std::net::IpAddr;
use std::sync::OnceLock;

use regex::Regex;
use url::{Host, Url};

/// A URI parsed for host comparison. `raw` is the trimmed input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUri {
    pub raw: String,
    /// Lowercased scheme, or `None` when the input had no scheme.
    pub scheme: Option<String>,
    /// Punycode, lowercased, no trailing dot. `None` for `androidapp://` URIs.
    pub host: Option<String>,
    /// Explicit port only; a scheme's default port is normalised away.
    pub port: Option<u16>,
    /// Lowercased Android package name for `androidapp://` URIs.
    pub android_package: Option<String>,
}

const ANDROID_PREFIX: &str = "androidapp://";
const ANDROID_SCHEME: &str = "androidapp";

/// `^[A-Za-z][A-Za-z0-9+.-]*:` — the RFC 3986 scheme prefix.
fn scheme_regex() -> &'static Option<Regex> {
    static SCHEME: OnceLock<Option<Regex>> = OnceLock::new();
    SCHEME.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").ok())
}

fn has_scheme(input: &str) -> bool {
    scheme_regex()
        .as_ref()
        .is_some_and(|scheme| scheme.is_match(input))
}

/// Lowercase a host and strip exactly one trailing dot.
fn normalise_host(host: &str) -> String {
    let lowered = host.to_ascii_lowercase();
    match lowered.strip_suffix('.') {
        Some(stripped) => stripped.to_owned(),
        None => lowered,
    }
}

/// Parse `input` for host comparison. Returns `None` only when `input` is empty
/// or whitespace-only.
pub fn parse_uri(input: &str) -> Option<ParsedUri> {
    let raw = input.trim_matches(|c: char| c.is_ascii_whitespace());
    if raw.is_empty() {
        return None;
    }

    let lowered = raw.to_ascii_lowercase();
    if let Some(rest) = lowered.strip_prefix(ANDROID_PREFIX) {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        return Some(ParsedUri {
            raw: raw.to_owned(),
            scheme: Some(ANDROID_SCHEME.to_owned()),
            host: None,
            port: None,
            android_package: Some(rest[..end].to_owned()),
        });
    }

    let scheme = if has_scheme(raw) {
        Some(
            raw.split(':')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase(),
        )
    } else {
        None
    };

    let target = match scheme {
        Some(_) => raw.to_owned(),
        None => format!("http://{raw}"),
    };

    let Ok(url) = Url::parse(&target) else {
        return Some(ParsedUri {
            raw: raw.to_owned(),
            scheme,
            host: None,
            port: None,
            android_package: None,
        });
    };

    Some(ParsedUri {
        raw: raw.to_owned(),
        scheme,
        host: url.host_str().map(normalise_host),
        port: url.port(),
        android_package: None,
    })
}

/// Registrable domain (eTLD+1) of `host`. Returns `None` for `localhost`, IP
/// literals, and inputs with no registrable domain.
pub fn registrable_domain(host: &str) -> Option<String> {
    let trimmed = host.trim();
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let lowered = without_dot.to_ascii_lowercase();
    if lowered.is_empty() || lowered == "localhost" {
        return None;
    }

    let ip_candidate = lowered
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(&lowered);
    if ip_candidate.parse::<IpAddr>().is_ok() {
        return None;
    }

    let normalised = match Host::parse(&lowered) {
        Ok(Host::Domain(domain)) => domain,
        _ => lowered,
    };

    // Debug-only test override: `pk.test` behaves like a public suffix so
    // end-to-end tests can exercise registrable-domain logic without real DNS.
    #[cfg(debug_assertions)]
    {
        if normalised == "pk.test" {
            return None;
        }
        if let Some(rest) = normalised.strip_suffix(".pk.test") {
            let label = rest.rsplit('.').next().unwrap_or(rest);
            return Some(format!("{label}.pk.test"));
        }
    }

    if let Some(domain) = psl::domain_str(&normalised) {
        return Some(domain.to_owned());
    }

    // Unknown TLD: fall back to the last two labels.
    let labels: Vec<&str> = normalised.split('.').filter(|l| !l.is_empty()).collect();
    (labels.len() >= 2).then(|| labels[labels.len() - 2..].join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(input: &str) -> ParsedUri {
        match parse_uri(input) {
            Some(parsed) => parsed,
            None => panic!("expected {input:?} to parse"),
        }
    }

    #[test]
    fn registrable_domain_strips_subdomains() {
        assert_eq!(
            registrable_domain("www.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_domain("a.b.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
    }

    #[test]
    fn registrable_domain_keeps_private_suffixes() {
        assert_eq!(
            registrable_domain("alice.github.io").as_deref(),
            Some("alice.github.io")
        );
        assert_eq!(
            registrable_domain("bob.github.io").as_deref(),
            Some("bob.github.io")
        );
    }

    #[test]
    fn registrable_domain_strips_one_trailing_dot() {
        assert_eq!(
            registrable_domain("example.com.").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn registrable_domain_rejects_localhost_and_ip_literals() {
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(registrable_domain("LOCALHOST"), None);
        assert_eq!(registrable_domain("127.0.0.1"), None);
        assert_eq!(registrable_domain("::1"), None);
        assert_eq!(registrable_domain("[::1]"), None);
        assert_eq!(registrable_domain("com"), None);
    }

    #[test]
    fn registrable_domain_falls_back_for_unknown_tld() {
        assert_eq!(
            registrable_domain("a.example.invalidtld").as_deref(),
            Some("example.invalidtld")
        );
    }

    #[test]
    fn registrable_domain_punycodes_unicode() {
        assert_eq!(
            registrable_domain("www.测试.com").as_deref(),
            Some("xn--0zwm56d.com")
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    fn registrable_domain_honours_debug_override() {
        assert_eq!(
            registrable_domain("a.example.pk.test").as_deref(),
            Some("example.pk.test")
        );
        assert_eq!(registrable_domain("pk.test"), None);
    }

    #[test]
    fn parse_uri_normalises_host_and_drops_default_port() {
        let parsed = parsed("https://Example.COM/Path?q=1");
        assert_eq!(parsed.raw, "https://Example.COM/Path?q=1");
        assert_eq!(parsed.scheme.as_deref(), Some("https"));
        assert_eq!(parsed.host.as_deref(), Some("example.com"));
        assert_eq!(parsed.port, None);
        assert_eq!(parsed.android_package, None);
    }

    #[test]
    fn parse_uri_keeps_only_explicit_ports() {
        assert_eq!(
            parse_uri("https://example.com:8443/x").and_then(|parsed| parsed.port),
            Some(8443)
        );
        assert_eq!(
            parse_uri("https://example.com:443/x").and_then(|parsed| parsed.port),
            None
        );
    }

    #[test]
    fn parse_uri_without_scheme_assumes_http() {
        let parsed = parsed("example.com/login");
        assert_eq!(parsed.scheme, None);
        assert_eq!(parsed.host.as_deref(), Some("example.com"));
    }

    #[test]
    fn parse_uri_uses_authority_host_not_userinfo_or_fragment() {
        assert_eq!(
            parse_uri("https://example.com@evil.com/")
                .and_then(|parsed| parsed.host)
                .as_deref(),
            Some("evil.com")
        );
        assert_eq!(
            parse_uri("https://evil.com#@example.com")
                .and_then(|parsed| parsed.host)
                .as_deref(),
            Some("evil.com")
        );
    }

    #[test]
    fn parse_uri_handles_android_app_uris() {
        let parsed = parsed("androidapp://com.example.app/");
        assert_eq!(parsed.scheme.as_deref(), Some("androidapp"));
        assert_eq!(parsed.host, None);
        assert_eq!(parsed.port, None);
        assert_eq!(parsed.android_package.as_deref(), Some("com.example.app"));

        assert_eq!(
            parse_uri("androidapp://Com.Example.App")
                .and_then(|parsed| parsed.android_package)
                .as_deref(),
            Some("com.example.app")
        );
    }

    #[test]
    fn parse_uri_rejects_blank_input() {
        assert_eq!(parse_uri(""), None);
        assert_eq!(parse_uri("   "), None);
    }
}
