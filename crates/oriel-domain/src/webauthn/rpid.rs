//! Strict WebAuthn origin and Relying Party ID (`rpId`) validation backed by
//! the bundled Public Suffix List.

use url::{Host, Url};

use super::WebAuthnError;
use crate::uri::registrable_domain;

/// Validated canonical origin and effective Relying Party ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedOrigin {
    /// Canonical origin string (`scheme://host[:port]`), with no trailing slash.
    pub(crate) canonical_origin: String,
    /// Validated lowercase punycode `rpId`.
    pub(crate) rp_id: String,
}

/// Validate `origin` and optional `rp_id` against WebAuthn secure-context and
/// Public Suffix List rules.
///
/// - `origin` must be `https://<domain>[:port]` or `http://localhost[:port]` /
///   `http://*.localhost[:port]`, with no userinfo, query, fragment, or non-root
///   path.
/// - IPv4 and IPv6 literals are rejected as `rpId`.
/// - Public suffixes (including private PSL entries such as `github.io`) are
///   rejected as `rpId`, except `localhost`.
/// - When `rp_id` is `Some`, `origin` host must equal `rp_id` or be a strict
///   subdomain of `rp_id`, and `rp_id` must be at or below the origin's
///   registrable domain.
pub(crate) fn validate_origin_and_rp_id(
    origin: &str,
    rp_id: Option<&str>,
) -> Result<ValidatedOrigin, WebAuthnError> {
    let url = Url::parse(origin).map_err(|_| WebAuthnError::InvalidOrigin)?;

    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (!url.path().is_empty() && url.path() != "/")
    {
        return Err(WebAuthnError::InvalidOrigin);
    }

    let origin_host = match url.host() {
        Some(Host::Domain(domain)) => domain.trim_end_matches('.').to_ascii_lowercase(),
        // IPv4/IPv6 literals are not valid WebAuthn RP IDs (WebAuthn §5.4.1).
        Some(Host::Ipv4(_) | Host::Ipv6(_)) => return Err(WebAuthnError::InvalidRpId),
        None => return Err(WebAuthnError::InvalidOrigin),
    };
    if origin_host.is_empty() {
        return Err(WebAuthnError::InvalidOrigin);
    }

    let is_localhost = origin_host == "localhost" || origin_host.ends_with(".localhost");
    match url.scheme() {
        "https" => {}
        "http" if is_localhost => {}
        "http" => return Err(WebAuthnError::InsecureOrigin),
        _ => return Err(WebAuthnError::InvalidOrigin),
    }

    let effective_rp_id = match rp_id {
        Some(requested) => {
            let candidate = normalize_rp_id(requested)?;
            verify_rp_id_for_host(&origin_host, &candidate)?;
            candidate
        }
        None => {
            verify_rp_id_for_host(&origin_host, &origin_host)?;
            origin_host.clone()
        }
    };

    let canonical_origin = match url.port() {
        Some(port) => format!("{}://{origin_host}:{port}", url.scheme()),
        None => format!("{}://{origin_host}", url.scheme()),
    };

    Ok(ValidatedOrigin {
        canonical_origin,
        rp_id: effective_rp_id,
    })
}

/// Normalize a caller- or passkey-supplied `rpId` into canonical lowercase
/// punycode domain form, rejecting IP literals, ports, paths, whitespace,
/// leading/trailing dots, and invalid host syntax.
pub(crate) fn normalize_rp_id(raw: &str) -> Result<String, WebAuthnError> {
    if raw.is_empty()
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.bytes().any(|b| b.is_ascii_whitespace())
        || raw.contains(':')
        || raw.contains('/')
    {
        return Err(WebAuthnError::InvalidRpId);
    }
    match Host::parse(raw) {
        Ok(Host::Domain(domain)) if !domain.is_empty() => Ok(domain),
        _ => Err(WebAuthnError::InvalidRpId),
    }
}

fn verify_rp_id_for_host(origin_host: &str, rp_id: &str) -> Result<(), WebAuthnError> {
    if rp_id == "localhost" {
        if origin_host == "localhost" || origin_host.ends_with(".localhost") {
            return Ok(());
        }
        return Err(WebAuthnError::InvalidRpId);
    }

    // Reject any public suffix (including private suffixes such as `github.io`).
    let Some(origin_reg) = registrable_domain(origin_host) else {
        return Err(WebAuthnError::InvalidRpId);
    };
    let Some(rp_reg) = registrable_domain(rp_id) else {
        return Err(WebAuthnError::InvalidRpId);
    };

    // The RP ID must belong to the same registrable domain as the origin and
    // be either identical to the origin host or a proper suffix on a label
    // boundary.
    if origin_reg != rp_reg {
        return Err(WebAuthnError::InvalidRpId);
    }
    if origin_host == rp_id || is_subdomain_of(origin_host, rp_id) {
        Ok(())
    } else {
        Err(WebAuthnError::InvalidRpId)
    }
}

fn is_subdomain_of(host: &str, suffix: &str) -> bool {
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}
