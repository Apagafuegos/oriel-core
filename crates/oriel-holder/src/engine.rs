//! Core holder HTTP execution engine:
//! - Rebuilds requests from structured [`RequestHead`] parts (never raw wire bytes).
//! - Substitutes secrets strictly into the bound [`SecretPlace`] for approved hosts/ports.
//! - Never swaps placeholders in bodies, URLs, or unbound headers.
//! - Strips hop-by-hop and method-override headers, refuses WebSockets, and disables redirects.
//! - Uses an isolated client per call (connections are never shared between logins).
//! - Unpacks single `gzip`/`deflate`/`br` only and scrubs EVERY header & body through
//!   [`MultiEncodingRedactor`] (including binary bodies & 1-byte chunks).

use base64::{Engine as _, engine::general_purpose::STANDARD};
#[cfg(feature = "reqwest-client")]
use futures_util::StreamExt;
#[cfg(feature = "reqwest-client")]
use http::HeaderMap;
use http::{HeaderName, HeaderValue, Method};
use oriel_agent_proto::{Refusal, RequestHead, ResponseHead, RunId};
use oriel_domain::agent::{
    SecretHandle, SecretPlace, classify_http_request, is_method_override_header,
};
#[cfg(feature = "reqwest-client")]
use reqwest::redirect::Policy as RedirectPolicy;
#[cfg(feature = "reqwest-client")]
use std::{net::SocketAddr, time::Duration};
use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(feature = "reqwest-client")]
use crate::ssrf::{SsrfError, resolve_and_pin};
use crate::{
    placeholders::{PlaceholderRegistry, RegisteredPlaceholder},
    redactor::{
        MAX_DECOMPRESSED_BYTES, MultiEncodingRedactor, RedactorError, decompress_with_limit,
    },
};

/// Upstream TLS verification policy (production MUST always use [`UpstreamTlsPolicy::SystemRoots`]).
#[cfg(feature = "reqwest-client")]
#[derive(Clone, Default)]
pub enum UpstreamTlsPolicy {
    /// Standard webpki/system TLS verification.
    #[default]
    SystemRoots,
    /// Custom root CA certificate in PEM format (for tests or enterprise internal CAs).
    CustomRootPem(Vec<u8>),
}

/// Sanitized metadata-only audit entry (contains ZERO secret, header value, or body bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub timestamp_unix: u64,
    pub machine_id: String,
    pub handle: Option<SecretHandle>,
    pub host: String,
    pub method: String,
    /// Request path with any `?query` stripped.
    pub path_no_query: String,
    pub result: String,
    pub redactions: usize,
}

/// Scrubbed HTTP response returned to the agent proxy alongside its audit record.
#[derive(Debug, Clone)]
pub struct ExecutedResponse {
    pub head: ResponseHead,
    pub body: Vec<u8>,
    pub audit: AuditRecord,
}

#[derive(Debug, Error)]
pub enum HolderError {
    #[error("request refused: {refusal:?}")]
    Refused {
        refusal: Refusal,
        audit: Box<AuditRecord>,
    },
}

/// A validated, substituted outbound HTTPS request ready to be sent by an
/// HTTP transport (either `reqwest` in [`HolderEngine`] or a platform HTTP
/// client such as OkHttp on Android via `oriel-uniffi`).
///
/// Header values and secret material are wrapped in [`Zeroizing`].
pub struct PreparedHttpRequest {
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path_no_query: String,
    pub url: String,
    pub allow_private_addrs: bool,
    pub headers: Vec<(String, Zeroizing<String>)>,
    pub handle: SecretHandle,
    pub machine_id: String,
    pub timestamp_unix: u64,
    secrets_to_scrub: Vec<Zeroizing<String>>,
}

impl PreparedHttpRequest {
    #[must_use]
    pub fn make_audit(&self, result: &str, redactions: usize) -> Box<AuditRecord> {
        Box::new(AuditRecord {
            timestamp_unix: self.timestamp_unix,
            machine_id: self.machine_id.clone(),
            handle: Some(self.handle.clone()),
            host: self.host.clone(),
            method: self.method.clone(),
            path_no_query: self.path_no_query.clone(),
            result: result.to_owned(),
            redactions,
        })
    }
}

/// Validate a structured agent [`RequestHead`], verify host/port/access policy,
/// strip hop-by-hop and override headers, and substitute the real secret strictly
/// into its bound [`SecretPlace`].
pub fn prepare_http_request(
    registry: &PlaceholderRegistry,
    machine_id: &str,
    run_id: RunId,
    head: &RequestHead,
    body: &[u8],
    now_unix: u64,
) -> Result<PreparedHttpRequest, HolderError> {
    let checked_host = head.host.trim().trim_end_matches('.').to_ascii_lowercase();
    let path_no_query = head.path.split('?').next().unwrap_or(&head.path).to_owned();
    let method_upper = head.method.to_ascii_uppercase();

    let make_audit = |handle: Option<SecretHandle>, result: &str, redactions: usize| {
        Box::new(AuditRecord {
            timestamp_unix: now_unix,
            machine_id: machine_id.to_owned(),
            handle,
            host: checked_host.clone(),
            method: method_upper.clone(),
            path_no_query: path_no_query.clone(),
            result: result.to_owned(),
            redactions,
        })
    };

    if checked_host.is_empty() || !head.path.starts_with('/') {
        return Err(HolderError::Refused {
            refusal: Refusal::ProtocolViolation {
                detail: "invalid host or path".to_owned(),
            },
            audit: make_audit(None, "protocol_violation", 0),
        });
    }

    if Method::from_bytes(head.method.as_bytes()).is_err() {
        return Err(HolderError::Refused {
            refusal: Refusal::ProtocolViolation {
                detail: "invalid HTTP method".to_owned(),
            },
            audit: make_audit(None, "invalid_method", 0),
        });
    }

    // Refuse WebSocket upgrades on authenticated requests.
    if head.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("upgrade")
            || k.to_ascii_lowercase().starts_with("sec-websocket-")
            || (k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade"))
    }) {
        return Err(HolderError::Refused {
            refusal: Refusal::ProtocolViolation {
                detail: "WebSockets are refused for authenticated logins".to_owned(),
            },
            audit: make_audit(None, "websocket_refused", 0),
        });
    }

    // Locate any active placeholder referenced in the request's auth headers.
    let active_for_run = registry.active_for_run(machine_id, run_id, now_unix);
    let Some(entry) = find_matching_placeholder(&active_for_run, head) else {
        return Err(HolderError::Refused {
            refusal: Refusal::InvalidPlaceholder,
            audit: make_audit(None, "invalid_placeholder", 0),
        });
    };

    let bound = &entry.bound;
    let handle = Some(bound.handle.clone());

    // 1 & 2. Verify checked `(host, port)` against the login's pinned hosts.
    match check_host_and_port(&checked_host, head.port, &bound.hosts, bound.allowed_port) {
        HostPortCheck::Allowed => {}
        HostPortCheck::HostNotAllowed => {
            return Err(HolderError::Refused {
                refusal: Refusal::HostNotAllowed {
                    host: checked_host.clone(),
                },
                audit: make_audit(handle, "host_not_allowed", 0),
            });
        }
        HostPortCheck::PortNotAllowed => {
            return Err(HolderError::Refused {
                refusal: Refusal::PortNotAllowed { port: head.port },
                audit: make_audit(handle, "port_not_allowed", 0),
            });
        }
    }

    // 3. Classify request access level (`Read` vs `ReadWrite`).
    let content_type = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str());
    let required_access = classify_http_request(
        &head.method,
        &head.path,
        content_type,
        if body.is_empty() { None } else { Some(body) },
        bound.graphql_path.as_deref(),
    );
    if !bound.access_level.allows(required_access) {
        return Err(HolderError::Refused {
            refusal: Refusal::AccessLevelInsufficient {
                required: required_access,
            },
            audit: make_audit(handle, "access_insufficient", 0),
        });
    }

    // 4. Rebuild clean headers: drop hop-by-hop, Host, Proxy-*, Range, and method overrides;
    //    substitute the real secret ONLY in the exact bound `SecretPlace`.
    let mut clean_headers: Vec<(String, Zeroizing<String>)> = Vec::new();
    let mut substituted = false;

    for (raw_name, raw_value) in &head.headers {
        if is_forbidden_request_header(raw_name) {
            continue;
        }
        let Ok(h_name) = HeaderName::from_bytes(raw_name.as_bytes()) else {
            continue;
        };

        let maybe_real = try_substitute_bound_header(
            raw_name,
            raw_value,
            &entry.placeholder,
            &bound.place,
            bound.username.as_deref().map(String::as_str),
            bound.secret.as_str(),
        );

        let final_val_str = match maybe_real {
            Some(real_val) => {
                substituted = true;
                real_val
            }
            None => Zeroizing::new(raw_value.clone()),
        };

        if HeaderValue::from_str(&final_val_str).is_ok() {
            clean_headers.push((h_name.as_str().to_owned(), final_val_str));
        }
    }

    if !substituted {
        return Err(HolderError::Refused {
            refusal: Refusal::InvalidPlaceholder,
            audit: make_audit(handle, "placeholder_not_in_bound_place", 0),
        });
    }

    // Request uncompressed answers (decision 4).
    clean_headers.push((
        "accept-encoding".to_owned(),
        Zeroizing::new("identity".to_owned()),
    ));

    let url = if head.port == 443 {
        format!("https://{checked_host}{}", head.path)
    } else {
        format!("https://{checked_host}:{}{}", head.port, head.path)
    };

    let mut secrets_to_scrub: Vec<Zeroizing<String>> = vec![bound.secret.clone()];
    if let Some(user) = &bound.username {
        secrets_to_scrub.push(Zeroizing::new(format!(
            "{}:{}",
            user.as_str(),
            bound.secret.as_str()
        )));
    }

    Ok(PreparedHttpRequest {
        method: method_upper,
        host: checked_host,
        port: head.port,
        path_no_query,
        url,
        allow_private_addrs: bound.allow_private_addrs,
        headers: clean_headers,
        handle: bound.handle.clone(),
        machine_id: machine_id.to_owned(),
        timestamp_unix: now_unix,
        secrets_to_scrub,
    })
}

/// Decompress (single `gzip`/`deflate`/`br` only) and run the full
/// [`MultiEncodingRedactor`] across every response header and body byte.
pub fn finalize_http_response(
    prepared: &PreparedHttpRequest,
    status: u16,
    raw_headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<ExecutedResponse, HolderError> {
    if raw_body.len() > MAX_DECOMPRESSED_BYTES {
        return Err(HolderError::Refused {
            refusal: Refusal::UnsupportedEncoding,
            audit: prepared.make_audit("body_too_large", 0),
        });
    }

    let secret_refs: Vec<&str> = prepared
        .secrets_to_scrub
        .iter()
        .map(|s| s.as_str())
        .collect();
    let redactor =
        MultiEncodingRedactor::from_secrets(&secret_refs).map_err(|err| HolderError::Refused {
            refusal: Refusal::Internal {
                detail: err.to_string(),
            },
            audit: prepared.make_audit("redactor_error", 0),
        })?;

    let content_encoding = raw_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.as_str());

    let mut resp_headers = Vec::new();
    let mut total_redactions = 0usize;
    for (name, value) in raw_headers {
        if name.eq_ignore_ascii_case("content-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("trailer")
        {
            continue;
        }
        let (scrubbed, count) = redactor.redact_str(value);
        total_redactions = total_redactions.saturating_add(count);
        resp_headers.push((name.clone(), scrubbed));
    }

    let unpacked = decompress_with_limit(content_encoding, raw_body, MAX_DECOMPRESSED_BYTES)
        .map_err(|err| {
            let refusal = match err {
                RedactorError::UnsupportedEncoding { .. }
                | RedactorError::Decompression { .. }
                | RedactorError::DecompressionLimitExceeded { .. } => Refusal::UnsupportedEncoding,
                RedactorError::Build(detail) => Refusal::Internal { detail },
            };
            HolderError::Refused {
                refusal,
                audit: prepared.make_audit("unsupported_encoding", total_redactions),
            }
        })?;

    let mut streamer = redactor.stream_writer(Vec::with_capacity(unpacked.len()));
    for chunk in unpacked.chunks(16 * 1024) {
        streamer
            .write_chunk(chunk)
            .map_err(|err| HolderError::Refused {
                refusal: Refusal::Internal {
                    detail: err.to_string(),
                },
                audit: prepared.make_audit("scrub_failed", total_redactions),
            })?;
    }
    let (scrubbed_body, body_redactions) =
        streamer.finish().map_err(|err| HolderError::Refused {
            refusal: Refusal::Internal {
                detail: err.to_string(),
            },
            audit: prepared.make_audit("scrub_failed", total_redactions),
        })?;
    total_redactions = total_redactions.saturating_add(body_redactions);

    let audit = *prepared.make_audit("ok", total_redactions);
    Ok(ExecutedResponse {
        head: ResponseHead {
            status,
            headers: resp_headers,
            has_body: !scrubbed_body.is_empty(),
        },
        body: scrubbed_body,
        audit,
    })
}

/// Stateless executor configured with upstream TLS and optional DNS pin overrides for testing.
#[cfg(feature = "reqwest-client")]
#[derive(Clone, Default)]
pub struct HolderEngine {
    tls_policy: UpstreamTlsPolicy,
    connect_timeout: Duration,
    request_timeout: Duration,
    /// Optional explicit DNS override used ONLY in tests to route synthetic hosts
    /// (e.g. `api.github.com`) to a local test HTTPS server without mutating `/etc/hosts`.
    test_dns_override: Option<(String, SocketAddr)>,
}

#[cfg(feature = "reqwest-client")]
impl HolderEngine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tls_policy: UpstreamTlsPolicy::SystemRoots,
            connect_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
            test_dns_override: None,
        }
    }

    #[must_use]
    pub fn with_tls_policy(mut self, tls_policy: UpstreamTlsPolicy) -> Self {
        self.tls_policy = tls_policy;
        self
    }

    #[must_use]
    pub fn with_test_dns_override(mut self, host: String, addr: SocketAddr) -> Self {
        self.test_dns_override = Some((host.to_ascii_lowercase(), addr));
        self
    }

    /// Execute one structured HTTP request for `(machine_id, run_id)` against `registry`.
    pub async fn execute_http(
        &self,
        registry: &PlaceholderRegistry,
        machine_id: &str,
        run_id: RunId,
        head: &RequestHead,
        body: &[u8],
        now_unix: u64,
    ) -> Result<ExecutedResponse, HolderError> {
        let prepared = prepare_http_request(registry, machine_id, run_id, head, body, now_unix)?;

        // Resolve DNS & enforce SSRF private-IP block (unless login explicitly allows private).
        let pinned_addrs: Vec<SocketAddr> = match &self.test_dns_override {
            Some((override_host, addr)) if *override_host == prepared.host => vec![*addr],
            _ => match resolve_and_pin(&prepared.host, prepared.port, prepared.allow_private_addrs)
                .await
            {
                Ok((_, addrs)) => addrs,
                Err(SsrfError::BlockedHost { .. } | SsrfError::BlockedIp { .. }) => {
                    return Err(HolderError::Refused {
                        refusal: Refusal::PrivateAddressBlocked,
                        audit: prepared.make_audit("private_address_blocked", 0),
                    });
                }
                Err(err) => {
                    return Err(HolderError::Refused {
                        refusal: Refusal::UpstreamFailed {
                            detail: err.to_string(),
                        },
                        audit: prepared.make_audit("dns_failed", 0),
                    });
                }
            },
        };

        // Build a brand-new reqwest client with NO shared connection pool between logins,
        // NO automatic redirects, and pinned resolved SocketAddrs.
        let mut client_builder = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(self.connect_timeout)
            .timeout(self.request_timeout)
            .resolve_to_addrs(&prepared.host, &pinned_addrs);

        if let UpstreamTlsPolicy::CustomRootPem(pem) = &self.tls_policy {
            let cert = reqwest::Certificate::from_pem(pem).map_err(|err| HolderError::Refused {
                refusal: Refusal::Internal {
                    detail: format!("invalid root CA: {err}"),
                },
                audit: prepared.make_audit("tls_config_error", 0),
            })?;
            client_builder = client_builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(cert);
        }

        let client = client_builder.build().map_err(|err| HolderError::Refused {
            refusal: Refusal::Internal {
                detail: err.to_string(),
            },
            audit: prepared.make_audit("client_build_error", 0),
        })?;

        let method =
            Method::from_bytes(prepared.method.as_bytes()).map_err(|_| HolderError::Refused {
                refusal: Refusal::ProtocolViolation {
                    detail: "invalid HTTP method".to_owned(),
                },
                audit: prepared.make_audit("invalid_method", 0),
            })?;

        let mut clean_headers = HeaderMap::new();
        for (name, val) in &prepared.headers {
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(val.as_str()),
            ) {
                clean_headers.append(h_name, h_val);
            }
        }

        // Note: `body` is sent UNMODIFIED — placeholders inside the body are NEVER swapped!
        let upstream_resp = client
            .request(method, &prepared.url)
            .headers(clean_headers)
            .body(body.to_vec())
            .send()
            .await
            .map_err(|err| HolderError::Refused {
                refusal: Refusal::UpstreamFailed {
                    detail: err.to_string(),
                },
                audit: prepared.make_audit("upstream_failed", 0),
            })?;

        let status = upstream_resp.status().as_u16();
        let raw_headers: Vec<(String, String)> = upstream_resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
            .collect();

        let mut raw_body = Vec::new();
        let mut stream = upstream_resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| HolderError::Refused {
                refusal: Refusal::UpstreamFailed {
                    detail: err.to_string(),
                },
                audit: prepared.make_audit("upstream_body_failed", 0),
            })?;
            if raw_body.len().saturating_add(chunk.len()) > MAX_DECOMPRESSED_BYTES {
                return Err(HolderError::Refused {
                    refusal: Refusal::UnsupportedEncoding,
                    audit: prepared.make_audit("body_too_large", 0),
                });
            }
            raw_body.extend_from_slice(&chunk);
        }

        finalize_http_response(&prepared, status, &raw_headers, &raw_body)
    }
}

fn is_forbidden_request_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "host"
        || lower == "connection"
        || lower == "keep-alive"
        || lower == "upgrade"
        || lower == "transfer-encoding"
        || lower == "te"
        || lower == "trailer"
        || lower == "range"
        || lower == "accept-encoding"
        || lower.starts_with("proxy-")
        || is_method_override_header(&lower)
}

enum HostPortCheck {
    Allowed,
    HostNotAllowed,
    PortNotAllowed,
}

fn check_host_and_port(
    checked_host: &str,
    port: u16,
    allowed_entries: &[String],
    default_port: u16,
) -> HostPortCheck {
    let mut host_matched_wrong_port = false;
    for entry in allowed_entries {
        let trimmed = entry.trim();
        let (pattern_host, entry_port) = match trimmed.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                if let Ok(parsed) = p.parse::<u16>() {
                    (h, parsed)
                } else {
                    (trimmed, default_port)
                }
            }
            _ => (trimmed, default_port),
        };
        if host_matches(checked_host, pattern_host) {
            if port == entry_port {
                return HostPortCheck::Allowed;
            }
            host_matched_wrong_port = true;
        }
    }
    if host_matched_wrong_port {
        HostPortCheck::PortNotAllowed
    } else {
        HostPortCheck::HostNotAllowed
    }
}

fn host_matches(checked_host: &str, pattern: &str) -> bool {
    let norm = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = norm.strip_prefix("*.") {
        checked_host.len() > suffix.len()
            && checked_host.ends_with(suffix)
            && checked_host.as_bytes()[checked_host.len() - suffix.len() - 1] == b'.'
    } else {
        checked_host == norm
    }
}

/// Find the active placeholder present in its exact bound header location.
fn find_matching_placeholder<'a>(
    active: &[&'a RegisteredPlaceholder],
    head: &RequestHead,
) -> Option<&'a RegisteredPlaceholder> {
    for entry in active {
        for (h_name, h_val) in &head.headers {
            if header_matches_placeholder(h_name, h_val, &entry.placeholder, &entry.bound.place) {
                return Some(entry);
            }
        }
    }
    None
}

fn header_matches_placeholder(
    header_name: &str,
    header_value: &str,
    placeholder: &str,
    place: &SecretPlace,
) -> bool {
    match place {
        SecretPlace::Bearer => {
            header_name.eq_ignore_ascii_case("authorization")
                && header_value
                    .trim()
                    .strip_prefix("Bearer ")
                    .or_else(|| header_value.trim().strip_prefix("bearer "))
                    .or_else(|| header_value.trim().strip_prefix("token "))
                    .is_some_and(|tok| tok.trim() == placeholder)
        }
        SecretPlace::Basic => {
            if !header_name.eq_ignore_ascii_case("authorization") {
                return false;
            }
            let Some(b64) = header_value
                .trim()
                .strip_prefix("Basic ")
                .or_else(|| header_value.trim().strip_prefix("basic "))
            else {
                return false;
            };
            let Ok(decoded) = STANDARD.decode(b64.trim()) else {
                return false;
            };
            let Ok(text) = std::str::from_utf8(&decoded) else {
                return false;
            };
            text.split_once(':')
                .is_some_and(|(_, pass)| pass == placeholder)
        }
        SecretPlace::Header(bound_name) => {
            header_name.eq_ignore_ascii_case(bound_name) && header_value.trim() == placeholder
        }
    }
}

fn try_substitute_bound_header(
    header_name: &str,
    header_value: &str,
    placeholder: &str,
    place: &SecretPlace,
    bound_username: Option<&str>,
    real_secret: &str,
) -> Option<Zeroizing<String>> {
    if !header_matches_placeholder(header_name, header_value, placeholder, place) {
        return None;
    }
    match place {
        SecretPlace::Bearer => {
            let trimmed = header_value.trim();
            let prefix = if trimmed.starts_with("token ") {
                "token "
            } else {
                "Bearer "
            };
            Some(Zeroizing::new(format!("{prefix}{real_secret}")))
        }
        SecretPlace::Basic => {
            let b64 = header_value
                .trim()
                .strip_prefix("Basic ")
                .or_else(|| header_value.trim().strip_prefix("basic "))?;
            let decoded = STANDARD.decode(b64.trim()).ok()?;
            let text = std::str::from_utf8(&decoded).ok()?;
            let (req_user, _) = text.split_once(':')?;
            let final_user = bound_username.unwrap_or(req_user);
            let combined = Zeroizing::new(format!("{final_user}:{real_secret}"));
            Some(Zeroizing::new(format!(
                "Basic {}",
                STANDARD.encode(combined.as_bytes())
            )))
        }
        SecretPlace::Header(_) => Some(Zeroizing::new(real_secret.to_owned())),
    }
}
