//! Core holder HTTP execution engine:
//! - Rebuilds requests from structured [`RequestHead`] parts (never raw wire bytes).
//! - Substitutes secrets strictly into the bound [`SecretPlace`] for approved hosts/ports.
//! - Never swaps placeholders in bodies, URLs, or unbound headers.
//! - Strips hop-by-hop and method-override headers, refuses WebSockets, and disables redirects.
//! - Uses an isolated client per call (connections are never shared between logins).
//! - Unpacks single `gzip`/`deflate`/`br` only and scrubs EVERY header & body through
//!   [`MultiEncodingRedactor`] (including binary bodies & 1-byte chunks).

use std::{net::SocketAddr, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use oriel_agent_proto::{Refusal, RequestHead, ResponseHead, RunId};
use oriel_domain::agent::{
    SecretHandle, SecretPlace, classify_http_request, is_method_override_header,
};
use reqwest::redirect::Policy as RedirectPolicy;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    placeholders::{PlaceholderRegistry, RegisteredPlaceholder},
    redactor::{
        MAX_DECOMPRESSED_BYTES, MultiEncodingRedactor, RedactorError, decompress_with_limit,
    },
    ssrf::{SsrfError, resolve_and_pin},
};

/// Upstream TLS verification policy (production MUST always use [`UpstreamTlsPolicy::SystemRoots`]).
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

/// Stateless executor configured with upstream TLS and optional DNS pin overrides for testing.
#[derive(Clone, Default)]
pub struct HolderEngine {
    tls_policy: UpstreamTlsPolicy,
    connect_timeout: Duration,
    request_timeout: Duration,
    /// Optional explicit DNS override used ONLY in tests to route synthetic hosts
    /// (e.g. `api.github.com`) to a local test HTTPS server without mutating `/etc/hosts`.
    test_dns_override: Option<(String, SocketAddr)>,
}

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
        let checked_host = head.host.trim().trim_end_matches('.').to_ascii_lowercase();
        let path_no_query = head
            .path
            .split('?')
            .next()
            .unwrap_or(&head.path)
            .to_owned();

        let make_audit =
            |handle: Option<SecretHandle>, result: &str, redactions: usize| Box::new(AuditRecord {
                timestamp_unix: now_unix,
                machine_id: machine_id.to_owned(),
                handle,
                host: checked_host.clone(),
                method: head.method.to_ascii_uppercase(),
                path_no_query: path_no_query.clone(),
                result: result.to_owned(),
                redactions,
            });

        if checked_host.is_empty() || !head.path.starts_with('/') {
            return Err(HolderError::Refused {
                refusal: Refusal::ProtocolViolation {
                    detail: "invalid host or path".to_owned(),
                },
                audit: make_audit(None, "protocol_violation", 0),
            });
        }

        // Refuse WebSocket upgrades on authenticated requests.
        if head.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("upgrade")
                || k.to_ascii_lowercase().starts_with("sec-websocket-")
                || (k.eq_ignore_ascii_case("connection")
                    && v.to_ascii_lowercase().contains("upgrade"))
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
        let matched = find_matching_placeholder(&active_for_run, head);

        let Some(entry) = matched else {
            // Check if the request carries a known placeholder from another machine/run/expired
            // or placed in a wrong location -> fail closed if a placeholder was expected.
            return Err(HolderError::Refused {
                refusal: Refusal::InvalidPlaceholder,
                audit: make_audit(None, "invalid_placeholder", 0),
            });
        };

        let bound = &entry.bound;
        let handle = Some(bound.handle.clone());

        // 1 & 2. Verify checked `(host, port)` against the login's pinned hosts
        // (supporting both `"host"` using `allowed_port`/443 and per-host `"host:port"`).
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

        // 4. Resolve DNS & enforce SSRF private-IP block (unless login explicitly allows private).
        let pinned_addrs: Vec<SocketAddr> = match &self.test_dns_override {
            Some((override_host, addr)) if *override_host == checked_host => vec![*addr],
            _ => match resolve_and_pin(&checked_host, head.port, bound.allow_private_addrs).await {
                Ok((_, addrs)) => addrs,
                Err(SsrfError::BlockedHost { .. } | SsrfError::BlockedIp { .. }) => {
                    return Err(HolderError::Refused {
                        refusal: Refusal::PrivateAddressBlocked,
                        audit: make_audit(handle, "private_address_blocked", 0),
                    });
                }
                Err(err) => {
                    return Err(HolderError::Refused {
                        refusal: Refusal::UpstreamFailed {
                            detail: err.to_string(),
                        },
                        audit: make_audit(handle, "dns_failed", 0),
                    });
                }
            },
        };

        // 5. Build a brand-new reqwest client with NO shared connection pool between logins,
        //    NO automatic redirects, and pinned resolved SocketAddrs.
        let mut client_builder = reqwest::Client::builder()
            .redirect(RedirectPolicy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(self.connect_timeout)
            .timeout(self.request_timeout)
            .resolve_to_addrs(&checked_host, &pinned_addrs);

        if let UpstreamTlsPolicy::CustomRootPem(pem) = &self.tls_policy {
            let cert = reqwest::Certificate::from_pem(pem).map_err(|err| HolderError::Refused {
                refusal: Refusal::Internal {
                    detail: format!("invalid root CA: {err}"),
                },
                audit: make_audit(handle.clone(), "tls_config_error", 0),
            })?;
            client_builder = client_builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(cert);
        }

        let client = client_builder.build().map_err(|err| HolderError::Refused {
            refusal: Refusal::Internal {
                detail: err.to_string(),
            },
            audit: make_audit(handle.clone(), "client_build_error", 0),
        })?;

        let method = Method::from_bytes(head.method.as_bytes()).map_err(|_| {
            HolderError::Refused {
                refusal: Refusal::ProtocolViolation {
                    detail: "invalid HTTP method".to_owned(),
                },
                audit: make_audit(handle.clone(), "invalid_method", 0),
            }
        })?;

        // 6. Rebuild clean headers: drop hop-by-hop, Host, Proxy-*, Range, and method overrides;
        //    substitute the real secret ONLY in the exact bound `SecretPlace`.
        let mut clean_headers = HeaderMap::new();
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

            if let Ok(h_val) = HeaderValue::from_str(&final_val_str) {
                clean_headers.append(h_name, h_val);
            }
        }

        if !substituted {
            return Err(HolderError::Refused {
                refusal: Refusal::InvalidPlaceholder,
                audit: make_audit(handle, "placeholder_not_in_bound_place", 0),
            });
        }

        // Request uncompressed answers (decision 4).
        clean_headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );

        let url = if head.port == 443 {
            format!("https://{checked_host}{}", head.path)
        } else {
            format!("https://{checked_host}:{}{}", head.port, head.path)
        };

        // Note: `body` is sent UNMODIFIED — placeholders inside the body are NEVER swapped!
        let upstream_resp = client
            .request(method, &url)
            .headers(clean_headers)
            .body(body.to_vec())
            .send()
            .await
            .map_err(|err| HolderError::Refused {
                refusal: Refusal::UpstreamFailed {
                    detail: err.to_string(),
                },
                audit: make_audit(handle.clone(), "upstream_failed", 0),
            })?;

        // 7. Compile multi-encoding DFA redactor covering the real secret (and Basic-Auth pair).
        let mut secrets_to_scrub: Vec<Zeroizing<String>> = vec![bound.secret.clone()];
        if let Some(user) = &bound.username {
            secrets_to_scrub.push(Zeroizing::new(format!("{}:{}", user.as_str(), bound.secret.as_str())));
        }
        let secret_refs: Vec<&str> = secrets_to_scrub.iter().map(|s| s.as_str()).collect();
        let redactor =
            MultiEncodingRedactor::from_secrets(&secret_refs).map_err(|err| {
                HolderError::Refused {
                    refusal: Refusal::Internal {
                        detail: err.to_string(),
                    },
                    audit: make_audit(handle.clone(), "redactor_error", 0),
                }
            })?;

        let status = upstream_resp.status().as_u16();
        let content_encoding = upstream_resp
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        // Scrub response headers (dropping Content-Encoding since we unpack and drop trailers).
        let mut resp_headers = Vec::new();
        let mut total_redactions = 0usize;
        for (name, value) in upstream_resp.headers() {
            if name == http::header::CONTENT_ENCODING
                || name == http::header::CONTENT_LENGTH
                || name == http::header::TRANSFER_ENCODING
                || name == http::header::TRAILER
            {
                continue;
            }
            let raw_val = value.to_str().unwrap_or("");
            let (scrubbed, count) = redactor.redact_str(raw_val);
            total_redactions = total_redactions.saturating_add(count);
            resp_headers.push((name.as_str().to_owned(), scrubbed));
        }

        // Stream response body through bounded collector + decompression + full streaming DFA scrubber.
        let mut raw_body = Vec::new();
        let mut stream = upstream_resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| HolderError::Refused {
                refusal: Refusal::UpstreamFailed {
                    detail: err.to_string(),
                },
                audit: make_audit(handle.clone(), "upstream_body_failed", total_redactions),
            })?;
            if raw_body.len().saturating_add(chunk.len()) > MAX_DECOMPRESSED_BYTES {
                return Err(HolderError::Refused {
                    refusal: Refusal::UnsupportedEncoding,
                    audit: make_audit(handle.clone(), "body_too_large", total_redactions),
                });
            }
            raw_body.extend_from_slice(&chunk);
        }

        let unpacked = decompress_with_limit(
            content_encoding.as_deref(),
            &raw_body,
            MAX_DECOMPRESSED_BYTES,
        )
        .map_err(|err| {
            let refusal = match err {
                RedactorError::UnsupportedEncoding { .. }
                | RedactorError::Decompression { .. }
                | RedactorError::DecompressionLimitExceeded { .. } => Refusal::UnsupportedEncoding,
                RedactorError::Build(detail) => Refusal::Internal { detail },
            };
            HolderError::Refused {
                refusal,
                audit: make_audit(handle.clone(), "unsupported_encoding", total_redactions),
            }
        })?;

        // Run the full streaming DFA scrubber over EVERY body (any or no declared Content-Type).
        let mut streamer = redactor.stream_writer(Vec::with_capacity(unpacked.len()));
        for chunk in unpacked.chunks(16 * 1024) {
            streamer
                .write_chunk(chunk)
                .map_err(|err| HolderError::Refused {
                    refusal: Refusal::Internal {
                        detail: err.to_string(),
                    },
                    audit: make_audit(handle.clone(), "scrub_failed", total_redactions),
                })?;
        }
        let (scrubbed_body, body_redactions) =
            streamer.finish().map_err(|err| HolderError::Refused {
                refusal: Refusal::Internal {
                    detail: err.to_string(),
                },
                audit: make_audit(handle.clone(), "scrub_failed", total_redactions),
            })?;
        total_redactions = total_redactions.saturating_add(body_redactions);

        let audit = *make_audit(handle, "ok", total_redactions);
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
