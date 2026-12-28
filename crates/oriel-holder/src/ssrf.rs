//! DNS-pinned SSRF guard blocking private, loopback, link-local, metadata,
//! ULA, IPv4-mapped IPv6, and NAT64 IP ranges unless explicitly allowed on
//! that specific login.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use thiserror::Error;
#[cfg(feature = "reqwest-client")]
use tokio::net::lookup_host;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("missing or invalid host")]
    MissingHost,

    #[error("private or local host is prohibited: {host}")]
    BlockedHost { host: String },

    #[error("DNS resolution failed for {host}: {reason}")]
    DnsFailed { host: String, reason: String },

    #[error("resolved address {ip} for {host} falls in a blocked private/internal range")]
    BlockedIp { host: String, ip: IpAddr },
}

/// Returns `true` if `ip` belongs to ANY non-public / internal / metadata address range.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let segs = v6.segments();
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

fn validate_host_name(raw_host: &str, allow_private: bool) -> Result<String, SsrfError> {
    let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(SsrfError::MissingHost);
    }

    if !allow_private
        && (host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.parse::<IpAddr>().is_ok()
            || (host.starts_with('[') && host.ends_with(']')))
    {
        return Err(SsrfError::BlockedHost { host });
    }
    Ok(host)
}

fn validate_resolved(
    host: String,
    resolved: Vec<SocketAddr>,
    allow_private: bool,
) -> Result<(String, Vec<SocketAddr>), SsrfError> {
    if resolved.is_empty() {
        return Err(SsrfError::DnsFailed {
            host,
            reason: "DNS returned no addresses".to_owned(),
        });
    }

    if !allow_private {
        for addr in &resolved {
            if is_blocked_ip(addr.ip()) {
                return Err(SsrfError::BlockedIp {
                    host,
                    ip: addr.ip(),
                });
            }
        }
    }

    Ok((host, resolved))
}

/// Synchronously resolve `host:port` via `std::net::ToSocketAddrs` and verify
/// every resolved IP is public unless `allow_private` is set.
pub fn resolve_and_pin_blocking(
    raw_host: &str,
    port: u16,
    allow_private: bool,
) -> Result<(String, Vec<SocketAddr>), SsrfError> {
    let host = validate_host_name(raw_host, allow_private)?;
    let resolved: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|err| SsrfError::DnsFailed {
            host: host.clone(),
            reason: err.to_string(),
        })?
        .collect();
    validate_resolved(host, resolved, allow_private)
}

/// Resolve `host:port` and verify every resolved IP is public unless `allow_private` is set.
#[cfg(feature = "reqwest-client")]
pub async fn resolve_and_pin(
    raw_host: &str,
    port: u16,
    allow_private: bool,
) -> Result<(String, Vec<SocketAddr>), SsrfError> {
    let host = validate_host_name(raw_host, allow_private)?;
    let resolved: Vec<SocketAddr> = lookup_host((host.as_str(), port))
        .await
        .map_err(|err| SsrfError::DnsFailed {
            host: host.clone(),
            reason: err.to_string(),
        })?
        .collect();
    validate_resolved(host, resolved, allow_private)
}
