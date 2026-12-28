//! HMAC domain indexing (`hmac_domain_index`), canonical opaque secret handles
//! (`pk_ref:<ulid>`), hybrid-signed [`AgentGrant`] policy evaluation (v2 with
//! [`AccessLevel`] and [`SecretPlace`]), and strict HTTP/Git/GraphQL request
//! classification.
//!
//! Replay and use-count checks MUST always key on [`AgentGrant::grant_id`],
//! never on signature bytes (hybrid ML-DSA-65 signing is hedged, so one grant
//! has many valid signatures).

mod classify;
#[cfg(test)]
mod tests;

use std::fmt;

use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as HmacMac};
use minicbor::Encoder;
use oriel_crypto::{
    DomainIndexKey, HybridSignature, HybridSigningKey, HybridVerifyingKey, keys::fill_random,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use url::Host;

use crate::uri::{parse_uri, registrable_domain};

pub use crate::services::SecretPlace;
pub use classify::{AccessLevel, classify_http_request, is_method_override_header};

/// Domain separation prefix for [`hmac_domain_index`].
pub const DOMAIN_INDEX_PREFIX: &[u8] = b"pk-domain-index-v1:";

/// Prefix for canonical opaque secret handles (`pk_ref:<ulid>`).
pub const SECRET_HANDLE_PREFIX: &str = "pk_ref:";

/// Hybrid signature domain context for [`SignedAgentGrant`].
pub const AGENT_GRANT_SIG_CONTEXT: &str = "pk-agent-grant-v1";

/// Current canonical CBOR format version for [`AgentGrant`].
pub const AGENT_GRANT_FORMAT_VERSION: u8 = 2;

/// Crockford Base32 alphabet for 26-character ULIDs.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Compute the 32-byte blind HMAC-SHA256 domain index for `host_or_url`.
///
/// Extracts the canonical registrable domain (eTLD+1) via
/// [`registrable_domain`] (or `"localhost"` for localhost), then computes
/// `HMAC-SHA256(key, "pk-domain-index-v1:" || canonical_domain)`. Returns
/// `None` for unindexable inputs (empty strings, IP literals, public suffixes).
#[must_use]
pub fn hmac_domain_index(key: &DomainIndexKey, host_or_url: &str) -> Option<[u8; 32]> {
    let parsed = parse_uri(host_or_url)?;
    let host = parsed.host?;
    let canonical = if host == "localhost" {
        host
    } else {
        registrable_domain(&host)?
    };
    let Ok(mut mac) = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key.expose()) else {
        return None;
    };
    mac.update(DOMAIN_INDEX_PREFIX);
    mac.update(canonical.as_bytes());
    let tag: [u8; 32] = mac.finalize().into_bytes().into();
    Some(tag)
}

/// Errors from [`SecretHandle`] parsing and minting.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HandleError {
    /// The string does not match `pk_ref:<26-char Crockford ULID>`.
    #[error("invalid secret handle")]
    InvalidHandle,
    /// The OS CSPRNG failed while minting a new handle.
    #[error("random number generation failed")]
    RngFailed,
}

/// Canonical opaque secret handle (`pk_ref:<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretHandle(String);

impl SecretHandle {
    /// Validate and wrap an existing `pk_ref:<ulid>` string.
    pub fn parse(raw: &str) -> Result<Self, HandleError> {
        let ulid = raw
            .strip_prefix(SECRET_HANDLE_PREFIX)
            .ok_or(HandleError::InvalidHandle)?;
        let bytes = ulid.as_bytes();
        if bytes.len() != 26 {
            return Err(HandleError::InvalidHandle);
        }
        if !(b'0'..=b'7').contains(&bytes[0]) {
            return Err(HandleError::InvalidHandle);
        }
        if !bytes.iter().all(|b| CROCKFORD.contains(b)) {
            return Err(HandleError::InvalidHandle);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Mint a fresh `pk_ref:<ulid>` using `unix_ms` (48-bit timestamp) and 80
    /// bits of OS CSPRNG randomness.
    pub fn generate(unix_ms: u64) -> Result<Self, HandleError> {
        let mut rand_bytes = [0u8; 10];
        fill_random(&mut rand_bytes).map_err(|_| HandleError::RngFailed)?;

        let mut value: u128 = u128::from(unix_ms & 0x0000_FFFF_FFFF_FFFF) << 80;
        for (i, &b) in rand_bytes.iter().enumerate() {
            value |= u128::from(b) << (72 - i * 8);
        }

        let mut chars = [0u8; 26];
        for slot in chars.iter_mut().rev() {
            *slot = CROCKFORD[(value & 0x1f) as usize];
            value >>= 5;
        }
        let ulid = std::str::from_utf8(&chars).map_err(|_| HandleError::InvalidHandle)?;
        Ok(Self(format!("{SECRET_HANDLE_PREFIX}{ulid}")))
    }

    /// Borrow the canonical `pk_ref:<ulid>` string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SecretHandle {
    type Error = HandleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<SecretHandle> for String {
    fn from(handle: SecretHandle) -> Self {
        handle.0
    }
}

/// Operations an AI agent principal may be granted.
///
/// Wire ID `2` was previously `BlindExec` and is permanently retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentOp {
    /// Domain-bound blind HTTP proxy request at the holder.
    HttpProxy,
    /// Extension-mediated or CDP blind browser fill (`agent/fill`).
    BrowserFill,
    /// Blind secret generation inside the vault boundary.
    GenerateSecret,
    /// Holder-side SSH authentication signing.
    SshSign,
    /// Holder-side burn-after-use short-lived token minting.
    MintToken,
}

impl AgentOp {
    const fn wire_id(self) -> u8 {
        match self {
            Self::HttpProxy => 1,
            // 2 permanently retired (formerly BlindExec)
            Self::BrowserFill => 3,
            Self::GenerateSecret => 4,
            Self::SshSign => 5,
            Self::MintToken => 6,
        }
    }

    const fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::HttpProxy),
            3 => Some(Self::BrowserFill),
            4 => Some(Self::GenerateSecret),
            5 => Some(Self::SshSign),
            6 => Some(Self::MintToken),
            _ => None,
        }
    }
}

/// Policy errors returned by [`verify_agent_grant`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// Grant structure is malformed (empty IDs, invalid time window, or
    /// encoding failure).
    #[error("invalid agent grant")]
    InvalidGrant,
    /// The hybrid Ed25519 + ML-DSA-65 signature failed verification.
    #[error("invalid grant signature")]
    InvalidSignature,
    /// `now_unix >= grant.expires_at_unix`.
    #[error("agent grant expired")]
    GrantExpired,
    /// `now_unix < grant.issued_at_unix`.
    #[error("agent grant not yet valid")]
    GrantNotYetValid,
    /// The grant's `max_uses` limit has been reached (keyed on `grant_id`).
    #[error("agent grant max uses exceeded")]
    MaxUsesExceeded,
    /// The requested operation is not listed in `allowed_ops`.
    #[error("operation not allowed by grant")]
    OperationNotAllowed,
    /// The requested item ID / tags are not within the grant's scope.
    #[error("item not allowed by grant")]
    ItemNotAllowed,
    /// The requested target host is not permitted by `allowed_hosts`.
    #[error("domain not allowed by grant")]
    DomainNotAllowed,
    /// The grant only authorizes `Read`, but the request requires `ReadWrite`.
    #[error("access level insufficient for request")]
    AccessLevelInsufficient,
}

fn default_secret_place() -> SecretPlace {
    SecretPlace::Bearer
}

/// Scoped capability grant authorizing an agent principal to perform specific
/// blind operations at the holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGrant {
    /// Unique grant identifier. Replay and use-count tracking MUST key on this
    /// field, never on signature bytes.
    pub grant_id: String,
    /// Agent principal identifier.
    pub principal_id: String,
    /// Explicitly permitted vault item IDs.
    pub item_ids: Vec<String>,
    /// Explicitly permitted vault tags.
    pub tags: Vec<String>,
    /// Permitted hosts (`"api.example.com"` or `"*.example.com"`).
    pub allowed_hosts: Vec<String>,
    /// Permitted blind operations.
    pub allowed_ops: Vec<AgentOp>,
    /// Grant issue time (Unix seconds, inclusive).
    pub issued_at_unix: u64,
    /// Grant expiration time (Unix seconds, exclusive).
    pub expires_at_unix: u64,
    /// Optional maximum number of uses tracked per `grant_id`.
    pub max_uses: Option<u32>,
    /// Whether interactive user presence (HITL approval) is required.
    pub require_user_presence: bool,
    /// Access level permitted for requests (`Read` vs `ReadWrite`).
    #[serde(default)]
    pub access_level: AccessLevel,
    /// Bound location where the secret may be placed in outbound requests.
    #[serde(default = "default_secret_place")]
    pub secret_place: SecretPlace,
}

impl AgentGrant {
    /// Encode the grant into deterministic v2 CBOR for hybrid signing/verification.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        if self.grant_id.is_empty()
            || self.principal_id.is_empty()
            || self.expires_at_unix <= self.issued_at_unix
        {
            return Err(PolicyError::InvalidGrant);
        }
        if let SecretPlace::Header(ref name) = self.secret_place
            && name.trim().is_empty()
        {
            return Err(PolicyError::InvalidGrant);
        }
        let mut buf = Vec::with_capacity(288);
        let mut enc = Encoder::new(&mut buf);
        enc.array(13)
            .and_then(|e| e.u8(AGENT_GRANT_FORMAT_VERSION))
            .and_then(|e| e.str(&self.grant_id))
            .and_then(|e| e.str(&self.principal_id))
            .and_then(|e| {
                e.array(self.item_ids.len() as u64)?;
                for id in &self.item_ids {
                    e.str(id)?;
                }
                Ok(e)
            })
            .and_then(|e| {
                e.array(self.tags.len() as u64)?;
                for tag in &self.tags {
                    e.str(tag)?;
                }
                Ok(e)
            })
            .and_then(|e| {
                e.array(self.allowed_hosts.len() as u64)?;
                for host in &self.allowed_hosts {
                    e.str(host)?;
                }
                Ok(e)
            })
            .and_then(|e| {
                e.array(self.allowed_ops.len() as u64)?;
                for op in &self.allowed_ops {
                    e.u8(op.wire_id())?;
                }
                Ok(e)
            })
            .and_then(|e| e.u64(self.issued_at_unix))
            .and_then(|e| e.u64(self.expires_at_unix))
            .and_then(|e| match self.max_uses {
                Some(max) => e.u32(max),
                None => e.null(),
            })
            .and_then(|e| e.bool(self.require_user_presence))
            .and_then(|e| e.u8(self.access_level.wire_id()))
            .and_then(|e| match &self.secret_place {
                SecretPlace::Bearer => {
                    e.array(1)?;
                    e.u8(1)
                }
                SecretPlace::Basic => {
                    e.array(1)?;
                    e.u8(2)
                }
                SecretPlace::Header(name) => {
                    e.array(2)?;
                    e.u8(3)?;
                    e.str(name)
                }
            })
            .map_err(|_| PolicyError::InvalidGrant)?;
        Ok(buf)
    }
}

/// Upper bound for each list of a decoded grant.
const MAX_GRANT_ENTRIES: u64 = 1024;

impl AgentGrant {
    /// Strictly decode [`Self::canonical_bytes`]. Any other encoding of the
    /// same grant is refused, so that a signature covers exactly these bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let grant = Self::decode(bytes).map_err(|_| PolicyError::InvalidGrant)?;
        if grant.canonical_bytes()? != bytes {
            return Err(PolicyError::InvalidGrant);
        }
        Ok(grant)
    }

    fn decode(bytes: &[u8]) -> Result<Self, minicbor::decode::Error> {
        let error = minicbor::decode::Error::message;
        let mut decoder = minicbor::Decoder::new(bytes);
        if decoder.array()? != Some(13) || decoder.u8()? != AGENT_GRANT_FORMAT_VERSION {
            return Err(error("unsupported grant"));
        }
        let grant_id = decoder.str()?.to_owned();
        let principal_id = decoder.str()?.to_owned();
        let length = |decoder: &mut minicbor::Decoder<'_>| match decoder.array()? {
            Some(length) if length <= MAX_GRANT_ENTRIES => Ok(length),
            _ => Err(error("invalid list")),
        };
        let texts = |decoder: &mut minicbor::Decoder<'_>| {
            (0..length(decoder)?)
                .map(|_| decoder.str().map(str::to_owned))
                .collect::<Result<Vec<_>, _>>()
        };
        let item_ids = texts(&mut decoder)?;
        let tags = texts(&mut decoder)?;
        let allowed_hosts = texts(&mut decoder)?;
        let allowed_ops = (0..length(&mut decoder)?)
            .map(|_| {
                let id = decoder.u8()?;
                AgentOp::from_wire_id(id).ok_or_else(|| error("unknown operation"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let issued_at_unix = decoder.u64()?;
        let expires_at_unix = decoder.u64()?;
        let max_uses = if decoder.datatype()? == minicbor::data::Type::Null {
            decoder.null()?;
            None
        } else {
            Some(decoder.u32()?)
        };
        let require_user_presence = decoder.bool()?;
        let access_level = AccessLevel::from_wire_id(decoder.u8()?)
            .ok_or_else(|| error("unknown access level"))?;
        let place_len = decoder
            .array()?
            .ok_or_else(|| error("invalid secret place"))?;
        let secret_place = match (place_len, decoder.u8()?) {
            (1, 1) => SecretPlace::Bearer,
            (1, 2) => SecretPlace::Basic,
            (2, 3) => SecretPlace::Header(decoder.str()?.to_owned()),
            _ => return Err(error("unknown secret place")),
        };
        Ok(Self {
            grant_id,
            principal_id,
            item_ids,
            tags,
            allowed_hosts,
            allowed_ops,
            issued_at_unix,
            expires_at_unix,
            max_uses,
            require_user_presence,
            access_level,
            secret_place,
        })
    }
}

/// An [`AgentGrant`] paired with its hybrid `Ed25519 + ML-DSA-65` signature.
#[derive(Debug, Clone)]
pub struct SignedAgentGrant {
    /// The grant payload.
    pub grant: AgentGrant,
    /// Hybrid signature over `grant.canonical_bytes()` with context
    /// [`AGENT_GRANT_SIG_CONTEXT`].
    pub signature: HybridSignature,
}

impl SignedAgentGrant {
    /// Sign `grant` with `signing_key`.
    pub fn sign(grant: AgentGrant, signing_key: &HybridSigningKey) -> Result<Self, PolicyError> {
        let canonical = grant.canonical_bytes()?;
        let signature = signing_key
            .sign(AGENT_GRANT_SIG_CONTEXT, &canonical)
            .map_err(|_| PolicyError::InvalidGrant)?;
        Ok(Self { grant, signature })
    }
}

/// One concrete agent action to evaluate against a [`SignedAgentGrant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRequest<'a> {
    /// Requested operation.
    pub op: AgentOp,
    /// Optional target vault item ID.
    pub item_id: Option<&'a str>,
    /// Tags on the target vault item.
    pub item_tags: &'a [&'a str],
    /// Optional target host (e.g. `"api.example.com"` or full URL).
    pub target_host: Option<&'a str>,
    /// Required access level for this request (defaults to unchecked when `None`).
    pub required_access: Option<AccessLevel>,
}

/// Verify a [`SignedAgentGrant`]'s hybrid signature and evaluate all policy
/// constraints against `request`.
///
/// `prior_uses` MUST be looked up by the caller keyed on
/// `signed.grant.grant_id` (never on signature bytes).
pub fn verify_agent_grant<'a>(
    signed: &'a SignedAgentGrant,
    verifying_key: &HybridVerifyingKey,
    now_unix: u64,
    request: &GrantRequest<'_>,
    prior_uses: u32,
) -> Result<&'a AgentGrant, PolicyError> {
    let canonical = signed.grant.canonical_bytes()?;
    verifying_key
        .verify(AGENT_GRANT_SIG_CONTEXT, &canonical, &signed.signature)
        .map_err(|_| PolicyError::InvalidSignature)?;

    let grant = &signed.grant;
    if now_unix >= grant.expires_at_unix {
        return Err(PolicyError::GrantExpired);
    }
    if now_unix < grant.issued_at_unix {
        return Err(PolicyError::GrantNotYetValid);
    }
    if let Some(max) = grant.max_uses
        && prior_uses >= max
    {
        return Err(PolicyError::MaxUsesExceeded);
    }
    if !grant.allowed_ops.contains(&request.op) {
        return Err(PolicyError::OperationNotAllowed);
    }
    if let Some(required) = request.required_access
        && !grant.access_level.allows(required)
    {
        return Err(PolicyError::AccessLevelInsufficient);
    }

    if let Some(item_id) = request.item_id {
        let id_ok = grant.item_ids.iter().any(|id| id == item_id);
        let tag_ok = request
            .item_tags
            .iter()
            .any(|tag| grant.tags.iter().any(|allowed| allowed == tag));
        if !id_ok && !tag_ok {
            return Err(PolicyError::ItemNotAllowed);
        }
    }

    if let Some(target) = request.target_host {
        let target_host = normalize_host(target).ok_or(PolicyError::DomainNotAllowed)?;
        let allowed = grant
            .allowed_hosts
            .iter()
            .any(|pattern| host_matches_pattern(&target_host, pattern));
        if !allowed {
            return Err(PolicyError::DomainNotAllowed);
        }
    }

    Ok(grant)
}

fn normalize_host(raw: &str) -> Option<String> {
    let parsed = parse_uri(raw)?;
    let host = parsed.host?;
    match Host::parse(&host).ok()? {
        Host::Domain(d) if !d.is_empty() => Some(d),
        _ => None,
    }
}

fn host_matches_pattern(target_host: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim().to_ascii_lowercase();
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        let Some(normalized_suffix) = normalize_host(suffix) else {
            return false;
        };
        if registrable_domain(&normalized_suffix).is_none() {
            return false;
        }
        target_host.len() > normalized_suffix.len()
            && target_host.ends_with(&normalized_suffix)
            && target_host.as_bytes()[target_host.len() - normalized_suffix.len() - 1] == b'.'
    } else {
        normalize_host(&trimmed).is_some_and(|exact| exact == target_host)
    }
}
