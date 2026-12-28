//! Trusted holder execution engine for Oriel agents (`oriel-desktop`,
//! `oriel-mobile-android` fallback holder, and `oriel-broker`).
//!
//! All real secrets remain exclusively inside this crate's zeroized memory:
//! - Generates per-machine, per-run, per-login 128-bit placeholders.
//! - Rebuilds outbound HTTPS requests from structured [`RequestHead`] parts.
//! - Substitutes secrets strictly into the bound [`SecretPlace`] for approved hosts/ports.
//! - Enforces SSRF private-IP blocking and `read` vs `read_write` classification.
//! - Scrubs every response header and body (any or no declared `Content-Type`)
//!   across all encodings and chunk boundaries.
//! - Supports holder-side SSH Ed25519 signing, remote signed approval verification,
//!   cross-platform local isolated broker sub-vaults, and burn-after-use token minting.

pub mod broker;
pub mod capture;
pub mod engine;
#[cfg(feature = "reqwest-client")]
pub mod mint;
pub mod placeholders;
pub mod redactor;
pub mod remote_approval;
pub mod ssh;
pub mod ssrf;

pub use broker::{
    BrokerError, LocalCallerPolicy, SealedSubVault, SharedAgentLogin, open_sub_vault,
    seal_sub_vault,
};
pub use capture::{
    CaptureError, CreateSpec, CreatedLoginMeta, CreatedSecretMaterial, TokenCaptureRule,
    capture_token_from_response, create_at_holder,
};
pub use engine::{
    AuditRecord, ExecutedResponse, HolderError, PreparedHttpRequest, finalize_http_response,
    prepare_http_request,
};
#[cfg(feature = "reqwest-client")]
pub use engine::{HolderEngine, UpstreamTlsPolicy};
#[cfg(feature = "reqwest-client")]
pub use mint::{
    MAX_MINT_TTL_SECS, MIN_MINT_TTL_SECS, MintError, MintProviderConfig, MintRequest, TokenMinter,
};
pub use placeholders::{BoundSecret, PlaceholderRegistry, RegisteredPlaceholder};
pub use redactor::{
    MAX_DECOMPRESSED_BYTES, MIN_REDACT_LEN, MultiEncodingRedactor, REDACTION_PLACEHOLDER,
    RedactorError, StreamingRedactor, decompress_with_limit,
};
pub use remote_approval::{RemoteApprovalError, RemoteApprovalLedger};
pub use ssh::{ApprovedSshHost, HolderSshSigner, SshSignError};
#[cfg(feature = "reqwest-client")]
pub use ssrf::resolve_and_pin;
pub use ssrf::{SsrfError, is_blocked_ip, resolve_and_pin_blocking};
