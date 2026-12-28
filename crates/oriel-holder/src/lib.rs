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

pub mod engine;
pub mod placeholders;
pub mod redactor;
pub mod ssrf;

pub use engine::{AuditRecord, ExecutedResponse, HolderEngine, HolderError, UpstreamTlsPolicy};
pub use placeholders::{BoundSecret, PlaceholderRegistry, RegisteredPlaceholder};
pub use redactor::{
    MAX_DECOMPRESSED_BYTES, MIN_REDACT_LEN, MultiEncodingRedactor, REDACTION_PLACEHOLDER,
    RedactorError, StreamingRedactor, decompress_with_limit,
};
pub use ssrf::{SsrfError, is_blocked_ip, resolve_and_pin};
