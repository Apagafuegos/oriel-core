//! Typed errors for `oriel-domain`.

use thiserror::Error;

/// Error type returned by `oriel-domain` operations.
///
/// No variant carries text from the decoded record: `serde_json` messages can
/// quote the offending value, which may be a password.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    /// The bytes are not valid JSON for the expected record.
    #[error("malformed record")]
    MalformedRecord,

    /// The record uses a `schema_version` this build cannot read.
    #[error("unsupported schema version: {0}")]
    UnsupportedSchemaVersion(u32),

    /// `item_version` cannot be incremented further.
    #[error("item version exhausted")]
    ItemVersionExhausted,
}
