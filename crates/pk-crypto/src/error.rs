//! Typed cryptographic errors for `pk-crypto`.

use thiserror::Error;

/// Error type returned by `pk-crypto` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// Envelope carries an unknown or unsupported `envelope_version`.
    #[error("unsupported envelope version: {0}")]
    UnsupportedEnvelopeVersion(u8),

    /// Envelope carries an unknown or unsupported `cipher_suite_id`.
    #[error("unsupported cipher suite: {0}")]
    UnsupportedCipherSuite(u8),

    /// Envelope carries an unknown or unsupported `kdf_id`.
    #[error("unsupported KDF identifier: {0}")]
    UnsupportedKdf(u8),

    /// Wire-encoded envelope failed strict structural or canonical decoding.
    #[error("malformed cipher envelope: {0}")]
    MalformedEnvelope(&'static str),

    /// AEAD authentication or decryption failed.
    ///
    /// Intentionally opaque: callers cannot distinguish DEK-unwrap failures
    /// from payload authentication failures or AAD mismatches.
    #[error("decryption failed")]
    DecryptionFailed,

    /// AEAD encryption failed.
    #[error("encryption failed")]
    EncryptionFailed,

    /// Operating system CSPRNG failed to supply random bytes.
    #[error("OS random number generator failed")]
    RngFailed,

    /// Input slice length did not match the required size.
    #[error("invalid length: expected {expected}, got {actual}")]
    InvalidLength {
        /// Required byte length (or minimum required length).
        expected: usize,
        /// Actual byte length supplied.
        actual: usize,
    },

    /// OS memory allocation failed for a key arena.
    #[error("key arena allocation failed")]
    AllocationFailed,
}
