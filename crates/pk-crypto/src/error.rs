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

    /// Public key failed structural or mathematical validation (for example,
    /// ML-KEM-768 modulus check or small-order/non-canonical Ed25519 point).
    #[error("invalid public key: {0}")]
    InvalidPublicKey(&'static str),

    /// Hybrid signature key or signature carries an unknown suite identifier.
    #[error("unsupported hybrid signature suite: {0}")]
    UnsupportedSignatureSuite(u8),

    /// Caller-supplied domain context or KDF purpose label was empty or
    /// exceeded the maximum permitted length.
    #[error("invalid domain context: {0}")]
    InvalidContext(&'static str),

    /// Hybrid signature verification failed.
    ///
    /// Intentionally opaque: callers cannot distinguish which component
    /// signature (Ed25519 vs ML-DSA-65) failed verification.
    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// Signature generation failed (for example, CSPRNG or signing loop failure).
    #[error("signing failed")]
    SigningFailed,

    /// Key derivation failed (for example, invalid HKDF output length).
    #[error("key derivation failed")]
    KeyDerivationFailed,
}
