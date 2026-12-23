//! Typed cryptographic errors for `oriel-crypto`.

use thiserror::Error;

/// Error type returned by `oriel-crypto` operations.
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

    /// Master password failed normalization or policy validation (empty,
    /// too long, control character, or Unicode noncharacter).
    #[error("invalid master password: {0}")]
    InvalidPassword(&'static str),

    /// Argon2id KDF parameters are outside the hardcoded minimum security
    /// floors or upper DoS bounds.
    #[error("KDF parameters outside allowed security and DoS bounds")]
    WeakKdfParameters,

    /// Envelope's `kdf_id` header does not match the expected record type.
    #[error("unexpected envelope kdf_id: expected {expected}, got {actual}")]
    UnexpectedKdf {
        /// Required `kdf_id` for this record type.
        expected: u8,
        /// Actual `kdf_id` present in the envelope header.
        actual: u8,
    },

    /// Record carries an unknown or unsupported outer format version.
    #[error("unsupported record version: {0}")]
    UnsupportedRecordVersion(u8),

    /// Wire-encoded record failed strict structural or canonical decoding.
    #[error("malformed record: {0}")]
    MalformedRecord(&'static str),

    /// Session blob has reached or passed its absolute expiry timestamp.
    #[error("session blob expired")]
    SessionExpired,

    /// Session blob creation timestamp is in the future relative to caller time.
    #[error("session blob is not yet valid")]
    SessionNotYetValid,

    /// Session blob belongs to a different account than requested.
    #[error("session blob account mismatch")]
    AccountMismatch,

    /// Authentication, key exchange, or key confirmation failed.
    ///
    /// Intentionally opaque: callers cannot distinguish a wrong password, an
    /// unknown account, a rogue server setup, a KDF parameter mismatch, or a
    /// tampered handshake message.
    #[error("authentication failed")]
    AuthenticationFailed,
}
