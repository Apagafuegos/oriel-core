//! Post-quantum hybrid zero-knowledge cryptography, secret key wrappers,
//! OS memory-locked key arenas, and algorithm-agile envelope encryption for
//! Password Keeper (`pk`).

pub mod arena;
pub mod envelope;
pub mod error;
pub mod kem;
pub mod keys;
pub mod signature;

pub use arena::{KeyArena, MemoryLockStatus};
pub use envelope::{
    CipherEnvelope, CipherSuite, DEK_AAD_DOMAIN, ENVELOPE_VERSION_V1, EnvelopeContext, KdfId,
    PAYLOAD_AAD_DOMAIN, TAG_LEN, WRAPPED_DEK_LEN, encode_aad,
};
pub use error::CryptoError;
pub use kem::{
    KEM_SUITE_XWING, MAX_KEM_PURPOSE_LEN, XWING_CIPHERTEXT_LEN, XWING_HKDF_SALT_DOMAIN,
    XWING_PUBLIC_KEY_LEN, XWING_SECRET_KEY_LEN, XWING_SHARED_SECRET_LEN, XWING_SUBKEY_DOMAIN,
    XWING_WRAP_KEY_DOMAIN, XWingCiphertext, XWingPublicKey, XWingSecretKey, XWingSharedSecret,
};
pub use keys::{
    ItemDek, KEY_LEN, NONCE_LEN, Nonce24, SecretBytes, SecretVec, UserKey, WrappingKey,
};
pub use signature::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN, HYBRID_SIG_DOMAIN_LABEL,
    HYBRID_SIG_MLDSA_CTX, HYBRID_SIG_SUITE_V1, HYBRID_SIGNATURE_LEN, HYBRID_SIGNING_KEY_LEN,
    HYBRID_VERIFYING_KEY_LEN, HybridSignature, HybridSignatureSuite, HybridSigningKey,
    HybridVerifyingKey, MAX_SIGNATURE_CONTEXT_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SEED_LEN,
    MLDSA65_SIGNATURE_LEN,
};
