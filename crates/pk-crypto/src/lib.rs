//! Post-quantum hybrid zero-knowledge cryptography, secret key wrappers,
//! OS memory-locked key arenas, key hierarchy, dual-wrap unlock records,
//! session custody blobs, and algorithm-agile envelope encryption for
//! Password Keeper (`pk`).

pub mod arena;
pub mod envelope;
pub mod error;
pub mod hierarchy;
pub mod kem;
pub mod keys;
pub mod password;
pub mod signature;
pub mod wraps;

pub use arena::{KeyArena, MemoryLockStatus};
pub use envelope::{
    CipherEnvelope, CipherSuite, DEK_AAD_DOMAIN, ENVELOPE_VERSION_V1, EnvelopeContext, KdfId,
    PAYLOAD_AAD_DOMAIN, TAG_LEN, WRAPPED_DEK_LEN, encode_aad,
};
pub use error::CryptoError;
pub use hierarchy::{
    DomainIndexKey, HYBRID_KEYPAIR_WRAP_FIELD_PATH, HYBRID_KEYPAIR_WRAP_ITEM_ID,
    HybridKeypairWrapKey, ItemWrapKey, LocalDbKey, ReuseIndexKey, SUBKEY_LABEL_DOMAIN_INDEX,
    SUBKEY_LABEL_HYBRID_KEYPAIR_WRAP, SUBKEY_LABEL_ITEM_WRAP, SUBKEY_LABEL_LOCAL_DB,
    SUBKEY_LABEL_REUSE_INDEX, USER_SUBKEY_INFO_DOMAIN, USER_SUBKEY_SALT, USER_SUBKEY_VERSION_V1,
    UserSubkeys,
};
pub use kem::{
    KEM_SUITE_XWING, MAX_KEM_PURPOSE_LEN, XWING_CIPHERTEXT_LEN, XWING_HKDF_SALT_DOMAIN,
    XWING_PUBLIC_KEY_LEN, XWING_SECRET_KEY_LEN, XWING_SHARED_SECRET_LEN, XWING_SUBKEY_DOMAIN,
    XWING_WRAP_KEY_DOMAIN, XWingCiphertext, XWingPublicKey, XWingSecretKey, XWingSharedSecret,
};
pub use keys::{
    ItemDek, KEY_LEN, NONCE_LEN, Nonce24, SecretBytes, SecretVec, UserKey, WrappingKey,
};
pub use password::{
    CONSTRAINED_KDF_ITERATIONS, CONSTRAINED_KDF_MEMORY_KIB, CONSTRAINED_KDF_PARALLELISM,
    DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_KIB, DEFAULT_KDF_PARALLELISM, KDF_ALG_ARGON2ID_V19,
    KDF_PARAMS_ENCODED_LEN, KdfParams, MAX_KDF_ITERATIONS, MAX_KDF_MEMORY_KIB, MAX_KDF_PARALLELISM,
    MAX_PASSWORD_BYTES, MIN_KDF_ITERATIONS, MIN_KDF_MEMORY_KIB, MIN_KDF_MEMORY_TIME_PRODUCT_KIB,
    MIN_KDF_PARALLELISM, MasterPassword, PASSWORD_SALT_LEN, derive_password_wrapping_key,
};
pub use signature::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN, HYBRID_SIG_DOMAIN_LABEL,
    HYBRID_SIG_MLDSA_CTX, HYBRID_SIG_SUITE_V1, HYBRID_SIGNATURE_LEN, HYBRID_SIGNING_KEY_LEN,
    HYBRID_VERIFYING_KEY_LEN, HybridSignature, HybridSignatureSuite, HybridSigningKey,
    HybridVerifyingKey, MAX_SIGNATURE_CONTEXT_LEN, MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SEED_LEN,
    MLDSA65_SIGNATURE_LEN,
};
pub use wraps::{
    ACCOUNT_WRAP_FIELD_PATH, ACCOUNT_WRAP_INFO_DOMAIN, ACCOUNT_WRAP_ITEM_ID, ACCOUNT_WRAP_SALT,
    ACCOUNT_WRAP_VERSION_V1, AccountWrap, DEVICE_UNLOCK_FIELD_PATH, DEVICE_UNLOCK_SALT_LEN,
    DEVICE_UNLOCK_VERSION_V1, DeviceUnlockRecord, MAX_IDENTIFIER_LEN, OPAQUE_EXPORT_KEY_LEN,
    OpaqueExportKey, SEALED_SESSION_BLOB_FIELD_PATH, SEALED_SESSION_BLOB_ITEM_ID,
    SEALED_SESSION_BLOB_VERSION_V1, SESSION_BLOB_VERSION_V1, SealedSessionBlob, SessionBlob,
    SessionMetadata,
};
