//! Post-quantum hybrid zero-knowledge cryptography, secret key wrappers,
//! OS memory-locked key arenas, and algorithm-agile envelope encryption for
//! Password Keeper (`pk`).

pub mod arena;
pub mod envelope;
pub mod error;
pub mod keys;

pub use arena::{KeyArena, MemoryLockStatus};
pub use envelope::{
    CipherEnvelope, CipherSuite, DEK_AAD_DOMAIN, ENVELOPE_VERSION_V1, EnvelopeContext, KdfId,
    PAYLOAD_AAD_DOMAIN, TAG_LEN, WRAPPED_DEK_LEN, encode_aad,
};
pub use error::CryptoError;
pub use keys::{
    ItemDek, KEY_LEN, NONCE_LEN, Nonce24, SecretBytes, SecretVec, UserKey, WrappingKey,
};
