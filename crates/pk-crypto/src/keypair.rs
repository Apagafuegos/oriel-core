//! The long-term hybrid key pair of an account (`XWingSecretKey` +
//! `HybridSigningKey`), created at registration and stored only sealed under
//! [`HybridKeypairWrapKey`].

use core::fmt;

use crate::envelope::{CipherEnvelope, EnvelopeContext, KdfId};
use crate::error::CryptoError;
use crate::hierarchy::{
    HYBRID_KEYPAIR_WRAP_FIELD_PATH, HYBRID_KEYPAIR_WRAP_ITEM_ID, HybridKeypairWrapKey,
};
use crate::kem::{XWING_SECRET_KEY_LEN, XWingSecretKey};
use crate::keys::SecretBytes;
use crate::signature::{HYBRID_SIGNING_KEY_LEN, HybridSigningKey};

/// Version byte of the seed encoding of [`UserHybridKeypair`].
pub const HYBRID_KEYPAIR_VERSION_V1: u8 = 1;

/// Exact length of the seed encoding:
/// `0x01 || xwing_seed (32 B) || hybrid_signing_key (65 B)`.
pub const HYBRID_KEYPAIR_ENCODED_LEN: usize = 1 + XWING_SECRET_KEY_LEN + HYBRID_SIGNING_KEY_LEN;

/// Encryption and signing keys of one identity.
///
/// Both halves zeroize on drop. Omits `Clone` and redacts `Debug`.
pub struct UserHybridKeypair {
    kem: XWingSecretKey,
    signing: HybridSigningKey,
}

impl UserHybridKeypair {
    /// Generate both keys from the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            kem: XWingSecretKey::generate()?,
            signing: HybridSigningKey::generate()?,
        })
    }

    /// Borrow the X-Wing decapsulation key.
    #[must_use]
    pub const fn kem(&self) -> &XWingSecretKey {
        &self.kem
    }

    /// Borrow the hybrid signing key.
    #[must_use]
    pub const fn signing(&self) -> &HybridSigningKey {
        &self.signing
    }

    /// Consume and return `(XWingSecretKey, HybridSigningKey)`.
    #[must_use]
    pub fn into_parts(self) -> (XWingSecretKey, HybridSigningKey) {
        (self.kem, self.signing)
    }

    /// Encode both seeds into a zeroizing buffer of
    /// [`HYBRID_KEYPAIR_ENCODED_LEN`] bytes.
    #[must_use]
    pub fn encode_seeds(
        kem: &XWingSecretKey,
        signing: &HybridSigningKey,
    ) -> SecretBytes<HYBRID_KEYPAIR_ENCODED_LEN> {
        let mut out = SecretBytes::from_array([0u8; HYBRID_KEYPAIR_ENCODED_LEN]);
        let buf = out.expose_mut();
        buf[0] = HYBRID_KEYPAIR_VERSION_V1;
        buf[1..=XWING_SECRET_KEY_LEN].copy_from_slice(kem.expose_seed());
        buf[1 + XWING_SECRET_KEY_LEN..].copy_from_slice(signing.to_seed_bytes().expose());
        out
    }

    /// Strictly decode the encoding made by [`Self::encode_seeds`].
    pub fn from_seed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != HYBRID_KEYPAIR_ENCODED_LEN {
            return Err(CryptoError::InvalidLength {
                expected: HYBRID_KEYPAIR_ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != HYBRID_KEYPAIR_VERSION_V1 {
            return Err(CryptoError::UnsupportedRecordVersion(bytes[0]));
        }
        Ok(Self {
            kem: XWingSecretKey::from_seed_bytes(&bytes[1..=XWING_SECRET_KEY_LEN])?,
            signing: HybridSigningKey::from_bytes(&bytes[1 + XWING_SECRET_KEY_LEN..])?,
        })
    }

    /// Seal both seeds for `account_id`.
    pub fn seal(
        &self,
        wrap_key: &HybridKeypairWrapKey,
        account_id: &str,
    ) -> Result<CipherEnvelope, CryptoError> {
        let seeds = Self::encode_seeds(&self.kem, &self.signing);
        CipherEnvelope::seal(
            wrap_key.as_wrapping_key(),
            KdfId::None,
            wrap_context(account_id)?,
            seeds.expose(),
        )
    }

    /// Open an envelope made by [`Self::seal`] for the same `account_id`.
    pub fn open(
        envelope: &CipherEnvelope,
        wrap_key: &HybridKeypairWrapKey,
        account_id: &str,
    ) -> Result<Self, CryptoError> {
        let seeds = envelope.open(wrap_key.as_wrapping_key(), wrap_context(account_id)?)?;
        Self::from_seed_bytes(seeds.expose())
    }
}

impl fmt::Debug for UserHybridKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UserHybridKeypair([REDACTED])")
    }
}

fn wrap_context(account_id: &str) -> Result<EnvelopeContext<'_>, CryptoError> {
    if account_id.is_empty() {
        return Err(CryptoError::InvalidContext("account_id must not be empty"));
    }
    Ok(EnvelopeContext {
        tenant_id: account_id,
        item_id: HYBRID_KEYPAIR_WRAP_ITEM_ID,
        field_path: HYBRID_KEYPAIR_WRAP_FIELD_PATH,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::keys::UserKey;

    #[test]
    fn opens_only_with_the_same_key_and_account() {
        let wrap_key = UserKey::random()
            .unwrap()
            .derive_hybrid_keypair_wrap_key()
            .unwrap();
        let other_key = UserKey::random()
            .unwrap()
            .derive_hybrid_keypair_wrap_key()
            .unwrap();
        let pair = UserHybridKeypair::generate().unwrap();
        let sealed = pair.seal(&wrap_key, "jane").unwrap();

        let opened = UserHybridKeypair::open(&sealed, &wrap_key, "jane").unwrap();
        assert_eq!(
            opened.kem().public_key().to_bytes(),
            pair.kem().public_key().to_bytes()
        );
        assert_eq!(
            opened.signing().verifying_key().to_bytes(),
            pair.signing().verifying_key().to_bytes()
        );
        assert!(UserHybridKeypair::open(&sealed, &wrap_key, "joe").is_err());
        assert!(UserHybridKeypair::open(&sealed, &other_key, "jane").is_err());
        assert!(pair.seal(&wrap_key, "").is_err());
    }

    #[test]
    fn seed_encoding_is_strict() {
        let pair = UserHybridKeypair::generate().unwrap();
        let seeds = UserHybridKeypair::encode_seeds(pair.kem(), pair.signing());
        let mut bytes = seeds.expose().to_vec();
        assert!(UserHybridKeypair::from_seed_bytes(&bytes).is_ok());
        assert!(UserHybridKeypair::from_seed_bytes(&bytes[1..]).is_err());
        bytes[0] = 2;
        assert!(UserHybridKeypair::from_seed_bytes(&bytes).is_err());
    }
}
