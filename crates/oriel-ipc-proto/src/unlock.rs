//! The session in `unlock/response`, sealed to the key of its `unlock/request`
//! (CR-8). It stays unreadable to everything between the two applications,
//! whatever happens to the channel around it.
//!
//! Sealing does not say who sealed. Take requests and responses only from an
//! established [`crate::NoiseTransport`] with a pinned peer.

use oriel_crypto::{
    SealedSessionBlob, SessionMetadata, UserKey, XWING_CIPHERTEXT_LEN, XWingCiphertext,
    XWingPublicKey, XWingSecretKey,
};

use crate::IpcError;

const UNLOCK_RESPONSE_PURPOSE: &str = "pk-unlock-response-v1";

/// Secret half of the key in one `unlock/request`. Opening an answer consumes
/// it, so every request needs a new one.
pub struct UnlockKey(XWingSecretKey);

impl std::fmt::Debug for UnlockKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockKey").finish_non_exhaustive()
    }
}

impl UnlockKey {
    /// Generate the key of a new request.
    pub fn generate() -> Result<Self, IpcError> {
        XWingSecretKey::generate()
            .map(Self)
            .map_err(|_| IpcError::Crypto)
    }

    /// The value of `response_key` in `unlock/request`.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.public_key().to_bytes()
    }

    /// Open `sealed_session_blob` of the `unlock/response`. Refuses the session
    /// of another account and an expired one.
    pub fn open(
        self,
        sealed: &[u8],
        expected_account_id: &str,
        now_unix: u64,
    ) -> Result<(UserKey, SessionMetadata), IpcError> {
        let (ciphertext, blob) = sealed
            .split_at_checked(XWING_CIPHERTEXT_LEN)
            .ok_or(IpcError::Codec)?;
        let ciphertext = XWingCiphertext::from_bytes(ciphertext).map_err(|_| IpcError::Codec)?;
        let blob = SealedSessionBlob::from_bytes(blob).map_err(|_| IpcError::Codec)?;
        let key = self
            .0
            .decapsulate(&ciphertext)
            .derive_wrapping_key(UNLOCK_RESPONSE_PURPOSE, &self.0.public_key(), &ciphertext)
            .map_err(|_| IpcError::Crypto)?;
        blob.open(&key, expected_account_id, now_unix)
            .map_err(|_| IpcError::DecryptionFailed)
    }
}

/// Seal a session to `response_key` of an `unlock/request`. Returns the X-Wing
/// ciphertext followed by a [`SealedSessionBlob`].
pub fn seal_unlock_session(
    response_key: &[u8],
    user_key: &UserKey,
    metadata: &SessionMetadata,
) -> Result<Vec<u8>, IpcError> {
    let recipient = XWingPublicKey::from_bytes(response_key).map_err(|_| IpcError::Codec)?;
    let (ciphertext, secret) = recipient.encapsulate().map_err(|_| IpcError::Crypto)?;
    let key = secret
        .derive_wrapping_key(UNLOCK_RESPONSE_PURPOSE, &recipient, &ciphertext)
        .map_err(|_| IpcError::Crypto)?;
    let blob = SealedSessionBlob::seal(user_key, metadata, &key).map_err(|_| IpcError::Crypto)?;
    let mut sealed = ciphertext.to_bytes();
    sealed.extend(blob.to_bytes());
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn sealed_to(key: &UnlockKey) -> (UserKey, Vec<u8>) {
        let user_key = UserKey::random().unwrap();
        let metadata = SessionMetadata {
            account_id: "jane".into(),
            created_at_unix: 100,
            expires_at_unix: 200,
            auth_epoch: 1,
        };
        let sealed = seal_unlock_session(&key.public_key(), &user_key, &metadata).unwrap();
        (user_key, sealed)
    }

    #[test]
    fn only_the_key_of_the_request_opens_the_session() {
        let key = UnlockKey::generate().unwrap();
        let (user_key, sealed) = sealed_to(&key);
        let other = UnlockKey::generate().unwrap();
        assert_eq!(
            other.open(&sealed, "jane", 150).unwrap_err(),
            IpcError::DecryptionFailed
        );
        let (opened, metadata) = key.open(&sealed, "jane", 150).unwrap();
        assert_eq!(opened.expose(), user_key.expose());
        assert_eq!(metadata.expires_at_unix, 200);
    }

    #[test]
    fn another_account_an_expired_session_and_damage_are_refused() {
        let open = |change: fn(&mut Vec<u8>), account: &str, now| {
            let key = UnlockKey::generate().unwrap();
            let (_, mut sealed) = sealed_to(&key);
            change(&mut sealed);
            key.open(&sealed, account, now)
        };
        assert!(open(|_| {}, "jane", 150).is_ok());
        assert!(open(|_| {}, "john", 150).is_err());
        assert!(open(|_| {}, "jane", 200).is_err());
        assert!(open(|_| {}, "jane", 99).is_err());
        assert!(open(|it| it.truncate(XWING_CIPHERTEXT_LEN), "jane", 150).is_err());
        assert!(open(|it| it[0] ^= 1, "jane", 150).is_err());
        assert!(open(|it| *it.last_mut().unwrap() ^= 1, "jane", 150).is_err());
        assert!(open(|it| it.push(0), "jane", 150).is_err());
        assert!(open(|it| it.truncate(XWING_CIPHERTEXT_LEN - 1), "jane", 150).is_err());
        assert!(open(Vec::clear, "jane", 150).is_err());
    }

    #[test]
    fn a_malformed_request_key_is_refused() {
        let metadata = SessionMetadata {
            account_id: "jane".into(),
            created_at_unix: 100,
            expires_at_unix: 200,
            auth_epoch: 1,
        };
        let user_key = UserKey::random().unwrap();
        for key in [vec![1; 32], vec![0xff; oriel_crypto::XWING_PUBLIC_KEY_LEN]] {
            assert_eq!(
                seal_unlock_session(&key, &user_key, &metadata).unwrap_err(),
                IpcError::Codec
            );
        }
    }
}
