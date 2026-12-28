use std::borrow::Cow;

use oriel_crypto::{
    AccountWrap, DeviceUnlockRecord, KdfParams, MasterPassword, OpaqueExportKey, SessionBlob,
    SessionMetadata, UserHybridKeypair, UserKey, UserSubkeys,
};
use oriel_domain::agent::hmac_domain_index;

/// A fixed text that never contains anything from a vault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SessionError(pub(crate) Cow<'static, str>);

impl SessionError {
    pub(crate) const fn new(text: &'static str) -> Self {
        Self(Cow::Borrowed(text))
    }
}

impl From<SessionError> for String {
    fn from(error: SessionError) -> Self {
        error.0.into_owned()
    }
}

/// The keys of an unlocked vault. Dropping it wipes them.
pub struct Session {
    user_key: UserKey,
    pub(crate) subkeys: UserSubkeys,
}

pub(crate) fn master_password(password: &str) -> Result<MasterPassword, SessionError> {
    MasterPassword::new(password).map_err(|_| SessionError::new("invalid password"))
}

pub(crate) fn kdf_params(bytes: &[u8]) -> Result<KdfParams, SessionError> {
    KdfParams::from_bytes(bytes).map_err(|_| SessionError::new("invalid kdf parameters"))
}

impl Session {
    pub fn new(user_key: UserKey) -> Result<Self, SessionError> {
        let subkeys = user_key
            .derive_subkeys()
            .map_err(|_| SessionError::new("key derivation failed"))?;
        Ok(Self { user_key, subkeys })
    }

    #[cfg(feature = "store")]
    pub(crate) const fn user_key(&self) -> &UserKey {
        &self.user_key
    }

    /// Unlock from the record on this device and the master password.
    pub fn unlock_with_password(
        account_id: &str,
        device_id: &str,
        password: &str,
        record_cbor: &[u8],
    ) -> Result<Self, SessionError> {
        let password = master_password(password)?;
        let record = DeviceUnlockRecord::from_bytes(record_cbor)
            .map_err(|_| SessionError::new("invalid unlock record"))?;
        let user_key = record
            .open(&password, account_id, device_id)
            .map_err(|_| SessionError::new("unlock failed"))?;
        Self::new(user_key)
    }

    /// Create the record that unlocks this device without the server.
    pub fn create_unlock_record(
        &self,
        account_id: &str,
        device_id: &str,
        password: &str,
        kdf_params_bytes: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        let password = master_password(password)?;
        let params = kdf_params(kdf_params_bytes)?;
        DeviceUnlockRecord::seal(&password, params, account_id, device_id, &self.user_key)
            .map(|record| record.to_bytes())
            .map_err(|_| SessionError::new("failed to create unlock record"))
    }

    /// Unlock from a platform-wrapped `SessionBlob`.
    pub fn unlock_with_blob(
        account_id: &str,
        blob_cbor: &[u8],
        now_unix: u64,
    ) -> Result<Self, SessionError> {
        let (user_key, _) = SessionBlob::open_bytes(blob_cbor, account_id, now_unix)
            .map_err(|_| SessionError::new("session blob invalid or expired"))?;
        Self::new(user_key)
    }

    /// Export a raw `SessionBlob`. The caller MUST wrap it with a key of the
    /// platform before it stores it.
    pub fn export_blob(
        &self,
        account_id: &str,
        created_at_unix: u64,
        expires_at_unix: u64,
        auth_epoch: u64,
    ) -> Result<Vec<u8>, SessionError> {
        let metadata = SessionMetadata {
            account_id: account_id.to_owned(),
            created_at_unix,
            expires_at_unix,
            auth_epoch,
        };
        SessionBlob::export(&self.user_key, &metadata)
            .map(|blob| blob.expose_bytes().to_vec())
            .map_err(|_| SessionError::new("failed to create session blob"))
    }

    /// Compute the 32-byte blind HMAC domain index for `host_or_url`.
    #[must_use]
    pub fn domain_index(&self, host_or_url: &str) -> Option<Vec<u8>> {
        hmac_domain_index(self.subkeys.domain_index_key(), host_or_url).map(|index| index.to_vec())
    }

    /// Wrap the vault key for the server, under what the password gave.
    pub fn seal_account_wrap(
        &self,
        export_key: &OpaqueExportKey,
        account_id: &str,
    ) -> Result<Vec<u8>, SessionError> {
        AccountWrap::seal(export_key, account_id, &self.user_key)
            .map(|wrap| wrap.to_bytes())
            .map_err(|_| SessionError::new("failed to wrap the vault key"))
    }

    /// Opens the vault key that the server keeps for the account.
    pub fn open_account_wrap(
        export_key: &OpaqueExportKey,
        account_id: &str,
        account_wrap: &[u8],
    ) -> Result<Self, SessionError> {
        let user_key = AccountWrap::from_bytes(account_wrap)
            .and_then(|wrap| wrap.open(export_key, account_id))
            .map_err(|_| SessionError::new("unlock failed"))?;
        Self::new(user_key)
    }

    /// Seal the private halves of the account's key pair.
    pub fn seal_keypair(
        &self,
        pair: &UserHybridKeypair,
        account_id: &str,
    ) -> Result<Vec<u8>, SessionError> {
        pair.seal(self.subkeys.hybrid_keypair_wrap_key(), account_id)
            .map(|wrapped| wrapped.to_bytes())
            .map_err(|_| SessionError::new("failed to wrap the key pair"))
    }

    /// Open a sealed account hybrid key pair from `/api/v1/account`'s `wrapped_keypair`.
    pub fn open_keypair(
        &self,
        wrapped_keypair: &[u8],
        account_id: &str,
    ) -> Result<UserHybridKeypair, SessionError> {
        let envelope = oriel_crypto::CipherEnvelope::from_bytes(wrapped_keypair)
            .map_err(|_| SessionError::new("invalid wrapped key pair"))?;
        UserHybridKeypair::open(
            &envelope,
            self.subkeys.hybrid_keypair_wrap_key(),
            account_id,
        )
        .map_err(|_| SessionError::new("failed to open the key pair"))
    }
}
