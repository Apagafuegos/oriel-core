//! UniFFI proc-macro bindings (`oriel-core-android` AAR & `OrielCore.xcframework`)
//! wrapping `oriel-crypto`, `oriel-domain`, and native `oriel-store` (SQLCipher).
//!
//! Raw `UserKey` bytes never cross the Kotlin/Swift FFI boundary: mobile apps
//! interact exclusively through opaque [`VaultSession`] handles.

use std::sync::{Arc, Mutex};

use oriel_crypto::{CipherEnvelope, EnvelopeContext, KdfId, SessionBlob, UserSubkeys};
use oriel_domain::{
    generator::{PassphraseOptions, PasswordOptions, generate_passphrase, generate_password},
    models::{ItemData, VaultItem},
    strength::estimate_strength,
    totp::totp_now as domain_totp_now,
    uri::registrable_domain as domain_registrable_domain,
};
use oriel_store::{StoredItem, VaultStore};

uniffi::setup_scaffolding!();

/// Typed error surfaced across Kotlin and Swift FFI boundaries.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OrielCoreError {
    #[error("vault session is locked")]
    Locked,
    #[error("invalid key or session blob")]
    InvalidKey,
    #[error("cryptographic error")]
    Crypto,
    #[error("domain error")]
    Domain,
    #[error("local store error")]
    Store,
}

/// Encrypted vault item record exposed across UniFFI.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MobileStoredItem {
    pub item_id: String,
    pub collection_id: Option<String>,
    pub ciphertext: Vec<u8>,
    pub server_revision: u64,
    pub base_revision: u64,
    pub highest_item_version: u64,
    pub local_dirty: bool,
    pub conflict_of: Option<String>,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

impl From<MobileStoredItem> for StoredItem {
    fn from(m: MobileStoredItem) -> Self {
        Self {
            item_id: m.item_id,
            collection_id: m.collection_id,
            ciphertext: m.ciphertext,
            server_revision: m.server_revision,
            base_revision: m.base_revision,
            highest_item_version: m.highest_item_version,
            local_dirty: m.local_dirty,
            conflict_of: m.conflict_of,
            deleted_at: m.deleted_at,
            updated_at: m.updated_at,
        }
    }
}

impl From<StoredItem> for MobileStoredItem {
    fn from(s: StoredItem) -> Self {
        Self {
            item_id: s.item_id,
            collection_id: s.collection_id,
            ciphertext: s.ciphertext,
            server_revision: s.server_revision,
            base_revision: s.base_revision,
            highest_item_version: s.highest_item_version,
            local_dirty: s.local_dirty,
            conflict_of: s.conflict_of,
            deleted_at: s.deleted_at,
            updated_at: s.updated_at,
        }
    }
}

struct InnerSession {
    subkeys: UserSubkeys,
    store: VaultStore,
}

/// Opaque unlocked vault session owning derived subkeys and the native
/// SQLCipher `VaultStore`.
#[derive(uniffi::Object)]
pub struct VaultSession {
    inner: Mutex<Option<InnerSession>>,
}

#[uniffi::export]
impl VaultSession {
    /// Open a SQLCipher vault database using a platform-wrapped `SessionBlob`.
    #[uniffi::constructor]
    pub fn open_with_session_blob(
        db_path: String,
        account_id: String,
        session_blob_cbor: Vec<u8>,
        now_unix: u64,
    ) -> Result<Arc<Self>, OrielCoreError> {
        let (user_key, _meta) = SessionBlob::open_bytes(&session_blob_cbor, &account_id, now_unix)
            .map_err(|_| OrielCoreError::InvalidKey)?;
        let subkeys = user_key
            .derive_subkeys()
            .map_err(|_| OrielCoreError::Crypto)?;
        let store = VaultStore::open(db_path, &user_key).map_err(|_| OrielCoreError::Store)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(InnerSession { subkeys, store })),
        }))
    }

    /// Lock the session, closing SQLCipher and zeroizing all derived keys.
    pub fn lock(&self) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(mut inner) = guard.take()
        {
            inner.store.lock();
        }
    }

    /// Returns `true` if the session has been locked.
    pub fn is_locked(&self) -> bool {
        self.inner.lock().map(|g| g.is_none()).unwrap_or(true)
    }

    /// Upsert an encrypted item and refresh its blind `domain_hmac` index.
    pub fn upsert_item(
        &self,
        item: MobileStoredItem,
        domains: Vec<String>,
    ) -> Result<(), OrielCoreError> {
        let mut guard = self.inner.lock().map_err(|_| OrielCoreError::Locked)?;
        let inner = guard.as_mut().ok_or(OrielCoreError::Locked)?;
        let stored: StoredItem = item.into();
        let refs: Vec<&str> = domains.iter().map(String::as_str).collect();
        inner
            .store
            .upsert_item(&stored, &refs)
            .map_err(|_| OrielCoreError::Store)
    }

    /// O(1) mobile AutoFill query returning only items matching `host_or_url`'s
    /// registrable domain (eTLD+1) via `domain_hmac`.
    pub fn find_items_by_etld1(
        &self,
        host_or_url: String,
    ) -> Result<Vec<MobileStoredItem>, OrielCoreError> {
        let guard = self.inner.lock().map_err(|_| OrielCoreError::Locked)?;
        let inner = guard.as_ref().ok_or(OrielCoreError::Locked)?;
        let items = inner
            .store
            .find_items_by_etld1(&host_or_url)
            .map_err(|_| OrielCoreError::Store)?;
        Ok(items.into_iter().map(MobileStoredItem::from).collect())
    }

    /// Encrypt a serialized `VaultItem` JSON string into a `CipherEnvelope`.
    pub fn encrypt_item(
        &self,
        item_json: String,
        tenant_id: String,
        item_id: String,
        field_path: String,
    ) -> Result<Vec<u8>, OrielCoreError> {
        let guard = self.inner.lock().map_err(|_| OrielCoreError::Locked)?;
        let inner = guard.as_ref().ok_or(OrielCoreError::Locked)?;
        let ctx = EnvelopeContext {
            tenant_id: &tenant_id,
            item_id: &item_id,
            field_path: &field_path,
        };
        let env = CipherEnvelope::seal(
            inner.subkeys.item_wrap_key().as_wrapping_key(),
            KdfId::None,
            ctx,
            item_json.as_bytes(),
        )
        .map_err(|_| OrielCoreError::Crypto)?;
        Ok(env.to_bytes())
    }

    /// Decrypt one item envelope and extract a single field (`username`,
    /// `password`, `totp`, or `notes`).
    pub fn decrypt_item_field(
        &self,
        ciphertext: Vec<u8>,
        tenant_id: String,
        item_id: String,
        field_path: String,
        field_name: String,
    ) -> Result<String, OrielCoreError> {
        let guard = self.inner.lock().map_err(|_| OrielCoreError::Locked)?;
        let inner = guard.as_ref().ok_or(OrielCoreError::Locked)?;
        let ctx = EnvelopeContext {
            tenant_id: &tenant_id,
            item_id: &item_id,
            field_path: &field_path,
        };
        let env = CipherEnvelope::from_bytes(&ciphertext).map_err(|_| OrielCoreError::Crypto)?;
        let plain = env
            .open(inner.subkeys.item_wrap_key().as_wrapping_key(), ctx)
            .map_err(|_| OrielCoreError::Crypto)?;
        let item = VaultItem::from_json(plain.expose()).map_err(|_| OrielCoreError::Domain)?;
        match field_name.as_str() {
            "notes" => Ok(item
                .notes
                .as_ref()
                .map(|s| s.expose().to_owned())
                .unwrap_or_default()),
            "username" => match &item.data {
                ItemData::Login(l) => Ok(l.username.clone().unwrap_or_default()),
                _ => Err(OrielCoreError::Domain),
            },
            "password" => match &item.data {
                ItemData::Login(l) => Ok(l
                    .password
                    .as_ref()
                    .map(|s| s.expose().to_owned())
                    .unwrap_or_default()),
                _ => Err(OrielCoreError::Domain),
            },
            "totp" => match &item.data {
                ItemData::Login(l) => Ok(l
                    .totp
                    .as_ref()
                    .map(|s| s.expose().to_owned())
                    .unwrap_or_default()),
                _ => Err(OrielCoreError::Domain),
            },
            _ => Err(OrielCoreError::Domain),
        }
    }

    /// Verify the SHA-512 hash-chained local audit log and return entry count.
    pub fn verify_audit_chain(&self) -> Result<u64, OrielCoreError> {
        let guard = self.inner.lock().map_err(|_| OrielCoreError::Locked)?;
        let inner = guard.as_ref().ok_or(OrielCoreError::Locked)?;
        let count = inner
            .store
            .verify_audit_chain()
            .map_err(|_| OrielCoreError::Store)?;
        Ok(count as u64)
    }
}

impl VaultSession {
    /// Internal in-memory constructor for unit tests.
    #[cfg(test)]
    fn open_in_memory(user_key: &oriel_crypto::UserKey) -> Result<Arc<Self>, OrielCoreError> {
        let subkeys = user_key
            .derive_subkeys()
            .map_err(|_| OrielCoreError::Crypto)?;
        let store = VaultStore::open_in_memory(user_key).map_err(|_| OrielCoreError::Store)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(InnerSession { subkeys, store })),
        }))
    }
}

#[uniffi::export]
pub fn registrable_domain(host: String) -> Option<String> {
    domain_registrable_domain(&host)
}

#[uniffi::export]
pub fn totp_now(input: String, unix_secs: u64) -> Result<String, OrielCoreError> {
    let code = domain_totp_now(&input, unix_secs).map_err(|_| OrielCoreError::Domain)?;
    Ok(code.code.expose().to_owned())
}

#[uniffi::export]
pub fn generate_random_password(length: u32) -> Result<String, OrielCoreError> {
    let opts = PasswordOptions {
        length: length as usize,
        ..PasswordOptions::default()
    };
    generate_password(&opts)
        .map(|s| s.expose().to_owned())
        .map_err(|_| OrielCoreError::Domain)
}

#[uniffi::export]
pub fn generate_diceware_passphrase(words: u32) -> Result<String, OrielCoreError> {
    let opts = PassphraseOptions {
        words: words as usize,
        ..PassphraseOptions::default()
    };
    generate_passphrase(&opts)
        .map(|s| s.expose().to_owned())
        .map_err(|_| OrielCoreError::Domain)
}

#[uniffi::export]
pub fn password_strength_score(password: String, user_inputs: Vec<String>) -> u8 {
    let refs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    estimate_strength(&password, &refs).score.as_u8()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use oriel_crypto::UserKey;
    use oriel_domain::SecretString;
    use oriel_domain::models::{ITEM_SCHEMA_VERSION, Login, UnixMillis};

    #[test]
    fn mobile_vault_session_crud_encrypt_autofill_and_lock() {
        let key = UserKey::random().unwrap();
        let session = VaultSession::open_in_memory(&key).unwrap();

        let item = VaultItem {
            schema_version: ITEM_SCHEMA_VERSION,
            item_version: 1,
            created_at: UnixMillis(1_700_000_000_000),
            updated_at: UnixMillis(1_700_000_000_000),
            deleted_at: None,
            name: "GitHub".into(),
            notes: None,
            folder_id: None,
            favorite: false,
            reprompt: false,
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            password_history: vec![],
            data: ItemData::Login(Login {
                username: Some("octocat".into()),
                password: Some(SecretString::from("gh-secret-pass")),
                ..Login::default()
            }),
            extra: Default::default(),
        };
        let json = std::str::from_utf8(item.to_json().unwrap().expose())
            .unwrap()
            .to_owned();
        let ct = session
            .encrypt_item(json, "acct-1".into(), "item-gh".into(), "item".into())
            .unwrap();

        session
            .upsert_item(
                MobileStoredItem {
                    item_id: "item-gh".into(),
                    collection_id: None,
                    ciphertext: ct.clone(),
                    server_revision: 1,
                    base_revision: 1,
                    highest_item_version: 1,
                    local_dirty: false,
                    conflict_of: None,
                    deleted_at: None,
                    updated_at: 1_700_000_000_000,
                },
                vec!["https://github.com/login".into()],
            )
            .unwrap();

        let matched = session
            .find_items_by_etld1("https://gist.github.com".into())
            .unwrap();
        assert_eq!(matched.len(), 1);
        let pw = session
            .decrypt_item_field(
                matched[0].ciphertext.clone(),
                "acct-1".into(),
                "item-gh".into(),
                "item".into(),
                "password".into(),
            )
            .unwrap();
        assert_eq!(pw, "gh-secret-pass");
        assert_eq!(session.verify_audit_chain().unwrap(), 0);

        session.lock();
        assert!(session.is_locked());
        assert!(matches!(
            session.find_items_by_etld1("github.com".into()),
            Err(OrielCoreError::Locked)
        ));
    }
}
