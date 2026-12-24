//! Encrypted items and other records of an unlocked vault.

use oriel_crypto::{CipherEnvelope, EnvelopeContext, KdfId, SecretVec};
use oriel_domain::SecretString;
use oriel_domain::models::{ItemData, ItemSummary, Passkey, VaultItem};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Session, SessionError};

/// Which record an envelope belongs to. Bound to it as associated data.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    pub tenant_id: String,
    pub item_id: String,
    pub field_path: String,
}

impl RecordRef {
    #[must_use]
    pub fn new(tenant_id: &str, item_id: &str, field_path: &str) -> Self {
        Self {
            tenant_id: tenant_id.to_owned(),
            item_id: item_id.to_owned(),
            field_path: field_path.to_owned(),
        }
    }

    fn context(&self) -> EnvelopeContext<'_> {
        EnvelopeContext {
            tenant_id: &self.tenant_id,
            item_id: &self.item_id,
            field_path: &self.field_path,
        }
    }
}

pub(crate) fn seal(
    session: &Session,
    record: &RecordRef,
    plaintext: &[u8],
) -> Result<Vec<u8>, SessionError> {
    CipherEnvelope::seal(
        session.subkeys.item_wrap_key().as_wrapping_key(),
        KdfId::None,
        record.context(),
        plaintext,
    )
    .map(|envelope| envelope.to_bytes())
    .map_err(|_| SessionError::new("encryption failed"))
}

pub(crate) fn open(
    session: &Session,
    record: &RecordRef,
    ciphertext: &[u8],
) -> Result<SecretVec, SessionError> {
    CipherEnvelope::from_bytes(ciphertext)
        .map_err(|_| SessionError::new("invalid ciphertext"))?
        .open(
            session.subkeys.item_wrap_key().as_wrapping_key(),
            record.context(),
        )
        .map_err(|_| SessionError::new("decryption failed"))
}

pub(crate) fn open_item(
    session: &Session,
    record: &RecordRef,
    ciphertext: &[u8],
) -> Result<VaultItem, SessionError> {
    VaultItem::from_json(open(session, record, ciphertext)?.expose())
        .map_err(|_| SessionError::new("invalid vault item"))
}

const NO_KEY: &str = "passkey without key";

fn passkeys_of(item: &mut VaultItem) -> &mut [Passkey] {
    match &mut item.data {
        ItemData::Login(login) => &mut login.passkeys,
        _ => &mut [],
    }
}

fn text_of(plaintext: &SecretVec) -> Result<String, SessionError> {
    std::str::from_utf8(plaintext.expose())
        .map(str::to_owned)
        .map_err(|_| SessionError::new("invalid record"))
}

fn field_at(item: &VaultItem, pointer: &str) -> Result<String, SessionError> {
    if pointer.split('/').any(|part| part == "passkeys") {
        return Err(SessionError::new("unknown field"));
    }
    let json = item
        .to_json()
        .map_err(|_| SessionError::new("serialization failed"))?;
    let value: Value = serde_json::from_slice(json.expose())
        .map_err(|_| SessionError::new("serialization failed"))?;
    Ok(match value.pointer(pointer) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        // Would hand out more than one field.
        Some(Value::Array(_) | Value::Object(_)) => {
            return Err(SessionError::new("not a single field"));
        }
    })
}

#[derive(Serialize)]
struct ListedItem {
    /// Lets the caller notice a server that returns an old version.
    item_version: u64,
    #[serde(flatten)]
    summary: ItemSummary,
}
#[derive(Serialize)]
struct Summaries<'a> {
    items: Vec<ListedItem>,
    /// Items that cannot be read. The rest of the vault stays usable.
    failed: Vec<&'a str>,
}

impl Session {
    /// Encrypt a serialized `VaultItem` or any other text into a `CipherEnvelope`
    /// (CR-1). Refuses an item from [`Session::decrypt_item`] whose passkeys have lost their
    /// keys. Those are saved with [`Session::update_item`].
    pub fn encrypt_item(
        &self,
        item_json: &str,
        record: &RecordRef,
    ) -> Result<Vec<u8>, SessionError> {
        if let Ok(mut item) = VaultItem::from_json(item_json.as_bytes())
            && passkeys_of(&mut item)
                .iter()
                .any(|passkey| passkey.private_key.is_empty())
        {
            return Err(SessionError::new(NO_KEY));
        }
        seal(self, record, item_json.as_bytes())
    }

    /// Encrypt the edited form of an item from [`Session::decrypt_item`]. Takes the keys of
    /// its passkeys from the previous envelope.
    pub fn update_item(
        &self,
        previous: &[u8],
        item_json: &str,
        record: &RecordRef,
    ) -> Result<Vec<u8>, SessionError> {
        let mut item = VaultItem::from_json(item_json.as_bytes())
            .map_err(|_| SessionError::new("invalid vault item"))?;
        let mut before = open_item(self, record, previous)?;
        for passkey in passkeys_of(&mut item) {
            if !passkey.private_key.is_empty() {
                continue;
            }
            passkey.private_key = passkeys_of(&mut before)
                .iter()
                .find(|it| it.credential_id == passkey.credential_id && it.rp_id == passkey.rp_id)
                .map(|it| it.private_key.clone())
                .ok_or_else(|| SessionError::new(NO_KEY))?;
        }
        let json = item
            .to_json()
            .map_err(|_| SessionError::new("serialization failed"))?;
        seal(self, record, json.expose())
    }

    /// Decrypt an item as `VaultItem` JSON for editing. The keys of its passkeys
    /// are empty.
    pub fn decrypt_item(
        &self,
        ciphertext: &[u8],
        record: &RecordRef,
    ) -> Result<String, SessionError> {
        let mut item = open_item(self, record, ciphertext)?;
        for passkey in passkeys_of(&mut item) {
            passkey.private_key = SecretString::default();
        }
        let json = item
            .to_json()
            .map_err(|_| SessionError::new("serialization failed"))?;
        text_of(&json)
    }

    /// Decrypt a folder name, a setting or a history. Refuses items with passkeys,
    /// whatever their version.
    pub fn decrypt_text(
        &self,
        ciphertext: &[u8],
        record: &RecordRef,
    ) -> Result<String, SessionError> {
        let plaintext = open(self, record, ciphertext)?;
        let has_passkeys = serde_json::from_slice::<Value>(plaintext.expose())
            .is_ok_and(|json| json.pointer("/data/login/passkeys").is_some());
        if has_passkeys {
            return Err(SessionError::new("not a text"));
        }
        text_of(&plaintext)
    }

    /// Decrypt one item envelope and return a single field: `username`, `password`,
    /// `totp`, `notes`, `summary`, or a JSON pointer into the item such as
    /// `/data/payment_card/number`. A field without a value is an empty text.
    ///
    /// Keys of passkeys are refused, because nothing outside needs them.
    pub fn decrypt_item_field(
        &self,
        ciphertext: &[u8],
        record: &RecordRef,
        field_name: &str,
    ) -> Result<String, SessionError> {
        let item = open_item(self, record, ciphertext)?;
        let secret = |value: &Option<SecretString>| {
            value
                .as_ref()
                .map(|it| it.expose().to_owned())
                .unwrap_or_default()
        };
        if field_name.starts_with('/') {
            return field_at(&item, field_name);
        }
        match (field_name, &item.data) {
            ("summary", _) => serde_json::to_string(&ItemSummary::new(&record.item_id, &item))
                .map_err(|_| SessionError::new("serialization failed")),
            ("notes", _) => Ok(secret(&item.notes)),
            ("username", ItemData::Login(login)) => Ok(login.username.clone().unwrap_or_default()),
            ("password", ItemData::Login(login)) => Ok(secret(&login.password)),
            ("totp", ItemData::Login(login)) => Ok(secret(&login.totp)),
            ("username" | "password" | "totp", _) => Err(SessionError::new("not a login item")),
            _ => Err(SessionError::new("unknown field")),
        }
    }

    /// Decrypt many items into list rows without secrets. Returns
    /// `{ "items": [...], "failed": [item ids] }`.
    pub fn decrypt_item_summaries(
        &self,
        records: &[RecordRef],
        ciphertexts: &[Vec<u8>],
    ) -> Result<String, SessionError> {
        if records.len() != ciphertexts.len() {
            return Err(SessionError::new(
                "records and ciphertexts differ in number",
            ));
        }
        let mut result = Summaries {
            items: Vec::with_capacity(records.len()),
            failed: Vec::new(),
        };
        for (record, ciphertext) in records.iter().zip(ciphertexts) {
            match open_item(self, record, ciphertext) {
                Ok(item) => result.items.push(ListedItem {
                    item_version: item.item_version,
                    summary: ItemSummary::new(&record.item_id, &item),
                }),
                Err(_) => result.failed.push(&record.item_id),
            }
        }
        serde_json::to_string(&result).map_err(|_| SessionError::new("serialization failed"))
    }
}
