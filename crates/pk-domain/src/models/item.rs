//! The versioned vault item wrapper, its custom fields and trash lifecycle.

use std::fmt;

use pk_crypto::SecretVec;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser::SerializeMap};

use super::UnixMillis;
use super::kinds::{ApiKey, Identity, PaymentCard, SecureNote, SshKey};
use super::login::Login;
use crate::DomainError;
use crate::codec;
use crate::secret::{Extra, SecretString, SecretValue, redacted_debug};

/// Schema version written by this build for [`VaultItem`].
pub const ITEM_SCHEMA_VERSION: u32 = 1;

/// 30 days.
pub const TRASH_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// One decrypted vault item.
///
/// The item ID and the collection ID live in the server record and are not
/// repeated here.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultItem {
    pub schema_version: u32,
    pub item_version: u64,
    pub created_at: UnixMillis,
    pub updated_at: UnixMillis,
    /// Set while the item is in the trash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<UnixMillis>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    /// Ask for the master password before revealing or filling.
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CustomField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<PasswordHistoryEntry>,
    pub data: ItemData,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(VaultItem);

/// One custom field on an item.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct CustomField {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub kind: CustomFieldKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<SecretString>,
    /// For [`CustomFieldKind::Linked`], the canonical path of the field it
    /// mirrors, for example `login.username`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_to: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(CustomField);

/// The shape of a custom field's value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldKind {
    Text,
    Hidden,
    Boolean,
    Linked,
    /// A kind this build does not know, kept verbatim.
    #[serde(untagged)]
    Other(String),
}

/// One encrypted file attached to an item.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub id: String,
    pub file_name: String,
    /// Plaintext size in bytes.
    pub size: u64,
    /// base64url, no padding, of the 32-byte attachment key.
    pub key: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<UnixMillis>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Attachment);

/// One replaced secret, kept so an edit can be undone.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub password: SecretString,
    /// Name of the hidden custom field; `None` for the login password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub replaced_at: UnixMillis,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(PasswordHistoryEntry);

/// The type-specific content of an item.
///
/// `Identity` is much larger than the other variants, but the wire and Rust
/// shapes are part of the permanent record format, so the enum keeps the
/// structs inline instead of boxing them.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq)]
pub enum ItemData {
    Login(Login),
    ApiKey(ApiKey),
    PaymentCard(PaymentCard),
    Identity(Identity),
    SecureNote(SecureNote),
    SshKey(SshKey),
    /// A type from a newer version, kept verbatim; show it read-only.
    Unknown {
        kind: String,
        value: SecretValue,
    },
}
redacted_debug!(ItemData);

impl ItemData {
    /// The wire name of the item type.
    #[must_use]
    pub fn kind(&self) -> ItemKind {
        match self {
            ItemData::Login(_) => ItemKind::Login,
            ItemData::ApiKey(_) => ItemKind::ApiKey,
            ItemData::PaymentCard(_) => ItemKind::PaymentCard,
            ItemData::Identity(_) => ItemKind::Identity,
            ItemData::SecureNote(_) => ItemKind::SecureNote,
            ItemData::SshKey(_) => ItemKind::SshKey,
            ItemData::Unknown { kind, .. } => ItemKind::Other(kind.clone()),
        }
    }
}

impl Serialize for ItemData {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            ItemData::Login(value) => map.serialize_entry("login", value)?,
            ItemData::ApiKey(value) => map.serialize_entry("api_key", value)?,
            ItemData::PaymentCard(value) => map.serialize_entry("payment_card", value)?,
            ItemData::Identity(value) => map.serialize_entry("identity", value)?,
            ItemData::SecureNote(value) => map.serialize_entry("secure_note", value)?,
            ItemData::SshKey(value) => map.serialize_entry("ssh_key", value)?,
            ItemData::Unknown { kind, value } => map.serialize_entry(kind, value)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for ItemData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ItemData;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object naming exactly one item type")
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<ItemData, A::Error> {
                let key: String = map
                    .next_key()?
                    .ok_or_else(|| de::Error::custom("missing item type"))?;
                let value = if key == "login" {
                    ItemData::Login(map.next_value()?)
                } else if key == "api_key" {
                    ItemData::ApiKey(map.next_value()?)
                } else if key == "payment_card" {
                    ItemData::PaymentCard(map.next_value()?)
                } else if key == "identity" {
                    ItemData::Identity(map.next_value()?)
                } else if key == "secure_note" {
                    ItemData::SecureNote(map.next_value()?)
                } else if key == "ssh_key" {
                    ItemData::SshKey(map.next_value()?)
                } else {
                    let value = map.next_value::<SecretValue>()?;
                    ItemData::Unknown { kind: key, value }
                };
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("more than one item type"));
                }
                Ok(value)
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// The type of an item, without its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    ApiKey,
    PaymentCard,
    Identity,
    SecureNote,
    SshKey,
    /// A type this build does not know, kept verbatim. Show it read-only.
    #[serde(untagged)]
    Other(String),
}

impl VaultItem {
    /// A brand new item at version 1.
    #[must_use]
    pub fn new(name: String, data: ItemData, now: UnixMillis) -> Self {
        Self {
            schema_version: ITEM_SCHEMA_VERSION,
            item_version: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            name,
            notes: None,
            folder_id: None,
            favorite: false,
            reprompt: false,
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            password_history: Vec::new(),
            data,
            extra: Extra::default(),
        }
    }

    /// Decode an item, refusing a `schema_version` this build cannot read.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DomainError> {
        codec::from_json(bytes, ITEM_SCHEMA_VERSION)
    }

    /// Encode the item into a zeroizing buffer.
    pub fn to_json(&self) -> Result<SecretVec, DomainError> {
        codec::to_json(self)
    }

    /// Record one saved edit: bump `item_version` and set `updated_at`.
    ///
    /// Call once per saved edit.
    pub fn touch(&mut self, now: UnixMillis) -> Result<(), DomainError> {
        let next = self
            .item_version
            .checked_add(1)
            .ok_or(DomainError::ItemVersionExhausted)?;
        self.item_version = next;
        self.updated_at = now;
        Ok(())
    }

    /// Move the item to the trash. Does nothing if it is already there.
    pub fn move_to_trash(&mut self, now: UnixMillis) -> Result<(), DomainError> {
        if self.deleted_at.is_some() {
            return Ok(());
        }
        self.touch(now)?;
        self.deleted_at = Some(now);
        Ok(())
    }

    /// Restore the item from the trash. Does nothing if it is not there.
    pub fn restore(&mut self, now: UnixMillis) -> Result<(), DomainError> {
        if self.deleted_at.is_none() {
            return Ok(());
        }
        self.touch(now)?;
        self.deleted_at = None;
        Ok(())
    }

    /// Returns `true` if the item has been in the trash for
    /// [`TRASH_RETENTION_MS`] or longer.
    #[must_use]
    pub fn is_purge_due(&self, now: UnixMillis) -> bool {
        match self.deleted_at {
            Some(deleted_at) => now.0.saturating_sub(deleted_at.0) >= TRASH_RETENTION_MS,
            None => false,
        }
    }
}
