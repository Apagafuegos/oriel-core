//! Content structs for the vault item kinds that carry data of their own.
//!
//! These types are the permanent JSON shape of a decrypted record, so Rust
//! field names and enum wire names must not change. Unknown fields land in
//! [`Extra`](crate::Extra) and unknown enum values in each enum's `Other`
//! variant, so a record written by a newer client survives a round trip
//! through this build instead of failing to open.

use serde::{Deserialize, Serialize};

mod item;
mod kinds;
mod login;
mod records;
mod summary;

#[cfg(test)]
mod item_tests;
#[cfg(test)]
mod tests;

pub use item::{
    Attachment, CustomField, CustomFieldKind, ITEM_SCHEMA_VERSION, ItemData, ItemKind,
    PasswordHistoryEntry, TRASH_RETENTION_MS, VaultItem,
};
pub use kinds::{ApiKey, Identity, PaymentCard, SecureNote, SshKey, SshKeyAlgorithm};
pub use login::{Login, LoginUri, Passkey, PasskeyAlgorithm, UriMatchRule};
pub use records::{
    COLLECTION_SCHEMA_VERSION, Collection, FOLDER_SCHEMA_VERSION, Folder,
    SEND_CONTENT_SCHEMA_VERSION, SEND_SCHEMA_VERSION, Send, SendBody, SendContent, SendFile,
    SendText,
};
pub use summary::ItemSummary;

/// Milliseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(pub i64);
