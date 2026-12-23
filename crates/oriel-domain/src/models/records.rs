//! Folders, collections, Sends and the content a recipient can decrypt.

use oriel_crypto::SecretVec;
use serde::{Deserialize, Serialize};

use super::UnixMillis;
use crate::DomainError;
use crate::codec;
use crate::secret::{Extra, SecretString, redacted_debug};

/// Schema version written by this build for [`Folder`].
pub const FOLDER_SCHEMA_VERSION: u32 = 1;

/// Schema version written by this build for [`Collection`].
pub const COLLECTION_SCHEMA_VERSION: u32 = 1;

/// Schema version written by this build for [`Send`].
pub const SEND_SCHEMA_VERSION: u32 = 1;

/// Schema version written by this build for [`SendContent`].
pub const SEND_CONTENT_SCHEMA_VERSION: u32 = 1;

/// A folder in the owner's vault.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub schema_version: u32,
    pub item_version: u64,
    pub created_at: UnixMillis,
    pub updated_at: UnixMillis,
    /// `/` separates nested levels.
    pub name: String,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Folder);

/// A collection in an organization.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Collection {
    pub schema_version: u32,
    pub item_version: u64,
    pub created_at: UnixMillis,
    pub updated_at: UnixMillis,
    /// `/` separates nested levels.
    pub name: String,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Collection);

/// The owner's record of one Send; never shared with recipients.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Send {
    pub schema_version: u32,
    pub item_version: u64,
    pub created_at: UnixMillis,
    pub updated_at: UnixMillis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretString>,
    /// base64url, no padding, of the secret placed in the share link.
    pub key: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_access_count: Option<u32>,
    pub expires_at: UnixMillis,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_owner: bool,
    pub content: SendContent,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Send);

/// What a recipient of a Send can decrypt.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SendContent {
    pub schema_version: u32,
    pub name: String,
    pub body: SendBody,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(SendContent);

/// The payload of a Send.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendBody {
    Text(SendText),
    File(SendFile),
}
redacted_debug!(SendBody);

/// A text Send body.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SendText {
    pub text: SecretString,
    #[serde(default)]
    pub hidden: bool,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(SendText);

/// A file Send body.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SendFile {
    pub file_name: String,
    pub size: u64,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(SendFile);

impl Folder {
    /// Decode a folder, refusing a `schema_version` this build cannot read.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DomainError> {
        codec::from_json(bytes, FOLDER_SCHEMA_VERSION)
    }

    /// Encode the folder into a zeroizing buffer.
    pub fn to_json(&self) -> Result<SecretVec, DomainError> {
        codec::to_json(self)
    }
}

impl Collection {
    /// Decode a collection, refusing a `schema_version` this build cannot read.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DomainError> {
        codec::from_json(bytes, COLLECTION_SCHEMA_VERSION)
    }

    /// Encode the collection into a zeroizing buffer.
    pub fn to_json(&self) -> Result<SecretVec, DomainError> {
        codec::to_json(self)
    }
}

impl Send {
    /// Decode a Send, refusing a `schema_version` this build cannot read in
    /// either the record or its nested content.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DomainError> {
        let send: Self = codec::from_json(bytes, SEND_SCHEMA_VERSION)?;
        match send.content.schema_version {
            1..=SEND_CONTENT_SCHEMA_VERSION => Ok(send),
            version => Err(DomainError::UnsupportedSchemaVersion(version)),
        }
    }

    /// Encode the Send into a zeroizing buffer.
    pub fn to_json(&self) -> Result<SecretVec, DomainError> {
        codec::to_json(self)
    }
}

impl SendContent {
    /// Decode Send content, refusing a `schema_version` this build cannot read.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DomainError> {
        codec::from_json(bytes, SEND_CONTENT_SCHEMA_VERSION)
    }

    /// Encode Send content into a zeroizing buffer.
    pub fn to_json(&self) -> Result<SecretVec, DomainError> {
        codec::to_json(self)
    }
}
