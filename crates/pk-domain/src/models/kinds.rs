//! Content structs for the API key, card, identity, note and SSH key kinds.

use serde::{Deserialize, Serialize};

use super::UnixMillis;
use crate::secret::{Extra, SecretString, redacted_debug};

/// An API credential for one service.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ApiKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Key ID or token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<UnixMillis>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(ApiKey);

/// A payment card.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PaymentCard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<SecretString>,
    /// Kept as entered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// Kept as entered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_code: Option<SecretString>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(PaymentCard);

/// A personal identity record.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssn: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passport_number: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_number: Option<SecretString>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Identity);

/// A free-form note; the text itself is the item's `notes`.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SecureNote {
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(SecureNote);

/// An SSH key pair.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SshKey {
    pub algorithm: SshKeyAlgorithm,
    /// OpenSSH or PKCS#8 PEM, as entered.
    pub private_key: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<SecretString>,
    /// OpenSSH one-line format.
    pub public_key: String,
    /// `SHA256:...`
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(SshKey);

/// Key type of an SSH key pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyAlgorithm {
    Ed25519,
    Ecdsa,
    Rsa,
    /// An algorithm this build does not know, kept verbatim. Callers must
    /// refuse to sign with the key.
    #[serde(untagged)]
    Other(String),
}
