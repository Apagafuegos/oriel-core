//! Login item content, including its URIs and stored passkeys.

use serde::{Deserialize, Serialize};

use super::UnixMillis;
use crate::secret::{Extra, SecretString, redacted_debug};

/// Everything a login item stores.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Login {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_changed_at: Option<UnixMillis>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<LoginUri>,
    /// Base32 seed or a full `otpauth://` URI, stored as entered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<Passkey>,
    /// `None` uses the account default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofill_on_page_load: Option<bool>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Login);

/// One URI a login may be filled on.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LoginUri {
    pub uri: String,
    /// `None` uses the account default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_rule: Option<UriMatchRule>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(LoginUri);

/// How a login URI is compared against the page being filled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UriMatchRule {
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
    /// A rule this build does not know, kept verbatim. Callers must treat it as `Never`.
    #[serde(untagged)]
    Other(String),
}

/// A passkey stored with a login.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Passkey {
    /// base64url, no padding.
    pub credential_id: String,
    pub algorithm: PasskeyAlgorithm,
    /// PKCS#8, base64url, no padding.
    pub private_key: SecretString,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    /// base64url, no padding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    /// Always 0 for passkeys created here; imported ones may differ.
    pub sign_count: u32,
    pub discoverable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<UnixMillis>,
    #[serde(flatten)]
    pub extra: Extra,
}
redacted_debug!(Passkey);

/// Signature algorithm of a stored passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyAlgorithm {
    Es256,
    #[serde(rename = "eddsa")]
    EdDsa,
    /// An algorithm this build does not know, kept verbatim. Callers must
    /// refuse to sign with the key.
    #[serde(untagged)]
    Other(String),
}
