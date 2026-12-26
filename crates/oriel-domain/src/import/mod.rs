//! Importers for the exports of other password managers.
//!
//! Bitwarden's JSON export (including `fido2Credentials` and `sshKey`), also with
//! a password, its CSV export, and the CSV files of browsers and other password
//! managers. Import never fails on a single bad record: it reports a structured
//! [`ImportWarning`] and keeps the rest of the vault.

mod csv;
mod encrypted;
mod json;
mod table;

use crate::models::{Folder, UnixMillis, VaultItem};

/// A reason an entire export could not be imported.
///
/// The KDF and decryption variants are used by the password-encrypted importer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    /// The input was not a JSON object, or was not valid JSON at all.
    #[error("invalid bitwarden json export")]
    InvalidJson,
    /// The input was not a valid RFC 4180 CSV export.
    #[error("invalid bitwarden csv export")]
    InvalidCsv,
    /// The export is encrypted and no password was supplied.
    #[error("encrypted bitwarden export requires a password")]
    EncryptedExportRequiresPassword,
    /// The export is tied to a single Bitwarden account and cannot be opened.
    #[error("account-restricted encrypted exports are not supported")]
    AccountRestrictedExportUnsupported,
    /// The export could not be decrypted, for example a bad password or MAC.
    #[error("failed to decrypt bitwarden export")]
    DecryptionFailed,
    /// The export names a key derivation function this build does not know.
    #[error("unsupported bitwarden kdf")]
    UnsupportedKdf,
    /// The export's KDF parameters are outside the accepted range.
    #[error("invalid bitwarden kdf parameters")]
    InvalidKdfParameters,
}

/// One record that could not be mapped losslessly.
///
/// The item is still imported where possible; the warning says what was
/// dropped, changed, or defaulted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWarning {
    /// Position of the item in the export, when the warning belongs to one.
    pub item_index: Option<usize>,
    /// Name of the item, when it had one.
    pub item_name: Option<String>,
    /// Human-readable description of what was not understood.
    pub message: String,
}

/// A folder from the export, with its source ID kept so items can be linked.
#[derive(Clone, PartialEq)]
pub struct ImportedFolder {
    /// The folder ID in the export, if it had one.
    pub source_id: Option<String>,
    /// The folder mapped into this build's domain model.
    pub folder: Folder,
}
crate::secret::redacted_debug!(ImportedFolder);

/// Everything a Bitwarden export produced.
#[derive(Clone, PartialEq, Default)]
pub struct BitwardenImportResult {
    /// Imported folders, in export order.
    pub folders: Vec<ImportedFolder>,
    /// Imported items, in export order, minus any that could not be mapped.
    pub items: Vec<VaultItem>,
    /// Non-fatal problems, in encounter order.
    pub warnings: Vec<ImportWarning>,
    /// Names of the items that could not be mapped at all.
    pub lost: Vec<String>,
}
crate::secret::redacted_debug!(BitwardenImportResult);

/// Import a file of any format this build knows, whatever it is called.
///
/// Answers [`ImportError::EncryptedExportRequiresPassword`] when it needs the
/// password that the export was made with.
pub fn import_file(
    input: &str,
    password: Option<&str>,
    now: UnixMillis,
) -> Result<BitwardenImportResult, ImportError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.trim_start().starts_with('{') {
        return match (json::import(input, now), password) {
            (Err(ImportError::EncryptedExportRequiresPassword), None)
                if encrypted::is_account_restricted(input) =>
            {
                Err(ImportError::AccountRestrictedExportUnsupported)
            }
            (Err(ImportError::EncryptedExportRequiresPassword), Some(password)) => {
                encrypted::import_encrypted(input, password, now)
            }
            (result, _) => result,
        };
    }
    csv::import(input, now).or_else(|_| table::import(input, now))
}

/// Import an unencrypted Bitwarden JSON export.
///
/// `now` is used for records whose timestamps the export omits or that carry
/// no timestamp of their own, such as folders.
pub fn import_bitwarden_json(
    input: &str,
    now: UnixMillis,
) -> Result<BitwardenImportResult, ImportError> {
    json::import(input, now)
}

/// Decrypt and import a password-protected Bitwarden JSON export.
///
/// Supports PBKDF2-SHA256 (`kdfType = 0`) and Argon2id (`kdfType = 1`) exports
/// using Bitwarden's `EncString` v2 (`AES-256-CBC + HMAC-SHA256`) format.
pub fn import_bitwarden_encrypted_json(
    input: &str,
    password: &str,
    now: UnixMillis,
) -> Result<BitwardenImportResult, ImportError> {
    encrypted::import_encrypted(input, password, now)
}

/// Import a Bitwarden CSV export.
///
/// `now` is used for every record, because the CSV format carries no dates.
pub fn import_bitwarden_csv(
    input: &str,
    now: UnixMillis,
) -> Result<BitwardenImportResult, ImportError> {
    csv::import(input, now)
}

#[cfg(test)]
mod tests;
