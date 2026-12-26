//! Bitwarden CSV export importer.
//!
//! The CSV format is a flat projection of the JSON export, so it carries less
//! detail: no dates, no folders beyond a name, no passkeys, and no custom field
//! kinds. Everything it does carry is mapped losslessly.

use super::{BitwardenImportResult, ImportError, ImportWarning, ImportedFolder};
use crate::models::{
    CustomField, CustomFieldKind, FOLDER_SCHEMA_VERSION, Folder, ITEM_SCHEMA_VERSION, ItemData,
    Login, LoginUri, SecureNote, UnixMillis, VaultItem,
};
use crate::secret::{Extra, SecretString};

/// Map a Bitwarden CSV export.
pub(super) fn import(input: &str, now: UnixMillis) -> Result<BitwardenImportResult, ImportError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.trim().is_empty() {
        return Err(ImportError::InvalidCsv);
    }

    let mut records = parse_csv(input)?;
    records.retain(|record| !(record.len() == 1 && record[0].is_empty()));
    let Some(header) = records.first() else {
        return Err(ImportError::InvalidCsv);
    };

    let header: Vec<String> = header
        .iter()
        .map(|column| column.trim().to_ascii_lowercase())
        .collect();
    let column = |name: &str| header.iter().position(|column| column == name);
    let Some(type_column) = column("type") else {
        return Err(ImportError::InvalidCsv);
    };
    let Some(name_column) = column("name") else {
        return Err(ImportError::InvalidCsv);
    };
    let folder_column = column("folder");
    let favorite_column = column("favorite");
    let notes_column = column("notes");
    let fields_column = column("fields");
    let reprompt_column = column("reprompt");
    let uri_column = column("login_uri");
    let username_column = column("login_username");
    let password_column = column("login_password");
    let totp_column = column("login_totp");
    // Proton Pass has a type and a name too.
    if uri_column.is_none() && password_column.is_none() {
        return Err(ImportError::InvalidCsv);
    }

    let mut result = BitwardenImportResult::default();
    for (index, record) in records.iter().skip(1).enumerate() {
        let name = cell(record, Some(name_column)).to_owned();
        let folder_id = match cell(record, folder_column).trim() {
            "" => None,
            folder => {
                if !result
                    .folders
                    .iter()
                    .any(|existing| existing.folder.name == folder)
                {
                    result.folders.push(ImportedFolder {
                        source_id: Some(folder.to_owned()),
                        folder: Folder {
                            schema_version: FOLDER_SCHEMA_VERSION,
                            item_version: 1,
                            created_at: now,
                            updated_at: now,
                            name: folder.to_owned(),
                            extra: Extra::default(),
                        },
                    });
                }
                Some(folder.to_owned())
            }
        };

        let data = match cell(record, Some(type_column))
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "login" => ItemData::Login(Login {
                username: non_empty(cell(record, username_column)),
                password: secret(cell(record, password_column)),
                uris: uris(cell(record, uri_column)),
                totp: secret(cell(record, totp_column)),
                ..Login::default()
            }),
            "note" => ItemData::SecureNote(SecureNote::default()),
            other => {
                result.warnings.push(ImportWarning {
                    item_index: Some(index),
                    item_name: Some(name.clone()),
                    message: format!("unknown bitwarden item type `{other}`"),
                });
                result.lost.push(name);
                continue;
            }
        };

        result.items.push(VaultItem {
            schema_version: ITEM_SCHEMA_VERSION,
            item_version: 1,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            name,
            notes: secret(cell(record, notes_column)),
            folder_id,
            favorite: truthy(cell(record, favorite_column)),
            reprompt: truthy(cell(record, reprompt_column)),
            tags: Vec::new(),
            fields: custom_fields(cell(record, fields_column)),
            attachments: Vec::new(),
            password_history: Vec::new(),
            data,
            extra: Extra::default(),
        });
    }

    Ok(result)
}

/// Parse an RFC 4180 document into records of fields.
///
/// Supports quoted fields, `""` escaped quotes, embedded newlines, and both
/// `\r\n` and `\n` record separators. An unclosed quote is rejected.
pub(super) fn parse_csv(input: &str) -> Result<Vec<Vec<String>>, ImportError> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            _ => field.push(ch),
        }
    }

    if in_quotes {
        return Err(ImportError::InvalidCsv);
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    Ok(records)
}

/// Read one cell, treating a short record as a run of empty cells.
pub(super) fn cell(record: &[String], column: Option<usize>) -> &str {
    column
        .and_then(|index| record.get(index))
        .map_or("", String::as_str)
}

/// A non-empty string as `Some`, or `None`.
pub(super) fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// A non-empty value as a secret, or `None`. A space can belong to a password.
pub(super) fn secret(value: &str) -> Option<SecretString> {
    (!value.is_empty()).then(|| SecretString::from(value))
}

/// Bitwarden writes booleans as `1`/`true` (case-insensitive).
fn truthy(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

/// Split the login URI column on commas and newlines.
fn uris(raw: &str) -> Vec<LoginUri> {
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|uri| !uri.is_empty())
        .map(|uri| LoginUri {
            uri: uri.to_owned(),
            match_rule: None,
            extra: Extra::default(),
        })
        .collect()
}

/// Split the custom field column into `name:value` text fields.
fn custom_fields(raw: &str) -> Vec<CustomField> {
    raw.split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (key, value) = line.split_once(':').unwrap_or((line, ""));
            CustomField {
                name: Some(key.trim().to_owned()),
                kind: CustomFieldKind::Text,
                value: Some(SecretString::from(value.trim())),
                linked_to: None,
                extra: Extra::default(),
            }
        })
        .collect()
}
