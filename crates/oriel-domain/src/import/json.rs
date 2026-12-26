//! Unencrypted Bitwarden JSON export importer.

use serde_json::{Map, Value};

use super::{BitwardenImportResult, ImportError, ImportWarning, ImportedFolder};
use crate::models::{
    CustomField, CustomFieldKind, FOLDER_SCHEMA_VERSION, Folder, ITEM_SCHEMA_VERSION, Identity,
    ItemData, Login, LoginUri, Passkey, PasskeyAlgorithm, PasswordHistoryEntry, PaymentCard,
    SecureNote, SshKey, SshKeyAlgorithm, UnixMillis, UriMatchRule, VaultItem,
};
use crate::secret::{Extra, SecretString};
use crate::webauthn::b64url;

/// Map an unencrypted Bitwarden JSON export.
pub(super) fn import(input: &str, now: UnixMillis) -> Result<BitwardenImportResult, ImportError> {
    let root: Value = serde_json::from_str(input).map_err(|_| ImportError::InvalidJson)?;
    let root = root.as_object().ok_or(ImportError::InvalidJson)?;

    if flag(root, "encrypted", false) {
        return Err(ImportError::EncryptedExportRequiresPassword);
    }

    let mut result = BitwardenImportResult::default();

    if let Some(folders) = root.get("folders").and_then(Value::as_array) {
        for value in folders {
            let Some(folder) = value.as_object() else {
                continue;
            };
            result.folders.push(ImportedFolder {
                source_id: text(folder, "id"),
                folder: Folder {
                    schema_version: FOLDER_SCHEMA_VERSION,
                    item_version: 1,
                    created_at: now,
                    updated_at: now,
                    name: text(folder, "name").unwrap_or_default(),
                    extra: Extra::default(),
                },
            });
        }
    }

    if let Some(items) = root.get("items").and_then(Value::as_array) {
        for (index, value) in items.iter().enumerate() {
            let Some(item) = value.as_object() else {
                result.warnings.push(ImportWarning {
                    item_index: Some(index),
                    item_name: None,
                    message: "item is not a json object".to_owned(),
                });
                result.lost.push(String::new());
                continue;
            };
            if let Some(vault_item) = convert_item(item, index, now, &mut result.warnings) {
                result.items.push(vault_item);
            } else {
                result.lost.push(text(item, "name").unwrap_or_default());
            }
        }
    }

    Ok(result)
}

/// Map one item, pushing a warning and returning `None` when its type is unknown.
fn convert_item(
    item: &Map<String, Value>,
    index: usize,
    now: UnixMillis,
    warnings: &mut Vec<ImportWarning>,
) -> Option<VaultItem> {
    let name = text(item, "name").unwrap_or_default();
    let data = match integer(item, "type") {
        Some(1) => ItemData::Login(login(item, index, &name, warnings)),
        Some(2) => ItemData::SecureNote(SecureNote::default()),
        Some(3) => ItemData::PaymentCard(payment_card(item)),
        Some(4) => ItemData::Identity(identity(item)),
        Some(5) => ItemData::SshKey(ssh_key(item, index, &name, warnings)),
        other => {
            let kind = other.map_or_else(|| "missing".to_owned(), |value| value.to_string());
            warn(
                warnings,
                index,
                &name,
                format!("unknown bitwarden item type {kind}"),
            );
            return None;
        }
    };

    let created_at = timestamp(item, "creationDate", now, index, &name, warnings);
    let updated_at = timestamp(item, "revisionDate", now, index, &name, warnings);
    let deleted_at = optional_timestamp(item, "deletedDate", index, &name, warnings);
    let fields = custom_fields(item, index, &name, warnings);
    let password_history = password_history(item, now, index, &name, warnings);

    Some(VaultItem {
        schema_version: ITEM_SCHEMA_VERSION,
        item_version: 1,
        created_at,
        updated_at,
        deleted_at,
        name,
        notes: secret(item, "notes"),
        folder_id: text(item, "folderId"),
        favorite: flag(item, "favorite", false),
        reprompt: integer(item, "reprompt").unwrap_or(0) != 0,
        tags: Vec::new(),
        fields,
        attachments: Vec::new(),
        password_history,
        data,
        extra: Extra::default(),
    })
}

/// Map the `login` object of a login item.
fn login(
    item: &Map<String, Value>,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> Login {
    let login = nested(item, "login");
    let uris = login
        .get("uris")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_object)
                .map(|uri| LoginUri {
                    uri: text(uri, "uri").unwrap_or_default(),
                    match_rule: match_rule(uri, index, name, warnings),
                    extra: Extra::default(),
                })
                .collect()
        })
        .unwrap_or_default();
    let passkeys = login
        .get("fido2Credentials")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_object)
                .map(|credential| passkey(credential, index, name, warnings))
                .collect()
        })
        .unwrap_or_default();

    Login {
        username: text(login, "username"),
        password: secret(login, "password"),
        password_changed_at: None,
        uris,
        totp: secret(login, "totp"),
        passkeys,
        autofill_on_page_load: None,
        extra: Extra::default(),
    }
}

/// Map a Bitwarden `match` code onto a URI match rule.
fn match_rule(
    uri: &Map<String, Value>,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> Option<UriMatchRule> {
    let value = uri.get("match")?;
    if value.is_null() {
        return None;
    }
    let rule = match value.as_i64() {
        Some(0) => UriMatchRule::BaseDomain,
        Some(1) => UriMatchRule::Host,
        Some(2) => UriMatchRule::StartsWith,
        Some(3) => UriMatchRule::Exact,
        Some(4) => UriMatchRule::Regex,
        Some(5) => UriMatchRule::Never,
        _ => {
            let raw = scalar(value);
            warn(
                warnings,
                index,
                name,
                format!("unknown uri match rule {raw}"),
            );
            UriMatchRule::Other(raw)
        }
    };
    Some(rule)
}

/// Map one stored passkey.
fn passkey(
    credential: &Map<String, Value>,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> Passkey {
    Passkey {
        credential_id: credential_id(&text(credential, "credentialId").unwrap_or_default()),
        algorithm: passkey_algorithm(credential, index, name, warnings),
        private_key: secret(credential, "keyValue").unwrap_or_default(),
        rp_id: text(credential, "rpId").unwrap_or_default(),
        rp_name: text(credential, "rpName"),
        user_handle: text(credential, "userHandle"),
        user_name: text(credential, "userName"),
        user_display_name: text(credential, "userDisplayName"),
        sign_count: u32::try_from(integer(credential, "counter").unwrap_or(0)).unwrap_or(0),
        discoverable: flag(credential, "discoverable", true),
        created_at: optional_timestamp(credential, "creationDate", index, name, warnings),
        extra: Extra::default(),
    }
}

/// Bitwarden writes the ID of its own passkeys as a UUID, and that of others as
/// `b64.` and base64url. Sites know the bytes.
fn credential_id(raw: &str) -> String {
    if let Some(encoded) = raw.strip_prefix("b64.") {
        return encoded.trim_end_matches('=').to_owned();
    }
    let hex: Vec<u8> = raw.bytes().filter(|it| *it != b'-').collect();
    let is_uuid = raw.len() == 36 && hex.len() == 32;
    let bytes: Option<Vec<u8>> = hex
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect();
    match bytes {
        Some(bytes) if is_uuid => b64url::encode(&bytes),
        _ => raw.to_owned(),
    }
}

/// Map the passkey algorithm, which Bitwarden splits across two fields.
fn passkey_algorithm(
    credential: &Map<String, Value>,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> PasskeyAlgorithm {
    let raw = text(credential, "keyAlgorithm")
        // Says only the family.
        .filter(|it| it != "ECDSA")
        .or_else(|| text(credential, "keyCurve"))
        .unwrap_or_default();
    match raw.as_str() {
        "ES256" | "P-256" => PasskeyAlgorithm::Es256,
        "EdDSA" | "Ed25519" => PasskeyAlgorithm::EdDsa,
        _ => {
            warn(
                warnings,
                index,
                name,
                format!("unknown passkey algorithm `{raw}`"),
            );
            PasskeyAlgorithm::Other(raw)
        }
    }
}

/// Map the item's custom fields.
fn custom_fields(
    item: &Map<String, Value>,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> Vec<CustomField> {
    item.get("fields")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_object)
                .map(|field| {
                    let kind = match integer(field, "type") {
                        Some(0) => CustomFieldKind::Text,
                        Some(1) => CustomFieldKind::Hidden,
                        Some(2) => CustomFieldKind::Boolean,
                        Some(3) => CustomFieldKind::Linked,
                        other => {
                            let raw = other.map_or_else(|| "missing".to_owned(), |v| v.to_string());
                            warn(
                                warnings,
                                index,
                                name,
                                format!("unknown custom field type {raw}"),
                            );
                            CustomFieldKind::Other(raw)
                        }
                    };
                    let linked_to = if kind == CustomFieldKind::Linked {
                        field.get("linkedId").map(scalar)
                    } else {
                        None
                    };
                    CustomField {
                        name: text(field, "name"),
                        kind,
                        value: secret(field, "value"),
                        linked_to,
                        extra: Extra::default(),
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Map the item's saved password history.
fn password_history(
    item: &Map<String, Value>,
    now: UnixMillis,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> Vec<PasswordHistoryEntry> {
    item.get("passwordHistory")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_object)
                .map(|entry| PasswordHistoryEntry {
                    password: secret(entry, "password").unwrap_or_default(),
                    field: None,
                    replaced_at: timestamp(entry, "lastUsedDate", now, index, name, warnings),
                    extra: Extra::default(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Map the `card` object of a payment card item.
fn payment_card(item: &Map<String, Value>) -> PaymentCard {
    let card = nested(item, "card");
    PaymentCard {
        cardholder_name: text(card, "cardholderName"),
        brand: text(card, "brand"),
        number: secret(card, "number"),
        exp_month: text(card, "expMonth"),
        exp_year: text(card, "expYear"),
        security_code: secret(card, "code"),
        extra: Extra::default(),
    }
}

/// Map the `identity` object of an identity item.
fn identity(item: &Map<String, Value>) -> Identity {
    let identity = nested(item, "identity");
    Identity {
        title: text(identity, "title"),
        first_name: text(identity, "firstName"),
        middle_name: text(identity, "middleName"),
        last_name: text(identity, "lastName"),
        username: text(identity, "username"),
        company: text(identity, "company"),
        email: text(identity, "email"),
        phone: text(identity, "phone"),
        address1: text(identity, "address1"),
        address2: text(identity, "address2"),
        address3: text(identity, "address3"),
        city: text(identity, "city"),
        state: text(identity, "state"),
        postal_code: text(identity, "postalCode"),
        country: text(identity, "country"),
        ssn: secret(identity, "ssn"),
        passport_number: secret(identity, "passportNumber"),
        license_number: secret(identity, "licenseNumber"),
        extra: Extra::default(),
    }
}

/// Map the `sshKey` object of an SSH key item.
fn ssh_key(
    item: &Map<String, Value>,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> SshKey {
    let key = nested(item, "sshKey");
    let public_key = text(key, "publicKey").unwrap_or_default();
    SshKey {
        algorithm: ssh_algorithm(&public_key, index, name, warnings),
        private_key: secret(key, "privateKey").unwrap_or_default(),
        passphrase: None,
        public_key,
        fingerprint: text(key, "keyFingerprint").unwrap_or_default(),
        allowed_hosts: Vec::new(),
        extra: Extra::default(),
    }
}

/// Infer the key type from the leading token of an OpenSSH public key.
fn ssh_algorithm(
    public_key: &str,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> SshKeyAlgorithm {
    let token = public_key.split_whitespace().next().unwrap_or_default();
    if token.starts_with("ssh-ed25519") {
        SshKeyAlgorithm::Ed25519
    } else if token.starts_with("ecdsa-sha2-") {
        SshKeyAlgorithm::Ecdsa
    } else if token.starts_with("ssh-rsa") {
        SshKeyAlgorithm::Rsa
    } else {
        warn(
            warnings,
            index,
            name,
            format!("unknown ssh key algorithm `{token}`"),
        );
        SshKeyAlgorithm::Other(token.to_owned())
    }
}

/// Read a nested object, falling back to the item itself when it is absent.
fn nested<'a>(item: &'a Map<String, Value>, key: &str) -> &'a Map<String, Value> {
    item.get(key).and_then(Value::as_object).unwrap_or(item)
}

/// Read a string field.
fn text(map: &Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Read a secret string field.
fn secret(map: &Map<String, Value>, key: &str) -> Option<SecretString> {
    text(map, key).map(SecretString::new)
}

/// Read a boolean that Bitwarden may encode as a bool, `"true"`/`"false"`, or `0`/`1`.
fn flag(map: &Map<String, Value>, key: &str, default: bool) -> bool {
    match map.get(key) {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => match value.to_ascii_lowercase().as_str() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => default,
        },
        Some(Value::Number(value)) => value.as_i64().is_some_and(|number| number != 0),
        _ => default,
    }
}

/// Read an integer that Bitwarden may encode as a number or a numeric string.
fn integer(map: &Map<String, Value>, key: &str) -> Option<i64> {
    match map.get(key) {
        Some(Value::Number(value)) => value.as_i64(),
        Some(Value::String(value)) => value.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Render a scalar as text without JSON quoting.
fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Record a non-fatal problem against the current item.
fn warn(warnings: &mut Vec<ImportWarning>, index: usize, name: &str, message: String) {
    warnings.push(ImportWarning {
        item_index: Some(index),
        item_name: Some(name.to_owned()),
        message,
    });
}

/// Parse a timestamp, falling back to `now` when it is missing or unparseable.
fn timestamp(
    map: &Map<String, Value>,
    key: &str,
    fallback: UnixMillis,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> UnixMillis {
    match map.get(key) {
        Some(Value::String(raw)) => parse_iso8601(raw).unwrap_or_else(|| {
            warn(
                warnings,
                index,
                name,
                format!("unparseable timestamp in `{key}`"),
            );
            fallback
        }),
        _ => fallback,
    }
}

/// Parse an optional timestamp, warning and yielding `None` when unparseable.
fn optional_timestamp(
    map: &Map<String, Value>,
    key: &str,
    index: usize,
    name: &str,
    warnings: &mut Vec<ImportWarning>,
) -> Option<UnixMillis> {
    match map.get(key) {
        Some(Value::String(raw)) => match parse_iso8601(raw) {
            Some(ms) => Some(ms),
            None => {
                warn(
                    warnings,
                    index,
                    name,
                    format!("unparseable timestamp in `{key}`"),
                );
                None
            }
        },
        _ => None,
    }
}

/// Parse `YYYY-MM-DDTHH:MM:SS[.fff]Z` into milliseconds since the Unix epoch.
fn parse_iso8601(value: &str) -> Option<UnixMillis> {
    let (date, rest) = value.trim().split_once('T')?;
    let time = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z'))?;
    let (year, month, day) = date_parts(date)?;
    let (hour, minute, second, milli) = time_parts(time)?;
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    Some(UnixMillis(seconds * 1_000 + milli))
}

/// Split the `YYYY-MM-DD` half of a timestamp.
fn date_parts(date: &str) -> Option<(i64, i64, i64)> {
    let mut parts = date.split('-');
    let year = parts.next()?.parse::<i64>().ok()?;
    let month = parts.next()?.parse::<i64>().ok()?;
    let day = parts.next()?.parse::<i64>().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((year, month, day))
}

/// Split the `HH:MM:SS[.fff]` half of a timestamp.
fn time_parts(time: &str) -> Option<(i64, i64, i64, i64)> {
    let (clock, fraction) = match time.split_once('.') {
        Some((clock, fraction)) => (clock, Some(fraction)),
        None => (time, None),
    };
    let mut parts = clock.split(':');
    let hour = parts.next()?.parse::<i64>().ok()?;
    let minute = parts.next()?.parse::<i64>().ok()?;
    let second = parts.next()?.parse::<i64>().ok()?;
    if parts.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let milli = fraction.map_or(0, fraction_millis);
    Some((hour, minute, second, milli))
}

/// Read up to three fractional-second digits as milliseconds.
fn fraction_millis(fraction: &str) -> i64 {
    let digits: String = fraction
        .chars()
        .take(3)
        .filter(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return 0;
    }
    format!("{digits:0<3}").parse::<i64>().unwrap_or(0)
}

/// Days from 1970-01-01 to `year-month-day` (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}
