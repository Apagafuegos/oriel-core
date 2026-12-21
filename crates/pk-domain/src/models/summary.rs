//! The list-row summary of one vault item.

use serde::Serialize;

use super::UnixMillis;
use super::item::{ItemData, ItemKind, VaultItem};
use super::kinds::PaymentCard;
use super::login::LoginUri;
use crate::secret::{Extra, SecretString, redacted_debug};

/// List-row data for one item; contains no passwords, keys, notes or field
/// values.
#[derive(Clone, PartialEq, Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub kind: ItemKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    pub uris: Vec<LoginUri>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub reprompt: bool,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub has_attachments: bool,
    pub updated_at: UnixMillis,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<UnixMillis>,
}
redacted_debug!(ItemSummary);

impl ItemSummary {
    /// Build the list-row summary for `item`.
    #[must_use]
    pub fn new(id: &str, item: &VaultItem) -> Self {
        let (uris, has_totp, has_passkey) = match &item.data {
            ItemData::Login(login) => (
                login
                    .uris
                    .iter()
                    .map(|uri| LoginUri {
                        uri: uri.uri.clone(),
                        match_rule: uri.match_rule.clone(),
                        extra: Extra::default(),
                    })
                    .collect(),
                login.totp.is_some(),
                !login.passkeys.is_empty(),
            ),
            _ => (Vec::new(), false, false),
        };

        Self {
            id: id.to_owned(),
            kind: item.data.kind(),
            name: item.name.clone(),
            subtitle: subtitle_of(&item.data, item.reprompt),
            uris,
            folder_id: item.folder_id.clone(),
            tags: item.tags.clone(),
            favorite: item.favorite,
            reprompt: item.reprompt,
            has_totp,
            has_passkey,
            has_attachments: !item.attachments.is_empty(),
            updated_at: item.updated_at,
            deleted_at: item.deleted_at,
        }
    }
}

/// `Some` unless the text is absent or empty.
fn text(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.is_empty()).map(str::to_owned)
}

/// First and last name joined with a space, whichever exist.
fn join_names(first: Option<&str>, last: Option<&str>) -> Option<String> {
    match (text(first), text(last)) {
        (Some(first), Some(last)) => Some(format!("{first} {last}")),
        (Some(first), None) => Some(first),
        (None, Some(last)) => Some(last),
        (None, None) => None,
    }
}

/// `Visa *4242`, or whichever half exists.
fn card_subtitle(card: &PaymentCard, reprompt: bool) -> Option<String> {
    let brand = text(card.brand.as_deref());

    let mut digits = 0u32;
    let mut last = ['0'; 4];
    if let Some(number) = card.number.as_ref().map(SecretString::expose) {
        for character in number.chars() {
            if character.is_ascii_digit() {
                digits += 1;
                last.rotate_left(1);
                last[3] = character;
            }
        }
    }
    let suffix =
        (digits >= 12 && !reprompt).then(|| format!("*{}", last.iter().collect::<String>()));

    match (brand, suffix) {
        (Some(brand), Some(suffix)) => Some(format!("{brand} {suffix}")),
        (Some(brand), None) => Some(brand),
        (None, Some(suffix)) => Some(suffix),
        (None, None) => None,
    }
}

fn subtitle_of(data: &ItemData, reprompt: bool) -> Option<String> {
    match data {
        ItemData::Login(login) => text(login.username.as_deref()),
        ItemData::ApiKey(key) => text(key.service.as_deref()),
        ItemData::PaymentCard(card) => card_subtitle(card, reprompt),
        ItemData::Identity(identity) => join_names(
            identity.first_name.as_deref(),
            identity.last_name.as_deref(),
        ),
        ItemData::SshKey(key) => text(Some(key.fingerprint.as_str())),
        ItemData::SecureNote(_) | ItemData::Unknown { .. } => None,
    }
}
