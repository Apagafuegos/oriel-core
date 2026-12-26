//! CSV files of browsers and other password managers. Each names its columns in
//! its own way, but they all mean the same few things.

use super::csv::{cell, non_empty, parse_csv, secret};
use super::{BitwardenImportResult, ImportError, ImportedFolder};
use crate::models::{
    FOLDER_SCHEMA_VERSION, Folder, ItemData, Login, LoginUri, SecureNote, UnixMillis, VaultItem,
};
use crate::secret::Extra;
use crate::uri::parse_uri;

/// LastPass keeps its notes as logins of this address.
const LASTPASS_NOTE: &str = "http://sn";

pub(super) fn import(input: &str, now: UnixMillis) -> Result<BitwardenImportResult, ImportError> {
    let mut records = parse_csv(input)?.into_iter();
    let header: Vec<String> = records
        .next()
        .unwrap_or_default()
        .iter()
        .map(|column| column.trim().to_lowercase())
        .collect();
    let column = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| header.iter().position(|it| it == name))
    };
    let url = column(&["url", "website"]);
    let password = column(&["password"]);
    if url.is_none() || password.is_none() {
        return Err(ImportError::InvalidCsv);
    }
    let name = column(&["name", "title"]);
    let username = column(&["username"]);
    let email = column(&["email"]);
    let notes = column(&["note", "notes", "extra"]);
    let totp = column(&["totp", "otpauth"]);
    let group = column(&["grouping", "group"]);
    let favorite = column(&["fav", "favorite"]);

    let mut result = BitwardenImportResult::default();
    for record in records {
        if record.iter().all(|it| it.trim().is_empty()) {
            continue;
        }
        let address = address_of(cell(&record, url).trim());
        let is_note = address == LASTPASS_NOTE;
        let data = if is_note {
            ItemData::SecureNote(SecureNote::default())
        } else {
            ItemData::Login(Login {
                username: non_empty(cell(&record, username))
                    .or_else(|| non_empty(cell(&record, email))),
                password: secret(cell(&record, password)),
                uris: (!address.is_empty())
                    .then(|| LoginUri {
                        uri: address.clone(),
                        ..LoginUri::default()
                    })
                    .into_iter()
                    .collect(),
                totp: secret(cell(&record, totp).trim()),
                ..Login::default()
            })
        };
        // Firefox has no names.
        let name = non_empty(cell(&record, name)).unwrap_or_else(|| host_of(&address));
        let mut item = VaultItem::new(name, data, now);
        item.notes = secret(cell(&record, notes));
        item.favorite = matches!(cell(&record, favorite).trim(), "1" | "true");
        item.folder_id = non_empty(cell(&record, group));
        if let Some(group) = &item.folder_id
            && !result.folders.iter().any(|it| it.folder.name == *group)
        {
            result.folders.push(ImportedFolder {
                source_id: Some(group.clone()),
                folder: Folder {
                    schema_version: FOLDER_SCHEMA_VERSION,
                    item_version: 1,
                    created_at: now,
                    updated_at: now,
                    name: group.clone(),
                    extra: Extra::default(),
                },
            });
        }
        result.items.push(item);
    }
    Ok(result)
}

/// Google writes apps as `android://<hash>@com.example.app/`.
fn address_of(raw: &str) -> String {
    raw.strip_prefix("android://")
        .and_then(|it| it.split_once('@'))
        .map_or_else(
            || raw.to_owned(),
            |(_, app)| format!("androidapp://{}", app.trim_end_matches('/')),
        )
}

fn host_of(address: &str) -> String {
    let host = parse_uri(address).and_then(|it| it.host);
    let host = host.unwrap_or_else(|| address.to_owned());
    host.strip_prefix("www.").unwrap_or(&host).to_owned()
}
