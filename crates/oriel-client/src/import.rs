//! Takes the export of another password manager into the vault: all of it, or
//! nothing.

use std::collections::HashMap;

use oriel_domain::import::{self, ImportError};
use oriel_domain::models::{ItemData, ItemKind, Login, PasskeyAlgorithm, UnixMillis, VaultItem};
use oriel_domain::uri::parse_uri;
use oriel_store::Change;

use crate::vault::{Edit, LocalVault, VaultError, new_uuid, sites_of};

/// What a file would add. Holds its secrets, so drop it when the vault locks.
pub struct Import {
    items: Vec<VaultItem>,
    /// How many are in the vault already. They are left out.
    pub known: usize,
    /// Names of what this version cannot keep.
    pub lost: Vec<String>,
}

impl Import {
    /// How many new items there are of each kind, the most common kind first.
    #[must_use]
    pub fn kinds(&self) -> Vec<(ItemKind, usize)> {
        let mut kinds: Vec<(ItemKind, usize)> = Vec::new();
        for item in &self.items {
            let kind = item.data.kind();
            match kinds.iter_mut().find(|it| it.0 == kind) {
                Some(found) => found.1 += 1,
                None => kinds.push((kind, 1)),
            }
        }
        kinds.sort_by_key(|it| std::cmp::Reverse(it.1));
        kinds
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// It was exported with a password.
    #[error("the file needs its password")]
    PasswordNeeded,
    #[error("wrong password")]
    WrongPassword,
    /// Only the account that made it can open it.
    #[error("the file belongs to another account")]
    OtherAccount,
    #[error("not an export that this version knows")]
    Unknown,
    #[error(transparent)]
    Vault(#[from] VaultError),
}
impl From<ImportError> for FileError {
    fn from(error: ImportError) -> Self {
        match error {
            ImportError::EncryptedExportRequiresPassword => Self::PasswordNeeded,
            ImportError::DecryptionFailed => Self::WrongPassword,
            ImportError::AccountRestrictedExportUnsupported => Self::OtherAccount,
            _ => Self::Unknown,
        }
    }
}

/// The hosts of a login, or its name if it has none.
fn places(name: &str, login: &Login) -> Vec<String> {
    let host = |uri: &str| parse_uri(uri).and_then(|it| it.host);
    let mut hosts: Vec<String> = login
        .uris
        .iter()
        .map(|it| host(&it.uri).unwrap_or_else(|| it.uri.clone()))
        .map(|it| it.strip_prefix("www.").unwrap_or(&it).to_owned())
        .collect();
    if hosts.is_empty() {
        hosts.push(name.to_owned());
    }
    hosts
}

/// Whether `old` has everything that `new` would bring.
fn covers(old: &VaultItem, new: &VaultItem) -> bool {
    let has_rest = |old: &VaultItem| {
        (new.notes.as_ref().is_none_or(|it| it.is_empty()) || new.notes == old.notes)
            && new.fields.iter().all(|it| old.fields.contains(it))
    };
    if !has_rest(old) {
        return false;
    }
    let (ItemData::Login(a), ItemData::Login(b)) = (&old.data, &new.data) else {
        return old.name == new.name && old.data == new.data;
    };
    let known = places(&old.name, a);
    a.username.as_deref().unwrap_or_default() == b.username.as_deref().unwrap_or_default()
        && a.password.clone().unwrap_or_default() == b.password.clone().unwrap_or_default()
        && places(&new.name, b).iter().all(|it| known.contains(it))
        && (b.totp.is_none() || a.totp == b.totp)
        && b.passkeys.iter().all(|it| {
            a.passkeys
                .iter()
                .any(|known| known.credential_id == it.credential_id)
        })
}

/// Items that could be the same have the same one of these.
fn bucket(item: &VaultItem) -> String {
    match &item.data {
        ItemData::Login(login) => format!("login:{}", login.username.as_deref().unwrap_or("")),
        _ => item.name.clone(),
    }
}

impl LocalVault {
    /// Reads a file, and stores nothing yet.
    pub fn read_import(
        &self,
        file: &str,
        password: Option<&str>,
        now_ms: i64,
    ) -> Result<Import, FileError> {
        let now = UnixMillis(now_ms);
        let found = import::import_file(file, password, now)?;
        // Any other JSON looks like an empty export.
        if found.items.is_empty() && found.lost.is_empty() {
            return Err(FileError::Unknown);
        }
        let folders = self.folders()?;
        let names: HashMap<&str, &str> = found
            .folders
            .iter()
            .filter_map(|it| Some((it.source_id.as_deref()?, it.folder.name.as_str())))
            .collect();

        let mut known: HashMap<String, Vec<VaultItem>> = HashMap::new();
        for listed in self.list(now_ms)?.items {
            if listed.summary.deleted_at.is_none()
                && let Ok((_, item)) = self.read(&listed.summary.id)
            {
                known.entry(bucket(&item)).or_default().push(item);
            }
        }

        let mut result = Import {
            items: Vec::new(),
            known: 0,
            lost: found.lost,
        };
        for mut item in found.items {
            // Was thrown away there.
            if item.deleted_at.is_some() {
                continue;
            }
            let like = known.entry(bucket(&item)).or_default();
            if like.iter().any(|it| covers(it, &item)) {
                result.known += 1;
                continue;
            }
            like.push(item.clone());
            // Oriel sorts with tags. A folder that is here already is used.
            if let Some(folder) = item.folder_id.take()
                && let Some(name) = names.get(folder.as_str()).filter(|it| !it.is_empty())
            {
                match folders.iter().find(|it| it.name == **name) {
                    Some(folder) => item.folder_id = Some(folder.id.clone()),
                    None => item.tags.push((*name).to_owned()),
                }
            }
            if let ItemData::Login(login) = &mut item.data {
                login.passkeys.retain(|it| {
                    !it.private_key.is_empty()
                        && !matches!(it.algorithm, PasskeyAlgorithm::Other(_))
                });
            }
            item.created_at = item.created_at.min(now);
            item.updated_at = item.updated_at.min(now);
            result.items.push(item);
        }
        Ok(result)
    }

    /// Stores everything at once. The next sync sends it. Returns the number of
    /// new items.
    pub fn import(&mut self, import: &Import, now_ms: i64) -> Result<usize, VaultError> {
        let enqueue = import.items.iter().map(|item| {
            let edit = Edit {
                id: new_uuid()?,
                item,
                expected_revision: 0,
                collection_id: None,
            };
            Ok((self.write_of(edit, now_ms)?, sites_of(item)))
        });
        let change = Change {
            enqueue: enqueue.collect::<Result<_, VaultError>>()?,
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(import.items.len())
    }
}
