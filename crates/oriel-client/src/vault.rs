//! The vault on this device: everything from the server, and the changes that
//! it does not have yet. Works without the server.

use std::path::Path;

use oriel_domain::SecretString;
use oriel_domain::models::{
    ItemData, ItemSummary, Login, LoginUri, PasswordHistoryEntry, TRASH_RETENTION_MS, UnixMillis,
    UriMatchRule, VaultItem,
};
use oriel_domain::totp::{TotpCode, totp_now};
use oriel_domain::uri::{EquivalentDomains, match_uris, parse_uri, registrable_domain};
use oriel_domain::webauthn::validate_rp_id;
use oriel_store::{Change, IncomingItem, QueuedWrite, StoreError, StoredItem, VaultStore};
use serde_json::Value;

use crate::detail::{ItemDetail, detail_of};
use crate::items::{open, open_item, seal};
use crate::{PasskeyHome, RecordRef, Session, SessionError};

const SCHEMA_VERSION: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    #[error("no such item")]
    NotFound,
    /// The user has to confirm who they are first.
    #[error("confirmation needed")]
    ConfirmationNeeded,
    #[error("invalid item")]
    Malformed,
    #[error("no such passkey or site")]
    Passkey,
    #[error("the vault on this device cannot be read or written")]
    Storage,
}

impl From<StoreError> for VaultError {
    fn from(_: StoreError) -> Self {
        Self::Storage
    }
}
impl From<SessionError> for VaultError {
    fn from(_: SessionError) -> Self {
        Self::Malformed
    }
}

/// An item with the changes that the server does not have yet.
pub(crate) struct LocalItem {
    pub id: String,
    pub revision: u64,
    pub collection_id: Option<String>,
    pub ciphertext: Vec<u8>,
    pub is_pending: bool,
}

/// A row of a list. Has no secrets.
#[derive(Clone)]
pub struct ListedItem {
    pub summary: ItemSummary,
    /// What an edit of this item has to name.
    pub revision: u64,
    /// The server does not have the last change yet.
    pub is_pending: bool,
}

pub struct ItemList {
    pub items: Vec<ListedItem>,
    /// Items that cannot be read. The rest of the vault stays usable.
    pub failed: Vec<String>,
}

pub struct NamedFolder {
    pub id: String,
    pub name: String,
}

/// An item that belongs to a site or an application.
pub struct SiteMatch {
    pub item: ListedItem,
    pub is_exact_host: bool,
    /// Saved for `https`, but the site is `http`. Warn before filling.
    pub is_downgrade: bool,
}

/// A passkey that can sign in.
pub struct ListedPasskey {
    pub item_id: String,
    pub item_name: String,
    pub credential_id: String,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
}

/// What a changed item needs.
pub(crate) struct Edit<'a> {
    pub id: String,
    pub item: &'a VaultItem,
    pub expected_revision: u64,
    pub collection_id: Option<String>,
}

pub struct LocalVault {
    pub(crate) session: Session,
    pub(crate) store: VaultStore,
    user_id: String,
}

/// A random UUID, which names items, changes and devices.
pub fn new_uuid() -> Result<String, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Storage)?;
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok([
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    ]
    .join("-"))
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(at, it)| match at {
            8 | 13 | 18 | 23 => it == '-',
            _ => it.is_ascii_hexdigit(),
        })
}

/// Addresses of an item for the index.
pub(crate) fn sites_of(item: &VaultItem) -> Vec<String> {
    let ItemData::Login(login) = &item.data else {
        return Vec::new();
    };
    let uris = login.uris.iter().map(|uri| match uri.match_rule {
        // Says nothing about the domain, so the index cannot either.
        Some(UriMatchRule::Regex) => String::new(),
        _ => uri.uri.clone(),
    });
    let passkeys = login.passkeys.iter().map(|it| it.rp_id.clone());
    uris.chain(passkeys).collect()
}

impl LocalVault {
    /// Opens or creates the vault of `user_id` at `path`.
    pub fn open(
        session: Session,
        user_id: &str,
        path: impl AsRef<Path>,
    ) -> Result<Self, VaultError> {
        let store = VaultStore::open(path, session.user_key())?;
        Ok(Self {
            session,
            store,
            user_id: user_id.to_owned(),
        })
    }

    #[must_use]
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.session
    }

    pub(crate) fn record(&self, item_id: &str) -> RecordRef {
        RecordRef::new(&self.user_id, item_id, "item")
    }

    fn local(&self, id: &str) -> Result<Option<LocalItem>, VaultError> {
        if let Some(write) = self.store.queued_write(id)? {
            return Ok(write.ciphertext.map(|ciphertext| LocalItem {
                id: write.item_id,
                revision: write.expected_revision,
                collection_id: write.collection_id,
                ciphertext,
                is_pending: true,
            }));
        }
        Ok(self
            .store
            .item(id)?
            .filter(|it| it.deleted_at.is_none())
            .map(|it| LocalItem {
                id: it.item_id,
                revision: it.revision,
                collection_id: it.collection_id,
                ciphertext: it.ciphertext,
                is_pending: false,
            }))
    }

    pub(crate) fn read(&self, id: &str) -> Result<(LocalItem, VaultItem), VaultError> {
        let local = self.local(id)?.ok_or(VaultError::NotFound)?;
        let item = open_item(&self.session, &self.record(id), &local.ciphertext)?;
        Ok((local, item))
    }

    /// Reads something that `reprompt` protects.
    fn read_confirmed(
        &self,
        id: &str,
        is_confirmed: bool,
    ) -> Result<(LocalItem, VaultItem), VaultError> {
        let (local, item) = self.read(id)?;
        if item.reprompt && !is_confirmed {
            return Err(VaultError::ConfirmationNeeded);
        }
        Ok((local, item))
    }

    fn listed(&self, it: &LocalItem) -> Result<ListedItem, VaultError> {
        let item = open_item(&self.session, &self.record(&it.id), &it.ciphertext)?;
        Ok(ListedItem {
            summary: ItemSummary::new(&it.id, &item),
            revision: it.revision,
            is_pending: it.is_pending,
        })
    }

    /// Every item, also those in the trash, which have `deleted_at`.
    pub fn list(&self, now_ms: i64) -> Result<ItemList, VaultError> {
        let mut result = ItemList {
            items: Vec::new(),
            failed: Vec::new(),
        };
        let mut queue = self.store.queue()?;
        let mut add = |it: &LocalItem, deleted_at: Option<i64>| match self.listed(it) {
            Ok(mut listed) => {
                listed.summary.deleted_at = deleted_at.map(UnixMillis);
                result.items.push(listed);
            }
            Err(_) => result.failed.push(it.id.clone()),
        };
        for stored in self.store.items()? {
            let write = queue
                .iter()
                .position(|it| it.item_id == stored.item_id)
                .map(|at| queue.swap_remove(at));
            let (deleted_at, local) = match write {
                Some(QueuedWrite {
                    ciphertext: Some(ciphertext),
                    expected_revision: revision,
                    ..
                }) => (None, (ciphertext, revision, true)),
                Some(write) => (
                    Some(write.queued_at),
                    (stored.ciphertext, stored.revision, true),
                ),
                None => (
                    stored.deleted_at,
                    (stored.ciphertext, stored.revision, false),
                ),
            };
            // The server has forgotten these, without telling anybody.
            if deleted_at.is_some_and(|it| now_ms.saturating_sub(it) >= TRASH_RETENTION_MS) {
                continue;
            }
            let (ciphertext, revision, is_pending) = local;
            let item = LocalItem {
                id: stored.item_id,
                revision,
                collection_id: None,
                ciphertext,
                is_pending,
            };
            add(&item, deleted_at);
        }
        // Items that the server has never seen.
        for write in queue {
            if let Some(ciphertext) = write.ciphertext {
                let item = LocalItem {
                    id: write.item_id,
                    revision: write.expected_revision,
                    collection_id: None,
                    ciphertext,
                    is_pending: true,
                };
                add(&item, None);
            }
        }
        Ok(result)
    }

    pub fn folders(&self) -> Result<Vec<NamedFolder>, VaultError> {
        let mut folders: Vec<NamedFolder> = self
            .store
            .folders()?
            .into_iter()
            .filter(|it| it.deleted_at.is_none())
            .filter_map(|it| {
                let record = RecordRef::new(&self.user_id, &it.folder_id, "folder");
                let text = open(&self.session, &record, &it.ciphertext).ok()?;
                let value: Value = serde_json::from_slice(text.expose()).ok()?;
                Some(NamedFolder {
                    id: it.folder_id,
                    name: value.get("name")?.as_str()?.to_owned(),
                })
            })
            .collect();
        folders.sort_by_cached_key(|it| it.name.to_lowercase());
        Ok(folders)
    }

    /// What a screen shows about an item. Secrets are only named.
    pub fn detail(&self, id: &str) -> Result<ItemDetail, VaultError> {
        let (local, item) = self.read(id)?;
        Ok(detail_of(&item, self.listed(&local)?))
    }

    /// One value, see [`Session::decrypt_item_field`].
    pub fn field(&self, id: &str, name: &str, is_confirmed: bool) -> Result<String, VaultError> {
        let (local, _) = self.read_confirmed(id, is_confirmed || name == "username")?;
        Ok(self
            .session
            .decrypt_item_field(&local.ciphertext, &self.record(id), name)?)
    }

    pub fn totp(&self, id: &str, now_unix: u64, confirmed: bool) -> Result<TotpCode, VaultError> {
        let seed = SecretString::new(self.field(id, "totp", confirmed)?);
        totp_now(seed.expose(), now_unix).map_err(|_| VaultError::Malformed)
    }

    /// The JSON of an item for editing, with everything that this build does
    /// not know. The keys of its passkeys are empty.
    pub fn draft(&self, id: &str, is_confirmed: bool) -> Result<String, VaultError> {
        let (local, _) = self.read_confirmed(id, is_confirmed)?;
        Ok(self
            .session
            .decrypt_item(&local.ciphertext, &self.record(id))?)
    }

    /// Items that belong to an address, `androidapp://` included. The best come
    /// first. Reads only these few items.
    pub fn matches(&self, address: &str) -> Result<Vec<SiteMatch>, VaultError> {
        let known = EquivalentDomains::builtin();
        let mut sites = vec![address.to_owned()];
        if let Some(domain) = parse_uri(address)
            .and_then(|it| it.host)
            .and_then(|host| registrable_domain(&host))
        {
            sites.extend(known.equivalents_of(&domain));
        }
        let mut found = Vec::new();
        for id in self.store.item_ids_for(&sites)? {
            let Some(local) = self.local(&id)? else {
                continue;
            };
            let Ok(item) = self.listed(&local) else {
                continue;
            };
            let uris = &item.summary.uris;
            if let Some(best) = match_uris(address, uris, UriMatchRule::BaseDomain, &known).best() {
                found.push(SiteMatch {
                    is_exact_host: best.exact_host_match,
                    is_downgrade: best.scheme_downgrade,
                    item,
                });
            }
        }
        found.sort_by_cached_key(|it| {
            let summary = &it.item.summary;
            (
                it.is_downgrade,
                !it.is_exact_host,
                !summary.favorite,
                summary.name.to_lowercase(),
            )
        });
        Ok(found)
    }

    pub(crate) fn write_of(&self, edit: Edit<'_>, now_ms: i64) -> Result<QueuedWrite, VaultError> {
        let json = edit.item.to_json().map_err(|_| VaultError::Malformed)?;
        Ok(QueuedWrite {
            ciphertext: Some(seal(&self.session, &self.record(&edit.id), json.expose())?),
            item_id: edit.id,
            write_id: new_uuid()?,
            expected_revision: edit.expected_revision,
            // The server only takes UUIDs.
            folder_id: edit.item.folder_id.clone().filter(|it| is_uuid(it)),
            collection_id: edit.collection_id,
            schema_version: SCHEMA_VERSION,
            queued_at: now_ms,
        })
    }

    fn enqueue(&mut self, edit: Edit<'_>, now_ms: i64) -> Result<(), VaultError> {
        let sites = sites_of(edit.item);
        let change = Change {
            enqueue: vec![(self.write_of(edit, now_ms)?, sites)],
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(())
    }

    /// Stores a new item and returns its ID. The next sync sends it.
    pub fn create(&mut self, json: &str, now_ms: i64) -> Result<String, VaultError> {
        let mut item = VaultItem::from_json(json.as_bytes()).map_err(|_| VaultError::Malformed)?;
        if let ItemData::Login(login) = &mut item.data {
            // Only `create_passkey` makes these.
            login.passkeys.clear();
        }
        (item.item_version, item.deleted_at) = (1, None);
        (item.created_at, item.updated_at) = (UnixMillis(now_ms), UnixMillis(now_ms));
        self.create_item(&item, now_ms)
    }

    fn create_item(&mut self, item: &VaultItem, now_ms: i64) -> Result<String, VaultError> {
        let id = new_uuid()?;
        let edit = Edit {
            id: id.clone(),
            item,
            expected_revision: 0,
            collection_id: None,
        };
        self.enqueue(edit, now_ms)?;
        Ok(id)
    }

    /// Stores an edited [`LocalVault::draft`]. `revision` is the one that the
    /// user was looking at. If somebody else has changed the item since then,
    /// the next sync keeps both.
    ///
    /// Passkeys, attachments and earlier passwords stay as they are, whatever
    /// the draft says.
    pub fn update(
        &mut self,
        id: &str,
        revision: u64,
        json: &str,
        is_confirmed: bool,
        now_ms: i64,
    ) -> Result<(), VaultError> {
        let (local, before) = self.read_confirmed(id, is_confirmed)?;
        let mut item = VaultItem::from_json(json.as_bytes()).map_err(|_| VaultError::Malformed)?;
        if item.data.kind() != before.data.kind() {
            return Err(VaultError::Malformed);
        }
        let now = UnixMillis(now_ms);
        item.password_history = before.password_history;
        item.attachments = before.attachments;
        item.created_at = before.created_at;
        item.deleted_at = None;
        item.item_version = before.item_version;
        if let (ItemData::Login(login), ItemData::Login(old)) = (&mut item.data, before.data) {
            login.passkeys = old.passkeys;
            let old_password = old.password.unwrap_or_default();
            if login.password.clone().unwrap_or_default() != old_password {
                login.password_changed_at = Some(now);
                if !old_password.is_empty() {
                    let entry = PasswordHistoryEntry {
                        password: old_password,
                        field: None,
                        replaced_at: now,
                        extra: Default::default(),
                    };
                    item.password_history.insert(0, entry);
                }
            }
        }
        item.touch(now).map_err(|_| VaultError::Malformed)?;
        let edit = Edit {
            id: id.to_owned(),
            item: &item,
            expected_revision: revision,
            collection_id: local.collection_id,
        };
        self.enqueue(edit, now_ms)
    }

    /// Moves an item to the trash.
    pub fn trash(&mut self, id: &str, now_ms: i64) -> Result<(), VaultError> {
        let local = self.local(id)?.ok_or(VaultError::NotFound)?;
        let write = QueuedWrite {
            item_id: local.id,
            write_id: new_uuid()?,
            expected_revision: local.revision,
            folder_id: None,
            collection_id: None,
            schema_version: SCHEMA_VERSION,
            ciphertext: None,
            queued_at: now_ms,
        };
        let change = Change {
            enqueue: vec![(write, Vec::new())],
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(())
    }

    /// Takes an item out of the trash.
    pub fn restore(&mut self, id: &str, now_ms: i64) -> Result<(), VaultError> {
        let stored = self.store.item(id)?.ok_or(VaultError::NotFound)?;
        let is_queued = matches!(self.store.queued_write(id)?, Some(it) if it.ciphertext.is_none());
        if stored.deleted_at.is_none() && !is_queued {
            return Err(VaultError::NotFound);
        }
        let mut item = open_item(&self.session, &self.record(id), &stored.ciphertext)?;
        item.deleted_at = None;
        item.touch(UnixMillis(now_ms))
            .map_err(|_| VaultError::Malformed)?;
        let edit = Edit {
            id: id.to_owned(),
            item: &item,
            expected_revision: stored.revision,
            collection_id: stored.collection_id,
        };
        self.enqueue(edit, now_ms)
    }

    /// The passkeys for a relying party. `allowed` are the credentials that it
    /// accepts, or empty for any that can be found without naming it.
    pub fn passkeys(
        &self,
        rp_id: &str,
        allowed: &[String],
    ) -> Result<Vec<ListedPasskey>, VaultError> {
        let mut found = Vec::new();
        for id in self.store.item_ids_for(&[rp_id.to_owned()])? {
            let Ok((_, item)) = self.read(&id) else {
                continue;
            };
            let ItemData::Login(login) = item.data else {
                continue;
            };
            for passkey in login.passkeys {
                let is_wanted = if allowed.is_empty() {
                    passkey.discoverable
                } else {
                    allowed.contains(&passkey.credential_id)
                };
                if passkey.rp_id == rp_id && is_wanted {
                    found.push(ListedPasskey {
                        item_id: id.clone(),
                        item_name: item.name.clone(),
                        credential_id: passkey.credential_id,
                        user_name: passkey.user_name,
                        user_display_name: passkey.user_display_name,
                    });
                }
            }
        }
        Ok(found)
    }

    /// Makes a passkey in a login that exists, or in a new one called after the
    /// site. It is stored before this returns the answer for the site.
    pub fn create_passkey(
        &mut self,
        item_id: Option<&str>,
        origin: &str,
        request_json: &str,
        now_ms: i64,
    ) -> Result<String, VaultError> {
        let request: Value =
            serde_json::from_str(request_json).map_err(|_| VaultError::Malformed)?;
        let text = |name: &str| request.get(name).and_then(Value::as_str);
        if text("origin") != Some(origin) {
            return Err(VaultError::Passkey);
        }
        let (id, revision, collection_id, previous) = match item_id {
            Some(id) => {
                let local = self.local(id)?.ok_or(VaultError::NotFound)?;
                let LocalItem {
                    revision,
                    collection_id,
                    ciphertext,
                    ..
                } = local;
                (id.to_owned(), revision, collection_id, Some(ciphertext))
            }
            None => (new_uuid()?, 0, None, None),
        };
        let rp_id = validate_rp_id(origin, text("rp_id")).map_err(|_| VaultError::Passkey)?;
        let name = text("rp_name").filter(|it| !it.trim().is_empty());
        let login = Login {
            username: text("user_name").map(str::to_owned),
            uris: vec![LoginUri {
                uri: format!("https://{rp_id}"),
                ..LoginUri::default()
            }],
            ..Login::default()
        };
        let new_item = VaultItem::new(
            name.unwrap_or(&rp_id).to_owned(),
            ItemData::Login(login),
            UnixMillis(now_ms),
        );
        let json = new_item.to_json().map_err(|_| VaultError::Malformed)?;
        let new_json = std::str::from_utf8(json.expose()).map_err(|_| VaultError::Malformed)?;
        let home = previous
            .as_deref()
            .map_or(PasskeyHome::New(new_json), PasskeyHome::Existing);
        let record = self.record(&id);
        let created = self
            .session
            .webauthn_create(&record, &home, request_json, now_ms)
            .map_err(|_| VaultError::Passkey)?;
        let item = open_item(&self.session, &record, &created.ciphertext)?;
        let edit = Edit {
            id,
            item: &item,
            expected_revision: revision,
            collection_id,
        };
        self.enqueue(edit, now_ms)?;
        Ok(created.response_json)
    }

    /// Signs in with a passkey.
    pub fn use_passkey(
        &self,
        item_id: &str,
        credential_id: &str,
        request_json: &str,
    ) -> Result<String, VaultError> {
        let local = self.local(item_id)?.ok_or(VaultError::NotFound)?;
        self.session
            .webauthn_get(
                &self.record(item_id),
                &local.ciphertext,
                credential_id,
                request_json,
            )
            .map_err(|_| VaultError::Passkey)
    }

    /// How many changes the server does not have yet.
    pub fn pending_count(&self) -> Result<usize, VaultError> {
        Ok(self.store.queue()?.len())
    }

    /// Verifies the log of refused changes. Returns the number of its entries.
    pub fn verify_audit_chain(&self) -> Result<usize, VaultError> {
        Ok(self.store.verify_audit_chain()?)
    }

    /// An item from the server, with what the store needs to know about it.
    pub(crate) fn incoming(&self, item: StoredItem, is_answer: bool) -> IncomingItem {
        let opened = open_item(&self.session, &self.record(&item.item_id), &item.ciphertext).ok();
        IncomingItem {
            item_version: opened.as_ref().map(|it| it.item_version),
            sites: opened.as_ref().map(sites_of).unwrap_or_default(),
            item,
            is_answer,
        }
    }
}
