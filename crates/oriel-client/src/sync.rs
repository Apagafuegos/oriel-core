//! Sends the queued changes and brings those of the server. The server accepts
//! a change only to the revision that was edited. If somebody else was faster,
//! their version stays and ours becomes a new item, so that none is ever lost.

use std::collections::HashSet;

use oriel_domain::models::{ItemData, UnixMillis, VaultItem};
use oriel_store::{
    Answered, Change, QueuedFolder, QueuedWrite, StoreError, StoredFolder, StoredItem,
};
use serde::Deserialize;
use serde_json::json;

use crate::items::open_item;
use crate::request::{self, ApiRequest, encode, parse};
use crate::vault::{Edit, new_uuid, sites_of};
use crate::{LocalVault, VaultError};

const PAGE_SIZE: u32 = 500;
/// The browser extension uses the same one.
const LABEL: &str = "(conflict copy)";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    /// 0 without an answer. Everything queued stays, so try again later.
    #[error("the server answered with {0}")]
    Server(u16),
    #[error(transparent)]
    Vault(#[from] VaultError),
}
impl From<StoreError> for SyncError {
    fn from(error: StoreError) -> Self {
        Self::Vault(error.into())
    }
}
impl From<crate::SessionError> for SyncError {
    fn from(error: crate::SessionError) -> Self {
        Self::Vault(error.into())
    }
}

#[derive(Deserialize)]
struct ItemAnswer {
    id: String,
    folder_id: Option<String>,
    collection_id: Option<String>,
    revision_id: u64,
    schema_version: i32,
    #[serde(with = "request::base64")]
    envelope: Vec<u8>,
    deleted_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}
impl From<ItemAnswer> for StoredItem {
    fn from(it: ItemAnswer) -> Self {
        Self {
            item_id: it.id.to_ascii_lowercase(),
            folder_id: it.folder_id,
            collection_id: it.collection_id,
            ciphertext: it.envelope,
            revision: it.revision_id,
            schema_version: it.schema_version,
            deleted_at: it.deleted_at,
            created_at: it.created_at,
            updated_at: it.updated_at,
        }
    }
}
#[derive(Deserialize)]
struct FolderAnswer {
    id: String,
    revision_id: u64,
    schema_version: i32,
    #[serde(with = "request::base64")]
    envelope: Vec<u8>,
    deleted_at: Option<i64>,
    updated_at: i64,
}
impl From<FolderAnswer> for StoredFolder {
    fn from(it: FolderAnswer) -> Self {
        Self {
            folder_id: it.id.to_ascii_lowercase(),
            ciphertext: it.envelope,
            revision: it.revision_id,
            schema_version: it.schema_version,
            deleted_at: it.deleted_at,
            updated_at: it.updated_at,
        }
    }
}
#[derive(Deserialize)]
struct Page {
    items: Vec<ItemAnswer>,
    folders: Vec<FolderAnswer>,
    latest_revision: u64,
    has_more: bool,
}
#[derive(Deserialize)]
struct Deleted {
    revision_id: u64,
    deleted_at: i64,
}
#[derive(Deserialize)]
struct Conflict {
    current_revision: u64,
    #[serde(with = "request::base64")]
    current_envelope: Vec<u8>,
}

enum Sent {
    Item(QueuedWrite),
    Folder(QueuedFolder),
}

enum Phase {
    Push,
    Pull { since: u64 },
    Done,
}

/// One sync. Ask for a request, send it, give the answer, until there is none.
/// The vault may change between any two steps.
pub struct Sync {
    phase: Phase,
    sent: Option<Sent>,
    /// Stay queued until the next sync, so that no answer can keep us busy
    /// forever.
    settled: HashSet<String>,
    retried: HashSet<String>,
    has_news: bool,
}

impl Default for Sync {
    fn default() -> Self {
        Self::new()
    }
}

fn answered(write: &QueuedWrite, revision: u64) -> Vec<Answered> {
    vec![Answered {
        item_id: write.item_id.clone(),
        write_id: write.write_id.clone(),
        revision,
    }]
}

impl Sync {
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: Phase::Push,
            sent: None,
            settled: HashSet::new(),
            retried: HashSet::new(),
            has_news: false,
        }
    }

    /// Whether this sync has changed anything on this device.
    #[must_use]
    pub const fn has_news(&self) -> bool {
        self.has_news
    }

    /// The next request, or `None` at the end.
    pub fn next(&mut self, vault: &LocalVault) -> Result<Option<ApiRequest>, SyncError> {
        if let Phase::Push = self.phase {
            // The server refuses an item in a folder that it does not know.
            let mut folders = vault.store.folder_queue()?.into_iter();
            if let Some(write) = folders.find(|it| !self.settled.contains(&it.folder_id)) {
                let request = folder_request_of(&write);
                self.sent = Some(Sent::Folder(write));
                return Ok(Some(request));
            }
            let mut queue = vault.store.queue()?.into_iter();
            if let Some(write) = queue.find(|it| !self.settled.contains(&it.item_id)) {
                let request = request_of(&write);
                self.sent = Some(Sent::Item(write));
                return Ok(Some(request));
            }
            self.phase = Phase::Pull {
                since: vault.store.cursor()?,
            };
        }
        let Phase::Pull { since } = self.phase else {
            return Ok(None);
        };
        Ok(Some(ApiRequest {
            method: "GET",
            path: format!("/api/v1/sync?since={since}&limit={PAGE_SIZE}"),
            body: None,
        }))
    }

    /// Takes the answer. `status` is 0 if there was none.
    pub fn respond(
        &mut self,
        vault: &mut LocalVault,
        status: u16,
        body: &str,
        now_ms: i64,
    ) -> Result<(), SyncError> {
        match self.sent.take() {
            Some(Sent::Item(write)) => return self.pushed(vault, &write, status, body, now_ms),
            Some(Sent::Folder(write)) => {
                return self.pushed_folder(vault, write, status, body, now_ms);
            }
            None => {}
        }
        let Phase::Pull { since } = self.phase else {
            return Ok(());
        };
        let page: Page = parse(status, body).ok_or(SyncError::Server(status))?;
        // Without a newer revision, the same page would come again forever.
        if page.has_more && page.latest_revision <= since {
            return Err(SyncError::Server(502));
        }
        self.has_news |= !page.items.is_empty() || !page.folders.is_empty();
        let items = page.items.into_iter().map(StoredItem::from);
        let change = Change {
            items: items.map(|it| vault.incoming(it, false)).collect(),
            folders: page.folders.into_iter().map(StoredFolder::from).collect(),
            cursor: Some(page.latest_revision),
            ..Change::default()
        };
        vault.store.commit(&change, now_ms)?;
        self.phase = if page.has_more {
            Phase::Pull {
                since: page.latest_revision,
            }
        } else {
            Phase::Done
        };
        Ok(())
    }

    fn pushed(
        &mut self,
        vault: &mut LocalVault,
        write: &QueuedWrite,
        status: u16,
        body: &str,
        now_ms: i64,
    ) -> Result<(), SyncError> {
        let id = &write.item_id;
        if (200..300).contains(&status) {
            let (item, revision) = if write.ciphertext.is_some() {
                let answer: ItemAnswer = parse(status, body).ok_or(SyncError::Server(502))?;
                let item = StoredItem::from(answer);
                // The answer decides about this item only.
                if item.item_id != *id {
                    return Err(SyncError::Server(502));
                }
                let revision = item.revision;
                (Some(item), revision)
            } else {
                let answer: Deleted = parse(status, body).ok_or(SyncError::Server(502))?;
                let item = vault.store.item(id)?.map(|it| StoredItem {
                    revision: answer.revision_id,
                    deleted_at: Some(answer.deleted_at),
                    ..it
                });
                (item, answer.revision_id)
            };
            let change = Change {
                items: item
                    .map(|it| vault.incoming(it, true))
                    .into_iter()
                    .collect(),
                answered: answered(write, revision),
                ..Change::default()
            };
            vault.store.commit(&change, now_ms)?;
            return Ok(());
        }
        if ends_sync(status) {
            return Err(SyncError::Server(status));
        }
        let is_delete = write.ciphertext.is_none();
        let conflict = serde_json::from_value::<Conflict>(request::details(body)).ok();
        if !self.retried.insert(id.clone()) {
            self.settled.insert(id.clone());
            return Ok(());
        }
        match (status, conflict) {
            (404, _) if is_delete => {
                let change = Change {
                    answered: answered(write, 0),
                    ..Change::default()
                };
                vault.store.commit(&change, now_ms)?;
            }
            // Deleted for good on the server, but edited here.
            (404, _) if write.expected_revision > 0 => rebase(vault, write, 0, now_ms)?,
            // Created and deleted here, while the first answer got lost.
            (409, Some(conflict)) if is_delete && write.expected_revision == 0 => {
                rebase(vault, write, conflict.current_revision, now_ms)?;
            }
            (409, Some(conflict)) => {
                self.has_news = true;
                if let Some(copy) = resolve(vault, write, conflict, now_ms)? {
                    // A server that also refuses the copy would get copies of
                    // copies.
                    self.retried.insert(copy);
                }
            }
            _ => {
                self.settled.insert(id.clone());
            }
        }
        Ok(())
    }

    /// A folder is only a name, so the last change wins.
    fn pushed_folder(
        &mut self,
        vault: &mut LocalVault,
        write: QueuedFolder,
        status: u16,
        body: &str,
        now_ms: i64,
    ) -> Result<(), SyncError> {
        let id = write.folder_id.clone();
        if (200..300).contains(&status) {
            let answer: FolderAnswer = parse(status, body).ok_or(SyncError::Server(502))?;
            let folder = StoredFolder::from(answer);
            if folder.folder_id != id {
                return Err(SyncError::Server(502));
            }
            let change = Change {
                answered_folders: vec![Answered {
                    item_id: id,
                    write_id: write.write_id,
                    revision: folder.revision,
                }],
                folders: vec![folder],
                ..Change::default()
            };
            vault.store.commit(&change, now_ms)?;
            return Ok(());
        }
        if ends_sync(status) {
            return Err(SyncError::Server(status));
        }
        let conflict = serde_json::from_value::<Conflict>(request::details(body)).ok();
        let revision = match (status, conflict) {
            (409, Some(conflict)) => conflict.current_revision,
            // The server went back to a backup without it.
            (404, _) if write.expected_revision > 0 => 0,
            _ => {
                self.settled.insert(id);
                return Ok(());
            }
        };
        if !self.retried.insert(id.clone()) {
            self.settled.insert(id);
            return Ok(());
        }
        // An edit made since it was sent is newer, and gets its own answer.
        let mut queue = vault.store.folder_queue()?.into_iter();
        if queue.any(|it| it.write_id == write.write_id) {
            let change = Change {
                enqueue_folders: vec![QueuedFolder {
                    expected_revision: revision,
                    ..write
                }],
                ..Change::default()
            };
            vault.store.commit(&change, now_ms)?;
        }
        Ok(())
    }
}

/// Later requests would fail in the same way.
const fn ends_sync(status: u16) -> bool {
    matches!(status, 0 | 401 | 429) || status >= 500
}

fn folder_request_of(write: &QueuedFolder) -> ApiRequest {
    let body = json!({
        "expected_revision": write.expected_revision,
        "schema_version": write.schema_version,
        "envelope": encode(&write.ciphertext),
    });
    ApiRequest {
        method: "PUT",
        path: format!("/api/v1/vault/folders/{}", write.folder_id),
        body: Some(body.to_string()),
    }
}

fn request_of(write: &QueuedWrite) -> ApiRequest {
    let path = format!("/api/v1/vault/items/{}", write.item_id);
    match &write.ciphertext {
        None => ApiRequest {
            method: "DELETE",
            path: format!("{path}?expected_revision={}", write.expected_revision),
            body: None,
        },
        Some(ciphertext) => ApiRequest {
            method: "PUT",
            path,
            body: Some(
                json!({
                    "folder_id": write.folder_id,
                    "collection_id": write.collection_id,
                    "expected_revision": write.expected_revision,
                    "schema_version": write.schema_version,
                    "envelope": encode(ciphertext),
                })
                .to_string(),
            ),
        },
    }
}

/// Edited again since it was sent. That edit gets the same answer and is newer.
fn is_outdated(vault: &LocalVault, write: &QueuedWrite) -> Result<bool, SyncError> {
    let queued = vault.store.queued_write(&write.item_id)?;
    Ok(queued.is_none_or(|it| it.write_id != write.write_id))
}

fn sites_of_write(vault: &LocalVault, write: &QueuedWrite) -> Vec<String> {
    let record = vault.record(&write.item_id);
    write
        .ciphertext
        .as_ref()
        .and_then(|it| open_item(&vault.session, &record, it).ok())
        .map(|it| sites_of(&it))
        .unwrap_or_default()
}

/// Sends one change again with another revision.
fn rebase(
    vault: &mut LocalVault,
    write: &QueuedWrite,
    revision: u64,
    now_ms: i64,
) -> Result<(), SyncError> {
    if is_outdated(vault, write)? {
        return Ok(());
    }
    let sites = sites_of_write(vault, write);
    let write = QueuedWrite {
        expected_revision: revision,
        ..write.clone()
    };
    let change = Change {
        enqueue: vec![(write, sites)],
        ..Change::default()
    };
    vault.store.commit(&change, now_ms)?;
    Ok(())
}

/// Keeps both versions. Returns the ID of ours, or `None` if there is no edit
/// to keep.
fn resolve(
    vault: &mut LocalVault,
    write: &QueuedWrite,
    conflict: Conflict,
    now_ms: i64,
) -> Result<Option<String>, SyncError> {
    if is_outdated(vault, write)? {
        return Ok(None);
    }
    let id = &write.item_id;
    let record = vault.record(id);
    let read =
        |bytes: &[u8]| -> Option<VaultItem> { open_item(&vault.session, &record, bytes).ok() };
    let known = vault.store.item(id)?;
    let theirs = read(&conflict.current_envelope);
    let had = known.as_ref().and_then(|it| read(&it.ciphertext));
    // The server went back to a backup. Ours comes after everything it knows.
    if let (Some(theirs), Some(had)) = (&theirs, &had)
        && theirs.item_version < had.item_version
    {
        rebase(vault, write, conflict.current_revision, now_ms)?;
        return Ok(None);
    }
    // What the server has now, as far as it told us. The pull brings the rest.
    let current = StoredItem {
        ciphertext: conflict.current_envelope.clone(),
        revision: conflict.current_revision,
        ..known.unwrap_or_else(|| StoredItem {
            item_id: id.clone(),
            folder_id: None,
            collection_id: None,
            ciphertext: Vec::new(),
            revision: 0,
            schema_version: write.schema_version,
            deleted_at: None,
            created_at: now_ms,
            updated_at: now_ms,
        })
    };
    let mut change = Change {
        items: vec![vault.incoming(current, false)],
        answered: answered(write, conflict.current_revision),
        ..Change::default()
    };
    // Nobody asked to delete a version that they had not seen.
    let ours = write
        .ciphertext
        .as_ref()
        .filter(|it| **it != conflict.current_envelope);
    let Some(ours) = ours else {
        vault.store.commit(&change, now_ms)?;
        return Ok(None);
    };
    let mut mine = open_item(&vault.session, &record, ours)?;
    let mut enqueue = |edit: Edit<'_>| -> Result<(), SyncError> {
        let sites = sites_of(edit.item);
        change.enqueue.push((vault.write_of(edit, now_ms)?, sites));
        Ok(())
    };
    if let ItemData::Login(login) = &mut mine.data {
        let mut missing = std::mem::take(&mut login.passkeys);
        if let Some(mut theirs) = theirs
            && let ItemData::Login(their_login) = &mut theirs.data
        {
            missing.retain(|it| {
                !their_login
                    .passkeys
                    .iter()
                    .any(|known| known.credential_id == it.credential_id)
            });
            // A passkey cannot move to another item, and without it the user
            // may lose an account.
            if !missing.is_empty() {
                their_login.passkeys.append(&mut missing);
                theirs
                    .touch(UnixMillis(now_ms))
                    .map_err(|_| VaultError::Malformed)?;
                enqueue(Edit {
                    id: id.clone(),
                    item: &theirs,
                    expected_revision: conflict.current_revision,
                    collection_id: write.collection_id.clone(),
                })?;
            }
        } else {
            // Theirs cannot be read, so nothing can be added to it.
            login.passkeys = missing;
        }
    }
    let copy = new_uuid()?;
    mine.name = format!("{} {LABEL}", mine.name);
    enqueue(Edit {
        id: copy.clone(),
        item: &mine,
        expected_revision: 0,
        collection_id: None,
    })?;
    vault.store.commit(&change, now_ms)?;
    Ok(Some(copy))
}
