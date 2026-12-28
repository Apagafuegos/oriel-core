//! Folders and tags, and changes to many items at once. Each change is stored
//! completely or not at all, and the next sync sends it.
//!
//! None of this shows a secret, so it needs no confirmation.

use std::collections::HashSet;

use oriel_domain::models::{Folder, UnixMillis, VaultItem};
use oriel_store::{Change, QueuedFolder, QueuedWrite};

use crate::RecordRef;
use crate::items::{open, seal};
use crate::vault::{Edit, LocalVault, NamedFolder, SCHEMA_VERSION, VaultError, new_uuid, sites_of};

/// How many items are sorted differently. What is empty stays as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Arrange {
    pub add_tags: Vec<String>,
    pub remove_tags: Vec<String>,
    /// `Some(None)` takes the items out of their folders.
    pub folder: Option<Option<String>>,
    pub favorite: Option<bool>,
}

impl Arrange {
    fn apply(&self, item: &mut VaultItem) {
        item.tags.retain(|it| !self.remove_tags.contains(it));
        for tag in &self.add_tags {
            if !item.tags.contains(tag) {
                item.tags.push(tag.clone());
            }
        }
        if let Some(folder) = &self.folder {
            item.folder_id.clone_from(folder);
        }
        item.favorite = self.favorite.unwrap_or(item.favorite);
    }
}

/// A folder with the changes that the server does not have yet.
struct LocalFolder {
    id: String,
    revision: u64,
    folder: Folder,
}

/// A name as people mean it. Without one, nothing can be called so.
fn name_of(text: &str) -> Result<&str, VaultError> {
    let name = text.trim();
    (!name.is_empty())
        .then_some(name)
        .ok_or(VaultError::Malformed)
}

fn is_same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

impl LocalVault {
    /// Folders that can be read. The server cannot delete one, so a deleted
    /// folder is an envelope with nothing in it.
    fn local_folders(&self) -> Result<Vec<LocalFolder>, VaultError> {
        let queue = self.store.folder_queue()?;
        let queued: HashSet<_> = queue.iter().map(|it| it.folder_id.clone()).collect();
        let stored = self.store.folders()?.into_iter();
        let stored = stored
            .filter(|it| it.deleted_at.is_none() && !queued.contains(&it.folder_id))
            .map(|it| (it.folder_id, it.revision, it.ciphertext));
        let queue = queue.into_iter();
        let queue = queue.map(|it| (it.folder_id, it.expected_revision, it.ciphertext));
        let read = |(id, revision, ciphertext): (String, u64, Vec<u8>)| {
            let text = open(&self.session, &self.folder_record(&id), &ciphertext).ok()?;
            Some(LocalFolder {
                folder: serde_json::from_slice(text.expose()).ok()?,
                id,
                revision,
            })
        };
        Ok(stored.chain(queue).filter_map(read).collect())
    }

    fn folder_record(&self, id: &str) -> RecordRef {
        RecordRef::new(self.user_id(), id, "folder")
    }

    /// By name.
    pub fn folders(&self) -> Result<Vec<NamedFolder>, VaultError> {
        let folders = self.local_folders()?.into_iter().map(|it| NamedFolder {
            id: it.id,
            name: it.folder.name,
        });
        let mut folders: Vec<_> = folders.collect();
        folders.sort_by_cached_key(|it| it.name.to_lowercase());
        Ok(folders)
    }

    /// `None` deletes it.
    fn folder_write(
        &self,
        id: &str,
        revision: u64,
        folder: Option<&Folder>,
        now_ms: i64,
    ) -> Result<QueuedFolder, VaultError> {
        let json = folder.map(serde_json::to_vec).transpose();
        let json = json.map_err(|_| VaultError::Malformed)?.unwrap_or_default();
        Ok(QueuedFolder {
            ciphertext: seal(&self.session, &self.folder_record(id), &json)?,
            folder_id: id.to_owned(),
            write_id: new_uuid()?,
            expected_revision: revision,
            schema_version: SCHEMA_VERSION,
            queued_at: now_ms,
        })
    }

    /// Returns the ID of the folder. One that is called so already is used.
    pub fn create_folder(&mut self, name: &str, now_ms: i64) -> Result<String, VaultError> {
        let name = name_of(name)?;
        let mut known = self.local_folders()?.into_iter();
        if let Some(folder) = known.find(|it| is_same(&it.folder.name, name)) {
            return Ok(folder.id);
        }
        let folder = Folder {
            schema_version: 1,
            item_version: 1,
            created_at: UnixMillis(now_ms),
            updated_at: UnixMillis(now_ms),
            name: name.to_owned(),
            extra: Default::default(),
        };
        let id = new_uuid()?;
        let change = Change {
            enqueue_folders: vec![self.folder_write(&id, 0, Some(&folder), now_ms)?],
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(id)
    }

    /// If another folder is called so already, everything moves there. Returns
    /// the ID of the folder that has the name now.
    pub fn rename_folder(
        &mut self,
        id: &str,
        name: &str,
        now_ms: i64,
    ) -> Result<String, VaultError> {
        let name = name_of(name)?;
        let folders = self.local_folders()?;
        let other = folders
            .iter()
            .find(|it| it.id != id && is_same(&it.folder.name, name));
        if let Some(other) = other {
            self.empty_folder(id, Some(&other.id), now_ms)?;
            return Ok(other.id.clone());
        }
        let found = folders.into_iter().find(|it| it.id == id);
        let mut found = found.ok_or(VaultError::NotFound)?;
        if found.folder.name != name {
            name.clone_into(&mut found.folder.name);
            found.folder.item_version = found.folder.item_version.saturating_add(1);
            found.folder.updated_at = UnixMillis(now_ms);
            let write = self.folder_write(id, found.revision, Some(&found.folder), now_ms)?;
            let change = Change {
                enqueue_folders: vec![write],
                ..Change::default()
            };
            self.store.commit(&change, now_ms)?;
        }
        Ok(id.to_owned())
    }

    /// The items in it stay, without a folder.
    pub fn delete_folder(&mut self, id: &str, now_ms: i64) -> Result<(), VaultError> {
        self.empty_folder(id, None, now_ms)
    }

    fn empty_folder(&mut self, id: &str, to: Option<&str>, now_ms: i64) -> Result<(), VaultError> {
        let mut folders = self.local_folders()?.into_iter();
        let folder = folders.find(|it| it.id == id).ok_or(VaultError::NotFound)?;
        let ids = self.ids(now_ms)?;
        let (enqueue, _) = self.rewrite(&ids, now_ms, |item| {
            if item.folder_id.as_deref() == Some(id) {
                item.folder_id = to.map(str::to_owned);
            }
        })?;
        let change = Change {
            enqueue_folders: vec![self.folder_write(id, folder.revision, None, now_ms)?],
            enqueue,
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(())
    }

    /// Of every item outside the trash that can be read.
    fn ids(&self, now_ms: i64) -> Result<Vec<String>, VaultError> {
        let items = self.list(now_ms)?.items.into_iter();
        let kept = items.filter(|it| it.summary.deleted_at.is_none());
        Ok(kept.map(|it| it.summary.id).collect())
    }

    /// The writes for those items that `edit` changes, and how many these are.
    /// Leaves out what somebody has deleted meanwhile.
    #[allow(clippy::type_complexity)]
    fn rewrite(
        &self,
        ids: &[String],
        now_ms: i64,
        edit: impl Fn(&mut VaultItem),
    ) -> Result<(Vec<(QueuedWrite, Vec<String>)>, usize), VaultError> {
        let mut writes = Vec::new();
        for id in ids {
            let (local, before) = match self.read(id) {
                Err(VaultError::NotFound) => continue,
                it => it?,
            };
            let mut item = before.clone();
            edit(&mut item);
            if item == before {
                continue;
            }
            item.touch(UnixMillis(now_ms))
                .map_err(|_| VaultError::Malformed)?;
            let edit = Edit {
                id: local.id,
                item: &item,
                expected_revision: local.revision,
                collection_id: local.collection_id,
            };
            writes.push((self.write_of(edit, now_ms)?, sites_of(&item)));
        }
        let count = writes.len();
        Ok((writes, count))
    }

    fn rewrite_all(
        &mut self,
        ids: &[String],
        now_ms: i64,
        edit: impl Fn(&mut VaultItem),
    ) -> Result<usize, VaultError> {
        let (enqueue, count) = self.rewrite(ids, now_ms, edit)?;
        let change = Change {
            enqueue,
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(count)
    }

    /// Sorts many items at once. Returns how many it has changed.
    pub fn arrange(
        &mut self,
        ids: &[String],
        change: &Arrange,
        now_ms: i64,
    ) -> Result<usize, VaultError> {
        self.rewrite_all(ids, now_ms, |item| change.apply(item))
    }

    /// Moves many items to the trash. Returns how many there were.
    pub fn trash_all(&mut self, ids: &[String], now_ms: i64) -> Result<usize, VaultError> {
        let mut enqueue = Vec::new();
        for id in ids {
            match self.trash_of(id, now_ms) {
                Err(VaultError::NotFound) => {}
                it => enqueue.push((it?, Vec::new())),
            }
        }
        let count = enqueue.len();
        let change = Change {
            enqueue,
            ..Change::default()
        };
        self.store.commit(&change, now_ms)?;
        Ok(count)
    }

    /// Gives a tag another name on every item. If there is a tag with that name
    /// already, the two become one. Returns the name that it has now.
    pub fn rename_tag(&mut self, tag: &str, name: &str, now_ms: i64) -> Result<String, VaultError> {
        let name = name_of(name)?;
        let items = self.list(now_ms)?.items;
        let kept = items.iter().filter(|it| it.summary.deleted_at.is_none());
        let mut known = kept.flat_map(|it| &it.summary.tags);
        // Another spelling of the tag itself is what the user wants to change.
        let known = known.find(|it| *it != tag && is_same(it, name));
        let name = known.map_or(name, String::as_str).to_owned();
        let ids = self.ids(now_ms)?;
        self.rewrite_all(&ids, now_ms, |item| {
            let Some(at) = item.tags.iter().position(|it| it == tag) else {
                return;
            };
            if tag != name && item.tags.contains(&name) {
                item.tags.retain(|it| it != tag);
            } else {
                item.tags[at].clone_from(&name);
            }
        })?;
        Ok(name)
    }

    /// Takes a tag from every item. Returns how many had it.
    pub fn delete_tag(&mut self, tag: &str, now_ms: i64) -> Result<usize, VaultError> {
        let ids = self.ids(now_ms)?;
        let change = Arrange {
            remove_tags: vec![tag.to_owned()],
            ..Arrange::default()
        };
        self.arrange(&ids, &change, now_ms)
    }
}
