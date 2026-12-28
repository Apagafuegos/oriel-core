//! Encrypted records: what the server has, and the changes that it does not
//! have yet. Reading an item gives the change if there is one.

use oriel_domain::agent::hmac_domain_index;
use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};

use crate::audit::AuditEvent;
use crate::{StoreError, VaultStore};

/// Stands for all sites that have no registrable domain, such as addresses in
/// a private network, applications and regular expressions.
const NO_DOMAIN: &str = "no-domain.invalid";
const CURSOR: &str = "last_revision_id";

/// An item as the server has it. `ciphertext` is an envelope of its own, inside
/// the encrypted database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredItem {
    pub item_id: String,
    pub folder_id: Option<String>,
    pub collection_id: Option<String>,
    pub ciphertext: Vec<u8>,
    pub revision: u64,
    pub schema_version: i32,
    /// Milliseconds since 1970. Items in the trash stay here.
    pub deleted_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A folder as the server has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFolder {
    pub folder_id: String,
    pub ciphertext: Vec<u8>,
    pub revision: u64,
    pub schema_version: i32,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

/// A change that the server does not have yet. There is at most one for each
/// item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedWrite {
    pub item_id: String,
    /// Changes with every edit, so that an answer to an older one cannot remove
    /// a newer one.
    pub write_id: String,
    /// The revision that was edited. 0 for a new item.
    pub expected_revision: u64,
    pub folder_id: Option<String>,
    pub collection_id: Option<String>,
    pub schema_version: i32,
    /// `None` moves the item to the trash.
    pub ciphertext: Option<Vec<u8>>,
    pub queued_at: i64,
}

/// A change to a folder that the server does not have yet. There is at most one
/// for each folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedFolder {
    pub folder_id: String,
    /// As in [`QueuedWrite`].
    pub write_id: String,
    pub expected_revision: u64,
    pub schema_version: i32,
    pub ciphertext: Vec<u8>,
    pub queued_at: i64,
}

/// An item from the server.
#[derive(Debug, Clone)]
pub struct IncomingItem {
    pub item: StoredItem,
    /// The version inside the envelope. `None` if this build cannot read it.
    pub item_version: Option<u64>,
    /// Addresses of the item, for the index.
    pub sites: Vec<String>,
    /// The answer to a change of ours, which counts whatever is stored.
    pub is_answer: bool,
}

/// A queued change that the server has answered.
#[derive(Debug, Clone)]
pub struct Answered {
    pub item_id: String,
    pub write_id: String,
    /// What the server gave to the item. An edit made meanwhile builds on it.
    pub revision: u64,
}

/// Everything in here is stored, or nothing.
#[derive(Debug, Clone, Default)]
pub struct Change {
    pub items: Vec<IncomingItem>,
    pub folders: Vec<StoredFolder>,
    /// Like `answered`, with the ID of a folder.
    pub answered_folders: Vec<Answered>,
    pub enqueue_folders: Vec<QueuedFolder>,
    /// The revision up to which everything is here.
    pub cursor: Option<u64>,
    /// Handled before `enqueue`, which may replace the same change.
    pub answered: Vec<Answered>,
    /// With the addresses of the item, for the index.
    pub enqueue: Vec<(QueuedWrite, Vec<String>)>,
}

const ITEM: &str = "item_id, folder_id, collection_id, ciphertext, revision, schema_version, \
                    deleted_at, created_at, updated_at";
const FOLDER_WRITE: &str = "folder_id, write_id, expected_revision, schema_version, ciphertext, \
                            queued_at";
const WRITE: &str = "item_id, write_id, expected_revision, folder_id, collection_id, \
                     schema_version, ciphertext, queued_at";

fn failed<E>(_: E) -> StoreError {
    StoreError::Database
}

fn item_of(row: &Row<'_>) -> rusqlite::Result<StoredItem> {
    Ok(StoredItem {
        item_id: row.get(0)?,
        folder_id: row.get(1)?,
        collection_id: row.get(2)?,
        ciphertext: row.get(3)?,
        revision: row.get::<_, i64>(4)?.unsigned_abs(),
        schema_version: row.get(5)?,
        deleted_at: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn write_of(row: &Row<'_>) -> rusqlite::Result<QueuedWrite> {
    Ok(QueuedWrite {
        item_id: row.get(0)?,
        write_id: row.get(1)?,
        expected_revision: row.get::<_, i64>(2)?.unsigned_abs(),
        folder_id: row.get(3)?,
        collection_id: row.get(4)?,
        schema_version: row.get(5)?,
        ciphertext: row.get(6)?,
        queued_at: row.get(7)?,
    })
}

fn folder_write_of(row: &Row<'_>) -> rusqlite::Result<QueuedFolder> {
    Ok(QueuedFolder {
        folder_id: row.get(0)?,
        write_id: row.get(1)?,
        expected_revision: row.get::<_, i64>(2)?.unsigned_abs(),
        schema_version: row.get(3)?,
        ciphertext: row.get(4)?,
        queued_at: row.get(5)?,
    })
}

fn folder_of(row: &Row<'_>) -> rusqlite::Result<StoredFolder> {
    Ok(StoredFolder {
        folder_id: row.get(0)?,
        ciphertext: row.get(1)?,
        revision: row.get::<_, i64>(2)?.unsigned_abs(),
        schema_version: row.get(3)?,
        deleted_at: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

fn all<T>(
    conn: &Connection,
    sql: &str,
    values: &[&dyn ToSql],
    read: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError> {
    let mut statement = conn.prepare(sql).map_err(failed)?;
    let rows = statement.query_map(values, read).map_err(failed)?;
    rows.collect::<Result<_, _>>().map_err(failed)
}

/// SQLite has only signed numbers. The server's revisions are signed too.
fn signed(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(failed)
}

fn set_sites(
    conn: &Connection,
    item_id: &str,
    is_local: bool,
    tags: &[[u8; 32]],
) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM domain_index WHERE item_id = ?1 AND local = ?2",
        params![item_id, is_local],
    )
    .map_err(failed)?;
    for tag in tags {
        conn.execute(
            "INSERT OR IGNORE INTO domain_index (domain_hmac, item_id, local) VALUES (?1, ?2, ?3)",
            params![tag.as_slice(), item_id, is_local],
        )
        .map_err(failed)?;
    }
    Ok(())
}

/// Stores the changes to folders, after what the server has said about earlier
/// ones.
fn commit_folder_writes(conn: &Connection, change: &Change) -> Result<(), StoreError> {
    for it in &change.answered_folders {
        let removed = conn
            .execute(
                "DELETE FROM folder_outbox WHERE folder_id = ?1 AND write_id = ?2",
                params![it.item_id, it.write_id],
            )
            .map_err(failed)?;
        if removed == 0 {
            conn.execute(
                "UPDATE folder_outbox SET expected_revision = ?2 WHERE folder_id = ?1",
                params![it.item_id, signed(it.revision)?],
            )
            .map_err(failed)?;
        }
    }
    for write in &change.enqueue_folders {
        conn.execute(
            &format!(
                "INSERT OR REPLACE INTO folder_outbox ({FOLDER_WRITE}) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
            ),
            params![
                write.folder_id,
                write.write_id,
                signed(write.expected_revision)?,
                write.schema_version,
                write.ciphertext,
                write.queued_at,
            ],
        )
        .map_err(failed)?;
    }
    Ok(())
}

impl VaultStore {
    fn tag(&self, site: &str) -> Result<[u8; 32], StoreError> {
        let key = self
            .domain_index_key
            .as_ref()
            .ok_or(StoreError::StoreLocked)?;
        hmac_domain_index(key, site)
            .or_else(|| hmac_domain_index(key, NO_DOMAIN))
            .ok_or(StoreError::KeyDerivationFailed)
    }

    fn tags(&self, sites: &[String]) -> Result<Vec<[u8; 32]>, StoreError> {
        sites.iter().map(|site| self.tag(site)).collect()
    }

    /// Store a change. Returns the items that the server tried to replace with
    /// an older version. Those stay as they are, and the audit log says so.
    pub fn commit(&mut self, change: &Change, now_ms: i64) -> Result<Vec<String>, StoreError> {
        let incoming = change
            .items
            .iter()
            .map(|it| self.tags(&it.sites))
            .collect::<Result<Vec<_>, _>>()?;
        let queued = change
            .enqueue
            .iter()
            .map(|(_, sites)| self.tags(sites))
            .collect::<Result<Vec<_>, _>>()?;
        let mut rolled_back = Vec::new();
        let tx = self.conn_mut_ref()?.transaction().map_err(failed)?;

        for it in &change.answered {
            let removed = tx
                .execute(
                    "DELETE FROM outbox WHERE item_id = ?1 AND write_id = ?2",
                    params![it.item_id, it.write_id],
                )
                .map_err(failed)?;
            if removed > 0 {
                set_sites(&tx, &it.item_id, true, &[])?;
            } else {
                tx.execute(
                    "UPDATE outbox SET expected_revision = ?2 WHERE item_id = ?1",
                    params![it.item_id, signed(it.revision)?],
                )
                .map_err(failed)?;
            }
        }

        for (it, tags) in change.items.iter().zip(&incoming) {
            let item = &it.item;
            let stored: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT revision, highest_item_version FROM items WHERE item_id = ?1",
                    params![item.item_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(failed)?;
            let (revision, highest) = stored.unwrap_or((0, 0));
            if signed(item.revision)? < revision && !it.is_answer {
                continue;
            }
            let version = it.item_version.map(signed).transpose()?;
            if version.is_some_and(|version| version < highest) {
                rolled_back.push(item.item_id.clone());
                continue;
            }
            tx.execute(
                &format!(
                    "INSERT OR REPLACE INTO items ({ITEM}, highest_item_version) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
                ),
                params![
                    item.item_id,
                    item.folder_id,
                    item.collection_id,
                    item.ciphertext,
                    signed(item.revision)?,
                    item.schema_version,
                    item.deleted_at,
                    item.created_at,
                    item.updated_at,
                    version.unwrap_or(highest),
                ],
            )
            .map_err(failed)?;
            set_sites(&tx, &item.item_id, false, tags)?;
        }

        for folder in &change.folders {
            tx.execute(
                "INSERT INTO folders (folder_id, ciphertext, revision, schema_version, deleted_at, \
                 updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(folder_id) DO UPDATE SET ciphertext = excluded.ciphertext, \
                 revision = excluded.revision, schema_version = excluded.schema_version, \
                 deleted_at = excluded.deleted_at, updated_at = excluded.updated_at \
                 WHERE excluded.revision >= folders.revision",
                params![
                    folder.folder_id,
                    folder.ciphertext,
                    signed(folder.revision)?,
                    folder.schema_version,
                    folder.deleted_at,
                    folder.updated_at,
                ],
            )
            .map_err(failed)?;
        }

        commit_folder_writes(&tx, change)?;

        for ((write, _), tags) in change.enqueue.iter().zip(&queued) {
            tx.execute(
                &format!(
                    "INSERT OR REPLACE INTO outbox ({WRITE}) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
                ),
                params![
                    write.item_id,
                    write.write_id,
                    signed(write.expected_revision)?,
                    write.folder_id,
                    write.collection_id,
                    write.schema_version,
                    write.ciphertext,
                    write.queued_at,
                ],
            )
            .map_err(failed)?;
            set_sites(&tx, &write.item_id, true, tags)?;
        }

        if let Some(cursor) = change.cursor {
            tx.execute(
                "INSERT INTO sync_meta (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value \
                 WHERE CAST(excluded.value AS INTEGER) > CAST(sync_meta.value AS INTEGER)",
                params![CURSOR, signed(cursor)?.to_string()],
            )
            .map_err(failed)?;
        }
        tx.commit().map_err(failed)?;

        for item_id in &rolled_back {
            self.append_audit_event(&AuditEvent {
                timestamp_ms: now_ms,
                event_type: "rollback_detected".to_owned(),
                principal_id: None,
                handle: Some(item_id.clone()),
                target_host: None,
                operation: Some("sync".to_owned()),
                decision: "rejected".to_owned(),
            })?;
        }
        Ok(rolled_back)
    }

    /// The revision up to which everything is here. 0 at first.
    pub fn cursor(&self) -> Result<u64, StoreError> {
        let stored: Option<String> = self
            .conn_ref()?
            .query_row(
                "SELECT value FROM sync_meta WHERE key = ?1",
                params![CURSOR],
                |row| row.get(0),
            )
            .optional()
            .map_err(failed)?;
        Ok(stored.and_then(|value| value.parse().ok()).unwrap_or(0))
    }

    /// An item as the server has it.
    pub fn item(&self, item_id: &str) -> Result<Option<StoredItem>, StoreError> {
        self.conn_ref()?
            .query_row(
                &format!("SELECT {ITEM} FROM items WHERE item_id = ?1"),
                params![item_id],
                item_of,
            )
            .optional()
            .map_err(failed)
    }

    /// All items as the server has them, also those in the trash.
    pub fn items(&self) -> Result<Vec<StoredItem>, StoreError> {
        all(
            self.conn_ref()?,
            &format!("SELECT {ITEM} FROM items ORDER BY item_id"),
            &[],
            item_of,
        )
    }

    /// The change to an item that the server does not have yet.
    pub fn queued_write(&self, item_id: &str) -> Result<Option<QueuedWrite>, StoreError> {
        self.conn_ref()?
            .query_row(
                &format!("SELECT {WRITE} FROM outbox WHERE item_id = ?1"),
                params![item_id],
                write_of,
            )
            .optional()
            .map_err(failed)
    }

    /// Everything that the server does not have yet, oldest first.
    pub fn queue(&self) -> Result<Vec<QueuedWrite>, StoreError> {
        all(
            self.conn_ref()?,
            &format!("SELECT {WRITE} FROM outbox ORDER BY queued_at, item_id"),
            &[],
            write_of,
        )
    }

    pub fn folders(&self) -> Result<Vec<StoredFolder>, StoreError> {
        all(
            self.conn_ref()?,
            "SELECT folder_id, ciphertext, revision, schema_version, deleted_at, updated_at \
             FROM folders ORDER BY folder_id",
            &[],
            folder_of,
        )
    }

    /// The changes to folders that the server does not have yet, oldest first.
    pub fn folder_queue(&self) -> Result<Vec<QueuedFolder>, StoreError> {
        all(
            self.conn_ref()?,
            &format!("SELECT {FOLDER_WRITE} FROM folder_outbox ORDER BY queued_at, folder_id"),
            &[],
            folder_write_of,
        )
    }

    /// IDs of the items that may belong to one of `sites`. Reads the index
    /// only. Includes every item without a registrable domain, so the caller
    /// has to compare the addresses.
    pub fn item_ids_for(&self, sites: &[String]) -> Result<Vec<String>, StoreError> {
        let mut tags = self.tags(sites)?;
        tags.push(self.tag(NO_DOMAIN)?);
        let mut found = Vec::new();
        for tag in tags {
            let ids = all(
                self.conn_ref()?,
                "SELECT item_id FROM domain_index AS d WHERE domain_hmac = ?1 AND local = \
                 EXISTS (SELECT 1 FROM outbox WHERE outbox.item_id = d.item_id)",
                &[&tag.as_slice()],
                |row| row.get::<_, String>(0),
            )?;
            for id in ids {
                if !found.contains(&id) {
                    found.push(id);
                }
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use oriel_crypto::UserKey;

    fn store() -> VaultStore {
        VaultStore::open_in_memory(&UserKey::random().unwrap()).unwrap()
    }
    fn incoming(id: &str, revision: u64, version: u64, site: &str) -> IncomingItem {
        IncomingItem {
            item: StoredItem {
                item_id: id.to_owned(),
                folder_id: None,
                collection_id: None,
                ciphertext: format!("{id} {revision}").into_bytes(),
                revision,
                schema_version: 1,
                deleted_at: None,
                created_at: 1,
                updated_at: 1,
            },
            item_version: Some(version),
            sites: vec![site.to_owned()],
            is_answer: false,
        }
    }
    fn write(id: &str, write_id: &str, revision: u64) -> QueuedWrite {
        QueuedWrite {
            item_id: id.to_owned(),
            write_id: write_id.to_owned(),
            expected_revision: revision,
            folder_id: None,
            collection_id: None,
            schema_version: 1,
            ciphertext: Some(b"local".to_vec()),
            queued_at: 1,
        }
    }
    fn items(items: Vec<IncomingItem>) -> Change {
        Change {
            items,
            ..Change::default()
        }
    }
    fn found(store: &VaultStore, site: &str) -> Vec<String> {
        store.item_ids_for(&[site.to_owned()]).unwrap()
    }

    #[test]
    fn older_revisions_and_cursors_change_nothing() {
        let mut store = store();
        let change = Change {
            cursor: Some(7),
            ..items(vec![incoming("a", 7, 1, "example.com")])
        };
        store.commit(&change, 1).unwrap();
        let older = Change {
            cursor: Some(3),
            ..items(vec![incoming("a", 3, 1, "example.org")])
        };
        store.commit(&older, 1).unwrap();
        assert_eq!(store.cursor().unwrap(), 7);
        assert_eq!(store.item("a").unwrap().unwrap().revision, 7);
        assert!(found(&store, "example.org").is_empty());
    }

    #[test]
    fn an_older_version_with_a_new_revision_is_refused_and_logged() {
        let mut store = store();
        store
            .commit(&items(vec![incoming("a", 1, 5, "example.com")]), 1)
            .unwrap();
        let refused = store
            .commit(&items(vec![incoming("a", 2, 4, "example.com")]), 1)
            .unwrap();
        assert_eq!(refused, ["a"]);
        assert_eq!(store.item("a").unwrap().unwrap().revision, 1);
        assert_eq!(store.verify_audit_chain().unwrap(), 1);
    }

    #[test]
    fn an_answer_to_an_older_edit_keeps_the_newer_one() {
        let mut store = store();
        let change = Change {
            enqueue: vec![(write("a", "second", 0), vec![])],
            ..Change::default()
        };
        store.commit(&change, 1).unwrap();
        let answer = |write_id: &str, revision| Change {
            answered: vec![Answered {
                item_id: "a".to_owned(),
                write_id: write_id.to_owned(),
                revision,
            }],
            ..Change::default()
        };
        store.commit(&answer("first", 4), 1).unwrap();
        assert_eq!(
            store.queued_write("a").unwrap().unwrap().expected_revision,
            4
        );
        store.commit(&answer("second", 5), 1).unwrap();
        assert!(store.queue().unwrap().is_empty());
    }

    #[test]
    fn the_index_follows_the_queued_change_while_there_is_one() {
        let mut store = store();
        let mut change = items(vec![incoming("a", 1, 1, "https://www.example.com/x")]);
        store.commit(&change, 1).unwrap();
        assert_eq!(found(&store, "login.example.com"), ["a"]);

        change = Change {
            enqueue: vec![(write("a", "w", 1), vec!["example.org".to_owned()])],
            ..Change::default()
        };
        store.commit(&change, 1).unwrap();
        assert!(found(&store, "example.com").is_empty());
        assert_eq!(found(&store, "example.org"), ["a"]);

        change = Change {
            answered: vec![Answered {
                item_id: "a".to_owned(),
                write_id: "w".to_owned(),
                revision: 2,
            }],
            ..Change::default()
        };
        store.commit(&change, 1).unwrap();
        assert_eq!(found(&store, "example.com"), ["a"]);
    }

    #[test]
    fn sites_without_a_domain_are_always_candidates() {
        let mut store = store();
        store
            .commit(
                &items(vec![
                    incoming("app", 1, 1, "androidapp://com.example"),
                    incoming("router", 2, 1, "http://192.168.1.1"),
                    incoming("web", 3, 1, "example.com"),
                ]),
                1,
            )
            .unwrap();
        assert_eq!(found(&store, "example.org"), ["app", "router"]);
    }
}
