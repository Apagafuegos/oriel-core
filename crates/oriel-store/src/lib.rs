//! Native encrypted local vault store (`rusqlite` + SQLCipher), O(1) HMAC
//! domain index lookup, deterministic delta-sync state machine, and
//! SHA-512 hash-chained append-only audit log for Oriel (`pk`).

pub mod audit;
mod migrations;
pub mod sync;

use std::fmt::Write as _;
use std::path::Path;

use oriel_crypto::{DomainIndexKey, LocalDbKey, UserKey};
use oriel_domain::agent::hmac_domain_index;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use zeroize::Zeroize;

pub use migrations::CURRENT_SCHEMA_VERSION;

/// Errors returned by `oriel-store` operations.
///
/// No variant ever carries database keys, plaintext secrets, or raw SQL text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// The store has been locked; reopen with a valid [`UserKey`].
    #[error("store is locked")]
    StoreLocked,
    /// The SQLCipher key could not decrypt the database.
    #[error("invalid database key")]
    InvalidKey,
    /// The database was written by a newer schema version.
    #[error("unsupported store schema version: {0}")]
    UnsupportedSchemaVersion(i32),
    /// Key derivation failed.
    #[error("key derivation failed")]
    KeyDerivationFailed,
    /// An underlying SQLite/SQLCipher error occurred.
    #[error("database error")]
    Database,
    /// Audit log chain verification detected tampering or a gap.
    #[error("audit log chain integrity check failed at sequence {0}")]
    AuditChainTampered(i64),
    /// A plaintext secret was rejected from being written to the audit log.
    #[error("audit entry rejected: contains forbidden secret field")]
    ForbiddenAuditContent,
}

/// Encrypted vault item row stored inside SQLCipher.
///
/// `ciphertext` holds the individually AEAD-encrypted `CipherEnvelope` bytes
/// (defense-in-depth on top of SQLCipher).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredItem {
    pub item_id: String,
    pub collection_id: Option<String>,
    pub ciphertext: Vec<u8>,
    pub server_revision: u64,
    pub base_revision: u64,
    pub highest_item_version: u64,
    pub local_dirty: bool,
    pub conflict_of: Option<String>,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

/// Native SQLCipher-backed encrypted vault store.
pub struct VaultStore {
    conn: Option<Connection>,
    domain_index_key: Option<DomainIndexKey>,
}

impl std::fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultStore")
            .field("locked", &self.is_locked())
            .finish()
    }
}

impl VaultStore {
    /// Open (or create) an encrypted SQLCipher database at `path` using a key
    /// derived from `user_key` via `HKDF-SHA-512(user_key, "pk-local-db-v1")`.
    pub fn open(path: impl AsRef<Path>, user_key: &UserKey) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(|_| StoreError::Database)?;
        Self::init_connection(conn, user_key, true)
    }

    /// Open an encrypted in-memory SQLCipher database (primarily for tests).
    pub fn open_in_memory(user_key: &UserKey) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory().map_err(|_| StoreError::Database)?;
        Self::init_connection(conn, user_key, false)
    }

    fn init_connection(
        mut conn: Connection,
        user_key: &UserKey,
        enable_wal: bool,
    ) -> Result<Self, StoreError> {
        let db_key = user_key
            .derive_local_db_key()
            .map_err(|_| StoreError::KeyDerivationFailed)?;
        let domain_index_key = user_key
            .derive_domain_index_key()
            .map_err(|_| StoreError::KeyDerivationFailed)?;

        apply_sqlcipher_key(&conn, &db_key)?;
        drop(db_key);

        // Verify the SQLCipher key immediately by reading `sqlite_master`.
        let _: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
            .map_err(|_| StoreError::InvalidKey)?;

        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|_| StoreError::Database)?;
        if enable_wal {
            let _: String = conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .map_err(|_| StoreError::Database)?;
            let _ = conn.execute_batch("PRAGMA journal_mode = WAL;");
        }

        migrations::run(&mut conn)?;

        Ok(Self {
            conn: Some(conn),
            domain_index_key: Some(domain_index_key),
        })
    }

    /// Close the SQLCipher connection and zeroize the derived keys.
    ///
    /// Every subsequent operation returns [`StoreError::StoreLocked`].
    pub fn lock(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = conn.close();
        }
        // `DomainIndexKey` implements `ZeroizeOnDrop`.
        self.domain_index_key = None;
    }

    /// Returns `true` if [`Self::lock`] has been called.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.conn.is_none()
    }

    /// Borrow the underlying SQLCipher connection.
    pub(crate) fn conn_ref(&self) -> Result<&Connection, StoreError> {
        self.conn.as_ref().ok_or(StoreError::StoreLocked)
    }

    /// Mutably borrow the underlying SQLCipher connection.
    pub(crate) fn conn_mut_ref(&mut self) -> Result<&mut Connection, StoreError> {
        self.conn.as_mut().ok_or(StoreError::StoreLocked)
    }

    /// Insert or update an encrypted item and atomically refresh its blind
    /// `domain_hmac` index entries.
    pub fn upsert_item(&mut self, item: &StoredItem, domains: &[&str]) -> Result<(), StoreError> {
        let domain_key = self
            .domain_index_key
            .as_ref()
            .ok_or(StoreError::StoreLocked)?;
        let mut hmacs: Vec<[u8; 32]> = Vec::with_capacity(domains.len());
        for &domain in domains {
            if let Some(tag) = hmac_domain_index(domain_key, domain)
                && !hmacs.contains(&tag)
            {
                hmacs.push(tag);
            }
        }

        let conn = self.conn.as_mut().ok_or(StoreError::StoreLocked)?;
        let tx = conn.transaction().map_err(|_| StoreError::Database)?;
        tx.execute(
            "INSERT INTO items (
                item_id, collection_id, ciphertext, server_revision, base_revision,
                highest_item_version, local_dirty, conflict_of, deleted_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(item_id) DO UPDATE SET
                collection_id = excluded.collection_id,
                ciphertext = excluded.ciphertext,
                server_revision = excluded.server_revision,
                base_revision = excluded.base_revision,
                highest_item_version = excluded.highest_item_version,
                local_dirty = excluded.local_dirty,
                conflict_of = excluded.conflict_of,
                deleted_at = excluded.deleted_at,
                updated_at = excluded.updated_at",
            params![
                item.item_id,
                item.collection_id,
                item.ciphertext,
                item.server_revision as i64,
                item.base_revision as i64,
                item.highest_item_version as i64,
                i64::from(item.local_dirty),
                item.conflict_of,
                item.deleted_at,
                item.updated_at,
            ],
        )
        .map_err(|_| StoreError::Database)?;

        tx.execute(
            "DELETE FROM domain_index WHERE item_id = ?1",
            params![item.item_id],
        )
        .map_err(|_| StoreError::Database)?;

        for tag in &hmacs {
            tx.execute(
                "INSERT OR IGNORE INTO domain_index (domain_hmac, item_id) VALUES (?1, ?2)",
                params![tag.as_slice(), item.item_id],
            )
            .map_err(|_| StoreError::Database)?;
        }

        tx.commit().map_err(|_| StoreError::Database)?;
        Ok(())
    }

    /// Fetch a single encrypted item by ID.
    pub fn get_item(&self, item_id: &str) -> Result<Option<StoredItem>, StoreError> {
        let conn = self.conn.as_ref().ok_or(StoreError::StoreLocked)?;
        conn.query_row(
            "SELECT item_id, collection_id, ciphertext, server_revision, base_revision,
                    highest_item_version, local_dirty, conflict_of, deleted_at, updated_at
             FROM items WHERE item_id = ?1",
            params![item_id],
            row_to_stored_item,
        )
        .optional()
        .map_err(|_| StoreError::Database)
    }

    /// Permanently delete an item (and its `domain_index` rows via `ON DELETE CASCADE`).
    pub fn delete_item(&mut self, item_id: &str) -> Result<bool, StoreError> {
        let conn = self.conn.as_mut().ok_or(StoreError::StoreLocked)?;
        let rows = conn
            .execute("DELETE FROM items WHERE item_id = ?1", params![item_id])
            .map_err(|_| StoreError::Database)?;
        Ok(rows > 0)
    }

    /// List all stored encrypted items.
    pub fn list_items(&self) -> Result<Vec<StoredItem>, StoreError> {
        let conn = self.conn.as_ref().ok_or(StoreError::StoreLocked)?;
        let mut stmt = conn
            .prepare(
                "SELECT item_id, collection_id, ciphertext, server_revision, base_revision,
                        highest_item_version, local_dirty, conflict_of, deleted_at, updated_at
                 FROM items ORDER BY item_id",
            )
            .map_err(|_| StoreError::Database)?;
        let rows = stmt
            .query_map([], row_to_stored_item)
            .map_err(|_| StoreError::Database)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|_| StoreError::Database)?);
        }
        Ok(out)
    }

    /// O(1) indexed lookup of encrypted items matching `host_or_url`'s
    /// registrable domain (eTLD+1) via `domain_hmac`, without touching or
    /// decrypting unrelated vault rows.
    pub fn find_items_by_etld1(&self, host_or_url: &str) -> Result<Vec<StoredItem>, StoreError> {
        let conn = self.conn.as_ref().ok_or(StoreError::StoreLocked)?;
        let domain_key = self
            .domain_index_key
            .as_ref()
            .ok_or(StoreError::StoreLocked)?;
        let Some(tag) = hmac_domain_index(domain_key, host_or_url) else {
            return Ok(Vec::new());
        };
        let mut stmt = conn
            .prepare(
                "SELECT i.item_id, i.collection_id, i.ciphertext, i.server_revision,
                        i.base_revision, i.highest_item_version, i.local_dirty,
                        i.conflict_of, i.deleted_at, i.updated_at
                 FROM items i
                 INNER JOIN domain_index d ON d.item_id = i.item_id
                 WHERE d.domain_hmac = ?1
                 ORDER BY i.item_id",
            )
            .map_err(|_| StoreError::Database)?;
        let rows = stmt
            .query_map(params![tag.as_slice()], row_to_stored_item)
            .map_err(|_| StoreError::Database)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|_| StoreError::Database)?);
        }
        Ok(out)
    }
}

fn apply_sqlcipher_key(conn: &Connection, db_key: &LocalDbKey) -> Result<(), StoreError> {
    let mut pragma = String::with_capacity(18 + 64 + 3);
    pragma.push_str("PRAGMA key = \"x'");
    for byte in db_key.expose() {
        let _ = write!(pragma, "{byte:02x}");
    }
    pragma.push_str("'\";");
    let result = conn.execute_batch(&pragma);
    pragma.zeroize();
    result.map_err(|_| StoreError::InvalidKey)
}

fn row_to_stored_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredItem> {
    Ok(StoredItem {
        item_id: row.get(0)?,
        collection_id: row.get(1)?,
        ciphertext: row.get(2)?,
        server_revision: row.get::<_, i64>(3)? as u64,
        base_revision: row.get::<_, i64>(4)? as u64,
        highest_item_version: row.get::<_, i64>(5)? as u64,
        local_dirty: row.get::<_, i64>(6)? != 0,
        conflict_of: row.get(7)?,
        deleted_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn sample_item(id: &str) -> StoredItem {
        StoredItem {
            item_id: id.to_owned(),
            collection_id: None,
            ciphertext: vec![0xDE, 0xAD, 0xBE, 0xEF],
            server_revision: 1,
            base_revision: 1,
            highest_item_version: 1,
            local_dirty: false,
            conflict_of: None,
            deleted_at: None,
            updated_at: 1_700_000_000_000,
        }
    }

    #[test]
    fn crud_and_etld1_lookup_work_and_isolate_private_psl() {
        let key = UserKey::random().unwrap();
        let mut store = VaultStore::open_in_memory(&key).unwrap();

        let gh = sample_item("item-github");
        let alice = sample_item("item-alice-pages");
        let bob = sample_item("item-bob-pages");

        store
            .upsert_item(&gh, &["https://gist.github.com/login"])
            .unwrap();
        store
            .upsert_item(&alice, &["https://alice.github.io"])
            .unwrap();
        store.upsert_item(&bob, &["https://bob.github.io"]).unwrap();

        assert_eq!(store.get_item("item-github").unwrap().unwrap(), gh);
        assert_eq!(store.list_items().unwrap().len(), 3);

        // Lookup by subdomain hits `github.com` only.
        let found = store.find_items_by_etld1("https://github.com").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].item_id, "item-github");

        // Private PSL domains do not collide.
        let found_alice = store
            .find_items_by_etld1("https://alice.github.io")
            .unwrap();
        assert_eq!(found_alice.len(), 1);
        assert_eq!(found_alice[0].item_id, "item-alice-pages");

        // Delete cascades `domain_index`.
        assert!(store.delete_item("item-github").unwrap());
        assert!(store.get_item("item-github").unwrap().is_none());
        assert!(store.find_items_by_etld1("github.com").unwrap().is_empty());
    }

    #[test]
    fn locked_store_refuses_all_queries() {
        let key = UserKey::random().unwrap();
        let mut store = VaultStore::open_in_memory(&key).unwrap();
        store
            .upsert_item(&sample_item("item-1"), &["example.com"])
            .unwrap();

        store.lock();
        assert!(store.is_locked());
        assert_eq!(
            store.get_item("item-1").unwrap_err(),
            StoreError::StoreLocked
        );
        assert_eq!(
            store.find_items_by_etld1("example.com").unwrap_err(),
            StoreError::StoreLocked
        );
        assert_eq!(
            store.upsert_item(&sample_item("item-2"), &[]).unwrap_err(),
            StoreError::StoreLocked
        );
        assert_eq!(
            store.delete_item("item-1").unwrap_err(),
            StoreError::StoreLocked
        );
    }

    #[test]
    fn sqlcipher_rejects_wrong_user_key_on_file_database() {
        let dir = std::env::temp_dir().join(format!("oriel-store-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("vault.db");
        let _ = std::fs::remove_file(&db_path);

        let key1 = UserKey::random().unwrap();
        let key2 = UserKey::random().unwrap();
        {
            let mut store = VaultStore::open(&db_path, &key1).unwrap();
            store
                .upsert_item(&sample_item("item-1"), &["example.com"])
                .unwrap();
            store.lock();
        }

        // Reopening with the wrong key must fail with InvalidKey.
        assert_eq!(
            VaultStore::open(&db_path, &key2).unwrap_err(),
            StoreError::InvalidKey
        );

        // Reopening with the right key succeeds and preserves data.
        let store = VaultStore::open(&db_path, &key1).unwrap();
        assert_eq!(store.get_item("item-1").unwrap().unwrap().item_id, "item-1");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
