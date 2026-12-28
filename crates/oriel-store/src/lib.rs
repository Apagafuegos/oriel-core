//! Native encrypted local vault store (`rusqlite` + SQLCipher), O(1) HMAC
//! domain index lookup, a queue of unsent changes, and
//! SHA-512 hash-chained append-only audit log for Oriel.

pub mod audit;
mod migrations;
mod records;

use std::fmt::Write as _;
use std::path::Path;

use oriel_crypto::{DomainIndexKey, LocalDbKey, UserKey};
use rusqlite::Connection;
use thiserror::Error;
use zeroize::Zeroize;

pub use migrations::CURRENT_SCHEMA_VERSION;
pub use records::{
    Answered, Change, IncomingItem, QueuedFolder, QueuedWrite, StoredFolder, StoredItem,
};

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
