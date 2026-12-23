//! Versioned SQLCipher schema migrations for `oriel-store`.

use rusqlite::Connection;

use crate::StoreError;

/// Current schema version applied by this build.
pub const CURRENT_SCHEMA_VERSION: i32 = 1;

const MIGRATION_V1: &str = r#"
CREATE TABLE IF NOT EXISTS items (
    item_id              TEXT PRIMARY KEY,
    collection_id        TEXT,
    ciphertext           BLOB NOT NULL,
    server_revision      INTEGER NOT NULL DEFAULT 0,
    base_revision        INTEGER NOT NULL DEFAULT 0,
    highest_item_version INTEGER NOT NULL DEFAULT 0,
    local_dirty          INTEGER NOT NULL DEFAULT 0,
    conflict_of          TEXT,
    deleted_at           INTEGER,
    updated_at           INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS domain_index (
    domain_hmac BLOB NOT NULL,
    item_id     TEXT NOT NULL REFERENCES items(item_id) ON DELETE CASCADE,
    PRIMARY KEY (domain_hmac, item_id)
);

CREATE INDEX IF NOT EXISTS idx_domain_index_hmac
    ON domain_index(domain_hmac);

CREATE TABLE IF NOT EXISTS folders (
    folder_id       TEXT PRIMARY KEY,
    ciphertext      BLOB NOT NULL,
    server_revision INTEGER NOT NULL DEFAULT 0,
    local_dirty     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS collections (
    collection_id   TEXT PRIMARY KEY,
    ciphertext      BLOB NOT NULL,
    server_revision INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sync_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_ms INTEGER NOT NULL,
    event_type   TEXT NOT NULL,
    principal_id TEXT,
    handle       TEXT,
    target_host  TEXT,
    operation    TEXT,
    decision     TEXT NOT NULL,
    prev_hash    BLOB NOT NULL,
    entry_hash   BLOB NOT NULL
);
"#;

/// Apply any pending migrations up to [`CURRENT_SCHEMA_VERSION`].
pub(crate) fn run(conn: &mut Connection) -> Result<(), StoreError> {
    let version: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|_| StoreError::Database)?;

    if version > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::UnsupportedSchemaVersion(version));
    }

    if version < 1 {
        let tx = conn.transaction().map_err(|_| StoreError::Database)?;
        tx.execute_batch(MIGRATION_V1)
            .map_err(|_| StoreError::Database)?;
        tx.pragma_update(None, "user_version", 1)
            .map_err(|_| StoreError::Database)?;
        tx.commit().map_err(|_| StoreError::Database)?;
    }

    Ok(())
}
