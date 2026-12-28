//! Versioned SQLCipher schema migrations for `oriel-store`.

use rusqlite::Connection;

use crate::StoreError;

/// Current schema version applied by this build.
pub const CURRENT_SCHEMA_VERSION: i32 = 3;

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

/// Splits what the server has from the changes that it does not have yet. No
/// release ever wrote records with version 1, so its empty tables just go.
const MIGRATION_V2: &str = r#"
DROP TABLE domain_index;
DROP TABLE items;
DROP TABLE folders;

CREATE TABLE items (
    item_id              TEXT PRIMARY KEY,
    folder_id            TEXT,
    collection_id        TEXT,
    ciphertext           BLOB NOT NULL,
    revision             INTEGER NOT NULL,
    schema_version       INTEGER NOT NULL,
    highest_item_version INTEGER NOT NULL,
    deleted_at           INTEGER,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
);

-- At most one change for each item. A NULL ciphertext deletes it.
CREATE TABLE outbox (
    item_id           TEXT PRIMARY KEY,
    write_id          TEXT NOT NULL,
    expected_revision INTEGER NOT NULL,
    folder_id         TEXT,
    collection_id     TEXT,
    schema_version    INTEGER NOT NULL,
    ciphertext        BLOB,
    queued_at         INTEGER NOT NULL
);

-- `local` is 1 for the sites of a queued change, which hide those of the item.
CREATE TABLE domain_index (
    domain_hmac BLOB NOT NULL,
    item_id     TEXT NOT NULL,
    local       INTEGER NOT NULL,
    PRIMARY KEY (domain_hmac, item_id, local)
) WITHOUT ROWID;
CREATE INDEX idx_domain_index_item ON domain_index(item_id, local);

CREATE TABLE folders (
    folder_id      TEXT PRIMARY KEY,
    ciphertext     BLOB NOT NULL,
    revision       INTEGER NOT NULL,
    schema_version INTEGER NOT NULL,
    deleted_at     INTEGER,
    updated_at     INTEGER NOT NULL
);
"#;

/// Folders can be changed on this device as well. At most one change for each.
const MIGRATION_V3: &str = r#"
CREATE TABLE folder_outbox (
    folder_id         TEXT PRIMARY KEY,
    write_id          TEXT NOT NULL,
    expected_revision INTEGER NOT NULL,
    schema_version    INTEGER NOT NULL,
    ciphertext        BLOB NOT NULL,
    queued_at         INTEGER NOT NULL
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

    for (target, sql) in [(1, MIGRATION_V1), (2, MIGRATION_V2), (3, MIGRATION_V3)] {
        if version < target {
            let tx = conn.transaction().map_err(|_| StoreError::Database)?;
            tx.execute_batch(sql).map_err(|_| StoreError::Database)?;
            tx.pragma_update(None, "user_version", target)
                .map_err(|_| StoreError::Database)?;
            tx.commit().map_err(|_| StoreError::Database)?;
        }
    }

    Ok(())
}
