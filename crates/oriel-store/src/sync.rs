//! Deterministic delta-sync state machine.
//!
//! Applies remote item deltas onto the local encrypted store while preserving
//! local dirty edits as flagged conflict copies and rejecting server version
//! rollbacks (recording a `rollback_detected` audit event).

use rusqlite::{OptionalExtension, params};

use crate::audit::AuditEvent;
use crate::{StoreError, StoredItem, VaultStore};

/// A remote item revision to be applied to the local store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteItemDelta {
    pub item_id: String,
    pub collection_id: Option<String>,
    pub ciphertext: Vec<u8>,
    pub server_revision: u64,
    /// Decrypted monotonic `item_version` from the item payload.
    pub item_version: u64,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
    /// Domains to index in `domain_index`.
    pub domains: Vec<String>,
}

/// Result of applying one [`RemoteItemDelta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Remote item applied cleanly (no conflict, no rollback).
    Applied,
    /// Remote item was applied AND local dirty edits were preserved as a
    /// flagged conflict copy with `conflict_item_id` (`conflict_of = Some(item_id)`).
    ConflictPreserved { conflict_item_id: String },
    /// Remote `item_version` was strictly lower than `highest_item_version`
    /// already accepted for this item; local item was kept and an audit event
    /// (`"rollback_detected"`) was recorded.
    RollbackDetected {
        expected_min_version: u64,
        received_version: u64,
    },
}

const LAST_REVISION_KEY: &str = "last_revision_id";

impl VaultStore {
    /// Read the highest server revision id already applied (default `0`).
    pub fn get_last_revision_id(&self) -> Result<u64, StoreError> {
        let conn = self.conn_ref()?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM sync_meta WHERE key = ?1",
                params![LAST_REVISION_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::Database)?;
        Ok(stored
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0))
    }

    /// Upsert the highest server revision id already applied.
    pub fn set_last_revision_id(&mut self, revision_id: u64) -> Result<(), StoreError> {
        let conn = self.conn_mut_ref()?;
        conn.execute(
            "INSERT INTO sync_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![LAST_REVISION_KEY, revision_id.to_string()],
        )
        .map_err(|_| StoreError::Database)?;
        Ok(())
    }

    /// Apply one remote delta deterministically.
    ///
    /// Order of checks: rollback (local wins, audited) -> dirty-edit conflict
    /// (local copy preserved) -> clean apply.
    pub fn apply_remote_delta(
        &mut self,
        delta: &RemoteItemDelta,
        now_ms: i64,
    ) -> Result<SyncOutcome, StoreError> {
        let existing = self.get_item(&delta.item_id)?;

        if let Some(existing) = &existing
            && delta.item_version < existing.highest_item_version
        {
            let event = AuditEvent {
                timestamp_ms: now_ms,
                event_type: "rollback_detected".to_owned(),
                principal_id: None,
                handle: Some(delta.item_id.clone()),
                target_host: None,
                operation: Some("sync".to_owned()),
                decision: "rejected".to_owned(),
            };
            self.append_audit_event(&event)?;
            return Ok(SyncOutcome::RollbackDetected {
                expected_min_version: existing.highest_item_version,
                received_version: delta.item_version,
            });
        }

        let current_last = self.get_last_revision_id()?;
        let domains: Vec<&str> = delta.domains.iter().map(String::as_str).collect();

        if let Some(existing) = &existing
            && existing.local_dirty
            && delta.server_revision > existing.base_revision
        {
            let conflict_item_id =
                format!("{}-conflict-{}", existing.item_id, delta.server_revision);
            let conflict = StoredItem {
                item_id: conflict_item_id.clone(),
                collection_id: existing.collection_id.clone(),
                ciphertext: existing.ciphertext.clone(),
                server_revision: 0,
                base_revision: 0,
                highest_item_version: existing.highest_item_version,
                local_dirty: true,
                conflict_of: Some(existing.item_id.clone()),
                deleted_at: existing.deleted_at,
                updated_at: existing.updated_at,
            };
            self.upsert_item(&conflict, &domains)?;

            let highest = existing.highest_item_version.max(delta.item_version);
            self.upsert_item(&stored_from_delta(delta, highest), &domains)?;
            if delta.server_revision > current_last {
                self.set_last_revision_id(delta.server_revision)?;
            }
            return Ok(SyncOutcome::ConflictPreserved { conflict_item_id });
        }

        let highest = existing.as_ref().map_or(delta.item_version, |existing| {
            existing.highest_item_version.max(delta.item_version)
        });
        self.upsert_item(&stored_from_delta(delta, highest), &domains)?;
        if delta.server_revision > current_last {
            self.set_last_revision_id(delta.server_revision)?;
        }
        Ok(SyncOutcome::Applied)
    }
}

/// Materialize the canonical local row for an applied remote delta.
fn stored_from_delta(delta: &RemoteItemDelta, highest_item_version: u64) -> StoredItem {
    StoredItem {
        item_id: delta.item_id.clone(),
        collection_id: delta.collection_id.clone(),
        ciphertext: delta.ciphertext.clone(),
        server_revision: delta.server_revision,
        base_revision: delta.server_revision,
        highest_item_version,
        local_dirty: false,
        conflict_of: None,
        deleted_at: delta.deleted_at,
        updated_at: delta.updated_at,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use oriel_crypto::UserKey;

    fn test_store() -> VaultStore {
        let key = UserKey::random().unwrap();
        VaultStore::open_in_memory(&key).unwrap()
    }

    fn local_item(item_id: &str, ciphertext: &[u8]) -> StoredItem {
        StoredItem {
            item_id: item_id.to_owned(),
            collection_id: None,
            ciphertext: ciphertext.to_vec(),
            server_revision: 1,
            base_revision: 1,
            highest_item_version: 1,
            local_dirty: false,
            conflict_of: None,
            deleted_at: None,
            updated_at: 1_700_000_000_000,
        }
    }

    fn delta(
        item_id: &str,
        ciphertext: &[u8],
        server_revision: u64,
        item_version: u64,
    ) -> RemoteItemDelta {
        RemoteItemDelta {
            item_id: item_id.to_owned(),
            collection_id: Some("col-1".to_owned()),
            ciphertext: ciphertext.to_vec(),
            server_revision,
            item_version,
            deleted_at: None,
            updated_at: 1_700_000_500_000,
            domains: vec!["example.com".to_owned()],
        }
    }

    #[test]
    fn clean_apply_advances_last_revision_id() {
        let mut store = test_store();
        assert_eq!(store.get_last_revision_id().unwrap(), 0);

        let outcome = store
            .apply_remote_delta(&delta("item-1", b"remote", 5, 2), 1_700_000_600_000)
            .unwrap();
        assert_eq!(outcome, SyncOutcome::Applied);
        assert_eq!(store.get_last_revision_id().unwrap(), 5);

        let stored = store.get_item("item-1").unwrap().unwrap();
        assert_eq!(stored.ciphertext, b"remote");
        assert_eq!(stored.server_revision, 5);
        assert_eq!(stored.base_revision, 5);
        assert_eq!(stored.highest_item_version, 2);
        assert!(!stored.local_dirty);

        // An older revision does not move the watermark backwards.
        store
            .apply_remote_delta(&delta("item-2", b"other", 3, 1), 1_700_000_700_000)
            .unwrap();
        assert_eq!(store.get_last_revision_id().unwrap(), 5);
    }

    #[test]
    fn dirty_local_edit_is_preserved_as_conflict_copy() {
        let mut store = test_store();
        let mut dirty = local_item("item-1", b"local-edit");
        dirty.local_dirty = true;
        store.upsert_item(&dirty, &["example.com"]).unwrap();

        let outcome = store
            .apply_remote_delta(&delta("item-1", b"remote", 2, 1), 1_700_000_600_000)
            .unwrap();
        let conflict_item_id = "item-1-conflict-2".to_owned();
        assert_eq!(
            outcome,
            SyncOutcome::ConflictPreserved {
                conflict_item_id: conflict_item_id.clone()
            }
        );

        // Remote wins the canonical row.
        let canonical = store.get_item("item-1").unwrap().unwrap();
        assert_eq!(canonical.ciphertext, b"remote");
        assert_eq!(canonical.server_revision, 2);
        assert_eq!(canonical.base_revision, 2);
        assert!(!canonical.local_dirty);

        // Local ciphertext survives in the flagged conflict copy.
        let conflict = store.get_item(&conflict_item_id).unwrap().unwrap();
        assert_eq!(conflict.ciphertext, b"local-edit");
        assert_eq!(conflict.conflict_of, Some("item-1".to_owned()));
        assert!(conflict.local_dirty);
        assert_eq!(conflict.server_revision, 0);
        assert_eq!(conflict.base_revision, 0);

        assert_eq!(store.get_last_revision_id().unwrap(), 2);
    }

    #[test]
    fn server_rollback_keeps_local_item_and_audits() {
        let mut store = test_store();
        let mut existing = local_item("item-1", b"local-newer");
        existing.highest_item_version = 5;
        store.upsert_item(&existing, &["example.com"]).unwrap();

        let outcome = store
            .apply_remote_delta(&delta("item-1", b"stale-remote", 6, 3), 1_700_000_600_000)
            .unwrap();
        assert_eq!(
            outcome,
            SyncOutcome::RollbackDetected {
                expected_min_version: 5,
                received_version: 3,
            }
        );

        // Local item is untouched, including its revision watermark.
        let stored = store.get_item("item-1").unwrap().unwrap();
        assert_eq!(stored, existing);
        assert_eq!(store.get_last_revision_id().unwrap(), 0);

        let entries = store.list_audit_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event.event_type, "rollback_detected");
        assert_eq!(entries[0].event.handle, Some("item-1".to_owned()));
        assert_eq!(entries[0].event.decision, "rejected");
        assert_eq!(store.verify_audit_chain().unwrap(), 1);
    }
}
