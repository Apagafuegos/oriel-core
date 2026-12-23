//! SHA-512 hash-chained append-only audit log.
//!
//! Every entry commits to the previous entry's hash, so deleting, reordering,
//! or mutating any historical row is detectable by [`VaultStore::verify_audit_chain`].
//! The chain is domain-separated with the `pk-audit-v1:` label and every
//! variable-length field is length-prefixed to make the encoding unambiguous.

use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha512};

use crate::{StoreError, VaultStore};

/// Canonical hash domain-separation label.
const AUDIT_HASH_LABEL: &[u8] = b"pk-audit-v1:";

/// A single auditable event, before it is committed to the chain.
///
/// No field may carry a plaintext secret, decrypted payload, or key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub timestamp_ms: i64,
    pub event_type: String,
    pub principal_id: Option<String>,
    pub handle: Option<String>,
    pub target_host: Option<String>,
    pub operation: Option<String>,
    pub decision: String,
}

/// A committed, hash-chained audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub event: AuditEvent,
    pub prev_hash: [u8; 64],
    pub entry_hash: [u8; 64],
}

/// The all-zero hash used as the `prev_hash` of the very first entry.
const GENESIS_HASH: [u8; 64] = [0u8; 64];

fn push_len_prefixed(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn push_opt_len_prefixed(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            buf.push(1);
            push_len_prefixed(buf, value);
        }
        None => buf.push(0),
    }
}

/// Compute the canonical SHA-512 entry hash for `event` chained after `prev_hash`.
#[must_use]
pub fn compute_entry_hash(prev_hash: &[u8; 64], event: &AuditEvent) -> [u8; 64] {
    let mut buf = Vec::with_capacity(
        64 + AUDIT_HASH_LABEL.len() + 8 + event.event_type.len() + event.decision.len() + 16 + 64,
    );
    buf.extend_from_slice(prev_hash);
    buf.extend_from_slice(AUDIT_HASH_LABEL);
    buf.extend_from_slice(&event.timestamp_ms.to_be_bytes());
    push_len_prefixed(&mut buf, &event.event_type);
    push_opt_len_prefixed(&mut buf, event.principal_id.as_deref());
    push_opt_len_prefixed(&mut buf, event.handle.as_deref());
    push_opt_len_prefixed(&mut buf, event.target_host.as_deref());
    push_opt_len_prefixed(&mut buf, event.operation.as_deref());
    push_len_prefixed(&mut buf, &event.decision);

    let digest = Sha512::digest(&buf);
    let mut out = [0u8; 64];
    out.copy_from_slice(digest.as_slice());
    out
}

fn hash64(bytes: Vec<u8>) -> rusqlite::Result<[u8; 64]> {
    let mut out = [0u8; 64];
    if bytes.len() != out.len() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn row_to_audit_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        seq: row.get(0)?,
        event: AuditEvent {
            timestamp_ms: row.get(1)?,
            event_type: row.get(2)?,
            principal_id: row.get(3)?,
            handle: row.get(4)?,
            target_host: row.get(5)?,
            operation: row.get(6)?,
            decision: row.get(7)?,
        },
        prev_hash: hash64(row.get(8)?)?,
        entry_hash: hash64(row.get(9)?)?,
    })
}

const SELECT_AUDIT_COLUMNS: &str = "SELECT seq, timestamp_ms, event_type, principal_id, handle,
        target_host, operation, decision, prev_hash, entry_hash FROM audit_log";

impl VaultStore {
    /// Append `event` to the audit log, chaining it onto the current head.
    ///
    /// The caller supplies `timestamp_ms` inside `event` so the chain stays
    /// deterministic and testable.
    pub fn append_audit_event(&mut self, event: &AuditEvent) -> Result<AuditEntry, StoreError> {
        let prev_hash = self.latest_audit_hash()?;
        let entry_hash = compute_entry_hash(&prev_hash, event);
        let conn = self.conn_mut_ref()?;
        conn.execute(
            "INSERT INTO audit_log (
                timestamp_ms, event_type, principal_id, handle, target_host, operation,
                decision, prev_hash, entry_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                event.timestamp_ms,
                event.event_type,
                event.principal_id,
                event.handle,
                event.target_host,
                event.operation,
                event.decision,
                prev_hash.as_slice(),
                entry_hash.as_slice(),
            ],
        )
        .map_err(|_| StoreError::Database)?;
        let seq = conn.last_insert_rowid();
        Ok(AuditEntry {
            seq,
            event: event.clone(),
            prev_hash,
            entry_hash,
        })
    }

    /// List every audit entry in chain order (`seq ASC`).
    pub fn list_audit_entries(&self) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.conn_ref()?;
        let mut stmt = conn
            .prepare(&format!("{SELECT_AUDIT_COLUMNS} ORDER BY seq ASC"))
            .map_err(|_| StoreError::Database)?;
        let rows = stmt
            .query_map([], row_to_audit_entry)
            .map_err(|_| StoreError::Database)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|_| StoreError::Database)?);
        }
        Ok(out)
    }

    /// Recompute and verify the whole hash chain.
    ///
    /// Returns the number of verified entries, or
    /// [`StoreError::AuditChainTampered`] with the offending `seq` if any row
    /// was mutated, deleted (leaving a gap), or reordered.
    pub fn verify_audit_chain(&self) -> Result<usize, StoreError> {
        let entries = self.list_audit_entries()?;
        let mut prev_hash = GENESIS_HASH;
        for (expected_seq, entry) in (1_i64..).zip(entries.iter()) {
            if entry.seq != expected_seq {
                return Err(StoreError::AuditChainTampered(expected_seq));
            }
            if entry.prev_hash != prev_hash {
                return Err(StoreError::AuditChainTampered(entry.seq));
            }
            if compute_entry_hash(&entry.prev_hash, &entry.event) != entry.entry_hash {
                return Err(StoreError::AuditChainTampered(entry.seq));
            }
            prev_hash = entry.entry_hash;
        }
        Ok(entries.len())
    }

    fn latest_audit_hash(&self) -> Result<[u8; 64], StoreError> {
        let conn = self.conn_ref()?;
        let stored: Option<Vec<u8>> = conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StoreError::Database)?;
        match stored {
            Some(bytes) => hash64(bytes).map_err(|_| StoreError::Database),
            None => Ok(GENESIS_HASH),
        }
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

    fn event(seq: i64) -> AuditEvent {
        AuditEvent {
            timestamp_ms: 1_700_000_000_000 + seq,
            event_type: "capability_used".to_owned(),
            principal_id: Some("agent-1".to_owned()),
            handle: Some(format!("handle-{seq}")),
            target_host: Some("example.com".to_owned()),
            operation: Some("read".to_owned()),
            decision: "allow".to_owned(),
        }
    }

    #[test]
    fn append_and_verify_chain_roundtrip() {
        let mut store = test_store();
        let first = store.append_audit_event(&event(1)).unwrap();
        let second = store.append_audit_event(&event(2)).unwrap();
        let third = store.append_audit_event(&event(3)).unwrap();

        assert_eq!(first.seq, 1);
        assert_eq!(first.prev_hash, [0u8; 64]);
        assert_eq!(second.prev_hash, first.entry_hash);
        assert_eq!(third.prev_hash, second.entry_hash);

        let entries = store.list_audit_entries().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2], third);
        assert_eq!(store.verify_audit_chain().unwrap(), 3);
    }

    #[test]
    fn tampered_decision_is_detected() {
        let mut store = test_store();
        store.append_audit_event(&event(1)).unwrap();
        store.append_audit_event(&event(2)).unwrap();
        store.append_audit_event(&event(3)).unwrap();
        assert_eq!(store.verify_audit_chain().unwrap(), 3);

        store
            .conn_mut_ref()
            .unwrap()
            .execute("UPDATE audit_log SET decision = 'deny' WHERE seq = 2", [])
            .unwrap();

        assert_eq!(
            store.verify_audit_chain().unwrap_err(),
            StoreError::AuditChainTampered(2)
        );
    }

    #[test]
    fn deleted_row_gap_is_detected() {
        let mut store = test_store();
        store.append_audit_event(&event(1)).unwrap();
        store.append_audit_event(&event(2)).unwrap();
        store.append_audit_event(&event(3)).unwrap();

        store
            .conn_mut_ref()
            .unwrap()
            .execute("DELETE FROM audit_log WHERE seq = 2", [])
            .unwrap();

        match store.verify_audit_chain() {
            Err(StoreError::AuditChainTampered(seq)) => assert_eq!(seq, 2),
            other => panic!("expected AuditChainTampered, got {other:?}"),
        }
    }
}
