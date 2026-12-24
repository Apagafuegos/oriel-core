//! Encrypted items and other records of an unlocked vault.

use super::{RecordRef, with_session};

/// See [`oriel_client::Session::encrypt_item`].
pub fn encrypt_item(
    handle: u32,
    item_json: &str,
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<Vec<u8>, String> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    with_session(handle, |it| it.encrypt_item(item_json, &record))
}

/// See [`oriel_client::Session::update_item`].
pub fn update_item(
    handle: u32,
    previous: &[u8],
    item_json: &str,
    record: &RecordRef,
) -> Result<Vec<u8>, String> {
    with_session(handle, |it| it.update_item(previous, item_json, record))
}

/// See [`oriel_client::Session::decrypt_item`].
pub fn decrypt_item(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<String, String> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    with_session(handle, |it| it.decrypt_item(ciphertext, &record))
}

/// See [`oriel_client::Session::decrypt_text`].
pub fn decrypt_text(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<String, String> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    with_session(handle, |it| it.decrypt_text(ciphertext, &record))
}

/// See [`oriel_client::Session::decrypt_item_field`].
pub fn decrypt_item_field(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
    field_name: &str,
) -> Result<String, String> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    with_session(handle, |it| {
        it.decrypt_item_field(ciphertext, &record, field_name)
    })
}

/// See [`oriel_client::Session::decrypt_item_summaries`].
pub fn decrypt_item_summaries(
    handle: u32,
    records: &[RecordRef],
    ciphertexts: &[Vec<u8>],
) -> Result<String, String> {
    with_session(handle, |it| it.decrypt_item_summaries(records, ciphertexts))
}
