//! Operations behind the `#[wasm_bindgen]` exports. They run on every target,
//! which `JsError` does not, so tests call them directly.
//!
//! Errors are fixed texts. They never contain anything from a vault.

mod bridge;
mod handles;
mod items;
mod opaque;
mod passkeys;

use oriel_crypto::{
    DeviceUnlockRecord, KdfParams, MasterPassword, SessionBlob, SessionMetadata, UserKey,
    UserSubkeys,
};
use oriel_domain::agent::hmac_domain_index;

pub use bridge::*;
use handles::Handles;
pub use items::*;
pub use opaque::*;
pub use passkeys::*;

struct UnlockedSession {
    user_key: UserKey,
    subkeys: UserSubkeys,
}

thread_local! {
    static SESSIONS: Handles<UnlockedSession> = Handles::new();
}

fn with_session<R>(
    handle: u32,
    run: impl FnOnce(&UnlockedSession) -> Result<R, String>,
) -> Result<R, String> {
    SESSIONS
        .with(|sessions| sessions.read(handle, run))
        .ok_or_else(|| "vault locked".to_owned())?
}

fn master_password(password: &str) -> Result<MasterPassword, String> {
    MasterPassword::new(password).map_err(|_| "invalid password".to_owned())
}

fn kdf_params(bytes: &[u8]) -> Result<KdfParams, String> {
    KdfParams::from_bytes(bytes).map_err(|_| "invalid kdf parameters".to_owned())
}

/// Insert a `UserKey` into the opaque handle table and return its handle.
pub fn insert_user_key(user_key: UserKey) -> Result<u32, String> {
    let subkeys = user_key
        .derive_subkeys()
        .map_err(|_| "key derivation failed".to_owned())?;
    Ok(SESSIONS.with(|sessions| sessions.insert(UnlockedSession { user_key, subkeys })))
}

/// Unlock from a local `DeviceUnlockRecord` and master password.
pub fn unlock_with_password(
    account_id: &str,
    device_id: &str,
    password: &str,
    record_cbor: &[u8],
) -> Result<u32, String> {
    let password = master_password(password)?;
    let record = DeviceUnlockRecord::from_bytes(record_cbor)
        .map_err(|_| "invalid unlock record".to_owned())?;
    let user_key = record
        .open(&password, account_id, device_id)
        .map_err(|_| "unlock failed".to_owned())?;
    insert_user_key(user_key)
}

/// Create the record that unlocks this device without the server.
pub fn create_unlock_record(
    handle: u32,
    account_id: &str,
    device_id: &str,
    password: &str,
    kdf_params_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let password = master_password(password)?;
    let params = kdf_params(kdf_params_bytes)?;
    with_session(handle, |session| {
        DeviceUnlockRecord::seal(&password, params, account_id, device_id, &session.user_key)
            .map(|record| record.to_bytes())
            .map_err(|_| "failed to create unlock record".to_owned())
    })
}

/// Unlock from a platform-wrapped `SessionBlob`.
pub fn unlock_with_session_blob(
    account_id: &str,
    blob_cbor: &[u8],
    now_unix: u64,
) -> Result<u32, String> {
    let (user_key, _) = SessionBlob::open_bytes(blob_cbor, account_id, now_unix)
        .map_err(|_| "session blob invalid or expired".to_owned())?;
    insert_user_key(user_key)
}

/// Export a raw `SessionBlob` (caller MUST wrap via WebCrypto before storage).
pub fn export_session_blob(
    handle: u32,
    account_id: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    auth_epoch: u64,
) -> Result<Vec<u8>, String> {
    with_session(handle, |session| {
        let metadata = SessionMetadata {
            account_id: account_id.to_owned(),
            created_at_unix,
            expires_at_unix,
            auth_epoch,
        };
        SessionBlob::export(&session.user_key, &metadata)
            .map(|blob| blob.expose_bytes().to_vec())
            .map_err(|_| "failed to create session blob".to_owned())
    })
}

/// Immediately drop and zeroize the session for `handle`.
pub fn lock(handle: u32) -> bool {
    SESSIONS.with(|sessions| sessions.take(handle)).is_some()
}

/// Compute the 32-byte blind HMAC domain index for `host_or_url`.
pub fn domain_index(handle: u32, host_or_url: &str) -> Result<Option<Vec<u8>>, String> {
    with_session(handle, |session| {
        Ok(
            hmac_domain_index(session.subkeys.domain_index_key(), host_or_url)
                .map(|index| index.to_vec()),
        )
    })
}
