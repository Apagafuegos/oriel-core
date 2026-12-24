//! Operations behind the `#[wasm_bindgen]` exports. They run on every target,
//! which `JsError` does not, so tests call them directly.
//!
//! Errors are fixed texts. They never contain anything from a vault.

mod bridge;
mod handles;
mod items;
mod opaque;
mod passkeys;

use oriel_client::{Session, SessionError};
use oriel_crypto::{KdfParams, MasterPassword, UserKey};

pub use bridge::*;
use handles::Handles;
pub use items::*;
pub use opaque::*;
pub use oriel_client::{CreatedPasskey, PasskeyHome, RecordRef};
pub use passkeys::*;

thread_local! {
    static SESSIONS: Handles<Session> = Handles::new();
}

fn with_session<R>(
    handle: u32,
    run: impl FnOnce(&Session) -> Result<R, SessionError>,
) -> Result<R, String> {
    SESSIONS
        .with(|sessions| sessions.read(handle, run))
        .ok_or_else(|| "vault locked".to_owned())?
        .map_err(String::from)
}

fn master_password(password: &str) -> Result<MasterPassword, String> {
    MasterPassword::new(password).map_err(|_| "invalid password".to_owned())
}

fn kdf_params(bytes: &[u8]) -> Result<KdfParams, String> {
    KdfParams::from_bytes(bytes).map_err(|_| "invalid kdf parameters".to_owned())
}

fn insert(session: Result<Session, SessionError>) -> Result<u32, String> {
    let session = session?;
    Ok(SESSIONS.with(|sessions| sessions.insert(session)))
}

/// Insert a `UserKey` into the opaque handle table and return its handle.
pub fn insert_user_key(user_key: UserKey) -> Result<u32, String> {
    insert(Session::new(user_key))
}

/// Unlock from a local `DeviceUnlockRecord` and master password.
pub fn unlock_with_password(
    account_id: &str,
    device_id: &str,
    password: &str,
    record_cbor: &[u8],
) -> Result<u32, String> {
    insert(Session::unlock_with_password(
        account_id,
        device_id,
        password,
        record_cbor,
    ))
}

/// Create the record that unlocks this device without the server.
pub fn create_unlock_record(
    handle: u32,
    account_id: &str,
    device_id: &str,
    password: &str,
    kdf_params_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    with_session(handle, |it| {
        it.create_unlock_record(account_id, device_id, password, kdf_params_bytes)
    })
}

/// Unlock from a platform-wrapped `SessionBlob`.
pub fn unlock_with_session_blob(
    account_id: &str,
    blob_cbor: &[u8],
    now_unix: u64,
) -> Result<u32, String> {
    insert(Session::unlock_with_blob(account_id, blob_cbor, now_unix))
}

/// Export a raw `SessionBlob` (caller MUST wrap via WebCrypto before storage).
pub fn export_session_blob(
    handle: u32,
    account_id: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    auth_epoch: u64,
) -> Result<Vec<u8>, String> {
    with_session(handle, |it| {
        it.export_blob(account_id, created_at_unix, expires_at_unix, auth_epoch)
    })
}

/// Immediately drop and zeroize the session for `handle`.
pub fn lock(handle: u32) -> bool {
    SESSIONS.with(|sessions| sessions.take(handle)).is_some()
}

/// Compute the 32-byte blind HMAC domain index for `host_or_url`.
pub fn domain_index(handle: u32, host_or_url: &str) -> Result<Option<Vec<u8>>, String> {
    with_session(handle, |it| Ok(it.domain_index(host_or_url)))
}
