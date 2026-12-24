//! Passkeys inside encrypted logins. Private keys stay in WebAssembly.

use oriel_client::{CreatedPasskey, PasskeyHome, RecordRef};

use super::with_session;

/// The relying party that `origin` may act for, or an error.
pub fn webauthn_validate_rp_id(origin: &str, rp_id: Option<&str>) -> Result<String, String> {
    oriel_client::webauthn_validate_rp_id(origin, rp_id).map_err(String::from)
}

/// Create a passkey inside a login.
pub fn webauthn_create(
    handle: u32,
    record: &RecordRef,
    home: &PasskeyHome<'_>,
    request_json: &str,
    now_ms: i64,
) -> Result<CreatedPasskey, String> {
    with_session(handle, |it| {
        it.webauthn_create(record, home, request_json, now_ms)
    })
}

/// The passkeys of a login, without their private keys.
pub fn webauthn_list(handle: u32, record: &RecordRef, ciphertext: &[u8]) -> Result<String, String> {
    with_session(handle, |it| it.webauthn_list(record, ciphertext))
}

/// Sign in with one passkey of a login.
pub fn webauthn_get(
    handle: u32,
    record: &RecordRef,
    ciphertext: &[u8],
    credential_id: &str,
    request_json: &str,
) -> Result<String, String> {
    with_session(handle, |it| {
        it.webauthn_get(record, ciphertext, credential_id, request_json)
    })
}
