//! Opaque-handle WebAssembly (`@oriel/core-wasm`) bindings for Oriel
//! (`pk`). Excludes native-only storage (`oriel-store`) and OS keyring crates.
//!
//! Raw `UserKey` bytes never cross the JS/WASM boundary except through
//! explicit session custody blobs (`export_session_blob` /
//! `unlock_with_session_blob`). Sessions, pending logins and bridge objects
//! live in WASM linear memory referenced only by opaque `u32` handles.
//!
//! Expensive functions return promises, but WASM has one thread: a call blocks
//! its caller's thread until it is done. Split bulk work into chunks.

pub mod api;

use api::{PasskeyHome, RecordRef};
use js_sys::Uint8Array;
use oriel_crypto::{HybridSignature, HybridVerifyingKey, KdfParams};
use oriel_domain::{
    agent::{AgentGrant, AgentOp, GrantRequest, SignedAgentGrant, verify_agent_grant},
    generator::{
        PassphraseOptions, PasswordOptions, generate_from_password_rules, generate_passphrase,
        generate_password, parse_password_rules,
    },
    import::{import_bitwarden_csv, import_bitwarden_json},
    models::{LoginUri, UnixMillis, UriMatchRule},
    strength::estimate_strength,
    totp::totp_now,
    uri::{EquivalentDomains, match_uris, registrable_domain},
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn js_err(msg: &str) -> JsError {
    JsError::new(msg)
}

fn js<T>(result: Result<T, String>) -> Result<T, JsError> {
    result.map_err(|error| js_err(&error))
}

/// A pending step and the message that the other side needs next.
#[wasm_bindgen(getter_with_clone)]
pub struct Step {
    #[wasm_bindgen(readonly)]
    pub handle: u32,
    #[wasm_bindgen(readonly)]
    pub message: Vec<u8>,
}

fn step(result: Result<(u32, Vec<u8>), String>) -> Result<Step, JsError> {
    js(result.map(|(handle, message)| Step { handle, message }))
}

/// Everything that a new account sends to the server, and its first session.
#[wasm_bindgen(getter_with_clone)]
pub struct Registration {
    #[wasm_bindgen(readonly)]
    pub session: u32,
    #[wasm_bindgen(readonly)]
    pub message: Vec<u8>,
    #[wasm_bindgen(readonly)]
    pub account_wrap: Vec<u8>,
    #[wasm_bindgen(readonly)]
    pub public_xwing: Vec<u8>,
    #[wasm_bindgen(readonly)]
    pub public_ed25519: Vec<u8>,
    #[wasm_bindgen(readonly)]
    pub public_mldsa65: Vec<u8>,
    /// Private halves of the public keys, sealed with the vault key.
    #[wasm_bindgen(readonly)]
    pub wrapped_keypair: Vec<u8>,
}

/// What an account sends to the server to get another password.
#[wasm_bindgen(getter_with_clone)]
pub struct PasswordChange {
    #[wasm_bindgen(readonly)]
    pub message: Vec<u8>,
    #[wasm_bindgen(readonly)]
    pub account_wrap: Vec<u8>,
}

/// An encrypted item with its new passkey. Store it before the page gets
/// `response_json`.
#[wasm_bindgen(getter_with_clone)]
pub struct CreatedPasskey {
    #[wasm_bindgen(readonly)]
    pub ciphertext: Vec<u8>,
    #[wasm_bindgen(readonly)]
    pub response_json: String,
}

// Session

#[wasm_bindgen]
pub async fn unlock_with_password(
    account_id: String,
    device_id: String,
    password: String,
    record_cbor: Vec<u8>,
) -> Result<u32, JsError> {
    let password = Zeroizing::new(password);
    js(api::unlock_with_password(
        &account_id,
        &device_id,
        &password,
        &record_cbor,
    ))
}

/// Creates the record that [`unlock_with_password`] needs, after a login.
#[wasm_bindgen]
pub async fn create_unlock_record(
    handle: u32,
    account_id: String,
    device_id: String,
    password: String,
    kdf_params: Vec<u8>,
) -> Result<Vec<u8>, JsError> {
    let password = Zeroizing::new(password);
    js(api::create_unlock_record(
        handle,
        &account_id,
        &device_id,
        &password,
        &kdf_params,
    ))
}

#[wasm_bindgen]
pub fn unlock_with_session_blob(
    account_id: &str,
    blob_cbor: &[u8],
    now_unix: u64,
) -> Result<u32, JsError> {
    js(api::unlock_with_session_blob(
        account_id, blob_cbor, now_unix,
    ))
}

#[wasm_bindgen]
pub fn export_session_blob(
    handle: u32,
    account_id: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    auth_epoch: u64,
) -> Result<Vec<u8>, JsError> {
    js(api::export_session_blob(
        handle,
        account_id,
        created_at_unix,
        expires_at_unix,
        auth_epoch,
    ))
}

#[wasm_bindgen]
pub fn lock(handle: u32) -> bool {
    api::lock(handle)
}

// Registration and login (CR-2)

/// Encoded parameters for a new account.
#[wasm_bindgen]
pub fn default_kdf_params() -> Vec<u8> {
    KdfParams::default_profile().to_bytes().to_vec()
}

#[wasm_bindgen]
pub async fn opaque_register_start(
    account_id: String,
    password: String,
    kdf_params: Vec<u8>,
) -> Result<Step, JsError> {
    let password = Zeroizing::new(password);
    step(api::opaque_register_start(
        &account_id,
        &password,
        &kdf_params,
    ))
}

#[wasm_bindgen]
pub async fn opaque_register_finish(
    state: u32,
    response: Vec<u8>,
) -> Result<Registration, JsError> {
    let api::Registered {
        session,
        message,
        account_wrap,
        public_xwing,
        public_ed25519,
        public_mldsa65,
        wrapped_keypair,
    } = js(api::opaque_register_finish(state, &response))?;
    Ok(Registration {
        session,
        message,
        account_wrap,
        public_xwing,
        public_ed25519,
        public_mldsa65,
        wrapped_keypair,
    })
}

/// Finishes [`opaque_register_start`] for an existing account and its new
/// password. The vault key of `session` stays the same.
#[wasm_bindgen]
pub async fn opaque_password_change_finish(
    state: u32,
    response: Vec<u8>,
    session: u32,
) -> Result<PasswordChange, JsError> {
    let change = js(api::opaque_password_change_finish(
        state, &response, session,
    ))?;
    Ok(PasswordChange {
        message: change.message,
        account_wrap: change.account_wrap,
    })
}

#[wasm_bindgen]
pub async fn opaque_login_start(
    account_id: String,
    password: String,
    kdf_params: Vec<u8>,
) -> Result<Step, JsError> {
    let password = Zeroizing::new(password);
    step(api::opaque_login_start(&account_id, &password, &kdf_params))
}

#[wasm_bindgen]
pub async fn opaque_login_finish(state: u32, response: Vec<u8>) -> Result<Step, JsError> {
    step(api::opaque_login_finish(state, &response))
}

/// Returns a login for [`unlock_with_account_wrap`], which can wait for a
/// second factor.
#[wasm_bindgen]
pub async fn opaque_login_confirm(state: u32, confirmation: Vec<u8>) -> Result<u32, JsError> {
    js(api::opaque_login_confirm(state, &confirmation))
}

#[wasm_bindgen]
pub async fn unlock_with_account_wrap(login: u32, account_wrap: Vec<u8>) -> Result<u32, JsError> {
    js(api::unlock_with_account_wrap(login, &account_wrap))
}

/// Wipes a registration or login that will not be finished.
#[wasm_bindgen]
pub fn opaque_cancel(handle: u32) -> bool {
    api::opaque_cancel(handle)
}

// Items (CR-1)

#[wasm_bindgen]
pub fn encrypt_item(
    handle: u32,
    item_json: &str,
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<Vec<u8>, JsError> {
    js(api::encrypt_item(
        handle, item_json, tenant_id, item_id, field_path,
    ))
}

/// Encrypts the edited form of an item from [`decrypt_item`].
#[wasm_bindgen]
pub fn update_item(
    handle: u32,
    previous: &[u8],
    item_json: &str,
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<Vec<u8>, JsError> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    js(api::update_item(handle, previous, item_json, &record))
}

/// Returns the item for editing. The keys of its passkeys are empty.
#[wasm_bindgen]
pub fn decrypt_item(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<String, JsError> {
    js(api::decrypt_item(
        handle, ciphertext, tenant_id, item_id, field_path,
    ))
}

/// Returns a folder name, a setting or a history.
#[wasm_bindgen]
pub fn decrypt_text(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<String, JsError> {
    js(api::decrypt_text(
        handle, ciphertext, tenant_id, item_id, field_path,
    ))
}

/// `field_name` is `username`, `password`, `totp`, `notes`, `summary`, or a
/// JSON pointer such as `/data/payment_card/number`.
#[wasm_bindgen]
pub fn decrypt_item_field(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
    field_name: &str,
) -> Result<String, JsError> {
    js(api::decrypt_item_field(
        handle, ciphertext, tenant_id, item_id, field_path, field_name,
    ))
}

/// `records_json` is `[{ "tenant_id", "item_id", "field_path" }]`, one for each
/// ciphertext. Returns `{ "items": [...], "failed": [item ids] }`.
#[wasm_bindgen]
pub async fn decrypt_item_summaries(
    handle: u32,
    records_json: String,
    ciphertexts: Vec<Uint8Array>,
) -> Result<String, JsError> {
    let records: Vec<RecordRef> =
        serde_json::from_str(&records_json).map_err(|_| js_err("invalid records"))?;
    let ciphertexts: Vec<Vec<u8>> = ciphertexts.iter().map(Uint8Array::to_vec).collect();
    js(api::decrypt_item_summaries(handle, &records, &ciphertexts))
}

// Passkeys

/// Returns the relying party that `origin` may act for.
#[wasm_bindgen]
pub fn webauthn_validate_rp_id(origin: &str, rp_id: Option<String>) -> Result<String, JsError> {
    js(api::webauthn_validate_rp_id(origin, rp_id.as_deref()))
}

/// Adds a passkey to an existing login (`ciphertext`) or to a new one
/// (`new_item_json`). Exactly one of the two has to be given.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn webauthn_create(
    handle: u32,
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
    ciphertext: Option<Vec<u8>>,
    new_item_json: Option<String>,
    request_json: &str,
    now_ms: i64,
) -> Result<CreatedPasskey, JsError> {
    let home = match (&ciphertext, &new_item_json) {
        (Some(ciphertext), None) => PasskeyHome::Existing(ciphertext),
        (None, Some(json)) => PasskeyHome::New(json),
        _ => return Err(js_err("either an item or a new one")),
    };
    let record = RecordRef::new(tenant_id, item_id, field_path);
    let created = js(api::webauthn_create(
        handle,
        &record,
        &home,
        request_json,
        now_ms,
    ))?;
    Ok(CreatedPasskey {
        ciphertext: created.ciphertext,
        response_json: created.response_json,
    })
}

/// Lists the passkeys of a login without their keys.
#[wasm_bindgen]
pub fn webauthn_list(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<String, JsError> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    js(api::webauthn_list(handle, &record, ciphertext))
}

#[wasm_bindgen]
pub fn webauthn_get(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
    credential_id: &str,
    request_json: &str,
) -> Result<String, JsError> {
    let record = RecordRef::new(tenant_id, item_id, field_path);
    js(api::webauthn_get(
        handle,
        &record,
        ciphertext,
        credential_id,
        request_json,
    ))
}

// Matching, codes, generator and import

#[wasm_bindgen(js_name = hmac_domain_index)]
pub fn wasm_hmac_domain_index(handle: u32, host_or_url: &str) -> Result<Option<Vec<u8>>, JsError> {
    js(api::domain_index(handle, host_or_url))
}

#[wasm_bindgen(js_name = registrable_domain)]
pub fn wasm_registrable_domain(host: &str) -> Option<String> {
    registrable_domain(host)
}

#[wasm_bindgen(js_name = match_uris)]
pub fn wasm_match_uris(
    target_url: &str,
    item_uris_json: &str,
    default_rule_json: &str,
) -> Result<String, JsError> {
    let uris: Vec<LoginUri> =
        serde_json::from_str(item_uris_json).map_err(|_| js_err("invalid uris json"))?;
    let default_rule: UriMatchRule =
        serde_json::from_str(default_rule_json).map_err(|_| js_err("invalid default rule"))?;
    let eq = EquivalentDomains::builtin();
    let outcome = match_uris(target_url, &uris, default_rule, &eq);
    let summary = serde_json::json!({
        "matched": outcome.best().is_some(),
        "best_index": outcome.best().map(|m| m.uri_index),
        "scheme_downgrade": outcome.best().is_some_and(|m| m.scheme_downgrade),
        "exact_host_match": outcome.best().is_some_and(|m| m.exact_host_match),
    });
    serde_json::to_string(&summary).map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen(js_name = totp_now)]
pub fn wasm_totp_now(input: &str, unix_secs: u64) -> Result<String, JsError> {
    let code = totp_now(input, unix_secs).map_err(|_| js_err("invalid totp"))?;
    serde_json::to_string(&serde_json::json!({
        "code": code.code.expose(),
        "period": code.period,
        "remaining_secs": code.remaining_secs,
    }))
    .map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen(js_name = generate_password)]
pub fn wasm_generate_password(length: usize) -> Result<String, JsError> {
    let opts = PasswordOptions {
        length,
        ..PasswordOptions::default()
    };
    generate_password(&opts)
        .map(|s| s.expose().to_owned())
        .map_err(|_| js_err("password generation failed"))
}

#[wasm_bindgen(js_name = generate_passphrase)]
pub fn wasm_generate_passphrase(words: usize) -> Result<String, JsError> {
    let opts = PassphraseOptions {
        words,
        ..PassphraseOptions::default()
    };
    generate_passphrase(&opts)
        .map(|s| s.expose().to_owned())
        .map_err(|_| js_err("passphrase generation failed"))
}

#[wasm_bindgen(js_name = generate_from_password_rules)]
pub fn wasm_generate_from_password_rules(rules_str: &str) -> Result<String, JsError> {
    let rules = parse_password_rules(rules_str).map_err(|_| js_err("invalid password rules"))?;
    generate_from_password_rules(&rules)
        .map(|s| s.expose().to_owned())
        .map_err(|_| js_err("unsatisfiable password rules"))
}

#[wasm_bindgen(js_name = strength)]
pub fn wasm_strength(password: &str, user_inputs_json: &str) -> Result<String, JsError> {
    let inputs: Vec<String> =
        serde_json::from_str(user_inputs_json).map_err(|_| js_err("invalid user inputs"))?;
    let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    let report = estimate_strength(password, &refs);
    serde_json::to_string(&serde_json::json!({
        "score": report.score.as_u8(),
        "guesses": report.guesses,
        "guesses_log10": report.guesses_log10,
    }))
    .map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen(js_name = import_bitwarden_json)]
pub async fn wasm_import_bitwarden_json(input: &str, now_ms: i64) -> Result<String, JsError> {
    let res =
        import_bitwarden_json(input, UnixMillis(now_ms)).map_err(|_| js_err("import failed"))?;
    serde_json::to_string(&serde_json::json!({
        "folders": res.folders.len(),
        "items": res.items.len(),
        "warnings": res.warnings.len(),
    }))
    .map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen(js_name = import_bitwarden_csv)]
pub async fn wasm_import_bitwarden_csv(input: &str, now_ms: i64) -> Result<String, JsError> {
    let res =
        import_bitwarden_csv(input, UnixMillis(now_ms)).map_err(|_| js_err("import failed"))?;
    serde_json::to_string(&serde_json::json!({
        "folders": res.folders.len(),
        "items": res.items.len(),
        "warnings": res.warnings.len(),
    }))
    .map_err(|_| js_err("serialization failed"))
}

// Agents (CR-4)

/// Checks a grant as `agent/fill` delivers it. Returns the grant as JSON.
/// `prior_uses` MUST be counted by `grant_id`.
#[wasm_bindgen(js_name = verify_agent_grant)]
#[allow(clippy::too_many_arguments)]
pub fn wasm_verify_agent_grant(
    grant_cbor: &[u8],
    signature: &[u8],
    verifying_key: &[u8],
    now_unix: u64,
    op_json: &str,
    item_id: Option<String>,
    item_tags: Vec<String>,
    target_host: Option<String>,
    prior_uses: u32,
) -> Result<String, JsError> {
    let grant = AgentGrant::from_canonical_bytes(grant_cbor).map_err(|e| js_err(&e.to_string()))?;
    let signature =
        HybridSignature::from_bytes(signature).map_err(|_| js_err("invalid signature"))?;
    let key = HybridVerifyingKey::from_bytes(verifying_key)
        .map_err(|_| js_err("invalid verifying key"))?;
    let op: AgentOp = serde_json::from_str(op_json).map_err(|_| js_err("invalid op"))?;
    let signed = SignedAgentGrant { grant, signature };
    let tags: Vec<&str> = item_tags.iter().map(String::as_str).collect();
    let request = GrantRequest {
        op,
        item_id: item_id.as_deref(),
        item_tags: &tags,
        target_host: target_host.as_deref(),
        required_access: None,
    };
    let verified = verify_agent_grant(&signed, &key, now_unix, &request, prior_uses)
        .map_err(|e| js_err(&e.to_string()))?;
    serde_json::to_string(verified).map_err(|_| js_err("serialization failed"))
}

// Desktop bridge (CR-3, CR-8, CR-9)

#[wasm_bindgen]
pub fn bridge_identity_create() -> Result<u32, JsError> {
    js(api::bridge_identity_create())
}

/// Secret. Wrap it with a non-extractable WebCrypto key before storing it.
#[wasm_bindgen]
pub fn bridge_identity_export(identity: u32) -> Result<Vec<u8>, JsError> {
    js(api::bridge_identity_export(identity))
}

#[wasm_bindgen]
pub fn bridge_identity_import(seeds: &[u8]) -> Result<u32, JsError> {
    js(api::bridge_identity_import(seeds))
}

#[wasm_bindgen]
pub fn bridge_identity_public(identity: u32) -> Result<Vec<u8>, JsError> {
    js(api::bridge_identity_public(identity))
}

/// Finish it with the same identity.
#[wasm_bindgen]
pub fn bridge_handshake_start(identity: u32) -> Result<Step, JsError> {
    step(api::bridge_handshake_start(identity))
}

/// Leave out `pinned_peer` only while pairing.
#[wasm_bindgen]
pub fn bridge_handshake_finish(
    state: u32,
    identity: u32,
    message: &[u8],
    pinned_peer: Option<Vec<u8>>,
) -> Result<Step, JsError> {
    step(api::bridge_handshake_finish(
        state,
        identity,
        message,
        pinned_peer.as_deref(),
    ))
}

#[wasm_bindgen]
pub fn bridge_seal(transport: u32, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    js(api::bridge_seal(transport, plaintext))
}

#[wasm_bindgen]
pub fn bridge_open(transport: u32, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    js(api::bridge_open(transport, ciphertext))
}

/// Five words, joined with hyphens.
#[wasm_bindgen]
pub fn bridge_fingerprint(transport: u32) -> Result<String, JsError> {
    js(api::bridge_fingerprint(transport)).map(|words| words.join("-"))
}

#[wasm_bindgen]
pub fn bridge_peer_identity(transport: u32) -> Result<Vec<u8>, JsError> {
    js(api::bridge_peer_identity(transport))
}

/// The key for one `unlock/request`: `message` is its `response_key`.
#[wasm_bindgen]
pub fn bridge_unlock_start() -> Result<Step, JsError> {
    step(api::bridge_unlock_start())
}

/// Opens `sealed_session_blob` of the answer and returns a session. The key
/// works once, also if this fails.
#[wasm_bindgen]
pub fn bridge_unlock_finish(
    key: u32,
    account_id: &str,
    sealed: &[u8],
    now_unix: u64,
) -> Result<u32, JsError> {
    js(api::bridge_unlock_finish(key, account_id, sealed, now_unix))
}

/// Drops an identity, handshake, transport or unlock key.
#[wasm_bindgen]
pub fn bridge_close(handle: u32) -> bool {
    api::bridge_close(handle)
}

/// Encodes a message such as `{"lock/broadcast":{"reason":"idle"}}`.
#[wasm_bindgen]
pub fn bridge_encode(message_json: &str) -> Result<Vec<u8>, JsError> {
    js(api::bridge_encode(message_json))
}

#[wasm_bindgen]
pub fn bridge_decode(bytes: &[u8]) -> Result<String, JsError> {
    js(api::bridge_decode(bytes))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use oriel_crypto::UserKey;
    use oriel_domain::SecretString;
    use oriel_domain::models::{ITEM_SCHEMA_VERSION, ItemData, Login, VaultItem};

    #[test]
    fn opaque_session_handle_encrypts_decrypts_and_locks() {
        let key = UserKey::random().unwrap();
        let handle = api::insert_user_key(key).unwrap();

        let item = VaultItem {
            schema_version: ITEM_SCHEMA_VERSION,
            item_version: 1,
            created_at: UnixMillis(1_700_000_000_000),
            updated_at: UnixMillis(1_700_000_000_000),
            deleted_at: None,
            name: "Example".into(),
            notes: None,
            folder_id: None,
            favorite: false,
            reprompt: false,
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            password_history: vec![],
            data: ItemData::Login(Login {
                username: Some("alice".into()),
                password: Some(SecretString::from("s3cr3t-pass")),
                ..Login::default()
            }),
            extra: Default::default(),
        };
        let json = item.to_json().unwrap();
        let json_str = std::str::from_utf8(json.expose()).unwrap();

        let ct = api::encrypt_item(handle, json_str, "acct-1", "item-1", "item").unwrap();
        let pw =
            api::decrypt_item_field(handle, &ct, "acct-1", "item-1", "item", "password").unwrap();
        assert_eq!(pw, "s3cr3t-pass");

        let idx = api::domain_index(handle, "https://auth.example.com").unwrap();
        assert_eq!(idx.unwrap().len(), 32);

        // Export & re-unlock via SessionBlob.
        let blob = api::export_session_blob(handle, "acct-1", 100, 200, 1).unwrap();
        assert!(api::lock(handle));
        assert!(
            api::decrypt_item_field(handle, &ct, "acct-1", "item-1", "item", "password").is_err()
        );

        let handle2 = api::unlock_with_session_blob("acct-1", &blob, 150).unwrap();
        let pw2 =
            api::decrypt_item_field(handle2, &ct, "acct-1", "item-1", "item", "password").unwrap();
        assert_eq!(pw2, "s3cr3t-pass");
        assert!(api::lock(handle2));
    }
}
