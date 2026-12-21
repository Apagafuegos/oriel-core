//! Opaque-handle WebAssembly (`@pk/core-wasm`) bindings for Password Keeper
//! (`pk`). Excludes native-only storage (`pk-store`) and OS keyring crates.
//!
//! Raw `UserKey` bytes never cross the JS/WASM boundary except through
//! explicit session custody blobs (`export_session_blob` /
//! `unlock_with_session_blob`). All unlocked sessions live in WASM linear
//! memory referenced only by opaque `u32` handles.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

use pk_crypto::{
    CipherEnvelope, DeviceUnlockRecord, EnvelopeContext, HybridSignature, HybridVerifyingKey,
    KdfId, KdfParams, MasterPassword, SessionBlob, SessionMetadata, UserKey, UserSubkeys,
};
use pk_domain::{
    agent::{
        AgentGrant, AgentOp, GrantRequest, SignedAgentGrant, hmac_domain_index, verify_agent_grant,
    },
    generator::{
        PassphraseOptions, PasswordOptions, generate_from_password_rules, generate_passphrase,
        generate_password, parse_password_rules,
    },
    import::{import_bitwarden_csv, import_bitwarden_json},
    models::{ItemData, ItemSummary, LoginUri, UnixMillis, UriMatchRule, VaultItem},
    strength::estimate_strength,
    totp::totp_now,
    uri::{EquivalentDomains, match_uris, registrable_domain},
};
use pk_ipc_proto::{
    BridgeIdentity, InitiatorState, NoiseTransport, PeerIdentityPublic, initiator_finish,
    initiator_start,
};
use wasm_bindgen::prelude::*;

struct UnlockedSession {
    user_key: UserKey,
    subkeys: UserSubkeys,
}

static NEXT_HANDLE: AtomicU32 = AtomicU32::new(1);

fn alloc_handle() -> u32 {
    NEXT_HANDLE.fetch_add(1, Ordering::Relaxed)
}

thread_local! {
    static SESSIONS: RefCell<HashMap<u32, UnlockedSession>> = RefCell::new(HashMap::new());
    static BRIDGE_IDS: RefCell<HashMap<u32, BridgeIdentity>> = RefCell::new(HashMap::new());
    static BRIDGE_INIT: RefCell<HashMap<u32, InitiatorState>> = RefCell::new(HashMap::new());
    static BRIDGE_TX: RefCell<HashMap<u32, NoiseTransport>> = RefCell::new(HashMap::new());
}

fn js_err(msg: &str) -> JsError {
    JsError::new(msg)
}

/// Core session-backed operations shared between `#[wasm_bindgen]` exports and
/// native unit tests.
pub mod api {
    use super::*;

    /// Insert a `UserKey` into the opaque handle table and return its handle.
    pub fn insert_user_key(user_key: UserKey) -> Result<u32, String> {
        let subkeys = user_key
            .derive_subkeys()
            .map_err(|_| "key derivation failed".to_owned())?;
        let handle = alloc_handle();
        SESSIONS.with(|map| {
            map.borrow_mut()
                .insert(handle, UnlockedSession { user_key, subkeys });
        });
        Ok(handle)
    }

    /// Unlock from a local `DeviceUnlockRecord` and master password.
    pub fn unlock_with_password(
        account_id: &str,
        device_id: &str,
        password: &str,
        record_cbor: &[u8],
    ) -> Result<u32, String> {
        let mp = MasterPassword::new(password).map_err(|_| "invalid password".to_owned())?;
        let record = DeviceUnlockRecord::from_bytes(record_cbor)
            .map_err(|_| "invalid unlock record".to_owned())?;
        let user_key = record
            .open(&mp, account_id, device_id)
            .map_err(|_| "unlock failed".to_owned())?;
        insert_user_key(user_key)
    }

    /// Unlock from a platform-wrapped `SessionBlob`.
    pub fn unlock_with_session_blob(
        account_id: &str,
        blob_cbor: &[u8],
        now_unix: u64,
    ) -> Result<u32, String> {
        let (user_key, _meta) = SessionBlob::open_bytes(blob_cbor, account_id, now_unix)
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
        SESSIONS.with(|map| {
            let guard = map.borrow();
            let session = guard
                .get(&handle)
                .ok_or_else(|| "vault locked".to_owned())?;
            let meta = SessionMetadata {
                account_id: account_id.to_owned(),
                created_at_unix,
                expires_at_unix,
                auth_epoch,
            };
            let blob = SessionBlob::export(&session.user_key, &meta)
                .map_err(|_| "failed to create session blob".to_owned())?;
            Ok(blob.expose_bytes().to_vec())
        })
    }

    /// Immediately drop and zeroize the session for `handle`.
    pub fn lock(handle: u32) -> bool {
        SESSIONS.with(|map| map.borrow_mut().remove(&handle).is_some())
    }

    /// Encrypt a serialized `VaultItem` JSON string into a `CipherEnvelope` (CR-1).
    pub fn encrypt_item(
        handle: u32,
        item_json: &str,
        tenant_id: &str,
        item_id: &str,
        field_path: &str,
    ) -> Result<Vec<u8>, String> {
        SESSIONS.with(|map| {
            let guard = map.borrow();
            let session = guard
                .get(&handle)
                .ok_or_else(|| "vault locked".to_owned())?;
            let ctx = EnvelopeContext {
                tenant_id,
                item_id,
                field_path,
            };
            let env = CipherEnvelope::seal(
                session.subkeys.item_wrap_key().as_wrapping_key(),
                KdfId::None,
                ctx,
                item_json.as_bytes(),
            )
            .map_err(|_| "encryption failed".to_owned())?;
            Ok(env.to_bytes())
        })
    }

    /// Decrypt one item envelope and return a single requested field (`password`,
    /// `username`, `totp`, `notes`, or `summary`).
    pub fn decrypt_item_field(
        handle: u32,
        ciphertext: &[u8],
        tenant_id: &str,
        item_id: &str,
        field_path: &str,
        field_name: &str,
    ) -> Result<String, String> {
        SESSIONS.with(|map| {
            let guard = map.borrow();
            let session = guard
                .get(&handle)
                .ok_or_else(|| "vault locked".to_owned())?;
            let ctx = EnvelopeContext {
                tenant_id,
                item_id,
                field_path,
            };
            let env = CipherEnvelope::from_bytes(ciphertext)
                .map_err(|_| "invalid ciphertext".to_owned())?;
            let plain = env
                .open(session.subkeys.item_wrap_key().as_wrapping_key(), ctx)
                .map_err(|_| "decryption failed".to_owned())?;
            let item = VaultItem::from_json(plain.expose())
                .map_err(|_| "invalid vault item".to_owned())?;
            match field_name {
                "summary" => serde_json::to_string(&ItemSummary::new(item_id, &item))
                    .map_err(|_| "serialization failed".to_owned()),
                "notes" => Ok(item
                    .notes
                    .as_ref()
                    .map(|s| s.expose().to_owned())
                    .unwrap_or_default()),
                "username" => match &item.data {
                    ItemData::Login(l) => Ok(l.username.clone().unwrap_or_default()),
                    _ => Err("not a login item".to_owned()),
                },
                "password" => match &item.data {
                    ItemData::Login(l) => Ok(l
                        .password
                        .as_ref()
                        .map(|s| s.expose().to_owned())
                        .unwrap_or_default()),
                    _ => Err("not a login item".to_owned()),
                },
                "totp" => match &item.data {
                    ItemData::Login(l) => Ok(l
                        .totp
                        .as_ref()
                        .map(|s| s.expose().to_owned())
                        .unwrap_or_default()),
                    _ => Err("not a login item".to_owned()),
                },
                _ => Err("unknown field".to_owned()),
            }
        })
    }

    /// Compute the 32-byte blind HMAC domain index for `host_or_url`.
    pub fn domain_index(handle: u32, host_or_url: &str) -> Result<Option<Vec<u8>>, String> {
        SESSIONS.with(|map| {
            let guard = map.borrow();
            let session = guard
                .get(&handle)
                .ok_or_else(|| "vault locked".to_owned())?;
            Ok(
                hmac_domain_index(session.subkeys.domain_index_key(), host_or_url)
                    .map(|t| t.to_vec()),
            )
        })
    }

    /// Create a new Noise-XX hybrid bridge identity and return its handle (CR-3).
    pub fn bridge_identity_create() -> Result<u32, String> {
        let id = BridgeIdentity::generate().map_err(|_| "identity generation failed".to_owned())?;
        let handle = alloc_handle();
        BRIDGE_IDS.with(|m| {
            m.borrow_mut().insert(handle, id);
        });
        Ok(handle)
    }

    /// Start a Noise-XX hybrid initiator handshake, returning `(state_handle, msg1_bytes)`.
    pub fn bridge_handshake_start() -> Result<(u32, Vec<u8>), String> {
        let (state, msg1) = initiator_start().map_err(|_| "handshake start failed".to_owned())?;
        let handle = alloc_handle();
        BRIDGE_INIT.with(|m| {
            m.borrow_mut().insert(handle, state);
        });
        Ok((handle, msg1))
    }

    /// Finish the Noise-XX hybrid initiator handshake, returning `(transport_handle, msg3_bytes)`.
    pub fn bridge_handshake_finish(
        state_handle: u32,
        identity_handle: u32,
        msg2_bytes: &[u8],
        pinned_peer_json: Option<&str>,
    ) -> Result<(u32, Vec<u8>), String> {
        let state = BRIDGE_INIT
            .with(|m| m.borrow_mut().remove(&state_handle))
            .ok_or_else(|| "invalid handshake state".to_owned())?;
        let pinned: Option<PeerIdentityPublic> = match pinned_peer_json {
            Some(j) => Some(serde_json::from_str(j).map_err(|_| "invalid peer json".to_owned())?),
            None => None,
        };
        let (tx, msg3) = BRIDGE_IDS.with(|m| {
            let guard = m.borrow();
            let id = guard
                .get(&identity_handle)
                .ok_or_else(|| "invalid identity handle".to_owned())?;
            initiator_finish(state, id, msg2_bytes, pinned.as_ref())
                .map_err(|_| "handshake failed".to_owned())
        })?;
        let tx_handle = alloc_handle();
        BRIDGE_TX.with(|m| {
            m.borrow_mut().insert(tx_handle, tx);
        });
        Ok((tx_handle, msg3))
    }

    /// Seal a frame over an established Noise-XX hybrid transport.
    pub fn bridge_seal(transport_handle: u32, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        BRIDGE_TX.with(|m| {
            let mut guard = m.borrow_mut();
            let tx = guard
                .get_mut(&transport_handle)
                .ok_or_else(|| "invalid transport handle".to_owned())?;
            tx.seal(plaintext).map_err(|_| "seal failed".to_owned())
        })
    }

    /// Open a frame from an established Noise-XX hybrid transport.
    pub fn bridge_open(transport_handle: u32, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        BRIDGE_TX.with(|m| {
            let mut guard = m.borrow_mut();
            let tx = guard
                .get_mut(&transport_handle)
                .ok_or_else(|| "invalid transport handle".to_owned())?;
            tx.open(ciphertext).map_err(|_| "open failed".to_owned())
        })
    }

    /// Return the 5-word pairing fingerprint for an established transport.
    pub fn bridge_fingerprint(transport_handle: u32) -> Result<[&'static str; 5], String> {
        BRIDGE_TX.with(|m| {
            let guard = m.borrow();
            let tx = guard
                .get(&transport_handle)
                .ok_or_else(|| "invalid transport handle".to_owned())?;
            Ok(tx.fingerprint())
        })
    }
}

#[wasm_bindgen]
pub fn unlock_with_password(
    account_id: &str,
    device_id: &str,
    password: &str,
    record_cbor: &[u8],
) -> Result<u32, JsError> {
    api::unlock_with_password(account_id, device_id, password, record_cbor).map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn unlock_with_session_blob(
    account_id: &str,
    blob_cbor: &[u8],
    now_unix: u64,
) -> Result<u32, JsError> {
    api::unlock_with_session_blob(account_id, blob_cbor, now_unix).map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn export_session_blob(
    handle: u32,
    account_id: &str,
    created_at_unix: u64,
    expires_at_unix: u64,
    auth_epoch: u64,
) -> Result<Vec<u8>, JsError> {
    api::export_session_blob(
        handle,
        account_id,
        created_at_unix,
        expires_at_unix,
        auth_epoch,
    )
    .map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn lock(handle: u32) -> bool {
    api::lock(handle)
}

#[wasm_bindgen]
pub fn encrypt_item(
    handle: u32,
    item_json: &str,
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
) -> Result<Vec<u8>, JsError> {
    api::encrypt_item(handle, item_json, tenant_id, item_id, field_path).map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn decrypt_item_field(
    handle: u32,
    ciphertext: &[u8],
    tenant_id: &str,
    item_id: &str,
    field_path: &str,
    field_name: &str,
) -> Result<String, JsError> {
    api::decrypt_item_field(
        handle, ciphertext, tenant_id, item_id, field_path, field_name,
    )
    .map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn wasm_registrable_domain(host: &str) -> Option<String> {
    registrable_domain(host)
}

#[wasm_bindgen]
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

#[wasm_bindgen]
pub fn wasm_totp_now(input: &str, unix_secs: u64) -> Result<String, JsError> {
    let code = totp_now(input, unix_secs).map_err(|_| js_err("invalid totp"))?;
    serde_json::to_string(&serde_json::json!({
        "code": code.code.expose(),
        "period": code.period,
        "remaining_secs": code.remaining_secs,
    }))
    .map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen]
pub fn wasm_generate_password(length: usize) -> Result<String, JsError> {
    let opts = PasswordOptions {
        length,
        ..PasswordOptions::default()
    };
    generate_password(&opts)
        .map(|s| s.expose().to_owned())
        .map_err(|_| js_err("password generation failed"))
}

#[wasm_bindgen]
pub fn wasm_generate_passphrase(words: usize) -> Result<String, JsError> {
    let opts = PassphraseOptions {
        words,
        ..PassphraseOptions::default()
    };
    generate_passphrase(&opts)
        .map(|s| s.expose().to_owned())
        .map_err(|_| js_err("passphrase generation failed"))
}

#[wasm_bindgen]
pub fn wasm_generate_from_password_rules(rules_str: &str) -> Result<String, JsError> {
    let rules = parse_password_rules(rules_str).map_err(|_| js_err("invalid password rules"))?;
    generate_from_password_rules(&rules)
        .map(|s| s.expose().to_owned())
        .map_err(|_| js_err("unsatisfiable password rules"))
}

#[wasm_bindgen]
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

#[wasm_bindgen]
pub fn wasm_import_bitwarden_json(input: &str, now_ms: i64) -> Result<String, JsError> {
    let res =
        import_bitwarden_json(input, UnixMillis(now_ms)).map_err(|_| js_err("import failed"))?;
    serde_json::to_string(&serde_json::json!({
        "folders": res.folders.len(),
        "items": res.items.len(),
        "warnings": res.warnings.len(),
    }))
    .map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen]
pub fn wasm_import_bitwarden_csv(input: &str, now_ms: i64) -> Result<String, JsError> {
    let res =
        import_bitwarden_csv(input, UnixMillis(now_ms)).map_err(|_| js_err("import failed"))?;
    serde_json::to_string(&serde_json::json!({
        "folders": res.folders.len(),
        "items": res.items.len(),
        "warnings": res.warnings.len(),
    }))
    .map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen]
pub fn wasm_hmac_domain_index(handle: u32, host_or_url: &str) -> Result<Option<Vec<u8>>, JsError> {
    api::domain_index(handle, host_or_url).map_err(|e| js_err(&e))
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_verify_agent_grant(
    grant_json: &str,
    sig_bytes: &[u8],
    verifying_key_bytes: &[u8],
    now_unix: u64,
    op_json: &str,
    item_id: Option<String>,
    target_host: Option<String>,
    prior_uses: u32,
) -> Result<String, JsError> {
    let grant: AgentGrant =
        serde_json::from_str(grant_json).map_err(|_| js_err("invalid grant json"))?;
    let signature =
        HybridSignature::from_bytes(sig_bytes).map_err(|_| js_err("invalid signature"))?;
    let vk = HybridVerifyingKey::from_bytes(verifying_key_bytes)
        .map_err(|_| js_err("invalid verifying key"))?;
    let op: AgentOp = serde_json::from_str(op_json).map_err(|_| js_err("invalid op"))?;
    let signed = SignedAgentGrant { grant, signature };
    let req = GrantRequest {
        op,
        item_id: item_id.as_deref(),
        item_tags: &[],
        target_host: target_host.as_deref(),
    };
    let verified = verify_agent_grant(&signed, &vk, now_unix, &req, prior_uses)
        .map_err(|e| js_err(&e.to_string()))?;
    serde_json::to_string(verified).map_err(|_| js_err("serialization failed"))
}

#[wasm_bindgen]
pub fn bridge_identity_create() -> Result<u32, JsError> {
    api::bridge_identity_create().map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn bridge_seal(transport_handle: u32, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    api::bridge_seal(transport_handle, plaintext).map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn bridge_open(transport_handle: u32, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    api::bridge_open(transport_handle, ciphertext).map_err(|e| js_err(&e))
}

#[wasm_bindgen]
pub fn bridge_fingerprint(transport_handle: u32) -> Result<String, JsError> {
    let words = api::bridge_fingerprint(transport_handle).map_err(|e| js_err(&e))?;
    Ok(words.join("-"))
}

/// Ensure `KdfParams` is reachable for future OPAQUE JS wrappers without dead-code warnings.
#[wasm_bindgen]
pub fn default_kdf_params_bytes() -> Vec<u8> {
    KdfParams::default_profile().to_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use pk_domain::SecretString;
    use pk_domain::models::{ITEM_SCHEMA_VERSION, Login};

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
