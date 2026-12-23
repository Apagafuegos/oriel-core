//! Cross-platform parity integration test for the canonical
//! `test-vectors/canonical_v1.json` suite.
//!
//! Everything here exercises the **native-callable** surface of `oriel-wasm`
//! (`oriel_wasm::api::*` plus `oriel_wasm::wasm_registrable_domain`) and asserts that
//! the WASM-facing wrappers agree byte-for-byte with the underlying
//! `oriel-domain` / `oriel-crypto` primitives that `oriel-uniffi` also binds.
//!
//! `#[wasm_bindgen]` exports returning `Result<_, JsError>` are intentionally
//! not called: `JsError` construction is wasm-only, so those wrappers are
//! covered by the `api::*` functions they delegate to.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use oriel_crypto::{SessionBlob, SessionMetadata, UserKey};
use oriel_domain::SecretString;
use oriel_domain::models::{ItemData, Login, LoginUri, UnixMillis, UriMatchRule, VaultItem};
use oriel_domain::uri::EquivalentDomains;
use serde::Deserialize;
use serde_json::Value;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-vectors/canonical_v1.json"
);

#[derive(Debug, Deserialize)]
struct Vectors {
    version: u32,
    registrable_domain: Vec<DomainVector>,
    totp: Vec<TotpVector>,
    strength: Vec<StrengthVector>,
    uri_match: Vec<UriMatchVector>,
    bitwarden_import: Vec<ImportVector>,
    hmac_domain_index: HmacVector,
    session_blob: SessionVector,
    item_envelope: EnvelopeVector,
}

#[derive(Debug, Deserialize)]
struct DomainVector {
    host: String,
    expected: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TotpVector {
    uri: String,
    unix_secs: u64,
    expected_code: String,
}

#[derive(Debug, Deserialize)]
struct StrengthVector {
    password: String,
    #[serde(default)]
    user_inputs: Vec<String>,
    #[serde(default)]
    min_score: Option<u8>,
    #[serde(default)]
    max_score: Option<u8>,
}

#[derive(Debug, Deserialize)]
struct UriMatchVector {
    target_url: String,
    item_uris: Vec<LoginUri>,
    default_rule: UriMatchRule,
    expected_matched: bool,
    expected_best_index: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct ImportVector {
    now_ms: i64,
    expected_folders: usize,
    expected_items: usize,
    expected_warnings: usize,
    input: Value,
}

#[derive(Debug, Deserialize)]
struct HmacVector {
    user_key_hex: String,
    host: String,
    expected_hex: String,
}

#[derive(Debug, Deserialize)]
struct SessionVector {
    user_key_hex: String,
    account_id: String,
    created_at_unix: u64,
    expires_at_unix: u64,
    auth_epoch: u64,
    open_at_unix: u64,
}

#[derive(Debug, Deserialize)]
struct EnvelopeVector {
    tenant_id: String,
    item_id: String,
    field_path: String,
    name: String,
    username: String,
    password: String,
}

fn load_vectors() -> Vectors {
    let raw = std::fs::read_to_string(VECTORS_PATH).expect("read canonical_v1.json");
    let vectors: Vectors = serde_json::from_str(&raw).expect("parse canonical_v1.json");
    assert_eq!(vectors.version, 1, "unexpected canonical vector version");
    vectors
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "hex length must be even");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn user_key_from_hex(hex: &str) -> UserKey {
    let bytes = decode_hex(hex);
    let array: [u8; 32] = bytes.try_into().expect("32-byte user key");
    UserKey::from_bytes(array)
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("write hex");
    }
    out
}

#[test]
fn registrable_domain_matches_canonical_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.registrable_domain.is_empty());
    for vector in &vectors.registrable_domain {
        let wasm = oriel_wasm::wasm_registrable_domain(&vector.host);
        let native = oriel_domain::uri::registrable_domain(&vector.host);
        assert_eq!(
            wasm, vector.expected,
            "oriel_wasm::wasm_registrable_domain({})",
            vector.host
        );
        assert_eq!(
            native, vector.expected,
            "oriel_domain::uri::registrable_domain({})",
            vector.host
        );
        assert_eq!(wasm, native, "wasm/native parity for {}", vector.host);
    }
}

#[test]
fn totp_matches_canonical_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.totp.is_empty());
    for vector in &vectors.totp {
        let code = oriel_domain::totp::totp_now(&vector.uri, vector.unix_secs)
            .expect("valid canonical totp vector");
        assert_eq!(
            code.code.expose(),
            vector.expected_code,
            "totp {} @ {}",
            vector.uri,
            vector.unix_secs
        );
    }
}

#[test]
fn strength_matches_canonical_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.strength.is_empty());
    for vector in &vectors.strength {
        let refs: Vec<&str> = vector.user_inputs.iter().map(String::as_str).collect();
        let report = oriel_domain::strength::estimate_strength(&vector.password, &refs);
        let score = report.score.as_u8();
        if let Some(min) = vector.min_score {
            assert!(
                score >= min,
                "strength score {score} < min {min} for {:?}",
                vector.password
            );
        }
        if let Some(max) = vector.max_score {
            assert!(
                score <= max,
                "strength score {score} > max {max} for {:?}",
                vector.password
            );
        }
    }
}

#[test]
fn uri_match_matches_canonical_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.uri_match.is_empty());
    let equivalents = EquivalentDomains::builtin();
    for vector in &vectors.uri_match {
        let outcome = oriel_domain::uri::match_uris(
            &vector.target_url,
            &vector.item_uris,
            vector.default_rule.clone(),
            &equivalents,
        );
        let best = outcome.best();
        assert_eq!(
            best.is_some(),
            vector.expected_matched,
            "matched flag for {}",
            vector.target_url
        );
        assert_eq!(
            best.map(|m| m.uri_index),
            vector.expected_best_index,
            "best index for {}",
            vector.target_url
        );
    }
}

#[test]
fn bitwarden_import_matches_canonical_vectors() {
    let vectors = load_vectors();
    assert!(!vectors.bitwarden_import.is_empty());
    for vector in &vectors.bitwarden_import {
        let input = serde_json::to_string(&vector.input).expect("serialize bitwarden input");
        let result = oriel_domain::import::import_bitwarden_json(&input, UnixMillis(vector.now_ms))
            .expect("canonical bitwarden import");
        assert_eq!(result.folders.len(), vector.expected_folders, "folders");
        assert_eq!(result.items.len(), vector.expected_items, "items");
        assert_eq!(result.warnings.len(), vector.expected_warnings, "warnings");
    }
}

#[test]
fn hmac_domain_index_is_identical_across_native_and_wasm() {
    let vectors = load_vectors();
    let vector = &vectors.hmac_domain_index;

    let key = user_key_from_hex(&vector.user_key_hex);
    let handle = oriel_wasm::api::insert_user_key(key).expect("insert deterministic user key");

    let wasm_tag = oriel_wasm::api::domain_index(handle, &vector.host)
        .expect("wasm domain_index")
        .expect("indexable host");
    assert_eq!(wasm_tag.len(), 32, "wasm tag must be 32 bytes");

    let domain_index_key = user_key_from_hex(&vector.user_key_hex)
        .derive_domain_index_key()
        .expect("derive domain index key");
    let native_tag = oriel_domain::agent::hmac_domain_index(&domain_index_key, &vector.host)
        .expect("indexable host");

    assert_eq!(
        wasm_tag.as_slice(),
        native_tag.as_slice(),
        "oriel_wasm::api::domain_index must equal oriel_domain::agent::hmac_domain_index"
    );
    assert_eq!(
        encode_hex(&wasm_tag),
        vector.expected_hex,
        "canonical domain index tag mismatch"
    );

    assert!(oriel_wasm::api::lock(handle), "handle must lock");
}

#[test]
fn session_blob_and_item_envelope_round_trip() {
    let vectors = load_vectors();
    let session = &vectors.session_blob;
    let envelope = &vectors.item_envelope;

    let key = user_key_from_hex(&session.user_key_hex);
    let handle = oriel_wasm::api::insert_user_key(key).expect("insert deterministic user key");

    let blob = oriel_wasm::api::export_session_blob(
        handle,
        &session.account_id,
        session.created_at_unix,
        session.expires_at_unix,
        session.auth_epoch,
    )
    .expect("export session blob");

    // The exported blob must open against the shared oriel-crypto container format
    // that `oriel_uniffi::VaultSession::open_with_session_blob` also decodes.
    let (reopened, metadata) =
        SessionBlob::open_bytes(&blob, &session.account_id, session.open_at_unix)
            .expect("reopen exported session blob");
    assert_eq!(reopened, user_key_from_hex(&session.user_key_hex));
    assert_eq!(metadata.auth_epoch, session.auth_epoch);

    // Round-trip an item envelope through the WASM handle surface.
    let item = VaultItem::new(
        envelope.name.clone(),
        ItemData::Login(Login {
            username: Some(envelope.username.clone()),
            password: Some(SecretString::from(envelope.password.as_str())),
            ..Login::default()
        }),
        UnixMillis(1_700_000_000_000),
    );
    let item_json = item.to_json().expect("serialize vault item");
    let item_json = std::str::from_utf8(item_json.expose())
        .expect("utf-8 item json")
        .to_owned();

    let ciphertext = oriel_wasm::api::encrypt_item(
        handle,
        &item_json,
        &envelope.tenant_id,
        &envelope.item_id,
        &envelope.field_path,
    )
    .expect("encrypt item");

    let password = oriel_wasm::api::decrypt_item_field(
        handle,
        &ciphertext,
        &envelope.tenant_id,
        &envelope.item_id,
        &envelope.field_path,
        "password",
    )
    .expect("decrypt password");
    assert_eq!(password, envelope.password);

    let username = oriel_wasm::api::decrypt_item_field(
        handle,
        &ciphertext,
        &envelope.tenant_id,
        &envelope.item_id,
        &envelope.field_path,
        "username",
    )
    .expect("decrypt username");
    assert_eq!(username, envelope.username);

    // Locking invalidates the handle, and the exported blob can re-open it.
    assert!(oriel_wasm::api::lock(handle));
    assert!(oriel_wasm::api::domain_index(handle, &vectors.hmac_domain_index.host).is_err());

    let reopened_handle =
        oriel_wasm::api::unlock_with_session_blob(&session.account_id, &blob, session.open_at_unix)
            .expect("unlock from session blob");
    let password_again = oriel_wasm::api::decrypt_item_field(
        reopened_handle,
        &ciphertext,
        &envelope.tenant_id,
        &envelope.item_id,
        &envelope.field_path,
        "password",
    )
    .expect("decrypt after re-unlock");
    assert_eq!(password_again, envelope.password);

    let metadata_round_trip = SessionMetadata {
        account_id: session.account_id.clone(),
        created_at_unix: session.created_at_unix,
        expires_at_unix: session.expires_at_unix,
        auth_epoch: session.auth_epoch,
    };
    let exported_again = SessionBlob::export(
        &user_key_from_hex(&session.user_key_hex),
        &metadata_round_trip,
    )
    .expect("deterministic blob export");
    assert_eq!(
        exported_again.expose_bytes(),
        blob.as_slice(),
        "session blob encoding must be deterministic"
    );

    assert!(oriel_wasm::api::lock(reopened_handle));
}
