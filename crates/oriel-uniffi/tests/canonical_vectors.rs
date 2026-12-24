//! Cross-platform parity integration test for the canonical
//! `test-vectors/canonical_v1.json` suite, exercised through the UniFFI
//! (`oriel-uniffi`) Kotlin/Swift binding surface.
//!
//! The same vector file drives the native `oriel-domain`/`oriel-crypto` suites and
//! the `oriel-wasm` integration test. In particular the deterministic
//! `SessionBlob` produced here from the vector's `user_key_hex` is byte-for-byte
//! the container that `oriel_wasm::api::export_session_blob` emits, so a blob
//! exported on either platform opens on the other.
//!
//! `oriel-uniffi` does not depend on `serde` (only `serde_json`), so the vectors
//! are read through `serde_json::Value` accessors rather than derived structs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use oriel_crypto::{SessionBlob, SessionMetadata, UserKey};
use oriel_domain::SecretString;
use oriel_domain::models::{ItemData, Login, UnixMillis, VaultItem};
use serde_json::Value;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test-vectors/canonical_v1.json"
);

fn load_vectors() -> Value {
    let raw = std::fs::read_to_string(VECTORS_PATH).expect("read canonical_v1.json");
    let vectors: Value = serde_json::from_str(&raw).expect("parse canonical_v1.json");
    assert_eq!(
        vectors.get("version").and_then(Value::as_u64),
        Some(1),
        "unexpected canonical vector version"
    );
    vectors
}

fn array<'a>(vectors: &'a Value, key: &str) -> &'a Vec<Value> {
    vectors
        .get(key)
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing array {key}"))
}

fn object<'a>(vectors: &'a Value, key: &str) -> &'a Value {
    vectors
        .get(key)
        .unwrap_or_else(|| panic!("missing object {key}"))
}

fn str_field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("missing string field {key}"))
        .to_owned()
}

fn u64_field(value: &Value, key: &str) -> u64 {
    value
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("missing u64 field {key}"))
}

fn opt_u8(value: &Value, key: &str) -> Option<u8> {
    value.get(key).and_then(Value::as_u64).map(|v| v as u8)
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

fn temp_db_path(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "oriel-core-canonical-{tag}-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    path
}

#[test]
fn registrable_domain_matches_canonical_vectors() {
    let vectors = load_vectors();
    let cases = array(&vectors, "registrable_domain");
    assert!(!cases.is_empty());
    for vector in cases {
        let host = str_field(vector, "host");
        let expected = vector
            .get("expected")
            .and_then(Value::as_str)
            .map(str::to_owned);
        assert_eq!(
            oriel_uniffi::registrable_domain(host.clone()),
            expected,
            "oriel_uniffi::registrable_domain({host})"
        );
    }
}

#[test]
fn totp_matches_canonical_vectors() {
    let vectors = load_vectors();
    let cases = array(&vectors, "totp");
    assert!(!cases.is_empty());
    for vector in cases {
        let uri = str_field(vector, "uri");
        let unix_secs = u64_field(vector, "unix_secs");
        let expected = str_field(vector, "expected_code");
        let code =
            oriel_uniffi::totp_now(uri.clone(), unix_secs).expect("valid canonical totp vector");
        assert_eq!(code.code, expected, "totp {uri} @ {unix_secs}");
    }
}

#[test]
fn strength_matches_canonical_vectors() {
    let vectors = load_vectors();
    let cases = array(&vectors, "strength");
    assert!(!cases.is_empty());
    for vector in cases {
        let password = str_field(vector, "password");
        let user_inputs: Vec<String> = vector
            .get("user_inputs")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().expect("string user input").to_owned())
                    .collect()
            })
            .unwrap_or_default();
        let score = oriel_uniffi::password_strength_score(password.clone(), user_inputs);
        if let Some(min) = opt_u8(vector, "min_score") {
            assert!(
                score >= min,
                "strength score {score} < min {min} for {password:?}"
            );
        }
        if let Some(max) = opt_u8(vector, "max_score") {
            assert!(
                score <= max,
                "strength score {score} > max {max} for {password:?}"
            );
        }
    }
}

#[test]
fn bitwarden_import_matches_canonical_vectors() {
    let vectors = load_vectors();
    let cases = array(&vectors, "bitwarden_import");
    assert!(!cases.is_empty());
    for vector in cases {
        let now_ms = vector
            .get("now_ms")
            .and_then(Value::as_i64)
            .expect("now_ms");
        let input = serde_json::to_string(object(vector, "input")).expect("serialize input");
        let result = oriel_domain::import::import_bitwarden_json(&input, UnixMillis(now_ms))
            .expect("canonical bitwarden import");
        assert_eq!(
            result.folders.len() as u64,
            u64_field(vector, "expected_folders"),
            "folders"
        );
        assert_eq!(
            result.items.len() as u64,
            u64_field(vector, "expected_items"),
            "items"
        );
        assert_eq!(
            result.warnings.len() as u64,
            u64_field(vector, "expected_warnings"),
            "warnings"
        );
    }
}

#[test]
fn hmac_domain_index_matches_canonical_vector() {
    let vectors = load_vectors();
    let vector = object(&vectors, "hmac_domain_index");
    let domain_index_key = user_key_from_hex(&str_field(vector, "user_key_hex"))
        .derive_domain_index_key()
        .expect("derive domain index key");
    let host = str_field(vector, "host");
    let tag =
        oriel_domain::agent::hmac_domain_index(&domain_index_key, &host).expect("indexable host");
    assert_eq!(tag.len(), 32);
    assert_eq!(
        encode_hex(&tag),
        str_field(vector, "expected_hex"),
        "canonical domain index tag mismatch"
    );
}

#[test]
fn vault_session_opens_canonical_session_blob() {
    let vectors = load_vectors();
    let session = object(&vectors, "session_blob");
    let envelope = object(&vectors, "item_envelope");

    // Build the deterministic session blob exactly as `oriel_wasm::api::export_session_blob`
    // does, so the UniFFI constructor is proven to accept the same container.
    let account_id = str_field(session, "account_id");
    let metadata = SessionMetadata {
        account_id: account_id.clone(),
        created_at_unix: u64_field(session, "created_at_unix"),
        expires_at_unix: u64_field(session, "expires_at_unix"),
        auth_epoch: u64_field(session, "auth_epoch"),
    };
    let blob = SessionBlob::export(
        &user_key_from_hex(&str_field(session, "user_key_hex")),
        &metadata,
    )
    .expect("deterministic blob export");

    let db_path = temp_db_path("uniffi");
    let db_path_string = db_path.to_string_lossy().into_owned();

    let key = oriel_uniffi::VaultKey::from_exported(
        account_id.clone(),
        blob.expose_bytes().to_vec(),
        u64_field(session, "open_at_unix"),
    )
    .expect("open canonical blob");
    let vault = oriel_uniffi::Vault::open(&key, account_id.clone(), db_path_string.clone())
        .expect("open vault");
    assert!(!vault.is_locked(), "vault must be unlocked after open");
    // A key opens one vault.
    assert!(oriel_uniffi::Vault::open(&key, account_id, db_path_string.clone()).is_err());

    // Round-trip an item through the mobile surface.
    let item = VaultItem::new(
        str_field(envelope, "name"),
        ItemData::Login(Login {
            username: Some(str_field(envelope, "username")),
            password: Some(SecretString::from(str_field(envelope, "password").as_str())),
            ..Login::default()
        }),
        UnixMillis(1_700_000_000_000),
    );
    let item_json = item.to_json().expect("serialize vault item");
    let id = vault
        .create(item_json.expose().to_vec(), 1_700_000_000_000)
        .expect("create item");
    let password = vault
        .field(id, "password".to_owned(), false)
        .expect("decrypt password");
    assert_eq!(password, str_field(envelope, "password").into_bytes());

    assert_eq!(vault.verify_audit_chain().expect("audit chain"), 0);
    vault.lock();
    assert!(vault.is_locked());

    let _ = std::fs::remove_file(db_path);
    let _ = std::fs::remove_file(format!("{db_path_string}-wal"));
    let _ = std::fs::remove_file(format!("{db_path_string}-shm"));
}

#[test]
fn stretches_a_pin_with_its_salt() {
    let stretch = |pin: &[u8], salt: &[u8]| oriel_uniffi::stretch_pin(pin.into(), salt.into());
    let key = stretch(b"123456", &[1; 32]).unwrap();
    assert_eq!(key.len(), 32);
    assert_eq!(key, stretch(b"123456", &[1; 32]).unwrap());
    assert_ne!(key, stretch(b"123457", &[1; 32]).unwrap());
    assert_ne!(key, stretch(b"123456", &[2; 32]).unwrap());
    assert!(stretch(b"123456", &[1; 16]).is_err());
}
