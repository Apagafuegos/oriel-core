//! Round-trip, unknown-field and redaction tests for the content structs.
#![allow(clippy::unwrap_used)]

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::{
    ApiKey, Identity, Login, LoginUri, Passkey, PasskeyAlgorithm, PaymentCard, SecureNote, SshKey,
    SshKeyAlgorithm, UriMatchRule,
};

/// Deserialize `T` from the JSON *text* of `json`, encode it back, and require
/// the result to equal the input value exactly.
fn assert_lossless<T>(json: Value) -> T
where
    T: DeserializeOwned + Serialize,
{
    let value: T = serde_json::from_str(&json.to_string()).unwrap();
    let back: Value = serde_json::from_str(&serde_json::to_string(&value).unwrap()).unwrap();
    assert_eq!(back, json);
    value
}

/// Object whose every whitespace-separated `fields` entry holds the marker
/// text `"{m} {field}"`.
fn obj(m: &str, fields: &str) -> Value {
    let mut map = Map::new();
    for field in fields.split_whitespace() {
        map.insert(field.to_owned(), Value::String(format!("{m} {field}")));
    }
    Value::Object(map)
}

fn future_field() -> Value {
    json!({"nested": [1, "x", null]})
}

fn login_uri_json(m: &str, rule: &str) -> Value {
    let mut uri = obj(m, "uri");
    uri["match_rule"] = json!(rule);
    uri
}

fn passkey_json(m: &str) -> Value {
    let mut passkey = obj(
        m,
        "credential_id private_key rp_id rp_name user_handle user_name user_display_name",
    );
    passkey["algorithm"] = json!("es256");
    passkey["sign_count"] = json!(7);
    passkey["discoverable"] = json!(true);
    passkey["created_at"] = json!(1_700_000_000_001_i64);
    passkey
}

fn login_json(m: &str) -> Value {
    let mut login = obj(m, "username password totp");
    login["password_changed_at"] = json!(1_700_000_000_000_i64);
    login["uris"] = json!([login_uri_json(m, "host"), login_uri_json(m, "regex")]);
    login["passkeys"] = json!([passkey_json(m)]);
    login["autofill_on_page_load"] = json!(true);
    login
}

fn api_key_json(m: &str) -> Value {
    let mut key = obj(m, "service key secret endpoint");
    key["bound_domains"] = json!([format!("{m} a.test"), format!("{m} b.test")]);
    key["expires_at"] = json!(1_700_000_000_002_i64);
    key
}

fn payment_card_json(m: &str) -> Value {
    obj(
        m,
        "cardholder_name brand number exp_month exp_year security_code",
    )
}

fn identity_json(m: &str) -> Value {
    obj(
        m,
        "title first_name middle_name last_name username company email phone address1 \
address2 address3 city state postal_code country ssn passport_number license_number",
    )
}

fn ssh_key_json(m: &str) -> Value {
    let mut key = obj(m, "private_key passphrase public_key fingerprint");
    key["algorithm"] = json!("ed25519");
    key["allowed_hosts"] = json!([format!("{m} host a"), format!("{m} host b")]);
    key
}

macro_rules! assert_fully_populated {
    ($ty:ty, $json:expr) => {{
        let value: $ty = assert_lossless($json);
        assert!(value.extra.is_empty());
    }};
}

macro_rules! assert_keeps_unknown_fields {
    ($ty:ty, $json:expr) => {{
        let mut value = $json;
        value["future_field"] = future_field();
        assert!(!assert_lossless::<$ty>(value).extra.is_empty());
    }};
}

#[test]
fn every_content_struct_round_trips_fully_populated() {
    let login: Login = assert_lossless(login_json("v1"));
    assert_eq!(login.uris.len(), 2);
    assert_ne!(login.uris[0].match_rule, login.uris[1].match_rule);
    assert!(login.extra.is_empty());
    assert!(login.uris.iter().all(|uri| uri.extra.is_empty()));
    assert!(login.passkeys[0].extra.is_empty());

    assert_fully_populated!(ApiKey, api_key_json("v1"));
    assert_fully_populated!(PaymentCard, payment_card_json("v1"));
    assert_fully_populated!(Identity, identity_json("v1"));
    assert_fully_populated!(SecureNote, json!({}));
    assert_fully_populated!(SshKey, ssh_key_json("v1"));
}

#[test]
fn every_content_struct_keeps_unknown_fields() {
    let mut login = login_json("v1");
    login["future_field"] = future_field();
    for uri in login["uris"].as_array_mut().unwrap() {
        uri["future_field"] = future_field();
    }
    login["passkeys"][0]["future_field"] = future_field();
    let login: Login = assert_lossless(login);
    assert!(!login.extra.is_empty());
    assert!(login.uris.iter().all(|uri| !uri.extra.is_empty()));
    assert!(!login.passkeys[0].extra.is_empty());

    assert_keeps_unknown_fields!(ApiKey, api_key_json("v1"));
    assert_keeps_unknown_fields!(PaymentCard, payment_card_json("v1"));
    assert_keeps_unknown_fields!(Identity, identity_json("v1"));
    assert_keeps_unknown_fields!(SecureNote, json!({}));
    assert_keeps_unknown_fields!(SshKey, ssh_key_json("v1"));
}

macro_rules! assert_minimal {
    ($ty:ty) => {{
        assert_eq!(serde_json::to_string(&<$ty>::default()).unwrap(), "{}");
        assert_eq!(serde_json::from_str::<$ty>("{}").unwrap(), <$ty>::default());
    }};
}

#[test]
fn minimal_content_structs_encode_without_empty_fields() {
    assert_minimal!(Login);
    assert_minimal!(ApiKey);
    assert_minimal!(PaymentCard);
    assert_minimal!(Identity);
    assert_minimal!(SecureNote);
}

fn assert_enum_wire<T>(variants: &[(&T, &str)], unknown: &str) -> T
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    for (variant, wire) in variants {
        assert_eq!(serde_json::to_string(variant).unwrap(), *wire);
        assert_eq!(&serde_json::from_str::<T>(wire).unwrap(), *variant);
    }
    let decoded: T = serde_json::from_str(&format!("\"{unknown}\"")).unwrap();
    assert_eq!(
        serde_json::to_string(&decoded).unwrap(),
        format!("\"{unknown}\"")
    );
    decoded
}

#[test]
fn enum_wire_names_are_stable() {
    let rule = assert_enum_wire(
        &[
            (&UriMatchRule::BaseDomain, "\"base_domain\""),
            (&UriMatchRule::Host, "\"host\""),
            (&UriMatchRule::StartsWith, "\"starts_with\""),
            (&UriMatchRule::Exact, "\"exact\""),
            (&UriMatchRule::Regex, "\"regex\""),
            (&UriMatchRule::Never, "\"never\""),
        ],
        "from_the_future",
    );
    assert_eq!(rule, UriMatchRule::Other("from_the_future".to_owned()));

    let algorithm = assert_enum_wire(
        &[
            (&PasskeyAlgorithm::Es256, "\"es256\""),
            (&PasskeyAlgorithm::EdDsa, "\"eddsa\""),
        ],
        "from_the_future",
    );
    assert_eq!(
        algorithm,
        PasskeyAlgorithm::Other("from_the_future".to_owned())
    );

    let ssh = assert_enum_wire(
        &[
            (&SshKeyAlgorithm::Ed25519, "\"ed25519\""),
            (&SshKeyAlgorithm::Ecdsa, "\"ecdsa\""),
            (&SshKeyAlgorithm::Rsa, "\"rsa\""),
        ],
        "from_the_future",
    );
    assert_eq!(ssh, SshKeyAlgorithm::Other("from_the_future".to_owned()));
}

fn assert_no_leak<T: std::fmt::Debug>(value: &T) {
    assert!(!format!("{value:?}").contains("LEAK"));
    assert!(!format!("{value:#?}").contains("LEAK"));
}

#[test]
fn debug_never_prints_contents() {
    assert_no_leak(&assert_lossless::<Login>(login_json("LEAK")));
    assert_no_leak(&assert_lossless::<LoginUri>(login_uri_json("LEAK", "host")));
    assert_no_leak(&assert_lossless::<Passkey>(passkey_json("LEAK")));
    assert_no_leak(&assert_lossless::<ApiKey>(api_key_json("LEAK")));
    assert_no_leak(&assert_lossless::<PaymentCard>(payment_card_json("LEAK")));
    assert_no_leak(&assert_lossless::<Identity>(identity_json("LEAK")));
    assert_no_leak(&assert_lossless::<SecureNote>(json!({})));
    assert_no_leak(&assert_lossless::<SshKey>(ssh_key_json("LEAK")));
}

#[test]
fn missing_required_fields_are_rejected() {
    assert!(serde_json::from_str::<LoginUri>(r#"{"match_rule":"host"}"#).is_err());
    assert!(
        serde_json::from_str::<Passkey>(
            r#"{"credential_id":"c","algorithm":"es256","rp_id":"r","sign_count":0,"discoverable":false}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<SshKey>(
            r#"{"algorithm":"ed25519","public_key":"k","fingerprint":"f"}"#
        )
        .is_err()
    );
}
