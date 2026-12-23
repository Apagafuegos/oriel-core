//! Round-trip, lifecycle, redaction and summary tests for the vault item
//! wrapper and its sibling records.
#![allow(clippy::unwrap_used)]

use oriel_crypto::{CipherEnvelope, EnvelopeContext, KdfId, WrappingKey};
use serde_json::{Map, Value, json};

use super::{
    Collection, Folder, ItemKind, ItemSummary, Send, SendBody, SendContent, UnixMillis, VaultItem,
};
use crate::DomainError;

const KINDS: [&str; 6] = [
    "login",
    "api_key",
    "payment_card",
    "identity",
    "secure_note",
    "ssh_key",
];

/// Deserialize `T` from the JSON text of `json` with the type's own `from_json`,
/// encode it back, and require the result to equal the input value exactly.
macro_rules! round_trip {
    ($ty:ty, $json:expr) => {{
        let json = $json;
        let value: $ty = <$ty>::from_json(json.to_string().as_bytes()).unwrap();
        let back: Value = serde_json::from_slice(value.to_json().unwrap().expose()).unwrap();
        assert_eq!(back, json);
        value
    }};
}

fn assert_no_leak<T: std::fmt::Debug>(value: &T) {
    assert!(!format!("{value:?}").contains("LEAK"));
    assert!(!format!("{value:#?}").contains("LEAK"));
}

fn one(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key.to_owned(), value);
    Value::Object(map)
}

fn future_field(secret: &str) -> Value {
    json!({"nested": [1, secret, null]})
}

fn custom_field(plain: &str, secret: &str, kind: &str) -> Value {
    json!({
        "name": format!("{plain} field {kind}"),
        "kind": kind,
        "value": secret,
        "linked_to": format!("{plain} login.username"),
        "future_field": future_field(secret),
    })
}

fn attachment(plain: &str, secret: &str) -> Value {
    json!({
        "id": format!("{plain} attachment"),
        "file_name": format!("{plain} file.bin"),
        "size": 4096,
        "key": secret,
        "created_at": 1_700_000_000_007_i64,
        "future_field": future_field(secret),
    })
}

fn history(plain: &str, secret: &str) -> Value {
    json!({
        "password": secret,
        "field": format!("{plain} history field"),
        "replaced_at": 1_700_000_000_008_i64,
        "future_field": future_field(secret),
    })
}

fn data_json(kind: &str, plain: &str, secret: &str) -> Value {
    match kind {
        "login" => one(
            "login",
            json!({
                "username": format!("{plain} user"),
                "password": secret,
                "password_changed_at": 1_700_000_000_001_i64,
                "uris": [{
                    "uri": format!("{plain} https://example.test"),
                    "match_rule": "host",
                    "future_field": future_field(secret),
                }],
                "totp": secret,
                "passkeys": [{
                    "credential_id": format!("{plain} credential"),
                    "algorithm": "es256",
                    "private_key": secret,
                    "rp_id": format!("{plain} rp"),
                    "sign_count": 3,
                    "discoverable": true,
                }],
                "autofill_on_page_load": true,
            }),
        ),
        "api_key" => one(
            "api_key",
            json!({
                "service": format!("{plain} service"),
                "key": secret,
                "secret": secret,
                "endpoint": format!("{plain} endpoint"),
                "bound_domains": [format!("{plain} a.test")],
                "expires_at": 1_700_000_000_002_i64,
            }),
        ),
        "payment_card" => one(
            "payment_card",
            json!({
                "cardholder_name": format!("{plain} holder"),
                "brand": "Visa",
                "number": "4111 1111 1111 4242",
                "exp_month": "01",
                "exp_year": "2030",
                "security_code": secret,
            }),
        ),
        "identity" => one(
            "identity",
            json!({
                "title": format!("{plain} title"),
                "first_name": format!("{plain} first"),
                "middle_name": format!("{plain} middle"),
                "last_name": format!("{plain} last"),
                "username": format!("{plain} user"),
                "company": format!("{plain} company"),
                "email": format!("{plain} e@example.test"),
                "phone": format!("{plain} phone"),
                "address1": format!("{plain} address1"),
                "address2": format!("{plain} address2"),
                "address3": format!("{plain} address3"),
                "city": format!("{plain} city"),
                "state": format!("{plain} state"),
                "postal_code": format!("{plain} postal"),
                "country": format!("{plain} country"),
                "ssn": secret,
                "passport_number": secret,
                "license_number": secret,
            }),
        ),
        "secure_note" => one("secure_note", json!({})),
        "ssh_key" => one(
            "ssh_key",
            json!({
                "algorithm": "ed25519",
                "private_key": secret,
                "passphrase": secret,
                "public_key": format!("{plain} public"),
                "fingerprint": format!("{plain} SHA256:fp"),
                "allowed_hosts": [format!("{plain} host")],
            }),
        ),
        other => panic!("unknown kind {other}"),
    }
}

/// A fully populated item JSON: all metadata, one custom field of each kind,
/// one attachment, one history entry and a `future_field` at every level.
fn item_json(kind: &str, plain: &str, secret: &str) -> Value {
    json!({
        "schema_version": 1,
        "item_version": 5,
        "created_at": 1_700_000_000_000_i64,
        "updated_at": 1_700_000_000_005_i64,
        "name": format!("{plain} name"),
        "notes": secret,
        "folder_id": format!("{plain} folder"),
        "favorite": true,
        "reprompt": false,
        "tags": [format!("{plain} tag")],
        "fields": [
            custom_field(plain, secret, "text"),
            custom_field(plain, secret, "hidden"),
            custom_field(plain, secret, "boolean"),
            custom_field(plain, secret, "linked"),
        ],
        "attachments": [attachment(plain, secret)],
        "password_history": [history(plain, secret)],
        "data": data_json(kind, plain, secret),
        "future_field": future_field(secret),
    })
}

fn item_with(data: Value, reprompt: bool) -> VaultItem {
    let json = json!({
        "schema_version": 1,
        "item_version": 1,
        "created_at": 0,
        "updated_at": 0,
        "name": "n",
        "reprompt": reprompt,
        "data": data,
    });
    VaultItem::from_json(json.to_string().as_bytes()).unwrap()
}

#[test]
fn every_item_type_survives_encryption_and_decryption() {
    let wrapping_key = WrappingKey::random().unwrap();
    let ctx = EnvelopeContext {
        tenant_id: "tenant",
        item_id: "item",
        field_path: "item",
    };

    for kind in KINDS {
        let json = item_json(kind, "v1", "v1");
        let item = VaultItem::from_json(json.to_string().as_bytes()).unwrap();

        let plaintext = item.to_json().unwrap();
        let envelope =
            CipherEnvelope::seal(&wrapping_key, KdfId::None, ctx, plaintext.expose()).unwrap();
        let opened = envelope.open(&wrapping_key, ctx).unwrap();

        let decoded = VaultItem::from_json(opened.expose()).unwrap();
        assert_eq!(decoded, item);

        let back: Value = serde_json::from_slice(decoded.to_json().unwrap().expose()).unwrap();
        assert_eq!(back, json);
    }
}

/// A field whose wire name changed would land in `extra` and still round-trip,
/// so check that no known field ends up there.
#[test]
fn every_known_field_is_recognized() {
    fn strip_future(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.remove("future_field");
                map.values_mut().for_each(strip_future);
            }
            Value::Array(items) => items.iter_mut().for_each(strip_future),
            _ => {}
        }
    }

    let mut json = item_json("login", "v1", "v1");
    json["deleted_at"] = json!(1_700_000_000_006_i64);
    strip_future(&mut json);
    let item = round_trip!(VaultItem, json);
    assert!(item.extra.is_empty());
    assert!(item.fields.iter().all(|field| field.extra.is_empty()));
    assert!(item.attachments[0].extra.is_empty());
    assert!(item.password_history[0].extra.is_empty());

    let folder = json!({
        "schema_version": 1, "item_version": 1, "created_at": 0, "updated_at": 0, "name": "n",
    });
    assert!(round_trip!(Folder, folder.clone()).extra.is_empty());
    assert!(round_trip!(Collection, folder).extra.is_empty());

    for body in [
        json!({"text": {"text": "t", "hidden": true}}),
        json!({"file": {"file_name": "f", "size": 1}}),
    ] {
        let send = round_trip!(
            Send,
            json!({
                "schema_version": 1, "item_version": 1, "created_at": 0, "updated_at": 0,
                "notes": "n", "key": "k", "max_access_count": 1, "expires_at": 0,
                "disabled": true, "hide_owner": true,
                "content": {"schema_version": 1, "name": "n", "body": body},
            })
        );
        assert!(send.extra.is_empty() && send.content.extra.is_empty());
        assert!(match &send.content.body {
            SendBody::Text(text) => text.extra.is_empty(),
            SendBody::File(file) => file.extra.is_empty(),
        });
    }
}

#[test]
fn unknown_item_type_is_preserved() {
    let json = json!({
        "schema_version": 1,
        "item_version": 1,
        "created_at": 0,
        "updated_at": 0,
        "name": "n",
        "favorite": false,
        "reprompt": false,
        "data": {"wifi_network": {"ssid": "x", "psk": "LEAK"}},
    });
    let item = VaultItem::from_json(json.to_string().as_bytes()).unwrap();

    assert_eq!(item.data.kind(), ItemKind::Other("wifi_network".to_owned()));
    let back: Value = serde_json::from_slice(item.to_json().unwrap().expose()).unwrap();
    assert_eq!(back, json);

    assert_no_leak(&item);
    assert_no_leak(&item.data);
}

#[test]
fn item_data_requires_exactly_one_type() {
    let bad = [
        json!({}),
        json!({"login": {}, "api_key": {}}),
        json!({"wifi": {"a": 1}, "bluetooth": {"b": 2}}),
        json!("login"),
        Value::Null,
    ];

    for data in bad {
        let mut item = item_json("secure_note", "v1", "v1");
        item["data"] = data.clone();
        let err = VaultItem::from_json(item.to_string().as_bytes()).unwrap_err();
        assert_eq!(err, DomainError::MalformedRecord, "data = {data}");
    }
}

#[test]
fn newer_schema_versions_are_refused() {
    for version in [0_u32, 2] {
        let vault = json!({
            "schema_version": version,
            "item_version": 1,
            "created_at": 0,
            "updated_at": 0,
            "name": "n",
            "data": {"secure_note": {}},
        });
        assert_eq!(
            VaultItem::from_json(vault.to_string().as_bytes()).unwrap_err(),
            DomainError::UnsupportedSchemaVersion(version)
        );

        let folder = json!({
            "schema_version": version,
            "item_version": 1,
            "created_at": 0,
            "updated_at": 0,
            "name": "n",
        });
        assert_eq!(
            Folder::from_json(folder.to_string().as_bytes()).unwrap_err(),
            DomainError::UnsupportedSchemaVersion(version)
        );
        assert_eq!(
            Collection::from_json(folder.to_string().as_bytes()).unwrap_err(),
            DomainError::UnsupportedSchemaVersion(version)
        );

        let send = json!({
            "schema_version": version,
            "item_version": 1,
            "created_at": 0,
            "updated_at": 0,
            "key": "k",
            "expires_at": 0,
            "content": {
                "schema_version": 1,
                "name": "n",
                "body": {"text": {"text": "t"}},
            },
        });
        assert_eq!(
            Send::from_json(send.to_string().as_bytes()).unwrap_err(),
            DomainError::UnsupportedSchemaVersion(version)
        );

        let mut newer_content = send.clone();
        newer_content["schema_version"] = json!(1);
        newer_content["content"]["schema_version"] = json!(version);
        assert_eq!(
            Send::from_json(newer_content.to_string().as_bytes()).unwrap_err(),
            DomainError::UnsupportedSchemaVersion(version)
        );

        let content = json!({
            "schema_version": version,
            "name": "n",
            "body": {"text": {"text": "t"}},
        });
        assert_eq!(
            SendContent::from_json(content.to_string().as_bytes()).unwrap_err(),
            DomainError::UnsupportedSchemaVersion(version)
        );
    }
}

#[test]
fn trash_keeps_content_and_restore_brings_it_back() {
    let mut item =
        VaultItem::from_json(item_json("login", "v1", "v1").to_string().as_bytes()).unwrap();
    let before = item.clone();
    let now = UnixMillis(1_800_000_000_000);

    item.move_to_trash(now).unwrap();
    assert_eq!(item.item_version, before.item_version + 1);
    assert_eq!(item.updated_at, now);
    assert_eq!(item.deleted_at, Some(now));
    assert!(!item.fields.is_empty());
    assert!(!item.tags.is_empty());
    assert!(!item.attachments.is_empty());

    let mut normalized = item.clone();
    normalized.item_version = before.item_version;
    normalized.updated_at = before.updated_at;
    normalized.deleted_at = before.deleted_at;
    assert_eq!(normalized, before);

    let trashed = item.clone();
    item.move_to_trash(now).unwrap();
    assert_eq!(item, trashed);

    assert!(!item.is_purge_due(UnixMillis(now.0 + super::TRASH_RETENTION_MS - 1)));
    assert!(item.is_purge_due(UnixMillis(now.0 + super::TRASH_RETENTION_MS)));
    assert!(!before.is_purge_due(UnixMillis(now.0 + super::TRASH_RETENTION_MS)));

    item.restore(now).unwrap();
    assert_eq!(item.item_version, before.item_version + 2);
    assert_eq!(item.deleted_at, None);
    assert!(!item.is_purge_due(UnixMillis(now.0 + super::TRASH_RETENTION_MS)));
}

#[test]
fn item_version_never_wraps() {
    let now = UnixMillis(1_800_000_000_000);
    let mut item =
        VaultItem::from_json(item_json("login", "v1", "v1").to_string().as_bytes()).unwrap();
    item.item_version = u64::MAX;
    let before = item.clone();

    assert_eq!(item.touch(now), Err(DomainError::ItemVersionExhausted));
    assert_eq!(item, before);
    assert_eq!(
        item.move_to_trash(now),
        Err(DomainError::ItemVersionExhausted)
    );
    assert_eq!(item, before);

    let mut trashed = before.clone();
    trashed.deleted_at = Some(now);
    let trashed_before = trashed.clone();
    assert_eq!(trashed.restore(now), Err(DomainError::ItemVersionExhausted));
    assert_eq!(trashed, trashed_before);
}

#[test]
fn folders_collections_and_sends_round_trip() {
    let folder = round_trip!(
        Folder,
        json!({
            "schema_version": 1,
            "item_version": 7,
            "created_at": 1_700_000_000_000_i64,
            "updated_at": 1_700_000_000_010_i64,
            "name": "Work/Prod",
            "future_field": future_field("v1"),
        })
    );
    assert!(!folder.extra.is_empty());

    let collection = round_trip!(
        Collection,
        json!({
            "schema_version": 1,
            "item_version": 8,
            "created_at": 1_700_000_000_000_i64,
            "updated_at": 1_700_000_000_011_i64,
            "name": "Team/Shared",
            "future_field": future_field("v1"),
        })
    );
    assert!(!collection.extra.is_empty());

    let send_text = round_trip!(
        Send,
        json!({
            "schema_version": 1,
            "item_version": 3,
            "created_at": 1_700_000_000_000_i64,
            "updated_at": 1_700_000_000_012_i64,
            "notes": "owner notes",
            "key": "base64url-key",
            "max_access_count": 5,
            "expires_at": 1_800_000_000_000_i64,
            "disabled": true,
            "hide_owner": false,
            "content": {
                "schema_version": 1,
                "name": "send name",
                "body": {"text": {"text": "secret text", "hidden": true, "future_field": future_field("v1")}},
                "future_field": future_field("v1"),
            },
            "future_field": future_field("v1"),
        })
    );
    assert!(!send_text.extra.is_empty());
    assert_eq!(send_text.content.schema_version, 1);

    let send_file = round_trip!(
        Send,
        json!({
            "schema_version": 1,
            "item_version": 4,
            "created_at": 1_700_000_000_000_i64,
            "updated_at": 1_700_000_000_013_i64,
            "key": "base64url-key",
            "expires_at": 1_800_000_000_000_i64,
            "disabled": false,
            "hide_owner": true,
            "content": {
                "schema_version": 1,
                "name": "send file",
                "body": {"file": {"file_name": "f.bin", "size": 12, "future_field": future_field("v1")}},
                "future_field": future_field("v1"),
            },
            "future_field": future_field("v1"),
        })
    );
    assert!(!send_file.extra.is_empty());

    let content = round_trip!(
        SendContent,
        json!({
            "schema_version": 1,
            "name": "content name",
            "body": {"text": {"text": "t", "hidden": false, "future_field": future_field("v1")}},
            "future_field": future_field("v1"),
        })
    );
    assert!(!content.extra.is_empty());
}

#[test]
fn summary_contains_no_secrets() {
    for kind in KINDS {
        let item =
            VaultItem::from_json(item_json(kind, "v1", "LEAK").to_string().as_bytes()).unwrap();
        let summary = ItemSummary::new("id-1", &item);

        let text = serde_json::to_string(&summary).unwrap();
        assert!(!text.contains("LEAK"), "{kind} summary leaked: {text}");
        assert!(!text.contains("4111"), "{kind} summary leaked: {text}");
        assert_no_leak(&summary);
    }
}

#[test]
fn summary_subtitles() {
    let summary = |data: Value, reprompt: bool| ItemSummary::new("id", &item_with(data, reprompt));

    assert_eq!(
        summary(json!({"login": {"username": "alice"}}), false)
            .subtitle
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        summary(json!({"api_key": {"service": "AWS"}}), false)
            .subtitle
            .as_deref(),
        Some("AWS")
    );
    assert_eq!(
        summary(
            json!({"payment_card": {"brand": "Visa", "number": "4111 1111 1111 4242"}}),
            false
        )
        .subtitle
        .as_deref(),
        Some("Visa *4242")
    );
    assert_eq!(
        summary(
            json!({"payment_card": {"brand": "Visa", "number": "4111 1111 1111 4242"}}),
            true
        )
        .subtitle
        .as_deref(),
        Some("Visa")
    );
    assert_eq!(
        summary(
            json!({"payment_card": {"brand": "Visa", "number": "4111 1111 111"}}),
            false
        )
        .subtitle
        .as_deref(),
        Some("Visa")
    );
    assert_eq!(
        summary(
            json!({"payment_card": {"number": "4111 1111 1111 4242"}}),
            false
        )
        .subtitle
        .as_deref(),
        Some("*4242")
    );
    assert_eq!(
        summary(json!({"payment_card": {"brand": "Visa"}}), false)
            .subtitle
            .as_deref(),
        Some("Visa")
    );
    assert_eq!(
        summary(
            json!({"identity": {"first_name": "Ada", "last_name": "Lovelace"}}),
            false
        )
        .subtitle
        .as_deref(),
        Some("Ada Lovelace")
    );
    assert_eq!(
        summary(json!({"identity": {"first_name": "Ada"}}), false)
            .subtitle
            .as_deref(),
        Some("Ada")
    );
    assert_eq!(
        summary(json!({"identity": {"last_name": "Lovelace"}}), false)
            .subtitle
            .as_deref(),
        Some("Lovelace")
    );
    assert_eq!(
        summary(
            json!({"ssh_key": {"algorithm": "ed25519", "private_key": "p", "public_key": "u", "fingerprint": "SHA256:fp"}}),
            false
        )
        .subtitle
        .as_deref(),
        Some("SHA256:fp")
    );
    assert_eq!(summary(json!({"secure_note": {}}), false).subtitle, None);
    assert_eq!(
        summary(json!({"wifi": {"ssid": "x"}}), false).subtitle,
        None
    );
    assert_eq!(
        summary(json!({"login": {"username": ""}}), false).subtitle,
        None
    );
    assert_eq!(
        summary(json!({"api_key": {"service": ""}}), false).subtitle,
        None
    );
    assert_eq!(
        summary(
            json!({"identity": {"first_name": "", "last_name": ""}}),
            false
        )
        .subtitle,
        None
    );
    assert_eq!(
        summary(json!({"payment_card": {"brand": "", "number": ""}}), false).subtitle,
        None
    );
}

#[test]
fn debug_never_prints_contents() {
    for kind in KINDS {
        let item =
            VaultItem::from_json(item_json(kind, "LEAK", "LEAK").to_string().as_bytes()).unwrap();
        assert_no_leak(&item);
        assert_no_leak(&item.data);
        assert_no_leak(&ItemSummary::new("LEAK", &item));
    }

    let folder = round_trip!(
        Folder,
        json!({"schema_version": 1, "item_version": 1, "created_at": 0, "updated_at": 0, "name": "LEAK", "future_field": "LEAK"})
    );
    assert_no_leak(&folder);

    let collection = round_trip!(
        Collection,
        json!({"schema_version": 1, "item_version": 1, "created_at": 0, "updated_at": 0, "name": "LEAK", "future_field": "LEAK"})
    );
    assert_no_leak(&collection);

    let send_text = round_trip!(
        Send,
        json!({
            "schema_version": 1,
            "item_version": 1,
            "created_at": 0,
            "updated_at": 0,
            "notes": "LEAK",
            "key": "LEAK",
            "expires_at": 0,
            "disabled": false,
            "hide_owner": false,
            "content": {"schema_version": 1, "name": "LEAK", "body": {"text": {"text": "LEAK", "hidden": false}}, "future_field": "LEAK"},
            "future_field": "LEAK",
        })
    );
    assert_no_leak(&send_text);
    assert_no_leak(&send_text.content);
    assert_no_leak(&send_text.content.body);

    let send_file = round_trip!(
        Send,
        json!({
            "schema_version": 1,
            "item_version": 1,
            "created_at": 0,
            "updated_at": 0,
            "key": "LEAK",
            "expires_at": 0,
            "disabled": false,
            "hide_owner": false,
            "content": {"schema_version": 1, "name": "LEAK", "body": {"file": {"file_name": "LEAK", "size": 1}}, "future_field": "LEAK"},
            "future_field": "LEAK",
        })
    );
    assert_no_leak(&send_file);
    assert_no_leak(&send_file.content);
    assert_no_leak(&send_file.content.body);

    let bodies = [
        SendBody::Text(super::SendText {
            text: "LEAK".into(),
            hidden: false,
            extra: Default::default(),
        }),
        SendBody::File(super::SendFile {
            file_name: "LEAK".to_owned(),
            size: 1,
            extra: Default::default(),
        }),
    ];
    for body in &bodies {
        assert_no_leak(body);
    }
}
