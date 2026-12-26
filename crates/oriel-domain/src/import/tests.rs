//! Importer fixture tests.
#![allow(clippy::unwrap_used)]

use super::{
    ImportError, import_bitwarden_csv, import_bitwarden_encrypted_json, import_bitwarden_json,
    import_file,
};
use crate::models::{
    CustomFieldKind, ItemData, PasskeyAlgorithm, SshKeyAlgorithm, UnixMillis, UriMatchRule,
};

fn now() -> UnixMillis {
    UnixMillis(1_700_000_000_000)
}

const FULL_JSON: &str = r#"
{
  "encrypted": false,
  "folders": [{ "id": "f1", "name": "Work" }],
  "items": [
    {
      "id": "i1",
      "type": 1,
      "name": "Example",
      "folderId": "f1",
      "favorite": true,
      "reprompt": 1,
      "notes": "top secret note",
      "creationDate": "2024-01-02T03:04:05.000Z",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "login": {
        "username": "alice",
        "password": "hunter2",
        "totp": "JBSWY3DPEHPK3PXP",
        "uris": [
          { "uri": "https://example.com", "match": 0 },
          { "uri": "https://example.com/login", "match": 1 },
          { "uri": "https://ex", "match": 2 },
          { "uri": "https://example.com/x", "match": 3 },
          { "uri": "^https://.*\\.example\\.com$", "match": 4 },
          { "uri": "https://never.example", "match": 5 },
          { "uri": "https://default.example" }
        ],
        "fido2Credentials": [
          {
            "credentialId": "Y3JlZA",
            "keyType": "public-key",
            "keyAlgorithm": "ES256",
            "keyCurve": "P-256",
            "keyValue": "a2V5",
            "rpId": "example.com",
            "rpName": "Example",
            "userHandle": "dXNlcg",
            "userName": "alice",
            "userDisplayName": "Alice",
            "counter": "0",
            "discoverable": "true",
            "creationDate": "2024-01-02T03:04:05.000Z"
          }
        ]
      },
      "fields": [
        { "name": "plain", "value": "v0", "type": 0 },
        { "name": "hidden", "value": "v1", "type": 1 },
        { "name": "bool", "value": "true", "type": 2 },
        { "name": "linked", "value": null, "type": 3, "linkedId": 301 }
      ],
      "passwordHistory": [
        { "password": "old", "lastUsedDate": "2023-12-31T23:59:59.000Z" }
      ]
    },
    {
      "id": "i2",
      "type": 2,
      "name": "Note",
      "creationDate": "2024-01-02T03:04:05.000Z",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "secureNote": { "type": 0 }
    },
    {
      "id": "i3",
      "type": 3,
      "name": "Visa",
      "creationDate": "2024-01-02T03:04:05.000Z",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "card": {
        "cardholderName": "Alice Smith",
        "brand": "Visa",
        "number": "4111111111111111",
        "expMonth": "1",
        "expYear": "2030",
        "code": "123"
      }
    },
    {
      "id": "i4",
      "type": 4,
      "name": "Me",
      "creationDate": "2024-01-02T03:04:05.000Z",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "identity": {
        "title": "Dr",
        "firstName": "Alice",
        "middleName": "B",
        "lastName": "Smith",
        "username": "alice",
        "company": "Acme",
        "email": "alice@example.com",
        "phone": "555-0100",
        "address1": "1 Main St",
        "address2": "Apt 2",
        "address3": "Floor 3",
        "city": "Town",
        "state": "CA",
        "postalCode": "90210",
        "country": "US",
        "ssn": "123-45-6789",
        "passportNumber": "P123456",
        "licenseNumber": "L654321"
      }
    },
    {
      "id": "i5",
      "type": 5,
      "name": "Ed25519 key",
      "creationDate": "2024-01-02T03:04:05.000Z",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "sshKey": {
        "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----",
        "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 alice@host",
        "keyFingerprint": "SHA256:abc"
      }
    },
    {
      "id": "i6",
      "type": 5,
      "name": "RSA key",
      "creationDate": "2024-01-02T03:04:05.000Z",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "sshKey": {
        "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nBBB\n-----END OPENSSH PRIVATE KEY-----",
        "publicKey": "ssh-rsa AAAAB3NzaC1yc2E alice@host",
        "keyFingerprint": "SHA256:def"
      }
    }
  ]
}
"#;

#[test]
fn json_import_maps_a_full_export_losslessly() {
    let result = import_bitwarden_json(FULL_JSON, now()).unwrap();
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);

    assert_eq!(result.folders.len(), 1);
    assert_eq!(result.folders[0].source_id.as_deref(), Some("f1"));
    assert_eq!(result.folders[0].folder.name, "Work");
    assert_eq!(result.folders[0].folder.created_at, now());
    assert_eq!(result.folders[0].folder.updated_at, now());

    assert_eq!(result.items.len(), 6);

    let login = &result.items[0];
    assert_eq!(login.name, "Example");
    assert_eq!(login.folder_id.as_deref(), Some("f1"));
    assert!(login.favorite);
    assert!(login.reprompt);
    assert_eq!(login.notes.as_ref().unwrap().expose(), "top secret note");
    assert_eq!(login.created_at, UnixMillis(1_704_164_645_000));
    assert_eq!(login.updated_at, UnixMillis(1_706_933_106_500));
    assert!(login.deleted_at.is_none());

    let ItemData::Login(login_data) = &login.data else {
        panic!("expected a login");
    };
    assert_eq!(login_data.username.as_deref(), Some("alice"));
    assert_eq!(login_data.password.as_ref().unwrap().expose(), "hunter2");
    assert_eq!(
        login_data.totp.as_ref().unwrap().expose(),
        "JBSWY3DPEHPK3PXP"
    );

    let rules: Vec<Option<UriMatchRule>> = login_data
        .uris
        .iter()
        .map(|uri| uri.match_rule.clone())
        .collect();
    assert_eq!(
        rules,
        vec![
            Some(UriMatchRule::BaseDomain),
            Some(UriMatchRule::Host),
            Some(UriMatchRule::StartsWith),
            Some(UriMatchRule::Exact),
            Some(UriMatchRule::Regex),
            Some(UriMatchRule::Never),
            None,
        ]
    );
    assert_eq!(login_data.uris[4].uri, "^https://.*\\.example\\.com$");

    assert_eq!(login_data.passkeys.len(), 1);
    let passkey = &login_data.passkeys[0];
    assert_eq!(passkey.credential_id, "Y3JlZA");
    assert_eq!(passkey.algorithm, PasskeyAlgorithm::Es256);
    assert_eq!(passkey.private_key.expose(), "a2V5");
    assert_eq!(passkey.rp_id, "example.com");
    assert_eq!(passkey.rp_name.as_deref(), Some("Example"));
    assert_eq!(passkey.user_handle.as_deref(), Some("dXNlcg"));
    assert_eq!(passkey.user_name.as_deref(), Some("alice"));
    assert_eq!(passkey.user_display_name.as_deref(), Some("Alice"));
    assert_eq!(passkey.sign_count, 0);
    assert!(passkey.discoverable);
    assert_eq!(passkey.created_at, Some(UnixMillis(1_704_164_645_000)));

    assert_eq!(login.fields.len(), 4);
    assert_eq!(login.fields[0].kind, CustomFieldKind::Text);
    assert_eq!(login.fields[1].kind, CustomFieldKind::Hidden);
    assert_eq!(login.fields[2].kind, CustomFieldKind::Boolean);
    assert_eq!(login.fields[3].kind, CustomFieldKind::Linked);
    assert_eq!(login.fields[1].name.as_deref(), Some("hidden"));
    assert_eq!(login.fields[1].value.as_ref().unwrap().expose(), "v1");
    assert_eq!(login.fields[3].linked_to.as_deref(), Some("301"));

    assert_eq!(login.password_history.len(), 1);
    assert_eq!(login.password_history[0].password.expose(), "old");
    assert_eq!(
        login.password_history[0].replaced_at,
        UnixMillis(1_704_067_199_000)
    );
    assert!(login.password_history[0].field.is_none());

    assert!(matches!(result.items[1].data, ItemData::SecureNote(_)));

    let ItemData::PaymentCard(card) = &result.items[2].data else {
        panic!("expected a payment card");
    };
    assert_eq!(card.cardholder_name.as_deref(), Some("Alice Smith"));
    assert_eq!(card.brand.as_deref(), Some("Visa"));
    assert_eq!(card.number.as_ref().unwrap().expose(), "4111111111111111");
    assert_eq!(card.exp_month.as_deref(), Some("1"));
    assert_eq!(card.exp_year.as_deref(), Some("2030"));
    assert_eq!(card.security_code.as_ref().unwrap().expose(), "123");

    let ItemData::Identity(identity) = &result.items[3].data else {
        panic!("expected an identity");
    };
    assert_eq!(identity.title.as_deref(), Some("Dr"));
    assert_eq!(identity.first_name.as_deref(), Some("Alice"));
    assert_eq!(identity.middle_name.as_deref(), Some("B"));
    assert_eq!(identity.last_name.as_deref(), Some("Smith"));
    assert_eq!(identity.username.as_deref(), Some("alice"));
    assert_eq!(identity.company.as_deref(), Some("Acme"));
    assert_eq!(identity.email.as_deref(), Some("alice@example.com"));
    assert_eq!(identity.phone.as_deref(), Some("555-0100"));
    assert_eq!(identity.address1.as_deref(), Some("1 Main St"));
    assert_eq!(identity.address2.as_deref(), Some("Apt 2"));
    assert_eq!(identity.address3.as_deref(), Some("Floor 3"));
    assert_eq!(identity.city.as_deref(), Some("Town"));
    assert_eq!(identity.state.as_deref(), Some("CA"));
    assert_eq!(identity.postal_code.as_deref(), Some("90210"));
    assert_eq!(identity.country.as_deref(), Some("US"));
    assert_eq!(identity.ssn.as_ref().unwrap().expose(), "123-45-6789");
    assert_eq!(
        identity.passport_number.as_ref().unwrap().expose(),
        "P123456"
    );
    assert_eq!(
        identity.license_number.as_ref().unwrap().expose(),
        "L654321"
    );

    let ItemData::SshKey(ed25519) = &result.items[4].data else {
        panic!("expected an ssh key");
    };
    assert_eq!(ed25519.algorithm, SshKeyAlgorithm::Ed25519);
    assert_eq!(
        ed25519.public_key,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 alice@host"
    );
    assert_eq!(ed25519.fingerprint, "SHA256:abc");
    assert!(
        ed25519
            .private_key
            .expose()
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
    );

    let ItemData::SshKey(rsa) = &result.items[5].data else {
        panic!("expected an ssh key");
    };
    assert_eq!(rsa.algorithm, SshKeyAlgorithm::Rsa);
    assert_eq!(rsa.public_key, "ssh-rsa AAAAB3NzaC1yc2E alice@host");
}

const WARN_JSON: &str = r#"
{
  "items": [
    {
      "id": "w1",
      "type": 1,
      "name": "Warned",
      "creationDate": "not-a-date",
      "revisionDate": "2024-02-03T04:05:06.500Z",
      "login": {
        "uris": [{ "uri": "https://example.com", "match": 99 }],
        "fido2Credentials": [
          {
            "credentialId": "Y3JlZA",
            "keyAlgorithm": "RS256",
            "keyCurve": "P-384",
            "keyValue": "a2V5",
            "rpId": "example.com",
            "counter": "7",
            "discoverable": false
          }
        ]
      },
      "fields": [{ "name": "weird", "value": "v", "type": 99 }]
    },
    { "id": "w2", "type": 99, "name": "Unknown" }
  ]
}
"#;

#[test]
fn json_import_reports_warnings_and_keeps_going() {
    let result = import_bitwarden_json(WARN_JSON, now()).unwrap();
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.warnings.len(), 5);

    let messages: Vec<&str> = result
        .warnings
        .iter()
        .map(|warning| warning.message.as_str())
        .collect();
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unknown uri match rule 99"))
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unknown custom field type 99"))
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unknown passkey algorithm `RS256`"))
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unparseable timestamp in `creationDate`"))
    );
    assert!(
        messages
            .iter()
            .any(|message| message.contains("unknown bitwarden item type 99"))
    );
    assert!(result.warnings.iter().all(|w| w.item_index.is_some()));
    assert!(result.warnings.iter().all(|w| w.item_name.is_some()));

    let item = &result.items[0];
    assert_eq!(item.name, "Warned");
    assert_eq!(item.created_at, now());
    assert_eq!(item.updated_at, UnixMillis(1_706_933_106_500));
    assert_eq!(item.fields[0].kind, CustomFieldKind::Other("99".to_owned()));

    let ItemData::Login(login) = &item.data else {
        panic!("expected a login");
    };
    assert_eq!(
        login.uris[0].match_rule,
        Some(UriMatchRule::Other("99".to_owned()))
    );
    assert_eq!(
        login.passkeys[0].algorithm,
        PasskeyAlgorithm::Other("RS256".to_owned())
    );
    assert_eq!(login.passkeys[0].sign_count, 7);
    assert!(!login.passkeys[0].discoverable);
}

#[test]
fn encrypted_json_requires_a_password() {
    let json = r#"{ "encrypted": true, "items": [] }"#;
    assert_eq!(
        import_bitwarden_json(json, now()).unwrap_err(),
        ImportError::EncryptedExportRequiresPassword
    );
}

#[test]
fn malformed_json_is_rejected_without_echoing_secrets() {
    for json in [r#"{ "password": "hunter2", "items": ["#, "hunter2", ""] {
        let error = import_bitwarden_json(json, now()).unwrap_err();
        assert_eq!(error, ImportError::InvalidJson);
        assert!(!format!("{error} {error:?}").contains("hunter2"));
    }
}

const FULL_CSV: &str = concat!(
    "\u{feff}",
    r#"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
Work,1,login,Example,"line one
line ""two""","plain:value1
hidden:value2",1,"https://a.example,https://b.example",alice,hunter2,JBSWY3DPEHPK3PXP
Work,0,note,My Note,"note body",,0,,,,
Personal,0,note,Second,,,0,,,,
Work,0,unknown,Known Unknown,,,,,,,
"#
);

#[test]
fn csv_import_handles_bom_quotes_multiline_and_folders() {
    let result = import_bitwarden_csv(FULL_CSV, now()).unwrap();

    assert_eq!(result.folders.len(), 2);
    assert_eq!(result.folders[0].source_id.as_deref(), Some("Work"));
    assert_eq!(result.folders[0].folder.name, "Work");
    assert_eq!(result.folders[0].folder.created_at, now());
    assert_eq!(result.folders[1].folder.name, "Personal");

    assert_eq!(result.items.len(), 3);

    let login = &result.items[0];
    assert_eq!(login.name, "Example");
    assert_eq!(login.folder_id.as_deref(), Some("Work"));
    assert!(login.favorite);
    assert!(login.reprompt);
    assert_eq!(
        login.notes.as_ref().unwrap().expose(),
        "line one\nline \"two\""
    );
    assert_eq!(login.fields.len(), 2);
    assert_eq!(login.fields[0].kind, CustomFieldKind::Text);
    assert_eq!(login.fields[0].name.as_deref(), Some("plain"));
    assert_eq!(login.fields[0].value.as_ref().unwrap().expose(), "value1");
    assert_eq!(login.fields[1].name.as_deref(), Some("hidden"));
    assert_eq!(login.fields[1].value.as_ref().unwrap().expose(), "value2");

    let ItemData::Login(login_data) = &login.data else {
        panic!("expected a login");
    };
    assert_eq!(login_data.username.as_deref(), Some("alice"));
    assert_eq!(login_data.password.as_ref().unwrap().expose(), "hunter2");
    assert_eq!(
        login_data.totp.as_ref().unwrap().expose(),
        "JBSWY3DPEHPK3PXP"
    );
    let uri_values: Vec<&str> = login_data.uris.iter().map(|uri| uri.uri.as_str()).collect();
    assert_eq!(uri_values, vec!["https://a.example", "https://b.example"]);
    assert!(login_data.uris.iter().all(|uri| uri.match_rule.is_none()));

    assert_eq!(result.items[1].name, "My Note");
    assert_eq!(result.items[1].folder_id.as_deref(), Some("Work"));
    assert!(matches!(result.items[1].data, ItemData::SecureNote(_)));
    assert_eq!(
        result.items[1].notes.as_ref().unwrap().expose(),
        "note body"
    );

    assert_eq!(result.items[2].name, "Second");
    assert_eq!(result.items[2].folder_id.as_deref(), Some("Personal"));

    assert_eq!(result.warnings.len(), 1);
    assert!(
        result.warnings[0]
            .message
            .contains("unknown bitwarden item type `unknown`")
    );
    assert_eq!(result.warnings[0].item_index, Some(3));
    assert_eq!(
        result.warnings[0].item_name.as_deref(),
        Some("Known Unknown")
    );
}

#[test]
fn malformed_csv_is_rejected() {
    for input in [
        "folder,type\n\"unclosed,login",
        "foo,bar\n1,2",
        "name\nx",
        "type\nlogin",
        "",
    ] {
        assert_eq!(
            import_bitwarden_csv(input, now()).unwrap_err(),
            ImportError::InvalidCsv
        );
    }
}

fn b64_std_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        out.push(char::from(TABLE[(n & 63) as usize]));
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

fn make_enc_string(
    plaintext: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: [u8; 16],
) -> String {
    use aes::Aes256;
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
    use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as HmacMac};
    use sha2::Sha256;

    let pad = 16 - (plaintext.len() % 16);
    let mut buf = plaintext.to_vec();
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    let mut enc = cbc::Encryptor::<Aes256>::new_from_slices(enc_key, &iv).unwrap();
    let (blocks, _) = buf.as_chunks_mut::<16>();
    for block in blocks {
        enc.encrypt_block(block.into());
    }
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key).unwrap();
    mac.update(&iv);
    mac.update(&buf);
    let tag = mac.finalize().into_bytes();
    format!(
        "2.{}|{}|{}",
        b64_std_encode(&iv),
        b64_std_encode(&buf),
        b64_std_encode(tag.as_slice())
    )
}

#[test]
fn encrypted_bitwarden_json_pbkdf2_and_argon2id_round_trip() {
    use argon2::{Algorithm, Argon2, Params, Version};
    use hkdf::Hkdf;
    use pbkdf2::pbkdf2_hmac;
    use sha2::{Digest, Sha256};

    let inner = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[{"id":"i1","folderId":"f1","type":2,"name":"Encrypted Note","notes":"top-secret"}]}"#;
    let password = "correct-horse-battery-staple";
    let salt = "bitwarden-export-salt";

    // 1. PBKDF2-SHA256
    let mut master = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), 1_000, &mut master);
    let hk = Hkdf::<Sha256>::from_prk(&master).unwrap();
    let (mut ek, mut mk) = ([0u8; 32], [0u8; 32]);
    hk.expand(b"enc", &mut ek).unwrap();
    hk.expand(b"mac", &mut mk).unwrap();

    let validation = make_enc_string(b"valid-mac", &ek, &mk, [1u8; 16]);
    let data = make_enc_string(inner.as_bytes(), &ek, &mk, [2u8; 16]);
    let pbkdf2_json = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfType": 0,
        "kdfIterations": 1000,
        "encKeyValidation_MAC": validation,
        "data": data,
    })
    .to_string();

    let imported = import_bitwarden_encrypted_json(&pbkdf2_json, password, now()).unwrap();
    assert_eq!(imported.folders.len(), 1);
    assert_eq!(imported.items.len(), 1);
    assert_eq!(imported.items[0].name, "Encrypted Note");
    assert_eq!(
        imported.items[0].notes.as_ref().unwrap().expose(),
        "top-secret"
    );

    // Wrong password fails with DecryptionFailed.
    assert_eq!(
        import_bitwarden_encrypted_json(&pbkdf2_json, "wrong-password", now()).unwrap_err(),
        ImportError::DecryptionFailed
    );

    // Tampered MAC fails with DecryptionFailed.
    let tampered = pbkdf2_json.replacen(&data, &format!("{data}A"), 1);
    assert_eq!(
        import_bitwarden_encrypted_json(&tampered, password, now()).unwrap_err(),
        ImportError::DecryptionFailed
    );

    // 2. Argon2id (16 MiB, t=1, p=1)
    let mut a2_master = [0u8; 32];
    let params = Params::new(16 * 1024, 1, 1, Some(32)).unwrap();
    let salt_hash: [u8; 32] = Sha256::digest(salt.as_bytes()).into();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt_hash, &mut a2_master)
        .unwrap();
    let hk2 = Hkdf::<Sha256>::from_prk(&a2_master).unwrap();
    let (mut ek2, mut mk2) = ([0u8; 32], [0u8; 32]);
    hk2.expand(b"enc", &mut ek2).unwrap();
    hk2.expand(b"mac", &mut mk2).unwrap();
    let data2 = make_enc_string(inner.as_bytes(), &ek2, &mk2, [3u8; 16]);
    let argon2_json = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfType": 1,
        "kdfIterations": 1,
        "kdfMemory": 16,
        "kdfParallelism": 1,
        "data": data2,
    })
    .to_string();

    let imported2 = import_bitwarden_encrypted_json(&argon2_json, password, now()).unwrap();
    assert_eq!(imported2.items.len(), 1);
    assert_eq!(imported2.items[0].name, "Encrypted Note");

    // 3. Account-restricted & unsupported KDF rejections.
    let acct = r#"{"encrypted":true,"passwordProtected":false,"data":"2.AA|BB|CC"}"#;
    assert_eq!(
        import_bitwarden_encrypted_json(acct, password, now()).unwrap_err(),
        ImportError::AccountRestrictedExportUnsupported
    );
    let bad_kdf = r#"{"encrypted":true,"passwordProtected":true,"salt":"s","kdfType":9,"kdfIterations":1,"data":"2.AA|BB|CC"}"#;
    assert_eq!(
        import_bitwarden_encrypted_json(bad_kdf, password, now()).unwrap_err(),
        ImportError::UnsupportedKdf
    );
}

fn login_of(item: &crate::models::VaultItem) -> &crate::models::Login {
    match &item.data {
        ItemData::Login(login) => login,
        _ => panic!("not a login"),
    }
}

#[test]
fn files_of_browsers_and_other_managers_are_known_by_their_columns() {
    // The headers as each program writes them.
    let files = [
        "name,url,username,password,note\r\nExample,https://example.com/login,jane, p,\"a\"\"b\r\n,c \",hi\r\n",
        "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\nExample,https://example.com/login,jane,\" p,\"\"a\",hi,\n",
        "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nExample,https://example.com/login,jane,x,,false,false,,hi\n",
        "url,username,password,totp,extra,name,grouping,fav\nhttps://example.com/login,jane,x,,hi,Example,Work,1\n",
        "type,name,url,email,username,password,note,totp,createTime,modifyTime\nlogin,Example,https://example.com/login,jane,,x,hi,,1,1\n",
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\"Root\",\"Example\",\"jane\",\"x\",\"https://example.com/login\",\"hi\",\"\"\n",
    ];
    for file in files {
        let result = import_file(file, None, now()).unwrap();
        assert_eq!(result.items.len(), 1, "{file}");
        let item = &result.items[0];
        assert_eq!(item.name, "Example");
        assert_eq!(login_of(item).username.as_deref(), Some("jane"));
        assert_eq!(login_of(item).uris[0].uri, "https://example.com/login");
        assert!(login_of(item).password.is_some());
    }
    let safari = import_file(files[1], None, now()).unwrap();
    let password = login_of(&safari.items[0]).password.as_ref().unwrap();
    assert_eq!(password.expose(), " p,\"a");
    let lastpass = import_file(files[3], None, now()).unwrap();
    assert!(lastpass.items[0].favorite);
    assert_eq!(lastpass.folders[0].folder.name, "Work");
}

#[test]
fn a_file_without_names_or_with_apps_still_makes_sense() {
    let firefox = "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
        \"https://www.example.com\",\"jane\",\"x\",,\"\",\"{1}\",\"1\",\"1\",\"1\"\n";
    let result = import_file(firefox, None, now()).unwrap();
    assert_eq!(result.items[0].name, "example.com");
    let app = "name,url,username,password,note\n,android://aGFzaA==@com.example.app/,jane,x,\n";
    let result = import_file(app, None, now()).unwrap();
    assert_eq!(
        login_of(&result.items[0]).uris[0].uri,
        "androidapp://com.example.app"
    );
    let note = "url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,secret,Wifi,,0\n";
    let result = import_file(note, None, now()).unwrap();
    assert!(matches!(result.items[0].data, ItemData::SecureNote(_)));
    for other in ["", "hello", "a,b\n1,2\n", "[1]"] {
        assert!(import_file(other, None, now()).is_err());
    }
}

#[test]
fn passkeys_get_the_id_and_the_key_that_sites_know() {
    let export = |id: &str| {
        format!(
            r#"{{"encrypted":false,"items":[{{"type":1,"name":"a","login":{{"fido2Credentials":[{{
            "credentialId":"{id}","keyType":"public-key","keyAlgorithm":"ECDSA","keyCurve":"P-256",
            "keyValue":"a2V5","rpId":"a.example","counter":"0","discoverable":"true"}}]}}}}]}}"#
        )
    };
    for (id, expected) in [
        (
            "00010203-0405-0607-0809-0a0b0c0d0eff",
            "AAECAwQFBgcICQoLDA0O_w",
        ),
        ("b64.Y3JlZA", "Y3JlZA"),
        ("Y3JlZA", "Y3JlZA"),
    ] {
        let result = import_file(&export(id), None, now()).unwrap();
        let passkey = &login_of(&result.items[0]).passkeys[0];
        assert_eq!(passkey.credential_id, expected);
        assert_eq!(passkey.algorithm, PasskeyAlgorithm::Es256);
        assert!(result.warnings.is_empty());
    }
}

#[test]
fn a_locked_file_says_what_it_needs() {
    let theirs = r#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"x","items":[]}"#;
    assert_eq!(
        import_file(theirs, None, now()),
        Err(ImportError::AccountRestrictedExportUnsupported)
    );
    let locked = r#"{"encrypted":true,"passwordProtected":true,"salt":"x","kdfType":0}"#;
    assert_eq!(
        import_file(locked, None, now()),
        Err(ImportError::EncryptedExportRequiresPassword)
    );
}
