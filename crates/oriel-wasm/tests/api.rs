//! The operations behind the exports, against the other side of each protocol.

#![allow(clippy::unwrap_used)]

use oriel_crypto::{
    HybridLoginFinish, HybridLoginStart, HybridRegistrationFinish, HybridRegistrationStart,
    KdfParams, OpaqueServerRecord, OpaqueServerSetup, ServerLoginStarted, SessionMetadata, UserKey,
};
use oriel_ipc_proto::{BridgeIdentity, responder_finish, responder_step, seal_unlock_session};
use oriel_wasm::api::{self, PasskeyHome, RecordRef};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";

fn kdf() -> Vec<u8> {
    KdfParams::default_profile().to_bytes().to_vec()
}
fn session() -> u32 {
    api::insert_user_key(UserKey::random().unwrap()).unwrap()
}
fn record(id: &str) -> RecordRef {
    RecordRef::new("jane", id, "item")
}
fn item(data: Value) -> Value {
    json!({
        "schema_version": 1, "item_version": 3, "created_at": 1, "updated_at": 1,
        "name": "Example", "data": data
    })
}
fn login() -> Value {
    item(json!({ "login": { "username": "jane", "password": "s3cret" } }))
}
fn encrypt(session: u32, id: &str, item: &Value) -> Vec<u8> {
    api::encrypt_item(session, &item.to_string(), "jane", id, "item").unwrap()
}
fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// Registers with a server and returns its side of the account.
fn register(setup: &OpaqueServerSetup) -> (OpaqueServerRecord, api::Registered) {
    let (state, message) = api::opaque_register_start("jane", PASSWORD, &kdf()).unwrap();
    let start = HybridRegistrationStart::from_bytes(&message).unwrap();
    let response = setup.register_start(&start).unwrap().to_bytes();
    let registered = api::opaque_register_finish(state, &response).unwrap();
    assert!(api::opaque_register_finish(state, &response).is_err());
    let finish = HybridRegistrationFinish::from_bytes(&registered.message).unwrap();
    (
        OpaqueServerRecord::finish_registration(&finish).unwrap(),
        registered,
    )
}
fn answer(
    setup: &OpaqueServerSetup,
    account: Option<&OpaqueServerRecord>,
    message: &[u8],
) -> (ServerLoginStarted, Vec<u8>) {
    let start = HybridLoginStart::from_bytes(message).unwrap();
    let (pending, response) = setup.login_start(account, &start).unwrap();
    (pending, response.to_bytes())
}

#[test]
fn an_account_can_be_created_and_opened_on_another_device() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let (account, registered) = register(&setup);
    assert_eq!(registered.public_xwing.len(), 1216);
    assert_eq!(registered.public_ed25519.len(), 32);
    assert_eq!(registered.public_mldsa65.len(), 1952);
    let ciphertext = encrypt(registered.session, "a", &login());
    assert!(api::lock(registered.session));

    let (state, message) = api::opaque_login_start("jane", PASSWORD, &kdf()).unwrap();
    let (pending, response) = answer(&setup, Some(&account), &message);
    let (state, message) = api::opaque_login_finish(state, &response).unwrap();
    // An unconfirmed login opens nothing.
    assert!(api::unlock_with_account_wrap(state, &registered.account_wrap).is_err());
    let finish = HybridLoginFinish::from_bytes(&message).unwrap();
    let (_, confirmation) = pending.finish(&finish).unwrap();
    let login = api::opaque_login_confirm(state, &confirmation.to_bytes()).unwrap();
    // The server may ask for a second factor here.
    let session = api::unlock_with_account_wrap(login, &registered.account_wrap).unwrap();
    assert!(api::unlock_with_account_wrap(login, &registered.account_wrap).is_err());
    let read =
        |session| api::decrypt_item_field(session, &ciphertext, "jane", "a", "item", "password");
    assert_eq!(read(session).unwrap(), "s3cret");

    // From now on this device opens without the server.
    let unlock = api::create_unlock_record(session, "jane", "laptop", PASSWORD, &kdf()).unwrap();
    api::lock(session);
    assert!(read(session).is_err());
    let session = api::unlock_with_password("jane", "laptop", PASSWORD, &unlock).unwrap();
    assert_eq!(read(session).unwrap(), "s3cret");
    assert!(api::unlock_with_password("jane", "laptop", "wrong password", &unlock).is_err());
    assert!(api::unlock_with_password("jane", "phone", PASSWORD, &unlock).is_err());
}

#[test]
fn another_password_opens_the_same_vault() {
    const NEW: &str = "seven quiet otters";
    let setup = OpaqueServerSetup::generate().unwrap();
    let (_, registered) = register(&setup);
    let session = registered.session;
    let ciphertext = encrypt(session, "a", &login());

    let start = |session| {
        let (state, message) = api::opaque_register_start("jane", NEW, &kdf()).unwrap();
        let start = HybridRegistrationStart::from_bytes(&message).unwrap();
        let response = setup.register_start(&start).unwrap().to_bytes();
        (
            api::opaque_password_change_finish(state, &response, session),
            api::opaque_password_change_finish(state, &response, session),
        )
    };
    let (change, again) = start(session);
    let change = change.unwrap();
    assert!(again.is_err());
    let finish = HybridRegistrationFinish::from_bytes(&change.message).unwrap();
    let account = OpaqueServerRecord::finish_registration(&finish).unwrap();
    api::lock(session);
    assert!(start(session).0.is_err());

    // The old password no longer signs in.
    let (state, message) = api::opaque_login_start("jane", PASSWORD, &kdf()).unwrap();
    let (_, response) = answer(&setup, Some(&account), &message);
    assert!(api::opaque_login_finish(state, &response).is_err());

    let sign_in = || {
        let (state, message) = api::opaque_login_start("jane", NEW, &kdf()).unwrap();
        let (pending, response) = answer(&setup, Some(&account), &message);
        let (state, message) = api::opaque_login_finish(state, &response).unwrap();
        let finish = HybridLoginFinish::from_bytes(&message).unwrap();
        let (_, confirmation) = pending.finish(&finish).unwrap();
        api::opaque_login_confirm(state, &confirmation.to_bytes()).unwrap()
    };
    // Nor does the new one open the old wrap.
    assert!(api::unlock_with_account_wrap(sign_in(), &registered.account_wrap).is_err());
    let session = api::unlock_with_account_wrap(sign_in(), &change.account_wrap).unwrap();
    let read = api::decrypt_item_field(session, &ciphertext, "jane", "a", "item", "password");
    assert_eq!(read.unwrap(), "s3cret");
}

#[test]
fn a_wrong_password_and_an_unknown_account_look_the_same() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let (account, _) = register(&setup);
    let error = |password, account| {
        // As a client does: ask first. For an unknown account the server makes up
        // one of two profiles, and refuses a login with the other.
        let kdf = setup.login_kdf_params(account, "jane").unwrap().to_bytes();
        let (state, message) = api::opaque_login_start("jane", password, &kdf).unwrap();
        let (_, response) = answer(&setup, account, &message);
        let error = api::opaque_login_finish(state, &response).unwrap_err();
        assert!(!api::opaque_cancel(state));
        error
    };
    let wrong = error("wrong password", Some(&account));
    assert_eq!(wrong, "authentication failed");
    assert_eq!(wrong, error(PASSWORD, None));
}

#[test]
fn a_false_confirmation_opens_nothing() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let (account, registered) = register(&setup);
    let (state, message) = api::opaque_login_start("jane", PASSWORD, &kdf()).unwrap();
    let (pending, response) = answer(&setup, Some(&account), &message);
    let (state, message) = api::opaque_login_finish(state, &response).unwrap();
    let finish = HybridLoginFinish::from_bytes(&message).unwrap();
    let mut confirmation = pending.finish(&finish).unwrap().1.to_bytes();
    *confirmation.last_mut().unwrap() ^= 1;
    assert_eq!(
        api::opaque_login_confirm(state, &confirmation).unwrap_err(),
        "authentication failed"
    );
    assert!(!api::opaque_cancel(state));
    assert!(api::unlock_with_account_wrap(state, &registered.account_wrap).is_err());
}

#[test]
fn a_login_can_be_cancelled() {
    let (state, _) = api::opaque_login_start("jane", PASSWORD, &kdf()).unwrap();
    assert!(api::opaque_cancel(state));
    assert!(!api::opaque_cancel(state));
    assert_eq!(
        api::opaque_login_finish(state, &[]).unwrap_err(),
        "invalid or used state"
    );
    // Limits that a hostile server could lower.
    assert!(api::opaque_login_start("jane", PASSWORD, &[0; 13]).is_err());
}

#[test]
fn one_damaged_item_does_not_hide_the_others() {
    let session = session();
    let ids: Vec<String> = (0..100).map(|it| format!("i{it}")).collect();
    let records: Vec<RecordRef> = ids.iter().map(|id| record(id)).collect();
    let mut ciphertexts: Vec<Vec<u8>> = ids
        .iter()
        .map(|id| encrypt(session, id, &login()))
        .collect();
    *ciphertexts[7].last_mut().unwrap() ^= 1;
    // Belongs to another item.
    ciphertexts[8] = ciphertexts[9].clone();

    let text = api::decrypt_item_summaries(session, &records, &ciphertexts).unwrap();
    assert!(!text.contains("s3cret"));
    let listed = parse(&text);
    assert_eq!(listed["failed"], json!(["i7", "i8"]));
    assert_eq!(listed["items"].as_array().unwrap().len(), 98);
    let first = &listed["items"][0];
    assert_eq!(first["id"], "i0");
    assert_eq!(first["item_version"], 3);
    assert_eq!(first["subtitle"], "jane");
    assert!(api::decrypt_item_summaries(session, &records[1..], &ciphertexts).is_err());
}

#[test]
fn single_fields_of_every_item_type() {
    let session = session();
    let card = item(json!({ "payment_card": { "number": "4111111111111111" } }));
    let ciphertext = encrypt(session, "c", &card);
    let read = |field| api::decrypt_item_field(session, &ciphertext, "jane", "c", "item", field);
    assert_eq!(
        read("/data/payment_card/number").unwrap(),
        "4111111111111111"
    );
    assert_eq!(read("/data/payment_card/code").unwrap(), "");
    assert_eq!(read("/item_version").unwrap(), "3");
    for refused in [
        "password",
        "/data",
        "",
        "/data/login/passkeys/0/private_key",
    ] {
        assert!(read(refused).is_err(), "{refused}");
    }
}

#[test]
fn passkeys_never_leave_with_their_keys() {
    let session = session();
    let record = record("a");
    let request = json!({
        "origin": "https://login.example.com", "rp_id": "example.com", "user_handle": "AQID",
        "user_name": "jane", "algorithms": [-7], "challenge": "Y2hhbGxlbmdl",
        "cross_origin": false, "user_verified": true, "discoverable": true
    });
    let create = |home: &PasskeyHome<'_>, request: &Value| {
        api::webauthn_create(session, &record, home, &request.to_string(), 5_000)
    };
    let before = encrypt(session, "a", &login());
    let created = create(&PasskeyHome::Existing(&before), &request).unwrap();
    let id = parse(&created.response_json)["credential_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let listed = api::webauthn_list(session, &record, &created.ciphertext).unwrap();
    assert_eq!(parse(&listed)[0]["credential_id"], id.as_str());
    assert!(!listed.contains("private_key"));

    // Editing the item keeps the key, although the editor never had it.
    let text = api::decrypt_item(session, &created.ciphertext, "jane", "a", "item").unwrap();
    let mut edited = parse(&text);
    assert_eq!(edited["data"]["login"]["passkeys"][0]["private_key"], "");
    assert_eq!(edited["item_version"], 4);
    assert_eq!(edited["updated_at"], 5_000);
    assert_eq!(edited["data"]["login"]["password"], "s3cret");
    edited["name"] = "Renamed".into();
    let text = edited.to_string();
    assert!(api::encrypt_item(session, &text, "jane", "a", "item").is_err());
    let after = api::update_item(session, &created.ciphertext, &text, &record).unwrap();
    // The old version has no such passkey.
    assert!(api::update_item(session, &before, &text, &record).is_err());
    assert!(api::decrypt_text(session, &after, "jane", "a", "item").is_err());

    let sign = |allowed: &str, origin: &str| {
        let request = json!({
            "origin": origin, "rp_id": "example.com", "challenge": "Y2hhbGxlbmdl",
            "cross_origin": false, "allow_credentials": [allowed], "user_verified": false
        });
        api::webauthn_get(session, &record, &after, &id, &request.to_string())
    };
    let signed = parse(&sign(&id, "https://example.com").unwrap());
    assert_eq!(signed["credential_id"], id.as_str());
    assert_eq!(signed["user_handle"], "AQID");
    assert!(sign("AQID", "https://example.com").is_err());
    assert!(sign(&id, "https://example.org").is_err());

    // The decision about the user must be given, never assumed.
    let mut unclear = request.clone();
    unclear.as_object_mut().unwrap().remove("user_verified");
    assert!(create(&PasskeyHome::Existing(&before), &unclear).is_err());
    let card = item(json!({ "payment_card": {} })).to_string();
    assert!(create(&PasskeyHome::New(&card), &request).is_err());
    assert!(create(&PasskeyHome::New(&login().to_string()), &request).is_ok());
}

#[test]
fn other_records_are_plain_text() {
    let session = session();
    let ciphertext = api::encrypt_item(session, "Work", "jane", "f", "folder").unwrap();
    let read = |path| api::decrypt_text(session, &ciphertext, "jane", "f", path);
    assert_eq!(read("folder").unwrap(), "Work");
    assert!(read("item").is_err());
}

#[test]
fn the_bridge_recognizes_a_paired_desktop_after_a_restart() {
    let desktop = BridgeIdentity::generate().unwrap();
    let identity = api::bridge_identity_create().unwrap();
    let connect = |identity: u32, pinned: Option<&[u8]>, desktop: &BridgeIdentity| {
        let (state, message) = api::bridge_handshake_start(identity).unwrap();
        let (pending, reply) = responder_step(desktop, &message).unwrap();
        api::bridge_handshake_finish(state, identity, &reply, pinned)
            .map(|(transport, message)| (transport, message, pending))
    };
    let (transport, message, pending) = connect(identity, None, &desktop).unwrap();
    let paired = responder_finish(pending, &desktop, &message, None).unwrap();
    assert_eq!(
        api::bridge_fingerprint(transport).unwrap(),
        paired.fingerprint()
    );
    assert_eq!(
        api::bridge_identity_public(identity).unwrap(),
        paired.peer_id().to_bytes().unwrap()
    );
    let pinned = api::bridge_peer_identity(transport).unwrap();
    let seeds = api::bridge_identity_export(identity).unwrap();
    assert!(api::bridge_close(identity) && api::bridge_close(transport));
    assert!(api::bridge_seal(transport, b"x").is_err());

    let identity = api::bridge_identity_import(&seeds).unwrap();
    let (transport, message, pending) = connect(identity, Some(&pinned), &desktop).unwrap();
    let mut other = responder_finish(pending, &desktop, &message, Some(paired.peer_id())).unwrap();
    let hello = r#"{"lock/broadcast":{"reason":"idle"}}"#;
    let frame = api::bridge_seal(transport, &api::bridge_encode(hello).unwrap()).unwrap();
    assert_eq!(
        api::bridge_decode(&other.open(&frame).unwrap()).unwrap(),
        hello
    );
    let reply = other.seal(b"yes").unwrap();
    assert_eq!(api::bridge_open(transport, &reply).unwrap(), b"yes");
    assert!(api::bridge_open(transport, &reply).is_err());

    let stranger = BridgeIdentity::generate().unwrap();
    let error = connect(identity, Some(&pinned), &stranger).err().unwrap();
    assert_eq!(error, "untrusted peer");
}

#[test]
fn the_desktop_unlocks_only_the_request_it_answers() {
    let user_key = UserKey::from_bytes([7; 32]);
    let metadata = SessionMetadata {
        account_id: "jane".into(),
        created_at_unix: 100,
        expires_at_unix: 200,
        auth_epoch: 1,
    };
    let seal = |response_key: &[u8]| seal_unlock_session(response_key, &user_key, &metadata);

    let (key, response_key) = api::bridge_unlock_start().unwrap();
    let sealed = seal(&response_key).unwrap();
    let unlocked = api::bridge_unlock_finish(key, "jane", &sealed, 150).unwrap();
    let own = api::insert_user_key(UserKey::from_bytes([7; 32])).unwrap();
    assert_eq!(
        api::domain_index(unlocked, "example.com").unwrap(),
        api::domain_index(own, "example.com").unwrap()
    );
    assert_eq!(
        api::bridge_unlock_finish(key, "jane", &sealed, 150).unwrap_err(),
        "invalid unlock key"
    );

    let (later, _) = api::bridge_unlock_start().unwrap();
    assert!(api::bridge_unlock_finish(later, "jane", &sealed, 150).is_err());
    let (other, response_key) = api::bridge_unlock_start().unwrap();
    let sealed = seal(&response_key).unwrap();
    assert!(api::bridge_unlock_finish(other, "john", &sealed, 150).is_err());
    // The failure has used the key up.
    assert_eq!(
        api::bridge_unlock_finish(other, "jane", &sealed, 150).unwrap_err(),
        "invalid unlock key"
    );
    let (dropped, _) = api::bridge_unlock_start().unwrap();
    assert!(api::bridge_close(dropped) && !api::bridge_close(dropped));
}

#[test]
fn handles_of_one_kind_do_not_fit_another() {
    let session = session();
    let identity = api::bridge_identity_create().unwrap();
    assert!(!api::lock(identity));
    assert!(!api::opaque_cancel(session));
    assert!(!api::bridge_close(session));
    assert!(api::lock(session));
}
