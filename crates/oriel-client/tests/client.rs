//! Accounts, the vault on the device and sync, as a phone uses them.

#![allow(clippy::unwrap_used)]

mod support;

use std::path::{Path, PathBuf};

use oriel_client::{
    Arrange, AuthError, Device, FieldKind, FileError, LocalVault, Register, SecondFactor, Session,
    SignIn, SignInStep, SignedIn, Sync, SyncError, VaultError, new_uuid,
};
use serde_json::{Value, json};
use support::Server;

const PASSWORD: &str = "correct horse battery staple";
const NOW: i64 = 1_800_000_000_000;

struct Folder(PathBuf);
impl Folder {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("oriel-{}", new_uuid().unwrap()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn register(server: &mut Server, email: &str) -> Result<(), AuthError> {
    let (mut flow, mut request) = Register::new(email, PASSWORD)?;
    loop {
        let (status, body) = server.send(&request, None);
        match flow.respond(status, &body)? {
            Some(next) => request = next,
            None => return Ok(()),
        }
    }
}

fn sign_in(server: &mut Server, email: &str, password: &str) -> Result<SignedIn, AuthError> {
    let device = Device {
        id: new_uuid().unwrap(),
        name: "Test".to_owned(),
        platform: "android".to_owned(),
    };
    let (mut flow, mut request) = SignIn::new(email, password, device)?;
    loop {
        assert!(
            !request
                .body
                .as_deref()
                .unwrap_or_default()
                .contains(password)
        );
        let (status, body) = server.send(&request, None);
        match flow.respond(status, &body)? {
            SignInStep::Send(next) => request = next,
            SignInStep::Done(done) => return Ok(*done),
            SignInStep::SecondFactor => {
                let kind = SecondFactor::Totp;
                let wrong = flow.second_factor(&kind, "000000")?;
                let (status, body) = server.send(&wrong, None);
                assert_eq!(
                    flow.respond(status, &body).err(),
                    Some(AuthError::WrongCode)
                );
                request = flow.second_factor(&kind, " 123456 ")?;
            }
        }
    }
}

struct Phone {
    vault: LocalVault,
    token: String,
}
impl Phone {
    fn sync(&mut self, server: &mut Server) -> Result<(), SyncError> {
        let mut sync = Sync::new();
        while let Some(request) = sync.next(&self.vault)? {
            let (status, body) = server.send(&request, Some(&self.token));
            sync.respond(&mut self.vault, status, &body, NOW)?;
        }
        Ok(())
    }
    fn names(&self) -> Vec<String> {
        let items = self.vault.list(NOW).unwrap().items;
        let mut names: Vec<_> = items
            .into_iter()
            .filter(|it| it.summary.deleted_at.is_none())
            .map(|it| it.summary.name)
            .collect();
        names.sort();
        names
    }
    /// Changes the JSON of an item like an editor does.
    fn edit(&mut self, id: &str, change: impl FnOnce(&mut Value)) {
        let mut draft: Value = serde_json::from_str(&self.vault.draft(id, true).unwrap()).unwrap();
        change(&mut draft);
        let revision = self.vault.detail(id).unwrap().item.revision;
        self.vault
            .update(id, revision, &draft.to_string(), true, NOW)
            .unwrap();
    }
}

fn login(name: &str, uri: &str) -> String {
    json!({
        "schema_version": 1, "item_version": 1, "created_at": 1, "updated_at": 1, "name": name,
        "from_the_future": [1],
        "data": { "login": {
            "username": "jane", "password": "s3cret-marker", "uris": [{ "uri": uri }]
        } }
    })
    .to_string()
}

/// Two devices of a new account.
fn two_phones(server: &mut Server, folder: &Path) -> [Phone; 2] {
    let email = format!("{}@pk.test", new_uuid().unwrap());
    register(server, &email).unwrap();
    ["a.db", "b.db"].map(|name| {
        let account = sign_in(server, &email, PASSWORD).unwrap();
        let user_id = account.user_id;
        Phone {
            vault: LocalVault::open(account.session, &user_id, folder.join(name)).unwrap(),
            token: account.tokens.access_token,
        }
    })
}

#[test]
fn an_account_is_created_once_and_opens_again_without_the_server() {
    let mut server = Server::new();
    let email = format!("{}@pk.test", new_uuid().unwrap());
    register(&mut server, &email).unwrap();
    assert_eq!(register(&mut server, &email), Err(AuthError::AccountExists));
    let wrong = sign_in(&mut server, &email, "wrong").err();
    assert_eq!(wrong, Some(AuthError::WrongPassword));

    let device = Device {
        id: new_uuid().unwrap(),
        name: "Test".to_owned(),
        platform: "android".to_owned(),
    };
    let (mut flow, mut request) =
        SignIn::new(&email.to_uppercase(), PASSWORD, device.clone()).unwrap();
    let account = loop {
        let (status, body) = server.send(&request, None);
        match flow.respond(status, &body).unwrap() {
            SignInStep::Send(next) => request = next,
            SignInStep::Done(done) => break done,
            SignInStep::SecondFactor => unreachable!(),
        }
    };
    let open = |password: &str| {
        Session::unlock_with_password(&email, &device.id, password, &account.unlock_record)
    };
    assert!(open(PASSWORD).is_ok());
    assert!(open("wrong").is_err());
}

#[test]
fn a_wrong_code_can_be_corrected() {
    let mut server = Server::new();
    let Server::Fake(fake) = &mut server else {
        return;
    };
    fake.needs_code = true;
    register(&mut server, "jane@pk.test").unwrap();
    sign_in(&mut server, "jane@pk.test", PASSWORD).unwrap();
}

#[test]
fn a_weak_password_is_refused_before_anything_is_sent() {
    for password in ["password1", "jane.doe.2026"] {
        let refused = Register::new("jane.doe@example.com", password).err();
        assert_eq!(refused, Some(AuthError::WeakPassword));
    }
}

#[test]
fn changes_reach_the_other_device() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, mut b] = two_phones(&mut server, &folder.0);
    let ids: Vec<String> = ["Alpha", "Beta", "Gamma", "Delta", "Epsilon"]
        .iter()
        .map(|it| {
            a.vault
                .create(&login(it, "https://example.com"), NOW)
                .unwrap()
        })
        .collect();
    assert_eq!(a.vault.pending_count().unwrap(), 5);
    a.sync(&mut server).unwrap();
    assert_eq!(a.vault.pending_count().unwrap(), 0);
    b.sync(&mut server).unwrap();
    assert_eq!(b.names(), ["Alpha", "Beta", "Delta", "Epsilon", "Gamma"]);

    b.edit(&ids[0], |it| {
        it["data"]["login"]["password"] = "changed".into();
    });
    b.vault.trash(&ids[1], NOW).unwrap();
    b.sync(&mut server).unwrap();
    a.sync(&mut server).unwrap();
    assert_eq!(a.names(), ["Alpha", "Delta", "Epsilon", "Gamma"]);
    let draft: Value = serde_json::from_str(&a.vault.draft(&ids[0], false).unwrap()).unwrap();
    assert_eq!(draft["data"]["login"]["password"], "changed");
    assert_eq!(draft["password_history"][0]["password"], "s3cret-marker");
    assert_eq!(draft["from_the_future"], json!([1]));
    assert_eq!(draft["item_version"], 2);
}

#[test]
fn an_item_comes_back_from_the_trash() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, mut b] = two_phones(&mut server, &folder.0);
    let id = a.vault.create(&login("Alpha", "a.example"), NOW).unwrap();
    // Before the server knows about it at all, too.
    a.sync(&mut server).unwrap();
    a.vault.trash(&id, NOW).unwrap();
    assert!(a.names().is_empty());
    a.vault.restore(&id, NOW).unwrap();
    assert_eq!(a.names(), ["Alpha"]);
    a.vault.trash(&id, NOW).unwrap();
    a.sync(&mut server).unwrap();
    assert!(a.names().is_empty());
    a.vault.restore(&id, NOW).unwrap();
    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    assert_eq!(b.names(), ["Alpha"]);
}

#[test]
fn both_versions_of_a_conflict_stay() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, mut b] = two_phones(&mut server, &folder.0);
    let id = a.vault.create(&login("Alpha", "a.example"), NOW).unwrap();
    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    a.edit(&id, |it| it["name"] = "From A".into());
    b.edit(&id, |it| it["name"] = "From B".into());
    // B also makes a passkey, which has to stay with the original.
    let origin = "https://a.example";
    let request = json!({
        "origin": origin, "rp_id": "a.example", "rp_name": "A", "user_handle": "dXNlcg",
        "user_name": "jane", "user_display_name": "Jane", "algorithms": [-7],
        "challenge": "Y2hhbGxlbmdl", "cross_origin": false, "top_origin": null,
        "user_verified": true, "discoverable": true
    })
    .to_string();
    b.vault
        .create_passkey(Some(&id), origin, &request, NOW)
        .unwrap();
    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    a.sync(&mut server).unwrap();
    for phone in [&a, &b] {
        assert_eq!(phone.names(), ["From A", "From B (conflict copy)"]);
        assert_eq!(phone.vault.pending_count().unwrap(), 0);
        let passkeys = phone.vault.passkeys("a.example", &[]).unwrap();
        assert_eq!(passkeys.len(), 1);
        assert_eq!(passkeys[0].item_id, id);
        let get = json!({
            "origin": origin, "rp_id": "a.example", "challenge": "Y2hhbGxlbmdl",
            "cross_origin": false, "top_origin": null, "allow_credentials": [],
            "user_verified": true
        })
        .to_string();
        let credential = &passkeys[0].credential_id;
        phone.vault.use_passkey(&id, credential, &get).unwrap();
        // The system has its own client data and gives only the hash of it.
        let with_hash = |hash: &str| {
            let mut request: Value = serde_json::from_str(&get).unwrap();
            request["client_data_hash"] = hash.into();
            phone
                .vault
                .use_passkey(&id, credential, &request.to_string())
        };
        let signed = with_hash("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let signed: Value = serde_json::from_str(&signed).unwrap();
        assert_eq!(signed["client_data_json"], "");
        assert_eq!(with_hash("AAAA"), Err(VaultError::Passkey));
        let other = get.replace("https://a.example", "https://evil.example");
        let refused = phone.vault.use_passkey(&id, credential, &other);
        assert_eq!(refused, Err(VaultError::Passkey));
    }
}

#[test]
fn an_edit_survives_a_server_that_went_back_to_a_backup() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, _] = two_phones(&mut server, &folder.0);
    let id = a.vault.create(&login("Alpha", "a.example"), NOW).unwrap();
    a.sync(&mut server).unwrap();
    let Server::Fake(fake) = &mut server else {
        return;
    };
    let backup = (fake.items.clone(), fake.revision);
    a.edit(&id, |it| it["name"] = "Second".into());
    a.sync(&mut server).unwrap();
    let Server::Fake(fake) = &mut server else {
        return;
    };
    (fake.items, fake.revision) = backup;
    a.edit(&id, |it| it["name"] = "Third".into());
    a.sync(&mut server).unwrap();
    assert_eq!(a.names(), ["Third"]);
    assert_eq!(a.vault.pending_count().unwrap(), 0);
}

#[test]
fn an_unreachable_server_loses_nothing() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, _] = two_phones(&mut server, &folder.0);
    a.vault.create(&login("Alpha", "a.example"), NOW).unwrap();
    for status in [0, 401, 429, 503] {
        let mut sync = Sync::new();
        sync.next(&a.vault).unwrap().unwrap();
        let result = sync.respond(&mut a.vault, status, "", NOW);
        assert_eq!(result, Err(SyncError::Server(status)));
        assert_eq!(a.vault.pending_count().unwrap(), 1);
    }
    a.sync(&mut server).unwrap();
    assert_eq!(a.vault.pending_count().unwrap(), 0);
}

fn alone(folder: &Path) -> LocalVault {
    let key = oriel_crypto::UserKey::random().unwrap();
    LocalVault::open(
        Session::new(key).unwrap(),
        support::USER,
        folder.join("v.db"),
    )
    .unwrap()
}

#[test]
fn nothing_readable_is_on_the_disk_and_another_key_does_not_open_it() {
    let folder = Folder::new();
    let mut vault = alone(&folder.0);
    let json = login("name-marker", "https://site-marker.example");
    vault.create(&json, NOW).unwrap();
    for file in std::fs::read_dir(&folder.0).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        assert!(
            !bytes
                .windows(6)
                .any(|it| it == b"marker" || it == b"SQLite")
        );
    }
    drop(vault);
    let key = oriel_crypto::UserKey::random().unwrap();
    let path = folder.0.join("v.db");
    let other = LocalVault::open(Session::new(key).unwrap(), support::USER, path);
    assert!(matches!(other, Err(VaultError::Storage)));
}

#[test]
fn matches_sites_and_applications() {
    let folder = Folder::new();
    let mut vault = alone(&folder.0);
    let mut add = |name: &str, uri: &str| vault.create(&login(name, uri), NOW).unwrap();
    add("Other host", "https://mail.example.com");
    add("Same host", "https://login.example.com");
    add("Other site", "https://example.org");
    add("Application", "androidapp://com.example.app");
    let router = login("Router", "http://192.168.1.1");
    let router = router.replace("\"uri\":", "\"match_rule\":\"host\",\"uri\":");
    vault.create(&router, NOW).unwrap();
    let found = |address: &str| -> Vec<String> {
        let found = vault.matches(address).unwrap();
        found.into_iter().map(|it| it.item.summary.name).collect()
    };
    assert_eq!(
        found("https://login.example.com/x"),
        ["Same host", "Other host"]
    );
    assert_eq!(found("androidapp://com.example.app"), ["Application"]);
    assert_eq!(found("http://192.168.1.1/admin"), ["Router"]);
    assert!(found("https://example.com.evil.net").is_empty());
}

#[test]
fn a_protected_item_needs_confirmation_and_secrets_are_only_named() {
    let folder = Folder::new();
    let mut vault = alone(&folder.0);
    let mut item: Value = serde_json::from_str(&login("Bank", "bank.example")).unwrap();
    item["reprompt"] = true.into();
    item["fields"] = json!([{ "name": "Pet", "kind": "hidden", "value": "pet-marker" }]);
    let id = vault.create(&item.to_string(), NOW).unwrap();
    let detail = vault.detail(&id).unwrap();
    for field in &detail.fields {
        let is_secret = matches!(field.kind, FieldKind::Secret | FieldKind::Totp);
        assert_eq!(is_secret, field.value.is_none(), "{}", field.path);
    }
    let path = "/fields/0/value";
    let pet = detail.fields.iter().find(|it| it.path == path).unwrap();
    assert_eq!(pet.label.as_deref(), Some("Pet"));
    assert_eq!(
        vault.field(&id, path, false),
        Err(VaultError::ConfirmationNeeded)
    );
    assert_eq!(vault.field(&id, path, true).unwrap(), "pet-marker");
    assert_eq!(vault.field(&id, "username", false).unwrap(), "jane");
    assert!(vault.draft(&id, false).is_err());
    let json = item.to_string();
    assert!(vault.update(&id, 0, &json, false, NOW).is_err());
}

#[test]
fn a_file_goes_in_once_and_completely() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, mut b] = two_phones(&mut server, &folder.0);
    let kept = login("Kept", "https://kept.example");
    a.vault.create(&kept, NOW).unwrap();
    let file = json!({
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "Work" }],
        "items": [
            { "type": 1, "name": "Other name", "login": {
                "username": "jane", "password": "s3cret-marker",
                "uris": [{ "uri": "https://www.kept.example/login" }] } },
            { "type": 1, "name": "New", "folderId": "f1", "creationDate": "2024-01-02T03:04:05.000Z",
              "login": { "username": "jane", "password": "x", "uris": [{ "uri": "https://new.example" }] } },
            { "type": 1, "name": "New", "login": {
                "username": "jane", "password": "x", "uris": [{ "uri": "https://new.example" }] } },
            { "type": 2, "name": "Note", "notes": "text" },
            { "type": 2, "name": "Thrown away", "deletedDate": "2024-01-02T03:04:05.000Z" },
            { "type": 77, "name": "Strange" },
        ],
    })
    .to_string();

    let import = a.vault.read_import(&file, None, NOW).unwrap();
    // One is here already, and one is in the file twice.
    assert_eq!((import.len(), import.known), (2, 2));
    assert_eq!(import.lost, ["Strange"]);
    assert_eq!(a.names(), ["Kept"]);
    assert_eq!(a.vault.import(&import, NOW).unwrap(), 2);
    assert_eq!(a.names(), ["Kept", "New", "Note"]);
    assert_eq!(a.vault.matches("https://new.example").unwrap().len(), 1);

    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    assert_eq!(b.names(), ["Kept", "New", "Note"]);
    let new = &b.vault.matches("https://new.example").unwrap()[0].item;
    let draft = b.vault.draft(&new.summary.id, false).unwrap();
    let draft: Value = serde_json::from_str(&draft).unwrap();
    assert_eq!(draft["tags"], json!(["Work"]));
    assert_eq!(draft["created_at"], 1_704_164_645_000_i64);

    let again = b.vault.read_import(&file, None, NOW).unwrap();
    assert!(again.is_empty());
    for (file, error) in [("{}", FileError::Unknown), ("hello", FileError::Unknown)] {
        assert_eq!(a.vault.read_import(file, None, NOW).err(), Some(error));
    }
}

fn arranged(phone: &Phone, name: &str) -> (Vec<String>, Option<String>) {
    let items = phone.vault.list(NOW).unwrap().items;
    let item = items.into_iter().find(|it| it.summary.name == name);
    let item = item.unwrap().summary;
    let folders = phone.vault.folders().unwrap();
    let folder = folders
        .into_iter()
        .find(|it| Some(&it.id) == item.folder_id.as_ref());
    (item.tags, folder.map(|it| it.name))
}
fn folders(phone: &Phone) -> Vec<String> {
    let folders = phone.vault.folders().unwrap();
    folders.into_iter().map(|it| it.name).collect()
}

#[test]
fn many_items_are_sorted_at_once() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, mut b] = two_phones(&mut server, &folder.0);
    let mut protected: Value = serde_json::from_str(&login("Beta", "b.example")).unwrap();
    protected["reprompt"] = true.into();
    protected["tags"] = json!(["old", "work"]);
    let ids = [
        login("Alpha", "a.example"),
        protected.to_string(),
        login("Gamma", "c.example"),
    ]
    .map(|it| a.vault.create(&it, NOW).unwrap());
    let family = a.vault.create_folder(" Family ", NOW).unwrap();
    assert_eq!(a.vault.create_folder("family", NOW).unwrap(), family);
    let change = Arrange {
        add_tags: vec!["work".to_owned()],
        remove_tags: vec!["old".to_owned()],
        folder: Some(Some(family.clone())),
        favorite: None,
    };
    let two = &ids[..2];
    assert_eq!(a.vault.arrange(two, &change, NOW).unwrap(), 2);
    assert_eq!(a.vault.arrange(two, &change, NOW).unwrap(), 0);
    a.sync(&mut server).unwrap();
    assert_eq!(a.vault.pending_count().unwrap(), 0);
    b.sync(&mut server).unwrap();
    let sorted = (vec!["work".to_owned()], Some("Family".to_owned()));
    for name in ["Alpha", "Beta"] {
        assert_eq!(arranged(&b, name), sorted);
    }
    assert_eq!(arranged(&b, "Gamma"), (vec![], None));
    let draft: Value = serde_json::from_str(&b.vault.draft(&ids[1], true).unwrap()).unwrap();
    assert_eq!(draft["data"]["login"]["password"], "s3cret-marker");
    assert_eq!(draft["from_the_future"], json!([1]));

    assert_eq!(b.vault.trash_all(two, NOW).unwrap(), 2);
    assert_eq!(b.vault.trash_all(two, NOW).unwrap(), 0);
    b.sync(&mut server).unwrap();
    a.sync(&mut server).unwrap();
    assert_eq!(a.names(), ["Gamma"]);
}

#[test]
fn tags_are_renamed_joined_and_deleted_everywhere() {
    let folder = Folder::new();
    let [mut a, _] = two_phones(&mut Server::new(), &folder.0);
    for (name, tags) in [("Alpha", json!(["a", "b"])), ("Beta", json!(["b", "Shop"]))] {
        let mut item: Value = serde_json::from_str(&login(name, "a.example")).unwrap();
        item["tags"] = tags;
        a.vault.create(&item.to_string(), NOW).unwrap();
    }
    let tags = |phone: &Phone, name: &str| arranged(phone, name).0;
    assert_eq!(a.vault.rename_tag("b", "B", NOW).unwrap(), "B");
    assert_eq!(tags(&a, "Alpha"), ["a", "B"]);
    // There is one already, which keeps its spelling.
    assert_eq!(a.vault.rename_tag("B", "shop", NOW).unwrap(), "Shop");
    assert_eq!(tags(&a, "Alpha"), ["a", "Shop"]);
    assert_eq!(tags(&a, "Beta"), ["Shop"]);
    assert!(a.vault.rename_tag("Shop", "  ", NOW).is_err());
    assert_eq!(a.vault.delete_tag("Shop", NOW).unwrap(), 2);
    assert_eq!(tags(&a, "Alpha"), ["a"]);
}

#[test]
fn folders_are_renamed_joined_and_deleted_on_every_device() {
    let (mut server, folder) = (Server::new(), Folder::new());
    let [mut a, mut b] = two_phones(&mut server, &folder.0);
    let item = a.vault.create(&login("Alpha", "a.example"), NOW).unwrap();
    let [home, work] = ["Home", "Work"].map(|it| a.vault.create_folder(it, NOW).unwrap());
    let into = Arrange {
        folder: Some(Some(home.clone())),
        ..Arrange::default()
    };
    a.vault.arrange(&[item], &into, NOW).unwrap();
    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    assert_eq!(folders(&b), ["Home", "Work"]);

    // Both change the same one. The last to arrive wins, and nothing is stuck.
    a.vault.rename_folder(&home, "House", NOW).unwrap();
    b.vault.rename_folder(&home, "Flat", NOW).unwrap();
    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    a.sync(&mut server).unwrap();
    for phone in [&a, &b] {
        assert_eq!(folders(phone), ["Flat", "Work"]);
        assert_eq!(phone.vault.pending_count().unwrap(), 0);
    }

    assert_eq!(a.vault.rename_folder(&home, "work", NOW).unwrap(), work);
    a.sync(&mut server).unwrap();
    b.sync(&mut server).unwrap();
    assert_eq!(folders(&b), ["Work"]);
    assert_eq!(arranged(&b, "Alpha").1.as_deref(), Some("Work"));

    b.vault.delete_folder(&work, NOW).unwrap();
    b.sync(&mut server).unwrap();
    a.sync(&mut server).unwrap();
    assert!(folders(&a).is_empty());
    assert_eq!(arranged(&a, "Alpha"), (vec![], None));
    assert_eq!(a.names(), ["Alpha"]);
    assert_eq!(a.vault.delete_folder(&work, NOW), Err(VaultError::NotFound));
}
