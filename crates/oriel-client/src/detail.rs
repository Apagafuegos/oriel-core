//! Items as rows of a screen, the same for every client. Secrets are named, and
//! only read when the user asks for them.

use oriel_domain::models::{CustomFieldKind, ItemData, VaultItem};

use crate::vault::ListedItem;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    /// Its value is not in here. Read it with [`crate::LocalVault::field`].
    Secret,
    /// A secret that gives codes, see [`crate::LocalVault::totp`].
    Totp,
    Address,
    /// Milliseconds since 1970.
    Time,
}

pub struct DetailField {
    /// For [`crate::LocalVault::field`], and the name to translate, for example
    /// `/data/login/username`.
    pub path: String,
    pub kind: FieldKind,
    /// What the user has called it. Only custom fields have this.
    pub label: Option<String>,
    /// `None` for secrets.
    pub value: Option<String>,
}

pub struct ItemDetail {
    pub item: ListedItem,
    pub fields: Vec<DetailField>,
    /// Sites that this login has a passkey for.
    pub passkey_sites: Vec<String>,
    pub attachments: Vec<String>,
}

struct Rows(Vec<DetailField>);

impl Rows {
    fn add(&mut self, path: &str, kind: FieldKind, value: Option<&str>) {
        let Some(value) = value.filter(|it| !it.is_empty()) else {
            return;
        };
        let is_secret = matches!(kind, FieldKind::Secret | FieldKind::Totp);
        self.0.push(DetailField {
            path: path.to_owned(),
            kind,
            label: None,
            value: (!is_secret).then(|| value.to_owned()),
        });
    }
}

pub(crate) fn detail_of(item: &VaultItem, listed: ListedItem) -> ItemDetail {
    use FieldKind::{Address, Secret, Text, Time, Totp};
    let mut rows = Rows(Vec::new());
    let mut passkey_sites = Vec::new();
    match &item.data {
        ItemData::Login(it) => {
            rows.add("/data/login/username", Text, it.username.as_deref());
            let password = it.password.as_ref().map(|it| it.expose());
            rows.add("/data/login/password", Secret, password);
            let totp = it.totp.as_ref().map(|it| it.expose());
            rows.add("/data/login/totp", Totp, totp);
            for (at, uri) in it.uris.iter().enumerate() {
                rows.add(
                    &format!("/data/login/uris/{at}/uri"),
                    Address,
                    Some(&uri.uri),
                );
            }
            passkey_sites.extend(it.passkeys.iter().map(|it| it.rp_id.clone()));
        }
        ItemData::ApiKey(it) => {
            rows.add("/data/api_key/service", Text, it.service.as_deref());
            let key = it.key.as_ref().map(|it| it.expose());
            rows.add("/data/api_key/key", Secret, key);
            let secret = it.secret.as_ref().map(|it| it.expose());
            rows.add("/data/api_key/secret", Secret, secret);
            rows.add("/data/api_key/endpoint", Address, it.endpoint.as_deref());
            for (at, domain) in it.bound_domains.iter().enumerate() {
                let path = format!("/data/api_key/bound_domains/{at}");
                rows.add(&path, Text, Some(domain));
            }
            let expires = it.expires_at.map(|it| it.0.to_string());
            rows.add("/data/api_key/expires_at", Time, expires.as_deref());
        }
        ItemData::PaymentCard(it) => {
            let path = |name: &str| format!("/data/payment_card/{name}");
            rows.add(
                &path("cardholder_name"),
                Text,
                it.cardholder_name.as_deref(),
            );
            rows.add(&path("brand"), Text, it.brand.as_deref());
            let number = it.number.as_ref().map(|it| it.expose());
            rows.add(&path("number"), Secret, number);
            rows.add(&path("exp_month"), Text, it.exp_month.as_deref());
            rows.add(&path("exp_year"), Text, it.exp_year.as_deref());
            let code = it.security_code.as_ref().map(|it| it.expose());
            rows.add(&path("security_code"), Secret, code);
        }
        ItemData::Identity(it) => {
            for (name, value) in [
                ("title", &it.title),
                ("first_name", &it.first_name),
                ("middle_name", &it.middle_name),
                ("last_name", &it.last_name),
                ("username", &it.username),
                ("company", &it.company),
                ("email", &it.email),
                ("phone", &it.phone),
                ("address1", &it.address1),
                ("address2", &it.address2),
                ("address3", &it.address3),
                ("city", &it.city),
                ("state", &it.state),
                ("postal_code", &it.postal_code),
                ("country", &it.country),
            ] {
                rows.add(&format!("/data/identity/{name}"), Text, value.as_deref());
            }
            for (name, value) in [
                ("ssn", &it.ssn),
                ("passport_number", &it.passport_number),
                ("license_number", &it.license_number),
            ] {
                let value = value.as_ref().map(|it| it.expose());
                rows.add(&format!("/data/identity/{name}"), Secret, value);
            }
        }
        ItemData::SshKey(it) => {
            rows.add("/data/ssh_key/public_key", Text, Some(&it.public_key));
            rows.add("/data/ssh_key/fingerprint", Text, Some(&it.fingerprint));
            let key = Some(it.private_key.expose());
            rows.add("/data/ssh_key/private_key", Secret, key);
            let passphrase = it.passphrase.as_ref().map(|it| it.expose());
            rows.add("/data/ssh_key/passphrase", Secret, passphrase);
            for (at, host) in it.allowed_hosts.iter().enumerate() {
                let path = format!("/data/ssh_key/allowed_hosts/{at}");
                rows.add(&path, Text, Some(host));
            }
        }
        // Newer types are named only, like secrets.
        ItemData::SecureNote(_) | ItemData::Unknown { .. } => {}
    }
    for (at, field) in item.fields.iter().enumerate() {
        let kind = match field.kind {
            CustomFieldKind::Text | CustomFieldKind::Boolean => Text,
            CustomFieldKind::Linked => continue,
            CustomFieldKind::Hidden | CustomFieldKind::Other(_) => Secret,
        };
        let before = rows.0.len();
        let value = field.value.as_ref().map(|it| it.expose());
        rows.add(&format!("/fields/{at}/value"), kind, value);
        if let Some(row) = rows.0.get_mut(before) {
            row.label.clone_from(&field.name);
        }
    }
    rows.add("notes", Secret, item.notes.as_ref().map(|it| it.expose()));
    ItemDetail {
        item: listed,
        fields: rows.0,
        passkey_sites,
        attachments: item
            .attachments
            .iter()
            .map(|it| it.file_name.clone())
            .collect(),
    }
}
