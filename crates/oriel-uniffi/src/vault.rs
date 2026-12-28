use std::sync::Mutex;

use oriel_client::LocalVault;
use oriel_crypto::{HybridSignature, HybridSigningKey};
use oriel_domain::agent::{AGENT_GRANT_SIG_CONTEXT, AgentGrant};
use zeroize::Zeroizing;

use crate::{ApiRequest, OrielError, TotpCode, VaultKey, locked, text};

/// A type of item. `Other` is from a newer version and read-only.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ItemKind {
    Login,
    ApiKey,
    PaymentCard,
    Identity,
    SecureNote,
    SshKey,
    Other,
}

/// A row of a list. Has no secrets.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ListedItem {
    pub id: String,
    pub kind: ItemKind,
    pub name: String,
    pub subtitle: Option<String>,
    pub addresses: Vec<String>,
    pub folder_id: Option<String>,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    /// Ask who the user is before showing or filling a secret.
    pub needs_confirmation: bool,
    pub has_totp: bool,
    pub has_passkey: bool,
    /// Milliseconds since 1970.
    pub updated_at: i64,
    /// Set in the trash.
    pub deleted_at: Option<i64>,
    /// What an edit of this item has to name.
    pub revision: u64,
    /// The server does not have the last change yet.
    pub is_pending: bool,
}
impl From<oriel_domain::models::ItemKind> for ItemKind {
    fn from(kind: oriel_domain::models::ItemKind) -> Self {
        use oriel_domain::models::ItemKind as Kind;
        match kind {
            Kind::Login => Self::Login,
            Kind::ApiKey => Self::ApiKey,
            Kind::PaymentCard => Self::PaymentCard,
            Kind::Identity => Self::Identity,
            Kind::SecureNote => Self::SecureNote,
            Kind::SshKey => Self::SshKey,
            Kind::Other(_) => Self::Other,
        }
    }
}
impl From<oriel_client::ListedItem> for ListedItem {
    fn from(listed: oriel_client::ListedItem) -> Self {
        let it = listed.summary;
        Self {
            id: it.id,
            kind: it.kind.into(),
            name: it.name,
            subtitle: it.subtitle,
            addresses: it.uris.into_iter().map(|uri| uri.uri).collect(),
            folder_id: it.folder_id,
            tags: it.tags,
            is_favorite: it.favorite,
            needs_confirmation: it.reprompt,
            has_totp: it.has_totp,
            has_passkey: it.has_passkey,
            updated_at: it.updated_at.0,
            deleted_at: it.deleted_at.map(|it| it.0),
            revision: listed.revision,
            is_pending: listed.is_pending,
        }
    }
}

#[derive(uniffi::Record)]
pub struct ItemList {
    pub items: Vec<ListedItem>,
    /// IDs of items that cannot be read.
    pub failed: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct Folder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FolderChoice {
    NoFolder,
    Folder { id: String },
}

/// How many items are sorted differently. What is empty stays as it is.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Arrange {
    pub add_tags: Vec<String>,
    pub remove_tags: Vec<String>,
    pub folder: Option<FolderChoice>,
    pub is_favorite: Option<bool>,
}
impl From<Arrange> for oriel_client::Arrange {
    fn from(it: Arrange) -> Self {
        Self {
            add_tags: it.add_tags,
            remove_tags: it.remove_tags,
            folder: it.folder.map(|folder| match folder {
                FolderChoice::NoFolder => None,
                FolderChoice::Folder { id } => Some(id),
            }),
            favorite: it.is_favorite,
        }
    }
}

fn count(it: usize) -> u32 {
    u32::try_from(it).unwrap_or(u32::MAX)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FieldKind {
    Text,
    /// Its value is not in here. Read it with [`Vault::field`].
    Secret,
    /// A secret that gives codes, see [`Vault::totp`].
    Totp,
    Address,
    /// Milliseconds since 1970.
    Time,
}

#[derive(uniffi::Record)]
pub struct DetailField {
    /// For [`Vault::field`], and the name to translate.
    pub path: String,
    pub kind: FieldKind,
    /// What the user has called it. Only custom fields have this.
    pub label: Option<String>,
    /// `None` for secrets.
    pub value: Option<String>,
}

#[derive(uniffi::Record)]
pub struct ItemDetail {
    pub item: ListedItem,
    pub fields: Vec<DetailField>,
    /// Sites that this login has a passkey for.
    pub passkey_sites: Vec<String>,
    /// Names of the files.
    pub attachments: Vec<String>,
}
impl From<oriel_client::ItemDetail> for ItemDetail {
    fn from(it: oriel_client::ItemDetail) -> Self {
        use oriel_client::FieldKind as Kind;
        let fields = it.fields.into_iter().map(|field| DetailField {
            path: field.path,
            kind: match field.kind {
                Kind::Text => FieldKind::Text,
                Kind::Secret => FieldKind::Secret,
                Kind::Totp => FieldKind::Totp,
                Kind::Address => FieldKind::Address,
                Kind::Time => FieldKind::Time,
            },
            label: field.label,
            value: field.value,
        });
        Self {
            fields: fields.collect(),
            item: it.item.into(),
            passkey_sites: it.passkey_sites,
            attachments: it.attachments,
        }
    }
}

/// An item that belongs to a site or an application.
#[derive(uniffi::Record)]
pub struct SiteMatch {
    pub item: ListedItem,
    pub is_exact_host: bool,
    /// Saved for `https`, but the site is `http`. Warn before filling.
    pub is_downgrade: bool,
}

/// A passkey that can sign in.
#[derive(uniffi::Record)]
pub struct ListedPasskey {
    pub item_id: String,
    pub item_name: String,
    pub credential_id: String,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
}

/// How many items of a kind there are.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KindCount {
    pub kind: ItemKind,
    pub count: u32,
}

/// What the file of another password manager would add. Holds its secrets, so
/// destroy it when the vault locks.
#[derive(uniffi::Object)]
pub struct Import(oriel_client::Import);

#[uniffi::export]
impl Import {
    /// The new items, the most common kind first.
    pub fn kinds(&self) -> Vec<KindCount> {
        let kinds = self.0.kinds().into_iter().map(|(kind, count)| KindCount {
            kind: kind.into(),
            count: u32::try_from(count).unwrap_or(u32::MAX),
        });
        kinds.collect()
    }

    /// How many are in the vault already. They are left out.
    pub fn known(&self) -> u32 {
        u32::try_from(self.0.known).unwrap_or(u32::MAX)
    }

    /// Names of what this version cannot keep.
    pub fn lost(&self) -> Vec<String> {
        self.0.lost.clone()
    }
}

/// The open vault of this device. Everything fails with `Locked` after
/// [`Vault::lock`].
#[derive(uniffi::Object)]
pub struct Vault {
    inner: Mutex<Option<LocalVault>>,
    signing_key: Mutex<Option<HybridSigningKey>>,
}

pub(crate) struct AgentSecretMaterial {
    pub username: Option<Zeroizing<String>>,
    pub secret: Zeroizing<String>,
    pub ssh_private_key: Option<Zeroizing<String>>,
}

impl Vault {
    pub(crate) fn run<R, E: Into<OrielError>>(
        &self,
        run: impl FnOnce(&mut LocalVault) -> Result<R, E>,
    ) -> Result<R, OrielError> {
        let mut vault = locked(&self.inner)?;
        run(vault.as_mut().ok_or(OrielError::Locked)?).map_err(Into::into)
    }

    /// Read `(username, secret, ssh_private_key)` directly inside Rust without
    /// crossing the FFI boundary. Supports Login, API Key (1-part or 2-part),
    /// and SSH Key items.
    pub(crate) fn read_agent_secret_material(
        &self,
        item_id: &str,
    ) -> Result<AgentSecretMaterial, OrielError> {
        self.run(|vault| {
            let non_empty = |s: String| (!s.is_empty()).then(|| Zeroizing::new(s));

            let ssh_private_key = vault
                .field(item_id, "/data/ssh_key/private_key", true)
                .ok()
                .and_then(non_empty);

            // 1. Standard Login item (`username` + `password`).
            if let Some(password) = vault
                .field(item_id, "password", true)
                .ok()
                .and_then(non_empty)
            {
                let username = vault
                    .field(item_id, "username", true)
                    .ok()
                    .and_then(non_empty);
                return Ok::<_, oriel_client::VaultError>(AgentSecretMaterial {
                    username,
                    secret: password,
                    ssh_private_key,
                });
            }

            // 2. API Key item (`/data/api_key/key` + optional `/data/api_key/secret`).
            let api_key = vault
                .field(item_id, "/data/api_key/key", true)
                .ok()
                .and_then(non_empty);
            let api_secret = vault
                .field(item_id, "/data/api_key/secret", true)
                .ok()
                .and_then(non_empty);
            match (api_key, api_secret) {
                (key, Some(secret)) => {
                    return Ok(AgentSecretMaterial {
                        username: key,
                        secret,
                        ssh_private_key,
                    });
                }
                (Some(key), None) => {
                    return Ok(AgentSecretMaterial {
                        username: None,
                        secret: key,
                        ssh_private_key,
                    });
                }
                (None, None) => {}
            }

            // 3. SSH Key item (private key only; HTTP secret stays empty).
            if let Some(ssh_key) = ssh_private_key {
                return Ok(AgentSecretMaterial {
                    username: None,
                    secret: Zeroizing::new(String::new()),
                    ssh_private_key: Some(ssh_key),
                });
            }

            Err(oriel_client::VaultError::NotFound)
        })
    }
}

#[uniffi::export]
impl Vault {
    /// Opens or creates the vault at `path`, which belongs to one account.
    /// Uses `key` up.
    #[uniffi::constructor]
    pub fn open(key: &VaultKey, user_id: String, path: String) -> Result<Self, OrielError> {
        let vault = LocalVault::open(key.take()?, &user_id, path)?;
        Ok(Self {
            inner: Mutex::new(Some(vault)),
            signing_key: Mutex::new(None),
        })
    }

    /// Closes the vault and wipes its keys (including any loaded account signing key).
    pub fn lock(&self) {
        // Also after a panic somewhere else.
        let mut vault = self.inner.lock().unwrap_or_else(|it| it.into_inner());
        *vault = None;
        let mut sk = self.signing_key.lock().unwrap_or_else(|it| it.into_inner());
        *sk = None;
    }

    pub fn is_locked(&self) -> bool {
        self.inner.lock().map_or(true, |it| it.is_none())
    }

    /// Unseal the account's hybrid signing key (`Ed25519 + ML-DSA-65`) from
    /// `/api/v1/account`'s `wrapped_keypair` bytes. Kept strictly in Rust memory
    /// and zeroized on [`Vault::lock`].
    pub fn load_signing_key(
        &self,
        wrapped_keypair: Vec<u8>,
        account_email: String,
    ) -> Result<(), OrielError> {
        let pair = self.run(|it| {
            it.session()
                .open_keypair(&wrapped_keypair, &account_email)
                .map_err(|_| OrielError::Malformed)
        })?;
        let (_, signing) = pair.into_parts();
        let mut slot = locked(&self.signing_key)?;
        *slot = Some(signing);
        Ok(())
    }

    /// Hybrid-sign canonical v2 [`AgentGrant`] CBOR bytes with the account's
    /// signing key. Strictly parses the CBOR first so arbitrary bytes cannot be
    /// signed under `AGENT_GRANT_SIG_CONTEXT`.
    pub fn sign_agent_grant(&self, grant_cbor: Vec<u8>) -> Result<Vec<u8>, OrielError> {
        // Ensure vault is still unlocked.
        if self.is_locked() {
            return Err(OrielError::Locked);
        }
        let parsed =
            AgentGrant::from_canonical_bytes(&grant_cbor).map_err(|_| OrielError::Malformed)?;
        let canonical = parsed
            .canonical_bytes()
            .map_err(|_| OrielError::Malformed)?;
        if canonical != grant_cbor {
            return Err(OrielError::Malformed);
        }
        let slot = locked(&self.signing_key)?;
        let sk = slot.as_ref().ok_or(OrielError::Locked)?;
        let sig = sk
            .sign(AGENT_GRANT_SIG_CONTEXT, &canonical)
            .map_err(|_| OrielError::Malformed)?;
        Ok(sig.to_bytes().to_vec())
    }

    /// Verify a hybrid signature over canonical v2 [`AgentGrant`] CBOR bytes
    /// using the account's loaded verifying key.
    pub fn verify_agent_grant(
        &self,
        grant_cbor: Vec<u8>,
        signature: Vec<u8>,
    ) -> Result<bool, OrielError> {
        if self.is_locked() {
            return Err(OrielError::Locked);
        }
        let parsed =
            AgentGrant::from_canonical_bytes(&grant_cbor).map_err(|_| OrielError::Malformed)?;
        let canonical = parsed
            .canonical_bytes()
            .map_err(|_| OrielError::Malformed)?;
        let sig = HybridSignature::from_bytes(&signature).map_err(|_| OrielError::Malformed)?;
        let slot = locked(&self.signing_key)?;
        let sk = slot.as_ref().ok_or(OrielError::Locked)?;
        Ok(sk
            .verifying_key()
            .verify(AGENT_GRANT_SIG_CONTEXT, &canonical, &sig)
            .is_ok())
    }

    /// The key of the vault. Wrap it with a key of the hardware at once, and
    /// wipe it.
    pub fn export_key(&self, now_unix: u64, expires_at_unix: u64) -> Result<Vec<u8>, OrielError> {
        self.run(|it| {
            it.session()
                .export_blob(it.user_id(), now_unix, expires_at_unix, 0)
                .map_err(|_| OrielError::Malformed)
        })
    }

    /// Every item, also those in the trash.
    pub fn list(&self, now_ms: i64) -> Result<ItemList, OrielError> {
        let list = self.run(|it| it.list(now_ms))?;
        Ok(ItemList {
            items: list.items.into_iter().map(ListedItem::from).collect(),
            failed: list.failed,
        })
    }

    pub fn folders(&self) -> Result<Vec<Folder>, OrielError> {
        let folders = self.run(|it| it.folders())?;
        let folders = folders.into_iter().map(|it| Folder {
            id: it.id,
            name: it.name,
        });
        Ok(folders.collect())
    }

    pub fn detail(&self, id: String) -> Result<ItemDetail, OrielError> {
        self.run(|it| it.detail(&id)).map(ItemDetail::from)
    }

    /// One value by its path in [`ItemDetail`], or `username`, `password`,
    /// `totp` or `notes`. Wipe it after use.
    pub fn field(
        &self,
        id: String,
        path: String,
        is_confirmed: bool,
    ) -> Result<Vec<u8>, OrielError> {
        self.run(|it| it.field(&id, &path, is_confirmed))
            .map(String::into_bytes)
    }

    pub fn totp(
        &self,
        id: String,
        now_unix: u64,
        is_confirmed: bool,
    ) -> Result<TotpCode, OrielError> {
        self.run(|it| it.totp(&id, now_unix, is_confirmed))
            .map(TotpCode::from)
    }

    /// The JSON of an item for [`Vault::update`]. Keep what you do not know.
    pub fn draft(&self, id: String, is_confirmed: bool) -> Result<Vec<u8>, OrielError> {
        self.run(|it| it.draft(&id, is_confirmed))
            .map(String::into_bytes)
    }

    /// Items that belong to an address, `androidapp://` included, best first.
    pub fn matches(&self, address: String) -> Result<Vec<SiteMatch>, OrielError> {
        let found = self.run(|it| it.matches(&address))?;
        let found = found.into_iter().map(|it| SiteMatch {
            item: it.item.into(),
            is_exact_host: it.is_exact_host,
            is_downgrade: it.is_downgrade,
        });
        Ok(found.collect())
    }

    /// Stores a new item and returns its ID. The next sync sends it.
    pub fn create(&self, json: Vec<u8>, now_ms: i64) -> Result<String, OrielError> {
        let json = Zeroizing::new(json);
        let json = text(&json)?;
        self.run(|it| it.create(json, now_ms))
    }

    /// Reads the export of another password manager, and stores nothing yet.
    /// `password` is the one that the file was exported with.
    pub fn read_import(
        &self,
        file: Vec<u8>,
        password: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<Import, OrielError> {
        let (file, password) = (Zeroizing::new(file), password.map(Zeroizing::new));
        let file = std::str::from_utf8(&file).map_err(|_| OrielError::UnknownFile)?;
        let password = password.as_ref().map(|it| text(it)).transpose()?;
        self.run(|it| it.read_import(file, password, now_ms))
            .map(Import)
    }

    /// Stores all of it, or nothing. The next sync sends it.
    pub fn import(&self, import: &Import, now_ms: i64) -> Result<u32, OrielError> {
        self.run(|it| it.import(&import.0, now_ms))
            .map(|it| u32::try_from(it).unwrap_or(u32::MAX))
    }

    /// Stores an edited [`Vault::draft`]. `revision` is that of the item when
    /// the user began.
    pub fn update(
        &self,
        id: String,
        revision: u64,
        json: Vec<u8>,
        is_confirmed: bool,
        now_ms: i64,
    ) -> Result<(), OrielError> {
        let json = Zeroizing::new(json);
        let json = text(&json)?;
        self.run(|it| it.update(&id, revision, json, is_confirmed, now_ms))
    }

    pub fn trash(&self, id: String, now_ms: i64) -> Result<(), OrielError> {
        self.run(|it| it.trash(&id, now_ms))
    }

    pub fn restore(&self, id: String, now_ms: i64) -> Result<(), OrielError> {
        self.run(|it| it.restore(&id, now_ms))
    }

    /// Sorts many items at once, or none if it fails. Returns how many it has
    /// changed.
    pub fn arrange(
        &self,
        ids: Vec<String>,
        change: Arrange,
        now_ms: i64,
    ) -> Result<u32, OrielError> {
        self.run(|it| it.arrange(&ids, &change.into(), now_ms))
            .map(count)
    }

    /// Returns how many there were.
    pub fn trash_all(&self, ids: Vec<String>, now_ms: i64) -> Result<u32, OrielError> {
        self.run(|it| it.trash_all(&ids, now_ms)).map(count)
    }

    /// Returns the ID of the folder. One that is called so already is used.
    pub fn create_folder(&self, name: String, now_ms: i64) -> Result<String, OrielError> {
        self.run(|it| it.create_folder(&name, now_ms))
    }

    /// If another folder is called so already, everything moves there. Returns
    /// the ID of the folder that has the name now.
    pub fn rename_folder(
        &self,
        id: String,
        name: String,
        now_ms: i64,
    ) -> Result<String, OrielError> {
        self.run(|it| it.rename_folder(&id, &name, now_ms))
    }

    /// The items in it stay, without a folder.
    pub fn delete_folder(&self, id: String, now_ms: i64) -> Result<(), OrielError> {
        self.run(|it| it.delete_folder(&id, now_ms))
    }

    /// If there is a tag with that name already, the two become one. Returns
    /// the name that it has now.
    pub fn rename_tag(&self, tag: String, name: String, now_ms: i64) -> Result<String, OrielError> {
        self.run(|it| it.rename_tag(&tag, &name, now_ms))
    }

    /// Takes a tag from every item. Returns how many had it.
    pub fn delete_tag(&self, tag: String, now_ms: i64) -> Result<u32, OrielError> {
        self.run(|it| it.delete_tag(&tag, now_ms)).map(count)
    }

    /// `allowed` are the credentials that the site accepts, or empty for any
    /// that can be found without naming it.
    pub fn passkeys(
        &self,
        rp_id: String,
        allowed: Vec<String>,
    ) -> Result<Vec<ListedPasskey>, OrielError> {
        let found = self.run(|it| it.passkeys(&rp_id, &allowed))?;
        let found = found.into_iter().map(|it| ListedPasskey {
            item_id: it.item_id,
            item_name: it.item_name,
            credential_id: it.credential_id,
            user_name: it.user_name,
            user_display_name: it.user_display_name,
        });
        Ok(found.collect())
    }

    /// Makes a passkey in a login, or in a new one. It is stored before this
    /// returns the answer for the site.
    pub fn create_passkey(
        &self,
        item_id: Option<String>,
        origin: String,
        request_json: String,
        now_ms: i64,
    ) -> Result<String, OrielError> {
        self.run(|it| it.create_passkey(item_id.as_deref(), &origin, &request_json, now_ms))
    }

    pub fn use_passkey(
        &self,
        item_id: String,
        credential_id: String,
        request_json: String,
    ) -> Result<String, OrielError> {
        self.run(|it| it.use_passkey(&item_id, &credential_id, &request_json))
    }

    /// How many changes the server does not have yet.
    pub fn pending_count(&self) -> Result<u64, OrielError> {
        self.run(|it| it.pending_count()).map(|it| it as u64)
    }

    /// Verifies the log of refused changes. Returns the number of its entries.
    pub fn verify_audit_chain(&self) -> Result<u64, OrielError> {
        self.run(|it| it.verify_audit_chain()).map(|it| it as u64)
    }
}

/// One sync of a vault. Send what [`Sync::next`] gives, and give the answer to
/// [`Sync::respond`], until there is nothing more to send.
#[derive(uniffi::Object)]
pub struct Sync(Mutex<oriel_client::Sync>);

#[uniffi::export]
impl Sync {
    #[uniffi::constructor]
    #[must_use]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Mutex::new(oriel_client::Sync::new()))
    }

    pub fn next(&self, vault: &Vault) -> Result<Option<ApiRequest>, OrielError> {
        let mut sync = locked(&self.0)?;
        let request = vault.run(|it| sync.next(it))?;
        Ok(request.map(ApiRequest::from))
    }

    /// `status` is 0 if there was no answer.
    pub fn respond(
        &self,
        vault: &Vault,
        status: u16,
        body: String,
        now_ms: i64,
    ) -> Result<(), OrielError> {
        let mut sync = locked(&self.0)?;
        vault.run(|it| sync.respond(it, status, &body, now_ms))
    }

    /// Whether this sync has changed anything on this device.
    pub fn has_news(&self) -> bool {
        self.0.lock().is_ok_and(|it| it.has_news())
    }
}
