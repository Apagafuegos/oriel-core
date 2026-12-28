//! What every Oriel client does with a vault, whatever its platform: the open
//! session, signing in, the vault on this device and its sync.
//!
//! Nothing in here uses the network. Signing in and syncing hand out requests
//! and take the answers, and the platform only carries them.

mod auth;
#[cfg(feature = "store")]
mod detail;
#[cfg(feature = "store")]
mod import;
mod items;
#[cfg(feature = "store")]
mod organize;
mod passkeys;
mod request;
mod server_url;
mod session;
#[cfg(feature = "store")]
mod sync;
#[cfg(feature = "store")]
mod vault;

pub use auth::{
    AuthError, Device, Register, SecondFactor, SignIn, SignInStep, SignedIn, Tokens, is_strong,
    normalize_email,
};
#[cfg(feature = "store")]
pub use detail::{DetailField, FieldKind, ItemDetail};
#[cfg(feature = "store")]
pub use import::{FileError, Import};
pub use items::RecordRef;
#[cfg(feature = "store")]
pub use organize::Arrange;
pub use passkeys::{CreatedPasskey, PasskeyHome, webauthn_validate_rp_id};
pub use request::ApiRequest;
pub use server_url::{ServerUrlError, parse_server_url};
pub use session::{Session, SessionError};
#[cfg(feature = "store")]
pub use sync::{Sync, SyncError};
#[cfg(feature = "store")]
pub use vault::{
    ItemList, ListedItem, ListedPasskey, LocalVault, NamedFolder, SiteMatch, VaultError, new_uuid,
};
