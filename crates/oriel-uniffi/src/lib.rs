//! Kotlin and Swift bindings (`oriel-core-android` and `OrielCore.xcframework`)
//! of [`oriel_client`].
//!
//! Keys stay behind the objects in here. Secrets cross as bytes, which the
//! caller can wipe, and not as strings. Everything blocks, and deriving a key
//! from a password takes long, so never call this from the main thread.

mod agents;
mod auth;
mod vault;

use std::sync::{Mutex, MutexGuard};

use oriel_client::{AuthError, FileError, ServerUrlError, SyncError, VaultError};
use oriel_crypto::{KdfParams, MasterPassword, derive_password_wrapping_key};
use oriel_domain::{
    generator::{PassphraseOptions, PasswordOptions, generate_passphrase, generate_password},
    strength::estimate_strength,
    totp,
    uri::registrable_domain as domain_registrable_domain,
};

pub use agents::*;
pub use auth::*;
pub use vault::*;

uniffi::setup_scaffolding!("oriel_core");

/// Never contains anything from a vault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum OrielError {
    #[error("the vault is locked")]
    Locked,
    /// Also for an unknown account or a false server, which look the same.
    #[error("wrong email or password")]
    WrongPassword,
    #[error("wrong code")]
    WrongCode,
    #[error("password too easy to guess")]
    WeakPassword,
    #[error("the account exists already")]
    AccountExists,
    #[error("the server takes no new accounts")]
    RegistrationClosed,
    #[error("too many attempts")]
    TooManyAttempts,
    /// 0 without an answer.
    #[error("the server answered with {status}")]
    Server { status: u16 },
    #[error("not the address of a server")]
    InvalidServer,
    #[error("the server needs https")]
    InsecureServer,
    #[error("no such item")]
    NotFound,
    /// The user has to confirm who they are first.
    #[error("confirmation needed")]
    ConfirmationNeeded,
    #[error("invalid input")]
    Malformed,
    #[error("no such passkey or site")]
    Passkey,
    #[error("the vault on this device cannot be read or written")]
    Storage,
    /// This step does not belong here.
    #[error("invalid or used state")]
    Used,
    /// The file was exported with a password.
    #[error("the file needs its password")]
    FilePasswordNeeded,
    #[error("wrong password of the file")]
    WrongFilePassword,
    /// Only the account that made the file can open it.
    #[error("the file belongs to another account")]
    FileOfOtherAccount,
    #[error("not an export that this version knows")]
    UnknownFile,
}

impl From<FileError> for OrielError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::PasswordNeeded => Self::FilePasswordNeeded,
            FileError::WrongPassword => Self::WrongFilePassword,
            FileError::OtherAccount => Self::FileOfOtherAccount,
            FileError::Unknown => Self::UnknownFile,
            FileError::Vault(error) => error.into(),
        }
    }
}

impl From<AuthError> for OrielError {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::WrongPassword => Self::WrongPassword,
            AuthError::WrongCode => Self::WrongCode,
            AuthError::WeakPassword => Self::WeakPassword,
            AuthError::AccountExists => Self::AccountExists,
            AuthError::RegistrationClosed => Self::RegistrationClosed,
            AuthError::TooManyAttempts => Self::TooManyAttempts,
            AuthError::Server(status) => Self::Server { status },
            AuthError::Used => Self::Used,
            AuthError::Vault => Self::Storage,
        }
    }
}
impl From<VaultError> for OrielError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::NotFound => Self::NotFound,
            VaultError::ConfirmationNeeded => Self::ConfirmationNeeded,
            VaultError::Malformed => Self::Malformed,
            VaultError::Passkey => Self::Passkey,
            VaultError::Storage => Self::Storage,
        }
    }
}
impl From<SyncError> for OrielError {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::Server(status) => Self::Server { status },
            SyncError::Vault(error) => error.into(),
        }
    }
}
impl From<ServerUrlError> for OrielError {
    fn from(error: ServerUrlError) -> Self {
        match error {
            ServerUrlError::Invalid => Self::InvalidServer,
            ServerUrlError::Insecure => Self::InsecureServer,
        }
    }
}

/// Another thread panicked while it held this. Nothing in it can be trusted.
fn locked<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, OrielError> {
    mutex.lock().map_err(|_| OrielError::Locked)
}

fn text(bytes: &[u8]) -> Result<&str, OrielError> {
    std::str::from_utf8(bytes).map_err(|_| OrielError::Malformed)
}

/// A request to send. Refuse redirects, and add the access token if the user is
/// signed in.
#[derive(uniffi::Record)]
pub struct ApiRequest {
    pub method: String,
    /// Begins with `/api/v1/`.
    pub path: String,
    /// JSON
    pub body: Option<String>,
}
impl From<oriel_client::ApiRequest> for ApiRequest {
    fn from(it: oriel_client::ApiRequest) -> Self {
        Self {
            method: it.method.to_owned(),
            path: it.path,
            body: it.body,
        }
    }
}

/// The origin of the server that the user typed.
#[uniffi::export]
pub fn parse_server_url(text: String) -> Result<String, OrielError> {
    Ok(oriel_client::parse_server_url(&text)?)
}

/// A random UUID.
#[uniffi::export]
pub fn new_uuid() -> Result<String, OrielError> {
    Ok(oriel_client::new_uuid()?)
}

#[uniffi::export]
pub fn registrable_domain(host: String) -> Option<String> {
    domain_registrable_domain(&host)
}

/// A one-time code and how long it is valid.
#[derive(uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub period_secs: u64,
    pub remaining_secs: u64,
}
impl From<totp::TotpCode> for TotpCode {
    fn from(it: totp::TotpCode) -> Self {
        Self {
            code: it.code.expose().to_owned(),
            period_secs: it.period,
            remaining_secs: it.remaining_secs,
        }
    }
}

/// The code of a seed or an `otpauth://` address.
#[uniffi::export]
pub fn totp_now(input: String, unix_secs: u64) -> Result<TotpCode, OrielError> {
    totp::totp_now(&input, unix_secs)
        .map(TotpCode::from)
        .map_err(|_| OrielError::Malformed)
}

#[uniffi::export]
pub fn generate_random_password(length: u32) -> Result<String, OrielError> {
    let options = PasswordOptions {
        length: length as usize,
        ..PasswordOptions::default()
    };
    generate_password(&options)
        .map(|it| it.expose().to_owned())
        .map_err(|_| OrielError::Malformed)
}

#[uniffi::export]
pub fn generate_diceware_passphrase(words: u32) -> Result<String, OrielError> {
    let options = PassphraseOptions {
        words: words as usize,
        ..PassphraseOptions::default()
    };
    generate_passphrase(&options)
        .map(|it| it.expose().to_owned())
        .map_err(|_| OrielError::Malformed)
}

/// 0 to 4.
#[uniffi::export]
pub fn password_strength_score(password: String, user_inputs: Vec<String>) -> u8 {
    let inputs: Vec<&str> = user_inputs.iter().map(String::as_str).collect();
    estimate_strength(&password, &inputs).score.as_u8()
}

/// Makes a PIN slow to guess. `salt` is 32 random bytes. Too weak alone: put the
/// result through a key of the hardware before it protects anything.
#[uniffi::export]
pub fn stretch_pin(pin: Vec<u8>, salt: Vec<u8>) -> Result<Vec<u8>, OrielError> {
    let pin = zeroize::Zeroizing::new(pin);
    let pin = MasterPassword::new(text(&pin)?).map_err(|_| OrielError::Malformed)?;
    let salt = salt.try_into().map_err(|_| OrielError::Malformed)?;
    derive_password_wrapping_key(&pin, &salt, KdfParams::DEFAULT)
        .map(|it| it.expose().to_vec())
        .map_err(|_| OrielError::Malformed)
}

/// Whether a master password is hard enough to guess for this account.
#[uniffi::export]
pub fn is_strong_master_password(password: Vec<u8>, email: String) -> bool {
    let password = zeroize::Zeroizing::new(password);
    text(&password).is_ok_and(|it| oriel_client::is_strong(it, &email))
}
