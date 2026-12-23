//! Registration and login with the server. Every state is used once, also when
//! the step fails.

use oriel_crypto::{
    AccountWrap, ClientLoginAwaitingConfirm, ClientLoginStarted, ClientRegistrationStarted,
    ED25519_PUBLIC_KEY_LEN, HybridLoginConfirmed, HybridLoginResponse, HybridRegistrationResponse,
    MasterPassword, OpaqueExportKey, UserHybridKeypair, UserKey,
};

use super::handles::Handles;
use super::{insert_user_key, kdf_params, lock, master_password, with_session};

struct Registration {
    state: ClientRegistrationStarted,
    password: MasterPassword,
    account_id: String,
}
struct Login {
    state: ClientLoginStarted,
    password: MasterPassword,
    account_id: String,
}
struct Unconfirmed {
    state: ClientLoginAwaitingConfirm,
    account_id: String,
}
/// The server has proved itself, but its account wrap may arrive only after a
/// second factor.
struct Confirmed {
    export_key: OpaqueExportKey,
    account_id: String,
}

thread_local! {
    static REGISTRATIONS: Handles<Registration> = Handles::new();
    static LOGINS: Handles<Login> = Handles::new();
    static UNCONFIRMED: Handles<Unconfirmed> = Handles::new();
    static CONFIRMED: Handles<Confirmed> = Handles::new();
}

const USED: &str = "invalid or used state";
const MALFORMED: &str = "malformed server message";
/// The same text for a wrong password and a false server, which look the same.
const REFUSED: &str = "authentication failed";

/// Everything that a new account sends to the server, and its first session.
pub struct Registered {
    pub session: u32,
    pub message: Vec<u8>,
    pub account_wrap: Vec<u8>,
    pub public_xwing: Vec<u8>,
    pub public_ed25519: Vec<u8>,
    pub public_mldsa65: Vec<u8>,
    /// Private halves of the public keys, sealed with the vault key.
    pub wrapped_keypair: Vec<u8>,
}

/// Returns `(state, message for the server)`.
pub fn opaque_register_start(
    account_id: &str,
    password: &str,
    kdf_params_bytes: &[u8],
) -> Result<(u32, Vec<u8>), String> {
    let password = master_password(password)?;
    let params = kdf_params(kdf_params_bytes)?;
    let (state, message) = ClientRegistrationStarted::start(account_id, &password, params)
        .map_err(|_| "registration failed".to_owned())?;
    let account_id = account_id.to_owned();
    let handle = REGISTRATIONS.with(|states| {
        states.insert(Registration {
            state,
            password,
            account_id,
        })
    });
    Ok((handle, message.to_bytes()))
}

/// Creates the vault key and the key pair of the account. The caller locks the
/// session if the server refuses the account.
pub fn opaque_register_finish(state: u32, response: &[u8]) -> Result<Registered, String> {
    let failed = || "registration failed".to_owned();
    let Registration {
        state,
        password,
        account_id,
    } = REGISTRATIONS
        .with(|states| states.take(state))
        .ok_or_else(|| USED.to_owned())?;
    let response =
        HybridRegistrationResponse::from_bytes(response).map_err(|_| MALFORMED.to_owned())?;
    let (message, export_key) = state
        .finish(&password, &response)
        .map_err(|_| failed())?
        .into_parts();

    let user_key = UserKey::random().map_err(|_| failed())?;
    let account_wrap = AccountWrap::seal(&export_key, &account_id, &user_key)
        .map_err(|_| failed())?
        .to_bytes();
    let pair = UserHybridKeypair::generate().map_err(|_| failed())?;
    let session = insert_user_key(user_key)?;
    let wrapped = with_session(session, |it| {
        pair.seal(it.subkeys.hybrid_keypair_wrap_key(), &account_id)
            .map_err(|_| failed())
    });
    let Ok(wrapped) = wrapped else {
        lock(session);
        return Err(failed());
    };

    // `suite (1 B) || Ed25519 || ML-DSA-65`. The server stores the parts.
    let verifying = pair.signing().verifying_key().to_bytes();
    let (public_ed25519, public_mldsa65) = verifying[1..].split_at(ED25519_PUBLIC_KEY_LEN);
    Ok(Registered {
        session,
        message: message.to_bytes().expose().to_vec(),
        account_wrap,
        public_xwing: pair.kem().public_key().to_bytes(),
        public_ed25519: public_ed25519.to_vec(),
        public_mldsa65: public_mldsa65.to_vec(),
        wrapped_keypair: wrapped.to_bytes(),
    })
}

/// What an account sends to the server to get another password.
pub struct PasswordChange {
    pub message: Vec<u8>,
    pub account_wrap: Vec<u8>,
}

/// Finishes [`opaque_register_start`] for an account that exists: the open
/// session keeps its vault key, which only gets another wrap. So everything
/// that is encrypted stays as it is.
pub fn opaque_password_change_finish(
    state: u32,
    response: &[u8],
    session: u32,
) -> Result<PasswordChange, String> {
    let failed = || "password change failed".to_owned();
    let Registration {
        state,
        password,
        account_id,
    } = REGISTRATIONS
        .with(|states| states.take(state))
        .ok_or_else(|| USED.to_owned())?;
    let response =
        HybridRegistrationResponse::from_bytes(response).map_err(|_| MALFORMED.to_owned())?;
    let (message, export_key) = state
        .finish(&password, &response)
        .map_err(|_| failed())?
        .into_parts();
    let account_wrap = with_session(session, |it| {
        AccountWrap::seal(&export_key, &account_id, &it.user_key).map_err(|_| failed())
    })?;
    Ok(PasswordChange {
        message: message.to_bytes().expose().to_vec(),
        account_wrap: account_wrap.to_bytes(),
    })
}

/// Returns `(state, message for the server)`.
pub fn opaque_login_start(
    account_id: &str,
    password: &str,
    kdf_params_bytes: &[u8],
) -> Result<(u32, Vec<u8>), String> {
    let password = master_password(password)?;
    let params = kdf_params(kdf_params_bytes)?;
    let (state, message) = ClientLoginStarted::start(account_id, &password, params)
        .map_err(|_| "login failed".to_owned())?;
    let account_id = account_id.to_owned();
    let handle = LOGINS.with(|states| {
        states.insert(Login {
            state,
            password,
            account_id,
        })
    });
    Ok((handle, message.to_bytes()))
}

/// Returns `(next state, message for the server)`.
pub fn opaque_login_finish(state: u32, response: &[u8]) -> Result<(u32, Vec<u8>), String> {
    let Login {
        state,
        password,
        account_id,
    } = LOGINS
        .with(|states| states.take(state))
        .ok_or_else(|| USED.to_owned())?;
    let response = HybridLoginResponse::from_bytes(response).map_err(|_| MALFORMED.to_owned())?;
    let (state, message) = state
        .finish(&password, &response)
        .map_err(|_| REFUSED.to_owned())?;
    let next = UNCONFIRMED.with(|states| states.insert(Unconfirmed { state, account_id }));
    Ok((next, message.to_bytes()))
}

/// Checks that the server knows the account too. Returns a login that
/// [`unlock_with_account_wrap`] turns into a session.
pub fn opaque_login_confirm(state: u32, confirmation: &[u8]) -> Result<u32, String> {
    let Unconfirmed { state, account_id } = UNCONFIRMED
        .with(|states| states.take(state))
        .ok_or_else(|| USED.to_owned())?;
    let confirmation =
        HybridLoginConfirmed::from_bytes(confirmation).map_err(|_| MALFORMED.to_owned())?;
    let (_, export_key) = state
        .confirm(&confirmation)
        .map_err(|_| REFUSED.to_owned())?
        .into_parts();
    Ok(CONFIRMED.with(|logins| {
        logins.insert(Confirmed {
            export_key,
            account_id,
        })
    }))
}

/// Opens the vault key that the server keeps for the account.
pub fn unlock_with_account_wrap(login: u32, account_wrap: &[u8]) -> Result<u32, String> {
    let Confirmed {
        export_key,
        account_id,
    } = CONFIRMED
        .with(|logins| logins.take(login))
        .ok_or_else(|| USED.to_owned())?;
    let user_key = AccountWrap::from_bytes(account_wrap)
        .and_then(|wrap| wrap.open(&export_key, &account_id))
        .map_err(|_| "unlock failed".to_owned())?;
    insert_user_key(user_key)
}

/// Wipes a registration or login at any step. Returns whether there was one.
pub fn opaque_cancel(handle: u32) -> bool {
    REGISTRATIONS.with(|it| it.take(handle)).is_some()
        || LOGINS.with(|it| it.take(handle)).is_some()
        || UNCONFIRMED.with(|it| it.take(handle)).is_some()
        || CONFIRMED.with(|it| it.take(handle)).is_some()
}
