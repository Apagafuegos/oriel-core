use std::sync::{Arc, Mutex};

use oriel_client::{SecondFactor, Session, SignInStep as Step};
use zeroize::Zeroizing;

use crate::{ApiRequest, OrielError, locked, text};

/// How the server lists this device.
#[derive(uniffi::Record)]
pub struct Device {
    /// UUID. Keep it, but take a new one for another account.
    pub id: String,
    pub name: String,
    pub platform: String,
}

#[derive(uniffi::Record)]
pub struct Tokens {
    pub access_token: String,
    /// Works once. Store the next one before you use its access token.
    pub refresh_token: String,
    pub expires_in_secs: u64,
}
impl From<oriel_client::Tokens> for Tokens {
    fn from(it: oriel_client::Tokens) -> Self {
        Self {
            access_token: it.access_token,
            refresh_token: it.refresh_token,
            expires_in_secs: it.expires_in_secs,
        }
    }
}

#[uniffi::export]
pub fn refresh_request(refresh_token: String) -> ApiRequest {
    oriel_client::Tokens::refresh_request(&refresh_token).into()
}

/// `None` if the answer has no tokens.
#[uniffi::export]
pub fn tokens_from_answer(status: u16, body: String) -> Option<Tokens> {
    oriel_client::Tokens::from_answer(status, &body).map(Tokens::from)
}

/// Whether the answer to a refresh says that this device was signed out.
#[uniffi::export]
pub fn is_device_revoked(body: String) -> bool {
    oriel_client::Tokens::is_revoked(&body)
}

/// The key of a vault, before [`crate::Vault`] takes it.
#[derive(uniffi::Object)]
pub struct VaultKey(Mutex<Option<Session>>);

impl VaultKey {
    fn new(session: Session) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Some(session))))
    }
    pub(crate) fn take(&self) -> Result<Session, OrielError> {
        locked(&self.0)?.take().ok_or(OrielError::Used)
    }
}

#[uniffi::export]
impl VaultKey {
    /// From the record of [`SignedIn`] and the master password. Slow.
    #[uniffi::constructor]
    pub fn from_password(
        email: String,
        device_id: String,
        password: Vec<u8>,
        unlock_record: Vec<u8>,
    ) -> Result<Arc<Self>, OrielError> {
        let password = Zeroizing::new(password);
        Session::unlock_with_password(&email, &device_id, text(&password)?, &unlock_record)
            .map(Self::new)
            .map_err(|_| OrielError::WrongPassword)
    }

    /// From [`crate::Vault::export_key`], after the platform has unwrapped it.
    #[uniffi::constructor]
    pub fn from_exported(
        user_id: String,
        exported: Vec<u8>,
        now_unix: u64,
    ) -> Result<Arc<Self>, OrielError> {
        let exported = Zeroizing::new(exported);
        Session::unlock_with_blob(&user_id, &exported, now_unix)
            .map(Self::new)
            .map_err(|_| OrielError::Locked)
    }
}

/// An account on this device.
#[derive(uniffi::Record)]
pub struct SignedIn {
    pub key: Arc<VaultKey>,
    pub user_id: String,
    /// As the server spells it.
    pub email: String,
    pub tokens: Tokens,
    /// Opens the vault with the password, without the server. Safe to store.
    pub unlock_record: Vec<u8>,
}

#[derive(uniffi::Enum)]
pub enum SignInStep {
    Send {
        request: ApiRequest,
    },
    /// Go on with [`SignIn::totp`] or [`SignIn::recovery_code`].
    SecondFactor,
    Done {
        account: SignedIn,
    },
}

/// Signs in: send [`SignIn::first_request`], and give every answer to
/// [`SignIn::respond`].
#[derive(uniffi::Object)]
pub struct SignIn {
    flow: Mutex<oriel_client::SignIn>,
    first: Mutex<Option<ApiRequest>>,
}

#[uniffi::export]
impl SignIn {
    #[uniffi::constructor]
    pub fn new(email: String, password: Vec<u8>, device: Device) -> Result<Self, OrielError> {
        let password = Zeroizing::new(password);
        let device = oriel_client::Device {
            id: device.id,
            name: device.name,
            platform: device.platform,
        };
        let (flow, first) = oriel_client::SignIn::new(&email, text(&password)?, device)?;
        Ok(Self {
            flow: Mutex::new(flow),
            first: Mutex::new(Some(first.into())),
        })
    }

    pub fn first_request(&self) -> Result<ApiRequest, OrielError> {
        locked(&self.first)?.take().ok_or(OrielError::Used)
    }

    /// `status` is 0 if there was no answer. After a wrong code, another one
    /// can be tried. Any other error ends this.
    pub fn respond(&self, status: u16, body: String) -> Result<SignInStep, OrielError> {
        Ok(match locked(&self.flow)?.respond(status, &body)? {
            Step::Send(request) => SignInStep::Send {
                request: request.into(),
            },
            Step::SecondFactor => SignInStep::SecondFactor,
            Step::Done(it) => SignInStep::Done {
                account: SignedIn {
                    key: VaultKey::new(it.session),
                    user_id: it.user_id,
                    email: it.email,
                    tokens: it.tokens.into(),
                    unlock_record: it.unlock_record,
                },
            },
        })
    }

    pub fn totp(&self, code: String) -> Result<ApiRequest, OrielError> {
        let flow = locked(&self.flow)?;
        Ok(flow.second_factor(&SecondFactor::Totp, &code)?.into())
    }

    pub fn recovery_code(&self, code: String) -> Result<ApiRequest, OrielError> {
        let flow = locked(&self.flow)?;
        Ok(flow
            .second_factor(&SecondFactor::RecoveryCode, &code)?
            .into())
    }
}

/// Creates an account, like [`SignIn`]. Sign in afterwards.
#[derive(uniffi::Object)]
pub struct Register {
    flow: Mutex<oriel_client::Register>,
    first: Mutex<Option<ApiRequest>>,
}

#[uniffi::export]
impl Register {
    #[uniffi::constructor]
    pub fn new(email: String, password: Vec<u8>) -> Result<Self, OrielError> {
        let password = Zeroizing::new(password);
        let (flow, first) = oriel_client::Register::new(&email, text(&password)?)?;
        Ok(Self {
            flow: Mutex::new(flow),
            first: Mutex::new(Some(first.into())),
        })
    }

    pub fn first_request(&self) -> Result<ApiRequest, OrielError> {
        locked(&self.first)?.take().ok_or(OrielError::Used)
    }

    /// `None` when the account exists.
    pub fn respond(&self, status: u16, body: String) -> Result<Option<ApiRequest>, OrielError> {
        let next = locked(&self.flow)?.respond(status, &body)?;
        Ok(next.map(ApiRequest::from))
    }
}
