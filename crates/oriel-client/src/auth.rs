//! Creating an account and signing in. The server never gets the password:
//! OPAQUE proves that both sides know their half.
//!
//! Each step gives a request and takes its answer. A failed step ends the flow,
//! except for the second factor, which can be tried again.

use oriel_crypto::{
    ClientLoginAwaitingConfirm, ClientLoginStarted, ClientRegistrationStarted,
    ED25519_PUBLIC_KEY_LEN, HybridLoginConfirmed, HybridLoginResponse, HybridRegistrationResponse,
    KdfParams, MasterPassword, OpaqueExportKey, UserHybridKeypair, UserKey,
};
use oriel_domain::strength::estimate_strength;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::request::{self, ApiRequest, encode, parse};
use crate::session::{kdf_params, master_password};
use crate::{Session, SessionError};

/// Of 0 to 4. From here on, guessing takes long even with the data of the
/// server.
const MIN_STRENGTH: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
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
    #[error("the server answered with {0}")]
    Server(u16),
    /// This step does not belong here.
    #[error("invalid or used state")]
    Used,
    #[error("the vault cannot be opened")]
    Vault,
}

impl From<SessionError> for AuthError {
    fn from(_: SessionError) -> Self {
        Self::Vault
    }
}

/// Why the server refused something.
fn refused(status: u16, body: &str) -> AuthError {
    match request::details(body)["reason"].as_str() {
        Some("account_already_exists") => AuthError::AccountExists,
        Some("registration_closed") => AuthError::RegistrationClosed,
        Some("wrong_code") => AuthError::WrongCode,
        _ if status == 401 => AuthError::WrongPassword,
        _ if status == 429 => AuthError::TooManyAttempts,
        _ => AuthError::Server(status),
    }
}

/// Has to give the same result as the server, which only changes ASCII letters.
#[must_use]
pub fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// Whether a master password is hard enough to guess for this account.
#[must_use]
pub fn is_strong(password: &str, email: &str) -> bool {
    let email = normalize_email(email);
    // What an attacker would try first.
    let guesses: Vec<&str> = std::iter::once(email.as_str())
        .chain(email.split(['@', '.', '+', '_', '-']))
        .filter(|it| !it.is_empty())
        .collect();
    estimate_strength(password, &guesses).score.as_u8() >= MIN_STRENGTH
}

/// How the server lists this device.
#[derive(Debug, Clone)]
pub struct Device {
    /// UUID. The server refuses one that belongs to another account.
    pub id: String,
    pub name: String,
    pub platform: String,
}

#[derive(Clone, Deserialize)]
pub struct Tokens {
    pub access_token: String,
    /// Works once.
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

impl Tokens {
    #[must_use]
    pub fn refresh_request(refresh_token: &str) -> ApiRequest {
        ApiRequest::post(
            "auth/token/refresh",
            &json!({ "refresh_token": refresh_token }),
        )
    }

    /// `None` if the answer is none.
    #[must_use]
    pub fn from_answer(status: u16, body: &str) -> Option<Self> {
        parse(status, body)
    }

    /// Whether an answer says that this device was signed out.
    #[must_use]
    pub fn is_revoked(body: &str) -> bool {
        request::details(body)["reason"] == "device_revoked"
    }
}

/// An account on this device, and its open vault.
pub struct SignedIn {
    pub session: Session,
    pub user_id: String,
    pub email: String,
    pub tokens: Tokens,
    /// Opens the vault together with the password, without the server.
    pub unlock_record: Vec<u8>,
}

pub enum SignInStep {
    Send(ApiRequest),
    /// Go on with [`SignIn::second_factor`].
    SecondFactor,
    Done(Box<SignedIn>),
}

pub enum SecondFactor {
    Totp,
    RecoveryCode,
}

#[derive(Deserialize)]
struct KdfAnswer {
    #[serde(with = "request::base64")]
    kdf_params: Vec<u8>,
}
#[derive(Deserialize)]
struct StartAnswer {
    login_id: String,
    #[serde(with = "request::base64")]
    message: Vec<u8>,
}
#[derive(Deserialize)]
struct MessageAnswer {
    #[serde(with = "request::base64")]
    message: Vec<u8>,
}
#[derive(Deserialize)]
struct Accepted {
    user_id: String,
    device_id: String,
    #[serde(with = "request::base64")]
    account_wrap: Vec<u8>,
    #[serde(flatten)]
    tokens: Tokens,
}
#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum FinishAnswer {
    Authenticated {
        #[serde(with = "request::base64")]
        confirmed_message: Vec<u8>,
        #[serde(flatten)]
        accepted: Accepted,
    },
    MfaRequired {
        #[serde(with = "request::base64")]
        confirmed_message: Vec<u8>,
        mfa_challenge_token: String,
    },
}

enum SignInState {
    KdfParams,
    Started(Box<ClientLoginStarted>, Vec<u8>),
    Unconfirmed(Box<ClientLoginAwaitingConfirm>, Vec<u8>),
    SecondFactor {
        export_key: OpaqueExportKey,
        kdf: Vec<u8>,
        challenge: String,
    },
    Over,
}

pub struct SignIn {
    email: String,
    password: Zeroizing<String>,
    device: Device,
    state: SignInState,
}

impl SignIn {
    /// Returns the first request too.
    pub fn new(
        email: &str,
        password: &str,
        device: Device,
    ) -> Result<(Self, ApiRequest), AuthError> {
        // Such a password belongs to no account.
        master_password(password).map_err(|_| AuthError::WrongPassword)?;
        let email = normalize_email(email);
        let request = ApiRequest::post("auth/kdf-params", &json!({ "email": email }));
        let flow = Self {
            email,
            password: Zeroizing::new(password.to_owned()),
            device,
            state: SignInState::KdfParams,
        };
        Ok((flow, request))
    }

    fn password(&self) -> Result<MasterPassword, AuthError> {
        Ok(master_password(&self.password)?)
    }

    /// Takes the answer to the last request. Slow after the first and the last
    /// one, because the password goes through the key derivation.
    pub fn respond(&mut self, status: u16, body: &str) -> Result<SignInStep, AuthError> {
        match std::mem::replace(&mut self.state, SignInState::Over) {
            SignInState::KdfParams => {
                let answer: KdfAnswer = parse(status, body).ok_or_else(|| refused(status, body))?;
                let params =
                    kdf_params(&answer.kdf_params).map_err(|_| AuthError::Server(status))?;
                let (state, message) =
                    ClientLoginStarted::start(&self.email, &self.password()?, params)
                        .map_err(|_| AuthError::WrongPassword)?;
                self.state = SignInState::Started(Box::new(state), answer.kdf_params);
                Ok(SignInStep::Send(ApiRequest::post(
                    "auth/login/start",
                    &json!({
                        "email": self.email,
                        "message": encode(&message.to_bytes()),
                        "device_id": self.device.id,
                        "device_name": self.device.name,
                        "device_platform": self.device.platform,
                    }),
                )))
            }
            SignInState::Started(state, kdf) => {
                let answer: StartAnswer =
                    parse(status, body).ok_or_else(|| refused(status, body))?;
                let response = HybridLoginResponse::from_bytes(&answer.message)
                    .map_err(|_| AuthError::Server(status))?;
                let (state, message) = state
                    .finish(&self.password()?, &response)
                    .map_err(|_| AuthError::WrongPassword)?;
                self.state = SignInState::Unconfirmed(Box::new(state), kdf);
                Ok(SignInStep::Send(ApiRequest::post(
                    "auth/login/finish",
                    &json!({ "login_id": answer.login_id, "message": encode(&message.to_bytes()) }),
                )))
            }
            SignInState::Unconfirmed(state, kdf) => {
                let answer = parse(status, body).ok_or_else(|| refused(status, body))?;
                let (FinishAnswer::Authenticated {
                    confirmed_message, ..
                }
                | FinishAnswer::MfaRequired {
                    confirmed_message, ..
                }) = &answer;
                // Proves that the server knows the account too.
                let (_, export_key) = HybridLoginConfirmed::from_bytes(confirmed_message)
                    .and_then(|confirmed| state.confirm(&confirmed))
                    .map_err(|_| AuthError::WrongPassword)?
                    .into_parts();
                match answer {
                    FinishAnswer::Authenticated { accepted, .. } => {
                        self.finish(&export_key, &kdf, accepted)
                    }
                    FinishAnswer::MfaRequired {
                        mfa_challenge_token: challenge,
                        ..
                    } => {
                        self.state = SignInState::SecondFactor {
                            export_key,
                            kdf,
                            challenge,
                        };
                        Ok(SignInStep::SecondFactor)
                    }
                }
            }
            SignInState::SecondFactor {
                export_key,
                kdf,
                challenge,
            } => match parse(status, body) {
                Some(accepted) => self.finish(&export_key, &kdf, accepted),
                None => {
                    self.state = SignInState::SecondFactor {
                        export_key,
                        kdf,
                        challenge,
                    };
                    Err(match refused(status, body) {
                        AuthError::WrongPassword => AuthError::WrongCode,
                        error => error,
                    })
                }
            },
            SignInState::Over => Err(AuthError::Used),
        }
    }

    /// The request with a code that the user has typed.
    pub fn second_factor(&self, kind: &SecondFactor, code: &str) -> Result<ApiRequest, AuthError> {
        let SignInState::SecondFactor { challenge, .. } = &self.state else {
            return Err(AuthError::Used);
        };
        let field = match kind {
            SecondFactor::Totp => "totp_code",
            SecondFactor::RecoveryCode => "recovery_code",
        };
        Ok(ApiRequest::post(
            "auth/mfa/verify",
            &json!({ "mfa_challenge_token": challenge, field: code.trim() }),
        ))
    }

    fn finish(
        &self,
        export_key: &OpaqueExportKey,
        kdf: &[u8],
        accepted: Accepted,
    ) -> Result<SignInStep, AuthError> {
        if !accepted.device_id.eq_ignore_ascii_case(&self.device.id) {
            return Err(AuthError::Server(200));
        }
        let session = Session::open_account_wrap(export_key, &self.email, &accepted.account_wrap)?;
        let unlock_record =
            session.create_unlock_record(&self.email, &self.device.id, &self.password, kdf)?;
        Ok(SignInStep::Done(Box::new(SignedIn {
            session,
            user_id: accepted.user_id.to_ascii_lowercase(),
            email: self.email.clone(),
            tokens: accepted.tokens,
            unlock_record,
        })))
    }
}

/// Creates an account. Sign in afterwards, which proves that the server has
/// stored what opens the vault.
pub struct Register {
    email: String,
    password: Zeroizing<String>,
    state: Option<RegisterState>,
}
enum RegisterState {
    Started(Box<ClientRegistrationStarted>),
    Finished,
}

impl Register {
    /// Returns the first request too. Slow, because of the key derivation.
    pub fn new(email: &str, password: &str) -> Result<(Self, ApiRequest), AuthError> {
        let email = normalize_email(email);
        if !is_strong(password, &email) {
            return Err(AuthError::WeakPassword);
        }
        let (state, message) = ClientRegistrationStarted::start(
            &email,
            &master_password(password)?,
            KdfParams::default_profile(),
        )
        .map_err(|_| AuthError::Vault)?;
        let request = ApiRequest::post(
            "auth/register/start",
            &json!({ "email": email, "message": encode(&message.to_bytes()) }),
        );
        let flow = Self {
            email,
            password: Zeroizing::new(password.to_owned()),
            state: Some(RegisterState::Started(Box::new(state))),
        };
        Ok((flow, request))
    }

    /// Takes the answer to the last request. `None` when the account exists.
    pub fn respond(&mut self, status: u16, body: &str) -> Result<Option<ApiRequest>, AuthError> {
        match self.state.take().ok_or(AuthError::Used)? {
            RegisterState::Started(state) => {
                let answer: MessageAnswer =
                    parse(status, body).ok_or_else(|| refused(status, body))?;
                let request = self
                    .finish(*state, &answer.message)
                    .map_err(|_| AuthError::Vault)?;
                self.state = Some(RegisterState::Finished);
                Ok(Some(request))
            }
            RegisterState::Finished if (200..300).contains(&status) => Ok(None),
            RegisterState::Finished => Err(refused(status, body)),
        }
    }

    fn finish(
        &self,
        state: ClientRegistrationStarted,
        response: &[u8],
    ) -> Result<ApiRequest, Box<dyn std::error::Error>> {
        let response = HybridRegistrationResponse::from_bytes(response)?;
        let (message, export_key) = state
            .finish(&master_password(&self.password)?, &response)?
            .into_parts();
        let session = Session::new(UserKey::random()?)?;
        let pair = UserHybridKeypair::generate()?;
        // `suite (1 B) || Ed25519 || ML-DSA-65`. The server stores the parts.
        let verifying = pair.signing().verifying_key().to_bytes();
        let (ed25519, mldsa65) = verifying[1..].split_at(ED25519_PUBLIC_KEY_LEN);
        Ok(ApiRequest::post(
            "auth/register/finish",
            &json!({
                "email": self.email,
                "message": encode(message.to_bytes().expose()),
                "account_wrap": encode(&session.seal_account_wrap(&export_key, &self.email)?),
                "public_xwing": encode(&pair.kem().public_key().to_bytes()),
                "public_ed25519": encode(ed25519),
                "public_mldsa65": encode(mldsa65),
                "wrapped_keypair": encode(&session.seal_keypair(&pair, &self.email)?),
            }),
        ))
    }
}
