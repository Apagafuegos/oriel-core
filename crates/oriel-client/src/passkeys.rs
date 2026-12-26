//! Passkeys inside encrypted logins. Private keys stay in here: creating one
//! returns the encrypted item, and signing starts from it.
//!
//! Binary members of requests and responses are unpadded base64url, as in the
//! JSON forms of WebAuthn.

use oriel_domain::models::{ItemData, Login, PasskeyAlgorithm, UnixMillis, VaultItem};
use oriel_domain::webauthn::{
    self, ClientData, WebAuthnCreateRequest, WebAuthnGetRequest, b64url, validate_rp_id,
};
use serde::{Deserialize, Serialize};

use crate::items::{RecordRef, open_item, seal};
use crate::{Session, SessionError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    /// Reported by the browser, never by the page.
    origin: String,
    rp_id: Option<String>,
    rp_name: Option<String>,
    user_handle: String,
    user_name: Option<String>,
    user_display_name: Option<String>,
    algorithms: Vec<i64>,
    challenge: String,
    /// What the system signs instead of the challenge. Then the response has no
    /// client data, because only the system knows it.
    client_data_hash: Option<String>,
    cross_origin: bool,
    top_origin: Option<String>,
    /// Alone controls the `UV` bit (CR-6).
    user_verified: bool,
    discoverable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GetRequest {
    origin: String,
    rp_id: Option<String>,
    challenge: String,
    /// See [`CreateRequest`].
    client_data_hash: Option<String>,
    cross_origin: bool,
    top_origin: Option<String>,
    allow_credentials: Vec<String>,
    user_verified: bool,
}

#[derive(Serialize)]
struct CreateResponse {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    attestation_object: String,
    public_key: String,
    public_key_algorithm: i64,
}

#[derive(Serialize)]
struct GetResponse {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    user_handle: Option<String>,
}

#[derive(Serialize)]
struct ListedPasskey<'a> {
    credential_id: &'a str,
    rp_id: &'a str,
    user_handle: Option<&'a str>,
    user_name: Option<&'a str>,
    user_display_name: Option<&'a str>,
    discoverable: bool,
    /// Whether this version can sign with it.
    usable: bool,
    created_at: Option<UnixMillis>,
}

/// Where a new passkey goes.
pub enum PasskeyHome<'a> {
    /// The envelope of an existing login.
    Existing(&'a [u8]),
    /// A new login as `VaultItem` JSON.
    New(&'a str),
}

/// A new passkey, to be stored before the page gets the response.
pub struct CreatedPasskey {
    pub ciphertext: Vec<u8>,
    pub response_json: String,
}

fn bytes(text: &str) -> Result<Vec<u8>, SessionError> {
    b64url::decode(text).map_err(|_| SessionError::new("invalid base64url"))
}

fn client_data(
    challenge: &str,
    hash: Option<&str>,
    cross_origin: bool,
    top_origin: Option<String>,
) -> Result<ClientData, SessionError> {
    if let Some(hash) = hash {
        let hash = bytes(hash)?
            .try_into()
            .map_err(|_| SessionError::new("invalid client data hash"))?;
        return Ok(ClientData::PrecomputedHash(hash));
    }
    Ok(ClientData::Challenge {
        challenge: bytes(challenge)?,
        cross_origin,
        top_origin,
    })
}

fn login_of(item: &mut VaultItem) -> Result<&mut Login, SessionError> {
    match &mut item.data {
        ItemData::Login(login) => Ok(login),
        _ => Err(SessionError::new("not a login item")),
    }
}

/// The relying party that `origin` may act for, or an error.
pub fn webauthn_validate_rp_id(origin: &str, rp_id: Option<&str>) -> Result<String, SessionError> {
    validate_rp_id(origin, rp_id).map_err(|error| SessionError(error.to_string().into()))
}

impl Session {
    /// Create a passkey inside a login.
    pub fn webauthn_create(
        &self,
        record: &RecordRef,
        home: &PasskeyHome<'_>,
        request_json: &str,
        now_ms: i64,
    ) -> Result<CreatedPasskey, SessionError> {
        let request: CreateRequest =
            serde_json::from_str(request_json).map_err(|_| SessionError::new("invalid request"))?;
        let now = UnixMillis(now_ms);
        let request = WebAuthnCreateRequest {
            user_handle: bytes(&request.user_handle)?,
            client_data: client_data(
                &request.challenge,
                request.client_data_hash.as_deref(),
                request.cross_origin,
                request.top_origin,
            )?,
            origin: request.origin,
            rp_id: request.rp_id,
            rp_name: request.rp_name,
            user_name: request.user_name,
            user_display_name: request.user_display_name,
            pub_key_cred_params: request.algorithms,
            user_verified: request.user_verified,
            discoverable: request.discoverable,
            created_at: Some(now),
        };
        let mut item = match home {
            PasskeyHome::Existing(ciphertext) => {
                let mut item = open_item(self, record, ciphertext)?;
                item.touch(now)
                    .map_err(|_| SessionError::new("invalid vault item"))?;
                item
            }
            PasskeyHome::New(json) => VaultItem::from_json(json.as_bytes())
                .map_err(|_| SessionError::new("invalid vault item"))?,
        };
        let login = login_of(&mut item)?;
        let created = webauthn::webauthn_create(&request)
            .map_err(|error| SessionError(error.to_string().into()))?;
        login.passkeys.push(created.passkey);

        let json = item
            .to_json()
            .map_err(|_| SessionError::new("serialization failed"))?;
        let response = CreateResponse {
            credential_id: b64url::encode(&created.credential_id),
            client_data_json: b64url::encode(&created.client_data_json.unwrap_or_default()),
            authenticator_data: b64url::encode(&created.authenticator_data),
            attestation_object: b64url::encode(&created.attestation_object),
            public_key: b64url::encode(&created.public_key_spki),
            public_key_algorithm: created.public_key_algorithm,
        };
        Ok(CreatedPasskey {
            ciphertext: seal(self, record, json.expose())?,
            response_json: serde_json::to_string(&response)
                .map_err(|_| SessionError::new("serialization failed"))?,
        })
    }

    /// The passkeys of a login, without their private keys.
    pub fn webauthn_list(
        &self,
        record: &RecordRef,
        ciphertext: &[u8],
    ) -> Result<String, SessionError> {
        let mut item = open_item(self, record, ciphertext)?;
        let login = login_of(&mut item)?;
        let listed: Vec<ListedPasskey<'_>> = login
            .passkeys
            .iter()
            .map(|passkey| ListedPasskey {
                credential_id: &passkey.credential_id,
                rp_id: &passkey.rp_id,
                user_handle: passkey.user_handle.as_deref(),
                user_name: passkey.user_name.as_deref(),
                user_display_name: passkey.user_display_name.as_deref(),
                discoverable: passkey.discoverable,
                usable: !matches!(passkey.algorithm, PasskeyAlgorithm::Other(_)),
                created_at: passkey.created_at,
            })
            .collect();
        serde_json::to_string(&listed).map_err(|_| SessionError::new("serialization failed"))
    }

    /// Sign in with one passkey of a login.
    pub fn webauthn_get(
        &self,
        record: &RecordRef,
        ciphertext: &[u8],
        credential_id: &str,
        request_json: &str,
    ) -> Result<String, SessionError> {
        let request: GetRequest =
            serde_json::from_str(request_json).map_err(|_| SessionError::new("invalid request"))?;
        let request = WebAuthnGetRequest {
            client_data: client_data(
                &request.challenge,
                request.client_data_hash.as_deref(),
                request.cross_origin,
                request.top_origin,
            )?,
            allow_credentials: request
                .allow_credentials
                .iter()
                .map(|id| bytes(id))
                .collect::<Result<_, _>>()?,
            origin: request.origin,
            rp_id: request.rp_id,
            user_verified: request.user_verified,
        };
        let mut item = open_item(self, record, ciphertext)?;
        let passkey = login_of(&mut item)?
            .passkeys
            .iter()
            .find(|it| it.credential_id == credential_id)
            .ok_or_else(|| SessionError::new("no such passkey"))?;
        let signed = webauthn::webauthn_get(&request, passkey)
            .map_err(|error| SessionError(error.to_string().into()))?;
        serde_json::to_string(&GetResponse {
            credential_id: b64url::encode(&signed.credential_id),
            client_data_json: b64url::encode(&signed.client_data_json.unwrap_or_default()),
            authenticator_data: b64url::encode(&signed.authenticator_data),
            signature: b64url::encode(&signed.signature),
            user_handle: signed.user_handle.as_deref().map(b64url::encode),
        })
        .map_err(|_| SessionError::new("serialization failed"))
    }
}
