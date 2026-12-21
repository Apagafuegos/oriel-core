//! Synced WebAuthn / FIDO2 passkey authenticator core.
//!
//! Implements credential creation ([`webauthn_create`]) and assertion signing
//! ([`webauthn_get`]) for `ES256` (P-256) and `EdDSA` (Ed25519) synced
//! passkeys, with strict Public Suffix List `rpId` validation, CTAP2 canonical
//! CBOR attestation/COSE encoding, `signCount = 0`, `UP | BE | BS` flags, and
//! an explicit `user_verified: bool` controlling the `UV` bit (CR-6).

pub mod b64url;
mod cose;
mod rpid;
#[cfg(test)]
mod tests;

use pk_crypto::keys::fill_random;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::models::{Passkey, PasskeyAlgorithm, UnixMillis};

/// Password Keeper's fixed 16-byte authenticator AAGUID
/// (`706b2d70-6173-4b65-8001-504b5641554c`, UUIDv4-formatted).
pub const PK_AAGUID: [u8; 16] = [
    0x70, 0x6b, 0x2d, 0x70, 0x61, 0x73, 0x4b, 0x65, 0x80, 0x01, 0x50, 0x4b, 0x56, 0x41, 0x55, 0x4c,
];

/// COSE algorithm identifier for ECDSA w/ SHA-256 on NIST P-256 (`ES256`).
pub const COSE_ALG_ES256: i64 = -7;

/// COSE algorithm identifier for EdDSA on Ed25519 (`EdDSA`).
pub const COSE_ALG_EDDSA: i64 = -8;

/// Length in bytes of newly minted random credential IDs.
pub const CREDENTIAL_ID_LEN: usize = 32;

/// Maximum length in bytes of a WebAuthn `user.id` handle (§5.4.3).
pub const MAX_USER_HANDLE_LEN: usize = 64;

/// `authenticatorData` flag: User Present (`UP`).
pub const FLAG_UP: u8 = 0x01;
/// `authenticatorData` flag: User Verified (`UV`).
pub const FLAG_UV: u8 = 0x04;
/// `authenticatorData` flag: Backup Eligibility (`BE`).
pub const FLAG_BE: u8 = 0x08;
/// `authenticatorData` flag: Backup State (`BS`).
pub const FLAG_BS: u8 = 0x10;
/// `authenticatorData` flag: Attested Credential Data included (`AT`).
pub const FLAG_AT: u8 = 0x40;

/// Errors returned by WebAuthn validation, creation, and assertion operations.
///
/// No variant ever embeds private key material, challenges, or user secrets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebAuthnError {
    /// The caller-supplied origin is malformed or carries path/query/userinfo.
    #[error("invalid origin")]
    InvalidOrigin,
    /// The origin is not a potentially trustworthy context (`https://` or
    /// `http://localhost`).
    #[error("insecure origin")]
    InsecureOrigin,
    /// The `rpId` is an IP literal, a public suffix, not a suffix of the
    /// origin host, or does not match the stored passkey's `rp_id`.
    #[error("invalid relying party id")]
    InvalidRpId,
    /// No requested COSE algorithm is supported, or the stored passkey uses an
    /// unknown algorithm.
    #[error("unsupported webauthn algorithm")]
    UnsupportedAlgorithm,
    /// The challenge is empty or client data serialization failed.
    #[error("invalid webauthn challenge")]
    InvalidChallenge,
    /// The `user_handle` is empty or exceeds 64 bytes.
    #[error("invalid user handle")]
    InvalidUserHandle,
    /// The chosen passkey's credential ID is not in `allow_credentials`.
    #[error("credential not allowed")]
    CredentialNotAllowed,
    /// An unpadded base64url field on a stored passkey is malformed.
    #[error("invalid base64url encoding")]
    InvalidBase64Url,
    /// The stored PKCS#8 private key could not be decoded for the passkey's
    /// algorithm.
    #[error("invalid passkey private key")]
    InvalidPrivateKey,
    /// Encoding generated key or CBOR attestation artifacts failed.
    #[error("failed to encode webauthn artifact")]
    KeyEncodingFailed,
    /// The OS CSPRNG failed.
    #[error("random number generation failed")]
    RngFailed,
}

/// Source of `clientDataHash` for [`webauthn_create`] and [`webauthn_get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientData {
    /// Build canonical `clientDataJSON` from the challenge, validated origin,
    /// and frame metadata, then hash it with SHA-256.
    Challenge {
        /// Raw challenge bytes from the relying party (must be non-empty).
        challenge: Vec<u8>,
        /// `true` when invoked from a cross-origin iframe.
        cross_origin: bool,
        /// Top-level origin when `cross_origin` is `true` (WebAuthn Level 3).
        top_origin: Option<String>,
    },
    /// Use a 32-byte `clientDataHash` already computed by the host OS
    /// credential provider (Android `androidx.credentials` / Apple
    /// `ASCredentialProviderViewController`).
    PrecomputedHash([u8; 32]),
}

/// Parameters for [`webauthn_create`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnCreateRequest {
    /// Page origin (`https://<host>[:port]` or `http://localhost[:port]`).
    pub origin: String,
    /// Requested `rp.id`; defaults to the origin host when `None`.
    pub rp_id: Option<String>,
    /// Optional human-readable Relying Party display name.
    pub rp_name: Option<String>,
    /// Relying-party user handle (`1..=64` bytes).
    pub user_handle: Vec<u8>,
    /// Optional account username (e.g. email).
    pub user_name: Option<String>,
    /// Optional user display name.
    pub user_display_name: Option<String>,
    /// Requested COSE algorithms in RP preference order (e.g. `[-7, -8]`).
    /// Empty defaults to `[COSE_ALG_ES256]`.
    pub pub_key_cred_params: Vec<i64>,
    /// Challenge (to build `clientDataJSON`) or OS-precomputed 32-byte hash.
    pub client_data: ClientData,
    /// Whether the user was explicitly verified for this request (CR-6).
    /// Alone controls the `UV` bit in `authenticatorData`.
    pub user_verified: bool,
    /// Whether the credential is stored as a discoverable (resident) passkey.
    pub discoverable: bool,
    /// Optional creation timestamp (Unix ms) recorded on the returned `Passkey`.
    pub created_at: Option<UnixMillis>,
}

/// Outputs of [`webauthn_create`]: both the WebAuthn attestation response and
/// the vault [`Passkey`] ready for encrypted persistence.
#[derive(Clone, PartialEq)]
pub struct WebAuthnCreateResponse {
    /// Vault [`Passkey`] record to persist BEFORE returning to the relying party.
    pub passkey: Passkey,
    /// Raw 32-byte credential ID.
    pub credential_id: Vec<u8>,
    /// Canonical `clientDataJSON` UTF-8 bytes (`None` when
    /// [`ClientData::PrecomputedHash`] was supplied).
    pub client_data_json: Option<Vec<u8>>,
    /// Raw `authenticatorData` bytes (includes `attestedCredentialData`).
    pub authenticator_data: Vec<u8>,
    /// CTAP2 canonical CBOR `attestationObject` (`fmt: "none"`, `attStmt: {}`).
    pub attestation_object: Vec<u8>,
    /// DER-encoded SubjectPublicKeyInfo (`getPublicKey()`).
    pub public_key_spki: Vec<u8>,
    /// Selected COSE algorithm identifier (`-7` or `-8`).
    pub public_key_algorithm: i64,
}

crate::secret::redacted_debug!(WebAuthnCreateResponse);

/// Parameters for [`webauthn_get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnGetRequest {
    /// Page origin (`https://<host>[:port]` or `http://localhost[:port]`).
    pub origin: String,
    /// Requested `rpId`; defaults to the origin host when `None`.
    pub rp_id: Option<String>,
    /// Challenge (to build `clientDataJSON`) or OS-precomputed 32-byte hash.
    pub client_data: ClientData,
    /// Optional list of allowed raw credential IDs from the relying party.
    /// When non-empty, the selected passkey's `credential_id` must match one.
    pub allow_credentials: Vec<Vec<u8>>,
    /// Whether the user was explicitly verified for this request (CR-6).
    /// Alone controls the `UV` bit in `authenticatorData`.
    pub user_verified: bool,
}

/// Outputs of [`webauthn_get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnGetResponse {
    /// Raw credential ID of the passkey that signed the assertion.
    pub credential_id: Vec<u8>,
    /// Canonical `clientDataJSON` UTF-8 bytes (`None` when
    /// [`ClientData::PrecomputedHash`] was supplied).
    pub client_data_json: Option<Vec<u8>>,
    /// Raw 37-byte `authenticatorData` (`rpIdHash || flags || signCount(0)`).
    pub authenticator_data: Vec<u8>,
    /// Raw assertion signature (ASN.1 DER low-S for `ES256`, 64-byte raw for
    /// `EdDSA`).
    pub signature: Vec<u8>,
    /// Raw `user_handle` bytes if present on the stored passkey.
    pub user_handle: Option<Vec<u8>>,
}

/// Validate `origin` and optional `rp_id` under WebAuthn secure-context and
/// bundled Public Suffix List rules, returning the effective normalized `rpId`.
pub fn validate_rp_id(origin: &str, rp_id: Option<&str>) -> Result<String, WebAuthnError> {
    rpid::validate_origin_and_rp_id(origin, rp_id).map(|v| v.rp_id)
}

/// Returns `true` if any passkey in `existing_passkeys` matches an ID in
/// `exclude_credential_ids`.
#[must_use]
pub fn is_credential_excluded(
    existing_passkeys: &[Passkey],
    exclude_credential_ids: &[Vec<u8>],
) -> bool {
    if exclude_credential_ids.is_empty() {
        return false;
    }
    existing_passkeys.iter().any(|passkey| {
        b64url::decode(&passkey.credential_id)
            .is_ok_and(|raw_id| exclude_credential_ids.iter().any(|ex| ex == &raw_id))
    })
}

/// Create a new synced passkey and build its WebAuthn attestation response.
///
/// Validates `origin` and `rp_id` (via the bundled Public Suffix List),
/// negotiates `ES256` (`-7`) or `EdDSA` (`-8`), sets `UP | BE | BS | AT` plus
/// `UV` iff `request.user_verified`, sets `signCount = 0`, and encodes
/// `attestationObject` with `fmt: "none"`.
pub fn webauthn_create(
    request: &WebAuthnCreateRequest,
) -> Result<WebAuthnCreateResponse, WebAuthnError> {
    // 1. Validate origin & rpId BEFORE generating any key material.
    let validated = rpid::validate_origin_and_rp_id(&request.origin, request.rp_id.as_deref())?;

    // 2. Validate user handle length (1..=64 bytes per WebAuthn §5.4.3).
    if request.user_handle.is_empty() || request.user_handle.len() > MAX_USER_HANDLE_LEN {
        return Err(WebAuthnError::InvalidUserHandle);
    }

    // 3. Negotiate COSE algorithm.
    let (algorithm, cose_alg) = select_algorithm(&request.pub_key_cred_params)?;

    // 4. Validate/build clientDataJSON (not signed in "none" attestation, but
    //    validated here so malformed challenges fail before key generation).
    let (client_data_json, _client_data_hash) = build_client_data(
        "webauthn.create",
        &validated.canonical_origin,
        &request.client_data,
    )?;

    // 5. Generate credential ID and keypair using OS CSPRNG.
    let mut credential_id = vec![0u8; CREDENTIAL_ID_LEN];
    fill_random(&mut credential_id).map_err(|_| WebAuthnError::RngFailed)?;
    let keypair = cose::generate_keypair(&algorithm)?;

    // 6. Build authenticatorData: rpIdHash(32) || flags(1) || signCount(0u32) ||
    //    aaguid(16) || credIdLen(u16) || credId || cosePublicKey.
    let rp_id_hash: [u8; 32] = Sha256::digest(validated.rp_id.as_bytes()).into();
    let flags =
        FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT | if request.user_verified { FLAG_UV } else { 0 };
    let cred_id_len =
        u16::try_from(credential_id.len()).map_err(|_| WebAuthnError::KeyEncodingFailed)?;

    let mut authenticator_data =
        Vec::with_capacity(37 + 16 + 2 + credential_id.len() + keypair.cose_public_key.len());
    authenticator_data.extend_from_slice(&rp_id_hash);
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&0u32.to_be_bytes());
    authenticator_data.extend_from_slice(&PK_AAGUID);
    authenticator_data.extend_from_slice(&cred_id_len.to_be_bytes());
    authenticator_data.extend_from_slice(&credential_id);
    authenticator_data.extend_from_slice(&keypair.cose_public_key);

    // 7. Encode CTAP2 canonical CBOR attestationObject (`fmt: "none"`).
    let attestation_object = cose::encode_none_attestation(&authenticator_data)?;

    // 8. Construct vault Passkey record.
    let passkey = Passkey {
        credential_id: b64url::encode(&credential_id),
        algorithm,
        private_key: keypair.private_key_b64url,
        rp_id: validated.rp_id,
        rp_name: request.rp_name.clone(),
        user_handle: Some(b64url::encode(&request.user_handle)),
        user_name: request.user_name.clone(),
        user_display_name: request.user_display_name.clone(),
        sign_count: 0,
        discoverable: request.discoverable,
        created_at: request.created_at,
        extra: Default::default(),
    };

    Ok(WebAuthnCreateResponse {
        passkey,
        credential_id,
        client_data_json,
        authenticator_data,
        attestation_object,
        public_key_spki: keypair.public_key_spki,
        public_key_algorithm: cose_alg,
    })
}

/// Sign a WebAuthn assertion for `passkey`.
///
/// Strictly validates `origin`, `rp_id`, passkey `rp_id` ownership,
/// `allow_credentials`, and passkey algorithm BEFORE decoding
/// `passkey.private_key`. Sets `UP | BE | BS` plus `UV` iff
/// `request.user_verified`, and always emits `signCount = 0` for synced
/// passkeys.
pub fn webauthn_get(
    request: &WebAuthnGetRequest,
    passkey: &Passkey,
) -> Result<WebAuthnGetResponse, WebAuthnError> {
    // 1. Validate origin & rpId BEFORE touching any passkey fields or key material.
    let validated = rpid::validate_origin_and_rp_id(&request.origin, request.rp_id.as_deref())?;

    // 2. Ensure the stored passkey belongs to this exact validated rpId.
    let stored_rp_id = rpid::normalize_rp_id(&passkey.rp_id)?;
    if stored_rp_id != validated.rp_id {
        return Err(WebAuthnError::InvalidRpId);
    }

    // 3. Refuse unknown algorithms before touching key material.
    if matches!(passkey.algorithm, PasskeyAlgorithm::Other(_)) {
        return Err(WebAuthnError::UnsupportedAlgorithm);
    }

    // 4. Decode credential ID and enforce allowCredentials when non-empty.
    let credential_id = b64url::decode(&passkey.credential_id)?;
    if credential_id.is_empty() {
        return Err(WebAuthnError::InvalidBase64Url);
    }
    if !request.allow_credentials.is_empty()
        && !request
            .allow_credentials
            .iter()
            .any(|allowed| allowed == &credential_id)
    {
        return Err(WebAuthnError::CredentialNotAllowed);
    }

    let user_handle = match &passkey.user_handle {
        Some(encoded) => Some(b64url::decode(encoded)?),
        None => None,
    };

    // 5. Build clientDataJSON / compute clientDataHash.
    let (client_data_json, client_data_hash) = build_client_data(
        "webauthn.get",
        &validated.canonical_origin,
        &request.client_data,
    )?;

    // 6. Build 37-byte authenticatorData (`UP | BE | BS`, `UV` iff `user_verified`, `signCount = 0`).
    let rp_id_hash: [u8; 32] = Sha256::digest(validated.rp_id.as_bytes()).into();
    let flags = FLAG_UP | FLAG_BE | FLAG_BS | if request.user_verified { FLAG_UV } else { 0 };
    let mut authenticator_data = Vec::with_capacity(37);
    authenticator_data.extend_from_slice(&rp_id_hash);
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&0u32.to_be_bytes());

    // 7. Sign `authenticatorData || clientDataHash`.
    let mut signed_data = Vec::with_capacity(authenticator_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&authenticator_data);
    signed_data.extend_from_slice(&client_data_hash);
    let signature = cose::sign_assertion(&passkey.algorithm, &passkey.private_key, &signed_data)?;

    Ok(WebAuthnGetResponse {
        credential_id,
        client_data_json,
        authenticator_data,
        signature,
        user_handle,
    })
}

fn select_algorithm(params: &[i64]) -> Result<(PasskeyAlgorithm, i64), WebAuthnError> {
    if params.is_empty() {
        return Ok((PasskeyAlgorithm::Es256, COSE_ALG_ES256));
    }
    for &alg in params {
        if alg == COSE_ALG_ES256 {
            return Ok((PasskeyAlgorithm::Es256, COSE_ALG_ES256));
        }
        if alg == COSE_ALG_EDDSA {
            return Ok((PasskeyAlgorithm::EdDsa, COSE_ALG_EDDSA));
        }
    }
    Err(WebAuthnError::UnsupportedAlgorithm)
}

#[derive(Serialize)]
struct CollectedClientData<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    challenge: String,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
    #[serde(rename = "topOrigin", skip_serializing_if = "Option::is_none")]
    top_origin: Option<&'a str>,
}

fn build_client_data(
    ceremony_type: &str,
    canonical_origin: &str,
    input: &ClientData,
) -> Result<(Option<Vec<u8>>, [u8; 32]), WebAuthnError> {
    match input {
        ClientData::PrecomputedHash(hash) => Ok((None, *hash)),
        ClientData::Challenge {
            challenge,
            cross_origin,
            top_origin,
        } => {
            if challenge.is_empty() {
                return Err(WebAuthnError::InvalidChallenge);
            }
            let validated_top_origin = if *cross_origin {
                match top_origin.as_deref() {
                    Some(raw) => Some(rpid::validate_origin_and_rp_id(raw, None)?.canonical_origin),
                    None => None,
                }
            } else {
                None
            };
            let payload = CollectedClientData {
                kind: ceremony_type,
                challenge: b64url::encode(challenge),
                origin: canonical_origin,
                cross_origin: *cross_origin,
                top_origin: validated_top_origin.as_deref(),
            };
            let json = serde_json::to_vec(&payload).map_err(|_| WebAuthnError::InvalidChallenge)?;
            let hash: [u8; 32] = Sha256::digest(&json).into();
            Ok((Some(json), hash))
        }
    }
}
