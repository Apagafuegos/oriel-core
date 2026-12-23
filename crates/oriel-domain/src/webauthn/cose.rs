//! Key generation, PKCS#8 DER custody, SPKI export, CTAP2 canonical CBOR
//! `COSE_Key` encoding, and assertion signing for WebAuthn `ES256` and `EdDSA`.

use ed25519_dalek::{
    Signer, SigningKey as Ed25519SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};
use minicbor::Encoder;
use oriel_crypto::keys::fill_random;
use p256::{
    SecretKey as P256SecretKey,
    ecdsa::{DerSignature, SigningKey as P256SigningKey},
    elliptic_curve::sec1::ToSec1Point,
};
use zeroize::Zeroize;

use super::{COSE_ALG_EDDSA, COSE_ALG_ES256, WebAuthnError, b64url};
use crate::{models::PasskeyAlgorithm, secret::SecretString};

/// Newly generated passkey keypair artifacts.
pub(crate) struct GeneratedKeypair {
    /// Unpadded base64url PKCS#8 DER private key ready for [`crate::models::Passkey`].
    pub(crate) private_key_b64url: SecretString,
    /// CTAP2 canonical CBOR `COSE_Key` for `attestedCredentialData`.
    pub(crate) cose_public_key: Vec<u8>,
    /// DER SubjectPublicKeyInfo for `AuthenticatorAttestationResponse.getPublicKey()`.
    pub(crate) public_key_spki: Vec<u8>,
}

/// Generate a fresh passkey keypair using the OS CSPRNG.
pub(crate) fn generate_keypair(
    algorithm: &PasskeyAlgorithm,
) -> Result<GeneratedKeypair, WebAuthnError> {
    match algorithm {
        PasskeyAlgorithm::Es256 => generate_es256(),
        PasskeyAlgorithm::EdDsa => generate_eddsa(),
        PasskeyAlgorithm::Other(_) => Err(WebAuthnError::UnsupportedAlgorithm),
    }
}

/// Sign `signed_data` (`authenticatorData || clientDataHash`) using a stored
/// base64url PKCS#8 DER private key.
pub(crate) fn sign_assertion(
    algorithm: &PasskeyAlgorithm,
    private_key_b64url: &SecretString,
    signed_data: &[u8],
) -> Result<Vec<u8>, WebAuthnError> {
    match algorithm {
        PasskeyAlgorithm::Es256 => {
            let pkcs8_der = b64url::decode_secret(private_key_b64url.expose())
                .map_err(|_| WebAuthnError::InvalidPrivateKey)?;
            let secret = P256SecretKey::from_pkcs8_der(pkcs8_der.expose())
                .map_err(|_| WebAuthnError::InvalidPrivateKey)?;
            let signing_key = P256SigningKey::from(&secret);
            // `p256::ecdsa::SigningKey::sign` hashes with SHA-256 (RFC 6979)
            // and normalizes to low-S; `DerSignature` emits ASN.1 DER per
            // WebAuthn §6.5.1.2.
            let sig: DerSignature = signing_key.sign(signed_data);
            Ok(sig.as_bytes().to_vec())
        }
        PasskeyAlgorithm::EdDsa => {
            let pkcs8_der = b64url::decode_secret(private_key_b64url.expose())
                .map_err(|_| WebAuthnError::InvalidPrivateKey)?;
            let signing_key = Ed25519SigningKey::from_pkcs8_der(pkcs8_der.expose())
                .map_err(|_| WebAuthnError::InvalidPrivateKey)?;
            // WebAuthn §6.5.1.3 / RFC 8032 pure Ed25519 over `authData || clientDataHash`.
            let sig = signing_key.sign(signed_data);
            Ok(sig.to_bytes().to_vec())
        }
        PasskeyAlgorithm::Other(_) => Err(WebAuthnError::UnsupportedAlgorithm),
    }
}

fn generate_es256() -> Result<GeneratedKeypair, WebAuthnError> {
    let mut scalar_bytes = [0u8; 32];
    let secret = loop {
        fill_random(&mut scalar_bytes).map_err(|_| WebAuthnError::RngFailed)?;
        if let Ok(key) = P256SecretKey::from_slice(&scalar_bytes) {
            scalar_bytes.zeroize();
            break key;
        }
        scalar_bytes.zeroize();
    };

    let pkcs8_doc = secret
        .to_pkcs8_der()
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    let private_key_b64url = b64url::encode_secret(pkcs8_doc.as_bytes());
    drop(pkcs8_doc);

    let public_key = secret.public_key();
    let spki_doc = public_key
        .to_public_key_der()
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    let public_key_spki = spki_doc.as_bytes().to_vec();

    let uncompressed = public_key.to_sec1_point(false);
    let raw = uncompressed.as_bytes();
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err(WebAuthnError::KeyEncodingFailed);
    }
    let x = &raw[1..33];
    let y = &raw[33..65];
    let cose_public_key = encode_cose_es256(x, y)?;

    Ok(GeneratedKeypair {
        private_key_b64url,
        cose_public_key,
        public_key_spki,
    })
}

fn generate_eddsa() -> Result<GeneratedKeypair, WebAuthnError> {
    let mut seed = [0u8; 32];
    fill_random(&mut seed).map_err(|_| WebAuthnError::RngFailed)?;
    let signing_key = Ed25519SigningKey::from_bytes(&seed);
    seed.zeroize();

    let pkcs8_doc = signing_key
        .to_pkcs8_der()
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    let private_key_b64url = b64url::encode_secret(pkcs8_doc.as_bytes());
    drop(pkcs8_doc);

    let verifying_key = signing_key.verifying_key();
    let spki_doc = verifying_key
        .to_public_key_der()
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    let public_key_spki = spki_doc.as_bytes().to_vec();

    let cose_public_key = encode_cose_eddsa(verifying_key.as_bytes())?;

    Ok(GeneratedKeypair {
        private_key_b64url,
        cose_public_key,
        public_key_spki,
    })
}

/// Encode a P-256 `COSE_Key` in CTAP2 canonical CBOR key order:
/// `1 (0x01), 3 (0x03), -1 (0x20), -2 (0x21), -3 (0x22)`.
fn encode_cose_es256(x: &[u8], y: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
    let mut buf = Vec::with_capacity(80);
    let mut enc = Encoder::new(&mut buf);
    enc.map(5)
        .and_then(|e| e.i64(1)?.i64(2)) // kty: EC2
        .and_then(|e| e.i64(3)?.i64(COSE_ALG_ES256)) // alg: ES256 (-7)
        .and_then(|e| e.i64(-1)?.i64(1)) // crv: P-256
        .and_then(|e| e.i64(-2)?.bytes(x)) // x
        .and_then(|e| e.i64(-3)?.bytes(y)) // y
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    Ok(buf)
}

/// Encode an Ed25519 `COSE_Key` in CTAP2 canonical CBOR key order:
/// `1 (0x01), 3 (0x03), -1 (0x20), -2 (0x21)`.
fn encode_cose_eddsa(x: &[u8; 32]) -> Result<Vec<u8>, WebAuthnError> {
    let mut buf = Vec::with_capacity(48);
    let mut enc = Encoder::new(&mut buf);
    enc.map(4)
        .and_then(|e| e.i64(1)?.i64(1)) // kty: OKP
        .and_then(|e| e.i64(3)?.i64(COSE_ALG_EDDSA)) // alg: EdDSA (-8)
        .and_then(|e| e.i64(-1)?.i64(6)) // crv: Ed25519
        .and_then(|e| e.i64(-2)?.bytes(x)) // x
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    Ok(buf)
}

/// Encode a `"none"` WebAuthn `attestationObject` in CTAP2 canonical CBOR
/// (keys ordered by encoded length, then bytewise: `"fmt"`, `"attStmt"`,
/// `"authData"`).
pub(crate) fn encode_none_attestation(auth_data: &[u8]) -> Result<Vec<u8>, WebAuthnError> {
    let mut buf = Vec::with_capacity(auth_data.len() + 40);
    let mut enc = Encoder::new(&mut buf);
    enc.map(3)
        .and_then(|e| e.str("fmt")?.str("none"))
        .and_then(|e| e.str("attStmt")?.map(0))
        .and_then(|e| e.str("authData")?.bytes(auth_data))
        .map_err(|_| WebAuthnError::KeyEncodingFailed)?;
    Ok(buf)
}
