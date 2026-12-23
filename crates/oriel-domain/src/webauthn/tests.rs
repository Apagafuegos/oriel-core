#![allow(clippy::unwrap_used)]

//! Independent Relying-Party verification and security boundary tests for
//! `oriel-domain::webauthn`.

use ed25519_dalek::{
    Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey, pkcs8::DecodePublicKey,
};
use minicbor::Decoder;
use p256::{
    PublicKey as P256PublicKey,
    ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey, signature::Verifier as P256Verifier},
    elliptic_curve::sec1::ToSec1Point,
};
use sha2::{Digest, Sha256};

use super::*;
use crate::secret::SecretString;

/// Public key extracted by the independent RP verifier from `COSE_Key`.
enum ExtractedKey {
    Es256(P256VerifyingKey),
    EdDsa(Ed25519VerifyingKey),
}

struct VerifiedRegistration {
    credential_id: Vec<u8>,
    public_key: ExtractedKey,
    flags: u8,
}

/// Independently parse and verify a `webauthn_create` response as a Relying Party.
fn verify_registration_as_rp(
    response: &WebAuthnCreateResponse,
    expected_rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8],
    expected_uv: bool,
) -> VerifiedRegistration {
    // 1. Verify clientDataJSON.
    let client_data_bytes = response.client_data_json.as_ref().unwrap();
    let client_data: serde_json::Value = serde_json::from_slice(client_data_bytes).unwrap();
    assert_eq!(client_data["type"], "webauthn.create");
    assert_eq!(client_data["origin"], expected_origin);
    assert_eq!(client_data["challenge"], b64url::encode(expected_challenge));

    // 2. Parse CTAP2 canonical CBOR attestationObject.
    let mut dec = Decoder::new(&response.attestation_object);
    let map_len = dec.map().unwrap();
    assert_eq!(map_len, Some(3));
    assert_eq!(dec.str().unwrap(), "fmt");
    assert_eq!(dec.str().unwrap(), "none");
    assert_eq!(dec.str().unwrap(), "attStmt");
    assert_eq!(dec.map().unwrap(), Some(0));
    assert_eq!(dec.str().unwrap(), "authData");
    let auth_data = dec.bytes().unwrap().to_vec();
    assert_eq!(dec.position(), response.attestation_object.len());
    assert_eq!(auth_data, response.authenticator_data);

    // 3. Parse authenticatorData.
    assert!(auth_data.len() >= 55);
    let expected_rp_hash: [u8; 32] = Sha256::digest(expected_rp_id.as_bytes()).into();
    assert_eq!(&auth_data[0..32], &expected_rp_hash);
    let flags = auth_data[32];
    assert_ne!(flags & FLAG_UP, 0, "UP must be set");
    assert_ne!(flags & FLAG_BE, 0, "BE must be set");
    assert_ne!(flags & FLAG_BS, 0, "BS must be set");
    assert_ne!(flags & FLAG_AT, 0, "AT must be set on create");
    assert_eq!(flags & FLAG_UV != 0, expected_uv, "UV mismatch");
    assert_eq!(
        &auth_data[33..37],
        &0u32.to_be_bytes(),
        "signCount must be 0"
    );
    assert_eq!(&auth_data[37..53], &ORIEL_AAGUID);

    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    assert_eq!(cred_id_len, CREDENTIAL_ID_LEN);
    let cred_id = auth_data[55..55 + cred_id_len].to_vec();
    assert_eq!(cred_id, response.credential_id);

    // 4. Parse COSE_Key and cross-check against SPKI.
    let cose_bytes = &auth_data[55 + cred_id_len..];
    let mut cdec = Decoder::new(cose_bytes);
    let cose_len = cdec.map().unwrap().unwrap();
    assert_eq!(cdec.i64().unwrap(), 1); // kty
    let kty = cdec.i64().unwrap();
    assert_eq!(cdec.i64().unwrap(), 3); // alg
    let alg = cdec.i64().unwrap();
    assert_eq!(alg, response.public_key_algorithm);

    let public_key = match (kty, alg) {
        (2, COSE_ALG_ES256) => {
            assert_eq!(cose_len, 5);
            assert_eq!(cdec.i64().unwrap(), -1);
            assert_eq!(cdec.i64().unwrap(), 1); // P-256
            assert_eq!(cdec.i64().unwrap(), -2);
            let x = cdec.bytes().unwrap();
            assert_eq!(x.len(), 32);
            assert_eq!(cdec.i64().unwrap(), -3);
            let y = cdec.bytes().unwrap();
            assert_eq!(y.len(), 32);
            assert_eq!(cdec.position(), cose_bytes.len());

            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            let pk = P256PublicKey::from_sec1_bytes(&sec1).unwrap();
            let spki_pk = P256PublicKey::from_public_key_der(&response.public_key_spki).unwrap();
            assert_eq!(pk.to_sec1_point(false), spki_pk.to_sec1_point(false));
            ExtractedKey::Es256(P256VerifyingKey::from(&pk))
        }
        (1, COSE_ALG_EDDSA) => {
            assert_eq!(cose_len, 4);
            assert_eq!(cdec.i64().unwrap(), -1);
            assert_eq!(cdec.i64().unwrap(), 6); // Ed25519
            assert_eq!(cdec.i64().unwrap(), -2);
            let x = cdec.bytes().unwrap();
            assert_eq!(x.len(), 32);
            assert_eq!(cdec.position(), cose_bytes.len());

            let raw: [u8; 32] = x.try_into().unwrap();
            let vk = Ed25519VerifyingKey::from_bytes(&raw).unwrap();
            let spki_vk =
                Ed25519VerifyingKey::from_public_key_der(&response.public_key_spki).unwrap();
            assert_eq!(vk.as_bytes(), spki_vk.as_bytes());
            ExtractedKey::EdDsa(vk)
        }
        other => panic!("unexpected COSE key: {other:?}"),
    };

    VerifiedRegistration {
        credential_id: cred_id,
        public_key,
        flags,
    }
}

/// Independently verify a `webauthn_get` assertion as a Relying Party.
fn verify_assertion_as_rp(
    response: &WebAuthnGetResponse,
    reg: &VerifiedRegistration,
    expected_rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8],
    expected_uv: bool,
) {
    assert_eq!(response.credential_id, reg.credential_id);

    let client_data_bytes = response.client_data_json.as_ref().unwrap();
    let client_data: serde_json::Value = serde_json::from_slice(client_data_bytes).unwrap();
    assert_eq!(client_data["type"], "webauthn.get");
    assert_eq!(client_data["origin"], expected_origin);
    assert_eq!(client_data["challenge"], b64url::encode(expected_challenge));
    let client_data_hash: [u8; 32] = Sha256::digest(client_data_bytes).into();

    assert_eq!(response.authenticator_data.len(), 37);
    let expected_rp_hash: [u8; 32] = Sha256::digest(expected_rp_id.as_bytes()).into();
    assert_eq!(&response.authenticator_data[0..32], &expected_rp_hash);
    let flags = response.authenticator_data[32];
    assert_ne!(flags & FLAG_UP, 0);
    assert_ne!(flags & FLAG_BE, 0);
    assert_ne!(flags & FLAG_BS, 0);
    assert_eq!(flags & FLAG_AT, 0, "AT must be clear on get");
    assert_eq!(flags & FLAG_UV != 0, expected_uv);
    assert_eq!(&response.authenticator_data[33..37], &0u32.to_be_bytes());

    let mut signed = Vec::with_capacity(69);
    signed.extend_from_slice(&response.authenticator_data);
    signed.extend_from_slice(&client_data_hash);

    match &reg.public_key {
        ExtractedKey::Es256(vk) => {
            let sig = DerSignature::from_bytes(&response.signature).unwrap();
            vk.verify(&signed, &sig).unwrap();
        }
        ExtractedKey::EdDsa(vk) => {
            let raw: [u8; 64] = response.signature.as_slice().try_into().unwrap();
            let sig = Ed25519Signature::from_bytes(&raw);
            vk.verify_strict(&signed, &sig).unwrap();
        }
    }
}

fn sample_create_request(
    origin: &str,
    rp_id: Option<&str>,
    algs: Vec<i64>,
    user_verified: bool,
) -> WebAuthnCreateRequest {
    WebAuthnCreateRequest {
        origin: origin.to_owned(),
        rp_id: rp_id.map(str::to_owned),
        rp_name: Some("Example".to_owned()),
        user_handle: b"user-handle-42".to_vec(),
        user_name: Some("alice@example.com".to_owned()),
        user_display_name: Some("Alice".to_owned()),
        pub_key_cred_params: algs,
        client_data: ClientData::Challenge {
            challenge: b"create-challenge-bytes-32-chars!".to_vec(),
            cross_origin: false,
            top_origin: None,
        },
        user_verified,
        discoverable: true,
        created_at: Some(UnixMillis(1_700_000_000_000)),
    }
}

#[test]
fn es256_create_and_get_verified_by_independent_rp() {
    let create_req = sample_create_request(
        "https://auth.example.com",
        Some("example.com"),
        vec![COSE_ALG_ES256, COSE_ALG_EDDSA],
        true,
    );
    let created = webauthn_create(&create_req).unwrap();
    assert_eq!(created.passkey.algorithm, PasskeyAlgorithm::Es256);
    assert_eq!(created.passkey.rp_id, "example.com");
    assert_eq!(created.passkey.sign_count, 0);

    let reg = verify_registration_as_rp(
        &created,
        "example.com",
        "https://auth.example.com",
        b"create-challenge-bytes-32-chars!",
        true,
    );
    assert_eq!(reg.flags, FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT);

    let get_challenge = b"assertion-challenge-9876543210!!".to_vec();
    let get_req = WebAuthnGetRequest {
        origin: "https://app.example.com".to_owned(),
        rp_id: Some("example.com".to_owned()),
        client_data: ClientData::Challenge {
            challenge: get_challenge.clone(),
            cross_origin: false,
            top_origin: None,
        },
        allow_credentials: vec![created.credential_id.clone()],
        user_verified: true,
    };
    let assertion = webauthn_get(&get_req, &created.passkey).unwrap();
    assert_eq!(
        assertion.user_handle.as_deref(),
        Some(&b"user-handle-42"[..])
    );
    verify_assertion_as_rp(
        &assertion,
        &reg,
        "example.com",
        "https://app.example.com",
        &get_challenge,
        true,
    );
}

#[test]
fn eddsa_create_and_get_verified_by_independent_rp() {
    let create_req = sample_create_request(
        "https://login.example.org",
        Some("example.org"),
        vec![COSE_ALG_EDDSA],
        true,
    );
    let created = webauthn_create(&create_req).unwrap();
    assert_eq!(created.passkey.algorithm, PasskeyAlgorithm::EdDsa);

    let reg = verify_registration_as_rp(
        &created,
        "example.org",
        "https://login.example.org",
        b"create-challenge-bytes-32-chars!",
        true,
    );

    let get_challenge = b"eddsa-assertion-challenge".to_vec();
    let get_req = WebAuthnGetRequest {
        origin: "https://login.example.org".to_owned(),
        rp_id: Some("example.org".to_owned()),
        client_data: ClientData::Challenge {
            challenge: get_challenge.clone(),
            cross_origin: false,
            top_origin: None,
        },
        allow_credentials: Vec::new(),
        user_verified: true,
    };
    let assertion = webauthn_get(&get_req, &created.passkey).unwrap();
    assert_eq!(assertion.signature.len(), 64);
    verify_assertion_as_rp(
        &assertion,
        &reg,
        "example.org",
        "https://login.example.org",
        &get_challenge,
        true,
    );
}

#[test]
fn unverified_create_and_get_clear_uv_bit() {
    let create_req =
        sample_create_request("https://example.com", None, vec![COSE_ALG_ES256], false);
    let created = webauthn_create(&create_req).unwrap();
    let reg = verify_registration_as_rp(
        &created,
        "example.com",
        "https://example.com",
        b"create-challenge-bytes-32-chars!",
        false,
    );
    assert_eq!(reg.flags & FLAG_UV, 0);

    let get_req = WebAuthnGetRequest {
        origin: "https://example.com".to_owned(),
        rp_id: None,
        client_data: ClientData::Challenge {
            challenge: b"no-uv-challenge".to_vec(),
            cross_origin: false,
            top_origin: None,
        },
        allow_credentials: Vec::new(),
        user_verified: false,
    };
    let assertion = webauthn_get(&get_req, &created.passkey).unwrap();
    verify_assertion_as_rp(
        &assertion,
        &reg,
        "example.com",
        "https://example.com",
        b"no-uv-challenge",
        false,
    );
}

#[test]
fn algorithm_negotiation_respects_order_and_rejects_unsupported() {
    // Empty defaults to ES256.
    let empty = sample_create_request("https://example.com", None, vec![], true);
    assert_eq!(
        webauthn_create(&empty).unwrap().passkey.algorithm,
        PasskeyAlgorithm::Es256
    );

    // Unsupported first, EdDSA second -> picks EdDSA.
    let second = sample_create_request(
        "https://example.com",
        None,
        vec![-257, COSE_ALG_EDDSA],
        true,
    );
    assert_eq!(
        webauthn_create(&second).unwrap().passkey.algorithm,
        PasskeyAlgorithm::EdDsa
    );

    // Only RS256 (-257) -> rejected.
    let unsupported = sample_create_request("https://example.com", None, vec![-257], true);
    assert_eq!(
        webauthn_create(&unsupported).unwrap_err(),
        WebAuthnError::UnsupportedAlgorithm
    );
}

#[test]
fn precomputed_client_data_hash_signs_directly() {
    let created = webauthn_create(&sample_create_request(
        "https://example.com",
        None,
        vec![COSE_ALG_EDDSA],
        true,
    ))
    .unwrap();
    let reg = verify_registration_as_rp(
        &created,
        "example.com",
        "https://example.com",
        b"create-challenge-bytes-32-chars!",
        true,
    );

    let hash = [0xABu8; 32];
    let get_req = WebAuthnGetRequest {
        origin: "https://example.com".to_owned(),
        rp_id: Some("example.com".to_owned()),
        client_data: ClientData::PrecomputedHash(hash),
        allow_credentials: Vec::new(),
        user_verified: true,
    };
    let assertion = webauthn_get(&get_req, &created.passkey).unwrap();
    assert!(assertion.client_data_json.is_none());

    let mut signed = Vec::with_capacity(69);
    signed.extend_from_slice(&assertion.authenticator_data);
    signed.extend_from_slice(&hash);
    if let ExtractedKey::EdDsa(vk) = reg.public_key {
        let sig = Ed25519Signature::from_bytes(&assertion.signature.try_into().unwrap());
        vk.verify_strict(&signed, &sig).unwrap();
    } else {
        panic!("expected EdDSA");
    }
}

#[test]
fn cross_origin_iframe_records_cross_origin_and_top_origin() {
    let mut req = sample_create_request(
        "https://auth.example.com",
        Some("example.com"),
        vec![COSE_ALG_ES256],
        true,
    );
    req.client_data = ClientData::Challenge {
        challenge: b"cross-origin-challenge".to_vec(),
        cross_origin: true,
        top_origin: Some("https://shop.other.example".to_owned()),
    };
    let created = webauthn_create(&req).unwrap();
    let json: serde_json::Value =
        serde_json::from_slice(created.client_data_json.as_ref().unwrap()).unwrap();
    assert_eq!(json["crossOrigin"], true);
    assert_eq!(json["topOrigin"], "https://shop.other.example");
}

#[test]
fn localhost_is_allowed_over_http() {
    assert_eq!(
        validate_rp_id("http://localhost:8080", None).unwrap(),
        "localhost"
    );
    assert_eq!(
        validate_rp_id("http://localhost:8080", Some("localhost")).unwrap(),
        "localhost"
    );
    assert_eq!(
        validate_rp_id("http://app.localhost:3000", Some("localhost")).unwrap(),
        "localhost"
    );
}

#[test]
fn invalid_rp_id_and_insecure_origin_rejected_before_key_access() {
    // Public suffixes (standard & private PSL), unrelated domains, partial
    // label matches, and IP literals must all be rejected.
    for (origin, rp_id) in [
        ("https://example.co.uk", Some("co.uk")),
        ("https://example.co.uk", Some("other.com")),
        ("https://alice.github.io", Some("github.io")),
        ("https://notexample.com", Some("example.com")),
        ("https://example.de", Some("example.com")),
        ("https://127.0.0.1", None),
        ("https://[::1]", None),
        ("https://example.com", Some("127.0.0.1")),
    ] {
        assert_eq!(
            validate_rp_id(origin, rp_id).unwrap_err(),
            WebAuthnError::InvalidRpId,
            "origin={origin} rp_id={rp_id:?}"
        );
    }

    assert_eq!(
        validate_rp_id("http://example.com", None).unwrap_err(),
        WebAuthnError::InsecureOrigin
    );
    assert_eq!(
        validate_rp_id("https://example.com/path", None).unwrap_err(),
        WebAuthnError::InvalidOrigin
    );

    // Even with a corrupted private_key, invalid rpId fails BEFORE decoding key.
    let garbage_passkey = Passkey {
        credential_id: "AAAA".to_owned(),
        algorithm: PasskeyAlgorithm::Es256,
        private_key: SecretString::from("!!!not-valid-base64url!!!"),
        rp_id: "example.co.uk".to_owned(),
        rp_name: None,
        user_handle: None,
        user_name: None,
        user_display_name: None,
        sign_count: 0,
        discoverable: true,
        created_at: None,
        extra: Default::default(),
    };
    let req = WebAuthnGetRequest {
        origin: "https://example.co.uk".to_owned(),
        rp_id: Some("co.uk".to_owned()),
        client_data: ClientData::PrecomputedHash([0u8; 32]),
        allow_credentials: Vec::new(),
        user_verified: true,
    };
    assert_eq!(
        webauthn_get(&req, &garbage_passkey).unwrap_err(),
        WebAuthnError::InvalidRpId
    );

    // Stored passkey for a different rpId is also rejected before key decode.
    let wrong_rp_req = WebAuthnGetRequest {
        origin: "https://other.example".to_owned(),
        rp_id: Some("other.example".to_owned()),
        client_data: ClientData::PrecomputedHash([0u8; 32]),
        allow_credentials: Vec::new(),
        user_verified: true,
    };
    assert_eq!(
        webauthn_get(&wrong_rp_req, &garbage_passkey).unwrap_err(),
        WebAuthnError::InvalidRpId
    );
}

#[test]
fn allow_and_exclude_credentials_enforced() {
    let created = webauthn_create(&sample_create_request(
        "https://example.com",
        None,
        vec![COSE_ALG_ES256],
        true,
    ))
    .unwrap();

    assert!(is_credential_excluded(
        std::slice::from_ref(&created.passkey),
        std::slice::from_ref(&created.credential_id)
    ));
    assert!(!is_credential_excluded(
        std::slice::from_ref(&created.passkey),
        &[vec![0xFF; 32]]
    ));

    let req = WebAuthnGetRequest {
        origin: "https://example.com".to_owned(),
        rp_id: None,
        client_data: ClientData::PrecomputedHash([1u8; 32]),
        allow_credentials: vec![vec![0xFF; 32]],
        user_verified: true,
    };
    assert_eq!(
        webauthn_get(&req, &created.passkey).unwrap_err(),
        WebAuthnError::CredentialNotAllowed
    );
}

#[test]
fn unknown_algorithm_and_corrupted_key_rejected() {
    let mut created = webauthn_create(&sample_create_request(
        "https://example.com",
        None,
        vec![COSE_ALG_ES256],
        true,
    ))
    .unwrap();
    let req = WebAuthnGetRequest {
        origin: "https://example.com".to_owned(),
        rp_id: None,
        client_data: ClientData::PrecomputedHash([2u8; 32]),
        allow_credentials: Vec::new(),
        user_verified: true,
    };

    created.passkey.algorithm = PasskeyAlgorithm::Other("rs256".to_owned());
    assert_eq!(
        webauthn_get(&req, &created.passkey).unwrap_err(),
        WebAuthnError::UnsupportedAlgorithm
    );

    created.passkey.algorithm = PasskeyAlgorithm::Es256;
    created.passkey.private_key = SecretString::from("AAAA");
    assert_eq!(
        webauthn_get(&req, &created.passkey).unwrap_err(),
        WebAuthnError::InvalidPrivateKey
    );
}

#[test]
fn debug_output_never_leaks_private_key() {
    let created = webauthn_create(&sample_create_request(
        "https://example.com",
        None,
        vec![COSE_ALG_ES256],
        true,
    ))
    .unwrap();
    let debug = format!("{created:?}");
    assert_eq!(debug, "WebAuthnCreateResponse { .. }");
    assert!(!debug.contains(created.passkey.private_key.expose()));
}
