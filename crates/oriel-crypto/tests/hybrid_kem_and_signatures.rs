#![allow(clippy::unwrap_used, clippy::expect_used)]

use ed25519_dalek::{Signer as EdSigner, Verifier as EdVerifier};
use ml_dsa::{
    MlDsa65,
    common::rand_core::{TryCryptoRng, TryRng},
};
use ml_kem::{Decapsulate as MlKemDecapsulate, KeyExport as MlKemKeyExport};
use oriel_crypto::{
    CipherEnvelope, CryptoError, ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, EnvelopeContext,
    HYBRID_SIG_MLDSA_CTX, HYBRID_SIG_SUITE_V1, HYBRID_SIGNATURE_LEN, HYBRID_SIGNING_KEY_LEN,
    HYBRID_VERIFYING_KEY_LEN, HybridSignature, HybridSignatureSuite, HybridSigningKey,
    HybridVerifyingKey, KdfId, XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN, XWING_SECRET_KEY_LEN,
    XWingCiphertext, XWingPublicKey, XWingSecretKey, XWingSharedSecret,
};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

fn sample_envelope_ctx<'a>() -> EnvelopeContext<'a> {
    EnvelopeContext {
        tenant_id: "org-0193a8f0-0000-7000-8000-000000000001",
        item_id: "collection-key-01",
        field_path: "collection_key_wrap",
    }
}

/// Fixed-bytes RNG strictly for reproducing NIST ACVP hedged ML-DSA-65 `rnd` KATs.
struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, pos: 0 }
    }
}

impl TryRng for FixedRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.pos + dst.len();
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

// ============================================================================
// Published Known-Answer Tests (NIST ACVP ML-KEM-768, ML-DSA-65, RFC 8032, C2SP)
// ============================================================================

#[derive(Deserialize)]
struct AcvpMlKemFile {
    #[serde(rename = "keyGen")]
    key_gen: Vec<AcvpMlKemKeyGen>,
    encapsulation: Vec<AcvpMlKemEncaps>,
    decapsulation: Vec<AcvpMlKemDecaps>,
    #[serde(rename = "encapsulationKeyCheck")]
    ek_check: Vec<AcvpMlKemEkCheck>,
}

#[derive(Deserialize)]
struct AcvpMlKemKeyGen {
    #[serde(rename = "tcId")]
    tc_id: u32,
    d: String,
    z: String,
    ek: String,
    dk: String,
}

#[derive(Deserialize)]
struct AcvpMlKemEncaps {
    #[serde(rename = "tcId")]
    tc_id: u32,
    ek: String,
    m: String,
    c: String,
    k: String,
}

#[derive(Deserialize)]
struct AcvpMlKemDecaps {
    #[serde(rename = "tcId")]
    tc_id: u32,
    dk: String,
    c: String,
    k: String,
}

#[derive(Deserialize)]
struct AcvpMlKemEkCheck {
    #[serde(rename = "tcId")]
    tc_id: u32,
    ek: String,
    #[serde(rename = "testPassed")]
    test_passed: bool,
}

#[test]
#[allow(deprecated)]
fn hybrid_acvp_ml_kem_768_kat_vectors() {
    use ml_kem::ExpandedKeyEncoding;
    use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};

    let data: AcvpMlKemFile =
        serde_json::from_str(include_str!("../../../test-vectors/acvp_ml_kem_768.json")).unwrap();

    // 1. KeyGen
    for tc in &data.key_gen {
        let mut seed_vec = decode_hex(&tc.d);
        seed_vec.extend_from_slice(&decode_hex(&tc.z));
        let seed: [u8; 64] = seed_vec.try_into().unwrap();
        let dk = DecapsulationKey::from_seed(seed.into());
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            decode_hex(&tc.ek).as_slice(),
            "ML-KEM-768 keyGen tc {} ek mismatch",
            tc.tc_id
        );
        assert_eq!(
            dk.to_expanded_bytes().as_slice(),
            decode_hex(&tc.dk).as_slice(),
            "ML-KEM-768 keyGen tc {} dk mismatch",
            tc.tc_id
        );
    }

    // 2. Encapsulation
    for tc in &data.encapsulation {
        let ek_bytes: [u8; 1184] = decode_hex(&tc.ek).try_into().unwrap();
        let m_bytes: [u8; 32] = decode_hex(&tc.m).try_into().unwrap();
        let ek = EncapsulationKey::new(&ek_bytes.into()).unwrap();
        let (ct, ss) = ek.encapsulate_deterministic(&m_bytes.into());
        assert_eq!(
            ct.as_slice(),
            decode_hex(&tc.c).as_slice(),
            "ML-KEM-768 encaps tc {} ciphertext mismatch",
            tc.tc_id
        );
        assert_eq!(
            ss.as_slice(),
            decode_hex(&tc.k).as_slice(),
            "ML-KEM-768 encaps tc {} shared secret mismatch",
            tc.tc_id
        );
    }

    // 3. Decapsulation
    for tc in &data.decapsulation {
        let dk_bytes: [u8; 2400] = decode_hex(&tc.dk).try_into().unwrap();
        let ct_bytes: [u8; 1088] = decode_hex(&tc.c).try_into().unwrap();
        let dk = DecapsulationKey::from_expanded_bytes(&dk_bytes.into()).unwrap();
        let ss = dk.decapsulate(&ct_bytes.into());
        assert_eq!(
            ss.as_slice(),
            decode_hex(&tc.k).as_slice(),
            "ML-KEM-768 decaps tc {} shared secret mismatch",
            tc.tc_id
        );
    }

    // 4. Encapsulation Key Check (passing & failing modulus checks, also verified via XWingPublicKey)
    let mut saw_pass = false;
    let mut saw_fail = false;
    for tc in &data.ek_check {
        let ek_bytes: [u8; 1184] = decode_hex(&tc.ek).try_into().unwrap();
        let res = EncapsulationKey::new(&ek_bytes.into());
        assert_eq!(
            res.is_ok(),
            tc.test_passed,
            "ML-KEM-768 ekCheck tc {} mismatch",
            tc.tc_id
        );

        // Confirm XWingPublicKey::from_bytes enforces the exact same FIPS 203 §7.2 check
        let mut xwing_pk = Vec::with_capacity(XWING_PUBLIC_KEY_LEN);
        xwing_pk.extend_from_slice(&ek_bytes);
        xwing_pk.extend_from_slice(&[7u8; 32]);
        let xwing_res = XWingPublicKey::from_bytes(&xwing_pk);
        assert_eq!(
            xwing_res.is_ok(),
            tc.test_passed,
            "XWingPublicKey::from_bytes ekCheck tc {} mismatch",
            tc.tc_id
        );
        if tc.test_passed {
            saw_pass = true;
        } else {
            saw_fail = true;
            assert!(matches!(xwing_res, Err(CryptoError::InvalidPublicKey(_))));
        }
    }
    assert!(saw_pass && saw_fail);
}

#[derive(Deserialize)]
struct AcvpMlDsaFile {
    #[serde(rename = "keyGen")]
    key_gen: Vec<AcvpMlDsaKeyGen>,
    #[serde(rename = "sigGenDeterministic")]
    sig_gen_det: Vec<AcvpMlDsaSigGenDet>,
    #[serde(rename = "sigGenHedged")]
    sig_gen_hedged: Vec<AcvpMlDsaSigGenHedged>,
    #[serde(rename = "sigVer")]
    sig_ver: Vec<AcvpMlDsaSigVer>,
}

#[derive(Deserialize)]
struct AcvpMlDsaKeyGen {
    #[serde(rename = "tcId")]
    tc_id: u32,
    seed: String,
    pk: String,
    sk: String,
}

#[derive(Deserialize)]
struct AcvpMlDsaSigGenDet {
    #[serde(rename = "tcId")]
    tc_id: u32,
    sk: String,
    message: String,
    context: String,
    signature: String,
}

#[derive(Deserialize)]
struct AcvpMlDsaSigGenHedged {
    #[serde(rename = "tcId")]
    tc_id: u32,
    sk: String,
    message: String,
    context: String,
    rnd: String,
    signature: String,
}

#[derive(Deserialize)]
struct AcvpMlDsaSigVer {
    #[serde(rename = "tcId")]
    tc_id: u32,
    pk: String,
    message: String,
    context: String,
    signature: String,
    #[serde(rename = "testPassed")]
    test_passed: bool,
}

#[test]
#[allow(deprecated)]
fn hybrid_acvp_ml_dsa_65_kat_vectors() {
    let data: AcvpMlDsaFile =
        serde_json::from_str(include_str!("../../../test-vectors/acvp_ml_dsa_65.json")).unwrap();

    // 1. KeyGen
    for tc in &data.key_gen {
        let seed: [u8; 32] = decode_hex(&tc.seed).try_into().unwrap();
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed.into());
        assert_eq!(
            sk.as_ref().encode().as_slice(),
            decode_hex(&tc.pk).as_slice(),
            "ML-DSA-65 keyGen tc {} pk mismatch",
            tc.tc_id
        );
        assert_eq!(
            sk.expanded_key().to_expanded().as_slice(),
            decode_hex(&tc.sk).as_slice(),
            "ML-DSA-65 keyGen tc {} sk mismatch",
            tc.tc_id
        );
    }

    // 2. SigGen deterministic (external pure with context)
    for tc in &data.sig_gen_det {
        let sk_bytes: [u8; 4032] = decode_hex(&tc.sk).try_into().unwrap();
        let esk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(&sk_bytes.into());
        let msg = decode_hex(&tc.message);
        let ctx = decode_hex(&tc.context);
        let sig = esk.sign_deterministic(&msg, &ctx).unwrap();
        assert_eq!(
            sig.encode().as_slice(),
            decode_hex(&tc.signature).as_slice(),
            "ML-DSA-65 sigGen deterministic tc {} mismatch",
            tc.tc_id
        );
    }

    // 3. SigGen hedged (external pure with context and explicit rnd)
    for tc in &data.sig_gen_hedged {
        let sk_bytes: [u8; 4032] = decode_hex(&tc.sk).try_into().unwrap();
        let esk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(&sk_bytes.into());
        let msg = decode_hex(&tc.message);
        let ctx = decode_hex(&tc.context);
        let mut rng = FixedRng::new(decode_hex(&tc.rnd));
        let sig = esk.sign_randomized(&msg, &ctx, &mut rng).unwrap();
        assert_eq!(
            sig.encode().as_slice(),
            decode_hex(&tc.signature).as_slice(),
            "ML-DSA-65 sigGen hedged tc {} mismatch",
            tc.tc_id
        );
    }

    // 4. SigVer (external pure — both passing and failing cases)
    let mut saw_pass = false;
    let mut saw_fail = false;
    for tc in &data.sig_ver {
        let pk_bytes: [u8; 1952] = decode_hex(&tc.pk).try_into().unwrap();
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk_bytes.into());
        let msg = decode_hex(&tc.message);
        let ctx = decode_hex(&tc.context);
        let sig_bytes = decode_hex(&tc.signature);

        let verified = ml_dsa::Signature::<MlDsa65>::try_from(sig_bytes.as_slice())
            .map(|sig| vk.verify_with_context(&msg, &ctx, &sig))
            .unwrap_or(false);

        assert_eq!(
            verified, tc.test_passed,
            "ML-DSA-65 sigVer tc {} expected {}",
            tc.tc_id, tc.test_passed
        );
        if tc.test_passed {
            saw_pass = true;
        } else {
            saw_fail = true;
        }
    }
    assert!(saw_pass && saw_fail);
}

#[derive(Deserialize)]
struct Ed25519VectorsFile {
    rfc8032: Vec<Rfc8032Vector>,
    c2sp_strict: Vec<C2spStrictVector>,
}

#[derive(Deserialize)]
struct Rfc8032Vector {
    name: String,
    secret_key: String,
    public_key: String,
    message: String,
    signature: String,
}

#[derive(Deserialize)]
struct C2spStrictVector {
    number: u32,
    public_key: String,
    signature: String,
    message_utf8: String,
    flags: Vec<String>,
    expect_strict_valid: bool,
}

#[test]
fn hybrid_ed25519_rfc8032_and_strict_verification_kat_vectors() {
    let data: Ed25519VectorsFile = serde_json::from_str(include_str!(
        "../../../test-vectors/ed25519_rfc8032_and_strict.json"
    ))
    .unwrap();

    // 1. All 5 RFC 8032 Section 7.1 Ed25519 vectors
    assert_eq!(data.rfc8032.len(), 5);
    for v in &data.rfc8032 {
        let sk_bytes: [u8; 32] = decode_hex(&v.secret_key).try_into().unwrap();
        let expected_pk: [u8; 32] = decode_hex(&v.public_key).try_into().unwrap();
        let msg = decode_hex(&v.message);
        let expected_sig: [u8; 64] = decode_hex(&v.signature).try_into().unwrap();

        let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let vk = sk.verifying_key();
        assert_eq!(vk.as_bytes(), &expected_pk, "{} pk mismatch", v.name);

        let sig = sk.sign(&msg);
        assert_eq!(sig.to_bytes(), expected_sig, "{} sig mismatch", v.name);
        vk.verify_strict(&msg, &sig)
            .expect("RFC 8032 vector must pass verify_strict");

        // Non-canonical scalar s >= L (setting top byte of s to 0xFF) must be rejected
        let mut bad_s = expected_sig;
        bad_s[63] = 0xFF;
        let bad_sig = ed25519_dalek::Signature::from_bytes(&bad_s);
        assert!(vk.verify_strict(&msg, &bad_sig).is_err());
    }

    // 2. C2SP CCTV strict edge-case vectors
    let mut saw_valid = false;
    let mut saw_strict_rejected = false;
    for v in &data.c2sp_strict {
        let pk_bytes: [u8; 32] = decode_hex(&v.public_key).try_into().unwrap();
        let sig_bytes: [u8; 64] = decode_hex(&v.signature).try_into().unwrap();
        let msg = v.message_utf8.as_bytes();

        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);

        let strict_ok = vk.verify_strict(msg, &sig).is_ok();
        assert_eq!(
            strict_ok, v.expect_strict_valid,
            "C2SP #{} (flags={:?}) verify_strict mismatch",
            v.number, v.flags
        );

        // Verify our HybridVerifyingKey::from_bytes rejects small-order and
        // non-canonical Ed25519 public keys at decode time.
        let mut hybrid_vk_wire = vec![0u8; HYBRID_VERIFYING_KEY_LEN];
        hybrid_vk_wire[0] = HYBRID_SIG_SUITE_V1;
        hybrid_vk_wire[1..1 + ED25519_PUBLIC_KEY_LEN].copy_from_slice(&pk_bytes);
        let hybrid_decode = HybridVerifyingKey::from_bytes(&hybrid_vk_wire);
        if v.flags
            .iter()
            .any(|f| f == "low_order_A" || f == "non_canonical_A")
        {
            assert!(
                matches!(hybrid_decode, Err(CryptoError::InvalidPublicKey(_))),
                "C2SP #{} (flags={:?}) should be rejected by HybridVerifyingKey::from_bytes",
                v.number,
                v.flags
            );
        } else if v.expect_strict_valid {
            assert!(hybrid_decode.is_ok());
        }

        if v.expect_strict_valid {
            saw_valid = true;
        } else {
            saw_strict_rejected = true;
        }
    }
    assert!(saw_valid && saw_strict_rejected);
}

/// The C2SP non-canonical keys are also small-order, so the weak-key check
/// rejects them first. These are full-order points whose y coordinate is
/// encoded as `p + y`, which only the canonical-encoding check can catch.
#[test]
fn hybrid_verifying_key_rejects_non_canonical_full_order_ed25519_keys() {
    let decode = |ed25519: &[u8; 32]| {
        let mut wire = vec![0u8; HYBRID_VERIFYING_KEY_LEN];
        wire[0] = HYBRID_SIG_SUITE_V1;
        wire[1..1 + ED25519_PUBLIC_KEY_LEN].copy_from_slice(ed25519);
        HybridVerifyingKey::from_bytes(&wire)
    };

    let mut covered = 0;
    for y in 0u8..19 {
        // p = 2^255 - 19, so p + y is 0xED + y followed by 0xFF.. and 0x7F.
        let mut non_canonical = [0xFFu8; 32];
        non_canonical[0] = 0xED + y;
        non_canonical[31] = 0x7F;
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&non_canonical) else {
            continue; // not a point on the curve
        };
        if key.is_weak() {
            continue;
        }
        covered += 1;
        assert!(matches!(
            decode(&non_canonical),
            Err(CryptoError::InvalidPublicKey(_))
        ));

        // The same point in its canonical encoding is accepted.
        let mut canonical = [0u8; 32];
        canonical[0] = y;
        assert!(decode(&canonical).is_ok());
    }
    assert!(covered > 0, "no full-order non-canonical point was tested");
}

// ============================================================================
// X-Wing Hybrid KEM Behavior Tests
// ============================================================================

#[test]
fn hybrid_xwing_round_trip_and_cipher_envelope_integration() {
    let sk = XWingSecretKey::generate().unwrap();
    let sk_reloaded = XWingSecretKey::from_seed_bytes(sk.expose_seed()).unwrap();
    assert_eq!(sk, sk_reloaded);

    let pk = sk.public_key();
    let pk_wire = pk.to_bytes();
    assert_eq!(pk_wire.len(), XWING_PUBLIC_KEY_LEN);
    let pk_decoded = XWingPublicKey::from_bytes(&pk_wire).unwrap();
    assert_eq!(pk, pk_decoded);

    let (ct, ss_sender) = pk_decoded.encapsulate().unwrap();
    let ct_wire = ct.to_bytes();
    assert_eq!(ct_wire.len(), XWING_CIPHERTEXT_LEN);
    let ct_decoded = XWingCiphertext::from_bytes(&ct_wire).unwrap();
    assert_eq!(ct, ct_decoded);

    let ss_receiver = sk_reloaded.decapsulate(&ct_decoded);
    assert_eq!(ss_sender, ss_receiver);

    // Derive WrappingKey via HKDF-SHA-512 and seal/open a CipherEnvelope
    let purpose = "pk-org-collection-key-wrap-v1";
    let sender_wk = ss_sender
        .derive_wrapping_key(purpose, &pk_decoded, &ct_decoded)
        .unwrap();
    let receiver_wk = ss_receiver
        .derive_wrapping_key(purpose, &pk, &ct_decoded)
        .unwrap();
    assert_eq!(sender_wk, receiver_wk);

    let env_ctx = sample_envelope_ctx();
    let plaintext = b"shared-collection-secret-key-material";
    let envelope = CipherEnvelope::seal(&sender_wk, KdfId::None, env_ctx, plaintext).unwrap();
    let opened = envelope.open(&receiver_wk, env_ctx).unwrap();
    assert_eq!(opened.expose(), plaintext);

    // Wrong purpose label yields a different key -> CipherEnvelope::open fails
    let wrong_purpose_wk = ss_receiver
        .derive_wrapping_key("pk-emergency-access-v1", &pk, &ct_decoded)
        .unwrap();
    assert_ne!(sender_wk, wrong_purpose_wk);
    assert_eq!(
        envelope.open(&wrong_purpose_wk, env_ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrong recipient public key bound into HKDF yields a different key
    let other_pk = XWingSecretKey::generate().unwrap().public_key();
    let wrong_oriel_wk = ss_receiver
        .derive_wrapping_key(purpose, &other_pk, &ct_decoded)
        .unwrap();
    assert_ne!(sender_wk, wrong_oriel_wk);
    assert_eq!(
        envelope.open(&wrong_oriel_wk, env_ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrong ciphertext bound into HKDF yields a different key (even with same shared secret)
    let mut alt_ct_bytes = ct_decoded.to_bytes();
    alt_ct_bytes[0] ^= 0x01;
    let alt_ct = XWingCiphertext::from_bytes(&alt_ct_bytes).unwrap();
    let wrong_ct_wk = ss_receiver
        .derive_wrapping_key(purpose, &pk, &alt_ct)
        .unwrap();
    assert_ne!(sender_wk, wrong_ct_wk);
    assert_eq!(
        envelope.open(&wrong_ct_wk, env_ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // derive_subkey is domain-separated from derive_wrapping_key even for identical purpose
    let subkey = ss_sender
        .derive_subkey::<32>(purpose, &pk_decoded, &ct_decoded)
        .unwrap();
    assert_ne!(subkey.expose(), sender_wk.expose());

    // Invalid purpose lengths and zero-length subkey rejected
    assert!(matches!(
        ss_sender.derive_wrapping_key("", &pk, &ct),
        Err(CryptoError::InvalidContext(_))
    ));
    let max_purpose = "a".repeat(255);
    assert!(
        ss_sender
            .derive_wrapping_key(&max_purpose, &pk, &ct)
            .is_ok()
    );
    let over_purpose = "a".repeat(256);
    assert!(matches!(
        ss_sender.derive_wrapping_key(&over_purpose, &pk, &ct),
        Err(CryptoError::InvalidContext(_))
    ));
    assert_eq!(
        ss_sender.derive_subkey::<0>(purpose, &pk, &ct).unwrap_err(),
        CryptoError::KeyDerivationFailed
    );
}

#[test]
fn hybrid_xwing_ciphertext_tamper_triggers_implicit_rejection_and_aead_failure() {
    let sk = XWingSecretKey::generate().unwrap();
    let pk = sk.public_key();
    let (ct, ss_sender) = pk.encapsulate().unwrap();
    let purpose = "pk-org-collection-key-wrap-v1";
    let sender_wk = ss_sender.derive_wrapping_key(purpose, &pk, &ct).unwrap();
    let env_ctx = sample_envelope_ctx();
    let envelope =
        CipherEnvelope::seal(&sender_wk, KdfId::None, env_ctx, b"top-secret-collection").unwrap();

    // Tamper with ML-KEM-768 portion (first, middle, last byte of 0..1088) and
    // X25519 portion (first and last byte of 1088..1120).
    for offset in [0usize, 544, 1087, 1088, 1119] {
        let mut tampered_bytes = ct.to_bytes();
        tampered_bytes[offset] ^= 0x80;
        let tampered_ct = XWingCiphertext::from_bytes(&tampered_bytes).unwrap();

        let ss_tampered = sk.decapsulate(&tampered_ct);
        assert_ne!(
            ss_tampered, ss_sender,
            "tampered ciphertext at offset {offset} unexpectedly matched shared secret"
        );

        let wk_tampered = ss_tampered
            .derive_wrapping_key(purpose, &pk, &tampered_ct)
            .unwrap();
        assert_eq!(
            envelope.open(&wk_tampered, env_ctx).unwrap_err(),
            CryptoError::DecryptionFailed,
            "CipherEnvelope::open unexpectedly succeeded for tampered ct at offset {offset}"
        );
    }

    // Non-contributory all-zero X25519 share triggers implicit rejection and fails AEAD
    let mut zero_x25519 = ct.to_bytes();
    zero_x25519[1088..1120].fill(0);
    let ct_zero_x = XWingCiphertext::from_bytes(&zero_x25519).unwrap();
    let ss_zero_x = sk.decapsulate(&ct_zero_x);
    assert_ne!(ss_zero_x, ss_sender);
    let wk_zero_x = ss_zero_x
        .derive_wrapping_key(purpose, &pk, &ct_zero_x)
        .unwrap();
    assert_eq!(
        envelope.open(&wk_zero_x, env_ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn hybrid_xwing_strict_decoding_truncations_and_trailing_bytes() {
    let sk = XWingSecretKey::generate().unwrap();
    let pk = sk.public_key();
    let (ct, _) = pk.encapsulate().unwrap();

    let seed_wire = sk.expose_seed().to_vec();
    for cut in 0..XWING_SECRET_KEY_LEN {
        assert_eq!(
            XWingSecretKey::from_seed_bytes(&seed_wire[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: XWING_SECRET_KEY_LEN,
                actual: cut,
            }
        );
    }
    let mut seed_trailing = seed_wire.clone();
    seed_trailing.push(0x00);
    assert_eq!(
        XWingSecretKey::from_seed_bytes(&seed_trailing).unwrap_err(),
        CryptoError::InvalidLength {
            expected: XWING_SECRET_KEY_LEN,
            actual: XWING_SECRET_KEY_LEN + 1,
        }
    );

    let pk_wire = pk.to_bytes();
    for cut in 0..XWING_PUBLIC_KEY_LEN {
        assert_eq!(
            XWingPublicKey::from_bytes(&pk_wire[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: XWING_PUBLIC_KEY_LEN,
                actual: cut,
            }
        );
    }
    let mut pk_trailing = pk_wire.clone();
    pk_trailing.push(0x00);
    assert_eq!(
        XWingPublicKey::from_bytes(&pk_trailing).unwrap_err(),
        CryptoError::InvalidLength {
            expected: XWING_PUBLIC_KEY_LEN,
            actual: XWING_PUBLIC_KEY_LEN + 1,
        }
    );

    // Invalid ML-KEM-768 modulus (0xFFF > 3329) rejected with InvalidPublicKey
    let bad_mlkem_pk = vec![0xFFu8; XWING_PUBLIC_KEY_LEN];
    assert!(matches!(
        XWingPublicKey::from_bytes(&bad_mlkem_pk),
        Err(CryptoError::InvalidPublicKey(_))
    ));

    let ct_wire = ct.to_bytes();
    for cut in 0..XWING_CIPHERTEXT_LEN {
        assert_eq!(
            XWingCiphertext::from_bytes(&ct_wire[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: XWING_CIPHERTEXT_LEN,
                actual: cut,
            }
        );
    }
    let mut ct_trailing = ct_wire.clone();
    ct_trailing.push(0x00);
    assert_eq!(
        XWingCiphertext::from_bytes(&ct_trailing).unwrap_err(),
        CryptoError::InvalidLength {
            expected: XWING_CIPHERTEXT_LEN,
            actual: XWING_CIPHERTEXT_LEN + 1,
        }
    );
}

// ============================================================================
// Hybrid Signature (Ed25519 + ML-DSA-65) Behavior Tests
// ============================================================================

#[test]
fn hybrid_signature_round_trip_hedged_and_context_boundaries() {
    let sk = HybridSigningKey::generate().unwrap();
    let seed_bytes = sk.to_seed_bytes();
    assert_eq!(seed_bytes.expose()[0], HYBRID_SIG_SUITE_V1);

    let sk_reloaded = HybridSigningKey::from_bytes(seed_bytes.expose()).unwrap();
    assert_eq!(sk, sk_reloaded);

    let vk = sk.verifying_key();
    assert_eq!(vk.suite(), HybridSignatureSuite::Ed25519MlDsa65);
    let vk_wire = vk.to_bytes();
    assert_eq!(vk_wire.len(), HYBRID_VERIFYING_KEY_LEN);
    let vk_decoded = HybridVerifyingKey::from_bytes(&vk_wire).unwrap();
    assert_eq!(vk, vk_decoded);

    let ctx = "pk-agent-grant-v1";
    for msg in [
        &b""[..],
        &b"grant:pk_ref:0193a8f0:api.example.com"[..],
        &vec![0xAB; 65_536][..],
    ] {
        let sig = sk.sign(ctx, msg).unwrap();
        assert_eq!(sig.suite(), HybridSignatureSuite::Ed25519MlDsa65);
        let sig_wire = sig.to_bytes();
        assert_eq!(sig_wire.len(), HYBRID_SIGNATURE_LEN);
        let sig_decoded = HybridSignature::from_bytes(&sig_wire).unwrap();
        assert_eq!(sig, sig_decoded);
        vk_decoded.verify(ctx, msg, &sig_decoded).unwrap();
    }

    // Hedged ML-DSA-65 signing produces distinct ML-DSA-65 signatures across calls
    // on identical (sk, ctx, msg), while both verify.
    let msg = b"hedged-signing-check";
    let sig_a = sk.sign(ctx, msg).unwrap();
    let sig_b = sk.sign(ctx, msg).unwrap();
    let a_bytes = sig_a.to_bytes();
    let b_bytes = sig_b.to_bytes();
    // Ed25519 half is deterministic
    assert_eq!(
        &a_bytes[1..1 + ED25519_SIGNATURE_LEN],
        &b_bytes[1..1 + ED25519_SIGNATURE_LEN]
    );
    // ML-DSA-65 half is hedged with fresh 32-byte OS CSPRNG randomness
    assert_ne!(
        &a_bytes[1 + ED25519_SIGNATURE_LEN..],
        &b_bytes[1 + ED25519_SIGNATURE_LEN..]
    );
    vk.verify(ctx, msg, &sig_a).unwrap();
    vk.verify(ctx, msg, &sig_b).unwrap();

    // Context boundaries: empty and > 255 bytes rejected; 255 bytes accepted.
    assert!(matches!(
        sk.sign("", msg),
        Err(CryptoError::InvalidContext(_))
    ));
    assert!(matches!(
        vk.verify("", msg, &sig_a),
        Err(CryptoError::InvalidContext(_))
    ));
    let ctx_255 = "c".repeat(255);
    let sig_255 = sk.sign(&ctx_255, msg).unwrap();
    vk.verify(&ctx_255, msg, &sig_255).unwrap();

    let ctx_256 = "c".repeat(256);
    assert!(matches!(
        sk.sign(&ctx_256, msg),
        Err(CryptoError::InvalidContext(_))
    ));
    assert!(matches!(
        vk.verify(&ctx_256, msg, &sig_255),
        Err(CryptoError::InvalidContext(_))
    ));
}

#[test]
fn hybrid_signature_rejects_each_half_tampered_swapped_wrong_ctx_msg_or_key() {
    let sk_a = HybridSigningKey::generate().unwrap();
    let vk_a = sk_a.verifying_key();
    let sk_b = HybridSigningKey::generate().unwrap();
    let vk_b = sk_b.verifying_key();

    let ctx = "pk-agent-grant-v1";
    let msg1 = b"message-one";
    let msg2 = b"message-two";

    let sig_a1 = sk_a.sign(ctx, msg1).unwrap();
    let sig_a2 = sk_a.sign(ctx, msg2).unwrap();
    let sig_b1 = sk_b.sign(ctx, msg1).unwrap();

    let sig_a1_bytes = sig_a1.to_bytes();
    let sig_a2_bytes = sig_a2.to_bytes();
    let sig_b1_bytes = sig_b1.to_bytes();

    // 1. Alter Ed25519 half only (R byte, s byte, non-canonical s = 0xFF..FF, small-order R = identity)
    let ed_tampers: [fn(&mut [u8]); 4] = [
        |b| b[1] ^= 0x01,
        |b| b[1 + 32] ^= 0x01,
        |b| b[1 + 32..1 + 64].fill(0xFF),
        |b| {
            b[1..1 + 32].fill(0);
            b[1] = 1; // canonical identity point (order 1, small-order R)
        },
    ];
    for mutate in ed_tampers {
        let mut bytes = sig_a1_bytes.clone();
        mutate(&mut bytes);
        let bad = HybridSignature::from_bytes(&bytes).unwrap();
        assert_eq!(
            vk_a.verify(ctx, msg1, &bad).unwrap_err(),
            CryptoError::SignatureVerificationFailed
        );
    }

    // 2. Alter ML-DSA-65 half only (c_tilde, z, hint tail -> invalid sigDecode)
    for offset in [
        1 + ED25519_SIGNATURE_LEN,       // start of c_tilde
        1 + ED25519_SIGNATURE_LEN + 100, // inside z
        HYBRID_SIGNATURE_LEN - 1,        // hint omega tail
    ] {
        let mut bytes = sig_a1_bytes.clone();
        bytes[offset] ^= 0xFF;
        let bad = HybridSignature::from_bytes(&bytes).unwrap();
        assert_eq!(
            vk_a.verify(ctx, msg1, &bad).unwrap_err(),
            CryptoError::SignatureVerificationFailed
        );
    }

    // 3. Swap halves between two valid signatures (same key different messages, and different keys same message)
    let swap_cases = [
        (&sig_a1_bytes, &sig_a2_bytes),
        (&sig_a2_bytes, &sig_a1_bytes),
        (&sig_a1_bytes, &sig_b1_bytes),
        (&sig_b1_bytes, &sig_a1_bytes),
    ];
    for (ed_src, mldsa_src) in swap_cases {
        let mut mixed = vec![0u8; HYBRID_SIGNATURE_LEN];
        mixed[0] = HYBRID_SIG_SUITE_V1;
        mixed[1..1 + ED25519_SIGNATURE_LEN].copy_from_slice(&ed_src[1..1 + ED25519_SIGNATURE_LEN]);
        mixed[1 + ED25519_SIGNATURE_LEN..].copy_from_slice(&mldsa_src[1 + ED25519_SIGNATURE_LEN..]);
        let mixed_sig = HybridSignature::from_bytes(&mixed).unwrap();
        assert_eq!(
            vk_a.verify(ctx, msg1, &mixed_sig).unwrap_err(),
            CryptoError::SignatureVerificationFailed
        );
    }

    // 4. Wrong context (cross-purpose replay)
    assert_eq!(
        vk_a.verify("pk-org-trust-v1", msg1, &sig_a1).unwrap_err(),
        CryptoError::SignatureVerificationFailed
    );

    // 5. Wrong message
    assert_eq!(
        vk_a.verify(ctx, msg2, &sig_a1).unwrap_err(),
        CryptoError::SignatureVerificationFailed
    );
    assert_eq!(
        vk_a.verify(ctx, b"message-one!", &sig_a1).unwrap_err(),
        CryptoError::SignatureVerificationFailed
    );

    // 6. Wrong key (full key, and each public-key half swapped independently)
    assert_eq!(
        vk_b.verify(ctx, msg1, &sig_a1).unwrap_err(),
        CryptoError::SignatureVerificationFailed
    );

    let vk_a_bytes = vk_a.to_bytes();
    let vk_b_bytes = vk_b.to_bytes();

    // Ed25519 from A + ML-DSA-65 from B
    let mut mixed_vk_ab = vk_a_bytes.clone();
    mixed_vk_ab[1 + ED25519_PUBLIC_KEY_LEN..]
        .copy_from_slice(&vk_b_bytes[1 + ED25519_PUBLIC_KEY_LEN..]);
    let vk_ab = HybridVerifyingKey::from_bytes(&mixed_vk_ab).unwrap();
    assert_eq!(
        vk_ab.verify(ctx, msg1, &sig_a1).unwrap_err(),
        CryptoError::SignatureVerificationFailed
    );

    // Ed25519 from B + ML-DSA-65 from A
    let mut mixed_vk_ba = vk_a_bytes.clone();
    mixed_vk_ba[1..1 + ED25519_PUBLIC_KEY_LEN]
        .copy_from_slice(&vk_b_bytes[1..1 + ED25519_PUBLIC_KEY_LEN]);
    let vk_ba = HybridVerifyingKey::from_bytes(&mixed_vk_ba).unwrap();
    assert_eq!(
        vk_ba.verify(ctx, msg1, &sig_a1).unwrap_err(),
        CryptoError::SignatureVerificationFailed
    );
}

#[test]
fn hybrid_signature_stripped_components_do_not_verify_standalone() {
    let sk = HybridSigningKey::generate().unwrap();
    let vk = sk.verifying_key();
    let ctx = "pk-org-trust-v1";
    let msg = b"standalone-stripping-defense-payload";

    let sig = sk.sign(ctx, msg).unwrap();
    let vk_bytes = vk.to_bytes();
    let sig_bytes = sig.to_bytes();

    // Strip Ed25519 public key and signature and attempt standalone verification on `msg`
    let ed_pk_arr: [u8; 32] = vk_bytes[1..1 + ED25519_PUBLIC_KEY_LEN].try_into().unwrap();
    let ed_sig_arr: [u8; 64] = sig_bytes[1..1 + ED25519_SIGNATURE_LEN].try_into().unwrap();
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk_arr).unwrap();
    let ed_sig = ed25519_dalek::Signature::from_bytes(&ed_sig_arr);

    assert!(ed_vk.verify(msg, &ed_sig).is_err());
    assert!(ed_vk.verify_strict(msg, &ed_sig).is_err());

    // Strip ML-DSA-65 public key and signature and attempt standalone verification on `msg`
    let mldsa_pk_arr: [u8; 1952] = vk_bytes[1 + ED25519_PUBLIC_KEY_LEN..].try_into().unwrap();
    let mldsa_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&mldsa_pk_arr.into());
    let mldsa_sig =
        ml_dsa::Signature::<MlDsa65>::try_from(&sig_bytes[1 + ED25519_SIGNATURE_LEN..]).unwrap();

    assert!(!mldsa_vk.verify_with_context(msg, b"", &mldsa_sig));
    assert!(!mldsa_vk.verify_with_context(msg, ctx.as_bytes(), &mldsa_sig));
    assert!(!mldsa_vk.verify_with_context(msg, HYBRID_SIG_MLDSA_CTX.as_bytes(), &mldsa_sig));
}

#[test]
fn hybrid_signature_strict_decoding_truncations_trailing_and_unknown_suites() {
    let sk = HybridSigningKey::generate().unwrap();
    let vk = sk.verifying_key();
    let sig = sk.sign("pk-device-identity-v1", b"device-1").unwrap();

    let sk_wire = sk.to_seed_bytes();
    let sk_bytes = sk_wire.expose();
    let vk_bytes = vk.to_bytes();
    let sig_bytes = sig.to_bytes();

    // Every single prefix truncation 0..len
    for cut in 0..HYBRID_SIGNING_KEY_LEN {
        assert_eq!(
            HybridSigningKey::from_bytes(&sk_bytes[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: HYBRID_SIGNING_KEY_LEN,
                actual: cut,
            }
        );
    }
    for cut in 0..HYBRID_VERIFYING_KEY_LEN {
        assert_eq!(
            HybridVerifyingKey::from_bytes(&vk_bytes[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: HYBRID_VERIFYING_KEY_LEN,
                actual: cut,
            }
        );
    }
    for cut in 0..HYBRID_SIGNATURE_LEN {
        assert_eq!(
            HybridSignature::from_bytes(&sig_bytes[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: HYBRID_SIGNATURE_LEN,
                actual: cut,
            }
        );
    }

    // Trailing byte on each encoding
    let mut sk_trail = sk_bytes.to_vec();
    sk_trail.push(0x00);
    assert_eq!(
        HybridSigningKey::from_bytes(&sk_trail).unwrap_err(),
        CryptoError::InvalidLength {
            expected: HYBRID_SIGNING_KEY_LEN,
            actual: HYBRID_SIGNING_KEY_LEN + 1,
        }
    );

    let mut vk_trail = vk_bytes.clone();
    vk_trail.push(0x00);
    assert_eq!(
        HybridVerifyingKey::from_bytes(&vk_trail).unwrap_err(),
        CryptoError::InvalidLength {
            expected: HYBRID_VERIFYING_KEY_LEN,
            actual: HYBRID_VERIFYING_KEY_LEN + 1,
        }
    );

    let mut sig_trail = sig_bytes.clone();
    sig_trail.push(0x00);
    assert_eq!(
        HybridSignature::from_bytes(&sig_trail).unwrap_err(),
        CryptoError::InvalidLength {
            expected: HYBRID_SIGNATURE_LEN,
            actual: HYBRID_SIGNATURE_LEN + 1,
        }
    );

    // Unknown suite identifiers rejected with typed UnsupportedSignatureSuite
    for bad_suite in [0u8, 2, 42, 255] {
        let mut bad_sk = sk_bytes.to_vec();
        bad_sk[0] = bad_suite;
        assert_eq!(
            HybridSigningKey::from_bytes(&bad_sk).unwrap_err(),
            CryptoError::UnsupportedSignatureSuite(bad_suite)
        );

        let mut bad_vk = vk_bytes.clone();
        bad_vk[0] = bad_suite;
        assert_eq!(
            HybridVerifyingKey::from_bytes(&bad_vk).unwrap_err(),
            CryptoError::UnsupportedSignatureSuite(bad_suite)
        );

        let mut bad_sig = sig_bytes.clone();
        bad_sig[0] = bad_suite;
        assert_eq!(
            HybridSignature::from_bytes(&bad_sig).unwrap_err(),
            CryptoError::UnsupportedSignatureSuite(bad_suite)
        );
    }
}

// ============================================================================
// Memory Hygiene, Debug Redaction & Small-Stack Safety Tests
// ============================================================================

#[test]
fn hybrid_debug_output_never_contains_secret_bytes_and_zeroizes_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<XWingSecretKey>();
    assert_zeroize_on_drop::<XWingSharedSecret>();
    assert_zeroize_on_drop::<HybridSigningKey>();

    let sentinel: [u8; 32] = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x13, 0x37, 0x42, 0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
        0x32, 0x10,
    ];
    let mut xwing_sk = XWingSecretKey::from_seed_bytes(&sentinel).unwrap();
    let xwing_pk = xwing_sk.public_key();
    let (ct, mut xwing_ss) = xwing_pk.encapsulate().unwrap();

    let mut hybrid_seed = vec![HYBRID_SIG_SUITE_V1];
    hybrid_seed.extend_from_slice(&sentinel);
    hybrid_seed.extend_from_slice(&sentinel);
    let mut hybrid_sk = HybridSigningKey::from_bytes(&hybrid_seed).unwrap();

    for dbg in [
        format!("{xwing_sk:?}"),
        format!("{xwing_ss:?}"),
        format!("{hybrid_sk:?}"),
    ] {
        assert!(dbg.contains("REDACTED"), "expected REDACTED in: {dbg}");
        assert!(!dbg.contains("222"), "decimal byte leaked in: {dbg}");
        assert!(!dbg.contains("dead"), "hex byte leaked in: {dbg}");
        assert!(!dbg.contains("170"), "sentinel byte leaked in: {dbg}");
    }

    // Live zeroize checks
    xwing_sk.zeroize();
    assert_eq!(xwing_sk.expose_seed(), &[0u8; XWING_SECRET_KEY_LEN]);

    hybrid_sk.zeroize();
    let zeroed_hybrid = hybrid_sk.to_seed_bytes();
    assert_eq!(&zeroed_hybrid.expose()[1..], &[0u8; 64]);

    // Zeroizing XWingSharedSecret alters derived wrapping keys
    let wk_before = xwing_ss
        .derive_wrapping_key("pk-zeroize-check-v1", &xwing_pk, &ct)
        .unwrap();
    xwing_ss.zeroize();
    let wk_after = xwing_ss
        .derive_wrapping_key("pk-zeroize-check-v1", &xwing_pk, &ct)
        .unwrap();
    assert_ne!(wk_before, wk_after);
}

#[test]
fn hybrid_kem_and_signatures_run_within_small_stack() {
    // 512 KiB stack mimics constrained WASM / iOS extension threads.
    let handle = std::thread::Builder::new()
        .name("oriel-crypto-small-stack".into())
        .stack_size(512 * 1024)
        .spawn(|| {
            // Confirm wrapper struct stack footprints stay tiny
            assert!(core::mem::size_of::<XWingPublicKey>() <= 16);
            assert!(core::mem::size_of::<XWingCiphertext>() <= 16);
            assert!(core::mem::size_of::<HybridVerifyingKey>() <= 16);
            assert!(core::mem::size_of::<HybridSignature>() <= 16);

            let kem_sk = XWingSecretKey::generate().unwrap();
            let kem_pk = kem_sk.public_key();
            let (ct, ss1) = kem_pk.encapsulate().unwrap();
            let ss2 = kem_sk.decapsulate(&ct);
            assert_eq!(ss1, ss2);
            let _wk = ss1
                .derive_wrapping_key("pk-small-stack-v1", &kem_pk, &ct)
                .unwrap();

            let sig_sk = HybridSigningKey::generate().unwrap();
            let sig_vk = sig_sk.verifying_key();
            let sig = sig_sk.sign("pk-small-stack-v1", b"hello-mobile").unwrap();
            sig_vk
                .verify("pk-small-stack-v1", b"hello-mobile", &sig)
                .unwrap();
        })
        .unwrap();

    handle.join().unwrap();
}
