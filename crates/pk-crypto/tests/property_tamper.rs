#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_arguments)]

//! Property-based tamper tests: random contexts, plaintexts, bit flips,
//! truncations and decoder fuzzing over every `pk-crypto` wire format.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use pk_crypto::{
    AccountWrap, CipherEnvelope, ClientLoginStarted, ClientRegistrationStarted, CryptoError,
    DeviceUnlockRecord, ED25519_SIGNATURE_LEN, EnvelopeContext, HybridLoginConfirmed,
    HybridLoginFinish, HybridLoginResponse, HybridLoginStart, HybridRegistrationFinish,
    HybridRegistrationResponse, HybridRegistrationStart, HybridSignature, HybridSigningKey,
    HybridVerifyingKey, KdfId, KdfParams, MIN_KDF_MEMORY_KIB, MIN_KDF_PARALLELISM,
    MLDSA65_SIGNATURE_LEN, MasterPassword, OpaqueServerRecord, OpaqueServerSetup,
    SealedSessionBlob, SecretBytes, SecretVec, SessionBlob, SessionMetadata, UserKey, WrappingKey,
    XWingCiphertext, XWingPublicKey, XWingSecretKey, derive_password_wrapping_key,
};
use proptest::prelude::*;
use zeroize::Zeroize;

const TENANT: &str = "tenant-prop";
const ITEM: &str = "item-prop";
const FIELD: &str = "item";
const PURPOSE: &str = "pk-prop-kem-wrap-v1";
const ACCOUNT: &str = "acct-prop";

fn rand_string(max_chars: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 1..=max_chars).prop_map(|cs| cs.into_iter().collect())
}

fn floor_params() -> KdfParams {
    KdfParams::new(MIN_KDF_MEMORY_KIB, 4, MIN_KDF_PARALLELISM).unwrap()
}

fn ctx<'a>(tenant: &'a str, item: &'a str, field: &'a str) -> EnvelopeContext<'a> {
    EnvelopeContext {
        tenant_id: tenant,
        item_id: item,
        field_path: field,
    }
}

fn fixture_ctx() -> EnvelopeContext<'static> {
    ctx(TENANT, ITEM, FIELD)
}

fn flip(buf: &mut [u8], bits: impl IntoIterator<Item = usize>) {
    let set: BTreeSet<usize> = bits.into_iter().map(|b| b % (buf.len() * 8)).collect();
    for p in set {
        buf[p / 8] ^= 1 << (p % 8);
    }
}

// ---------------------------------------------------------------------------
// Fixtures: all keys, signatures and OPAQUE messages are built once.
// ---------------------------------------------------------------------------

struct Fixture {
    key: WrappingKey,
    env_wire: Vec<u8>,
    kem_sk: XWingSecretKey,
    kem_pk: XWingPublicKey,
    kem_ct: XWingCiphertext,
    kem_envelope: CipherEnvelope,
    sig_sk: HybridSigningKey,
    vk: HybridVerifyingKey,
    sig_ctx: String,
    msg_a: Vec<u8>,
    sig_a: Vec<u8>,
    sig_b: Vec<u8>,
    setup: Vec<u8>,
    record: Vec<u8>,
    reg_start: Vec<u8>,
    reg_response: Vec<u8>,
    reg_finish: Vec<u8>,
    login_start: Vec<u8>,
    login_response: Vec<u8>,
    login_finish: Vec<u8>,
    login_confirmed: Vec<u8>,
    account_wrap: Vec<u8>,
    device_unlock: Vec<u8>,
    sealed_session: Vec<u8>,
    session_blob: Vec<u8>,
    kdf_params: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIX: OnceLock<Fixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let key = WrappingKey::random().unwrap();
        let envelope =
            CipherEnvelope::seal(&key, KdfId::None, fixture_ctx(), b"property-fixture").unwrap();
        let env_wire = envelope.to_bytes();

        let kem_sk = XWingSecretKey::generate().unwrap();
        let kem_pk = kem_sk.public_key();
        let (kem_ct, ss) = kem_pk.encapsulate().unwrap();
        let kem_key = ss.derive_wrapping_key(PURPOSE, &kem_pk, &kem_ct).unwrap();
        let kem_envelope =
            CipherEnvelope::seal(&kem_key, KdfId::None, fixture_ctx(), b"kem-fixture").unwrap();

        let sig_sk = HybridSigningKey::generate().unwrap();
        let vk = sig_sk.verifying_key();
        let sig_ctx = "pk-prop-signature-context".to_owned();
        let msg_a = b"property-message-a".to_vec();
        let sig_a = sig_sk.sign(&sig_ctx, &msg_a).unwrap().to_bytes();
        let sig_b = sig_sk
            .sign(&sig_ctx, b"property-message-b")
            .unwrap()
            .to_bytes();

        let pw = MasterPassword::new("property-tests-master-password").unwrap();
        let kdf = floor_params();
        let setup = OpaqueServerSetup::generate().unwrap();
        let (c_reg, r1) = ClientRegistrationStarted::start(ACCOUNT, &pw, kdf).unwrap();
        let reg_start = r1.to_bytes();
        let r1 = HybridRegistrationStart::from_bytes(&reg_start).unwrap();
        let r2 = setup.register_start(&r1).unwrap();
        let reg_response = r2.to_bytes();
        let r2 = HybridRegistrationResponse::from_bytes(&reg_response).unwrap();
        let reg_done = c_reg.finish(&pw, &r2).unwrap();
        let reg_finish = reg_done.finish_message().to_bytes().expose().to_vec();
        let r3 = HybridRegistrationFinish::from_bytes(&reg_finish).unwrap();
        let record = OpaqueServerRecord::finish_registration(&r3).unwrap();
        let user_key = UserKey::random().unwrap();
        let account_wrap = AccountWrap::seal(reg_done.export_key(), ACCOUNT, &user_key)
            .unwrap()
            .to_bytes();

        let (c_start, l1) = ClientLoginStarted::start(ACCOUNT, &pw, kdf).unwrap();
        let login_start = l1.to_bytes();
        let l1 = HybridLoginStart::from_bytes(&login_start).unwrap();
        let (s_start, l2) = setup.login_start(Some(&record), &l1).unwrap();
        let login_response = l2.to_bytes();
        let l2 = HybridLoginResponse::from_bytes(&login_response).unwrap();
        let (c_await, l3) = c_start.finish(&pw, &l2).unwrap();
        let login_finish = l3.to_bytes();
        let l3 = HybridLoginFinish::from_bytes(&login_finish).unwrap();
        let (_server_key, l4) = s_start.finish(&l3).unwrap();
        let login_confirmed = l4.to_bytes();
        let _ = c_await.confirm(&l4).unwrap();

        let meta = SessionMetadata {
            account_id: ACCOUNT.to_owned(),
            created_at_unix: 1_000,
            expires_at_unix: 2_000,
            auth_epoch: 1,
        };
        let session_blob = SessionBlob::export(&user_key, &meta)
            .unwrap()
            .expose_bytes()
            .to_vec();
        let seal_key = WrappingKey::random().unwrap();
        let sealed_session = SealedSessionBlob::seal(&user_key, &meta, &seal_key)
            .unwrap()
            .to_bytes();
        let device_unlock = DeviceUnlockRecord::seal(&pw, kdf, ACCOUNT, "dev-prop", &user_key)
            .unwrap()
            .to_bytes();

        Fixture {
            key,
            env_wire,
            kem_sk,
            kem_pk,
            kem_ct,
            kem_envelope,
            sig_sk,
            vk,
            sig_ctx,
            msg_a,
            sig_a,
            sig_b,
            setup: setup.to_bytes().expose().to_vec(),
            record: record.to_bytes().expose().to_vec(),
            reg_start,
            reg_response,
            reg_finish,
            login_start,
            login_response,
            login_finish,
            login_confirmed,
            account_wrap,
            device_unlock,
            sealed_session,
            session_blob,
            kdf_params: kdf.to_bytes().to_vec(),
        }
    })
}

// ---------------------------------------------------------------------------
// Envelope: round trips, context binding, bit flips, truncation.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_envelope_round_trips_any_context_and_plaintext(
        t in rand_string(40), i in rand_string(40), f in rand_string(40),
        pt in proptest::collection::vec(any::<u8>(), 0..=2048usize),
    ) {
        let key = &fixture().key;
        let c = ctx(&t, &i, &f);
        let env = CipherEnvelope::seal(key, KdfId::None, c, &pt).unwrap();
        let wire = env.to_bytes();
        let decoded = CipherEnvelope::from_bytes(&wire).unwrap();
        prop_assert_eq!(&decoded, &env);
        let opened = decoded.open(key, c).unwrap();
        prop_assert_eq!(opened.expose(), pt.as_slice());
        prop_assert_eq!(CipherEnvelope::from_bytes(&wire).unwrap().to_bytes(), wire);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_envelope_rejects_any_different_context(
        t1 in rand_string(40), i1 in rand_string(40), f1 in rand_string(40),
        t2 in rand_string(40), i2 in rand_string(40), f2 in rand_string(40),
        chars in proptest::collection::vec(any::<char>(), 2..=40usize),
        raw1 in any::<usize>(), raw2 in any::<usize>(),
    ) {
        let key = &fixture().key;
        prop_assume!((&t1, &i1, &f1) != (&t2, &i2, &f2));
        let env = CipherEnvelope::seal(key, KdfId::None, ctx(&t1, &i1, &f1), b"bound").unwrap();
        prop_assert_eq!(
            env.open(key, ctx(&t2, &i2, &f2)).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        // Same concatenated tenant+item text, different split point.
        let n = chars.len();
        let s1 = raw1 % (n - 1) + 1;
        let s2 = raw2 % (n - 1) + 1;
        prop_assume!(s1 != s2);
        let a: String = chars[..s1].iter().collect();
        let b: String = chars[s1..].iter().collect();
        let c: String = chars[..s2].iter().collect();
        let d: String = chars[s2..].iter().collect();
        prop_assert_eq!(format!("{a}{b}"), format!("{c}{d}"));
        let env = CipherEnvelope::seal(key, KdfId::None, ctx(&a, &b, FIELD), b"bound").unwrap();
        prop_assert_eq!(
            env.open(key, ctx(&c, &d, FIELD)).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_envelope_rejects_every_single_bit_flip(pos in any::<usize>()) {
        let fix = fixture();
        let mut m = fix.env_wire.clone();
        let p = pos % (m.len() * 8);
        m[p / 8] ^= 1 << (p % 8);
        let opened = CipherEnvelope::from_bytes(&m)
            .map(|e| e.open(&fix.key, fixture_ctx()).is_ok())
            .unwrap_or(false);
        prop_assert!(!opened);
    }
}

#[test]
fn envelope_rejects_every_truncation() {
    let wire = &fixture().env_wire;
    for n in 0..wire.len() {
        assert!(
            CipherEnvelope::from_bytes(&wire[..n]).is_err(),
            "truncation at {n} decoded"
        );
    }
}

// ---------------------------------------------------------------------------
// X-Wing: corrupted ciphertexts never reproduce the wrapping key.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_corrupted_kem_ciphertext_never_yields_the_shared_key(
        x25519_part in any::<bool>(),
        bits in proptest::collection::vec(0usize..8704usize, 1..=8usize),
    ) {
        let fix = fixture();
        let mut raw = fix.kem_ct.to_bytes();
        let positions: BTreeSet<usize> = bits
            .into_iter()
            .map(|b| {
                if x25519_part {
                    // RFC 7748 masks the top bit of the last X25519 byte (bit 7 of
                    // byte 1119), so that one bit never changes the shared secret.
                    let rel = b % 255;
                    1088 * 8 + if rel >= 63 { rel + 1 } else { rel }
                } else {
                    b
                }
            })
            .collect();
        for p in &positions {
            raw[p / 8] ^= 1 << (p % 8);
        }
        let Ok(bad) = XWingCiphertext::from_bytes(&raw) else {
            return Ok(());
        };
        let ss = fix.kem_sk.decapsulate(&bad);

        let k_corrupt_ct = ss.derive_wrapping_key(PURPOSE, &fix.kem_pk, &bad).unwrap();
        prop_assert_eq!(
            fix.kem_envelope.open(&k_corrupt_ct, fixture_ctx()).unwrap_err(),
            CryptoError::DecryptionFailed
        );

        let k_original_ct = ss
            .derive_wrapping_key(PURPOSE, &fix.kem_pk, &fix.kem_ct)
            .unwrap();
        prop_assert_eq!(
            fix.kem_envelope.open(&k_original_ct, fixture_ctx()).unwrap_err(),
            CryptoError::DecryptionFailed
        );
    }
}

// ---------------------------------------------------------------------------
// Hybrid signatures: partial forgery and context/message binding.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_partial_signature_forgery_is_rejected(
        variant in 0usize..6usize,
        ed_bits in proptest::collection::vec(0usize..(ED25519_SIGNATURE_LEN * 8), 1..=8usize),
        ml_bits in proptest::collection::vec(0usize..(MLDSA65_SIGNATURE_LEN * 8), 1..=8usize),
        ed_rand in proptest::collection::vec(any::<u8>(), ED25519_SIGNATURE_LEN),
        ml_rand in proptest::collection::vec(any::<u8>(), MLDSA65_SIGNATURE_LEN),
    ) {
        let fix = fixture();
        prop_assert!(
            fix.vk
                .verify(&fix.sig_ctx, &fix.msg_a, &HybridSignature::from_bytes(&fix.sig_a).unwrap())
                .is_ok()
        );

        let ed = 1..1 + ED25519_SIGNATURE_LEN;
        let ml = 1 + ED25519_SIGNATURE_LEN..;
        let mut w = fix.sig_a.clone();
        match variant {
            0 => flip(&mut w[ml.clone()], ml_bits),
            1 => flip(&mut w[ed.clone()], ed_bits),
            2 => w[ml.clone()].copy_from_slice(&ml_rand),
            3 => w[ed.clone()].copy_from_slice(&ed_rand),
            4 => w[ed.clone()].copy_from_slice(&fix.sig_b[ed.clone()]),
            _ => w[ml.clone()].copy_from_slice(&fix.sig_b[ml.clone()]),
        }

        let forged = HybridSignature::from_bytes(&w)
            .map(|s| fix.vk.verify(&fix.sig_ctx, &fix.msg_a, &s).is_ok())
            .unwrap_or(false);
        prop_assert!(!forged);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_signature_binds_context_and_message(
        c1 in rand_string(40), c2 in rand_string(40),
        m1 in proptest::collection::vec(any::<u8>(), 0..=256usize),
        m2 in proptest::collection::vec(any::<u8>(), 0..=256usize),
    ) {
        let fix = fixture();
        let sig = fix.sig_sk.sign(&c1, &m1).unwrap();
        prop_assert!(fix.vk.verify(&c1, &m1, &sig).is_ok());

        prop_assume!(c2 != c1);
        prop_assert_eq!(
            fix.vk.verify(&c2, &m1, &sig).unwrap_err(),
            CryptoError::SignatureVerificationFailed
        );
        prop_assume!(m2 != m1);
        prop_assert_eq!(
            fix.vk.verify(&c1, &m2, &sig).unwrap_err(),
            CryptoError::SignatureVerificationFailed
        );
    }
}

// ---------------------------------------------------------------------------
// Decoders: never panic, accept only canonical bytes.
// ---------------------------------------------------------------------------

struct Codec {
    name: &'static str,
    wire: Vec<u8>,
    decode: fn(&[u8]) -> Option<Vec<u8>>,
    roundtrip: bool,
}

macro_rules! rt {
    ($f:ident, $t:ty) => {
        fn $f(b: &[u8]) -> Option<Vec<u8>> {
            <$t>::from_bytes(b).ok().map(|v| v.to_bytes())
        }
    };
    ($f:ident, $t:ty, secret) => {
        fn $f(b: &[u8]) -> Option<Vec<u8>> {
            <$t>::from_bytes(b)
                .ok()
                .map(|v| v.to_bytes().expose().to_vec())
        }
    };
    ($f:ident, $t:ty, kdf) => {
        fn $f(b: &[u8]) -> Option<Vec<u8>> {
            <$t>::from_bytes(b).ok().map(|v| v.to_bytes().to_vec())
        }
    };
}

rt!(rt_envelope, CipherEnvelope);
rt!(rt_account_wrap, AccountWrap);
rt!(rt_device_unlock, DeviceUnlockRecord);
rt!(rt_sealed_session, SealedSessionBlob);
rt!(rt_kdf_params, KdfParams, kdf);
rt!(rt_kem_public, XWingPublicKey);
rt!(rt_kem_ciphertext, XWingCiphertext);
rt!(rt_verifying_key, HybridVerifyingKey);
rt!(rt_signature, HybridSignature);
rt!(rt_server_setup, OpaqueServerSetup, secret);
rt!(rt_server_record, OpaqueServerRecord, secret);
rt!(rt_reg_start, HybridRegistrationStart);
rt!(rt_reg_response, HybridRegistrationResponse);
rt!(rt_reg_finish, HybridRegistrationFinish, secret);
rt!(rt_login_start, HybridLoginStart);
rt!(rt_login_response, HybridLoginResponse);
rt!(rt_login_finish, HybridLoginFinish);
rt!(rt_login_confirmed, HybridLoginConfirmed);

fn probe_session_blob(b: &[u8]) -> Option<Vec<u8>> {
    let _ = SessionBlob::open_bytes(b, ACCOUNT, u64::MAX);
    None
}

macro_rules! codec {
    ($name:literal, $wire:expr, $decode:path, $rt:expr) => {
        Codec {
            name: $name,
            wire: $wire,
            decode: $decode,
            roundtrip: $rt,
        }
    };
}

#[rustfmt::skip]
fn codecs() -> &'static [Codec] {
    static CODECS: OnceLock<Vec<Codec>> = OnceLock::new();
    CODECS.get_or_init(|| {
        let f = fixture();
        let list = vec![
            codec!("CipherEnvelope", f.env_wire.clone(), rt_envelope, true),
            codec!("AccountWrap", f.account_wrap.clone(), rt_account_wrap, true),
            codec!("DeviceUnlockRecord", f.device_unlock.clone(), rt_device_unlock, true),
            codec!("SealedSessionBlob", f.sealed_session.clone(), rt_sealed_session, true),
            codec!("SessionBlob", f.session_blob.clone(), probe_session_blob, false),
            codec!("KdfParams", f.kdf_params.clone(), rt_kdf_params, true),
            codec!("XWingPublicKey", f.kem_pk.to_bytes(), rt_kem_public, true),
            codec!("XWingCiphertext", f.kem_ct.to_bytes(), rt_kem_ciphertext, true),
            codec!("HybridVerifyingKey", f.vk.to_bytes(), rt_verifying_key, true),
            codec!("HybridSignature", f.sig_a.clone(), rt_signature, true),
            codec!("OpaqueServerSetup", f.setup.clone(), rt_server_setup, true),
            codec!("OpaqueServerRecord", f.record.clone(), rt_server_record, true),
            codec!("HybridRegistrationStart", f.reg_start.clone(), rt_reg_start, true),
            codec!("HybridRegistrationResponse", f.reg_response.clone(), rt_reg_response, true),
            codec!("HybridRegistrationFinish", f.reg_finish.clone(), rt_reg_finish, true),
            codec!("HybridLoginStart", f.login_start.clone(), rt_login_start, true),
            codec!("HybridLoginResponse", f.login_response.clone(), rt_login_response, true),
            codec!("HybridLoginFinish", f.login_finish.clone(), rt_login_finish, true),
            codec!("HybridLoginConfirmed", f.login_confirmed.clone(), rt_login_confirmed, true),
        ];
        for c in &list {
            let re = (c.decode)(&c.wire);
            if c.roundtrip {
                assert_eq!(
                    re.expect("valid fixture wire must decode"),
                    c.wire,
                    "{} did not re-encode canonically",
                    c.name
                );
            } else {
                assert!(re.is_none(), "{} must not re-encode", c.name);
            }
        }
        list
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_decoders_never_panic_and_accept_only_canonical_bytes(
        idx in any::<usize>(),
        kind in 0usize..5usize,
        bits in proptest::collection::vec(any::<usize>(), 1..=8usize),
        rnd in proptest::collection::vec(any::<u8>(), 1..=520usize),
    ) {
        let list = codecs();
        let codec = &list[idx % list.len()];
        let mut m = codec.wire.clone();
        let len = m.len();
        match kind {
            0 => {
                let mut set = BTreeSet::new();
                for b in bits.iter().take(4) {
                    if len > 0 {
                        set.insert(b % (len * 8));
                    }
                }
                for p in set {
                    m[p / 8] ^= 1 << (p % 8);
                }
            }
            1 => m.truncate(bits[0] % (len + 1)),
            2 => {
                let pos = bits[0] % (len + 1);
                let ins: Vec<u8> = rnd.iter().take(8).copied().collect();
                m.splice(pos..pos, ins);
            }
            3 => {
                let n = (1 + bits[0] % 8).min(len).min(rnd.len());
                m[..n].copy_from_slice(&rnd[..n]);
            }
            _ => {
                let n = bits[0] % 513;
                m = (0..n).map(|i| rnd[i % rnd.len()]).collect();
            }
        }

        let decoded = (codec.decode)(&m);
        if codec.roundtrip && let Some(re) = decoded {
            prop_assert_eq!(re, m, "non-canonical re-encode for {}", codec.name);
        }
    }
}

// ---------------------------------------------------------------------------
// Master password normalization is canonical.
// ---------------------------------------------------------------------------

/// Composed / decomposed spellings that NFC must fold together.
const PAIRS: [(&str, &str); 5] = [
    ("\u{00E9}", "e\u{0301}"),
    ("\u{00F1}", "n\u{0303}"),
    ("\u{00FC}", "u\u{0308}"),
    ("\u{00C5}", "A\u{030A}"),
    ("\u{D55C}", "\u{1112}\u{1161}\u{11AB}"),
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 6, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_password_normalization_is_canonical(
        idxs in proptest::collection::vec(0usize..PAIRS.len(), 1..=8usize),
        ascii in proptest::collection::vec(any::<u8>(), 0..=8usize),
    ) {
        let ascii: String = ascii.iter().map(|b| (b'a' + (b % 26)) as char).collect();
        let mut composed = ascii.clone();
        let mut decomposed = ascii;
        for i in idxs {
            composed.push_str(PAIRS[i].0);
            decomposed.push_str(PAIRS[i].1);
        }

        let salt = [0x42u8; 32];
        let params = floor_params();
        let pw_c = MasterPassword::new(&composed).unwrap();
        let pw_d = MasterPassword::new(&decomposed).unwrap();
        let k_c = derive_password_wrapping_key(&pw_c, &salt, params).unwrap();
        let k_d = derive_password_wrapping_key(&pw_d, &salt, params).unwrap();
        prop_assert_eq!(&k_c, &k_d);

        let pw_x = MasterPassword::new(&format!("{composed}x")).unwrap();
        let k_x = derive_password_wrapping_key(&pw_x, &salt, params).unwrap();
        prop_assert_ne!(&k_c, &k_x);
    }
}

// ---------------------------------------------------------------------------
// Explicit zeroize clears every byte.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_zeroize_clears_every_byte(
        vec_bytes in proptest::collection::vec(any::<u8>(), 1..=64usize),
        arr_bytes in any::<[u8; 32]>(),
    ) {
        let mut sv = SecretVec::new(vec_bytes);
        sv.zeroize();
        prop_assert!(sv.is_empty(), "SecretVec::zeroize must clear its length");

        let mut sb = SecretBytes::<32>::from_array(arr_bytes);
        sb.zeroize();
        prop_assert!(sb.expose().iter().all(|&b| b == 0));
    }
}
