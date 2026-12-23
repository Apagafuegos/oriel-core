#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_arguments)]

//! Property-based tamper tests: random contexts, plaintexts, bit flips,
//! truncations and decoder fuzzing over every `oriel-crypto` wire format.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use oriel_crypto::{
    AccountWrap, CipherEnvelope, ClientLoginStarted, ClientRegistrationStarted, CryptoError,
    DeviceUnlockRecord, ED25519_SIGNATURE_LEN, EnvelopeContext, HybridLoginConfirmed,
    HybridLoginFinish, HybridLoginResponse, HybridLoginStart, HybridRegistrationFinish,
    HybridRegistrationResponse, HybridRegistrationStart, HybridSignature, HybridSigningKey,
    HybridVerifyingKey, KdfId, KdfParams, MIN_KDF_MEMORY_KIB, MIN_KDF_PARALLELISM,
    MLDSA65_SIGNATURE_LEN, MasterPassword, OpaqueServerRecord, OpaqueServerSetup,
    SealedSessionBlob, SecretBytes, SecretVec, SessionBlob, SessionMetadata, UserKey, WrappingKey,
    XWING_CIPHERTEXT_LEN, XWingCiphertext, XWingPublicKey, XWingSecretKey,
    derive_password_wrapping_key,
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
        let sig_ctx = "oriel-prop-signature-context".to_owned();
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
        changed in 1u8..8,
    ) {
        let key = &fixture().key;
        // Change only some of the fields, so each one has to be bound by itself.
        let t2 = if changed & 1 != 0 { t2 } else { t1.clone() };
        let i2 = if changed & 2 != 0 { i2 } else { i1.clone() };
        let f2 = if changed & 4 != 0 { f2 } else { f1.clone() };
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

#[test]
fn envelope_rejects_every_single_bit_flip() {
    let fix = fixture();
    for bit in 0..fix.env_wire.len() * 8 {
        let mut m = fix.env_wire.clone();
        flip(&mut m, [bit]);
        let opened =
            CipherEnvelope::from_bytes(&m).is_ok_and(|e| e.open(&fix.key, fixture_ctx()).is_ok());
        assert!(!opened, "envelope opened with bit {bit} flipped");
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
        bits in proptest::collection::vec(any::<usize>(), 1..=8usize),
    ) {
        let fix = fixture();
        // X25519 ignores the top bit of its last byte, but X-Wing also hashes the
        // X25519 ciphertext into the shared secret, so no bit is exempt.
        let mut raw = fix.kem_ct.to_bytes();
        let part = if x25519_part { 1088..XWING_CIPHERTEXT_LEN } else { 0..1088 };
        flip(&mut raw[part], bits);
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
    #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_partial_signature_forgery_is_rejected(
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
        for variant in 0..6 {
            let mut w = fix.sig_a.clone();
            match variant {
                0 => flip(&mut w[ml.clone()], ml_bits.iter().copied()),
                1 => flip(&mut w[ed.clone()], ed_bits.iter().copied()),
                2 => w[ml.clone()].copy_from_slice(&ml_rand),
                3 => w[ed.clone()].copy_from_slice(&ed_rand),
                4 => w[ed.clone()].copy_from_slice(&fix.sig_b[ed.clone()]),
                _ => w[ml.clone()].copy_from_slice(&fix.sig_b[ml.clone()]),
            }
            let forged = HybridSignature::from_bytes(&w)
                .is_ok_and(|s| fix.vk.verify(&fix.sig_ctx, &fix.msg_a, &s).is_ok());
            prop_assert!(!forged, "forgery variant {} verified", variant);
        }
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
    wire: &'static [u8],
    /// Decode, then encode the result again.
    recode: fn(&[u8]) -> Option<Vec<u8>>,
}

macro_rules! codec {
    ($t:ident, $wire:expr) => {
        codec!($t, $wire, |v| v.to_bytes())
    };
    ($t:ident, $wire:expr, |$v:ident| $encode:expr) => {
        Codec {
            name: stringify!($t),
            wire: $wire,
            recode: |b| $t::from_bytes(b).ok().map(|$v| $encode),
        }
    };
}

fn codecs() -> Vec<Codec> {
    static RAW: OnceLock<[Vec<u8>; 3]> = OnceLock::new();
    let f = fixture();
    let [kem_pk, kem_ct, vk] =
        RAW.get_or_init(|| [f.kem_pk.to_bytes(), f.kem_ct.to_bytes(), f.vk.to_bytes()]);
    vec![
        codec!(CipherEnvelope, &f.env_wire),
        codec!(AccountWrap, &f.account_wrap),
        codec!(DeviceUnlockRecord, &f.device_unlock),
        codec!(SealedSessionBlob, &f.sealed_session),
        codec!(KdfParams, &f.kdf_params, |v| v.to_bytes().to_vec()),
        codec!(XWingPublicKey, kem_pk),
        codec!(XWingCiphertext, kem_ct),
        codec!(HybridVerifyingKey, vk),
        codec!(HybridSignature, &f.sig_a),
        codec!(OpaqueServerSetup, &f.setup, |v| v
            .to_bytes()
            .expose()
            .to_vec()),
        codec!(OpaqueServerRecord, &f.record, |v| v
            .to_bytes()
            .expose()
            .to_vec()),
        codec!(HybridRegistrationStart, &f.reg_start),
        codec!(HybridRegistrationResponse, &f.reg_response),
        codec!(HybridRegistrationFinish, &f.reg_finish, |v| v
            .to_bytes()
            .expose()
            .to_vec()),
        codec!(HybridLoginStart, &f.login_start),
        codec!(HybridLoginResponse, &f.login_response),
        codec!(HybridLoginFinish, &f.login_finish),
        codec!(HybridLoginConfirmed, &f.login_confirmed),
        Codec {
            name: "SessionBlob",
            wire: &f.session_blob,
            recode: |b| {
                let (key, meta) = SessionBlob::open_bytes(b, ACCOUNT, 1_500).ok()?;
                let blob = SessionBlob::export(&key, &meta).unwrap();
                Some(blob.expose_bytes().to_vec())
            },
        },
    ]
}

#[test]
fn every_decoder_accepts_and_reproduces_its_valid_encoding() {
    for c in codecs() {
        assert_eq!((c.recode)(c.wire).as_deref(), Some(c.wire), "{}", c.name);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn prop_decoders_never_panic_and_accept_only_canonical_bytes(
        kind in 0..7,
        at in any::<usize>(),
        bits in proptest::collection::vec(any::<usize>(), 1..=4usize),
        rnd in proptest::collection::vec(any::<u8>(), 0..=512usize),
    ) {
        for codec in codecs() {
            let mut m = codec.wire.to_vec();
            let head = rnd.len().min(8);
            match kind {
                0 => flip(&mut m, bits.iter().copied()),
                1 => m.truncate(at % m.len()),
                2 => {
                    let tail = m.split_off(at % m.len());
                    m.extend(&rnd[..head]);
                    m.extend(tail);
                }
                3 => m[..head].copy_from_slice(&rnd[..head]),
                4 => m.extend(&rnd[..head]),
                5 => {
                    // Spell a leading CBOR array/integer head in two bytes
                    // instead of one: same meaning, not canonical.
                    let pos = at % 2;
                    let small = m[pos] & 0x1f;
                    m[pos] = (m[pos] & 0xe0) | 0x18;
                    m.insert(pos + 1, small);
                }
                _ => m.clone_from(&rnd),
            }
            if let Some(again) = (codec.recode)(&m) {
                prop_assert_eq!(again, m, "{} accepted non-canonical bytes", codec.name);
            }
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
