#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use oriel_crypto::{
    CONSTRAINED_KDF_ITERATIONS, CONSTRAINED_KDF_MEMORY_KIB, CONSTRAINED_KDF_PARALLELISM,
    CipherEnvelope, CryptoError, DEFAULT_KDF_ITERATIONS, DEFAULT_KDF_MEMORY_KIB,
    DEFAULT_KDF_PARALLELISM, DEVICE_UNLOCK_SALT_LEN, DeviceUnlockRecord, DomainIndexKey,
    EnvelopeContext, HybridKeypairWrapKey, ItemWrapKey, KDF_ALG_ARGON2ID_V19,
    KDF_PARAMS_ENCODED_LEN, KEY_LEN, KdfId, KdfParams, LocalDbKey, MAX_KDF_ITERATIONS,
    MAX_KDF_MEMORY_KIB, MAX_KDF_PARALLELISM, MAX_PASSWORD_BYTES, MIN_KDF_ITERATIONS,
    MIN_KDF_MEMORY_KIB, MIN_KDF_MEMORY_TIME_PRODUCT_KIB, MIN_KDF_PARALLELISM, MasterPassword,
    ReuseIndexKey, SealedSessionBlob, SessionBlob, SessionMetadata, UserKey, UserSubkeys,
    WrappingKey, derive_password_wrapping_key,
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

fn decode_arr<const N: usize>(hex: &str) -> [u8; N] {
    decode_hex(hex).try_into().unwrap()
}

/// Smallest parameters permitted by the hardcoded floor (`32 MiB`, `t = 4`, `p = 1`,
/// `m * t = 128 MiB·iterations`) for fast behaviour tests without weakening floors.
fn floor_kdf_params() -> KdfParams {
    KdfParams::new(MIN_KDF_MEMORY_KIB, 4, MIN_KDF_PARALLELISM).unwrap()
}

#[derive(Deserialize)]
struct GoldenVectors {
    argon2id_profiles: Vec<Argon2ProfileVector>,
    user_subkeys: UserSubkeysVector,
    device_unlock_record: DeviceUnlockVector,
    session_blob: SessionBlobVector,
    sealed_session_blob: SealedSessionBlobVector,
}

#[derive(Deserialize)]
struct Argon2ProfileVector {
    name: String,
    raw_password: String,
    salt_hex: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    canonical_params_hex: String,
    derived_key_hex: String,
}

#[derive(Deserialize)]
struct UserSubkeysVector {
    user_key_hex: String,
    item_wrap_key: String,
    local_db_key: String,
    domain_index_key: String,
    reuse_index_key: String,
    hybrid_keypair_wrap_key: String,
}

#[derive(Deserialize)]
struct DeviceUnlockVector {
    account_id: String,
    device_id: String,
    raw_password: String,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    canonical_params_hex: String,
    salt_hex: String,
    user_key_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct SessionBlobVector {
    account_id: String,
    created_at_unix: u64,
    expires_at_unix: u64,
    auth_epoch: u64,
    user_key_hex: String,
    wire_hex: String,
}

#[derive(Deserialize)]
struct SealedSessionBlobVector {
    account_id: String,
    wrapping_key_hex: String,
    wire_hex: String,
}

fn load_golden() -> GoldenVectors {
    serde_json::from_str(include_str!(
        "../../../test-vectors/pk_key_hierarchy_v1_golden.json"
    ))
    .unwrap()
}

// ---------------------------------------------------------------------------
// 1. Independently computed golden vectors (Argon2id profiles, canonical
//    KdfParams, all 5 UserKey subkeys, DeviceUnlockRecord, SessionBlob,
//    SealedSessionBlob)
// ---------------------------------------------------------------------------

#[test]
fn argon2id_default_constrained_and_floor_profiles_match_independent_vectors() {
    let golden = load_golden();
    assert_eq!(golden.argon2id_profiles.len(), 3);

    for v in &golden.argon2id_profiles {
        let params = KdfParams::new(v.memory_kib, v.iterations, v.parallelism).unwrap();
        match v.name.as_str() {
            "default" => {
                assert_eq!(params, KdfParams::default_profile());
                assert_eq!(params.memory_kib(), DEFAULT_KDF_MEMORY_KIB);
                assert_eq!(params.iterations(), DEFAULT_KDF_ITERATIONS);
                assert_eq!(params.parallelism(), DEFAULT_KDF_PARALLELISM);
            }
            "constrained" => {
                assert_eq!(params, KdfParams::constrained_profile());
                assert_eq!(params.memory_kib(), CONSTRAINED_KDF_MEMORY_KIB);
                assert_eq!(params.iterations(), CONSTRAINED_KDF_ITERATIONS);
                assert_eq!(params.parallelism(), CONSTRAINED_KDF_PARALLELISM);
            }
            "floor" => {
                assert_eq!(params, floor_kdf_params());
                assert_eq!(
                    params.memory_time_product_kib(),
                    MIN_KDF_MEMORY_TIME_PRODUCT_KIB
                );
            }
            other => panic!("unexpected profile {other}"),
        }

        let canonical = params.to_bytes();
        assert_eq!(
            canonical.as_slice(),
            decode_hex(&v.canonical_params_hex).as_slice(),
            "canonical KdfParams mismatch for {}",
            v.name
        );
        assert_eq!(KdfParams::from_bytes(&canonical).unwrap(), params);

        let password = MasterPassword::new(&v.raw_password).unwrap();
        let salt: [u8; 32] = decode_arr(&v.salt_hex);
        let derived = derive_password_wrapping_key(&password, &salt, params).unwrap();
        assert_eq!(
            derived.expose().as_slice(),
            decode_hex(&v.derived_key_hex).as_slice(),
            "Argon2id derived key mismatch for {}",
            v.name
        );
    }
}

#[test]
fn all_user_key_subkeys_match_independent_golden_vectors_and_are_distinct() {
    let g = load_golden().user_subkeys;
    let user_key = UserKey::from_bytes(decode_arr(&g.user_key_hex));

    let item_wrap = user_key.derive_item_wrap_key().unwrap();
    let local_db = user_key.derive_local_db_key().unwrap();
    let domain_idx = user_key.derive_domain_index_key().unwrap();
    let reuse_idx = user_key.derive_reuse_index_key().unwrap();
    let hybrid_wrap = user_key.derive_hybrid_keypair_wrap_key().unwrap();

    assert_eq!(
        item_wrap.expose().as_slice(),
        decode_hex(&g.item_wrap_key).as_slice()
    );
    assert_eq!(
        local_db.expose().as_slice(),
        decode_hex(&g.local_db_key).as_slice()
    );
    assert_eq!(
        domain_idx.expose().as_slice(),
        decode_hex(&g.domain_index_key).as_slice()
    );
    assert_eq!(
        reuse_idx.expose().as_slice(),
        decode_hex(&g.reuse_index_key).as_slice()
    );
    assert_eq!(
        hybrid_wrap.expose().as_slice(),
        decode_hex(&g.hybrid_keypair_wrap_key).as_slice()
    );

    // `derive_subkeys()` matches every single individual method
    let bundle = user_key.derive_subkeys().unwrap();
    assert_eq!(bundle.item_wrap_key(), &item_wrap);
    assert_eq!(bundle.local_db_key(), &local_db);
    assert_eq!(bundle.domain_index_key(), &domain_idx);
    assert_eq!(bundle.reuse_index_key(), &reuse_idx);
    assert_eq!(bundle.hybrid_keypair_wrap_key(), &hybrid_wrap);

    // Every subkey is pairwise distinct and distinct from UserKey
    let all: [&[u8; KEY_LEN]; 6] = [
        user_key.expose(),
        item_wrap.expose(),
        local_db.expose(),
        domain_idx.expose(),
        reuse_idx.expose(),
        hybrid_wrap.expose(),
    ];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j], "key {i} collided with key {j}");
        }
    }

    // Wrapping subkeys work directly with CipherEnvelope
    let ctx = EnvelopeContext {
        tenant_id: "acct-1",
        item_id: "item-1",
        field_path: "item",
    };
    let env =
        CipherEnvelope::seal(item_wrap.as_wrapping_key(), KdfId::None, ctx, b"secret").unwrap();
    assert_eq!(
        env.open(item_wrap.as_wrapping_key(), ctx).unwrap().expose(),
        b"secret"
    );
    assert_eq!(
        env.open(hybrid_wrap.as_wrapping_key(), ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn device_unlock_record_and_session_blobs_open_independent_golden_vectors() {
    let g = load_golden();

    // DeviceUnlockRecord golden wire vector
    let dur_wire = decode_hex(&g.device_unlock_record.wire_hex);
    let dur = DeviceUnlockRecord::from_bytes(&dur_wire).unwrap();
    assert_eq!(
        dur.kdf_params().to_bytes().as_slice(),
        decode_hex(&g.device_unlock_record.canonical_params_hex).as_slice()
    );
    assert_eq!(
        dur.kdf_params().memory_kib(),
        g.device_unlock_record.memory_kib
    );
    assert_eq!(
        dur.kdf_params().iterations(),
        g.device_unlock_record.iterations
    );
    assert_eq!(
        dur.kdf_params().parallelism(),
        g.device_unlock_record.parallelism
    );
    assert_eq!(
        dur.salt().as_slice(),
        decode_hex(&g.device_unlock_record.salt_hex).as_slice()
    );
    assert_eq!(dur.to_bytes(), dur_wire);

    // Unlock using both the raw NFD+ideographic-space form AND the NFC+ASCII-space form
    let nfd_pw = MasterPassword::new(&g.device_unlock_record.raw_password).unwrap();
    let nfc_pw = MasterPassword::new("caf\u{00E9} \u{1F511}").unwrap();
    let expected_uk = UserKey::from_bytes(decode_arr(&g.device_unlock_record.user_key_hex));
    assert_eq!(
        dur.open(
            &nfd_pw,
            &g.device_unlock_record.account_id,
            &g.device_unlock_record.device_id
        )
        .unwrap(),
        expected_uk
    );
    assert_eq!(
        dur.open(
            &nfc_pw,
            &g.device_unlock_record.account_id,
            &g.device_unlock_record.device_id
        )
        .unwrap(),
        expected_uk
    );

    // SessionBlob golden wire vector
    let sb = g.session_blob;
    let expected_meta = SessionMetadata {
        account_id: sb.account_id.clone(),
        created_at_unix: sb.created_at_unix,
        expires_at_unix: sb.expires_at_unix,
        auth_epoch: sb.auth_epoch,
    };
    let sb_uk = UserKey::from_bytes(decode_arr(&sb.user_key_hex));
    let exported = SessionBlob::export(&sb_uk, &expected_meta).unwrap();
    let sb_wire = decode_hex(&sb.wire_hex);
    assert_eq!(exported.expose_bytes(), sb_wire.as_slice());

    let (opened_uk, opened_meta) =
        SessionBlob::open_bytes(&sb_wire, &sb.account_id, sb.created_at_unix).unwrap();
    assert_eq!(opened_uk, sb_uk);
    assert_eq!(opened_meta, expected_meta);

    // SealedSessionBlob golden wire vector
    let ssb_wire = decode_hex(&g.sealed_session_blob.wire_hex);
    let ssb = SealedSessionBlob::from_bytes(&ssb_wire).unwrap();
    assert_eq!(ssb.to_bytes(), ssb_wire);
    let ssb_wk = WrappingKey::from_bytes(decode_arr(&g.sealed_session_blob.wrapping_key_hex));
    let (sealed_uk, sealed_meta) = ssb
        .open(
            &ssb_wk,
            &g.sealed_session_blob.account_id,
            sb.expires_at_unix - 1,
        )
        .unwrap();
    assert_eq!(sealed_uk, sb_uk);
    assert_eq!(sealed_meta, expected_meta);
}

// ---------------------------------------------------------------------------
// 2. Password normalization tests
// ---------------------------------------------------------------------------

#[test]
fn password_normalization_nfc_nfd_spaces_case_cjk_emoji_and_rejections() {
    let params = floor_kdf_params();
    let uk = UserKey::random().unwrap();

    // Composed (NFC) and decomposed (NFD) + non-ASCII spaces unlock the same record
    let composed = MasterPassword::new("caf\u{00E9} \u{00C5}ngstr\u{00F6}m").unwrap();
    let decomposed = MasterPassword::new("cafe\u{0301}\u{00A0}A\u{030A}ngstro\u{0308}m").unwrap();
    assert_eq!(composed, decomposed);

    let record = DeviceUnlockRecord::seal(&composed, params, "acct-1", "dev-1", &uk).unwrap();
    assert_eq!(record.open(&decomposed, "acct-1", "dev-1").unwrap(), uk);

    // Case remains significant
    let wrong_case = MasterPassword::new("Caf\u{00E9} \u{00C5}ngstr\u{00F6}m").unwrap();
    assert_ne!(composed, wrong_case);
    assert_eq!(
        record.open(&wrong_case, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Leading and trailing spaces remain significant (no trimming)
    let leading = MasterPassword::new(" caf\u{00E9} \u{00C5}ngstr\u{00F6}m").unwrap();
    let trailing = MasterPassword::new("caf\u{00E9} \u{00C5}ngstr\u{00F6}m ").unwrap();
    assert_ne!(composed, leading);
    assert_ne!(composed, trailing);
    assert_eq!(
        record.open(&leading, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );
    assert_eq!(
        record.open(&trailing, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // CJK password round-trip (including U+3000 ideographic space mapped to U+0020)
    let cjk_ideographic =
        MasterPassword::new("\u{30D1}\u{30B9}\u{30EF}\u{30FC}\u{30C9}\u{3000}\u{9375}").unwrap();
    let cjk_ascii_sp =
        MasterPassword::new("\u{30D1}\u{30B9}\u{30EF}\u{30FC}\u{30C9} \u{9375}").unwrap();
    assert_eq!(cjk_ideographic, cjk_ascii_sp);
    let cjk_rec =
        DeviceUnlockRecord::seal(&cjk_ideographic, params, "acct-cjk", "dev-1", &uk).unwrap();
    assert_eq!(
        cjk_rec.open(&cjk_ascii_sp, "acct-cjk", "dev-1").unwrap(),
        uk
    );

    // Emoji (including ZWJ sequence) round-trip
    let emoji_pw = MasterPassword::new("\u{1F510}-\u{1F469}\u{200D}\u{1F4BB}-\u{1F30D}").unwrap();
    let emoji_rec =
        DeviceUnlockRecord::seal(&emoji_pw, params, "acct-emoji", "dev-1", &uk).unwrap();
    assert_eq!(
        emoji_rec.open(&emoji_pw, "acct-emoji", "dev-1").unwrap(),
        uk
    );

    // Reject empty
    assert!(matches!(
        MasterPassword::new(""),
        Err(CryptoError::InvalidPassword(_))
    ));

    // Exact maximum length accepted; 1 byte over rejected (no silent truncation)
    let max_ok = "a".repeat(MAX_PASSWORD_BYTES);
    assert!(MasterPassword::new(&max_ok).is_ok());
    let over_max = "a".repeat(MAX_PASSWORD_BYTES + 1);
    assert!(matches!(
        MasterPassword::new(&over_max),
        Err(CryptoError::InvalidPassword(_))
    ));

    // Reject C0/DEL/C1 control characters
    for ctrl in [
        "a\0b",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\x1fb",
        "a\x7fb",
        "a\u{0085}b",
        "a\u{009F}b",
    ] {
        assert!(
            matches!(
                MasterPassword::new(ctrl),
                Err(CryptoError::InvalidPassword(_))
            ),
            "control character input {ctrl:?} unexpectedly accepted"
        );
    }

    // Reject Unicode noncharacters
    for nonchar in [
        '\u{FDD0}',
        '\u{FDEF}',
        '\u{FFFE}',
        '\u{FFFF}',
        '\u{10FFFE}',
        '\u{10FFFF}',
    ] {
        let s = format!("pw{nonchar}123");
        assert!(
            matches!(
                MasterPassword::new(&s),
                Err(CryptoError::InvalidPassword(_))
            ),
            "noncharacter U+{:X} unexpectedly accepted",
            nonchar as u32
        );
    }
}

// ---------------------------------------------------------------------------
// 3. KdfParams floors, caps, overflow, and hostile record fast-fail tests
// ---------------------------------------------------------------------------

#[test]
fn kdf_params_floors_and_caps_at_inside_and_outside_every_bound() {
    // Memory bounds (with t = 4 so m * t >= 128 MiB when m >= 32 MiB)
    assert_eq!(
        KdfParams::new(MIN_KDF_MEMORY_KIB - 1, 4, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert_eq!(
        KdfParams::new(MIN_KDF_MEMORY_KIB - 1, 16, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert!(KdfParams::new(MIN_KDF_MEMORY_KIB, 4, 1).is_ok());
    assert!(KdfParams::new(MIN_KDF_MEMORY_KIB + 1, 4, 1).is_ok());
    assert!(KdfParams::new(MAX_KDF_MEMORY_KIB - 1, 3, 1).is_ok());
    assert!(KdfParams::new(MAX_KDF_MEMORY_KIB, 3, 1).is_ok());
    assert_eq!(
        KdfParams::new(MAX_KDF_MEMORY_KIB + 1, 3, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert_eq!(
        KdfParams::new(u32::MAX, 3, 1),
        Err(CryptoError::WeakKdfParameters)
    );

    // Iteration bounds (with m = 64 MiB so m * t >= 128 MiB when t >= 2)
    assert_eq!(
        KdfParams::new(64 * 1024, 0, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert_eq!(
        KdfParams::new(64 * 1024, MIN_KDF_ITERATIONS - 1, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert!(KdfParams::new(64 * 1024, MIN_KDF_ITERATIONS, 1).is_ok());
    assert!(KdfParams::new(64 * 1024, MIN_KDF_ITERATIONS + 1, 1).is_ok());
    assert!(KdfParams::new(64 * 1024, MAX_KDF_ITERATIONS - 1, 1).is_ok());
    assert!(KdfParams::new(64 * 1024, MAX_KDF_ITERATIONS, 1).is_ok());
    assert_eq!(
        KdfParams::new(64 * 1024, MAX_KDF_ITERATIONS + 1, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert_eq!(
        KdfParams::new(64 * 1024, u32::MAX, 1),
        Err(CryptoError::WeakKdfParameters)
    );

    // Parallelism bounds
    assert_eq!(
        KdfParams::new(64 * 1024, 3, MIN_KDF_PARALLELISM - 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert!(KdfParams::new(64 * 1024, 3, MIN_KDF_PARALLELISM).is_ok());
    assert!(KdfParams::new(64 * 1024, 3, MIN_KDF_PARALLELISM + 1).is_ok());
    assert!(KdfParams::new(64 * 1024, 3, MAX_KDF_PARALLELISM - 1).is_ok());
    assert!(KdfParams::new(64 * 1024, 3, MAX_KDF_PARALLELISM).is_ok());
    assert_eq!(
        KdfParams::new(64 * 1024, 3, MAX_KDF_PARALLELISM + 1),
        Err(CryptoError::WeakKdfParameters)
    );
    assert_eq!(
        KdfParams::new(64 * 1024, 3, u32::MAX),
        Err(CryptoError::WeakKdfParameters)
    );

    // m * t product bound (131,072 KiB·iterations = 128 MiB·iterations)
    // 32,768 * 3 = 98,304 < 131,072 -> fail
    assert_eq!(
        KdfParams::new(32 * 1024, 3, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    // 43,690 * 3 = 131,070 < 131,072 -> fail
    assert_eq!(
        KdfParams::new(43_690, 3, 1),
        Err(CryptoError::WeakKdfParameters)
    );
    // 43,691 * 3 = 131,073 >= 131,072 -> pass
    assert!(KdfParams::new(43_691, 3, 1).is_ok());
    // 32,768 * 4 = 131,072 == 131,072 -> pass
    assert!(KdfParams::new(32 * 1024, 4, 1).is_ok());

    // Canonical KdfParams decoder checks
    let valid_bytes = KdfParams::default_profile().to_bytes();
    assert_eq!(valid_bytes.len(), KDF_PARAMS_ENCODED_LEN);
    assert_eq!(valid_bytes[0], KDF_ALG_ARGON2ID_V19);
    assert_eq!(
        KdfParams::from_bytes(&valid_bytes).unwrap(),
        KdfParams::default_profile()
    );

    // Every truncation & trailing byte rejected
    for cut in 0..valid_bytes.len() {
        assert_eq!(
            KdfParams::from_bytes(&valid_bytes[..cut]).unwrap_err(),
            CryptoError::InvalidLength {
                expected: KDF_PARAMS_ENCODED_LEN,
                actual: cut,
            }
        );
    }
    let mut trailing = valid_bytes.to_vec();
    trailing.push(0);
    assert_eq!(
        KdfParams::from_bytes(&trailing).unwrap_err(),
        CryptoError::InvalidLength {
            expected: KDF_PARAMS_ENCODED_LEN,
            actual: KDF_PARAMS_ENCODED_LEN + 1,
        }
    );

    // Unknown algorithm IDs rejected
    for bad_alg in [0u8, 2u8, 255u8] {
        let mut bad = valid_bytes;
        bad[0] = bad_alg;
        assert_eq!(
            KdfParams::from_bytes(&bad).unwrap_err(),
            CryptoError::UnsupportedKdf(bad_alg)
        );
    }
}

#[test]
fn hostile_device_record_with_huge_or_weak_kdf_params_fails_fast_without_allocating() {
    // Build a valid base envelope to embed in hostile records
    let dummy_key = WrappingKey::random().unwrap();
    let dummy_env = CipherEnvelope::seal(
        &dummy_key,
        KdfId::Argon2id,
        EnvelopeContext {
            tenant_id: "acct-1",
            item_id: "dev-1",
            field_path: "device-unlock-v1",
        },
        &[0u8; 32],
    )
    .unwrap();
    let env_bytes = dummy_env.to_bytes();
    let salt = [0x11u8; DEVICE_UNLOCK_SALT_LEN];

    let hostile_param_sets: [(u32, u32, u32); 6] = [
        (u32::MAX, u32::MAX, u32::MAX), // massive DoS / overflow attempt
        (MAX_KDF_MEMORY_KIB + 1, 3, 1), // just above 512 MiB cap
        (1024 * 1024, 16, 16),          // 1 GiB
        (1024, 1, 1),                   // severe downgrade
        (MIN_KDF_MEMORY_KIB, 3, 1),     // m*t = 96 MiB < 128 MiB
        (64 * 1024, MAX_KDF_ITERATIONS + 1, 1),
    ];

    for (m, t, p) in hostile_param_sets {
        let mut raw_kdf = [0u8; KDF_PARAMS_ENCODED_LEN];
        raw_kdf[0] = KDF_ALG_ARGON2ID_V19;
        raw_kdf[1..5].copy_from_slice(&m.to_be_bytes());
        raw_kdf[5..9].copy_from_slice(&t.to_be_bytes());
        raw_kdf[9..13].copy_from_slice(&p.to_be_bytes());

        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(1);
        let _ = enc.bytes(&raw_kdf);
        let _ = enc.bytes(&salt);
        let _ = enc.bytes(&env_bytes);
        let hostile_wire = enc.into_writer();

        let start = Instant::now();
        let err = DeviceUnlockRecord::from_bytes(&hostile_wire).unwrap_err();
        let elapsed = start.elapsed();

        assert_eq!(err, CryptoError::WeakKdfParameters);
        assert!(
            elapsed.as_millis() < 50,
            "hostile KdfParams ({m}, {t}, {p}) took {elapsed:?} instead of failing fast"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. DeviceUnlockRecord behaviour, opaque errors, re-wrap, and strict codec
// ---------------------------------------------------------------------------

#[test]
fn device_unlock_record_opaque_errors_swap_rewrap_and_strict_codec() {
    let pw = MasterPassword::new("correct-horse-battery-staple").unwrap();
    let wrong_pw = MasterPassword::new("wrong-horse-battery-staple").unwrap();
    let params = floor_kdf_params();
    let user_key = UserKey::random().unwrap();

    let rec = DeviceUnlockRecord::seal(&pw, params, "acct-1", "dev-1", &user_key).unwrap();
    assert_eq!(rec.envelope().kdf_id, KdfId::Argon2id.id());
    let wire = rec.to_bytes();
    let decoded = DeviceUnlockRecord::from_bytes(&wire).unwrap();
    assert_eq!(decoded, rec);
    assert_eq!(decoded.open(&pw, "acct-1", "dev-1").unwrap(), user_key);

    // 1. Wrong password -> DecryptionFailed
    assert_eq!(
        decoded.open(&wrong_pw, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 2. Swapped account -> DecryptionFailed
    assert_eq!(
        decoded.open(&pw, "acct-2", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 3. Swapped device -> DecryptionFailed
    assert_eq!(
        decoded.open(&pw, "acct-1", "dev-2").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 4. Altered salt (via re-encoded wire bytes) -> DecryptionFailed
    let mut bad_salt = *rec.salt();
    bad_salt[0] ^= 0x01;
    let altered_salt_wire = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(1);
        let _ = enc.bytes(&rec.kdf_params().to_bytes());
        let _ = enc.bytes(&bad_salt);
        let _ = enc.bytes(&rec.envelope().to_bytes());
        enc.into_writer()
    };
    let altered_salt = DeviceUnlockRecord::from_bytes(&altered_salt_wire).unwrap();
    assert_eq!(
        altered_salt.open(&pw, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 5. Altered in-range KDF parameters (p = 2 instead of 1) -> DecryptionFailed
    let alt_params = KdfParams::new(MIN_KDF_MEMORY_KIB, 4, 2).unwrap();
    let altered_params_wire = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(1);
        let _ = enc.bytes(&alt_params.to_bytes());
        let _ = enc.bytes(rec.salt());
        let _ = enc.bytes(&rec.envelope().to_bytes());
        enc.into_writer()
    };
    let altered_params = DeviceUnlockRecord::from_bytes(&altered_params_wire).unwrap();
    assert_eq!(
        altered_params.open(&pw, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 6. Altered ciphertext -> DecryptionFailed
    let mut bad_env = rec.envelope().clone();
    bad_env.ciphertext[0] ^= 0x01;
    let altered_ct_wire = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(1);
        let _ = enc.bytes(&rec.kdf_params().to_bytes());
        let _ = enc.bytes(rec.salt());
        let _ = enc.bytes(&bad_env.to_bytes());
        enc.into_writer()
    };
    let altered_ct = DeviceUnlockRecord::from_bytes(&altered_ct_wire).unwrap();
    assert_eq!(
        altered_ct.open(&pw, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 7. Re-wrapping after a password change always generates a fresh salt
    let new_pw = MasterPassword::new("new-master-password-2026").unwrap();
    let rewrapped = rec
        .rewrap(&new_pw, params, "acct-1", "dev-1", &user_key)
        .unwrap();
    assert_ne!(rewrapped.salt(), rec.salt());
    assert_eq!(
        rewrapped.open(&new_pw, "acct-1", "dev-1").unwrap(),
        user_key
    );
    assert_eq!(
        rewrapped.open(&pw, "acct-1", "dev-1").unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 8. Every truncation, trailing byte, and unknown versions rejected
    assert!(matches!(
        DeviceUnlockRecord::from_bytes(&[]),
        Err(CryptoError::MalformedRecord(_))
    ));
    for cut in 1..wire.len() {
        assert!(
            DeviceUnlockRecord::from_bytes(&wire[..cut]).is_err(),
            "DeviceUnlockRecord truncation at {cut} unexpectedly succeeded"
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0xFF);
    assert!(matches!(
        DeviceUnlockRecord::from_bytes(&trailing),
        Err(CryptoError::MalformedRecord(_))
    ));
    for bad_ver in [0u8, 2u8, 255u8] {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(bad_ver);
        let _ = enc.bytes(&rec.kdf_params().to_bytes());
        let _ = enc.bytes(rec.salt());
        let _ = enc.bytes(&rec.envelope().to_bytes());
        assert_eq!(
            DeviceUnlockRecord::from_bytes(&enc.into_writer()).unwrap_err(),
            CryptoError::UnsupportedRecordVersion(bad_ver)
        );
    }

    // 9. Non-canonical CBOR, indefinite array, wrong array len, wrong salt/kdf_params len,
    //    and empty / >255 account_id / device_id rejected
    let mut non_canonical_ver = vec![0x84, 0x18, 0x01]; // non-minimal u8(1)
    non_canonical_ver.extend_from_slice(&wire[2..]);
    assert!(matches!(
        DeviceUnlockRecord::from_bytes(&non_canonical_ver),
        Err(CryptoError::MalformedRecord(_))
    ));

    let mut indef = vec![0x9f];
    indef.extend_from_slice(&wire[1..]);
    indef.push(0xff);
    assert!(matches!(
        DeviceUnlockRecord::from_bytes(&indef),
        Err(CryptoError::MalformedRecord(_))
    ));

    let bad_salt_len = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(1);
        let _ = enc.bytes(&rec.kdf_params().to_bytes());
        let _ = enc.bytes(&[0u8; 31]);
        let _ = enc.bytes(&rec.envelope().to_bytes());
        enc.into_writer()
    };
    assert!(matches!(
        DeviceUnlockRecord::from_bytes(&bad_salt_len),
        Err(CryptoError::MalformedRecord(_))
    ));

    let bad_kdf_len = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(1);
        let _ = enc.bytes(&[1u8; 12]);
        let _ = enc.bytes(rec.salt());
        let _ = enc.bytes(&rec.envelope().to_bytes());
        enc.into_writer()
    };
    assert!(matches!(
        DeviceUnlockRecord::from_bytes(&bad_kdf_len),
        Err(CryptoError::MalformedRecord(_))
    ));

    let long_id = "x".repeat(256);
    for (aid, did) in [
        ("", "dev-1"),
        ("acct-1", ""),
        (long_id.as_str(), "dev-1"),
        ("acct-1", long_id.as_str()),
    ] {
        assert!(matches!(
            DeviceUnlockRecord::seal(&pw, params, aid, did, &user_key),
            Err(CryptoError::InvalidContext(_))
        ));
        assert!(matches!(
            decoded.open(&pw, aid, did),
            Err(CryptoError::InvalidContext(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// 5. SessionBlob and SealedSessionBlob expiry, swap, and strict codec tests
// ---------------------------------------------------------------------------

#[test]
fn session_blob_and_sealed_session_blob_lifecycle_expiry_swap_and_strict_codec() {
    let uk = UserKey::random().unwrap();
    let wk = WrappingKey::random().unwrap();
    let wrong_wk = WrappingKey::random().unwrap();
    let meta = SessionMetadata {
        account_id: "acct-1".to_owned(),
        created_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        auth_epoch: 42,
    };

    // Invalid metadata rejected on export & seal
    for bad_exp in [meta.created_at_unix, meta.created_at_unix - 1] {
        let bad_meta = SessionMetadata {
            expires_at_unix: bad_exp,
            ..meta.clone()
        };
        assert!(matches!(
            SessionBlob::export(&uk, &bad_meta),
            Err(CryptoError::InvalidContext(_))
        ));
        assert!(matches!(
            SealedSessionBlob::seal(&uk, &bad_meta, &wk),
            Err(CryptoError::InvalidContext(_))
        ));
    }

    let raw_blob = SessionBlob::export(&uk, &meta).unwrap();
    let raw_wire = raw_blob.expose_bytes().to_vec();

    let sealed_blob = SealedSessionBlob::seal(&uk, &meta, &wk).unwrap();
    assert_eq!(sealed_blob.envelope().kdf_id, KdfId::None.id());
    let sealed_wire = sealed_blob.to_bytes();
    let decoded_sealed = SealedSessionBlob::from_bytes(&sealed_wire).unwrap();
    assert_eq!(decoded_sealed, sealed_blob);

    // Valid time bounds: [created_at_unix, expires_at_unix)
    for valid_now in [
        meta.created_at_unix,
        meta.created_at_unix + 1,
        meta.expires_at_unix - 1,
    ] {
        let (k1, m1) = raw_blob.open("acct-1", valid_now).unwrap();
        assert_eq!(k1, uk);
        assert_eq!(m1, meta);

        let (k2, m2) = decoded_sealed.open(&wk, "acct-1", valid_now).unwrap();
        assert_eq!(k2, uk);
        assert_eq!(m2, meta);
    }

    // Not-yet-valid: now < created_at_unix
    assert_eq!(
        raw_blob
            .open("acct-1", meta.created_at_unix - 1)
            .unwrap_err(),
        CryptoError::SessionNotYetValid
    );
    assert_eq!(
        decoded_sealed
            .open(&wk, "acct-1", meta.created_at_unix - 1)
            .unwrap_err(),
        CryptoError::SessionNotYetValid
    );

    // Expired: now >= expires_at_unix
    for expired_now in [meta.expires_at_unix, meta.expires_at_unix + 1] {
        assert_eq!(
            raw_blob.open("acct-1", expired_now).unwrap_err(),
            CryptoError::SessionExpired
        );
        assert_eq!(
            decoded_sealed.open(&wk, "acct-1", expired_now).unwrap_err(),
            CryptoError::SessionExpired
        );
    }

    // Account swap rejected on both raw and sealed blobs
    assert_eq!(
        raw_blob
            .open("acct-2", meta.created_at_unix + 10)
            .unwrap_err(),
        CryptoError::AccountMismatch
    );
    assert_eq!(
        decoded_sealed
            .open(&wk, "acct-2", meta.created_at_unix + 10)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrong wrapping key rejected on sealed blob
    assert_eq!(
        decoded_sealed
            .open(&wrong_wk, "acct-1", meta.created_at_unix + 10)
            .unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Every truncation, trailing byte, and unknown version on raw SessionBlob
    assert!(matches!(
        SessionBlob::open_bytes(&[], "acct-1", meta.created_at_unix + 1),
        Err(CryptoError::MalformedRecord(_))
    ));
    for cut in 1..raw_wire.len() {
        assert!(
            SessionBlob::open_bytes(&raw_wire[..cut], "acct-1", meta.created_at_unix + 1).is_err(),
            "SessionBlob truncation at {cut} unexpectedly succeeded"
        );
    }
    let mut raw_trailing = raw_wire.clone();
    raw_trailing.push(0x00);
    assert!(matches!(
        SessionBlob::open_bytes(&raw_trailing, "acct-1", meta.created_at_unix + 1),
        Err(CryptoError::MalformedRecord(_))
    ));
    for bad_ver in [0u8, 2u8, 255u8] {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(6);
        let _ = enc.u8(bad_ver);
        let _ = enc.str("acct-1");
        let _ = enc.u64(meta.created_at_unix);
        let _ = enc.u64(meta.expires_at_unix);
        let _ = enc.u64(meta.auth_epoch);
        let _ = enc.bytes(uk.expose());
        assert_eq!(
            SessionBlob::open_bytes(&enc.into_writer(), "acct-1", meta.created_at_unix + 1)
                .unwrap_err(),
            CryptoError::UnsupportedRecordVersion(bad_ver)
        );
    }

    // Crafted raw SessionBlob with expires_at <= created_at rejected as MalformedRecord
    let bad_times_wire = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(6);
        let _ = enc.u8(1);
        let _ = enc.str("acct-1");
        let _ = enc.u64(2000);
        let _ = enc.u64(2000);
        let _ = enc.u64(1);
        let _ = enc.bytes(uk.expose());
        enc.into_writer()
    };
    assert!(matches!(
        SessionBlob::open_bytes(&bad_times_wire, "acct-1", 2000),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Every truncation, trailing byte, and unknown version on SealedSessionBlob
    assert!(matches!(
        SealedSessionBlob::from_bytes(&[]),
        Err(CryptoError::MalformedRecord(_))
    ));
    for cut in 1..sealed_wire.len() {
        assert!(
            SealedSessionBlob::from_bytes(&sealed_wire[..cut]).is_err(),
            "SealedSessionBlob truncation at {cut} unexpectedly succeeded"
        );
    }
    let mut sealed_trailing = sealed_wire.clone();
    sealed_trailing.push(0x00);
    assert!(matches!(
        SealedSessionBlob::from_bytes(&sealed_trailing),
        Err(CryptoError::MalformedRecord(_))
    ));
    for bad_ver in [0u8, 2u8, 255u8] {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(2);
        let _ = enc.u8(bad_ver);
        let _ = enc.bytes(&sealed_blob.envelope().to_bytes());
        assert_eq!(
            SealedSessionBlob::from_bytes(&enc.into_writer()).unwrap_err(),
            CryptoError::UnsupportedRecordVersion(bad_ver)
        );
    }

    // Non-canonical CBOR on SessionBlob (non-minimal u64 auth_epoch = 1 encoded as 0x18 0x01)
    let mut non_canonical_sb = Vec::new();
    {
        let mut enc = minicbor::Encoder::new(&mut non_canonical_sb);
        let _ = enc.array(6);
        let _ = enc.u8(1);
        let _ = enc.str("acct-1");
        let _ = enc.u64(1000);
        let _ = enc.u64(2000);
    }
    non_canonical_sb.extend_from_slice(&[0x18, 0x01]); // non-canonical u64(1)
    {
        let mut enc = minicbor::Encoder::new(&mut non_canonical_sb);
        let _ = enc.bytes(uk.expose());
    }
    assert!(matches!(
        SessionBlob::open_bytes(&non_canonical_sb, "acct-1", 1500),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Non-canonical CBOR on SealedSessionBlob (non-minimal version = 1)
    let mut non_canonical_ssb = vec![0x82, 0x18, 0x01];
    non_canonical_ssb.extend_from_slice(&sealed_wire[2..]);
    assert!(matches!(
        SealedSessionBlob::from_bytes(&non_canonical_ssb),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Crafted SessionBlob with wrong user_key length (31 B) rejected
    let bad_uk_len = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(6);
        let _ = enc.u8(1);
        let _ = enc.str("acct-1");
        let _ = enc.u64(1000);
        let _ = enc.u64(2000);
        let _ = enc.u64(1);
        let _ = enc.bytes(&[0u8; 31]);
        enc.into_writer()
    };
    assert!(matches!(
        SessionBlob::open_bytes(&bad_uk_len, "acct-1", 1500),
        Err(CryptoError::MalformedRecord(_))
    ));
}

#[test]
fn every_seal_draws_a_fresh_salt_for_the_same_password() {
    let pw = MasterPassword::new("correct-horse-battery-staple").unwrap();
    let uk = UserKey::random().unwrap();
    let seal = || DeviceUnlockRecord::seal(&pw, floor_kdf_params(), "acct-1", "dev-1", &uk);
    assert_ne!(seal().unwrap().salt(), seal().unwrap().salt());
}

#[test]
fn compatibility_characters_are_not_folded() {
    // NFKC would turn each of these into its plain ASCII counterpart.
    for (compat, plain) in [
        ("\u{FB01}sh", "fish"),
        ("\u{FF21}BC", "ABC"),
        ("x\u{00B2}", "x2"),
    ] {
        assert_ne!(
            MasterPassword::new(compat).unwrap(),
            MasterPassword::new(plain).unwrap()
        );
    }
}

type Decode<'a> = dyn Fn(&[u8]) -> Result<(), CryptoError> + 'a;

#[test]
fn records_reject_non_minimal_heads_and_wrong_element_counts() {
    let pw = MasterPassword::new("correct-horse-battery-staple").unwrap();
    let uk = UserKey::random().unwrap();
    let wk = WrappingKey::random().unwrap();
    let meta = SessionMetadata {
        account_id: "acct-1".to_owned(),
        created_at_unix: 1000,
        expires_at_unix: 2000,
        auth_epoch: 1,
    };
    let device = DeviceUnlockRecord::seal(&pw, floor_kdf_params(), "acct-1", "dev-1", &uk)
        .unwrap()
        .to_bytes();
    let sealed = SealedSessionBlob::seal(&uk, &meta, &wk).unwrap().to_bytes();
    let raw = SessionBlob::export(&uk, &meta)
        .unwrap()
        .expose_bytes()
        .to_vec();

    // Replace the one-byte array head, leaving every element untouched.
    let with_head = |wire: &[u8], head: &[u8]| [head, &wire[1..]].concat();
    let open_raw = |wire: &[u8]| SessionBlob::open_bytes(wire, "acct-1", 1500).map(|_| ());

    // Each head below is non-minimal, or claims one element too many or few.
    let decoders: [(u8, &[u8], &Decode<'_>); 3] = [
        (4, &device, &|w| {
            DeviceUnlockRecord::from_bytes(w).map(|_| ())
        }),
        (2, &sealed, &|w| {
            SealedSessionBlob::from_bytes(w).map(|_| ())
        }),
        (6, &raw, &open_raw),
    ];
    for (count, wire, decode) in decoders {
        assert_eq!(wire[0], 0x80 | count);
        assert!(decode(wire).is_ok());
        for head in [
            vec![0x98, count],
            vec![0x80 | (count + 1)],
            vec![0x80 | (count - 1)],
        ] {
            assert!(
                matches!(
                    decode(&with_head(wire, &head)),
                    Err(CryptoError::MalformedRecord(_))
                ),
                "array head {head:02x?} accepted for a {count}-element record"
            );
        }
    }

    // `account_id` text string with a non-minimal length head (0x78 0x06).
    assert_eq!(raw[2], 0x66);
    let long_str_head = [&raw[..2], &[0x78, 0x06], &raw[3..]].concat();
    assert!(matches!(
        open_raw(&long_str_head),
        Err(CryptoError::MalformedRecord(_))
    ));
}

// ---------------------------------------------------------------------------
// 6. Memory hygiene: ZeroizeOnDrop + redacted Debug for all new secret types
// ---------------------------------------------------------------------------

#[test]
fn new_secret_types_implement_zeroize_on_drop_and_redacted_debug() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<MasterPassword>();
    assert_zeroize_on_drop::<ItemWrapKey>();
    assert_zeroize_on_drop::<LocalDbKey>();
    assert_zeroize_on_drop::<DomainIndexKey>();
    assert_zeroize_on_drop::<ReuseIndexKey>();
    assert_zeroize_on_drop::<HybridKeypairWrapKey>();
    assert_zeroize_on_drop::<UserSubkeys>();
    assert_zeroize_on_drop::<SessionBlob>();

    let mut pw = MasterPassword::new("super-secret-password-999").unwrap();
    let uk = UserKey::from_bytes([0xAB; KEY_LEN]);
    let mut subkeys = uk.derive_subkeys().unwrap();
    let meta = SessionMetadata {
        account_id: "acct-redact".to_owned(),
        created_at_unix: 100,
        expires_at_unix: 200,
        auth_epoch: 1,
    };
    let mut blob = SessionBlob::export(&uk, &meta).unwrap();

    for dbg in [
        format!("{pw:?}"),
        format!("{subkeys:?}"),
        format!("{:?}", subkeys.item_wrap_key()),
        format!("{:?}", subkeys.local_db_key()),
        format!("{:?}", subkeys.domain_index_key()),
        format!("{:?}", subkeys.reuse_index_key()),
        format!("{:?}", subkeys.hybrid_keypair_wrap_key()),
        format!("{blob:?}"),
    ] {
        assert!(dbg.contains("REDACTED"), "missing REDACTED in {dbg}");
        assert!(!dbg.contains("999"), "leaked password in {dbg}");
        assert!(!dbg.contains("171"), "leaked decimal byte in {dbg}");
        assert!(!dbg.contains("acct-redact"), "leaked metadata in {dbg}");
    }

    pw.zeroize();
    subkeys.zeroize();
    assert_eq!(subkeys.item_wrap_key().expose(), &[0u8; KEY_LEN]);
    assert_eq!(subkeys.local_db_key().expose(), &[0u8; KEY_LEN]);
    assert_eq!(subkeys.domain_index_key().expose(), &[0u8; KEY_LEN]);
    assert_eq!(subkeys.reuse_index_key().expose(), &[0u8; KEY_LEN]);
    assert_eq!(subkeys.hybrid_keypair_wrap_key().expose(), &[0u8; KEY_LEN]);
    blob.zeroize();
    assert!(blob.expose_bytes().is_empty());
}
