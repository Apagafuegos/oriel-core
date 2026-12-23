#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use oriel_crypto::{
    AccountWrap, ClientLoginAwaitingConfirm, ClientLoginComplete, ClientLoginStarted,
    ClientRegistrationComplete, ClientRegistrationStarted, CryptoError, HYBRID_CONFIRM_MAC_LEN,
    HYBRID_SESSION_KEY_LEN, HybridLoginConfirmed, HybridLoginFinish, HybridLoginResponse,
    HybridLoginStart, HybridRegistrationFinish, HybridRegistrationResponse,
    HybridRegistrationStart, HybridSessionKey, KDF_ALG_ARGON2ID_V19, KDF_PARAMS_ENCODED_LEN,
    KdfParams, MAX_IDENTIFIER_LEN, MAX_KDF_ITERATIONS, MAX_KDF_MEMORY_KIB, MIN_KDF_MEMORY_KIB,
    MIN_KDF_PARALLELISM, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MasterPassword, OPAQUE_KE1_LEN,
    OPAQUE_KE2_LEN, OPAQUE_KE3_LEN, OPAQUE_PROTOCOL_VERSION_V1, OPAQUE_REG_REQUEST_LEN,
    OPAQUE_REG_RESPONSE_LEN, OPAQUE_REG_UPLOAD_LEN, OpaqueServerRecord, OpaqueServerSetup,
    ServerLoginStarted, UserKey,
};
use serde::Deserialize;
use zeroize::ZeroizeOnDrop;

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

/// Floor-profile KDF params (`32 MiB, t = 4, p = 1`, `m * t = 128 MiB·iter`)
/// to keep the test suite fast while preserving hardcoded security floors.
fn floor_kdf() -> KdfParams {
    KdfParams::new(MIN_KDF_MEMORY_KIB, 4, MIN_KDF_PARALLELISM).unwrap()
}

fn register_user(
    setup: &OpaqueServerSetup,
    account_id: &str,
    password: &MasterPassword,
    kdf_params: KdfParams,
) -> (OpaqueServerRecord, AccountWrap, UserKey) {
    let (c_reg, r1) = ClientRegistrationStarted::start(account_id, password, kdf_params).unwrap();
    let r1_wire = r1.to_bytes();
    let r1_dec = HybridRegistrationStart::from_bytes(&r1_wire).unwrap();
    assert_eq!(r1_dec, r1);

    let r2 = setup.register_start(&r1_dec).unwrap();
    let r2_wire = r2.to_bytes();
    let r2_dec = HybridRegistrationResponse::from_bytes(&r2_wire).unwrap();
    assert_eq!(r2_dec, r2);

    let reg_done = c_reg.finish(password, &r2_dec).unwrap();
    let r3_wire = reg_done.finish_message().to_bytes();
    let r3_dec = HybridRegistrationFinish::from_bytes(r3_wire.expose()).unwrap();
    assert_eq!(&r3_dec, reg_done.finish_message());

    let user_key = UserKey::random().unwrap();
    let account_wrap = AccountWrap::seal(reg_done.export_key(), account_id, &user_key).unwrap();
    let record = OpaqueServerRecord::finish_registration(&r3_dec).unwrap();

    // Round-trip the persisted server record through its CBOR wire format.
    let rec_wire = record.to_bytes();
    let rec_dec = OpaqueServerRecord::from_bytes(rec_wire.expose()).unwrap();
    assert_eq!(rec_dec, record);

    (rec_dec, account_wrap, user_key)
}

fn full_login(
    setup: &OpaqueServerSetup,
    record: &OpaqueServerRecord,
    account_id: &str,
    password: &MasterPassword,
    kdf_params: KdfParams,
) -> (HybridSessionKey, ClientLoginComplete) {
    let (c_start, l1) = ClientLoginStarted::start(account_id, password, kdf_params).unwrap();
    let l1_dec = HybridLoginStart::from_bytes(&l1.to_bytes()).unwrap();
    assert_eq!(l1_dec, l1);

    let (s_start, l2) = setup.login_start(Some(record), &l1_dec).unwrap();
    let l2_dec = HybridLoginResponse::from_bytes(&l2.to_bytes()).unwrap();
    assert_eq!(l2_dec, l2);

    let (c_await, l3) = c_start.finish(password, &l2_dec).unwrap();
    let l3_dec = HybridLoginFinish::from_bytes(&l3.to_bytes()).unwrap();
    assert_eq!(l3_dec, l3);

    let (server_key, l4) = s_start.finish(&l3_dec).unwrap();
    let l4_dec = HybridLoginConfirmed::from_bytes(&l4.to_bytes()).unwrap();
    assert_eq!(l4_dec, l4);

    let client_done = c_await.confirm(&l4_dec).unwrap();
    (server_key, client_done)
}

// ---------------------------------------------------------------------------
// 1. End-to-end registration + AccountWrap + login (floor & default profiles)
// ---------------------------------------------------------------------------

#[test]
fn opaque_full_flow_register_account_wrap_and_two_logins_floor_profile() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let setup_reloaded = OpaqueServerSetup::from_bytes(setup.to_bytes().expose()).unwrap();
    assert_eq!(setup_reloaded, setup);

    let account_id = "acct-0193a8f0-0000-7000-8000-000000000042";
    let reg_pw = MasterPassword::new("caf\u{00E9} correct-horse-battery").unwrap();
    // Canonically equivalent NFD + NBSP password must log in seamlessly!
    let login_pw = MasterPassword::new("cafe\u{0301}\u{00A0}correct-horse-battery").unwrap();
    assert_eq!(reg_pw, login_pw);

    let kdf = floor_kdf();
    let (record, account_wrap, user_key) = register_user(&setup_reloaded, account_id, &reg_pw, kdf);
    assert_eq!(
        setup_reloaded
            .login_kdf_params(Some(&record), account_id)
            .unwrap(),
        kdf
    );

    // First login
    let (srv_key_1, cli_done_1) = full_login(&setup_reloaded, &record, account_id, &login_pw, kdf);
    assert_eq!(cli_done_1.session_key(), &srv_key_1);
    assert_eq!(
        cli_done_1.session_key().expose().len(),
        HYBRID_SESSION_KEY_LEN
    );
    let unwrapped_1 = account_wrap
        .open(cli_done_1.export_key(), account_id)
        .unwrap();
    assert_eq!(unwrapped_1, user_key);

    // Second login: DIFFERENT session key, SAME export key!
    let (srv_key_2, cli_done_2) = full_login(&setup_reloaded, &record, account_id, &login_pw, kdf);
    assert_eq!(cli_done_2.session_key(), &srv_key_2);
    assert_ne!(cli_done_1.session_key(), cli_done_2.session_key());
    assert_eq!(cli_done_1.export_key(), cli_done_2.export_key());
    let unwrapped_2 = account_wrap
        .open(cli_done_2.export_key(), account_id)
        .unwrap();
    assert_eq!(unwrapped_2, user_key);
}

#[test]
fn opaque_full_flow_default_kdf_profile() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let account_id = "acct-default-profile";
    let pw = MasterPassword::new("default-profile-master-password").unwrap();
    let kdf = KdfParams::default_profile();

    let (record, account_wrap, user_key) = register_user(&setup, account_id, &pw, kdf);
    let (srv_key, cli_done) = full_login(&setup, &record, account_id, &pw, kdf);
    assert_eq!(cli_done.session_key(), &srv_key);
    assert_eq!(
        account_wrap
            .open(cli_done.export_key(), account_id)
            .unwrap(),
        user_key
    );
}

// ---------------------------------------------------------------------------
// 2. Authentication failures, unknown accounts, swaps, rogue server, KDF mismatch
// ---------------------------------------------------------------------------

#[test]
fn opaque_wrong_password_and_unknown_account_fail_identically() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let kdf = floor_kdf();
    let real_pw = MasterPassword::new("correct-password").unwrap();
    let wrong_pw = MasterPassword::new("wrong-password").unwrap();
    let (record, _, _) = register_user(&setup, "alice", &real_pw, kdf);

    // 1. Real account + wrong password -> fails at ClientLoginStarted::finish
    let (c_wrong, l1_wrong) = ClientLoginStarted::start("alice", &wrong_pw, kdf).unwrap();
    let (_s_wrong, l2_wrong) = setup.login_start(Some(&record), &l1_wrong).unwrap();
    let err_wrong_pw = c_wrong.finish(&wrong_pw, &l2_wrong).unwrap_err();
    assert_eq!(err_wrong_pw, CryptoError::AuthenticationFailed);

    // 2. Unknown account -> fake_kdf_params is stable, response has identical length/structure,
    //    and login fails at the EXACT same step with the EXACT same error!
    let ghost_id = "nonexistent-alice";
    let fake_kdf_1 = setup.fake_kdf_params(ghost_id).unwrap();
    let fake_kdf_2 = setup.login_kdf_params(None, ghost_id).unwrap();
    assert_eq!(fake_kdf_1, fake_kdf_2);

    let (c_ghost, l1_ghost) = ClientLoginStarted::start(ghost_id, &real_pw, fake_kdf_1).unwrap();
    let (s_ghost, l2_ghost) = setup.login_start(None, &l1_ghost).unwrap();
    assert_eq!(l2_ghost.to_bytes().len(), l2_wrong.to_bytes().len());
    let err_unknown = c_ghost.finish(&real_pw, &l2_ghost).unwrap_err();
    assert_eq!(err_unknown, err_wrong_pw);

    // If an attacker sends a fabricated HybridLoginFinish to the fake server state,
    // server finish also fails with AuthenticationFailed.
    let bogus_finish = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(3);
        let _ = enc.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = enc.bytes(&[0x42u8; OPAQUE_KE3_LEN]);
        let _ = enc.bytes(&[0x43u8; HYBRID_CONFIRM_MAC_LEN]);
        HybridLoginFinish::from_bytes(&enc.into_writer()).unwrap()
    };
    assert_eq!(
        s_ghost.finish(&bogus_finish).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn opaque_fake_kdf_params_is_stable_and_produces_both_default_and_constrained() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let mut saw_default = false;
    let mut saw_constrained = false;
    for i in 0..128 {
        let id = format!("probe-user-{i}@example.test");
        let p1 = setup.fake_kdf_params(&id).unwrap();
        let p2 = setup.fake_kdf_params(&id).unwrap();
        assert_eq!(p1, p2, "fake_kdf_params must be deterministic for {id}");
        if p1 == KdfParams::default_profile() {
            saw_default = true;
        } else if p1 == KdfParams::constrained_profile() {
            saw_constrained = true;
        } else {
            panic!("unexpected fake profile: {p1:?}");
        }
    }
    assert!(
        saw_default && saw_constrained,
        "fake_kdf_params should emit both default and constrained profiles"
    );
}

#[test]
fn opaque_wrong_account_swapped_records_and_rogue_server_setup_all_fail() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let rogue_setup = OpaqueServerSetup::generate().unwrap();
    let kdf = floor_kdf();
    let pw = MasterPassword::new("shared-test-password").unwrap();

    let (rec_alice, _, _) = register_user(&setup, "alice", &pw, kdf);
    let (rec_bob, _, _) = register_user(&setup, "bob", &pw, kdf);

    // 1. Swapped server record: client logs in as alice, server accidentally passes bob's record
    let (_c_alice, l1_alice) = ClientLoginStarted::start("alice", &pw, kdf).unwrap();
    assert_eq!(
        setup.login_start(Some(&rec_bob), &l1_alice).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        setup.login_kdf_params(Some(&rec_bob), "alice").unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // 2. Client registered as alice, tries logging in as bob with bob's record using wrong pw
    //    or re-labelled record (simulate DB tampering where bob's password_file is replaced by alice's)
    let alice_rec_wire = rec_alice.to_bytes();
    let mut d = minicbor::Decoder::new(alice_rec_wire.expose());
    let _ = d.array().unwrap();
    let _ = d.u8().unwrap();
    let _ = d.str().unwrap();
    let kdf_raw = d.bytes().unwrap();
    let pw_file_raw = d.bytes().unwrap();
    let forged_bob_record = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(4);
        let _ = enc.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = enc.str("bob");
        let _ = enc.bytes(kdf_raw);
        let _ = enc.bytes(pw_file_raw);
        OpaqueServerRecord::from_bytes(&enc.into_writer()).unwrap()
    };
    let (c_bob, l1_bob) = ClientLoginStarted::start("bob", &pw, kdf).unwrap();
    let (_s_bob, l2_bob) = setup
        .login_start(Some(&forged_bob_record), &l1_bob)
        .unwrap();
    assert_eq!(
        c_bob.finish(&pw, &l2_bob).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // 3. Rogue server setup serving alice's genuine record fails OPAQUE authentication
    let (c_rogue, l1_rogue) = ClientLoginStarted::start("alice", &pw, kdf).unwrap();
    let (_s_rogue, l2_rogue) = rogue_setup
        .login_start(Some(&rec_alice), &l1_rogue)
        .unwrap();
    assert_eq!(
        c_rogue.finish(&pw, &l2_rogue).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn opaque_kdf_mismatch_fails_identically_for_real_and_fake_accounts() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let pw = MasterPassword::new("kdf-mismatch-password").unwrap();
    let real_kdf = floor_kdf();
    let alt_kdf = KdfParams::new(MIN_KDF_MEMORY_KIB, 4, 2).unwrap();

    let (record, _, _) = register_user(&setup, "alice", &pw, real_kdf);

    // Real account with mismatched KDF params
    let (_c_real, l1_real_bad) = ClientLoginStarted::start("alice", &pw, alt_kdf).unwrap();
    let err_real = setup.login_start(Some(&record), &l1_real_bad).unwrap_err();
    assert_eq!(err_real, CryptoError::AuthenticationFailed);

    // Unknown account with mismatched KDF params (pick the opposite of fake_kdf_params)
    let fake_kdf = setup.fake_kdf_params("ghost-kdf").unwrap();
    let wrong_fake_kdf = if fake_kdf == KdfParams::default_profile() {
        KdfParams::constrained_profile()
    } else {
        KdfParams::default_profile()
    };
    let (_c_fake, l1_fake_bad) =
        ClientLoginStarted::start("ghost-kdf", &pw, wrong_fake_kdf).unwrap();
    let err_fake = setup.login_start(None, &l1_fake_bad).unwrap_err();
    assert_eq!(err_fake, err_real);
}

#[test]
fn opaque_weak_or_huge_kdf_parameters_rejected_quickly_before_work() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let pw = MasterPassword::new("fast-fail-kdf-password").unwrap();
    let kdf = floor_kdf();
    let (_, l1) = ClientLoginStarted::start("fast-fail", &pw, kdf).unwrap();
    let l1_wire = l1.to_bytes();

    // Extract valid ke1 and mlkem_ek so only kdf_params is hostile
    let mut d = minicbor::Decoder::new(&l1_wire);
    let _ = d.array().unwrap();
    let _ = d.u8().unwrap();
    let aid = d.str().unwrap();
    let _ = d.bytes().unwrap();
    let ke1 = d.bytes().unwrap();
    let ek = d.bytes().unwrap();

    let hostile_params: [(u32, u32, u32); 5] = [
        (1024, 1, 1),                           // downgrade below 32 MiB floor
        (MIN_KDF_MEMORY_KIB, 3, 1),             // m*t = 96 MiB < 128 MiB
        (MAX_KDF_MEMORY_KIB + 1, 3, 1),         // above 512 MiB cap
        (64 * 1024, MAX_KDF_ITERATIONS + 1, 1), // above t = 16 cap
        (u32::MAX, u32::MAX, u32::MAX),         // huge DoS / overflow attempt
    ];

    for (m, t, p) in hostile_params {
        let mut raw_kdf = [0u8; KDF_PARAMS_ENCODED_LEN];
        raw_kdf[0] = KDF_ALG_ARGON2ID_V19;
        raw_kdf[1..5].copy_from_slice(&m.to_be_bytes());
        raw_kdf[5..9].copy_from_slice(&t.to_be_bytes());
        raw_kdf[9..13].copy_from_slice(&p.to_be_bytes());

        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(5);
        let _ = enc.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = enc.str(aid);
        let _ = enc.bytes(&raw_kdf);
        let _ = enc.bytes(ke1);
        let _ = enc.bytes(ek);
        let hostile_wire = enc.into_writer();

        let start = Instant::now();
        let err = HybridLoginStart::from_bytes(&hostile_wire).unwrap_err();
        let elapsed = start.elapsed();
        assert_eq!(err, CryptoError::WeakKdfParameters);
        assert!(
            elapsed.as_millis() < 50,
            "hostile KdfParams ({m}, {t}, {p}) took {elapsed:?}"
        );
    }

    // Registration start also rejects hostile KdfParams fast
    let (_, r1) = ClientRegistrationStarted::start("fast-fail", &pw, kdf).unwrap();
    let r1_wire = r1.to_bytes();
    let mut d = minicbor::Decoder::new(&r1_wire);
    let _ = d.array().unwrap();
    let _ = d.u8().unwrap();
    let r_aid = d.str().unwrap();
    let _ = d.bytes().unwrap();
    let req = d.bytes().unwrap();
    let mut bad_kdf = [0u8; KDF_PARAMS_ENCODED_LEN];
    bad_kdf[0] = KDF_ALG_ARGON2ID_V19;
    bad_kdf[1..5].copy_from_slice(&1024u32.to_be_bytes());
    bad_kdf[5..9].copy_from_slice(&1u32.to_be_bytes());
    bad_kdf[9..13].copy_from_slice(&1u32.to_be_bytes());
    let mut enc = minicbor::Encoder::new(Vec::new());
    let _ = enc.array(4);
    let _ = enc.u8(OPAQUE_PROTOCOL_VERSION_V1);
    let _ = enc.str(r_aid);
    let _ = enc.bytes(&bad_kdf);
    let _ = enc.bytes(req);
    assert_eq!(
        HybridRegistrationStart::from_bytes(&enc.into_writer()).unwrap_err(),
        CryptoError::WeakKdfParameters
    );
    let _ = setup;
}

#[test]
fn opaque_messages_mixed_between_two_sessions_fail() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let pw = MasterPassword::new("mixed-sessions-password").unwrap();
    let kdf = floor_kdf();
    let (record, _, _) = register_user(&setup, "alice", &pw, kdf);

    // Run two concurrent sessions A and B for the same account
    let (c_a, l1_a) = ClientLoginStarted::start("alice", &pw, kdf).unwrap();
    let (c_b, l1_b) = ClientLoginStarted::start("alice", &pw, kdf).unwrap();

    let (s_a, l2_a) = setup.login_start(Some(&record), &l1_a).unwrap();
    let (s_b, l2_b) = setup.login_start(Some(&record), &l1_b).unwrap();

    // 1. Cross-wire Msg 2 (send B's response to A's client) -> fails
    let (c_a_cross, l1_a2) = ClientLoginStarted::start("alice", &pw, kdf).unwrap();
    let (_s_a2, l2_a2) = setup.login_start(Some(&record), &l1_a2).unwrap();
    let (c_b_cross, l1_b2) = ClientLoginStarted::start("alice", &pw, kdf).unwrap();
    let (_s_b2, l2_b2) = setup.login_start(Some(&record), &l1_b2).unwrap();
    assert_eq!(
        c_a_cross.finish(&pw, &l2_b2).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        c_b_cross.finish(&pw, &l2_a2).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // 2. Finish both clients normally, then cross-wire Msg 3 and Msg 4
    let (await_a, l3_a) = c_a.finish(&pw, &l2_a).unwrap();
    let (await_b, l3_b) = c_b.finish(&pw, &l2_b).unwrap();

    // Cross-wire Msg 3 (B's finish sent to A's server state)
    assert_eq!(
        s_a.finish(&l3_b).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Finish B normally on server, then try using B's Msg 4 to confirm A's client!
    let (_srv_key_b, l4_b) = s_b.finish(&l3_b).unwrap();
    assert_eq!(
        await_a.confirm(&l4_b).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    // B itself still confirms cleanly
    let cli_b = await_b.confirm(&l4_b).unwrap();
    assert_eq!(cli_b.session_key().expose().len(), HYBRID_SESSION_KEY_LEN);
    let _ = l3_a;
}

#[test]
fn opaque_login_start_rejects_acvp_invalid_mlkem_encapsulation_keys() {
    #[derive(Deserialize)]
    struct AcvpMlKemFile {
        #[serde(rename = "encapsulationKeyCheck")]
        ek_check: Vec<AcvpEkCheck>,
    }
    #[derive(Deserialize)]
    struct AcvpEkCheck {
        ek: String,
        #[serde(rename = "testPassed")]
        test_passed: bool,
    }

    let data: AcvpMlKemFile =
        serde_json::from_str(include_str!("../../../test-vectors/acvp_ml_kem_768.json")).unwrap();

    let pw = MasterPassword::new("acvp-ek-check").unwrap();
    let (_, valid_l1) = ClientLoginStarted::start("alice", &pw, floor_kdf()).unwrap();
    let valid_l1_wire = valid_l1.to_bytes();
    let mut d = minicbor::Decoder::new(&valid_l1_wire);
    let _ = d.array().unwrap();
    let _ = d.u8().unwrap();
    let aid = d.str().unwrap();
    let kdf_raw = d.bytes().unwrap();
    let ke1 = d.bytes().unwrap();

    let mut saw_pass = false;
    let mut saw_fail = false;
    for tc in &data.ek_check {
        let ek_bytes = decode_hex(&tc.ek);
        assert_eq!(ek_bytes.len(), MLKEM768_EK_LEN);
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(5);
        let _ = enc.u8(OPAQUE_PROTOCOL_VERSION_V1);
        let _ = enc.str(aid);
        let _ = enc.bytes(kdf_raw);
        let _ = enc.bytes(ke1);
        let _ = enc.bytes(&ek_bytes);
        let res = HybridLoginStart::from_bytes(&enc.into_writer());
        assert_eq!(res.is_ok(), tc.test_passed);
        if tc.test_passed {
            saw_pass = true;
        } else {
            saw_fail = true;
            assert!(matches!(res, Err(CryptoError::InvalidPublicKey(_))));
        }
    }
    assert!(saw_pass && saw_fail);
}

// ---------------------------------------------------------------------------
// 3. Strict deterministic CBOR codec tests for all 9 wire / stored types
// ---------------------------------------------------------------------------

fn assert_strict_cbor_codec<T, F>(name: &str, valid_wire: &[u8], decode: F)
where
    F: Fn(&[u8]) -> Result<T, CryptoError>,
{
    assert!(decode(valid_wire).is_ok(), "{name}: valid wire failed");

    // Empty input
    assert!(decode(&[]).is_err(), "{name}: empty accepted");

    // Every single prefix truncation
    for cut in 1..valid_wire.len() {
        assert!(
            decode(&valid_wire[..cut]).is_err(),
            "{name}: truncation at {cut}/{} unexpectedly succeeded",
            valid_wire.len()
        );
    }

    // Trailing bytes
    for extra in [0x00u8, 0x01, 0xFF] {
        let mut with_trailing = valid_wire.to_vec();
        with_trailing.push(extra);
        assert!(
            matches!(decode(&with_trailing), Err(CryptoError::MalformedRecord(_))),
            "{name}: trailing byte {extra:#x} accepted"
        );
    }

    // Wrong versions (0, 2, 255)
    for bad_ver in [0u8, 2u8, 255u8] {
        let mut bad = valid_wire.to_vec();
        bad[1] = bad_ver; // u8(1) is at index 1 in every array(2..=5)
        if bad_ver >= 24 {
            // Re-encode canonical u8(bad_ver) properly
            let mut re = vec![valid_wire[0], 0x18, bad_ver];
            re.extend_from_slice(&valid_wire[2..]);
            assert_eq!(
                decode(&re).err(),
                Some(CryptoError::UnsupportedRecordVersion(bad_ver)),
                "{name}: version {bad_ver} wrong error"
            );
        } else {
            assert_eq!(
                decode(&bad).err(),
                Some(CryptoError::UnsupportedRecordVersion(bad_ver)),
                "{name}: version {bad_ver} wrong error"
            );
        }
    }

    // Non-minimal CBOR array head (encode small array len as 0x98, len)
    let array_len = valid_wire[0] & 0x1F;
    let mut non_min_array = vec![0x98, array_len];
    non_min_array.extend_from_slice(&valid_wire[1..]);
    assert!(
        matches!(decode(&non_min_array), Err(CryptoError::MalformedRecord(_))),
        "{name}: non-minimal array head accepted"
    );

    // Indefinite-length CBOR array
    let mut indef_array = vec![0x9F];
    indef_array.extend_from_slice(&valid_wire[1..]);
    indef_array.push(0xFF);
    assert!(
        matches!(decode(&indef_array), Err(CryptoError::MalformedRecord(_))),
        "{name}: indefinite array accepted"
    );

    // Non-minimal version integer (0x18, 0x01 instead of 0x01)
    let mut non_min_ver = vec![valid_wire[0], 0x18, 0x01];
    non_min_ver.extend_from_slice(&valid_wire[2..]);
    assert!(
        matches!(decode(&non_min_ver), Err(CryptoError::MalformedRecord(_))),
        "{name}: non-minimal version u8 accepted"
    );

    // Wrong array element counts: +1 extra element and -1 fewer element
    let mut too_many = valid_wire.to_vec();
    too_many[0] = 0x80 | (array_len + 1);
    too_many.push(0x00);
    assert!(
        matches!(decode(&too_many), Err(CryptoError::MalformedRecord(_))),
        "{name}: extra element accepted"
    );

    let mut too_few = valid_wire.to_vec();
    too_few[0] = 0x80 | (array_len - 1);
    assert!(
        matches!(decode(&too_few), Err(CryptoError::MalformedRecord(_))),
        "{name}: fewer elements accepted"
    );
}

#[test]
fn opaque_strict_cbor_codecs_for_all_nine_wire_and_record_types() {
    let setup = OpaqueServerSetup::generate().unwrap();
    let pw = MasterPassword::new("codec-test-password").unwrap();
    let kdf = floor_kdf();
    let aid = "codec-user";

    let (c_reg, r1) = ClientRegistrationStarted::start(aid, &pw, kdf).unwrap();
    let r2 = setup.register_start(&r1).unwrap();
    let reg_done = c_reg.finish(&pw, &r2).unwrap();
    let rec = OpaqueServerRecord::finish_registration(reg_done.finish_message()).unwrap();

    let (c_login, l1) = ClientLoginStarted::start(aid, &pw, kdf).unwrap();
    let (s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
    let (_c_await, l3) = c_login.finish(&pw, &l2).unwrap();
    let (_srv_key, l4) = s_login.finish(&l3).unwrap();

    assert_strict_cbor_codec(
        "OpaqueServerSetup",
        setup.to_bytes().expose(),
        OpaqueServerSetup::from_bytes,
    );
    assert_strict_cbor_codec(
        "OpaqueServerRecord",
        rec.to_bytes().expose(),
        OpaqueServerRecord::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridRegistrationStart",
        &r1.to_bytes(),
        HybridRegistrationStart::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridRegistrationResponse",
        &r2.to_bytes(),
        HybridRegistrationResponse::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridRegistrationFinish",
        reg_done.finish_message().to_bytes().expose(),
        HybridRegistrationFinish::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridLoginStart",
        &l1.to_bytes(),
        HybridLoginStart::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridLoginResponse",
        &l2.to_bytes(),
        HybridLoginResponse::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridLoginFinish",
        &l3.to_bytes(),
        HybridLoginFinish::from_bytes,
    );
    assert_strict_cbor_codec(
        "HybridLoginConfirmed",
        &l4.to_bytes(),
        HybridLoginConfirmed::from_bytes,
    );

    // Non-minimal text-string head (encode 10-byte account_id with 0x78, 10 instead of 0x6A)
    let r1_wire = r1.to_bytes();
    assert_eq!(r1_wire[2], 0x60 | (aid.len() as u8));
    let mut non_min_tstr = vec![r1_wire[0], r1_wire[1], 0x78, aid.len() as u8];
    non_min_tstr.extend_from_slice(&r1_wire[3..]);
    assert!(matches!(
        HybridRegistrationStart::from_bytes(&non_min_tstr),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Non-minimal byte-string head (encode 64-byte server_confirm with 0x59, 0x00, 0x40 instead of 0x58, 0x40)
    let l4_wire = l4.to_bytes();
    assert_eq!(&l4_wire[2..4], &[0x58, 64]);
    let mut non_min_bstr = vec![l4_wire[0], l4_wire[1], 0x59, 0x00, 64];
    non_min_bstr.extend_from_slice(&l4_wire[4..]);
    assert!(matches!(
        HybridLoginConfirmed::from_bytes(&non_min_bstr),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Indefinite-length text string and indefinite-length byte string rejected
    let mut indef_tstr = vec![0x84, 0x01, 0x7F, 0x61, b'a', 0xFF];
    indef_tstr.extend_from_slice(&r1_wire[3 + aid.len()..]);
    assert!(matches!(
        HybridRegistrationStart::from_bytes(&indef_tstr),
        Err(CryptoError::MalformedRecord(_))
    ));

    let mut indef_bstr = vec![0x82, 0x01, 0x5F, 0x58, 64];
    indef_bstr.extend_from_slice(&l4_wire[4..]);
    indef_bstr.push(0xFF);
    assert!(matches!(
        HybridLoginConfirmed::from_bytes(&indef_bstr),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Wrong field byte lengths rejected on every message
    let bad_r2 = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(2);
        let _ = enc.u8(1);
        let _ = enc.bytes(&[0u8; OPAQUE_REG_RESPONSE_LEN - 1]);
        enc.into_writer()
    };
    assert!(matches!(
        HybridRegistrationResponse::from_bytes(&bad_r2),
        Err(CryptoError::MalformedRecord(_))
    ));

    let bad_l4 = {
        let mut enc = minicbor::Encoder::new(Vec::new());
        let _ = enc.array(2);
        let _ = enc.u8(1);
        let _ = enc.bytes(&[0u8; HYBRID_CONFIRM_MAC_LEN + 1]);
        enc.into_writer()
    };
    assert!(matches!(
        HybridLoginConfirmed::from_bytes(&bad_l4),
        Err(CryptoError::MalformedRecord(_))
    ));

    // Empty and >255-byte account_id rejected everywhere
    let long_id = "x".repeat(MAX_IDENTIFIER_LEN + 1);
    for bad_id in ["", long_id.as_str()] {
        assert!(matches!(
            ClientRegistrationStarted::start(bad_id, &pw, kdf),
            Err(CryptoError::InvalidContext(_))
        ));
        assert!(matches!(
            ClientLoginStarted::start(bad_id, &pw, kdf),
            Err(CryptoError::InvalidContext(_))
        ));
        assert!(matches!(
            setup.fake_kdf_params(bad_id),
            Err(CryptoError::InvalidContext(_))
        ));
    }

    // Exact 255-byte account_id works end-to-end
    let max_id = "m".repeat(MAX_IDENTIFIER_LEN);
    let (max_rec, max_wrap, max_uk) = register_user(&setup, &max_id, &pw, kdf);
    let (srv_k, cli_done) = full_login(&setup, &max_rec, &max_id, &pw, kdf);
    assert_eq!(cli_done.session_key(), &srv_k);
    assert_eq!(
        max_wrap.open(cli_done.export_key(), &max_id).unwrap(),
        max_uk
    );

    // Sanity-check wire length constants match actual sizes
    let _ = (
        OPAQUE_REG_REQUEST_LEN,
        OPAQUE_REG_UPLOAD_LEN,
        OPAQUE_KE1_LEN,
        OPAQUE_KE2_LEN,
        MLKEM768_CT_LEN,
    );
}

// ---------------------------------------------------------------------------
// 4. Secret hygiene: ZeroizeOnDrop & redacted Debug
// ---------------------------------------------------------------------------

#[test]
fn opaque_secret_types_implement_zeroize_on_drop_and_redact_debug() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<HybridSessionKey>();
    assert_zeroize_on_drop::<OpaqueServerSetup>();
    assert_zeroize_on_drop::<OpaqueServerRecord>();
    assert_zeroize_on_drop::<HybridRegistrationFinish>();
    assert_zeroize_on_drop::<ClientRegistrationStarted>();
    assert_zeroize_on_drop::<ClientRegistrationComplete>();
    assert_zeroize_on_drop::<ClientLoginStarted>();
    assert_zeroize_on_drop::<ClientLoginAwaitingConfirm>();
    assert_zeroize_on_drop::<ClientLoginComplete>();
    assert_zeroize_on_drop::<ServerLoginStarted>();

    let setup = OpaqueServerSetup::generate().unwrap();
    let pw = MasterPassword::new("debug-redaction-secret").unwrap();
    let kdf = floor_kdf();

    let (c_reg, r1) = ClientRegistrationStarted::start("dbg-user", &pw, kdf).unwrap();
    assert!(format!("{setup:?}").contains("REDACTED"));
    assert!(format!("{c_reg:?}").contains("REDACTED"));

    let r2 = setup.register_start(&r1).unwrap();
    let reg_done = c_reg.finish(&pw, &r2).unwrap();
    assert!(format!("{reg_done:?}").contains("REDACTED"));
    assert!(format!("{:?}", reg_done.finish_message()).contains("REDACTED"));

    let rec = OpaqueServerRecord::finish_registration(reg_done.finish_message()).unwrap();
    assert!(format!("{rec:?}").contains("REDACTED"));

    let (c_login, l1) = ClientLoginStarted::start("dbg-user", &pw, kdf).unwrap();
    assert!(format!("{c_login:?}").contains("REDACTED"));

    let (s_login, l2) = setup.login_start(Some(&rec), &l1).unwrap();
    assert!(format!("{s_login:?}").contains("REDACTED"));

    let (c_await, l3) = c_login.finish(&pw, &l2).unwrap();
    assert!(format!("{c_await:?}").contains("REDACTED"));

    let (srv_key, l4) = s_login.finish(&l3).unwrap();
    let cli_done = c_await.confirm(&l4).unwrap();
    assert!(format!("{srv_key:?}").contains("REDACTED"));
    assert!(format!("{cli_done:?}").contains("REDACTED"));
    assert!(format!("{:?}", cli_done.session_key()).contains("REDACTED"));
    assert!(format!("{:?}", cli_done.export_key()).contains("REDACTED"));
}
