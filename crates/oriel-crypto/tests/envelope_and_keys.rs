#![allow(clippy::unwrap_used, clippy::expect_used)]

use oriel_crypto::{
    CipherEnvelope, CipherSuite, CryptoError, ENVELOPE_VERSION_V1, EnvelopeContext, ItemDek,
    KEY_LEN, KdfId, KeyArena, MemoryLockStatus, NONCE_LEN, SecretBytes, SecretVec, UserKey,
    WrappingKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

fn sample_ctx<'a>() -> EnvelopeContext<'a> {
    EnvelopeContext {
        tenant_id: "tenant-0193a8f0-0000-7000-8000-000000000001",
        item_id: "item-0193a8f0-0000-7000-8000-000000000042",
        field_path: "item",
    }
}

#[test]
fn envelope_round_trip_and_wire_codec() {
    let key = WrappingKey::random().unwrap();
    let ctx = sample_ctx();
    let plaintext = b"{\"type\":\"login\",\"username\":\"alice\",\"password\":\"s3cr3t!\"}";

    for kdf_id in [KdfId::None, KdfId::Argon2id] {
        let env = CipherEnvelope::seal(&key, kdf_id, ctx, plaintext).unwrap();
        assert_eq!(env.envelope_version, ENVELOPE_VERSION_V1);
        assert_eq!(env.cipher_suite_id, CipherSuite::XChaCha20Poly1305.id());
        assert_eq!(env.kdf_id, kdf_id.id());
        assert_ne!(env.dek_nonce, env.payload_nonce);

        let wire = env.to_bytes();
        let decoded = CipherEnvelope::from_bytes(&wire).unwrap();
        assert_eq!(decoded, env);

        let opened = decoded.open(&key, ctx).unwrap();
        assert_eq!(opened.expose(), plaintext);
    }
}

#[test]
fn envelope_round_trip_empty_plaintext() {
    let key = WrappingKey::random().unwrap();
    let ctx = sample_ctx();
    let env = CipherEnvelope::seal(&key, KdfId::None, ctx, b"").unwrap();
    let wire = env.to_bytes();
    let decoded = CipherEnvelope::from_bytes(&wire).unwrap();
    let opened = decoded.open(&key, ctx).unwrap();
    assert!(opened.is_empty());
}

#[test]
fn item_swap_and_each_aad_component_tamper_rejected() {
    let key = WrappingKey::random().unwrap();
    let ctx_a = EnvelopeContext {
        tenant_id: "tenant-a",
        item_id: "item-a",
        field_path: "item",
    };
    let env_a = CipherEnvelope::seal(&key, KdfId::None, ctx_a, b"secret-a").unwrap();

    // Wrong item_id (item swap)
    let ctx_item_swap = EnvelopeContext {
        item_id: "item-b",
        ..ctx_a
    };
    assert_eq!(
        env_a.open(&key, ctx_item_swap).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrong tenant_id
    let ctx_tenant_swap = EnvelopeContext {
        tenant_id: "tenant-b",
        ..ctx_a
    };
    assert_eq!(
        env_a.open(&key, ctx_tenant_swap).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrong field_path
    let ctx_field_swap = EnvelopeContext {
        field_path: "attachment/1",
        ..ctx_a
    };
    assert_eq!(
        env_a.open(&key, ctx_field_swap).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Wrong wrapping key
    let wrong_key = WrappingKey::random().unwrap();
    assert_eq!(
        env_a.open(&wrong_key, ctx_a).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn every_header_field_tamper_is_rejected() {
    let key = WrappingKey::random().unwrap();
    let ctx = sample_ctx();
    let env = CipherEnvelope::seal(&key, KdfId::None, ctx, b"payload").unwrap();

    // 1. Tamper kdf_id (valid variant, wrong value relative to AAD) -> DecryptionFailed
    let mut bad_kdf = env.clone();
    bad_kdf.kdf_id = KdfId::Argon2id.id();
    let bad_kdf_wire = bad_kdf.to_bytes();
    let decoded_bad_kdf = CipherEnvelope::from_bytes(&bad_kdf_wire).unwrap();
    assert_eq!(
        decoded_bad_kdf.open(&key, ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // 2. Tamper kdf_id to unknown value -> UnsupportedKdf on both decode and open
    let mut unknown_kdf = env.clone();
    unknown_kdf.kdf_id = 42;
    assert_eq!(
        CipherEnvelope::from_bytes(&unknown_kdf.to_bytes()).unwrap_err(),
        CryptoError::UnsupportedKdf(42)
    );
    assert_eq!(
        unknown_kdf.open(&key, ctx).unwrap_err(),
        CryptoError::UnsupportedKdf(42)
    );

    // 3. Tamper cipher_suite_id to unknown value -> UnsupportedCipherSuite
    let mut unknown_suite = env.clone();
    unknown_suite.cipher_suite_id = 99;
    assert_eq!(
        CipherEnvelope::from_bytes(&unknown_suite.to_bytes()).unwrap_err(),
        CryptoError::UnsupportedCipherSuite(99)
    );
    assert_eq!(
        unknown_suite.open(&key, ctx).unwrap_err(),
        CryptoError::UnsupportedCipherSuite(99)
    );

    // 4. Tamper envelope_version to unknown value -> UnsupportedEnvelopeVersion
    let mut unknown_ver = env.clone();
    unknown_ver.envelope_version = 2;
    assert_eq!(
        CipherEnvelope::from_bytes(&unknown_ver.to_bytes()).unwrap_err(),
        CryptoError::UnsupportedEnvelopeVersion(2)
    );
    assert_eq!(
        unknown_ver.open(&key, ctx).unwrap_err(),
        CryptoError::UnsupportedEnvelopeVersion(2)
    );
}

#[test]
fn both_nonces_and_ciphertext_tamper_rejected_with_opaque_error() {
    let key = WrappingKey::random().unwrap();
    let ctx = sample_ctx();
    let env = CipherEnvelope::seal(&key, KdfId::None, ctx, b"sensitive-secret").unwrap();

    // Tamper dek_nonce
    let mut bad_dek_nonce = env.clone();
    bad_dek_nonce.dek_nonce[0] ^= 0x01;
    assert_eq!(
        bad_dek_nonce.open(&key, ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Tamper payload_nonce
    let mut bad_payload_nonce = env.clone();
    bad_payload_nonce.payload_nonce[NONCE_LEN - 1] ^= 0x80;
    assert_eq!(
        bad_payload_nonce.open(&key, ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Tamper wrapped_dek byte
    let mut bad_wrapped_dek = env.clone();
    bad_wrapped_dek.wrapped_dek[0] ^= 0x01;
    assert_eq!(
        bad_wrapped_dek.open(&key, ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Tamper ciphertext byte
    let mut bad_ct = env.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        bad_ct.open(&key, ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Tamper Poly1305 tag byte
    let mut bad_tag = env.clone();
    let last = bad_tag.ciphertext.len() - 1;
    bad_tag.ciphertext[last] ^= 0x01;
    assert_eq!(
        bad_tag.open(&key, ctx).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn wrapped_dek_swapped_between_items_is_rejected() {
    let key = WrappingKey::random().unwrap();
    let ctx_a = EnvelopeContext {
        tenant_id: "tenant-1",
        item_id: "item-A",
        field_path: "item",
    };
    let ctx_b = EnvelopeContext {
        tenant_id: "tenant-1",
        item_id: "item-B",
        field_path: "item",
    };

    let env_a = CipherEnvelope::seal(&key, KdfId::None, ctx_a, b"alpha").unwrap();
    let env_b = CipherEnvelope::seal(&key, KdfId::None, ctx_b, b"beta").unwrap();

    // Swap wrapped_dek (and its nonce) from B into A
    let mut swapped_cross_item = env_a.clone();
    swapped_cross_item.dek_nonce = env_b.dek_nonce;
    swapped_cross_item.wrapped_dek = env_b.wrapped_dek.clone();
    assert_eq!(
        swapped_cross_item.open(&key, ctx_a).unwrap_err(),
        CryptoError::DecryptionFailed
    );

    // Even for the SAME item, swapping wrapped_dek from another seal fails
    // payload decryption because the DEKs differ.
    let env_a2 = CipherEnvelope::seal(&key, KdfId::None, ctx_a, b"alpha-v2").unwrap();
    let mut swapped_same_item = env_a.clone();
    swapped_same_item.dek_nonce = env_a2.dek_nonce;
    swapped_same_item.wrapped_dek = env_a2.wrapped_dek;
    assert_eq!(
        swapped_same_item.open(&key, ctx_a).unwrap_err(),
        CryptoError::DecryptionFailed
    );
}

#[test]
fn strict_decoder_rejects_truncated_trailing_wrong_lengths_and_non_canonical() {
    let key = WrappingKey::random().unwrap();
    let ctx = sample_ctx();
    let env = CipherEnvelope::seal(&key, KdfId::None, ctx, b"strict-codec").unwrap();
    let wire = env.to_bytes();

    // Empty input
    assert!(matches!(
        CipherEnvelope::from_bytes(&[]),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    // Every single prefix truncation must fail
    for cut in 1..wire.len() {
        assert!(
            matches!(
                CipherEnvelope::from_bytes(&wire[..cut]),
                Err(CryptoError::MalformedEnvelope(_))
            ),
            "truncation at {cut} bytes unexpectedly succeeded"
        );
    }

    // Trailing bytes rejected
    let mut with_trailing = wire.clone();
    with_trailing.push(0x00);
    assert!(matches!(
        CipherEnvelope::from_bytes(&with_trailing),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    // Wrong wrapped_dek lengths (47 and 49 instead of 48)
    let mut short_wrapped = env.clone();
    short_wrapped.wrapped_dek.pop();
    assert!(matches!(
        CipherEnvelope::from_bytes(&short_wrapped.to_bytes()),
        Err(CryptoError::MalformedEnvelope(_))
    ));
    let mut long_wrapped = env.clone();
    long_wrapped.wrapped_dek.push(0x00);
    assert!(matches!(
        CipherEnvelope::from_bytes(&long_wrapped.to_bytes()),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    // Wrong dek_nonce and payload_nonce lengths (23 bytes instead of 24)
    let mut bad_dek_nonce_len = Vec::new();
    {
        let mut enc = minicbor::Encoder::new(&mut bad_dek_nonce_len);
        let _ = enc.array(7);
        let _ = enc.u8(ENVELOPE_VERSION_V1);
        let _ = enc.u8(CipherSuite::XChaCha20Poly1305.id());
        let _ = enc.u8(KdfId::None.id());
        let _ = enc.bytes(&[0u8; 23]);
        let _ = enc.bytes(&env.payload_nonce);
        let _ = enc.bytes(&env.wrapped_dek);
        let _ = enc.bytes(&env.ciphertext);
    }
    assert!(matches!(
        CipherEnvelope::from_bytes(&bad_dek_nonce_len),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    let mut bad_payload_nonce_len = Vec::new();
    {
        let mut enc = minicbor::Encoder::new(&mut bad_payload_nonce_len);
        let _ = enc.array(7);
        let _ = enc.u8(ENVELOPE_VERSION_V1);
        let _ = enc.u8(CipherSuite::XChaCha20Poly1305.id());
        let _ = enc.u8(KdfId::None.id());
        let _ = enc.bytes(&env.dek_nonce);
        let _ = enc.bytes(&[0u8; 25]);
        let _ = enc.bytes(&env.wrapped_dek);
        let _ = enc.bytes(&env.ciphertext);
    }
    assert!(matches!(
        CipherEnvelope::from_bytes(&bad_payload_nonce_len),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    // Wrong ciphertext length (15 < 16 byte tag)
    let mut short_ct = env.clone();
    short_ct.ciphertext = vec![0u8; 15];
    assert!(matches!(
        CipherEnvelope::from_bytes(&short_ct.to_bytes()),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    // Non-canonical CBOR u8 encoding for version=1 (`0x18 0x01` instead of `0x01`)
    let mut non_canonical = Vec::new();
    non_canonical.push(0x87); // array(7)
    non_canonical.extend_from_slice(&[0x18, 0x01]); // non-minimal u8(1)
    non_canonical.extend_from_slice(&wire[2..]);
    assert!(matches!(
        CipherEnvelope::from_bytes(&non_canonical),
        Err(CryptoError::MalformedEnvelope(_))
    ));

    // Indefinite-length CBOR array (`0x9f ... 0xff`) rejected
    let mut indef = vec![0x9f];
    indef.extend_from_slice(&wire[1..]);
    indef.push(0xff);
    assert!(matches!(
        CipherEnvelope::from_bytes(&indef),
        Err(CryptoError::MalformedEnvelope(_))
    ));
}

#[test]
fn debug_output_never_contains_secret_key_bytes() {
    let sentinel: [u8; KEY_LEN] = [
        0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x13, 0x37, 0x42, 0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
        0x32, 0x10,
    ];
    let secret_bytes = SecretBytes::from_array(sentinel);
    let user_key = UserKey::from_bytes(sentinel);
    let wrap_key = WrappingKey::from_bytes(sentinel);
    let item_dek = ItemDek::from_bytes(sentinel);
    let secret_vec = SecretVec::from_slice(b"super-secret-master-password-xyzzy");
    let arena = KeyArena::from_slice(b"arena-secret-material-9876543210").unwrap();

    for dbg in [
        format!("{secret_bytes:?}"),
        format!("{user_key:?}"),
        format!("{wrap_key:?}"),
        format!("{item_dek:?}"),
        format!("{secret_vec:?}"),
        format!("{arena:?}"),
    ] {
        assert!(dbg.contains("REDACTED"), "expected REDACTED in: {dbg}");
        assert!(!dbg.contains("222"), "decimal byte leaked in: {dbg}");
        assert!(!dbg.contains("dead"), "hex byte leaked in: {dbg}");
        assert!(!dbg.contains("xyzzy"), "secret_vec leaked in: {dbg}");
        assert!(!dbg.contains("9876543210"), "arena leaked in: {dbg}");
    }
}

#[test]
fn sound_zeroization_and_key_arena_behavior() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SecretBytes<32>>();
    assert_zeroize_on_drop::<SecretVec>();
    assert_zeroize_on_drop::<UserKey>();
    assert_zeroize_on_drop::<WrappingKey>();
    assert_zeroize_on_drop::<ItemDek>();
    assert_zeroize_on_drop::<KeyArena>();

    // In-place live zeroization checks (no reading of freed memory).
    let mut uk = UserKey::from_bytes([0xA5; KEY_LEN]);
    assert_eq!(uk.expose(), &[0xA5; KEY_LEN]);
    uk.zeroize();
    assert_eq!(uk.expose(), &[0u8; KEY_LEN]);

    let mut wk = WrappingKey::from_bytes([0x5A; KEY_LEN]);
    wk.zeroize();
    assert_eq!(wk.expose(), &[0u8; KEY_LEN]);

    let mut dek = ItemDek::from_bytes([0xCC; KEY_LEN]);
    dek.zeroize();
    assert_eq!(dek.expose(), &[0u8; KEY_LEN]);

    let mut sv = SecretVec::from_slice(b"plaintext-vault-entry");
    sv.zeroize();
    assert!(sv.is_empty());

    // KeyArena allocation, status observation, live zeroization, and zero-length error.
    assert_eq!(
        KeyArena::new(0).unwrap_err(),
        CryptoError::InvalidLength {
            expected: 1,
            actual: 0,
        }
    );

    let mut arena = KeyArena::from_slice(&[0x7F; 64]).unwrap();
    assert_eq!(arena.len(), 64);
    assert!(!arena.is_empty());
    assert_eq!(arena.as_bytes(), &[0x7F; 64]);

    #[cfg(any(unix, windows))]
    assert!(
        matches!(
            arena.lock_status(),
            MemoryLockStatus::Locked | MemoryLockStatus::Degraded { .. }
        ),
        "unexpected native lock status: {:?}",
        arena.lock_status()
    );

    #[cfg(target_arch = "wasm32")]
    assert_eq!(arena.lock_status(), MemoryLockStatus::Unsupported);

    arena.zeroize_now();
    assert_eq!(arena.as_bytes(), &[0u8; 64]);
}
