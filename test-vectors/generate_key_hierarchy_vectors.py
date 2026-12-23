#!/usr/bin/env python3
"""Independent golden test vector generator for oriel-crypto key hierarchy (v1).

Computes all vectors strictly outside oriel-crypto using:
- argon2-cffi (reference C phc-winner-argon2) cross-checked against OpenSSL 3.5
  via cryptography.hazmat.primitives.kdf.argon2.Argon2id
- Python stdlib hashlib (SHA-512), hmac, struct, unicodedata
- Independent HChaCha20 + cryptography ChaCha20Poly1305 (self-verified against
  IETF draft-irtf-cfrg-xchacha-03 Appendix A.3.1)
- Independent RFC 8949 Core Deterministic CBOR encoder

Re-run from the oriel-core repository root using a virtual environment outside
the repository (or with uv):

    uv run --with argon2-cffi --with cryptography \\
        python3 test-vectors/generate_key_hierarchy_vectors.py \\
        --output test-vectors/pk_key_hierarchy_v1_golden.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import unicodedata
from pathlib import Path

from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id as OpenSslArgon2id


# ---------------------------------------------------------------------------
# RFC 8949 Core Deterministic CBOR encoder (unsigned int, bstr, tstr, array)
# ---------------------------------------------------------------------------

def cbor_head(major: int, value: int) -> bytes:
    assert 0 <= major <= 7
    assert value >= 0
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return struct.pack("!BH", prefix | 25, value)
    if value <= 0xFFFFFFFF:
        return struct.pack("!BI", prefix | 26, value)
    return struct.pack("!BQ", prefix | 27, value)


def cbor_uint(n: int) -> bytes:
    return cbor_head(0, n)


def cbor_bstr(b: bytes) -> bytes:
    return cbor_head(2, len(b)) + b


def cbor_tstr(s: str) -> bytes:
    b = s.encode("utf-8")
    return cbor_head(3, len(b)) + b


def cbor_array(items: list[bytes]) -> bytes:
    return cbor_head(4, len(items)) + b"".join(items)


# ---------------------------------------------------------------------------
# Independent XChaCha20-Poly1305 (HChaCha20 + ChaCha20Poly1305)
# ---------------------------------------------------------------------------

def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    assert len(key) == 32 and len(nonce16) == 16
    state = list(struct.unpack("<4I", b"expand 32-byte k"))
    state.extend(struct.unpack("<8I", key))
    state.extend(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def xchacha20_poly1305_encrypt(
    key: bytes, nonce24: bytes, aad: bytes, plaintext: bytes
) -> bytes:
    assert len(key) == 32 and len(nonce24) == 24
    subkey = hchacha20(key, nonce24[:16])
    chacha_nonce = b"\x00\x00\x00\x00" + nonce24[16:]
    return ChaCha20Poly1305(subkey).encrypt(chacha_nonce, plaintext, aad)


def self_test_xchacha20_poly1305() -> None:
    """Verify against IETF draft-irtf-cfrg-xchacha-03 Appendix A.3.1."""
    key = bytes.fromhex(
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    )
    nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only "
        b"one tip for the future, sunscreen would be it."
    )
    expected = bytes.fromhex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
        "21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780a"
        "cf49"
    )
    actual = xchacha20_poly1305_encrypt(key, nonce, aad, pt)
    assert actual == expected, "XChaCha20-Poly1305 A.3.1 self-test failed"


# ---------------------------------------------------------------------------
# Independent HKDF-SHA-512 (RFC 5869)
# ---------------------------------------------------------------------------

def hkdf_sha512(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


# ---------------------------------------------------------------------------
# Independent Argon2id v19 cross-checked between argon2-cffi and OpenSSL 3.5
# ---------------------------------------------------------------------------

def argon2id_cross_checked(
    password: bytes,
    salt: bytes,
    memory_kib: int,
    iterations: int,
    parallelism: int,
    length: int = 32,
) -> bytes:
    c_ref = hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=iterations,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=length,
        type=Argon2Type.ID,
        version=19,
    )
    openssl_out = OpenSslArgon2id(
        salt=salt,
        length=length,
        iterations=iterations,
        lanes=parallelism,
        memory_cost=memory_kib,
    ).derive(password)
    assert c_ref == openssl_out, (
        f"argon2-cffi and OpenSSL Argon2id disagreed for "
        f"m={memory_kib}, t={iterations}, p={parallelism}"
    )
    return c_ref


def self_test_argon2id_rfc9106() -> dict[str, object]:
    """Verify OpenSSL Argon2id against RFC 9106 Section 5.3."""
    pwd = bytes([0x01] * 32)
    salt = bytes([0x02] * 16)
    secret = bytes([0x03] * 8)
    ad = bytes([0x04] * 12)
    expected = bytes.fromhex(
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    )
    actual = OpenSslArgon2id(
        salt=salt,
        length=32,
        iterations=3,
        lanes=4,
        memory_cost=32,
        ad=ad,
        secret=secret,
    ).derive(pwd)
    assert actual == expected, "RFC 9106 Section 5.3 self-test failed"
    return {
        "password_hex": pwd.hex(),
        "salt_hex": salt.hex(),
        "secret_hex": secret.hex(),
        "ad_hex": ad.hex(),
        "memory_kib": 32,
        "iterations": 3,
        "parallelism": 4,
        "tag_len": 32,
        "expected_tag_hex": expected.hex(),
    }


# ---------------------------------------------------------------------------
# Protocol helpers matching openspec/changes/p1-core-crypto-protocol/design.md
# ---------------------------------------------------------------------------

def normalize_master_password(raw: str) -> bytes:
    mapped = "".join(
        " " if (ch != " " and unicodedata.category(ch) == "Zs") else ch
        for ch in raw
    )
    return unicodedata.normalize("NFC", mapped).encode("utf-8")


def encode_kdf_params(memory_kib: int, iterations: int, parallelism: int) -> bytes:
    return struct.pack("!BIII", 1, memory_kib, iterations, parallelism)


def encode_aad(
    domain: str,
    envelope_version: int,
    cipher_suite_id: int,
    kdf_id: int,
    tenant_id: str,
    item_id: str,
    field_path: str,
) -> bytes:
    return cbor_array(
        [
            cbor_tstr(domain),
            cbor_uint(envelope_version),
            cbor_uint(cipher_suite_id),
            cbor_uint(kdf_id),
            cbor_tstr(tenant_id),
            cbor_tstr(item_id),
            cbor_tstr(field_path),
        ]
    )


def seal_cipher_envelope_v1(
    wrapping_key: bytes,
    dek: bytes,
    dek_nonce: bytes,
    payload_nonce: bytes,
    kdf_id: int,
    tenant_id: str,
    item_id: str,
    field_path: str,
    plaintext: bytes,
) -> bytes:
    dek_aad = encode_aad(
        "pk-env-dek-v1", 1, 1, kdf_id, tenant_id, item_id, field_path
    )
    payload_aad = encode_aad(
        "pk-env-payload-v1", 1, 1, kdf_id, tenant_id, item_id, field_path
    )
    wrapped_dek = xchacha20_poly1305_encrypt(wrapping_key, dek_nonce, dek_aad, dek)
    ciphertext = xchacha20_poly1305_encrypt(dek, payload_nonce, payload_aad, plaintext)
    return cbor_array(
        [
            cbor_uint(1),
            cbor_uint(1),
            cbor_uint(kdf_id),
            cbor_bstr(dek_nonce),
            cbor_bstr(payload_nonce),
            cbor_bstr(wrapped_dek),
            cbor_bstr(ciphertext),
        ]
    )


def seq_bytes(start: int, length: int) -> bytes:
    return bytes((start + i) & 0xFF for i in range(length))


def generate_vectors() -> dict[str, object]:
    self_test_xchacha20_poly1305()
    rfc9106 = self_test_argon2id_rfc9106()

    # 1. Password normalization vectors
    norm_inputs = [
        ("nfc_composed", "caf\u00e9 \u00c5ngstr\u00f6m"),
        ("nfd_decomposed_and_non_ascii_spaces", "cafe\u0301\u00a0A\u030angstro\u0308m"),
        ("leading_trailing_and_case", "  PaSsWoRd\u3000"),
        ("cjk_and_zwj_emoji", "\u30d1\u30b9\u30ef\u30fc\u30c9\u9375-\U0001f469\u200d\U0001f4bb"),
    ]
    password_normalization = [
        {
            "name": name,
            "input": raw,
            "normalized_utf8_hex": normalize_master_password(raw).hex(),
        }
        for name, raw in norm_inputs
    ]

    # 2. Canonical KdfParams + Argon2id profile vectors (argon2-cffi + OpenSSL)
    kdf_pwd_raw = "cafe\u0301\u00a0horse-battery-staple"
    kdf_pwd_norm = normalize_master_password(kdf_pwd_raw)
    kdf_salt = seq_bytes(0xA0, 32)
    profiles = [
        ("default", 64 * 1024, 3, 4),
        ("constrained", 48 * 1024, 4, 1),
        ("floor", 32 * 1024, 4, 1),
    ]
    argon2id_profiles = []
    for name, m_kib, t, p in profiles:
        derived = argon2id_cross_checked(kdf_pwd_norm, kdf_salt, m_kib, t, p, 32)
        argon2id_profiles.append(
            {
                "name": name,
                "raw_password": kdf_pwd_raw,
                "normalized_password_hex": kdf_pwd_norm.hex(),
                "salt_hex": kdf_salt.hex(),
                "memory_kib": m_kib,
                "iterations": t,
                "parallelism": p,
                "canonical_params_hex": encode_kdf_params(m_kib, t, p).hex(),
                "derived_key_hex": derived.hex(),
            }
        )

    # 3. UserKey subkeys (all 5)
    user_key = seq_bytes(0x00, 32)
    subkey_labels = [
        ("item_wrap_key", "pk-item-wrap-v1"),
        ("local_db_key", "pk-local-db-v1"),
        ("domain_index_key", "pk-domain-index-v1"),
        ("reuse_index_key", "pk-reuse-index-v1"),
        ("hybrid_keypair_wrap_key", "pk-hybrid-keypair-wrap-v1"),
    ]
    subkeys_out: dict[str, str] = {}
    for field_name, label in subkey_labels:
        label_b = label.encode("utf-8")
        info = (
            b"pk-user-subkey-v1"
            + bytes([1])
            + struct.pack("!H", len(label_b))
            + label_b
            + struct.pack("!H", 32)
        )
        subkeys_out[field_name] = hkdf_sha512(
            b"pk-user-subkey-salt-v1", user_key, info, 32
        ).hex()

    # 4. AccountWrap golden vector
    account_id = "acct-0193a8f0-0000-7000-8000-000000000001"
    account_id_b = account_id.encode("utf-8")
    export_key = seq_bytes(0x10, 64)
    account_wrap_info = (
        b"pk-account-wrap-v1"
        + bytes([1])
        + struct.pack("!H", len(account_id_b))
        + account_id_b
        + struct.pack("!H", 32)
    )
    account_wrap_key = hkdf_sha512(
        b"pk-account-wrap-salt-v1", export_key, account_wrap_info, 32
    )
    aw_dek = seq_bytes(0x50, 32)
    aw_dek_nonce = seq_bytes(0x70, 24)
    aw_payload_nonce = seq_bytes(0x88, 24)
    aw_env = seal_cipher_envelope_v1(
        account_wrap_key,
        aw_dek,
        aw_dek_nonce,
        aw_payload_nonce,
        0,
        account_id,
        "account-wrap-v1",
        "user-key",
        user_key,
    )
    aw_wire = cbor_array([cbor_uint(1), cbor_bstr(aw_env)])

    # 5. DeviceUnlockRecord golden vector (floor profile: 32 MiB, t=4, p=1)
    device_id = "dev-0193a8f0-0000-7000-8000-000000000099"
    dur_pwd_raw = "cafe\u0301\u3000\U0001f511"
    dur_pwd_norm = normalize_master_password(dur_pwd_raw)
    dur_salt = seq_bytes(0xC0, 32)
    dur_m, dur_t, dur_p = 32 * 1024, 4, 1
    dur_params_bytes = encode_kdf_params(dur_m, dur_t, dur_p)
    dur_local_key = argon2id_cross_checked(
        dur_pwd_norm, dur_salt, dur_m, dur_t, dur_p, 32
    )
    dur_dek = seq_bytes(0x20, 32)
    dur_dek_nonce = seq_bytes(0x40, 24)
    dur_payload_nonce = seq_bytes(0x58, 24)
    dur_env = seal_cipher_envelope_v1(
        dur_local_key,
        dur_dek,
        dur_dek_nonce,
        dur_payload_nonce,
        1,
        account_id,
        device_id,
        "device-unlock-v1",
        user_key,
    )
    dur_wire = cbor_array(
        [
            cbor_uint(1),
            cbor_bstr(dur_params_bytes),
            cbor_bstr(dur_salt),
            cbor_bstr(dur_env),
        ]
    )

    # 6. SessionBlob + SealedSessionBlob golden vectors
    created_at_unix = 1_766_300_000
    expires_at_unix = 1_766_303_600
    auth_epoch = 7
    session_blob_wire = cbor_array(
        [
            cbor_uint(1),
            cbor_tstr(account_id),
            cbor_uint(created_at_unix),
            cbor_uint(expires_at_unix),
            cbor_uint(auth_epoch),
            cbor_bstr(user_key),
        ]
    )
    sb_wrap_key = seq_bytes(0x90, 32)
    sb_dek = seq_bytes(0xB0, 32)
    sb_dek_nonce = seq_bytes(0xD0, 24)
    sb_payload_nonce = seq_bytes(0xE8, 24)
    sb_env = seal_cipher_envelope_v1(
        sb_wrap_key,
        sb_dek,
        sb_dek_nonce,
        sb_payload_nonce,
        0,
        account_id,
        "session-blob-v1",
        "session-blob",
        session_blob_wire,
    )
    sealed_session_blob_wire = cbor_array([cbor_uint(1), cbor_bstr(sb_env)])

    return {
        "schema_version": 1,
        "argon2id_rfc9106": rfc9106,
        "password_normalization": password_normalization,
        "argon2id_profiles": argon2id_profiles,
        "user_subkeys": {
            "user_key_hex": user_key.hex(),
            **subkeys_out,
        },
        "account_wrap": {
            "account_id": account_id,
            "export_key_hex": export_key.hex(),
            "user_key_hex": user_key.hex(),
            "account_wrap_key_hex": account_wrap_key.hex(),
            "dek_hex": aw_dek.hex(),
            "dek_nonce_hex": aw_dek_nonce.hex(),
            "payload_nonce_hex": aw_payload_nonce.hex(),
            "wire_hex": aw_wire.hex(),
        },
        "device_unlock_record": {
            "account_id": account_id,
            "device_id": device_id,
            "raw_password": dur_pwd_raw,
            "normalized_password_hex": dur_pwd_norm.hex(),
            "memory_kib": dur_m,
            "iterations": dur_t,
            "parallelism": dur_p,
            "canonical_params_hex": dur_params_bytes.hex(),
            "salt_hex": dur_salt.hex(),
            "local_unlock_key_hex": dur_local_key.hex(),
            "user_key_hex": user_key.hex(),
            "dek_hex": dur_dek.hex(),
            "dek_nonce_hex": dur_dek_nonce.hex(),
            "payload_nonce_hex": dur_payload_nonce.hex(),
            "wire_hex": dur_wire.hex(),
        },
        "session_blob": {
            "account_id": account_id,
            "created_at_unix": created_at_unix,
            "expires_at_unix": expires_at_unix,
            "auth_epoch": auth_epoch,
            "user_key_hex": user_key.hex(),
            "wire_hex": session_blob_wire.hex(),
        },
        "sealed_session_blob": {
            "account_id": account_id,
            "wrapping_key_hex": sb_wrap_key.hex(),
            "dek_hex": sb_dek.hex(),
            "dek_nonce_hex": sb_dek_nonce.hex(),
            "payload_nonce_hex": sb_payload_nonce.hex(),
            "wire_hex": sealed_session_blob_wire.hex(),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("test-vectors/pk_key_hierarchy_v1_golden.json"),
        help="Destination JSON path",
    )
    args = parser.parse_args()
    vectors = generate_vectors()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(vectors, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote golden vectors to {args.output}")


if __name__ == "__main__":
    main()
