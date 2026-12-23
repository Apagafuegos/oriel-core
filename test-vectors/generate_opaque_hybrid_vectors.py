#!/usr/bin/env python3
"""Independent golden test vector generator for oriel-crypto hybrid OPAQUE + ML-KEM-768 (v1).

Computes all hybrid-layer values strictly outside oriel-crypto using Python stdlib
(`hashlib`, `hmac`, `struct`, `json`) and a standalone RFC 8949 Core
Deterministic CBOR encoder, seeded exclusively from published authoritative
vectors:
- OPAQUE Ristretto255-SHA512 messages and keys from RFC 9807 Appendix C.1.2
  (in `test-vectors/opaque_rfc9807_ristretto255.json`)
- ML-KEM-768 encapsulation tuple (`ek`, `m`, `c`, `k`) from NIST ACVP-Server
  v1.1.0.44 `ML-KEM-encapDecap-FIPS203` `tcId = 26`
  (in `test-vectors/acvp_ml_kem_768.json`)

Re-run from the oriel-core repository root with no project/venv dependency:

    uv run --no-project python3 test-vectors/generate_opaque_hybrid_vectors.py \\
        --output test-vectors/pk_opaque_hybrid_v1_golden.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
from pathlib import Path

PROTOCOL_VERSION_V1 = 1
OPAQUE_SERVER_IDENTITY = "pk-server-v1"
LOGIN_CONTEXT_DOMAIN = b"pk-opaque-pq-context-v1"
TRANSCRIPT_DOMAIN = b"pk-opaque-pq-transcript-v1"
SESSION_KEY_INFO_DOMAIN = b"pk-opaque-pq-session-v1"
C2S_CONFIRM_INFO_DOMAIN = b"pk-opaque-pq-c2s-confirm-v1"
S2C_CONFIRM_INFO_DOMAIN = b"pk-opaque-pq-s2c-confirm-v1"
FAKE_KDF_PARAMS_DOMAIN = b"pk-opaque-fake-kdf-params-v1"
FAKE_CONSTRAINED_THRESHOLD = 64

DEFAULT_KDF = (64 * 1024, 3, 4)
CONSTRAINED_KDF = (48 * 1024, 4, 1)


# ---------------------------------------------------------------------------
# RFC 8949 Core Deterministic CBOR encoder (unsigned int, bstr, tstr, array)
# ---------------------------------------------------------------------------

def cbor_head(major: int, value: int) -> bytes:
    assert 0 <= major <= 7 and value >= 0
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
# Independent HKDF-SHA-512 (RFC 5869) & HMAC-SHA-512
# ---------------------------------------------------------------------------

def hkdf_sha512_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_sha512_expand(prk: bytes, info: bytes, length: int) -> bytes:
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def hmac_sha512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def len_prefixed_u16(b: bytes) -> bytes:
    assert len(b) <= 0xFFFF
    return struct.pack("!H", len(b)) + b


def encode_kdf_params(memory_kib: int, iterations: int, parallelism: int) -> bytes:
    return struct.pack("!BIII", 1, memory_kib, iterations, parallelism)


def fake_kdf_params(secret: bytes, account_id: str) -> tuple[bytes, str, tuple[int, int, int]]:
    assert len(secret) == 32
    aid = account_id.encode("utf-8")
    msg = FAKE_KDF_PARAMS_DOMAIN + bytes([PROTOCOL_VERSION_V1]) + len_prefixed_u16(aid)
    tag = hmac_sha512(secret, msg)
    if tag[0] < FAKE_CONSTRAINED_THRESHOLD:
        return tag, "constrained", CONSTRAINED_KDF
    return tag, "default", DEFAULT_KDF


def generate_vectors(test_vectors_dir: Path) -> dict[str, object]:
    rfc9807 = json.loads(
        (test_vectors_dir / "opaque_rfc9807_ristretto255.json").read_text(encoding="utf-8")
    )
    acvp_mlkem = json.loads(
        (test_vectors_dir / "acvp_ml_kem_768.json").read_text(encoding="utf-8")
    )

    # RFC 9807 Appendix C.1.2 (Ristretto255-SHA512 with custom identities)
    v_opaque = rfc9807["real"][1]
    assert v_opaque["section"] == "C.1.2"

    # NIST ACVP ML-KEM-768 encapsulation tcId = 26
    v_mlkem = acvp_mlkem["encapsulation"][0]
    assert v_mlkem["tcId"] == 26

    account_id = "acct-0193a8f0-0000-7000-8000-000000000001"
    kdf_m, kdf_t, kdf_p = DEFAULT_KDF
    kdf_params_bytes = encode_kdf_params(kdf_m, kdf_t, kdf_p)
    login_context = LOGIN_CONTEXT_DOMAIN + bytes([PROTOCOL_VERSION_V1]) + kdf_params_bytes
    assert len(login_context) == 37

    oprf_seed = bytes.fromhex(v_opaque["oprf_seed"])
    server_sk = bytes.fromhex(v_opaque["server_private_key"])
    dummy_pk = bytes.fromhex(v_opaque["server_public_key"])
    opaque_server_setup_raw = oprf_seed + server_sk + dummy_pk
    assert len(opaque_server_setup_raw) == 128

    fake_params_secret = bytes(range(0x20, 0x40))
    assert len(fake_params_secret) == 32

    reg_req = bytes.fromhex(v_opaque["registration_request"])
    reg_resp = bytes.fromhex(v_opaque["registration_response"])
    reg_upload = bytes.fromhex(v_opaque["registration_upload"])
    ke1 = bytes.fromhex(v_opaque["ke1"])
    ke2 = bytes.fromhex(v_opaque["ke2"])
    ke3 = bytes.fromhex(v_opaque["ke3"])
    opaque_session_key = bytes.fromhex(v_opaque["session_key"])
    export_key = bytes.fromhex(v_opaque["export_key"])

    mlkem_ek = bytes.fromhex(v_mlkem["ek"])
    mlkem_m = bytes.fromhex(v_mlkem["m"])
    mlkem_ct = bytes.fromhex(v_mlkem["c"])
    mlkem_ss = bytes.fromhex(v_mlkem["k"])

    assert len(reg_req) == 32
    assert len(reg_resp) == 64
    assert len(reg_upload) == 192
    assert len(ke1) == 96
    assert len(ke2) == 320
    assert len(ke3) == 64
    assert len(opaque_session_key) == 64
    assert len(export_key) == 64
    assert len(mlkem_ek) == 1184
    assert len(mlkem_m) == 32
    assert len(mlkem_ct) == 1088
    assert len(mlkem_ss) == 32

    # 1. Transcript hash
    transcript_preimage = (
        TRANSCRIPT_DOMAIN
        + len_prefixed_u16(account_id.encode("utf-8"))
        + kdf_params_bytes
        + len_prefixed_u16(ke1)
        + len_prefixed_u16(mlkem_ek)
        + len_prefixed_u16(ke2)
        + len_prefixed_u16(mlkem_ct)
        + len_prefixed_u16(ke3)
    )
    transcript_hash = hashlib.sha512(transcript_preimage).digest()

    # 2. HKDF-SHA-512 combiner
    ikm = opaque_session_key + mlkem_ss
    assert len(ikm) == 96
    prk = hkdf_sha512_extract(transcript_hash, ikm)
    combined_session_key = hkdf_sha512_expand(
        prk, SESSION_KEY_INFO_DOMAIN + transcript_hash, 32
    )
    client_confirm_key = hkdf_sha512_expand(
        prk, C2S_CONFIRM_INFO_DOMAIN + transcript_hash, 64
    )
    server_confirm_key = hkdf_sha512_expand(
        prk, S2C_CONFIRM_INFO_DOMAIN + transcript_hash, 64
    )

    # 3. Confirmation MACs
    client_confirm = hmac_sha512(client_confirm_key, transcript_hash)
    server_confirm = hmac_sha512(server_confirm_key, transcript_hash)

    # 4. Deterministic fake_kdf_params examples covering both profiles
    fake_examples = []
    seen_profiles: set[str] = set()
    for idx in range(64):
        cand = f"unknown-user-{idx}@example.test"
        tag, profile_name, (fm, ft, fp) = fake_kdf_params(fake_params_secret, cand)
        if profile_name not in seen_profiles:
            seen_profiles.add(profile_name)
            fake_examples.append(
                {
                    "account_id": cand,
                    "prf_first_byte": tag[0],
                    "profile": profile_name,
                    "memory_kib": fm,
                    "iterations": ft,
                    "parallelism": fp,
                    "canonical_params_hex": encode_kdf_params(fm, ft, fp).hex(),
                }
            )
        if len(seen_profiles) == 2:
            break
    assert len(fake_examples) == 2, "failed to find both default and constrained fake examples"

    # 5. All 9 deterministic CBOR v1 wire encodings
    wire_server_setup = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_bstr(opaque_server_setup_raw),
            cbor_bstr(fake_params_secret),
        ]
    )
    assert len(wire_server_setup) == 166

    wire_server_record = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_tstr(account_id),
            cbor_bstr(kdf_params_bytes),
            cbor_bstr(reg_upload),
        ]
    )
    wire_reg_start = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_tstr(account_id),
            cbor_bstr(kdf_params_bytes),
            cbor_bstr(reg_req),
        ]
    )
    wire_reg_response = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_bstr(reg_resp),
        ]
    )
    wire_reg_finish = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_tstr(account_id),
            cbor_bstr(kdf_params_bytes),
            cbor_bstr(reg_upload),
        ]
    )
    wire_login_start = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_tstr(account_id),
            cbor_bstr(kdf_params_bytes),
            cbor_bstr(ke1),
            cbor_bstr(mlkem_ek),
        ]
    )
    wire_login_response = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_bstr(ke2),
            cbor_bstr(mlkem_ct),
        ]
    )
    wire_login_finish = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_bstr(ke3),
            cbor_bstr(client_confirm),
        ]
    )
    wire_login_confirmed = cbor_array(
        [
            cbor_uint(PROTOCOL_VERSION_V1),
            cbor_bstr(server_confirm),
        ]
    )

    return {
        "schema_version": 1,
        "provenance": {
            "opaque_source": "RFC 9807 Appendix C.1.2 (ristretto255-SHA512)",
            "mlkem_source": "NIST ACVP-Server v1.1.0.44 ML-KEM-768 encapsulation tcId=26",
            "generator": "test-vectors/generate_opaque_hybrid_vectors.py",
        },
        "inputs": {
            "account_id": account_id,
            "server_identity": OPAQUE_SERVER_IDENTITY,
            "memory_kib": kdf_m,
            "iterations": kdf_t,
            "parallelism": kdf_p,
            "canonical_kdf_params_hex": kdf_params_bytes.hex(),
            "opaque_login_context_hex": login_context.hex(),
            "opaque_server_setup_raw_hex": opaque_server_setup_raw.hex(),
            "fake_params_secret_hex": fake_params_secret.hex(),
            "registration_request_hex": reg_req.hex(),
            "registration_response_hex": reg_resp.hex(),
            "registration_upload_hex": reg_upload.hex(),
            "ke1_hex": ke1.hex(),
            "ke2_hex": ke2.hex(),
            "ke3_hex": ke3.hex(),
            "opaque_session_key_hex": opaque_session_key.hex(),
            "export_key_hex": export_key.hex(),
            "mlkem_ek_hex": mlkem_ek.hex(),
            "mlkem_m_hex": mlkem_m.hex(),
            "mlkem_ct_hex": mlkem_ct.hex(),
            "mlkem_ss_hex": mlkem_ss.hex(),
        },
        "combiner": {
            "transcript_hash_hex": transcript_hash.hex(),
            "prk_hex": prk.hex(),
            "combined_session_key_hex": combined_session_key.hex(),
            "client_confirm_key_hex": client_confirm_key.hex(),
            "server_confirm_key_hex": server_confirm_key.hex(),
            "client_confirm_hex": client_confirm.hex(),
            "server_confirm_hex": server_confirm.hex(),
        },
        "fake_kdf_params_examples": fake_examples,
        "wire": {
            "opaque_server_setup_hex": wire_server_setup.hex(),
            "opaque_server_record_hex": wire_server_record.hex(),
            "hybrid_registration_start_hex": wire_reg_start.hex(),
            "hybrid_registration_response_hex": wire_reg_response.hex(),
            "hybrid_registration_finish_hex": wire_reg_finish.hex(),
            "hybrid_login_start_hex": wire_login_start.hex(),
            "hybrid_login_response_hex": wire_login_response.hex(),
            "hybrid_login_finish_hex": wire_login_finish.hex(),
            "hybrid_login_confirmed_hex": wire_login_confirmed.hex(),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("test-vectors/pk_opaque_hybrid_v1_golden.json"),
        help="Destination JSON path",
    )
    args = parser.parse_args()
    vectors_dir = Path(__file__).resolve().parent
    vectors = generate_vectors(vectors_dir)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(vectors, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote OPAQUE hybrid golden vectors to {args.output}")


if __name__ == "__main__":
    main()
