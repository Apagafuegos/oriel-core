#!/usr/bin/env python3
"""Independent end-to-end OPAQUE vector for the oriel-crypto v1 login suite.

`generate_opaque_hybrid_vectors.py` feeds RFC 9807 messages through the hybrid
layer, so it cannot show whether oriel-crypto gives OPAQUE the right inputs. This
script pins those inputs: the account's Argon2id parameters, the KSF salt, the
credential identifier, both identities and the login context.

It implements ristretto255 (RFC 9496), the OPRF (RFC 9497) and OPAQUE-3DH
(RFC 9807) from the RFC text, sharing no code with `opaque-ke`. Before writing
anything it must reproduce RFC 9807 C.1.1, C.1.2 and C.2.1 exactly. Argon2id
comes from argon2-cffi (the reference C implementation).

Test data only: this code is not constant time.

    uv run --no-project --with argon2-cffi \\
        python3 test-vectors/generate_opaque_end_to_end_vectors.py \\
        --output test-vectors/pk_opaque_end_to_end_v1_golden.json
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
from pathlib import Path
from typing import Callable

from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw

# ---------------------------------------------------------------------------
# ristretto255 (RFC 9496)
# ---------------------------------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]
IDENTITY: Point = (0, 1, 1, 0)


def is_neg(x: int) -> bool:
    return x % P % 2 == 1


def ct_abs(x: int) -> int:
    x %= P
    return P - x if is_neg(x) else x


def sqrt_ratio_m1(u: int, v: int) -> tuple[bool, int]:
    r = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    check = v * r * r % P
    u %= P
    correct = check == u
    flipped = check == -u % P
    flipped_i = check == -u * SQRT_M1 % P
    if flipped or flipped_i:
        r = r * SQRT_M1 % P
    return correct or flipped, ct_abs(r)


INVSQRT_A_MINUS_D = sqrt_ratio_m1(1, -1 - D)[1]
SQRT_AD_MINUS_ONE = next(
    r for r in [sqrt_ratio_m1(-D - 1, 1)[1]] for r in (r, P - r) if is_neg(r)
)
ONE_MINUS_D_SQ = (1 - D * D) % P
D_MINUS_ONE_SQ = (D - 1) ** 2 % P


def add(p: Point, q: Point) -> Point:
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(k: int, p: Point) -> Point:
    acc = IDENTITY
    while k:
        if k & 1:
            acc = add(acc, p)
        p = add(p, p)
        k >>= 1
    return acc


def decode(raw: bytes) -> Point:
    s = int.from_bytes(raw, "little")
    assert len(raw) == 32 and s < P and not is_neg(s), "invalid ristretto255 encoding"
    ss = s * s % P
    u1, u2 = (1 - ss) % P, (1 + ss) % P
    u2_sqr = u2 * u2 % P
    v = (-(D * u1 * u1) - u2_sqr) % P
    ok, invsqrt = sqrt_ratio_m1(1, v * u2_sqr)
    den_x = invsqrt * u2 % P
    den_y = invsqrt * den_x * v % P
    x = ct_abs(2 * s * den_x)
    y = u1 * den_y % P
    t = x * y % P
    assert ok and not is_neg(t) and y != 0, "invalid ristretto255 encoding"
    return (x, y, 1, t)


def encode(p: Point) -> bytes:
    x0, y0, z0, t0 = p
    u1 = (z0 + y0) * (z0 - y0) % P
    u2 = x0 * y0 % P
    invsqrt = sqrt_ratio_m1(1, u1 * u2 * u2)[1]
    den1, den2 = invsqrt * u1 % P, invsqrt * u2 % P
    z_inv = den1 * den2 * t0 % P
    if is_neg(t0 * z_inv):
        x, y = y0 * SQRT_M1 % P, x0 * SQRT_M1 % P
        den_inv = den1 * INVSQRT_A_MINUS_D % P
    else:
        x, y, den_inv = x0, y0, den2
    if is_neg(x * z_inv):
        y = -y % P
    return ct_abs(den_inv * (z0 - y)).to_bytes(32, "little")


def map_to_point(raw: bytes) -> Point:
    t = int.from_bytes(raw, "little") % 2**255 % P
    r = SQRT_M1 * t * t % P
    u = (r + 1) * ONE_MINUS_D_SQ % P
    v = (-1 - r * D) * (r + D) % P
    was_square, s = sqrt_ratio_m1(u, v)
    c = -1
    if not was_square:
        s = -ct_abs(s * t) % P
        c = r
    n = (c * (r - 1) * D_MINUS_ONE_SQ - v) % P
    w0, w1 = 2 * s * v % P, n * SQRT_AD_MINUS_ONE % P
    w2, w3 = (1 - s * s) % P, (1 + s * s) % P
    return (w0 * w3 % P, w2 * w1 % P, w1 * w3 % P, w0 * w2 % P)


BASE = decode(
    bytes.fromhex("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")
)

# ---------------------------------------------------------------------------
# OPRF(ristretto255, SHA-512), mode 0 (RFC 9497)
# ---------------------------------------------------------------------------

OPRF_CONTEXT = b"OPRFV1-\x00-ristretto255-SHA512"


def u16(n: int) -> bytes:
    return struct.pack("!H", n)


def lp(b: bytes) -> bytes:
    return u16(len(b)) + b


def expand_message_xmd(msg: bytes, dst: bytes, length: int) -> bytes:
    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha512(
        b"\x00" * 128 + msg + u16(length) + b"\x00" + dst_prime
    ).digest()
    block = hashlib.sha512(b0 + b"\x01" + dst_prime).digest()
    out = block
    i = 2
    while len(out) < length:
        mixed = bytes(a ^ b for a, b in zip(b0, block))
        block = hashlib.sha512(mixed + bytes([i]) + dst_prime).digest()
        out += block
        i += 1
    return out[:length]


def hash_to_group(msg: bytes) -> Point:
    u = expand_message_xmd(msg, b"HashToGroup-" + OPRF_CONTEXT, 64)
    return add(map_to_point(u[:32]), map_to_point(u[32:]))


def derive_key_pair(seed: bytes, info: bytes) -> tuple[int, bytes]:
    sk, counter = 0, 0
    while sk == 0:
        wide = expand_message_xmd(
            seed + lp(info) + bytes([counter]), b"DeriveKeyPair" + OPRF_CONTEXT, 64
        )
        sk = int.from_bytes(wide, "little") % L
        counter += 1
    return sk, encode(mul(sk, BASE))


# ---------------------------------------------------------------------------
# OPAQUE-3DH (RFC 9807)
# ---------------------------------------------------------------------------


def mac(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def sha512(msg: bytes) -> bytes:
    return hashlib.sha512(msg).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = mac(prk, block + info + bytes([i]))
        out += block
        i += 1
    return out[:length]


def derive_secret(secret: bytes, label: bytes, transcript: bytes) -> bytes:
    full = b"OPAQUE-" + label
    info = u16(64) + bytes([len(full)]) + full + bytes([len(transcript)]) + transcript
    return hkdf_expand(secret, info, 64)


def scalar(raw: bytes) -> int:
    k = int.from_bytes(raw, "little")
    assert 0 < k < L
    return k


def dh_key_pair(seed: bytes) -> tuple[int, bytes]:
    return derive_key_pair(seed, b"OPAQUE-DeriveDiffieHellmanKeyPair")


def run_opaque(v: dict, ksf: Callable[[bytes], bytes]) -> dict[str, bytes]:
    """Run registration and one login. All `v` values are bytes."""
    server_sk = scalar(v["server_private_key"])
    server_pk = encode(mul(server_sk, BASE))
    client_id_opt, server_id_opt = v["client_identity"], v["server_identity"]

    oprf_key, _ = derive_key_pair(
        hkdf_expand(v["oprf_seed"], v["credential_identifier"] + b"OprfKey", 32),
        b"OPAQUE-DeriveKeyPair",
    )

    def blinded(blind: bytes) -> bytes:
        return encode(mul(scalar(blind), hash_to_group(v["password"])))

    def randomized_password(blind: bytes, evaluated: bytes) -> bytes:
        n = encode(mul(pow(scalar(blind), -1, L), decode(evaluated)))
        y = sha512(lp(v["password"]) + lp(n) + b"Finalize")
        return mac(b"", y + ksf(y))

    def envelope(rwd: bytes, nonce: bytes) -> tuple[bytes, int, bytes, bytes]:
        auth_key = hkdf_expand(rwd, nonce + b"AuthKey", 64)
        export_key = hkdf_expand(rwd, nonce + b"ExportKey", 64)
        client_sk, client_pk = dh_key_pair(hkdf_expand(rwd, nonce + b"PrivateKey", 32))
        server_id = server_pk if server_id_opt is None else server_id_opt
        client_id = client_pk if client_id_opt is None else client_id_opt
        tag = mac(auth_key, nonce + server_pk + lp(server_id) + lp(client_id))
        return nonce + tag, client_sk, client_pk, export_key

    # Registration
    request = blinded(v["blind_registration"])
    response = encode(mul(oprf_key, decode(request))) + server_pk
    rwd = randomized_password(v["blind_registration"], response[:32])
    env, client_sk, client_pk, export_key = envelope(rwd, v["envelope_nonce"])
    masking_key = hkdf_expand(rwd, b"MaskingKey", 64)
    upload = client_pk + masking_key + env

    # Login
    client_e_sk, client_e_pk = dh_key_pair(v["client_keyshare_seed"])
    ke1 = blinded(v["blind_login"]) + v["client_nonce"] + client_e_pk
    ke2, session_key, client_mac = server_response(
        v, ke1, oprf_key, server_sk, server_pk, client_pk, masking_key, env
    )

    # Client recovery from KE2 must land on the registered values.
    login_rwd = randomized_password(v["blind_login"], ke2[:32])
    pad = hkdf_expand(
        hkdf_expand(login_rwd, b"MaskingKey", 64),
        v["masking_nonce"] + b"CredentialResponsePad",
        128,
    )
    plain = bytes(a ^ b for a, b in zip(pad, ke2[64:192]))
    assert plain == server_pk + env
    assert envelope(login_rwd, plain[32:64])[0] == env
    server_e_pk = decode(ke2[224:256])
    assert client_shared(client_e_sk, client_sk, server_e_pk, decode(server_pk)) == (
        server_shared(v, ke1, server_sk, client_pk)
    )

    return {
        "server_public_key": server_pk,
        "registration_request": request,
        "registration_response": response,
        "registration_upload": upload,
        "ke1": ke1,
        "ke2": ke2,
        "ke3": client_mac,
        "export_key": export_key,
        "session_key": session_key,
    }


def client_shared(e_sk: int, sk: int, server_e_pk: Point, server_pk: Point) -> bytes:
    return (
        encode(mul(e_sk, server_e_pk))
        + encode(mul(e_sk, server_pk))
        + encode(mul(sk, server_e_pk))
    )


def server_shared(v: dict, ke1: bytes, server_sk: int, client_pk: bytes) -> bytes:
    e_sk, _ = dh_key_pair(v["server_keyshare_seed"])
    client_e_pk = decode(ke1[64:96])
    return (
        encode(mul(e_sk, client_e_pk))
        + encode(mul(server_sk, client_e_pk))
        + encode(mul(e_sk, decode(client_pk)))
    )


def server_response(
    v: dict,
    ke1: bytes,
    oprf_key: int,
    server_sk: int,
    server_pk: bytes,
    client_pk: bytes,
    masking_key: bytes,
    env: bytes,
) -> tuple[bytes, bytes, bytes]:
    pad = hkdf_expand(
        masking_key, v["masking_nonce"] + b"CredentialResponsePad", 128
    )
    credential_response = (
        encode(mul(oprf_key, decode(ke1[:32])))
        + v["masking_nonce"]
        + bytes(a ^ b for a, b in zip(pad, server_pk + env))
    )
    _, server_e_pk = dh_key_pair(v["server_keyshare_seed"])
    server_id = server_pk if v["server_identity"] is None else v["server_identity"]
    client_id = client_pk if v["client_identity"] is None else v["client_identity"]
    inner = credential_response + v["server_nonce"] + server_e_pk
    preamble = (
        b"OPAQUEv1-" + lp(v["context"]) + lp(client_id) + ke1 + lp(server_id) + inner
    )
    prk = mac(b"", server_shared(v, ke1, server_sk, client_pk))
    transcript = sha512(preamble)
    handshake = derive_secret(prk, b"HandshakeSecret", transcript)
    session_key = derive_secret(prk, b"SessionKey", transcript)
    server_mac = mac(derive_secret(handshake, b"ServerMAC", b""), transcript)
    client_mac = mac(
        derive_secret(handshake, b"ClientMAC", b""), sha512(preamble + server_mac)
    )
    return inner + server_mac, session_key, client_mac


# ---------------------------------------------------------------------------
# Self-test against RFC 9807, then the oriel-crypto vector
# ---------------------------------------------------------------------------


def from_hex(entry: dict) -> dict:
    return {
        k: None if x is None else bytes.fromhex(x)
        for k, x in entry.items()
        if k != "section"
    }


def self_test_rfc9807(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [e["section"] for e in data["real"]] == ["C.1.1", "C.1.2"]
    for entry in data["real"]:
        v = from_hex(entry)
        for name, value in run_opaque(v, lambda y: y).items():
            assert value == v[name], f"RFC 9807 {entry['section']}: {name} mismatch"

    assert [e["section"] for e in data["fake"]] == ["C.2.1"]
    for entry in data["fake"]:
        v = from_hex(entry)
        oprf_key, _ = derive_key_pair(
            hkdf_expand(v["oprf_seed"], v["credential_identifier"] + b"OprfKey", 32),
            b"OPAQUE-DeriveKeyPair",
        )
        ke2, _, _ = server_response(
            v,
            v["ke1"],
            oprf_key,
            scalar(v["server_private_key"]),
            v["server_public_key"],
            v["client_public_key"],
            v["masking_key"],
            b"\x00" * 96,
        )
        assert ke2 == v["ke2"], "RFC 9807 C.2.1: ke2 mismatch"


def filler(label: str, length: int) -> bytes:
    return hashlib.shake_256(b"pk-opaque-e2e-v1/" + label.encode()).digest(length)


def filler_scalar(label: str) -> bytes:
    return (int.from_bytes(filler(label, 64), "little") % L).to_bytes(32, "little")


def generate() -> dict:
    # Deliberately neither the default, constrained nor floor profile, so that
    # an implementation ignoring the account's parameters cannot match.
    memory_kib, iterations, parallelism = 33 * 1024, 5, 2
    kdf_params = struct.pack("!BIII", 1, memory_kib, iterations, parallelism)
    account_id = "acct-e2e-caf\u00e9"
    password = "correct horse battery staple \u00e9"

    v = {
        "context": b"pk-opaque-pq-context-v1" + b"\x01" + kdf_params,
        "client_identity": account_id.encode(),
        "server_identity": b"pk-server-v1",
        "credential_identifier": account_id.encode(),
        "password": password.encode(),
        "oprf_seed": filler("oprf_seed", 64),
        "server_private_key": filler_scalar("server_private_key"),
        "blind_registration": filler_scalar("blind_registration"),
        "blind_login": filler_scalar("blind_login"),
    }
    for name in (
        "envelope_nonce",
        "masking_nonce",
        "server_nonce",
        "client_nonce",
        "client_keyshare_seed",
        "server_keyshare_seed",
    ):
        v[name] = filler(name, 32)

    def ksf(y: bytes) -> bytes:
        return hash_secret_raw(
            secret=y,
            salt=b"\x00" * 16,
            time_cost=iterations,
            memory_cost=memory_kib,
            parallelism=parallelism,
            hash_len=64,
            type=Argon2Type.ID,
            version=19,
        )

    out = run_opaque(v, ksf)
    for derived in ("context", "client_identity", "server_identity"):
        del v[derived]
    del v["credential_identifier"], v["password"]
    return {
        "schema_version": 1,
        "generator": "test-vectors/generate_opaque_end_to_end_vectors.py",
        "account_id": account_id,
        "password": password,
        "memory_kib": memory_kib,
        "iterations": iterations,
        "parallelism": parallelism,
        "inputs": {k: x.hex() for k, x in v.items()},
        "expected": {k: x.hex() for k, x in out.items()},
    }


def main() -> None:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=here / "pk_opaque_end_to_end_v1_golden.json"
    )
    args = parser.parse_args()
    self_test_rfc9807(here / "opaque_rfc9807_ristretto255.json")
    args.output.write_text(
        json.dumps(generate(), indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
    )
    print(f"RFC 9807 self-test passed. Wrote {args.output}")


if __name__ == "__main__":
    main()
